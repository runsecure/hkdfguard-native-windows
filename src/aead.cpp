#include "aead.h"

#include "../include/hkdfguard.h"
#include "aead_cache.h"
#include "aead_format.h"
#include "aead_identity.h"
#include "aead_keys.h"
#include "aead_refresh.h"
#include "aead_session.h"
#include "base64_strict.h"
#include "dek_age.h"       // EnforceMaxAge, ComputeDeadlines, NoteAgeLimit
#include "event_log.h"
#include "hkdf_errors.h"
#include "key_file.h"      // ReadWrappedKeyFile, CheckKeyFilePath, KeyFilePathToWide
#include "policy.h"
#include "reveal_core.h"   // UnwrapCore
#include "reveal_staging.h"
#include "secure_buffer.h" // SecureZero
#include "secure_pages.h"  // kMemProtLocked
#include "service_name.h"  // NormalizeServiceInto
#include "wall_clock.h"    // WallClockNow
#include "wire_format.h"   // ParseWrappedDek

#include <windows.h>

#include <array>
#include <atomic>
#include <climits> // INT_MAX
#include <cstring>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility> // std::cmp_less
#include <vector>

namespace hkdfguard::aead {
    namespace {
        // Decrypt tag failures: event 2011 at most this often per session.
        constexpr uint64_t kAuthFailureLogIntervalMs = uint64_t{60} * 1000;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::atomic<bool> g_test_clock_set{false};
        std::atomic<uint64_t> g_test_clock{0};
        std::atomic<uint64_t> g_test_key_file_reads{0};
        std::function<void(Session &)> g_test_open_hook; // set by a test between opens
        std::atomic<uint64_t> g_test_reveals{0};
#endif

        // Whether [a, a + a_len) and [b, b + b_len) share a byte.
        bool Overlaps(const void *a, size_t a_len, const void *b, size_t b_len) noexcept {
            if (a == nullptr || b == nullptr || a_len == 0 || b_len == 0) {
                return false;
            }
            const auto pa = reinterpret_cast<uintptr_t>(a);
            const auto pb = reinterpret_cast<uintptr_t>(b);
            return pa < pb + b_len && pb < pa + a_len;
        }

        // Whether `out` overlaps either input, with each C-ABI length taken
        // as given, or as 0 when negative: checked before anything else, so
        // that an argument error never zeroes an `out` that is also an
        // input (spec 4.3: inputs are never modified).
        bool OutOverlapsInput(const void *out, int capacity, const void *a, int a_len, const void *b,
                              int b_len) noexcept {
            const auto len = [](int n) { return n > 0 ? static_cast<size_t>(n) : size_t{0}; };
            return Overlaps(out, len(capacity), a, len(a_len)) || Overlaps(out, len(capacity), b, len(b_len));
        }

        // Holds a session's lock shared for one cipher call.
        class SharedUse {
        public:
            explicit SharedUse(SRWLOCK &lock) noexcept : lock_(lock) { AcquireSRWLockShared(&lock_); }
            ~SharedUse() { Release(); }
            SharedUse(const SharedUse &) = delete;
            SharedUse &operator=(const SharedUse &) = delete;
            SharedUse(SharedUse &&) = delete;
            SharedUse &operator=(SharedUse &&) = delete;
            void Release() noexcept {
                if (held_) {
                    held_ = false;
                    ReleaseSRWLockShared(&lock_);
                }
            }

        private:
            SRWLOCK &lock_;
            bool held_ = true;
        };

        // Spec 5.6: a call that finds its session past the hard expiry
        // suspends it itself (unless the refresher just refreshed or
        // suspended it), with event 2009 reason=expired.
        void ExpireIfDue(AuditOp op, Session &s) noexcept {
            bool suspended = false;
            uint32_t failures = 0;
            const wchar_t *last_result = nullptr;
            {
                const std::scoped_lock sched(s.sched);
                AcquireSRWLockExclusive(&s.lock);
                if (s.state == SessionState::Active && s.Expired(NowMs())) {
                    s.ActiveRegion().Wipe();
                    s.state = SessionState::Suspended;
                    suspended = true;
                }
                ReleaseSRWLockExclusive(&s.lock);
                failures = s.failures;
                last_result = s.last_result;
            }
            if (suspended) {
                LogSessionSuspended(op, s.service, s.source, true, failures, last_result);
            }
        }

        // Decrypt tag failure on `s`: event 2011 for the first in the
        // session, then at most once per minute, counting those between.
        void NoteAuthFailure(Session &s, int algorithm) noexcept {
            uint64_t failures = 0;
            {
                const std::scoped_lock lock(s.auth_lock);
                const uint64_t now = NowMs();
                ++s.auth_failures;
                if (!s.auth_logged_any || now - s.auth_last_logged >= kAuthFailureLogIntervalMs) {
                    failures = s.auth_failures;
                    s.auth_failures = 0;
                    s.auth_last_logged = now;
                    s.auth_logged_any = true;
                }
            }
            if (failures != 0) {
                LogDecryptAuthFailures(s.service, s.source, algorithm, failures);
            }
        }

        // The key a call names: a key file's path (hkdfguard_encrypt /
        // _decrypt) or a payload's bytes (the _wrapped functions).
        struct KeyArg {
            SessionKind kind = SessionKind::KeyFile;
            const char *path = nullptr;       // KeyFile
            const uint8_t *payload = nullptr; // Payload
            int payload_len = 0;
            size_t len = 0; // set by CheckCommon: the path's or the payload's length

            [[nodiscard]] std::string_view bytes() const noexcept {
                return kind == SessionKind::Payload
                           ? std::string_view(reinterpret_cast<const char *>(payload), len)
                           : std::string_view(path, len);
            }
        };

        // Step 1's payload checks (spec 16.2.1): never NULL, at least one
        // byte, and not overlapping `out`. Returns HKDFGUARD_OK, or
        // INVALID_ARGUMENT with `overlap` set when nothing may be written.
        int CheckPayloadArgument(const KeyArg &key, const void *out, int capacity, bool &overlap) noexcept {
            overlap = false;
            if (key.kind != SessionKind::Payload) {
                return HKDFGUARD_OK;
            }
            if (key.payload == nullptr || key.payload_len < 1) {
                return HKDFGUARD_ERR_INVALID_ARGUMENT;
            }
            if (Overlaps(out, static_cast<size_t>(capacity), key.payload, static_cast<size_t>(key.payload_len))) {
                overlap = true;
                return HKDFGUARD_ERR_INVALID_ARGUMENT;
            }
            return HKDFGUARD_OK;
        }

        // The steps after the per-function argument checks shared by every
        // function: the algorithm, the service, then the key - a path's
        // checks, or a payload longer than any this build makes
        // (PAYLOAD_MALFORMED, before any of it is parsed). Returns
        // HKDFGUARD_OK or the code to fail with; `service` views `buffer`.
        int CheckCommon(int algorithm, const char *service_in, KeyArg &key,
                        std::span<char, kMaxServiceLen> buffer, std::string_view &service) {
            if (algorithm != HKDFGUARD_AEAD_AES_256_GCM && algorithm != HKDFGUARD_AEAD_CHACHA20_POLY1305) {
                return HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED;
            }
            if (!AlgorithmAvailable(algorithm)) {
                return HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED; // outside the support matrix (spec 4.6)
            }
            service = NormalizeServiceInto(service_in, buffer); // throws INVALID_SERVICE_NAME
            if (key.kind == SessionKind::Payload) {
                if (key.payload_len > HKDFGUARD_WRAPPED_MAX_LEN) {
                    return HKDFGUARD_ERR_PAYLOAD_MALFORMED;
                }
                key.len = static_cast<size_t>(key.payload_len);
                return HKDFGUARD_OK;
            }
            if (key.path == nullptr) {
                return HKDFGUARD_ERR_INVALID_ARGUMENT;
            }
            key.len = CheckKeyFilePath(key.path); // throws INVALID_ARGUMENT
            return HKDFGUARD_OK;
        }

        // The session's budget for one algorithm, taken from the registry
        // at its first encryption (spec 8): a session that only decrypts
        // holds none. Two calls racing to take it both acquire; the loser
        // gives its hold back.
        Budget &SessionBudget(Session &session, size_t index) {
            if (Budget *held = session.budgets[index].load(); held != nullptr) {
                return *held;
            }
            Budget &taken = AcquireBudget(session.budget_index[index]);
            Budget *expected = nullptr;
            if (!session.budgets[index].compare_exchange_strong(expected, &taken)) {
                ReleaseBudget(session.budget_index[index]);
                return *expected;
            }
            return taken;
        }

        // Ends `session` (spec 5.5, 16.6) because its DEK is past
        // PayloadMaxAgeSeconds, writes 2014 once, and throws PAYLOAD_EXPIRED
        // (spec 17.4). The caller holds no lock on it.
        [[noreturn]] void EndExpired(AuditOp op, const std::shared_ptr<Session> &session) {
            if (SessionCache::Remove(*session)) {
                RetireSession(session);
            }
            NoteAgeLimit(AgeSubject{op, session->service, session->payload.data(), session->payload.size(),
                                    session->source.fields},
                         session->dek_created_at, AgeLimit::Max, false);
            throw HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_EXPIRED, "the DEK is older than PayloadMaxAgeSeconds");
        }

        // Steps 5-6 (encrypt) / 6-7 (decrypt): the caller's session, ACTIVE,
        // within its hard expiry and its DEK's age limits (spec 17.4: the
        // max limit for both, the encrypt limit for `encrypting` only), with
        // its lock held shared by `use`. Throws HkdfGuardError.
        std::shared_ptr<Session> UsableSession(AuditOp op, bool encrypting, std::string_view service,
                                               const KeyArg &key, std::optional<SharedUse> &use) {
            const CallerIdentity identity = ReadCallerIdentity();
            // The key, copied once from the caller's buffer: every view the
            // lookup, the open and the publish make is of this copy, so a
            // caller changing its buffer meanwhile cannot make them disagree
            // (remediation AEAD-5).
            std::string key_bytes(key.bytes());
            // Not secret (a path or a wrapped payload), but wiped like the
            // stored copies (remediation AEAD-7).
            struct WipeCopy {
                std::string &bytes;
                ~WipeCopy() { SecureZeroMemory(bytes.data(), bytes.size()); }
            } wipe_copy{key_bytes};
            if (key.kind == SessionKind::KeyFile && key_bytes.find('\0') != std::string::npos) {
                // Shortened since its length was taken: the path the caller
                // passed is no longer one string.
                throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT, "the path changed while it was read");
            }
            OpenRequest request{op, {identity.view(), service, key_bytes, key.kind}, nullptr};
            // A relative path also keys on the working directory, and is
            // read as resolved against it here, once (spec 5.1).
            std::optional<RelativeKeyFilePath> relative;
            if (key.kind == SessionKind::KeyFile) {
                request.path = key_bytes.c_str();
                if (IsRelativeKeyFilePath(key_bytes)) {
                    relative = ResolveRelativeKeyFilePath(KeyFilePathToWide(request.path));
                    request.key.directory = relative->directory;
                    request.read_path = &relative->full;
                }
            }
            std::shared_ptr<Session> session = SessionCache::FindOrOpen(request);
            use.emplace(session->lock);
            // Ended between the lookup and the lock (idle, or its key file
            // changed): it is already out of the cache, so look again, which
            // finds or opens its successor (spec 5.3).
            while (session->state == SessionState::Ended) {
                use.reset();
                session = SessionCache::FindOrOpen(request);
                use.emplace(session->lock);
            }
            if (session->state != SessionState::Active) {
                use.reset(); // the lock goes before `session` may: it is the session's
                throw HkdfGuardError(HKDFGUARD_ERR_SESSION_SUSPENDED, "session suspended");
            }
            const uint64_t now = NowMs();
            if (session->Expired(now)) {
                use.reset(); // ExpireIfDue takes the scheduler lock, then this one exclusive
                ExpireIfDue(op, *session);
                throw HkdfGuardError(HKDFGUARD_ERR_SESSION_SUSPENDED, "session past its hard expiry");
            }
            // The age deadlines: the wall clock is read only when one is set.
            const uint64_t use_deadline = session->use_deadline.load();
            const uint64_t encrypt_deadline = encrypting ? session->encrypt_deadline.load() : kNoDeadline;
            if (use_deadline != kNoDeadline || encrypt_deadline != kNoDeadline) {
                const uint64_t wall = WallClockNow();
                if (wall > use_deadline) {
                    use.reset(); // ending takes the session's lock exclusive
                    EndExpired(op, session);
                }
                if (wall > encrypt_deadline) {
                    use.reset();
                    NoteAgeLimit(AgeSubject{op, session->service, session->payload.data(), session->payload.size(),
                                            session->source.fields},
                                 session->dek_created_at, AgeLimit::Encrypt, false);
                    throw HkdfGuardError(HKDFGUARD_ERR_KEY_ROTATION_REQUIRED,
                                         "the DEK is older than PayloadEncryptMaxAgeSeconds");
                }
            }
            session->last_used.store(now);
            return session;
        }

        // The audit for a failed call: a SharedOpenFailure was already
        // audited by the call whose open failed.
        int32_t AuditFailure(AuditOp op, std::string_view service, const HkdfGuardError &e) noexcept {
            if (dynamic_cast<const SharedOpenFailure *>(&e) == nullptr) {
                try {
                    LogOperationFailure(op, std::string(service), e.code());
                } catch (...) {
                    // best-effort
                }
            }
            return e.code();
        }
    } // namespace

    uint64_t NowMs() noexcept {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_test_clock_set.load()) {
            return g_test_clock.load();
        }
#endif
        return GetTickCount64();
    }

    void NoteKeyFileRead() noexcept {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        g_test_key_file_reads.fetch_add(1);
#endif
    }

    void NoteReveal() noexcept {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        g_test_reveals.fetch_add(1);
#endif
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestClock(std::optional<uint64_t> ms) noexcept {
        if (ms.has_value()) {
            g_test_clock.store(*ms);
            g_test_clock_set.store(true);
        } else {
            g_test_clock_set.store(false);
        }
    }

    void AdvanceTestClock(uint64_t ms) noexcept {
        g_test_clock.fetch_add(ms);
    }

    uint64_t TestKeyFileReads() noexcept {
        return g_test_key_file_reads.load();
    }

    uint64_t TestReveals() noexcept {
        return g_test_reveals.load();
    }

    void SetTestOpenHook(std::function<void(Session &)> hook) {
        g_test_open_hook = std::move(hook);
    }
#endif

    Session::~Session() {
        if (timer != nullptr) {
            // Only a session that failed after StartRefresher and was never
            // cached: no callback of this timer can be running this.
            SetThreadpoolTimer(timer, nullptr, 0, 0);
            WaitForThreadpoolTimerCallbacks(timer, TRUE);
            CloseThreadpoolTimer(timer);
        }
        if (environment_ready) {
            DestroyThreadpoolEnvironment(&environment);
        }
        SecureZero(payload.data(), payload.size()); // not secret; wiped as spec 5.2 step 3.7 says
        SecureZero(path.data(), path.size());       // a payload's second copy, or the path (spec 16.4 step 7)
        SecureZero(&file_id, sizeof(file_id));
        SecureZero(commitment.data(), commitment.size());
        // The budgets it took, given back now that no call can be counting
        // through them (spec 8): an entry no other session holds goes,
        // unless its count reached the keep threshold.
        for (size_t i = 0; i < kAlgorithmCount; ++i) {
            if (budgets[i].load() != nullptr) {
                ReleaseBudget(budget_index[i]);
            }
        }
        // slab wipes and frees its pages; token closes itself.
    }

    bool Session::Expired(uint64_t now) const noexcept {
        const uint64_t f = max_failures.load();
        if (f == 0) {
            return false; // fail-open: no hard expiry
        }
        const uint64_t limit_ms = uint64_t{refresh_seconds.load()} * (f + 1) * 1000;
        const uint64_t revealed = last_reveal.load();
        return now > revealed && now - revealed > limit_ms;
    }

    bool Session::Idle(uint64_t now) const noexcept {
        const uint64_t used = last_used.load();
        return now > used && now - used > uint64_t{idle_seconds.load()} * 1000;
    }

    bool SuspendKeys(Session &s) noexcept {
        bool suspended = false;
        AcquireSRWLockExclusive(&s.lock);
        if (s.state == SessionState::Active) {
            s.ActiveRegion().Wipe();
            s.state = SessionState::Suspended;
            suspended = true;
        }
        ReleaseSRWLockExclusive(&s.lock);
        return suspended;
    }

    std::shared_ptr<Session> OpenSession(const OpenRequest &request, const SessionPolicy &policy,
                                         OwnedHandle refresh_token) {
        const AuditOp op = request.op;
        const uint64_t start = NowMs();
        const bool from_payload = request.key.kind == SessionKind::Payload;
        auto s = std::make_shared<Session>();
        s->kind = request.key.kind;
        s->identity.assign(request.key.identity.begin(), request.key.identity.end());
        s->service.assign(request.key.service);
        s->path.assign(request.key.path);
        if (from_payload) {
            const auto *bytes = reinterpret_cast<const uint8_t *>(request.key.path.data());
            s->source = PayloadSource(bytes, request.key.path.size());
        } else {
            s->path_wide = KeyFilePathToWide(request.path);
            s->source = KeyFileSource(s->path_wide);
            s->directory.assign(request.key.directory.begin(), request.key.directory.end());
            s->read_path = request.read_path != nullptr ? *request.read_path : s->path_wide;
        }

        // The DEK age limits (spec 17.3), read with the rest of the policy.
        const std::optional<PayloadAgePolicy> age = LoadPayloadAgePolicy();
        if (!age.has_value()) {
            throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID, "payload age policy invalid");
        }

        // Isolated memory (spec 7.5) is milestone 2: never a silent fallback.
        if (policy.use_vbs_enclave) {
            LogMemoryProtectionFailed(op, s->service, s->source,
                                      L"SessionUseVbsEnclave is 1, but this build has no VBS enclave support, so "
                                      L"no session can open until the value is removed or set to 0");
            throw HkdfGuardError(HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED, "no VBS enclave support in this build");
        }

        // Step 8: the identity's token, for the refresher (duplicated, and
        // its impersonation level checked, before the open began).
        s->token = std::move(refresh_token);

        // Step 3: the key file, with every hkdfguard_open_file check, and its
        // identity from the same handle - or the payload, with every
        // structural check hkdfguard_unwrap_dek makes, before any provider
        // is reached (spec 16.4 step 3), and copied: the caller's buffer is
        // the caller's.
        if (from_payload) {
            const auto *bytes = reinterpret_cast<const uint8_t *>(request.key.path.data());
            (void)ParseWrappedDek(bytes, static_cast<int32_t>(request.key.path.size()));
            std::memcpy(s->payload.data(), bytes, s->payload.size()); // the parse checked its length
        } else {
            try {
                NoteKeyFileRead();
                ReadWrappedKeyFile(s->read_path, s->payload.data(), &s->file_id);
            } catch (const HkdfGuardError &e) {
                LogSessionKeyFileRefused(op, s->path_wide, e.code());
                throw;
            }
        }

        // Step 4: the protected memory - the process keys (once) and this
        // session's slab.
        unsigned long lock_error = 0;
        uint32_t process_key_protection = 0;
        try {
            process_key_protection = EnsureProcessKeys(policy.require_locked_memory, lock_error);
            s->slab.Allocate(policy.require_locked_memory);
        } catch (const HkdfGuardError &e) {
            if (e.code() == HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED) {
                LogMemoryProtectionFailed(
                    op, s->service, s->source,
                    L"the session's key memory could not be locked (VirtualLock: the process's minimum working "
                    L"set is too small), and SessionRequireLockedMemory requires it. Raise the process's minimum "
                    L"working set (docs/admin-guide.md)");
            }
            throw;
        }
        const uint32_t protection = s->slab.protection() & process_key_protection;
        if ((protection & kMemProtLocked) == 0) {
            LogSessionMemoryUnlocked(op, s->service, s->source,
                                     s->slab.lock_error() != 0 ? s->slab.lock_error() : lock_error);
        }

        // Steps 5-6: reveal into region 0's staging area, then K_chacha,
        // the commitment and the budgets, all in the slab.
        KeyRegion &region = s->slab.region(0);
        RevealedPayload revealed;
        {
            Staging work(region.scratch());
            NoteReveal();
            revealed = UnwrapCore(s->service, s->payload, work, region.dek());
            work.Wipe();
            DeriveKChacha(work, region.dek(), region.k_chacha());
            Commitment(work, region.dek(), s->commitment);
            s->budget_index[AlgorithmIndex(HKDFGUARD_AEAD_AES_256_GCM)] = BudgetIndexOf(work, region.dek());
            s->budget_index[AlgorithmIndex(HKDFGUARD_AEAD_CHACHA20_POLY1305)] = BudgetIndexOf(work, region.k_chacha());
        } // `work` wipes the scratch: no key object lives there yet

        // Spec 17.4: an expired (or future-dated) DEK is never cached. The
        // slab is wiped and freed with `s` when this throws.
        s->dek_created_at = revealed.dek_created_at; // authenticated by the reveal
        EnforceMaxAge(*age, s->dek_created_at, WallClockNow(),
                      AgeSubject{op, s->service, s->payload.data(), s->payload.size(), s->source.fields});
        const DekDeadlines deadlines = ComputeDeadlines(*age, s->dek_created_at);
        s->encrypt_deadline.store(deadlines.encrypt);
        s->use_deadline.store(deadlines.use);
        s->active = 0;
        s->state = SessionState::Active;

        // Step 9: from now on the DLL never unloads.
        PinModuleForSessions();

        // Step 10: schedule and audit; the cache registers it.
        s->refresh_seconds.store(policy.refresh_seconds);
        s->max_failures.store(policy.max_refresh_failures);
        s->idle_seconds.store(policy.idle_seconds);
        s->last_reveal.store(start);
        // Used now, not when the open began: an open slower than
        // SessionIdleSeconds must not start out idle.
        s->last_used.store(NowMs());
        StartRefresher(*s);
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_test_open_hook) {
            g_test_open_hook(*s);
        }
#endif
        LogSessionOpened(op, s->service, s->source, revealed.provider_type, revealed.version, revealed.fingerprint.data(),
                         s->payload.data(), s->payload.size(), s->dek_created_at, policy.refresh_seconds,
                         policy.max_refresh_failures, policy.idle_seconds, protection);
        return s;
    }

    namespace {
    // hkdfguard_encrypt (spec 4.4) and hkdfguard_encrypt_wrapped (16.2.2).
    int EncryptCore(AuditOp op, const char *service_in, KeyArg key, int algorithm,
                    const uint8_t *aad, int aad_len, const uint8_t *plaintext, int plaintext_len,
                    char *out, int *out_len) noexcept {
        if (out_len == nullptr) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        const int capacity = *out_len;
        auto fail = [&](int code) {
            if (out != nullptr && capacity > 0) {
                SecureZero(out, static_cast<size_t>(capacity));
            }
            return code;
        };

        char service_buffer[kMaxServiceLen];
        std::string_view service;
        try {
            // 1. Arguments: overlap first, so nothing is written when `out`
            // is also an input, whatever else is wrong.
            if (OutOverlapsInput(out, capacity, aad, aad_len, plaintext, plaintext_len) ||
                OutOverlapsInput(out, capacity, key.payload, key.payload_len, nullptr, 0)) {
                return HKDFGUARD_ERR_INVALID_ARGUMENT; // nothing written: `out` overlaps an input
            }
            if (capacity < 0 || aad_len < 0 || plaintext_len < 0) {
                return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
            }
            if ((aad == nullptr && aad_len > 0) || (plaintext == nullptr && plaintext_len > 0) ||
                (out == nullptr && capacity > 0)) {
                return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
            }
            bool overlap = false;
            if (const int code = CheckPayloadArgument(key, out, capacity, overlap); code != HKDFGUARD_OK) {
                return overlap ? code : fail(code);
            }
            if (plaintext_len > HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN) {
                return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
            }

            // 2-3. Algorithm, service, the path or the payload's length.
            if (const int code = CheckCommon(algorithm, service_in, key, service_buffer, service);
                code != HKDFGUARD_OK) {
                return fail(code);
            }

            // 4. Capacity: the value and its NUL.
            const size_t plain_len = static_cast<size_t>(plaintext_len);
            const size_t value_len = Base64EncodedLen(plain_len + kOverhead);
            static_assert(HKDFGUARD_AEAD_VALUE_LEN(HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN) + 1 <= INT_MAX);
            if (std::cmp_less(capacity, value_len + 1)) {
                *out_len = static_cast<int>(value_len + 1);
                return HKDFGUARD_ERR_BUFFER_TOO_SMALL;
            }
            if (out == nullptr) {
                return fail(HKDFGUARD_ERR_INVALID_ARGUMENT); // unreachable: a capacity >= 1 has an `out` (step 1)
            }

            // 5-6. The session, and the DEK's age.
            // `session` first, so it outlives the lock `use` holds on it
            // whichever way this function leaves.
            std::shared_ptr<Session> session;
            std::optional<SharedUse> use;
            session = UsableSession(op, true, service, key, use);

            // 7. One unit of budget.
            Budget &budget = SessionBudget(*session, AlgorithmIndex(algorithm));
            const BudgetResult counted = ConsumeBudget(budget);
            if (counted == BudgetResult::Exhausted) {
                use.reset();
                if (!budget.limit_logged.exchange(true)) {
                    LogEncryptionLimitReached(op, session->service, session->source, algorithm,
                                              BudgetLimit());
                }
                return fail(HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED);
            }

            // 8. Encrypt. The raw value nonce || ciphertext || tag is built at
            // the end of the value's span of `out`, then base64-encoded
            // forwards in place: each 4-character group is written only over
            // bytes already read (Base64Encode reads a group's 3 bytes before
            // writing its 4 characters, and the raw bytes start
            // value_len - raw_len >= group count - 1 bytes in).
            {
                const size_t raw_len = plain_len + kOverhead;
                auto *raw = reinterpret_cast<uint8_t *>(out) + (value_len - raw_len);
                const PooledKey pooled(session->ActiveRegion(), algorithm, session->pool_lock, session->pool_free);
                // The nonce is made on this stack and copied out, never read
                // back from `out`: two threads encrypting into one buffer (a
                // caller's bug) could otherwise seal under one nonce twice.
                std::array<uint8_t, kNonceLen> nonce{};
                FillNonce(nonce);
                std::memcpy(raw, nonce.data(), kNonceLen);
                Seal(pooled.get(), nonce, std::span<const uint8_t>(aad, static_cast<size_t>(aad_len)),
                     std::span<const uint8_t>(plaintext, plain_len), raw + kNonceLen,
                     std::span<uint8_t, kTagLen>(raw + kNonceLen + plain_len, kTagLen));
                Base64Encode(std::span<const uint8_t>(raw, raw_len), out);
                out[value_len] = '\0';
            }
            use.reset();
            *out_len = static_cast<int>(value_len);

            if (counted == BudgetResult::Warning) {
                LogEncryptionBudgetWarning(op, session->service, session->source, algorithm,
                                           BudgetWarning(), BudgetLimit());
            }
            return HKDFGUARD_OK;
        } catch (const HkdfGuardError &e) {
            const int code = fail(e.code()); // zeroed before the event, as unwrap does
            AuditFailure(op, service, e);
            return code;
        } catch (...) {
            return fail(HKDFGUARD_ERR_INTERNAL_ERROR);
        }
    }

    // hkdfguard_decrypt (spec 4.4) and hkdfguard_decrypt_wrapped (16.2.3).
    int DecryptCore(AuditOp op, const char *service_in, KeyArg key, int algorithm,
                    const uint8_t *aad, int aad_len, const char *value, int value_len,
                    uint8_t *out, int *out_len) noexcept {
        if (out_len == nullptr) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        const int capacity = *out_len;
        auto fail = [&](int code) {
            if (out != nullptr && capacity > 0) {
                SecureZero(out, static_cast<size_t>(capacity));
            }
            return code;
        };

        char service_buffer[kMaxServiceLen];
        std::string_view service;
        try {
            // 1. Arguments: overlap first, as in EncryptCore.
            if (OutOverlapsInput(out, capacity, aad, aad_len, value, value_len) ||
                OutOverlapsInput(out, capacity, key.payload, key.payload_len, nullptr, 0)) {
                return HKDFGUARD_ERR_INVALID_ARGUMENT; // nothing written: `out` overlaps an input
            }
            if (capacity < 0 || aad_len < 0 || value_len < 0) {
                return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
            }
            if ((aad == nullptr && aad_len > 0) || (value == nullptr && value_len > 0) ||
                (out == nullptr && capacity > 0)) {
                return fail(HKDFGUARD_ERR_INVALID_ARGUMENT);
            }
            // No value longer than encrypt can make: refused before a buffer
            // the size of its decoding is allocated and zeroed.
            if (std::cmp_greater(value_len, HKDFGUARD_AEAD_VALUE_LEN(HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN))) {
                return fail(HKDFGUARD_ERR_CIPHERTEXT_MALFORMED);
            }
            bool overlap = false;
            if (const int code = CheckPayloadArgument(key, out, capacity, overlap); code != HKDFGUARD_OK) {
                return overlap ? code : fail(code);
            }

            // 2-3. Algorithm, service, the path or the payload's length.
            if (const int code = CheckCommon(algorithm, service_in, key, service_buffer, service);
                code != HKDFGUARD_OK) {
                return fail(code);
            }

            // 4. The value: strict base64, at least nonce and tag. Before any
            // key file is read. Ciphertext, so an ordinary buffer.
            const std::span<const char> text(value, static_cast<size_t>(value_len));
            std::vector<uint8_t> raw(Base64DecodeBufferLen(text.size()));
            size_t raw_len = 0;
            if (!Base64DecodeStrict(text, raw, raw_len) || raw_len < kOverhead) {
                return fail(HKDFGUARD_ERR_CIPHERTEXT_MALFORMED);
            }

            // 5. Capacity.
            const size_t plain_len = raw_len - kOverhead;
            if (std::cmp_less(capacity, plain_len)) {
                *out_len = static_cast<int>(plain_len);
                return HKDFGUARD_ERR_BUFFER_TOO_SMALL;
            }

            // 6-7. The session, and the DEK's age.
            std::shared_ptr<Session> session; // outlives `use`, the lock on it
            std::optional<SharedUse> use;
            session = UsableSession(op, false, service, key, use);

            // 8. Decrypt straight into `out`. CNG has no verify-before-decrypt
            // mode, so a tag failure may leave plaintext there: zeroed below.
            bool authentic = false;
            {
                const PooledKey pooled(session->ActiveRegion(), algorithm, session->pool_lock, session->pool_free);
                authentic = Open(pooled.get(), std::span<const uint8_t, kNonceLen>(raw.data(), kNonceLen),
                                 std::span<const uint8_t>(aad, static_cast<size_t>(aad_len)),
                                 std::span<const uint8_t>(raw.data() + kNonceLen, plain_len),
                                 std::span<const uint8_t, kTagLen>(raw.data() + kNonceLen + plain_len, kTagLen), out);
            }
            use.reset();
            if (!authentic) {
                const int code = fail(HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED); // zeroed before the event
                NoteAuthFailure(*session, algorithm);
                return code;
            }
            *out_len = static_cast<int>(plain_len);
            return HKDFGUARD_OK;
        } catch (const HkdfGuardError &e) {
            const int code = fail(e.code());
            AuditFailure(op, service, e);
            return code;
        } catch (...) {
            return fail(HKDFGUARD_ERR_INTERNAL_ERROR);
        }
    }
    } // namespace

    int EncryptImpl(const char *service, const char *key_file_path, int algorithm,
                    const uint8_t *aad, int aad_len, const uint8_t *plaintext, int plaintext_len,
                    char *out, int *out_len) noexcept {
        KeyArg key;
        key.path = key_file_path;
        return EncryptCore(AuditOp::Encrypt, service, key, algorithm, aad, aad_len, plaintext, plaintext_len, out,
                           out_len);
    }

    int DecryptImpl(const char *service, const char *key_file_path, int algorithm,
                    const uint8_t *aad, int aad_len, const char *value, int value_len,
                    uint8_t *out, int *out_len) noexcept {
        KeyArg key;
        key.path = key_file_path;
        return DecryptCore(AuditOp::Decrypt, service, key, algorithm, aad, aad_len, value, value_len, out, out_len);
    }

    int EncryptWrappedImpl(const char *service, const uint8_t *payload, int payload_len, int algorithm,
                           const uint8_t *aad, int aad_len, const uint8_t *plaintext, int plaintext_len,
                           char *out, int *out_len) noexcept {
        KeyArg key;
        key.kind = SessionKind::Payload;
        key.payload = payload;
        key.payload_len = payload_len;
        return EncryptCore(AuditOp::EncryptWrapped, service, key, algorithm, aad, aad_len, plaintext, plaintext_len,
                           out, out_len);
    }

    int DecryptWrappedImpl(const char *service, const uint8_t *payload, int payload_len, int algorithm,
                           const uint8_t *aad, int aad_len, const char *value, int value_len,
                           uint8_t *out, int *out_len) noexcept {
        KeyArg key;
        key.kind = SessionKind::Payload;
        key.payload = payload;
        key.payload_len = payload_len;
        return DecryptCore(AuditOp::DecryptWrapped, service, key, algorithm, aad, aad_len, value, value_len, out,
                           out_len);
    }

    int WrappedKeyReleaseImpl(const char *service_in, const uint8_t *payload, int payload_len) noexcept {
        // Spec 16.2.4, in order. Never reads the policy, never reaches a
        // provider, never waits for a refresh attempt; not audited.
        if (payload == nullptr || payload_len < 1) {
            return HKDFGUARD_ERR_INVALID_ARGUMENT;
        }
        try {
            char service_buffer[kMaxServiceLen];
            const std::string_view service = NormalizeServiceInto(service_in, service_buffer);
            if (payload_len > HKDFGUARD_WRAPPED_MAX_LEN) {
                return HKDFGUARD_ERR_PAYLOAD_MALFORMED;
            }
            const CallerIdentity identity = ReadCallerIdentity();
            (void)SessionCache::Release(
                {identity.view(), service,
                 std::string_view(reinterpret_cast<const char *>(payload), static_cast<size_t>(payload_len)),
                 SessionKind::Payload});
            return HKDFGUARD_OK;
        } catch (const HkdfGuardError &e) {
            return e.code();
        } catch (...) {
            return HKDFGUARD_ERR_INTERNAL_ERROR;
        }
    }
} // namespace hkdfguard::aead

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(aead)
#endif
