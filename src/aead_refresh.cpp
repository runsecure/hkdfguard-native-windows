#include "aead_refresh.h"

#include "../include/hkdfguard.h"
#include "aead_cache.h"
#include "aead_format.h"
#include "ct_classify.h"   // CtEqualBytes
#include "dek_age.h"       // ComputeDeadlines, NoteAgeLimit
#include "event_log.h"
#include "hkdf_errors.h"
#include "key_file.h"      // ReadWrappedKeyFile
#include "policy.h"
#include "reveal_core.h"   // UnwrapCore
#include "reveal_staging.h"
#include "wall_clock.h"    // WallClockNow

#include <windows.h>

#include <atomic>
#include <cstring>
#include <mutex>
#include <optional>

namespace hkdfguard::aead {
    namespace {
        // Event 2009's last_result for the refresher's own outcomes.
        constexpr const wchar_t *kTimeoutName = L"TIMEOUT";
        constexpr const wchar_t *kDekMismatchName = L"DEK_MISMATCH";

        // Work items queued or running, for TestWaitForRefreshIdle.
        std::atomic<int64_t> g_outstanding{0};

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::atomic<bool> g_manual{false};
        std::atomic<int> g_injection{0};
        std::atomic<int32_t> g_injection_code{0};
        std::atomic<uint32_t> g_injection_hang_ms{0};
#endif

        bool ManualMode() noexcept {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
            return g_manual.load();
#else
            return false;
#endif
        }

        // This module, for SetThreadpoolCallbackLibrary: a callback already
        // running holds a reference on it. (The pin of PinModuleForSessions
        // covers callbacks still pending.)
        HMODULE ThisModule() noexcept {
            HMODULE self = nullptr;
            GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               reinterpret_cast<LPCWSTR>(&ThisModule), &self);
            return self;
        }

        // Impersonates a session's duplicated token on this pool thread for
        // the life of the object, and reverts on every way out. A pool
        // thread must never go back to the pool impersonating: if neither
        // revert works, the process is ended rather than leave it so.
        class Impersonation {
        public:
            explicit Impersonation(HANDLE token) noexcept : ok_(SetThreadToken(nullptr, token) != FALSE) {}
            ~Impersonation() {
                if (!SetThreadToken(nullptr, nullptr) && !RevertToSelf()) {
                    __fastfail(FAST_FAIL_FATAL_APP_EXIT);
                }
            }
            Impersonation(const Impersonation &) = delete;
            Impersonation &operator=(const Impersonation &) = delete;
            Impersonation(Impersonation &&) = delete;
            Impersonation &operator=(Impersonation &&) = delete;

            [[nodiscard]] bool ok() const noexcept { return ok_; }

        private:
            bool ok_;
        };

        // A 2009 to write once the scheduler lock is released.
        struct Suspension {
            uint32_t failures;
            const wchar_t *last_result;
        };

        // Counts a failed refresh (spec 5.4 step 3, failure branch), and
        // suspends an ACTIVE session at F consecutive failures (step 4).
        // Under `sched`.
        std::optional<Suspension> CountFailureLocked(Session &s, const wchar_t *last_result) noexcept {
            ++s.failures;
            s.last_result = last_result;
            const uint32_t f = s.max_failures.load();
            if (f > 0 && s.failures >= f && SuspendKeys(s)) {
                return Suspension{s.failures, last_result};
            }
            return std::nullopt;
        }

        void LogSuspension(Session &s, const std::optional<Suspension> &suspension) noexcept {
            if (suspension.has_value()) {
                LogSessionSuspended(AuditOp::SessionRefresh, s.service, s.source, false, suspension->failures,
                                    suspension->last_result);
            }
        }

        // Arms the timer for the session's next deadline: its next refresh
        // or its idle timeout, whichever is first. Under `sched`.
        void RearmLocked(Session &s, uint64_t now) noexcept {
            if (ManualMode() || s.timer == nullptr || s.ended) {
                return;
            }
            const uint64_t idle_at = s.last_used.load() + uint64_t{s.idle_seconds.load()} * 1000 + 1;
            const uint64_t due = (std::min)(s.next_due, idle_at);
            const uint64_t delay_ms = due > now ? due - now : 1;
            // Negative: relative, in 100 ns units.
            const auto relative = static_cast<uint64_t>(-static_cast<int64_t>(delay_ms * 10000));
            FILETIME when;
            when.dwLowDateTime = static_cast<DWORD>(relative & 0xFFFFFFFFu);
            when.dwHighDateTime = static_cast<DWORD>(relative >> 32);
            SetThreadpoolTimer(s.timer, &when, 0, 1000);
        }

        struct WorkContext {
            std::shared_ptr<Session> session;
        };

        VOID CALLBACK EndCallback(PTP_CALLBACK_INSTANCE /*instance*/, PVOID context) {
            const std::unique_ptr<WorkContext> work(static_cast<WorkContext *>(context));
            Session &s = *work->session;
            if (SessionCache::Remove(s)) {
                RetireSession(work->session);
            } else {
                // Not in the cache as this session: still being opened (a
                // slow open found idle before the cache published it), or
                // already replaced. Unless it has ended, it keeps its
                // refresher: the request is cleared and the timer rearmed,
                // so a later tick decides again (a published session that
                // is still idle is ended then).
                const std::scoped_lock lock(s.sched);
                if (!s.ended) {
                    s.end_requested = false;
                    RearmLocked(s, NowMs());
                }
            }
            g_outstanding.fetch_sub(1);
        }

        // Queues the end of a session found idle or with a changed key
        // file by a callback, which mustn't wait for its own timer.
        // Queues `callback` with the session as its context, in the
        // session's environment. Returns whether it was queued.
        bool Submit(Session &s, PTP_SIMPLE_CALLBACK callback) noexcept {
            bool submitted = false;
            try {
                auto work = std::make_unique<WorkContext>(WorkContext{s.shared_from_this()});
                WorkContext *raw = work.release(); // the callback owns it from here
                g_outstanding.fetch_add(1);
                submitted = TrySubmitThreadpoolCallback(callback, raw, &s.environment) != FALSE;
                if (!submitted) {
                    g_outstanding.fetch_sub(1);
                    work.reset(raw);
                }
            } catch (...) {
                submitted = false; // out of memory: the caller treats it as not queued
            }
            return submitted;
        }

        void SubmitEnd(Session &s) noexcept {
            if (Submit(s, EndCallback)) {
                return;
            }
            // Not queued: let the next tick try again.
            const std::scoped_lock lock(s.sched);
            s.end_requested = false;
            RearmLocked(s, NowMs());
        }

        void RunAttempt(const std::shared_ptr<Session> &session) noexcept;

        VOID CALLBACK AttemptCallback(PTP_CALLBACK_INSTANCE /*instance*/, PVOID context) {
            const std::unique_ptr<WorkContext> work(static_cast<WorkContext *>(context));
            RunAttempt(work->session);
            g_outstanding.fetch_sub(1);
        }

        bool SubmitAttempt(Session &s) noexcept {
            return Submit(s, AttemptCallback); // not queued: a failed attempt, counted by the caller
        }

        // Reads the payload age policy and stores the deadlines it gives this
        // session's DEK, at once (spec 17.4: "after every refresh attempt
        // that read the policy whatever the attempt's outcome"). Returns
        // whether the DEK is past PayloadMaxAgeSeconds, or dated ahead while
        // a limit is set: the session must end. Stored here, not when the
        // attempt finishes, so an attempt that times out or never returns -
        // a hung provider - still tightens the limit for the next call
        // (remediation AEAD-10). Throws POLICY_INVALID.
        bool ApplyAgePolicy(Session &s) {
            const std::optional<PayloadAgePolicy> age = LoadPayloadAgePolicy();
            if (!age.has_value()) {
                throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID, "payload age policy invalid");
            }
            DekDeadlines deadlines;
            bool expired = false;
            if (age->any()) {
                const uint64_t wall = WallClockNow();
                deadlines = ComputeDeadlines(*age, s.dek_created_at);
                const bool future = s.dek_created_at > wall + kFutureToleranceSeconds;
                if (future || wall > deadlines.use) {
                    expired = true;
                    NoteAgeLimit(AgeSubject{AuditOp::SessionRefresh, s.service, s.payload.data(), s.payload.size(),
                                            s.source.fields},
                                 s.dek_created_at, AgeLimit::Max, future);
                }
            }
            s.encrypt_deadline.store(deadlines.encrypt);
            s.use_deadline.store(deadlines.use);
            return expired;
        }

        // One timer tick (spec 5.4 step 2 and 5.5): end an idle session, or
        // start a due attempt, or count an attempt still in flight at its
        // deadline as a TIMEOUT failure; then rearm. Schedules only: never
        // reads a file or reaches a provider.
        void Tick(Session &s) noexcept {
            const uint64_t now = NowMs();
            bool end = false;
            bool start = false;
            bool timed_out = false;
            std::optional<Suspension> suspension;
            {
                const std::scoped_lock lock(s.sched);
                if (s.ended || s.end_requested) {
                    return;
                }
                if (s.Idle(now)) {
                    s.end_requested = true;
                    end = true;
                } else if (now >= s.next_due) {
                    const uint64_t period = uint64_t{s.refresh_seconds.load()} * 1000;
                    if (s.in_flight) {
                        // Outlived its deadline: a failure, and no second attempt.
                        s.attempt_counted = true;
                        suspension = CountFailureLocked(s, kTimeoutName);
                        s.next_due += period;
                        timed_out = true;
                    } else {
                        s.in_flight = true;
                        s.attempt_counted = false;
                        s.attempt_start = now;
                        s.attempt_deadline = now + period;
                        s.next_due = now + period;
                        start = true;
                    }
                }
                if (!end) {
                    RearmLocked(s, now);
                }
            }
            if (suspension.has_value()) {
                const Impersonation as_opener(s.token.get()); // the event names the session's identity
                LogSuspension(s, suspension);
            }
            if (timed_out) {
                // The attempt in flight may never return, and no other starts
                // while it is out, so the age policy is read here instead: a
                // registry read, never a file or a provider. A limit tightened
                // meanwhile applies to the next call, and a DEK now past its
                // max age ends the session (spec 17.4, remediation AEAD-10).
                // An unreadable policy keeps the deadlines already stored.
                bool expired = false;
                {
                    const Impersonation as_opener(s.token.get()); // event 2014 names the session's identity
                    try {
                        expired = ApplyAgePolicy(s);
                    } catch (...) {
                        expired = false;
                    }
                }
                if (expired) {
                    const std::scoped_lock lock(s.sched);
                    if (!s.ended && !s.end_requested) {
                        s.end_requested = true;
                        end = true;
                    }
                }
            }
            if (end) {
                SubmitEnd(s);
            }
            if (start && !SubmitAttempt(s)) {
                std::optional<Suspension> failed;
                {
                    const std::scoped_lock lock(s.sched);
                    s.in_flight = false;
                    failed = CountFailureLocked(s, AuditCodeName(HKDFGUARD_ERR_INTERNAL_ERROR));
                }
                LogSuspension(s, failed);
            }
        }

        VOID CALLBACK TimerCallback(PTP_CALLBACK_INSTANCE /*instance*/, PVOID context, PTP_TIMER /*timer*/) {
            Tick(*static_cast<Session *>(context));
        }

        // What an attempt produced, beyond its status code.
        struct AttemptOutcome {
            bool file_changed = false; // a key file's bytes or identity changed: end (spec 5.4 step 2.3)
            bool expired = false;      // the DEK is past PayloadMaxAgeSeconds: end (spec 17.4)
            bool mismatch = false;     // the reveal produced another DEK (spec 5.6)
        };

        // Spec 5.4 step 3: what an attempt that has returned does with its
        // result, under `sched`.
        void FinishAttempt(Session &s, int32_t code, const AttemptOutcome &outcome) noexcept {
            const bool mismatch = outcome.mismatch;
            bool end = false;
            bool resumed = false;
            uint32_t failures_before = 0;
            std::optional<Suspension> suspension;
            {
                const std::scoped_lock lock(s.sched);
                const uint64_t now = NowMs();
                s.in_flight = false;
                bool discard = s.ended || s.attempt_counted;
                if (!discard && now > s.attempt_deadline) {
                    // Past its deadline, and no tick has counted it yet.
                    suspension = CountFailureLocked(s, kTimeoutName);
                    discard = true;
                }

                if (discard) {
                    // Abandoned: whatever it produced is wiped unused. But a
                    // DEK it found past its max age still ends the session
                    // (spec 17.4: "whether or not the provider answered",
                    // remediation AEAD-10); its deadlines are already stored.
                    if (!s.ended && outcome.expired && !s.end_requested) {
                        s.end_requested = true;
                        end = true;
                    }
                } else if (outcome.file_changed || outcome.expired) {
                    // A different DEK, or a different file, at the path (spec
                    // 5.4 step 2.3), or a DEK past its age limit (17.4): the
                    // session ends; the next call opens anew.
                    if (!s.end_requested) {
                        s.end_requested = true;
                        end = true;
                    }
                } else if (code == HKDFGUARD_OK && !mismatch) {
                    // Install (spec 7.4 step 5): swap under the exclusive
                    // lock, then wipe what was active.
                    AcquireSRWLockExclusive(&s.lock);
                    if (s.state != SessionState::Ended) {
                        s.active ^= 1u;
                        s.StagingRegion().Wipe(); // the region that was active
                        resumed = s.state == SessionState::Suspended;
                        s.state = SessionState::Active;
                    }
                    ReleaseSRWLockExclusive(&s.lock);
                    failures_before = s.failures;
                    s.failures = 0;
                    s.last_reveal.store(s.attempt_start);
                } else {
                    suspension = CountFailureLocked(s, mismatch ? kDekMismatchName : AuditCodeName(code));
                }
                // The deadlines of the policy this attempt read were stored
                // as soon as it read them (ApplyAgePolicy), whether or not the
                // key file or the provider answered, or the attempt finished
                // in time (spec 17.4). Not again here: a tick that counted
                // this attempt as a timeout may have read a newer policy since.
                // Whatever is left in staging - an abandoned or failed
                // attempt's keys, or the old active keys after a swap
                // (already wiped) - is wiped. Only this attempt uses it.
                AcquireSRWLockShared(&s.lock);
                KeyRegion &staging = s.StagingRegion();
                ReleaseSRWLockShared(&s.lock);
                staging.Wipe();
            }
            if (resumed) {
                LogSessionResumed(s.service, s.source, failures_before);
            }
            LogSuspension(s, suspension);
            if (end) {
                SubmitEnd(s);
            }
        }

        // One refresh attempt (spec 5.4 step 2, "Otherwise"), on a pool
        // thread, impersonating the session's opener throughout, so its
        // audit records name that identity.
        void RunAttempt(const std::shared_ptr<Session> &session) noexcept {
            Session &s = *session;
            const Impersonation as_opener(s.token.get());
            int32_t code = HKDFGUARD_OK;
            AttemptOutcome outcome;

            // The staging region: only this attempt (at most one in flight)
            // and FinishAttempt change which region that is.
            AcquireSRWLockShared(&s.lock);
            KeyRegion &staging = s.StagingRegion();
            ReleaseSRWLockShared(&s.lock);

            if (!as_opener.ok()) {
                code = HKDFGUARD_ERR_KEK_ACCESS_DENIED;
            } else {
                try {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
                    const auto injection = static_cast<RefreshInjection>(g_injection.load());
                    if (injection == RefreshInjection::Hang) {
                        Sleep(g_injection_hang_ms.load());
                    } else if (injection == RefreshInjection::Fail) {
                        throw HkdfGuardError(g_injection_code.load(), "injected refresh failure");
                    }
#endif
                    // 1. The policy, which this session runs under from now on.
                    const std::optional<SessionPolicy> policy = LoadSessionPolicy();
                    if (!policy.has_value()) {
                        throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID, "session policy invalid");
                    }
                    s.refresh_seconds.store(policy->refresh_seconds);
                    s.max_failures.store(policy->max_refresh_failures);
                    s.idle_seconds.store(policy->idle_seconds);
                    // The DEK's age under the payload age policy (spec 17.4),
                    // decided and stored before the key file or the provider
                    // is reached, so it holds whether or not they answer.
                    // Past PayloadMaxAgeSeconds, or dated ahead while a limit
                    // is set, ends the session rather than counting a
                    // failure. The payload is the one authenticated at open.
                    outcome.expired = ApplyAgePolicy(s);

                    // 2. The key file, with every hkdfguard_open_file check -
                    // or, for a wrapped-key session, the stored payload: no
                    // file, and no change to detect (spec 16.5). Not read for
                    // a session the age limit ends.
                    std::array<uint8_t, kTotalLen> payload = s.payload;
                    if (s.kind == SessionKind::KeyFile && !outcome.expired) {
                        FILE_ID_INFO file_id{};
                        try {
                            NoteKeyFileRead();
                            ReadWrappedKeyFile(s.read_path, payload.data(), &file_id);
                        } catch (const HkdfGuardError &e) {
                            LogSessionKeyFileRefused(AuditOp::SessionRefresh, s.path_wide, e.code());
                            throw;
                        }
                        // 3. Changed: end the session, reveal nothing.
                        outcome.file_changed =
                            payload != s.payload || std::memcmp(&file_id, &s.file_id, sizeof(file_id)) != 0;
                    }

                    if (!outcome.file_changed && !outcome.expired) {
                        // 4. The reveal, into staging (spec 7.4).
                        Staging work(staging.scratch());
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
                        if (injection == RefreshInjection::FailReveal) {
                            throw HkdfGuardError(g_injection_code.load(), "injected provider failure");
                        }
#endif
                        NoteReveal();
                        (void)UnwrapCore(s.service, payload, work, staging.dek());
                        work.Wipe();
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
                        if (injection == RefreshInjection::SubstituteDek) {
                            staging.dek()[0] ^= 0x01;
                        }
#endif
                        // The same DEK? (spec 5.6) Against the active DEK
                        // while ACTIVE, against the commitment while
                        // SUSPENDED; constant-time, in staging.
                        bool same = false;
                        AcquireSRWLockShared(&s.lock);
                        const SessionState state = s.state;
                        if (state == SessionState::Active) {
                            same = ct::CtEqualBytes(staging.dek().data(), s.ActiveRegion().dek().data(), kKeyLen);
                        }
                        ReleaseSRWLockShared(&s.lock);
                        if (state == SessionState::Suspended) {
                            const Staging::Scope scope(work);
                            const std::span<uint8_t, 32> commitment = work.Take<32>();
                            Commitment(work, staging.dek(), commitment);
                            same = ct::CtEqualBytes(commitment.data(), s.commitment.data(), commitment.size());
                        }
                        if (state == SessionState::Ended) {
                            same = true; // abandoned: FinishAttempt discards it
                        }
                        if (!same) {
                            outcome.mismatch = true;
                        } else {
                            DeriveKChacha(work, staging.dek(), staging.k_chacha());
                        }
                    } // `work` wipes the scratch here
                } catch (const HkdfGuardError &e) {
                    code = e.code();
                } catch (...) {
                    code = HKDFGUARD_ERR_INTERNAL_ERROR;
                }
            }

            // Audited at most once per attempt, as the matching unwrap or
            // open-file failure, with op=session_refresh, impersonating.
            if (code != HKDFGUARD_OK) {
                LogOperationFailure(AuditOp::SessionRefresh, s.service, code);
            } else if (outcome.mismatch) {
                LogRefreshDekMismatch(s.service, s.source);
            }
            FinishAttempt(s, code, outcome);
        }

        std::mutex g_pin_lock;
        bool g_pinned = false;
    } // namespace

    void PinModuleForSessions() {
        const std::scoped_lock lock(g_pin_lock);
        if (g_pinned) {
            return;
        }
        HMODULE self = nullptr;
        if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                                reinterpret_cast<LPCWSTR>(&PinModuleForSessions), &self)) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "pinning the module failed");
        }
        g_pinned = true;
    }

    void StartRefresher(Session &s) {
        InitializeThreadpoolEnvironment(&s.environment);
        s.environment_ready = true;
        const HMODULE self = ThisModule();
        if (self == nullptr) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "GetModuleHandleExW failed");
        }
        SetThreadpoolCallbackLibrary(&s.environment, self);
        s.timer = CreateThreadpoolTimer(TimerCallback, &s, &s.environment);
        if (s.timer == nullptr) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "CreateThreadpoolTimer failed");
        }
        const std::scoped_lock lock(s.sched);
        s.next_due = s.last_reveal.load() + uint64_t{s.refresh_seconds.load()} * 1000;
        RearmLocked(s, NowMs());
    }

    void RetireSession(const std::shared_ptr<Session> &session) noexcept {
        Session &s = *session;
        PTP_TIMER timer = nullptr;
        {
            const std::scoped_lock lock(s.sched);
            s.ended = true; // nothing installs or rearms from here on
            timer = s.timer;
            s.timer = nullptr;
        }
        if (timer != nullptr) {
            SetThreadpoolTimer(timer, nullptr, 0, 0);
            WaitForThreadpoolTimerCallbacks(timer, TRUE);
            CloseThreadpoolTimer(timer);
        }
        // Waits for calls still using the keys (spec 6.2).
        AcquireSRWLockExclusive(&s.lock);
        s.state = SessionState::Ended;
        s.ActiveRegion().Wipe();
        ReleaseSRWLockExclusive(&s.lock);
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestManualRefresher(bool manual) noexcept {
        g_manual.store(manual);
    }

    void TestRefreshTick() {
        for (const std::shared_ptr<Session> &session : SessionCache::Snapshot()) {
            Tick(*session);
        }
    }

    void TestRefreshTickOne(Session &session) {
        Tick(session);
    }

    void TestWaitForRefreshIdle() noexcept {
        while (g_outstanding.load() != 0) {
            Sleep(1);
        }
    }

    void SetTestRefreshInjection(RefreshInjection kind, int32_t code, uint32_t hang_ms) noexcept {
        g_injection_code.store(code);
        g_injection_hang_ms.store(hang_ms);
        g_injection.store(static_cast<int>(kind));
    }
#endif
} // namespace hkdfguard::aead

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(aead_refresh)
#endif
