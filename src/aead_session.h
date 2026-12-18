#pragma once

// An encrypt/decrypt session (docs/specs/aead-sessions-v1.md sections 5 and
// 16): the keys revealed from one key file - or, for a wrapped-key session,
// one payload the caller passes (ADR-0005) - for one caller identity and
// service, kept in protected memory and refreshed in the background.
//
// Locks, always taken in this order, never the reverse:
//
//   sched      the refresher's bookkeeping (next_due, failures, in_flight,
//              ended). Never held across a provider call or a file read.
//   lock       the keys and the state: shared for encrypt and decrypt
//              (concurrently, with the cipher call inside it), exclusive
//              only to install refreshed keys, suspend or end.
//   pool_lock  the key-handle pools' bookkeeping (aead_slab.h), never held
//              across a cipher call.
//
// A caller never takes `sched` while holding `lock`. Nothing process-wide
// is held across a cipher call (spec 6.1).

#include "aead_identity.h" // OwnedHandle
#include "aead_keys.h"     // Budget
#include "aead_slab.h"     // SessionSlab
#include "dek_age.h"       // kNoDeadline
#include "event_log.h"     // AuditOp
#include "hkdf_errors.h"   // HkdfGuardError
#include "policy.h"        // SessionPolicy
#include "wire_format.h"   // kTotalLen

#include <windows.h>

#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace hkdfguard::aead {
    // The boot clock, in milliseconds: GetTickCount64, which keeps counting
    // while the machine sleeps (spec 5.8), so a laptop that wakes after an
    // hour finds its sessions expired, not fresh. (QueryInterruptTime, which
    // also counts sleep, is exported only through mincore.lib and the
    // umbrella libraries, not kernel32.lib; millisecond resolution is ample
    // for schedules counted in seconds.)
    uint64_t NowMs() noexcept;

    enum class SessionState { Active, Suspended, Ended };

    // Where a session's DEK came from. A lookup of one kind never finds a
    // session of the other (spec 16.3), and each kind has its own limit.
    enum class SessionKind : uint8_t {
        KeyFile, // hkdfguard_encrypt / hkdfguard_decrypt
        Payload, // hkdfguard_encrypt_wrapped / hkdfguard_decrypt_wrapped
    };

    // The lookup key of a session, as views: the caller identity's bytes,
    // the normalized service, and the key: the path exactly as passed, or
    // the payload's bytes (compared byte for byte) - and for a relative
    // path, the identity of the working directory it was relative to (spec
    // 5.1; key_file.h RelativeKeyFilePath), empty otherwise.
    struct SessionKeyView {
        std::span<const uint8_t> identity;
        std::string_view service;
        std::string_view path;
        SessionKind kind = SessionKind::KeyFile;
        std::span<const uint8_t> directory;
    };

    struct Session : std::enable_shared_from_this<Session> {
        Session() = default;
        ~Session();
        Session(const Session &) = delete;
        Session &operator=(const Session &) = delete;
        Session(Session &&) = delete;
        Session &operator=(Session &&) = delete;

        // ---- Fixed at open.
        SessionKind kind = SessionKind::KeyFile;
        std::vector<uint8_t> identity;
        std::string service; // normalized
        std::string path;    // the key file's path exactly as passed, or the payload's bytes
        std::wstring path_wide; // a key file's path as passed, for its records; empty for a payload
        std::vector<uint8_t> directory; // a relative path's working directory identity; else empty
        std::wstring read_path; // the key file read at open and every refresh: path_wide, resolved
        SessionSource source;   // the session's key, as its audit records name it
        std::array<uint8_t, kTotalLen> payload{};
        FILE_ID_INFO file_id{}; // a key file's; zero for a payload
        uint64_t dek_created_at = 0; // from the payload, authenticated at open
        OwnedHandle token; // the opener's, duplicated for impersonation
        std::array<uint8_t, 32> commitment{};
        // Each algorithm's budget index (of the DEK, of K_chacha), and the
        // budget itself once this session has encrypted with it: taken at
        // the first encryption (SessionBudget in aead.cpp), given back when
        // the session is destroyed - not when it ends, since a call already
        // inside it may still be counting (spec 8).
        BudgetIndex budget_index[kAlgorithmCount] = {};
        std::atomic<Budget *> budgets[kAlgorithmCount] = {};

        // ---- The keys, under `lock`.
        SRWLOCK lock = SRWLOCK_INIT;
        SessionSlab slab;
        size_t active = 0;
        SessionState state = SessionState::Active;
        SRWLOCK pool_lock = SRWLOCK_INIT;
        CONDITION_VARIABLE pool_free = CONDITION_VARIABLE_INIT;

        [[nodiscard]] KeyRegion &ActiveRegion() noexcept { return slab.region(active); }
        [[nodiscard]] KeyRegion &StagingRegion() noexcept { return slab.region(active ^ 1u); }

        // ---- Read lock-free by callers.
        std::atomic<uint64_t> last_used{0};   // ms, boot clock
        std::atomic<uint64_t> last_reveal{0}; // ms: start of the last successful reveal
        std::atomic<uint32_t> refresh_seconds{60};
        std::atomic<uint32_t> max_failures{3};
        std::atomic<uint32_t> idle_seconds{900};
        // The DEK's age deadlines on the wall clock (spec 17.4), from the
        // policy read at open and by every refresh attempt that read it,
        // whatever the attempt's outcome.
        std::atomic<uint64_t> encrypt_deadline{kNoDeadline};
        std::atomic<uint64_t> use_deadline{kNoDeadline};

        // Past the hard expiry: F > 0 and now - last_reveal > R * (F + 1).
        [[nodiscard]] bool Expired(uint64_t now) const noexcept;
        // Unused for more than I seconds.
        [[nodiscard]] bool Idle(uint64_t now) const noexcept;

        // ---- The refresher's bookkeeping, under `sched`.
        std::mutex sched;
        uint64_t next_due = 0;
        uint32_t failures = 0;
        const wchar_t *last_result = nullptr; // event 2009's last_result: a static name
        bool in_flight = false;
        bool attempt_counted = false; // the in-flight attempt already counted as TIMEOUT
        uint64_t attempt_start = 0;
        uint64_t attempt_deadline = 0;
        bool ended = false;           // removed from the cache: nothing may install or reschedule
        bool end_requested = false;   // an end work item is queued
        PTP_TIMER timer = nullptr;
        TP_CALLBACK_ENVIRON environment{};
        bool environment_ready = false;

        // ---- Event 2011's rate limit, under `auth_lock`.
        std::mutex auth_lock;
        uint64_t auth_failures = 0;
        uint64_t auth_last_logged = 0;
        bool auth_logged_any = false;
    };

    // What a session's open needs from the call that triggered it.
    struct OpenRequest {
        AuditOp op = AuditOp::Encrypt;
        SessionKeyView key;
        const char *path = nullptr; // a key file's NUL-terminated path (== key.path); null for a payload
        const std::wstring *read_path = nullptr; // a relative key file's resolved path; else null
    };

    // Opens a session (spec 5.2 step 3 and 16.4, after the policy read and
    // the session-count check): reads the key file, or parses the payload;
    // allocates the slab, reveals, checks the DEK's age, derives, keeps
    // `refresh_token` (the caller's token, already duplicated by
    // DuplicateForRefresh), pins the DLL, starts the refresher and writes
    // event 1008. Audits its own failures. Throws HkdfGuardError. Defined in
    // aead.cpp.
    std::shared_ptr<Session> OpenSession(const OpenRequest &request, const SessionPolicy &policy,
                                         OwnedHandle refresh_token);

    // A HkdfGuardError a call receives because another call's open of the
    // same session failed: the same code, already audited by the opener.
    class SharedOpenFailure : public HkdfGuardError {
    public:
        explicit SharedOpenFailure(int code) : HkdfGuardError(code, "a concurrent open of this session failed") {}
    };

    // Wipes a session's keys and moves it to SUSPENDED, under its exclusive
    // lock, if it is still ACTIVE. Returns whether this call suspended it.
    bool SuspendKeys(Session &session) noexcept;

    // Counted for the test seams below; nothing in HkdfGuard.dll.
    void NoteKeyFileRead() noexcept;
    void NoteReveal() noexcept;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seams (spec 11.3), never in HkdfGuard.dll.

    // Replaces the boot clock with `ms`; std::nullopt restores it.
    void SetTestClock(std::optional<uint64_t> ms) noexcept;
    // Moves the test clock forward (it must be set).
    void AdvanceTestClock(uint64_t ms) noexcept;

    // How many times sessions have read a key file and revealed a DEK
    // (opens and refreshes), since the process started.
    uint64_t TestKeyFileReads() noexcept;
    uint64_t TestReveals() noexcept;

    // Runs `hook` inside OpenSession, just after the refresher is started
    // and before the cache publishes the session: a slow open, for the
    // refresher to meet. An empty function removes it.
    void SetTestOpenHook(std::function<void(Session &)> hook);
#endif
} // namespace hkdfguard::aead
