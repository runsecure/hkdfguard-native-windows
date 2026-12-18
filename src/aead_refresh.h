#pragma once

// The refresher (docs/specs/aead-sessions-v1.md sections 5.4, 5.5 and
// 5.9): one threadpool timer per session, in a callback environment bound
// to this module (SetThreadpoolCallbackLibrary). The timer callback only
// schedules; every attempt - policy, key file, provider - runs as a
// separate threadpool callback, impersonating the session's opener. Ending
// a session is never done from inside a timer or work callback that the
// end would wait for: a callback that finds a session idle or its key file
// changed queues a separate end work item.

#include "aead_session.h"

#include <cstdint>
#include <memory>

namespace hkdfguard::aead {
    // Creates the session's timer and schedules its first refresh at
    // last_reveal + R. Throws HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR).
    void StartRefresher(Session &session);

    // Ends a session already removed from the cache: marks it ended, stops
    // its timer and waits for any timer callback in progress, then wipes
    // its active keys under its exclusive lock - which waits for calls
    // still using them. An attempt in flight is abandoned; it wipes its
    // staging region when it returns. Never call from the session's own
    // timer callback.
    void RetireSession(const std::shared_ptr<Session> &session) noexcept;

    // Pins this module (GetModuleHandleExW ... PIN) the first time a
    // session opens, so pending refresher work never outlives it (spec
    // 5.10). Throws HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR); a later
    // open retries.
    void PinModuleForSessions();

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seams (spec 11.3), never in HkdfGuard.dll.

    // Manual mode: timers are never armed; a test drives ticks with
    // TestRefreshTick and waits for their attempts with
    // TestWaitForRefreshIdle.
    void SetTestManualRefresher(bool manual) noexcept;
    // Runs one timer tick for every open session, on this thread.
    void TestRefreshTick();
    // Runs one timer tick for `session` alone, cached or not.
    void TestRefreshTickOne(Session &session);
    // Waits until no attempt or end work item is queued or running.
    void TestWaitForRefreshIdle() noexcept;

    enum class RefreshInjection {
        None,
        Fail,          // every attempt fails with the given code, before the policy read
        Hang,          // every attempt sleeps hang_ms first
        SubstituteDek, // every attempt's revealed DEK has a bit flipped
        FailReveal,    // every attempt fails with the given code at the reveal, after the policy and key file
    };
    void SetTestRefreshInjection(RefreshInjection kind, int32_t code = 0, uint32_t hang_ms = 0) noexcept;
#endif
} // namespace hkdfguard::aead
