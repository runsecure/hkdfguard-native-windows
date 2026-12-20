#pragma once

// The session cache (docs/specs/aead-sessions-v1.md sections 5.2, 6.1 and
// 16.3): (kind, caller identity, normalized service, path as passed or
// payload bytes) -> session, private to the library. Process-wide, never
// destroyed (nothing may run at DLL detach, spec 5.10).

#include "aead_session.h"

#include <cstddef>
#include <memory>
#include <vector>

namespace hkdfguard::aead {
    // All static: the cache is one per process.
    class SessionCache {
    public:
        // Spec 5.2: the session for `request.key`. A session found past its
        // idle timeout is ended and a fresh one opened. A miss reads the
        // policy (POLICY_INVALID), evicts idle sessions, refuses past
        // SessionMaxSessions for key files or SessionMaxWrappedSessions for
        // payloads, counted separately (SESSION_LIMIT_REACHED), and opens on this
        // thread (OpenSession); concurrent first calls for one key wait for
        // that open and share its result: the session, or the same error
        // as a SharedOpenFailure. A failed open caches nothing.
        //
        // The hit path takes the cache's lock shared, allocates nothing,
        // and holds nothing once it returns. The caller checks the
        // session's state.
        static std::shared_ptr<Session> FindOrOpen(const OpenRequest &request);

        // Removes `session` if it is still the cache's entry for its key.
        // Returns whether this call removed it: that caller, and only it,
        // then retires it (aead_refresh.h RetireSession).
        static bool Remove(const Session &session) noexcept;

        // Spec 16.2.4: ends the session for `key`, if the cache holds one
        // (an open still in progress is not one): removes it and retires it
        // (RetireSession), which waits for calls using it but not for a
        // refresh attempt in flight. Returns whether there was one.
        static bool Release(const SessionKeyView &key);

        // Every open session, for the test refresher.
        static std::vector<std::shared_ptr<Session>> Snapshot();
    };
} // namespace hkdfguard::aead
