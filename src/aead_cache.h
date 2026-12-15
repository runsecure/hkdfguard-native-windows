#pragma once

// The session cache (docs/specs/aead-sessions-v1.md sections 5.2 and 6.1):
// (caller identity, normalized service, path as passed) -> session, private
// to the library. Process-wide, never destroyed (nothing may run at DLL
// detach, spec 5.10).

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
        // SessionMaxSessions (SESSION_LIMIT_REACHED) and opens on this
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

        // Every open session, for the test refresher.
        static std::vector<std::shared_ptr<Session>> Snapshot();
    };
} // namespace hkdfguard::aead
