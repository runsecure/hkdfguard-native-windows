#include "aead_cache.h"

#include "../include/hkdfguard.h"
#include "aead_refresh.h" // RetireSession
#include "hkdf_errors.h"
#include "policy.h"

#include <windows.h>

#include <algorithm>
#include <condition_variable>
#include <cstring>
#include <exception>
#include <mutex>
#include <span>
#include <unordered_map>
#include <utility>

namespace hkdfguard::aead {
    namespace {
        struct StoredKey {
            std::vector<uint8_t> identity;
            std::string service;
            std::string path; // or the payload's bytes
            SessionKind kind = SessionKind::KeyFile;
            std::vector<uint8_t> directory;

            StoredKey() = default;
            StoredKey(std::vector<uint8_t> identity_in, std::string service_in, std::string path_in, SessionKind kind_in,
                      std::vector<uint8_t> directory_in)
                : identity(std::move(identity_in)), service(std::move(service_in)), path(std::move(path_in)),
                  kind(kind_in), directory(std::move(directory_in)) {}
            // Not secret, but a payload's bytes: wiped when the entry goes
            // (spec 16.4 step 7).
            ~StoredKey() { SecureZeroMemory(path.data(), path.size()); }
            StoredKey(const StoredKey &) = default;
            StoredKey &operator=(const StoredKey &) = default;
            StoredKey(StoredKey &&) noexcept = default;
            StoredKey &operator=(StoredKey &&) noexcept = default;

            [[nodiscard]] SessionKeyView view() const noexcept { return {identity, service, path, kind, directory}; }
        };

        // Each part preceded by its length, so no two keys hash the same way
        // by shifting bytes between parts; mixed eight bytes at a time. Not a
        // keyed hash: the map holds at most SessionMaxSessions entries, all
        // the process's own.
        struct KeyHash {
            using is_transparent = void;

            static constexpr uint64_t kMul = 0x9E3779B97F4A7C15ull;

            static void MixWord(uint64_t &h, uint64_t word) noexcept {
                h = (h ^ word) * kMul;
                h ^= h >> 29;
            }

            static void Mix(uint64_t &h, std::span<const uint8_t> bytes) noexcept {
                MixWord(h, bytes.size());
                size_t i = 0;
                for (; i + 8 <= bytes.size(); i += 8) {
                    uint64_t word = 0;
                    std::memcpy(&word, bytes.data() + i, 8);
                    MixWord(h, word);
                }
                if (i < bytes.size()) {
                    uint64_t word = 0;
                    std::memcpy(&word, bytes.data() + i, bytes.size() - i);
                    MixWord(h, word);
                }
            }

            size_t operator()(const SessionKeyView &k) const noexcept {
                uint64_t h = 0xcbf29ce484222325ull;
                MixWord(h, static_cast<uint64_t>(k.kind));
                Mix(h, k.identity);
                Mix(h, std::span(reinterpret_cast<const uint8_t *>(k.service.data()), k.service.size()));
                Mix(h, std::span(reinterpret_cast<const uint8_t *>(k.path.data()), k.path.size()));
                Mix(h, k.directory);
                return static_cast<size_t>(h);
            }

            size_t operator()(const StoredKey &k) const noexcept { return (*this)(k.view()); }
        };

        struct KeyEq {
            using is_transparent = void;

            static bool Same(const SessionKeyView &a, const SessionKeyView &b) noexcept {
                return a.kind == b.kind && a.service == b.service && a.path == b.path &&
                       a.identity.size() == b.identity.size() &&
                       std::equal(a.identity.begin(), a.identity.end(), b.identity.begin()) &&
                       a.directory.size() == b.directory.size() &&
                       std::equal(a.directory.begin(), a.directory.end(), b.directory.begin());
            }

            bool operator()(const StoredKey &a, const StoredKey &b) const noexcept { return Same(a.view(), b.view()); }
            bool operator()(const SessionKeyView &a, const StoredKey &b) const noexcept { return Same(a, b.view()); }
            bool operator()(const StoredKey &a, const SessionKeyView &b) const noexcept { return Same(a.view(), b); }
        };

        // A first call's open in progress: later calls for the key wait on
        // it and take its result.
        struct Opening {
            std::mutex m;
            std::condition_variable done_cv;
            bool done = false;
            int code = HKDFGUARD_OK;
            std::shared_ptr<Session> session;
        };

        struct Entry {
            std::shared_ptr<Session> session; // set once open
            std::shared_ptr<Opening> opening; // set while opening
        };

        SRWLOCK g_lock = SRWLOCK_INIT;
        using SessionMap = std::unordered_map<StoredKey, Entry, KeyHash, KeyEq>;

        // Leaked with the process, never destroyed: its sessions' timers
        // must not be waited for at DLL detach. Made on first use.
        SessionMap &Map() {
            static auto *map = new SessionMap();
            return *map;
        }

        class SharedGuard {
        public:
            explicit SharedGuard(SRWLOCK &lock) noexcept : lock_(lock) { AcquireSRWLockShared(&lock_); }
            ~SharedGuard() { ReleaseSRWLockShared(&lock_); }
            SharedGuard(const SharedGuard &) = delete;
            SharedGuard &operator=(const SharedGuard &) = delete;
            SharedGuard(SharedGuard &&) = delete;
            SharedGuard &operator=(SharedGuard &&) = delete;

        private:
            SRWLOCK &lock_;
        };

        class ExclusiveGuard {
        public:
            explicit ExclusiveGuard(SRWLOCK &lock) noexcept : lock_(lock) { AcquireSRWLockExclusive(&lock_); }
            ~ExclusiveGuard() { ReleaseSRWLockExclusive(&lock_); }
            ExclusiveGuard(const ExclusiveGuard &) = delete;
            ExclusiveGuard &operator=(const ExclusiveGuard &) = delete;
            ExclusiveGuard(ExclusiveGuard &&) = delete;
            ExclusiveGuard &operator=(ExclusiveGuard &&) = delete;

        private:
            SRWLOCK &lock_;
        };
    } // namespace

    std::shared_ptr<Session> SessionCache::FindOrOpen(const OpenRequest &request) {
        for (;;) {
            std::shared_ptr<Session> found;
            std::shared_ptr<Opening> waiting;
            {
                const SharedGuard guard(g_lock);
                if (const auto it = Map().find(request.key); it != Map().end()) {
                    found = it->second.session;
                    waiting = it->second.opening;
                }
            }

            if (found) {
                // An ACTIVE session past its idle timeout must not be used
                // (spec 5.5): end it, and open afresh.
                if (found->Idle(NowMs())) {
                    if (Remove(*found)) {
                        RetireSession(found);
                    }
                    continue;
                }
                return found;
            }

            if (waiting) {
                std::unique_lock<std::mutex> lock(waiting->m);
                waiting->done_cv.wait(lock, [&] { return waiting->done; });
                if (waiting->session) {
                    return waiting->session;
                }
                throw SharedOpenFailure(waiting->code);
            }

            // A miss: open (spec 5.2 step 3). Step 3.8's token check comes
            // first: a caller that allowed only identification fails with
            // KEK_ACCESS_DENIED before anything is read - under such a token
            // the policy key's and the key file's own opens would fail
            // first, with other codes - and nothing is cached. The token is
            // opened here, on the calling thread, not on every call: a hit
            // never needs it.
            const OwnedHandle caller_token = OpenCallerToken();
            OwnedHandle refresh_token = DuplicateForRefresh(caller_token.get());
            // The identity was read before the token was opened. Another
            // thread adjusting the shared process token's groups or
            // privileges in between would cache, under the identity read,
            // a session whose refreshes run as another: so the duplicate's
            // own identity must be the one the entry is keyed on.
            {
                const CallerIdentity duplicated = IdentityOfToken(refresh_token.get());
                if (!std::ranges::equal(duplicated.view(), request.key.identity)) {
                    throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR,
                                         "the caller's token changed while its session was being opened; try again");
                }
            }

            // Then the policy.
            const std::optional<SessionPolicy> policy = LoadSessionPolicy();
            if (!policy.has_value()) {
                throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID, "session policy invalid");
            }

            std::vector<std::shared_ptr<Session>> evicted;
            auto mine = std::make_shared<Opening>();
            bool raced = false;
            bool full = false;
            try {
                const ExclusiveGuard guard(g_lock);
                if (Map().contains(request.key)) {
                    raced = true; // another call got here first: use or wait for its entry
                } else {
                    // Idle sessions never hold a place (spec 5.2 step 3.2).
                    const uint64_t now = NowMs();
                    for (auto it = Map().begin(); it != Map().end();) {
                        if (it->second.session && it->second.session->Idle(now)) {
                            evicted.push_back(std::move(it->second.session));
                            it = Map().erase(it);
                        } else {
                            ++it;
                        }
                    }
                    // Opens in progress count: they will be sessions. Each
                    // kind against its own limit (spec 16.7).
                    const size_t limit = request.key.kind == SessionKind::Payload ? policy->max_wrapped_sessions
                                                                                  : policy->max_sessions;
                    const auto same_kind = std::ranges::count_if(
                        Map(), [&](const auto &entry) { return entry.first.kind == request.key.kind; });
                    if (std::cmp_greater_equal(same_kind, limit)) {
                        full = true;
                    } else {
                        StoredKey key{{request.key.identity.begin(), request.key.identity.end()},
                                      std::string(request.key.service),
                                      std::string(request.key.path),
                                      request.key.kind,
                                      {request.key.directory.begin(), request.key.directory.end()}};
                        Map().emplace(std::move(key), Entry{nullptr, mine});
                    }
                }
            } catch (...) {
                // Out of memory: the sessions already evicted are out of the
                // map, and are retired all the same.
                for (const std::shared_ptr<Session> &session : evicted) {
                    RetireSession(session);
                }
                throw;
            }
            for (const std::shared_ptr<Session> &session : evicted) {
                RetireSession(session);
            }
            if (raced) {
                continue;
            }
            if (full) {
                throw HkdfGuardError(HKDFGUARD_ERR_SESSION_LIMIT_REACHED, "the policy's session limit is reached");
            }

            std::shared_ptr<Session> session;
            std::exception_ptr failure;
            int code = HKDFGUARD_OK;
            try {
                session = OpenSession(request, *policy, std::move(refresh_token));
            } catch (const HkdfGuardError &e) {
                code = e.code();
                failure = std::current_exception();
            } catch (...) {
                code = HKDFGUARD_ERR_INTERNAL_ERROR;
                failure = std::current_exception();
            }

            // Publish the result: the session replaces the opening entry,
            // or the entry goes, so the next call tries again.
            {
                const ExclusiveGuard guard(g_lock);
                if (const auto it = Map().find(request.key); it != Map().end() && it->second.opening == mine) {
                    if (session) {
                        it->second.session = session;
                        it->second.opening.reset();
                    } else {
                        Map().erase(it);
                    }
                }
            }
            {
                const std::scoped_lock lock(mine->m);
                mine->done = true;
                mine->code = code;
                mine->session = session;
            }
            mine->done_cv.notify_all();

            if (failure) {
                std::rethrow_exception(failure);
            }
            return session;
        }
    }

    bool SessionCache::Remove(const Session &session) noexcept {
        try {
            SessionMap &map = Map();
            const ExclusiveGuard guard(g_lock);
            const SessionKeyView key{session.identity, session.service, session.path, session.kind, session.directory};
            const auto it = map.find(key);
            if (it == map.end() || it->second.session.get() != &session) {
                return false;
            }
            map.erase(it);
            return true;
        } catch (...) {
            return false; // the map can't be made: it holds nothing to remove
        }
    }

    bool SessionCache::Release(const SessionKeyView &key) {
        std::shared_ptr<Session> session;
        {
            const ExclusiveGuard guard(g_lock);
            const auto it = Map().find(key);
            if (it == Map().end() || !it->second.session) {
                return false; // none, or an open in progress: not a session yet
            }
            session = std::move(it->second.session);
            Map().erase(it);
        }
        RetireSession(session);
        return true;
    }

    std::vector<std::shared_ptr<Session>> SessionCache::Snapshot() {
        std::vector<std::shared_ptr<Session>> sessions;
        const SharedGuard guard(g_lock);
        for (const auto &[key, entry] : Map()) {
            if (entry.session) {
                sessions.push_back(entry.session);
            }
        }
        return sessions;
    }
} // namespace hkdfguard::aead
