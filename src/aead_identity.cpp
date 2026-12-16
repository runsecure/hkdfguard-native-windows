#include "aead_identity.h"

#include "../include/hkdfguard.h"
#include "hkdf_errors.h"

#include <cstring>

namespace hkdfguard::aead {
    namespace {
        // Room for TOKEN_USER or TOKEN_MANDATORY_LABEL and the SID after it.
        constexpr size_t kTokenInfoBytes = sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE + 16;

        [[noreturn]] void IdentityUnreadable(const char *what) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, what);
        }

        // IsTokenRestricted's own test - whether the token has restricting
        // SIDs - made through GetTokenInformation, which takes the
        // pseudo-handle: a buffer with room for a count and no SIDs holds
        // the answer when there are none, and is too small when there is
        // one.
        bool HasRestrictingSids(HANDLE token) {
            alignas(8) uint8_t buffer[sizeof(TOKEN_GROUPS)];
            DWORD got = 0;
            if (GetTokenInformation(token, TokenRestrictedSids, buffer, sizeof(buffer), &got)) {
                return reinterpret_cast<TOKEN_GROUPS *>(buffer)->GroupCount != 0;
            }
            if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
                return true;
            }
            IdentityUnreadable("GetTokenInformation(TokenRestrictedSids) failed");
        }
    } // namespace

    namespace {
        // Everything but the token statistics: the full read, made only when
        // the thread's effective token is one this thread hasn't seen (or
        // has seen modified since).
        CallerIdentity ReadIdentityFields(HANDLE raw, const LUID &authentication_id) {
            CallerIdentity id;
            DWORD got = 0;

            alignas(8) uint8_t user_buffer[kTokenInfoBytes];
            if (!GetTokenInformation(raw, TokenUser, user_buffer, sizeof(user_buffer), &got)) {
                IdentityUnreadable("GetTokenInformation(TokenUser) failed");
            }
            const PSID user = reinterpret_cast<TOKEN_USER *>(user_buffer)->User.Sid;
            const DWORD sid_len = GetLengthSid(user);
            if (!IsValidSid(user) || sid_len == 0 || sid_len > SECURITY_MAX_SID_SIZE) {
                IdentityUnreadable("token user SID invalid");
            }

            alignas(8) uint8_t label_buffer[kTokenInfoBytes];
            if (!GetTokenInformation(raw, TokenIntegrityLevel, label_buffer, sizeof(label_buffer), &got)) {
                IdentityUnreadable("GetTokenInformation(TokenIntegrityLevel) failed");
            }
            const PSID label = reinterpret_cast<TOKEN_MANDATORY_LABEL *>(label_buffer)->Label.Sid;
            if (!IsValidSid(label) || *GetSidSubAuthorityCount(label) == 0) {
                IdentityUnreadable("token integrity label invalid");
            }
            const DWORD integrity = *GetSidSubAuthority(label, *GetSidSubAuthorityCount(label) - 1u);

            DWORD app_container = 0;
            if (!GetTokenInformation(raw, TokenIsAppContainer, &app_container, sizeof(app_container), &got)) {
                IdentityUnreadable("GetTokenInformation(TokenIsAppContainer) failed");
            }
            const bool restricted = HasRestrictingSids(raw);

            size_t o = 0;
            std::memcpy(id.bytes + o, &authentication_id, sizeof(LUID));
            o += sizeof(LUID);
            std::memcpy(id.bytes + o, &integrity, sizeof(integrity));
            o += sizeof(integrity);
            id.bytes[o++] = restricted ? 1 : 0;
            id.bytes[o++] = app_container != 0 ? 1 : 0;
            id.bytes[o++] = static_cast<uint8_t>(sid_len);
            std::memcpy(id.bytes + o, user, sid_len);
            o += sid_len;
            id.len = o;
            return id;
        }

        bool SameLuid(const LUID &a, const LUID &b) noexcept {
            return a.LowPart == b.LowPart && a.HighPart == b.HighPart;
        }

        // The last identity this thread read, and the token it came from.
        // A TokenId names one token object and is never reused before the
        // next boot (it is a locally unique ID); the token's ModifiedId
        // changes whenever the token is changed (SetTokenInformation,
        // AdjustTokenPrivileges, AdjustTokenGroups). The user SID,
        // restricting SIDs and AppContainer flag are fixed when a token is
        // made, and the integrity level changes only through
        // SetTokenInformation. So the same (TokenId, ModifiedId) means the
        // same identity. Not secret; per thread, so no lock.
        struct ThreadIdentityCache {
            bool valid = false;
            LUID token_id{};
            LUID modified_id{};
            CallerIdentity identity;
        };

        thread_local ThreadIdentityCache t_identity;
    } // namespace

    CallerIdentity ReadCallerIdentity() {
        // The thread's effective token - its impersonation token if it has
        // one, else the process token - through the pseudo-handle, which is
        // queried without being opened or closed. OpenCallerToken opens it
        // for real only when a session is opened.
        HANDLE raw = GetCurrentThreadEffectiveToken(); // a pseudo-handle: never closed

        // Read on every call: which token, and whether it has changed.
        TOKEN_STATISTICS statistics; // filled by GetTokenInformation, or the call fails
        DWORD got = 0;
        if (!GetTokenInformation(raw, TokenStatistics, &statistics, sizeof(statistics), &got)) {
            IdentityUnreadable("GetTokenInformation(TokenStatistics) failed");
        }

        ThreadIdentityCache &cache = t_identity;
        if (cache.valid && SameLuid(cache.token_id, statistics.TokenId) &&
            SameLuid(cache.modified_id, statistics.ModifiedId)) {
            return cache.identity;
        }
        cache.valid = false; // until the full read succeeds
        cache.identity = ReadIdentityFields(raw, statistics.AuthenticationId);
        cache.token_id = statistics.TokenId;
        cache.modified_id = statistics.ModifiedId;
        cache.valid = true;
        return cache.identity;
    }

    OwnedHandle OpenCallerToken() {
        HANDLE raw = nullptr;
        // OpenAsSelf: open with the process's own credentials, so an
        // impersonation token the client limited still opens for query.
        if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &raw)) {
            if (GetLastError() != ERROR_NO_TOKEN) {
                IdentityUnreadable("OpenThreadToken failed");
            }
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &raw)) {
                IdentityUnreadable("OpenProcessToken failed");
            }
        }
        return OwnedHandle(raw);
    }

    OwnedHandle DuplicateForRefresh(HANDLE token) {
        HANDLE duplicate = nullptr;
        if (!DuplicateTokenEx(token, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityImpersonation,
                              TokenImpersonation, &duplicate)) {
            throw HkdfGuardError(HKDFGUARD_ERR_KEK_ACCESS_DENIED,
                                 "the caller's token can't be duplicated for impersonation");
        }
        OwnedHandle owned(duplicate);
        // An identification-level token duplicates, but at its own level:
        // DuplicateTokenEx can't raise it. Check what was actually got.
        SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
        DWORD got = 0;
        if (!GetTokenInformation(duplicate, TokenImpersonationLevel, &level, sizeof(level), &got) ||
            level < SecurityImpersonation) {
            throw HkdfGuardError(HKDFGUARD_ERR_KEK_ACCESS_DENIED,
                                 "the caller's token allows only identification, not impersonation");
        }
        return owned;
    }
} // namespace hkdfguard::aead
