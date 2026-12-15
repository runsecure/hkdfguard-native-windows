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
    } // namespace

    CallerIdentity ReadCallerIdentity(OwnedHandle &token) {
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
        token.reset(raw);

        CallerIdentity id;
        DWORD got = 0;

        TOKEN_STATISTICS statistics; // filled by GetTokenInformation, or the call fails
        if (!GetTokenInformation(raw, TokenStatistics, &statistics, sizeof(statistics), &got)) {
            IdentityUnreadable("GetTokenInformation(TokenStatistics) failed");
        }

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
        const bool restricted = IsTokenRestricted(raw) != FALSE;

        size_t o = 0;
        std::memcpy(id.bytes + o, &statistics.AuthenticationId, sizeof(LUID));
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
