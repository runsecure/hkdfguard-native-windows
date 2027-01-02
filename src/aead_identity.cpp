#include "aead_identity.h"

#include "../include/hkdfguard.h"
#include "hkdf_errors.h"

#include <bcrypt.h> // BCryptHash - the token-state digest

#include <algorithm>
#include <cstring>
#include <string_view>
#include <vector>

namespace hkdfguard::aead {
    namespace {
        // TOKEN_ACCESS_INFORMATION.Flags: the token's restricting SIDs are
        // checked for write access only (CreateRestrictedToken's
        // WRITE_RESTRICTED). The SDK gives the bit no name and calls the
        // field reserved; test_aead checks that Windows still sets it.
        constexpr DWORD kTokenWriteRestricted = 0x8;

        // The token attribute that makes an AppContainer a less-privileged
        // one (LPAC), which ALL APPLICATION PACKAGES grants don't reach.
        constexpr std::wstring_view kLpacAttribute = L"WIN://NOALLAPPPKG";

        // Room for TOKEN_USER or TOKEN_MANDATORY_LABEL and the SID after it.
        constexpr size_t kTokenInfoBytes = sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE + 16;

        [[noreturn]] void IdentityUnreadable(const char *what) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, what);
        }

        // A variable-length token information class, whole. Empty when the
        // token has none of it (a call with no buffer that succeeds).
        std::vector<uint8_t> TokenInfo(HANDLE token, TOKEN_INFORMATION_CLASS cls, const char *what) {
            DWORD size = 0;
            if (GetTokenInformation(token, cls, nullptr, 0, &size)) {
                return {};
            }
            if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0) {
                IdentityUnreadable(what);
            }
            std::vector<uint8_t> buffer(size); // operator new's alignment suffices for every class read here
            if (!GetTokenInformation(token, cls, buffer.data(), size, &size)) {
                IdentityUnreadable(what);
            }
            return buffer;
        }

        // The canonical bytes the token-state digest is taken over: each
        // part tagged and counted, each SID with its length, so no two
        // different states encode alike.
        class StateEncoder {
        public:
            void Tag(uint8_t tag) { bytes_.push_back(tag); }
            void U32(uint32_t v) {
                const auto *p = reinterpret_cast<const uint8_t *>(&v);
                bytes_.insert(bytes_.end(), p, p + sizeof(v));
            }
            void U64(uint64_t v) {
                const auto *p = reinterpret_cast<const uint8_t *>(&v);
                bytes_.insert(bytes_.end(), p, p + sizeof(v));
            }
            void Blob(std::span<const uint8_t> blob) {
                U32(static_cast<uint32_t>(blob.size()));
                bytes_.insert(bytes_.end(), blob.begin(), blob.end());
            }
            void Sid(PSID sid) {
                if (sid == nullptr) {
                    U32(0);
                    return;
                }
                if (!IsValidSid(sid)) {
                    IdentityUnreadable("token SID invalid");
                }
                const DWORD len = GetLengthSid(sid);
                U32(len);
                const auto *p = static_cast<const uint8_t *>(sid);
                bytes_.insert(bytes_.end(), p, p + len);
            }
            // A TOKEN_GROUPS buffer (groups, restricting SIDs, capabilities):
            // every SID with its attributes, in the token's order.
            void Groups(uint8_t tag, const std::vector<uint8_t> &buffer) {
                Tag(tag);
                if (buffer.empty()) {
                    U32(0);
                    return;
                }
                const auto *groups = reinterpret_cast<const TOKEN_GROUPS *>(buffer.data());
                U32(groups->GroupCount);
                for (DWORD i = 0; i < groups->GroupCount; ++i) {
                    Sid(groups->Groups[i].Sid);
                    U32(groups->Groups[i].Attributes);
                }
            }
            [[nodiscard]] const std::vector<uint8_t> &bytes() const noexcept { return bytes_; }
            [[nodiscard]] std::vector<uint8_t> Take() noexcept { return std::move(bytes_); }

        private:
            std::vector<uint8_t> bytes_;
        };

        // Whether an AppContainer token is a less-privileged one. The
        // attribute is looked for by name in the whole buffer, following
        // none of its pointers: the information class works, but its layout
        // is not documented (test_aead checks the answer on real tokens).
        bool IsLessPrivilegedAppContainer(HANDLE raw) {
            const std::vector<uint8_t> attributes =
                TokenInfo(raw, TokenSecurityAttributes, "GetTokenInformation(TokenSecurityAttributes) failed");
            const auto *name = reinterpret_cast<const uint8_t *>(kLpacAttribute.data());
            return std::search(attributes.begin(), attributes.end(), name,
                               name + kLpacAttribute.size() * sizeof(wchar_t)) != attributes.end();
        }

        // The SHA-256 of what the identity's fixed fields can't show but a
        // reveal's checks depend on: whether the user's own SID is deny-only,
        // the groups and their attributes (enabled, deny-only), the
        // restricting SIDs and whether they apply to writes only, the enabled
        // privileges, the AppContainer's SID, capabilities and whether it is
        // a less-privileged one, the process trust level, the user claims,
        // device claims and device groups, and the mandatory policy
        // (no-write-up, new-process-min). Two restricted tokens with
        // different restricting SIDs, or one with a group disabled, are two
        // identities. Returns whether the token has restricting SIDs.
        bool DigestTokenState(HANDLE raw, DWORD user_attributes, bool app_container,
                              uint8_t (&digest)[CallerIdentity::kStateDigestLen]) {
            StateEncoder encoder;
            encoder.Groups(1, TokenInfo(raw, TokenGroups, "GetTokenInformation(TokenGroups) failed"));

            const std::vector<uint8_t> restricting =
                TokenInfo(raw, TokenRestrictedSids, "GetTokenInformation(TokenRestrictedSids) failed");
            encoder.Groups(2, restricting);
            const bool restricted =
                !restricting.empty() && reinterpret_cast<const TOKEN_GROUPS *>(restricting.data())->GroupCount != 0;

            // Enabled privileges only, by LUID: their other attribute bits
            // (SE_PRIVILEGE_USED_FOR_ACCESS) say nothing about access.
            const std::vector<uint8_t> privileges =
                TokenInfo(raw, TokenPrivileges, "GetTokenInformation(TokenPrivileges) failed");
            encoder.Tag(3);
            if (!privileges.empty()) {
                const auto *list = reinterpret_cast<const TOKEN_PRIVILEGES *>(privileges.data());
                for (DWORD i = 0; i < list->PrivilegeCount; ++i) {
                    if ((list->Privileges[i].Attributes & SE_PRIVILEGE_ENABLED) != 0) {
                        encoder.U32(list->Privileges[i].Luid.LowPart);
                        encoder.U32(static_cast<uint32_t>(list->Privileges[i].Luid.HighPart));
                    }
                }
            }

            const std::vector<uint8_t> package =
                TokenInfo(raw, TokenAppContainerSid, "GetTokenInformation(TokenAppContainerSid) failed");
            encoder.Tag(4);
            encoder.Sid(package.empty() ? nullptr
                                        : reinterpret_cast<const TOKEN_APPCONTAINER_INFORMATION *>(package.data())
                                              ->TokenAppContainer);
            encoder.Groups(5, TokenInfo(raw, TokenCapabilities, "GetTokenInformation(TokenCapabilities) failed"));

            // SE_GROUP_USE_FOR_DENY_ONLY: a grant to the user is no grant to
            // this token.
            encoder.Tag(6);
            encoder.U32(user_attributes);

            const std::vector<uint8_t> access =
                TokenInfo(raw, TokenAccessInformation, "GetTokenInformation(TokenAccessInformation) failed");
            if (access.size() < sizeof(TOKEN_ACCESS_INFORMATION)) {
                IdentityUnreadable("TokenAccessInformation too short");
            }
            const auto *info = reinterpret_cast<const TOKEN_ACCESS_INFORMATION *>(access.data());
            encoder.Tag(7);
            encoder.U32(info->Flags & kTokenWriteRestricted);
            encoder.Tag(8);
            encoder.Sid(info->TrustLevelSid);

            encoder.Tag(9);
            encoder.U32(app_container && IsLessPrivilegedAppContainer(raw) ? 1 : 0);

            // What a conditional ACE can test besides groups.
            encoder.Tag(10);
            encoder.Blob(EncodeClaims(
                TokenInfo(raw, TokenUserClaimAttributes, "GetTokenInformation(TokenUserClaimAttributes) failed")));
            encoder.Tag(11);
            encoder.Blob(EncodeClaims(
                TokenInfo(raw, TokenDeviceClaimAttributes, "GetTokenInformation(TokenDeviceClaimAttributes) failed")));
            encoder.Groups(12, TokenInfo(raw, TokenDeviceGroups, "GetTokenInformation(TokenDeviceGroups) failed"));

            // TOKEN_MANDATORY_POLICY_NO_WRITE_UP decides whether this token
            // may write to an object labelled above its integrity level.
            TOKEN_MANDATORY_POLICY mandatory{};
            DWORD mandatory_got = 0;
            if (!GetTokenInformation(raw, TokenMandatoryPolicy, &mandatory, sizeof(mandatory), &mandatory_got)) {
                IdentityUnreadable("GetTokenInformation(TokenMandatoryPolicy) failed");
            }
            encoder.Tag(13);
            encoder.U32(mandatory.Policy);

            const std::vector<uint8_t> &bytes = encoder.bytes();
            if (!BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(bytes.data()),
                                           static_cast<ULONG>(bytes.size()), digest, sizeof(digest)))) {
                IdentityUnreadable("BCryptHash(token state) failed");
            }
            return restricted;
        }

        // Whether the token can act as its user: a primary token, or an
        // impersonation token at impersonation or delegation level. An
        // identification-level (or anonymous) token can't open what its
        // user can, so it never shares a session with one that can.
        bool CanAct(HANDLE raw) {
            TOKEN_TYPE type = TokenPrimary;
            DWORD got = 0;
            if (!GetTokenInformation(raw, TokenType, &type, sizeof(type), &got)) {
                IdentityUnreadable("GetTokenInformation(TokenType) failed");
            }
            if (type == TokenPrimary) {
                return true;
            }
            SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
            if (!GetTokenInformation(raw, TokenImpersonationLevel, &level, sizeof(level), &got)) {
                IdentityUnreadable("GetTokenInformation(TokenImpersonationLevel) failed");
            }
            return level >= SecurityImpersonation;
        }

        // No thread impersonation level to apply: the effective token carries
        // its own (or is the process token).
        constexpr int kTokenCarriesLevel = -1;

        // The impersonation level of a thread whose effective token is a
        // primary token, or kTokenCarriesLevel if the thread isn't
        // impersonating. A named-pipe (or RPC/ALPC) client that connected with
        // SECURITY_CONTEXT_TRACKING is impersonated by reference: the thread
        // points at the client's own token - a primary token, when the client
        // wasn't impersonating - and the level the client allowed is kept on
        // the thread, not in the token. Queried through the pseudo-handles,
        // such a token says TokenPrimary at any level, identification
        // included (remediation AEAD-11, seen on Windows 11). Only a real
        // OpenThreadToken copies it at the thread's level, so that is opened
        // here - only in this case, not on every call.
        int ThreadImpersonationLevel() {
            TOKEN_STATISTICS statistics;
            DWORD got = 0;
            // The thread's own token, without opening it: ERROR_NO_TOKEN when
            // the thread isn't impersonating.
            if (!GetTokenInformation(GetCurrentThreadToken(), TokenStatistics, &statistics, sizeof(statistics), &got)) {
                if (GetLastError() == ERROR_NO_TOKEN) {
                    return kTokenCarriesLevel;
                }
                IdentityUnreadable("GetTokenInformation(thread token, TokenStatistics) failed");
            }
            if (statistics.TokenType != TokenPrimary) {
                return kTokenCarriesLevel;
            }
            // (An anonymous-level client never gets here: no query of its
            // token succeeds, the effective token's included, so
            // ReadCallerIdentity has already failed.)
            HANDLE copy = nullptr;
            if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &copy)) {
                IdentityUnreadable("OpenThreadToken (the thread's impersonation level) failed");
            }
            SECURITY_IMPERSONATION_LEVEL level = SecurityAnonymous;
            const BOOL ok = GetTokenInformation(copy, TokenImpersonationLevel, &level, sizeof(level), &got);
            CloseHandle(copy);
            if (!ok) {
                IdentityUnreadable("GetTokenInformation(TokenImpersonationLevel) of the thread's token failed");
            }
            return level;
        }
    } // namespace

    std::vector<uint8_t> EncodeClaims(std::span<const uint8_t> buffer) {
        StateEncoder encoder;
        if (buffer.empty()) {
            encoder.U32(0);
            return encoder.Take();
        }

        // `count` objects of type T at `p`, which must lie within `buffer`.
        const auto array = [&buffer]<typename T>(const T *p, size_t count) -> const T * {
            const auto begin = reinterpret_cast<uintptr_t>(buffer.data());
            const auto at = reinterpret_cast<uintptr_t>(p);
            if (at < begin || at - begin > buffer.size() || count > (buffer.size() - (at - begin)) / sizeof(T)) {
                IdentityUnreadable("token claims point outside their buffer");
            }
            return p;
        };
        // A null-terminated string within `buffer`, with its length.
        const auto string = [&](const wchar_t *text) {
            size_t length = 0;
            while (*array(text + length, 1) != L'\0') {
                ++length;
            }
            encoder.Blob({reinterpret_cast<const uint8_t *>(text), length * sizeof(wchar_t)});
        };

        // The Win32 claim structures hold unions: a V1 information block has
        // pAttributeV1, and each claim's ValueType says which Values member
        // is set.
        // NOLINTBEGIN(cppcoreguidelines-pro-type-union-access)
        const auto *claims = array(reinterpret_cast<const CLAIM_SECURITY_ATTRIBUTES_INFORMATION *>(buffer.data()), 1);
        if (claims->Version != CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1) {
            IdentityUnreadable("token claims have an unknown version");
        }
        encoder.U32(claims->AttributeCount);
        if (claims->AttributeCount == 0) {
            return encoder.Take();
        }
        const CLAIM_SECURITY_ATTRIBUTE_V1 *attributes = array(claims->Attribute.pAttributeV1, claims->AttributeCount);
        for (DWORD i = 0; i < claims->AttributeCount; ++i) {
            const CLAIM_SECURITY_ATTRIBUTE_V1 &claim = attributes[i];
            string(claim.Name);
            encoder.U32(claim.ValueType);
            encoder.U32(claim.Flags);
            encoder.U32(claim.ValueCount);
            if (claim.ValueCount == 0) {
                continue;
            }
            switch (claim.ValueType) {
                case CLAIM_SECURITY_ATTRIBUTE_TYPE_INT64:
                case CLAIM_SECURITY_ATTRIBUTE_TYPE_UINT64:
                case CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN: {
                    const DWORD64 *values = array(claim.Values.pUint64, claim.ValueCount);
                    for (DWORD v = 0; v < claim.ValueCount; ++v) {
                        encoder.U64(values[v]);
                    }
                    break;
                }
                case CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING: {
                    const PWSTR *values = array(claim.Values.ppString, claim.ValueCount);
                    for (DWORD v = 0; v < claim.ValueCount; ++v) {
                        string(values[v]);
                    }
                    break;
                }
                case CLAIM_SECURITY_ATTRIBUTE_TYPE_FQBN: {
                    const CLAIM_SECURITY_ATTRIBUTE_FQBN_VALUE *values = array(claim.Values.pFqbn, claim.ValueCount);
                    for (DWORD v = 0; v < claim.ValueCount; ++v) {
                        encoder.U64(values[v].Version);
                        string(values[v].Name);
                    }
                    break;
                }
                case CLAIM_SECURITY_ATTRIBUTE_TYPE_SID:
                case CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING: {
                    const CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE *values =
                        array(claim.Values.pOctetString, claim.ValueCount);
                    for (DWORD v = 0; v < claim.ValueCount; ++v) {
                        const DWORD length = values[v].ValueLength;
                        const uint8_t *value =
                            length == 0 ? nullptr : array(static_cast<const uint8_t *>(values[v].pValue), length);
                        encoder.Blob({value, length});
                    }
                    break;
                }
                default:
                    IdentityUnreadable("token claim of an unknown type");
            }
        }
        // NOLINTEND(cppcoreguidelines-pro-type-union-access)
        return encoder.Take();
    }

    namespace {
        // Everything but the token statistics: the full read, made only when
        // the thread's effective token is one this thread hasn't seen (or
        // has seen modified since).
        // `thread_level`: ThreadImpersonationLevel's answer, which decides
        // whether the caller can act when it isn't kTokenCarriesLevel.
        CallerIdentity ReadIdentityFields(HANDLE raw, const LUID &authentication_id, int thread_level) {
            CallerIdentity id;
            DWORD got = 0;

            alignas(8) uint8_t user_buffer[kTokenInfoBytes];
            if (!GetTokenInformation(raw, TokenUser, user_buffer, sizeof(user_buffer), &got)) {
                IdentityUnreadable("GetTokenInformation(TokenUser) failed");
            }
            const SID_AND_ATTRIBUTES &user_entry = reinterpret_cast<TOKEN_USER *>(user_buffer)->User;
            const PSID user = user_entry.Sid;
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
            uint8_t digest[CallerIdentity::kStateDigestLen] = {};
            const bool restricted = DigestTokenState(raw, user_entry.Attributes, app_container != 0, digest);
            const bool can_act = thread_level == kTokenCarriesLevel ? CanAct(raw) : thread_level >= SecurityImpersonation;

            size_t o = 0;
            std::memcpy(id.bytes + o, &authentication_id, sizeof(LUID));
            o += sizeof(LUID);
            std::memcpy(id.bytes + o, &integrity, sizeof(integrity));
            o += sizeof(integrity);
            id.bytes[o++] = restricted ? 1 : 0;
            id.bytes[o++] = app_container != 0 ? 1 : 0;
            id.bytes[o++] = can_act ? 1 : 0;
            std::memcpy(id.bytes + o, digest, sizeof(digest));
            o += sizeof(digest);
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
        // AdjustTokenPrivileges, AdjustTokenGroups). The user SID and its
        // attributes, restricting SIDs and AppContainer state are fixed when
        // a token is made, as is the impersonation level; the integrity
        // level, groups' attributes, enabled privileges and claims change
        // only through calls that update ModifiedId. So the same (TokenId, ModifiedId)
        // means the same identity - with one exception: a token impersonated
        // by reference (ThreadImpersonationLevel) is one token at whatever
        // level each client allowed, so that level is part of the key too.
        // Not secret; per thread, so no lock.
        struct ThreadIdentityCache {
            bool valid = false;
            LUID token_id{};
            LUID modified_id{};
            int thread_level = kTokenCarriesLevel;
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

        // An impersonation token carries its level. A primary one may be the
        // process token, or a client's impersonated by reference, whose level
        // is on the thread: the one case that costs more than this query.
        const int thread_level =
            statistics.TokenType == TokenPrimary ? ThreadImpersonationLevel() : kTokenCarriesLevel;

        ThreadIdentityCache &cache = t_identity;
        if (cache.valid && SameLuid(cache.token_id, statistics.TokenId) &&
            SameLuid(cache.modified_id, statistics.ModifiedId) && cache.thread_level == thread_level) {
            return cache.identity;
        }
        cache.valid = false; // until the full read succeeds
        cache.identity = ReadIdentityFields(raw, statistics.AuthenticationId, thread_level);
        cache.token_id = statistics.TokenId;
        cache.modified_id = statistics.ModifiedId;
        cache.thread_level = thread_level;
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

    CallerIdentity IdentityOfToken(HANDLE token) {
        TOKEN_STATISTICS statistics; // filled by GetTokenInformation, or the call fails
        DWORD got = 0;
        if (!GetTokenInformation(token, TokenStatistics, &statistics, sizeof(statistics), &got)) {
            IdentityUnreadable("GetTokenInformation(TokenStatistics) failed");
        }
        return ReadIdentityFields(token, statistics.AuthenticationId, kTokenCarriesLevel);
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
