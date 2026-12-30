#pragma once

// The caller identity of an encrypt/decrypt session
// (docs/specs/aead-sessions-v1.md section 5.1): the thread's effective
// token - its impersonation token if it has one, else the process token -
// reduced to (logon session, user SID, integrity level, restricted,
// AppContainer, whether it can act as its user, and a digest of the rest of
// its access-relevant state - see CallerIdentity). A
// session is never shared across identities, because every check a reveal
// makes depends on who is calling. Checked on every call; not secret.

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace hkdfguard::aead {
    // An owned Win32 HANDLE (a token), closed on destruction.
    class OwnedHandle {
    public:
        OwnedHandle() noexcept = default;
        explicit OwnedHandle(HANDLE handle) noexcept : handle_(handle) {}
        ~OwnedHandle() { reset(); }
        OwnedHandle(const OwnedHandle &) = delete;
        OwnedHandle &operator=(const OwnedHandle &) = delete;
        OwnedHandle(OwnedHandle &&other) noexcept : handle_(other.release()) {}
        OwnedHandle &operator=(OwnedHandle &&other) noexcept {
            if (this != &other) {
                reset(other.release());
            }
            return *this;
        }

        [[nodiscard]] HANDLE get() const noexcept { return handle_; }
        HANDLE release() noexcept {
            HANDLE h = handle_;
            handle_ = nullptr;
            return h;
        }
        void reset(HANDLE handle = nullptr) noexcept {
            if (handle_ != nullptr) {
                CloseHandle(handle_);
            }
            handle_ = handle;
        }

    private:
        HANDLE handle_ = nullptr;
    };

    // The identity's bytes: AuthenticationId (8), integrity level RID (4),
    // restricted (1), AppContainer (1), can act (1: a primary token, or an
    // impersonation token at impersonation level or above), the token-state
    // digest (32: SHA-256 over the user SID's attributes (deny-only), the
    // groups with theirs, the restricting SIDs and whether they apply to
    // writes only, the enabled privileges, the AppContainer SID,
    // capabilities and whether it is a less-privileged one, the process
    // trust level, the user and device claims and the device groups), SID
    // length (1), SID (at most SECURITY_MAX_SID_SIZE).
    // Fixed size; only a full read (a token this thread hasn't seen)
    // allocates.
    struct CallerIdentity {
        static constexpr size_t kStateDigestLen = 32;
        static constexpr size_t kMaxLen = 8 + 4 + 1 + 1 + 1 + kStateDigestLen + 1 + SECURITY_MAX_SID_SIZE;
        uint8_t bytes[kMaxLen] = {};
        size_t len = 0;

        [[nodiscard]] std::span<const uint8_t> view() const noexcept { return {bytes, len}; }
    };

    // Reads the calling thread's identity from its effective token, through
    // the GetCurrentThreadEffectiveToken pseudo-handle: no handle is opened.
    // Every call queries the token's statistics; the rest of the identity is
    // read again only when the thread's effective token, or its
    // ModifiedId, differs from the last call's on this thread - a token's
    // (TokenId, ModifiedId) pins every field the identity holds. Throws
    // HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR) if the token can't be
    // read: such a call opens nothing.
    CallerIdentity ReadCallerIdentity();

    // The canonical bytes of a CLAIM_SECURITY_ATTRIBUTES_INFORMATION buffer
    // (TokenUserClaimAttributes, TokenDeviceClaimAttributes), as the
    // token-state digest takes them: names, types, flags and values, never
    // the pointers, which differ on every read. Throws
    // HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR) for a version or value
    // type it doesn't know, or a pointer out of `buffer`. Declared here for
    // test_aead: only a domain controller issues claims.
    std::vector<uint8_t> EncodeClaims(std::span<const uint8_t> buffer);

    // The same effective token, opened (TOKEN_QUERY | TOKEN_DUPLICATE) for
    // a session's open to duplicate; called on the calling thread, only on
    // a cache miss. Throws HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR) if
    // it can't be opened (anything but ERROR_NO_TOKEN from OpenThreadToken).
    OwnedHandle OpenCallerToken();

    // A duplicate of `token` the refresher can impersonate
    // (SecurityImpersonation, TokenImpersonation). Throws
    // HkdfGuardError(HKDFGUARD_ERR_KEK_ACCESS_DENIED) if it can't be had at
    // impersonation level - a client that allowed only identification, say
    // - since no refresh could then re-check this identity (spec 5.2 step
    // 3.8).
    OwnedHandle DuplicateForRefresh(HANDLE token);

    // The identity of `token` itself, a real handle with TOKEN_QUERY, read
    // as ReadCallerIdentity reads the thread's: so a session's refresh
    // token can be checked against the identity its entry is keyed on.
    // Throws as ReadCallerIdentity does.
    CallerIdentity IdentityOfToken(HANDLE token);
} // namespace hkdfguard::aead
