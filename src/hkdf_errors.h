#pragma once

#include "../include/hkdfguard.h" // HKDFGUARD_ERR_* status codes
#include <stdexcept>

namespace hkdfguard {
    // The internal error type: an HKDFGUARD_ERR_* status code plus a
    // diagnostic message.
    //
    // Internal helpers (kek_store.cpp, ecdh_hkdf.cpp, aes_gcm.cpp,
    // wire_format.cpp, ...) throw this as soon as something fails; stack
    // unwinding lets the RAII types in secure_buffer.h and handle_traits.h
    // zero secrets and close handles on every error path. The exported
    // functions in hkdfguard.cpp catch it and return its code, so no C++
    // exception ever crosses the C ABI.
    class HkdfGuardError : public std::runtime_error {
    public:
        // `what` is for diagnostics only; callers of the ABI see just `code`.
        explicit HkdfGuardError(int code, const char *what = "hkdfguard error")
            : std::runtime_error(what), code_(code) {
        }

        // The HKDFGUARD_ERR_* status code to return across the ABI.
        [[nodiscard]] int code() const noexcept { return code_; }

    private:
        int code_;
    };

    // A KEK that fails its checks only because of its access control: the
    // DACL of a version 2 KEK, on the TPM or in the software KSP. Still HKDFGUARD_ERR_KEK_INVALID across
    // the ABI - the key must not be used - but kept apart from a KEK whose
    // material is unusable, because the remedy is the opposite one: fix the
    // ACL, never retire the key (which would destroy every DEK under it).
    // InspectV2Kek reports it as its own state, and `retire --corrupt`
    // refuses it.
    class KekAccessControlError : public HkdfGuardError {
    public:
        explicit KekAccessControlError(const char *what) : HkdfGuardError(HKDFGUARD_ERR_KEK_INVALID, what) {}
    };

    // A provider call that failed, with the SECURITY_STATUS it returned,
    // for a caller that decides by status: PreferTpm's creation fallback
    // (tpm_status.h). Across the ABI it is just its code.
    class ProviderStatusError : public HkdfGuardError {
    public:
        ProviderStatusError(int code, const char *what, long status) : HkdfGuardError(code, what), status_(status) {}
        [[nodiscard]] long status() const noexcept { return status_; }

    private:
        long status_;
    };
} // namespace hkdfguard
