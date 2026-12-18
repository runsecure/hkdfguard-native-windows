#pragma once

#include <windows.h>
#include <ncrypt.h>

#ifndef TBS_E_TPM_NOT_FOUND
#define TBS_E_TPM_NOT_FOUND ((SECURITY_STATUS)0x8028400FL)
#endif
#ifndef TBS_E_SERVICE_DISABLED
#define TBS_E_SERVICE_DISABLED ((SECURITY_STATUS)0x80284010L)
#endif
#ifndef TPM_E_DEACTIVATED
#define TPM_E_DEACTIVATED ((SECURITY_STATUS)0x80280006L)
#endif
#ifndef TPM_E_DISABLED
#define TPM_E_DISABLED ((SECURITY_STATUS)0x80280007L)
#endif

namespace hkdfguard {
    // Whether a status from creating a KEK on the TPM says this machine has
    // no TPM that can hold one: the allow-list PreferTpm's creation fallback
    // is limited to (remediation KEK-8; owner decision, 2026-12-18). Each is
    // a lasting property of the machine, not of the moment:
    //
    //   - NTE_NOT_SUPPORTED, NTE_BAD_ALGID: the provider can't make this
    //     kind of key, or set a property it needs (its security
    //     descriptor, its key usage).
    //   - NTE_DEVICE_NOT_FOUND, TBS_E_TPM_NOT_FOUND: no TPM device.
    //   - TBS_E_SERVICE_DISABLED: the TPM Base Services are disabled.
    //   - TPM_E_DISABLED, TPM_E_DEACTIVATED: the TPM is turned off.
    //
    // Anything else - a busy, locked-out or not-ready TPM, a transient
    // provider error - fails the create with HKDFGUARD_ERR_PROVIDER_ERROR
    // rather than leaving a permanent software KEK behind.
    inline bool IsNoUsableTpmStatus(SECURITY_STATUS status) noexcept {
        switch (status) {
            case NTE_NOT_SUPPORTED:
            case NTE_BAD_ALGID:
            case NTE_DEVICE_NOT_FOUND:
            case TBS_E_TPM_NOT_FOUND:
            case TBS_E_SERVICE_DISABLED:
            case TPM_E_DISABLED:
            case TPM_E_DEACTIVATED:
                return true;
            default:
                return false;
        }
    }
} // namespace hkdfguard
