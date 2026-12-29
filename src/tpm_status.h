#pragma once

#include <windows.h>
#include <ncrypt.h>

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include <optional>
#endif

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

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test only: whether TPM Base Services is taken to report a TPM device,
    // so that one that is there but turned off can be tested on a machine
    // without one.
    inline std::optional<bool> g_test_tpm_device_present;
#endif

    // Whether `status`, from opening the Platform Crypto Provider or a key
    // on it, means this machine has no TPM device. The provider reports that
    // in more than one way (NTE_DEVICE_NOT_READY among them, which a TPM that
    // is there but not ready gives too), so a status that doesn't say so by
    // itself is settled by asking TPM Base Services. False if that can't say.
    inline bool MeansNoTpmDevice(long status) noexcept {
        if (status == TBS_E_TPM_NOT_FOUND || status == NTE_DEVICE_NOT_FOUND) {
            return true;
        }
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_test_tpm_device_present.has_value()) {
            return !*g_test_tpm_device_present;
        }
#endif
        // Loaded by name from System32 rather than linked: it is needed only
        // when the Platform Crypto Provider can't be opened.
        HMODULE tbs = LoadLibraryExW(L"tbs.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (tbs == nullptr) {
            return false;
        }
        using GetDeviceInfo = UINT32(WINAPI *)(UINT32 size, PVOID info);
        // Through void*: a direct cast between function types draws C4191.
        const auto query = reinterpret_cast<GetDeviceInfo>(reinterpret_cast<void *>(GetProcAddress(tbs, "Tbsi_GetDeviceInfo")));
        UINT32 info[4] = {}; // TPM_DEVICE_INFO: structVersion, tpmVersion, tpmInterfaceType, tpmImpRevision
        const bool none = query != nullptr &&
                          query(sizeof(info), info) == static_cast<UINT32>(TBS_E_TPM_NOT_FOUND);
        FreeLibrary(tbs);
        return none;
    }
} // namespace hkdfguard
