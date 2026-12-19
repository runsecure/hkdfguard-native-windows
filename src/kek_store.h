#pragma once

#include "handle_traits.h"
#include "wire_format.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace hkdfguard {

    // Test-only seam: redirects every "TPM" provider open in kek_store.cpp
    // (KekExists / CreateKek / OpenKekForWrap under RequireTpm and PreferTpm,
    // and unwrap/delete of a kProviderTypeTpm key) from
    // MS_PLATFORM_CRYPTO_PROVIDER to `providerName`. Naming an unregistered
    // provider makes the machine look TPM-less, so the PreferTpm fallback
    // and RequireTpm fail-closed paths can be tested on hardware that has a
    // TPM. std::nullopt clears it. Same scope and caveats as policy.h's
    // SetTestPolicyOverride: compiled in only when
    // HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE is defined (tests/CMakeLists.txt,
    // for test_roundtrip's own copy of kek_store.cpp), never in
    // HkdfGuard.dll; not thread-safe.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestTpmProviderNameOverride(std::optional<std::wstring> providerName);

    // Test-only fault injection for the TPM provider, so PreferTpm's
    // fallback rules (see kek_store.cpp's TpmUnusableError) can be tested
    // without TPM hardware misbehaving on cue. Same compile-time scope and
    // caveats as the seams above. A default-constructed value clears it.
    struct TestTpmFaults {
        // When set, every NCryptOpenKey against the TPM provider in
        // KekExists / CreateKek's existence probe / OpenKekForWrap reports
        // this status instead of its real result. Not applied to
        // CreateKek's post-finalize reopen, or to unwrap.
        std::optional<SECURITY_STATUS> openKeyStatus;

        // When true, property verification of any TPM key (provider_type 1)
        // fails with HKDFGUARD_ERR_PROVIDER_ERROR, simulating an existing
        // TPM KEK that fails verification.
        bool failVerification = false;

        // When set, CreateKek's NCryptFinalizeKey on the TPM provider is not
        // called and reports this status instead, leaving nothing created:
        // the creation-time fallback's allow-list (remediation KEK-8).
        std::optional<SECURITY_STATUS> finalizeStatus;
    };
    void SetTestTpmFaults(const TestTpmFaults &faults);
#endif

    // Every `service` parameter below is used verbatim to build the
    // persisted KEK's name (see kek_store.cpp's KeyName); this layer does
    // no normalization. The public C ABI (hkdfguard.cpp) lowercases and
    // validates `service` first, so names differing only in case resolve
    // to the same KEK. A caller that uses this API directly (as the tests
    // do for setup and cleanup) must pass an already-normalized `service`.
    //
    // kCurrentKeyId comes from wire_format.h: it is the one KeyId value
    // ParseWrappedDek accepts, and is reused here for the key name.

    struct ResolvedKek {
        ScopedNCryptProv provider;
        ScopedNCryptKey key;
        uint8_t provider_type = 0;
        uint32_t key_id = 0;
    };

    //
    // Reports whether the service's KEK already exists, per the effective
    // TPM/software policy. Never creates or modifies a key.
    //
    // Throws HkdfGuardError on failure (a genuine provider error, not the
    // key simply not existing).
    //
    bool KekExists(
        const std::wstring& service);

    //
    // Whether the service's version 1 KEK exists in the Platform Crypto
    // Provider, whatever the policy: false when the TPM can't be used.
    // Throws HkdfGuardError when the answer can't be had (access denied,
    // a provider error). For the lower-provider warning (reveal_core.cpp).
    //
    bool TpmKekExists(
        const std::wstring& service);

    //
    // Creates the KEK if missing, or verifies it if present.
    //
    // Responsibilities:
    //
    //   - Read and validate the machine key-use group policy
    //     (policy.h's LoadKeyUseGroupsPolicy + key_acl.h's
    //     ValidateKeyUseGroups) - before touching the key store, so a bad
    //     policy fails cleanly with HKDFGUARD_ERR_WIN_GROUP_INVALID and no key
    //   - Resolve effective TPM/software policy
    //   - Create KEK if missing
    //   - Apply ACLs (creation only - see hkdfguard.h)
    //   - Verify ACLs
    //   - Verify key properties
    //
    // Throws HkdfGuardError on failure.
    //
    void CreateKek(
        const std::wstring& service);

    //
    // Opens an existing KEK for wrap operations, after CreateKek() has
    // provisioned it. Never creates a key.
    //
    ResolvedKek OpenKekForWrap(
        const std::wstring& service);

    //
    // Opens an existing KEK for unwrap operations.
    //
    // Never creates a key.
    //
    ResolvedKek OpenKekForUnwrap(
        const std::wstring& service,
        uint8_t provider_type,
        uint32_t key_id);

    //
    // Test-only helper.
    //
    void DeleteKek(
        const std::wstring& service,
        uint8_t provider_type,
        uint32_t key_id);

} // namespace hkdfguard