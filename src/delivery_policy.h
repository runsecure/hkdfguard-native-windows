#pragma once

// Envelope delivery's machine policy (docs/specs/dek-delivery-v1.md
// section 6; docs/specs/dek-delivery-v1-windows.md section 3): the
// Windows form of Linux's [delivery] table, under
// HKLM\Software\Policies\HkdfGuard:
//
//   DeliveryKeyDir                     REG_SZ     the delivery directory;
//                                                 default %ProgramFiles%\HkdfGuard\Delivery
//   DeliveryMaxEnvelopeLifetimeSeconds REG_DWORD  60..86400, default 3600 (T):
//                                                 the age from which an envelope or
//                                                 a sealed secret is refused,
//                                                 whatever its own expiry
//   DeliveryClockSkewSeconds           REG_DWORD  0..3600, default 300 (S)
//   RequireSignedDelivery              REG_DWORD 0 or 1 (1: every service),
//                                      or REG_MULTI_SZ of service names;
//                                      default: none
//   DeliveryRequireSignedSecrets       the same two forms, for `protect`:
//                                      services that take no plaintext
//                                      secret; default: none
//   PinnedSigners\<service>            REG_MULTI_SZ, 1 to 16 signer
//                                      fingerprints (64 hex characters)
//
// Read by hkdfguard.exe only - the delivery code is compiled into the
// tool, never into HkdfGuard.dll, and no C function consults any of it
// (spec R2, R6). Read once per command, fresh each time, so a pin added or
// removed takes effect at the next wrap.
//
// Every rule of spec section 6 makes the whole delivery policy invalid
// (HKDFGUARD_ERR_POLICY_INVALID, event 2004) with a message naming the
// value and the service; on Windows that fails every delivery-key command
// and every `wrap` and `protect`, plaintext included, until it is fixed. Values the
// rules do not cover (KeyStoragePolicy, Session*) keep their own handling.
//
// The key is shared with those values, so a name that neither this file nor
// policy.h knows breaks rule 1 (an unknown key): a misspelled
// RequireSignedDelivery would otherwise look set and require nothing.

#include "delivery_format.h" // kFingerprintLen

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

namespace hkdfguard::delivery {
    inline constexpr uint32_t kDefaultMaxEnvelopeLifetimeSeconds = 3600;
    inline constexpr uint32_t kMinMaxEnvelopeLifetimeSeconds = 60;
    inline constexpr uint32_t kMaxMaxEnvelopeLifetimeSeconds = 86400;
    inline constexpr uint32_t kDefaultClockSkewSeconds = 300;
    inline constexpr uint32_t kMaxClockSkewSeconds = 3600;
    inline constexpr size_t kMaxPinnedSignersPerService = 16;

    using Fingerprint = std::array<uint8_t, kFingerprintLen>;

    // The validated policy.
    struct DeliveryPolicy {
        std::wstring key_dir; // absolute, on a local drive
        // The age limit (delivery_format.h's TimeProblem), not a limit on the
        // lifetime an envelope claims.
        uint32_t max_envelope_lifetime_seconds = kDefaultMaxEnvelopeLifetimeSeconds;
        uint32_t clock_skew_seconds = kDefaultClockSkewSeconds;
        bool require_all = false;                  // RequireSignedDelivery = 1
        std::vector<std::string> require_services; // the REG_MULTI_SZ form, normalized
        bool require_all_secrets = false;                 // DeliveryRequireSignedSecrets = 1
        std::vector<std::string> require_secret_services; // its REG_MULTI_SZ form, normalized
        std::map<std::string, std::vector<Fingerprint>> pinned_signers; // by normalized service

        DeliveryPolicy() = default;
        ~DeliveryPolicy() = default;
        DeliveryPolicy(const DeliveryPolicy &) = default;
        DeliveryPolicy &operator=(const DeliveryPolicy &) = default;
        // noexcept: moving the map can only fail allocating its sentinel
        // node, and a process out of memory for that is ended.
        DeliveryPolicy(DeliveryPolicy &&) noexcept = default;
        DeliveryPolicy &operator=(DeliveryPolicy &&) noexcept = default;

        // Whether `service` (normalized) may not be given a plaintext DEK.
        [[nodiscard]] bool RequiresSignedDelivery(const std::string &service) const;
        // Whether `service` (normalized) may not be given a plaintext secret.
        [[nodiscard]] bool RequiresSignedSecrets(const std::string &service) const;
        // The signers pinned for `service` (normalized); empty if none.
        [[nodiscard]] const std::vector<Fingerprint> &PinnedSigners(const std::string &service) const;
    };

    // One registry value as read: its REG_* type and its bytes.
    struct RegistryValue {
        unsigned long type = 0;
        std::vector<uint8_t> data;

        static RegistryValue Dword(uint32_t value);
        static RegistryValue String(const std::wstring &value);
        static RegistryValue MultiString(const std::vector<std::wstring> &values);
    };

    // The raw values, before any rule is applied: what LoadDeliveryPolicy
    // reads, and what a test hands ValidateDeliveryPolicy directly.
    struct DeliveryPolicyValues {
        bool policy_key_unreadable = false; // the policy key exists but could not be opened or read
        std::vector<std::wstring> unknown_names; // UnknownPolicyNames of what the policy key holds
        std::optional<RegistryValue> key_dir;
        std::optional<RegistryValue> max_envelope_lifetime_seconds;
        std::optional<RegistryValue> clock_skew_seconds;
        std::optional<RegistryValue> require_signed_delivery;
        std::optional<RegistryValue> require_signed_secrets;
        bool pinned_signers_unreadable = false; // the PinnedSigners subkey exists but could not be read
        std::vector<std::pair<std::wstring, RegistryValue>> pinned_signers; // value name, value
    };

    // Whether envelope delivery can work on this host, for rule 6: CNG has
    // ML-KEM and ML-DSA (delivery_crypto.h), and the payload version is 2
    // (a delivery key's seed is sealed under the version 2 KEK). `why` is
    // the reason when it cannot.
    struct DeliveryCapability {
        bool possible = true;
        std::string why;
    };

    // Applies every rule of spec section 6 to `values`, with no registry
    // I/O. `default_key_dir` is used when DeliveryKeyDir is absent. Throws
    // HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID) naming the value and,
    // where there is one, the service.
    DeliveryPolicy ValidateDeliveryPolicy(const DeliveryPolicyValues &values, const DeliveryCapability &capability,
                                          const std::wstring &default_key_dir);

    // Those of the policy key's value names and subkey names that no part of
    // the policy has, as a message shows them: a subkey ends in '\', and the
    // key's unnamed value is "(Default)". Names compare ignoring case, as the
    // registry's do. No registry I/O.
    std::vector<std::wstring> UnknownPolicyNames(const std::vector<std::wstring> &value_names,
                                                 const std::vector<std::wstring> &subkey_names);

    // Reads the values from the registry. Never throws for a value's
    // contents (that is ValidateDeliveryPolicy's job); an unreadable key is
    // recorded, not thrown.
    DeliveryPolicyValues ReadDeliveryPolicyValues();

    // %ProgramFiles%\HkdfGuard\Delivery, from the known folder (never the
    // environment, which the caller controls).
    std::wstring DefaultDeliveryKeyDir();

    // The delivery directory in force: DeliveryKeyDir, validated on its
    // own (a policy that is invalid for any other reason doesn't stop it),
    // else DefaultDeliveryKeyDir(). Both come from what only an
    // administrator can change. Throws HkdfGuardError
    // (HKDFGUARD_ERR_POLICY_INVALID) for an invalid DeliveryKeyDir.
    std::wstring EffectiveDeliveryKeyDir();

    // This host's capability: DeliverySupported() and the payload version.
    // A ClassicalMode value that is itself invalid is reported by the
    // callers that read it, not here: it counts as "not possible".
    DeliveryCapability CurrentDeliveryCapability();

    // ReadDeliveryPolicyValues, validated against CurrentDeliveryCapability.
    DeliveryPolicy LoadDeliveryPolicy();

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seam: LoadDeliveryPolicy validates these values instead of
    // the registry's while set. std::nullopt clears it.
    void SetTestDeliveryPolicyValues(std::optional<DeliveryPolicyValues> values);
#endif
} // namespace hkdfguard::delivery
