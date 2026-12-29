#pragma once

#include "handle_traits.h" // NCRYPT_KEY_HANDLE etc. (via bcrypt.h/ncrypt.h) and Scoped* RAII types
#include "secure_buffer.h" // SecureBuffer<N>
#include "sp800_108.h"     // kWrapLabel
#include "wire_format.h"   // kSaltLen, kPublicPointLen, kFingerprintLen
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace hkdfguard {
    class Staging;

    // Derives the 32-byte AES-256-GCM wrapping key for a payload, for wrap
    // and unwrap alike. The KDF matches the documented HkdfGuard
    // construction, but the authenticated bytes are this build's own (its
    // payload layout, and a KEK fingerprint over raw X || Y with no 0x04
    // prefix; see wire_format.h), so payloads are not interchangeable with
    // other platforms':
    //
    //   salt = authenticated[kSaltOffset .. +kSaltLen]      (the header's salt)
    //   H    = PayloadEcdhPoint(salt)                       (hash_to_curve.h)
    //   Z    = ECDH(KEK private key, H)                     (NCryptSecretAgreement)
    //   info = "hkdfguard-wrap-v1:" || u16le(len(service)) || service
    //          || authenticated
    //   wrapping key = HKDF-SHA512(salt, Z big-endian, info), first 32 bytes
    //
    // The info begins with `label` and a ':'. A wrapped secret's label is
    // version 2's, "hkdfguard-secret-v1/<name>" (sp800_108.h's
    // SecretWrapLabel), so in version 1 too a secret's key is never a DEK's
    // or another secret's.
    //
    // `authenticated` is the payload's header || KEK fingerprint
    // (BuildWrappedDekAuthenticated in wire_format.h) - every non-ciphertext
    // byte, which is also the AES-GCM associated data. So the service, the
    // version, the provider type, the KeyId, the salt and the KEK are all
    // bound into the key itself, not only checked by the tag. `service` is
    // the normalized service name.
    //
    // `kek_key` is the KEK opened on `provider` - the agreement runs inside
    // the TPM for a Platform Crypto Provider KEK, and it needs the KEK's
    // private key, which is what makes a payload unforgeable from the public
    // key (see wire_format.h). The salt is read from `authenticated` - the
    // caller's own copy, built once - so the point, HKDF's salt and its info
    // all see the same bytes even if a payload buffer is changed by another
    // thread. The shared secret and every intermediate buffer are wiped
    // before returning. The caller owns `wrapping_key_out`, the one copy of
    // the wrapping key.
    //
    // Every intermediate secret (Z, the HKDF PRK and T(1), CNG's HMAC hash
    // objects) is placed in `staging` and wiped before this returns; the
    // reveal path (reveal_core.h) passes a session's slab here. The
    // SecureBuffer overload runs the same code over a stack staging area,
    // for wrap and for the tests that derive a key directly.
    //
    // Throws HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR) if any step fails.
    void DeriveWrappingKey(
        NCRYPT_PROV_HANDLE provider,
        NCRYPT_KEY_HANDLE kek_key,
        const std::string &service,
        const std::vector<uint8_t> &authenticated,
        Staging &staging,
        std::span<uint8_t, 32> wrapping_key_out,
        std::string_view label = kWrapLabel);

    void DeriveWrappingKey(
        NCRYPT_PROV_HANDLE provider,
        NCRYPT_KEY_HANDLE kek_key,
        const std::string &service,
        const std::vector<uint8_t> &authenticated,
        SecureBuffer<32> &wrapping_key_out,
        std::string_view label = kWrapLabel);

    // Whether `pub` (raw X||Y, 64 bytes) is a genuine point on P-256, judged
    // by importing it through the Microsoft software provider
    // (BCryptImportKeyPair) - the fuzzed point-validation path, see
    // SecurityAssumptions.md. DeriveWrappingKey runs every
    // H(salt) through it before any KSP sees the point; exposed so tests can
    // exercise it directly. Throws HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR)
    // only if the provider itself can't be opened.
    bool IsValidP256Point(const uint8_t pub[kPublicPointLen]);

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only fault injection: while set, IsValidP256Point acts as if the
    // software ECDH provider could not be opened (BCryptOpenAlgorithmProvider
    // failing), so the resulting HKDFGUARD_ERR_CRYPTO_ERROR path of
    // DeriveWrappingKey can be tested. Like kek_store.h's SetTestTpmFaults:
    // compiled in only when HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE is defined
    // (tests/CMakeLists.txt, for test_roundtrip's own copy of this file),
    // never in HkdfGuard.dll; not thread-safe.
    void SetTestEcdhProviderFault(bool failOpen);
#endif

    // Computes the KEK fingerprint carried in every wrapped payload (see
    // wire_format.h's layout comment): SHA-256 over the KEK's public key as
    // raw X || Y (64 bytes - exporting the public part is always permitted,
    // independent of export policy). Writes kFingerprintLen bytes to `out`.
    // Used identically on wrap (to stamp the payload and bind it into the
    // AAD) and on unwrap (to check the payload against the KEK actually
    // opened, before any ECDH). Throws HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR)
    // if the export or the hash fails.
    void ComputeKekFingerprint(NCRYPT_KEY_HANDLE kek_key, uint8_t out[kFingerprintLen]);
} // namespace hkdfguard
