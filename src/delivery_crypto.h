#pragma once

// Envelope delivery's cryptography, all of it the operating system's CNG
// (docs/adr/0004-signed-ml-kem-dek-delivery.md section 7: macOS and Windows
// use the OS's implementation, and nothing is vendored): ML-KEM-1024
// (FIPS 203), ML-DSA-87 (FIPS 204, pure, empty context), SHA-256,
// SHAKE256 and HMAC-SHA-256.
//
// CNG has ML-KEM and ML-DSA from Windows 11 24H2 and Windows Server 2025
// (the November 2025 update). Older Windows has neither, and envelope
// delivery is unsupported there: RequireDeliverySupported says so with
// HKDFGUARD_ERR_DELIVERY_UNSUPPORTED. BCryptEncapsulate and
// BCryptDecapsulate are new exports of bcrypt.dll, so they are resolved
// when first used rather than imported: imported, they would stop
// hkdfguard.exe from loading at all on Windows Server 2022, where
// plaintext delivery must keep working.
//
// Secrets - seeds, the shared secret, K - are only ever written to buffers
// the caller passes, which the host procedure keeps in its SecurePages
// mapping (docs/specs/dek-delivery-v1-windows.md section 4). The key blobs
// that carry a seed into CNG are built in caller-supplied staging, too.
// What CNG itself holds - the expanded ML-KEM decapsulation key and the
// ML-DSA signing key inside their key objects - lives in memory CNG
// allocates, and is wiped by CNG when the key handle is destroyed, which
// these functions do before returning.

#include "delivery_format.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace hkdfguard {
    class Staging;
}

namespace hkdfguard::delivery {
    // Whether this OS can do envelope delivery: CNG opens ML-KEM and
    // ML-DSA, bcrypt.dll exports BCryptEncapsulate and BCryptDecapsulate,
    // and SHAKE256 hashes. Probed once per process. With `why` set to the
    // reason when not.
    bool DeliverySupported(std::string *why = nullptr);

    // Throws HkdfGuardError(HKDFGUARD_ERR_DELIVERY_UNSUPPORTED) with the
    // operator's message when DeliverySupported() is false.
    void RequireDeliverySupported();

    // The OS's version-specific sentence for DELIVERY_UNSUPPORTED.
    std::string DeliveryUnsupportedMessage();

    // ---- Hashes ---------------------------------------------------------

    std::array<uint8_t, 32> Sha256(std::span<const uint8_t> data);

    // `out.size()` bytes of SHAKE256(data).
    void Shake256(std::span<const uint8_t> data, std::span<uint8_t> out);

    // mu = SHAKE256(SHAKE256(signer_pubkey, 64) || 0x00 || 0x00 || M, 64):
    // the message representative FIPS 204 derives for pure signing with an
    // empty context (section 4.3). Public.
    std::array<uint8_t, kMuLen> ComputeMu(std::span<const uint8_t, kSignerPubkeyLen> signer_pubkey,
                                          std::span<const uint8_t> message);

    // HMAC-SHA-256(key, data) into `out`. CNG's hash object - its keyed
    // state - is placed in `staging` and wiped before this returns.
    void HmacSha256(std::span<const uint8_t, 32> key, std::span<const uint8_t> data, Staging &staging,
                    std::span<uint8_t, 32> out);

    // K = HMAC-SHA-256(ss, EnvelopeKdfInput(SHA-256(header))) (section 4.2),
    // under the label of the format `header` starts as (KindOf): an
    // envelope's or a sealed secret's.
    void DeriveEnvelopeKey(std::span<const uint8_t, kSharedSecretLen> shared_secret, std::span<const uint8_t> header,
                           Staging &staging, std::span<uint8_t, 32> out);

    // ---- ML-KEM-1024 ----------------------------------------------------

    // Whether `ek` is an encapsulation key CNG accepts: FIPS 203's
    // encapsulation-key check (every coefficient reduced mod q) is part of
    // CNG's import.
    bool EncapsulationKeyIsValid(std::span<const uint8_t, kEkLen> ek);

    // The encapsulation key a 64-byte seed (d || z) derives. The seed's key
    // blob is built in `staging`.
    void EkFromSeed(std::span<const uint8_t, kKemSeedLen> seed, Staging &staging, std::span<uint8_t, kEkLen> ek_out);

    // Encapsulates to `ek`: the shared secret into `ss_out`, the ciphertext
    // into `ct_out`. Throws HKDFGUARD_ERR_INVALID_ARGUMENT for an `ek` CNG
    // refuses.
    void Encapsulate(std::span<const uint8_t, kEkLen> ek, std::span<uint8_t, kSharedSecretLen> ss_out,
                     std::span<uint8_t, kKemCiphertextLen> ct_out);

    // Derives the key pair from `seed`, checks that its encapsulation key is
    // `expected_ek` (spec section 5.2: a mismatch returns false and nothing
    // is decapsulated), and decapsulates `ct` into `ss_out`. ML-KEM rejects
    // implicitly: a damaged ciphertext gives a wrong shared secret, never
    // an error. The seed's key blob and the derived ek are in `staging`.
    bool DecapsulateWithSeed(std::span<const uint8_t, kKemSeedLen> seed,
                             std::span<const uint8_t, kEkLen> expected_ek,
                             std::span<const uint8_t, kKemCiphertextLen> ct, Staging &staging,
                             std::span<uint8_t, kSharedSecretLen> ss_out);

    // ---- ML-DSA-87 ------------------------------------------------------

    // Pure ML-DSA-87 verification of `signature` over `message` with an
    // empty FIPS 204 context. False for a key CNG refuses, too.
    bool VerifySignature(std::span<const uint8_t, kSignerPubkeyLen> pubkey, std::span<const uint8_t> message,
                         std::span<const uint8_t> signature);

    // The public key a 32-byte FIPS 204 seed derives; the seed's key blob
    // is built in `staging`.
    void SignerPubkeyFromSeed(std::span<const uint8_t, kSignerSeedLen> seed, Staging &staging,
                              std::span<uint8_t, kSignerPubkeyLen> pubkey_out);

    // Hedged (randomized) pure ML-DSA-87 signature of `message`, empty
    // context, with the key `seed` derives. CNG has no deterministic
    // variant, so a signature is never reproducible byte for byte; the
    // vectors' signatures are verified instead (spec section 12.2).
    void Sign(std::span<const uint8_t, kSignerSeedLen> seed, std::span<const uint8_t> message, Staging &staging,
              std::span<uint8_t, kSignatureLen> signature_out);

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only: verification with a non-empty context (spec section 12.2
    // test 4), and over an externally supplied mu, and signing mu - an
    // external signer's two ways in.
    bool VerifySignatureWithContext(std::span<const uint8_t, kSignerPubkeyLen> pubkey,
                                    std::span<const uint8_t> message, std::span<const uint8_t> context,
                                    std::span<const uint8_t> signature);
    void SignMu(std::span<const uint8_t, kSignerSeedLen> seed, std::span<const uint8_t, kMuLen> mu, Staging &staging,
                std::span<uint8_t, kSignatureLen> signature_out);

    // Test-only seam (spec section 12.2 test 1): CNG takes no encapsulation
    // randomness, so the vectors' kem_ciphertext and shared secret are
    // substituted for the next encapsulations while set. std::nullopt
    // clears it.
    struct TestEncapsulation {
        std::array<uint8_t, kKemCiphertextLen> ciphertext;
        std::array<uint8_t, kSharedSecretLen> shared_secret;
    };
    void SetTestEncapsulation(std::optional<TestEncapsulation> fixed);

    // Test-only seam: makes DeliverySupported() report false, with `why`,
    // so DELIVERY_UNSUPPORTED can be tested on a host that has ML-KEM.
    void SetTestDeliveryUnsupported(std::optional<std::string> why);
#endif
} // namespace hkdfguard::delivery
