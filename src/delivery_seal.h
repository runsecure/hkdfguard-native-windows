#pragma once

// The pipeline side of envelope delivery (docs/specs/dek-delivery-v1.md
// sections 8.4 to 8.7): sealing a DEK into an envelope, M and mu, signing,
// attaching a signature made elsewhere, and making a signer key. Pure: no
// policy, no provider, no file - hkdfguard.exe's commands read and write
// the files, and these run on any machine where CNG has ML-KEM and ML-DSA.
//
// Secrets - the shared secret, K, a signing seed - are held in a
// SecurePages mapping made for the call (section 7.2), and the stack CNG
// used is wiped after each call that handled one.

#include "delivery_format.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace hkdfguard::delivery {
    // What seal-dek puts in an envelope besides the DEK.
    struct SealRequest {
        std::string service; // valid and normalized
        std::array<uint8_t, kEkLen> encapsulation_key{};
        std::array<uint8_t, kSignerPubkeyLen> signer_pubkey{};
        uint64_t created_at = 0;
        uint64_t expires_at = 0;
    };

    // The unsigned envelope sealing `dek` (section 4): an encapsulation to
    // the delivery key, K, and the DEK under AES-256-GCM, with envelope_id
    // and the nonce from the OS random number generator. Throws
    // HKDFGUARD_ERR_INVALID_ARGUMENT for an encapsulation key CNG refuses.
    std::vector<uint8_t> SealUnsigned(const SealRequest &request, std::span<const uint8_t, kDekLen> dek);

    // The envelope: `unsigned_envelope` signed with the signing key `seed`
    // derives. The seed must derive the envelope's signer_pubkey
    // (HKDFGUARD_ERR_INVALID_ARGUMENT otherwise).
    std::vector<uint8_t> SignEnvelope(std::span<const uint8_t> unsigned_envelope,
                                      std::span<const uint8_t, kSignerSeedLen> seed);

    // attach-signature: parses `unsigned_envelope`, verifies `signature`
    // over M against its signer_pubkey, and only then returns the envelope.
    // HKDFGUARD_ERR_ENVELOPE_MALFORMED or ENVELOPE_SIGNATURE_INVALID.
    std::vector<uint8_t> AttachSignature(std::span<const uint8_t> unsigned_envelope,
                                         std::span<const uint8_t> signature);

    // M and mu of an unsigned envelope (section 4.3).
    std::vector<uint8_t> MessageOf(std::span<const uint8_t> unsigned_envelope);
    std::array<uint8_t, kMuLen> MuOf(std::span<const uint8_t> unsigned_envelope);

    // signer-key create: a new signing key - its 32-byte FIPS 204 seed into
    // `seed_out` (the caller's protected memory) - and its public key.
    void MakeSignerKey(std::span<uint8_t, kSignerSeedLen> seed_out, std::span<uint8_t, kSignerPubkeyLen> pubkey_out);

    // The public key a signing seed derives.
    std::array<uint8_t, kSignerPubkeyLen> SignerPubkeyOf(std::span<const uint8_t, kSignerSeedLen> seed);

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seam (spec section 12.2 test 1): the envelope_id and nonce
    // of the next seals, instead of random ones. std::nullopt clears it.
    struct TestSealRandom {
        std::array<uint8_t, kEnvelopeIdLen> envelope_id;
        std::array<uint8_t, kEnvelopeNonceLen> nonce;
    };
    void SetTestSealRandom(std::optional<TestSealRandom> fixed);
#endif
} // namespace hkdfguard::delivery
