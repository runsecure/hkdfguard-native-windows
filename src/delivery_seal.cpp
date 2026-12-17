#include "delivery_seal.h"

#include "../include/hkdfguard.h"
#include "delivery_crypto.h"
#include "handle_traits.h"  // ScopedBCryptKey
#include "hkdf_errors.h"
#include "reveal_staging.h" // Staging, kRevealStagingBytes
#include "secure_pages.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm>
#include <cstring>

namespace hkdfguard::delivery {
    namespace {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::optional<TestSealRandom> g_test_random;
#endif

        [[noreturn]] void Refuse(int32_t code, const std::string &message) {
            throw HkdfGuardError(code, message.c_str());
        }

        void Random(std::span<uint8_t> out) {
            if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, out.data(), static_cast<ULONG>(out.size()),
                                                BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
                Refuse(HKDFGUARD_ERR_CRYPTO_ERROR, "the OS random number generator failed");
            }
        }

        // As delivery_host.cpp's: wipes the stack CNG used below the caller.
        __declspec(noinline) void ScrubStack(int depth = 4) {
            volatile uint8_t region[12 * 1024];
            SecureZeroMemory(const_cast<uint8_t *>(region), sizeof(region));
            if (depth > 1) {
                ScrubStack(depth - 1);
            }
            region[0] = 0;
        }

        // One call's secrets: the shared secret, K and a signing seed, and
        // staging for CNG's key blobs and objects.
        class Secrets {
        public:
            Secrets()
                : pages_(SecurePages::Allocate(256 + 3 * kRevealStagingBytes, true)),
                  staging_(pages_.bytes().subspan(256, 3 * kRevealStagingBytes)) {}
            Secrets(const Secrets &) = delete;
            Secrets &operator=(const Secrets &) = delete;
            Secrets(Secrets &&) = delete;
            Secrets &operator=(Secrets &&) = delete;
            ~Secrets() = default;

            std::span<uint8_t, kSharedSecretLen> shared_secret() { return Fixed<kSharedSecretLen>(0); }
            std::span<uint8_t, 32> key() { return Fixed<32>(32); }
            std::span<uint8_t, kSignerSeedLen> seed() { return Fixed<kSignerSeedLen>(64); }
            Staging &staging() { return staging_; }

        private:
            template <size_t N>
            std::span<uint8_t, N> Fixed(size_t offset) {
                return std::span<uint8_t, N>(pages_.bytes().data() + offset, N);
            }
            SecurePages pages_;
            Staging staging_;
        };

        // AES-256-GCM of `plaintext` under `key` with the given nonce, the
        // key object in `staging`. (aes_gcm.h's AesGcmEncrypt draws its own
        // nonce; an envelope's is part of its header, chosen before.)
        void Encrypt(std::span<const uint8_t, 32> key, std::span<const uint8_t, kEnvelopeNonceLen> nonce,
                     std::span<const uint8_t> plaintext, std::span<const uint8_t> aad, Staging &staging,
                     std::span<uint8_t> ciphertext_out, std::span<uint8_t, kGcmTagLen> tag_out) {
            DWORD object_len = 0;
            ULONG got = 0;
            if (!BCRYPT_SUCCESS(BCryptGetProperty(BCRYPT_AES_GCM_ALG_HANDLE, BCRYPT_OBJECT_LENGTH,
                                                  reinterpret_cast<PUCHAR>(&object_len), sizeof(object_len), &got,
                                                  0))) {
                Refuse(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptGetProperty(AES object length) failed");
            }
            const Staging::Scope scope(staging);
            const std::span<uint8_t> object = staging.Take(object_len);
            ScopedBCryptKey aes;
            if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(BCRYPT_AES_GCM_ALG_HANDLE, aes.put(), object.data(),
                                                           static_cast<ULONG>(object.size()),
                                                           const_cast<PUCHAR>(key.data()), 32, 0))) {
                Refuse(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptGenerateSymmetricKey failed");
            }
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
            BCRYPT_INIT_AUTH_MODE_INFO(info);
            info.pbNonce = const_cast<PUCHAR>(nonce.data());
            info.cbNonce = static_cast<ULONG>(nonce.size());
            info.pbAuthData = const_cast<PUCHAR>(aad.data());
            info.cbAuthData = static_cast<ULONG>(aad.size());
            info.pbTag = tag_out.data();
            info.cbTag = static_cast<ULONG>(tag_out.size());
            ULONG written = 0;
            if (!BCRYPT_SUCCESS(BCryptEncrypt(aes.get(), const_cast<PUCHAR>(plaintext.data()),
                                              static_cast<ULONG>(plaintext.size()), &info, nullptr, 0,
                                              ciphertext_out.data(), static_cast<ULONG>(ciphertext_out.size()),
                                              &written, 0)) ||
                written != plaintext.size()) {
                Refuse(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptEncrypt failed");
            }
        }

        Envelope ParseUnsignedOrRefuse(std::span<const uint8_t> unsigned_envelope) {
            std::string why;
            std::optional<Envelope> parsed = ParseUnsignedEnvelope(unsigned_envelope, why);
            if (!parsed.has_value()) {
                Refuse(HKDFGUARD_ERR_ENVELOPE_MALFORMED, "this is not an unsigned delivery envelope: " + why);
            }
            return *parsed;
        }
    } // namespace

    std::vector<uint8_t> SealUnsigned(const SealRequest &request, std::span<const uint8_t, kDekLen> dek) {
        if (!EncapsulationKeyIsValid(request.encapsulation_key)) {
            Refuse(HKDFGUARD_ERR_INVALID_ARGUMENT,
                   "the encapsulation key is not a valid ML-KEM-1024 key (FIPS 203's encapsulation-key check)");
        }
        std::array<uint8_t, kEnvelopeIdLen> envelope_id{};
        std::array<uint8_t, kEnvelopeNonceLen> nonce{};
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_test_random.has_value()) {
            envelope_id = g_test_random->envelope_id;
            nonce = g_test_random->nonce;
        } else
#endif
        {
            Random(envelope_id);
            Random(nonce);
        }
        const std::array<uint8_t, kFingerprintLen> delivery_key_id = Sha256(request.encapsulation_key);
        std::vector<uint8_t> envelope;
        {
            Secrets secrets;
            std::array<uint8_t, kKemCiphertextLen> kem_ciphertext{};
            Encapsulate(request.encapsulation_key, secrets.shared_secret(), kem_ciphertext);
            HeaderFields fields{request.service,    delivery_key_id,      request.signer_pubkey, envelope_id,
                                request.created_at, request.expires_at, kem_ciphertext};
            envelope = WriteHeader(fields);
            DeriveEnvelopeKey(secrets.shared_secret(), envelope, secrets.staging(), secrets.key());
            SecureZeroMemory(secrets.shared_secret().data(), kSharedSecretLen);
            envelope.insert(envelope.end(), nonce.begin(), nonce.end());
            const std::vector<uint8_t> aad = envelope; // magic through nonce
            std::array<uint8_t, kDekLen> ciphertext{};
            std::array<uint8_t, kGcmTagLen> tag{};
            Encrypt(secrets.key(), nonce, dek, aad, secrets.staging(), ciphertext, tag);
            envelope.insert(envelope.end(), ciphertext.begin(), ciphertext.end());
            envelope.insert(envelope.end(), tag.begin(), tag.end());
        }
        ScrubStack();
        std::string why;
        if (!ParseUnsignedEnvelope(envelope, why).has_value()) {
            Refuse(HKDFGUARD_ERR_INTERNAL_ERROR, "the sealed envelope does not parse: " + why);
        }
        return envelope;
    }

    std::vector<uint8_t> SignEnvelope(std::span<const uint8_t> unsigned_envelope,
                                      std::span<const uint8_t, kSignerSeedLen> seed) {
        const Envelope parsed = ParseUnsignedOrRefuse(unsigned_envelope);
        std::vector<uint8_t> envelope(unsigned_envelope.begin(), unsigned_envelope.end());
        std::array<uint8_t, kSignatureLen> signature{};
        {
            Secrets secrets;
            std::array<uint8_t, kSignerPubkeyLen> pubkey{};
            SignerPubkeyFromSeed(seed, secrets.staging(), pubkey);
            if (!std::ranges::equal(pubkey, parsed.signer_pubkey())) {
                Refuse(HKDFGUARD_ERR_INVALID_ARGUMENT,
                       "the signing key is not the one whose public key the envelope names as its signer");
            }
            Sign(seed, BuildMessage(unsigned_envelope), secrets.staging(), signature);
        }
        ScrubStack();
        envelope.insert(envelope.end(), signature.begin(), signature.end());
        return envelope;
    }

    std::vector<uint8_t> AttachSignature(std::span<const uint8_t> unsigned_envelope,
                                         std::span<const uint8_t> signature) {
        const Envelope parsed = ParseUnsignedOrRefuse(unsigned_envelope);
        if (signature.size() != kSignatureLen) {
            Refuse(HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID,
                   "the signature is " + std::to_string(signature.size()) + " bytes; an ML-DSA-87 signature is " +
                       std::to_string(kSignatureLen));
        }
        if (!VerifySignature(parsed.signer_pubkey(), BuildMessage(unsigned_envelope), signature)) {
            Refuse(HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID,
                   "the signature does not verify over M under the envelope's signer key. The usual causes: the "
                   "signer used a non-empty context, signed something other than M or mu, or is not the key named "
                   "by --signer-public-key");
        }
        std::vector<uint8_t> envelope(unsigned_envelope.begin(), unsigned_envelope.end());
        envelope.insert(envelope.end(), signature.begin(), signature.end());
        return envelope;
    }

    std::vector<uint8_t> MessageOf(std::span<const uint8_t> unsigned_envelope) {
        (void)ParseUnsignedOrRefuse(unsigned_envelope);
        return BuildMessage(unsigned_envelope);
    }

    std::array<uint8_t, kMuLen> MuOf(std::span<const uint8_t> unsigned_envelope) {
        const Envelope parsed = ParseUnsignedOrRefuse(unsigned_envelope);
        return ComputeMu(parsed.signer_pubkey(), BuildMessage(unsigned_envelope));
    }

    void MakeSignerKey(std::span<uint8_t, kSignerSeedLen> seed_out, std::span<uint8_t, kSignerPubkeyLen> pubkey_out) {
        Random(seed_out);
        {
            Secrets secrets;
            SignerPubkeyFromSeed(seed_out, secrets.staging(), pubkey_out);
        }
        ScrubStack();
    }

    std::array<uint8_t, kSignerPubkeyLen> SignerPubkeyOf(std::span<const uint8_t, kSignerSeedLen> seed) {
        std::array<uint8_t, kSignerPubkeyLen> pubkey{};
        {
            Secrets secrets;
            SignerPubkeyFromSeed(seed, secrets.staging(), pubkey);
        }
        ScrubStack();
        return pubkey;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestSealRandom(std::optional<TestSealRandom> fixed) {
        g_test_random = fixed;
    }
#endif
} // namespace hkdfguard::delivery
