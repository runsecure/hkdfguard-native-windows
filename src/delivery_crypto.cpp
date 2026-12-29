#include "delivery_crypto.h"

#include "handle_traits.h"  // ScopedBCryptAlg, ScopedBCryptKey, ScopedBCryptHash
#include "hkdf_errors.h"
#include "reveal_staging.h" // Staging, HKDFGUARD_REVEAL_PROBE
#include "secure_buffer.h"  // SecureZero

#include <windows.h>
#include <bcrypt.h>

#if !defined(BCRYPT_MLKEM_ALGORITHM) || !defined(BCRYPT_MLDSA_ALGORITHM) || !defined(BCRYPT_SHAKE256_ALG_HANDLE)
#error "envelope delivery needs the Windows SDK 10.0.26100 or later (CNG ML-KEM, ML-DSA and SHAKE256)"
#endif

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string_view>

namespace hkdfguard::delivery {
    namespace {
        // BCryptEncapsulate and BCryptDecapsulate, as bcrypt.h declares them.
        using EncapsulateFn = NTSTATUS(WINAPI *)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, ULONG *, PUCHAR, ULONG, ULONG *,
                                                 ULONG);
        using DecapsulateFn = NTSTATUS(WINAPI *)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);

        // What the process's one probe found: the providers, kept open for
        // the life of the process (as the library keeps its own), and the
        // two resolved exports.
        struct Cng {
            bool supported = false;
            std::string why;
            BCRYPT_ALG_HANDLE mlkem = nullptr;
            BCRYPT_ALG_HANDLE mldsa = nullptr;
            BCRYPT_ALG_HANDLE hmac_sha256 = nullptr;
            EncapsulateFn encapsulate = nullptr;
            DecapsulateFn decapsulate = nullptr;
        };

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::mutex g_test_lock;
        std::optional<TestEncapsulation> g_test_encapsulation;
        std::optional<std::string> g_test_unsupported;
#endif

        std::string NtStatusText(NTSTATUS status) {
            char buffer[16];
            std::snprintf(buffer, sizeof(buffer), "0x%08lX", static_cast<unsigned long>(status));
            return buffer;
        }

        const Cng &Probe() {
            static const Cng cng = [] {
                Cng c;
                NTSTATUS status = BCryptOpenAlgorithmProvider(&c.mlkem, BCRYPT_MLKEM_ALGORITHM, nullptr, 0);
                if (!BCRYPT_SUCCESS(status)) {
                    c.why = "CNG has no ML-KEM (BCryptOpenAlgorithmProvider(\"ML-KEM\") returned " +
                            NtStatusText(status) + ")";
                    return c;
                }
                status = BCryptOpenAlgorithmProvider(&c.mldsa, BCRYPT_MLDSA_ALGORITHM, nullptr, 0);
                if (!BCRYPT_SUCCESS(status)) {
                    c.why = "CNG has no ML-DSA (BCryptOpenAlgorithmProvider(\"ML-DSA\") returned " +
                            NtStatusText(status) + ")";
                    return c;
                }
                status = BCryptOpenAlgorithmProvider(&c.hmac_sha256, BCRYPT_SHA256_ALGORITHM, nullptr,
                                                     BCRYPT_ALG_HANDLE_HMAC_FLAG);
                if (!BCRYPT_SUCCESS(status)) {
                    c.why = "CNG could not open HMAC-SHA-256 (" + NtStatusText(status) + ")";
                    return c;
                }
                HMODULE bcrypt = GetModuleHandleW(L"bcrypt.dll");
                if (bcrypt != nullptr) {
                    c.encapsulate = reinterpret_cast<EncapsulateFn>(
                        reinterpret_cast<void *>(GetProcAddress(bcrypt, "BCryptEncapsulate")));
                    c.decapsulate = reinterpret_cast<DecapsulateFn>(
                        reinterpret_cast<void *>(GetProcAddress(bcrypt, "BCryptDecapsulate")));
                }
                if (c.encapsulate == nullptr || c.decapsulate == nullptr) {
                    c.why = "bcrypt.dll does not export BCryptEncapsulate and BCryptDecapsulate";
                    return c;
                }
                uint8_t probe[64] = {};
                status = BCryptHash(BCRYPT_SHAKE256_ALG_HANDLE, nullptr, 0, probe, 1, probe, sizeof(probe));
                if (!BCRYPT_SUCCESS(status)) {
                    c.why = "CNG has no SHAKE256 (" + NtStatusText(status) + ")";
                    return c;
                }
                c.supported = true;
                return c;
            }();
            return cng;
        }

        // The CNG state, after RequireDeliverySupported.
        const Cng &Require() {
            RequireDeliverySupported();
            return Probe();
        }

        // A BCRYPT_PARAMETER_SET_KEY_BLOB - the header, the NUL-terminated
        // parameter set name, the key - built in `out`, which is exactly
        // BlobLen(parameter_set, key.size()) bytes.
        size_t BlobLen(const wchar_t *parameter_set, size_t key_len) {
            return sizeof(BCRYPT_PQDSA_KEY_BLOB) + (std::wstring_view(parameter_set).size() + 1) * sizeof(wchar_t) + key_len;
        }

        void BuildBlob(ULONG magic, const wchar_t *parameter_set, std::span<const uint8_t> key,
                       std::span<uint8_t> out) {
            const ULONG parameter_set_len = static_cast<ULONG>((std::wstring_view(parameter_set).size() + 1) * sizeof(wchar_t));
            BCRYPT_PQDSA_KEY_BLOB header{};
            header.dwMagic = magic;
            header.cbParameterSet = parameter_set_len;
            header.cbKey = static_cast<ULONG>(key.size());
            std::memcpy(out.data(), &header, sizeof(header));
            std::memcpy(out.data() + sizeof(header), parameter_set, parameter_set_len);
            std::memcpy(out.data() + sizeof(header) + parameter_set_len, key.data(), key.size());
        }

        // The key bytes of an exported BCRYPT_PARAMETER_SET_KEY_BLOB, after
        // checking that the header is self-consistent and the key is
        // `expected_len` bytes.
        std::span<const uint8_t> BlobKey(std::span<const uint8_t> blob, size_t expected_len) {
            if (blob.size() < sizeof(BCRYPT_PQDSA_KEY_BLOB)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "CNG exported a short key blob");
            }
            BCRYPT_PQDSA_KEY_BLOB header{};
            std::memcpy(&header, blob.data(), sizeof(header));
            if (header.cbKey != expected_len ||
                blob.size() != sizeof(header) + static_cast<size_t>(header.cbParameterSet) + header.cbKey) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "CNG exported an unexpected key blob");
            }
            return blob.subspan(sizeof(header) + header.cbParameterSet, header.cbKey);
        }

        std::vector<uint8_t> ExportPublic(BCRYPT_KEY_HANDLE key, const wchar_t *blob_type) {
            ULONG len = 0;
            NTSTATUS status = BCryptExportKey(key, nullptr, blob_type, nullptr, 0, &len, 0);
            if (!BCRYPT_SUCCESS(status) || len == 0) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptExportKey could not size a public key");
            }
            std::vector<uint8_t> blob(len);
            status = BCryptExportKey(key, nullptr, blob_type, blob.data(), len, &len, 0);
            if (!BCRYPT_SUCCESS(status)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptExportKey failed");
            }
            blob.resize(len);
            return blob;
        }

        // Imports the private key a seed derives, through a seed blob built
        // in `staging` (wiped as this returns: CNG copies what it needs).
        ScopedBCryptKey ImportSeed(BCRYPT_ALG_HANDLE alg, ULONG magic, const wchar_t *parameter_set,
                                   const wchar_t *blob_type, std::span<const uint8_t> seed, Staging &staging) {
            const Staging::Scope scope(staging);
            const std::span<uint8_t> blob = staging.Take(BlobLen(parameter_set, seed.size()));
            HKDFGUARD_REVEAL_PROBE(blob.data(), blob.size(), "seed key blob");
            BuildBlob(magic, parameter_set, seed, blob);
            ScopedBCryptKey key;
            const NTSTATUS status =
                BCryptImportKeyPair(alg, nullptr, blob_type, key.put(), blob.data(), static_cast<ULONG>(blob.size()), 0);
            if (!BCRYPT_SUCCESS(status)) {
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "CNG refused a key seed");
            }
            return key;
        }

        ScopedBCryptKey ImportEk(const Cng &cng, std::span<const uint8_t, kEkLen> ek) {
            std::vector<uint8_t> blob(BlobLen(BCRYPT_MLKEM_PARAMETER_SET_1024, kEkLen));
            BuildBlob(BCRYPT_MLKEM_PUBLIC_MAGIC, BCRYPT_MLKEM_PARAMETER_SET_1024, ek, blob);
            ScopedBCryptKey key;
            const NTSTATUS status = BCryptImportKeyPair(cng.mlkem, nullptr, BCRYPT_MLKEM_PUBLIC_BLOB, key.put(),
                                                        blob.data(), static_cast<ULONG>(blob.size()), 0);
            if (!BCRYPT_SUCCESS(status)) {
                return {};
            }
            return key;
        }

        ScopedBCryptKey ImportSignerPubkey(const Cng &cng, std::span<const uint8_t, kSignerPubkeyLen> pubkey) {
            std::vector<uint8_t> blob(BlobLen(BCRYPT_MLDSA_PARAMETER_SET_87, kSignerPubkeyLen));
            BuildBlob(BCRYPT_MLDSA_PUBLIC_MAGIC, BCRYPT_MLDSA_PARAMETER_SET_87, pubkey, blob);
            ScopedBCryptKey key;
            const NTSTATUS status = BCryptImportKeyPair(cng.mldsa, nullptr, BCRYPT_PQDSA_PUBLIC_BLOB, key.put(),
                                                        blob.data(), static_cast<ULONG>(blob.size()), 0);
            if (!BCRYPT_SUCCESS(status)) {
                return {};
            }
            return key;
        }

        bool Verify(std::span<const uint8_t, kSignerPubkeyLen> pubkey, std::span<const uint8_t> input,
                    std::span<const uint8_t> context, std::span<const uint8_t> signature, bool external_mu) {
            if (signature.size() != kSignatureLen) {
                return false;
            }
            const Cng &cng = Require();
            ScopedBCryptKey key = ImportSignerPubkey(cng, pubkey);
            if (!key) {
                return false;
            }
            // Pure ML-DSA: no pre-hash algorithm. The context is empty
            // except in the test that shows a non-empty one fails.
            BCRYPT_PQDSA_PADDING_INFO padding{const_cast<PUCHAR>(context.data()), static_cast<ULONG>(context.size()),
                                              nullptr};
            const NTSTATUS status = BCryptVerifySignature(
                key.get(), external_mu ? nullptr : &padding, const_cast<PUCHAR>(input.data()),
                static_cast<ULONG>(input.size()), const_cast<PUCHAR>(signature.data()),
                static_cast<ULONG>(signature.size()), external_mu ? BCRYPT_MLDSA_EXTERNAL_MU : BCRYPT_PAD_PQDSA);
            return BCRYPT_SUCCESS(status);
        }

        void SignInput(std::span<const uint8_t, kSignerSeedLen> seed, std::span<const uint8_t> input,
                       bool external_mu, Staging &staging, std::span<uint8_t, kSignatureLen> signature_out) {
            const Cng &cng = Require();
            ScopedBCryptKey key = ImportSeed(cng.mldsa, BCRYPT_MLDSA_PRIVATE_SEED_MAGIC, BCRYPT_MLDSA_PARAMETER_SET_87,
                                             BCRYPT_PQDSA_PRIVATE_SEED_BLOB, seed, staging);
            BCRYPT_PQDSA_PADDING_INFO padding{nullptr, 0, nullptr};
            ULONG got = 0;
            const NTSTATUS status = BCryptSignHash(
                key.get(), external_mu ? nullptr : &padding, const_cast<PUCHAR>(input.data()),
                static_cast<ULONG>(input.size()), signature_out.data(), static_cast<ULONG>(signature_out.size()), &got,
                external_mu ? BCRYPT_MLDSA_EXTERNAL_MU : BCRYPT_PAD_PQDSA);
            if (!BCRYPT_SUCCESS(status) || got != kSignatureLen) {
                SecureZero(signature_out.data(), signature_out.size());
                throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "ML-DSA-87 signing failed");
            }
        }
    } // namespace

    bool DeliverySupported(std::string *why) {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        {
            const std::scoped_lock lock(g_test_lock);
            if (g_test_unsupported) {
                if (why != nullptr) *why = *g_test_unsupported;
                return false;
            }
        }
#endif
        const Cng &cng = Probe();
        if (!cng.supported && why != nullptr) {
            *why = cng.why;
        }
        return cng.supported;
    }

    std::string DeliveryUnsupportedMessage() {
        std::string why;
        DeliverySupported(&why);
        return "this Windows cannot do envelope delivery: " + why +
               ". CNG has ML-KEM and ML-DSA from Windows 11 24H2 and Windows Server 2025 (with the November 2025 "
               "update); on earlier versions, deliver DEKs with --dek-stdin or --dek-file";
    }

    void RequireDeliverySupported() {
        if (!DeliverySupported()) {
            throw HkdfGuardError(HKDFGUARD_ERR_DELIVERY_UNSUPPORTED, DeliveryUnsupportedMessage().c_str());
        }
    }

    std::array<uint8_t, 32> Sha256(std::span<const uint8_t> data) {
        std::array<uint8_t, 32> out{};
        const NTSTATUS status = BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(data.data()),
                                           static_cast<ULONG>(data.size()), out.data(), static_cast<ULONG>(out.size()));
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "SHA-256 failed");
        }
        return out;
    }

    void Shake256(std::span<const uint8_t> data, std::span<uint8_t> out) {
        Require();
        const NTSTATUS status = BCryptHash(BCRYPT_SHAKE256_ALG_HANDLE, nullptr, 0, const_cast<PUCHAR>(data.data()),
                                           static_cast<ULONG>(data.size()), out.data(), static_cast<ULONG>(out.size()));
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "SHAKE256 failed");
        }
    }

    std::array<uint8_t, kMuLen> ComputeMu(std::span<const uint8_t, kSignerPubkeyLen> signer_pubkey,
                                          std::span<const uint8_t> message) {
        std::vector<uint8_t> input(64 + 2 + message.size());
        Shake256(signer_pubkey, std::span(input).first(64));
        input[64] = 0x00; // pure signing
        input[65] = 0x00; // the empty context's length
        std::copy(message.begin(), message.end(), input.begin() + 66);
        std::array<uint8_t, kMuLen> mu{};
        Shake256(input, mu);
        return mu;
    }

    void HmacSha256(std::span<const uint8_t, 32> key, std::span<const uint8_t> data, Staging &staging,
                    std::span<uint8_t, 32> out) {
        const Cng &cng = Require();
        ULONG object_len = 0;
        ULONG got = 0;
        NTSTATUS status = BCryptGetProperty(cng.hmac_sha256, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&object_len),
                                            sizeof(object_len), &got, 0);
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "query HMAC object length failed");
        }
        // The hash object holds key-derived state: in staging, given back
        // wiped when this scope ends - after the hash handle, declared below
        // it, is destroyed.
        const Staging::Scope scope(staging);
        const std::span<uint8_t> object = staging.Take(object_len);
        HKDFGUARD_REVEAL_PROBE(object.data(), object.size(), "HMAC-SHA-256 hash object");
        ScopedBCryptHash hash;
        status = BCryptCreateHash(cng.hmac_sha256, hash.put(), object.data(), object_len,
                                  const_cast<PUCHAR>(key.data()), static_cast<ULONG>(key.size()), 0);
        if (!BCRYPT_SUCCESS(status)) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptCreateHash(HMAC-SHA-256) failed");
        }
        status = BCryptHashData(hash.get(), const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), 0);
        if (BCRYPT_SUCCESS(status)) {
            status = BCryptFinishHash(hash.get(), out.data(), static_cast<ULONG>(out.size()), 0);
        }
        if (!BCRYPT_SUCCESS(status)) {
            SecureZero(out.data(), out.size());
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "HMAC-SHA-256 failed");
        }
    }

    void DeriveEnvelopeKey(std::span<const uint8_t, kSharedSecretLen> shared_secret, std::span<const uint8_t> header,
                           Staging &staging, std::span<uint8_t, 32> out) {
        HKDFGUARD_REVEAL_PROBE(out.data(), out.size(), "K");
        const std::array<uint8_t, 32> header_hash = Sha256(header);
        HmacSha256(shared_secret, EnvelopeKdfInput(KindOf(header), header_hash), staging, out);
    }

    bool EncapsulationKeyIsValid(std::span<const uint8_t, kEkLen> ek) {
        return static_cast<bool>(ImportEk(Require(), ek));
    }

    void EkFromSeed(std::span<const uint8_t, kKemSeedLen> seed, Staging &staging, std::span<uint8_t, kEkLen> ek_out) {
        const Cng &cng = Require();
        ScopedBCryptKey key = ImportSeed(cng.mlkem, BCRYPT_MLKEM_PRIVATE_SEED_MAGIC, BCRYPT_MLKEM_PARAMETER_SET_1024,
                                         BCRYPT_MLKEM_PRIVATE_SEED_BLOB, seed, staging);
        const std::vector<uint8_t> blob = ExportPublic(key.get(), BCRYPT_MLKEM_PUBLIC_BLOB);
        const std::span<const uint8_t> ek = BlobKey(blob, kEkLen);
        std::copy(ek.begin(), ek.end(), ek_out.begin());
    }

    void Encapsulate(std::span<const uint8_t, kEkLen> ek, std::span<uint8_t, kSharedSecretLen> ss_out,
                     std::span<uint8_t, kKemCiphertextLen> ct_out) {
        const Cng &cng = Require();
        HKDFGUARD_REVEAL_PROBE(ss_out.data(), ss_out.size(), "shared secret");
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        {
            const std::scoped_lock lock(g_test_lock);
            if (g_test_encapsulation) {
                std::copy(g_test_encapsulation->ciphertext.begin(), g_test_encapsulation->ciphertext.end(),
                          ct_out.begin());
                std::copy(g_test_encapsulation->shared_secret.begin(), g_test_encapsulation->shared_secret.end(),
                          ss_out.begin());
                return;
            }
        }
#endif
        ScopedBCryptKey key = ImportEk(cng, ek);
        if (!key) {
            throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT, "not a valid ML-KEM-1024 encapsulation key");
        }
        ULONG ss_len = 0;
        ULONG ct_len = 0;
        const NTSTATUS status = cng.encapsulate(key.get(), ss_out.data(), static_cast<ULONG>(ss_out.size()), &ss_len,
                                                ct_out.data(), static_cast<ULONG>(ct_out.size()), &ct_len, 0);
        if (!BCRYPT_SUCCESS(status) || ss_len != kSharedSecretLen || ct_len != kKemCiphertextLen) {
            SecureZero(ss_out.data(), ss_out.size());
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "ML-KEM-1024 encapsulation failed");
        }
    }

    bool DecapsulateWithSeed(std::span<const uint8_t, kKemSeedLen> seed,
                             std::span<const uint8_t, kEkLen> expected_ek,
                             std::span<const uint8_t, kKemCiphertextLen> ct, Staging &staging,
                             std::span<uint8_t, kSharedSecretLen> ss_out) {
        const Cng &cng = Require();
        HKDFGUARD_REVEAL_PROBE(ss_out.data(), ss_out.size(), "shared secret");
        ScopedBCryptKey key = ImportSeed(cng.mlkem, BCRYPT_MLKEM_PRIVATE_SEED_MAGIC, BCRYPT_MLKEM_PARAMETER_SET_1024,
                                         BCRYPT_MLKEM_PRIVATE_SEED_BLOB, seed, staging);
        // Spec section 5.2: the seed must derive the encapsulation key the
        // file carries in the clear - the one every check before this one
        // (the envelope's delivery key ID) was judged against.
        const std::vector<uint8_t> blob = ExportPublic(key.get(), BCRYPT_MLKEM_PUBLIC_BLOB);
        const std::span<const uint8_t> derived = BlobKey(blob, kEkLen);
        if (!std::equal(derived.begin(), derived.end(), expected_ek.begin())) {
            return false;
        }
        ULONG got = 0;
        const NTSTATUS status = cng.decapsulate(key.get(), const_cast<PUCHAR>(ct.data()), static_cast<ULONG>(ct.size()),
                                                ss_out.data(), static_cast<ULONG>(ss_out.size()), &got, 0);
        if (!BCRYPT_SUCCESS(status) || got != kSharedSecretLen) {
            SecureZero(ss_out.data(), ss_out.size());
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "ML-KEM-1024 decapsulation failed");
        }
        return true;
    }

    bool VerifySignature(std::span<const uint8_t, kSignerPubkeyLen> pubkey, std::span<const uint8_t> message,
                         std::span<const uint8_t> signature) {
        return Verify(pubkey, message, {}, signature, false);
    }

    void SignerPubkeyFromSeed(std::span<const uint8_t, kSignerSeedLen> seed, Staging &staging,
                              std::span<uint8_t, kSignerPubkeyLen> pubkey_out) {
        const Cng &cng = Require();
        ScopedBCryptKey key = ImportSeed(cng.mldsa, BCRYPT_MLDSA_PRIVATE_SEED_MAGIC, BCRYPT_MLDSA_PARAMETER_SET_87,
                                         BCRYPT_PQDSA_PRIVATE_SEED_BLOB, seed, staging);
        const std::vector<uint8_t> blob = ExportPublic(key.get(), BCRYPT_PQDSA_PUBLIC_BLOB);
        const std::span<const uint8_t> pubkey = BlobKey(blob, kSignerPubkeyLen);
        std::copy(pubkey.begin(), pubkey.end(), pubkey_out.begin());
    }

    void Sign(std::span<const uint8_t, kSignerSeedLen> seed, std::span<const uint8_t> message, Staging &staging,
              std::span<uint8_t, kSignatureLen> signature_out) {
        SignInput(seed, message, false, staging, signature_out);
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    bool VerifySignatureWithContext(std::span<const uint8_t, kSignerPubkeyLen> pubkey,
                                    std::span<const uint8_t> message, std::span<const uint8_t> context,
                                    std::span<const uint8_t> signature) {
        return Verify(pubkey, message, context, signature, false);
    }

    void SignMu(std::span<const uint8_t, kSignerSeedLen> seed, std::span<const uint8_t, kMuLen> mu, Staging &staging,
                std::span<uint8_t, kSignatureLen> signature_out) {
        SignInput(seed, mu, true, staging, signature_out);
    }

    void SetTestEncapsulation(std::optional<TestEncapsulation> fixed) {
        const std::scoped_lock lock(g_test_lock);
        g_test_encapsulation = std::move(fixed);
    }

    void SetTestDeliveryUnsupported(std::optional<std::string> why) {
        const std::scoped_lock lock(g_test_lock);
        g_test_unsupported = std::move(why);
    }
#endif
} // namespace hkdfguard::delivery

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(delivery_crypto)
#endif
