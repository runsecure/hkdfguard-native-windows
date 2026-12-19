#include "aead_format.h"

#include "../include/hkdfguard.h"
#include "handle_traits.h"   // ScopedBCryptAlg, ScopedBCryptHash
#include "hkdf_errors.h"
#include "reveal_staging.h"  // Staging, HKDFGUARD_REVEAL_PROBE
#include "sp800_108.h"       // Sp800108Block

#include <algorithm> // std::copy
#include <atomic>
#include <utility> // std::in_range

static_assert(hkdfguard::aead::kOverhead == HKDFGUARD_AEAD_OVERHEAD);

namespace hkdfguard::aead {
    namespace {
        // CNG's tag-mismatch NTSTATUS (ntstatus.h conflicts with windows.h).
        constexpr NTSTATUS kStatusAuthTagMismatch = static_cast<NTSTATUS>(0xC000A002L);

        // The providers this file uses, opened once per process. Never
        // closed: sessions hold keys made from them for the life of the
        // process, and nothing may run at DLL detach (spec 5.10).
        struct Providers {
            BCRYPT_ALG_HANDLE aes = nullptr;
            BCRYPT_ALG_HANDLE chacha = nullptr;
            BCRYPT_ALG_HANDLE hmac_sha256 = nullptr;
            ULONG aes_object_len = 0;
            ULONG chacha_object_len = 0;
            ULONG hmac_object_len = 0;
        };

        ULONG ObjectLength(BCRYPT_ALG_HANDLE alg) noexcept {
            DWORD len = 0;
            ULONG got = 0;
            if (alg == nullptr ||
                !BCRYPT_SUCCESS(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&len),
                                                  sizeof(len), &got, 0))) {
                return 0;
            }
            return len;
        }

        Providers OpenProviders() noexcept {
            Providers p;
            if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&p.aes, BCRYPT_AES_ALGORITHM, nullptr, 0))) {
                if (!BCRYPT_SUCCESS(BCryptSetProperty(
                        p.aes, BCRYPT_CHAINING_MODE,
                        reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_GCM)),
                        sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) {
                    BCryptCloseAlgorithmProvider(p.aes, 0);
                    p.aes = nullptr;
                }
            } else {
                p.aes = nullptr;
            }
#ifdef BCRYPT_CHACHA20_POLY1305_ALGORITHM
            if (!BCRYPT_SUCCESS(
                    BCryptOpenAlgorithmProvider(&p.chacha, BCRYPT_CHACHA20_POLY1305_ALGORITHM, nullptr, 0))) {
                p.chacha = nullptr;
            }
#else
#error "This Windows SDK lacks BCRYPT_CHACHA20_POLY1305_ALGORITHM; build with SDK 10.0.22000 or later."
#endif
            if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&p.hmac_sha256, BCRYPT_SHA256_ALGORITHM, nullptr,
                                                            BCRYPT_ALG_HANDLE_HMAC_FLAG))) {
                p.hmac_sha256 = nullptr;
            }
            p.aes_object_len = ObjectLength(p.aes);
            p.chacha_object_len = ObjectLength(p.chacha);
            p.hmac_object_len = ObjectLength(p.hmac_sha256);
            if (p.aes_object_len == 0) {
                p.aes = nullptr; // unusable: every AES call reports CRYPTO_ERROR
            }
            if (p.chacha_object_len == 0) {
                p.chacha = nullptr;
            }
            if (p.hmac_object_len == 0) {
                p.hmac_sha256 = nullptr;
            }
            return p;
        }

        const Providers &GetProviders() noexcept {
            static const Providers providers = OpenProviders(); // thread-safe one-time init
            return providers;
        }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        SRWLOCK g_test_nonce_lock = SRWLOCK_INIT;
        std::optional<std::array<uint8_t, kNonceLen>> g_test_nonce;
        std::atomic<bool> g_test_chacha_unavailable{false};
#endif

        ULONG ToUlong(size_t n) {
            if (!std::in_range<ULONG>(n)) {
                throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "AEAD buffer too large for CNG");
            }
            return static_cast<ULONG>(n);
        }

        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO AuthInfo(std::span<const uint8_t, kNonceLen> nonce,
                                                       std::span<const uint8_t> aad, uint8_t *tag) {
            BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
            BCRYPT_INIT_AUTH_MODE_INFO(info);
            info.pbNonce = const_cast<PUCHAR>(nonce.data());
            info.cbNonce = static_cast<ULONG>(kNonceLen);
            info.pbTag = tag;
            info.cbTag = static_cast<ULONG>(kTagLen);
            info.pbAuthData = aad.empty() ? nullptr : const_cast<PUCHAR>(aad.data());
            info.cbAuthData = ToUlong(aad.size());
            return info;
        }
    } // namespace

    std::vector<uint8_t> KChachaBlock() {
        const uint8_t context = static_cast<uint8_t>(HKDFGUARD_AEAD_CHACHA20_POLY1305);
        return Sp800108Block(1, kAeadLabel, &context, 1);
    }

    void HmacSha256(Staging &staging, std::span<const uint8_t> key, std::span<const uint8_t> message,
                    std::span<uint8_t, 32> out) {
        const Providers &p = GetProviders();
        if (p.hmac_sha256 == nullptr) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "HMAC-SHA-256 provider unavailable");
        }
        // The hash object holds the keyed HMAC state: taken from staging,
        // wiped by the scope after the hash is destroyed (declared first).
        const Staging::Scope scope(staging);
        const std::span<uint8_t> object = staging.Take(p.hmac_object_len);
        HKDFGUARD_REVEAL_PROBE(object.data(), object.size(), "HMAC-SHA-256 hash object");
        ScopedBCryptHash hash;
        if (!BCRYPT_SUCCESS(BCryptCreateHash(p.hmac_sha256, hash.put(), object.data(), p.hmac_object_len,
                                             const_cast<PUCHAR>(key.data()), ToUlong(key.size()), 0))) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptCreateHash(HMAC-SHA-256) failed");
        }
        if (!message.empty() &&
            !BCRYPT_SUCCESS(BCryptHashData(hash.get(), const_cast<PUCHAR>(message.data()), ToUlong(message.size()), 0))) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptHashData failed");
        }
        if (!BCRYPT_SUCCESS(BCryptFinishHash(hash.get(), out.data(), static_cast<ULONG>(out.size()), 0))) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptFinishHash failed");
        }
    }

    void DeriveKChacha(Staging &staging, std::span<const uint8_t, kKeyLen> dek, std::span<uint8_t, kKeyLen> out) {
        const std::vector<uint8_t> block = KChachaBlock(); // public
        HKDFGUARD_REVEAL_PROBE(out.data(), out.size(), "K_chacha");
        HmacSha256(staging, dek, block, out);
    }

    bool AlgorithmAvailable(int algorithm) noexcept {
        const Providers &p = GetProviders();
        switch (algorithm) {
            case HKDFGUARD_AEAD_AES_256_GCM:
                return true; // a broken AES provider is CRYPTO_ERROR at use, not "unsupported"
            case HKDFGUARD_AEAD_CHACHA20_POLY1305:
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
                if (g_test_chacha_unavailable.load()) {
                    return false;
                }
#endif
                return p.chacha != nullptr;
            default:
                return false;
        }
    }

    ULONG KeyObjectLength(int algorithm) {
        const Providers &p = GetProviders();
        const ULONG len = algorithm == HKDFGUARD_AEAD_CHACHA20_POLY1305 ? p.chacha_object_len : p.aes_object_len;
        if (len == 0) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "AEAD provider unavailable");
        }
        return len;
    }

    BCRYPT_KEY_HANDLE CreateKey(int algorithm, std::span<const uint8_t, kKeyLen> key, std::span<uint8_t> object) {
        const Providers &p = GetProviders();
        BCRYPT_ALG_HANDLE alg = algorithm == HKDFGUARD_AEAD_CHACHA20_POLY1305 ? p.chacha : p.aes;
        const ULONG object_len = algorithm == HKDFGUARD_AEAD_CHACHA20_POLY1305 ? p.chacha_object_len
                                                                              : p.aes_object_len;
        if (alg == nullptr || object.size() < object_len) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "AEAD provider unavailable");
        }
        HKDFGUARD_REVEAL_PROBE(object.data(), object_len, "AEAD key object");
        BCRYPT_KEY_HANDLE handle = nullptr;
        if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(alg, &handle, object.data(), object_len,
                                                       const_cast<PUCHAR>(key.data()),
                                                       static_cast<ULONG>(key.size()), 0))) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptGenerateSymmetricKey(AEAD) failed");
        }
        return handle;
    }

    void FillNonce(std::span<uint8_t, kNonceLen> nonce) {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        {
            AcquireSRWLockShared(&g_test_nonce_lock);
            const std::optional<std::array<uint8_t, kNonceLen>> fixed = g_test_nonce;
            ReleaseSRWLockShared(&g_test_nonce_lock);
            if (fixed.has_value()) {
                std::copy(fixed->begin(), fixed->end(), nonce.begin());
                return;
            }
        }
#endif
        if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, nonce.data(), static_cast<ULONG>(nonce.size()),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptGenRandom(nonce) failed");
        }
    }

    void Seal(BCRYPT_KEY_HANDLE key, std::span<const uint8_t, kNonceLen> nonce, std::span<const uint8_t> aad,
              std::span<const uint8_t> plaintext, uint8_t *ciphertext_out, std::span<uint8_t, kTagLen> tag_out) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info = AuthInfo(nonce, aad, tag_out.data());
        // A NULL output pointer makes BCryptEncrypt only report the size it
        // would need, so an empty plaintext still gets real (dummy) buffers.
        uint8_t empty = 0;
        const ULONG len = ToUlong(plaintext.size());
        ULONG written = 0;
        const NTSTATUS status = BCryptEncrypt(
            key, len == 0 ? &empty : const_cast<PUCHAR>(plaintext.data()), len, &info, nullptr, 0,
            len == 0 ? &empty : ciphertext_out, len, &written, 0);
        if (!BCRYPT_SUCCESS(status) || written != len) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptEncrypt(AEAD) failed");
        }
    }

    bool Open(BCRYPT_KEY_HANDLE key, std::span<const uint8_t, kNonceLen> nonce, std::span<const uint8_t> aad,
              std::span<const uint8_t> ciphertext, std::span<const uint8_t, kTagLen> tag, uint8_t *plaintext_out) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info =
            AuthInfo(nonce, aad, const_cast<uint8_t *>(tag.data())); // CNG only reads the tag on decrypt
        uint8_t empty = 0;
        const ULONG len = ToUlong(ciphertext.size());
        ULONG written = 0;
        // CNG has no verify-before-decrypt mode: it may write plaintext
        // before it reports a tag mismatch. The caller wipes on false.
        const NTSTATUS status = BCryptDecrypt(
            key, len == 0 ? &empty : const_cast<PUCHAR>(ciphertext.data()), len, &info, nullptr, 0,
            len == 0 ? &empty : plaintext_out, len, &written, 0);
        if (status == kStatusAuthTagMismatch) {
            return false;
        }
        if (!BCRYPT_SUCCESS(status) || written != len) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptDecrypt(AEAD) failed");
        }
        return true;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestNonceOverride(std::optional<std::array<uint8_t, kNonceLen>> nonce) {
        AcquireSRWLockExclusive(&g_test_nonce_lock);
        g_test_nonce = nonce;
        ReleaseSRWLockExclusive(&g_test_nonce_lock);
    }

    void SetTestChachaUnavailable(bool unavailable) {
        g_test_chacha_unavailable.store(unavailable);
    }
#endif
} // namespace hkdfguard::aead

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(aead_format)
#endif
