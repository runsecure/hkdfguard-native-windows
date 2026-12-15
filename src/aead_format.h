#pragma once

// The sealed-value format and its ciphers (docs/specs/aead-sessions-v1.md
// section 3): nonce(12) || ciphertext || tag(16), AES-256-GCM keyed by the
// DEK or ChaCha20-Poly1305 keyed by K_chacha, both through CNG.

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace hkdfguard {
    class Staging;
}

namespace hkdfguard::aead {
    constexpr size_t kNonceLen = 12;
    constexpr size_t kTagLen = 16;
    constexpr size_t kOverhead = kNonceLen + kTagLen; // HKDFGUARD_AEAD_OVERHEAD
    constexpr size_t kKeyLen = 32;

    // K_chacha's SP 800-108 label (spec section 3.2).
    constexpr std::string_view kAeadLabel = "hkdfguard-aead-v1";

    // The algorithms, as indexes into per-algorithm arrays.
    constexpr size_t kAlgorithmCount = 2;
    constexpr size_t AlgorithmIndex(int algorithm) noexcept {
        return algorithm == 2 ? 1 : 0; // HKDFGUARD_AEAD_CHACHA20_POLY1305 : HKDFGUARD_AEAD_AES_256_GCM
    }

    // The 27-byte HMAC input K_chacha is derived from:
    // [1]_32 || "hkdfguard-aead-v1" || 0x00 || 0x02 || [256]_32. Public.
    std::vector<uint8_t> KChachaBlock();

    // HMAC-SHA-256(key, message) into `out`, with CNG's hash object (the
    // HMAC's keyed state) taken from `staging` and wiped before this
    // returns. Throws HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR).
    void HmacSha256(Staging &staging, std::span<const uint8_t> key, std::span<const uint8_t> message,
                    std::span<uint8_t, 32> out);

    // K_chacha = HMAC-SHA-256(DEK, KChachaBlock()) into `out` (spec 3.2).
    void DeriveKChacha(Staging &staging, std::span<const uint8_t, kKeyLen> dek, std::span<uint8_t, kKeyLen> out);

    // Whether this host's CNG has the algorithm's provider: AES-GCM always;
    // ChaCha20-Poly1305 on Windows 11 and Server 2022 and later (spec 4.6).
    // The providers are opened once per process, on first use.
    bool AlgorithmAvailable(int algorithm) noexcept;

    // BCRYPT_OBJECT_LENGTH for the algorithm's key objects: the locked
    // memory one pooled key handle needs.
    ULONG KeyObjectLength(int algorithm);

    // A CNG key for `algorithm` from `key`, its key object - CNG's copy of
    // the key and its schedule - placed in `object` (at least
    // KeyObjectLength bytes). Throws HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR).
    BCRYPT_KEY_HANDLE CreateKey(int algorithm, std::span<const uint8_t, kKeyLen> key, std::span<uint8_t> object);

    // 12 bytes from the system CSPRNG (BCRYPT_USE_SYSTEM_PREFERRED_RNG).
    // Throws HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR).
    void FillNonce(std::span<uint8_t, kNonceLen> nonce);

    // Encrypts `plaintext` under `key` with `nonce`, authenticating `aad`;
    // the ciphertext goes to `ciphertext_out` (plaintext.size() bytes) and
    // the tag to `tag_out`. Reads the caller's plaintext in place: no copy
    // of it is made. Throws HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR).
    void Seal(BCRYPT_KEY_HANDLE key, std::span<const uint8_t, kNonceLen> nonce, std::span<const uint8_t> aad,
              std::span<const uint8_t> plaintext, uint8_t *ciphertext_out, std::span<uint8_t, kTagLen> tag_out);

    // Decrypts `ciphertext` under `key` into `plaintext_out`
    // (ciphertext.size() bytes). Returns false if the tag doesn't verify -
    // CNG may already have written unauthenticated plaintext, which the
    // caller must wipe. Throws HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR) on
    // any other failure.
    [[nodiscard]] bool Open(BCRYPT_KEY_HANDLE key, std::span<const uint8_t, kNonceLen> nonce,
                            std::span<const uint8_t> aad, std::span<const uint8_t> ciphertext,
                            std::span<const uint8_t, kTagLen> tag, uint8_t *plaintext_out);

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seam (spec 11.3): while set, FillNonce returns this nonce
    // instead of random bytes, so tests can reproduce the vectors' values.
    // Never in HkdfGuard.dll. std::nullopt clears it.
    void SetTestNonceOverride(std::optional<std::array<uint8_t, kNonceLen>> nonce);

    // Test-only: while set, AlgorithmAvailable(HKDFGUARD_AEAD_CHACHA20_POLY1305)
    // answers false, as on a host without the provider.
    void SetTestChachaUnavailable(bool unavailable);
#endif
} // namespace hkdfguard::aead
