#pragma once

// hkdfguard_encrypt and hkdfguard_decrypt (docs/specs/aead-sessions-v1.md
// section 4.4), and their wrapped-key forms and release (section 16), behind
// the exports in hkdfguard.cpp: every check in the normative order, the
// session, the cipher, the audit. None throws.

#include <cstdint>

namespace hkdfguard::aead {
    int EncryptImpl(const char *service, const char *key_file_path, int algorithm,
                    const uint8_t *aad, int aad_len, const uint8_t *plaintext, int plaintext_len,
                    char *out, int *out_len) noexcept;

    int DecryptImpl(const char *service, const char *key_file_path, int algorithm,
                    const uint8_t *aad, int aad_len, const char *value, int value_len,
                    uint8_t *out, int *out_len) noexcept;

    int EncryptWrappedImpl(const char *service, const uint8_t *payload, int payload_len, int algorithm,
                           const uint8_t *aad, int aad_len, const uint8_t *plaintext, int plaintext_len,
                           char *out, int *out_len) noexcept;

    int DecryptWrappedImpl(const char *service, const uint8_t *payload, int payload_len, int algorithm,
                           const uint8_t *aad, int aad_len, const char *value, int value_len,
                           uint8_t *out, int *out_len) noexcept;

    int WrappedKeyReleaseImpl(const char *service, const uint8_t *payload, int payload_len) noexcept;
} // namespace hkdfguard::aead
