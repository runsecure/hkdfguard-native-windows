#pragma once

// Each status code's name as include/hkdfguard.h spells it: one list for
// the event log's records (event_log.cpp) and the CLI's messages, so a new
// code is named in both or neither.

#include "../include/hkdfguard.h"

#include <cstdint>

#define HKDFGUARD_STATUS_CODES(X)                                                                                      \
    X(HKDFGUARD_OK)                                                                                                    \
    X(HKDFGUARD_ERR_INVALID_ARGUMENT)                                                                                  \
    X(HKDFGUARD_ERR_BUFFER_TOO_SMALL)                                                                                  \
    X(HKDFGUARD_ERR_PROVIDER_UNAVAILABLE)                                                                              \
    X(HKDFGUARD_ERR_PROVIDER_ERROR)                                                                                    \
    X(HKDFGUARD_ERR_CRYPTO_ERROR)                                                                                      \
    X(HKDFGUARD_ERR_INTERNAL_ERROR)                                                                                    \
    X(HKDFGUARD_ERR_INVALID_SERVICE_NAME)                                                                              \
    X(HKDFGUARD_ERR_POLICY_INVALID)                                                                                    \
    X(HKDFGUARD_ERR_PAYLOAD_MALFORMED)                                                                                 \
    X(HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED)                                                                               \
    X(HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED)                                                                               \
    X(HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED)                                                                           \
    X(HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH)                                                                          \
    X(HKDFGUARD_ERR_KEK_NOT_FOUND)                                                                                     \
    X(HKDFGUARD_ERR_KEK_ACCESS_DENIED)                                                                                 \
    X(HKDFGUARD_ERR_KEK_INVALID)                                                                                       \
    X(HKDFGUARD_ERR_PROCESS_HARDENING_FAILED)                                                                          \
    X(HKDFGUARD_ERR_FILE_NOT_FOUND)                                                                                    \
    X(HKDFGUARD_ERR_FILE_ACCESS_DENIED)                                                                                \
    X(HKDFGUARD_ERR_FILE_IO)                                                                                           \
    X(HKDFGUARD_ERR_FILE_TOO_SHORT)                                                                                    \
    X(HKDFGUARD_ERR_FILE_TOO_LONG)                                                                                     \
    X(HKDFGUARD_ERR_FILE_PLAINTEXT_KEY)                                                                                \
    X(HKDFGUARD_ERR_FILE_MALFORMED)                                                                                    \
    X(HKDFGUARD_ERR_FILE_UNTRUSTED)                                                                                    \
    X(HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS)                                                                                \
    X(HKDFGUARD_ERR_WIN_GROUP_INVALID)                                                                                 \
    X(HKDFGUARD_ERR_SESSION_SUSPENDED)                                                                                 \
    X(HKDFGUARD_ERR_SESSION_LIMIT_REACHED)                                                                             \
    X(HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED)                                                                          \
    X(HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED)                                                                             \
    X(HKDFGUARD_ERR_CIPHERTEXT_MALFORMED)                                                                              \
    X(HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED)                                                                            \
    X(HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED)                                                                          \
    X(HKDFGUARD_ERR_KEY_ROTATION_REQUIRED)                                                                             \
    X(HKDFGUARD_ERR_PAYLOAD_EXPIRED)                                                                                   \
    X(HKDFGUARD_ERR_DELIVERY_UNSUPPORTED)                                                                              \
    X(HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND)                                                                            \
    X(HKDFGUARD_ERR_ENVELOPE_MALFORMED)                                                                                \
    X(HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE)                                                                            \
    X(HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY)                                                                       \
    X(HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED)                                                                         \
    X(HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID)                                                                        \
    X(HKDFGUARD_ERR_ENVELOPE_EXPIRED)                                                                                  \
    X(HKDFGUARD_ERR_ENVELOPE_REPLAYED)                                                                                 \
    X(HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED)                                                                              \
    X(HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED)                                                                          \
    X(HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET)

namespace hkdfguard {
    // The code's name, or nullptr for a code the list doesn't have.
    inline const char *StatusCodeName(int32_t code) noexcept {
        switch (code) {
#define HKDFGUARD_STATUS_NAME_CASE(c) \
    case c: return #c;
            HKDFGUARD_STATUS_CODES(HKDFGUARD_STATUS_NAME_CASE)
#undef HKDFGUARD_STATUS_NAME_CASE
            default: return nullptr;
        }
    }

    // The same, as a wide string.
    inline const wchar_t *StatusCodeNameW(int32_t code) noexcept {
        switch (code) {
#define HKDFGUARD_STATUS_NAME_CASE(c) \
    case c: return L"" #c;
            HKDFGUARD_STATUS_CODES(HKDFGUARD_STATUS_NAME_CASE)
#undef HKDFGUARD_STATUS_NAME_CASE
            default: return nullptr;
        }
    }
}
