#pragma once

// The reveal: everything hkdfguard_unwrap_dek does after its argument
// checks, as one function shared by unwrap and by an encrypt/decrypt
// session's open and refresh (docs/specs/aead-sessions-v1.md section 7.4),
// so both run every check in the same order with the same codes.

#include "../include/hkdfguard.h" // HKDFGUARD_DEK_LEN
#include "wire_format.h"          // ParsedWrappedDek

#include <cstdint>
#include <span>
#include <string>

namespace hkdfguard {
    class Staging;

    // The one payload version this host writes and accepts, from the
    // ClassicalMode policy (policy.h), read on every call; an invalid value
    // throws HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID). Every KEK
    // operation takes its path from this, and nothing else: there is no
    // fallback from one version to the other.
    uint8_t RequirePayloadVersion();

    // Recovers the DEK from `payload` into `out_dek`, for the already
    // normalized `normalized_service` (service_name.h). In order: parses
    // the payload (PAYLOAD_MALFORMED / PAYLOAD_UNSUPPORTED); refuses a
    // version this host's policy doesn't use (PAYLOAD_VERSION_REFUSED),
    // before any key is opened; opens, never creates, the KEK its routing
    // fields select; checks the KEK fingerprint (KEK_FINGERPRINT_MISMATCH);
    // derives the wrapping key; and decrypts (PAYLOAD_AUTH_FAILED).
    //
    // Every transient secret - the wrapping key, version 1's shared secret,
    // PRK and T(1), CNG's HMAC hash objects and AES-GCM key object - is
    // placed in `staging` and wiped before this returns. The DEK is
    // decrypted straight into `out_dek`, which may hold unauthenticated
    // bytes after a throw: the caller wipes it.
    //
    // Returns the parsed payload, whose fields point into `payload`, for
    // the caller's audit record. Throws HkdfGuardError on any failure.
    ParsedWrappedDek UnwrapCore(
        const std::string &normalized_service,
        std::span<const uint8_t> payload,
        Staging &staging,
        std::span<uint8_t, HKDFGUARD_DEK_LEN> out_dek);
} // namespace hkdfguard
