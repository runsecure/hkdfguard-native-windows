#pragma once

// The one wrap: a 32-byte DEK into a 140-byte payload under the service's
// KEK. hkdfguard_wrap_dek and hkdfguard_generate_and_wrap_dek call it
// (hkdfguard.cpp), and so does hkdfguard.exe's envelope path
// (delivery_host.h) with the DEK an envelope delivered - the same code
// either way, so the payload a service gets does not depend on how its DEK
// arrived (docs/specs/dek-delivery-v1.md, R3).
//
// WrapSecretBlock is the same wrap of a secret's padded block (wire_format.h)
// under the secret's own label: hkdfguard_wrap_secret calls it, and so does
// hkdfguard.exe with the block a sealed secret delivered.
//
// It opens the KEK (never creates it), draws the salt, derives the wrapping
// key, encrypts and assembles the payload. It does not audit: each caller
// logs its own event (1002 for a caller-supplied DEK, 1015 for a delivered
// one).

#include "wire_format.h" // kFingerprintLen, kTotalLen, kSecretBlockLen, kSecretTotalLen

#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace hkdfguard {
    struct WrapResult {
        uint8_t provider_type = 0;
        uint8_t version = 0;
        uint8_t fingerprint[kFingerprintLen] = {};
        uint64_t dek_created_at = 0;
    };

    // Wraps `dek` for `normalized_service` (service_name.h) in payload
    // `version` (kFormatVersion1 or kFormatVersion2, as RequirePayloadVersion
    // gives it) into `out`, stamped `dek_created_at`: FirstWrapTime() for a
    // first wrap (wall_clock.h), or the original's for a re-wrap (rewrap.h) -
    // never a value a caller supplied. Throws HkdfGuardError on failure,
    // leaving `out` unspecified.
    WrapResult WrapPayload(uint8_t version, const std::string &normalized_service, std::span<const uint8_t, 32> dek,
                           uint64_t dek_created_at, std::span<uint8_t, kTotalLen> out);

    // Wraps `block` (FillSecretBlock's, or a sealed secret's, which the
    // caller has checked with SecretLengthOfBlock) as the secret named
    // `secret_name` (valid: IsValidSecretName) of `normalized_service`,
    // stamped `created_at`: FirstWrapTime(). Encrypts the caller's block
    // where it lies; the caller wipes it. Throws HkdfGuardError on failure,
    // leaving `out` unspecified.
    WrapResult WrapSecretBlock(uint8_t version, const std::string &normalized_service, std::string_view secret_name,
                               std::span<const uint8_t, kSecretBlockLen> block, uint64_t created_at,
                               std::span<uint8_t, kSecretTotalLen> out);
} // namespace hkdfguard
