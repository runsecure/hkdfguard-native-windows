#pragma once

// The one wrap: a 32-byte DEK into a 132-byte payload under the service's
// KEK. hkdfguard_wrap_dek and hkdfguard_generate_and_wrap_dek call it
// (hkdfguard.cpp), and so does hkdfguard.exe's envelope path
// (delivery_host.h) with the DEK an envelope delivered - the same code
// either way, so the payload a service gets does not depend on how its DEK
// arrived (docs/specs/dek-delivery-v1.md, R3).
//
// It opens the KEK (never creates it), draws the salt, derives the wrapping
// key, encrypts and assembles the payload. It does not audit: each caller
// logs its own event (1002 for a caller-supplied DEK, 1015 for a delivered
// one).

#include "wire_format.h" // kFingerprintLen, kTotalLen

#include <cstdint>
#include <span>
#include <string>

namespace hkdfguard {
    struct WrapResult {
        uint8_t provider_type = 0;
        uint8_t version = 0;
        uint8_t fingerprint[kFingerprintLen] = {};
    };

    // Wraps `dek` for `normalized_service` (service_name.h) in payload
    // `version` (kFormatVersion1 or kFormatVersion2, as RequirePayloadVersion
    // gives it) into `out`. Throws HkdfGuardError on failure, leaving `out`
    // unspecified.
    WrapResult WrapPayload(uint8_t version, const std::string &normalized_service, std::span<const uint8_t, 32> dek,
                           std::span<uint8_t, kTotalLen> out);
} // namespace hkdfguard
