#pragma once

// The re-wrap (docs/specs/aead-sessions-v1.md section 17.5; ADR-0005
// decision 11): a DEK moved to the service's current KEK without leaving
// the library and without changing its age. hkdfguard_rewrap_dek calls it
// (hkdfguard.cpp), and so does hkdfguard.exe's rewrap command, which adds
// the key file to event 1016.

#include "wire_format.h" // kTotalLen, kFingerprintLen
#include "wrap_core.h"   // WrapResult

#include <cstdint>
#include <span>
#include <string>

namespace hkdfguard {
    struct RewrapResult {
        WrapResult wrapped;                            // the new payload's KEK, version, dek_created_at
        uint8_t old_fingerprint[kFingerprintLen] = {}; // the KEK that wrapped the original
    };

    // Steps 4-9 of spec 17.5, after the caller has checked the arguments,
    // the service and the capacity: parses `payload` (PAYLOAD_MALFORMED /
    // PAYLOAD_UNSUPPORTED, including a length other than kTotalLen); reads
    // the policy (POLICY_INVALID); unwraps it, with every check
    // hkdfguard_unwrap_dek makes, into locked pages wiped before this
    // returns; refuses it past PayloadMaxAgeSeconds or future-dated
    // (PAYLOAD_EXPIRED, with event 2014); wraps the DEK under the current
    // KEK with the original's dek_created_at into `out`; and writes event
    // 1016, naming `key_file` when it isn't null. Throws HkdfGuardError,
    // leaving `out` unspecified: the caller zeroes it.
    RewrapResult RewrapCore(const std::string &normalized_service, std::span<const uint8_t> payload,
                            std::span<uint8_t, kTotalLen> out, const std::wstring *key_file);
} // namespace hkdfguard
