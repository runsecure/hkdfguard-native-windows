#pragma once

// The re-wrap (docs/specs/aead-sessions-v1.md section 17.5; ADR-0005
// decision 11): a DEK moved to the service's current KEK without leaving
// the library and without changing its age. hkdfguard_rewrap_dek calls it
// (hkdfguard.cpp), and so does hkdfguard.exe's rewrap command. Each writes
// event 1016 itself with LogRewrap: the library at once, the CLI only once
// the key file holds the new payload (spec 17.6 step 7).

#include "wire_format.h" // kTotalLen, kFingerprintLen
#include "wrap_core.h"   // WrapResult

#include <array>
#include <cstdint>
#include <span>
#include <string>

namespace hkdfguard {
    struct RewrapResult {
        WrapResult wrapped;                            // the new payload's KEK, version, dek_created_at
        uint8_t old_fingerprint[kFingerprintLen] = {}; // the KEK that wrapped the original
        uint8_t old_provider_type = 0;                 // the original's provider
        // The original as it was authenticated (remediation ABI-1), for the
        // event's old_payload_sha256. Public bytes.
        std::array<uint8_t, kTotalLen> old_payload{};
    };

    // Steps 4-9 of spec 17.5, after the caller has checked the arguments,
    // the service and the capacity: parses `payload` (PAYLOAD_MALFORMED /
    // PAYLOAD_UNSUPPORTED, including a length other than kTotalLen); reads
    // the policy (POLICY_INVALID); unwraps it, with every check
    // hkdfguard_unwrap_dek makes, into locked pages wiped before this
    // returns; refuses it past PayloadMaxAgeSeconds or future-dated
    // (PAYLOAD_EXPIRED, with event 2014); and wraps the DEK under the
    // current KEK with the original's dek_created_at into `out`. Writes no
    // event 1016: the caller does, with LogRewrap. Throws HkdfGuardError,
    // leaving `out` unspecified: the caller zeroes it.
    RewrapResult RewrapCore(const std::string &normalized_service, std::span<const uint8_t> payload,
                            std::span<uint8_t, kTotalLen> out);

    // Event 1016 for `result` and the new payload `out`, naming `key_file`
    // when it isn't null: a warning when the providers differ (spec 17.7).
    void LogRewrap(const std::string &normalized_service, const RewrapResult &result,
                   std::span<const uint8_t, kTotalLen> out, const std::wstring *key_file) noexcept;
} // namespace hkdfguard
