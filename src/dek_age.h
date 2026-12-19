#pragma once

// DEK age limits (docs/specs/aead-sessions-v1.md section 17.4; ADR-0005
// decision 12): a payload's authenticated dek_created_at against the
// policy's PayloadEncryptMaxAgeSeconds and PayloadMaxAgeSeconds, on the wall
// clock (wall_clock.h). Applied by hkdfguard_unwrap_dek, hkdfguard_rewrap_dek
// and both kinds of encrypt/decrypt session, never to anything else.

#include "event_log.h" // AuditOp
#include "policy.h"    // PayloadAgePolicy

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

namespace hkdfguard {
    // A payload dated more than this far ahead of the clock is refused
    // whenever either limit is set, so a future date can't escape them.
    inline constexpr uint64_t kFutureToleranceSeconds = 300;

    // A deadline that never passes: its limit is absent.
    inline constexpr uint64_t kNoDeadline = UINT64_MAX;

    enum class AgeLimit { Encrypt, Max };

    // The wall-clock times past which a DEK made at `dek_created_at` may no
    // longer encrypt (`encrypt`) or be used at all (`use`): `now > deadline`
    // is `age > limit`.
    struct DekDeadlines {
        uint64_t encrypt = kNoDeadline;
        uint64_t use = kNoDeadline;
    };

    DekDeadlines ComputeDeadlines(const PayloadAgePolicy &policy, uint64_t dek_created_at) noexcept;

    // Who is asking, for event 2014: the operation, the normalized service,
    // and the payload (only hashed, to name it and to write 2014 once per
    // payload and limit). `source_fields` is a session's SessionSource
    // fields; empty means payload_sha256=<the payload's hash>.
    struct AgeSubject {
        AuditOp op = AuditOp::Unwrap;
        std::string_view service;
        const uint8_t *payload = nullptr;
        size_t payload_len = 0;
        std::wstring_view source_fields;
    };

    // Spec 17.4's max_age_seconds and future-date rules at `now`: throws
    // HkdfGuardError(HKDFGUARD_ERR_PAYLOAD_EXPIRED), after writing event 2014
    // (once per payload and limit), when the DEK may not be used.
    void EnforceMaxAge(const PayloadAgePolicy &policy, uint64_t dek_created_at, uint64_t now,
                       const AgeSubject &subject);

    // Writes event 2014 for `subject` unless this process already has, for
    // this payload and limit. Never throws.
    void NoteAgeLimit(const AgeSubject &subject, uint64_t dek_created_at, AgeLimit limit, bool future) noexcept;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only: forgets which payloads event 2014 has been written for.
    void TestResetAgeLimitNotes() noexcept;
#endif
} // namespace hkdfguard
