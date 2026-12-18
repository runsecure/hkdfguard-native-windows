#pragma once

// The wall clock a payload's dek_created_at comes from, and the age limits
// measure (docs/specs/aead-sessions-v1.md section 17.2; ADR-0005 decision
// 11): seconds since the Unix epoch, UTC, from
// GetSystemTimePreciseAsFileTime. Not the boot clock sessions schedule by
// (aead_session.h NowMs): dek_created_at is a calendar time, so a clock
// that is changed moves every age with it.

#include <cstdint>
#include <optional>

namespace hkdfguard {
    // 2026-01-01T00:00:00Z. A first wrap whose clock reads earlier fails:
    // an unset clock (a machine booted at 1970) would otherwise stamp DEKs
    // that every age limit treats as decades old.
    inline constexpr uint64_t kWallClockFloor = 1767225600;

    // Now, in whole seconds since the Unix epoch.
    uint64_t WallClockNow() noexcept;

    // The dek_created_at of a first wrap: WallClockNow, or
    // HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "the host's clock is not
    // set") before kWallClockFloor. Only the library calls this; no caller
    // ever supplies the time.
    uint64_t FirstWrapTime();

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seam (spec 11.3, 17.8), never in HkdfGuard.dll or
    // hkdfguard.exe: a fixed wall clock; std::nullopt restores the real one.
    void SetTestWallClock(std::optional<uint64_t> seconds) noexcept;
    // Moves the fixed clock forward (it must be set).
    void AdvanceTestWallClock(uint64_t seconds) noexcept;
#endif
} // namespace hkdfguard
