#include "wall_clock.h"

#include "../include/hkdfguard.h"
#include "hkdf_errors.h"

#include <windows.h>

#include <atomic>

namespace hkdfguard {
    namespace {
        // 100 ns intervals from 1601-01-01 to 1970-01-01.
        constexpr uint64_t kUnixEpochAsFileTime = 116444736000000000ull;
        constexpr uint64_t kFileTimeTicksPerSecond = 10000000ull;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::atomic<bool> g_test_set{false};
        std::atomic<uint64_t> g_test_seconds{0};
#endif
    } // namespace

    uint64_t WallClockNow() noexcept {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_test_set.load()) {
            return g_test_seconds.load();
        }
#endif
        FILETIME now{};
        GetSystemTimePreciseAsFileTime(&now);
        const uint64_t ticks = (uint64_t{now.dwHighDateTime} << 32) | now.dwLowDateTime;
        return ticks < kUnixEpochAsFileTime ? 0 : (ticks - kUnixEpochAsFileTime) / kFileTimeTicksPerSecond;
    }

    uint64_t FirstWrapTime() {
        const uint64_t now = WallClockNow();
        if (now < kWallClockFloor) {
            throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR,
                                 "the host's clock is not set (it reads before 2026-01-01), so no DEK can be "
                                 "stamped with its creation time");
        }
        return now;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestWallClock(std::optional<uint64_t> seconds) noexcept {
        if (seconds.has_value()) {
            g_test_seconds.store(*seconds);
            g_test_set.store(true);
        } else {
            g_test_set.store(false);
        }
    }

    void AdvanceTestWallClock(uint64_t seconds) noexcept {
        g_test_seconds.fetch_add(seconds);
    }
#endif
} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(wall_clock)
#endif
