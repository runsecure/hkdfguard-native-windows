#pragma once

// Per-process keys and the encryption budget (docs/specs/aead-sessions-v1.md
// sections 5.6 and 8): `process_key`, whose HMAC of a DEK is a session's
// commitment, and `budget_key`, whose HMAC of an encryption key indexes the
// budget registry. Both are 32 random bytes made once per process, kept in
// protected pages (secure_pages.h).

#include "aead_format.h" // kKeyLen

#include <atomic>
#include <cstdint>
#include <span>

namespace hkdfguard {
    class Staging;
}

namespace hkdfguard::aead {
    // Makes the process keys if they don't exist yet, in pages locked as
    // `require_locked` says (spec 7.2). Returns their kMemProt* bits and,
    // when they are unlocked, the VirtualLock error in `lock_error`. Throws
    // HkdfGuardError: MEMORY_PROTECTION_FAILED if `require_locked` and the
    // pages can't be locked (nothing is kept, so a later call retries),
    // CRYPTO_ERROR if the RNG fails.
    uint32_t EnsureProcessKeys(bool require_locked, unsigned long &lock_error);

    // commit = HMAC-SHA-256(process_key, dek), computed in `staging`.
    // EnsureProcessKeys must have succeeded.
    void Commitment(Staging &staging, std::span<const uint8_t, kKeyLen> dek, std::span<uint8_t, 32> out);

    // One encryption key's budget: how many encryptions this process has
    // made with it. Never freed (spec 8), so a reopened session continues
    // the count.
    struct Budget {
        std::atomic<uint64_t> count{0};
        std::atomic<bool> limit_logged{false};
    };

    // The budget of `key` (a DEK or a K_chacha), created at zero on first
    // use. Indexed by HMAC-SHA-256(budget_key, key), computed in `staging`,
    // so the registry holds no stable fingerprint of a key.
    Budget &BudgetFor(Staging &staging, std::span<const uint8_t, kKeyLen> key);

    enum class BudgetResult {
        Ok,         // counted
        Warning,    // counted, and this one reached the warning threshold (event 1011)
        Exhausted,  // not counted: at the limit (ENCRYPTION_LIMIT_REACHED)
    };

    // Counts one encryption: atomically increments, and undoes the
    // increment if it went past the limit.
    BudgetResult ConsumeBudget(Budget &budget) noexcept;

    // 2^31 and 2^28 (spec 8), or the test override.
    uint64_t BudgetLimit() noexcept;
    uint64_t BudgetWarning() noexcept;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seam (spec 11.3): replaces the limit and warning threshold;
    // 0, 0 restores 2^31 and 2^28.
    void SetTestBudgetLimits(uint64_t warning, uint64_t limit) noexcept;
#endif
} // namespace hkdfguard::aead
