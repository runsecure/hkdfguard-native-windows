#pragma once

// Per-process keys and the encryption budget (docs/specs/aead-sessions-v1.md
// sections 5.6 and 8): `process_key`, whose HMAC of a DEK is a session's
// commitment, and `budget_key`, whose HMAC of an encryption key indexes the
// budget registry. Both are 32 random bytes made once per process, kept in
// protected pages (secure_pages.h).

#include "aead_format.h" // kKeyLen

#include <array>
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
    // made with it (spec 8). An entry exists from a session's first
    // encryption with the key. It is removed when the last session holding
    // it is destroyed, unless its count has reached the keep threshold
    // (2^16): then it stays for the life of the process, so every later
    // session of the key continues the count.
    struct Budget {
        // What its carry slot held when it was made (spec 8): earlier
        // encryptions of this key whose entries were dropped - and of any
        // other key that shares the slot. Set before the entry is shared.
        uint64_t base = 0;
        std::atomic<uint64_t> count{0}; // this entry's own encryptions; base + count is judged
        std::atomic<bool> warned{false};
        std::atomic<bool> limit_logged{false};
        uint64_t holders = 0; // sessions holding it, under the registry lock
    };

    // A budget's registry index: HMAC-SHA-256(budget_key, key), so the
    // registry holds no stable fingerprint of a key. Opaque and public.
    using BudgetIndex = std::array<uint8_t, 32>;

    // The index of `key` (a DEK or a K_chacha), computed in `staging`.
    // EnsureProcessKeys must have succeeded. Creates no entry.
    BudgetIndex BudgetIndexOf(Staging &staging, std::span<const uint8_t, kKeyLen> key);

    // Takes a hold on the budget at `index`, creating it - from what its
    // carry slot holds - if there is none. Each call is matched by one ReleaseBudget(index).
    Budget &AcquireBudget(const BudgetIndex &index);

    // Gives back a hold taken by AcquireBudget. With no holder left and its
    // own count below the keep threshold, the entry is removed and its count
    // added to its carry slot, so a caller that opens and releases a session
    // for every encryption still reaches the limit - decided under the
    // registry lock, so no session can be taking it at that moment.
    void ReleaseBudget(const BudgetIndex &index) noexcept;

    enum class BudgetResult {
        Ok,         // counted
        Warning,    // counted, and this one reached the warning threshold (event 1011)
        Exhausted,  // not counted: at the limit (ENCRYPTION_LIMIT_REACHED)
    };

    // Counts one encryption: atomically increments, and undoes the
    // increment if base and count together went past the limit. Warning once
    // per entry, at the first encryption at or past the threshold, unless
    // the carry slot has warned already.
    BudgetResult ConsumeBudget(Budget &budget) noexcept;

    // 2^31, 2^28 and 2^16 (spec 8), or the test overrides.
    uint64_t BudgetLimit() noexcept;
    uint64_t BudgetWarning() noexcept;
    uint64_t BudgetKeepThreshold() noexcept;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seams (spec 11.3). SetTestBudgetLimits replaces the limit
    // and warning threshold, and 0, 0 restores 2^31 and 2^28; either way it
    // forgets what dropped entries had counted.
    // SetTestBudgetKeepThreshold replaces 2^16, and 0 restores it.
    // TestBudgetEntries is the registry's size.
    void SetTestBudgetLimits(uint64_t warning, uint64_t limit) noexcept;
    void SetTestBudgetKeepThreshold(uint64_t keep) noexcept;
    size_t TestBudgetEntries() noexcept;
#endif
} // namespace hkdfguard::aead
