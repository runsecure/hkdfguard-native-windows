#include "aead_keys.h"

#include "../include/hkdfguard.h"
#include "hkdf_errors.h"
#include "reveal_staging.h"
#include "secure_pages.h"

#include <windows.h>
#include <bcrypt.h>

#include <algorithm> // std::ranges::copy
#include <array>
#include <map>
#include <memory>
#include <mutex>

namespace hkdfguard::aead {
    namespace {
        constexpr uint64_t kBudgetLimit = uint64_t{1} << 31;
        constexpr uint64_t kBudgetWarning = uint64_t{1} << 28;

        // Both keys, in one protected allocation. Created at most once
        // and never released: they live as long as the process, and
        // nothing may run at DLL detach (spec 5.10).
        struct ProcessKeys {
            SecurePages pages;
            [[nodiscard]] std::span<uint8_t, kKeyLen> process_key() const {
                return std::span<uint8_t, kKeyLen>(pages.bytes().data(), kKeyLen);
            }
            [[nodiscard]] std::span<uint8_t, kKeyLen> budget_key() const {
                return std::span<uint8_t, kKeyLen>(pages.bytes().data() + kKeyLen, kKeyLen);
            }
        };

        std::mutex g_keys_lock;
        ProcessKeys *g_keys = nullptr; // set once, under g_keys_lock; read after EnsureProcessKeys

        std::mutex g_budget_lock;

        using BudgetMap = std::map<std::array<uint8_t, 32>, std::unique_ptr<Budget>>;

        // Leaked with the process: never destroyed at DLL detach. Made on
        // first use, under g_budget_lock.
        BudgetMap &Budgets() {
            static auto *budgets = new BudgetMap();
            return *budgets;
        }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::atomic<uint64_t> g_test_warning{0};
        std::atomic<uint64_t> g_test_limit{0};
#endif

        ProcessKeys &Keys() {
            const std::scoped_lock guard(g_keys_lock);
            if (g_keys == nullptr) {
                throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "process keys not created");
            }
            return *g_keys;
        }
    } // namespace

    uint32_t EnsureProcessKeys(bool require_locked, unsigned long &lock_error) {
        const std::scoped_lock guard(g_keys_lock);
        lock_error = 0;
        if (g_keys != nullptr) {
            if ((g_keys->pages.protection() & kMemProtLocked) == 0 && require_locked) {
                // Made unlocked under an earlier, laxer policy: this
                // session's policy requires locking, which these pages
                // never had.
                throw HkdfGuardError(HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED,
                                     "process keys were created in unlocked memory");
            }
            lock_error = g_keys->pages.lock_error();
            return g_keys->pages.protection();
        }
        auto keys = std::make_unique<ProcessKeys>();
        keys->pages = SecurePages::Allocate(2 * kKeyLen, require_locked);
        if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, keys->pages.bytes().data(), static_cast<ULONG>(2 * kKeyLen),
                                            BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
            throw HkdfGuardError(HKDFGUARD_ERR_CRYPTO_ERROR, "BCryptGenRandom(process keys) failed");
        }
        HKDFGUARD_REVEAL_PROBE(keys->pages.bytes().data(), 2 * kKeyLen, "process keys");
        lock_error = keys->pages.lock_error();
        g_keys = keys.release();
        return g_keys->pages.protection();
    }

    void Commitment(Staging &staging, std::span<const uint8_t, kKeyLen> dek, std::span<uint8_t, 32> out) {
        HmacSha256(staging, Keys().process_key(), dek, out);
    }

    Budget &BudgetFor(Staging &staging, std::span<const uint8_t, kKeyLen> key) {
        std::array<uint8_t, 32> index{};
        {
            const Staging::Scope scope(staging);
            const std::span<uint8_t, 32> mac = staging.Take<32>();
            HmacSha256(staging, Keys().budget_key(), key, mac);
            std::ranges::copy(mac, index.begin()); // public: an opaque index, not a key
        }
        const std::scoped_lock guard(g_budget_lock);
        std::unique_ptr<Budget> &slot = Budgets()[index];
        if (!slot) {
            slot = std::make_unique<Budget>();
        }
        return *slot;
    }

    uint64_t BudgetLimit() noexcept {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (const uint64_t limit = g_test_limit.load(); limit != 0) {
            return limit;
        }
#endif
        return kBudgetLimit;
    }

    uint64_t BudgetWarning() noexcept {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (const uint64_t warning = g_test_warning.load(); warning != 0) {
            return warning;
        }
#endif
        return kBudgetWarning;
    }

    BudgetResult ConsumeBudget(Budget &budget) noexcept {
        const uint64_t limit = BudgetLimit();
        const uint64_t now = budget.count.fetch_add(1, std::memory_order_relaxed) + 1;
        if (now > limit) {
            budget.count.fetch_sub(1, std::memory_order_relaxed);
            return BudgetResult::Exhausted;
        }
        return now == BudgetWarning() ? BudgetResult::Warning : BudgetResult::Ok;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestBudgetLimits(uint64_t warning, uint64_t limit) noexcept {
        g_test_warning.store(warning);
        g_test_limit.store(limit);
    }
#endif
} // namespace hkdfguard::aead
