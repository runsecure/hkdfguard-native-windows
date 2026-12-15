#include "aead_slab.h"

#include "../include/hkdfguard.h"
#include "hkdf_errors.h"
#include "reveal_staging.h" // kRevealStagingBytes
#include "secure_buffer.h"  // SecureZero

#include <algorithm>

namespace hkdfguard::aead {
    namespace {
        constexpr size_t kAlign = 64;

        constexpr size_t RoundUp(size_t n, size_t to) noexcept {
            return (n + to - 1) / to * to;
        }

        struct Layout {
            size_t stride[kAlgorithmCount];
            size_t offset[kAlgorithmCount];
            size_t objects_len;
            size_t region_len;
        };

        Layout ComputeLayout() {
            Layout layout{};
            size_t offset = 0;
            for (int algorithm : {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305}) {
                const size_t i = AlgorithmIndex(algorithm);
                ULONG object_len = 0;
                if (AlgorithmAvailable(algorithm)) {
                    object_len = KeyObjectLength(algorithm);
                }
                layout.stride[i] = RoundUp(object_len, kAlign);
                layout.offset[i] = offset;
                offset += layout.stride[i] * kPoolSize;
            }
            // The key-object area doubles as the reveal's working memory.
            layout.objects_len = (std::max)(offset, kRevealStagingBytes);
            layout.region_len = RoundUp(2 * kKeyLen, kAlign) + RoundUp(layout.objects_len, kAlign);
            return layout;
        }
    } // namespace

    std::span<const uint8_t, kKeyLen> KeyRegion::KeyFor(int algorithm) const noexcept {
        return algorithm == HKDFGUARD_AEAD_CHACHA20_POLY1305 ? k_chacha() : dek();
    }

    void KeyRegion::Wipe() noexcept {
        for (auto &pool : slots_) {
            for (Slot &slot : pool) {
                if (slot.handle != nullptr) {
                    BCryptDestroyKey(slot.handle);
                }
                slot = Slot{};
            }
        }
        if (base_ != nullptr) {
            SecureZero(base_, static_cast<size_t>(objects_ + objects_len_ - base_));
        }
    }

    size_t SessionSlab::RegionBytes() {
        return ComputeLayout().region_len;
    }

    SessionSlab::~SessionSlab() {
        regions_[0].Wipe();
        regions_[1].Wipe();
        // pages_ wipes and frees its pages.
    }

    void SessionSlab::Allocate(bool require_locked) {
        const Layout layout = ComputeLayout();
        pages_ = SecurePages::Allocate(2 * layout.region_len, require_locked);
        for (size_t r = 0; r < 2; ++r) {
            KeyRegion &region = regions_[r];
            region.base_ = pages_.bytes().data() + r * layout.region_len;
            region.objects_ = region.base_ + RoundUp(2 * kKeyLen, kAlign);
            region.objects_len_ = layout.objects_len;
            for (size_t a = 0; a < kAlgorithmCount; ++a) {
                region.object_offset_[a] = layout.offset[a];
                region.object_stride_[a] = layout.stride[a];
            }
        }
    }

    PooledKey::PooledKey(KeyRegion &region, int algorithm, SRWLOCK &pool_lock, CONDITION_VARIABLE &pool_free)
        : region_(region), algorithm_index_(AlgorithmIndex(algorithm)), pool_lock_(pool_lock),
          pool_free_(pool_free) {
        auto &pool = region_.slots_[algorithm_index_];
        bool create = false;
        AcquireSRWLockExclusive(&pool_lock_);
        for (;;) {
            // An idle handle first; failing that, an empty slot to create
            // one in; failing that, wait for a handle to be given back.
            for (size_t i = 0; i < kPoolSize && slot_ == kPoolSize; ++i) {
                if (pool[i].handle != nullptr && !pool[i].busy) {
                    slot_ = i;
                }
            }
            for (size_t i = 0; i < kPoolSize && slot_ == kPoolSize; ++i) {
                if (pool[i].handle == nullptr && !pool[i].busy) {
                    slot_ = i;
                    create = true;
                }
            }
            if (slot_ != kPoolSize) {
                break;
            }
            SleepConditionVariableSRW(&pool_free_, &pool_lock_, INFINITE, 0);
        }
        pool[slot_].busy = true;
        handle_ = pool[slot_].handle;
        ReleaseSRWLockExclusive(&pool_lock_);

        if (create) {
            // Made outside the bookkeeping lock: the slot is ours (busy).
            try {
                const size_t stride = region_.object_stride_[algorithm_index_];
                const std::span<uint8_t> object(
                    region_.objects_ + region_.object_offset_[algorithm_index_] + slot_ * stride, stride);
                handle_ = CreateKey(algorithm, region_.KeyFor(algorithm), object);
            } catch (...) {
                AcquireSRWLockExclusive(&pool_lock_);
                pool[slot_].busy = false;
                ReleaseSRWLockExclusive(&pool_lock_);
                WakeAllConditionVariable(&pool_free_); // all: waiters for either algorithm share it
                throw;
            }
            AcquireSRWLockExclusive(&pool_lock_);
            pool[slot_].handle = handle_;
            ReleaseSRWLockExclusive(&pool_lock_);
        }
    }

    PooledKey::~PooledKey() {
        AcquireSRWLockExclusive(&pool_lock_);
        region_.slots_[algorithm_index_][slot_].busy = false;
        ReleaseSRWLockExclusive(&pool_lock_);
        WakeAllConditionVariable(&pool_free_); // all: waiters for either algorithm share it
    }
} // namespace hkdfguard::aead
