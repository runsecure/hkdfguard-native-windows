#pragma once

// An encrypt/decrypt session's protected memory
// (docs/specs/aead-sessions-v1.md sections 6.2, 7.2 and 7.4): one
// SecurePages allocation - locked, dump-excluded, between guard pages - per
// session, holding two key regions:
//
//   active   what encrypt and decrypt use;
//   staging  where every reveal, the first and each refresh, does its work.
//
// Each region is
//
//   [DEK 32][K_chacha 32][key objects: 4 AES-GCM, then 4 ChaCha20-Poly1305]
//
// and while a region is empty (staging, between refreshes) its key-object
// area is the reveal's working memory: UnwrapCore's Staging, with the
// wrapping key, version 1's HKDF state and the unwrap's AES-GCM key object.
// It is wiped before any key object is created there.
//
// Why one allocation per session rather than one slab sized for 64: CNG's
// AES-GCM key object is about 3 KiB (3,262 bytes on build 26300), so four
// per region make a Windows session about 7 pages, and VirtualLock is
// limited by the process's minimum working set. Spec 7.2 lets the key-object
// area grow in locked chunks as sessions open; a session is that chunk. A
// chunk that can't be locked follows SessionRequireLockedMemory.
//
// Key handles: CNG doesn't document BCryptEncrypt/BCryptDecrypt as safe
// to call concurrently on one authenticated-mode key handle, so each region
// pools up to kPoolSize handles per algorithm, created lazily, each with its
// key object in the region. A call that finds none free waits for one
// (spec 6.2); it never creates a key object in ordinary memory.

#include "aead_format.h"
#include "secure_pages.h"

#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace hkdfguard::aead {
    constexpr size_t kPoolSize = 4;

    class KeyRegion {
    public:
        KeyRegion() noexcept = default;
        ~KeyRegion() = default; // SessionSlab wipes; the memory is its pages'
        KeyRegion(const KeyRegion &) = delete;
        KeyRegion &operator=(const KeyRegion &) = delete;
        KeyRegion(KeyRegion &&) = delete;
        KeyRegion &operator=(KeyRegion &&) = delete;

        [[nodiscard]] std::span<uint8_t, kKeyLen> dek() const noexcept { return std::span<uint8_t, kKeyLen>(base_, kKeyLen); }
        [[nodiscard]] std::span<uint8_t, kKeyLen> k_chacha() const noexcept {
            return std::span<uint8_t, kKeyLen>(base_ + kKeyLen, kKeyLen);
        }
        // The reveal's working memory. Only while the region holds no key
        // handle: the same bytes hold the key objects once keys are in use.
        [[nodiscard]] std::span<uint8_t> scratch() const noexcept { return {objects_, objects_len_}; }

        // The key for `algorithm` (an HKDFGUARD_AEAD_* value).
        [[nodiscard]] std::span<const uint8_t, kKeyLen> KeyFor(int algorithm) const noexcept;

        // Destroys every key handle (BCryptDestroyKey) and wipes the whole
        // region. The caller guarantees no handle is in use: the session's
        // exclusive lock.
        void Wipe() noexcept;

    private:
        friend class SessionSlab;
        friend class PooledKey;

        struct Slot {
            BCRYPT_KEY_HANDLE handle = nullptr;
            bool busy = false;
        };

        uint8_t *base_ = nullptr;
        uint8_t *objects_ = nullptr;
        size_t objects_len_ = 0;
        std::array<std::array<Slot, kPoolSize>, kAlgorithmCount> slots_{};
        std::array<size_t, kAlgorithmCount> object_offset_{}; // within objects_
        std::array<size_t, kAlgorithmCount> object_stride_{};
    };

    class SessionSlab {
    public:
        SessionSlab() noexcept = default;
        ~SessionSlab();
        SessionSlab(const SessionSlab &) = delete;
        SessionSlab &operator=(const SessionSlab &) = delete;
        SessionSlab(SessionSlab &&) = delete;
        SessionSlab &operator=(SessionSlab &&) = delete;

        // Allocates both regions, zeroed. Throws HkdfGuardError:
        // MEMORY_PROTECTION_FAILED if the pages can't be locked and
        // `require_locked`; CRYPTO_ERROR if a provider's object length is
        // unavailable; INTERNAL_ERROR if the memory can't be had.
        void Allocate(bool require_locked);

        [[nodiscard]] KeyRegion &region(size_t i) noexcept { return regions_[i]; }
        [[nodiscard]] uint32_t protection() const noexcept { return pages_.protection(); }
        [[nodiscard]] unsigned long lock_error() const noexcept { return pages_.lock_error(); }
        [[nodiscard]] const SecurePages &pages() const noexcept { return pages_; }

        // Bytes one region takes, for docs and tests.
        static size_t RegionBytes();

    private:
        SecurePages pages_;
        KeyRegion regions_[2];
    };

    // A pooled key handle, held for one cipher call: acquired from a region
    // (waiting while every handle is busy) and given back on destruction.
    // The session's lock must be held shared for the whole time, so the
    // region can't be wiped under it. `pool_lock` and `pool_free` are the
    // session's: they guard every region's slot bookkeeping, never a
    // cipher call.
    class PooledKey {
    public:
        PooledKey(KeyRegion &region, int algorithm, SRWLOCK &pool_lock, CONDITION_VARIABLE &pool_free);
        ~PooledKey();
        PooledKey(const PooledKey &) = delete;
        PooledKey &operator=(const PooledKey &) = delete;
        PooledKey(PooledKey &&) = delete;
        PooledKey &operator=(PooledKey &&) = delete;

        [[nodiscard]] BCRYPT_KEY_HANDLE get() const noexcept { return handle_; }

    private:
        KeyRegion &region_;
        size_t algorithm_index_;
        size_t slot_ = kPoolSize; // kPoolSize: none yet
        SRWLOCK &pool_lock_;
        CONDITION_VARIABLE &pool_free_;
        BCRYPT_KEY_HANDLE handle_ = nullptr;
    };
} // namespace hkdfguard::aead
