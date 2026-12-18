#pragma once

// The working memory of a reveal (docs/specs/aead-sessions-v1.md section
// 7.4): every transient secret of an unwrap - the wrapping key K_wrap,
// version 1's shared secret Z, the HKDF PRK and T(1), the HMAC hash objects
// and the AES-GCM key object CNG keeps its key schedule in - is placed in a
// Staging area the caller supplies, never in an ordinary heap or stack
// buffer of the producer's own. hkdfguard_unwrap_dek backs it with a stack
// buffer (StackStaging); an encrypt/decrypt session backs it with its
// locked, dump-excluded, guard-paged slab (secure_pages.h), so a session's
// reveal never puts key material anywhere else this library controls.
//
// Header-only, so every producer (ecdh_hkdf.cpp, kek_v2.cpp, aes_gcm.cpp)
// can take a Staging& without each test and fuzz target that compiles
// those files needing another source file.

#include "hkdf_errors.h"   // HkdfGuardError
#include "secure_buffer.h" // SecureZero

#include <algorithm> // std::max
#include <cstddef>
#include <cstdint>
#include <span>
#include <utility> // std::move

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include <vector>
#endif

namespace hkdfguard {
    // A bump allocator over caller-owned memory. Take hands out the next
    // `len` bytes, 16-byte aligned (CNG's objects want at least pointer
    // alignment), zeroed; a Scope gives back everything taken inside it,
    // wiped, when it ends. The whole high-water mark is wiped when the
    // Staging is destroyed or Wipe() is called. It never allocates: running
    // out of room is HKDFGUARD_ERR_INTERNAL_ERROR, a sizing bug, never a
    // fallback to the heap.
    //
    // Not thread-safe: one reveal at a time uses one Staging.
    class Staging {
    public:
        explicit Staging(std::span<uint8_t> memory) noexcept : memory_(memory) {}
        ~Staging() { Wipe(); }
        Staging(const Staging &) = delete;
        Staging &operator=(const Staging &) = delete;
        Staging(Staging &&) = delete;
        Staging &operator=(Staging &&) = delete;

        // The next `len` bytes, zeroed (they are zero already: everything
        // given back is wiped).
        [[nodiscard]] std::span<uint8_t> Take(size_t len) {
            constexpr size_t kAlign = 16;
            const auto base = reinterpret_cast<uintptr_t>(memory_.data());
            const size_t start = ((base + top_ + kAlign - 1) & ~(uintptr_t{kAlign} - 1)) - base;
            if (start > memory_.size() || len > memory_.size() - start) {
                throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "reveal staging area too small");
            }
            top_ = start + len;
            high_water_ = (std::max)(high_water_, top_); // parenthesized: windows.h may define max
            return memory_.subspan(start, len);
        }

        template <size_t N>
        [[nodiscard]] std::span<uint8_t, N> Take() {
            return std::span<uint8_t, N>(Take(N).data(), N);
        }

        // Wipes everything ever taken and starts over.
        void Wipe() noexcept {
            SecureZero(memory_.data(), high_water_);
            top_ = 0;
            high_water_ = 0;
        }

        // The memory this staging area hands out from.
        [[nodiscard]] std::span<const uint8_t> memory() const noexcept { return memory_; }

        // Gives back - wiped - everything taken from `staging` while it
        // lives, on every way out of the scope, an exception included.
        // Declare it before whatever handle uses the memory (a CNG key or
        // hash), so the handle is destroyed first and the wipe follows.
        class Scope {
        public:
            explicit Scope(Staging &staging) noexcept : staging_(staging), mark_(staging.top_) {}
            ~Scope() {
                // A Wipe() inside the scope already zeroed everything and
                // moved the top below the mark: nothing is left to give
                // back, and subtracting would underflow (remediation ABI-5).
                if (staging_.top_ > mark_) {
                    SecureZero(staging_.memory_.data() + mark_, staging_.top_ - mark_);
                    staging_.top_ = mark_;
                }
            }
            Scope(const Scope &) = delete;
            Scope &operator=(const Scope &) = delete;
            Scope(Scope &&) = delete;
            Scope &operator=(Scope &&) = delete;

        private:
            Staging &staging_;
            size_t mark_;
        };

    private:
        std::span<uint8_t> memory_;
        size_t top_ = 0;
        size_t high_water_ = 0;
    };

    // A Staging backed by N bytes of this stack frame: hkdfguard_unwrap_dek's
    // and wrap's, whose secrets lived in stack SecureBuffers before. The
    // buffer is declared before the Staging, so the Staging's wipe runs
    // while the buffer is still alive.
    template <size_t N>
    class StackStaging {
    public:
        StackStaging() = default;
        ~StackStaging() = default; // staging_ wipes buffer_ as it goes
        StackStaging(const StackStaging &) = delete;
        StackStaging &operator=(const StackStaging &) = delete;
        StackStaging(StackStaging &&) = delete;
        StackStaging &operator=(StackStaging &&) = delete;

        Staging &get() noexcept { return staging_; }

    private:
        alignas(16) uint8_t buffer_[N] = {};
        Staging staging_{std::span<uint8_t>(buffer_)};
    };

    // Room for one reveal: version 1's HKDF (Z twice, PRK, T(1) and an
    // HMAC-SHA-512 hash object, 582 bytes on build 26300) and then the
    // AES-GCM key object (3,262 bytes on build 26300), with room for those
    // to grow in later Windows builds. A build that outgrows it fails
    // closed with HKDFGUARD_ERR_INTERNAL_ERROR, and the reveal tests catch it.
    constexpr size_t kRevealStagingBytes = 8192;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // The reveal-path probe (spec section 11.3), compiled only into test
    // builds: each producer records the address and length of every buffer
    // that held K_wrap, Z, the PRK, the DEK or a key object, at the place it
    // hands that buffer to CNG or NCrypt, so a test can assert that each lies
    // inside the slab. Per thread, so concurrent tests don't see each
    // other's reveals. Recording does nothing unless a probe was started.
    struct RevealProbeRange {
        const void *address;
        size_t length;
        const char *what;
    };

    struct RevealProbeState {
        bool active = false;
        std::vector<RevealProbeRange> ranges;
    };

    inline RevealProbeState &RevealProbe() {
        thread_local RevealProbeState state;
        return state;
    }

    inline void RevealProbeStart() {
        RevealProbe().ranges.clear();
        RevealProbe().active = true;
    }

    inline std::vector<RevealProbeRange> RevealProbeStop() {
        RevealProbe().active = false;
        return std::move(RevealProbe().ranges);
    }

    inline void RevealProbeRecord(const void *address, size_t length, const char *what) {
        if (RevealProbe().active) {
            RevealProbe().ranges.push_back({address, length, what});
        }
    }

#define HKDFGUARD_REVEAL_PROBE(address, length, what) ::hkdfguard::RevealProbeRecord((address), (length), (what))
#else
#define HKDFGUARD_REVEAL_PROBE(address, length, what) ((void)0)
#endif
} // namespace hkdfguard
