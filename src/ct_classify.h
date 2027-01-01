#pragma once

// Branch-free byte classification, shared by key_file.cpp's plaintext-key
// detector and base64_strict.cpp's decoder. Every helper returns 0 or 1 (or
// a value selected by one) and is straight-line arithmetic on uint32_t,
// with no data-dependent branch or table lookup, so how long a caller takes
// says nothing about the bytes it classified.

#include <cstddef>
#include <cstdint>

namespace hkdfguard::ct {
    // 1 if a == b, else 0 (inputs below 2^31).
    inline uint32_t CtEq(uint32_t a, uint32_t b) noexcept {
        return ((a ^ b) - 1u) >> 31;
    }

    // 1 if lo <= c <= hi, else 0 (inputs below 2^31): both differences
    // wrap negative exactly when c is inside.
    inline uint32_t CtInRange(uint32_t c, uint32_t lo, uint32_t hi) noexcept {
        return (((lo - 1u) - c) & (c - (hi + 1u))) >> 31 & 1u;
    }

    // a if cond is 1, b if it is 0.
    inline uint32_t CtSelect(uint32_t cond, uint32_t a, uint32_t b) noexcept {
        return b ^ ((a ^ b) & (0u - cond));
    }

    // Membership of c in the base64 alphabet whose 62nd and 63rd
    // characters are c62 and c63; its 6-bit value goes to `value` (0 when
    // c is not a member).
    inline uint32_t CtBase64(uint32_t c, uint32_t c62, uint32_t c63, uint32_t &value) noexcept {
        const uint32_t upper = CtInRange(c, 'A', 'Z');
        const uint32_t lower = CtInRange(c, 'a', 'z');
        const uint32_t digit = CtInRange(c, '0', '9');
        const uint32_t s62 = CtEq(c, c62);
        const uint32_t s63 = CtEq(c, c63);
        value = ((c - 'A') & (0u - upper)) | ((c - ('a' - 26u)) & (0u - lower)) |
                ((c + (52u - '0')) & (0u - digit)) | (62u & (0u - s62)) | (63u & (0u - s63));
        return upper | lower | digit | s62 | s63;
    }

    // Whether the `len` bytes at `a` and `b` are equal, in time that
    // depends only on `len`: every byte is visited, and the differences are
    // accumulated, never branched on. For key material (spec 7.3).
    inline bool CtEqualBytes(const uint8_t *a, const uint8_t *b, size_t len) noexcept {
        volatile uint8_t difference = 0; // volatile: no early exit can be derived
        for (size_t i = 0; i < len; ++i) {
            difference = static_cast<uint8_t>(difference | (a[i] ^ b[i]));
        }
        return difference == 0;
    }

    // Whether the `len` bytes at `a` are all zero, in time that depends only
    // on `len`. For a key a provider returned: one that reports success
    // without writing its output leaves the zeroed buffer as it was, and a
    // key of zeros would still round-trip (remediation KEK-10).
    inline bool CtAllZero(const uint8_t *a, size_t len) noexcept {
        volatile uint8_t bits = 0;
        for (size_t i = 0; i < len; ++i) {
            bits = static_cast<uint8_t>(bits | a[i]);
        }
        return bits == 0;
    }
} // namespace hkdfguard::ct
