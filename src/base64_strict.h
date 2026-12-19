#pragma once

// Strict, padded, standard base64 (RFC 4648 section 4), the text form of an
// encrypt/decrypt value (docs/specs/aead-sessions-v1.md section 3.4).
//
// Windows has no strict decoder of its own: CryptStringToBinaryA skips
// whitespace and accepts other leniencies the spec forbids. So this small
// codec does it. Base64 is an encoding, not a cryptographic primitive.

#include <cstddef>
#include <cstdint>
#include <span>

namespace hkdfguard {
    // Characters in the encoding of `n` bytes, not counting any NUL.
    constexpr size_t Base64EncodedLen(size_t n) noexcept {
        return 4 * ((n + 2) / 3);
    }

    // Bytes Base64DecodeStrict may write for `text_len` characters: the
    // decoded length before padding is subtracted.
    constexpr size_t Base64DecodeBufferLen(size_t text_len) noexcept {
        return text_len / 4 * 3;
    }

    // Writes the encoding of `in` to `out`, which holds at least
    // Base64EncodedLen(in.size()) characters. No NUL is written.
    void Base64Encode(std::span<const uint8_t> in, char *out) noexcept;

    // Decodes `text` into `out` (at least Base64DecodeBufferLen(text.size())
    // bytes) and sets `decoded_len`. Accepts exactly what Base64Encode
    // writes and nothing else: refuses an empty text, a length that isn't a
    // multiple of 4, any character outside A-Z a-z 0-9 + / (whitespace,
    // line endings, NUL, the URL-safe '-' and '_', a "enc::v1::" prefix),
    // '=' anywhere but the last one or two places, a lone '=' before a
    // non-'=' character, and non-zero unused bits in the last character
    // before the padding (non-canonical text).
    //
    // Constant-time in the characters: it branches only on the length,
    // visits every character once and decides with mask arithmetic
    // (ct_classify.h), so how long it takes says nothing about where the
    // first bad character sits. `out` is written for every quartet whatever
    // the result; on false its contents mean nothing.
    [[nodiscard]] bool Base64DecodeStrict(std::span<const char> text, std::span<uint8_t> out,
                                          size_t &decoded_len) noexcept;
} // namespace hkdfguard
