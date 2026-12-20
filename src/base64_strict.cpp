#include "base64_strict.h"

#include "ct_classify.h"

namespace hkdfguard {
    namespace {
        constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    }

    void Base64Encode(std::span<const uint8_t> in, char *out) noexcept {
        size_t i = 0;
        size_t o = 0;
        for (; i + 3 <= in.size(); i += 3) {
            const uint32_t triple = (uint32_t{in[i]} << 16) | (uint32_t{in[i + 1]} << 8) | in[i + 2];
            out[o++] = kAlphabet[(triple >> 18) & 0x3F];
            out[o++] = kAlphabet[(triple >> 12) & 0x3F];
            out[o++] = kAlphabet[(triple >> 6) & 0x3F];
            out[o++] = kAlphabet[triple & 0x3F];
        }
        const size_t rest = in.size() - i;
        if (rest == 1) {
            const uint32_t v = uint32_t{in[i]} << 16;
            out[o++] = kAlphabet[(v >> 18) & 0x3F];
            out[o++] = kAlphabet[(v >> 12) & 0x3F];
            out[o++] = '=';
            out[o++] = '=';
        } else if (rest == 2) {
            const uint32_t v = (uint32_t{in[i]} << 16) | (uint32_t{in[i + 1]} << 8);
            out[o++] = kAlphabet[(v >> 18) & 0x3F];
            out[o++] = kAlphabet[(v >> 12) & 0x3F];
            out[o++] = kAlphabet[(v >> 6) & 0x3F];
            out[o++] = '=';
        }
    }

    bool Base64DecodeStrict(std::span<const char> text, std::span<uint8_t> out, size_t &decoded_len) noexcept {
        using ct::CtBase64;
        using ct::CtEq;

        decoded_len = 0;
        const size_t len = text.size();
        // Branches on the length alone, which the caller already knows.
        if (len == 0 || len % 4 != 0 || out.size() < Base64DecodeBufferLen(len)) {
            return false;
        }

        // Padding: '=' in the last place, or in the last two. Positions are
        // public, so branching on the index is fine; the characters decide
        // through masks only.
        const uint32_t pad_last = CtEq(static_cast<uint8_t>(text[len - 1]), '=');
        const uint32_t pad_prev = CtEq(static_cast<uint8_t>(text[len - 2]), '=');
        uint32_t ok = (pad_prev & (pad_last ^ 1u)) ^ 1u; // "x=" followed by a non-'=' is misplaced

        size_t o = 0;
        uint32_t v[4] = {};
        for (size_t q = 0; q < len; q += 4) {
            for (size_t k = 0; k < 4; ++k) {
                const size_t i = q + k;
                const uint32_t c = static_cast<uint8_t>(text[i]);
                uint32_t value = 0;
                const uint32_t member = CtBase64(c, '+', '/', value);
                uint32_t padding_here = 0;
                if (i == len - 1) {
                    padding_here = pad_last;
                } else if (i == len - 2) {
                    padding_here = pad_prev;
                }
                ok &= member | padding_here;
                v[k] = value; // 0 for '='
            }
            out[o++] = static_cast<uint8_t>((v[0] << 2) | (v[1] >> 4));
            out[o++] = static_cast<uint8_t>(((v[1] & 0x0F) << 4) | (v[2] >> 2));
            out[o++] = static_cast<uint8_t>(((v[2] & 0x03) << 6) | v[3]);
        }

        // Canonical: the bits the padding leaves unused are zero. With two
        // '=' the last quartet's second character carries 4 unused bits;
        // with one, its third carries 2.
        const uint32_t two = pad_prev & pad_last;
        const uint32_t one = pad_last & (pad_prev ^ 1u);
        ok &= (two & (CtEq(v[1] & 0x0F, 0) ^ 1u)) ^ 1u;
        ok &= (one & (CtEq(v[2] & 0x03, 0) ^ 1u)) ^ 1u;

        if (ok != 1u) {
            return false;
        }
        decoded_len = o - pad_last - pad_prev;
        return true;
    }
} // namespace hkdfguard
