// libFuzzer target for hkdfguard_encrypt then hkdfguard_decrypt (spec 11.4
// "encrypt_round_trip"): arbitrary plaintext, AAD and algorithm, under one
// fixed key file, into an output buffer of every capacity. Every buffer is
// an allocation of exactly its length. Built only with
// -DHKDFGUARD_BUILD_FUZZERS=ON. See fuzz_abi.h and fuzz_aead.h.
//
// Input: algorithm, flags (bit 0: aad NULL, bit 1: plaintext NULL, bit 2:
// out_len NULL, bit 3: out NULL), aad (blob), plaintext (blob), capacity
// (mode mod 4: 0 exact, 1 one short, 2 exact plus a u8, 3 any i16), and a
// u16 bit to flip in the decoded value.
//
// Properties, beyond "no crash":
//   - The checks answer in the documented order: arguments, algorithm,
//     capacity (BUFFER_TOO_SMALL reports HKDFGUARD_AEAD_VALUE_LEN(n) + 1,
//     and only below it).
//   - With a session, encrypt succeeds, and its value is
//     HKDFGUARD_AEAD_VALUE_LEN(n) characters of strict, padded, standard
//     base64 of n + 28 bytes, then a NUL, and nothing past it written.
//   - Decrypt returns exactly the plaintext; with a capacity one short,
//     BUFFER_TOO_SMALL; with one bit flipped, other AAD, or the other
//     algorithm, CIPHERTEXT_AUTH_FAILED, the buffer zeroed.
//   - A second encryption of the same input uses another nonce.
//   - Without a session, every call that passes the checks fails cleanly.
//   - Never INTERNAL_ERROR.
//
// Seeds: tests/fuzz/Make-AbiSeeds.ps1, from the spec's vectors.
#include "fuzz_aead.h"

using namespace fuzz;

namespace {

// Decrypts `value` with exact buffers: the caller's view of the result.
Ret OpenValue(int algorithm, const std::vector<uint8_t>& aad, const std::string& value, int cap) {
    const AeadWorld& a = TheAead();
    const Input ad(aad, false);
    const Input v(std::vector<uint8_t>(value.begin(), value.end()), false);
    return Decrypt(TheWorld().service.c_str(), a.key_file.c_str(), algorithm, ad, v, Call{cap, false, false});
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    SetupAead("roundtrip");
    In in{data, size};
    const AeadWorld& a = TheAead();

    const int algorithm = ReadAlgorithm(in);
    const uint8_t flags = in.u8();
    const std::vector<uint8_t> aad_bytes = in.blob();
    const std::vector<uint8_t> plaintext = in.blob();
    const int needed = static_cast<int>(ValueLen(plaintext.size()) + 1);
    Call call;
    switch (in.u8() % 4) {
        case 0: call.cap = needed; break;
        case 1: call.cap = needed - 1; break;
        case 2: call.cap = needed + in.u8(); break;
        default: call.cap = in.i16(); break;
    }
    call.out_len_null = (flags & 4) != 0;
    call.out_null = (flags & 8) != 0;
    const uint16_t flip = in.u16();

    const Input aad(aad_bytes, (flags & 1) != 0);
    const Input pt(plaintext, (flags & 2) != 0);
    const Exact path = CString(a.key_file);
    const Ret ret = Encrypt(TheWorld().service.c_str(), path.ptr(), algorithm, aad, pt, call);
    FUZZ_CHECK(ret.rc != HKDFGUARD_ERR_INTERNAL_ERROR, "encrypt: INTERNAL_ERROR");
    FUZZ_CHECK(ret.rc <= 0, "encrypt: unknown positive status %d", ret.rc);

    Service fuzz_service;
    std::optional<int> verdict = AeadArgumentVerdict(call, aad, pt, algorithm, fuzz_service, false);
    if (!verdict && call.cap < needed) verdict = HKDFGUARD_ERR_BUFFER_TOO_SMALL;
    if (verdict) {
        CheckRefusal("encrypt", ret, call, *verdict, needed);
        return 0;
    }
    if (ret.rc != HKDFGUARD_OK) {
        FUZZ_CHECK(!a.have_kek, "encrypt: with a session, returned %d", ret.rc);
        FUZZ_CHECK(ret.zeroed() && ret.out_len == call.cap, "encrypt: failure (rc %d) left bytes in the caller's buffer", ret.rc);
        return 0;
    }
    FUZZ_CHECK(a.have_kek, "encrypt: OK with no KEK");

    // The value.
    const size_t value_len = ValueLen(plaintext.size());
    FUZZ_CHECK(ret.out_len == static_cast<int>(value_len), "encrypt: *out_len %d, not %zu", ret.out_len.value_or(-1), value_len);
    FUZZ_CHECK(ret.buf[value_len] == 0, "encrypt: the value is not NUL-terminated");
    FUZZ_CHECK(std::all_of(ret.buf.begin() + static_cast<std::ptrdiff_t>(value_len) + 1, ret.buf.end(),
                           [](uint8_t b) { return b == kFill; }),
               "encrypt: OK wrote past the value's NUL");
    const std::string value(ret.buf.begin(), ret.buf.begin() + static_cast<std::ptrdiff_t>(value_len));
    const auto raw = StrictBase64Decode(value);
    FUZZ_CHECK(raw.has_value(), "encrypt: the value is not strict base64");
    FUZZ_CHECK(raw->size() == plaintext.size() + HKDFGUARD_AEAD_OVERHEAD, "encrypt: the value decodes to %zu bytes, not %zu",
               raw->size(), plaintext.size() + HKDFGUARD_AEAD_OVERHEAD);

    // Back again.
    const int n = static_cast<int>(plaintext.size());
    const Ret back = OpenValue(algorithm, aad_bytes, value, n);
    FUZZ_CHECK(back.rc == HKDFGUARD_OK && back.out_len == n, "round trip: decrypt returned %d, *out_len %d", back.rc,
               back.out_len.value_or(-1));
    FUZZ_CHECK(back.buf == plaintext, "round trip: decrypt returned other bytes than were encrypted");
    if (n > 0) {
        const Ret shorter = OpenValue(algorithm, aad_bytes, value, n - 1);
        FUZZ_CHECK(shorter.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && shorter.out_len == n && shorter.untouched(),
                   "round trip: a capacity one short returned %d, *out_len %d", shorter.rc, shorter.out_len.value_or(-1));
    }

    // Anything else fails the tag.
    const auto refused = [&](const char* what, const Ret& r) {
        FUZZ_CHECK(r.rc == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED && r.zeroed(), "round trip: %s returned %d", what, r.rc);
    };
    refused("one bit flipped", OpenValue(algorithm, aad_bytes, EditDecoded(value, flip / 8, static_cast<uint8_t>(1u << (flip % 8))), n));
    std::vector<uint8_t> other_aad = aad_bytes;
    other_aad.push_back(static_cast<uint8_t>(flip));
    refused("other AAD", OpenValue(algorithm, other_aad, value, n));
    if (a.chacha) {
        const int other = algorithm == HKDFGUARD_AEAD_AES_256_GCM ? HKDFGUARD_AEAD_CHACHA20_POLY1305 : HKDFGUARD_AEAD_AES_256_GCM;
        refused("the other algorithm", OpenValue(other, aad_bytes, value, n));
    }

    // A fresh nonce every time: the first 16 characters encode it.
    const auto again = Seal(a.key_file, algorithm, aad_bytes, plaintext);
    FUZZ_CHECK(again.has_value() && again->compare(0, 16, value, 0, 16) != 0, "encrypt: two encryptions used one nonce");
    return 0;
}
