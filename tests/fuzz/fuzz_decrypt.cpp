// libFuzzer target for hkdfguard_decrypt (spec 11.4 "decrypt"): one fixed
// key file; the input supplies the algorithm, the AAD and the value text -
// arbitrary bytes, or a value the harness has just encrypted, edited as
// text or as its decoded bytes - and every shape of service string and
// output buffer. Every buffer is an allocation of exactly its length, so a
// read or write one byte outside it is a finding. Built only with
// -DHKDFGUARD_BUILD_FUZZERS=ON. See fuzz_abi.h and fuzz_aead.h.
//
// Input: algorithm, Service, flags (bit 0: key file path NULL, bit 1: aad
// NULL, bit 2: value NULL), aad (blob), the value (below), a declared
// value length (flag, then i16), Call. The value is a source byte (mod 3):
//   0  arbitrary text (blob);
//   1  sealed by the harness, then edited as text;
//   2  sealed by the harness, then edited as decoded bytes and encoded
//      again, so it stays strict base64 and reaches the tag check.
// A sealed value: plaintext (blob), flags (bit 0: sealed under the other
// algorithm, bit 1: sealed with other AAD, then that AAD as a blob), up to
// 8 edits (count, then u16 offset and u8 xor each; offsets wrap), and for
// text edits a cut (flag, u16) and an extension (blob).
//
// Properties, beyond "no crash":
//   - The checks before the key file answer in the documented order:
//     arguments, algorithm, service, path, the value (strict, padded,
//     standard base64 of at least 28 bytes, decided by the harness's own
//     decoder), capacity (BUFFER_TOO_SMALL reports the plaintext length,
//     and only below it).
//   - Past them, with a session: OK or CIPHERTEXT_AUTH_FAILED, and OK only
//     for exactly the value, algorithm and AAD the harness sealed - then
//     with exactly its plaintext, and nothing written past it.
//   - Every failure but BUFFER_TOO_SMALL zeroes the caller's buffer.
//   - Never INTERNAL_ERROR.
//
// Seeds: tests/fuzz/Make-AbiSeeds.ps1, from the spec's vectors.
#include "fuzz_aead.h"

using namespace fuzz;

namespace {

struct Sealed {
    std::string value; // as sealed, before any edit
    int algorithm = 0;
    std::vector<uint8_t> aad;
    std::vector<uint8_t> plaintext;
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    SetupAead("decrypt");
    In in{data, size};
    const AeadWorld& a = TheAead();

    const int algorithm = ReadAlgorithm(in);
    const Service service = Service::Read(in);
    const uint8_t flags = in.u8();
    const bool path_null = (flags & 1) != 0;
    const std::vector<uint8_t> aad_bytes = in.blob();

    std::optional<Sealed> sealed;
    std::string text;
    const uint8_t source = in.u8() % 3;
    if (source == 0) {
        const std::vector<uint8_t> raw = in.blob();
        text.assign(raw.begin(), raw.end());
    } else {
        Sealed s;
        s.plaintext = in.blob();
        const uint8_t how = in.u8();
        s.algorithm = AlgorithmSupported(algorithm) ? algorithm : HKDFGUARD_AEAD_AES_256_GCM;
        if ((how & 1) != 0 && a.chacha) {
            s.algorithm = s.algorithm == HKDFGUARD_AEAD_AES_256_GCM ? HKDFGUARD_AEAD_CHACHA20_POLY1305 : HKDFGUARD_AEAD_AES_256_GCM;
        }
        s.aad = (how & 2) != 0 ? in.blob() : aad_bytes;
        if (const auto value = Seal(a.key_file, s.algorithm, s.aad, s.plaintext)) {
            s.value = *value;
            text = *value;
            sealed = s;
        } else {
            FUZZ_CHECK(!a.have_kek, "decrypt: the harness could not seal a value with a session");
        }
        const size_t edits = in.u8() % 9;
        for (size_t i = 0; i < edits; ++i) {
            const size_t offset = in.u16();
            const uint8_t x = in.u8();
            if (source == 2) {
                text = EditDecoded(text, offset, x);
            } else if (!text.empty()) {
                text[offset % text.size()] = static_cast<char>(text[offset % text.size()] ^ x);
            }
        }
        if (source == 1) {
            if (in.flag()) text.resize(std::min<size_t>(in.u16(), text.size()));
            const std::vector<uint8_t> extend = in.blob();
            text.append(extend.begin(), extend.end());
        }
    }

    const Input aad(aad_bytes, (flags & 2) != 0);
    Input value(std::vector<uint8_t>(text.begin(), text.end()), (flags & 4) != 0);
    if (in.flag()) value.declare(in.i16());
    const Call call = Call::Read(in);

    const ServiceArg svc(service);
    const Exact path = CString(a.key_file);
    const Ret ret = Decrypt(svc.ptr, path_null ? nullptr : path.ptr(), algorithm, aad, value, call);
    FUZZ_CHECK(ret.rc != HKDFGUARD_ERR_INTERNAL_ERROR, "decrypt: INTERNAL_ERROR");
    FUZZ_CHECK(ret.rc <= 0, "decrypt: unknown positive status %d", ret.rc);

    // The checks before the key file.
    std::optional<int> verdict = AeadArgumentVerdict(call, aad, value, algorithm, service, path_null);
    int needed = 0;
    const std::string_view seen = value.ptr == nullptr || value.len <= 0
                                      ? std::string_view{}
                                      : std::string_view(value.text(), static_cast<size_t>(value.len));
    if (!verdict) {
        const auto decoded = StrictBase64Decode(seen);
        if (!decoded || decoded->size() < HKDFGUARD_AEAD_OVERHEAD) {
            verdict = HKDFGUARD_ERR_CIPHERTEXT_MALFORMED;
        } else {
            needed = static_cast<int>(decoded->size() - HKDFGUARD_AEAD_OVERHEAD);
            if (call.cap < needed) verdict = HKDFGUARD_ERR_BUFFER_TOO_SMALL;
        }
    }
    if (verdict) {
        CheckRefusal("decrypt", ret, call, *verdict, needed);
        return 0;
    }

    // Past them: the session and the tag.
    const bool exact = sealed && seen == sealed->value && algorithm == sealed->algorithm && aad_bytes == sealed->aad;
    if (ret.rc == HKDFGUARD_OK) {
        FUZZ_CHECK(exact, "decrypt: OK for a value the harness did not seal (or under another algorithm or AAD)");
        FUZZ_CHECK(ret.out_len == needed, "decrypt: OK with *out_len %d, not %d", ret.out_len.value_or(-1), needed);
        FUZZ_CHECK(std::equal(sealed->plaintext.begin(), sealed->plaintext.end(), ret.buf.begin()),
                   "decrypt: OK, but not the plaintext that was sealed");
        FUZZ_CHECK(std::all_of(ret.buf.begin() + needed, ret.buf.end(), [](uint8_t b) { return b == kFill; }),
                   "decrypt: OK wrote past the plaintext");
        return 0;
    }
    FUZZ_CHECK(ret.zeroed(), "decrypt: failure (rc %d) left bytes in the caller's buffer", ret.rc);
    FUZZ_CHECK(ret.out_len == call.cap, "decrypt: a failure changed *out_len from %d to %d", call.cap, ret.out_len.value_or(-1));
    if (a.have_kek && service.is_fuzz()) {
        FUZZ_CHECK(!exact, "decrypt: the value the harness sealed returned %d", ret.rc);
        FUZZ_CHECK(ret.rc == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED, "decrypt: with a session, returned %d", ret.rc);
    }
    return 0;
}
