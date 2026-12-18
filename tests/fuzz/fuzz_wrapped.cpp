// libFuzzer target for the wrapped-key entry points (spec
// docs/specs/aead-sessions-v1.md sections 16-17; ADR-0005):
// hkdfguard_encrypt_wrapped, hkdfguard_decrypt_wrapped,
// hkdfguard_wrapped_key_release and hkdfguard_rewrap_dek. The input picks
// the function, the payload - the world's genuine one, arbitrary bytes, or
// the genuine one edited, cut and extended, declared at any length - and
// every shape of service string and output buffer. Every buffer is an
// allocation of exactly its length, so a read or write one byte outside it
// is a finding. Built only with -DHKDFGUARD_BUILD_FUZZERS=ON. See
// fuzz_abi.h and fuzz_aead.h.
//
// Input: function (mod 4), algorithm, Service, flags (bit 0: payload NULL,
// bit 1: aad NULL, bit 2: data NULL, bit 3: release after the call), the
// payload (fuzz_abi.h ReadPayload), a declared payload length (flag, then
// i16), aad (blob), data (blob: the plaintext, or for decrypt a source byte
// - 0 arbitrary text, else the harness's own value sealed through the key
// file holding the genuine payload, with one byte of its text xored), Call.
//
// Properties, beyond "no crash":
//   - The checks before any session answer in the documented order:
//     arguments, algorithm, service, a payload_len above
//     HKDFGUARD_WRAPPED_MAX_LEN (PAYLOAD_MALFORMED), the value (decrypt),
//     capacity; for rewrap, arguments, service, capacity, then the payload.
//   - OK only for exactly the genuine payload under the world's service,
//     with a KEK - and then always OK (no age policy is set).
//   - A payload that fails the wire format's structure never reaches a
//     provider: PAYLOAD_MALFORMED or PAYLOAD_UNSUPPORTED (or, for version
//     1, VERSION_REFUSED).
//   - Decrypt: OK only for the value the harness sealed, with its
//     plaintext; a value sealed through a key file opens through the
//     payload (the same DEK).
//   - Rewrap: OK writes HKDFGUARD_WRAPPED_MAX_LEN bytes that parse, keep
//     dek_created_at, and unwrap to the world's DEK; nothing past them.
//   - Every failure but BUFFER_TOO_SMALL zeroes the caller's buffer.
//   - Release: OK for every well-formed call, whether or not a session
//     existed; never INTERNAL_ERROR anywhere.
//
// Seeds: none needed beyond the empty input: the payload source byte
// reaches the genuine payload at once.
#include "fuzz_aead.h"

using namespace fuzz;

namespace {

enum class Fn : uint8_t { Encrypt, Decrypt, Release, Rewrap };

uint64_t CreatedAt(std::span<const uint8_t> p) {
    uint64_t v = 0;
    for (size_t i = 0; i < 8; ++i) v |= uint64_t{p[40 + i]} << (8 * i);
    return v;
}

// The bytes the call is told about.
std::vector<uint8_t> Seen(const Input& in) {
    if (in.ptr == nullptr || in.len <= 0) return {};
    return {in.ptr, in.ptr + in.len};
}

// The codes a payload whose structure is wrong may get.
bool StructuralCode(int rc) {
    return rc == HKDFGUARD_ERR_PAYLOAD_MALFORMED || rc == HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED ||
           rc == HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    SetupAead("wrapped");
    In in{data, size};
    const AeadWorld& a = TheAead();
    const World& w = TheWorld();
    const std::vector<uint8_t>& genuine = w.genuine[a.version];

    const auto fn = static_cast<Fn>(in.u8() % 4);
    const int algorithm = ReadAlgorithm(in);
    const Service service = Service::Read(in);
    const uint8_t flags = in.u8();
    Input payload(ReadPayload(in, a.version), (flags & 1) != 0);
    if (in.flag()) payload.declare(in.i16());
    const std::vector<uint8_t> aad_bytes = in.blob();

    std::vector<uint8_t> data_bytes;
    std::optional<std::string> sealed_value;
    std::vector<uint8_t> sealed_plaintext;
    if (fn == Fn::Decrypt && in.u8() % 2 == 1) {
        sealed_plaintext = in.blob();
        const int alg = AlgorithmSupported(algorithm) ? algorithm : HKDFGUARD_AEAD_AES_256_GCM;
        sealed_value = Seal(a.key_file, alg, aad_bytes, sealed_plaintext);
        FUZZ_CHECK(sealed_value.has_value() || !a.have_kek, "decrypt: the harness could not seal a value with a session");
        std::string text = sealed_value.value_or("");
        const uint16_t at = in.u16();
        const uint8_t x = in.u8();
        if (!text.empty()) text[at % text.size()] = static_cast<char>(text[at % text.size()] ^ x);
        data_bytes.assign(text.begin(), text.end());
    } else {
        data_bytes = in.blob();
    }
    const Input aad(aad_bytes, (flags & 2) != 0);
    const Input dat(data_bytes, (flags & 4) != 0);
    const Call call = Call::Read(in);
    const ServiceArg svc(service);

    const std::vector<uint8_t> seen = Seen(payload);
    const std::vector<uint8_t> payload_before = payload.storage.copy();
    const bool is_genuine = seen == genuine && service.is_fuzz();
    const bool payload_args_bad = payload.ptr == nullptr || payload.len < 1;
    const bool too_long = payload.len > HKDFGUARD_WRAPPED_MAX_LEN;

    // ---- release ----
    if (fn == Fn::Release) {
        const int rc = hkdfguard_wrapped_key_release(svc.ptr, payload.ptr, payload.len);
        int expected = HKDFGUARD_OK;
        if (payload_args_bad) expected = HKDFGUARD_ERR_INVALID_ARGUMENT;
        else if (!service.valid()) expected = HKDFGUARD_ERR_INVALID_SERVICE_NAME;
        else if (too_long) expected = HKDFGUARD_ERR_PAYLOAD_MALFORMED;
        FUZZ_CHECK(rc == expected, "release: should return %d, got %d", expected, rc);
        return 0;
    }

    // ---- rewrap ----
    if (fn == Fn::Rewrap) {
        const Ret ret = WithBuffer(call, [&](uint8_t* out, int* out_len) {
            return hkdfguard_rewrap_dek(svc.ptr, payload.ptr, payload.len, out, out_len);
        });
        FUZZ_CHECK(payload.storage.copy() == payload_before, "rewrap: the caller's payload was modified");
        FUZZ_CHECK(ret.rc != HKDFGUARD_ERR_INTERNAL_ERROR, "rewrap: INTERNAL_ERROR");
        FUZZ_CHECK(ret.rc <= 0, "rewrap: unknown positive status %d", ret.rc);
        std::optional<int> verdict;
        if (payload_args_bad || call.out_len_null || call.cap < 0 || (call.out_null && call.cap > 0)) {
            verdict = HKDFGUARD_ERR_INVALID_ARGUMENT;
        } else if (!service.valid()) {
            verdict = HKDFGUARD_ERR_INVALID_SERVICE_NAME;
        } else if (call.cap < HKDFGUARD_WRAPPED_MAX_LEN) {
            verdict = HKDFGUARD_ERR_BUFFER_TOO_SMALL;
        }
        if (verdict) {
            FUZZ_CHECK(ret.rc == *verdict, "rewrap: should return %d, got %d", *verdict, ret.rc);
            FUZZ_CHECK(ret.untouched(), "rewrap: an early refusal (%d) wrote to the buffer", ret.rc);
            if (ret.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL) {
                FUZZ_CHECK(ret.out_len == HKDFGUARD_WRAPPED_MAX_LEN, "rewrap: BUFFER_TOO_SMALL reported %d",
                           ret.out_len.value_or(-1));
            } else if (!call.out_len_null) {
                FUZZ_CHECK(ret.out_len == call.cap, "rewrap: a refusal changed *out_len");
            }
            return 0;
        }
        if (ret.rc != HKDFGUARD_OK) {
            FUZZ_CHECK(ret.zeroed(), "rewrap: failure (rc %d) left bytes in the caller's buffer", ret.rc);
            FUZZ_CHECK(ret.out_len == call.cap, "rewrap: a failure changed *out_len");
            if (too_long || !PayloadParses(seen)) {
                FUZZ_CHECK(StructuralCode(ret.rc), "rewrap: a malformed payload returned %d", ret.rc);
            }
            FUZZ_CHECK(!(is_genuine && a.have_kek), "rewrap: the genuine payload failed with %d", ret.rc);
            return 0;
        }
        FUZZ_CHECK(is_genuine && a.have_kek, "rewrap: OK for a payload that is not the genuine one under its service");
        FUZZ_CHECK(ret.out_len == HKDFGUARD_WRAPPED_MAX_LEN, "rewrap: OK with *out_len %d", ret.out_len.value_or(-1));
        const std::vector<uint8_t> fresh(ret.buf.begin(), ret.buf.begin() + HKDFGUARD_WRAPPED_MAX_LEN);
        FUZZ_CHECK(std::all_of(ret.buf.begin() + HKDFGUARD_WRAPPED_MAX_LEN, ret.buf.end(), [](uint8_t b) { return b == kFill; }),
                   "rewrap: OK wrote past the payload");
        FUZZ_CHECK(PayloadParses(fresh), "rewrap: the new payload does not parse");
        FUZZ_CHECK(CreatedAt(fresh) == CreatedAt(genuine), "rewrap: dek_created_at changed");
        FUZZ_CHECK(fresh != genuine, "rewrap: the new payload is the old one (no new salt and nonce)");
        const Ret dek = Unwrap(Service{}, fresh, Call{HKDFGUARD_DEK_LEN, false, false});
        FUZZ_CHECK(dek.rc == HKDFGUARD_OK && std::equal(dek.buf.begin(), dek.buf.end(), w.dek),
                   "rewrap: the new payload does not unwrap to the DEK (rc %d)", dek.rc);
        return 0;
    }

    // ---- encrypt / decrypt ----
    const bool encrypting = fn == Fn::Encrypt;
    const Ret ret = WithBuffer(call, [&](uint8_t* out, int* out_len) {
        return encrypting ? hkdfguard_encrypt_wrapped(svc.ptr, payload.ptr, payload.len, algorithm, aad.ptr, aad.len,
                                                      dat.ptr, dat.len, reinterpret_cast<char*>(out), out_len)
                          : hkdfguard_decrypt_wrapped(svc.ptr, payload.ptr, payload.len, algorithm, aad.ptr, aad.len,
                                                      dat.text(), dat.len, out, out_len);
    });
    const char* what = encrypting ? "encrypt_wrapped" : "decrypt_wrapped";
    FUZZ_CHECK(payload.storage.copy() == payload_before, "%s: the caller's payload was modified", what);
    FUZZ_CHECK(ret.rc != HKDFGUARD_ERR_INTERNAL_ERROR, "%s: INTERNAL_ERROR", what);
    FUZZ_CHECK(ret.rc <= 0, "%s: unknown positive status %d", what, ret.rc);

    std::optional<int> verdict;
    int needed = 0;
    if (call.out_len_null || call.cap < 0 || aad.bad() || dat.bad() || (call.out_null && call.cap > 0) ||
        payload_args_bad) {
        verdict = HKDFGUARD_ERR_INVALID_ARGUMENT;
    } else if (!AlgorithmSupported(algorithm)) {
        verdict = HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED;
    } else if (!service.valid()) {
        verdict = HKDFGUARD_ERR_INVALID_SERVICE_NAME;
    } else if (too_long) {
        verdict = HKDFGUARD_ERR_PAYLOAD_MALFORMED;
    } else if (encrypting) {
        needed = static_cast<int>(ValueLen(static_cast<size_t>(std::max(dat.len, 0))) + 1);
        if (call.cap < needed) verdict = HKDFGUARD_ERR_BUFFER_TOO_SMALL;
    } else {
        const std::string_view text = dat.ptr == nullptr || dat.len <= 0
                                          ? std::string_view{}
                                          : std::string_view(dat.text(), static_cast<size_t>(dat.len));
        const auto decoded = StrictBase64Decode(text);
        if (!decoded || decoded->size() < HKDFGUARD_AEAD_OVERHEAD) {
            verdict = HKDFGUARD_ERR_CIPHERTEXT_MALFORMED;
        } else {
            needed = static_cast<int>(decoded->size() - HKDFGUARD_AEAD_OVERHEAD);
            if (call.cap < needed) verdict = HKDFGUARD_ERR_BUFFER_TOO_SMALL;
        }
    }
    if (verdict) {
        CheckRefusal(what, ret, call, *verdict, needed);
        return 0;
    }

    if (ret.rc != HKDFGUARD_OK) {
        FUZZ_CHECK(ret.zeroed(), "%s: failure (rc %d) left bytes in the caller's buffer", what, ret.rc);
        FUZZ_CHECK(ret.out_len == call.cap, "%s: a failure changed *out_len from %d to %d", what, call.cap,
                   ret.out_len.value_or(-1));
        if (!PayloadParses(seen)) {
            FUZZ_CHECK(StructuralCode(ret.rc), "%s: a malformed payload returned %d", what, ret.rc);
        }
        if (is_genuine && a.have_kek) {
            FUZZ_CHECK(!encrypting, "encrypt_wrapped: the genuine payload failed with %d", ret.rc);
            FUZZ_CHECK(ret.rc == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED, "decrypt_wrapped: the genuine payload returned %d",
                       ret.rc);
        }
    } else {
        FUZZ_CHECK(is_genuine && a.have_kek, "%s: OK for a payload that is not the genuine one under its service", what);
        if (encrypting) {
            const size_t value_len = ValueLen(static_cast<size_t>(dat.len));
            FUZZ_CHECK(ret.out_len == static_cast<int>(value_len) && ret.buf[value_len] == 0,
                       "encrypt_wrapped: OK with *out_len %d", ret.out_len.value_or(-1));
            // Through the key file holding the same DEK.
            const std::string value(ret.buf.begin(), ret.buf.begin() + static_cast<std::ptrdiff_t>(value_len));
            const Input v(std::vector<uint8_t>(value.begin(), value.end()), false);
            const Ret back = Decrypt(w.service.c_str(), a.key_file.c_str(), algorithm, Input(aad_bytes, false), v,
                                     Call{std::max(dat.len, 0), false, false});
            FUZZ_CHECK(back.rc == HKDFGUARD_OK && back.buf == Seen(dat),
                       "encrypt_wrapped: the value does not decrypt through the key file (rc %d)", back.rc);
        } else {
            FUZZ_CHECK(sealed_value.has_value() && data_bytes == std::vector<uint8_t>(sealed_value->begin(), sealed_value->end()),
                       "decrypt_wrapped: OK for a value the harness did not seal");
            FUZZ_CHECK(ret.out_len == needed && std::equal(sealed_plaintext.begin(), sealed_plaintext.end(), ret.buf.begin()),
                       "decrypt_wrapped: OK, but not the plaintext that was sealed");
            FUZZ_CHECK(std::all_of(ret.buf.begin() + needed, ret.buf.end(), [](uint8_t b) { return b == kFill; }),
                       "decrypt_wrapped: OK wrote past the plaintext");
        }
    }
    if ((flags & 8) != 0 && !payload_args_bad && !too_long && service.valid()) {
        FUZZ_CHECK(hkdfguard_wrapped_key_release(svc.ptr, payload.ptr, payload.len) == HKDFGUARD_OK,
                   "release after %s did not return OK", what);
    }
    return 0;
}
