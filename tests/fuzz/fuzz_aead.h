#pragma once

// Shared by the encrypt and decrypt libFuzzer targets (fuzz_decrypt,
// fuzz_encrypt_round_trip, fuzz_aead_threads; spec
// docs/specs/aead-sessions-v1.md section 11.4): the session setup on top of
// fuzz_abi.h's world, key files, an independent strict base64 codec, and
// the answer the argument checks must give.
//
// The sessions run with the refresher in manual mode and the test clock
// stopped (aead_refresh.h, aead_session.h test seams): a session never
// expires, goes idle or refreshes unless a harness moves the clock and
// ticks, so the two single-threaded targets get the same answer for an
// input every time, and fuzz_aead_threads decides when evictions, refreshes
// and key file replacements happen.
//
// Elevated, fuzz_abi.h's Setup makes a real KEK and the key file holds a
// real payload: calls open a real session. Not elevated there is no KEK:
// every argument and value check still runs (they come before the key file
// is read), and every call that gets past them must fail cleanly.

#include "fuzz_abi.h"

#include "aead_format.h"  // AlgorithmAvailable
#include "aead_refresh.h" // the manual refresher
#include "aead_session.h" // the test clock

#include <string_view>

namespace fuzz {

// Where the test clock starts: far enough from zero that nothing looks
// older than the process.
inline constexpr uint64_t kClockStartMs = 10'000'000;

struct AeadWorld {
    int version = 2;      // the payload version of the key files
    bool have_kek = false; // whether a session can open
    bool chacha = false;  // whether CNG has ChaCha20-Poly1305 here
    std::string key_file; // UTF-8 path of the fixed key file
};

inline AeadWorld& TheAead() {
    static AeadWorld world;
    return world;
}

// The session policy every target runs under: the defaults, with F = 2.
inline hkdfguard::SessionPolicy FuzzSessionPolicy() {
    hkdfguard::SessionPolicy p;
    p.refresh_seconds = 60;
    p.max_refresh_failures = 2;
    p.idle_seconds = 900;
    p.max_sessions = 8;
    p.require_locked_memory = true;
    return p;
}

// Writes `bytes` to `name` in the world's private folder, replacing it in
// one step (a new file, then MoveFileExW over the old one), so a reader
// sees the old file or the new one, never half of either. The library
// opens key files sharing reads only, so a replacement can collide with a
// read in progress: retried for up to a second. Returns the UTF-8 path, or
// an empty string when the replacement never got in.
inline std::string WriteKeyFile(const std::wstring& name, const std::vector<uint8_t>& bytes) {
    const World& w = TheWorld();
    const std::wstring path = w.dir + L"\\" + name;
    const std::wstring temp = path + L"." + std::to_wstring(GetCurrentThreadId()) + L".tmp";
    HANDLE file = CreateFileW(temp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    const bool wrote = file != INVALID_HANDLE_VALUE &&
                       WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
                       written == bytes.size();
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    FUZZ_CHECK(wrote, "harness: could not write %ls", temp.c_str());
    for (int attempt = 0; attempt < 1000; ++attempt) {
        if (MoveFileExW(temp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            return Narrow(path);
        }
        const DWORD error = GetLastError();
        FUZZ_CHECK(error == ERROR_SHARING_VIOLATION || error == ERROR_ACCESS_DENIED,
                   "harness: could not replace %ls (error %lu)", path.c_str(), error);
        Sleep(1);
    }
    DeleteFileW(temp.c_str());
    return {};
}

// Locked memory is capped by the process's minimum working set; the
// library never raises it (spec 7.2), a host does. 32 MiB more than the
// default, for up to eight sessions and their staging copies.
inline void RaiseWorkingSet() {
    SIZE_T min_ws = 0;
    SIZE_T max_ws = 0;
    DWORD flags = 0;
    constexpr SIZE_T kMore = SIZE_T{32} << 20;
    if (!GetProcessWorkingSetSizeEx(GetCurrentProcess(), &min_ws, &max_ws, &flags) ||
        !SetProcessWorkingSetSizeEx(GetCurrentProcess(), min_ws + kMore, max_ws + kMore,
                                    QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE)) {
        Fail("harness: could not raise the working set (error %lu)", GetLastError());
    }
}

// Once per process, after fuzz_abi.h's Setup. `tag` becomes part of the
// service name: letters, digits and '.' only.
inline void SetupAead(const char* tag) {
    static bool done = false;
    if (done) return;
    done = true;
    Setup(tag);

    const World& w = TheWorld();
    // Checked here, not left to the KEK: unelevated, an invalid name would
    // only make every call refuse it, as the harness expects, and the
    // target would pass while testing nothing.
    FUZZ_CHECK(ServiceNameIsValid(w.service), "harness: \"%s\" is not a valid service name", w.service.c_str());
    AeadWorld& a = TheAead();
    a.version = w.have_kek[2] ? 2 : (w.have_kek[1] ? 1 : 2);
    a.have_kek = w.have_kek[a.version];
    UseVersion(a.version);
    hkdfguard::SetTestSessionPolicyOverride(FuzzSessionPolicy());
    hkdfguard::aead::SetTestManualRefresher(true);
    hkdfguard::aead::SetTestClock(kClockStartMs);
    a.chacha = hkdfguard::aead::AlgorithmAvailable(HKDFGUARD_AEAD_CHACHA20_POLY1305);
    RaiseWorkingSet();
    a.key_file = WriteKeyFile(L"session.key", w.genuine[a.version]);
    FUZZ_CHECK(!a.key_file.empty(), "harness: could not write the key file");
    std::fprintf(stderr, "fuzz setup: sessions %s, payload version %d, ChaCha20-Poly1305 %s\n",
                 a.have_kek ? "open" : "fail to open (no KEK)", a.version, a.chacha ? "available" : "unavailable");
}

// ---- strict base64, restated independently of src/base64_strict.cpp ----

// The standard alphabet, padded, nothing else; the bits padding leaves
// unused must be zero. nullopt for anything else, the empty string included.
inline std::optional<std::vector<uint8_t>> StrictBase64Decode(std::string_view text) {
    if (text.empty() || text.size() % 4 != 0) return std::nullopt;
    size_t pad = 0;
    if (text.back() == '=') pad = text[text.size() - 2] == '=' ? 2 : 1;
    const auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<uint8_t> out;
    out.reserve(text.size() / 4 * 3);
    uint32_t bits = 0;
    int held = 0;
    for (size_t i = 0; i < text.size() - pad; ++i) {
        const int v = value(text[i]);
        if (v < 0) return std::nullopt;
        bits = (bits << 6) | static_cast<uint32_t>(v);
        held += 6;
        if (held >= 8) {
            held -= 8;
            out.push_back(static_cast<uint8_t>(bits >> held));
        }
    }
    // What is left over is the padding's unused bits: 2 (one '=') or 4.
    if ((bits & ((1u << held) - 1)) != 0) return std::nullopt;
    return out;
}

inline std::string Base64Encode(const std::vector<uint8_t>& bytes) {
    static constexpr char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve((bytes.size() + 2) / 3 * 4);
    for (size_t i = 0; i < bytes.size(); i += 3) {
        const uint32_t b0 = bytes[i];
        const uint32_t b1 = i + 1 < bytes.size() ? bytes[i + 1] : 0;
        const uint32_t b2 = i + 2 < bytes.size() ? bytes[i + 2] : 0;
        const uint32_t group = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kAlphabet[(group >> 18) & 63]);
        out.push_back(kAlphabet[(group >> 12) & 63]);
        out.push_back(i + 1 < bytes.size() ? kAlphabet[(group >> 6) & 63] : '=');
        out.push_back(i + 2 < bytes.size() ? kAlphabet[group & 63] : '=');
    }
    return out;
}

// HKDFGUARD_AEAD_VALUE_LEN, restated.
inline size_t ValueLen(size_t plaintext_len) { return 4 * ((plaintext_len + HKDFGUARD_AEAD_OVERHEAD + 2) / 3); }

// ---- the arguments ----

// The algorithm: AES-256-GCM, ChaCha20-Poly1305, or any 16-bit number.
inline int ReadAlgorithm(In& in) {
    switch (in.u8() % 4) {
        case 1: return HKDFGUARD_AEAD_CHACHA20_POLY1305;
        case 2: return in.i16();
        default: return HKDFGUARD_AEAD_AES_256_GCM;
    }
}

// Whether this build, on this machine, takes `algorithm`.
inline bool AlgorithmSupported(int algorithm) {
    return algorithm == HKDFGUARD_AEAD_AES_256_GCM || (algorithm == HKDFGUARD_AEAD_CHACHA20_POLY1305 && TheAead().chacha);
}

// An input buffer as the call sees it: an allocation of exactly its
// length, or NULL; `len` is what the call is told.
struct Input {
    Exact storage;
    const uint8_t* ptr = nullptr;
    int len = 0;

    Input(const std::vector<uint8_t>& bytes, bool null) : storage(bytes), len(static_cast<int>(bytes.size())) {
        if (!null) ptr = storage.data();
    }
    // Declared shorter (or negative) than the bytes there: never longer,
    // which would only make the harness read out of bounds.
    void declare(int declared) { len = std::min(declared, len); }
    [[nodiscard]] const char* text() const { return reinterpret_cast<const char*>(ptr); }
    // A NULL pointer with a length, or a negative length.
    [[nodiscard]] bool bad() const { return len < 0 || (ptr == nullptr && len > 0); }
};

// The answer the checks before the key file must give, in the order
// hkdfguard.h documents, or nullopt when they all pass: the arguments, the
// algorithm, the service, the key file path.
inline std::optional<int> AeadArgumentVerdict(const Call& call, const Input& aad, const Input& data, int algorithm,
                                              const Service& service, bool path_null) {
    if (call.out_len_null || call.cap < 0 || aad.bad() || data.bad() || (call.out_null && call.cap > 0)) {
        return HKDFGUARD_ERR_INVALID_ARGUMENT;
    }
    if (!AlgorithmSupported(algorithm)) return HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED;
    if (!service.valid()) return HKDFGUARD_ERR_INVALID_SERVICE_NAME;
    if (path_null) return HKDFGUARD_ERR_INVALID_ARGUMENT;
    return std::nullopt;
}

// A call the library refused before writing anything: `out` untouched
// (BUFFER_TOO_SMALL, or out_len NULL) or zeroed, and *out_len as it was
// unless it reports a size.
inline void CheckRefusal(const char* what, const Ret& ret, const Call& call, int expected, int needed) {
    FUZZ_CHECK(ret.rc == expected, "%s: should return %d, got %d", what, expected, ret.rc);
    if (call.out_len_null) {
        FUZZ_CHECK(ret.untouched(), "%s: out_len NULL, but the buffer was written", what);
    } else if (ret.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL) {
        FUZZ_CHECK(ret.out_len == needed, "%s: BUFFER_TOO_SMALL reported %d, not %d", what, ret.out_len.value_or(-1), needed);
        FUZZ_CHECK(ret.untouched(), "%s: BUFFER_TOO_SMALL wrote to the buffer", what);
    } else {
        FUZZ_CHECK(ret.out_len == call.cap, "%s: a refused call changed *out_len from %d to %d", what, call.cap,
                   ret.out_len.value_or(-1));
        FUZZ_CHECK(call.out_null || ret.zeroed(), "%s: a refusal (%d) left bytes in the caller's buffer", what, ret.rc);
    }
}

// ---- the calls ----

inline Ret Encrypt(const char* service, const char* path, int algorithm, const Input& aad, const Input& plaintext,
                   const Call& call) {
    return WithBuffer(call, [&](uint8_t* out, int* out_len) {
        return hkdfguard_encrypt(service, path, algorithm, aad.ptr, aad.len, plaintext.ptr, plaintext.len,
                                 reinterpret_cast<char*>(out), out_len);
    });
}

inline Ret Decrypt(const char* service, const char* path, int algorithm, const Input& aad, const Input& value,
                   const Call& call) {
    return WithBuffer(call, [&](uint8_t* out, int* out_len) {
        return hkdfguard_decrypt(service, path, algorithm, aad.ptr, aad.len, value.text(), value.len, out, out_len);
    });
}

// Encrypts `plaintext` under the world's service and `path`: the value, or
// nullopt when the call fails (no KEK).
inline std::optional<std::string> Seal(const std::string& path, int algorithm, const std::vector<uint8_t>& aad,
                                       const std::vector<uint8_t>& plaintext) {
    const Input a(aad, false);
    const Input p(plaintext, false);
    const Call call{static_cast<int>(ValueLen(plaintext.size()) + 1), false, false};
    const Ret ret = Encrypt(TheWorld().service.c_str(), path.c_str(), algorithm, a, p, call);
    if (ret.rc != HKDFGUARD_OK) return std::nullopt;
    return std::string(ret.buf.begin(), ret.buf.begin() + *ret.out_len);
}

// The value with its decoded bytes edited, encoded again: still strict
// base64, so the call reaches the tag.
inline std::string EditDecoded(const std::string& value, size_t offset, uint8_t xor_with) {
    std::vector<uint8_t> raw = StrictBase64Decode(value).value_or(std::vector<uint8_t>{});
    if (raw.empty()) return value;
    raw[offset % raw.size()] ^= xor_with;
    return Base64Encode(raw);
}

} // namespace fuzz
