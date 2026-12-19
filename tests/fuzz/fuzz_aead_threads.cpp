// libFuzzer target for encrypt and decrypt under concurrency (spec 11.4
// "aead_threads"): up to four threads at once over three key files, each a
// sequence of round trips, decryptions of stored, tampered and other key
// files' values, and the events a session lives through, driven by the
// harness: refresh ticks, idle evictions, failing refreshes, a refresh
// that reveals another DEK, and key file replacements. Every thread owns
// its buffers, each an allocation of exactly its length. Built only with
// -DHKDFGUARD_BUILD_FUZZERS=ON. See fuzz_abi.h, fuzz_aead.h and
// fuzz_api_threads.cpp, which this follows.
//
// The key files: a.key and b.key hold the same DEK (two payloads of it,
// written in turn by replacements), c.key another. So a value sealed under
// a.key opens under b.key and never under c.key.
//
// Input: thread count, then per thread an operation count and its
// operations.
//
// Properties, beyond "no crash, hang or sanitizer report":
//   - A decryption that succeeds returns exactly what was sealed: never
//     another thread's plaintext, another key's, or a tampered value's.
//   - With a session and nothing in the input moving the clock, failing a
//     refresh or replacing a key file, every call succeeds: other threads'
//     calls never make one fail. With the clock moving or refreshes
//     failing, a call may also find its session suspended
//     (SESSION_SUSPENDED); with replacements, a call that opens a session
//     may find the key file in use (FILE_IO: MoveFileExW holds the file it
//     replaces open for deletion, and the library refuses a file another
//     handle may change). Nothing else.
//   - Never INTERNAL_ERROR.
//
// Seeds: tests/fuzz/Make-AbiSeeds.ps1.
#include "fuzz_aead.h"

#include <array>
#include <atomic>
#include <thread>

using namespace fuzz;
namespace aead = hkdfguard::aead;

namespace {

constexpr size_t kFiles = 3;
constexpr const wchar_t* kFileNames[kFiles] = {L"a.key", L"b.key", L"c.key"};
constexpr int kAlgorithms[] = {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305};

// The DEK each file holds: a.key and b.key the world's, c.key its own.
size_t DekOf(size_t file) { return file == 2 ? 1 : 0; }

struct Files {
    std::array<std::string, kFiles> path;
    // Two payloads of each file's DEK: a replacement writes one of them.
    std::array<std::array<std::vector<uint8_t>, 2>, kFiles> payload;
    // A value sealed under each file at setup, by algorithm (index 0: AES,
    // 1: ChaCha), with StoredAad(). Empty without a session.
    std::array<std::array<std::string, 2>, kFiles> stored;
};

std::vector<uint8_t> StoredAad() { return {'s', 't', 'o', 'r', 'e', 'd'}; }

std::vector<uint8_t> StoredPlaintext(size_t file) {
    // The DEK's, not the file's: a.key and b.key's values are one another's.
    return {'s', 'e', 'c', 'r', 'e', 't', static_cast<uint8_t>('0' + DekOf(file))};
}

Files& TheFiles() {
    static Files files;
    return files;
}

std::vector<uint8_t> Wrap(const uint8_t* dek) {
    std::vector<uint8_t> payload(HKDFGUARD_WRAPPED_MAX_LEN);
    int len = HKDFGUARD_WRAPPED_MAX_LEN;
    const int rc = hkdfguard_wrap_dek(TheWorld().service.c_str(), dek, HKDFGUARD_DEK_LEN, payload.data(), &len);
    FUZZ_CHECK(rc == HKDFGUARD_OK && len == HKDFGUARD_WRAPPED_MAX_LEN, "harness: hkdfguard_wrap_dek returned %d", rc);
    return payload;
}

void SetupFiles() {
    static bool done = false;
    if (done) return;
    done = true;
    const World& w = TheWorld();
    const AeadWorld& a = TheAead();
    Files& f = TheFiles();
    uint8_t other_dek[HKDFGUARD_DEK_LEN];
    for (size_t i = 0; i < sizeof(other_dek); ++i) other_dek[i] = static_cast<uint8_t>(0xC0 + i);
    for (size_t k = 0; k < kFiles; ++k) {
        for (size_t v = 0; v < 2; ++v) {
            if (a.have_kek) {
                f.payload[k][v] = Wrap(DekOf(k) == 0 ? w.dek : other_dek);
            } else {
                f.payload[k][v] = StandInPayload(a.version);
                f.payload[k][v].back() = static_cast<uint8_t>(k * 2 + v); // the files' contents differ
            }
        }
        f.path[k] = WriteKeyFile(kFileNames[k], f.payload[k][0]);
        FUZZ_CHECK(!f.path[k].empty(), "harness: could not write %ls", kFileNames[k]);
        for (size_t alg = 0; alg < 2; ++alg) {
            if (!a.have_kek || !AlgorithmSupported(kAlgorithms[alg])) continue;
            const auto value = Seal(f.path[k], kAlgorithms[alg], StoredAad(), StoredPlaintext(k));
            FUZZ_CHECK(value.has_value(), "harness: could not seal a value under %ls", kFileNames[k]);
            f.stored[k][alg] = *value;
        }
    }
}

struct Op {
    uint8_t kind = 0;
    size_t file = 0;
    size_t alg = 0; // index into kAlgorithms
    uint8_t len = 0;
    uint8_t byte = 0;
    uint16_t offset = 0;
    bool flag = false;
};

constexpr uint8_t kOpKinds = 9;

// What an input does that may make a call fail.
struct Disruption {
    bool suspends = false; // operations 4, 5, 7 and 8 move the clock or fail refreshes
    bool replaces = false; // operation 6 replaces a key file

    void add(const Op& op) {
        suspends = suspends || op.kind == 4 || op.kind == 5 || op.kind == 7 || op.kind == 8;
        replaces = replaces || op.kind == 6;
    }
    [[nodiscard]] bool allows(int rc) const {
        return (suspends && rc == HKDFGUARD_ERR_SESSION_SUSPENDED) || (replaces && rc == HKDFGUARD_ERR_FILE_IO);
    }
};

Op ReadOp(In& in) {
    Op op;
    op.kind = in.u8() % kOpKinds;
    switch (op.kind) {
        case 0: // round trip: file, algorithm, plaintext length and byte
            op.file = in.u8() % kFiles;
            op.alg = in.u8() & 1;
            op.len = in.u8();
            op.byte = in.u8();
            break;
        case 1: // decrypt the stored value
        case 3: // decrypt the stored value under the next file
            op.file = in.u8() % kFiles;
            op.alg = in.u8() & 1;
            break;
        case 2: // decrypt the stored value with a decoded byte changed
            op.file = in.u8() % kFiles;
            op.alg = in.u8() & 1;
            op.offset = in.u16();
            op.byte = in.u8();
            break;
        case 4: op.len = in.u8(); break; // tick, after that many seconds
        case 6: // replace the file: with the same bytes (a new file ID), or the other payload
            op.file = in.u8() % kFiles;
            op.flag = in.flag();
            break;
        default: break; // 5 idle eviction, 7 a failing refresh, 8 a refresh that reveals another DEK
    }
    return op;
}

void Tick(uint64_t advance_ms) {
    aead::AdvanceTestClock(advance_ms);
    aead::TestRefreshTick();
    aead::TestWaitForRefreshIdle();
}

// What a call may return: OK, or what the input's disruptions allow;
// without a session, any clean failure.
void CheckCode(const char* what, int rc, Disruption disrupted) {
    FUZZ_CHECK(rc != HKDFGUARD_ERR_INTERNAL_ERROR && rc <= 0, "threads: %s returned %d", what, rc);
    if (!TheAead().have_kek) {
        FUZZ_CHECK(rc != HKDFGUARD_OK, "threads: %s succeeded with no KEK", what);
        return;
    }
    FUZZ_CHECK(rc == HKDFGUARD_OK || disrupted.allows(rc), "threads: %s returned %d", what, rc);
}

// Decrypts `value` under file `file`; `expected` is the plaintext it must
// give, or nullopt when it must fail the tag.
void DecryptAs(const char* what, size_t file, int algorithm, const std::string& value,
               const std::optional<std::vector<uint8_t>>& expected, Disruption disrupted) {
    const Input aad(StoredAad(), false);
    const Input v(std::vector<uint8_t>(value.begin(), value.end()), false);
    const Call call{64, false, false};
    const Exact path = CString(TheFiles().path[file]);
    const Ret ret = Decrypt(TheWorld().service.c_str(), path.ptr(), algorithm, aad, v, call);
    if (ret.rc == HKDFGUARD_OK) {
        FUZZ_CHECK(expected.has_value(), "threads: %s succeeded", what);
        FUZZ_CHECK(ret.out_len == static_cast<int>(expected->size()) && std::equal(expected->begin(), expected->end(), ret.buf.begin()),
                   "threads: %s returned another plaintext", what);
        return;
    }
    FUZZ_CHECK(ret.zeroed(), "threads: %s failed (rc %d) and left bytes in the buffer", what, ret.rc);
    if (expected.has_value()) {
        CheckCode(what, ret.rc, disrupted);
    } else {
        FUZZ_CHECK(ret.rc == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED || disrupted.allows(ret.rc),
                   "threads: %s returned %d", what, ret.rc);
    }
}

void Run(const Op& op, Disruption disrupted) {
    const Files& f = TheFiles();
    const int algorithm = AlgorithmSupported(kAlgorithms[op.alg]) ? kAlgorithms[op.alg] : HKDFGUARD_AEAD_AES_256_GCM;
    const size_t alg = algorithm == HKDFGUARD_AEAD_AES_256_GCM ? 0 : 1;
    switch (op.kind) {
        case 0: {
            // A plaintext only this operation knows: what comes back must be it.
            const std::vector<uint8_t> plaintext(op.len, op.byte);
            const std::vector<uint8_t> aad_bytes = {op.byte, op.len};
            const Input aad(aad_bytes, false);
            const Input pt(plaintext, false);
            const Call call{static_cast<int>(ValueLen(plaintext.size()) + 1), false, false};
            const Exact path = CString(f.path[op.file]);
            const Ret sealed = Encrypt(TheWorld().service.c_str(), path.ptr(), algorithm, aad, pt, call);
            CheckCode("encrypt", sealed.rc, disrupted);
            if (sealed.rc != HKDFGUARD_OK) {
                FUZZ_CHECK(sealed.zeroed(), "threads: encrypt failed (rc %d) and left bytes in the buffer", sealed.rc);
                break;
            }
            const Input value(std::vector<uint8_t>(sealed.buf.begin(), sealed.buf.begin() + *sealed.out_len), false);
            const Call out{op.len, false, false};
            const Ret back = Decrypt(TheWorld().service.c_str(), path.ptr(), algorithm, aad, value, out);
            CheckCode("decrypt of this thread's value", back.rc, disrupted);
            if (back.rc == HKDFGUARD_OK) {
                FUZZ_CHECK(back.buf == plaintext, "threads: a round trip returned another plaintext");
            }
            break;
        }
        case 1:
            if (f.stored[op.file][alg].empty()) break;
            DecryptAs("decrypt of a stored value", op.file, algorithm, f.stored[op.file][alg], StoredPlaintext(op.file), disrupted);
            break;
        case 2: {
            const std::string& value = f.stored[op.file][alg];
            if (value.empty()) break;
            std::optional<std::vector<uint8_t>> expected;
            if (op.byte == 0) expected = StoredPlaintext(op.file);
            DecryptAs("decrypt of a tampered value", op.file, algorithm, EditDecoded(value, op.offset, op.byte), expected, disrupted);
            break;
        }
        case 3: {
            const std::string& value = f.stored[op.file][alg];
            if (value.empty()) break;
            const size_t under = (op.file + 1) % kFiles;
            std::optional<std::vector<uint8_t>> expected;
            if (DekOf(under) == DekOf(op.file)) expected = StoredPlaintext(op.file);
            DecryptAs("decrypt under another key file", under, algorithm, value, expected, disrupted);
            break;
        }
        case 4: Tick(uint64_t{op.len} * 1000); break;
        case 5: Tick(uint64_t{FuzzSessionPolicy().idle_seconds + 1} * 1000); break;
        case 6: {
            // The other payload holds the same DEK: only the file changes.
            const std::string written = WriteKeyFile(kFileNames[op.file], f.payload[op.file][op.flag ? 1 : 0]);
            FUZZ_CHECK(written.empty() || written == f.path[op.file], "harness: replaced another file");
            break;
        }
        case 7:
            aead::SetTestRefreshInjection(aead::RefreshInjection::Fail, HKDFGUARD_ERR_PROVIDER_ERROR);
            Tick(uint64_t{FuzzSessionPolicy().refresh_seconds} * 1000);
            aead::SetTestRefreshInjection(aead::RefreshInjection::None);
            break;
        default:
            aead::SetTestRefreshInjection(aead::RefreshInjection::SubstituteDek);
            Tick(uint64_t{FuzzSessionPolicy().refresh_seconds} * 1000);
            aead::SetTestRefreshInjection(aead::RefreshInjection::None);
            break;
    }
}

// Ends every session, so each input starts from none: past any idle
// timeout, then a tick.
void Flush() {
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    Tick(uint64_t{86'401} * 1000);
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    SetupAead("aeadthreads");
    SetupFiles();
    In in{data, size};

    const size_t thread_count = 1 + in.u8() % 4;
    std::vector<std::vector<Op>> plans(thread_count);
    Disruption disrupted;
    for (auto& plan : plans) {
        // At most sixteen operations a thread: an open is a key storage
        // provider round trip, and an input must stay well under a second.
        const size_t ops = in.u8() % 17;
        for (size_t i = 0; i < ops; ++i) {
            plan.push_back(ReadOp(in));
            disrupted.add(plan.back());
        }
    }

    std::atomic<size_t> ready{0};
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    threads.reserve(thread_count);
    for (const auto& plan : plans) {
        threads.emplace_back([&plan, &ready, &go, disrupted] {
            ++ready;
            while (!go.load()) std::this_thread::yield();
            for (const Op& op : plan) Run(op, disrupted);
        });
    }
    while (ready.load() < thread_count) std::this_thread::yield();
    go = true;
    for (auto& t : threads) t.join();
    Flush();
    return 0;
}
