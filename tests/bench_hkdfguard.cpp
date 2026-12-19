// Performance benchmarks for HkdfGuard.dll and the internals behind it.
// Built only on request (cmake -DHKDFGUARD_BUILD_BENCHMARKS=ON); see
// tests/CMakeLists.txt. Not a pass/fail test: it prints latency statistics
// (min, median, p95, p99, mean, ops/s) per operation, and exits non-zero only
// if an operation under measurement *failed* - which is all the ctest smoke
// run (--quick) checks. Real numbers come from running it directly, from a
// Release build, on the machine being measured.
//
// Sections:
//   1. CPU only, never elevated: hash-to-curve, the point gate, the SP 800-108
//      framing and its HMAC, AES-GCM and the wire format, each through this
//      binary's own copy of src/ (built with the DLL's hardening flags).
//   2. hkdfguard_open_file, under the developer security model (elevated, it
//      sets SecurityModel 1 for the section; otherwise it runs only if the
//      machine is already in the developer model).
//   3. Through HkdfGuard.dll, elevated: for payload versions 1 and 2
//      (ClassicalMode 1 / 0) on the Software KSP and the TPM (KeyStoragePolicy
//      2 / 1), a throwaway KEK is created, then wrap, unwrap,
//      generate_and_wrap and kek_fingerprint are measured, single-threaded
//      and across threads. The KEKs are deleted afterwards.
//      hkdfguard_create_kek / hkdfguard_kek_exists are never timed: they are
//      held to a deliberate setup floor (SetupMinDelayMs), which this run sets
//      to 0 only so creating its KEKs doesn't take seconds.
//   3'. Not elevated, with --service NAME: the same measurements against an
//      already-provisioned KEK, under the machine's own policy, changing
//      nothing.
//   4. hkdfguard_encrypt / hkdfguard_decrypt (docs/specs/aead-sessions-v1.md
//      section 11.6), elevated, under the developer security model: per
//      provider and payload version, the first call for a key file (which
//      opens its session: reads the file, reveals the DEK, locks it); then,
//      once, with the session open, both calls for 64 B, 1 KiB and 64 KiB
//      under each algorithm, single-threaded and across threads, each 1 KiB
//      row compared with section 1's direct CNG + base64 baseline (the spec
//      asks for at most 1.5x). Section 1 also times the caller identity
//      read every call makes, and notes the locked memory a session needs.
//   4'. Not elevated, with --service NAME --key-file PATH: the same against
//      an existing key file, under the machine's own policy.
//
// Elevated, this changes machine-wide policy values under
// HKLM\Software\Policies\HkdfGuard while it runs (ClassicalMode,
// KeyStoragePolicy, SetupMinDelayMs, SecurityModel, and for section 4
// SessionMaxSessions, SessionRefreshSeconds, SessionIdleSeconds) and puts each back when
// done, as the tests do. Don't run it on a machine where an application is
// using HkdfGuard at the same time, and don't kill it mid-run (the values
// would be left set).
//
// Options:
//   --iterations N      timed operations per row on the Software KSP and in
//                       section 1 (default 2000 for section 1, 500 for KSP)
//   --tpm-iterations N  timed operations per row on the TPM (default 100)
//   --threads A,B,...   thread counts for the scaling rows (default 1,2,4,8)
//   --filter TEXT       only rows whose name contains TEXT
//   --csv PATH          also append every row to PATH as CSV
//   --service NAME      not elevated: measure this existing KEK
//   --key-file PATH     with --service, not elevated: also measure encrypt
//                       and decrypt with this existing key file (section 4')
//   --quick             a few iterations of everything (the ctest smoke run)
#include "hkdfguard.h"
#include "aes_gcm.h"
#include "ecdh_hkdf.h"     // IsValidP256Point
#include "hash_to_curve.h" // PayloadEcdhPoint
#include "kek_store.h"     // DeleteKek - removes the version 1 KEKs this run creates
#include "kek_v2.h"        // DeleteV2Kek - ...and the version 2 ones
#include "sp800_108.h"     // WrapBlock
#include "wire_format.h"
#include "test_support.h" // IsElevated, ScopedMachinePolicyDword
#include "aead_format.h"   // AlgorithmAvailable, KeyObjectLength - section 4's baseline and notes
#include "aead_identity.h" // ReadCallerIdentity - its per-call cost
#include "aead_slab.h"     // SessionSlab::RegionBytes - the locked memory a session needs
#include "base64_strict.h" // the baseline's base64, the library's own codec

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility> // std::cmp_*
#include <vector>

namespace {

using Clock = std::chrono::steady_clock; // QueryPerformanceCounter on MSVC

struct Options {
    int iterations = 0;     // 0: per-section default
    int tpm_iterations = 100;
    std::vector<int> threads{1, 2, 4, 8};
    std::string filter;
    std::string csv;
    std::string service;
    std::string key_file;
    bool quick = false;
};

// The parsed command line. A function-local static rather than a global, so
// constructing it (which allocates) happens on first use, not at static
// initialization where an exception could not be caught.
Options& Opt() {
    static Options options;
    return options;
}
FILE* g_csv = nullptr;
int g_failures = 0;
std::string g_machine; // CPU name, for the CSV

// Keeps the CPU-only bodies from being optimized away.
volatile uint8_t g_sink = 0;

// Section 1's direct CNG + base64 medians, by row name, for section 4's
// comparisons.
std::map<std::string, double>& Baseline() {
    static std::map<std::string, double> medians;
    return medians;
}

// ---------------------------------------------------------------------------
// Statistics and reporting

struct Stats {
    double min_us = 0, median_us = 0, p95_us = 0, p99_us = 0, mean_us = 0, ops_per_sec = 0;
};

double Percentile(const std::vector<double>& sorted, double p) {
    if (sorted.empty()) return 0;
    const auto index = static_cast<size_t>(std::llround(p * static_cast<double>(sorted.size() - 1)));
    return sorted[std::min(index, sorted.size() - 1)];
}

Stats Summarize(std::vector<double> latencies_us, double wall_seconds) {
    Stats s;
    if (latencies_us.empty()) return s;
    std::ranges::sort(latencies_us);
    double total = 0;
    for (double v : latencies_us) total += v;
    s.min_us = latencies_us.front();
    s.median_us = Percentile(latencies_us, 0.50);
    s.p95_us = Percentile(latencies_us, 0.95);
    s.p99_us = Percentile(latencies_us, 0.99);
    s.mean_us = total / static_cast<double>(latencies_us.size());
    s.ops_per_sec = wall_seconds > 0 ? static_cast<double>(latencies_us.size()) / wall_seconds : 0;
    return s;
}

void PrintHeaderRow() {
    std::printf("  %-60s %4s %7s %10s %10s %10s %10s %10s %10s\n", "operation", "thr", "iters", "min us", "median us",
                "p95 us", "p99 us", "mean us", "ops/s");
}

void Section(const char* title) {
    std::printf("\n== %s\n", title);
    PrintHeaderRow();
}

void Note(const std::string& text) { std::printf("  [note] %s\n", text.c_str()); }
void SkipRow(const std::string& text) { std::printf("  [skip] %s\n", text.c_str()); }

void Report(const std::string& name, int threads, int iterations, const Stats& s, bool ok) {
    if (!ok) {
        ++g_failures;
        std::printf("  %-60s %4d %7d  FAILED (an operation returned an error)\n", name.c_str(), threads, iterations);
    } else {
        std::printf("  %-60s %4d %7d %10.2f %10.2f %10.2f %10.2f %10.2f %10.0f\n", name.c_str(), threads, iterations,
                    s.min_us, s.median_us, s.p95_us, s.p99_us, s.mean_us, s.ops_per_sec);
    }
    if (g_csv != nullptr) {
        std::fprintf(g_csv, "\"%s\",\"%s\",%d,%d,%.3f,%.3f,%.3f,%.3f,%.3f,%.1f,%s\n", g_machine.c_str(), name.c_str(),
                     threads, iterations, s.min_us, s.median_us, s.p95_us, s.p99_us, s.mean_us, s.ops_per_sec,
                     ok ? "ok" : "failed");
        std::fflush(g_csv);
    }
}

bool Selected(const std::string& name) {
    return Opt().filter.empty() || name.find(Opt().filter) != std::string::npos;
}

int Warmup(int iterations) { return std::max(1, std::min(50, iterations / 10)); }

// Times `op` `iterations` times on this thread, after a short warm-up. `op`
// returns false on failure; the row is then reported FAILED.
std::optional<Stats> Bench(const std::string& name, int iterations, const std::function<bool()>& op) {
    if (!Selected(name)) return std::nullopt;
    bool ok = true;
    for (int i = 0, n = Warmup(iterations); i < n; ++i) ok = op() && ok;
    std::vector<double> latencies;
    latencies.reserve(static_cast<size_t>(iterations));
    const auto start = Clock::now();
    for (int i = 0; i < iterations; ++i) {
        const auto t0 = Clock::now();
        ok = op() && ok;
        latencies.push_back(std::chrono::duration<double, std::micro>(Clock::now() - t0).count());
    }
    const double wall = std::chrono::duration<double>(Clock::now() - start).count();
    const Stats stats = Summarize(std::move(latencies), wall);
    Report(name, 1, iterations, stats, ok);
    if (!ok) return std::nullopt;
    return stats;
}

// `total` operations split across `threads` threads, all released together.
// `make_op` builds one thread's operation, so each thread owns its buffers.
// ops/s is total operations over the wall time from release to the last
// thread finishing - the aggregate throughput.
void BenchThreads(const std::string& name, int threads, int total,
                  const std::function<std::function<bool()>()>& make_op) {
    if (!Selected(name)) return;
    const int per_thread = std::max(1, total / threads);
    std::vector<std::vector<double>> latencies(static_cast<size_t>(threads));
    std::atomic<bool> ok{true};
    std::atomic<int> ready{0};
    std::atomic<bool> go{false};
    std::vector<std::thread> pool;
    pool.reserve(static_cast<size_t>(threads));
    for (int t = 0; t < threads; ++t) {
        pool.emplace_back([&, t] {
            std::function<bool()> op = make_op();
            bool mine = true;
            for (int i = 0, n = Warmup(per_thread); i < n; ++i) mine = op() && mine;
            auto& lat = latencies[static_cast<size_t>(t)];
            lat.reserve(static_cast<size_t>(per_thread));
            ++ready;
            while (!go.load()) std::this_thread::yield();
            for (int i = 0; i < per_thread; ++i) {
                const auto t0 = Clock::now();
                mine = op() && mine;
                lat.push_back(std::chrono::duration<double, std::micro>(Clock::now() - t0).count());
            }
            if (!mine) ok = false;
        });
    }
    while (ready.load() < threads) std::this_thread::yield();
    const auto start = Clock::now();
    go = true;
    for (auto& th : pool) th.join();
    const double wall = std::chrono::duration<double>(Clock::now() - start).count();
    std::vector<double> all;
    for (auto& lat : latencies) all.insert(all.end(), lat.begin(), lat.end());
    Report(name, threads, per_thread * threads, Summarize(std::move(all), wall), ok.load());
}

// ---------------------------------------------------------------------------
// Environment

std::string Narrow(const std::wstring& wide) {
    if (wide.empty()) return {};
    const int len = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), out.data(), len, nullptr, nullptr);
    return out;
}

std::wstring Widen(const std::string& s) {
    if (s.empty()) return {};
    const int len = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(len), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), len);
    return out;
}

std::string RegString(HKEY root, const wchar_t* path, const wchar_t* name) {
    wchar_t buf[512] = {};
    DWORD size = sizeof(buf) - sizeof(wchar_t);
    if (RegGetValueW(root, path, name, RRF_RT_REG_SZ, nullptr, buf, &size) != ERROR_SUCCESS) return {};
    std::string s = Narrow(buf);
    while (!s.empty() && s.back() == ' ') s.pop_back();
    return s;
}

// A policy value as found, or "absent".
std::string PolicyDword(const wchar_t* name) {
    DWORD value = 0;
    DWORD size = sizeof(value);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\Policies\\HkdfGuard", name, RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY,
                     nullptr, &value, &size) != ERROR_SUCCESS) {
        return "absent";
    }
    return std::to_string(value);
}

// The Platform Crypto Provider's platform string - TPM version, vendor and
// firmware - so TPM rows can be told apart across machines. Empty if there
// is no usable TPM provider.
std::string TpmPlatform() {
    NCRYPT_PROV_HANDLE provider = 0;
    if (NCryptOpenStorageProvider(&provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) != ERROR_SUCCESS) return {};
    wchar_t buf[256] = {};
    DWORD size = 0;
    std::string out;
    if (NCryptGetProperty(provider, NCRYPT_PCP_PLATFORM_TYPE_PROPERTY, reinterpret_cast<PBYTE>(buf), sizeof(buf) - sizeof(wchar_t),
                          &size, 0) == ERROR_SUCCESS) {
        out = Narrow(buf);
    } else {
        out = "present (platform type unavailable)";
    }
    NCryptFreeObject(provider);
    return out;
}

void PrintEnvironment(bool elevated) {
    g_machine = RegString(HKEY_LOCAL_MACHINE, L"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", L"ProcessorNameString");
    const std::string os = RegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName") +
                           " build " +
                           RegString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"CurrentBuildNumber");
    const std::string tpm = TpmPlatform();
    std::printf("HkdfGuard benchmarks\n");
    std::printf("  cpu:      %s (%u logical processors)\n", g_machine.c_str(), std::thread::hardware_concurrency());
    std::printf("  os:       %s\n", os.c_str());
    std::printf("  tpm:      %s\n", tpm.empty() ? "none" : tpm.c_str());
    std::printf("  elevated: %s\n", elevated ? "yes" : "no");
    std::printf("  policy:   ClassicalMode=%s KeyStoragePolicy=%s SecurityModel=%s AuditUnwrapSuccess=%s SetupMinDelayMs=%s\n",
                PolicyDword(L"ClassicalMode").c_str(), PolicyDword(L"KeyStoragePolicy").c_str(),
                PolicyDword(L"SecurityModel").c_str(), PolicyDword(L"AuditUnwrapSuccess").c_str(),
                PolicyDword(L"SetupMinDelayMs").c_str());
#ifndef NDEBUG
    std::printf("  WARNING:  this is a Debug build; its numbers say little about a Release build's.\n");
#endif
    if (PolicyDword(L"AuditUnwrapSuccess") != "absent" && PolicyDword(L"AuditUnwrapSuccess") != "0") {
        std::printf("  note:     AuditUnwrapSuccess is on, so every unwrap below includes writing an event log entry.\n");
    }
}

void Random(uint8_t* out, size_t len) {
    if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, out, static_cast<ULONG>(len), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        throw std::runtime_error("BCryptGenRandom failed");
    }
}

// A structurally valid version 2 payload, for the parser and open_file -
// neither of which unwraps, so no KEK is involved.
std::vector<uint8_t> SyntheticPayload() {
    uint8_t salt[hkdfguard::kSaltLen], nonce[hkdfguard::kNonceLen], ct[hkdfguard::kCiphertextLen],
        tag[hkdfguard::kTagLen], fp[hkdfguard::kFingerprintLen];
    Random(salt, sizeof(salt));
    Random(nonce, sizeof(nonce));
    Random(ct, sizeof(ct));
    Random(tag, sizeof(tag));
    Random(fp, sizeof(fp));
    std::vector<uint8_t> out(hkdfguard::kTotalLen);
    hkdfguard::SerializeWrappedDek(hkdfguard::kFormatVersion2, hkdfguard::kProviderTypeSoftware, hkdfguard::kCurrentKeyId,
                                   salt, 1767225600, nonce, ct, tag, fp, out.data());
    return out;
}

// Wraps an internal call that reports failure by throwing.
bool NoThrow(const std::function<void()>& f) {
    try {
        f();
        return true;
    } catch (...) {
        return false;
    }
}

// ---------------------------------------------------------------------------
// 1. CPU only

void AeadBaselineRows(int n); // below: the encrypt and decrypt baseline

void CpuSection() {
    Section("1. CPU only (this binary's copy of src/, no KEK)");
    const int n = Opt().quick ? 5 : (Opt().iterations > 0 ? Opt().iterations : 2000);

    uint8_t salt[hkdfguard::kSaltLen];
    Random(salt, sizeof(salt));
    uint8_t point[hkdfguard::kPublicPointLen] = {};
    Bench("hash-to-curve P-256 (PayloadEcdhPoint)", n, [&] {
        return NoThrow([&] {
            salt[0]++;
            hkdfguard::PayloadEcdhPoint(salt, point);
            g_sink = static_cast<uint8_t>(g_sink ^ point[0]);
        });
    });
    hkdfguard::PayloadEcdhPoint(salt, point);
    Bench("P-256 point validation (IsValidP256Point)", n, [&] {
        const bool valid = hkdfguard::IsValidP256Point(point);
        g_sink = static_cast<uint8_t>(g_sink ^ static_cast<uint8_t>(valid));
        return valid;
    });

    uint8_t header[hkdfguard::kHeaderLen];
    hkdfguard::SerializeWrappedDekHeader(hkdfguard::kFormatVersion2, hkdfguard::kProviderTypeSoftware,
                                         hkdfguard::kCurrentKeyId, salt, 1767225600, header);
    const std::string service = "hkdfguardwin.bench.cpu";
    Bench("SP 800-108 wrap block (WrapBlock)", n, [&] {
        return NoThrow([&] {
            std::vector<uint8_t> block = hkdfguard::WrapBlock(1, service, header, sizeof(header));
            g_sink = static_cast<uint8_t>(g_sink ^ block[0]);
        });
    });
    uint8_t hmac_key[32];
    Random(hmac_key, sizeof(hmac_key));
    const std::vector<uint8_t> block = hkdfguard::WrapBlock(1, service, header, sizeof(header));
    Bench("SP 800-108 block + HMAC-SHA-256 (bcrypt)", n, [&] {
        uint8_t mac[32];
        const bool ok = BCRYPT_SUCCESS(BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, hmac_key, sizeof(hmac_key),
                                                  const_cast<PUCHAR>(block.data()), static_cast<ULONG>(block.size()),
                                                  mac, sizeof(mac)));
        g_sink = static_cast<uint8_t>(g_sink ^ mac[0]);
        return ok;
    });

    uint8_t key[32], dek[hkdfguard::kCiphertextLen], aad[hkdfguard::kAuthenticatedLen];
    Random(key, sizeof(key));
    Random(dek, sizeof(dek));
    Random(aad, sizeof(aad));
    uint8_t nonce[hkdfguard::kNonceLen], ct[hkdfguard::kCiphertextLen], tag[hkdfguard::kTagLen], back[sizeof(dek)];
    Bench("AES-256-GCM encrypt, 32-byte DEK", n, [&] {
        return NoThrow([&] {
            hkdfguard::AesGcmEncrypt(key, dek, aad, nonce, ct, tag);
            g_sink = static_cast<uint8_t>(g_sink ^ tag[0]);
        });
    });
    hkdfguard::AesGcmEncrypt(key, dek, aad, nonce, ct, tag);
    Bench("AES-256-GCM decrypt, 32-byte DEK", n, [&] {
        return NoThrow([&] {
            hkdfguard::AesGcmDecrypt(key, nonce, ct, aad, tag, back);
            g_sink = static_cast<uint8_t>(g_sink ^ back[0]);
        });
    });

    const std::vector<uint8_t> payload = SyntheticPayload();
    Bench("wire format parse (ParseWrappedDek)", n, [&] {
        return NoThrow([&] {
            const hkdfguard::ParsedWrappedDek parsed =
                hkdfguard::ParseWrappedDek(payload.data(), static_cast<int32_t>(payload.size()));
            g_sink = static_cast<uint8_t>(g_sink ^ parsed.version);
        });
    });

    AeadBaselineRows(n);
}

// ---------------------------------------------------------------------------
// 1, continued: the encrypt and decrypt baseline

constexpr int kAeadSizes[] = {64, 1024, 65536};

const char* AlgorithmName(int algorithm) {
    return algorithm == HKDFGUARD_AEAD_AES_256_GCM ? "AES-256-GCM" : "ChaCha20-Poly1305";
}

std::string SizeName(int bytes) { return bytes >= 1024 ? std::to_string(bytes / 1024) + " KiB" : std::to_string(bytes) + " B"; }

// The AAD every encrypt and decrypt row binds: what the ports bind for a
// configuration value.
std::vector<uint8_t> BenchAad() {
    const std::string aad = "HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:DB";
    return {aad.begin(), aad.end()};
}

// CNG's AEAD with one key handle, called directly: what an application
// doing encrypt and decrypt itself would write, and section 4's comparison
// point.
class DirectAead {
public:
    explicit DirectAead(int algorithm) {
        const wchar_t* name =
            algorithm == HKDFGUARD_AEAD_AES_256_GCM ? BCRYPT_AES_ALGORITHM : BCRYPT_CHACHA20_POLY1305_ALGORITHM;
        if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg_, name, nullptr, 0))) {
            alg_ = nullptr;
            return;
        }
        if (algorithm == HKDFGUARD_AEAD_AES_256_GCM &&
            !BCRYPT_SUCCESS(BCryptSetProperty(alg_, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                              sizeof(BCRYPT_CHAIN_MODE_GCM), 0))) {
            return;
        }
        uint8_t key[32];
        Random(key, sizeof(key));
        if (!BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(alg_, &key_, nullptr, 0, key, sizeof(key), 0))) key_ = nullptr;
        SecureZeroMemory(key, sizeof(key));
    }
    ~DirectAead() {
        if (key_ != nullptr) BCryptDestroyKey(key_);
        if (alg_ != nullptr) BCryptCloseAlgorithmProvider(alg_, 0);
    }
    DirectAead(const DirectAead&) = delete;
    DirectAead& operator=(const DirectAead&) = delete;
    DirectAead(DirectAead&&) = delete;
    DirectAead& operator=(DirectAead&&) = delete;

    [[nodiscard]] bool ready() const { return key_ != nullptr; }

    // nonce(12) | ciphertext | tag(16) of `plaintext` into `raw`, under a
    // fresh random nonce, then its base64 into `value`.
    bool Encrypt(const std::vector<uint8_t>& aad, const std::vector<uint8_t>& plaintext, std::vector<uint8_t>& raw,
                 std::vector<char>& value) {
        const size_t n = plaintext.size();
        if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, raw.data(), 12, BCRYPT_USE_SYSTEM_PREFERRED_RNG))) return false;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = raw.data();
        info.cbNonce = 12;
        info.pbAuthData = const_cast<PUCHAR>(aad.data());
        info.cbAuthData = static_cast<ULONG>(aad.size());
        info.pbTag = raw.data() + 12 + n;
        info.cbTag = 16;
        ULONG done = 0;
        if (!BCRYPT_SUCCESS(BCryptEncrypt(key_, const_cast<PUCHAR>(plaintext.data()), static_cast<ULONG>(n), &info, nullptr, 0,
                                          raw.data() + 12, static_cast<ULONG>(n), &done, 0))) {
            return false;
        }
        hkdfguard::Base64Encode(std::span<const uint8_t>(raw.data(), n + 28), value.data());
        return true;
    }

    // Decodes `value` (strictly) into `raw`, then opens it into `out`.
    bool Decrypt(const std::vector<uint8_t>& aad, std::span<const char> value, std::vector<uint8_t>& raw,
                 std::vector<uint8_t>& out) {
        size_t raw_len = 0;
        if (!hkdfguard::Base64DecodeStrict(value, raw, raw_len) || raw_len < 28) return false;
        const size_t n = raw_len - 28;
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
        BCRYPT_INIT_AUTH_MODE_INFO(info);
        info.pbNonce = raw.data();
        info.cbNonce = 12;
        info.pbAuthData = const_cast<PUCHAR>(aad.data());
        info.cbAuthData = static_cast<ULONG>(aad.size());
        info.pbTag = raw.data() + 12 + n;
        info.cbTag = 16;
        ULONG done = 0;
        return BCRYPT_SUCCESS(BCryptDecrypt(key_, raw.data() + 12, static_cast<ULONG>(n), &info, nullptr, 0, out.data(),
                                            static_cast<ULONG>(n), &done, 0));
    }

private:
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_KEY_HANDLE key_ = nullptr;
};

void AeadBaselineRows(int n) {
    Bench("caller identity read (ReadCallerIdentity)", n, [] {
        return NoThrow([] {
            const hkdfguard::aead::CallerIdentity identity = hkdfguard::aead::ReadCallerIdentity();
            g_sink = static_cast<uint8_t>(g_sink ^ identity.bytes[0]);
        });
    });

    const std::vector<uint8_t> aad = BenchAad();
    for (const int algorithm : {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305}) {
        const std::string alg = AlgorithmName(algorithm);
        if (!hkdfguard::aead::AlgorithmAvailable(algorithm)) {
            SkipRow("direct " + alg + ": CNG has no provider for it on this build");
            continue;
        }
        DirectAead direct(algorithm);
        if (!direct.ready()) {
            ++g_failures;
            std::printf("  [fail] direct %s: could not create a CNG key\n", alg.c_str());
            continue;
        }
        for (const int size : kAeadSizes) {
            std::vector<uint8_t> plaintext(static_cast<size_t>(size));
            Random(plaintext.data(), plaintext.size());
            std::vector<uint8_t> raw(plaintext.size() + 28);
            std::vector<char> value(hkdfguard::Base64EncodedLen(raw.size()));
            std::vector<uint8_t> out(plaintext.size());
            const std::string enc = "direct CNG + base64 encrypt, " + alg + ", " + SizeName(size);
            const std::string dec = "direct CNG + base64 decrypt, " + alg + ", " + SizeName(size);
            if (const auto s = Bench(enc, n, [&] { return direct.Encrypt(aad, plaintext, raw, value); })) {
                Baseline()[enc] = s->median_us;
            }
            const bool sealed = direct.Encrypt(aad, plaintext, raw, value);
            std::vector<uint8_t> scratch(hkdfguard::Base64DecodeBufferLen(value.size()));
            if (const auto s = Bench(dec, n, [&] {
                    return sealed && direct.Decrypt(aad, std::span<const char>(value.data(), value.size()), scratch, out);
                })) {
                Baseline()[dec] = s->median_us;
            }
        }
    }

    // The locked memory one session needs (spec 6.2 and 7.2): two key
    // regions (active and staging), each the DEK, K_chacha and a pool of
    // hkdfguard::aead::kPoolSize key objects per algorithm, rounded to whole
    // pages; two guard pages are reserved round them but never committed.
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const size_t page = info.dwPageSize;
    const size_t region = hkdfguard::aead::SessionSlab::RegionBytes();
    const size_t locked = (2 * region + page - 1) / page * page;
    std::string objects;
    for (const int algorithm : {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305}) {
        if (!hkdfguard::aead::AlgorithmAvailable(algorithm)) continue;
        objects += std::string(objects.empty() ? "" : ", ") + AlgorithmName(algorithm) + " " +
                   std::to_string(hkdfguard::aead::KeyObjectLength(algorithm));
    }
    Note("one session locks " + std::to_string(locked) + " bytes (" + std::to_string(locked / 1024) +
         " KiB): two key regions of " + std::to_string(region) + " bytes; BCRYPT_OBJECT_LENGTH: " + objects + " bytes, " +
         std::to_string(hkdfguard::aead::kPoolSize) + " pooled per algorithm");
}

// ---------------------------------------------------------------------------
// 2. hkdfguard_open_file

void OpenFileSection(bool elevated) {
    Section("2. hkdfguard_open_file (developer security model)");
    const std::string name = "open_file, 140-byte key file";
    if (!Selected(name)) return;

    // Elevated, the developer model is set for this section only; otherwise
    // the machine must already be in it - under production this account's
    // own file is (correctly) untrusted, and there is nothing to measure.
    std::unique_ptr<ScopedMachinePolicyDword> developer;
    if (elevated) developer = std::make_unique<ScopedMachinePolicyDword>(L"SecurityModel", 1);
    int model = -1, may_write = 0;
    if (hkdfguard_security_model(&model, &may_write) != HKDFGUARD_OK || model != HKDFGUARD_SECURITY_MODEL_DEVELOPER ||
        may_write != 1) {
        SkipRow(name + ": not in the developer security model, and not elevated to set it");
        return;
    }

    // %TEMP% may be an 8.3 short name, which open_file refuses; expand it.
    wchar_t temp[MAX_PATH + 1] = {}, temp_long[MAX_PATH + 1] = {};
    GetTempPathW(MAX_PATH + 1, temp);
    const DWORD long_len = GetLongPathNameW(temp, temp_long, MAX_PATH + 1);
    const std::wstring dir = std::wstring((long_len > 0 && long_len <= MAX_PATH) ? temp_long : temp) + L"hkdfguard-bench-" +
                             std::to_wstring(GetCurrentProcessId());
    const std::wstring path = dir + L"\\bench.key";
    CreateDirectoryW(dir.c_str(), nullptr);
    const std::vector<uint8_t> payload = SyntheticPayload();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    const bool wrote = file != INVALID_HANDLE_VALUE &&
                       WriteFile(file, payload.data(), static_cast<DWORD>(payload.size()), &written, nullptr) &&
                       written == payload.size();
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);

    if (wrote) {
        const std::string utf8 = Narrow(path);
        const int n = Opt().quick ? 5 : (Opt().iterations > 0 ? Opt().iterations : 500);
        Bench(name, n, [&] {
            uint8_t out[HKDFGUARD_WRAPPED_MAX_LEN];
            int len = sizeof(out);
            return hkdfguard_open_file(utf8.c_str(), out, &len) == HKDFGUARD_OK;
        });
    } else {
        SkipRow(name + ": could not write the key file under %TEMP%");
    }
    DeleteFileW(path.c_str());
    RemoveDirectoryW(dir.c_str());
}

// ---------------------------------------------------------------------------
// 3. Through HkdfGuard.dll, with a KEK

// The payload version and provider a set of rows must be measuring.
struct ExpectedKek {
    uint8_t version;       // kFormatVersion1 or kFormatVersion2
    uint8_t provider_type; // kProviderTypeSoftware or kProviderTypeTpm
};

// Whether `wrapped` was written by the expected payload version and
// provider, read from the payload's own header - so a row can't pass while
// measuring some other configuration. Two byte compares: negligible inside a
// timed call. With no expectation (an existing KEK under the machine's
// policy), any payload passes.
bool WrittenBy(const std::optional<ExpectedKek>& expected, const uint8_t* wrapped, int len) {
    if (!expected) return true;
    return std::cmp_greater(len, hkdfguard::kProviderTypeOffset) &&
           wrapped[hkdfguard::kVersionOffset] == expected->version &&
           wrapped[hkdfguard::kProviderTypeOffset] == expected->provider_type;
}

// Measures the public hot path against `service`'s existing KEK. `label`
// prefixes every row name, e.g. "v2 software". With `expected`, every payload
// a row writes must carry that version and provider, or the row fails.
void DllRows(const char* service, const std::string& label, int iterations,
             const std::optional<ExpectedKek>& expected = std::nullopt) {
    uint8_t dek[HKDFGUARD_DEK_LEN];
    Random(dek, sizeof(dek));
    uint8_t wrapped[HKDFGUARD_WRAPPED_MAX_LEN];
    int wrapped_len = sizeof(wrapped);
    const int first = hkdfguard_wrap_dek(service, dek, HKDFGUARD_DEK_LEN, wrapped, &wrapped_len);
    if (first != HKDFGUARD_OK) {
        ++g_failures;
        std::printf("  [fail] %s: the first wrap returned %d; nothing measured\n", label.c_str(), first);
        return;
    }
    if (expected.has_value() && !WrittenBy(expected, wrapped, wrapped_len)) {
        ++g_failures;
        std::printf("  [fail] %s: the first wrap wrote payload version %u on provider %u, not version %u on "
                    "provider %u; nothing measured\n",
                    label.c_str(), wrapped[hkdfguard::kVersionOffset], wrapped[hkdfguard::kProviderTypeOffset],
                    expected->version, expected->provider_type);
        return;
    }

    Bench(label + " wrap_dek", iterations, [&] {
        uint8_t out[HKDFGUARD_WRAPPED_MAX_LEN];
        int len = sizeof(out);
        return hkdfguard_wrap_dek(service, dek, HKDFGUARD_DEK_LEN, out, &len) == HKDFGUARD_OK &&
               WrittenBy(expected, out, len);
    });
    Bench(label + " unwrap_dek", iterations, [&] {
        uint8_t out[HKDFGUARD_DEK_LEN];
        int len = sizeof(out);
        return hkdfguard_unwrap_dek(service, wrapped, wrapped_len, out, &len) == HKDFGUARD_OK &&
               std::memcmp(out, dek, sizeof(dek)) == 0;
    });
    Bench(label + " generate_and_wrap_dek", iterations, [&] {
        uint8_t out[HKDFGUARD_WRAPPED_MAX_LEN];
        int len = sizeof(out);
        return hkdfguard_generate_and_wrap_dek(service, out, &len) == HKDFGUARD_OK && WrittenBy(expected, out, len);
    });
    Bench(label + " kek_fingerprint", iterations, [&] {
        uint8_t out[HKDFGUARD_KEK_FINGERPRINT_LEN];
        int len = sizeof(out);
        return hkdfguard_kek_fingerprint(service, out, &len) == HKDFGUARD_OK;
    });

    // Thread scaling: the same total work spread over more threads. Flat
    // ops/s means the provider serializes the calls.
    const std::vector<uint8_t> wrapped_copy(wrapped, wrapped + wrapped_len);
    for (int threads : Opt().threads) {
        BenchThreads(label + " wrap_dek (threads)", threads, iterations, [&] {
            return std::function<bool()>([service, expected, dek_copy = std::vector<uint8_t>(dek, dek + sizeof(dek))] {
                uint8_t out[HKDFGUARD_WRAPPED_MAX_LEN];
                int len = sizeof(out);
                return hkdfguard_wrap_dek(service, dek_copy.data(), HKDFGUARD_DEK_LEN, out, &len) == HKDFGUARD_OK &&
                       WrittenBy(expected, out, len);
            });
        });
    }
    for (int threads : Opt().threads) {
        BenchThreads(label + " unwrap_dek (threads)", threads, iterations, [&] {
            return std::function<bool()>([service, &wrapped_copy] {
                uint8_t out[HKDFGUARD_DEK_LEN];
                int len = sizeof(out);
                return hkdfguard_unwrap_dek(service, wrapped_copy.data(), static_cast<int>(wrapped_copy.size()), out,
                                            &len) == HKDFGUARD_OK;
            });
        });
    }
}

// Deletes this run's KEK for `service` on `provider_type`, whichever payload
// version it is; absent is fine.
void DeleteBenchKek(const std::wstring& service, int version, uint8_t provider_type) {
    try {
        if (version == 1) {
            hkdfguard::DeleteKek(service, provider_type, hkdfguard::kCurrentKeyId);
        } else {
            hkdfguard::DeleteV2Kek(service, provider_type, hkdfguard::kCurrentKeyId);
        }
    } catch (...) {
        // best-effort: cleanup of a throwaway KEK that may well not exist;
        // a failure here must not stop the measurements.
    }
}

struct KekConfig {
    int version;          // payload version: 1 (ClassicalMode 1) or 2 (ClassicalMode 0)
    uint8_t provider;     // kProviderTypeSoftware or kProviderTypeTpm
    const char* label;    // row prefix
    const char* service;  // throwaway service name
};

void ElevatedDllSection() {
    // Setup calls are held to SetupMinDelayMs (one second by default); they
    // aren't measured, so the floor is lifted only to keep KEK creation quick.
    ScopedMachinePolicyDword no_floor(L"SetupMinDelayMs", 0);
    const bool has_tpm = !TpmPlatform().empty();
    const KekConfig configs[] = {
        {1, hkdfguard::kProviderTypeSoftware, "v1 software", "hkdfguardwin.bench.v1.software"},
        {2, hkdfguard::kProviderTypeSoftware, "v2 software", "hkdfguardwin.bench.v2.software"},
        {1, hkdfguard::kProviderTypeTpm, "v1 tpm", "hkdfguardwin.bench.v1.tpm"},
        {2, hkdfguard::kProviderTypeTpm, "v2 tpm", "hkdfguardwin.bench.v2.tpm"},
    };
    for (const KekConfig& c : configs) {
        const bool tpm = c.provider == hkdfguard::kProviderTypeTpm;
        char title[128];
        std::snprintf(title, sizeof(title), "3. HkdfGuard.dll, payload version %d, %s KEK", c.version,
                      tpm ? "TPM (Platform Crypto Provider)" : "Software KSP");
        Section(title);
        // Don't create a KEK that no row selected by --filter would use.
        bool any = false;
        for (const char* op : {" wrap_dek", " unwrap_dek", " generate_and_wrap_dek", " kek_fingerprint",
                               " wrap_dek (threads)", " unwrap_dek (threads)"}) {
            any = any || Selected(std::string(c.label) + op);
        }
        if (!any) continue;
        if (tpm && !has_tpm) {
            SkipRow(std::string(c.label) + ": no TPM (Platform Crypto Provider) on this machine");
            continue;
        }
        const std::wstring service_w = Widen(c.service);
        ScopedMachinePolicyDword classical(L"ClassicalMode", c.version == 1 ? 1 : 0);
        ScopedMachinePolicyDword storage(L"KeyStoragePolicy", tpm ? 1 : 2); // RequireTpm / SoftwareOnly
        if (!classical.active() || !storage.active()) {
            ++g_failures;
            SkipRow(std::string(c.label) + ": could not set ClassicalMode / KeyStoragePolicy");
            continue;
        }
        DeleteBenchKek(service_w, c.version, c.provider); // a leftover from an interrupted run
        const int rc = hkdfguard_create_kek(c.service);
        if (rc != HKDFGUARD_OK) {
            // The TPM may lack what a version needs (version 2: HMAC keys).
            if (tpm) {
                SkipRow(std::string(c.label) + ": hkdfguard_create_kek returned " + std::to_string(rc));
            } else {
                ++g_failures;
                std::printf("  [fail] %s: hkdfguard_create_kek returned %d\n", c.label, rc);
            }
            continue;
        }
        const int n = Opt().quick ? 5 : (tpm ? Opt().tpm_iterations : (Opt().iterations > 0 ? Opt().iterations : 500));
        const uint8_t version = c.version == 1 ? hkdfguard::kFormatVersion1 : hkdfguard::kFormatVersion2;
        DllRows(c.service, c.label, n, ExpectedKek{version, c.provider});
        DeleteBenchKek(service_w, c.version, c.provider);
    }
}

void ExistingKekSection() {
    Section(("3. HkdfGuard.dll, existing KEK \"" + Opt().service + "\" under this machine's policy").c_str());
    const int n = Opt().quick ? 5 : (Opt().iterations > 0 ? Opt().iterations : 200);
    Note("KeyStoragePolicy and ClassicalMode are whatever the machine has; see the policy line above.");
    DllRows(Opt().service.c_str(), "existing", n);
}

// ---------------------------------------------------------------------------
// 4. hkdfguard_encrypt / hkdfguard_decrypt through HkdfGuard.dll

// Raises this process's minimum and maximum working set by what `sessions`
// sessions lock. VirtualLock draws on the minimum working set, and the
// library never raises it (spec 7.2): a host that holds many sessions does,
// as this one does here.
// `first` with each of `rest` appended: one string grown in place, not a
// temporary per +.
template <typename S, typename... T>
S Cat(S first, const T&... rest) {
    (first += ... += rest);
    return first;
}

bool RaiseWorkingSetFor(size_t sessions) {
    SIZE_T min_ws = 0, max_ws = 0;
    DWORD flags = 0;
    const SIZE_T more = sessions * (2 * hkdfguard::aead::SessionSlab::RegionBytes() + size_t{16} * 1024);
    return GetProcessWorkingSetSizeEx(GetCurrentProcess(), &min_ws, &max_ws, &flags) &&
           SetProcessWorkingSetSizeEx(GetCurrentProcess(), min_ws + more, max_ws + more,
                                      QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE);
}

bool WriteFileBytes(const std::wstring& path, const std::vector<uint8_t>& bytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD written = 0;
    const bool ok = file != INVALID_HANDLE_VALUE &&
                    WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
                    written == bytes.size();
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    return ok;
}

// A private folder under this account's temp folder (trusted in the
// developer security model), spelled without 8.3 short names.
std::wstring BenchFolder(const wchar_t* tag) {
    wchar_t temp[MAX_PATH + 1] = {}, temp_long[MAX_PATH + 1] = {};
    GetTempPathW(MAX_PATH + 1, temp);
    const DWORD long_len = GetLongPathNameW(temp, temp_long, MAX_PATH + 1);
    const std::wstring dir = std::wstring((long_len > 0 && long_len <= MAX_PATH) ? temp_long : temp) + L"hkdfguard-bench-" +
                             tag + L"-" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

void RemoveFolder(const std::wstring& dir) {
    WIN32_FIND_DATAW found{};
    HANDLE find = FindFirstFileW((dir + L"\\*").c_str(), &found);
    if (find != INVALID_HANDLE_VALUE) {
        do {
            DeleteFileW((dir + L"\\" + found.cFileName).c_str());
        } while (FindNextFileW(find, &found));
        FindClose(find);
    }
    RemoveDirectoryW(dir.c_str());
}

// The first call for each of `paths` (64 bytes, AES-256-GCM): each opens a
// session - reads the key file with its checks, reveals the DEK through the
// provider, locks it.
void FirstCallRow(const std::string& label, const std::string& service, const std::vector<std::string>& paths) {
    const std::string name = label + " first call (opens the session)";
    if (!Selected(name) || paths.empty()) return;
    const std::vector<uint8_t> aad = BenchAad();
    std::vector<uint8_t> plaintext(64);
    Random(plaintext.data(), plaintext.size());
    std::vector<char> out(HKDFGUARD_AEAD_VALUE_LEN(64) + 1);
    bool ok = true;
    int failed_rc = HKDFGUARD_OK;
    std::vector<double> latencies;
    latencies.reserve(paths.size());
    const auto start = Clock::now();
    for (const std::string& path : paths) {
        int len = static_cast<int>(out.size());
        const auto t0 = Clock::now();
        const int rc = hkdfguard_encrypt(service.c_str(), path.c_str(), HKDFGUARD_AEAD_AES_256_GCM, aad.data(),
                                         static_cast<int>(aad.size()), plaintext.data(), static_cast<int>(plaintext.size()),
                                         out.data(), &len);
        latencies.push_back(std::chrono::duration<double, std::micro>(Clock::now() - t0).count());
        if (rc != HKDFGUARD_OK && ok) failed_rc = rc;
        ok = ok && rc == HKDFGUARD_OK;
    }
    const double wall = std::chrono::duration<double>(Clock::now() - start).count();
    if (!ok) std::printf("  [fail] %s: hkdfguard_encrypt returned %d\n", name.c_str(), failed_rc);
    Report(name, 1, static_cast<int>(paths.size()), Summarize(std::move(latencies), wall), ok);
}

// "1.31x the direct baseline (spec: at most 1.5x)", or nothing without one.
void CompareWithBaseline(const std::string& row, const std::optional<Stats>& stats, const std::string& baseline_row) {
    const auto base = Baseline().find(baseline_row);
    if (!stats || base == Baseline().end() || base->second <= 0) return;
    char text[256];
    std::snprintf(text, sizeof(text), "%s: median %.2f us, %.2fx direct CNG + base64 (%.2f us); spec 11.6 asks for at most 1.5x",
                  row.c_str(), stats->median_us, stats->median_us / base->second, base->second);
    Note(text);
}

// hkdfguard_encrypt_wrapped / hkdfguard_decrypt_wrapped (spec section 16)
// with the payload held in memory: the hot calls at 1 KiB, which hash and
// compare the payload on every call where a key-file call compares its
// path, and the first call after a release, which reveals the DEK again.
void WrappedRows(const std::string& label, const std::string& service, const std::vector<uint8_t>& payload,
                 int iterations, int reveals) {
    const std::vector<uint8_t> aad = BenchAad();
    const int plen = static_cast<int>(payload.size());
    std::vector<uint8_t> plaintext(1024);
    Random(plaintext.data(), plaintext.size());
    const int cap = HKDFGUARD_AEAD_VALUE_LEN(1024) + 1;
    for (const int algorithm : {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305}) {
        const std::string alg = AlgorithmName(algorithm);
        if (!hkdfguard::aead::AlgorithmAvailable(algorithm)) {
            SkipRow(Cat(label, " ", alg, ": CNG has no provider for it on this build"));
            continue;
        }
        std::vector<char> value(static_cast<size_t>(cap));
        std::vector<uint8_t> out(plaintext.size());
        int value_len = cap;
        int out_len = 1024;
        int rc = hkdfguard_encrypt_wrapped(service.c_str(), payload.data(), plen, algorithm, aad.data(),
                                           static_cast<int>(aad.size()), plaintext.data(), 1024, value.data(), &value_len);
        if (rc == HKDFGUARD_OK) {
            rc = hkdfguard_decrypt_wrapped(service.c_str(), payload.data(), plen, algorithm, aad.data(),
                                           static_cast<int>(aad.size()), value.data(), value_len, out.data(), &out_len);
        }
        if (rc != HKDFGUARD_OK || out != plaintext) {
            ++g_failures;
            std::printf("  [fail] %s %s: the round trip returned %d; nothing measured\n", label.c_str(), alg.c_str(), rc);
            continue;
        }
        const std::vector<char> sealed(value.begin(), value.begin() + value_len);
        Bench(Cat(label, " encrypt, ", alg, ", 1 KiB"), iterations, [&] {
            int len = cap;
            return hkdfguard_encrypt_wrapped(service.c_str(), payload.data(), plen, algorithm, aad.data(),
                                             static_cast<int>(aad.size()), plaintext.data(), 1024, value.data(),
                                             &len) == HKDFGUARD_OK;
        });
        Bench(Cat(label, " decrypt, ", alg, ", 1 KiB"), iterations, [&] {
            int len = 1024;
            return hkdfguard_decrypt_wrapped(service.c_str(), payload.data(), plen, algorithm, aad.data(),
                                             static_cast<int>(aad.size()), sealed.data(),
                                             static_cast<int>(sealed.size()), out.data(), &len) == HKDFGUARD_OK;
        });
    }
    std::vector<char> scratch(static_cast<size_t>(cap));
    Bench(Cat(label, " release + first call (reveal), AES-256-GCM, 64 B"), reveals, [&] {
        int len = cap;
        return hkdfguard_wrapped_key_release(service.c_str(), payload.data(), plen) == HKDFGUARD_OK &&
               hkdfguard_encrypt_wrapped(service.c_str(), payload.data(), plen, HKDFGUARD_AEAD_AES_256_GCM, aad.data(),
                                         static_cast<int>(aad.size()), plaintext.data(), 64, scratch.data(),
                                         &len) == HKDFGUARD_OK;
    });
    (void)hkdfguard_wrapped_key_release(service.c_str(), payload.data(), plen);
}

// Encrypt and decrypt with `path`'s session already open: what every call
// after the first costs.
void HotRows(const std::string& label, const std::string& service, const std::string& path, int iterations) {
    const std::vector<uint8_t> aad = BenchAad();
    for (const int algorithm : {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305}) {
        const std::string alg = AlgorithmName(algorithm);
        if (!hkdfguard::aead::AlgorithmAvailable(algorithm)) {
            SkipRow(Cat(label, " ", alg, ": CNG has no provider for it on this build"));
            continue;
        }
        for (const int size : kAeadSizes) {
            std::vector<uint8_t> plaintext(static_cast<size_t>(size));
            Random(plaintext.data(), plaintext.size());
            const int cap = HKDFGUARD_AEAD_VALUE_LEN(size) + 1;
            std::vector<char> value(static_cast<size_t>(cap));
            std::vector<uint8_t> out(plaintext.size());
            const auto encrypt = [&] {
                int len = cap;
                return hkdfguard_encrypt(service.c_str(), path.c_str(), algorithm, aad.data(), static_cast<int>(aad.size()),
                                         plaintext.data(), size, value.data(), &len) == HKDFGUARD_OK;
            };
            // Opens the session if it isn't, and checks the round trip once,
            // outside the timing.
            int value_len = cap;
            int rc = hkdfguard_encrypt(service.c_str(), path.c_str(), algorithm, aad.data(), static_cast<int>(aad.size()),
                                       plaintext.data(), size, value.data(), &value_len);
            int out_len = size;
            if (rc == HKDFGUARD_OK) {
                rc = hkdfguard_decrypt(service.c_str(), path.c_str(), algorithm, aad.data(), static_cast<int>(aad.size()),
                                       value.data(), value_len, out.data(), &out_len);
            }
            if (rc != HKDFGUARD_OK || out != plaintext) {
                ++g_failures;
                std::printf("  [fail] %s %s %s: the round trip returned %d; nothing measured\n", label.c_str(), alg.c_str(),
                            SizeName(size).c_str(), rc);
                continue;
            }
            const std::string sized = alg + ", " + SizeName(size);
            const std::string enc = Cat(label, " encrypt, ", sized);
            const std::string dec = Cat(label, " decrypt, ", sized);
            const auto enc_stats = Bench(enc, iterations, encrypt);
            const std::vector<char> sealed(value.begin(), value.begin() + value_len);
            const auto dec_stats = Bench(dec, iterations, [&] {
                int len = size;
                return hkdfguard_decrypt(service.c_str(), path.c_str(), algorithm, aad.data(), static_cast<int>(aad.size()),
                                         sealed.data(), static_cast<int>(sealed.size()), out.data(), &len) == HKDFGUARD_OK;
            });
            if (size == 1024) {
                CompareWithBaseline(enc, enc_stats, "direct CNG + base64 encrypt, " + sized);
                CompareWithBaseline(dec, dec_stats, "direct CNG + base64 decrypt, " + sized);
            }
        }

        // Thread scaling at 1 KiB: one session, the same total work spread
        // over more threads. Rising ops/s means the calls run in parallel.
        std::vector<uint8_t> plaintext(1024);
        Random(plaintext.data(), plaintext.size());
        const int cap = HKDFGUARD_AEAD_VALUE_LEN(1024) + 1;
        std::vector<char> value(static_cast<size_t>(cap));
        int value_len = cap;
        if (hkdfguard_encrypt(service.c_str(), path.c_str(), algorithm, aad.data(), static_cast<int>(aad.size()),
                              plaintext.data(), 1024, value.data(), &value_len) != HKDFGUARD_OK) {
            continue; // reported above
        }
        const std::vector<char> sealed(value.begin(), value.begin() + value_len);
        for (const int threads : Opt().threads) {
            BenchThreads(Cat(label, " encrypt (threads), ", alg, ", 1 KiB"), threads, iterations, [&] {
                return std::function<bool()>([&service, &path, &aad, &plaintext, algorithm, cap] {
                    std::vector<char> v(static_cast<size_t>(cap));
                    int len = cap;
                    return hkdfguard_encrypt(service.c_str(), path.c_str(), algorithm, aad.data(), static_cast<int>(aad.size()),
                                             plaintext.data(), 1024, v.data(), &len) == HKDFGUARD_OK;
                });
            });
        }
        for (const int threads : Opt().threads) {
            BenchThreads(Cat(label, " decrypt (threads), ", alg, ", 1 KiB"), threads, iterations, [&] {
                return std::function<bool()>([&service, &path, &aad, &sealed, algorithm] {
                    std::vector<uint8_t> o(1024);
                    int len = 1024;
                    return hkdfguard_decrypt(service.c_str(), path.c_str(), algorithm, aad.data(), static_cast<int>(aad.size()),
                                             sealed.data(), static_cast<int>(sealed.size()), o.data(), &len) == HKDFGUARD_OK;
                });
            });
        }
    }
}

void ElevatedAeadSection() {
    Section("4. hkdfguard_encrypt / hkdfguard_decrypt through HkdfGuard.dll (developer security model)");
    // The developer model trusts key files in this account's temp folder.
    // Sessions: up to 64 at once, a 2-second idle timeout so each provider's
    // first-call sessions are gone (evicted by the next open) before the
    // next provider's, and refreshes every 5 minutes, so none runs during a
    // row.
    ScopedMachinePolicyDword no_floor(L"SetupMinDelayMs", 0);
    ScopedMachinePolicyDword developer(L"SecurityModel", 1);
    ScopedMachinePolicyDword max_sessions(L"SessionMaxSessions", 64);
    ScopedMachinePolicyDword idle(L"SessionIdleSeconds", 2);
    ScopedMachinePolicyDword refresh(L"SessionRefreshSeconds", 300);
    if (!developer.active() || !max_sessions.active() || !idle.active() || !refresh.active()) {
        ++g_failures;
        SkipRow("encrypt / decrypt: could not set the session policy values");
        return;
    }
    if (!RaiseWorkingSetFor(64)) {
        ++g_failures;
        SkipRow("encrypt / decrypt: could not raise the working set for 64 sessions");
        return;
    }
    Note("first calls are 64 bytes, AES-256-GCM, each to a key file with no session yet; the hot rows don't depend on "
         "the provider, so they run once, on the first Software KSP KEK");

    const bool has_tpm = !TpmPlatform().empty();
    const KekConfig configs[] = {
        {2, hkdfguard::kProviderTypeSoftware, "v2 software", "hkdfguardwin.bench.aead.v2.software"},
        {1, hkdfguard::kProviderTypeSoftware, "v1 software", "hkdfguardwin.bench.aead.v1.software"},
        {2, hkdfguard::kProviderTypeTpm, "v2 tpm", "hkdfguardwin.bench.aead.v2.tpm"},
        {1, hkdfguard::kProviderTypeTpm, "v1 tpm", "hkdfguardwin.bench.aead.v1.tpm"},
    };
    const std::wstring dir = BenchFolder(L"aead");
    bool hot_done = false;
    for (const KekConfig& c : configs) {
        const bool tpm = c.provider == hkdfguard::kProviderTypeTpm;
        const std::string label = std::string("aead ") + c.label;
        if (tpm && !has_tpm) {
            SkipRow(label + ": no TPM (Platform Crypto Provider) on this machine");
            continue;
        }
        const std::wstring service_w = Widen(c.service);
        ScopedMachinePolicyDword classical(L"ClassicalMode", c.version == 1 ? 1 : 0);
        ScopedMachinePolicyDword storage(L"KeyStoragePolicy", tpm ? 1 : 2);
        if (!classical.active() || !storage.active()) {
            ++g_failures;
            SkipRow(label + ": could not set ClassicalMode / KeyStoragePolicy");
            continue;
        }
        DeleteBenchKek(service_w, c.version, c.provider);
        const int created = hkdfguard_create_kek(c.service);
        if (created != HKDFGUARD_OK) {
            if (tpm || c.version == 2) {
                SkipRow(label + ": hkdfguard_create_kek returned " + std::to_string(created));
            } else {
                ++g_failures;
                std::printf("  [fail] %s: hkdfguard_create_kek returned %d\n", label.c_str(), created);
            }
            continue;
        }
        std::vector<uint8_t> payload(HKDFGUARD_WRAPPED_MAX_LEN);
        int payload_len = HKDFGUARD_WRAPPED_MAX_LEN;
        const int wrapped = hkdfguard_generate_and_wrap_dek(c.service, payload.data(), &payload_len);
        if (wrapped != HKDFGUARD_OK) {
            ++g_failures;
            std::printf("  [fail] %s: hkdfguard_generate_and_wrap_dek returned %d\n", label.c_str(), wrapped);
            DeleteBenchKek(service_w, c.version, c.provider);
            continue;
        }

        // One key file per first call: at most 60, under SessionMaxSessions.
        const int samples = Opt().quick ? 3 : std::min(60, tpm ? Opt().tpm_iterations : 60);
        std::vector<std::string> paths;
        bool wrote = true;
        for (int i = 0; i < samples && wrote; ++i) {
            const std::wstring path = Cat(dir, L"\\", service_w, L".", std::to_wstring(i), L".key");
            wrote = WriteFileBytes(path, payload);
            paths.push_back(Narrow(path));
        }
        if (!wrote) {
            ++g_failures;
            std::printf("  [fail] %s: could not write the key files under %%TEMP%%\n", label.c_str());
        } else {
            FirstCallRow(label, c.service, paths);
        }

        if (!hot_done && !tpm && wrote) {
            const std::wstring hot = Cat(dir, L"\\", service_w, L".hot.key");
            if (WriteFileBytes(hot, payload)) {
                const int n = Opt().quick ? 5 : (Opt().iterations > 0 ? Opt().iterations : 2000);
                HotRows("aead", c.service, Narrow(hot), n);
                WrappedRows("aead wrapped", c.service, payload, n, Opt().quick ? 3 : 60);
                hot_done = true;
            }
        }
        DeleteBenchKek(service_w, c.version, c.provider);
        // This provider's sessions go idle; the next provider's first open
        // evicts them, so SessionMaxSessions is never reached.
        Sleep(2100);
    }
    RemoveFolder(dir);
}

void ExistingAeadSection() {
    Section(("4. hkdfguard_encrypt / hkdfguard_decrypt, existing key file, service \"" + Opt().service +
             "\", under this machine's policy")
                .c_str());
    Note("the first call opens the session unless this process already has it; the session policy is the machine's");
    FirstCallRow("aead existing", Opt().service, {Opt().key_file});
    const int n = Opt().quick ? 5 : (Opt().iterations > 0 ? Opt().iterations : 2000);
    HotRows("aead existing", Opt().service, Opt().key_file, n);
}

// ---------------------------------------------------------------------------

bool ParseInt(const char* s, int& out) {
    char* end = nullptr;
    const long v = std::strtol(s, &end, 10);
    if (end == s || *end != '\0' || v <= 0 || v > 10'000'000) return false;
    out = static_cast<int>(v);
    return true;
}

bool ParseArgs(int argc, char** argv) {
    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--quick") {
            Opt().quick = true;
            continue;
        }
        // Every other option takes a value: the next argument.
        const bool takes_value = arg == "--iterations" || arg == "--tpm-iterations" || arg == "--threads" ||
                                 arg == "--filter" || arg == "--csv" || arg == "--service" || arg == "--key-file";
        const char* value = (takes_value && i + 1 < argc) ? argv[++i] : nullptr;
        if (value == nullptr) {
            return false; // an unknown option, or one missing its value
        }
        if (arg == "--iterations") {
            if (!ParseInt(value, Opt().iterations)) return false;
        } else if (arg == "--tpm-iterations") {
            if (!ParseInt(value, Opt().tpm_iterations)) return false;
        } else if (arg == "--threads") {
            Opt().threads.clear();
            std::string list = value;
            size_t start = 0;
            while (start <= list.size()) {
                const size_t comma = std::min(list.find(',', start), list.size());
                int t = 0;
                if (!ParseInt(list.substr(start, comma - start).c_str(), t) || t > 256) return false;
                Opt().threads.push_back(t);
                start = comma + 1;
            }
        } else if (arg == "--filter") {
            Opt().filter = value;
        } else if (arg == "--csv") {
            Opt().csv = value;
        } else if (arg == "--key-file") {
            Opt().key_file = value;
        } else {
            Opt().service = value;
        }
    }
    if (Opt().quick) Opt().threads = {1, 2};
    // A key file belongs to a service: --key-file needs --service.
    return Opt().key_file.empty() || !Opt().service.empty();
}

int RunBench(int argc, char** argv) {
    if (!ParseArgs(argc, argv)) {
        std::fprintf(stderr,
                     "usage: bench_hkdfguard [--quick] [--iterations N] [--tpm-iterations N] [--threads 1,2,4,8]\n"
                     "                       [--filter TEXT] [--csv PATH] [--service NAME [--key-file PATH]]\n");
        return 2;
    }
    const bool elevated = IsElevated();
    PrintEnvironment(elevated);
    const ScopedTestKeyRoots key_roots(elevated); // its key files are in %TEMP%

    if (!Opt().csv.empty()) {
        const bool fresh = GetFileAttributesW(Widen(Opt().csv).c_str()) == INVALID_FILE_ATTRIBUTES;
        if (fopen_s(&g_csv, Opt().csv.c_str(), "a") != 0 || g_csv == nullptr) {
            std::fprintf(stderr, "cannot open %s for writing\n", Opt().csv.c_str());
            return 2;
        }
        if (fresh) {
            std::fprintf(g_csv, "machine,operation,threads,iterations,min_us,median_us,p95_us,p99_us,mean_us,ops_per_sec,status\n");
        }
    }

    CpuSection();
    OpenFileSection(elevated);
    if (!Opt().service.empty()) {
        ExistingKekSection();
    } else if (elevated) {
        ElevatedDllSection();
    } else {
        Section("3. HkdfGuard.dll");
        SkipRow("not elevated: run elevated to measure throwaway KEKs, or pass --service NAME for an existing one");
    }
    if (!Opt().key_file.empty()) {
        ExistingAeadSection();
    } else if (elevated && Opt().service.empty()) {
        ElevatedAeadSection();
    } else {
        Section("4. hkdfguard_encrypt / hkdfguard_decrypt");
        SkipRow("not elevated: run elevated to measure throwaway KEKs, or pass --service NAME --key-file PATH");
    }

    if (g_csv != nullptr) std::fclose(g_csv);
    std::printf("\n%s\n", g_failures == 0 ? "done" : "done, with failures (see FAILED / [fail] above)");
    return g_failures == 0 ? 0 : 1;
}

} // namespace

int main(int argc, char** argv) {
    try {
        return RunBench(argc, argv);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "unhandled exception: %s\n", e.what());
        return 1;
    } catch (...) {
        std::fprintf(stderr, "unhandled exception\n");
        return 1;
    }
}
