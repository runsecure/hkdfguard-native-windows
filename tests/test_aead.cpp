// Hand-rolled test program (no test framework), like test_roundtrip and
// test_v2_kek: encrypt and decrypt (docs/specs/aead-sessions-v1.md,
// ADR-0003). Exits 0 if every check passed, 1 otherwise.
//
// So far (milestone 1, steps 1 and 2 of docs/agents/aead-sessions-windows.md):
//   1. The header's new constants against the spec's sections 4.1 and 4.2,
//      and HKDFGUARD_AEAD_VALUE_LEN against an independent base64 encoder
//      (CryptBinaryToStringA).
//   2. Protected pages (secure_pages.h): guard pages, locking, the dump
//      exclusion, and the VirtualLock seam both ways.
//   3. The staging allocator (reveal_staging.h).
//   4. The shared reveal: hkdfguard_unwrap_dek (through HkdfGuard.dll) and
//      this binary's own compiled UnwrapCore, staged in protected pages,
//      give the same code and the same DEK for every payload of a corpus,
//      and - through the reveal-path probe - every buffer that held a
//      secret during UnwrapCore lay inside those pages. Without elevation
//      only the payloads that fail before a KEK is needed are run; with
//      it, KEKs are created for both payload versions on the software key
//      store, and on the TPM where it can hold them.
#include "hkdfguard.h"
#include "aead.h"           // EncryptImpl, DecryptImpl: this binary's own copy, with the seams
#include "aead_format.h"    // K_chacha, Seal, Open, the nonce seam
#include "aead_identity.h"  // ReadCallerIdentity and its per-thread cache
#include "aead_refresh.h"   // the manual refresher and injections
#include "aead_session.h"   // the test clock and counters
#include "aead_vectors.h"   // generated from docs/specs/aead-sessions-v1-vectors.json
#include "base64_strict.h"
#include "policy.h"         // SessionPolicy
#include "hkdf_errors.h"
#include "kek_store.h"      // DeleteKek
#include "kek_v2.h"         // DeleteV2Kek
#include "reveal_core.h"    // UnwrapCore
#include "reveal_staging.h" // Staging, the reveal-path probe
#include "secure_pages.h"
#include "service_name.h"   // NormalizeService
#include "wire_format.h"
#include "test_support.h" // IsElevated, ScopedMachinePolicyDword, FillRandom
#include "aead_test_common.h" // Check, EncryptVia, DecryptVia and the other shared helpers

#include <windows.h>
#include <wincrypt.h> // CryptBinaryToStringA
#include <sddl.h>     // ConvertStringSidToSidW - the identity checks' marker SID
#include <userenv.h>  // CreateAppContainerProfile - the narrower-token checks

#include <algorithm>
#include <array>
#include <climits>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace aead_test;

// ---- 1. Constants ----

size_t Base64Len(size_t n) {
    std::vector<BYTE> zeros(n == 0 ? 1 : n, 0);
    DWORD chars = 0;
    // CRYPT_STRING_NOCRLF: one unbroken line, as the spec's values are. The
    // size query counts the terminating NUL.
    if (!CryptBinaryToStringA(zeros.data(), static_cast<DWORD>(n), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                              nullptr, &chars)) {
        return SIZE_MAX;
    }
    return n == 0 ? 0 : chars - 1;
}

// The fixed values of spec sections 4.1 and 4.2, checked at compile time:
// a wrong one fails the build, not just the test. Each side is the same
// literal once the macro expands, which is the point, so clang-tidy's
// redundant-expression check is off here.
// NOLINTBEGIN(misc-redundant-expression)
static_assert(HKDFGUARD_ERR_SESSION_SUSPENDED == -112 && HKDFGUARD_ERR_SESSION_LIMIT_REACHED == -113 &&
              HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED == -114 && HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED == -115 &&
              HKDFGUARD_ERR_CIPHERTEXT_MALFORMED == -116 && HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED == -117 &&
              HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED == -118,
              "the seven encrypt/decrypt codes are -112..-118 (spec 4.2)");
// NOLINTEND(misc-redundant-expression)
static_assert(HKDFGUARD_AEAD_AES_256_GCM == 1 && HKDFGUARD_AEAD_CHACHA20_POLY1305 == 2,
              "algorithm 1 is AES-256-GCM, 2 is ChaCha20-Poly1305 (spec 4.1)");
static_assert(HKDFGUARD_AEAD_OVERHEAD == 28, "the overhead is nonce(12) + tag(16)");
static_assert(HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN == 1610612705, "the plaintext maximum (spec 4.1)");
// The largest value and its NUL still fit an int; one byte more of
// plaintext would not. Computed in 64 bits so the second can't overflow.
constexpr long long kValueAtMax = HKDFGUARD_AEAD_VALUE_LEN(static_cast<long long>(HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN));
constexpr long long kValuePastMax =
    HKDFGUARD_AEAD_VALUE_LEN(static_cast<long long>(HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN) + 1);
static_assert(kValueAtMax + 1 <= INT_MAX, "the largest value, with its NUL, fits an int");
static_assert(kValuePastMax + 1 > INT_MAX, "one more byte of plaintext would not");
static_assert(kValueAtMax == 2147483644LL, "HKDFGUARD_AEAD_VALUE_LEN at the maximum");

void ConstantChecks() {
    Check(true, "constants: the codes, algorithms, overhead and maximum match spec 4.1 and 4.2 (static_assert)");
    Check(true, "constants: the maximum's value plus NUL fits an int, one byte more does not (static_assert)");
    bool all_match = true;
    for (size_t n = 0; n <= 1000; ++n) {
        if (static_cast<size_t>(HKDFGUARD_AEAD_VALUE_LEN(static_cast<int>(n))) !=
            Base64Len(n + HKDFGUARD_AEAD_OVERHEAD)) {
            all_match = false;
            Check(false, "constants: HKDFGUARD_AEAD_VALUE_LEN(" + std::to_string(n) + ") is the base64 length");
            break;
        }
    }
    Check(all_match, "constants: HKDFGUARD_AEAD_VALUE_LEN(n) is the padded base64 length of n + 28 bytes, n = 0..1000");
}

// ---- 2. Protected pages ----

// Whether reading `p` faults. A separate function: __try can't share a
// frame with objects that need unwinding.
bool ReadFaults(const volatile uint8_t* p) {
    __try {
        (void)*p;
        return false;
    } __except (GetExceptionCode() == EXCEPTION_ACCESS_VIOLATION ? EXCEPTION_EXECUTE_HANDLER
                                                                 : EXCEPTION_CONTINUE_SEARCH) {
        return true;
    }
}

void SecurePagesChecks() {
    using hkdfguard::SecurePages;
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    const size_t page = info.dwPageSize;

    {
        SecurePages pages = SecurePages::Allocate(1, true);
        const auto bytes = pages.bytes();
        Check(bytes.size() == page, "secure pages: one byte asked for is one whole page");
        Check(pages.protection() ==
                  (hkdfguard::kMemProtLocked | hkdfguard::kMemProtNoDump | hkdfguard::kMemProtGuardPages),
              "secure pages: locked, excluded from WER dumps, and guard-paged (protection " +
                  std::to_string(pages.protection()) + ", want 19)");
        bool zero = true;
        for (uint8_t b : bytes) zero = zero && b == 0;
        Check(zero, "secure pages: start zeroed");
        bytes[0] = 0x5A;
        bytes[bytes.size() - 1] = 0xA5;
        Check(ReadFaults(bytes.data() - 1) && ReadFaults(bytes.data() + bytes.size()),
              "secure pages: the byte before and the byte after fault (guard pages)");
        Check(pages.Contains(bytes.data(), bytes.size()) && pages.Contains(bytes.data() + 10, 1) &&
                  !pages.Contains(bytes.data() - 1, 2) && !pages.Contains(bytes.data() + 1, bytes.size()) &&
                  !pages.Contains(nullptr, 0),
              "secure pages: Contains is exact at both ends");

        MEMORY_BASIC_INFORMATION mbi{};
        VirtualQuery(bytes.data(), &mbi, sizeof(mbi));
        Check(mbi.Protect == PAGE_READWRITE && mbi.State == MEM_COMMIT, "secure pages: the inner pages are committed read/write");

        SecurePages moved = std::move(pages);
        // NOLINTNEXTLINE(bugprone-use-after-move,clang-analyzer-cplusplus.Move): the moved-from state is what's checked
        Check(pages.bytes().empty() && moved.bytes().data() == bytes.data() && moved.bytes()[0] == 0x5A,
              "secure pages: a move transfers the pages");
        moved.Release();
        MEMORY_BASIC_INFORMATION after{};
        VirtualQuery(bytes.data(), &after, sizeof(after));
        Check(after.State == MEM_FREE, "secure pages: Release frees the whole reservation");
    }
    {
        SecurePages pages = SecurePages::Allocate(3 * page + 1, true);
        Check(pages.bytes().size() == 4 * page, "secure pages: sizes round up to whole pages");
    }

    hkdfguard::SetTestVirtualLockFault(true);
    const int refused = CodeOf([] { (void)SecurePages::Allocate(64, true); });
    Check(refused == HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED,
          "secure pages: a VirtualLock failure with locking required is MEMORY_PROTECTION_FAILED (" +
              std::to_string(refused) + ")");
    {
        SecurePages unlocked = SecurePages::Allocate(64, false);
        Check((unlocked.protection() & hkdfguard::kMemProtLocked) == 0 &&
                  (unlocked.protection() & hkdfguard::kMemProtGuardPages) != 0 && !unlocked.bytes().empty(),
              "secure pages: with locking not required, the pages are kept, without the locked bit");
    }
    hkdfguard::SetTestVirtualLockFault(false);
}

// ---- 3. Staging ----

void StagingChecks() {
    alignas(16) uint8_t buffer[256] = {};
    {
        hkdfguard::Staging staging{std::span<uint8_t>(buffer)};
        auto a = staging.Take(3);
        auto b = staging.Take(16);
        Check(reinterpret_cast<uintptr_t>(b.data()) % 16 == 0 && b.data() >= a.data() + 3,
              "staging: each piece is 16-byte aligned and after the last");
        std::memset(a.data(), 0x11, a.size());
        {
            const hkdfguard::Staging::Scope scope(staging);
            auto c = staging.Take(32);
            std::memset(c.data(), 0x22, c.size());
            Check(CodeOf([&] { (void)staging.Take(1024); }) == HKDFGUARD_ERR_INTERNAL_ERROR,
                  "staging: running out of room is INTERNAL_ERROR, never a heap fallback");
        }
        bool wiped = true;
        for (size_t i = 32; i < 256; ++i) wiped = wiped && buffer[i] == 0;
        Check(wiped && buffer[0] == 0x11, "staging: a scope wipes what it took, and only that");
        auto d = staging.Take(32);
        Check(d.data() == buffer + 32, "staging: a scope gives its room back");
    }
    // Wipe() inside a live scope (remediation ABI-5): the scope's end has
    // nothing left to give back, and must neither underflow nor move the
    // top back up past what Wipe() released.
    {
        alignas(16) uint8_t wiped_buffer[256] = {};
        hkdfguard::Staging staging{std::span<uint8_t>(wiped_buffer)};
        (void)staging.Take(64);
        {
            const hkdfguard::Staging::Scope scope(staging);
            std::memset(staging.Take(32).data(), 0x33, 32);
            staging.Wipe();
        }
        const auto next = staging.Take(16);
        bool zero = true;
        for (uint8_t v : wiped_buffer) zero = zero && v == 0;
        Check(next.data() == wiped_buffer && zero,
              "staging: Wipe() inside a scope, then the scope's end: everything zero, the room starts over");
    }
    bool all_zero = true;
    for (uint8_t v : buffer) all_zero = all_zero && v == 0;
    Check(all_zero, "staging: destruction wipes everything taken");
}

// ---- 4. The shared reveal ----

struct Outcome {
    int code = 0;
    std::vector<uint8_t> dek;
};

// hkdfguard_unwrap_dek, through HkdfGuard.dll.
Outcome UnwrapThroughAbi(const char* service, const std::vector<uint8_t>& payload) {
    Outcome o;
    o.dek.assign(HKDFGUARD_DEK_LEN, 0xAA);
    int len = HKDFGUARD_DEK_LEN;
    // An empty vector's data() may be null, which the ABI refuses as an
    // argument before the reveal runs; a zero-length payload is a real
    // buffer of length 0.
    static const uint8_t empty[1] = {};
    const uint8_t* bytes = payload.empty() ? empty : payload.data();
    o.code = hkdfguard_unwrap_dek(service, bytes, static_cast<int>(payload.size()), o.dek.data(), &len);
    return o;
}

// This binary's UnwrapCore, staged as a session will be: staging and the
// DEK all in one protected allocation. Every range the probe records must
// lie inside it.
Outcome UnwrapThroughCore(const std::string& service, const std::vector<uint8_t>& payload, bool& probe_inside,
                          std::set<std::string>& probed) {
    Outcome o;
    hkdfguard::SecurePages pages = hkdfguard::SecurePages::Allocate(2 * hkdfguard::kRevealStagingBytes, true);
    auto region = pages.bytes();
    auto dek = std::span<uint8_t, HKDFGUARD_DEK_LEN>(region.data(), HKDFGUARD_DEK_LEN);
    hkdfguard::RevealProbeStart();
    {
        hkdfguard::Staging staging{region.subspan(64)};
        // UnwrapCore takes the normalized name: normalized here exactly as
        // hkdfguard_unwrap_dek (and a session) does before calling it.
        o.code = CodeOf([&] {
            (void)hkdfguard::UnwrapCore(hkdfguard::NormalizeService(service.c_str()), payload, staging, dek);
        });
    }
    const auto ranges = hkdfguard::RevealProbeStop();
    probe_inside = true;
    for (const auto& r : ranges) {
        probed.insert(r.what);
        if (!pages.Contains(r.address, r.length)) {
            probe_inside = false;
            std::printf("       outside the slab: %s (%zu bytes)\n", r.what, r.length);
        }
    }
    // As unwrap's `fail` does: no DEK on failure.
    o.dek.assign(dek.begin(), dek.end());
    if (o.code != HKDFGUARD_OK) {
        o.dek.assign(HKDFGUARD_DEK_LEN, 0);
    }
    return o;
}

struct CorpusEntry {
    std::string name;
    std::string service;
    std::vector<uint8_t> payload;
    int expected; // the code the ABI gave before the refactor, by construction
};

// Runs `corpus` through both paths and compares them.
void CompareBoth(const std::string& label, const std::vector<CorpusEntry>& corpus, const std::vector<uint8_t>& dek,
                 std::set<std::string>& probed) {
    for (const auto& entry : corpus) {
        const Outcome abi = UnwrapThroughAbi(entry.service.c_str(), entry.payload);
        bool inside = false;
        const Outcome core = UnwrapThroughCore(entry.service, entry.payload, inside, probed);
        const bool dek_right = entry.expected == HKDFGUARD_OK ? abi.dek == dek
                                                              : abi.dek == std::vector<uint8_t>(HKDFGUARD_DEK_LEN, 0);
        Check(abi.code == entry.expected && core.code == abi.code && core.dek == abi.dek && dek_right && inside,
              label + ": " + entry.name + ": unwrap " + std::to_string(abi.code) + ", UnwrapCore " +
                  std::to_string(core.code) + " (want " + std::to_string(entry.expected) +
                  "), same DEK, every secret in the slab");
    }
}

std::vector<uint8_t> Flip(std::vector<uint8_t> p, size_t offset) {
    p[offset] ^= 0x01;
    return p;
}

// Payloads that fail before any KEK is needed: these run anywhere.
// `provider_type` is the provider the payload routes to: the one the run
// tests, so "no KEK" asks that provider.
std::vector<CorpusEntry> KeylessCorpus(uint8_t version, const char* service,
                                       uint8_t provider_type = hkdfguard::kProviderTypeSoftware) {
    using namespace hkdfguard;
    std::vector<CorpusEntry> corpus;
    uint8_t salt[kSaltLen] = {}, nonce[kNonceLen] = {}, ct[kCiphertextLen] = {}, tag[kTagLen] = {}, fp[kFingerprintLen] = {};
    std::vector<uint8_t> payload(kTotalLen);
    SerializeWrappedDek(version, provider_type, kCurrentKeyId, salt, 0, nonce, ct, tag, fp, payload.data());
    const uint8_t other = version == kFormatVersion2 ? kFormatVersion1 : kFormatVersion2;

    corpus.push_back({"empty payload", service, {}, HKDFGUARD_ERR_PAYLOAD_MALFORMED});
    corpus.push_back({"one byte short", service, std::vector<uint8_t>(payload.begin(), payload.end() - 1),
                      HKDFGUARD_ERR_PAYLOAD_MALFORMED});
    auto longer = payload;
    longer.push_back(0);
    corpus.push_back({"one byte long", service, longer, HKDFGUARD_ERR_PAYLOAD_MALFORMED});
    auto unknown_version = payload;
    unknown_version[0] = 3;
    corpus.push_back({"unknown version 3", service, unknown_version, HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED});
    auto wrong_version = payload;
    wrong_version[0] = other;
    corpus.push_back({"the other version", service, wrong_version, HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED});
    auto bad_provider = payload;
    bad_provider[1] = 9;
    corpus.push_back({"unknown provider type", service, bad_provider, HKDFGUARD_ERR_PAYLOAD_MALFORMED});
    auto reserved = payload;
    reserved[kReservedOffset] = 1;
    corpus.push_back({"a nonzero reserved byte", service, reserved, HKDFGUARD_ERR_PAYLOAD_MALFORMED});
    corpus.push_back({"no KEK for the service", "hkdfguardwin.test.aead.nokek", payload, HKDFGUARD_ERR_KEK_NOT_FOUND});
    return corpus;
}

void KeylessRevealChecks() {
    for (const DWORD classical : {0UL, 1UL}) {
        const uint8_t version = classical == 0 ? hkdfguard::kFormatVersion2 : hkdfguard::kFormatVersion1;
        const std::string label = "reveal, version " + std::to_string(version) + ", no KEK";
        std::set<std::string> probed;
        // The machine's ClassicalMode can only be set elevated; unelevated,
        // only the host's own version is run.
        if (IsElevated()) {
            ScopedMachinePolicyDword pin(L"ClassicalMode", classical);
            CompareBoth(label, KeylessCorpus(version, "hkdfguardwin.test.aead.keyless"), {}, probed);
        } else if (hkdfguard::RequirePayloadVersion() == version) {
            CompareBoth(label, KeylessCorpus(version, "hkdfguardwin.test.aead.keyless"), {}, probed);
        } else {
            Skip(label + " (not this host's ClassicalMode; setting it needs elevation)");
        }
    }
}

// The full corpus for one version on one provider, with a real KEK.
void KeyedRevealChecks(uint8_t version, DWORD key_storage_policy, uint8_t provider_type, const std::string& label) {
    using namespace hkdfguard;
    const char* service = version == kFormatVersion2 ? "hkdfguardwin.test.aead.v2" : "hkdfguardwin.test.aead.v1";
    const char* other_service = version == kFormatVersion2 ? "hkdfguardwin.test.aead.v2b" : "hkdfguardwin.test.aead.v1b";
    ScopedMachinePolicyDword classical(L"ClassicalMode", version == kFormatVersion2 ? 0 : 1);
    ScopedMachinePolicyDword storage(L"KeyStoragePolicy", key_storage_policy);
    if (!classical.active() || !storage.active()) {
        Check(false, label + ": test setup: policy pinned");
        return;
    }
    const int created = hkdfguard_create_kek(service);
    if (created != HKDFGUARD_OK) {
        if (provider_type == kProviderTypeTpm) {
            Skip(label + " (no TPM KEK of this version here: create_kek " + std::to_string(created) + ")");
        } else {
            Check(false, label + ": create_kek (" + std::to_string(created) + ")");
        }
        return;
    }
    const int created_other = hkdfguard_create_kek(other_service);

    std::vector<uint8_t> dek(HKDFGUARD_DEK_LEN), payload(HKDFGUARD_WRAPPED_MAX_LEN);
    FillRandom(dek.data(), dek.size());
    int len = HKDFGUARD_WRAPPED_MAX_LEN;
    const int wrapped = hkdfguard_wrap_dek(service, dek.data(), HKDFGUARD_DEK_LEN, payload.data(), &len);
    Check(wrapped == HKDFGUARD_OK && payload[0] == version && payload[1] == provider_type,
          label + ": wrap (" + std::to_string(wrapped) + ")");

    std::vector<CorpusEntry> corpus = KeylessCorpus(version, service, provider_type);
    corpus.push_back({"the genuine payload", service, payload, HKDFGUARD_OK});
    corpus.push_back({"the genuine payload, service in upper case", "HKDFGUARDWIN.TEST.AEAD." +
                          std::string(version == kFormatVersion2 ? "V2" : "V1"), payload, HKDFGUARD_OK});
    corpus.push_back({"a changed salt", service, Flip(payload, kSaltOffset), HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED});
    corpus.push_back({"a changed nonce", service, Flip(payload, kNonceOffset), HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED});
    corpus.push_back({"a changed ciphertext", service, Flip(payload, kCiphertextOffset), HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED});
    corpus.push_back({"a changed tag", service, Flip(payload, kTagOffset), HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED});
    corpus.push_back({"a changed fingerprint", service, Flip(payload, kFingerprintOffset),
                      HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH});
    if (created_other == HKDFGUARD_OK) {
        corpus.push_back({"the wrong service (with its own KEK)", other_service, payload,
                          HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH});
    }

    std::set<std::string> probed;
    CompareBoth(label, corpus, dek, probed);

    // ABI-1: the caller's buffer is read once. Another thread rewriting
    // dek_created_at after the KEK opens changes nothing: the reveal
    // succeeds, and returns the authenticated time and bytes...
    uint64_t genuine_time = 0;
    std::memcpy(&genuine_time, payload.data() + kDekCreatedAtOffset, kDekCreatedAtLen);
    const auto core = [&](std::vector<uint8_t>& bytes, RevealedPayload& revealed) {
        SecurePages pages = SecurePages::Allocate(2 * kRevealStagingBytes, true);
        const std::span<uint8_t, HKDFGUARD_DEK_LEN> out(pages.bytes().data(), HKDFGUARD_DEK_LEN);
        Staging staging{pages.bytes().subspan(64)};
        return CodeOf([&] { revealed = UnwrapCore(NormalizeService(service), bytes, staging, out); });
    };
    {
        std::vector<uint8_t> racing = payload;
        SetTestUnwrapAfterKekOpenHook([&] {
            for (size_t i = 0; i < kDekCreatedAtLen; ++i) racing[kDekCreatedAtOffset + i] ^= 0xFF;
        });
        RevealedPayload revealed;
        const int rc = core(racing, revealed);
        SetTestUnwrapAfterKekOpenHook({});
        Check(rc == HKDFGUARD_OK && revealed.dek_created_at == genuine_time &&
                  std::equal(revealed.bytes.begin(), revealed.bytes.end(), payload.begin()),
              label + ": the caller's dek_created_at rewritten after the KEK opens: the reveal returns the "
                      "authenticated time and bytes (" + std::to_string(rc) + ")");
    }
    // ...and a forged time presented first, the genuine bytes put back
    // after the KEK opens, never authenticates.
    {
        std::vector<uint8_t> racing = payload;
        for (size_t i = 0; i < kDekCreatedAtLen; ++i) racing[kDekCreatedAtOffset + i] ^= 0xFF;
        SetTestUnwrapAfterKekOpenHook([&] {
            std::copy_n(payload.begin() + kDekCreatedAtOffset, kDekCreatedAtLen, racing.begin() + kDekCreatedAtOffset);
        });
        RevealedPayload revealed;
        const int rc = core(racing, revealed);
        SetTestUnwrapAfterKekOpenHook({});
        Check(rc == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED,
              label + ": a forged dek_created_at put back to the genuine one after the KEK opens is "
                      "PAYLOAD_AUTH_FAILED, never the forged time (" + std::to_string(rc) + ")");
    }

    // ABI-2: `out` overlapping `wrapped` is refused, `out` zeroed - over
    // the whole payload, and over its fingerprint alone.
    {
        std::vector<uint8_t> shared = payload;
        int out_len = static_cast<int>(shared.size());
        const int whole = hkdfguard_unwrap_dek(service, shared.data(), static_cast<int>(payload.size()),
                                               shared.data(), &out_len);
        const bool whole_zero = std::ranges::all_of(shared, [](uint8_t v) { return v == 0; });
        shared = payload;
        out_len = HKDFGUARD_DEK_LEN;
        const int tail = hkdfguard_unwrap_dek(service, shared.data(), static_cast<int>(payload.size()),
                                              shared.data() + kFingerprintOffset, &out_len);
        const bool tail_zero = std::all_of(shared.begin() + kFingerprintOffset, shared.end(),
                                           [](uint8_t v) { return v == 0; });
        Check(whole == HKDFGUARD_ERR_INVALID_ARGUMENT && whole_zero && tail == HKDFGUARD_ERR_INVALID_ARGUMENT &&
                  tail_zero,
              label + ": unwrap with `out` == `wrapped`, or `out` at its fingerprint, is INVALID_ARGUMENT, `out` "
                      "zeroed (" + std::to_string(whole) + ", " + std::to_string(tail) + ")");
    }
    const std::vector<std::string> expected_secrets =
        version == kFormatVersion2
            ? std::vector<std::string>{"DEK", "K_wrap", "AES-GCM key object"}
            : std::vector<std::string>{"DEK", "K_wrap", "Z (little-endian)", "Z", "HKDF PRK", "HKDF T(1)",
                                       "HMAC-SHA-512 hash object", "AES-GCM key object"};
    bool all_seen = true;
    for (const auto& what : expected_secrets) {
        if (!probed.contains(what)) {
            all_seen = false;
            std::printf("       never probed: %s\n", what.c_str());
        }
    }
    Check(all_seen, label + ": the probe saw every secret the reveal makes");

    const std::wstring wide = version == kFormatVersion2 ? L"hkdfguardwin.test.aead.v2" : L"hkdfguardwin.test.aead.v1";
    const std::wstring wide_other = version == kFormatVersion2 ? L"hkdfguardwin.test.aead.v2b" : L"hkdfguardwin.test.aead.v1b";
    for (const auto& name : {wide, wide_other}) {
        try {
            if (version == kFormatVersion2) {
                DeleteV2Kek(name, provider_type, kCurrentKeyId);
            } else {
                DeleteKek(name, provider_type, kCurrentKeyId);
            }
        } catch (...) {
            std::printf("       cleanup: could not delete a test KEK\n");
        }
    }
}

// ---- 6. The value format, against the spec's vectors ----

// What decrypt does after its argument checks, on the format layer alone:
// the algorithm, the strict decode, the length, the tag. `key` is the DEK.
int FormatDecrypt(int algorithm, std::span<const uint8_t, 32> dek, const char* value, size_t value_len,
                  const std::vector<uint8_t>& aad, std::vector<uint8_t>& plaintext) {
    using namespace hkdfguard;
    if (algorithm != HKDFGUARD_AEAD_AES_256_GCM && algorithm != HKDFGUARD_AEAD_CHACHA20_POLY1305) {
        return HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED;
    }
    std::vector<uint8_t> raw(Base64DecodeBufferLen(value_len));
    size_t raw_len = 0;
    if (!Base64DecodeStrict(std::span<const char>(value, value_len), raw, raw_len) || raw_len < aead::kOverhead) {
        return HKDFGUARD_ERR_CIPHERTEXT_MALFORMED;
    }
    SecurePages pages = SecurePages::Allocate(16384, false);
    Staging staging(pages.bytes().subspan(8192));
    const std::span<uint8_t, 32> key(pages.bytes().data(), 32);
    if (algorithm == HKDFGUARD_AEAD_CHACHA20_POLY1305) {
        aead::DeriveKChacha(staging, dek, key);
    } else {
        std::memcpy(key.data(), dek.data(), 32);
    }
    BCRYPT_KEY_HANDLE handle = aead::CreateKey(algorithm, key, pages.bytes().subspan(64, 8000));
    const size_t plain_len = raw_len - aead::kOverhead;
    plaintext.assign(plain_len, 0);
    const bool ok = aead::Open(handle, std::span<const uint8_t, 12>(raw.data(), 12), aad,
                               std::span<const uint8_t>(raw.data() + 12, plain_len),
                               std::span<const uint8_t, 16>(raw.data() + 12 + plain_len, 16), plaintext.data());
    BCryptDestroyKey(handle);
    return ok ? HKDFGUARD_OK : HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED;
}

void FormatChecks() {
    using namespace hkdfguard;
    Check(aead::AlgorithmAvailable(HKDFGUARD_AEAD_AES_256_GCM), "format: AES-256-GCM is available");
    Check(aead::AlgorithmAvailable(HKDFGUARD_AEAD_CHACHA20_POLY1305),
          "format: ChaCha20-Poly1305 is available (Windows 11 / Server 2022 and later; spec 4.6)");
    Check(!aead::AlgorithmAvailable(0) && !aead::AlgorithmAvailable(3), "format: algorithms 0 and 3 are unsupported");

    const std::vector<uint8_t> dek = FromHex(aead_vectors::kDekHex);
    const std::span<const uint8_t, 32> dek_span(dek.data(), 32);
    Check(aead::KChachaBlock() == FromHex(aead_vectors::kChachaKdfInputHex),
          "format: K_chacha's 27-byte KDF input matches chachapoly_key.kdf_input");
    {
        SecurePages pages = SecurePages::Allocate(4096, false);
        Staging staging(pages.bytes().subspan(64));
        const std::span<uint8_t, 32> k(pages.bytes().data(), 32);
        aead::DeriveKChacha(staging, dek_span, k);
        Check(std::vector<uint8_t>(k.begin(), k.end()) == FromHex(aead_vectors::kChachaKeyHex),
              "format: K_chacha matches chachapoly_key.key");
    }

    for (const aead_vectors::Valid& v : aead_vectors::kValid) {
        const std::string name = std::string("format: vector ") + v.id;
        const std::vector<uint8_t> nonce = FromHex(v.nonce_hex);
        const std::vector<uint8_t> aad = FromHex(v.aad_hex);
        const std::vector<uint8_t> plaintext = FromHex(v.plaintext_hex);

        // Encrypt with the vector's nonce (the test seam) and compare text.
        std::array<uint8_t, 12> fixed{};
        std::memcpy(fixed.data(), nonce.data(), 12);
        aead::SetTestNonceOverride(fixed);
        SecurePages pages = SecurePages::Allocate(16384, false);
        Staging staging(pages.bytes().subspan(8192));
        const std::span<uint8_t, 32> key(pages.bytes().data(), 32);
        if (v.algorithm == HKDFGUARD_AEAD_CHACHA20_POLY1305) {
            aead::DeriveKChacha(staging, dek_span, key);
        } else {
            std::memcpy(key.data(), dek.data(), 32);
        }
        BCRYPT_KEY_HANDLE handle = aead::CreateKey(v.algorithm, key, pages.bytes().subspan(64, 8000));
        std::vector<uint8_t> raw(plaintext.size() + aead::kOverhead);
        aead::FillNonce(std::span<uint8_t, 12>(raw.data(), 12));
        aead::Seal(handle, std::span<const uint8_t, 12>(raw.data(), 12), aad, plaintext, raw.data() + 12,
                   std::span<uint8_t, 16>(raw.data() + 12 + plaintext.size(), 16));
        BCryptDestroyKey(handle);
        aead::SetTestNonceOverride(std::nullopt);
        std::string text(Base64EncodedLen(raw.size()), '\0');
        Base64Encode(raw, text.data());
        Check(text == v.value, name + ": encrypts to the vector's value");

        std::vector<uint8_t> opened;
        const int code = FormatDecrypt(v.algorithm, dek_span, v.value, std::string_view(v.value).size(), aad, opened);
        Check(code == HKDFGUARD_OK && opened == plaintext, name + ": decrypts to the vector's plaintext");
    }

    for (const aead_vectors::Invalid& v : aead_vectors::kInvalid) {
        std::vector<uint8_t> opened;
        const int code = FormatDecrypt(v.algorithm, dek_span, v.value, static_cast<size_t>(v.value_len),
                                       FromHex(v.aad_hex), opened);
        Check(code == CodeByName(v.expect), std::string("format: invalid vector ") + v.id + " is " + v.expect +
                                                " (got " + std::to_string(code) + ")");
    }
}

// ---- 7. Strict base64 ----

void Base64Checks() {
    using namespace hkdfguard;
    struct Case {
        const char* text;
        size_t len;
        bool ok;
        const char* why;
    };
    const Case cases[] = {
        {"", 0, false, "empty"},
        {"A", 1, false, "one character"},
        {"AAA", 3, false, "unpadded"},
        {"AAAA", 4, true, "a whole quartet"},
        {"AAA=", 4, true, "one '=' with zero unused bits"},
        {"AA==", 4, true, "two '=' with zero unused bits"},
        {"AAB=", 4, false, "one '=' with non-zero unused bits (non-canonical)"},
        {"AB==", 4, false, "two '=' with non-zero unused bits (non-canonical)"},
        {"A===", 4, false, "three '='"},
        {"====", 4, false, "only padding"},
        {"AA=A", 4, false, "'=' before a data character"},
        {"=AAA", 4, false, "'=' first"},
        {"AA==AAAA", 8, false, "padding in the middle"},
        {"AA A", 4, false, "a space"},
        {"AA\tA", 4, false, "a tab"},
        {"AA\r\n", 4, false, "a line ending"},
        {"AA\0A", 4, false, "a NUL"},
        {"AA-_", 4, false, "the URL-safe alphabet"},
        {"AA+/", 4, true, "the standard alphabet's last two"},
        {"\xC3\xA9" "AA", 4, false, "non-ASCII bytes"},
    };
    for (const Case& c : cases) {
        std::vector<uint8_t> out(Base64DecodeBufferLen(c.len));
        size_t n = 0;
        const bool ok = Base64DecodeStrict(std::span<const char>(c.text, c.len), out, n);
        Check(ok == c.ok, std::string("base64: ") + c.why + (c.ok ? " is accepted" : " is refused"));
    }

    // Round trip against Windows' own encoder for every length 0..300.
    bool all = true;
    for (size_t n = 0; n <= 300 && all; ++n) {
        std::vector<uint8_t> data(n);
        for (size_t i = 0; i < n; ++i) {
            data[i] = static_cast<uint8_t>(i * 37 + n);
        }
        std::string ours(Base64EncodedLen(n), '\0');
        Base64Encode(data, ours.data());
        std::string theirs;
        if (n != 0) {
            DWORD chars = 0;
            CryptBinaryToStringA(data.data(), static_cast<DWORD>(n), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                 nullptr, &chars);
            theirs.assign(chars, '\0');
            CryptBinaryToStringA(data.data(), static_cast<DWORD>(n), CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
                                 theirs.data(), &chars);
            theirs.resize(chars);
        }
        std::vector<uint8_t> back(Base64DecodeBufferLen(ours.size()));
        size_t back_len = 0;
        const bool decoded = Base64DecodeStrict(ours, back, back_len);
        back.resize(back_len);
        all = ours == theirs && (n == 0 ? !decoded : (decoded && back == data));
    }
    Check(all, "base64: encodes as CryptBinaryToStringA does and decodes back, lengths 0..300");
}

// ---- 8. Session policy ----

void SessionPolicyChecks() {
    using namespace hkdfguard;
    const SessionPolicy defaults;
    Check(defaults.refresh_seconds == 60 && defaults.max_refresh_failures == 3 && !defaults.allow_fail_open &&
              defaults.idle_seconds == 900 && defaults.max_sessions == 8 && defaults.require_locked_memory &&
              !defaults.use_vbs_enclave,
          "session policy: the defaults are spec 9's");
    Check(SessionPolicyValid(defaults), "session policy: the defaults are valid");
    Check(ParseSessionDword(false, false, 0, 0, 1, 300, 60) == 60u, "session policy: an absent value is its default");
    Check(ParseSessionDword(true, true, REG_DWORD, 120, 1, 300, 60) == 120u, "session policy: a REG_DWORD in range is used");
    Check(!ParseSessionDword(true, true, REG_DWORD, 0, 1, 300, 60).has_value() &&
              !ParseSessionDword(true, true, REG_DWORD, 301, 1, 300, 60).has_value(),
          "session policy: out of range is invalid, never the default");
    Check(!ParseSessionDword(true, true, REG_SZ, 60, 1, 300, 60).has_value() &&
              !ParseSessionDword(true, false, REG_QWORD, 60, 1, 300, 60).has_value(),
          "session policy: the wrong type, or an unreadable value, is invalid");
    SessionPolicy p;
    p.max_refresh_failures = 0;
    Check(!SessionPolicyValid(p), "session policy: F = 0 without SessionAllowFailOpen is invalid");
    p.allow_fail_open = true;
    Check(SessionPolicyValid(p), "session policy: F = 0 with SessionAllowFailOpen is valid (fail-open)");
    p = SessionPolicy{};
    p.max_sessions = 65;
    Check(!SessionPolicyValid(p), "session policy: more than 64 sessions is invalid");
    p = SessionPolicy{};
    p.idle_seconds = 86401;
    Check(!SessionPolicyValid(p), "session policy: an idle timeout over a day is invalid");
    SetTestSessionPolicyOverride(p);
    Check(!LoadSessionPolicy().has_value(), "session policy: an invalid override loads as invalid");
    SetTestSessionPolicyOverride(SessionPolicy{});
    Check(LoadSessionPolicy().has_value(), "session policy: a valid override loads");
    SetTestSessionPolicyOverride(std::nullopt);
}

// ---- The caller identity's per-thread cache (any privilege level) ----

// One thread changes its effective token, and changes the token it has, and
// reads the identity after each change: the cache must never return the
// last token's identity for a new or modified one. The identity's bytes
// 8-11 are its integrity RID, byte 12 its restricted flag (aead_identity.h).
uint32_t IntegrityOf(const hkdfguard::aead::CallerIdentity& id) {
    uint32_t rid = 0;
    std::memcpy(&rid, id.bytes + 8, sizeof(rid));
    return rid;
}

std::string Hex32(uint32_t v) {
    char text[16];
    std::snprintf(text, sizeof(text), "%x", v);
    return text;
}

bool SameIdentity(const hkdfguard::aead::CallerIdentity& a, const hkdfguard::aead::CallerIdentity& b) {
    return a.len == b.len && std::memcmp(a.bytes, b.bytes, a.len) == 0;
}

bool LowerIntegrity(HANDLE token, DWORD rid) {
    SID_IDENTIFIER_AUTHORITY mandatory = SECURITY_MANDATORY_LABEL_AUTHORITY;
    PSID label = nullptr;
    if (!AllocateAndInitializeSid(&mandatory, 1, rid, 0, 0, 0, 0, 0, 0, 0, &label)) {
        return false;
    }
    TOKEN_MANDATORY_LABEL tml{};
    tml.Label.Attributes = SE_GROUP_INTEGRITY;
    tml.Label.Sid = label;
    const BOOL ok = SetTokenInformation(token, TokenIntegrityLevel, &tml, sizeof(tml) + GetLengthSid(label));
    FreeSid(label);
    return ok != FALSE;
}

void IdentityCacheChecks() {
    using hkdfguard::aead::CallerIdentity;
    using hkdfguard::aead::ReadCallerIdentity;

    HANDLE process = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &process)) {
        Check(false, "identity cache: test setup: OpenProcessToken");
        return;
    }
    const CallerIdentity self = ReadCallerIdentity();
    Check(SameIdentity(ReadCallerIdentity(), self), "identity cache: the same token reads the same identity twice");

    HANDLE copy = nullptr;
    const bool duplicated = DuplicateTokenEx(process, TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_ADJUST_DEFAULT, nullptr,
                                             SecurityImpersonation, TokenImpersonation, &copy) != FALSE;
    Check(duplicated, "identity cache: test setup: DuplicateTokenEx");
    if (duplicated && SetThreadToken(nullptr, copy)) {
        Check(SameIdentity(ReadCallerIdentity(), self),
              "identity cache: an impersonated copy of the process token is the same identity");

        // Modify the very token the thread has: only its ModifiedId says so.
        const uint32_t before = IntegrityOf(ReadCallerIdentity());
        const bool lowered = LowerIntegrity(copy, SECURITY_MANDATORY_LOW_RID);
        Check(lowered, "identity cache: test setup: lower the impersonated token's integrity");
        const CallerIdentity low = ReadCallerIdentity();
        Check(lowered && IntegrityOf(low) == SECURITY_MANDATORY_LOW_RID && before != SECURITY_MANDATORY_LOW_RID &&
                  !SameIdentity(low, self),
              "identity cache: lowering the thread token's integrity in place changes the identity at once (integrity 0x" +
                  Hex32(before) + " -> 0x" + Hex32(IntegrityOf(low)) + ")");

        // Back to the process token on the same thread.
        RevertToSelf();
        Check(SameIdentity(ReadCallerIdentity(), self), "identity cache: after RevertToSelf the identity is the process token's");
    } else if (duplicated) {
        Check(false, "identity cache: test setup: SetThreadToken");
    }
    if (copy != nullptr) {
        CloseHandle(copy);
    }

    // A different token, impersonated on the same thread: restricted. And
    // a second, restricted by another list: the restricted flag alone
    // can't tell the two apart, the identity must.
    alignas(8) uint8_t user_buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE] = {};
    DWORD got = 0;
    const bool have_user = GetTokenInformation(process, TokenUser, user_buffer, sizeof(user_buffer), &got) != FALSE;
    PSID marker = nullptr;
    ConvertStringSidToSidW(L"S-1-5-21-1-2-3-4242", &marker); // in no real token
    auto make_restricted = [&](bool with_marker) -> HANDLE {
        if (!have_user || marker == nullptr) {
            return nullptr;
        }
        SID_AND_ATTRIBUTES restricting[2] = {{reinterpret_cast<TOKEN_USER*>(user_buffer)->User.Sid, 0}, {marker, 0}};
        HANDLE primary = nullptr;
        HANDLE impersonation = nullptr;
        if (CreateRestrictedToken(process, 0, 0, nullptr, 0, nullptr, with_marker ? 2 : 1, restricting, &primary)) {
            DuplicateTokenEx(primary, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityImpersonation,
                             TokenImpersonation, &impersonation);
            CloseHandle(primary);
        }
        return impersonation;
    };
    auto read_as = [](HANDLE token, CallerIdentity& out) {
        if (!SetThreadToken(nullptr, token)) {
            return false;
        }
        out = ReadCallerIdentity();
        RevertToSelf();
        return true;
    };
    HANDLE restricted = make_restricted(false);
    HANDLE restricted_other = make_restricted(true);
    Check(restricted != nullptr && restricted_other != nullptr, "identity cache: test setup: two restricted tokens");
    if (restricted != nullptr && restricted_other != nullptr) {
        CallerIdentity r;
        CallerIdentity r_other;
        if (read_as(restricted, r) && read_as(restricted_other, r_other)) {
            Check(r.len > 12 && r.bytes[12] == 1 && !SameIdentity(r, self),
                  "identity cache: a restricted token impersonated on the same thread is its own identity");
            Check(r_other.bytes[12] == 1 && !SameIdentity(r, r_other),
                  "identity cache: two tokens restricted by different SIDs are two identities");
            Check(SameIdentity(ReadCallerIdentity(), self), "identity cache: and reverting gives the process token's again");
        } else {
            Check(false, "identity cache: test setup: SetThreadToken(restricted)");
        }
    }
    if (restricted != nullptr) {
        CloseHandle(restricted);
    }
    if (restricted_other != nullptr) {
        CloseHandle(restricted_other);
    }
    LocalFree(marker);

    // An identification-level copy of the process token: the same user,
    // logon session and groups, but it can't act as them, so it is not the
    // process token's identity (byte 14, aead_identity.h).
    HANDLE identification = nullptr;
    const bool ident_made = DuplicateTokenEx(process, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr,
                                             SecurityIdentification, TokenImpersonation, &identification) != FALSE;
    Check(ident_made, "identity cache: test setup: an identification-level token");
    if (ident_made) {
        CallerIdentity id;
        if (read_as(identification, id)) {
            Check(id.len > 14 && id.bytes[14] == 0 && self.bytes[14] == 1 && !SameIdentity(id, self),
                  "identity cache: an identification-level copy of the process token is another identity");
        } else {
            Check(false, "identity cache: test setup: SetThreadToken(identification)");
        }
        CloseHandle(identification);
    }
    CloseHandle(process);

    // A named-pipe client that connected with context tracking (AEAD-11).
    // The thread is then given the client's own token by reference - here
    // the process token itself, TokenPrimary at any level - and the level
    // the client allowed is kept on the thread. Read on this thread, whose
    // cache already holds `self` for that very token: the identification-
    // level client must still not be `self`, and the impersonation-level one
    // must be.
    // `threw`: ReadCallerIdentity failed, as it must for an anonymous client.
    auto read_as_pipe_client = [](DWORD sqos, CallerIdentity& out, bool& primary, bool& threw) {
        const std::wstring name =
            L"\\\\.\\pipe\\hkdfguard-test-aead11-" + std::to_wstring(GetCurrentProcessId());
        HANDLE pipe = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 16, 16, 0, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            return false;
        }
        bool client_ok = false;
        std::thread client([&] {
            HANDLE end = CreateFileW(name.c_str(), GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                     SECURITY_SQOS_PRESENT | sqos, nullptr);
            if (end == INVALID_HANDLE_VALUE) {
                return;
            }
            char byte = 'x';
            DWORD n = 0;
            client_ok = WriteFile(end, &byte, 1, &n, nullptr) && ReadFile(end, &byte, 1, &n, nullptr);
            CloseHandle(end);
        });
        bool ok = ConnectNamedPipe(pipe, nullptr) || GetLastError() == ERROR_PIPE_CONNECTED;
        char byte = 0;
        DWORD n = 0;
        // A pipe server may impersonate only after reading from the pipe.
        ok = ok && ReadFile(pipe, &byte, 1, &n, nullptr) && ImpersonateNamedPipeClient(pipe);
        if (ok) {
            TOKEN_TYPE type = TokenImpersonation;
            DWORD got = 0;
            primary = GetTokenInformation(GetCurrentThreadEffectiveToken(), TokenType, &type, sizeof(type), &got) &&
                      type == TokenPrimary;
            threw = false;
            try {
                out = ReadCallerIdentity();
            } catch (const hkdfguard::HkdfGuardError&) {
                threw = true;
            }
            RevertToSelf();
        }
        WriteFile(pipe, &byte, 1, &n, nullptr);
        client.join();
        CloseHandle(pipe);
        return ok && client_ok;
    };
    Check(SameIdentity(ReadCallerIdentity(), self), "identity cache: test setup: the process token's identity is cached");
    CallerIdentity tracked_id;
    bool tracked_primary = false;
    bool threw = false;
    if (read_as_pipe_client(SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING, tracked_id, tracked_primary, threw) &&
        !threw) {
        Check(tracked_primary,
              "identity cache: a context-tracking pipe client's token reads as TokenPrimary (what AEAD-11 is about)");
        Check(tracked_id.len > 14 && tracked_id.bytes[14] == 0 && !SameIdentity(tracked_id, self),
              "identity cache: an identification-level, context-tracking pipe client is not the process token's identity "
              "(AEAD-11)");
    } else {
        Check(false, "identity cache: test setup: an identification-level, context-tracking pipe client");
    }
    CallerIdentity tracked_imp;
    if (read_as_pipe_client(SECURITY_IMPERSONATION | SECURITY_CONTEXT_TRACKING, tracked_imp, tracked_primary, threw) &&
        !threw) {
        Check(SameIdentity(tracked_imp, self),
              "identity cache: an impersonation-level, context-tracking pipe client of the same token is the same identity");
    } else {
        Check(false, "identity cache: test setup: an impersonation-level, context-tracking pipe client");
    }
    // An anonymous client's token can't be queried at all (not even through
    // the pseudo-handle: ERROR_CANT_OPEN_ANONYMOUS), so there is no identity
    // to read, and the call fails.
    CallerIdentity anonymous;
    const bool anonymous_read =
        read_as_pipe_client(SECURITY_ANONYMOUS | SECURITY_CONTEXT_TRACKING, anonymous, tracked_primary, threw);
    Check(anonymous_read && threw, "identity cache: an anonymous-level pipe client has no identity: the read fails");
    Check(SameIdentity(ReadCallerIdentity(), self), "identity cache: and reverting gives the process token's again");
}

// ---- The caller identity's narrower tokens (N-3; any privilege level) ----

// Reads the identity of `token` (an impersonation token) into `out`.
bool IdentityOf(HANDLE token, hkdfguard::aead::CallerIdentity& out) {
    if (token == nullptr || !SetThreadToken(nullptr, token)) {
        return false;
    }
    out = hkdfguard::aead::ReadCallerIdentity();
    RevertToSelf();
    return true;
}

HANDLE ImpersonationCopy(HANDLE primary) {
    HANDLE copy = nullptr;
    if (!DuplicateTokenEx(primary, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityImpersonation, TokenImpersonation,
                          &copy)) {
        return nullptr;
    }
    return copy;
}

// The token of a new AppContainer process of `package` (created suspended,
// and ended at once), less-privileged if `lpac`.
HANDLE AppContainerToken(PSID package, bool lpac) {
    SIZE_T size = 0;
    InitializeProcThreadAttributeList(nullptr, 2, 0, &size);
    std::vector<uint8_t> buffer(size);
    auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(buffer.data());
    if (list == nullptr || !InitializeProcThreadAttributeList(list, 2, 0, &size)) {
        return nullptr;
    }
    SECURITY_CAPABILITIES capabilities{};
    capabilities.AppContainerSid = package;
    DWORD opt_out = PROCESS_CREATION_ALL_APPLICATION_PACKAGES_OPT_OUT;
    bool ok = UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &capabilities,
                                        sizeof(capabilities), nullptr, nullptr) != FALSE;
    if (lpac) {
        ok = ok && UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY, &opt_out,
                                             sizeof(opt_out), nullptr, nullptr) != FALSE;
    }
    wchar_t command[MAX_PATH + 32] = {};
    const UINT n = GetSystemDirectoryW(command, MAX_PATH);
    ok = ok && n != 0 && n < MAX_PATH && wcscat_s(command, L"\\cmd.exe /d /c exit") == 0;
    STARTUPINFOEXW si{};
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = list;
    PROCESS_INFORMATION pi{};
    HANDLE token = nullptr;
    if (ok && CreateProcessW(nullptr, command, nullptr, nullptr, FALSE,
                             CREATE_SUSPENDED | CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT, nullptr, nullptr,
                             &si.StartupInfo, &pi)) {
        HANDLE primary = nullptr;
        if (OpenProcessToken(pi.hProcess, TOKEN_QUERY | TOKEN_DUPLICATE, &primary)) {
            token = ImpersonationCopy(primary);
            CloseHandle(primary);
        }
        TerminateProcess(pi.hProcess, 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteProcThreadAttributeList(list);
    return token;
}

// Tokens of one user and logon session, alike in everything but one
// property that can cost them access: each must be its own identity.
void NarrowerTokenChecks() {
    using hkdfguard::aead::CallerIdentity;
    HANDLE process = nullptr;
    alignas(8) uint8_t user_buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE] = {};
    DWORD got = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY, &process) ||
        !GetTokenInformation(process, TokenUser, user_buffer, sizeof(user_buffer), &got)) {
        Check(false, "narrower tokens: test setup: the process token");
        return;
    }
    const CallerIdentity self = hkdfguard::aead::ReadCallerIdentity();
    SID_AND_ATTRIBUTES user{reinterpret_cast<TOKEN_USER*>(user_buffer)->User.Sid, 0};

    // CreateRestrictedToken, then an impersonation copy.
    const auto make = [&](DWORD flags, bool deny_user, bool restrict_to_user) -> HANDLE {
        HANDLE primary = nullptr;
        if (!CreateRestrictedToken(process, flags, deny_user ? 1 : 0, deny_user ? &user : nullptr, 0, nullptr,
                                   restrict_to_user ? 1 : 0, restrict_to_user ? &user : nullptr, &primary)) {
            return nullptr;
        }
        HANDLE copy = ImpersonationCopy(primary);
        CloseHandle(primary);
        return copy;
    };
    HANDLE plain = make(0, false, false);
    HANDLE deny_only = make(0, true, false);
    HANDLE restricted = make(0, false, true);
    HANDLE write_restricted = make(WRITE_RESTRICTED, false, true);
    CallerIdentity plain_id;
    CallerIdentity deny_only_id;
    CallerIdentity restricted_id;
    CallerIdentity write_restricted_id;
    if (IdentityOf(plain, plain_id) && IdentityOf(deny_only, deny_only_id) && IdentityOf(restricted, restricted_id) &&
        IdentityOf(write_restricted, write_restricted_id)) {
        Check(SameIdentity(plain_id, self), "narrower tokens: a filtered copy with nothing taken away is the same identity");
        Check(!SameIdentity(deny_only_id, self), "narrower tokens: a token whose user SID is deny-only is its own identity");
        Check(!SameIdentity(write_restricted_id, restricted_id) && !SameIdentity(write_restricted_id, self),
              "narrower tokens: a write-restricted token and a fully restricted one with the same SIDs are two identities");
    } else {
        Check(false, "narrower tokens: test setup: filtered tokens (" + std::to_string(GetLastError()) + ")");
    }
    for (HANDLE token : {plain, deny_only, restricted, write_restricted}) {
        if (token != nullptr) {
            CloseHandle(token);
        }
    }
    CloseHandle(process);

    // An AppContainer process needs a profile: made for this check only.
    const std::wstring name = L"hkdfguard.test.identity." + std::to_wstring(GetCurrentProcessId());
    PSID package = nullptr;
    const HRESULT made = CreateAppContainerProfile(name.c_str(), L"HkdfGuard identity test", L"Temporary; removed by the test",
                                                   nullptr, 0, &package);
    if (FAILED(made)) {
        Skip("narrower tokens: a less-privileged AppContainer (no profile can be made here: " + Hex32(static_cast<uint32_t>(made)) + ")");
        return;
    }
    HANDLE container = AppContainerToken(package, false);
    HANDLE container_again = AppContainerToken(package, false);
    HANDLE lpac = AppContainerToken(package, true);
    CallerIdentity container_id;
    CallerIdentity container_again_id;
    CallerIdentity lpac_id;
    if (IdentityOf(container, container_id) && IdentityOf(container_again, container_again_id) && IdentityOf(lpac, lpac_id)) {
        Check(SameIdentity(container_id, container_again_id),
              "narrower tokens: two processes of one AppContainer are the same identity");
        Check(!SameIdentity(container_id, lpac_id),
              "narrower tokens: a less-privileged AppContainer is another identity than the AppContainer");
    } else {
        Check(false, "narrower tokens: test setup: AppContainer tokens (" + std::to_string(GetLastError()) + ")");
    }
    for (HANDLE token : {container, container_again, lpac}) {
        if (token != nullptr) {
            CloseHandle(token);
        }
    }
    FreeSid(package);
    Check(SUCCEEDED(DeleteAppContainerProfile(name.c_str())), "narrower tokens: the temporary AppContainer profile is removed");
}

// Claims, which only a domain controller issues: buffers laid out as
// GetTokenInformation lays them out, with the pointers into themselves.
// The Win32 claim structures hold unions; each member set is its ValueType's.
// NOLINTBEGIN(cppcoreguidelines-pro-type-union-access)
struct ClaimsBuffer {
    CLAIM_SECURITY_ATTRIBUTES_INFORMATION info{};
    CLAIM_SECURITY_ATTRIBUTE_V1 claims[5]{};
    DWORD64 numbers[2]{7, 8};
    PWSTR strings[2]{};
    CLAIM_SECURITY_ATTRIBUTE_FQBN_VALUE fqbn{};
    CLAIM_SECURITY_ATTRIBUTE_OCTET_STRING_VALUE octets{};
    wchar_t name[8] = L"claim";
    wchar_t text[2][8] = {L"red", L"blue"};
    uint8_t raw[4] = {1, 2, 3, 4};

    ClaimsBuffer() {
        info.Version = CLAIM_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1;
        info.AttributeCount = 5;
        info.Attribute.pAttributeV1 = claims;
        strings[0] = text[0];
        strings[1] = text[1];
        fqbn = {3, text[0]};
        octets = {raw, sizeof(raw)};
        constexpr WORD types[] = {CLAIM_SECURITY_ATTRIBUTE_TYPE_UINT64, CLAIM_SECURITY_ATTRIBUTE_TYPE_STRING,
                                  CLAIM_SECURITY_ATTRIBUTE_TYPE_FQBN, CLAIM_SECURITY_ATTRIBUTE_TYPE_OCTET_STRING,
                                  CLAIM_SECURITY_ATTRIBUTE_TYPE_BOOLEAN};
        for (size_t i = 0; i < std::size(types); ++i) {
            claims[i].Name = name;
            claims[i].ValueType = types[i];
            claims[i].ValueCount = i < 2 ? 2 : 1;
        }
        claims[0].Values.pUint64 = numbers;
        claims[1].Values.ppString = strings;
        claims[2].Values.pFqbn = &fqbn;
        claims[3].Values.pOctetString = &octets;
        claims[4].Values.pUint64 = numbers;
    }
    ClaimsBuffer(const ClaimsBuffer&) = delete;
    ClaimsBuffer& operator=(const ClaimsBuffer&) = delete;
    ClaimsBuffer(ClaimsBuffer&&) = delete;
    ClaimsBuffer& operator=(ClaimsBuffer&&) = delete;
    ~ClaimsBuffer() = default;

    [[nodiscard]] std::vector<uint8_t> Encode() const {
        return hkdfguard::aead::EncodeClaims({reinterpret_cast<const uint8_t*>(this), sizeof(*this)});
    }
};

void ClaimsChecks() {
    const ClaimsBuffer base;
    const std::vector<uint8_t> expected = base.Encode();
    Check(ClaimsBuffer().Encode() == expected, "claims: the same claims at another address encode alike");

    const auto differs = [&](const char* what, const std::function<void(ClaimsBuffer&)>& change) {
        ClaimsBuffer changed;
        change(changed);
        Check(changed.Encode() != expected, std::string("claims: ") + what + " changes the encoding");
    };
    differs("a claim's name", [](ClaimsBuffer& b) { b.name[0] = L'k'; });
    differs("a claim's flags (deny-only)", [](ClaimsBuffer& b) { b.claims[1].Flags = CLAIM_SECURITY_ATTRIBUTE_USE_FOR_DENY_ONLY; });
    differs("an integer value", [](ClaimsBuffer& b) { b.numbers[1] = 9; });
    differs("a string value", [](ClaimsBuffer& b) { b.text[1][0] = L'g'; });
    differs("a binary name's version", [](ClaimsBuffer& b) { b.fqbn.Version = 4; });
    differs("an octet string value", [](ClaimsBuffer& b) { b.raw[3] = 5; });
    differs("one value fewer", [](ClaimsBuffer& b) { b.claims[0].ValueCount = 1; });
    differs("one claim fewer", [](ClaimsBuffer& b) { b.info.AttributeCount = 4; });

    const auto refused = [](const char* what, const std::function<void(ClaimsBuffer&)>& change) {
        ClaimsBuffer changed;
        change(changed);
        int code = HKDFGUARD_OK;
        try {
            static_cast<void>(changed.Encode());
        } catch (const hkdfguard::HkdfGuardError& e) {
            code = e.code();
        }
        Check(code == HKDFGUARD_ERR_INTERNAL_ERROR, std::string("claims: ") + what + " is refused");
    };
    static DWORD64 outside[2] = {};
    refused("an unknown version", [](ClaimsBuffer& b) { b.info.Version = 2; });
    refused("an unknown value type", [](ClaimsBuffer& b) { b.claims[0].ValueType = 0x20; });
    refused("a pointer out of the buffer", [](ClaimsBuffer& b) { b.claims[0].Values.pUint64 = outside; });
    refused("a count running past the buffer", [](ClaimsBuffer& b) { b.claims[0].ValueCount = 0xFFFFFFFF; });
}
// NOLINTEND(cppcoreguidelines-pro-type-union-access)

void ElevatedRevealChecks() {
    using namespace hkdfguard;
    // KeyStoragePolicy: 2 SoftwareOnly, 1 RequireTpm.
    KeyedRevealChecks(kFormatVersion2, 2, kProviderTypeSoftware, "reveal, version 2, software KSP");
    KeyedRevealChecks(kFormatVersion1, 2, kProviderTypeSoftware, "reveal, version 1, software KSP");
    KeyedRevealChecks(kFormatVersion2, 1, kProviderTypeTpm, "reveal, version 2, TPM");
    KeyedRevealChecks(kFormatVersion1, 1, kProviderTypeTpm, "reveal, version 1, TPM");
}

// ---- 9. Sessions, end to end (elevated: a KEK and a trusted key file) ----

void ElevatedSessionChecks() {
    using namespace hkdfguard;
    const char* service = "hkdfguardwin.test.aead.session";
    ScopedMachinePolicyDword classical(L"ClassicalMode", 0);
    ScopedMachinePolicyDword storage(L"KeyStoragePolicy", 2);
    ScopedMachinePolicyDword developer(L"SecurityModel", 1); // this account's own key file is trusted
    if (!classical.active() || !storage.active() || !developer.active()) {
        Check(false, "sessions: test setup: policy pinned");
        return;
    }
    if (const int created = hkdfguard_create_kek(service); created != HKDFGUARD_OK) {
        Check(false, "sessions: create_kek (" + std::to_string(created) + ")");
        return;
    }

    auto wrap = [&](const std::vector<uint8_t>& dek) {
        std::vector<uint8_t> payload(HKDFGUARD_WRAPPED_MAX_LEN);
        int len = HKDFGUARD_WRAPPED_MAX_LEN;
        const int rc = hkdfguard_wrap_dek(service, dek.data(), HKDFGUARD_DEK_LEN, payload.data(), &len);
        Check(rc == HKDFGUARD_OK, "sessions: test setup: wrap (" + std::to_string(rc) + ")");
        return payload;
    };
    const std::vector<uint8_t> dek = FromHex(aead_vectors::kDekHex);

    wchar_t temp[MAX_PATH + 1] = {};
    GetTempPathW(MAX_PATH + 1, temp);
    wchar_t temp_long[MAX_PATH + 1] = {};
    const DWORD long_len = GetLongPathNameW(temp, temp_long, MAX_PATH + 1);
    const std::wstring dir = std::wstring(long_len > 0 && long_len <= MAX_PATH ? temp_long : temp) +
                             L"hkdfguard-aead-" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(dir.c_str(), nullptr);
    const std::wstring file = dir + L"\\session.key";
    const std::string path = Utf8(file);
    Check(WriteBytes(file, wrap(dek)), "sessions: test setup: write the key file");

    const std::vector<uint8_t> aad = {'o', 'r', 'd', 'e', 'r', 's', '/', 'v', '1'};
    const std::vector<uint8_t> secret = {'h', 'k', 'd', 'f', 'g', 'u', 'a', 'r', 'd'};

    // Through HkdfGuard.dll.
    for (int algorithm : {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305}) {
        const std::string name = std::string("sessions, DLL, ") + (algorithm == 1 ? "aesgcm256" : "chachapoly");
        const Sealed sealed = EncryptVia(true, service, path, algorithm, aad, secret);
        Check(sealed.rc == HKDFGUARD_OK &&
                  sealed.value.size() == static_cast<size_t>(HKDFGUARD_AEAD_VALUE_LEN(static_cast<int>(secret.size()))),
              name + ": encrypt (" + std::to_string(sealed.rc) + ")");
        const Opened opened = DecryptVia(true, service, path, algorithm, aad, sealed.value);
        Check(opened.rc == HKDFGUARD_OK && opened.plaintext == secret, name + ": decrypt round-trips");
        const Sealed again = EncryptVia(true, service, path, algorithm, aad, secret);
        Check(again.rc == HKDFGUARD_OK && again.value != sealed.value, name + ": every encryption has a fresh nonce");
        std::string tampered = sealed.value;
        tampered[20] = tampered[20] == 'A' ? 'B' : 'A';
        const Opened bad = DecryptVia(true, service, path, algorithm, aad, tampered);
        Check(bad.rc == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED && bad.zeroed,
              name + ": a tampered value is CIPHERTEXT_AUTH_FAILED, `out` zeroed");
        const Opened wrong = DecryptVia(true, service, path, algorithm, {}, sealed.value);
        Check(wrong.rc == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED && wrong.zeroed,
              name + ": the wrong AAD is CIPHERTEXT_AUTH_FAILED, `out` zeroed");
    }
    for (const aead_vectors::Valid& v : aead_vectors::kValid) {
        const Opened opened = DecryptVia(true, service, path, v.algorithm, FromHex(v.aad_hex), v.value);
        Check(opened.rc == HKDFGUARD_OK && opened.plaintext == FromHex(v.plaintext_hex),
              std::string("sessions, DLL: decrypts vector ") + v.id + " under a key file wrapping the vector DEK");
    }
    {
        int len = 0;
        const int rc = hkdfguard_encrypt(service, path.c_str(), 1, nullptr, 0, secret.data(),
                                         static_cast<int>(secret.size()), nullptr, &len);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL &&
                  len == HKDFGUARD_AEAD_VALUE_LEN(static_cast<int>(secret.size())) + 1,
              "sessions, DLL: a size probe gets BUFFER_TOO_SMALL and the size with the NUL");
        char overlap[64] = {};
        len = sizeof(overlap);
        const int ov = hkdfguard_encrypt(service, path.c_str(), 1, nullptr, 0,
                                         reinterpret_cast<const uint8_t*>(overlap), 8, overlap, &len);
        Check(ov == HKDFGUARD_ERR_INVALID_ARGUMENT, "sessions, DLL: `out` overlapping the plaintext is INVALID_ARGUMENT");
        len = 64;
        uint8_t out[64];
        Check(hkdfguard_decrypt(service, path.c_str(), 1, nullptr, 0, "enc::v1::AAAA", 13, out, &len) ==
                  HKDFGUARD_ERR_CIPHERTEXT_MALFORMED,
              "sessions, DLL: a prefixed value is CIPHERTEXT_MALFORMED");
        len = 64;
        Check(hkdfguard_decrypt(service, path.c_str(), 7, nullptr, 0, "AAAA", 4, out, &len) ==
                  HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED,
              "sessions, DLL: algorithm 7 is ALGORITHM_UNSUPPORTED");
    }

    // This binary's own copy, with the seams: a manual refresher and clock.
    aead::SetTestManualRefresher(true);
    aead::SetTestClock(10'000'000);
    SessionPolicy policy;
    policy.max_refresh_failures = 2;
    SetTestSessionPolicyOverride(policy);
    auto tick = [](uint64_t advance_ms) {
        aead::AdvanceTestClock(advance_ms);
        aead::TestRefreshTick();
        aead::TestWaitForRefreshIdle();
    };
    auto encrypt_rc = [&]() { return EncryptVia(false, service, path, 1, aad, secret).rc; };

    const uint64_t reads0 = aead::TestKeyFileReads();
    const uint64_t reveals0 = aead::TestReveals();
    const Sealed first = EncryptVia(false, service, path, 1, aad, secret);
    Check(first.rc == HKDFGUARD_OK, "sessions: the first call opens the session (" + std::to_string(first.rc) + ")");
    Check(aead::TestKeyFileReads() == reads0 + 1 && aead::TestReveals() == reveals0 + 1,
          "sessions: opening reads the key file and reveals once");
    for (int i = 0; i < 5; ++i) {
        (void)encrypt_rc();
    }
    const Opened back = DecryptVia(false, service, path, 1, aad, first.value);
    Check(back.rc == HKDFGUARD_OK && back.plaintext == secret, "sessions: decrypt on the open session");
    Check(aead::TestKeyFileReads() == reads0 + 1 && aead::TestReveals() == reveals0 + 1,
          "sessions: later calls reach neither the key file nor the provider");

    tick(61'000);
    Check(aead::TestReveals() == reveals0 + 2 && encrypt_rc() == HKDFGUARD_OK,
          "sessions: a refresh re-reveals after R, and the session stays usable");

    aead::SetTestRefreshInjection(aead::RefreshInjection::Fail, HKDFGUARD_ERR_KEK_ACCESS_DENIED);
    tick(61'000);
    Check(encrypt_rc() == HKDFGUARD_OK, "sessions: one failed refresh (of F = 2) keeps the session ACTIVE");
    tick(61'000);
    Check(encrypt_rc() == HKDFGUARD_ERR_SESSION_SUSPENDED, "sessions: F consecutive failures suspend it");
    Check(DecryptVia(false, service, path, 1, aad, first.value).rc == HKDFGUARD_ERR_SESSION_SUSPENDED,
          "sessions: decrypt on a suspended session is SESSION_SUSPENDED");
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    tick(61'000);
    Check(encrypt_rc() == HKDFGUARD_OK, "sessions: the next good refresh resumes it (commitment checked)");

    aead::SetTestRefreshInjection(aead::RefreshInjection::SubstituteDek);
    tick(61'000);
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    const Opened after_substitute = DecryptVia(false, service, path, 1, aad, first.value);
    Check(after_substitute.rc == HKDFGUARD_OK && after_substitute.plaintext == secret,
          "sessions: a refresh that reveals a different DEK is refused, and the old keys stay in use");

    tick(61'000); // a good refresh: failures back to 0
    aead::AdvanceTestClock(181'000); // past R * (F + 1) with no refresh
    Check(encrypt_rc() == HKDFGUARD_ERR_SESSION_SUSPENDED,
          "sessions: past the hard expiry a call suspends the session itself");
    tick(0);
    Check(encrypt_rc() == HKDFGUARD_OK, "sessions: and a refresh resumes it");

    const uint64_t reads_before_idle = aead::TestKeyFileReads();
    aead::AdvanceTestClock(901'000);
    Check(encrypt_rc() == HKDFGUARD_OK && aead::TestKeyFileReads() == reads_before_idle + 1,
          "sessions: an idle session ends, and the next call opens a fresh one");

    std::vector<uint8_t> other_dek(HKDFGUARD_DEK_LEN);
    FillRandom(other_dek.data(), other_dek.size());
    Check(WriteBytes(file, wrap(other_dek)), "sessions: test setup: replace the key file");
    tick(61'000);
    const uint64_t reads_before_change = aead::TestKeyFileReads();
    const Opened old_value = DecryptVia(false, service, path, 1, aad, first.value);
    Check(old_value.rc == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED &&
              aead::TestKeyFileReads() == reads_before_change + 1,
          "sessions: a changed key file ends the session; the next call opens the new DEK");

    aead::SetTestManualRefresher(false);
    aead::SetTestClock(std::nullopt);
    SetTestSessionPolicyOverride(std::nullopt);

    DeleteFileW(file.c_str());
    RemoveDirectoryW(dir.c_str());
    try {
        DeleteV2Kek(L"hkdfguardwin.test.aead.session", kProviderTypeSoftware, kCurrentKeyId);
    } catch (...) {
        std::printf("       cleanup: could not delete the session test's KEK\n");
    }
}

} // namespace

int main() try {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    // Key files live under TestKeyRoot(): this binary's copy of the library
    // is told so directly; HkdfGuard.dll, through KeyRootPaths (elevated).
    hkdfguard::SetTestKeyFileRootsOverride(std::vector<std::wstring>{TestKeyRoot()});
    const ScopedTestKeyRoots key_roots(IsElevated());
    Guarded("constants", ConstantChecks);
    Guarded("secure pages", SecurePagesChecks);
    Guarded("staging", StagingChecks);
    Guarded("reveal without a KEK", KeylessRevealChecks);
    Guarded("format", FormatChecks);
    Guarded("base64", Base64Checks);
    Guarded("session policy", SessionPolicyChecks);
    Guarded("identity cache", IdentityCacheChecks);
    Guarded("narrower tokens", NarrowerTokenChecks);
    Guarded("claims", ClaimsChecks);
    if (IsElevated()) {
        Guarded("reveal with a KEK", ElevatedRevealChecks);
        Guarded("sessions", ElevatedSessionChecks);
    } else {
        Skip("the reveal with real KEKs, and the probe over it (needs elevation to create KEKs)");
        Skip("sessions end to end (needs elevation to create a KEK)");
    }
    if (g_failures == 0) {
        std::printf("\nAll checks passed.\n");
        return 0;
    }
    std::printf("\n%d check(s) failed.\n", g_failures);
    return 1;
} catch (...) {
    std::printf("\nUnexpected exception outside a section.\n");
    return 1;
}
