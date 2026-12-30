// Hand-rolled test program (no test framework), like test_aead: the
// behaviour tests of docs/specs/aead-sessions-v1.md section 11.2 for
// hkdfguard_encrypt / hkdfguard_decrypt and their sessions, on Windows.
// Exits 0 if every check passed, 1 otherwise.
//
// It compiles its own copy of the library's sources with the test seams
// (HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE): a manual refresher and clock,
// failure / hang / DEK-substitution injection, key file and reveal
// counters, lowered budgets, the VirtualLock fault and the audit capture
// hook. The slot probe reads a session's key regions through
// SessionCache::Snapshot. HkdfGuard.dll has none of these
// (tests/test_no_seams.ps1 checks); a few checks go through it.
//
// Without elevation: argument and buffer rules, algorithms, malformed
// values, key file errors, the identification-level token, the VBS policy,
// a concurrent failing open, and that caller mistakes write no audit
// record. Elevated (a KEK and a trusted key file): everything that needs a
// session - round trips, nonces, caching, caller identity, unloading
// (through aead_unload_probe), key file identity, limits, idle eviction,
// budgets, refresh and suspension, revocation, memory protection,
// concurrency, and the audit sweep.
//
//   test_aead_sessions [--probe <aead_unload_probe.exe>] [--stress-seconds N]
#include "hkdfguard.h"
#include "aead.h"
#include "aead_cache.h"   // SessionCache::Snapshot: the slot probe
#include "aead_format.h"  // SetTestChachaUnavailable
#include "aead_keys.h"    // SetTestBudgetLimits
#include "aead_refresh.h" // the manual refresher and injections
#include "aead_session.h" // the test clock and counters
#include "aead_vectors.h"
#include "dek_age.h"    // ComputeDeadlines, EnforceMaxAge, TestResetAgeLimitNotes
#include "wall_clock.h" // SetTestWallClock, FirstWrapTime
#include "base64_strict.h"
#include "event_log.h" // SetTestEventCapture, TestCapturedEvents
#include "hkdf_errors.h"
#include "kek_v2.h" // DeleteV2Kek
#include "key_file.h" // IsRelativeKeyFilePath, ResolveRelativeKeyFilePath
#include "reveal_core.h" // UnwrapCore, TestResetLowerProviderWarning
#include "reveal_staging.h" // Staging, kRevealStagingBytes
#include "rewrap.h" // RewrapCore, LogRewrap
#include "policy.h"
#include "secure_pages.h" // SetTestVirtualLockFault, kMemProt*
#include "wire_format.h"
#include "test_support.h"
#include "aead_test_common.h"

#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <algorithm>
#include <cwctype> // std::towupper - the roots' case check
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <functional>
#include <latch>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

using namespace aead_test;
using hkdfguard::CapturedEvent;
using hkdfguard::SessionPolicy;
namespace aead = hkdfguard::aead;

const char* const kArgService = "hkdfguardwin.test.aead.args";
const char* const kService = "hkdfguardwin.test.aead.sessions";
const char* const kRevokeService = "hkdfguardwin.test.aead.revoke";
// A path whose folder doesn't exist: anything checked before the key file
// is read fails the same way with it as with a real one.
const char* const kMissing = "C:\\hkdfguard-aead-no-such-folder\\missing.key";
const char* const kMissing2 = "C:\\hkdfguard-aead-no-such-folder\\missing-2.key";

// Marker bytes the audit sweep looks for in every record.
constexpr const char* kSecretPlaintext = "AEAD-SECRET-PLAINTEXT-7f3a9c";
constexpr const char* kSecretAad = "AEAD-AAD-MARKER-91c2e4";

std::wstring g_probe_path; // --probe
int g_stress_seconds = 10; // --stress-seconds

std::vector<uint8_t> Bytes(const std::string& s) {
    return {s.begin(), s.end()};
}

std::string Hex(std::span<const uint8_t> bytes) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    for (uint8_t b : bytes) {
        out.push_back(digits[b >> 4]);
        out.push_back(digits[b & 0x0F]);
    }
    return out;
}

// ---- The audit capture ----

std::vector<CapturedEvent> g_all_events; // every record of the run, for the sweep
std::vector<std::string> g_secrets;      // what no record may contain

// The records captured since the last call; capture stays on.
std::vector<CapturedEvent> TakeEvents() {
    std::vector<CapturedEvent> events = hkdfguard::TestCapturedEvents();
    hkdfguard::SetTestEventCapture(true); // clears
    g_all_events.insert(g_all_events.end(), events.begin(), events.end());
    return events;
}

std::vector<CapturedEvent> WithId(const std::vector<CapturedEvent>& events, unsigned long id) {
    std::vector<CapturedEvent> out;
    for (const CapturedEvent& e : events) {
        if (e.id == id) {
            out.push_back(e);
        }
    }
    return out;
}

// A field of a session event: ` name=value`, the value quoted with ' or ",
// or running to the next space (a trailing '.' dropped).
std::wstring Field(const std::wstring& text, const std::wstring& name) {
    const std::wstring key = L" " + name + L"=";
    size_t at = text.find(key);
    if (at == std::wstring::npos) {
        return L"(missing)";
    }
    at += key.size();
    if (at < text.size() && (text[at] == L'\'' || text[at] == L'"')) {
        const size_t end = text.find(text[at], at + 1);
        return end == std::wstring::npos ? L"(unterminated)" : text.substr(at + 1, end - at - 1);
    }
    size_t end = at;
    while (end < text.size() && text[end] != L' ') {
        ++end;
    }
    std::wstring value = text.substr(at, end - at);
    while (!value.empty() && (value.back() == L'.' || value.back() == L',')) {
        value.pop_back();
    }
    return value;
}

bool Contains(const std::wstring& text, const std::wstring& part) {
    return text.find(part) != std::wstring::npos;
}

std::wstring Wide(const std::string& s) {
    return {s.begin(), s.end()}; // ASCII only
}

std::vector<uint8_t> ProcessUserSid() {
    alignas(8) uint8_t buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE] = {};
    DWORD got = 0;
    if (!GetTokenInformation(GetCurrentProcessToken(), TokenUser, buffer, sizeof(buffer), &got)) {
        return {};
    }
    const PSID sid = reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid;
    const auto* p = static_cast<const uint8_t*>(sid);
    return {p, p + GetLengthSid(sid)};
}

std::wstring ProcessUserSidString() {
    std::vector<uint8_t> sid = ProcessUserSid();
    wchar_t* text = nullptr;
    if (sid.empty() || !ConvertSidToStringSidW(sid.data(), &text)) {
        return L"";
    }
    std::wstring s(text);
    LocalFree(text);
    return s;
}

// ---- Raw calls, for the buffer rules ----

struct Raw {
    int rc;
    int len;
    bool zeroed;       // the first `capacity` bytes are zero (false for capacity <= 0)
    bool untouched;    // every byte still 0xA5
    bool guard_intact; // nothing past the capacity was written
};

Raw Summarize(int rc, int len, const uint8_t* buf, size_t buf_len, int capacity) {
    Raw r{rc, len, capacity > 0, true, true};
    const size_t cap = capacity > 0 ? static_cast<size_t>(capacity) : 0;
    for (size_t i = 0; i < buf_len; ++i) {
        r.untouched = r.untouched && buf[i] == 0xA5;
        if (i < cap) {
            r.zeroed = r.zeroed && buf[i] == 0;
        } else {
            r.guard_intact = r.guard_intact && buf[i] == 0xA5;
        }
    }
    return r;
}

struct EncArgs {
    const char* service = kArgService;
    const char* path = kMissing;
    int algorithm = HKDFGUARD_AEAD_AES_256_GCM;
    const uint8_t* aad = nullptr;
    int aad_len = 0;
    const uint8_t* plaintext = nullptr;
    int plaintext_len = 0;
    int capacity = 0;
    bool null_out = false;
    bool null_len = false;
};

Raw EncRaw(const EncArgs& a) {
    std::vector<uint8_t> buf(static_cast<size_t>(a.capacity > 0 ? a.capacity : 0) + 16, 0xA5);
    int len = a.capacity;
    const int rc = aead::EncryptImpl(a.service, a.path, a.algorithm, a.aad, a.aad_len, a.plaintext, a.plaintext_len,
                                     a.null_out ? nullptr : reinterpret_cast<char*>(buf.data()),
                                     a.null_len ? nullptr : &len);
    return Summarize(rc, len, buf.data(), buf.size(), a.capacity);
}

struct DecArgs {
    const char* service = kArgService;
    const char* path = kMissing;
    int algorithm = HKDFGUARD_AEAD_AES_256_GCM;
    const uint8_t* aad = nullptr;
    int aad_len = 0;
    const char* value = nullptr;
    int value_len = 0;
    int capacity = 0;
    bool null_out = false;
    bool null_len = false;
};

Raw DecRaw(const DecArgs& a) {
    std::vector<uint8_t> buf(static_cast<size_t>(a.capacity > 0 ? a.capacity : 0) + 16, 0xA5);
    int len = a.capacity;
    const int rc = aead::DecryptImpl(a.service, a.path, a.algorithm, a.aad, a.aad_len, a.value, a.value_len,
                                     a.null_out ? nullptr : buf.data(), a.null_len ? nullptr : &len);
    return Summarize(rc, len, buf.data(), buf.size(), a.capacity);
}

std::string Code(int rc) {
    return " (" + std::to_string(rc) + ")";
}

size_t OpenSessions() {
    return aead::SessionCache::Snapshot().size();
}

void SetPolicy(const SessionPolicy& p) {
    hkdfguard::SetTestSessionPolicyOverride(p);
}

SessionPolicy BasePolicy() {
    SessionPolicy p;
    p.refresh_seconds = 60;
    p.max_refresh_failures = 2;
    p.idle_seconds = 900;
    p.max_sessions = 8;
    p.require_locked_memory = true;
    return p;
}

// ---- The refresher, driven by hand ----

void Tick(uint64_t advance_ms) {
    aead::AdvanceTestClock(advance_ms);
    aead::TestRefreshTick();
    aead::TestWaitForRefreshIdle();
}

void TickNoWait(uint64_t advance_ms) {
    aead::AdvanceTestClock(advance_ms);
    aead::TestRefreshTick();
}

// Ends every session: past any idle timeout, then a tick.
void Flush() {
    aead::AdvanceTestClock(uint64_t{86'401} * 1000);
    aead::TestRefreshTick();
    aead::TestWaitForRefreshIdle();
}

// ---- The slot probe ----

std::shared_ptr<aead::Session> FindSession(const std::string& path, bool restricted = false) {
    for (const std::shared_ptr<aead::Session>& s : aead::SessionCache::Snapshot()) {
        // The identity's 13th byte is its restricted flag (aead_identity.h).
        if (s->path == path && s->identity.size() > 12 && (s->identity[12] != 0) == restricted) {
            return s;
        }
    }
    return nullptr;
}

struct Slot {
    aead::SessionState state;
    bool active_zero;
    bool staging_zero;
};

Slot Probe(aead::Session& s) {
    auto zero = [](std::span<const uint8_t> b) {
        return std::ranges::all_of(b, [](uint8_t x) { return x == 0; });
    };
    AcquireSRWLockShared(&s.lock);
    aead::KeyRegion& active = s.ActiveRegion();
    aead::KeyRegion& staging = s.StagingRegion();
    const Slot slot{s.state, zero(active.dek()) && zero(active.k_chacha()),
                    zero(staging.dek()) && zero(staging.k_chacha())};
    ReleaseSRWLockShared(&s.lock);
    return slot;
}

// ---- Threads and tokens ----

// Runs `body` on a new thread impersonating `token`; false if it couldn't.
bool RunAs(HANDLE token, const std::function<void()>& body) {
    bool impersonated = false;
    std::thread worker([&] {
        impersonated = ImpersonateLoggedOnUser(token) != FALSE;
        if (impersonated) {
            body();
            RevertToSelf();
        }
    });
    worker.join();
    return impersonated;
}

// ---- Section 1: arguments and buffers (no key) ----

void ArgumentChecks() {
    const std::vector<uint8_t> pt = Bytes("seventeen bytes!!");
    const int pt_len = static_cast<int>(pt.size());
    const aead_vectors::Valid& v = aead_vectors::kValid[1]; // aesgcm256-short-with-aad: 22 bytes of plaintext
    const std::vector<uint8_t> v_aad = FromHex(v.aad_hex);
    const int v_len = static_cast<int>(std::string_view(v.value).size());
    const int v_plain = static_cast<int>(std::string_view(v.plaintext_hex).size() / 2);

    hkdfguard::SetTestSessionPolicyOverride(BasePolicy());
    TakeEvents();
    const uint64_t reads0 = aead::TestKeyFileReads();
    const size_t sessions0 = OpenSessions();

    // Size probes: out = NULL, *out_len = 0, and a path that doesn't exist.
    for (int n : {0, 1, 16, 17}) {
        EncArgs a;
        a.plaintext = pt.data();
        a.plaintext_len = n;
        a.null_out = true;
        const Raw r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && r.len == HKDFGUARD_AEAD_VALUE_LEN(n) + 1,
              "buffers: encrypt size probe of " + std::to_string(n) + " bytes gives the value length + 1" + Code(r.rc));
    }
    {
        DecArgs a;
        a.aad = v_aad.data();
        a.aad_len = static_cast<int>(v_aad.size());
        a.value = v.value;
        a.value_len = v_len;
        a.null_out = true;
        const Raw r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && r.len == v_plain,
              "buffers: decrypt size probe gives the plaintext length" + Code(r.rc));
    }
    Check(aead::TestKeyFileReads() == reads0, "buffers: size probes read no key file");

    // One byte short writes nothing; the exact capacity passes the check
    // (and here fails later, on the missing file, with `out` zeroed).
    {
        EncArgs a;
        a.plaintext = pt.data();
        a.plaintext_len = pt_len;
        a.capacity = HKDFGUARD_AEAD_VALUE_LEN(pt_len);
        const Raw r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && r.len == HKDFGUARD_AEAD_VALUE_LEN(pt_len) + 1 && r.untouched,
              "buffers: encrypt one byte short (no room for the NUL) is BUFFER_TOO_SMALL, nothing written");
        a.capacity = HKDFGUARD_AEAD_VALUE_LEN(pt_len) + 1;
        const Raw exact = EncRaw(a);
        Check(exact.rc == HKDFGUARD_ERR_FILE_NOT_FOUND && exact.zeroed && exact.guard_intact,
              "buffers: encrypt at the exact capacity passes the capacity check (then FILE_NOT_FOUND, zeroed)" +
                  Code(exact.rc));
    }
    {
        DecArgs a;
        a.aad = v_aad.data();
        a.aad_len = static_cast<int>(v_aad.size());
        a.value = v.value;
        a.value_len = v_len;
        a.capacity = v_plain - 1;
        const Raw r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && r.len == v_plain && r.untouched,
              "buffers: decrypt one byte short is BUFFER_TOO_SMALL with the size, nothing written");
        a.capacity = v_plain;
        const Raw exact = DecRaw(a);
        Check(exact.rc == HKDFGUARD_ERR_FILE_NOT_FOUND && exact.zeroed && exact.guard_intact,
              "buffers: decrypt at the exact capacity passes the capacity check" + Code(exact.rc));
    }

    // Negative lengths.
    {
        EncArgs a;
        a.plaintext = pt.data();
        a.plaintext_len = pt_len;
        a.capacity = -1;
        Raw r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.untouched, "buffers: encrypt, negative capacity");
        a.capacity = 200;
        a.plaintext_len = -1;
        r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: encrypt, negative plaintext_len, `out` zeroed");
        a.plaintext_len = pt_len;
        a.aad = pt.data();
        a.aad_len = -1;
        r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: encrypt, negative aad_len, `out` zeroed");
    }
    {
        DecArgs a;
        a.value = v.value;
        a.value_len = v_len;
        a.capacity = -1;
        Raw r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.untouched, "buffers: decrypt, negative capacity");
        a.capacity = 64;
        a.value_len = -1;
        r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: decrypt, negative value_len, `out` zeroed");
        a.value_len = v_len;
        a.aad = v_aad.data();
        a.aad_len = -1;
        r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: decrypt, negative aad_len, `out` zeroed");
    }

    // NULL pointers.
    {
        EncArgs a;
        a.plaintext = pt.data();
        a.plaintext_len = pt_len;
        a.capacity = 200;
        a.null_len = true;
        Raw r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.untouched, "buffers: encrypt, NULL out_len, nothing written");
        a.null_len = false;
        a.aad_len = 3;
        r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: encrypt, NULL aad with aad_len 3, zeroed");
        a.aad_len = 0;
        a.plaintext = nullptr;
        r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: encrypt, NULL plaintext with a length, zeroed");
        a.plaintext = pt.data();
        a.null_out = true;
        r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "buffers: encrypt, NULL out with a positive capacity");
        a.null_out = false;
        a.service = nullptr;
        r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME && r.zeroed,
              "buffers: encrypt, NULL service is INVALID_SERVICE_NAME, zeroed" + Code(r.rc));
        a.service = kArgService;
        a.path = nullptr;
        r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: encrypt, NULL key_file_path, zeroed");
        a.path = kMissing;
        a.plaintext = nullptr;
        a.plaintext_len = 0;
        r = EncRaw(a);
        Check(r.rc == HKDFGUARD_ERR_FILE_NOT_FOUND,
              "buffers: encrypt, NULL plaintext with length 0 is allowed (reaches the key file)" + Code(r.rc));
    }
    {
        DecArgs a;
        a.value = v.value;
        a.value_len = v_len;
        a.capacity = 64;
        a.null_len = true;
        Raw r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.untouched, "buffers: decrypt, NULL out_len, nothing written");
        a.null_len = false;
        a.aad_len = 9;
        r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: decrypt, NULL aad with aad_len 9, zeroed");
        a.aad_len = 0;
        a.value = nullptr;
        r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: decrypt, NULL value with a length, zeroed");
        a.value = v.value;
        a.null_out = true;
        r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "buffers: decrypt, NULL out with a positive capacity");
        a.null_out = false;
        a.service = nullptr;
        r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME && r.zeroed, "buffers: decrypt, NULL service, zeroed");
        a.service = kArgService;
        a.path = nullptr;
        r = DecRaw(a);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.zeroed, "buffers: decrypt, NULL key_file_path, zeroed");
    }

    // Overlaps: INVALID_ARGUMENT and nothing written, inputs included.
    {
        std::vector<uint8_t> buf(1024, 0xA5);
        auto intact = [&] { return std::ranges::all_of(buf, [](uint8_t b) { return b == 0xA5; }); };
        auto enc = [&](size_t out_at, int cap, const uint8_t* aad, int aad_len, size_t pt_at, int len) {
            int out_len = cap;
            return aead::EncryptImpl(kArgService, kMissing, 1, aad, aad_len, buf.data() + pt_at, len,
                                     reinterpret_cast<char*>(buf.data() + out_at), &out_len);
        };
        Check(enc(100, 50, nullptr, 0, 0, 400) == HKDFGUARD_ERR_INVALID_ARGUMENT && intact(),
              "overlap: encrypt, `out` inside `plaintext`: INVALID_ARGUMENT, nothing written");
        Check(enc(0, 600, nullptr, 0, 100, 8) == HKDFGUARD_ERR_INVALID_ARGUMENT && intact(),
              "overlap: encrypt, `plaintext` inside `out`: INVALID_ARGUMENT, nothing written");
        Check(enc(0, 200, nullptr, 0, 0, 8) == HKDFGUARD_ERR_INVALID_ARGUMENT && intact(),
              "overlap: encrypt, `out` == `plaintext`: INVALID_ARGUMENT, nothing written");
        Check(enc(0, 200, buf.data() + 190, 20, 500, 8) == HKDFGUARD_ERR_INVALID_ARGUMENT && intact(),
              "overlap: encrypt, `aad` overlapping the end of `out`: INVALID_ARGUMENT, nothing written");
        Check(enc(0, 200, nullptr, 0, 199, 8) == HKDFGUARD_ERR_INVALID_ARGUMENT && intact(),
              "overlap: encrypt, `plaintext` sharing one byte with `out`: INVALID_ARGUMENT, nothing written");
        const int adjacent = enc(0, 200, nullptr, 0, 200, 8);
        Check(adjacent == HKDFGUARD_ERR_FILE_NOT_FOUND,
              "overlap: encrypt, `plaintext` just after `out` is no overlap" + Code(adjacent));
        // A second argument error with the overlap (remediation AEAD-6):
        // still nothing written, so the plaintext `out` shares survives.
        std::ranges::fill(buf, uint8_t{0xA5}); // the call above zeroed its `out`, as it should
        Check(enc(0, 200, nullptr, -1, 0, 8) == HKDFGUARD_ERR_INVALID_ARGUMENT && intact(),
              "overlap: encrypt, `out` == `plaintext` with a negative aad_len: nothing written");
        Check(enc(0, 200, nullptr, 5, 100, 8) == HKDFGUARD_ERR_INVALID_ARGUMENT && intact(),
              "overlap: encrypt, `out` over `plaintext` with a NULL aad of length 5: nothing written");
        Check(enc(0, 200, buf.data() + 150, 20, 500, -1) == HKDFGUARD_ERR_INVALID_ARGUMENT && intact(),
              "overlap: encrypt, `aad` inside `out` with a negative plaintext_len: nothing written");

        std::ranges::fill(buf, uint8_t{0xA5});
        std::memcpy(buf.data(), v.value, static_cast<size_t>(v_len));
        const std::vector<uint8_t> before = buf;
        auto dec = [&](size_t out_at, int cap, const uint8_t* aad, int aad_len, size_t value_at) {
            int out_len = cap;
            return aead::DecryptImpl(kArgService, kMissing, 1, aad, aad_len,
                                     reinterpret_cast<const char*>(buf.data() + value_at), v_len,
                                     buf.data() + out_at, &out_len);
        };
        Check(dec(0, v_len, nullptr, 0, 0) == HKDFGUARD_ERR_INVALID_ARGUMENT && buf == before,
              "overlap: decrypt, `out` == `value`: INVALID_ARGUMENT, nothing written");
        Check(dec(10, 30, nullptr, 0, 0) == HKDFGUARD_ERR_INVALID_ARGUMENT && buf == before,
              "overlap: decrypt, `out` inside `value`: INVALID_ARGUMENT, nothing written");
        Check(dec(300, 64, buf.data() + 360, 9, 0) == HKDFGUARD_ERR_INVALID_ARGUMENT && buf == before,
              "overlap: decrypt, `aad` overlapping `out`: INVALID_ARGUMENT, nothing written");
        Check(dec(0, v_len, nullptr, -1, 0) == HKDFGUARD_ERR_INVALID_ARGUMENT && buf == before,
              "overlap: decrypt, `out` == `value` with a negative aad_len: nothing written");
    }

    // Algorithms: refused before the key file, on both functions.
    {
        const uint64_t reads = aead::TestKeyFileReads();
        for (int algorithm : {0, 3, 127, 128, 129, -1}) {
            EncArgs e;
            e.algorithm = algorithm;
            e.path = kMissing;
            e.plaintext = pt.data();
            e.plaintext_len = pt_len;
            e.capacity = 200;
            const Raw re = EncRaw(e);
            DecArgs d;
            d.algorithm = algorithm;
            d.value = v.value;
            d.value_len = v_len;
            d.capacity = 64;
            const Raw rd = DecRaw(d);
            Check(re.rc == HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED && re.zeroed &&
                      rd.rc == HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED && rd.zeroed,
                  "algorithms: " + std::to_string(algorithm) + " is ALGORITHM_UNSUPPORTED on both functions, zeroed");
        }
        aead::SetTestChachaUnavailable(true);
        EncArgs e;
        e.algorithm = HKDFGUARD_AEAD_CHACHA20_POLY1305;
        e.plaintext = pt.data();
        e.plaintext_len = pt_len;
        e.capacity = 200;
        DecArgs d;
        d.algorithm = HKDFGUARD_AEAD_CHACHA20_POLY1305;
        d.value = v.value;
        d.value_len = v_len;
        d.capacity = 64;
        Check(EncRaw(e).rc == HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED && DecRaw(d).rc == HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED,
              "algorithms: ChaCha20-Poly1305 outside the support matrix (seam) is ALGORITHM_UNSUPPORTED");
        aead::SetTestChachaUnavailable(false);
        Check(aead::TestKeyFileReads() == reads, "algorithms: no key file was read");
    }

    // Malformed values: refused before the key file.
    {
        const uint64_t reads = aead::TestKeyFileReads();
        for (const aead_vectors::Invalid& bad : aead_vectors::kInvalid) {
            const int expect = CodeByName(bad.expect);
            if (expect == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED) {
                continue; // needs the key: the elevated section
            }
            const std::vector<uint8_t> aad = FromHex(bad.aad_hex);
            DecArgs d;
            d.algorithm = bad.algorithm;
            d.aad = aad.empty() ? nullptr : aad.data();
            d.aad_len = static_cast<int>(aad.size());
            d.value = bad.value;
            d.value_len = bad.value_len;
            d.capacity = 128;
            const Raw r = DecRaw(d);
            Check(r.rc == expect && r.zeroed,
                  std::string("malformed: vector ") + bad.id + " is " + bad.expect + " with no key file" + Code(r.rc));
        }
        std::string with_nul(v.value);
        with_nul[10] = '\0';
        DecArgs d;
        d.value = with_nul.data();
        d.value_len = v_len;
        d.capacity = 64;
        Raw r = DecRaw(d);
        Check(r.rc == HKDFGUARD_ERR_CIPHERTEXT_MALFORMED && r.zeroed,
              "malformed: a NUL inside value_len is CIPHERTEXT_MALFORMED" + Code(r.rc));
        std::string trailing_nul(v.value, static_cast<size_t>(v_len) + 1); // the terminator counted
        d.value = trailing_nul.data();
        d.value_len = v_len + 1;
        r = DecRaw(d);
        Check(r.rc == HKDFGUARD_ERR_CIPHERTEXT_MALFORMED && r.zeroed,
              "malformed: the terminating NUL counted in value_len is CIPHERTEXT_MALFORMED" + Code(r.rc));
        Check(aead::TestKeyFileReads() == reads, "malformed: no key file was read");
    }

    Check(OpenSessions() == sessions0, "arguments: no session was opened");
    Check(TakeEvents().empty(), "audit: caller mistakes (and a missing key file) write no audit record");
    Check(aead::TestKeyFileReads() == reads0 + 4,
          "arguments: only the 4 calls that passed every check reached the key file");
}

// ---- Section 2: opens that fail (no key) ----

void FailingOpenChecks() {
    hkdfguard::SetTestSessionPolicyOverride(BasePolicy());
    TakeEvents();
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);

    // SessionUseVbsEnclave = 1: never a silent fallback (spec 7.5).
    {
        SessionPolicy p = BasePolicy();
        p.use_vbs_enclave = true;
        SetPolicy(p);
        const uint64_t reads = aead::TestKeyFileReads();
        const Sealed s = EncryptVia(false, kArgService, kMissing, 1, {}, pt);
        Check(s.rc == HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED,
              "vbs: SessionUseVbsEnclave = 1 fails the open with MEMORY_PROTECTION_FAILED" + Code(s.rc));
        Check(aead::TestKeyFileReads() == reads, "vbs: before any key file is read");
        const std::vector<CapturedEvent> events = WithId(TakeEvents(), 2005);
        Check(events.size() == 1 && events[0].type == EVENTLOG_ERROR_TYPE &&
                  Field(events[0].text, L"service") == Wide(kArgService) &&
                  Field(events[0].text, L"key_file") == Wide(kMissing) &&
                  Contains(events[0].text, L"hkdfguard_encrypt failed") &&
                  Contains(events[0].text, L"HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED (" +
                                               std::to_wstring(HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED) + L")") &&
                  Contains(events[0].text, L"SessionUseVbsEnclave"),
              "audit: 2005 for the VBS policy, field by field");
        SetPolicy(BasePolicy());
    }

    // An identification-level token: KEK_ACCESS_DENIED, nothing read or cached.
    {
        HANDLE process = nullptr;
        HANDLE identification = nullptr;
        const bool made =
            OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &process) &&
            DuplicateTokenEx(process, TOKEN_QUERY | TOKEN_IMPERSONATE | TOKEN_DUPLICATE, nullptr,
                             SecurityIdentification, TokenImpersonation, &identification) != FALSE;
        if (process != nullptr) {
            CloseHandle(process);
        }
        Check(made, "identity: test setup: an identification-level token");
        if (made) {
            const uint64_t reads = aead::TestKeyFileReads();
            const size_t sessions = OpenSessions();
            int rc = 0;
            bool set = false;
            std::thread worker([&] {
                set = SetThreadToken(nullptr, identification) != FALSE;
                if (set) {
                    rc = EncryptVia(false, kArgService, kMissing2, 1, {}, pt).rc;
                    RevertToSelf();
                }
            });
            worker.join();
            CloseHandle(identification);
            Check(set && rc == HKDFGUARD_ERR_KEK_ACCESS_DENIED,
                  "identity: an identification-level token fails the open with KEK_ACCESS_DENIED" + Code(rc));
            Check(aead::TestKeyFileReads() == reads && OpenSessions() == sessions,
                  "identity: ... before reading the key file, and caches nothing");
            const std::vector<CapturedEvent> events = WithId(TakeEvents(), 2000);
            Check(events.size() == 1 && events[0].type == EVENTLOG_WARNING_TYPE &&
                      Contains(events[0].text, L"hkdfguard_encrypt failed for service '" + Wide(kArgService) +
                                                   L"': HKDFGUARD_ERR_KEK_ACCESS_DENIED (" +
                                                   std::to_wstring(HKDFGUARD_ERR_KEK_ACCESS_DENIED) + L")") &&
                      !events[0].sid.empty(),
                  "audit: 2000 for the identification-level open, field by field");
        }
    }

    // 16 threads, one new triple, a failing open: all get its error, and
    // nothing is cached.
    {
        const size_t sessions = OpenSessions();
        std::latch start(16);
        std::array<int, 16> codes{};
        std::vector<std::thread> threads;
        threads.reserve(codes.size());
        for (size_t i = 0; i < codes.size(); ++i) { // NOLINT(modernize-loop-convert): each thread writes its own slot
            threads.emplace_back([&, i] {
                start.arrive_and_wait();
                codes[i] = EncryptVia(false, kArgService, kMissing2, 1, {}, pt).rc;
            });
        }
        for (std::thread& t : threads) {
            t.join();
        }
        Check(std::ranges::all_of(codes, [](int c) { return c == HKDFGUARD_ERR_FILE_NOT_FOUND; }),
              "caching: 16 threads whose shared first open fails all return its error (FILE_NOT_FOUND)");
        Check(OpenSessions() == sessions, "caching: ... and nothing is cached");
        const uint64_t reads = aead::TestKeyFileReads();
        (void)EncryptVia(false, kArgService, kMissing2, 1, {}, pt);
        Check(aead::TestKeyFileReads() == reads + 1, "caching: the next call tries the open again");
    }
    TakeEvents();
}

// ---- Section 3: key file errors (developer model seam, no key) ----

bool SetProtectedDacl(const std::wstring& path, const std::wstring& sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        return false;
    }
    PACL dacl = nullptr;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    const bool ok = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) &&
                    SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
                                          DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                          nullptr, dacl, nullptr) == ERROR_SUCCESS;
    LocalFree(sd);
    return ok;
}

std::wstring TestDirectory(const wchar_t* tag) {
    wchar_t temp[MAX_PATH + 1] = {};
    GetTempPathW(MAX_PATH + 1, temp);
    wchar_t temp_long[MAX_PATH + 1] = {};
    const DWORD long_len = GetLongPathNameW(temp, temp_long, MAX_PATH + 1);
    const std::wstring dir = std::wstring(long_len > 0 && long_len <= MAX_PATH ? temp_long : temp) + tag +
                             std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

void RemoveTree(const std::wstring& dir) { // NOLINT(misc-no-recursion): the test's own scratch tree, a few levels deep
    WIN32_FIND_DATAW found{};
    HANDLE h = FindFirstFileW((dir + L"\\*").c_str(), &found);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            const std::wstring name = found.cFileName;
            if (name != L"." && name != L"..") {
                const std::wstring full = dir + L"\\" + name;
                if ((found.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
                    (found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) {
                    RemoveTree(full);
                    continue;
                }
                SetFileAttributesW(full.c_str(), FILE_ATTRIBUTE_NORMAL);
                DeleteFileW(full.c_str());
            }
        } while (FindNextFileW(h, &found));
        FindClose(h);
    }
    RemoveDirectoryW(dir.c_str());
}

void KeyFileErrorChecks() {
    hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Developer);
    hkdfguard::SetTestSessionPolicyOverride(BasePolicy());
    const std::wstring dir = TestDirectory(L"hkdfguard-aead-files-");
    const std::wstring me = ProcessUserSidString();
    const std::wstring trusted = L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + L")";
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    TakeEvents();

    auto code_of = [&](const std::wstring& file, bool decrypt) {
        const std::string path = Utf8(file);
        if (decrypt) {
            return DecryptVia(false, kArgService, path, 1, {}, aead_vectors::kValid[0].value).rc;
        }
        return EncryptVia(false, kArgService, path, 1, {}, pt).rc;
    };

    const int missing = code_of(dir + L"\\absent.key", false);
    Check(missing == HKDFGUARD_ERR_FILE_NOT_FOUND, "key file: a missing file is FILE_NOT_FOUND" + Code(missing));

    std::vector<uint8_t> plaintext_key(32);
    FillRandom(plaintext_key.data(), plaintext_key.size());
    const std::wstring raw = dir + L"\\plaintext.key";
    Check(WriteBytes(raw, plaintext_key), "key file: test setup: a 32-byte file");
    const int plain = code_of(raw, false);
    Check(plain == HKDFGUARD_ERR_FILE_PLAINTEXT_KEY, "key file: a raw 32-byte DEK is FILE_PLAINTEXT_KEY" + Code(plain));
    std::vector<CapturedEvent> events = WithId(TakeEvents(), 2006);
    Check(events.size() == 1 && events[0].type == EVENTLOG_ERROR_TYPE &&
              Contains(events[0].text, L"hkdfguard_encrypt refused \"" + raw + L"\": HKDFGUARD_ERR_FILE_PLAINTEXT_KEY"),
          "audit: 2006 for a plaintext key file at open, op and path");

    const std::wstring junk = dir + L"\\malformed.key";
    // Exactly the payload length (any other is FILE_TOO_SHORT / TOO_LONG),
    // and no valid payload.
    Check(WriteBytes(junk, std::vector<uint8_t>(HKDFGUARD_WRAPPED_MAX_LEN, 0)),
          "key file: test setup: a malformed file");
    const int malformed = code_of(junk, true);
    Check(malformed == HKDFGUARD_ERR_FILE_MALFORMED, "key file: a malformed file is FILE_MALFORMED" + Code(malformed));
    events = WithId(TakeEvents(), 2003);
    Check(events.size() == 1 && events[0].type == EVENTLOG_WARNING_TYPE &&
              Contains(events[0].text, L"hkdfguard_decrypt refused key file \"" + junk +
                                           L"\": HKDFGUARD_ERR_FILE_MALFORMED (" +
                                           std::to_wstring(HKDFGUARD_ERR_FILE_MALFORMED) + L")"),
          "audit: 2003 for a malformed key file at open, op and path");

    // KEY-7: a caller's path is one quoted field, whatever it holds: a
    // quote, a line break or a separator can't end it or forge the fields
    // after it.
    {
        const std::wstring forged = L"C:\\k\"ey\r\nresult=OK key_file=\"C:\\real.key\u2028.key";
        hkdfguard::LogSessionKeyFileRefused(hkdfguard::AuditOp::Decrypt, forged, HKDFGUARD_ERR_FILE_UNTRUSTED);
        const std::array<uint8_t, 32> zeros{};
        hkdfguard::LogDekRewrapped("svc", zeros.data(), zeros.size(), zeros.data(), zeros.size(), zeros.data(),
                                   zeros.data(), 0, 0, 0, &forged);
        hkdfguard::LogRewrapNotWritten("svc", forged);
        const std::wstring want = L"\"C:\\k\\x22ey\\x0d\\x0aresult=OK key_file=\\x22C:\\real.key\\u2028.key\"";
        std::vector<CapturedEvent> all = TakeEvents();
        const std::vector<CapturedEvent> refused = WithId(all, 2003);
        bool clean = !all.empty();
        for (const CapturedEvent& e : all) {
            clean = clean && e.text.find_first_of(L"\r\n\u2028") == std::wstring::npos;
        }
        Check(refused.size() == 1 && Contains(refused[0].text, L"refused key file " + want + L": "),
              "audit: 2003 quotes a key-file path, escaping its quote, line break and line separator");
        Check(std::ranges::any_of(all, [&](const CapturedEvent& e) { return Contains(e.text, L"key_file=" + want); }),
              "audit: the rewrap event quotes a key-file path the same way");
        const std::vector<CapturedEvent> notWritten = WithId(all, 2005);
        Check(notWritten.size() == 1 && notWritten[0].type == EVENTLOG_ERROR_TYPE &&
                  Contains(notWritten[0].text, L"hkdfguard_rewrap_dek failed for service 'svc': HKDFGUARD_ERR_FILE_IO") &&
                  Contains(notWritten[0].text, L"key_file=" + want) &&
                  Contains(notWritten[0].text, L"the new payload was not written to the key file, which is unchanged"),
              "audit: a re-wrap the CLI did not write is 2005 (error), naming the key file, quoted (spec 17.6 step 7)");
        Check(clean, "audit: no event written for such a path holds a raw line break");
    }
    // Bidirectional and invisible characters are escaped too, so a path
    // can't display in Event Viewer as another one.
    {
        const std::wstring spoof = L"C:\\keys\\\u202Eyek.ppa\u2066x\u200By\uFEFFz\u061C.key";
        hkdfguard::LogSessionKeyFileRefused(hkdfguard::AuditOp::Decrypt, spoof, HKDFGUARD_ERR_FILE_UNTRUSTED);
        const std::vector<CapturedEvent> refused = WithId(TakeEvents(), 2003);
        const std::wstring want = L"\"C:\\keys\\\\u202eyek.ppa\\u2066x\\u200by\\ufeffz\\u061c.key\"";
        Check(refused.size() == 1 && Contains(refused[0].text, L"refused key file " + want + L": ") &&
                  refused[0].text.find_first_of(L"\u202E\u2066\u200B\uFEFF\u061C") == std::wstring::npos,
              "audit: a key-file path's bidirectional and invisible characters are escaped");
    }

    // The longest path Windows allows, every character of it escaped: the
    // record must stay under ReportEventW's 31,839 characters, or it is lost.
    {
        const std::wstring longest = L"C:\\start" + std::wstring(32'740, L'\u2028') + L"\\end.key";
        hkdfguard::LogSessionKeyFileRefused(hkdfguard::AuditOp::Decrypt, longest, HKDFGUARD_ERR_FILE_UNTRUSTED);
        const std::vector<CapturedEvent> refused = WithId(TakeEvents(), 2003);
        Check(refused.size() == 1 && refused[0].text.size() < 31'839 && Contains(refused[0].text, L"\"C:\\start") &&
                  Contains(refused[0].text, L"\\end.key\"") &&
                  Contains(refused[0].text, L"\"...(" + std::to_wstring(longest.size() - 1024) + L" characters omitted)...\""),
              "audit: a very long key-file path is shortened to its two ends, so the event is still written");
    }

    const std::wstring writable = dir + L"\\everyone-writes.key";
    Check(WriteBytes(writable, std::vector<uint8_t>(200, 0)) &&
              SetProtectedDacl(writable, L"D:" + trusted + L"(A;;FW;;;WD)"),
          "key file: test setup: a file Everyone may write");
    const int untrusted = code_of(writable, false);
    Check(untrusted == HKDFGUARD_ERR_FILE_UNTRUSTED,
          "key file: a file Everyone may write (group-writable) is FILE_UNTRUSTED" + Code(untrusted));
    events = WithId(TakeEvents(), 2003);
    Check(events.size() == 1 && Contains(events[0].text, L"HKDFGUARD_ERR_FILE_UNTRUSTED"),
          "audit: 2003 for an untrusted key file at open");

    hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Production);
    const std::wstring own = dir + L"\\own.key";
    Check(WriteBytes(own, std::vector<uint8_t>(200, 0)), "key file: test setup: a file this account owns");
    const int production = code_of(own, false);
    int32_t me_trusted = -1;
    const bool me_is_deployer =
        hkdfguard_key_file_principal_trusted(Utf8(me).c_str(), &me_trusted) == HKDFGUARD_OK && me_trusted == 1;
    if (me_is_deployer || IsElevated()) {
        Skip("key file: an owner the production model doesn't trust (this account is trusted here)");
    } else {
        Check(production == HKDFGUARD_ERR_FILE_UNTRUSTED,
              "key file: under the production model, this account's own file (an untrusted owner) is FILE_UNTRUSTED" +
                  Code(production));
    }
    TakeEvents();
    hkdfguard::SetTestSecurityModelOverride(std::nullopt);
    RemoveTree(dir);
}

// KeyRootPaths (the counterpart of Linux's key_files.roots): the rule on
// the registry value, and a key file read only beneath a root - compared
// folder by folder, and decided before the file is opened.
void KeyFileRootsChecks() {
    using hkdfguard::ParseKeyFileRoots;
    using Roots = std::vector<std::wstring>;
    const auto parsed = [](const Roots& entries) { return ParseKeyFileRoots(entries); };
    const auto refused = [&](const Roots& entries) { return !parsed(entries).has_value(); };

    Check(parsed({L"D:\\Keys"}) == Roots{L"D:\\Keys"}, "roots: an absolute folder is a root");
    Check(parsed({L"  d:/keys/app\\\\ "}) == Roots{L"D:\\keys\\app"},
          "roots: trimmed, '/' read as '\\', trailing separators dropped, the drive letter upper-cased");
    Check(parsed({L"C:\\a", L"", L"   ", L"C:\\b"}) == Roots{L"C:\\a", L"C:\\b"},
          "roots: entries that trim to nothing are not entries");
    Check(refused({}) && refused({L"", L" "}), "roots: an empty list is invalid (it would refuse every key file)");
    Check(refused({L"C:\\"}) && refused({L"C:"}) && refused({L"c:/"}),
          "roots: a drive root is invalid (it would allow key files anywhere on it)");
    Check(refused({L"keys"}) && refused({L"\\keys"}) && refused({L"C:keys"}), "roots: a relative path is invalid");
    Check(refused({L"\\\\server\\share\\keys"}) && refused({L"\\\\?\\C:\\keys"}) &&
              refused({L"\\\\.\\C:\\keys"}),
          "roots: a UNC, extended-length or device path is invalid");
    Check(refused({L"C:\\keys\\..\\other"}) && refused({L"C:\\keys\\."}) && refused({L"C:\\keys\\\\app"}),
          "roots: a '..', '.' or empty component is invalid");
    Check(refused({L"C:\\keys:stream"}) && refused({L"C:\\ke*ys"}) && refused({L"C:\\ke\nys"}),
          "roots: a stream, a wildcard or a control character is invalid");
    Check(refused({L"C:\\Keys", L"c:\\keys\\"}), "roots: the same folder twice (in any case) is invalid");
    Roots many;
    for (int i = 0; i < 65; ++i) {
        many.push_back(L"C:\\k" + std::to_wstring(i));
    }
    Check(refused(many), "roots: more than 64 is invalid");
    many.pop_back();
    Check(parsed(many).has_value(), "roots: 64 are allowed");

    wchar_t windows[MAX_PATH] = {};
    GetSystemWindowsDirectoryW(windows, MAX_PATH);
    const std::wstring drive(windows, 3);
    const Roots defaults = hkdfguard::DefaultKeyFileRoots();
    Check(defaults.size() == 1 &&
              CompareStringOrdinal(defaults[0].c_str(), -1, (drive + L"HkdfGuardKeys").c_str(), -1, TRUE) == CSTR_EQUAL,
          "roots: by default, the system drive's HkdfGuardKeys folder");

    // The read itself, on this binary's copy of the library.
    hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Developer);
    hkdfguard::SetTestSessionPolicyOverride(BasePolicy());
    const std::wstring dir = TestDirectory(L"hkdfguard-aead-roots-");
    const std::wstring keys = dir + L"\\keys";
    const std::wstring nested = keys + L"\\orders";
    const std::wstring sibling = dir + L"\\keys-old";
    const std::wstring outside = dir + L"\\elsewhere";
    for (const std::wstring& folder : {keys, nested, sibling, outside, outside + L"\\folder"}) {
        CreateDirectoryW(folder.c_str(), nullptr);
    }
    // Exactly a payload's length and no valid payload: read past the roots
    // check, it is FILE_MALFORMED, so that code shows the file was opened.
    const std::vector<uint8_t> unparsable(HKDFGUARD_WRAPPED_MAX_LEN, 0);
    std::vector<uint8_t> dek_sized(HKDFGUARD_DEK_LEN);
    FillRandom(dek_sized.data(), dek_sized.size());
    Check(WriteBytes(keys + L"\\a.key", unparsable) && WriteBytes(nested + L"\\a.key", unparsable) &&
              WriteBytes(sibling + L"\\a.key", unparsable) && WriteBytes(outside + L"\\a.key", unparsable) &&
              WriteBytes(outside + L"\\dek.raw", dek_sized),
          "roots: test setup: the key files");

    auto read = [](const std::wstring& path) {
        std::array<uint8_t, HKDFGUARD_WRAPPED_MAX_LEN> out{};
        try {
            hkdfguard::ReadWrappedKeyFile(path, out.data());
            return HKDFGUARD_OK;
        } catch (const hkdfguard::HkdfGuardError& e) {
            return e.code();
        }
    };
    hkdfguard::SetTestKeyFileRootsOverride(Roots{keys});
    int rc = read(keys + L"\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_MALFORMED, "roots: a file in a root is read" + Code(rc));
    rc = read(nested + L"\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_MALFORMED, "roots: at any depth" + Code(rc));
    rc = read(sibling + L"\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, "roots: a shared prefix is not a root (keys-old)" + Code(rc));
    rc = read(outside + L"\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, "roots: a file outside every root is FILE_OUTSIDE_ROOTS" + Code(rc));
    rc = read(keys);
    Check(rc == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, "roots: the root itself is not a key file" + Code(rc));
    rc = read(nested + L"\\..\\..\\elsewhere\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, "roots: '..' is resolved before the roots are asked" + Code(rc));
    // Nothing outside is opened, not even to see what it is.
    rc = read(outside + L"\\dek.raw");
    Check(rc == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, "roots: a DEK-sized file outside is not a plaintext key" + Code(rc));
    rc = read(outside + L"\\folder");
    Check(rc == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, "roots: a folder outside is not an I/O error" + Code(rc));
    // A missing file is missing, wherever it would have been.
    rc = read(outside + L"\\absent.key");
    Check(rc == HKDFGUARD_ERR_FILE_NOT_FOUND, "roots: a missing file outside is FILE_NOT_FOUND" + Code(rc));
    // Compared case-insensitively, as the file system names folders.
    std::wstring upper = keys;
    std::ranges::transform(upper, upper.begin(), [](wchar_t c) { return static_cast<wchar_t>(std::towupper(c)); });
    hkdfguard::SetTestKeyFileRootsOverride(Roots{upper});
    rc = read(keys + L"\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_MALFORMED, "roots: compared without regard to case" + Code(rc));
    hkdfguard::SetTestKeyFileRootsOverride(Roots{L"Z:\\nowhere", outside});
    rc = read(outside + L"\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_MALFORMED, "roots: any root of several will do" + Code(rc));

    // ...and the trust checks still come first: a root listed by mistake
    // admits nothing someone else could have replaced.
    const std::wstring me = ProcessUserSidString();
    const std::wstring trusted = L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + L")";
    const std::wstring open_folder = dir + L"\\open";
    CreateDirectoryW(open_folder.c_str(), nullptr);
    Check(WriteBytes(open_folder + L"\\a.key", unparsable) &&
              SetProtectedDacl(open_folder, L"D:" + trusted + L"(A;;0x2;;;WD)"),
          "roots: test setup: a folder Everyone may add files to");
    hkdfguard::SetTestKeyFileRootsOverride(Roots{keys});
    rc = read(open_folder + L"\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_UNTRUSTED, "roots: outside every root, a folder others can change is FILE_UNTRUSTED first" + Code(rc));
    hkdfguard::SetTestKeyFileRootsOverride(Roots{open_folder});
    rc = read(open_folder + L"\\a.key");
    Check(rc == HKDFGUARD_ERR_FILE_UNTRUSTED, "roots: inside a root, the same folder is still FILE_UNTRUSTED" + Code(rc));

    // A session's key file outside every root: refused, and audited as 2003.
    hkdfguard::SetTestKeyFileRootsOverride(Roots{keys});
    TakeEvents();
    const std::string misplaced = Utf8(outside + L"\\a.key");
    rc = EncryptVia(false, kArgService, misplaced, 1, {}, Bytes(kSecretPlaintext)).rc;
    Check(rc == HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, "roots: a session's key file outside every root is refused" + Code(rc));
    std::vector<CapturedEvent> events = WithId(TakeEvents(), 2003);
    Check(events.size() == 1 && events[0].type == EVENTLOG_WARNING_TYPE &&
              Contains(events[0].text, L"hkdfguard_encrypt refused key file \"" + outside + L"\\a.key\": "
                                       L"HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS (-40)") &&
              Contains(events[0].text, L"KeyRootPaths"),
          "audit: 2003 for a session key file outside every root, op and path");
    // hkdfguard_open_file's own record names the roots in force too.
    hkdfguard::LogKeyFileOutsideRoots(hkdfguard::AuditOp::OpenFile, outside + L"\\a.key", keys);
    events = WithId(TakeEvents(), 2003);
    Check(events.size() == 1 && events[0].type == EVENTLOG_WARNING_TYPE &&
              Contains(events[0].text, L"hkdfguard_open_file refused key file \"" + outside + L"\\a.key\": "
                                       L"HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS (-40)") &&
              Contains(events[0].text, L"Roots in force: \"" + keys + L"\""),
          "audit: hkdfguard_open_file's 2003 names the file and the roots in force");

    // The other refusals that point at tampering are 2003 too, from either
    // open call, as Linux's key_file_refused (remediation KEY-10); a setup
    // mistake writes nothing.
    for (const auto& [code, says] : std::vector<std::pair<int32_t, std::wstring>>{
             {HKDFGUARD_ERR_FILE_UNTRUSTED, L"could be written or replaced"},
             {HKDFGUARD_ERR_FILE_MALFORMED, L"not a well-formed wrapped payload"},
             {HKDFGUARD_ERR_FILE_TOO_SHORT, L"not a well-formed wrapped payload"},
             {HKDFGUARD_ERR_FILE_TOO_LONG, L"not a well-formed wrapped payload"}}) {
        for (const auto& [op, name] : {std::pair{hkdfguard::AuditOp::OpenFile, L"hkdfguard_open_file"},
                                       std::pair{hkdfguard::AuditOp::OpenSecretFile, L"hkdfguard_open_secret_file"}}) {
            hkdfguard::LogKeyFileRefused(op, outside + L"\\a.key", code);
            events = WithId(TakeEvents(), 2003);
            Check(events.size() == 1 && events[0].type == EVENTLOG_WARNING_TYPE &&
                      Contains(events[0].text, std::wstring(name) + L" refused key file \"" + outside + L"\\a.key\": ") &&
                      Contains(events[0].text, L"(" + std::to_wstring(code) + L")") && Contains(events[0].text, says),
                  "audit: " + Utf8(name) + " writes 2003 for a key file refused with" + Code(code));
        }
    }
    for (const int32_t code : {HKDFGUARD_ERR_FILE_NOT_FOUND, HKDFGUARD_ERR_FILE_ACCESS_DENIED, HKDFGUARD_ERR_FILE_IO,
                               HKDFGUARD_ERR_FILE_PLAINTEXT_KEY, HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS}) {
        hkdfguard::LogKeyFileRefused(hkdfguard::AuditOp::OpenFile, outside + L"\\a.key", code);
        Check(TakeEvents().empty(), "audit: LogKeyFileRefused writes nothing for" + Code(code));
    }

    hkdfguard::SetTestKeyFileRootsOverride(Roots{TestKeyRoot()});
    hkdfguard::SetTestSecurityModelOverride(std::nullopt);
    TakeEvents();
    RemoveTree(dir);
}

// ---- Elevated: the fixture ----

struct Fixture {
    std::wstring dir;
    std::vector<uint8_t> dek; // the vectors' DEK

    [[nodiscard]] std::wstring File(const std::wstring& name) const { return dir + L"\\" + name; }
    [[nodiscard]] std::string Path(const std::wstring& name) const { return Utf8(File(name)); }
    // The same file, spelled with forward slashes.
    [[nodiscard]] std::string OtherSpelling(const std::wstring& name) const {
        std::string p = Path(name);
        std::ranges::replace(p, '\\', '/');
        return p;
    }

    static std::vector<uint8_t> Wrap(const char* service, const std::vector<uint8_t>& key) {
        std::vector<uint8_t> payload(HKDFGUARD_WRAPPED_MAX_LEN);
        int len = HKDFGUARD_WRAPPED_MAX_LEN;
        const int rc = hkdfguard_wrap_dek(service, key.data(), HKDFGUARD_DEK_LEN, payload.data(), &len);
        if (rc != HKDFGUARD_OK) {
            Check(false, "test setup: wrap (" + std::to_string(rc) + ")");
            return {};
        }
        payload.resize(static_cast<size_t>(len));
        return payload;
    }

    bool Write(const std::wstring& name, const std::vector<uint8_t>& key, const char* service = kService) const {
        return WriteBytes(File(name), Wrap(service, key));
    }
};

std::vector<uint8_t> RandomDek() {
    std::vector<uint8_t> dek(HKDFGUARD_DEK_LEN);
    FillRandom(dek.data(), dek.size());
    g_secrets.push_back(Hex(dek));
    return dek;
}

// ---- Elevated sections ----

void RoundTripChecks(const Fixture& f) {
    const std::string path = f.Path(L"main.key");
    const std::vector<uint8_t> marker_aad = Bytes(kSecretAad);
    for (int algorithm : {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305}) {
        const std::string name = algorithm == 1 ? "aesgcm256" : "chachapoly";
        for (size_t n : {size_t{0}, size_t{1}, size_t{15}, size_t{16}, size_t{17}, size_t{4096}, size_t{1} << 20}) {
            const std::string_view marker(kSecretPlaintext);
            std::vector<uint8_t> plaintext(n);
            for (size_t i = 0; i < n; ++i) {
                plaintext[i] = static_cast<uint8_t>(marker[i % marker.size()]);
            }
            for (bool with_aad : {false, true}) {
                const std::vector<uint8_t> aad = with_aad ? marker_aad : std::vector<uint8_t>{};
                const std::string label = "round trip, " + name + ", " + std::to_string(n) + " bytes" +
                                          (with_aad ? ", with AAD" : "");
                const Sealed sealed = EncryptVia(false, kService, path, algorithm, aad, plaintext);
                std::vector<uint8_t> raw(hkdfguard::Base64DecodeBufferLen(sealed.value.size()));
                size_t raw_len = 0;
                const bool strict = hkdfguard::Base64DecodeStrict(sealed.value, raw, raw_len);
                Check(sealed.rc == HKDFGUARD_OK &&
                          sealed.value.size() == static_cast<size_t>(HKDFGUARD_AEAD_VALUE_LEN(static_cast<int>(n))) &&
                          sealed.terminated && strict && raw_len == n + 28,
                      label + ": strict padded base64 of VALUE_LEN(n) characters, NUL-terminated" + Code(sealed.rc));
                const Opened opened = DecryptVia(false, kService, path, algorithm, aad, sealed.value);
                Check(opened.rc == HKDFGUARD_OK && opened.plaintext == plaintext, label + ": decrypts back");
                if (n <= 17) {
                    g_secrets.push_back(sealed.value);
                }
            }
        }
    }

    // Through HkdfGuard.dll as well: same file, its own session.
    for (size_t n : {size_t{0}, size_t{17}, size_t{4096}}) {
        const std::vector<uint8_t> plaintext(n, 0x42);
        const Sealed sealed = EncryptVia(true, kService, path, 2, marker_aad, plaintext);
        const Opened in_binary = DecryptVia(false, kService, path, 2, marker_aad, sealed.value);
        Check(sealed.rc == HKDFGUARD_OK && in_binary.rc == HKDFGUARD_OK && in_binary.plaintext == plaintext,
              "round trip: a DLL value of " + std::to_string(n) + " bytes decrypts in this binary's copy");
    }

    // The exact capacities, with a key.
    {
        const std::vector<uint8_t> plaintext = Bytes(kSecretPlaintext);
        const int n = static_cast<int>(plaintext.size());
        EncArgs e;
        e.service = kService;
        e.path = path.c_str();
        e.plaintext = plaintext.data();
        e.plaintext_len = n;
        e.capacity = HKDFGUARD_AEAD_VALUE_LEN(n) + 1;
        const Raw exact = EncRaw(e);
        Check(exact.rc == HKDFGUARD_OK && exact.len == HKDFGUARD_AEAD_VALUE_LEN(n) && exact.guard_intact,
              "buffers: encrypt at exactly VALUE_LEN + 1 succeeds, nothing written past it");
        const Sealed sealed = EncryptVia(false, kService, path, 1, {}, plaintext);
        DecArgs d;
        d.service = kService;
        d.path = path.c_str();
        d.value = sealed.value.c_str();
        d.value_len = static_cast<int>(sealed.value.size());
        d.capacity = n;
        const Raw opened = DecRaw(d);
        Check(opened.rc == HKDFGUARD_OK && opened.len == n && opened.guard_intact,
              "buffers: decrypt at exactly the plaintext length succeeds");
        d.capacity = n - 1;
        const Raw short_by_one = DecRaw(d);
        Check(short_by_one.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && short_by_one.len == n && short_by_one.untouched,
              "buffers: decrypt one byte short is BUFFER_TOO_SMALL, nothing written");
    }
}

void VectorChecks(const Fixture& f) {
    const std::string path = f.Path(L"main.key");
    for (const aead_vectors::Valid& v : aead_vectors::kValid) {
        const Opened opened = DecryptVia(false, kService, path, v.algorithm, FromHex(v.aad_hex), v.value);
        Check(opened.rc == HKDFGUARD_OK && opened.plaintext == FromHex(v.plaintext_hex),
              std::string("vectors: valid ") + v.id + " decrypts under a key file wrapping the vector DEK");
    }
    for (bool dll : {false, true}) {
        for (const aead_vectors::Invalid& bad : aead_vectors::kInvalid) {
            const std::vector<uint8_t> aad = FromHex(bad.aad_hex);
            const std::string value(bad.value, static_cast<size_t>(bad.value_len));
            const Opened opened = DecryptVia(dll, kService, path, bad.algorithm, aad, value);
            Check(opened.rc == CodeByName(bad.expect) && opened.zeroed,
                  std::string("vectors: invalid ") + bad.id + (dll ? " (DLL)" : "") + " is " + bad.expect +
                      ", `out` zeroed" + Code(opened.rc));
        }
    }

    // Event 2011: the first tag failure in a session, then at most once a
    // minute, counting those between.
    Flush();
    TakeEvents();
    const Sealed sealed = EncryptVia(false, kService, path, 1, {}, Bytes(kSecretPlaintext));
    std::string tampered = sealed.value;
    tampered[20] = tampered[20] == 'A' ? 'B' : 'A';
    for (int i = 0; i < 3; ++i) {
        (void)DecryptVia(false, kService, path, 1, {}, tampered);
    }
    std::vector<CapturedEvent> events = WithId(TakeEvents(), 2011);
    Check(events.size() == 1 && events[0].type == EVENTLOG_WARNING_TYPE &&
              Field(events[0].text, L"service") == Wide(kService) &&
              Field(events[0].text, L"key_file") == f.File(L"main.key") &&
              Field(events[0].text, L"algorithm") == L"aesgcm256" && Field(events[0].text, L"failures") == L"1",
          "audit: 2011 for the first tag failure, field by field");
    aead::AdvanceTestClock(61'000);
    (void)DecryptVia(false, kService, path, 1, {}, tampered);
    events = WithId(TakeEvents(), 2011);
    Check(events.size() == 1 && Field(events[0].text, L"failures") == L"3",
          "audit: 2011 again after 60 s, counting the 2 failures it held back and this one");
}

void NonceChecks(const Fixture& f) {
    const std::string path = f.Path(L"main.key");
    const std::vector<uint8_t> plaintext = Bytes("the same input, every time");
    std::set<std::array<uint8_t, 12>> nonces;
    bool all_ok = true;
    for (int i = 0; i < 10'000; ++i) {
        const Sealed s = EncryptVia(false, kService, path, i % 2 == 0 ? 1 : 2, {}, plaintext);
        std::vector<uint8_t> raw(hkdfguard::Base64DecodeBufferLen(s.value.size()));
        size_t raw_len = 0;
        if (s.rc != HKDFGUARD_OK || !hkdfguard::Base64DecodeStrict(s.value, raw, raw_len) || raw_len < 12) {
            all_ok = false;
            continue;
        }
        std::array<uint8_t, 12> nonce{};
        std::memcpy(nonce.data(), raw.data(), 12);
        nonces.insert(nonce);
    }
    Check(all_ok && nonces.size() == 10'000, "nonces: 10,000 encryptions of the same input have 10,000 nonces");
}

void CachingChecks(const Fixture& f) {
    Flush();
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    const std::string path = f.Path(L"main.key");
    (void)EncryptVia(false, kService, path, 1, {}, pt);
    uint64_t reads = aead::TestKeyFileReads();
    uint64_t reveals = aead::TestReveals();
    (void)EncryptVia(false, kService, path, 1, {}, pt);
    (void)EncryptVia(false, kService, path, 2, {}, pt);
    Check(aead::TestKeyFileReads() == reads && aead::TestReveals() == reveals,
          "caching: later calls with the same triple read neither the file nor the provider");

    const std::string other = f.OtherSpelling(L"main.key");
    const Sealed spelled = EncryptVia(false, kService, other, 1, {}, pt);
    Check(spelled.rc == HKDFGUARD_OK && aead::TestKeyFileReads() == reads + 1 && FindSession(path) != nullptr &&
              FindSession(other) != nullptr,
          "caching: the same file under a second spelling (" + other + ") opens a second session" + Code(spelled.rc));

    // 16 threads, one new triple: one open.
    Check(f.Write(L"race.key", f.dek), "caching: test setup: race.key");
    const std::string race = f.Path(L"race.key");
    reads = aead::TestKeyFileReads();
    reveals = aead::TestReveals();
    std::latch start(16);
    std::array<int, 16> codes{};
    std::vector<std::thread> threads;
    threads.reserve(codes.size());
    for (size_t i = 0; i < codes.size(); ++i) { // NOLINT(modernize-loop-convert): each thread writes its own slot
        threads.emplace_back([&, i] {
            start.arrive_and_wait();
            codes[i] = EncryptVia(false, kService, race, 1, {}, pt).rc;
        });
    }
    for (std::thread& t : threads) {
        t.join();
    }
    Check(std::ranges::all_of(codes, [](int c) { return c == HKDFGUARD_OK; }) &&
              aead::TestKeyFileReads() == reads + 1 && aead::TestReveals() == reveals + 1,
          "caching: 16 threads' concurrent first call opens the session exactly once");
}

// Every SID in the process token's enabled groups, its user, and `extra`:
// the restricting SIDs of a token that can do what the process token can,
// except where `extra` is denied.
HANDLE MakeRestrictedToken(PSID extra) {
    HANDLE process = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_IMPERSONATE,
                          &process)) {
        return nullptr;
    }
    DWORD size = 0;
    GetTokenInformation(process, TokenGroups, nullptr, 0, &size);
    std::vector<uint8_t> groups_buffer(size);
    alignas(8) uint8_t user_buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE] = {};
    DWORD got = 0;
    HANDLE restricted = nullptr;
    if (size != 0 && GetTokenInformation(process, TokenGroups, groups_buffer.data(), size, &size) &&
        GetTokenInformation(process, TokenUser, user_buffer, sizeof(user_buffer), &got)) {
        const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(groups_buffer.data());
        std::vector<SID_AND_ATTRIBUTES> restricting;
        restricting.push_back({reinterpret_cast<TOKEN_USER*>(user_buffer)->User.Sid, 0});
        for (DWORD i = 0; i < groups->GroupCount; ++i) {
            const DWORD attributes = groups->Groups[i].Attributes;
            if ((attributes & SE_GROUP_ENABLED) != 0 && (attributes & SE_GROUP_INTEGRITY) == 0) {
                restricting.push_back({groups->Groups[i].Sid, 0});
            }
        }
        restricting.push_back({extra, 0});
        if (!CreateRestrictedToken(process, 0, 0, nullptr, 0, nullptr, static_cast<DWORD>(restricting.size()),
                                   restricting.data(), &restricted)) {
            restricted = nullptr;
        }
    }
    CloseHandle(process);
    return restricted;
}

struct PoolProbe {
    std::atomic<int> impersonating{0};
    std::atomic<int> done{0};
};

VOID CALLBACK CheckPoolThreadToken(PTP_CALLBACK_INSTANCE /*instance*/, PVOID context) {
    auto* probe = static_cast<PoolProbe*>(context);
    HANDLE token = nullptr;
    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        CloseHandle(token);
        probe->impersonating.fetch_add(1);
    }
    Sleep(2); // keep each thread busy a moment, so the items spread over the pool
    probe->done.fetch_add(1);
}

void IdentityChecks(const Fixture& f) {
    Flush();
    SetPolicy(BasePolicy());
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    Check(f.Write(L"identity.key", f.dek), "identity: test setup: identity.key");
    const std::wstring file = f.File(L"identity.key");
    const std::string path = f.Path(L"identity.key");
    Check(EncryptVia(false, kService, path, 1, {}, pt).rc == HKDFGUARD_OK, "identity: the process token's session");

    PSID marker = nullptr;
    ConvertStringSidToSidW(L"S-1-5-21-1-2-3-4242", &marker); // in no real token: only the restricted one's list
    HANDLE restricted = MakeRestrictedToken(marker);
    Check(restricted != nullptr, "identity: test setup: CreateRestrictedToken");
    if (restricted != nullptr) {
        const uint64_t reads = aead::TestKeyFileReads();
        int rc = 0;
        const bool ran = RunAs(restricted, [&] { rc = EncryptVia(false, kService, path, 1, {}, pt).rc; });
        Check(ran && rc == HKDFGUARD_OK && aead::TestKeyFileReads() == reads + 1 && FindSession(path, true) &&
                  FindSession(path, false),
              "identity: a thread impersonating a restricted token opens its own session, never the process "
              "token's" + Code(rc));

        // Deny the restricted identity the key file: only a restricting SID
        // it alone has is denied, so the process token is unaffected.
        const std::wstring me = ProcessUserSidString();
        const std::wstring allow = L"(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + me + L")";
        Check(SetProtectedDacl(file, L"D:(D;;FA;;;S-1-5-21-1-2-3-4242)" + allow),
              "identity: test setup: deny the restricted identity the key file");
        Tick(61'000);
        Tick(61'000);
        int restricted_rc = 0;
        RunAs(restricted, [&] { restricted_rc = EncryptVia(false, kService, path, 1, {}, pt).rc; });
        const int process_rc = EncryptVia(false, kService, path, 1, {}, pt).rc;
        Check(restricted_rc == HKDFGUARD_ERR_SESSION_SUSPENDED && process_rc == HKDFGUARD_OK,
              "identity: its refreshes run as it - revoking its access suspends its session, not the process "
              "token's" + Code(restricted_rc) + Code(process_rc));
        Check(SetProtectedDacl(file, L"D:" + allow), "identity: test setup: restore the key file's access");
        Tick(61'000);
        RunAs(restricted, [&] { restricted_rc = EncryptVia(false, kService, path, 1, {}, pt).rc; });
        Check(restricted_rc == HKDFGUARD_OK, "identity: with access back, its next refresh resumes it");

        // Warm cache, another restricting list: a token restricted by a
        // different SID - one the key file denies - has the same user,
        // logon session, integrity level and restricted flag as the first,
        // but must not use its session. It opens its own, which fails, and
        // the first token's session carries on.
        PSID marker_other = nullptr;
        ConvertStringSidToSidW(L"S-1-5-21-1-2-3-4243", &marker_other);
        HANDLE restricted_other = marker_other != nullptr ? MakeRestrictedToken(marker_other) : nullptr;
        Check(restricted_other != nullptr, "identity: test setup: a token restricted by another SID");
        if (restricted_other != nullptr) {
            Check(SetProtectedDacl(file, L"D:(D;;FA;;;S-1-5-21-1-2-3-4243)" + allow),
                  "identity: test setup: deny the other restricted identity the key file");
            const size_t sessions = OpenSessions();
            const uint64_t reads_before = aead::TestKeyFileReads();
            int other_rc = 0;
            const bool ran_other =
                RunAs(restricted_other, [&] { other_rc = EncryptVia(false, kService, path, 1, {}, pt).rc; });
            RunAs(restricted, [&] { restricted_rc = EncryptVia(false, kService, path, 1, {}, pt).rc; });
            Check(ran_other && other_rc != HKDFGUARD_OK && aead::TestKeyFileReads() == reads_before + 1 &&
                      OpenSessions() == sessions && restricted_rc == HKDFGUARD_OK,
                  "identity: warm cache - a token restricted by other SIDs never uses another restricted token's "
                  "session; its own open is refused" + Code(other_rc) + Code(restricted_rc));
            Check(SetProtectedDacl(file, L"D:" + allow), "identity: test setup: restore the key file's access");
            CloseHandle(restricted_other);
        }
        if (marker_other != nullptr) {
            LocalFree(marker_other);
        }

        // Warm cache, identification level: the process token's session is
        // open for `path`; an identification-level copy of that token must
        // not use it, but fail its own open (spec 5.2 step 3.8).
        {
            HANDLE process = nullptr;
            HANDLE identification = nullptr;
            const bool made =
                OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &process) &&
                DuplicateTokenEx(process, TOKEN_QUERY | TOKEN_IMPERSONATE, nullptr, SecurityIdentification,
                                 TokenImpersonation, &identification) != FALSE;
            if (process != nullptr) {
                CloseHandle(process);
            }
            Check(made, "identity: test setup: an identification-level copy of the process token");
            if (made) {
                const int warm_rc = EncryptVia(false, kService, path, 1, {}, pt).rc;
                const size_t sessions = OpenSessions();
                int ident_rc = 0;
                bool set = false;
                std::thread worker([&] {
                    set = SetThreadToken(nullptr, identification) != FALSE;
                    if (set) {
                        ident_rc = EncryptVia(false, kService, path, 1, {}, pt).rc;
                        RevertToSelf();
                    }
                });
                worker.join();
                CloseHandle(identification);
                Check(warm_rc == HKDFGUARD_OK && set && ident_rc == HKDFGUARD_ERR_KEK_ACCESS_DENIED &&
                          OpenSessions() == sessions,
                      "identity: warm cache - an identification-level copy of the process token never uses its "
                      "session: KEK_ACCESS_DENIED, nothing cached" + Code(warm_rc) + Code(ident_rc));
            }
        }
        // Warm cache, the user's own SID deny-only (N-3): the same user,
        // logon session, groups and integrity level as the process token,
        // but a grant to the user is no grant to it. With the key file
        // readable through that grant alone, it must not use the process
        // token's session, and its own open is refused.
        {
            HANDLE process = nullptr;
            HANDLE deny_only = nullptr;
            std::vector<uint8_t> me_sid = ProcessUserSid();
            SID_AND_ATTRIBUTES disable{me_sid.data(), 0};
            const bool made = !me_sid.empty() &&
                              OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY |
                                                                        TOKEN_IMPERSONATE, &process) &&
                              CreateRestrictedToken(process, 0, 1, &disable, 0, nullptr, 0, nullptr, &deny_only) != FALSE;
            if (process != nullptr) {
                CloseHandle(process);
            }
            Check(made, "identity: test setup: a token whose user SID is deny-only");
            if (made) {
                Check(SetProtectedDacl(file, L"D:(A;;FA;;;SY)(A;;FA;;;" + me + L")"),
                      "identity: test setup: the key file readable by the user, not by Administrators");
                const int warm_rc = EncryptVia(false, kService, path, 1, {}, pt).rc;
                const size_t sessions = OpenSessions();
                int deny_rc = 0;
                const bool ran_deny = RunAs(deny_only, [&] { deny_rc = EncryptVia(false, kService, path, 1, {}, pt).rc; });
                Check(warm_rc == HKDFGUARD_OK && ran_deny && deny_rc != HKDFGUARD_OK && OpenSessions() == sessions,
                      "identity: warm cache - a token whose user SID is deny-only never uses the process token's "
                      "session; its own open is refused" + Code(warm_rc) + Code(deny_rc));
                Check(SetProtectedDacl(file, L"D:" + allow), "identity: test setup: restore the key file's access");
                CloseHandle(deny_only);
            }
        }
        TakeEvents(); // the refused opens' 2000s: not this section's subject

        // Every refresh worker reverted before going back to the pool.
        PoolProbe probe;
        constexpr int kItems = 64;
        for (int i = 0; i < kItems; ++i) {
            if (!TrySubmitThreadpoolCallback(CheckPoolThreadToken, &probe, nullptr)) {
                probe.done.fetch_add(1);
            }
        }
        while (probe.done.load() < kItems) {
            Sleep(1);
        }
        Check(probe.impersonating.load() == 0,
              "identity: pool threads have reverted to the process token after the refreshes");
        CloseHandle(restricted);
    }
    LocalFree(marker);

    // A second local account, where the runner provides one.
    wchar_t user[256] = {};
    wchar_t password[256] = {};
    if (GetEnvironmentVariableW(L"HKDFGUARD_TEST_USER", user, 256) == 0 ||
        GetEnvironmentVariableW(L"HKDFGUARD_TEST_PASSWORD", password, 256) == 0) {
        Skip("identity: a second local account (set HKDFGUARD_TEST_USER and HKDFGUARD_TEST_PASSWORD)");
    } else {
        HANDLE other = nullptr;
        if (!LogonUserW(user, L".", password, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &other)) {
            Check(false, "identity: test setup: LogonUserW for HKDFGUARD_TEST_USER (" +
                             std::to_string(GetLastError()) + ")");
        } else {
            const uint64_t reads = aead::TestKeyFileReads();
            int rc = 0;
            RunAs(other, [&] { rc = EncryptVia(false, kService, path, 1, {}, pt).rc; });
            Check(aead::TestKeyFileReads() == reads + 1,
                  "identity: the second account's call opens its own session (its result: " + std::to_string(rc) +
                      "), never another identity's");
            CloseHandle(other);
        }
        SecureZeroMemory(password, sizeof(password));
    }
}

std::wstring ExeDirectory() {
    wchar_t self[MAX_PATH + 1] = {};
    const DWORD n = GetModuleFileNameW(nullptr, self, MAX_PATH + 1);
    std::wstring path(self, n);
    return path.substr(0, path.find_last_of(L"\\/"));
}

int RunProcess(std::wstring command_line, DWORD timeout_ms) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, command_line.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        return -1;
    }
    DWORD code = 0;
    if (WaitForSingleObject(pi.hProcess, timeout_ms) != WAIT_OBJECT_0) {
        TerminateProcess(pi.hProcess, 99);
        code = static_cast<DWORD>(-2);
    } else {
        GetExitCodeProcess(pi.hProcess, &code);
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

void UnloadChecks(const Fixture& f) {
    const std::wstring probe = g_probe_path.empty() ? ExeDirectory() + L"\\aead_unload_probe.exe" : g_probe_path;
    if (GetFileAttributesW(probe.c_str()) == INVALID_FILE_ATTRIBUTES) {
        Check(false, "unloading: aead_unload_probe.exe not found at " + Utf8(probe));
        return;
    }
    HMODULE dll = nullptr;
    wchar_t dll_path[MAX_PATH + 1] = {};
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            reinterpret_cast<LPCWSTR>(&hkdfguard_encrypt), &dll) ||
        GetModuleFileNameW(dll, dll_path, MAX_PATH + 1) == 0) {
        Check(false, "unloading: test setup: find HkdfGuard.dll");
        return;
    }
    // R = 1 s for the probe's own session, so its refresh timer fires
    // while it waits after FreeLibrary.
    ScopedMachinePolicyDword refresh(L"SessionRefreshSeconds", 1);
    const std::wstring quoted_probe = L"\"" + probe + L"\"";
    const std::wstring quoted_dll = L"\"" + std::wstring(dll_path) + L"\"";
    const int encrypt = RunProcess(quoted_probe + L" encrypt " + quoted_dll + L" " + Wide(kService) + L" \"" +
                                       f.File(L"main.key") + L"\" 3500",
                                   60'000);
    Check(refresh.active() && encrypt == 0,
          "unloading: LoadLibraryW, encrypt, FreeLibrary, wait past R: no crash, and the DLL stays loaded (exit " +
              std::to_string(encrypt) + ")");
    refresh.restore();
    const int wrap = RunProcess(quoted_probe + L" wrap " + quoted_dll + L" " + Wide(kService), 60'000);
    Check(wrap == 0, "unloading: a process that only wraps and unwraps can still unload the DLL (exit " +
                         std::to_string(wrap) + ")");
}

void KeyFileIdentityChecks(const Fixture& f) {
    Flush();
    SetPolicy(BasePolicy());
    TakeEvents();
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    Check(f.Write(L"replace.key", f.dek), "key file identity: test setup: replace.key");
    const std::wstring file = f.File(L"replace.key");
    const std::string path = f.Path(L"replace.key");
    const Sealed first = EncryptVia(false, kService, path, 1, {}, pt);
    const std::shared_ptr<aead::Session> before = FindSession(path);

    // A byte-identical copy put in its place: a new file ID.
    std::vector<uint8_t> bytes;
    {
        HANDLE h = CreateFileW(file.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
        bytes.resize(HKDFGUARD_WRAPPED_MAX_LEN);
        DWORD got = 0;
        if (h != INVALID_HANDLE_VALUE) {
            if (!ReadFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &got, nullptr)) {
                got = 0;
            }
            CloseHandle(h);
        }
        bytes.resize(got);
    }
    const std::wstring copy = f.File(L"replace.key.new");
    Check(WriteBytes(copy, bytes) && MoveFileExW(copy.c_str(), file.c_str(), MOVEFILE_REPLACE_EXISTING),
          "key file identity: test setup: replace it with a byte-identical copy");
    Tick(61'000);
    Check(before && Probe(*before).state == aead::SessionState::Ended && Probe(*before).active_zero,
          "key file identity: a byte-identical replacement (new file ID) ends the session, its keys wiped");
    TakeEvents(); // the first open's 1008 is not the one to count
    const uint64_t reads = aead::TestKeyFileReads();
    const Opened back = DecryptVia(false, kService, path, 1, {}, first.value);
    Check(back.rc == HKDFGUARD_OK && aead::TestKeyFileReads() == reads + 1 &&
              WithId(TakeEvents(), 1008).size() == 1,
          "key file identity: the next call opens a new session (a new 1008) with the same DEK");

    // Removing it counts as a refresh failure.
    Check(DeleteFileW(file.c_str()) != FALSE, "key file identity: test setup: remove the key file");
    Tick(61'000);
    Check(EncryptVia(false, kService, path, 1, {}, pt).rc == HKDFGUARD_OK,
          "key file: a removed key file is one refresh failure (of F = 2): still ACTIVE");
    Tick(61'000);
    Check(EncryptVia(false, kService, path, 1, {}, pt).rc == HKDFGUARD_ERR_SESSION_SUSPENDED,
          "key file: ... and F of them suspend the session");
    Check(WriteBytes(file, bytes), "key file: test setup: put it back");
    Tick(61'000);
    Check(EncryptVia(false, kService, path, 1, {}, pt).rc == HKDFGUARD_OK,
          "key file: put back (a new file ID), the session ends and the next call opens it again");
    TakeEvents();
}

void LimitChecks(const Fixture& f) {
    Flush();
    SessionPolicy p = BasePolicy();
    p.max_sessions = 2;
    SetPolicy(p);
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    for (const wchar_t* name : {L"limit-1.key", L"limit-2.key", L"limit-3.key"}) {
        Check(f.Write(name, f.dek), "limits: test setup: " + Utf8(name));
    }
    Check(EncryptVia(false, kService, f.Path(L"limit-1.key"), 1, {}, pt).rc == HKDFGUARD_OK &&
              EncryptVia(false, kService, f.Path(L"limit-2.key"), 1, {}, pt).rc == HKDFGUARD_OK,
          "limits: max_sessions (2) sessions open");
    EncArgs e;
    e.service = kService;
    const std::string third = f.Path(L"limit-3.key");
    e.path = third.c_str();
    e.plaintext = pt.data();
    e.plaintext_len = static_cast<int>(pt.size());
    e.capacity = 200;
    const Raw over = EncRaw(e);
    Check(over.rc == HKDFGUARD_ERR_SESSION_LIMIT_REACHED && over.zeroed,
          "limits: max_sessions + 1 is SESSION_LIMIT_REACHED, `out` zeroed" + Code(over.rc));
    aead::AdvanceTestClock(uint64_t{p.idle_seconds} * 1000 + 1000);
    Check(EncRaw(e).rc == HKDFGUARD_OK, "limits: after the idle timeout the place is free again");
    SetPolicy(BasePolicy());
}

void IdleChecks(const Fixture& f) {
    Flush();
    // I = 120 s; R = 20 s and F = 5, so the hard expiry (R * (F + 1) =
    // 120 s) never comes before I - 1, and F failures (100 s) before I.
    SessionPolicy p = BasePolicy();
    p.refresh_seconds = 20;
    p.max_refresh_failures = 5;
    p.idle_seconds = 120;
    SetPolicy(p);
    TakeEvents();
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    const std::string path = f.Path(L"main.key");
    Check(EncryptVia(false, kService, path, 1, {}, pt).rc == HKDFGUARD_OK, "idle: open");
    const std::shared_ptr<aead::Session> s = FindSession(path);
    for (int i = 0; i < 3; ++i) {
        aead::AdvanceTestClock(119'000);
        (void)EncryptVia(false, kService, path, 1, {}, pt);
        Tick(0);
    }
    Check(s && FindSession(path) == s && WithId(TakeEvents(), 1008).size() == 1,
          "idle: a session used every I - 1 seconds is never evicted");
    Tick(121'000);
    const Slot slot = s ? Probe(*s) : Slot{aead::SessionState::Active, false, false};
    Check(slot.state == aead::SessionState::Ended && slot.active_zero && slot.staging_zero && FindSession(path) == nullptr,
          "idle: unused for I seconds it is ended, and its slot reads as zeroes");
    Check(EncryptVia(false, kService, path, 1, {}, pt).rc == HKDFGUARD_OK && WithId(TakeEvents(), 1008).size() == 1,
          "idle: the next call opens a new session (a new 1008)");

    aead::SetTestRefreshInjection(aead::RefreshInjection::Fail, HKDFGUARD_ERR_PROVIDER_ERROR);
    for (int i = 0; i < 5; ++i) {
        Tick(20'000);
    }
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    const std::shared_ptr<aead::Session> suspended = FindSession(path);
    Check(EncryptVia(false, kService, path, 1, {}, pt).rc == HKDFGUARD_ERR_SESSION_SUSPENDED,
          "idle: test setup: the session suspended");
    Tick(61'000); // 161 s since its last use: idle comes before this tick's refresh
    Check(suspended && Probe(*suspended).state == aead::SessionState::Ended && FindSession(path) == nullptr,
          "idle: a suspended session is evicted after I too");
    SetPolicy(BasePolicy());
    TakeEvents();
}

void BudgetChecks(const Fixture& f) {
    Flush();
    SetPolicy(BasePolicy());
    const std::vector<uint8_t> dek = RandomDek();
    Check(f.Write(L"budget.key", dek), "budget: test setup: budget.key, a fresh DEK");
    const std::string a = f.Path(L"budget.key");
    const std::string b = f.OtherSpelling(L"budget.key");
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    aead::SetTestBudgetLimits(4, 8);
    // Every count here is kept across the idle eviction below: spec 8 drops
    // a count only below the keep threshold, lowered through its seam
    // (BudgetRegistryChecks covers a count below it being dropped).
    aead::SetTestBudgetKeepThreshold(1);
    TakeEvents();

    std::vector<int> codes;
    codes.reserve(8);
    for (int i = 0; i < 4; ++i) {
        codes.push_back(EncryptVia(false, kService, a, 1, {}, pt).rc);
    }
    std::vector<CapturedEvent> warnings = WithId(TakeEvents(), 1011);
    Check(warnings.size() == 1 && warnings[0].type == EVENTLOG_WARNING_TYPE &&
              Field(warnings[0].text, L"service") == Wide(kService) &&
              Field(warnings[0].text, L"key_file") == f.File(L"budget.key") &&
              Field(warnings[0].text, L"algorithm") == L"aesgcm256" && Field(warnings[0].text, L"count") == L"4" &&
              Field(warnings[0].text, L"limit") == L"8" && Contains(warnings[0].text, L"hkdfguard_encrypt"),
          "budget: the 4th encryption writes 1011, field by field");
    for (int i = 0; i < 4; ++i) {
        codes.push_back(EncryptVia(false, kService, b, 1, {}, pt).rc);
    }
    Check(std::ranges::all_of(codes, [](int c) { return c == HKDFGUARD_OK; }),
          "budget: 8 encryptions, 4 under each spelling, succeed");
    const Sealed ninth = EncryptVia(false, kService, a, 1, {}, pt);
    EncArgs e;
    e.service = kService;
    e.path = b.c_str();
    e.plaintext = pt.data();
    e.plaintext_len = static_cast<int>(pt.size());
    e.capacity = 200;
    const Raw tenth = EncRaw(e);
    Check(ninth.rc == HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED && tenth.rc == HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED &&
              tenth.zeroed,
          "budget: the 9th returns ENCRYPTION_LIMIT_REACHED - the two spellings share the count" + Code(ninth.rc));
    std::vector<CapturedEvent> limits = WithId(TakeEvents(), 2010);
    Check(limits.size() == 1 && limits[0].type == EVENTLOG_ERROR_TYPE &&
              Field(limits[0].text, L"service") == Wide(kService) &&
              Field(limits[0].text, L"algorithm") == L"aesgcm256" && Field(limits[0].text, L"limit") == L"8",
          "budget: 2010 is written once, field by field");
    const Sealed sealed_before = EncryptVia(false, kService, a, 2, {}, pt); // ChaCha: its own count
    Check(DecryptVia(false, kService, a, 2, {}, sealed_before.value).rc == HKDFGUARD_OK,
          "budget: decrypt still works");

    Flush();
    Check(EncryptVia(false, kService, a, 1, {}, pt).rc == HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED,
          "budget: an idle eviction and reopen does not reset a count at or above the keep threshold");
    for (int i = 0; i < 7; ++i) {
        (void)EncryptVia(false, kService, a, 2, {}, pt);
    }
    Check(EncryptVia(false, kService, a, 2, {}, pt).rc == HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED,
          "budget: ChaCha20-Poly1305 counted separately: its own 8, then the limit");
    const std::vector<CapturedEvent> events = TakeEvents();
    Check(WithId(events, 2010).size() == 1 && WithId(events, 1011).size() == 1 &&
              Field(WithId(events, 2010)[0].text, L"algorithm") == L"chachapoly",
          "budget: ChaCha's own 1011 and 2010");
    aead::SetTestBudgetLimits(0, 0);
    aead::SetTestBudgetKeepThreshold(0);
}

void RefreshChecks(const Fixture& f) {
    Flush();
    SetPolicy(BasePolicy());
    TakeEvents();
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    const std::string path = f.Path(L"main.key");
    const std::wstring file = f.File(L"main.key");
    auto encrypt_rc = [&] { return EncryptVia(false, kService, path, 1, {}, pt).rc; };
    Check(encrypt_rc() == HKDFGUARD_OK, "refresh: open");
    const std::shared_ptr<aead::Session> s = FindSession(path);
    if (!s) {
        Check(false, "refresh: test setup: the session in the cache");
        return;
    }

    // F consecutive failures: SUSPENDED, keys wiped, 2009.
    aead::SetTestRefreshInjection(aead::RefreshInjection::Fail, HKDFGUARD_ERR_KEK_ACCESS_DENIED);
    Tick(61'000);
    Tick(61'000);
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    Slot slot = Probe(*s);
    Check(slot.state == aead::SessionState::Suspended && slot.active_zero && slot.staging_zero,
          "refresh: F failures suspend the session and wipe its keys (slot probe)");
    EncArgs e;
    e.service = kService;
    e.path = path.c_str();
    e.plaintext = pt.data();
    e.plaintext_len = static_cast<int>(pt.size());
    e.capacity = 200;
    const Raw suspended = EncRaw(e);
    Check(suspended.rc == HKDFGUARD_ERR_SESSION_SUSPENDED && suspended.zeroed,
          "refresh: a call on it is SESSION_SUSPENDED, `out` zeroed");
    std::vector<CapturedEvent> events = TakeEvents();
    std::vector<CapturedEvent> e2009 = WithId(events, 2009);
    Check(e2009.size() == 1 && e2009[0].type == EVENTLOG_ERROR_TYPE &&
              Contains(e2009[0].text, L"session_refresh suspended") &&
              Field(e2009[0].text, L"service") == Wide(kService) && Field(e2009[0].text, L"key_file") == file &&
              Field(e2009[0].text, L"reason") == L"refresh_failures" && Field(e2009[0].text, L"failures") == L"2" &&
              Field(e2009[0].text, L"last_result") == L"HKDFGUARD_ERR_KEK_ACCESS_DENIED" &&
              e2009[0].sid == ProcessUserSid(),
          "audit: 2009 reason=refresh_failures, field by field");
    Check(WithId(events, 2000).size() == 2, "audit: each failed refresh audited as its unwrap failure (2000)");

    Tick(61'000);
    slot = Probe(*s);
    Check(slot.state == aead::SessionState::Active && !slot.active_zero && slot.staging_zero && encrypt_rc() == HKDFGUARD_OK,
          "refresh: one success resumes it: ACTIVE, keys back, staging wiped");
    std::vector<CapturedEvent> e1009 = WithId(TakeEvents(), 1009);
    Check(e1009.size() == 1 && e1009[0].type == EVENTLOG_INFORMATION_TYPE &&
              Field(e1009[0].text, L"service") == Wide(kService) && Field(e1009[0].text, L"key_file") == file &&
              Field(e1009[0].text, L"failures") == L"2",
          "audit: 1009, field by field");

    // A hung attempt: a failure at each due tick, no second attempt, its
    // late result wiped.
    aead::SetTestRefreshInjection(aead::RefreshInjection::Hang, 0, 1500);
    TickNoWait(61'000); // starts the attempt, which hangs
    const uint64_t reads = aead::TestKeyFileReads();
    TickNoWait(61'000); // still in flight at its deadline: TIMEOUT
    TickNoWait(61'000); // and again: F reached
    const int while_hung = encrypt_rc();
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    aead::TestWaitForRefreshIdle();
    slot = Probe(*s);
    Check(while_hung == HKDFGUARD_ERR_SESSION_SUSPENDED,
          "refresh: a hung attempt counts as a failure at each due tick (F = 2 of them suspend)");
    Check(aead::TestKeyFileReads() == reads + 1, "refresh: ... and no second attempt starts while it hangs");
    Check(slot.state == aead::SessionState::Suspended && slot.active_zero && slot.staging_zero,
          "refresh: its late result is wiped, not installed");
    e2009 = WithId(TakeEvents(), 2009);
    Check(e2009.size() == 1 && Field(e2009[0].text, L"last_result") == L"TIMEOUT",
          "audit: 2009 with last_result=TIMEOUT");
    Tick(61'000);
    Check(encrypt_rc() == HKDFGUARD_OK, "refresh: the next attempt resumes it");

    // Hard expiry with the refresher stopped.
    TakeEvents();
    aead::AdvanceTestClock(181'000);
    Check(encrypt_rc() == HKDFGUARD_ERR_SESSION_SUSPENDED, "refresh: past R * (F + 1) a call suspends the session");
    e2009 = WithId(TakeEvents(), 2009);
    Check(e2009.size() == 1 && Field(e2009[0].text, L"reason") == L"expired" &&
              Contains(e2009[0].text, L"hkdfguard_encrypt suspended"),
          "audit: 2009 reason=expired, written by the call");
    Tick(0);
    Check(encrypt_rc() == HKDFGUARD_OK, "refresh: a refresh resumes it");

    // A policy change takes effect at the next attempt.
    SessionPolicy p = BasePolicy();
    p.max_refresh_failures = 1;
    SetPolicy(p);
    Tick(61'000); // a good attempt: loads F = 1
    aead::SetTestRefreshInjection(aead::RefreshInjection::Fail, HKDFGUARD_ERR_PROVIDER_ERROR);
    Tick(61'000);
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    Check(encrypt_rc() == HKDFGUARD_ERR_SESSION_SUSPENDED,
          "refresh: a lower F, loaded by the next attempt, is reached sooner (1 failure suspends)");
    Tick(61'000);
    p = BasePolicy();
    p.refresh_seconds = 30;
    SetPolicy(p);
    Tick(61'000); // loads R = 30: the hard expiry is now 30 * 3 = 90 s
    aead::AdvanceTestClock(91'000);
    Check(encrypt_rc() == HKDFGUARD_ERR_SESSION_SUSPENDED, "refresh: a new R, loaded by the next attempt, applies");
    SetPolicy(BasePolicy());
    Tick(0);
    Check(encrypt_rc() == HKDFGUARD_OK, "refresh: test setup: resumed");

    // A refresh revealing a different DEK: a failure, audited as 2003.
    TakeEvents();
    aead::SetTestRefreshInjection(aead::RefreshInjection::SubstituteDek);
    Tick(61'000);
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    const std::vector<CapturedEvent> e2003 = WithId(TakeEvents(), 2003);
    Check(e2003.size() == 1 && e2003[0].type == EVENTLOG_WARNING_TYPE &&
              Contains(e2003[0].text, L"session_refresh failed for service '" + Wide(kService) +
                                          L"': INTEGRITY_FAILURE") &&
              Contains(e2003[0].text, L"\"" + file + L"\""),
          "audit: a refresh revealing a different DEK is 2003, field by field");
    {
        const std::scoped_lock lock(s->sched);
        Check(s->failures == 1, "refresh: ... and counts as a failure");
    }
    Tick(61'000);

    // F = 0: invalid without SessionAllowFailOpen; fail-open with it.
    Check(f.Write(L"failopen.key", f.dek), "fail-open: test setup: failopen.key");
    const std::string fail_open = f.Path(L"failopen.key");
    p = BasePolicy();
    p.max_refresh_failures = 0;
    SetPolicy(p);
    const size_t sessions = OpenSessions();
    Check(EncryptVia(false, kService, fail_open, 1, {}, pt).rc == HKDFGUARD_ERR_POLICY_INVALID &&
              OpenSessions() == sessions,
          "fail-open: F = 0 without SessionAllowFailOpen is POLICY_INVALID, nothing cached");
    p.allow_fail_open = true;
    p.idle_seconds = 86'400;
    SetPolicy(p);
    TakeEvents();
    Check(EncryptVia(false, kService, fail_open, 1, {}, pt).rc == HKDFGUARD_OK, "fail-open: with it, the open succeeds");
    events = TakeEvents();
    const std::vector<CapturedEvent> e1010 = WithId(events, 1010);
    const std::vector<CapturedEvent> e1008 = WithId(events, 1008);
    Check(e1010.size() == 1 && e1010[0].type == EVENTLOG_WARNING_TYPE &&
              Field(e1010[0].text, L"service") == Wide(kService) &&
              Field(e1010[0].text, L"key_file") == f.File(L"failopen.key") &&
              e1008.size() == 1 && Field(e1008[0].text, L"max_refresh_failures") == L"0",
          "audit: 1010 with the 1008 of a fail-open session, field by field");
    aead::SetTestRefreshInjection(aead::RefreshInjection::Fail, HKDFGUARD_ERR_PROVIDER_ERROR);
    bool survived = true;
    for (int i = 0; i < 6; ++i) {
        Tick(61'000);
        survived = survived && EncryptVia(false, kService, fail_open, 1, {}, pt).rc == HKDFGUARD_OK;
    }
    aead::AdvanceTestClock(50'000'000);
    survived = survived && EncryptVia(false, kService, fail_open, 1, {}, pt).rc == HKDFGUARD_OK;
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    Check(survived, "fail-open: the session survives any number of failures, with no hard expiry");
    SetPolicy(BasePolicy());
    TakeEvents();
}

void RevocationChecks(const Fixture& f) {
    Flush();
    SetPolicy(BasePolicy());
    if (const int created = hkdfguard_create_kek(kRevokeService); created != HKDFGUARD_OK) {
        Check(false, "revocation: test setup: create_kek" + Code(created));
        return;
    }
    Check(f.Write(L"revoke.key", f.dek, kRevokeService), "revocation: test setup: revoke.key");
    const std::string path = f.Path(L"revoke.key");
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    Check(EncryptVia(false, kRevokeService, path, 1, {}, pt).rc == HKDFGUARD_OK, "revocation: open");
    bool deleted = false;
    try {
        deleted = hkdfguard::DeleteV2Kek(Wide(kRevokeService), hkdfguard::kProviderTypeSoftware,
                                         hkdfguard::kCurrentKeyId);
    } catch (...) {
        deleted = false;
    }
    Check(deleted, "revocation: test setup: delete the KEK");
    Tick(61'000);
    Tick(61'000);
    aead::AdvanceTestClock(60'000); // R * (F + 1) = 180 s since the open
    const int rc = EncryptVia(false, kRevokeService, path, 1, {}, pt).rc;
    Check(rc == HKDFGUARD_ERR_SESSION_SUSPENDED,
          "revocation: with the KEK deleted, after R * (F + 1) encrypt is SESSION_SUSPENDED" + Code(rc));
    TakeEvents();
}

void MemoryProtectionChecks(const Fixture& f) {
    Flush();
    SetPolicy(BasePolicy());
    TakeEvents();
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    Check(EncryptVia(false, kService, f.Path(L"main.key"), 1, {}, pt).rc == HKDFGUARD_OK, "memory: open");
    std::vector<CapturedEvent> e1008 = WithId(TakeEvents(), 1008);
    wchar_t expected[8] = {};
    swprintf_s(expected, L"0x%02x",
               static_cast<unsigned>(hkdfguard::kMemProtLocked | hkdfguard::kMemProtNoDump |
                                     hkdfguard::kMemProtGuardPages));
    Check(e1008.size() == 1 && e1008[0].type == EVENTLOG_INFORMATION_TYPE &&
              Contains(e1008[0].text, L"hkdfguard_encrypt opened an encrypt/decrypt session") &&
              Field(e1008[0].text, L"service") == Wide(kService) &&
              Field(e1008[0].text, L"key_file") == f.File(L"main.key") &&
              !Field(e1008[0].text, L"provider").empty() && Field(e1008[0].text, L"payload_version") == L"2" &&
              Field(e1008[0].text, L"kek_fingerprint").size() == 2 * hkdfguard::kFingerprintLen &&
              Field(e1008[0].text, L"payload_sha256").size() == 64 &&
              Field(e1008[0].text, L"refresh_seconds") == L"60" &&
              Field(e1008[0].text, L"max_refresh_failures") == L"2" &&
              Field(e1008[0].text, L"idle_seconds") == L"900" &&
              Field(e1008[0].text, L"memory_protection") == expected && e1008[0].sid == ProcessUserSid(),
          "memory: 1008, field by field: memory_protection has locked, no-dump and guard pages (" +
              Utf8(expected) + ")");

    Check(f.Write(L"unlocked.key", f.dek), "memory: test setup: unlocked.key");
    const std::string path = f.Path(L"unlocked.key");
    hkdfguard::SetTestVirtualLockFault(true);
    const size_t sessions = OpenSessions();
    const int refused = EncryptVia(false, kService, path, 1, {}, pt).rc;
    Check(refused == HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED && OpenSessions() == sessions,
          "memory: VirtualLock failing (seam) is MEMORY_PROTECTION_FAILED by default, nothing cached" + Code(refused));
    std::vector<CapturedEvent> e2005 = WithId(TakeEvents(), 2005);
    Check(e2005.size() == 1 && Field(e2005[0].text, L"key_file") == f.File(L"unlocked.key") &&
              Contains(e2005[0].text, L"HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED") &&
              Contains(e2005[0].text, L"SessionRequireLockedMemory"),
          "audit: 2005 for unlockable memory, field by field");
    SessionPolicy p = BasePolicy();
    p.require_locked_memory = false;
    SetPolicy(p);
    const int allowed = EncryptVia(false, kService, path, 1, {}, pt).rc;
    hkdfguard::SetTestVirtualLockFault(false);
    const std::vector<CapturedEvent> events = TakeEvents();
    const std::vector<CapturedEvent> e1012 = WithId(events, 1012);
    e1008 = WithId(events, 1008);
    Check(allowed == HKDFGUARD_OK, "memory: with SessionRequireLockedMemory = 0 it succeeds" + Code(allowed));
    Check(e1012.size() == 1 && e1012[0].type == EVENTLOG_WARNING_TYPE &&
              Field(e1012[0].text, L"key_file") == f.File(L"unlocked.key") &&
              Field(e1012[0].text, L"reason") != L"(missing)",
          "audit: 1012 for unlocked session memory, field by field");
    Check(e1008.size() == 1 && Field(e1008[0].text, L"memory_protection") == L"0x12",
          "memory: and its 1008 reports no-dump and guard pages, not locked (0x12)");
    SetPolicy(BasePolicy());
    Flush();
}

// 16 threads on one key file and 4 on others, the refresher running at
// R = 1 s, the clock forcing idle evictions and reopens.
void ConcurrencyChecks(const Fixture& f) {
    Flush();
    const std::vector<std::wstring> names = {L"conc-a.key", L"conc-b.key", L"conc-c.key", L"conc-d.key",
                                             L"conc-e.key"};
    for (const std::wstring& name : names) {
        Check(f.Write(name, f.dek), "concurrency: test setup: " + Utf8(name));
    }
    SessionPolicy p = BasePolicy();
    p.refresh_seconds = 1;
    p.max_refresh_failures = 10;
    p.idle_seconds = 2;
    SetPolicy(p);
    aead::SetTestManualRefresher(false);

    std::atomic<bool> stop{false};
    std::atomic<uint64_t> operations{0};
    std::atomic<uint64_t> failures{0};
    std::atomic<int> first_failure{0};
    auto worker = [&](const std::string& path, uint32_t seed) {
        uint32_t x = seed;
        while (!stop.load()) {
            x = x * 1664525u + 1013904223u;
            const int algorithm = (x >> 8) % 2 == 0 ? 1 : 2;
            std::vector<uint8_t> plaintext((x >> 16) % 65);
            for (size_t i = 0; i < plaintext.size(); ++i) {
                plaintext[i] = static_cast<uint8_t>(x + i);
            }
            const Sealed sealed = EncryptVia(false, kService, path, algorithm, {}, plaintext);
            const Opened opened = sealed.rc == HKDFGUARD_OK
                                      ? DecryptVia(false, kService, path, algorithm, {}, sealed.value)
                                      : Opened{sealed.rc, {}, true};
            if (sealed.rc != HKDFGUARD_OK || opened.rc != HKDFGUARD_OK || opened.plaintext != plaintext) {
                failures.fetch_add(1);
                int none = 0;
                first_failure.compare_exchange_strong(none, sealed.rc != HKDFGUARD_OK ? sealed.rc : opened.rc);
            }
            operations.fetch_add(1);
        }
    };
    std::vector<std::thread> threads;
    threads.reserve(20);
    for (uint32_t i = 0; i < 16; ++i) {
        threads.emplace_back(worker, f.Path(names[0]), i + 1);
    }
    for (uint32_t i = 1; i < 5; ++i) {
        threads.emplace_back(worker, f.Path(names[i]), 100 + i);
    }
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(g_stress_seconds);
    while (std::chrono::steady_clock::now() < end) {
        Sleep(500);
        aead::AdvanceTestClock(3'000); // past I: every session idles out and reopens
    }
    stop.store(true);
    for (std::thread& t : threads) {
        t.join();
    }
    aead::SetTestManualRefresher(true);
    Flush();
    SetPolicy(BasePolicy());
    Check(failures.load() == 0 && operations.load() > 0,
          "concurrency: 20 threads for " + std::to_string(g_stress_seconds) + " s, " +
              std::to_string(operations.load()) + " encrypt/decrypt pairs through refreshes, idle evictions and "
              "reopens: " + std::to_string(failures.load()) + " failures (first: " +
              std::to_string(first_failure.load()) + ")");
}

void AuditSweep() {
    TakeEvents();
    std::set<unsigned long> seen;
    bool secret_found = false;
    std::string which;
    for (const CapturedEvent& e : g_all_events) {
        seen.insert(e.id);
        const std::string text = Utf8(e.text);
        for (const std::string& secret : g_secrets) {
            std::string upper = secret;
            std::ranges::transform(upper, upper.begin(), [](char c) {
                return static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            });
            if (!secret.empty() && (text.find(secret) != std::string::npos || text.find(upper) != std::string::npos)) {
                secret_found = true;
                which = secret.substr(0, 12);
            }
        }
    }
    Check(!g_all_events.empty() && !secret_found,
          "audit: no record holds a key, plaintext, AAD or value (" + std::to_string(g_all_events.size()) +
              " records checked" + (secret_found ? "; found " + which : std::string()) + ")");
    std::string missing;
    for (unsigned long id : {1008ul, 1009ul, 1010ul, 1011ul, 1012ul, 2000ul, 2003ul, 2005ul, 2006ul, 2009ul, 2010ul,
                             2011ul}) {
        if (!seen.contains(id)) {
            missing += " " + std::to_string(id);
        }
    }
    Check(missing.empty(), "audit: every session event of spec 10 was produced and checked" +
                               (missing.empty() ? std::string() : " (missing:" + missing + ")"));
}

// The host's part of spec 7.2: the library never raises the process's
// minimum working set, which caps what VirtualLock can lock, so this test -
// the host here - raises its own, as docs/admin-guide.md tells hosts to:
// room for `sessions` sessions (both regions, guard pages aside) on top of
// what it had. The concurrency check keeps 5 open while ended ones wait to
// be freed, beside the DLL's own sessions in the same process.
class ScopedWorkingSet {
public:
    explicit ScopedWorkingSet(size_t sessions) {
        DWORD flags = 0;
        if (!GetProcessWorkingSetSizeEx(GetCurrentProcess(), &min_, &max_, &flags)) {
            return;
        }
        const size_t extra = sessions * (2 * aead::SessionSlab::RegionBytes() + size_t{4} * 4096);
        ok_ = SetProcessWorkingSetSizeEx(GetCurrentProcess(), min_ + extra, (std::max)(max_, min_ + extra) + extra,
                                         QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE) != FALSE;
    }
    ~ScopedWorkingSet() {
        if (ok_) {
            SetProcessWorkingSetSizeEx(GetCurrentProcess(), min_, max_,
                                       QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE);
        }
    }
    ScopedWorkingSet(const ScopedWorkingSet&) = delete;
    ScopedWorkingSet& operator=(const ScopedWorkingSet&) = delete;
    ScopedWorkingSet(ScopedWorkingSet&&) = delete;
    ScopedWorkingSet& operator=(ScopedWorkingSet&&) = delete;
    [[nodiscard]] bool ok() const { return ok_; }

private:
    SIZE_T min_ = 0;
    SIZE_T max_ = 0;
    bool ok_ = false;
};

// ---- Wrapped-key sessions and DEK age (ADR-0005; spec sections 16, 17) ----

struct WrappedSealed {
    int rc;
    std::string value;
};

WrappedSealed EncryptWrapped(const char* service, const std::vector<uint8_t>& payload, int algorithm,
                             const std::vector<uint8_t>& plaintext) {
    std::vector<char> out(static_cast<size_t>(HKDFGUARD_AEAD_VALUE_LEN(static_cast<int>(plaintext.size()))) + 1);
    int len = static_cast<int>(out.size());
    static const uint8_t kNothing = 0;
    const int rc = aead::EncryptWrappedImpl(service, payload.empty() ? nullptr : payload.data(),
                                            static_cast<int>(payload.size()), algorithm, nullptr, 0,
                                            plaintext.empty() ? &kNothing : plaintext.data(),
                                            static_cast<int>(plaintext.size()), out.data(), &len);
    WrappedSealed r{rc, {}};
    if (rc == HKDFGUARD_OK) {
        r.value.assign(out.data(), static_cast<size_t>(len));
    }
    return r;
}

int DecryptWrapped(const char* service, const std::vector<uint8_t>& payload, int algorithm, const std::string& value,
                   std::vector<uint8_t>& plaintext) {
    std::vector<uint8_t> out(value.size() + 16);
    int len = static_cast<int>(out.size());
    const int rc = aead::DecryptWrappedImpl(service, payload.data(), static_cast<int>(payload.size()), algorithm,
                                            nullptr, 0, value.data(), static_cast<int>(value.size()), out.data(),
                                            &len);
    plaintext.clear();
    if (rc == HKDFGUARD_OK) {
        plaintext.assign(out.begin(), out.begin() + len);
    }
    return rc;
}

std::shared_ptr<aead::Session> FindPayloadSession(const std::vector<uint8_t>& payload) {
    const std::string_view bytes(reinterpret_cast<const char*>(payload.data()), payload.size());
    for (const std::shared_ptr<aead::Session>& s : aead::SessionCache::Snapshot()) {
        if (s->kind == aead::SessionKind::Payload && s->path == bytes) {
            return s;
        }
    }
    return nullptr;
}

uint64_t DekCreatedAtOf(const std::vector<uint8_t>& payload) {
    uint64_t created = 0;
    for (size_t i = 0; i < hkdfguard::kDekCreatedAtLen && hkdfguard::kDekCreatedAtOffset + i < payload.size(); ++i) {
        created |= uint64_t{payload[hkdfguard::kDekCreatedAtOffset + i]} << (8 * i);
    }
    return created;
}

// A well-formed version 2 payload that no KEK opens: for the checks made
// before a provider is reached.
std::vector<uint8_t> SyntheticPayload() {
    std::vector<uint8_t> payload(hkdfguard::kTotalLen);
    uint8_t salt[hkdfguard::kSaltLen] = {1}, nonce[hkdfguard::kNonceLen] = {2},
            ct[hkdfguard::kCiphertextLen] = {3}, tag[hkdfguard::kTagLen] = {4}, fp[hkdfguard::kFingerprintLen] = {5};
    hkdfguard::SerializeWrappedDek(hkdfguard::kFormatVersion2, hkdfguard::kProviderTypeSoftware,
                                   hkdfguard::kCurrentKeyId, salt, hkdfguard::kWallClockFloor, nonce, ct, tag, fp,
                                   payload.data());
    return payload;
}

void WrappedArgumentChecks() {
    Flush();
    const std::vector<uint8_t> pt = Bytes("seventeen bytes!!");
    const std::vector<uint8_t> payload = SyntheticPayload();
    const std::vector<uint8_t> before(payload.begin(), payload.end()); // a snapshot to compare with
    auto enc = [&](const uint8_t* p, int p_len, char* out, int* out_len) {
        return aead::EncryptWrappedImpl(kArgService, p, p_len, 1, nullptr, 0, pt.data(), static_cast<int>(pt.size()),
                                        out, out_len);
    };
    std::vector<char> out(200, '\x5A');
    int len = static_cast<int>(out.size());
    Check(enc(nullptr, 140, out.data(), &len) == HKDFGUARD_ERR_INVALID_ARGUMENT,
          "wrapped: a NULL payload is INVALID_ARGUMENT");
    len = static_cast<int>(out.size());
    Check(enc(payload.data(), 0, out.data(), &len) == HKDFGUARD_ERR_INVALID_ARGUMENT,
          "wrapped: payload_len 0 is INVALID_ARGUMENT");
    len = static_cast<int>(out.size());
    Check(enc(payload.data(), HKDFGUARD_WRAPPED_MAX_LEN + 1, out.data(), &len) == HKDFGUARD_ERR_PAYLOAD_MALFORMED,
          "wrapped: payload_len HKDFGUARD_WRAPPED_MAX_LEN + 1 is PAYLOAD_MALFORMED before any of it is read");

    // `out` overlapping the payload: refused, nothing written.
    std::vector<uint8_t> shared(400, 0xA5);
    std::memcpy(shared.data(), payload.data(), payload.size());
    const std::vector<uint8_t> shared_before = shared;
    len = 200;
    Check(enc(shared.data(), static_cast<int>(payload.size()), reinterpret_cast<char*>(shared.data()) + 64, &len) ==
                  HKDFGUARD_ERR_INVALID_ARGUMENT &&
              shared == shared_before,
          "wrapped: `out` overlapping the payload is INVALID_ARGUMENT with nothing written");
    len = 200;
    Check(aead::EncryptWrappedImpl(kArgService, shared.data(), static_cast<int>(payload.size()), 1, nullptr, -1,
                                   pt.data(), static_cast<int>(pt.size()),
                                   reinterpret_cast<char*>(shared.data()) + 64, &len) ==
                  HKDFGUARD_ERR_INVALID_ARGUMENT &&
              shared == shared_before,
          "wrapped: `out` overlapping the payload with a negative aad_len: nothing written (AEAD-6)");

    // A size probe opens no session and reaches no provider.
    const uint64_t reveals = aead::TestReveals();
    len = 0;
    Check(enc(payload.data(), static_cast<int>(payload.size()), nullptr, &len) == HKDFGUARD_ERR_BUFFER_TOO_SMALL &&
              len == HKDFGUARD_AEAD_VALUE_LEN(static_cast<int>(pt.size())) + 1 && aead::TestReveals() == reveals &&
              OpenSessions() == 0,
          "wrapped: a size probe answers with the size and opens no session");

    // Structural failures: nothing cached, no reveal.
    std::vector<uint8_t> truncated(payload.begin(), payload.end() - 1);
    std::vector<uint8_t> unknown = payload;
    unknown[0] = 9;
    const WrappedSealed short_rc = EncryptWrapped(kArgService, truncated, 1, pt);
    const WrappedSealed version_rc = EncryptWrapped(kArgService, unknown, 1, pt);
    Check(short_rc.rc == HKDFGUARD_ERR_PAYLOAD_MALFORMED && version_rc.rc == HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED &&
              aead::TestReveals() == reveals && OpenSessions() == 0,
          "wrapped: a truncated payload is PAYLOAD_MALFORMED and an unknown version PAYLOAD_UNSUPPORTED, before "
          "any provider, caching nothing" + Code(short_rc.rc) + Code(version_rc.rc));
    std::vector<uint8_t> plain;
    Check(DecryptWrapped(kArgService, payload, 1, "not base64!", plain) == HKDFGUARD_ERR_CIPHERTEXT_MALFORMED &&
              OpenSessions() == 0,
          "wrapped: a malformed value is refused before any session opens");
    Check(payload == before, "wrapped: the caller's payload is never modified");

    // Release.
    Check(hkdfguard_wrapped_key_release(kArgService, nullptr, 140) == HKDFGUARD_ERR_INVALID_ARGUMENT &&
              hkdfguard_wrapped_key_release(kArgService, payload.data(), 0) == HKDFGUARD_ERR_INVALID_ARGUMENT,
          "release: a NULL payload or payload_len 0 is INVALID_ARGUMENT");
    Check(aead::WrappedKeyReleaseImpl("bad service!", payload.data(), 140) == HKDFGUARD_ERR_INVALID_SERVICE_NAME,
          "release: an invalid service is INVALID_SERVICE_NAME");
    Check(aead::WrappedKeyReleaseImpl(kArgService, payload.data(), HKDFGUARD_WRAPPED_MAX_LEN + 1) ==
              HKDFGUARD_ERR_PAYLOAD_MALFORMED,
          "release: payload_len above HKDFGUARD_WRAPPED_MAX_LEN is PAYLOAD_MALFORMED");
    Check(aead::WrappedKeyReleaseImpl(kArgService, payload.data(), 140) == HKDFGUARD_OK &&
              aead::WrappedKeyReleaseImpl(kArgService, payload.data(), 140) == HKDFGUARD_OK,
          "release: releasing a payload never used, twice, is OK");

    // An unusable age policy fails the open (spec 17.3), before the parse.
    hkdfguard::PayloadAgePolicy bad;
    bad.encrypt_max_age_seconds = 600;
    bad.max_age_seconds = 300;
    hkdfguard::SetTestPayloadAgePolicyOverride(bad);
    Check(EncryptWrapped(kArgService, truncated, 1, pt).rc == HKDFGUARD_ERR_POLICY_INVALID,
          "wrapped: an age policy with the encrypt limit above the other is POLICY_INVALID at open");
    hkdfguard::SetTestPayloadAgePolicyOverride(std::nullopt);
}

void AgePolicyChecks() {
    using hkdfguard::PayloadAgePolicy;
    using hkdfguard::PayloadAgePolicyValid;
    PayloadAgePolicy p;
    Check(PayloadAgePolicyValid(p), "age policy: no limits is valid (the default)");
    for (const uint32_t v : {59u, 315360001u}) {
        p = {};
        p.max_age_seconds = v;
        Check(!PayloadAgePolicyValid(p), "age policy: PayloadMaxAgeSeconds " + std::to_string(v) + " is invalid");
        p = {};
        p.encrypt_max_age_seconds = v;
        Check(!PayloadAgePolicyValid(p),
              "age policy: PayloadEncryptMaxAgeSeconds " + std::to_string(v) + " is invalid");
    }
    p = {};
    p.encrypt_max_age_seconds = 60;
    p.max_age_seconds = 315360000;
    Check(PayloadAgePolicyValid(p), "age policy: 60 and 315360000 are in range");
    p.encrypt_max_age_seconds = 120;
    p.max_age_seconds = 60;
    Check(!PayloadAgePolicyValid(p), "age policy: the encrypt limit above the other is invalid");

    // Deadlines and enforcement, on the wall clock.
    const uint64_t created = 1'800'000'000;
    p = {};
    p.encrypt_max_age_seconds = 60;
    p.max_age_seconds = 120;
    const hkdfguard::DekDeadlines d = hkdfguard::ComputeDeadlines(p, created);
    Check(d.encrypt == created + 60 && d.use == created + 120, "age: deadlines are created + each limit");
    Check(hkdfguard::ComputeDeadlines({}, created).use == hkdfguard::kNoDeadline,
          "age: no limit, no deadline");

    hkdfguard::TestResetAgeLimitNotes();
    (void)TakeEvents();
    const std::vector<uint8_t> payload = SyntheticPayload();
    const hkdfguard::AgeSubject subject{hkdfguard::AuditOp::Unwrap, "hkdfguardwin.test.age", payload.data(),
                                        payload.size(), {}};
    auto code = [&](const PayloadAgePolicy& policy, uint64_t now) {
        try {
            hkdfguard::EnforceMaxAge(policy, created, now, subject);
            return HKDFGUARD_OK;
        } catch (const hkdfguard::HkdfGuardError& e) {
            return e.code();
        }
    };
    Check(code(p, created + 120) == HKDFGUARD_OK, "age: exactly at PayloadMaxAgeSeconds is allowed");
    Check(code(p, created + 121) == HKDFGUARD_ERR_PAYLOAD_EXPIRED, "age: one second past is PAYLOAD_EXPIRED");
    Check(code(p, created + 1000) == HKDFGUARD_ERR_PAYLOAD_EXPIRED, "age: still expired later");
    std::vector<CapturedEvent> events = WithId(TakeEvents(), 2014);
    Check(events.size() == 1 && Field(events[0].text, L"limit") == L"max" &&
              Field(events[0].text, L"dek_created_at") == std::to_wstring(created) &&
              Field(events[0].text, L"payload_sha256").size() == 64,
          "age: event 2014 once per payload and limit, with limit=max, dek_created_at and payload_sha256");
    Check(code(p, created - 300) == HKDFGUARD_OK, "age: 300 seconds in the future is tolerated");
    Check(code(p, created - 301) == HKDFGUARD_ERR_PAYLOAD_EXPIRED,
          "age: 301 seconds in the future is refused while a limit is set");
    Check(code({}, created - 100000) == HKDFGUARD_OK, "age: with no limit set, a future date is never checked");
    PayloadAgePolicy encrypt_only;
    encrypt_only.encrypt_max_age_seconds = 60;
    Check(code(encrypt_only, created + 100000) == HKDFGUARD_OK,
          "age: the encrypt limit alone never refuses unwrap, re-wrap or decrypt");

    // The first-wrap clock.
    hkdfguard::SetTestWallClock(hkdfguard::kWallClockFloor - 1);
    bool refused = false;
    try {
        (void)hkdfguard::FirstWrapTime();
    } catch (const hkdfguard::HkdfGuardError& e) {
        refused = e.code() == HKDFGUARD_ERR_INTERNAL_ERROR;
    }
    Check(refused, "clock: a wall clock before 2026-01-01 fails a first wrap with INTERNAL_ERROR");
    hkdfguard::SetTestWallClock(hkdfguard::kWallClockFloor);
    Check(hkdfguard::FirstWrapTime() == hkdfguard::kWallClockFloor, "clock: a first wrap stamps the clock's time");
    hkdfguard::SetTestWallClock(std::nullopt);
    Check(hkdfguard::WallClockNow() > hkdfguard::kWallClockFloor, "clock: the real wall clock is after 2026-01-01");
}

void WrappedSessionChecks(const Fixture& f) {
    Flush();
    (void)TakeEvents();
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    const std::vector<uint8_t> payload = Fixture::Wrap(kService, f.dek);
    Check(payload.size() == HKDFGUARD_WRAPPED_MAX_LEN, "wrapped: test setup: a 140-byte payload");

    // Round trips, both algorithms, and across to a key file of the same DEK.
    for (const int algorithm : {HKDFGUARD_AEAD_AES_256_GCM, HKDFGUARD_AEAD_CHACHA20_POLY1305}) {
        const WrappedSealed sealed = EncryptWrapped(kService, payload, algorithm, pt);
        std::vector<uint8_t> opened;
        Check(sealed.rc == HKDFGUARD_OK && DecryptWrapped(kService, payload, algorithm, sealed.value, opened) ==
                                               HKDFGUARD_OK &&
                  opened == pt,
              "wrapped: algorithm " + std::to_string(algorithm) + " round-trips" + Code(sealed.rc));
        const Opened via_file = DecryptVia(false, kService, f.Path(L"main.key"), algorithm, {}, sealed.value);
        Check(via_file.rc == HKDFGUARD_OK && via_file.plaintext == pt,
              "wrapped: a value made with the payload decrypts with a key file of the same DEK");
        const Sealed by_file = EncryptVia(false, kService, f.Path(L"main.key"), algorithm, {}, pt);
        Check(by_file.rc == HKDFGUARD_OK &&
                  DecryptWrapped(kService, payload, algorithm, by_file.value, opened) == HKDFGUARD_OK && opened == pt,
              "wrapped: a key file's value decrypts with the payload");
    }
    std::vector<CapturedEvent> events = WithId(TakeEvents(), 1008);
    const auto opened_by_payload = std::ranges::count_if(
        events, [](const CapturedEvent& e) { return Contains(e.text, L" key_source=payload "); });
    Check(opened_by_payload == 1, "wrapped: one 1008 for the payload's session, with key_source=payload");
    for (const CapturedEvent& e : events) {
        if (Contains(e.text, L"key_source=payload")) {
            Check(!Contains(e.text, L"key_file=") && Field(e.text, L"payload_sha256").size() == 64 &&
                      Field(e.text, L"dek_created_at") == std::to_wstring(DekCreatedAtOf(payload)) &&
                      Contains(e.text, L"hkdfguard_encrypt_wrapped"),
                  "wrapped: 1008 names payload_sha256 and dek_created_at, no key_file, op=hkdfguard_encrypt_wrapped");
        }
    }

    // Identity by bytes: a copy finds the session; one byte off is another.
    const uint64_t reveals = aead::TestReveals();
    const uint64_t reads = aead::TestKeyFileReads();
    const std::vector<uint8_t> copy(payload.begin(), payload.end()); // the same bytes in another buffer
    Check(EncryptWrapped(kService, copy, 1, pt).rc == HKDFGUARD_OK && aead::TestReveals() == reveals,
          "wrapped: a copy of the payload in another buffer finds the same session");
    std::vector<uint8_t> flipped = payload;
    flipped[hkdfguard::kTagOffset] ^= 0x01;
    const WrappedSealed tampered = EncryptWrapped(kService, flipped, 1, pt);
    Check(tampered.rc == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED && FindPayloadSession(flipped) == nullptr,
          "wrapped: a payload one byte off opens separately, fails PAYLOAD_AUTH_FAILED, caches nothing" +
              Code(tampered.rc));
    std::vector<uint8_t> dated = payload;
    dated[hkdfguard::kDekCreatedAtOffset] ^= 0x01;
    Check(EncryptWrapped(kService, dated, 1, pt).rc == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED,
          "wrapped: a changed dek_created_at fails authentication");
    Check(EncryptWrapped(kRevokeService, payload, 1, pt).rc != HKDFGUARD_OK,
          "wrapped: the payload under another service doesn't open");

    // Two payloads of one DEK are two sessions sharing the DEK's budget.
    const std::vector<uint8_t> second = Fixture::Wrap(kService, f.dek);
    Check(EncryptWrapped(kService, second, 1, pt).rc == HKDFGUARD_OK, "wrapped: a second payload of the DEK opens");
    auto s1 = FindPayloadSession(payload);
    auto s2 = FindPayloadSession(second);
    auto sf = FindSession(f.Path(L"main.key"));
    Check(s1 && s2 && s1 != s2 && s1->budgets[0].load() != nullptr && s1->budgets[0].load() == s2->budgets[0].load() &&
              sf && sf->budgets[0].load() == s1->budgets[0].load(),
          "wrapped: two payloads of one DEK, and its key file, are separate sessions sharing one budget");

    // Refresh re-reveals the stored payload, reading no file.
    const uint64_t reads_before = aead::TestKeyFileReads();
    const uint64_t reveals_before = aead::TestReveals();
    (void)EncryptVia(false, kService, f.Path(L"main.key"), 1, {}, pt); // keep the key-file session's idle clock
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    Tick(uint64_t{BasePolicy().refresh_seconds} * 1000 + 1000);
    Check(aead::TestReveals() > reveals_before && aead::TestKeyFileReads() - reads_before <= 1 &&
              FindPayloadSession(payload) != nullptr,
          "wrapped: a refresh re-reveals the stored payload without reading a file");
    (void)reads;

    // Release.
    Check(hkdfguard::aead::WrappedKeyReleaseImpl(kService, payload.data(), static_cast<int>(payload.size())) ==
                  HKDFGUARD_OK &&
              FindPayloadSession(payload) == nullptr && s1 && Probe(*s1).active_zero &&
              s1->state == aead::SessionState::Ended,
          "release: ends the session, its keys wiped");
    const uint64_t r0 = aead::TestReveals();
    (void)TakeEvents();
    Check(EncryptWrapped(kService, payload, 1, pt).rc == HKDFGUARD_OK && aead::TestReveals() == r0 + 1 &&
              WithId(TakeEvents(), 1008).size() == 1,
          "release: the next call opens anew, with a new reveal and a new 1008");

    // Limits, counted per kind. The ended sessions held here keep their
    // locked pages until the last reference goes: drop them, so the opens
    // below stay inside the process's working-set quota.
    s1.reset();
    s2.reset();
    sf.reset();
    Flush();
    SessionPolicy p = BasePolicy();
    p.max_wrapped_sessions = 2;
    p.max_sessions = 1;
    SetPolicy(p);
    const std::vector<uint8_t> third = Fixture::Wrap(kService, f.dek);
    const int open1 = EncryptWrapped(kService, payload, 1, pt).rc;
    const int open2 = EncryptWrapped(kService, second, 1, pt).rc;
    const int open3 = EncryptVia(false, kService, f.Path(L"main.key"), 1, {}, pt).rc;
    Check(open1 == HKDFGUARD_OK && open2 == HKDFGUARD_OK && open3 == HKDFGUARD_OK,
          "limits: max_wrapped_sessions payloads and max_sessions key files open side by side" + Code(open1) +
              Code(open2) + Code(open3));
    const WrappedSealed over = EncryptWrapped(kService, third, 1, pt);
    Check(over.rc == HKDFGUARD_ERR_SESSION_LIMIT_REACHED,
          "limits: max_wrapped_sessions + 1 payloads is SESSION_LIMIT_REACHED" + Code(over.rc));
    Check(aead::WrappedKeyReleaseImpl(kService, second.data(), static_cast<int>(second.size())) == HKDFGUARD_OK &&
              EncryptWrapped(kService, third, 1, pt).rc == HKDFGUARD_OK,
          "limits: a release frees a place");
    SetPolicy(BasePolicy());
    Flush();
}

// AEAD-1 (spec 8 and 16.9): a budget entry exists from a session's first
// encryption, and goes with the last session holding it unless its count
// has reached the keep threshold.
void BudgetRegistryChecks(const Fixture& f) {
    Flush();
    SetPolicy(BasePolicy());
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    // A well-formed value under main.key's DEK: any other DEK's session
    // opens, reveals and fails its tag on it.
    const Sealed foreign = EncryptVia(false, kService, f.Path(L"main.key"), 1, {}, pt);
    Flush();
    const size_t base = aead::TestBudgetEntries();
    const auto release = [](const std::vector<uint8_t>& payload) {
        return aead::WrappedKeyReleaseImpl(kService, payload.data(), static_cast<int>(payload.size()));
    };

    {
        const std::vector<uint8_t> p = Fixture::Wrap(kService, RandomDek());
        std::vector<uint8_t> opened;
        const int rc = DecryptWrapped(kService, p, 1, foreign.value, opened);
        Check(foreign.rc == HKDFGUARD_OK && rc == HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED && FindPayloadSession(p) != nullptr &&
                  aead::TestBudgetEntries() == base,
              "budget registry: a session that only decrypts creates no entry" + Code(rc));
        Check(release(p) == HKDFGUARD_OK && aead::TestBudgetEntries() == base,
              "budget registry: and leaves none when released");
    }
    {
        const std::vector<uint8_t> p = Fixture::Wrap(kService, RandomDek());
        Check(EncryptWrapped(kService, p, HKDFGUARD_AEAD_AES_256_GCM, pt).rc == HKDFGUARD_OK &&
                  aead::TestBudgetEntries() == base + 1,
              "budget registry: the first AES-256-GCM encryption creates one entry");
        Check(EncryptWrapped(kService, p, HKDFGUARD_AEAD_CHACHA20_POLY1305, pt).rc == HKDFGUARD_OK &&
                  aead::TestBudgetEntries() == base + 2,
              "budget registry: ChaCha20-Poly1305's first encryption, its own");
        Check(release(p) == HKDFGUARD_OK && aead::TestBudgetEntries() == base,
              "budget registry: released below the keep threshold, both entries are removed");
    }
    {
        const std::vector<uint8_t> dek = RandomDek();
        const std::vector<uint8_t> p1 = Fixture::Wrap(kService, dek);
        const std::vector<uint8_t> p2 = Fixture::Wrap(kService, dek);
        Check(EncryptWrapped(kService, p1, 1, pt).rc == HKDFGUARD_OK &&
                  EncryptWrapped(kService, p2, 1, pt).rc == HKDFGUARD_OK && aead::TestBudgetEntries() == base + 1,
              "budget registry: two sessions of one DEK share one entry");
        Check(release(p1) == HKDFGUARD_OK && aead::TestBudgetEntries() == base + 1,
              "budget registry: it survives while the other session holds it");
        Check(release(p2) == HKDFGUARD_OK && aead::TestBudgetEntries() == base,
              "budget registry: and goes with the last one");
    }
    {
        aead::SetTestBudgetKeepThreshold(3);
        aead::SetTestBudgetLimits(0, 5);
        const std::vector<uint8_t> p = Fixture::Wrap(kService, RandomDek());
        bool ok = true;
        for (int i = 0; i < 3; ++i) ok = EncryptWrapped(kService, p, 1, pt).rc == HKDFGUARD_OK && ok;
        Check(ok && release(p) == HKDFGUARD_OK && aead::TestBudgetEntries() == base + 1,
              "budget registry: an entry whose count reached the keep threshold stays after release");
        const int fourth = EncryptWrapped(kService, p, 1, pt).rc;
        const int fifth = EncryptWrapped(kService, p, 1, pt).rc;
        const int sixth = EncryptWrapped(kService, p, 1, pt).rc;
        Check(fourth == HKDFGUARD_OK && fifth == HKDFGUARD_OK && sixth == HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED,
              "budget registry: and the reopened session continues its count to the limit" + Code(sixth));
        Check(release(p) == HKDFGUARD_OK && aead::TestBudgetEntries() == base + 1,
              "budget registry: kept for the life of the process");
        aead::SetTestBudgetLimits(0, 0);
        aead::SetTestBudgetKeepThreshold(0);
    }
    {
        // A session opened and released for every encryption: its entry goes
        // each time, but what it counted is carried to the next.
        aead::SetTestBudgetLimits(4, 8);
        const std::vector<uint8_t> p = Fixture::Wrap(kService, RandomDek());
        (void)TakeEvents();
        const size_t before = aead::TestBudgetEntries();
        bool ok = true;
        for (int i = 0; i < 8; ++i) {
            ok = EncryptWrapped(kService, p, 1, pt).rc == HKDFGUARD_OK && release(p) == HKDFGUARD_OK && ok;
        }
        Check(ok && aead::TestBudgetEntries() == before,
              "budget registry: eight one-encryption sessions of one DEK, none leaving an entry");
        const int ninth = EncryptWrapped(kService, p, 1, pt).rc;
        (void)release(p);
        const int tenth = EncryptWrapped(kService, p, 1, pt).rc;
        (void)release(p);
        Check(ninth == HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED && tenth == HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED,
              "budget registry: the ninth and tenth are past the limit, though every session counted one" + Code(ninth));
        const std::vector<CapturedEvent> events = TakeEvents();
        Check(WithId(events, 1011).size() == 1 && WithId(events, 2010).size() == 1,
              "budget registry: and 1011 and 2010 are each written once, not once per session");
        Check(EncryptWrapped(kService, Fixture::Wrap(kService, RandomDek()), 2, pt).rc == HKDFGUARD_OK,
              "budget registry: another key is not held to that count");
        Flush();
        aead::SetTestBudgetLimits(0, 0);
    }
    {
        const size_t kept = aead::TestBudgetEntries();
        constexpr int kDistinctDeks = 10'000;
        size_t most = kept;
        int failed = 0;
        std::vector<uint8_t> dek(HKDFGUARD_DEK_LEN);
        for (int i = 0; i < kDistinctDeks; ++i) {
            FillRandom(dek.data(), dek.size()); // not kept in g_secrets: 10,000 would slow the audit sweep
            const std::vector<uint8_t> p = Fixture::Wrap(kService, dek);
            if (EncryptWrapped(kService, p, 1, pt).rc != HKDFGUARD_OK || release(p) != HKDFGUARD_OK) ++failed;
            most = (std::max)(most, aead::TestBudgetEntries());
            if (i % 500 == 0) (void)TakeEvents();
        }
        SecureZeroMemory(dek.data(), dek.size());
        (void)TakeEvents();
        Check(failed == 0 && most <= kept + 1 && aead::TestBudgetEntries() == kept,
              "budget registry: 10,000 distinct DEKs, each encrypted and released, leave the registry as it was "
              "(at most " + std::to_string(most - kept) + " over, " + std::to_string(failed) + " failed)");
    }
}

// Moves the process to `dir`. A move that fails would leave the checks
// after it running in the wrong directory, so it fails the run.
void ChangeDirectory(const std::wstring& dir) {
    Check(SetCurrentDirectoryW(dir.c_str()) != FALSE, "test setup: change the working directory to " + Utf8(dir));
}

// AEAD-2 (spec 5.1): a relative path is also keyed on the working
// directory, and a session reads the file it was opened on, wherever the
// process has moved since.
void RelativePathChecks(const Fixture& f) {
    Flush();
    SetPolicy(BasePolicy());
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    bool made = true;
    for (const wchar_t* d : {L"cwdA", L"cwdA\\keys", L"cwdB", L"cwdB\\keys"}) {
        made = CreateDirectoryW(f.File(d).c_str(), nullptr) != FALSE && made;
    }
    Check(made && f.Write(L"cwdA\\keys\\app.key", RandomDek()) && f.Write(L"cwdB\\keys\\app.key", RandomDek()),
          "relative: test setup: keys\\app.key under two folders, each its own DEK");
    std::wstring saved(MAX_PATH, L'\0');
    saved.resize(GetCurrentDirectoryW(MAX_PATH, saved.data()));
    const std::string rel = "keys\\app.key";
    const uint64_t period = uint64_t{BasePolicy().refresh_seconds} * 1000 + 1000;

    ChangeDirectory(f.File(L"cwdA"));
    const Sealed in_a = EncryptVia(false, kService, rel, 1, {}, pt);
    const std::shared_ptr<aead::Session> session_a = FindSession(rel);
    ChangeDirectory(f.File(L"cwdB"));
    const Sealed in_b = EncryptVia(false, kService, rel, 1, {}, pt);
    ChangeDirectory(saved);
    Check(in_a.rc == HKDFGUARD_OK && in_b.rc == HKDFGUARD_OK &&
              DecryptVia(false, kService, f.Path(L"cwdB\\keys\\app.key"), 1, {}, in_b.value).rc == HKDFGUARD_OK,
          "relative: after a directory change, the same spelling uses the new directory's key file" + Code(in_b.rc));
    Check(DecryptVia(false, kService, f.Path(L"cwdA\\keys\\app.key"), 1, {}, in_a.value).rc == HKDFGUARD_OK,
          "relative: and the first directory's value is under its own key file");

    // A refresh run while the process is in the other directory.
    ChangeDirectory(f.File(L"cwdB"));
    Tick(period);
    ChangeDirectory(saved);
    Check(session_a && session_a->state != aead::SessionState::Ended,
          "relative: a refresh after a directory change reads the file the session was opened on, and keeps it");
    Flush();

    // Which spellings are relative, and how one resolves.
    bool kinds = true;
    for (const char* absolute : {"C:\\k.key", "c:/k.key", "\\\\srv\\share\\k.key", "//srv/share/k.key",
                                 "\\\\?\\C:\\k.key", "\\/x"}) {
        kinds = !hkdfguard::IsRelativeKeyFilePath(absolute) && kinds;
    }
    for (const char* relative : {"k.key", "keys\\k.key", "..\\k.key", "\\keys\\k.key", "/k.key", "C:k.key", "C:"}) {
        kinds = hkdfguard::IsRelativeKeyFilePath(relative) && kinds;
    }
    Check(kinds, "relative: \"X:\\\" and \"\\\\\" spellings are absolute; everything else is relative");

    const auto same = [](const std::wstring& a, const std::wstring& b) {
        return CompareStringOrdinal(a.c_str(), -1, b.c_str(), -1, TRUE) == CSTR_EQUAL;
    };
    ChangeDirectory(f.File(L"cwdA"));
    const hkdfguard::RelativeKeyFilePath a = hkdfguard::ResolveRelativeKeyFilePath(L"keys\\app.key");
    const hkdfguard::RelativeKeyFilePath up = hkdfguard::ResolveRelativeKeyFilePath(L"..\\cwdB\\keys\\app.key");
    const std::wstring dir = f.File(L"cwdA");
    const hkdfguard::RelativeKeyFilePath same_drive =
        hkdfguard::ResolveRelativeKeyFilePath(dir.substr(0, 2) + L"keys\\app.key");
    const hkdfguard::RelativeKeyFilePath rooted = hkdfguard::ResolveRelativeKeyFilePath(L"\\hg-rooted\\app.key");
    int other_drive = HKDFGUARD_OK;
    try {
        (void)hkdfguard::ResolveRelativeKeyFilePath(std::wstring(towupper(dir[0]) == L'Q' ? L"R" : L"Q") + L":app.key");
    } catch (const hkdfguard::HkdfGuardError& e) {
        other_drive = e.code();
    }
    ChangeDirectory(f.File(L"cwdB"));
    const hkdfguard::RelativeKeyFilePath b = hkdfguard::ResolveRelativeKeyFilePath(L"keys\\app.key");
    ChangeDirectory(saved);
    Check(same(a.full, f.File(L"cwdA\\keys\\app.key")) && same(b.full, f.File(L"cwdB\\keys\\app.key")),
          "relative: a relative path resolves against the working directory");
    Check(a.directory != b.directory && a.directory != std::array<uint8_t, 24>{},
          "relative: two working directories have two identities");
    Check(same(up.full, f.File(L"cwdB\\keys\\app.key")), "relative: \"..\" is collapsed");
    Check(same(same_drive.full, a.full) && same_drive.directory == a.directory,
          "relative: \"X:rest\" on the working directory's drive is relative to it");
    Check(same(rooted.full, dir.substr(0, 2) + L"\\hg-rooted\\app.key"),
          "relative: a rooted path takes the working directory's drive");
    Check(other_drive == HKDFGUARD_ERR_INVALID_ARGUMENT,
          "relative: \"X:rest\" on another drive is refused as INVALID_ARGUMENT" + Code(other_drive));
}

// AEAD-3 (spec 17.4): a refresh that read the policy stores the age
// deadlines whatever else happened, and a DEK past an age limit is acted on
// whether or not the key file or the provider answered.
void AgeOnFailedRefreshChecks(const Fixture& f) {
    Flush();
    hkdfguard::TestResetAgeLimitNotes();
    SessionPolicy p = BasePolicy();
    p.max_refresh_failures = 0; // fail-open: failed refreshes never expire the session
    p.allow_fail_open = true;
    SetPolicy(p);
    const uint64_t period = uint64_t{p.refresh_seconds} * 1000 + 1000;
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    const std::vector<uint8_t> payload = Fixture::Wrap(kService, f.dek);
    const uint64_t created = DekCreatedAtOf(payload);
    hkdfguard::PayloadAgePolicy tight;
    tight.encrypt_max_age_seconds = 60; // the DEK is 100 seconds old below
    tight.max_age_seconds = 1000;
    hkdfguard::PayloadAgePolicy tighter;
    tighter.encrypt_max_age_seconds = 60; // the policy minimum (kPayloadAgeMin)
    tighter.max_age_seconds = 90;
    const std::wstring file = f.File(L"agefail.key");
    const std::wstring gone = f.File(L"agefail.gone");
    const std::string path = f.Path(L"agefail.key");

    const auto open = [&](const char* what) {
        Flush();
        hkdfguard::SetTestPayloadAgePolicyOverride(hkdfguard::PayloadAgePolicy{});
        hkdfguard::SetTestWallClock(created + 100);
        const Sealed s = EncryptVia(false, kService, path, 1, {}, pt);
        Check(s.rc == HKDFGUARD_OK, std::string("age on a failing refresh: test setup: ") + what + Code(s.rc));
        return s;
    };

    // The key file renamed away.
    Check(WriteBytes(file, payload), "age on a failing refresh: test setup: agefail.key");
    Sealed sealed = open("a session with no age limit");
    Check(MoveFileW(file.c_str(), gone.c_str()) != FALSE, "age on a failing refresh: test setup: the key file renamed away");
    hkdfguard::SetTestPayloadAgePolicyOverride(tight);
    Tick(period);
    int rc = EncryptVia(false, kService, path, 1, {}, pt).rc;
    Check(rc == HKDFGUARD_ERR_KEY_ROTATION_REQUIRED,
          "age on a failing refresh: key file unreadable, a tightened encrypt limit the DEK exceeds refuses encrypt" +
              Code(rc));
    rc = DecryptVia(false, kService, path, 1, {}, sealed.value).rc;
    Check(rc == HKDFGUARD_OK, "age on a failing refresh: decrypt, under the max, still works" + Code(rc));
    std::shared_ptr<aead::Session> before = FindSession(path);
    hkdfguard::SetTestPayloadAgePolicyOverride(tighter);
    Tick(period);
    Check(before && before->state == aead::SessionState::Ended && FindSession(path) == nullptr,
          "age on a failing refresh: key file unreadable, a DEK past the max ends the session");
    Check(MoveFileW(gone.c_str(), file.c_str()) != FALSE, "age on a failing refresh: test setup: the key file back");

    // An attempt that read the policy, then finished past its deadline: its
    // keys are discarded, the limits it read are not.
    sealed = open("a session with no age limit, before a late refresh");
    aead::SetTestRefreshInjection(aead::RefreshInjection::Hang, 0, 1500);
    hkdfguard::SetTestPayloadAgePolicyOverride(tight);
    TickNoWait(period); // starts the attempt, which hangs
    TickNoWait(period); // past its deadline: counted as failed
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    aead::TestWaitForRefreshIdle();
    rc = EncryptVia(false, kService, path, 1, {}, pt).rc;
    Check(rc == HKDFGUARD_ERR_KEY_ROTATION_REQUIRED,
          "age on a late refresh: the tightened encrypt limit it read refuses encrypt" + Code(rc));

    // The provider failing.
    sealed = open("a session with no age limit, again");
    aead::SetTestRefreshInjection(aead::RefreshInjection::FailReveal, HKDFGUARD_ERR_PROVIDER_ERROR);
    hkdfguard::SetTestPayloadAgePolicyOverride(tight);
    Tick(period);
    rc = EncryptVia(false, kService, path, 1, {}, pt).rc;
    Check(rc == HKDFGUARD_ERR_KEY_ROTATION_REQUIRED,
          "age on a failing refresh: provider failing, a tightened encrypt limit refuses encrypt" + Code(rc));
    before = FindSession(path);
    hkdfguard::SetTestPayloadAgePolicyOverride(tighter);
    Tick(period);
    Check(before && before->state == aead::SessionState::Ended && FindSession(path) == nullptr,
          "age on a failing refresh: provider failing, a DEK past the max ends the session");
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);

    hkdfguard::SetTestWallClock(std::nullopt);
    hkdfguard::SetTestPayloadAgePolicyOverride(std::nullopt);
    SetPolicy(BasePolicy());
    Flush();
}

// AEAD-4: an open slow enough for the session to be idle before the cache
// publishes it must not leave the session without a refresher.
void SlowOpenChecks(const Fixture& f) {
    Flush();
    SessionPolicy p = BasePolicy();
    p.idle_seconds = 1;
    p.refresh_seconds = 2;
    SetPolicy(p);
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    const std::string path = f.Path(L"main.key");
    bool hooked = false;
    aead::SetTestOpenHook([&](aead::Session& s) {
        hooked = true;
        aead::AdvanceTestClock(2000); // the open took 2 seconds: idle before it is published
        aead::TestRefreshTickOne(s);
        aead::TestWaitForRefreshIdle();
    });
    const int rc = EncryptVia(false, kService, path, 1, {}, pt).rc;
    aead::SetTestOpenHook({});
    const std::shared_ptr<aead::Session> session = FindSession(path);
    Check(hooked && rc == HKDFGUARD_OK && session != nullptr, "slow open: test setup: the session opens" + Code(rc));
    // In use every half second - never idle - until the refresh is due.
    const uint64_t reveals = aead::TestReveals();
    bool used = true;
    for (int i = 0; i < 6; ++i) {
        aead::AdvanceTestClock(500);
        used = EncryptVia(false, kService, path, 1, {}, pt).rc == HKDFGUARD_OK && used;
    }
    Check(used && FindSession(path) == session && aead::TestReveals() == reveals,
          "slow open: test setup: the session stays in use, never reopened");
    aead::TestRefreshTick();
    aead::TestWaitForRefreshIdle();
    Check(aead::TestReveals() > reveals && FindSession(path) == session,
          "slow open: a session that was idle before it was published is still refreshed");
    SetPolicy(BasePolicy());
    Flush();
}

void AgeLimitChecks(const Fixture& f) {
    Flush();
    hkdfguard::TestResetAgeLimitNotes();
    (void)TakeEvents();
    const std::vector<uint8_t> pt = Bytes(kSecretPlaintext);
    const std::vector<uint8_t> payload = Fixture::Wrap(kService, f.dek);
    const uint64_t created = DekCreatedAtOf(payload);
    const uint64_t now = hkdfguard::WallClockNow();
    Check(created + 5 >= now && created <= now + 5, "age: a first wrap stamps the wall clock");
    // A key file holding the same payload, so both kinds of session see one age.
    Check(WriteBytes(f.File(L"age.key"), payload), "age: test setup: age.key");
    const std::string age_key = f.Path(L"age.key");

    hkdfguard::PayloadAgePolicy policy;
    policy.encrypt_max_age_seconds = 60;
    policy.max_age_seconds = 120;
    hkdfguard::SetTestPayloadAgePolicyOverride(policy);
    hkdfguard::SetTestWallClock(created + 60);
    const WrappedSealed early = EncryptWrapped(kService, payload, 1, pt);
    Check(early.rc == HKDFGUARD_OK, "age: encrypt succeeds at PayloadEncryptMaxAgeSeconds" + Code(early.rc));
    Check(EncryptVia(false, kService, age_key, 1, {}, pt).rc == HKDFGUARD_OK,
          "age: test setup: the key file's session opens");
    hkdfguard::SetTestWallClock(created + 61);
    const WrappedSealed late = EncryptWrapped(kService, payload, 1, pt);
    std::vector<uint8_t> opened;
    Check(late.rc == HKDFGUARD_ERR_KEY_ROTATION_REQUIRED &&
              DecryptWrapped(kService, payload, 1, early.value, opened) == HKDFGUARD_OK && opened == pt,
          "age: one second later encrypt is KEY_ROTATION_REQUIRED, and decrypt still works" + Code(late.rc));
    Check(EncryptVia(false, kService, age_key, 1, {}, pt).rc == HKDFGUARD_ERR_KEY_ROTATION_REQUIRED,
          "age: the same for a key-file session");
    (void)EncryptWrapped(kService, payload, 1, pt);
    std::vector<CapturedEvent> events = WithId(TakeEvents(), 2014);
    const auto encrypt_notes = std::ranges::count_if(
        events, [](const CapturedEvent& e) { return Field(e.text, L"limit") == L"encrypt"; });
    Check(encrypt_notes == 1,
          "age: 2014 limit=encrypt once per payload and limit, whichever kind of session met it");

    // Past the max: the call ends the session, and the reopen fails.
    const auto session = FindPayloadSession(payload);
    hkdfguard::SetTestWallClock(created + 121);
    Check(DecryptWrapped(kService, payload, 1, early.value, opened) == HKDFGUARD_ERR_PAYLOAD_EXPIRED &&
              FindPayloadSession(payload) == nullptr && session && Probe(*session).active_zero,
          "age: past PayloadMaxAgeSeconds decrypt is PAYLOAD_EXPIRED and the session is ended, its keys wiped");
    const uint64_t reveals = aead::TestReveals();
    Check(EncryptWrapped(kService, payload, 1, pt).rc == HKDFGUARD_ERR_PAYLOAD_EXPIRED &&
              aead::TestReveals() == reveals + 1 && FindPayloadSession(payload) == nullptr,
          "age: the next call's open fails PAYLOAD_EXPIRED after the reveal, caching nothing");
    Check(DecryptVia(false, kService, age_key, 1, {}, early.value).rc == HKDFGUARD_ERR_PAYLOAD_EXPIRED,
          "age: the same for a key-file session");

    // Future-dated: refused with a limit set, accepted without.
    Flush();
    hkdfguard::SetTestWallClock(created - 301);
    Check(EncryptWrapped(kService, payload, 1, pt).rc == HKDFGUARD_ERR_PAYLOAD_EXPIRED,
          "age: a payload dated 301 seconds ahead is refused while a limit is set");
    hkdfguard::SetTestPayloadAgePolicyOverride(hkdfguard::PayloadAgePolicy{});
    Check(EncryptWrapped(kService, payload, 1, pt).rc == HKDFGUARD_OK,
          "age: and accepted with no limit set");

    // A refresh past the max ends the session instead of counting a failure.
    Flush();
    hkdfguard::SetTestWallClock(created);
    hkdfguard::SetTestPayloadAgePolicyOverride(policy);
    Check(EncryptWrapped(kService, payload, 1, pt).rc == HKDFGUARD_OK, "age: test setup: a fresh session");
    hkdfguard::SetTestWallClock(created + 500);
    Tick(uint64_t{BasePolicy().refresh_seconds} * 1000 + 1000);
    Check(FindPayloadSession(payload) == nullptr, "age: a refresh past PayloadMaxAgeSeconds ends the session");

    hkdfguard::SetTestWallClock(std::nullopt);
    hkdfguard::SetTestPayloadAgePolicyOverride(std::nullopt);
    Flush();
}

void RewrapChecks(const Fixture& f) {
    const std::vector<uint8_t> payload = Fixture::Wrap(kService, f.dek);
    std::vector<uint8_t> out(HKDFGUARD_WRAPPED_MAX_LEN + 8, 0xA5);
    int len = 0;
    Check(hkdfguard_rewrap_dek(kService, payload.data(), static_cast<int>(payload.size()), nullptr, &len) ==
                  HKDFGUARD_ERR_BUFFER_TOO_SMALL &&
              len == HKDFGUARD_WRAPPED_MAX_LEN,
          "rewrap: a size probe gets HKDFGUARD_WRAPPED_MAX_LEN");
    len = static_cast<int>(out.size());
    const int rc = hkdfguard_rewrap_dek(kService, payload.data(), static_cast<int>(payload.size()), out.data(), &len);
    Check(rc == HKDFGUARD_OK && len == HKDFGUARD_WRAPPED_MAX_LEN, "rewrap: succeeds" + Code(rc));
    out.resize(static_cast<size_t>(len));
    // The event, from this binary's copy of what hkdfguard_rewrap_dek runs
    // (RewrapCore, then LogRewrap at once, spec 17.6): the DLL's own
    // records go to the real log, past this binary's capture. The same
    // provider before and after is information, and names both (17.7).
    (void)TakeEvents();
    std::array<uint8_t, hkdfguard::kTotalLen> again{};
    const hkdfguard::RewrapResult internal = hkdfguard::RewrapCore(kService, payload, again);
    hkdfguard::LogRewrap(kService, internal, again, nullptr);
    const std::vector<CapturedEvent> rewrapped = WithId(TakeEvents(), 1016);
    Check(rewrapped.size() == 1 && rewrapped[0].type == EVENTLOG_INFORMATION_TYPE &&
              Contains(rewrapped[0].text, L"old_provider='Microsoft Software Key Storage Provider (provider_type 2)'") &&
              Contains(rewrapped[0].text, L" provider='Microsoft Software Key Storage Provider (provider_type 2)'") &&
              !Contains(rewrapped[0].text, L"moved to another provider"),
          "rewrap: one event 1016, information, naming old_provider and provider, both the Software KSP");
    Check(DekCreatedAtOf(out) == DekCreatedAtOf(payload), "rewrap: dek_created_at is kept");
    Check(!std::equal(payload.begin() + hkdfguard::kSaltOffset, payload.begin() + hkdfguard::kDekCreatedAtOffset,
                      out.begin() + hkdfguard::kSaltOffset) &&
              !std::equal(payload.begin() + hkdfguard::kNonceOffset, payload.begin() + hkdfguard::kFingerprintOffset,
                          out.begin() + hkdfguard::kNonceOffset),
          "rewrap: the salt, nonce, ciphertext and tag are new");
    std::vector<uint8_t> dek(HKDFGUARD_DEK_LEN);
    int dek_len = HKDFGUARD_DEK_LEN;
    Check(hkdfguard_unwrap_dek(kService, out.data(), len, dek.data(), &dek_len) == HKDFGUARD_OK && dek == f.dek,
          "rewrap: the new payload unwraps to the same DEK");
    SecureZeroMemory(dek.data(), dek.size());

    // Check order and zeroing.
    std::vector<uint8_t> shared(400, 0);
    std::memcpy(shared.data(), payload.data(), payload.size());
    len = 200;
    Check(hkdfguard_rewrap_dek(kService, shared.data(), static_cast<int>(payload.size()), shared.data() + 10, &len) ==
              HKDFGUARD_ERR_INVALID_ARGUMENT,
          "rewrap: `out` overlapping the payload is INVALID_ARGUMENT");
    len = static_cast<int>(out.size());
    Check(hkdfguard_rewrap_dek("bad service!", payload.data(), 140, out.data(), &len) ==
              HKDFGUARD_ERR_INVALID_SERVICE_NAME,
          "rewrap: an invalid service is INVALID_SERVICE_NAME");
    std::vector<uint8_t> junk = payload;
    junk[hkdfguard::kTagOffset] ^= 1;
    std::vector<uint8_t> target(200, 0xA5);
    len = static_cast<int>(target.size());
    Check(hkdfguard_rewrap_dek(kService, junk.data(), static_cast<int>(junk.size()), target.data(), &len) ==
                  HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED &&
              std::ranges::all_of(target, [](uint8_t b) { return b == 0; }),
          "rewrap: a tampered payload is PAYLOAD_AUTH_FAILED, with `out` zeroed across its capacity");
    std::ranges::fill(target, uint8_t{0xA5});
    len = static_cast<int>(target.size());
    Check(hkdfguard_rewrap_dek(kService, payload.data(), 139, target.data(), &len) == HKDFGUARD_ERR_PAYLOAD_MALFORMED &&
              std::ranges::all_of(target, [](uint8_t b) { return b == 0; }),
          "rewrap: a truncated payload is PAYLOAD_MALFORMED, `out` zeroed");
}

// The lower-provider warning (F7; spec 17.7, docs/specs/aead-sessions-v1-
// windows.md section 7) and 1016 across providers. A Software KSP payload
// under SoftwareOnly is never checked against the TPM. Under PreferTpm,
// with a TPM KEK beside the software one, the first such payload opened
// writes 1018 once per process, and re-wrapping it moves it to the TPM
// with a 1016 that is a warning. Needs a TPM that can hold a version 2 KEK;
// skipped otherwise.
void LowerProviderChecks(const Fixture& f) {
    const std::vector<uint8_t> payload = Fixture::Wrap(kService, f.dek); // SoftwareOnly is pinned: Software KSP
    Check(payload.size() == HKDFGUARD_WRAPPED_MAX_LEN &&
              payload[hkdfguard::kProviderTypeOffset] == hkdfguard::kProviderTypeSoftware,
          "lower provider: test setup: a Software KSP payload");
    // This binary's copy of the library, not HkdfGuard.dll's: the policy
    // override and the event capture are this copy's seams.
    auto unwrap = [&](const std::vector<uint8_t>& p) {
        try {
            hkdfguard::SecurePages pages =
                hkdfguard::SecurePages::Allocate(HKDFGUARD_DEK_LEN + hkdfguard::kRevealStagingBytes, false);
            const std::span<uint8_t> memory = pages.bytes();
            hkdfguard::Staging staging(memory.subspan(HKDFGUARD_DEK_LEN, hkdfguard::kRevealStagingBytes));
            (void)hkdfguard::UnwrapCore(kService, p, staging,
                                        std::span<uint8_t, HKDFGUARD_DEK_LEN>(memory.data(), HKDFGUARD_DEK_LEN));
            return HKDFGUARD_OK;
        } catch (const hkdfguard::HkdfGuardError& e) {
            return e.code();
        }
    };
    auto rewrap = [&](const std::vector<uint8_t>& p, std::vector<uint8_t>& out) {
        try {
            out.assign(hkdfguard::kTotalLen, 0);
            const hkdfguard::RewrapResult r =
                hkdfguard::RewrapCore(kService, p, std::span<uint8_t, hkdfguard::kTotalLen>(out.data(), out.size()));
            hkdfguard::LogRewrap(kService, r, std::span<const uint8_t, hkdfguard::kTotalLen>(out.data(), out.size()),
                                 nullptr);
            return HKDFGUARD_OK;
        } catch (const hkdfguard::HkdfGuardError& e) {
            return e.code();
        }
    };

    hkdfguard::TestResetLowerProviderWarning();
    (void)TakeEvents();
    Check(unwrap(payload) == HKDFGUARD_OK && WithId(TakeEvents(), 1018).empty(),
          "lower provider: under SoftwareOnly a Software KSP payload writes no 1018");

    struct RestorePolicy {
        RestorePolicy() = default;
        ~RestorePolicy() { hkdfguard::SetTestPolicyOverride(std::nullopt); }
        RestorePolicy(const RestorePolicy&) = delete;
        RestorePolicy& operator=(const RestorePolicy&) = delete;
        RestorePolicy(RestorePolicy&&) = delete;
        RestorePolicy& operator=(RestorePolicy&&) = delete;
    } restore;
    hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::PreferTpm);
    bool tpm = false;
    try {
        hkdfguard::CreateV2Kek(Wide(kService)); // PreferTpm: a TPM KEK beside the software one, if a TPM can hold it
        tpm = hkdfguard::V2TpmKekExists(Wide(kService));
    } catch (const hkdfguard::HkdfGuardError& e) {
        std::printf("       lower provider: no TPM KEK (%d: %s)\n", e.code(), e.what());
    }
    if (!tpm) {
        Skip("lower provider: event 1018 and a 1016 across providers (no TPM that can hold a version 2 KEK)");
        return;
    }
    (void)TakeEvents();
    hkdfguard::TestResetLowerProviderWarning();
    const int first = unwrap(payload);
    const int second = unwrap(payload);
    const std::vector<CapturedEvent> warned = WithId(TakeEvents(), 1018);
    Check(first == HKDFGUARD_OK && second == HKDFGUARD_OK,
          "lower provider: PreferTpm still opens a Software KSP payload beside a TPM KEK" + Code(first));
    Check(warned.size() == 1 && warned[0].type == EVENTLOG_WARNING_TYPE &&
              Contains(warned[0].text, L"for service '" + Wide(kService) + L"', which also has a KEK in Microsoft "
                                       L"Platform Crypto Provider") &&
              Contains(warned[0].text, L"Logged once per process"),
          "lower provider: the first such payload writes one 1018 (warning), the second none");

    std::vector<uint8_t> moved;
    const int rc = rewrap(payload, moved);
    const std::vector<CapturedEvent> events = TakeEvents();
    const std::vector<CapturedEvent> across = WithId(events, 1016);
    Check(rc == HKDFGUARD_OK && moved[hkdfguard::kProviderTypeOffset] == hkdfguard::kProviderTypeTpm,
          "lower provider: rewrap moves the payload to the TPM KEK" + Code(rc));
    Check(across.size() == 1 && across[0].type == EVENTLOG_WARNING_TYPE &&
              Contains(across[0].text, L"old_provider='Microsoft Software Key Storage Provider (provider_type 2)'") &&
              Contains(across[0].text, L" provider='Microsoft Platform Crypto Provider (TPM, provider_type 1)'") &&
              Contains(across[0].text, L"moved to another provider"),
          "lower provider: a re-wrap across providers is a 1016 warning naming both (spec 17.7)");
    Check(WithId(events, 1018).empty(), "lower provider: 1018 is not written again for the re-wrap");
    Check(unwrap(moved) == HKDFGUARD_OK, "lower provider: the moved payload opens under the TPM KEK");

    try {
        hkdfguard::DeleteV2Kek(Wide(kService), hkdfguard::kProviderTypeTpm, hkdfguard::kCurrentKeyId);
    } catch (...) {
        std::printf("       cleanup: could not delete the test TPM KEK\n");
    }
}

void ElevatedChecks() {
    ScopedMachinePolicyDword classical(L"ClassicalMode", 0);
    ScopedMachinePolicyDword storage(L"KeyStoragePolicy", 2);
    ScopedMachinePolicyDword developer(L"SecurityModel", 1); // this account's own key files are trusted
    if (!classical.active() || !storage.active() || !developer.active()) {
        Check(false, "sessions: test setup: policy pinned");
        return;
    }
    if (const int created = hkdfguard_create_kek(kService); created != HKDFGUARD_OK) {
        Check(false, "sessions: test setup: create_kek" + Code(created));
        return;
    }
    Fixture f;
    f.dir = TestDirectory(L"hkdfguard-aead-sessions-");
    f.dek = FromHex(aead_vectors::kDekHex);
    g_secrets.emplace_back(aead_vectors::kDekHex);
    g_secrets.emplace_back(aead_vectors::kChachaKeyHex);
    Check(f.Write(L"main.key", f.dek), "sessions: test setup: main.key");

    aead::SetTestManualRefresher(true);
    aead::SetTestClock(10'000'000);
    SetPolicy(BasePolicy());

    Guarded("round trips", [&] { RoundTripChecks(f); });
    Guarded("vectors", [&] { VectorChecks(f); });
    Guarded("nonces", [&] { NonceChecks(f); });
    Guarded("caching", [&] { CachingChecks(f); });
    Guarded("identity", [&] { IdentityChecks(f); });
    Guarded("unloading", [&] { UnloadChecks(f); });
    Guarded("key file identity", [&] { KeyFileIdentityChecks(f); });
    Guarded("limits", [&] { LimitChecks(f); });
    Guarded("idle", [&] { IdleChecks(f); });
    Guarded("budget", [&] { BudgetChecks(f); });
    Guarded("refresh", [&] { RefreshChecks(f); });
    Guarded("revocation", [&] { RevocationChecks(f); });
    Guarded("memory protection", [&] { MemoryProtectionChecks(f); });
    Guarded("wrapped-key sessions", [&] { WrappedSessionChecks(f); });
    Guarded("budget registry", [&] { BudgetRegistryChecks(f); });
    Guarded("relative paths", [&] { RelativePathChecks(f); });
    Guarded("age on a failing refresh", [&] { AgeOnFailedRefreshChecks(f); });
    Guarded("slow open", [&] { SlowOpenChecks(f); });
    Guarded("DEK age limits", [&] { AgeLimitChecks(f); });
    Guarded("rewrap", [&] { RewrapChecks(f); });
    Guarded("lower provider", [&] { LowerProviderChecks(f); });
    Guarded("concurrency", [&] {
        const ScopedWorkingSet room(64);
        Check(room.ok(), "concurrency: test setup: raise this process's minimum working set (the host's part, "
                         "spec 7.2)");
        ConcurrencyChecks(f);
    });
    Guarded("audit", AuditSweep);

    Flush();
    aead::SetTestRefreshInjection(aead::RefreshInjection::None);
    aead::SetTestManualRefresher(false);
    aead::SetTestClock(std::nullopt);
    hkdfguard::SetTestSessionPolicyOverride(std::nullopt);
    RemoveTree(f.dir);
    try {
        hkdfguard::DeleteV2Kek(Wide(kService), hkdfguard::kProviderTypeSoftware, hkdfguard::kCurrentKeyId);
    } catch (...) {
        std::printf("       cleanup: could not delete the test KEK\n");
    }
}

} // namespace

int wmain(int argc, wchar_t** argv) try { // NOLINT(misc-use-internal-linkage): process entry point
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    for (int i = 1; i + 1 < argc; i += 2) {
        const std::wstring flag = argv[i];
        if (flag == L"--probe") {
            g_probe_path = argv[i + 1];
        } else if (flag == L"--stress-seconds") {
            g_stress_seconds = (std::max)(1, _wtoi(argv[i + 1]));
        }
    }
    g_secrets.emplace_back(kSecretPlaintext);
    g_secrets.emplace_back(kSecretAad);
    hkdfguard::SetTestEventCapture(true);
    aead::SetTestManualRefresher(true);
    aead::SetTestClock(1'000'000);
    // Key files live under TestKeyRoot(): this binary's copy of the library
    // is told so directly; HkdfGuard.dll, through KeyRootPaths (elevated).
    hkdfguard::SetTestKeyFileRootsOverride(std::vector<std::wstring>{TestKeyRoot()});
    const ScopedTestKeyRoots key_roots(IsElevated());

    Guarded("arguments", ArgumentChecks);
    Guarded("failing opens", FailingOpenChecks);
    Guarded("key file errors", KeyFileErrorChecks);
    Guarded("key file roots", KeyFileRootsChecks);
    Guarded("wrapped-key arguments", WrappedArgumentChecks);
    Guarded("DEK age policy", AgePolicyChecks);
    if (IsElevated()) {
        Guarded("sessions", ElevatedChecks);
    } else {
        Skip("sessions end to end: round trips, nonces, caching, identity, unloading, key file identity, limits, "
             "idle eviction, budgets, refresh, revocation, memory protection, concurrency, the audit sweep, wrapped-key "
             "sessions, DEK age limits, rewrap (needs "
             "elevation to create a KEK)");
    }
    hkdfguard::SetTestEventCapture(false);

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
