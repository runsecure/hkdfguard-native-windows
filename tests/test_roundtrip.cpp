// Hand-rolled test program (no test framework): main() runs a sequence of
// checks, reports pass/fail for each, and exits 0 if all passed, 1
// otherwise. ctest (see tests/CMakeLists.txt) runs this .exe and treats
// exit code 0 as a pass.
#include "hkdfguard.h"  // the public ABI under test
#include "kek_store.h"  // CreateKek/KekExists/OpenKekForWrap/DeleteKek - internal helpers, used directly below
#include "policy.h"     // SetTestPolicyOverride - internal test-only seam, used directly below
#include "ecdh_hkdf.h"  // IsValidP256Point, DeriveWrappingKey - the point gate and the derivation, tested directly below
#include "hash_to_curve.h" // HashToCurveP256, PayloadEcdhPoint - checked against RFC 9380's vectors below
#include "key_file.h"   // ReadWrappedKeyFile - hkdfguard_open_file's implementation, called directly in section 24c
#include "hkdf_errors.h" // HkdfGuardError - caught by PointGateResult and CodeOf below to read error codes
#include "key_acl.h"    // ValidateKeyUseGroups - vets the key-use policy list without touching any key
#include "no_follow_open.h" // IsLocalDrivePath / IsLocalVolumeDeviceTarget - section -2d
#include "test_support.h" // IsElevated, ScopedMachinePolicyDword

#include <aclapi.h>  // SetEntriesInAclW - section 25d widens an existing KEK's ACL
#include <psapi.h>   // GetProcessMemoryInfo - section 30's leak probe
#include <lm.h>      // NetLocalGroupAdd/AddMembers - section 24e makes this account a deployer
#include <winioctl.h> // FSCTL_SET_REPARSE_POINT - section 24c plants a junction
#include <sddl.h>    // ConvertStringSecurityDescriptorToSecurityDescriptorW - section 28
#include <algorithm> // std::equal - section 24c
#include <atomic>    // std::atomic - section 30's thread probe
#include <chrono>    // steady_clock - section 0c2 times the setup floor
#include <future>    // std::packaged_task - section 24c bounds an open that an oplock could hold up
#include <thread>    // std::thread - section 0c2 checks setup calls are serialized; std::jthread - 24c
#include <cstdio>
#include <cstring>
#include <stdexcept> // std::exception, caught in CleanupKek and CheckPolicyCreatesKek
#include <vector>
#include <string>
#include <string_view>
#include <utility>   // std::forward - CodeOf

namespace {

// Count of failed checks; main() uses it to pick the exit code.
int g_failures = 0;

// The harness's one primitive: print PASS or FAIL for a labeled condition
// and count failures.
void Check(bool condition, const char* what) {
    if (condition) {
        std::printf("[PASS] %s\n", what);
    } else {
        std::printf("[FAIL] %s\n", what);
        ++g_failures;
    }
}

void Skip(const char* what) {
    std::printf("[SKIP] %s\n", what);
}

// Set once at the start of main. Creating a machine-scope KEK needs
// elevation, so without it every check that needs a KEK this run created
// can't be carried out at all.
bool g_elevated = false;

// Check for a condition that needs a KEK this run provisioned: elevated, it
// is an ordinary Check; not elevated, it is reported as [SKIP] whatever the
// outcome, so an unelevated run passes with skips and any [FAIL] in it is a
// real problem rather than the cascade from KEK creation being refused.
void CheckNeedsElevation(bool condition, const char* what) {
    if (g_elevated) {
        Check(condition, what);
    } else {
        std::printf("[SKIP] %s (needs elevation)\n", what);
    }
}
void CheckNeedsElevation(bool condition, const std::string& what) {
    CheckNeedsElevation(condition, what.c_str());
}

// Builds a deterministic 32-byte test DEK: each byte is a distinct function
// of its index, so bugs that shuffle or truncate bytes are easy to spot.
// A plain (non-secure) buffer is fine for test data.
std::vector<uint8_t> MakeDek() {
    std::vector<uint8_t> dek(HKDFGUARD_DEK_LEN);
    for (int i = 0; i < HKDFGUARD_DEK_LEN; ++i) {
        dek[static_cast<size_t>(i)] = static_cast<uint8_t>(i * 7 + 11);
    }
    return dek;
}

// Checks the "output buffer zeroed on failure" requirement: true only if
// all `len` bytes of `buf` are 0.
bool AllZero(const uint8_t* buf, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (buf[i] != 0) return false;
    }
    return true;
}

// Two distinct service names, each as UTF-8 (for the public ABI) and wide
// (for the internal DeleteKek - see kek_store.h). Both are plain ASCII, so
// the two literals correspond 1:1.
//
// Only alphanumeric characters and '.' are used - hkdfguard.cpp's
// IsValidServiceChar rejects everything else, including '-' (see check 17
// below).
constexpr char kService[] = "hkdfguardwin.test.service";
constexpr wchar_t kServiceWide[] = L"hkdfguardwin.test.service";
constexpr char kServiceOther[] = "hkdfguardwin.test.service.other";
constexpr wchar_t kServiceOtherWide[] = L"hkdfguardwin.test.service.other";

// Dedicated service names for the hkdfguard_kek_exists/hkdfguard_create_kek
// lifecycle checks (0) and the key-use group policy checks (0d) below -
// kept separate from kService so those checks can rely on the service
// having no KEK yet at the point they run.
constexpr char kServiceLifecycle[] = "hkdfguardwin.test.lifecycle";
constexpr wchar_t kServiceLifecycleWide[] = L"hkdfguardwin.test.lifecycle";
constexpr char kServiceNoKek[] = "hkdfguardwin.test.nokek";
constexpr char kServiceUseGroups[] = "hkdfguardwin.test.usegroups";
constexpr wchar_t kServiceUseGroupsWide[] = L"hkdfguardwin.test.usegroups";

// Deletes the KEK created for `service` during this test run, so repeated
// runs don't accumulate persisted keys in the user's key storage. Uses the
// internal kek_store API directly (not part of the public C ABI). The KEK
// only exists under whichever single provider actually created it
// (`provider_type`, read back from a payload wrapped for this service), so
// only that provider is queried.
void CleanupKek(const wchar_t* service_wide, uint8_t provider_type, const char* label) {
    try {
        hkdfguard::DeleteKek(std::wstring(service_wide), provider_type, hkdfguard::kCurrentKeyId);
        std::printf("[INFO] cleaned up KEK for %s\n", label);
    } catch (const std::exception& e) {
        // A cleanup failure isn't what this test checks, so it is only
        // logged as a warning.
        std::printf("[WARN] failed to clean up KEK for %s: %s\n", label, e.what());
    }
}

// Forces LoadEffectivePolicy() to return `policy` for the duration of this
// call (via the test-only SetTestPolicyOverride seam - see policy.h), then
// exercises CreateKek/KekExists/OpenKekForWrap directly against the
// internal kek_store API, bypassing HkdfGuard.dll, so all three
// KeyStoragePolicy branches are covered regardless of this machine's
// registry policy or TPM/vTPM availability. Cleans up whatever it creates
// and always clears the override on the way out.
//
// `tpmMayBeUnavailable` accepts CreateKek throwing as a legitimate outcome
// rather than a test failure: RequireTpm's documented contract is "use the
// TPM-backed provider or fail outright, never fall back to software," and
// this test has no way to know whether the machine it's running on
// actually has a TPM/vTPM.
void CheckPolicyCreatesKek(
    hkdfguard::KeyStoragePolicy policy,
    const wchar_t* serviceWide,
    const std::string& label,
    bool tpmMayBeUnavailable) {
    hkdfguard::SetTestPolicyOverride(policy);

    try {
        hkdfguard::CreateKek(serviceWide);
        Check(true, (label + ": create_kek succeeds").c_str());

        Check(hkdfguard::KekExists(serviceWide), (label + ": kek_exists reports true afterward").c_str());

        hkdfguard::ResolvedKek kek = hkdfguard::OpenKekForWrap(serviceWide);
        std::printf("    (%s: provider_type = %d)\n", label.c_str(), kek.provider_type);

        if (policy == hkdfguard::KeyStoragePolicy::RequireTpm) {
            Check(
                kek.provider_type == hkdfguard::kProviderTypeTpm,
                (label + ": RequireTpm never falls back to the software provider").c_str());
        }
        if (policy == hkdfguard::KeyStoragePolicy::SoftwareOnly) {
            Check(
                kek.provider_type == hkdfguard::kProviderTypeSoftware,
                (label + ": SoftwareOnly uses the software provider").c_str());
        }

        hkdfguard::DeleteKek(serviceWide, kek.provider_type, hkdfguard::kCurrentKeyId);
    } catch (const std::exception& e) {
        if (tpmMayBeUnavailable) {
            std::printf(
                "[INFO] %s: create_kek failed - acceptable without real TPM/vTPM hardware on this machine: %s\n",
                label.c_str(), e.what());
        } else {
            CheckNeedsElevation(false, label + ": create_kek should not fail on this policy");
            std::printf("    (%s)\n", e.what());
        }
    }

    hkdfguard::SetTestPolicyOverride(std::nullopt);
}

// Generates a genuine, freshly-random P-256 public point (raw X||Y, 64
// bytes) via BCrypt, as known-good input for the IsValidP256Point checks.
// Returns an empty vector if any BCrypt step fails, which the caller
// reports as its own failed check rather than silently skipping the section.
std::vector<uint8_t> MakeValidP256Point() {
    hkdfguard::ScopedBCryptAlg alg;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(alg.put(), BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0))) return {};
    hkdfguard::ScopedBCryptKey key;
    if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(alg.get(), key.put(), 256, 0))) return {};
    if (!BCRYPT_SUCCESS(BCryptFinalizeKeyPair(key.get(), 0))) return {};
    ULONG cb = 0;
    if (!BCRYPT_SUCCESS(BCryptExportKey(key.get(), nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cb, 0))) return {};
    std::vector<uint8_t> blob(cb);
    if (!BCRYPT_SUCCESS(BCryptExportKey(key.get(), nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), cb, &cb, 0))) return {};
    if (blob.size() < sizeof(BCRYPT_ECCKEY_BLOB) + hkdfguard::kPublicPointLen) return {};
    return {blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB),
            blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB) + hkdfguard::kPublicPointLen};
}

// Runs the point gate on `point`: 1 if it accepted the point, 0 if it
// rejected it, or the thrown HKDFGUARD_* code (negative) if the gate itself
// failed, or a sentinel if something other than HkdfGuardError escaped.
int32_t PointGateResult(const std::vector<uint8_t>& point) {
    try {
        return hkdfguard::IsValidP256Point(point.data()) ? 1 : 0;
    } catch (const hkdfguard::HkdfGuardError& e) {
        return e.code();
    } catch (...) {
        return -9999;
    }
}

// Runs the internal CreateKek - which reads the key-use group list through
// the same test-only override seam CheckPolicyCreatesKek uses for the
// storage policy - and returns the HKDFGUARD_* code it produced. Has to be
// the internal call: the DLL behind hkdfguard_create_kek reads the real
// registry and can't see this process's override.
int32_t InternalCreateKekResult(const wchar_t* serviceWide) {
    try {
        hkdfguard::CreateKek(serviceWide);
        return HKDFGUARD_OK;
    } catch (const hkdfguard::HkdfGuardError& e) {
        return e.code();
    } catch (...) {
        return -9999;
    }
}

// Picks a real, narrow local group for the key-use-policy accept case: the
// first candidate that resolves on this machine. The test can't hardcode
// one - edition-dependent groups such as "Cryptographic Operators" or
// "Backup Operators" don't exist on Windows Home, for instance.
// BUILTIN\Administrators is the last resort because it exists everywhere;
// it's already granted full control by ApplyKeyAcl regardless, but the
// policy path still has to resolve, vet and grant it like any other entry.
std::wstring PickNarrowGroup() {
    for (const wchar_t* candidate : {L"Performance Log Users", L"Administrators"}) {
        DWORD sidSize = 0;
        DWORD domainSize = 0;
        SID_NAME_USE type = SidTypeUnknown;
        LookupAccountNameW(nullptr, candidate, nullptr, &sidSize, nullptr, &domainSize, &type);
        if (sidSize != 0) {
            return candidate;
        }
    }
    return L"Administrators";
}

// ---- Helpers for sections 26-29 (fault injection, pre-planted keys, ACL ----
//      entries, golden payload).


// Whether the real Platform Crypto Provider opens on this machine.
bool HasTpmProvider() {
    NCRYPT_PROV_HANDLE prov = 0;
    if (NCryptOpenStorageProvider(&prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) != ERROR_SUCCESS) return false;
    NCryptFreeObject(prov);
    return true;
}

// The HKDFGUARD_* code a call produces: OK if it returns normally, the
// HkdfGuardError's code if it throws one, a sentinel otherwise.
template <typename F>
int32_t CodeOf(F&& f) {
    try {
        std::forward<F>(f)();
        return HKDFGUARD_OK;
    } catch (const hkdfguard::HkdfGuardError& e) {
        return e.code();
    } catch (...) {
        return -9999;
    }
}

// The persisted key name kek_store.cpp's KeyName builds for a service.
std::wstring KekNameFor(const wchar_t* serviceWide) {
    return std::wstring(L"hkdfguardwin_") + serviceWide + L"_v1";
}

// Whether a machine key by this name exists on `provider`, opened directly
// rather than through the library, so the answer can't be affected by the
// library behavior under test.
bool MachineKeyExists(LPCWSTR provider, const std::wstring& keyName) {
    NCRYPT_PROV_HANDLE prov = 0;
    if (NCryptOpenStorageProvider(&prov, provider, 0) != ERROR_SUCCESS) return false;
    NCRYPT_KEY_HANDLE key = 0;
    SECURITY_STATUS st = NCryptOpenKey(prov, &key, keyName.c_str(), 0, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
    if (key) NCryptFreeObject(key);
    NCryptFreeObject(prov);
    return st == ERROR_SUCCESS;
}

void DeleteMachineKeyQuiet(LPCWSTR provider, const std::wstring& keyName) {
    NCRYPT_PROV_HANDLE prov = 0;
    if (NCryptOpenStorageProvider(&prov, provider, 0) != ERROR_SUCCESS) return;
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptOpenKey(prov, &key, keyName.c_str(), 0, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG) == ERROR_SUCCESS) {
        NCryptDeleteKey(key, 0); // frees the handle even on failure
    }
    NCryptFreeObject(prov);
}

// Pre-plants a machine key on the Software KSP under `keyName`, the way an
// administrator (or an attacker with admin rights) could before the library
// ever provisions that service. `curve` is set only for the generic "ECDH"
// algorithm; `export_policy`, when nonzero, is set as its export policy.
bool PlantSoftwareKey(const std::wstring& keyName, LPCWSTR algorithm, LPCWSTR curve, DWORD export_policy) {
    NCRYPT_PROV_HANDLE prov = 0;
    if (NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) return false;
    NCRYPT_KEY_HANDLE key = 0;
    bool ok = NCryptCreatePersistedKey(prov, &key, algorithm, keyName.c_str(), 0,
                                       NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG) == ERROR_SUCCESS;
    if (ok && curve != nullptr) {
        ok = NCryptSetProperty(key, NCRYPT_ECC_CURVE_NAME_PROPERTY,
                               reinterpret_cast<PBYTE>(const_cast<wchar_t*>(curve)),
                               static_cast<DWORD>((wcslen(curve) + 1) * sizeof(wchar_t)), 0) == ERROR_SUCCESS;
    }
    if (ok && export_policy != 0) {
        DWORD policy = export_policy;
        ok = NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&policy),
                               sizeof(policy), 0) == ERROR_SUCCESS;
    }
    if (ok) {
        ok = NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) == ERROR_SUCCESS;
    }
    if (key) NCryptFreeObject(key);
    NCryptFreeObject(prov);
    return ok;
}

// Replaces an existing Software KSP machine key's DACL with one written in
// SDDL, as an administrator could after creation.
bool SetSoftwareKeyDacl(const std::wstring& keyName, const wchar_t* sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    ULONG sdSize = 0;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, &sdSize)) return false;
    bool ok = false;
    NCRYPT_PROV_HANDLE prov = 0;
    NCRYPT_KEY_HANDLE key = 0;
    if (NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0) == ERROR_SUCCESS &&
        NCryptOpenKey(prov, &key, keyName.c_str(), 0, NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG) == ERROR_SUCCESS) {
        ok = NCryptSetProperty(key, NCRYPT_SECURITY_DESCR_PROPERTY, static_cast<PBYTE>(sd), sdSize,
                               DACL_SECURITY_INFORMATION) == ERROR_SUCCESS;
    }
    if (key) NCryptFreeObject(key);
    if (prov) NCryptFreeObject(prov);
    LocalFree(sd);
    return ok;
}

// Helpers for section 24c (hkdfguard_open_file). The ABI takes UTF-8 paths,
// while the test builds them with the wide Win32 APIs.
std::string ToUtf8(const std::wstring& wide) {
    int len = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
    std::string out(static_cast<size_t>(len), '\0');
    WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), out.data(), len, nullptr, nullptr);
    return out;
}

bool WriteTestFile(const std::wstring& path, const std::vector<uint8_t>& bytes) {
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    bool ok = bytes.empty() ||
              (WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
               written == bytes.size());
    CloseHandle(file);
    return ok;
}

// Creates a key file holding `bytes` directly in `folder`, a folder other
// accounts can create entries in (C:\Windows\Temp, C:\ProgramData), and
// returns its path - empty if it couldn't be created. Section 24c needs a
// file there to show the library refuses it; this test may run elevated, so
// the file is made the way a shared folder requires:
//   - an unguessable name, so no one can have put anything at it first;
//   - CREATE_NEW, which fails rather than opens whatever already has the
//     name - a planted file or link is never written through;
//   - the protected DACL `dacl_aces` (SDDL ACEs) applied as the file is
//     created, not to the path afterwards.
std::wstring WriteTestFileInSharedFolder(const std::wstring& folder, const std::vector<uint8_t>& bytes,
                                         const std::wstring& dacl_aces) {
    uint8_t random[16] = {};
    FillRandom(random, sizeof(random));
    std::wstring path = folder + L"\\hkdfguard-openfile-";
    for (const uint8_t b : random) {
        path += L"0123456789abcdef"[b >> 4];
        path += L"0123456789abcdef"[b & 0x0F];
    }
    path += L".key";

    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW((L"D:P" + dacl_aces).c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        return {};
    }
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), sd, FALSE};
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, &attributes, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    LocalFree(sd);
    if (file == INVALID_HANDLE_VALUE) return {};
    DWORD written = 0;
    const bool ok = WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) &&
                    written == bytes.size();
    CloseHandle(file);
    if (!ok) {
        DeleteFileW(path.c_str());
        return {};
    }
    return path;
}

// Text forms of a DEK, for section 24c's plaintext-key checks - written
// here independently of src/key_file.cpp's detector.
std::string HexOf(const std::vector<uint8_t>& bytes, bool upper) {
    const char* digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    std::string out;
    for (uint8_t b : bytes) {
        out += digits[b >> 4];
        out += digits[b & 0xF];
    }
    return out;
}

std::string Base64Of(const std::vector<uint8_t>& bytes, bool url_safe, bool pad) {
    const char* alphabet = url_safe ? "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
                                    : "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    size_t i = 0;
    for (; i + 3 <= bytes.size(); i += 3) {
        uint32_t v = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
        out += alphabet[(v >> 18) & 63];
        out += alphabet[(v >> 12) & 63];
        out += alphabet[(v >> 6) & 63];
        out += alphabet[v & 63];
    }
    size_t rest = bytes.size() - i;
    if (rest > 0) {
        uint32_t v = bytes[i] << 16;
        if (rest == 2) v |= bytes[i + 1] << 8;
        out += alphabet[(v >> 18) & 63];
        out += alphabet[(v >> 12) & 63];
        if (rest == 2) out += alphabet[(v >> 6) & 63];
        if (pad) out += (rest == 2) ? "=" : "==";
    }
    return out;
}

std::vector<uint8_t> BytesOf(const std::string& s) { return {s.begin(), s.end()}; }

// This process's user SID as an SDDL string, for section 24d's descriptors.
std::wstring CurrentUserSidString() {
    DWORD size = 0;
    GetTokenInformation(GetCurrentProcessToken(), TokenUser, nullptr, 0, &size);
    std::vector<BYTE> buffer(size);
    wchar_t* text = nullptr;
    if (size == 0 || !GetTokenInformation(GetCurrentProcessToken(), TokenUser, buffer.data(), size, &size) ||
        !ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid, &text)) {
        return L"";
    }
    std::wstring sid(text);
    LocalFree(text);
    return sid;
}

// What HkdfGuard.dll itself reports through hkdfguard_security_model.
struct SecurityModelState {
    int32_t rc;
    int model;
    int may_write;
};

SecurityModelState QuerySecurityModel() {
    SecurityModelState s{0, -1, -1};
    s.rc = hkdfguard_security_model(&s.model, &s.may_write);
    return s;
}

// Sets `path`'s owner to `sid`. This account may set itself or, elevated,
// Administrators; anything else needs SeRestorePrivilege.
bool SetOwner(const std::wstring& path, PSID sid) {
    return SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                                 sid, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
}

// Replaces an existing file's or folder's DACL with `sddl`'s, protected
// from inheritance, so exactly those ACEs apply. (Setting an owner other
// than oneself needs privileges, so only the DACL is set.)
bool SetProtectedDacl(const std::wstring& path, const std::wstring& sddl) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) return false;
    PACL dacl = nullptr;
    BOOL present = FALSE, defaulted = FALSE;
    bool ok = GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted) &&
              SetNamedSecurityInfoW(const_cast<wchar_t*>(path.c_str()), SE_FILE_OBJECT,
                                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                    nullptr, dacl, nullptr) == ERROR_SUCCESS;
    LocalFree(sd);
    return ok;
}

// Runs %SystemRoot%\System32\icacls.exe with `arguments` and returns its
// exit code (-1 if it could not be started) - so section 24c can apply the
// exact fix docs/admin-guide.md gives operators, rather than an equivalent.
int RunIcacls(const std::wstring& arguments) {
    wchar_t system[MAX_PATH + 1] = {};
    const UINT len = GetSystemDirectoryW(system, MAX_PATH + 1);
    if (len == 0 || len > MAX_PATH) return -1;
    const std::wstring exe = std::wstring(system, len) + L"\\icacls.exe";
    std::wstring command_line = L"\"" + exe + L"\" " + arguments;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nullptr;
    si.hStdOutput = nullptr; // its "processed 1 files" chatter isn't wanted in the test log
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(exe.c_str(), command_line.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW, nullptr, nullptr,
                        &si, &pi)) {
        return -1;
    }
    WaitForSingleObject(pi.hProcess, 60000);
    DWORD code = static_cast<DWORD>(-1);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(code);
}

// The 8.3 short name of `path`, or empty if it has none. Where the volume
// doesn't generate short names (8.3 creation is off by default on
// container and many server volumes), one is assigned explicitly with
// SetFileShortNameW, which works regardless of that setting but needs an
// elevated process (SeRestorePrivilege) - so section 24c's short-name
// checks run on every elevated run instead of only on some machines.
std::wstring ShortNameFor(const std::wstring& path, const wchar_t* assign_if_missing) {
    // Only `path`'s own last component counts: GetShortPathName shortens
    // every folder above it too, so a short *folder* name alone must not be
    // mistaken for the item itself having one.
    auto leaf = [](const std::wstring& p) { return p.substr(p.find_last_of(L'\\') + 1); };
    auto current = [&]() -> std::wstring {
        wchar_t buf[MAX_PATH + 1] = {};
        DWORD len = GetShortPathNameW(path.c_str(), buf, MAX_PATH + 1);
        if (len == 0 || len > MAX_PATH) return {};
        std::wstring s(buf, len);
        return CompareStringOrdinal(leaf(s).c_str(), -1, leaf(path).c_str(), -1, TRUE) == CSTR_EQUAL ? std::wstring() : s;
    };
    std::wstring found = current();
    if (!found.empty()) return found;

    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
        TOKEN_PRIVILEGES tp{};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        // L"SeRestorePrivilege": SE_RESTORE_NAME is narrow in this non-UNICODE target.
        if (LookupPrivilegeValueW(nullptr, L"SeRestorePrivilege", &tp.Privileges[0].Luid)) {
            AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr);
        }
        CloseHandle(token);
    }
    HANDLE handle = CreateFileW(path.c_str(), GENERIC_WRITE | DELETE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return {};
    SetFileShortNameW(handle, assign_if_missing);
    CloseHandle(handle);
    return current();
}

// Creates an NTFS junction (mount-point reparse point) at `junction`
// pointing at the directory `target`, the way `mklink /J` does. Junctions
// are the link type a non-administrator can create, so section 24c uses one
// to show a planted link in the key folder is refused.
bool CreateJunction(const std::wstring& junction, const std::wstring& target) {
    // The mount-point form of REPARSE_DATA_BUFFER, which only the driver
    // kit's ntifs.h declares.
    struct MountPointReparse {
        ULONG ReparseTag;
        USHORT ReparseDataLength;
        USHORT Reserved;
        USHORT SubstituteNameOffset;
        USHORT SubstituteNameLength;
        USHORT PrintNameOffset;
        USHORT PrintNameLength;
        WCHAR PathBuffer[1];
    };
    const std::wstring substitute = L"\\??\\" + target; // NT object-manager form
    const size_t names_bytes = (substitute.size() + 1 + target.size() + 1) * sizeof(WCHAR);
    std::vector<uint8_t> buffer(offsetof(MountPointReparse, PathBuffer) + names_bytes);
    auto* data = reinterpret_cast<MountPointReparse*>(buffer.data());
    data->ReparseTag = IO_REPARSE_TAG_MOUNT_POINT;
    data->ReparseDataLength = static_cast<USHORT>(8 + names_bytes); // the four USHORTs + names
    data->SubstituteNameOffset = 0;
    data->SubstituteNameLength = static_cast<USHORT>(substitute.size() * sizeof(WCHAR));
    data->PrintNameOffset = static_cast<USHORT>((substitute.size() + 1) * sizeof(WCHAR));
    data->PrintNameLength = static_cast<USHORT>(target.size() * sizeof(WCHAR));
    std::memcpy(data->PathBuffer, substitute.c_str(), (substitute.size() + 1) * sizeof(WCHAR));
    std::memcpy(data->PathBuffer + substitute.size() + 1, target.c_str(), (target.size() + 1) * sizeof(WCHAR));

    if (!CreateDirectoryW(junction.c_str(), nullptr)) return false;
    HANDLE handle = CreateFileW(junction.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) {
        RemoveDirectoryW(junction.c_str());
        return false;
    }
    DWORD returned = 0;
    const bool ok = DeviceIoControl(handle, FSCTL_SET_REPARSE_POINT, buffer.data(), static_cast<DWORD>(buffer.size()),
                                    nullptr, 0, &returned, nullptr) != FALSE;
    CloseHandle(handle);
    if (!ok) RemoveDirectoryW(junction.c_str());
    return ok;
}

std::vector<uint8_t> FromHex(const char* hex) {
    std::vector<uint8_t> out;
    for (size_t i = 0; hex[i] != '\0' && hex[i + 1] != '\0'; i += 2) {
        auto nibble = [](char c) -> uint8_t {
            return static_cast<uint8_t>(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
        };
        out.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

std::string ToHex(const std::vector<uint8_t>& bytes) {
    static const char kDigits[] = "0123456789abcdef";
    std::string out;
    for (uint8_t b : bytes) {
        out.push_back(kDigits[b >> 4]);
        out.push_back(kDigits[b & 0x0F]);
    }
    return out;
}

// A fixed P-256 KEK for the golden payload (section 29), generated once with
// BCrypt and frozen here. Test-only key: it protects nothing.
constexpr char kGoldenKekX[] = "a55c04e4b2113126f3ea5244034decd0c0c9f55cd25d2e0396a365a7e265082f";
constexpr char kGoldenKekY[] = "4ab897ae67c14350a0213b0a67d416472aa053a16992018ac4d874dc8529569d";
constexpr char kGoldenKekD[] = "9639379738995d1017b34a6398b444cf9cd0c82acb0dc0cd5d40c91b513f4e90";
constexpr char kGoldenSalt[] = "4242424242424242424242424242424242424242424242424242424242424242";
// H(kGoldenSalt): RFC 9380 P256_XMD:SHA-256_SSWU_RO_ under the payload DST,
// produced by tests/reference/golden_reference.py (Python integers, checked
// there against RFC 9380's own vectors), not by this project's
// hash_to_curve.cpp - so the golden payload pins this library to the
// documented hash-to-curve as well as the rest of the construction.
constexpr char kGoldenPointX[] = "5cf9efd2880814da095afdd42a79a9a3c91b484c8e7a1665990ba1dafdd61f21";
constexpr char kGoldenPointY[] = "f4e49b3f6b0089f567293e36fa31274d96e18d589ed2ac5c7ff867fe6a4bee34";
// The golden payload's wrapping key, from the same reference script.
constexpr char kGoldenWrappingKey[] = "9369d958b41654132f0a0d3a7068537835b67a272cdb212b1663953b5f32ccf5";
constexpr char kGoldenNonce[] = "977bcd31c21caffe32bc3f6a";
// The golden payload's dek_created_at: 2026-01-01T00:00:00Z.
constexpr uint64_t kGoldenDekCreatedAt = 1767225600;
constexpr char kGoldenService[] = "hkdfguardwin.test.golden";
constexpr wchar_t kGoldenServiceWide[] = L"hkdfguardwin.test.golden";

// The golden WrappedDekV1 payload: MakeDek() wrapped under the golden KEK
// for kGoldenService, with the golden salt and nonce, under the documented
// key derivation (HKDF info = "hkdfguard-wrap-v1:" || u16le(len) ||
// service || header || fingerprint; AAD = header || fingerprint). Its
// wrapping key is kGoldenWrappingKey, and its AES-256-GCM seal was
// recomputed separately with Node's AES-256-GCM (the method reproduces the
// 132-byte payload of the layout before dek_created_at exactly). Frozen: if
// a code change makes this stop unwrapping, that change breaks every
// payload already deployed - fix the change, never this constant. (It
// changed once, deliberately, when dek_created_at joined the header:
// ADR-0005; docs/specs/aead-sessions-v1.md section 17.1.)
constexpr char kGoldenPayloadHex[] =
    "010200000100000042424242424242424242424242424242424242424242424242424242"
    "4242424200b9556900000000977bcd31c21caffe32bc3f6a50d082e4d4f84bec70c8b1b1"
    "8680f379391aa13acbdf003176c898a87db5fd54ae27e8b219cf0676a29cbdb49f6cd0ad"
    "38d1ef5a8d210826eeabdd24b8676833717a7ecedb999ae3b9b3012a0d4353c4";

// BCRYPT_ECCPRIVATE_BLOB for a P-256 ECDH key from hex X, Y, d.
std::vector<uint8_t> EccPrivateBlob(const char* x, const char* y, const char* d) {
    std::vector<uint8_t> blob(sizeof(BCRYPT_ECCKEY_BLOB));
    auto* header = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(blob.data());
    header->dwMagic = BCRYPT_ECDH_PRIVATE_P256_MAGIC;
    header->cbKey = 32;
    for (const char* part : {x, y, d}) {
        std::vector<uint8_t> bytes = FromHex(part);
        blob.insert(blob.end(), bytes.begin(), bytes.end());
    }
    return blob;
}

bool HmacSha512(const std::vector<uint8_t>& key, const std::vector<uint8_t>& data, std::vector<uint8_t>& out) {
    out.assign(64, 0);
    return BCRYPT_SUCCESS(BCryptHash(BCRYPT_HMAC_SHA512_ALG_HANDLE, const_cast<PUCHAR>(key.data()),
                                     static_cast<ULONG>(key.size()), const_cast<PUCHAR>(data.data()),
                                     static_cast<ULONG>(data.size()), out.data(), 64));
}

// A payload's header (bytes 0..47: version 1, provider, reserved, KeyId 1
// little-endian, salt, dek_created_at little-endian - always the golden
// time here) and its authenticated bytes (header || SHA-256(KEK X||Y)),
// built independently of src/. Empty on failure.
std::vector<uint8_t> IndependentHeader(uint8_t providerType, const std::vector<uint8_t>& salt) {
    std::vector<uint8_t> header = {0x01, providerType, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00};
    header.insert(header.end(), salt.begin(), salt.end());
    for (int i = 0; i < 8; ++i) {
        header.push_back(static_cast<uint8_t>(kGoldenDekCreatedAt >> (8 * i)));
    }
    return header;
}

std::vector<uint8_t> IndependentAuthenticated(uint8_t providerType, const std::vector<uint8_t>& salt,
                                              const std::vector<uint8_t>& kekPub) {
    std::vector<uint8_t> pub = kekPub; // CNG takes non-const input pointers
    std::vector<uint8_t> fingerprint(32);
    if (!BCRYPT_SUCCESS(BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, pub.data(),
                                   static_cast<ULONG>(pub.size()), fingerprint.data(), 32))) {
        return {};
    }
    std::vector<uint8_t> authenticated = IndependentHeader(providerType, salt);
    authenticated.insert(authenticated.end(), fingerprint.begin(), fingerprint.end());
    return authenticated;
}

// The wrapping key, derived from the *documented* construction written
// independently of src/ (no library function is called): Z = ECDH(KEK d,
// point) as big-endian X ->
// HKDF-SHA512 (RFC 5869, salt = the payload salt, info =
// "hkdfguard-wrap-v1:" || u16le(len(service)) || service || header ||
// fingerprint) -> first 32 bytes. Shared by the golden payload and the
// forgery test (section 24b). `kekPub` is the KEK's public key (X||Y). With
// `kekD` (the KEK's private scalar) this is the genuine derivation, Z =
// ECDH(d, point). Without it - `kekD` null - Z is instead ECDH(e, KEK
// public) for a fresh random e: exactly what someone holding only the KEK's
// public key can compute.
bool IndependentWrappingKey(const std::vector<uint8_t>& salt, const std::vector<uint8_t>& point,
                            const std::vector<uint8_t>& kekPub, const std::vector<uint8_t>* kekD,
                            std::string_view service, uint8_t providerType, std::vector<uint8_t>& aesKey) {
    BCRYPT_ALG_HANDLE ecdh = BCRYPT_ECDH_P256_ALG_HANDLE;
    hkdfguard::ScopedBCryptKey priv, pub;
    if (kekD != nullptr) {
        std::vector<uint8_t> kekBlob(sizeof(BCRYPT_ECCKEY_BLOB));
        auto* privHeader = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(kekBlob.data());
        privHeader->dwMagic = BCRYPT_ECDH_PRIVATE_P256_MAGIC;
        privHeader->cbKey = 32;
        kekBlob.insert(kekBlob.end(), kekPub.begin(), kekPub.end());
        kekBlob.insert(kekBlob.end(), kekD->begin(), kekD->end());
        if (!BCRYPT_SUCCESS(BCryptImportKeyPair(ecdh, nullptr, BCRYPT_ECCPRIVATE_BLOB, priv.put(), kekBlob.data(),
                                                static_cast<ULONG>(kekBlob.size()), 0))) {
            return false;
        }
    } else if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(ecdh, priv.put(), 256, 0)) ||
               !BCRYPT_SUCCESS(BCryptFinalizeKeyPair(priv.get(), 0))) {
        return false;
    }
    std::vector<uint8_t> pubBlob(sizeof(BCRYPT_ECCKEY_BLOB));
    auto* header = reinterpret_cast<BCRYPT_ECCKEY_BLOB*>(pubBlob.data());
    header->dwMagic = BCRYPT_ECDH_PUBLIC_P256_MAGIC;
    header->cbKey = 32;
    const std::vector<uint8_t>& peer = kekD != nullptr ? point : kekPub;
    pubBlob.insert(pubBlob.end(), peer.begin(), peer.end());
    if (!BCRYPT_SUCCESS(BCryptImportKeyPair(ecdh, nullptr, BCRYPT_ECCPUBLIC_BLOB, pub.put(), pubBlob.data(),
                                            static_cast<ULONG>(pubBlob.size()), 0))) {
        return false;
    }
    hkdfguard::ScopedBCryptSecret secret;
    if (!BCRYPT_SUCCESS(BCryptSecretAgreement(priv.get(), pub.get(), secret.put(), 0))) return false;
    std::vector<uint8_t> z(32);
    ULONG got = 0;
    if (!BCRYPT_SUCCESS(BCryptDeriveKey(secret.get(), BCRYPT_KDF_RAW_SECRET, nullptr, z.data(), 32, &got, 0)) ||
        got != 32) {
        return false;
    }
    // BCRYPT_KDF_RAW_SECRET is little-endian; the construction uses the
    // conventional big-endian X coordinate.
    std::ranges::reverse(z);

    const std::vector<uint8_t> authenticated = IndependentAuthenticated(providerType, salt, kekPub);
    if (authenticated.empty()) return false;
    const char prefix[] = "hkdfguard-wrap-v1:";
    const size_t serviceLen = service.size();
    std::vector<uint8_t> info(prefix, prefix + sizeof(prefix) - 1);
    info.push_back(static_cast<uint8_t>(serviceLen & 0xFF));
    info.push_back(static_cast<uint8_t>(serviceLen >> 8));
    info.insert(info.end(), service.begin(), service.end());
    info.insert(info.end(), authenticated.begin(), authenticated.end());

    std::vector<uint8_t> prk, t1;
    if (!HmacSha512(salt, z, prk)) return false;
    std::vector<uint8_t> t1Input = info;
    t1Input.push_back(0x01);
    if (!HmacSha512(prk, t1Input, t1)) return false;
    aesKey.assign(t1.begin(), t1.begin() + 32);
    return true;
}

// Seals `dek` into a WrappedDekV1 payload with a given wrapping key, salt and
// nonce, independently of src/: AAD = the authenticated bytes, header
// (bytes 0..47: version, provider, reserved, KeyId, salt, dek_created_at) ||
// SHA-256(KEK X||Y) - the service is bound through the key, not the AAD -
// then the documented 140-byte layout. `providerType` must name the provider the KEK
// actually lives on (1 = TPM, 2 = Software KSP): unwrap routes by it, so a
// wrong value sends unwrap looking for the KEK on the wrong provider.
bool SealPayloadIndependently(const std::vector<uint8_t>& aesKey, const std::vector<uint8_t>& salt,
                              const std::vector<uint8_t>& nonceIn,
                              const std::vector<uint8_t>& kekPub, const std::vector<uint8_t>& dek,
                              uint8_t providerType, std::vector<uint8_t>& payload) {
    // CNG takes non-const input pointers; work on copies.
    std::vector<uint8_t> key = aesKey;
    std::vector<uint8_t> aad = IndependentAuthenticated(providerType, salt, kekPub);
    if (aad.empty()) return false;
    const std::vector<uint8_t> header(aad.begin(), aad.begin() + hkdfguard::kHeaderLen);
    const std::vector<uint8_t> fingerprint(aad.begin() + hkdfguard::kHeaderLen, aad.end());

    hkdfguard::ScopedBCryptAlg aes;
    hkdfguard::ScopedBCryptKey aesHandle;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(aes.put(), BCRYPT_AES_ALGORITHM, nullptr, 0)) ||
        !BCRYPT_SUCCESS(BCryptSetProperty(aes.get(), BCRYPT_CHAINING_MODE,
                                          reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0)) ||
        !BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(aes.get(), aesHandle.put(), nullptr, 0, key.data(), 32, 0))) {
        return false;
    }
    std::vector<uint8_t> nonce = nonceIn;
    std::vector<uint8_t> plaintext = dek;
    std::vector<uint8_t> ciphertext(32), tag(16);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info_gcm;
    BCRYPT_INIT_AUTH_MODE_INFO(info_gcm);
    info_gcm.pbNonce = nonce.data();
    info_gcm.cbNonce = 12;
    info_gcm.pbTag = tag.data();
    info_gcm.cbTag = 16;
    info_gcm.pbAuthData = aad.data();
    info_gcm.cbAuthData = static_cast<ULONG>(aad.size());
    ULONG written = 0;
    if (!BCRYPT_SUCCESS(BCryptEncrypt(aesHandle.get(), plaintext.data(), 32, &info_gcm, nullptr, 0, ciphertext.data(), 32,
                                      &written, 0)) ||
        written != 32) {
        return false;
    }

    payload = header; // the same header bytes the AAD covers
    payload.insert(payload.end(), nonce.begin(), nonce.end());
    payload.insert(payload.end(), ciphertext.begin(), ciphertext.end());
    payload.insert(payload.end(), tag.begin(), tag.end());
    payload.insert(payload.end(), fingerprint.begin(), fingerprint.end());
    return payload.size() == HKDFGUARD_WRAPPED_MAX_LEN;
}

// The golden payload, built entirely from the constants above.
bool BuildGoldenPayloadIndependently(std::vector<uint8_t>& payload) {
    std::vector<uint8_t> salt = FromHex(kGoldenSalt);
    std::vector<uint8_t> point = FromHex(kGoldenPointX), pointY = FromHex(kGoldenPointY);
    point.insert(point.end(), pointY.begin(), pointY.end());
    std::vector<uint8_t> kekPub = FromHex(kGoldenKekX), kekY = FromHex(kGoldenKekY);
    kekPub.insert(kekPub.end(), kekY.begin(), kekY.end());
    std::vector<uint8_t> kekD = FromHex(kGoldenKekD);
    std::vector<uint8_t> aesKey;
    // The golden KEK is imported on the Software KSP.
    return IndependentWrappingKey(salt, point, kekPub, &kekD, kGoldenService, hkdfguard::kProviderTypeSoftware, aesKey) &&
           SealPayloadIndependently(aesKey, salt, FromHex(kGoldenNonce), kekPub, MakeDek(),
                                    hkdfguard::kProviderTypeSoftware, payload);
}

// Persists the golden KEK on the Software KSP as a machine key under the
// name the library would use for kGoldenService, non-exportable, usable for
// key agreement - so the shipped DLL's unwrap can find and use it.
bool ImportGoldenKek() {
    std::vector<uint8_t> blob = EccPrivateBlob(kGoldenKekX, kGoldenKekY, kGoldenKekD);
    std::wstring name = KekNameFor(kGoldenServiceWide);
    NCryptBuffer nameBuffer{};
    nameBuffer.BufferType = NCRYPTBUFFER_PKCS_KEY_NAME;
    nameBuffer.cbBuffer = static_cast<ULONG>((name.size() + 1) * sizeof(wchar_t));
    nameBuffer.pvBuffer = const_cast<wchar_t*>(name.c_str());
    NCryptBufferDesc params{};
    params.ulVersion = NCRYPTBUFFER_VERSION;
    params.cBuffers = 1;
    params.pBuffers = &nameBuffer;

    NCRYPT_PROV_HANDLE prov = 0;
    if (NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS) return false;
    NCRYPT_KEY_HANDLE key = 0;
    bool ok = NCryptImportKey(prov, 0, BCRYPT_ECCPRIVATE_BLOB, &params, &key, blob.data(),
                              static_cast<DWORD>(blob.size()),
                              NCRYPT_MACHINE_KEY_FLAG | NCRYPT_DO_NOT_FINALIZE_FLAG | NCRYPT_SILENT_FLAG) == ERROR_SUCCESS;
    if (ok) {
        DWORD exportPolicy = 0;
        ok = NCryptSetProperty(key, NCRYPT_EXPORT_POLICY_PROPERTY, reinterpret_cast<PBYTE>(&exportPolicy),
                               sizeof(exportPolicy), 0) == ERROR_SUCCESS;
    }
    if (ok) {
        DWORD usage = NCRYPT_ALLOW_KEY_AGREEMENT_FLAG;
        // Best-effort, as in kek_store.cpp: some TPM KSPs refuse it.
        (void)NCryptSetProperty(key, NCRYPT_KEY_USAGE_PROPERTY, reinterpret_cast<PBYTE>(&usage), sizeof(usage), 0);
        ok = NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG) == ERROR_SUCCESS;
    }
    if (key) NCryptFreeObject(key);
    NCryptFreeObject(prov);
    SecureZeroMemory(blob.data(), blob.size());
    return ok;
}

// C6262 (stack use over 16 KB): RunTests() runs every section in sequence
// and its locals add up to ~22 KB, well inside the default 1 MB stack.
#pragma warning(suppress : 6262)
int RunTests() {
    g_elevated = IsElevated();
    std::vector<uint8_t> dek = MakeDek();
    int32_t rc = 0;

    // Everything here tests payload version 1 (the ECDH construction), which
    // HkdfGuard.dll uses only while ClassicalMode is 1 - so the run pins it
    // there (elevated; restored at exit), whatever this machine has set.
    // Version 2 is test_v2_kek's.
    ScopedMachinePolicyDword classical_mode(L"ClassicalMode", 1);
    if (g_elevated && !classical_mode.active()) {
        std::printf("[WARN] could not pin ClassicalMode to 1 for this run\n");
    }
    // Key files live under TestKeyRoot(): this binary's copy of the library
    // is told so directly; HkdfGuard.dll, through KeyRootPaths (elevated).
    hkdfguard::SetTestKeyFileRootsOverride(std::vector<std::wstring>{TestKeyRoot()});
    const ScopedTestKeyRoots key_roots(g_elevated);

    // ---- -2. The AuditUnwrapSuccess switch: only an explicit REG_DWORD 0 ----
    //           turns the unwrap-success event off; absent, non-zero, wrong
    //           type, or unreadable all keep it on. Tested on the pure rule
    //           (no registry I/O), since setting the real HKLM policy value
    //           would change this machine's configuration.
    Check(hkdfguard::ParseAuditUnwrapSuccess(false, 0, 0), "AuditUnwrapSuccess absent: unwrap auditing on");
    Check(!hkdfguard::ParseAuditUnwrapSuccess(true, REG_DWORD, 0), "AuditUnwrapSuccess REG_DWORD 0: unwrap auditing off");
    Check(hkdfguard::ParseAuditUnwrapSuccess(true, REG_DWORD, 1), "AuditUnwrapSuccess REG_DWORD 1: unwrap auditing on");
    Check(hkdfguard::ParseAuditUnwrapSuccess(true, REG_DWORD, 7), "AuditUnwrapSuccess any other non-zero DWORD: unwrap auditing on");
    Check(hkdfguard::ParseAuditUnwrapSuccess(true, REG_SZ, 0), "AuditUnwrapSuccess of the wrong type (even \"0\"): unwrap auditing stays on");
    Check(hkdfguard::ParseAuditUnwrapSuccess(true, REG_QWORD, 0), "AuditUnwrapSuccess REG_QWORD 0: unwrap auditing stays on");
    // The real registry read must agree with "absent" on a machine where the
    // policy isn't set - true on this test machine unless someone set it.
    std::printf("    (this machine's effective AuditUnwrapSuccess: %s)\n",
                hkdfguard::LoadAuditUnwrapSuccess() ? "on" : "off");

    // ---- -2b. The SecurityModel rule: absent is production; only an exact ----
    //           REG_DWORD 0 or 1 picks a model, anything else fails closed.
    {
        using hkdfguard::ParseSecurityModel;
        using hkdfguard::SecurityModel;
        Check(ParseSecurityModel(false, 0, 0) == SecurityModel::Production, "SecurityModel absent: production");
        Check(ParseSecurityModel(true, REG_DWORD, 0) == SecurityModel::Production, "SecurityModel REG_DWORD 0: production");
        Check(ParseSecurityModel(true, REG_DWORD, 1) == SecurityModel::Developer, "SecurityModel REG_DWORD 1: developer");
        Check(ParseSecurityModel(true, REG_DWORD, 2) == SecurityModel::Invalid, "SecurityModel REG_DWORD 2: invalid, not a default");
        Check(ParseSecurityModel(true, REG_SZ, 1) == SecurityModel::Invalid, "SecurityModel of the wrong type (even \"1\"): invalid");
        Check(ParseSecurityModel(true, REG_QWORD, 0) == SecurityModel::Invalid, "SecurityModel REG_QWORD 0: invalid");
    }

    // ---- -2c. The KeyStoragePolicy rule: only a missing value gets the ----
    //           PreferTpm default; anything present but not a readable
    //           REG_DWORD 0/1/2 fails closed.
    {
        using hkdfguard::KeyStoragePolicy;
        using hkdfguard::ParseKeyStoragePolicy;
        Check(ParseKeyStoragePolicy(false, false, 0, 0) == KeyStoragePolicy::PreferTpm, "KeyStoragePolicy absent: PreferTpm");
        Check(ParseKeyStoragePolicy(true, true, REG_DWORD, 1) == KeyStoragePolicy::RequireTpm, "KeyStoragePolicy REG_DWORD 1: RequireTpm");
        Check(ParseKeyStoragePolicy(true, true, REG_DWORD, 2) == KeyStoragePolicy::SoftwareOnly, "KeyStoragePolicy REG_DWORD 2: SoftwareOnly");
        Check(ParseKeyStoragePolicy(true, true, REG_DWORD, 3) == KeyStoragePolicy::Invalid, "KeyStoragePolicy REG_DWORD 3: invalid");
        Check(ParseKeyStoragePolicy(true, false, REG_QWORD, 0) == KeyStoragePolicy::Invalid,
              "KeyStoragePolicy present but too big for a DWORD (a REG_QWORD): invalid, not the default");
        Check(ParseKeyStoragePolicy(true, false, REG_SZ, 0) == KeyStoragePolicy::Invalid,
              "KeyStoragePolicy present but unreadable as a DWORD (a long REG_SZ): invalid, not the default");
        Check(ParseKeyStoragePolicy(true, true, REG_SZ, 1) == KeyStoragePolicy::Invalid, "KeyStoragePolicy of the wrong type: invalid");

        // The policy key itself: only "not found" is unconfigured; a key that
        // exists but can't be opened may hold RequireTpm, so it fails closed.
        using hkdfguard::KeyStoragePolicyForUnopenedKey;
        Check(KeyStoragePolicyForUnopenedKey(ERROR_FILE_NOT_FOUND) == KeyStoragePolicy::PreferTpm, "Policy key absent: PreferTpm");
        Check(KeyStoragePolicyForUnopenedKey(ERROR_PATH_NOT_FOUND) == KeyStoragePolicy::PreferTpm, "Policy key's parent absent: PreferTpm");
        Check(KeyStoragePolicyForUnopenedKey(ERROR_ACCESS_DENIED) == KeyStoragePolicy::Invalid,
              "Policy key present but unreadable (access denied): invalid, not the default");
        Check(KeyStoragePolicyForUnopenedKey(ERROR_BADKEY) == KeyStoragePolicy::Invalid, "Policy key failing to open any other way: invalid");
    }

    // ---- -2d. Which drive letters count as local: the drive letter's ----
    //           target must be a bare local volume device - checked by name,
    //           case-insensitively, with no path after it - and a drive
    //           letter redefined to point at the network is refused without
    //           anything being opened.
    {
        using hkdfguard_nofollow::IsLocalVolumeDeviceTarget;
        Check(IsLocalVolumeDeviceTarget(L"\\Device\\HarddiskVolume3"), "drive target: \\Device\\HarddiskVolume3 is a local volume");
        Check(IsLocalVolumeDeviceTarget(L"\\device\\harddiskvolume3"), "drive target: the device prefix is matched case-insensitively");
        Check(!IsLocalVolumeDeviceTarget(L"\\Device\\Mup\\server\\share"), "drive target: \\Device\\Mup\\server\\share is refused");
        Check(!IsLocalVolumeDeviceTarget(L"\\device\\mup\\server\\share"), "drive target: ...in any case");
        Check(!IsLocalVolumeDeviceTarget(L"\\Device\\MUP"), "drive target: a bare \\Device\\MUP is refused");
        Check(!IsLocalVolumeDeviceTarget(L"\\Device\\LanmanRedirector\\;Z:0000\\server\\share"), "drive target: a mapped drive is refused");
        Check(!IsLocalVolumeDeviceTarget(L"\\Device\\HarddiskVolume3\\Windows"), "drive target: a device with a path after it is refused");
        Check(!IsLocalVolumeDeviceTarget(L"\\??\\C:\\folder"), "drive target: a SUBST target is refused");
        Check(!IsLocalVolumeDeviceTarget(L"\\Device\\RdpDr"), "drive target: a redirected Remote Desktop drive is refused");

        // End to end: a free drive letter defined for this session with a
        // raw target. Redefining a letter for one's own session needs no
        // privilege - it's exactly what another process in the same logon
        // session could do. QueryDosDevice is all that's asked, so a
        // network target is refused without contacting it.
        DWORD drives = GetLogicalDrives();
        wchar_t letter = 0;
        for (wchar_t c = L'Z'; c >= L'D'; --c) {
            if (!(drives & (1u << (c - L'A')))) { letter = c; break; }
        }
        wchar_t windows_dir[MAX_PATH + 1] = {};
        const UINT windows_len = GetSystemWindowsDirectoryW(windows_dir, MAX_PATH + 1);
        const std::wstring system_drive = windows_len >= 2 ? std::wstring(windows_dir, 2) : std::wstring(L"C:");
        wchar_t system_target[1024] = {};
        if (letter == 0 || QueryDosDeviceW(system_drive.c_str(), system_target, ARRAYSIZE(system_target)) == 0) {
            Skip("drive letters redefined to a network or local target (no free letter, or the system drive's target is unreadable)");
        } else {
            const std::wstring device = std::wstring(1, letter) + L":";
            const std::wstring path = device + L"\\hkdfguard\\key.bin";
            // "\Device\MUP\..." must be refused: the "\Device\Mup" match is
            // case-insensitive.
            if (DefineDosDeviceW(DDD_RAW_TARGET_PATH, device.c_str(), L"\\Device\\MUP\\localhost\\c$")) {
                Check(!hkdfguard_nofollow::IsLocalDrivePath(path),
                      "a drive letter redefined to \\Device\\MUP\\... is not a local drive");
                DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE, device.c_str(),
                                 L"\\Device\\MUP\\localhost\\c$");
            } else {
                Check(false, "test setup: redefine a free drive letter to a network target");
            }
            if (DefineDosDeviceW(DDD_RAW_TARGET_PATH, device.c_str(), system_target)) {
                Check(hkdfguard_nofollow::IsLocalDrivePath(path),
                      "a drive letter defined with the system drive's own volume device is a local drive");
                DefineDosDeviceW(DDD_RAW_TARGET_PATH | DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE, device.c_str(),
                                 system_target);
            } else {
                Check(false, "test setup: define a free drive letter to the system volume");
            }
        }
    }

#ifdef _MSC_VER
    // ---- -1. The DLL carries the event log message table. ----
    // The MSI registers HkdfGuard.dll as the event source's
    // EventMessageFile, so Event Viewer renders each event by looking its ID
    // up in the DLL's message table. Missing IDs would show as "the
    // description for Event ID ... cannot be found". Checked against the
    // DLL this test actually loaded (it links against it), for every ID
    // event_log.cpp writes. Needs no elevation and no KEK. MSVC builds
    // only: other toolchains don't compile the message table at all.
    {
        HMODULE dll = GetModuleHandleW(L"HkdfGuard.dll");
        Check(dll != nullptr, "the HkdfGuard DLL is loaded in this test process");
        // 1004 is written by hkdfguard.exe retire, not event_log.cpp, but
        // renders from the same table.
        const DWORD ids[] = {1000, 1001, 1002, 1003, 1004, 1005, 2000, 2002, 2003, 2004, 2005, 2006, 2007};
        bool allPresent = dll != nullptr;
        for (DWORD id : ids) {
            if (dll == nullptr) break;
            // With FORMAT_MESSAGE_ARGUMENT_ARRAY the last parameter is
            // really an array of insertion pointers, typed as va_list*.
            DWORD_PTR args[1] = {reinterpret_cast<DWORD_PTR>(L"probe-text")};
            wchar_t text[64] = {};
            DWORD n = FormatMessageW(
                FORMAT_MESSAGE_FROM_HMODULE | FORMAT_MESSAGE_ARGUMENT_ARRAY, dll, id,
                MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), text, 64,
                reinterpret_cast<va_list *>(args));
            if (n == 0 || std::wcsncmp(text, L"probe-text", 10) != 0) {
                std::printf("    (event ID %lu: FormatMessage returned %lu, error %lu)\n", id, n, GetLastError());
                allPresent = false;
            }
        }
        Check(allPresent, "the DLL's message table renders every event ID event_log.cpp writes");
    }
#endif

    // ---- 0. hkdfguard_kek_exists / hkdfguard_create_kek lifecycle. ----
    // kServiceLifecycle has never been used before this point in the test,
    // so kek_exists is expected to genuinely report "not found" here, not
    // just "didn't error."
    int32_t lifecycle_exists = -1;
    rc = hkdfguard_kek_exists(kServiceLifecycle, &lifecycle_exists);
    Check(rc == HKDFGUARD_OK, "kek_exists succeeds for a service with no KEK yet");
    Check(lifecycle_exists == 0, "kek_exists reports false before the KEK is created");

    rc = hkdfguard_create_kek(kServiceLifecycle);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "create_kek provisions a new KEK");

    lifecycle_exists = -1;
    rc = hkdfguard_kek_exists(kServiceLifecycle, &lifecycle_exists);
    Check(rc == HKDFGUARD_OK, "kek_exists succeeds after the KEK is created");
    CheckNeedsElevation(lifecycle_exists == 1, "kek_exists reports true after the KEK is created");

    // create_kek is safe to call again for an already-provisioned service:
    // it verifies rather than failing or re-creating.
    rc = hkdfguard_create_kek(kServiceLifecycle);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "create_kek is idempotent for an already-provisioned service");

    // wrap now succeeds, since create_kek has provisioned the KEK it needs.
    std::vector<uint8_t> lifecycle_wrapped(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t lifecycle_wrapped_len = static_cast<int32_t>(lifecycle_wrapped.size());
    rc = hkdfguard_wrap_dek(
        kServiceLifecycle, dek.data(), static_cast<int32_t>(dek.size()), lifecycle_wrapped.data(),
        &lifecycle_wrapped_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "wrap succeeds once create_kek has provisioned the KEK");
    const bool lifecycle_wrap_ok = (rc == HKDFGUARD_OK);

    // ---- 0b. wrap fails outright for a service with no KEK - wrap never ----
    //          creates one implicitly (only create_kek does).
    std::vector<uint8_t> no_kek_scratch(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t no_kek_scratch_len = static_cast<int32_t>(no_kek_scratch.size());
    rc = hkdfguard_wrap_dek(
        kServiceNoKek, dek.data(), static_cast<int32_t>(dek.size()), no_kek_scratch.data(), &no_kek_scratch_len);
    Check(rc == HKDFGUARD_ERR_KEK_NOT_FOUND, "wrap fails with KEK_NOT_FOUND when no KEK has been provisioned for the service");

    // ---- 0b2. hkdfguard_kek_fingerprint: the buffer contract every other ----
    //           function follows, and the value is the one stamped into
    //           every payload (bytes 108..139).
    {
        uint8_t fp[HKDFGUARD_KEK_FINGERPRINT_LEN] = {};
        int32_t fp_len = 0;
        rc = hkdfguard_kek_fingerprint(kServiceLifecycle, nullptr, &fp_len);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && fp_len == HKDFGUARD_KEK_FINGERPRINT_LEN,
              "kek_fingerprint size probe reports the required size");

        fp_len = 8;
        rc = hkdfguard_kek_fingerprint(kServiceLifecycle, nullptr, &fp_len);
        Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT && fp_len == 8,
              "kek_fingerprint rejects a NULL buffer with a positive capacity, leaving out_len unchanged");

        rc = hkdfguard_kek_fingerprint(kServiceLifecycle, fp, nullptr);
        Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "kek_fingerprint rejects a NULL out_len");

        fp_len = -1;
        rc = hkdfguard_kek_fingerprint(kServiceLifecycle, fp, &fp_len);
        Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "kek_fingerprint rejects a negative capacity");

        fp_len = 0;
        rc = hkdfguard_kek_fingerprint("..bad", nullptr, &fp_len);
        Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME && fp_len == 0,
              "kek_fingerprint reports an invalid service name before a too-small buffer");

        fp_len = static_cast<int32_t>(sizeof(fp));
        rc = hkdfguard_kek_fingerprint(kServiceNoKek, fp, &fp_len);
        Check(rc == HKDFGUARD_ERR_KEK_NOT_FOUND && std::cmp_equal(fp_len, sizeof(fp)),
              "kek_fingerprint reports KEK_NOT_FOUND for an unprovisioned service, out_len unchanged");

        if (lifecycle_wrap_ok) {
            fp_len = static_cast<int32_t>(sizeof(fp));
            rc = hkdfguard_kek_fingerprint(kServiceLifecycle, fp, &fp_len);
            Check(rc == HKDFGUARD_OK && fp_len == HKDFGUARD_KEK_FINGERPRINT_LEN, "kek_fingerprint succeeds for a provisioned service");
            Check(std::memcmp(fp, lifecycle_wrapped.data() + hkdfguard::kFingerprintOffset, sizeof(fp)) == 0,
                  "kek_fingerprint equals the fingerprint embedded in a payload wrapped under that KEK");

            uint8_t upper_fp[HKDFGUARD_KEK_FINGERPRINT_LEN] = {};
            int32_t upper_len = static_cast<int32_t>(sizeof(upper_fp));
            rc = hkdfguard_kek_fingerprint("HKDFGUARDWIN.TEST.LIFECYCLE", upper_fp, &upper_len);
            Check(rc == HKDFGUARD_OK && std::memcmp(fp, upper_fp, sizeof(fp)) == 0,
                  "kek_fingerprint is case-insensitive in the service name, like every other call");
        } else {
            Skip("kek_fingerprint against a provisioned KEK (the lifecycle wrap did not succeed)");
        }
    }

    // ---- 0b3. hkdfguard_security_model: arguments, and agreement with the ----
    //           registry rule. An elevated administrator's files are owned
    //           by Administrators, which every model trusts.
    {
        int model = -1, may_write = -1;
        Check(hkdfguard_security_model(nullptr, &may_write) == HKDFGUARD_ERR_INVALID_ARGUMENT && may_write == -1,
              "security_model rejects a NULL out_model, leaving the other output unchanged");
        Check(hkdfguard_security_model(&model, nullptr) == HKDFGUARD_ERR_INVALID_ARGUMENT && model == -1,
              "security_model rejects a NULL out_may_write_key_files, leaving the other output unchanged");
        const hkdfguard::SecurityModel machine = hkdfguard::LoadSecurityModel();
        SecurityModelState st = QuerySecurityModel();
        if (machine == hkdfguard::SecurityModel::Invalid) {
            Check(st.rc == HKDFGUARD_ERR_POLICY_INVALID, "security_model reports this machine's invalid SecurityModel as POLICY_INVALID");
        } else {
            const int want = machine == hkdfguard::SecurityModel::Developer ? HKDFGUARD_SECURITY_MODEL_DEVELOPER
                                                                            : HKDFGUARD_SECURITY_MODEL_PRODUCTION;
            Check(st.rc == HKDFGUARD_OK && st.model == want, "security_model reports the model the registry sets");
            std::printf("    (this machine: %s model, this process %s write key files)\n",
                        st.model == HKDFGUARD_SECURITY_MODEL_DEVELOPER ? "developer" : "production",
                        st.may_write == 1 ? "may" : "may not");
            if (IsElevated()) {
                Check(st.may_write == 1, "an elevated administrator may write key files under either model");
            }

            // hkdfguard_key_file_principal_trusted: the same rule, per SID.
            int trusted = -1;
            Check(hkdfguard_key_file_principal_trusted(nullptr, &trusted) == HKDFGUARD_ERR_INVALID_ARGUMENT && trusted == -1,
                  "key_file_principal_trusted rejects a NULL SID");
            Check(hkdfguard_key_file_principal_trusted("S-1-5-18", nullptr) == HKDFGUARD_ERR_INVALID_ARGUMENT,
                  "key_file_principal_trusted rejects a NULL out_trusted");
            Check(hkdfguard_key_file_principal_trusted("not a SID", &trusted) == HKDFGUARD_ERR_INVALID_ARGUMENT && trusted == -1,
                  "key_file_principal_trusted rejects a string that isn't a SID, leaving the output unchanged");
            Check(hkdfguard_key_file_principal_trusted("S-1-5-18", &trusted) == HKDFGUARD_OK && trusted == 1,
                  "key_file_principal_trusted: SYSTEM is trusted under every model");
            Check(hkdfguard_key_file_principal_trusted("S-1-5-32-544", &trusted) == HKDFGUARD_OK && trusted == 1,
                  "key_file_principal_trusted: Administrators is trusted under every model");
            Check(hkdfguard_key_file_principal_trusted("S-1-1-0", &trusted) == HKDFGUARD_OK && trusted == 0,
                  "key_file_principal_trusted: Everyone is not trusted");
            trusted = -1;
            Check(hkdfguard_key_file_principal_trusted("BA", &trusted) == HKDFGUARD_ERR_INVALID_ARGUMENT && trusted == -1,
                  "key_file_principal_trusted: an SDDL alias (\"BA\") is refused; only the S-1-... form is a SID");
            Check(hkdfguard_key_file_principal_trusted("s-1-5-18", &trusted) == HKDFGUARD_OK && trusted == 1,
                  "key_file_principal_trusted: a lowercase \"s-\" SID is still a SID");
        }
    }

    // ---- 0c. kek_exists / create_kek argument validation. ----
    rc = hkdfguard_kek_exists(nullptr, &lifecycle_exists);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "kek_exists rejects null service");

    rc = hkdfguard_kek_exists(kServiceLifecycle, nullptr);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "kek_exists rejects null out_exists");

    rc = hkdfguard_kek_exists("", &lifecycle_exists);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "kek_exists rejects empty service");

    rc = hkdfguard_create_kek(nullptr);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "create_kek rejects null service");

    // ---- 0c2. Setup calls are deliberately slow and serialized. ----
    // The DLL reads the floor from HKLM\...\SetupMinDelayMs like any
    // deployment, so the expected value is read the same way (1000 ms when
    // the value is absent). The value-to-setting rule is checked first,
    // without the registry.
    {
        using hkdfguard::ParseSetupMinDelayMs;
        Check(ParseSetupMinDelayMs(false, 0, 0) == 1000, "SetupMinDelayMs: absent means 1000 ms");
        Check(ParseSetupMinDelayMs(true, REG_DWORD, 0) == 0, "SetupMinDelayMs: 0 disables the floor");
        Check(ParseSetupMinDelayMs(true, REG_DWORD, 250) == 250, "SetupMinDelayMs: an in-range DWORD is used as is");
        Check(ParseSetupMinDelayMs(true, REG_DWORD, 60000) == 60000, "SetupMinDelayMs: 60000 is the largest honored");
        Check(ParseSetupMinDelayMs(true, REG_DWORD, 60001) == 1000, "SetupMinDelayMs: above 60000 keeps the 1000 ms default");
        Check(ParseSetupMinDelayMs(true, REG_DWORD, 0xFFFFFFFFu) == 1000, "SetupMinDelayMs: 0xFFFFFFFF keeps the default");
        Check(ParseSetupMinDelayMs(true, REG_SZ, 0) == 1000, "SetupMinDelayMs: the wrong type keeps the default");
        Check(ParseSetupMinDelayMs(true, REG_QWORD, 5) == 1000, "SetupMinDelayMs: a QWORD keeps the default");

        const unsigned long floor_ms = hkdfguard::LoadSetupMinDelayMs();
        std::printf("    (setup floor on this machine: %lu ms)\n", floor_ms);
        auto elapsed_ms = [](auto&& call) {
            const auto start = std::chrono::steady_clock::now();
            call();
            return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start).count();
        };

        int32_t timed_exists = -1;
        long long t = elapsed_ms([&] { rc = hkdfguard_kek_exists(kServiceNoKek, &timed_exists); });
        Check(rc == HKDFGUARD_OK && timed_exists == 0, "kek_exists (timed) reports no KEK for an unprovisioned service");
        Check(std::cmp_greater_equal(t, floor_ms), "kek_exists takes at least the setup floor when there is no KEK");
        if (std::cmp_less(t, floor_ms)) std::printf("    (took %lld ms)\n", t);

        t = elapsed_ms([&] { rc = hkdfguard_kek_exists(kServiceLifecycle, &timed_exists); });
        Check(std::cmp_greater_equal(t, floor_ms), "kek_exists takes at least the setup floor whatever it finds");

        // Not elevated, a new KEK can't be created: KEK_ACCESS_DENIED. Elevated,
        // this is the idempotent verify of an existing KEK. Either way, the
        // floor applies to the outcome.
        t = elapsed_ms([&] { rc = hkdfguard_create_kek(kServiceLifecycle); });
        Check(std::cmp_greater_equal(t, floor_ms), "create_kek takes at least the setup floor, success or failure");

        if (floor_ms >= 200) {
            t = elapsed_ms([&] { rc = hkdfguard_kek_exists(nullptr, &timed_exists); });
            Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME && t < static_cast<long long>(floor_ms) / 2,
                  "an argument error returns immediately, without the setup floor");
            t = elapsed_ms([&] { rc = hkdfguard_create_kek("..bad"); });
            Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME && t < static_cast<long long>(floor_ms) / 2,
                  "an invalid service name returns immediately, without the setup floor");
            // wrap is the hot path and is never slowed.
            std::vector<uint8_t> fast(HKDFGUARD_WRAPPED_MAX_LEN);
            int32_t fast_len = static_cast<int32_t>(fast.size());
            t = elapsed_ms([&] {
                rc = hkdfguard_wrap_dek(kServiceNoKek, dek.data(), static_cast<int32_t>(dek.size()), fast.data(), &fast_len);
            });
            Check(rc == HKDFGUARD_ERR_KEK_NOT_FOUND && t < static_cast<long long>(floor_ms) / 2,
                  "wrap is not slowed by the setup floor (KEK_NOT_FOUND at once)");

            // Two threads at once: serialized, so together at least twice the floor.
            int32_t a_exists = -1, b_exists = -1;
            t = elapsed_ms([&] {
                std::thread a([&] { hkdfguard_kek_exists(kServiceNoKek, &a_exists); });
                std::thread b([&] { hkdfguard_kek_exists(kServiceLifecycle, &b_exists); });
                a.join();
                b.join();
            });
            Check(t >= 2 * static_cast<long long>(floor_ms), "concurrent setup calls run one at a time");
            if (t < 2 * static_cast<long long>(floor_ms)) std::printf("    (two concurrent calls took %lld ms)\n", t);
        } else {
            Skip("setup-floor fast paths and serialization (SetupMinDelayMs is below 200 ms on this machine)");
        }
    }

    // ---- 0d. Key-use group policy (HKLM\Software\Policies\HkdfGuard\ ----
    //          KeyUseGroups). Which principals may unwrap is machine policy,
    //          vetted before any key is created. Forced via the test-only
    //          override (see policy.h) so this doesn't depend on this
    //          machine's real registry. Every rejection below fires before
    //          the key store is touched, so these are meaningful even
    //          without elevation.
    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"Everyone"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects Everyone as a key-use group");

    // The same principal given as a SID string must be caught the same way -
    // the over-broad check is by SID, not by spelling.
    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"S-1-1-0"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects Everyone given as a SID string");

    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"Authenticated Users"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects Authenticated Users as a key-use group");

    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"Users"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects BUILTIN\\Users as a key-use group");

    // Broad well-known groups that are reported as SidTypeWellKnownGroup in
    // a domain IsHostLocalAccountDomain accepts, so only the over-broad
    // denylist can stop them. Each is checked by SID string, which works
    // whatever the display language of this machine.
    {
        struct BroadPrincipal {
            const wchar_t *sid;
            const char *label;
        };
        const BroadPrincipal broad[] = {
            {L"S-1-5-113", "create_kek rejects NT AUTHORITY\\Local account (S-1-5-113)"},
            {L"S-1-5-80-0", "create_kek rejects NT SERVICE\\ALL SERVICES (S-1-5-80-0)"},
            {L"S-1-5-15", "create_kek rejects NT AUTHORITY\\This Organization (S-1-5-15)"},
            {L"S-1-5-14", "create_kek rejects NT AUTHORITY\\REMOTE INTERACTIVE LOGON (S-1-5-14)"},
            {L"S-1-2-0", "create_kek rejects LOCAL (S-1-2-0)"},
            {L"S-1-2-1", "create_kek rejects CONSOLE LOGON (S-1-2-1)"},
            {L"S-1-5-13", "create_kek rejects NT AUTHORITY\\TERMINAL SERVER USER (S-1-5-13)"},
            {L"S-1-5-64-10", "create_kek rejects NT AUTHORITY\\NTLM Authentication (S-1-5-64-10)"},
            {L"S-1-5-64-14", "create_kek rejects NT AUTHORITY\\SChannel Authentication (S-1-5-64-14)"},
            {L"S-1-5-64-21", "create_kek rejects NT AUTHORITY\\Digest Authentication (S-1-5-64-21)"},
            {L"S-1-5-17", "create_kek rejects NT AUTHORITY\\IUSR, every anonymous IIS request (S-1-5-17)"},
            {L"S-1-5-32-568", "create_kek rejects BUILTIN\\IIS_IUSRS, every IIS application pool (S-1-5-32-568)"},
            {L"S-1-5-1", "create_kek rejects NT AUTHORITY\\DIALUP (S-1-5-1)"},
            {L"S-1-5-1000", "create_kek rejects NT AUTHORITY\\OTHER ORGANIZATION (S-1-5-1000)"},
            {L"S-1-5-64-36", "create_kek rejects NT AUTHORITY\\Cloud Account Authentication (S-1-5-64-36)"},
            {L"S-1-5-64-32", "create_kek rejects Microsoft account authentication (S-1-5-64-32)"},
            {L"S-1-18-3", "create_kek rejects Fresh public key identity (S-1-18-3)"},
            {L"S-1-18-4", "create_kek rejects Key trust identity (S-1-18-4)"},
            {L"S-1-18-5", "create_kek rejects Key property MFA (S-1-18-5)"},
            {L"S-1-18-6", "create_kek rejects Key property attestation (S-1-18-6)"},
        };
        for (const BroadPrincipal &p: broad) {
            hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{p.sid});
            Check(InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID, p.label);
        }
    }

    // IsOverBroadSid itself, for the SIDs remediation KEK-3 added: the two
    // asserted-identity groups (every domain-authenticated and every S4U
    // token), This Organization Certificate, and the domain-wide group RIDs
    // beyond 513. Checked directly, since a policy entry naming one may fail
    // as unresolvable before the over-broad check is reached; also what
    // VerifyExistingKeyAcl applies to an existing KEK's ACEs.
    {
        const auto over_broad = [](const wchar_t *text) {
            PSID sid = nullptr;
            if (!ConvertStringSidToSidW(text, &sid)) {
                return false;
            }
            const bool result = hkdfguard::IsOverBroadSid(sid);
            LocalFree(sid);
            return result;
        };
        Check(over_broad(L"S-1-18-1"), "IsOverBroadSid: Authentication authority asserted identity (S-1-18-1)");
        Check(over_broad(L"S-1-18-2"), "IsOverBroadSid: Service asserted identity (S-1-18-2)");
        Check(over_broad(L"S-1-5-65-1"), "IsOverBroadSid: This Organization Certificate (S-1-5-65-1)");
        Check(over_broad(L"S-1-5-21-1-2-3-513") && over_broad(L"S-1-5-21-1-2-3-514") &&
                  over_broad(L"S-1-5-21-1-2-3-515"),
              "IsOverBroadSid: any domain's Users, Guests and Computers (RIDs 513, 514, 515)");
        Check(over_broad(L"S-1-18-3") && over_broad(L"S-1-18-6") && over_broad(L"S-1-5-64-32"),
              "IsOverBroadSid: the key-trust identities (S-1-18-3 to -6) and Microsoft account authentication "
              "(S-1-5-64-32), each every account that logged on that way");
        Check(!over_broad(L"S-1-5-21-1-2-3-512") && !over_broad(L"S-1-5-21-1-2-3-1001") && !over_broad(L"S-1-18-7"),
              "IsOverBroadSid: Domain Admins, an ordinary group and an unlisted S-1-18 SID are not over-broad");
    }

    // A new KEK's DACL must be exactly what ApplyKeyAcl wrote, as the
    // provider stores it (remediation KEK-7). The two stored forms are the
    // ones test_v2_kek printed for a freshly created key: the Platform
    // Crypto Provider's ("D:PAI", FA and FR) and the Software KSP's ("D:",
    // the generic bits kept). Anything more is refused.
    {
        const hkdfguard::KekPrincipals principals = hkdfguard::ExpectedKekPrincipals({});
        const auto sid_text = [](const std::vector<BYTE> &sid) {
            wchar_t *text = nullptr;
            std::wstring out;
            if (ConvertSidToStringSidW(const_cast<BYTE *>(sid.data()), &text)) {
                out = text;
                LocalFree(text);
            }
            return out;
        };
        const auto dacl_text = [&](const wchar_t *prefix, const wchar_t *full_mask, const wchar_t *use_mask,
                                   const wchar_t *full_flags = L"") {
            std::wstring sddl = prefix;
            for (const auto &sid : principals.fullControl) {
                sddl += std::wstring(L"(A;") + full_flags + L";" + full_mask + L";;;" + sid_text(sid) + L")";
            }
            for (const auto &sid : principals.keyUse) {
                sddl += std::wstring(L"(A;;") + use_mask + L";;;" + sid_text(sid) + L")";
            }
            return sddl;
        };
        // HKDFGUARD_OK if VerifyKekDaclGrants accepts the DACL in `sddl`,
        // else the code it threw; 1 if the SDDL itself is bad.
        const auto verdict = [](const std::wstring &sddl) {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
                return 1;
            }
            BOOL present = FALSE;
            BOOL defaulted = FALSE;
            PACL dacl = nullptr;
            GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
            int code = HKDFGUARD_OK;
            try {
                hkdfguard::VerifyKekDaclGrants(dacl, {});
            } catch (const hkdfguard::HkdfGuardError &e) {
                code = e.code();
            }
            LocalFree(sd);
            return code;
        };
        const std::wstring pcp = dacl_text(L"D:PAI", L"FA", L"FR");
        const std::wstring ksp = dacl_text(L"D:", L"0xd01f01ff", L"0x80120089");
        Check(verdict(pcp) == HKDFGUARD_OK, "new KEK DACL: the Platform Crypto Provider's stored form is accepted");
        Check(verdict(ksp) == HKDFGUARD_OK, "new KEK DACL: the Software KSP's stored form is accepted");
        Check(verdict(ksp + L"(A;;0x80120089;;;S-1-5-21-1-2-3-1001)") == HKDFGUARD_ERR_PROVIDER_ERROR,
              "new KEK DACL: read access for a group the policy doesn't name is refused");
        Check(verdict(ksp + L"(D;;FA;;;S-1-5-21-1-2-3-1001)") == HKDFGUARD_ERR_PROVIDER_ERROR,
              "new KEK DACL: a deny entry is refused (a fresh key has none)");
        Check(verdict(dacl_text(L"D:", L"FA", L"FR", L"OICI")) == HKDFGUARD_ERR_PROVIDER_ERROR,
              "new KEK DACL: an inheritable entry is refused");
        Check(verdict(L"D:(A;;FA;;;SY)") == HKDFGUARD_ERR_PROVIDER_ERROR,
              "new KEK DACL: Administrators missing is refused");
        if (!principals.keyUse.empty()) {
            Check(verdict(dacl_text(L"D:", L"FA", L"0xc0120089")) == HKDFGUARD_ERR_PROVIDER_ERROR,
                  "new KEK DACL: a key-use group with write access is refused");
            Check(verdict(dacl_text(L"D:", L"FA", L"0x120189")) == HKDFGUARD_ERR_PROVIDER_ERROR,
                  "new KEK DACL: a key-use group with a specific write right is refused");
        } else {
            Skip("new KEK DACL: key-use masks (neither HkdfGuardUsers nor HkdfGuardDeployers exists here)");
        }
    }

    // The local SAM's "None" group (S-1-5-21-<machine>-513, "Domain Users"
    // on a domain): the primary group of every local account, so every local
    // user. It has no fixed SID and resolves as a real SidTypeGroup in this
    // machine's own domain, so neither the type check nor the host-local
    // check stops it - only the RID-513 shape check can. Named "None", it is
    // also the entry most likely to be typed in by mistake. The test first
    // confirms the name resolves to a group here (it won't on a domain
    // controller, whose SAM is the domain), so the rejection below is known
    // to come from the over-broad check and not from an unresolvable name.
    {
        DWORD sidSize = 0, domainSize = 0;
        SID_NAME_USE sidType = SidTypeUnknown;
        LookupAccountNameW(nullptr, L"None", nullptr, &sidSize, nullptr, &domainSize, &sidType);
        std::vector<BYTE> noneSid(sidSize);
        std::wstring noneDomain(domainSize, L'\0');
        const bool noneResolves =
                sidSize != 0 &&
                LookupAccountNameW(nullptr, L"None", noneSid.data(), &sidSize, noneDomain.data(), &domainSize,
                                   &sidType) &&
                sidType == SidTypeGroup;
        if (!noneResolves) {
            Skip("\"None\" does not resolve to a local group on this machine (domain controller?)");
        } else {
            hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"None"});
            Check(
                InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
                "create_kek rejects the local SAM's \"None\" group (RID 513) by name");

            // And as a SID string, so the check is known to be on the SID's
            // shape and not on the spelling.
            LPWSTR noneSidText = nullptr;
            if (ConvertSidToStringSidW(noneSid.data(), &noneSidText)) {
                hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{noneSidText});
                Check(
                    InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
                    "create_kek rejects the local SAM's \"None\" group (RID 513) given as a SID string");
                LocalFree(noneSidText);
            }
        }
    }

    // And by name, for the two most likely to be typed into a policy.
    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"NT AUTHORITY\\Local account"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects NT AUTHORITY\\Local account given by name");

    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"NT SERVICE\\ALL SERVICES"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects NT SERVICE\\ALL SERVICES given by name");

    // A user account - even a perfectly real one - is not a group.
    wchar_t current_user[256] = {};
    DWORD current_user_len = static_cast<DWORD>(sizeof(current_user) / sizeof(current_user[0]));
    if (GetUserNameW(current_user, &current_user_len)) {
        hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{current_user});
        Check(
            InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
            "create_kek rejects a user account as a key-use group");
    }

    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"hkdfguard.no.such.group.x"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects an unresolvable key-use group");

    // One bad entry anywhere in the list fails the whole call, even when
    // it's preceded by a good one.
    const std::wstring narrow_group = PickNarrowGroup();
    std::printf("    (narrow key-use group used by this run: %ls)\n", narrow_group.c_str());
    hkdfguard::SetTestKeyUseGroupsOverride(
        std::vector<std::wstring>{narrow_group, L"Everyone"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects a list containing one over-broad entry among valid ones");

    // None of the rejected attempts may have left a key behind.
    bool use_groups_exists_after_rejects = true;
    try {
        use_groups_exists_after_rejects = hkdfguard::KekExists(kServiceUseGroupsWide);
    } catch (...) {
        // best-effort: the flag keeps its failing default, so the Check below reports it.
    }
    Check(!use_groups_exists_after_rejects, "rejected key-use group policies create no KEK");

    // A legitimate, narrow, universally-present group - with stray
    // whitespace, which policy entries are trimmed of - is accepted and
    // granted, and the resulting KEK is usable through the public ABI.
    // Host-local only: which account domains the vetting treats as local.
    // This is where "domain groups do not apply" is decided, on the
    // ReferencedDomainName Windows reports for the resolved principal.
    wchar_t computer_name[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD computer_name_len = MAX_COMPUTERNAME_LENGTH + 1;
    Check(GetComputerNameW(computer_name, &computer_name_len) != FALSE, "test harness can read the local computer name");
    Check(hkdfguard::IsHostLocalAccountDomain(computer_name), "this machine's own computer name counts as host-local");
    Check(hkdfguard::IsHostLocalAccountDomain(L"BUILTIN"), "BUILTIN counts as host-local");
    Check(hkdfguard::IsHostLocalAccountDomain(L"nt authority"), "NT AUTHORITY counts as host-local (case-insensitive)");
    Check(hkdfguard::IsHostLocalAccountDomain(L"NT SERVICE"), "NT SERVICE counts as host-local");
    Check(!hkdfguard::IsHostLocalAccountDomain(L"CORP"), "a domain's name does not count as host-local");
    Check(!hkdfguard::IsHostLocalAccountDomain(L""), "the empty domain well-known SIDs report does not count as host-local");

    // A domain-qualified spelling of a local group must validate. Default
    // Windows keeps every built-in local group in the BUILTIN domain (the
    // machine's own SAM domain holds accounts, not groups), and Windows
    // does not resolve "COMPUTERNAME\<builtin alias>" at all - so BUILTIN
    // is the qualifier that actually exists for `narrow_group`.
    hkdfguard::SetTestKeyUseGroupsOverride(
        std::vector<std::wstring>{L"BUILTIN\\" + narrow_group});
    bool qualified_local_validates = false;
    try {
        hkdfguard::ValidateKeyUseGroups(hkdfguard::LoadKeyUseGroupsPolicy());
        qualified_local_validates = true;
    } catch (...) {
        // best-effort: the flag keeps its failing default, so the Check below reports it.
    }
    Check(qualified_local_validates, "a BUILTIN-qualified local group validates");

    // ...and a foreign-domain-qualified one must not. (On a machine that
    // isn't domain-joined this fails at resolution; on a joined one a real
    // domain group would resolve and then fail the host-local check - the
    // IsHostLocalAccountDomain checks above cover that branch directly.)
    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"NOSUCHDOMAIN\\Users"});
    Check(
        InternalCreateKekResult(kServiceUseGroupsWide) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
        "create_kek rejects a group qualified with a foreign domain");

    hkdfguard::SetTestKeyUseGroupsOverride(std::vector<std::wstring>{L"  " + narrow_group + L"  "});

    // Prove the entry is accepted by the vetting itself - trimmed, resolved,
    // a group, not over-broad - independently of whether this process can
    // actually create a key (which needs elevation). This is the check that
    // separates "the policy is fine" from "the environment can't provision".
    bool trimmed_entry_validates = false;
    try {
        hkdfguard::ValidateKeyUseGroups(hkdfguard::LoadKeyUseGroupsPolicy());
        trimmed_entry_validates = true;
    } catch (...) {
        // best-effort: the flag keeps its failing default, so the Check below reports it.
    }
    Check(trimmed_entry_validates, "key-use policy entry with surrounding whitespace is trimmed and validates as a real group");

    rc = InternalCreateKekResult(kServiceUseGroupsWide);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "create_kek accepts a real group from the key-use policy (whitespace trimmed)");
    if (rc != HKDFGUARD_OK) {
        // HKDFGUARD_ERR_KEK_ACCESS_DENIED (-13) here with the validation check
        // above passing means the environment couldn't provision (this
        // process isn't elevated - NCryptFinalizeKey is the call that
        // actually enforces that for a new machine-scoped key, see
        // kek_store.cpp's ThrowForNCryptFailure); HKDFGUARD_ERR_WIN_GROUP_INVALID
        // (-10) would mean the vetting inside ApplyKeyAcl disagreed with
        // ValidateKeyUseGroups - a real bug.
        std::printf("    (create_kek returned %d)\n", rc);
    }
    bool use_groups_service_created = (rc == HKDFGUARD_OK);
    hkdfguard::SetTestKeyUseGroupsOverride(std::nullopt);

    std::vector<uint8_t> use_groups_wrapped(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t use_groups_wrapped_len = static_cast<int32_t>(use_groups_wrapped.size());
    if (use_groups_service_created) {
        rc = hkdfguard_wrap_dek(
            kServiceUseGroups, dek.data(), static_cast<int32_t>(dek.size()), use_groups_wrapped.data(),
            &use_groups_wrapped_len);
        Check(rc == HKDFGUARD_OK, "wrap succeeds against the key-use-policy test service's newly-created KEK");
    }

    // ---- 1. Provision kService's KEK, then a basic wrap -> unwrap ----
    //         roundtrip.
    rc = hkdfguard_create_kek(kService);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "create_kek provisions kService's KEK");

    std::vector<uint8_t> wrapped(HKDFGUARD_WRAPPED_MAX_LEN);
    // In/out `out_len` (see hkdfguard.h): the buffer's capacity going in,
    // the real output length coming back.
    int32_t wrapped_len = static_cast<int32_t>(wrapped.size());

    rc = hkdfguard_wrap_dek(kService, dek.data(), static_cast<int32_t>(dek.size()), wrapped.data(), &wrapped_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "wrap succeeds");
    const bool primary_wrap_ok = (rc == HKDFGUARD_OK);
    Check(wrapped_len == HKDFGUARD_WRAPPED_MAX_LEN, "wrap produces fixed-size payload");

    // Byte offset 1 of the wrapped payload is ProviderType (see
    // wire_format.h's layout table), read straight from the bytes so the
    // check is on the actual wire output.
    uint8_t provider_type = wrapped[1];
    CheckNeedsElevation(provider_type == 1 || provider_type == 2, "provider type is TPM(1) or Software(2)");
    std::printf("    (provider_type = %d)\n", provider_type);

    std::vector<uint8_t> unwrapped(HKDFGUARD_DEK_LEN);
    int32_t unwrapped_len = static_cast<int32_t>(unwrapped.size());
    rc = hkdfguard_unwrap_dek(kService, wrapped.data(), wrapped_len, unwrapped.data(), &unwrapped_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "unwrap succeeds");
    Check(unwrapped_len == HKDFGUARD_DEK_LEN, "unwrap produces 32-byte DEK");
    CheckNeedsElevation(std::memcmp(dek.data(), unwrapped.data(), HKDFGUARD_DEK_LEN) == 0, "unwrapped DEK matches original");

    // ---- 1b. Service names are case-insensitive: a service name that only ----
    //          differs in case from kService resolves to the exact same KEK,
    //          and wrap/unwrap can mix casing freely across calls - not just
    //          "same KEK, but the derived key only matches if the casing
    //          happens to be identical too" (see hkdfguard.cpp's
    //          NormalizeService, which normalizes the HKDF info bytes as
    //          well as the KEK name).
    constexpr char kServiceMixedCase[] = "HkdfGuardWin.Test.SERVICE";

    int32_t mixed_case_exists = -1;
    rc = hkdfguard_kek_exists(kServiceMixedCase, &mixed_case_exists);
    Check(rc == HKDFGUARD_OK, "kek_exists succeeds for a differently-cased alias of an existing service");
    CheckNeedsElevation(mixed_case_exists == 1, "kek_exists reports true for a differently-cased alias of an existing service");

    rc = hkdfguard_create_kek(kServiceMixedCase);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "create_kek is idempotent for a differently-cased alias of an existing service");

    // Wrap using the mixed-case alias; it must reuse kService's existing KEK
    // (same provider), not provision a second, independent one.
    std::vector<uint8_t> wrapped_mixed_case(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t wrapped_mixed_case_len = static_cast<int32_t>(wrapped_mixed_case.size());
    rc = hkdfguard_wrap_dek(
        kServiceMixedCase, dek.data(), static_cast<int32_t>(dek.size()), wrapped_mixed_case.data(),
        &wrapped_mixed_case_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "wrap succeeds using a differently-cased alias of an existing service");
    Check(wrapped_mixed_case[1] == provider_type, "wrap via a differently-cased alias reuses the same provider/KEK");

    // Unwrap that payload using the original lowercase form.
    std::vector<uint8_t> unwrapped_via_lowercase(HKDFGUARD_DEK_LEN);
    int32_t unwrapped_via_lowercase_len = static_cast<int32_t>(unwrapped_via_lowercase.size());
    rc = hkdfguard_unwrap_dek(
        kService, wrapped_mixed_case.data(), wrapped_mixed_case_len, unwrapped_via_lowercase.data(),
        &unwrapped_via_lowercase_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "unwrap succeeds using the lowercase form of a payload wrapped via a mixed-case alias");
    CheckNeedsElevation(
        std::memcmp(dek.data(), unwrapped_via_lowercase.data(), HKDFGUARD_DEK_LEN) == 0,
        "unwrapped DEK matches original when wrap/unwrap use differently-cased service names");

    // And the reverse direction: unwrap `wrapped` (from check 1 above,
    // wrapped under the original lowercase kService) using the mixed-case
    // alias instead.
    std::vector<uint8_t> unwrapped_via_mixed_case(HKDFGUARD_DEK_LEN);
    int32_t unwrapped_via_mixed_case_len = static_cast<int32_t>(unwrapped_via_mixed_case.size());
    rc = hkdfguard_unwrap_dek(
        kServiceMixedCase, wrapped.data(), wrapped_len, unwrapped_via_mixed_case.data(),
        &unwrapped_via_mixed_case_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "unwrap succeeds using a mixed-case alias of the service a payload was wrapped under");
    CheckNeedsElevation(
        std::memcmp(dek.data(), unwrapped_via_mixed_case.data(), HKDFGUARD_DEK_LEN) == 0,
        "unwrapped DEK matches original when unwrap uses a differently-cased alias of the wrapping service");

    // ---- 2. Unwrapping the same payload again is idempotent: the payload ----
    //         isn't mutated/consumed by a successful unwrap, so a second,
    //         independent unwrap of the exact same bytes must succeed again
    //         and recover the identical DEK.
    std::vector<uint8_t> unwrapped_again(HKDFGUARD_DEK_LEN);
    int32_t unwrapped_again_len = static_cast<int32_t>(unwrapped_again.size());
    rc = hkdfguard_unwrap_dek(kService, wrapped.data(), wrapped_len, unwrapped_again.data(), &unwrapped_again_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "unwrapping the same payload a second time succeeds");
    CheckNeedsElevation(
        std::memcmp(dek.data(), unwrapped_again.data(), HKDFGUARD_DEK_LEN) == 0,
        "second unwrap of the same payload recovers the identical DEK");

    // ---- 3. Repeated wrap reuses the same (provider, KeyId). ----
    // KeyId is fixed for this format version, and provider selection should
    // be stable across calls rather than flip-flopping.
    std::vector<uint8_t> wrapped2(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t wrapped2_len = static_cast<int32_t>(wrapped2.size());
    rc = hkdfguard_wrap_dek(kService, dek.data(), static_cast<int32_t>(dek.size()), wrapped2.data(), &wrapped2_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "second wrap succeeds");
    Check(wrapped2[1] == provider_type, "second wrap reuses the same provider type");

    // ---- 4. hkdfguard_generate_and_wrap_dek: generates its own DEK, wraps
    //         it under the same KEK as the calls above, and never hands
    //         the plaintext back. ----
    std::vector<uint8_t> generated1(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t generated1_len = static_cast<int32_t>(generated1.size());
    rc = hkdfguard_generate_and_wrap_dek(kService, generated1.data(), &generated1_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "generate_and_wrap succeeds");
    Check(generated1_len == HKDFGUARD_WRAPPED_MAX_LEN, "generate_and_wrap produces fixed-size payload");
    Check(generated1[1] == provider_type, "generate_and_wrap reuses the same provider type");

    // Unwrapping it recovers a real 32-byte DEK - proving the payload
    // generate_and_wrap_dek produced is a genuine, independently unwrappable
    // WrappedDekV1, not just a plausible-looking buffer.
    std::vector<uint8_t> generated1_unwrapped(HKDFGUARD_DEK_LEN);
    int32_t generated1_unwrapped_len = static_cast<int32_t>(generated1_unwrapped.size());
    rc = hkdfguard_unwrap_dek(kService, generated1.data(), generated1_len, generated1_unwrapped.data(), &generated1_unwrapped_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "unwrap of a generate_and_wrap_dek payload succeeds");
    Check(generated1_unwrapped_len == HKDFGUARD_DEK_LEN, "unwrap of a generate_and_wrap_dek payload produces 32-byte DEK");

    // A second call generates an *independent* random DEK - not the fixed
    // MakeDek() test vector, and not a repeat of the first call's DEK. This
    // is the actual check that fresh randomness was sourced each time
    // (rather than e.g. an all-zero or otherwise fixed buffer slipping
    // through): with a 32-byte CSPRNG-sourced DEK, two calls producing the
    // same bytes is astronomically unlikely, so any match indicates a real
    // bug.
    std::vector<uint8_t> generated2(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t generated2_len = static_cast<int32_t>(generated2.size());
    rc = hkdfguard_generate_and_wrap_dek(kService, generated2.data(), &generated2_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "second generate_and_wrap succeeds");
    std::vector<uint8_t> generated2_unwrapped(HKDFGUARD_DEK_LEN);
    int32_t generated2_unwrapped_len = static_cast<int32_t>(generated2_unwrapped.size());
    rc = hkdfguard_unwrap_dek(kService, generated2.data(), generated2_len, generated2_unwrapped.data(), &generated2_unwrapped_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "unwrap of the second generate_and_wrap_dek payload succeeds");
    CheckNeedsElevation(
        std::memcmp(generated1_unwrapped.data(), generated2_unwrapped.data(), HKDFGUARD_DEK_LEN) != 0,
        "two generate_and_wrap_dek calls produce different DEKs");
    Check(
        std::memcmp(dek.data(), generated1_unwrapped.data(), HKDFGUARD_DEK_LEN) != 0,
        "generate_and_wrap_dek's DEK differs from the fixed test vector");

    // ---- 5. generate_and_wrap_dek argument validation. ----
    std::vector<uint8_t> gen_scratch(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t gen_scratch_len = static_cast<int32_t>(gen_scratch.size());
    rc = hkdfguard_generate_and_wrap_dek(nullptr, gen_scratch.data(), &gen_scratch_len);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "generate_and_wrap rejects null service");

    std::vector<uint8_t> gen_tiny_buf(HKDFGUARD_WRAPPED_MAX_LEN - 1);
    int32_t gen_tiny_buf_len = static_cast<int32_t>(gen_tiny_buf.size());
    rc = hkdfguard_generate_and_wrap_dek(kService, gen_tiny_buf.data(), &gen_tiny_buf_len);
    Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL, "generate_and_wrap rejects too-small output buffer");

    // ---- 6. Invalid dek_len. ----
    int32_t bad_len = 16;
    std::vector<uint8_t> scratch(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t scratch_len = static_cast<int32_t>(scratch.size());
    rc = hkdfguard_wrap_dek(kService, dek.data(), bad_len, scratch.data(), &scratch_len);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "wrap rejects wrong dek_len");

    // ---- 7. Buffer too small on wrap. ----
    // (Named `tiny_buf`/`tiny_out`, not `small`/`small_out`, because
    // <windows.h> - pulled in transitively through kek_store.h - #defines
    // the plain identifier `small` as a legacy MIDL type; using it as a
    // variable name here would fail to compile.)
    std::vector<uint8_t> tiny_buf(HKDFGUARD_WRAPPED_MAX_LEN - 1);
    int32_t tiny_buf_len = static_cast<int32_t>(tiny_buf.size());
    rc = hkdfguard_wrap_dek(kService, dek.data(), static_cast<int32_t>(dek.size()), tiny_buf.data(), &tiny_buf_len);
    Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL, "wrap rejects too-small output buffer");
    Check(tiny_buf_len == HKDFGUARD_WRAPPED_MAX_LEN, "wrap reports the required size through out_len on BUFFER_TOO_SMALL");

    // ---- 8. Buffer too small on unwrap. ----
    std::vector<uint8_t> tiny_out(HKDFGUARD_DEK_LEN - 1);
    int32_t tiny_out_len = static_cast<int32_t>(tiny_out.size());
    rc = hkdfguard_unwrap_dek(kService, wrapped.data(), wrapped_len, tiny_out.data(), &tiny_out_len);
    Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL, "unwrap rejects too-small output buffer");
    Check(tiny_out_len == HKDFGUARD_DEK_LEN, "unwrap reports the required size through out_len on BUFFER_TOO_SMALL");

    // ---- 9. Malformed payload (truncated). ----
    // Every byte of the payload but the last.
    std::vector<uint8_t> truncated(wrapped.begin(), wrapped.begin() + wrapped_len - 1);
    // Pre-filled with 0xAA (not 0) so the AllZero() check below proves the
    // library zeroed it.
    std::vector<uint8_t> out_for_malformed(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t malformed_out_len = static_cast<int32_t>(out_for_malformed.size());
    rc = hkdfguard_unwrap_dek(kService, truncated.data(), static_cast<int32_t>(truncated.size()),
                              out_for_malformed.data(), &malformed_out_len);
    Check(rc == HKDFGUARD_ERR_PAYLOAD_MALFORMED, "unwrap rejects truncated payload");
    Check(AllZero(out_for_malformed.data(), out_for_malformed.size()), "output buffer zeroed after malformed payload");

    // ---- 10. Corrupted ciphertext -> authentication failure, output zeroed. ----
    std::vector<uint8_t> corrupted = wrapped;
    // Flip every bit of one byte in the middle of the ciphertext. The
    // position comes from wire_format.h's offsets, never a literal, so a
    // layout change can't silently move it into a different field.
    corrupted[hkdfguard::kCiphertextOffset + hkdfguard::kCiphertextLen / 2] ^= 0xFF; // inside the ciphertext region
    std::vector<uint8_t> out_for_auth(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t auth_out_len = static_cast<int32_t>(out_for_auth.size());
    rc = hkdfguard_unwrap_dek(kService, corrupted.data(), static_cast<int32_t>(corrupted.size()),
                              out_for_auth.data(), &auth_out_len);
    CheckNeedsElevation(rc == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED, "unwrap rejects corrupted ciphertext");
    Check(AllZero(out_for_auth.data(), out_for_auth.size()), "output buffer zeroed after auth failure");

    // ---- 11. Corrupted tag -> authentication failure, output zeroed. ----
    std::vector<uint8_t> corrupted_tag = wrapped;
    corrupted_tag[hkdfguard::kTagOffset + hkdfguard::kTagLen - 1] ^= 0xFF; // last byte of the tag region
    std::vector<uint8_t> out_for_tag(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t tag_out_len = static_cast<int32_t>(out_for_tag.size());
    rc = hkdfguard_unwrap_dek(kService, corrupted_tag.data(), static_cast<int32_t>(corrupted_tag.size()),
                              out_for_tag.data(), &tag_out_len);
    CheckNeedsElevation(rc == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED, "unwrap rejects corrupted tag");
    Check(AllZero(out_for_tag.data(), out_for_tag.size()), "output buffer zeroed after tag failure");

    // ---- 11b. Corrupted KEK fingerprint -> KEK_FINGERPRINT_MISMATCH (not PAYLOAD_AUTH_FAILED), ----
    //           output zeroed. The fingerprint is checked against the opened
    //           KEK before any ECDH/decryption, so a payload that doesn't
    //           belong to this KEK is distinguishable from a tampered one.
    std::vector<uint8_t> corrupted_fingerprint = wrapped;
    corrupted_fingerprint[wrapped_len - 1] ^= 0xFF; // the payload's last byte is in the fingerprint
    std::vector<uint8_t> out_for_fingerprint(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t fingerprint_out_len = static_cast<int32_t>(out_for_fingerprint.size());
    rc = hkdfguard_unwrap_dek(
        kService, corrupted_fingerprint.data(), static_cast<int32_t>(corrupted_fingerprint.size()),
        out_for_fingerprint.data(), &fingerprint_out_len);
    CheckNeedsElevation(rc == HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH, "unwrap rejects a payload whose KEK fingerprint doesn't match as KEK_FINGERPRINT_MISMATCH");
    Check(AllZero(out_for_fingerprint.data(), out_for_fingerprint.size()), "output buffer zeroed after fingerprint mismatch");

    // ---- 11c. Non-zero reserved bytes -> malformed, output zeroed. ----
    std::vector<uint8_t> nonzero_reserved = wrapped;
    nonzero_reserved[hkdfguard::kReservedOffset + 1] = 0x01;
    std::vector<uint8_t> out_for_reserved(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t reserved_out_len = static_cast<int32_t>(out_for_reserved.size());
    rc = hkdfguard_unwrap_dek(
        kService, nonzero_reserved.data(), static_cast<int32_t>(nonzero_reserved.size()),
        out_for_reserved.data(), &reserved_out_len);
    CheckNeedsElevation(rc == HKDFGUARD_ERR_PAYLOAD_MALFORMED, "unwrap rejects non-zero reserved bytes");
    Check(AllZero(out_for_reserved.data(), out_for_reserved.size()), "output buffer zeroed after reserved-bytes failure");

    // ---- 12. Invalid service (null / empty) is rejected on wrap. ----
    // Both a null service (the null-pointer check) and an empty (but
    // non-null) one (the length check) are reported by hkdfguard.cpp's
    // ValidateAndConvertService as HKDFGUARD_ERR_INVALID_SERVICE_NAME, not
    // the generic HKDFGUARD_ERR_INVALID_ARGUMENT. See check 17 below for the
    // charset check that same function applies.
    int32_t null_service_out_len = static_cast<int32_t>(scratch.size());
    rc = hkdfguard_wrap_dek(nullptr, dek.data(), static_cast<int32_t>(dek.size()), scratch.data(), &null_service_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "wrap rejects null service");

    int32_t empty_service_out_len = static_cast<int32_t>(scratch.size());
    // Non-null but empty: exercises the length check, not the null check.
    rc = hkdfguard_wrap_dek("", dek.data(), static_cast<int32_t>(dek.size()), scratch.data(), &empty_service_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "wrap rejects empty service");

    // ---- 13. A different service gets its own independent KEK, and a ----
    //          payload wrapped under one service cannot be unwrapped under
    //          another.
    rc = hkdfguard_create_kek(kServiceOther);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "create_kek provisions kServiceOther's KEK");

    bool other_service_wrapped = false;
    std::vector<uint8_t> wrapped_other(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t wrapped_other_len = static_cast<int32_t>(wrapped_other.size());
    rc = hkdfguard_wrap_dek(kServiceOther, dek.data(), static_cast<int32_t>(dek.size()), wrapped_other.data(), &wrapped_other_len);
    CheckNeedsElevation(rc == HKDFGUARD_OK, "wrap with a different service succeeds");
    other_service_wrapped = (rc == HKDFGUARD_OK);

    std::vector<uint8_t> out_wrong_service(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t out_wrong_service_len = static_cast<int32_t>(out_wrong_service.size());
    rc = hkdfguard_unwrap_dek(kServiceOther, wrapped.data(), wrapped_len, out_wrong_service.data(), &out_wrong_service_len);
    // kServiceOther's own KEK now exists (created just above), so this
    // legitimately opens *that* KEK - whose fingerprint doesn't match the
    // payload's - and is rejected as KEK_FINGERPRINT_MISMATCH before any ECDH, rather
    // than failing to find a key at all (KEK_NOT_FOUND, the only other
    // correct outcome, if kServiceOther's KEK couldn't be created - e.g.
    // this process isn't elevated).
    CheckNeedsElevation(rc == HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH || rc == HKDFGUARD_ERR_KEK_NOT_FOUND, "unwrap with the wrong service fails with KEK_FINGERPRINT_MISMATCH");
    Check(AllZero(out_wrong_service.data(), out_wrong_service.size()), "output buffer zeroed after wrong-service failure");

    // ---- 14. Null-pointer argument validation, wrap side. ----
    // Each of dek/out/out_len is checked independently, with the other two
    // arguments otherwise valid, so a bug that only guards one of the three
    // pointers can't hide behind another argument also being invalid.
    int32_t null_arg_out_len = static_cast<int32_t>(scratch.size());
    rc = hkdfguard_wrap_dek(kService, nullptr, HKDFGUARD_DEK_LEN, scratch.data(), &null_arg_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "wrap rejects null dek");

    null_arg_out_len = static_cast<int32_t>(scratch.size());
    rc = hkdfguard_wrap_dek(kService, dek.data(), static_cast<int32_t>(dek.size()), nullptr, &null_arg_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "wrap rejects null out");

    rc = hkdfguard_wrap_dek(kService, dek.data(), static_cast<int32_t>(dek.size()), scratch.data(), nullptr);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "wrap rejects null out_len");

    // ---- 15. Negative dek_len is rejected the same way as any other wrong ----
    //          length (not just a too-small positive one) - a signed/unsigned
    //          confusion here could otherwise let a negative length slip past
    //          the `!= HKDFGUARD_DEK_LEN` check.
    int32_t neg_len_out_len = static_cast<int32_t>(scratch.size());
    rc = hkdfguard_wrap_dek(kService, dek.data(), -1, scratch.data(), &neg_len_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "wrap rejects negative dek_len");

    // ---- 16. Service name length boundary: exactly 128 bytes (the documented ----
    //          maximum) succeeds; 129 bytes fails. Uses its own dedicated
    //          service names so cleanup doesn't collide with the KEKs created
    //          above.
    const std::string service128(128, 'a');
    const std::string service129(129, 'a');

    rc = hkdfguard_create_kek(service128.c_str());
    CheckNeedsElevation(rc == HKDFGUARD_OK, "create_kek accepts a service name exactly at the 128-byte maximum");
    bool service128_created = (rc == HKDFGUARD_OK);

    std::vector<uint8_t> wrapped_128(HKDFGUARD_WRAPPED_MAX_LEN);
    int32_t wrapped_128_len = static_cast<int32_t>(wrapped_128.size());
    bool service128_wrapped = false;
    if (service128_created) {
        rc = hkdfguard_wrap_dek(
            service128.c_str(), dek.data(), static_cast<int32_t>(dek.size()), wrapped_128.data(), &wrapped_128_len);
        Check(rc == HKDFGUARD_OK, "wrap accepts a service name exactly at the 128-byte maximum");
        service128_wrapped = (rc == HKDFGUARD_OK);
    }

    int32_t service129_out_len = static_cast<int32_t>(scratch.size());
    rc = hkdfguard_wrap_dek(
        service129.c_str(), dek.data(), static_cast<int32_t>(dek.size()), scratch.data(), &service129_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "wrap rejects a service name one byte over the 128-byte maximum");

    // ---- 17. A service name outside the alphanumeric-or-'.' allowlist is ----
    //          rejected - including one that's otherwise perfectly valid
    //          UTF-8. hkdfguard.cpp's IsValidServiceChar charset check runs
    //          before the separate UTF-8-decoding step, and rejects any byte
    //          outside ASCII alphanumeric/'.', so both this check and check
    //          18 below exercise that charset rejection rather than the
    //          UTF-8-specific one.
    // 0x80 alone is a bare UTF-8 continuation byte with no preceding lead
    // byte - never valid at that position in any well-formed UTF-8 string,
    // and also simply not an allowed service-name character either way.
    const char kInvalidUtf8Service[] = "\x80\x80";
    int32_t invalid_utf8_out_len = static_cast<int32_t>(scratch.size());
    rc = hkdfguard_wrap_dek(
        kInvalidUtf8Service, dek.data(), static_cast<int32_t>(dek.size()), scratch.data(), &invalid_utf8_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "wrap rejects a service name that is not valid UTF-8");

    // ---- 18. A well-formed but non-ASCII UTF-8 service name is rejected. ----
    // UTF-8 bytes for U+00E9 (e-acute), U+65E5 (a CJK character), and
    // U+1F511 (the "key" emoji) - written as hex escapes, not literal source
    // characters, so this doesn't depend on the compiler's assumed
    // source-file encoding. Every one of these bytes has the high bit set,
    // so IsValidServiceChar rejects all of them, even though the sequence as
    // a whole is valid UTF-8 - proving the charset restriction is in fact
    // stricter than "valid UTF-8", not merely a rephrasing of it.
    constexpr char kNonAsciiService[] = "hkdfguardwin.test.\xC3\xA9\xE6\x97\xA5\xF0\x9F\x94\x91";
    int32_t non_ascii_out_len = static_cast<int32_t>(scratch.size());
    rc = hkdfguard_wrap_dek(
        kNonAsciiService, dek.data(), static_cast<int32_t>(dek.size()), scratch.data(), &non_ascii_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "wrap rejects a well-formed but non-ASCII UTF-8 service name");

    // ---- 18b. Dot rules: no leading '.', no "..". ----
    // Validation runs before any KEK is opened, so none of this needs
    // elevation. A single trailing '.' is legal: kek_exists must answer for
    // it (OK, not INVALID_SERVICE_NAME).
    for (const char *bad : {".", "..", "...", ".hidden", ".com.example", "..parent", "com..example",
                            "com.example..", "a...b"}) {
        const std::string label = std::string(" \"") + bad + "\"";
        int32_t dot_exists = -1;
        Check(hkdfguard_kek_exists(bad, &dot_exists) == HKDFGUARD_ERR_INVALID_SERVICE_NAME,
              ("kek_exists rejects" + label).c_str());
        Check(hkdfguard_create_kek(bad) == HKDFGUARD_ERR_INVALID_SERVICE_NAME,
              ("create_kek rejects" + label).c_str());
        int32_t dot_out_len = static_cast<int32_t>(scratch.size());
        Check(hkdfguard_wrap_dek(bad, dek.data(), static_cast<int32_t>(dek.size()), scratch.data(), &dot_out_len) ==
              HKDFGUARD_ERR_INVALID_SERVICE_NAME,
              ("wrap rejects" + label).c_str());
        std::vector<uint8_t> dot_wrapped(HKDFGUARD_WRAPPED_MAX_LEN, 0);
        std::vector<uint8_t> dot_unwrapped(HKDFGUARD_DEK_LEN, 0);
        int32_t dot_unwrap_len = static_cast<int32_t>(dot_unwrapped.size());
        Check(hkdfguard_unwrap_dek(bad, dot_wrapped.data(), static_cast<int32_t>(dot_wrapped.size()),
                                   dot_unwrapped.data(), &dot_unwrap_len) == HKDFGUARD_ERR_INVALID_SERVICE_NAME,
              ("unwrap rejects" + label).c_str());
    }
    {
        int32_t trailing_exists = -1;
        Check(hkdfguard_kek_exists("hkdfguardwin.test.trailing.", &trailing_exists) == HKDFGUARD_OK,
              "kek_exists accepts a single trailing '.'");
    }

    // ---- 19. Null-pointer argument validation, unwrap side. ----
    int32_t null_unwrap_out_len = static_cast<int32_t>(unwrapped.size());
    rc = hkdfguard_unwrap_dek(kService, wrapped.data(), wrapped_len, unwrapped.data(), nullptr);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "unwrap rejects null out_len");

    rc = hkdfguard_unwrap_dek(kService, wrapped.data(), wrapped_len, nullptr, &null_unwrap_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "unwrap rejects null out");

    null_unwrap_out_len = static_cast<int32_t>(unwrapped.size());
    rc = hkdfguard_unwrap_dek(kService, nullptr, wrapped_len, unwrapped.data(), &null_unwrap_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "unwrap rejects null wrapped");

    // ---- 20. Invalid service (null / empty) is rejected on the unwrap side too. ----
    // Unwrap shares wrap's ValidateAndConvertService (check 12), but each
    // public entry point gets its own check rather than assuming that.
    null_unwrap_out_len = static_cast<int32_t>(unwrapped.size());
    rc = hkdfguard_unwrap_dek(nullptr, wrapped.data(), wrapped_len, unwrapped.data(), &null_unwrap_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "unwrap rejects null service");

    null_unwrap_out_len = static_cast<int32_t>(unwrapped.size());
    rc = hkdfguard_unwrap_dek("", wrapped.data(), wrapped_len, unwrapped.data(), &null_unwrap_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME, "unwrap rejects empty service");

    // ---- 21. Negative wrapped_len is an argument error - not treated as ----
    //          an enormous unsigned length. (ParseWrappedDek also
    //          checks the sign before casting to size_t, see wire_format.cpp.)
    null_unwrap_out_len = static_cast<int32_t>(unwrapped.size());
    rc = hkdfguard_unwrap_dek(kService, wrapped.data(), -1, unwrapped.data(), &null_unwrap_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "unwrap rejects negative wrapped_len as an argument error");

    // ---- 22. Corrupted Version byte is rejected as unsupported. ----
    std::vector<uint8_t> corrupted_version = wrapped;
    corrupted_version[0] ^= 0xFF; // Version is byte offset 0 (see wire_format.h)
    std::vector<uint8_t> out_for_version(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t version_out_len = static_cast<int32_t>(out_for_version.size());
    rc = hkdfguard_unwrap_dek(
        kService, corrupted_version.data(), static_cast<int32_t>(corrupted_version.size()),
        out_for_version.data(), &version_out_len);
    Check(rc == HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED, "unwrap rejects a corrupted version byte as unsupported");
    Check(AllZero(out_for_version.data(), out_for_version.size()), "output buffer zeroed after corrupted-version failure");

    // ---- 23. Corrupted ProviderType byte is rejected as malformed. ----
    // Set to 0, a value neither kProviderTypeTpm(1) nor kProviderTypeSoftware(2)
    // ever takes on for a genuine payload.
    std::vector<uint8_t> corrupted_provider = wrapped;
    corrupted_provider[1] = 0; // ProviderType is byte offset 1 (see wire_format.h)
    std::vector<uint8_t> out_for_provider(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t provider_out_len = static_cast<int32_t>(out_for_provider.size());
    rc = hkdfguard_unwrap_dek(
        kService, corrupted_provider.data(), static_cast<int32_t>(corrupted_provider.size()),
        out_for_provider.data(), &provider_out_len);
    CheckNeedsElevation(rc == HKDFGUARD_ERR_PAYLOAD_MALFORMED, "unwrap rejects an unrecognized provider type byte");
    Check(AllZero(out_for_provider.data(), out_for_provider.size()), "output buffer zeroed after unrecognized-provider-type failure");

    // ---- 23b. A KeyId other than kCurrentKeyId is rejected as malformed. ----
    //           HkdfGuard has no key-rotation mechanism (a new KEK means a
    //           versioned service name, not a new KeyId under the same
    //           service - see wire_format.h's kCurrentKeyId), so any other
    //           KeyId value is rejected outright rather than being used to
    //           look up a persisted key that, by design, could never exist.
    std::vector<uint8_t> corrupted_key_id = wrapped;
    corrupted_key_id[hkdfguard::kKeyIdOffset] ^= 0xFF; // KeyId is little-endian at this offset (see wire_format.h)
    std::vector<uint8_t> out_for_key_id(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t key_id_out_len = static_cast<int32_t>(out_for_key_id.size());
    rc = hkdfguard_unwrap_dek(
        kService, corrupted_key_id.data(), static_cast<int32_t>(corrupted_key_id.size()),
        out_for_key_id.data(), &key_id_out_len);
    CheckNeedsElevation(rc == HKDFGUARD_ERR_PAYLOAD_MALFORMED, "unwrap rejects a KeyId other than kCurrentKeyId");
    Check(AllZero(out_for_key_id.data(), out_for_key_id.size()), "output buffer zeroed after unrecognized-KeyId failure");

    // ---- 24. Null-pointer argument validation, generate_and_wrap_dek. ----
    int32_t gen_null_out_len = static_cast<int32_t>(gen_scratch.size());
    rc = hkdfguard_generate_and_wrap_dek(kService, nullptr, &gen_null_out_len);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "generate_and_wrap rejects null out");

    rc = hkdfguard_generate_and_wrap_dek(kService, gen_scratch.data(), nullptr);
    Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT, "generate_and_wrap rejects null out_len");

    // ---- 24a. The buffer contract. ----
    // A size probe (NULL out, *out_len 0) is answered with the size to
    // allocate, before any provider is reached or file opened: kServiceNoKek
    // has no KEK and the open_file path doesn't exist, so reaching either
    // would give a different code. Negative capacities are argument errors,
    // and the service name or path is judged before the buffer.
    {
        int32_t probe = 0;
        rc = hkdfguard_wrap_dek(kServiceNoKek, dek.data(), HKDFGUARD_DEK_LEN, nullptr, &probe);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && probe == HKDFGUARD_WRAPPED_MAX_LEN,
              "wrap: a size probe (NULL out, capacity 0) reports HKDFGUARD_WRAPPED_MAX_LEN without a provider");
        probe = 0;
        rc = hkdfguard_generate_and_wrap_dek(kServiceNoKek, nullptr, &probe);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && probe == HKDFGUARD_WRAPPED_MAX_LEN,
              "generate_and_wrap: a size probe reports HKDFGUARD_WRAPPED_MAX_LEN without a provider");
        probe = 0;
        const std::vector<uint8_t> not_a_payload(7, 0xEE);
        rc = hkdfguard_unwrap_dek(kServiceNoKek, not_a_payload.data(), static_cast<int32_t>(not_a_payload.size()),
                                  nullptr, &probe);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && probe == HKDFGUARD_DEK_LEN,
              "unwrap: a size probe reports HKDFGUARD_DEK_LEN before the payload is parsed");
        probe = 0;
        rc = hkdfguard_open_file("C:\\hkdfguard-no-such-dir\\absent.key", nullptr, &probe);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && probe == HKDFGUARD_WRAPPED_MAX_LEN,
              "open_file: a size probe reports HKDFGUARD_WRAPPED_MAX_LEN without opening the file");

        std::vector<uint8_t> buf(HKDFGUARD_WRAPPED_MAX_LEN, 0xAA);
        int32_t negative = -1;
        rc = hkdfguard_wrap_dek(kServiceNoKek, dek.data(), HKDFGUARD_DEK_LEN, buf.data(), &negative);
        Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT && negative == -1,
              "wrap: a negative capacity is an argument error, out_len unchanged");
        negative = -1;
        rc = hkdfguard_generate_and_wrap_dek(kServiceNoKek, buf.data(), &negative);
        Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT && negative == -1,
              "generate_and_wrap: a negative capacity is an argument error, out_len unchanged");
        negative = -1;
        rc = hkdfguard_unwrap_dek(kServiceNoKek, not_a_payload.data(), static_cast<int32_t>(not_a_payload.size()),
                                  buf.data(), &negative);
        Check(rc == HKDFGUARD_ERR_INVALID_ARGUMENT && negative == -1,
              "unwrap: a negative capacity is an argument error, out_len unchanged");
        Check(std::ranges::all_of(buf, [](uint8_t v) { return v == 0xAA; }),
              "...and with no valid capacity declared, nothing of `out` is written");

        int32_t one_byte = 1;
        rc = hkdfguard_wrap_dek("..bad", dek.data(), HKDFGUARD_DEK_LEN, buf.data(), &one_byte);
        Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME && one_byte == 1,
              "wrap: an invalid service name is reported before a too-small buffer");
        one_byte = 1;
        rc = hkdfguard_unwrap_dek("..bad", not_a_payload.data(), static_cast<int32_t>(not_a_payload.size()),
                                  buf.data(), &one_byte);
        Check(rc == HKDFGUARD_ERR_INVALID_SERVICE_NAME && one_byte == 1,
              "unwrap: an invalid service name is reported before a too-small buffer");
        int32_t zero = 0;
        Check(hkdfguard_open_file("", nullptr, &zero) == HKDFGUARD_ERR_INVALID_ARGUMENT && zero == 0,
              "open_file: an empty path is reported before the size probe");
        zero = 0;
        Check(hkdfguard_open_file("bad\xC3\x28.key", nullptr, &zero) == HKDFGUARD_ERR_INVALID_ARGUMENT,
              "open_file: a non-UTF-8 path is reported before the size probe");
    }

    // ---- 24a2. Wrapped secrets: hkdfguard_wrap_secret and _unwrap_secret. ----
    // The arguments first, at any privilege level: every one is judged before
    // a provider is reached (kServiceNoKek has no KEK), in the DEK functions'
    // order.
    {
        const std::vector<uint8_t> password = {'h', 'u', 'n', 't', 'e', 'r', '2', 0x00, 0xFF};
        const auto password_len = static_cast<int32_t>(password.size());
        std::vector<uint8_t> buf(HKDFGUARD_SECRET_WRAPPED_MAX_LEN, 0xAA);
        const auto wrap_as = [&](const char* name, int32_t secret_len) {
            const std::vector<uint8_t> longest(HKDFGUARD_SECRET_MAX_LEN + 1, 'x');
            int32_t len = static_cast<int32_t>(buf.size());
            return hkdfguard_wrap_secret(kServiceNoKek, name, longest.data(), secret_len, buf.data(), &len);
        };
        int32_t probe = 0;
        rc = hkdfguard_wrap_secret(kServiceNoKek, "db.password", password.data(), password_len, nullptr, &probe);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && probe == HKDFGUARD_SECRET_WRAPPED_MAX_LEN,
              "wrap_secret: a size probe reports HKDFGUARD_SECRET_WRAPPED_MAX_LEN without a provider");
        probe = 0;
        rc = hkdfguard_unwrap_secret(kServiceNoKek, "db.password", buf.data(), 7, nullptr, &probe);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && probe == HKDFGUARD_SECRET_MAX_LEN,
              "unwrap_secret: a size probe reports HKDFGUARD_SECRET_MAX_LEN before the payload is parsed");
        probe = 0;
        rc = hkdfguard_open_secret_file("C:\\hkdfguard-no-such-dir\\absent.pass", nullptr, &probe);
        Check(rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && probe == HKDFGUARD_SECRET_WRAPPED_MAX_LEN,
              "open_secret_file: a size probe reports HKDFGUARD_SECRET_WRAPPED_MAX_LEN without opening the file");
        Check(wrap_as("db.password", 0) == HKDFGUARD_ERR_INVALID_ARGUMENT &&
                  wrap_as("db.password", HKDFGUARD_SECRET_MAX_LEN + 1) == HKDFGUARD_ERR_INVALID_ARGUMENT &&
                  wrap_as("db.password", -1) == HKDFGUARD_ERR_INVALID_ARGUMENT,
              "wrap_secret: a secret of no bytes, or over 256, is an argument error");
        const std::string name65(HKDFGUARD_SECRET_NAME_MAX_LEN + 1, 'a');
        bool names_refused = wrap_as(nullptr, 1) == HKDFGUARD_ERR_INVALID_ARGUMENT;
        for (const char* bad : {"", "Db.password", "db/password", "db password", "db@password", "d\xC3\xA9", name65.c_str()}) {
            names_refused = wrap_as(bad, 1) == HKDFGUARD_ERR_INVALID_ARGUMENT && names_refused;
        }
        Check(names_refused, "wrap_secret: a name that is null, empty, too long, or has any other character is refused");
        Check(wrap_as(std::string(HKDFGUARD_SECRET_NAME_MAX_LEN, 'a').c_str(), 1) == HKDFGUARD_ERR_KEK_NOT_FOUND,
              "wrap_secret: a 64-byte name gets as far as the missing KEK");

        // Against the real KEK: every length at the edges, one size.
        bool round_trips = true;
        bool one_size = true;
        std::vector<uint8_t> payload(HKDFGUARD_SECRET_WRAPPED_MAX_LEN);
        for (const size_t n : {size_t{1}, size_t{2}, size_t{31}, size_t{32}, size_t{255}, size_t{256}}) {
            std::vector<uint8_t> secret(n);
            for (size_t i = 0; i < n; ++i) secret[i] = static_cast<uint8_t>(0xFF - i);
            int32_t len = static_cast<int32_t>(payload.size());
            rc = hkdfguard_wrap_secret(kService, "db.password", secret.data(), static_cast<int32_t>(n), payload.data(), &len);
            one_size = rc == HKDFGUARD_OK && len == HKDFGUARD_SECRET_WRAPPED_MAX_LEN && one_size;
            std::vector<uint8_t> out(HKDFGUARD_SECRET_MAX_LEN, 0xAA);
            int32_t out_len = static_cast<int32_t>(out.size());
            rc = hkdfguard_unwrap_secret(kService, "db.password", payload.data(), len, out.data(), &out_len);
            round_trips = rc == HKDFGUARD_OK && out_len == static_cast<int32_t>(n) &&
                          std::equal(secret.begin(), secret.end(), out.begin()) && round_trips;
        }
        CheckNeedsElevation(round_trips, "wrap_secret then unwrap_secret returns secrets of 1, 2, 31, 32, 255 and 256 bytes");
        CheckNeedsElevation(one_size, "every wrapped secret is 366 bytes, whatever its length");

        // The last payload opens only as itself.
        const auto refused_as = [&](const char* svc, const char* name, std::vector<uint8_t> bytes, int32_t expected) {
            std::vector<uint8_t> out(HKDFGUARD_SECRET_MAX_LEN, 0xAA);
            int32_t out_len = static_cast<int32_t>(out.size());
            const int32_t got = hkdfguard_unwrap_secret(svc, name, bytes.data(), static_cast<int32_t>(bytes.size()),
                                                        out.data(), &out_len);
            return got == expected && AllZero(out.data(), out.size()) && out_len == HKDFGUARD_SECRET_MAX_LEN;
        };
        CheckNeedsElevation(refused_as(kService, "db.password2", payload, HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED),
                            "a secret does not open under another secret name, and the buffer is zeroed");
        std::vector<uint8_t> tampered = payload;
        tampered[hkdfguard::kHeaderLen + hkdfguard::kNonceLen + 100] ^= 1;
        CheckNeedsElevation(refused_as(kService, "db.password", tampered, HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED),
                            "a secret with one padding bit changed fails authentication");
        std::vector<uint8_t> cut(payload.begin(), payload.end() - 1);
        Check(refused_as(kService, "db.password", cut, HKDFGUARD_ERR_PAYLOAD_MALFORMED), "a truncated secret is malformed");
        Check(refused_as(kService, "db.password", wrapped, HKDFGUARD_ERR_PAYLOAD_MALFORMED),
              "a wrapped DEK never opens as a secret");
        std::vector<uint8_t> dek_out(HKDFGUARD_DEK_LEN);
        int32_t dek_out_len = static_cast<int32_t>(dek_out.size());
        rc = hkdfguard_unwrap_dek(kService, payload.data(), static_cast<int32_t>(payload.size()), dek_out.data(), &dek_out_len);
        Check(rc == HKDFGUARD_ERR_PAYLOAD_MALFORMED, "a wrapped secret never opens as a DEK");
    }

    // ---- 24b. The ECDH construction: Z = ECDH(KEK private key, H(salt)). ----
    //          First the pieces with no KEK - hash-to-curve against RFC
    //          9380's vectors, and the point gate - then, against the
    //          real KEK, that a payload can't be forged from the public key.
    {
        // RFC 9380 Appendix J.1.1 (P256_XMD:SHA-256_SSWU_RO_): every
        // message must hash to exactly the RFC's point under the RFC's DST.
        struct RfcVector {
            std::string msg;
            const char* x;
            const char* y;
        };
        const char rfcDst[] = "QUUX-V01-CS02-with-P256_XMD:SHA-256_SSWU_RO_";
        const RfcVector vectors[] = {
            {"",
             "2c15230b26dbc6fc9a37051158c95b79656e17a1a920b11394ca91c44247d3e4",
             "8a7a74985cc5c776cdfe4b1f19884970453912e9d31528c060be9ab5c43e8415"},
            {"abc",
             "0bb8b87485551aa43ed54f009230450b492fead5f1cc91658775dac4a3388a0f",
             "5c41b3d0731a27a7b14bc0bf0ccded2d8751f83493404c84a88e71ffd424212e"},
            {"abcdef0123456789",
             "65038ac8f2b1def042a5df0b33b1f4eca6bff7cb0f9c6c1526811864e544ed80",
             "cad44d40a656e7aff4002a8de287abc8ae0482b5ae825822bb870d6df9b56ca3"},
            {"q128_" + std::string(128, 'q'),
             "4be61ee205094282ba8a2042bcb48d88dfbb609301c49aa8b078533dc65a0b5d",
             "98f8df449a072c4721d241a3b1236d3caccba603f916ca680f4539d2bfb3c29e"},
            {"a512_" + std::string(512, 'a'),
             "457ae2981f70ca85d8e24c308b14db22f3e3862c5ea0f652ca38b5e49cd64bc5",
             "ecb9f0eadc9aeed232dabc53235368c1394c78de05dd96893eefa62b0f4757dc"},
        };
        for (const RfcVector& v : vectors) {
            std::vector<uint8_t> expected = FromHex(v.x), expectedY = FromHex(v.y);
            expected.insert(expected.end(), expectedY.begin(), expectedY.end());
            std::vector<uint8_t> point(hkdfguard::kPublicPointLen);
            int32_t code = CodeOf([&] {
                hkdfguard::HashToCurveP256(reinterpret_cast<const uint8_t*>(v.msg.data()), v.msg.size(), rfcDst,
                                           sizeof(rfcDst) - 1, point.data());
            });
            Check(code == HKDFGUARD_OK && point == expected,
                  ("hash-to-curve matches RFC 9380 J.1.1 for msg \"" + v.msg.substr(0, 8) + "\"").c_str());
        }

        // The payload's own DST: the golden salt hashes to the reference
        // script's H(kGoldenSalt).
        {
            std::vector<uint8_t> salt = FromHex(kGoldenSalt);
            std::vector<uint8_t> expected = FromHex(kGoldenPointX), expectedY = FromHex(kGoldenPointY);
            expected.insert(expected.end(), expectedY.begin(), expectedY.end());
            std::vector<uint8_t> point(hkdfguard::kPublicPointLen);
            int32_t code = CodeOf([&] { hkdfguard::PayloadEcdhPoint(salt.data(), point.data()); });
            Check(code == HKDFGUARD_OK && point == expected,
                  "hash-to-curve: the golden salt hashes to the reference H(salt) under the payload DST");
        }

        // Any salt maps to a valid P-256 point, and different salts to
        // different points.
        bool all_valid = true, all_distinct = true;
        std::vector<std::vector<uint8_t>> seen;
        for (int i = 0; i < 32; ++i) {
            std::vector<uint8_t> salt(hkdfguard::kSaltLen);
            FillRandom(salt.data(), salt.size());
            std::vector<uint8_t> point(hkdfguard::kPublicPointLen);
            if (CodeOf([&] { hkdfguard::PayloadEcdhPoint(salt.data(), point.data()); }) != HKDFGUARD_OK ||
                PointGateResult(point) != 1) {
                all_valid = false;
            }
            for (const auto& other : seen) all_distinct = all_distinct && other != point;
            seen.push_back(point);
        }
        Check(all_valid, "32 random salts all hash to valid P-256 points");
        Check(all_distinct, "32 random salts hash to 32 different points");
    }

    // The point gate every H(salt) passes through before any KSP sees it:
    // a genuine point is accepted, malformed ones are refused.
    std::vector<uint8_t> valid_point = MakeValidP256Point();
    Check(valid_point.size() == hkdfguard::kPublicPointLen, "test harness can generate a valid P-256 point");
    if (valid_point.size() == hkdfguard::kPublicPointLen) {
        Check(PointGateResult(valid_point) == 1, "point gate accepts a genuine P-256 point");

        std::vector<uint8_t> all_ff(hkdfguard::kPublicPointLen, 0xFF);
        Check(PointGateResult(all_ff) == 0, "point gate rejects all-0xFF coordinates");

        std::vector<uint8_t> all_zero(hkdfguard::kPublicPointLen, 0x00);
        Check(PointGateResult(all_zero) == 0, "point gate rejects all-zero coordinates");

        // A single flipped bit in X, and separately in Y, leaves a point
        // that is off the curve with overwhelming probability (~1 - 2^-256).
        std::vector<uint8_t> flipped_x = valid_point;
        flipped_x[0] ^= 0x01;
        Check(PointGateResult(flipped_x) == 0, "point gate rejects a single-bit mutation in X");

        std::vector<uint8_t> flipped_y = valid_point;
        flipped_y[hkdfguard::kPublicPointLen - 1] ^= 0x01;
        Check(PointGateResult(flipped_y) == 0, "point gate rejects a single-bit mutation in Y");
    }

    // Forgery. The KEK's public key is readable by any account allowed to
    // use the KEK, so it must not be enough to build a payload unwrap
    // accepts: Z needs the private key. Built
    // here entirely outside the library: a payload sealed with the right
    // wrapping key must unwrap (proving the independent sealing is correct),
    // and one sealed with a key derived from the public key alone must not.
    {
        std::vector<uint8_t> kek_pub;
        std::vector<uint8_t> genuine_key;
        std::vector<uint8_t> salt(hkdfguard::kSaltLen);
        FillRandom(salt.data(), salt.size());
        // The provider kService's KEK actually lives on (TPM on a machine
        // with one, software otherwise), as a genuine payload records it -
        // part of the authenticated bytes the key is derived over.
        const uint8_t provider = wrapped.empty() ? hkdfguard::kProviderTypeSoftware : wrapped[hkdfguard::kProviderTypeOffset];
        int32_t setup = CodeOf([&] {
            hkdfguard::ResolvedKek kek = hkdfguard::OpenKekForWrap(kServiceWide);
            DWORD cb = 0;
            std::vector<uint8_t> blob(sizeof(BCRYPT_ECCKEY_BLOB) + hkdfguard::kPublicPointLen);
            if (NCryptExportKey(kek.key.get(), 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, blob.data(),
                                static_cast<DWORD>(blob.size()), &cb, 0) != ERROR_SUCCESS) {
                throw std::runtime_error("export");
            }
            kek_pub.assign(blob.begin() + sizeof(BCRYPT_ECCKEY_BLOB), blob.end());
            // The genuine wrapping key for this salt, from the library's own
            // derivation on the real KEK (inside the TPM for a TPM KEK).
            hkdfguard::SecureBuffer<32> key;
            hkdfguard::DeriveWrappingKey(kek.provider.get(), kek.key.get(), kService,
                                         IndependentAuthenticated(provider, salt, kek_pub), key);
            genuine_key.assign(key.data(), key.data() + key.size());
        });
        CheckNeedsElevation(setup == HKDFGUARD_OK, "test setup: read the KEK's public key and derive a genuine wrapping key");

        if (setup == HKDFGUARD_OK) {
            std::vector<uint8_t> nonce(hkdfguard::kNonceLen, 0x5A);
            std::vector<uint8_t> honest;
            bool sealed = SealPayloadIndependently(genuine_key, salt, nonce, kek_pub, dek, provider, honest);
            std::vector<uint8_t> out(HKDFGUARD_DEK_LEN, 0xAA);
            int32_t out_len = static_cast<int32_t>(out.size());
            rc = hkdfguard_unwrap_dek(kService, honest.data(), static_cast<int32_t>(honest.size()), out.data(), &out_len);
            Check(sealed && rc == HKDFGUARD_OK && std::memcmp(out.data(), dek.data(), HKDFGUARD_DEK_LEN) == 0,
                  "control: a payload sealed outside the library with the genuine wrapping key unwraps");
            if (rc != HKDFGUARD_OK) std::printf("    (provider type %u, hkdfguard_unwrap_dek returned %d)\n", provider, rc);

            bool all_rejected = true;
            for (int attempt = 0; attempt < 3; ++attempt) {
                std::vector<uint8_t> forged_salt(hkdfguard::kSaltLen), forged_key, forged;
                FillRandom(forged_salt.data(), forged_salt.size());
                // Z from the public key only: ECDH(random e, KEK public).
                bool built = IndependentWrappingKey(forged_salt, {}, kek_pub, nullptr, kService, provider, forged_key) &&
                             SealPayloadIndependently(forged_key, forged_salt, nonce, kek_pub,
                                                      std::vector<uint8_t>(HKDFGUARD_DEK_LEN, 0x66), provider, forged);
                std::vector<uint8_t> forged_out(HKDFGUARD_DEK_LEN, 0xAA);
                int32_t forged_out_len = static_cast<int32_t>(forged_out.size());
                rc = hkdfguard_unwrap_dek(kService, forged.data(), static_cast<int32_t>(forged.size()),
                                          forged_out.data(), &forged_out_len);
                if (rc != HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED) {
                    std::printf("    (forgery %d: hkdfguard_unwrap_dek returned %d)\n", attempt + 1, rc);
                }
                all_rejected = all_rejected && built && rc == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED &&
                               AllZero(forged_out.data(), forged_out.size());
            }
            Check(all_rejected,
                  "a payload forged from the KEK's public key alone is rejected (PAYLOAD_AUTH_FAILED, output zeroed), 3 of 3");
        }
    }

    // The salt is authenticated through the key it derives: change one bit
    // of it and the wrapping key changes, so unwrap fails authentication -
    // with the output zeroed.
    std::vector<uint8_t> tampered_salt_payload = wrapped;
    tampered_salt_payload[hkdfguard::kSaltOffset] ^= 0x01;
    std::vector<uint8_t> out_for_salt(HKDFGUARD_DEK_LEN, 0xAA);
    int32_t salt_out_len = static_cast<int32_t>(out_for_salt.size());
    rc = hkdfguard_unwrap_dek(
        kService, tampered_salt_payload.data(), static_cast<int32_t>(tampered_salt_payload.size()),
        out_for_salt.data(), &salt_out_len);
    CheckNeedsElevation(rc == HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED, "unwrap rejects a payload whose salt was changed (PAYLOAD_AUTH_FAILED)");
    Check(AllZero(out_for_salt.data(), out_for_salt.size()), "output buffer zeroed after a changed-salt failure");

    // Every wrap draws a fresh salt.
    {
        std::vector<uint8_t> again(HKDFGUARD_WRAPPED_MAX_LEN);
        int32_t again_len = static_cast<int32_t>(again.size());
        rc = hkdfguard_wrap_dek(kService, dek.data(), static_cast<int32_t>(dek.size()), again.data(), &again_len);
        CheckNeedsElevation(rc == HKDFGUARD_OK &&
                  std::memcmp(again.data() + hkdfguard::kSaltOffset, wrapped.data() + hkdfguard::kSaltOffset,
                              hkdfguard::kSaltLen) != 0,
              "two wraps of the same DEK use different salts");
    }

    // ---- 24c. hkdfguard_open_file: reads a wrapped-key file's bytes - ----
    //          still wrapped - checking size and structure, never
    //          unwrapping. Files are written to a scratch folder under %TEMP%.
    //          These checks are written for the developer security model,
    //          which trusts this account's own files (and %TEMP% is under its
    //          profile, which it owns): elevated, SecurityModel is set to 1
    //          for the section and put back right after it. Section 24e tests
    //          the production model. Not elevated, and not already in the
    //          developer model, the section only checks that production
    //          refuses this account's own file.
    ScopedMachinePolicyDword developer_model_for_24c(L"SecurityModel", 1);
    const bool run_24c = developer_model_for_24c.active() ||
                         QuerySecurityModel().model == HKDFGUARD_SECURITY_MODEL_DEVELOPER;
    if (run_24c) {
        SecurityModelState st = QuerySecurityModel();
        Check(st.rc == HKDFGUARD_OK && st.model == HKDFGUARD_SECURITY_MODEL_DEVELOPER && st.may_write == 1,
              "security_model reports the developer model, under which this process may write key files");
    } else {
        wchar_t temp[MAX_PATH + 1] = {};
        GetTempPathW(MAX_PATH + 1, temp);
        wchar_t temp_long[MAX_PATH + 1] = {};
        DWORD temp_long_len = GetLongPathNameW(temp, temp_long, MAX_PATH + 1);
        const std::wstring own = std::wstring((temp_long_len > 0 && temp_long_len <= MAX_PATH) ? temp_long : temp) +
                                 L"hkdfguard-production-" + std::to_wstring(GetCurrentProcessId()) + L".key";
        // Production trusts deployer-group members' files, so when this
        // account is a deployer its own file is correctly accepted.
        int32_t me_trusted = -1;
        const bool me_is_deployer =
            hkdfguard_key_file_principal_trusted(ToUtf8(CurrentUserSidString()).c_str(), &me_trusted) == HKDFGUARD_OK &&
            me_trusted == 1;
        if (me_is_deployer) {
            Skip("open_file: under the production model, a key file this account wrote itself is refused "
                 "(this account is in a deployer group, which production trusts)");
        } else if (WriteTestFile(own, wrapped)) {
            std::vector<uint8_t> out(HKDFGUARD_WRAPPED_MAX_LEN);
            int32_t len = static_cast<int32_t>(out.size());
            Check(hkdfguard_open_file(ToUtf8(own).c_str(), out.data(), &len) == HKDFGUARD_ERR_FILE_UNTRUSTED,
                  "open_file: under the production model, a key file this account wrote itself is refused");
            DeleteFileW(own.c_str());
        } else {
            Check(false, "test setup: write a key file under %TEMP%");
        }
        Skip("the open_file checks written for the developer model (not elevated, so SecurityModel can't be set for them)");
    }
    if (run_24c) {
        // %TEMP% itself may be spelled with an 8.3 short name - on GitHub's
        // hosted runners it is C:\Users\RUNNER~1\... - and open_file refuses
        // short names, so it's expanded to its long form first.
        wchar_t temp[MAX_PATH + 1] = {};
        GetTempPathW(MAX_PATH + 1, temp);
        wchar_t temp_long[MAX_PATH + 1] = {};
        DWORD temp_long_len = GetLongPathNameW(temp, temp_long, MAX_PATH + 1);
        const std::wstring temp_dir = (temp_long_len > 0 && temp_long_len <= MAX_PATH) ? temp_long : temp;
        const std::wstring dir = temp_dir + L"hkdfguard-openfile-" + std::to_wstring(GetCurrentProcessId());
        CreateDirectoryW(dir.c_str(), nullptr);
        std::vector<std::wstring> created;
        auto fileFor = [&](const wchar_t* name, const std::vector<uint8_t>& bytes) {
            std::wstring path = dir + L"\\" + name;
            Check(WriteTestFile(path, bytes), ("test setup: write " + ToUtf8(name)).c_str());
            created.push_back(path);
            return ToUtf8(path);
        };
        // Calls hkdfguard_open_file into a buffer pre-filled with 0xAA, so
        // a failure that doesn't zero it is visible.
        struct OpenResult {
            int32_t rc;
            int32_t len;
            std::vector<uint8_t> out;
        };
        auto open = [](const std::string& path, int32_t capacity = HKDFGUARD_WRAPPED_MAX_LEN) {
            // A negative capacity is passed through as-is, over a 1-byte
            // buffer, so the library's handling of it is what's tested.
            OpenResult r{0, capacity, std::vector<uint8_t>(static_cast<size_t>(capacity > 0 ? capacity : 1), 0xAA)};
            r.rc = hkdfguard_open_file(path.c_str(), r.out.data(), &r.len);
            return r;
        };
        auto expectFailure = [&](const std::string& path, int32_t code, const std::string& what) {
            OpenResult r = open(path);
            Check(r.rc == code, ("open_file: " + what).c_str());
            if (r.rc != code) std::printf("    (hkdfguard_open_file returned %d)\n", r.rc);
            Check(r.len == HKDFGUARD_WRAPPED_MAX_LEN && AllZero(r.out.data(), r.out.size()),
                  ("open_file: " + what + " - output zeroed and out_len left unchanged").c_str());
        };

        // The happy path: exactly the wrapped bytes, unchanged...
        const std::string good = fileFor(L"good.key", wrapped);
        OpenResult r = open(good);
        Check(r.rc == HKDFGUARD_OK, "open_file reads a valid wrapped-key file");
        Check(r.len == HKDFGUARD_WRAPPED_MAX_LEN, "open_file reports HKDFGUARD_WRAPPED_MAX_LEN bytes read");
        Check(r.out == wrapped, "open_file returns the wrapped bytes exactly as stored (not unwrapped)");
        // ...which a later, separate unwrap call accepts.
        std::vector<uint8_t> from_file_dek(HKDFGUARD_DEK_LEN);
        int32_t from_file_dek_len = static_cast<int32_t>(from_file_dek.size());
        rc = hkdfguard_unwrap_dek(kService, r.out.data(), r.len, from_file_dek.data(), &from_file_dek_len);
        Check(rc == HKDFGUARD_OK && std::memcmp(from_file_dek.data(), dek.data(), HKDFGUARD_DEK_LEN) == 0,
              "bytes from open_file unwrap to the original DEK in a separate unwrap call");

        // hkdfguard_open_secret_file: the same reader for a secret's file,
        // each refusing the other's.
        {
            std::vector<uint8_t> secret_payload(HKDFGUARD_SECRET_WRAPPED_MAX_LEN);
            int32_t len = static_cast<int32_t>(secret_payload.size());
            const std::vector<uint8_t> secret(20, 's');
            rc = hkdfguard_wrap_secret(kService, "ssl.certificate", secret.data(), static_cast<int32_t>(secret.size()),
                                       secret_payload.data(), &len);
            Check(rc == HKDFGUARD_OK, "test setup: wrap a secret for a file");
            const std::string file = fileFor(L"cert.pass", secret_payload);
            const auto open_secret = [](const std::string& path) {
                OpenResult s{0, HKDFGUARD_SECRET_WRAPPED_MAX_LEN, std::vector<uint8_t>(HKDFGUARD_SECRET_WRAPPED_MAX_LEN, 0xAA)};
                s.rc = hkdfguard_open_secret_file(path.c_str(), s.out.data(), &s.len);
                return s;
            };
            OpenResult s = open_secret(file);
            Check(s.rc == HKDFGUARD_OK && s.len == HKDFGUARD_SECRET_WRAPPED_MAX_LEN && s.out == secret_payload,
                  "open_secret_file returns a wrapped secret's file exactly as stored");
            expectFailure(file, HKDFGUARD_ERR_FILE_TOO_LONG, "a secret's file is too long to be a DEK's");
            s = open_secret(good);
            Check(s.rc == HKDFGUARD_ERR_FILE_TOO_SHORT && AllZero(s.out.data(), s.out.size()),
                  "open_secret_file: a DEK's file is too short to be a secret's, and the buffer is zeroed");
            s = open_secret(fileFor(L"plain.pass", secret));
            Check(s.rc == HKDFGUARD_ERR_FILE_TOO_SHORT, "open_secret_file: a secret saved unwrapped is FILE_TOO_SHORT");
            std::vector<uint8_t> longer = secret_payload;
            longer.push_back(0);
            s = open_secret(fileFor(L"long.pass", longer));
            Check(s.rc == HKDFGUARD_ERR_FILE_TOO_LONG, "open_secret_file: a file one byte too long is FILE_TOO_LONG");
        }

        // Plaintext-key size, and the sizes either side of it.
        expectFailure(fileFor(L"plain.key", std::vector<uint8_t>(HKDFGUARD_DEK_LEN, 0x42)),
                      HKDFGUARD_ERR_FILE_PLAINTEXT_KEY, "a DEK-sized (32-byte) file is reported as a plaintext key");
        expectFailure(fileFor(L"len31.key", std::vector<uint8_t>(31, 0x42)),
                      HKDFGUARD_ERR_FILE_TOO_SHORT, "a 31-byte file is too short (not a plaintext key)");
        expectFailure(fileFor(L"len33.key", std::vector<uint8_t>(33, 0x42)),
                      HKDFGUARD_ERR_FILE_TOO_SHORT, "a 33-byte file is too short (not a plaintext key)");

        // 32 raw bytes followed by one line ending (`echo`, an editor,
        // `> file`) are a plaintext key: 33 bytes ending LF, 34 ending CR LF.
        // Decided by length and the trailing bytes, never by trimming - so a
        // key whose own last byte is LF or space still counts - and only
        // exactly one line ending.
        {
            std::vector<uint8_t> raw_dek(HKDFGUARD_DEK_LEN);
            FillRandom(raw_dek.data(), raw_dek.size());
            auto with = [](std::vector<uint8_t> key, std::initializer_list<uint8_t> tail) {
                key.insert(key.end(), tail);
                return key;
            };
            std::vector<uint8_t> ends_lf = raw_dek, ends_space = raw_dek;
            ends_lf.back() = 0x0A;
            ends_space.back() = 0x20;
            expectFailure(fileFor(L"rawlf.key", with(raw_dek, {0x0A})), HKDFGUARD_ERR_FILE_PLAINTEXT_KEY,
                          "32 random bytes + LF are a plaintext key");
            expectFailure(fileFor(L"rawcrlf.key", with(raw_dek, {0x0D, 0x0A})), HKDFGUARD_ERR_FILE_PLAINTEXT_KEY,
                          "32 random bytes + CRLF are a plaintext key");
            expectFailure(fileFor(L"rawlflf1.key", with(ends_lf, {0x0A})), HKDFGUARD_ERR_FILE_PLAINTEXT_KEY,
                          "32 bytes ending in LF, + LF, are a plaintext key (no trimming)");
            expectFailure(fileFor(L"rawsplf.key", with(ends_space, {0x0A})), HKDFGUARD_ERR_FILE_PLAINTEXT_KEY,
                          "32 bytes ending in a space, + LF, are a plaintext key (no trimming)");
            // A reader holding a byte-range lock can't hide one: the read
            // that would tell fails, and that is FILE_IO, not TOO_SHORT.
            {
                const std::string locked = fileFor(L"rawlocked.key", with(raw_dek, {0x0A}));
                HANDLE holder = CreateFileA(locked.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                            FILE_ATTRIBUTE_NORMAL, nullptr);
                OVERLAPPED at{};
                const bool held = holder != INVALID_HANDLE_VALUE &&
                                  LockFileEx(holder, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, MAXDWORD,
                                             MAXDWORD, &at);
                Check(held, "test setup: another handle holds an exclusive lock on a raw DEK + LF");
                expectFailure(locked, HKDFGUARD_ERR_FILE_IO,
                              "a plaintext key behind a byte-range lock is FILE_IO, not FILE_TOO_SHORT");
                if (held) {
                    OVERLAPPED again{};
                    UnlockFileEx(holder, 0, MAXDWORD, MAXDWORD, &again);
                }
                if (holder != INVALID_HANDLE_VALUE) CloseHandle(holder);
            }
            expectFailure(fileFor(L"rawcr.key", with(raw_dek, {0x0D})), HKDFGUARD_ERR_FILE_TOO_SHORT,
                          "32 bytes + CR alone (33 bytes) are just too short");
            expectFailure(fileFor(L"rawlflf.key", with(raw_dek, {0x0A, 0x0A})), HKDFGUARD_ERR_FILE_TOO_SHORT,
                          "32 bytes + LF LF (34 bytes) are just too short");
            // Short of a raw key plus its line ending (31 bytes in all; 31 + LF
            // would be 32, which the exact-size rule already refuses).
            expectFailure(fileFor(L"raw30lf.key", with(std::vector<uint8_t>(raw_dek.begin(), raw_dek.end() - 2), {0x0A})),
                          HKDFGUARD_ERR_FILE_TOO_SHORT, "30 bytes + LF (31 bytes) are just too short");
            expectFailure(fileFor(L"raw29crlf.key", with(std::vector<uint8_t>(raw_dek.begin(), raw_dek.end() - 3), {0x0D, 0x0A})),
                          HKDFGUARD_ERR_FILE_TOO_SHORT, "29 bytes + CRLF (31 bytes) are just too short");
        }
        expectFailure(fileFor(L"empty.key", {}), HKDFGUARD_ERR_FILE_TOO_SHORT, "an empty file is too short");
        expectFailure(fileFor(L"len163.key", std::vector<uint8_t>(wrapped.begin(), wrapped.end() - 1)),
                      HKDFGUARD_ERR_FILE_TOO_SHORT, "a file one byte short of a payload is too short");
        std::vector<uint8_t> longer = wrapped;
        longer.push_back(0x00);
        expectFailure(fileFor(L"len165.key", longer), HKDFGUARD_ERR_FILE_TOO_LONG,
                      "a valid payload with one trailing byte is too long");
        expectFailure(fileFor(L"len4096.key", std::vector<uint8_t>(4096, 0x00)), HKDFGUARD_ERR_FILE_TOO_LONG,
                      "a 4096-byte file is too long");

        // A DEK written as text is a plaintext key too, whatever the
        // surrounding whitespace. The DEK starts FB EF BE FF FF FF so its standard and URL-safe
        // encodings really differ ("++++////" vs "----____").
        {
            std::vector<uint8_t> text_dek = {0xFB, 0xEF, 0xBE, 0xFF, 0xFF, 0xFF};
            for (uint8_t b = 0; text_dek.size() < HKDFGUARD_DEK_LEN; ++b) text_dek.push_back(static_cast<uint8_t>(b * 37 + 11));
            const std::pair<const char*, std::string> forms[] = {
                {"base64", Base64Of(text_dek, false, true)},
                {"base64, no padding", Base64Of(text_dek, false, false)},
                {"URL-safe base64", Base64Of(text_dek, true, true)},
                {"URL-safe base64, no padding", Base64Of(text_dek, true, false)},
                {"hex", HexOf(text_dek, false)},
                {"HEX", HexOf(text_dek, true)},
            };
            int n = 0;
            for (const auto& [what, text] : forms) {
                for (const char* ws : {"", "\n", "\r\n", " \t", "\f"}) {
                    std::wstring name = L"text" + std::to_wstring(n++) + L".key";
                    expectFailure(fileFor(name.c_str(), BytesOf(std::string(ws) + text + ws)),
                                  HKDFGUARD_ERR_FILE_PLAINTEXT_KEY,
                                  std::string("a DEK as ") + what + " (whitespace variant) is a plaintext key");
                }
            }
            const std::string hex = HexOf(text_dek, false);
            const std::string near_misses[] = {
                Base64Of(std::vector<uint8_t>(31, 0x5A), false, true),  // base64, but of 31 bytes
                Base64Of(std::vector<uint8_t>(33, 0x5A), false, true),  // base64, but of 33 bytes
                std::string(44, '!'),                                   // 44 bytes, not base64
                hex.substr(1),                                          // 63 hex digits
                hex.substr(1) + "g",                                    // 64 characters, one not hex
                hex.substr(0, 32) + "\n" + hex.substr(32),              // hex split by a newline inside
            };
            for (const std::string& miss : near_misses) {
                std::wstring name = L"near" + std::to_wstring(n++) + L".key";
                expectFailure(fileFor(name.c_str(), BytesOf(miss)), HKDFGUARD_ERR_FILE_TOO_SHORT,
                              "a near miss of a text DEK (" + std::to_string(miss.size()) + " bytes) is just too short");
            }
        }

        // Who could have written the file: an ACE letting Everyone write it,
        // or a folder letting Everyone delete its entries - or even create
        // them (C:\ProgramData-style) - is refused. The owner is this account
        // either way (or Administrators, elevated), both trusted; owners that
        // would need privileges to set are covered by section 24d. The
        // content is the golden payload (section 29): well-formed without
        // any KEK, so the accepted cases mean something on a non-elevated
        // run too, where `wrapped` is empty.
        {
            const std::vector<uint8_t> well_formed = FromHex(kGoldenPayloadHex);
            const std::wstring me = CurrentUserSidString();
            Check(!me.empty(), "test setup: read this account's SID");
            const std::wstring trusted_aces = L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + L")";

            const std::string writable = fileFor(L"everyone-writes.key", well_formed);
            Check(SetProtectedDacl(dir + L"\\everyone-writes.key", L"D:" + trusted_aces + L"(A;;FW;;;WD)"),
                  "test setup: let Everyone write everyone-writes.key");
            expectFailure(writable, HKDFGUARD_ERR_FILE_UNTRUSTED, "a file Everyone may write is untrusted");

            const std::string readable = fileFor(L"everyone-reads.key", well_formed);
            Check(SetProtectedDacl(dir + L"\\everyone-reads.key", L"D:" + trusted_aces + L"(A;;FR;;;WD)"),
                  "test setup: let Everyone read everyone-reads.key");
            r = open(readable);
            Check(r.rc == HKDFGUARD_OK && r.out == well_formed, "a file Everyone may only read is trusted (it's ciphertext)");

            const std::wstring sub = dir + L"\\acl-folder";
            Check(CreateDirectoryW(sub.c_str(), nullptr) != FALSE, "test setup: create acl-folder");
            const std::wstring sub_key = sub + L"\\in-folder.key";
            Check(WriteTestFile(sub_key, well_formed), "test setup: write acl-folder\\in-folder.key");
            Check(SetProtectedDacl(sub_key, L"D:" + trusted_aces), "test setup: protect in-folder.key");

            Check(SetProtectedDacl(sub, L"D:" + trusted_aces + L"(A;;0x40;;;WD)"),
                  "test setup: let Everyone delete entries in acl-folder");
            expectFailure(ToUtf8(sub_key), HKDFGUARD_ERR_FILE_UNTRUSTED,
                          "a file in a folder where Everyone may delete entries is untrusted");
            Check(SetProtectedDacl(sub, L"D:" + trusted_aces + L"(A;;SD;;;WD)"),
                  "test setup: let Everyone delete acl-folder itself");
            expectFailure(ToUtf8(sub_key), HKDFGUARD_ERR_FILE_UNTRUSTED,
                          "a file in a folder Everyone may delete or rename is untrusted");
            // Create rights alone - "create files / write data" or "create
            // folders / append data" - for Users, Authenticated Users or
            // Everyone: refused.
            struct CreateGrant {
                const wchar_t* sid;
                const wchar_t* mask;
                const char* what;
            };
            const CreateGrant grants[] = {
                {L"BU", L"0x116", "Users may create files and folders (C:\\ProgramData-style)"},
                {L"BU", L"0x22", "Users may create files"},
                {L"AU", L"0x24", "Authenticated Users may create folders"},
                {L"AU", L"0x116", "Authenticated Users may create files and folders"},
                {L"WD", L"0x22", "Everyone may create files"},
                {L"WD", L"0x24", "Everyone may create folders"},
            };
            for (const CreateGrant& g : grants) {
                Check(SetProtectedDacl(sub, L"D:" + trusted_aces + L"(A;;" + g.mask + L";;;" + g.sid + L")"),
                      (std::string("test setup: ") + g.what + " in acl-folder").c_str());
                expectFailure(ToUtf8(sub_key), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              std::string("a file in a folder where ") + g.what + " is untrusted (-39)");
            }
            // The message names the folder and the reason.
            {
                std::vector<uint8_t> direct(HKDFGUARD_WRAPPED_MAX_LEN);
                std::string message;
                try {
                    hkdfguard::ReadWrappedKeyFile(ToUtf8(sub_key).c_str(), direct.data());
                } catch (const hkdfguard::HkdfGuardError& e) {
                    message = e.what();
                }
                Check(message.find("create files or folders") != std::string::npos &&
                          message.find(ToUtf8(sub)) != std::string::npos,
                      "a create-rights refusal names the folder and says others may create files or folders in it");
                if (message.find("create files or folders") == std::string::npos) {
                    std::printf("    (message: %s)\n", message.c_str());
                }
            }
            // Only the folder's own rights count: the same grant as an
            // inherit-only ACE (for new subfolders) doesn't apply to it.
            Check(SetProtectedDacl(sub, L"D:" + trusted_aces + L"(A;CIIO;0x116;;;BU)"),
                  "test setup: an inherit-only create ACE on acl-folder");
            r = open(ToUtf8(sub_key));
            Check(r.rc == HKDFGUARD_OK && r.out == well_formed,
                  "a folder whose create ACE is inherit-only (subfolders only) is trusted");

            DeleteFileW(sub_key.c_str());
            RemoveDirectoryW(sub.c_str());
        }

        // A folder that *inherited* create rights - as every folder made
        // under C:\ProgramData does - is refused, and the same folder after
        // the documented fix (icacls <folder> /inheritance:r with explicit
        // grants to SYSTEM, Administrators and its owner) is accepted. The
        // parent grants Users create rights on subfolders only (CIIO), so
        // the parent itself passes and the child alone is what's judged.
        {
            const std::vector<uint8_t> well_formed = FromHex(kGoldenPayloadHex);
            const std::wstring me = CurrentUserSidString();
            const std::wstring trusted_aces = L"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + me + L")";
            const std::wstring parent = dir + L"\\inherit-parent";
            const std::wstring child = parent + L"\\keys";
            const std::wstring key = child + L"\\inherited.key";
            Check(CreateDirectoryW(parent.c_str(), nullptr) != FALSE, "test setup: create inherit-parent");
            Check(SetProtectedDacl(parent, L"D:" + trusted_aces + L"(A;CIIO;0x116;;;BU)"),
                  "test setup: inherit-parent passes Users create rights to its subfolders");
            Check(CreateDirectoryW(child.c_str(), nullptr) != FALSE, "test setup: create inherit-parent\\keys");
            Check(WriteTestFile(key, well_formed), "test setup: write inherit-parent\\keys\\inherited.key");
            Check(SetProtectedDacl(key, L"D:" + trusted_aces), "test setup: protect inherited.key");
            expectFailure(ToUtf8(key), HKDFGUARD_ERR_FILE_UNTRUSTED,
                          "a file in a folder that inherited Users' create rights is untrusted (-39)");

            const int icacls = RunIcacls(L"\"" + child + L"\" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F "
                                         L"*S-1-5-32-544:(OI)(CI)F *" + me + L":(OI)(CI)F");
            Check(icacls == 0, "test setup: icacls <folder> /inheritance:r /grant:r SYSTEM, Administrators, owner");
            r = open(ToUtf8(key));
            Check(r.rc == HKDFGUARD_OK && r.out == well_formed,
                  "the same folder after icacls /inheritance:r with SYSTEM/Administrators/owner grants is trusted");
            if (r.rc != HKDFGUARD_OK) std::printf("    (hkdfguard_open_file returned %d)\n", r.rc);

            DeleteFileW(key.c_str());
            RemoveDirectoryW(child.c_str());
            RemoveDirectoryW(parent.c_str());
        }

        // C:\Windows\Temp lets Users create files and folders, so a key file
        // there is refused - even one only this account may write. Any
        // account may create a file there, so this runs unelevated - but
        // only an elevated run can read the folder's permissions (Users get
        // traverse and create, not READ_CONTROL), so only there is the
        // refusal's reason the create rule; unelevated, the folder can't be
        // vouched for at all, which is refused (-39) just the same.
        {
            wchar_t windows[MAX_PATH + 1] = {};
            const UINT windows_len = GetSystemWindowsDirectoryW(windows, MAX_PATH + 1);
            // Only this account, SYSTEM and Administrators may touch the file
            // itself, so the refusal is the folder's doing.
            const std::wstring windows_temp_key =
                (windows_len > 0 && windows_len <= MAX_PATH)
                    ? WriteTestFileInSharedFolder(std::wstring(windows, windows_len) + L"\\Temp", FromHex(kGoldenPayloadHex),
                                                  L"(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + CurrentUserSidString() + L")")
                    : std::wstring();
            if (!windows_temp_key.empty()) {
                expectFailure(ToUtf8(windows_temp_key), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "a key file in C:\\Windows\\Temp (Users may create entries there) is untrusted");
                std::string message;
                try {
                    std::vector<uint8_t> direct(HKDFGUARD_WRAPPED_MAX_LEN);
                    hkdfguard::ReadWrappedKeyFile(ToUtf8(windows_temp_key).c_str(), direct.data());
                } catch (const hkdfguard::HkdfGuardError& e) {
                    message = e.what();
                }
                if (IsElevated()) {
                    // The first offending permission is the reason given: on a
                    // stock Windows, Users' create rights; on images that also
                    // let Users delete or replace entries there (GitHub's
                    // hosted runners among them), that. Both are refusals of
                    // other accounts' write access to the folder.
                    const bool other_writer = message.find("create files or folders") != std::string::npos ||
                                              message.find("write, delete or ownership rights") != std::string::npos;
                    Check(other_writer,
                          "...because C:\\Windows\\Temp lets other accounts create, delete or replace entries in it");
                    if (!other_writer) {
                        std::printf("    (message: %s)\n", message.c_str());
                    }
                } else {
                    std::printf("[INFO] C:\\Windows\\Temp refused unelevated for: %s\n", message.c_str());
                }
                DeleteFileW(windows_temp_key.c_str());
            } else {
                Skip("open_file refuses a key file in C:\\Windows\\Temp (could not create a file there)");
            }
        }

        // C:\ProgramData lets Users create files and folders too (and its
        // permissions are readable by everyone), so a key file directly in
        // it is refused for exactly that reason, elevated or not.
        {
            wchar_t program_data[MAX_PATH + 1] = {};
            const DWORD pd_len = GetEnvironmentVariableW(L"ProgramData", program_data, MAX_PATH + 1);
            const std::wstring pd_key =
                (pd_len > 0 && pd_len <= MAX_PATH)
                    ? WriteTestFileInSharedFolder(std::wstring(program_data, pd_len), FromHex(kGoldenPayloadHex),
                                                  L"(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + CurrentUserSidString() + L")")
                    : std::wstring();
            if (!pd_key.empty()) {
                expectFailure(ToUtf8(pd_key), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "a key file in C:\\ProgramData (Users may create entries there) is untrusted");
                std::string message;
                try {
                    std::vector<uint8_t> direct(HKDFGUARD_WRAPPED_MAX_LEN);
                    hkdfguard::ReadWrappedKeyFile(ToUtf8(pd_key).c_str(), direct.data());
                } catch (const hkdfguard::HkdfGuardError& e) {
                    message = e.what();
                }
                Check(message.find("create files or folders") != std::string::npos,
                      "...because C:\\ProgramData lets other accounts create files or folders in it");
                if (message.find("create files or folders") == std::string::npos) {
                    std::printf("    (message: %s)\n", message.c_str());
                }
                DeleteFileW(pd_key.c_str());
            } else {
                Skip("open_file refuses a key file in C:\\ProgramData (could not create a file there)");
            }
        }

        // The drive root keeps its allowance: the system drive's root lets
        // Authenticated Users create folders, yet every key file above
        // passed through it - and its live ACL passes the drive-root rule.
        {
            wchar_t windows[MAX_PATH + 1] = {};
            const UINT windows_len = GetSystemWindowsDirectoryW(windows, MAX_PATH + 1);
            const std::wstring root = std::wstring(windows, windows_len > 3 ? 3 : windows_len);
            PSECURITY_DESCRIPTOR sd = nullptr;
            const bool read = windows_len >= 3 &&
                              GetNamedSecurityInfoW(root.c_str(), SE_FILE_OBJECT,
                                                    OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, nullptr,
                                                    nullptr, nullptr, nullptr, &sd) == ERROR_SUCCESS;
            Check(read, "test setup: read the system drive root's security");
            if (read) {
                Check(CodeOf([&] { hkdfguard::CheckKeyFileSecurity(sd, hkdfguard::KeyFileObject::DriveRoot); }) ==
                          HKDFGUARD_OK,
                      ("the system drive root (" + ToUtf8(root) + ") passes the drive-root rule").c_str());
                LocalFree(sd);
            }
            r = open(fileFor(L"root-allowance.key", FromHex(kGoldenPayloadHex)));
            Check(r.rc == HKDFGUARD_OK,
                  "a key file below the system drive root still opens (the drive root's create rights are allowed)");
            if (r.rc != HKDFGUARD_OK) std::printf("    (hkdfguard_open_file returned %d)\n", r.rc);
        }

        // Right size, wrong contents.
        std::vector<uint8_t> bad_version = wrapped;
        bad_version[hkdfguard::kVersionOffset] ^= 0xFF;
        expectFailure(fileFor(L"badversion.key", bad_version), HKDFGUARD_ERR_FILE_MALFORMED,
                      "a payload-sized file with a corrupted version byte is malformed");
        expectFailure(fileFor(L"zeros.key", std::vector<uint8_t>(HKDFGUARD_WRAPPED_MAX_LEN, 0x00)),
                      HKDFGUARD_ERR_FILE_MALFORMED, "a payload-sized file of zero bytes is malformed");
        // The salt has no structure, so a changed salt is still a well-formed
        // file: open_file returns it, and the later unwrap is what rejects it.
        {
            OpenResult o = open(fileFor(L"changedsalt.key", tampered_salt_payload));
            Check(o.rc == HKDFGUARD_OK && o.out == tampered_salt_payload,
                  "open_file returns a payload with a changed salt (any 32 bytes are a well-formed salt)");
        }

        // Opening problems.
        expectFailure(ToUtf8(dir + L"\\missing.key"), HKDFGUARD_ERR_FILE_NOT_FOUND, "a missing file is not found");
        expectFailure(ToUtf8(dir + L"\\nosuchdir\\x.key"), HKDFGUARD_ERR_FILE_NOT_FOUND,
                      "a file in a missing folder is not found");
        expectFailure(ToUtf8(dir), HKDFGUARD_ERR_FILE_IO, "a directory is refused");
        // Device and network paths are refused before anything is opened -
        // so these are deterministic with no pipe server and no network.
        expectFailure("NUL", HKDFGUARD_ERR_FILE_UNTRUSTED, "a DOS device name (NUL) is refused");
        expectFailure("\\\\.\\pipe\\hkdfguard-no-such-pipe", HKDFGUARD_ERR_FILE_UNTRUSTED, "a named-pipe path is refused");
        expectFailure("\\\\?\\GLOBALROOT\\Device\\Null", HKDFGUARD_ERR_FILE_UNTRUSTED, "a device-namespace path is refused");
        expectFailure("\\\\localhost\\C$\\Windows\\hkdfguard.key", HKDFGUARD_ERR_FILE_UNTRUSTED, "a UNC path is refused");
        expectFailure("\\\\?\\UNC\\localhost\\C$\\Windows\\hkdfguard.key", HKDFGUARD_ERR_FILE_UNTRUSTED,
                      "an extended-prefix UNC path is refused");

        {
            // A writer holding the file open: refused rather than read mid-write.
            HANDLE writer = CreateFileW((dir + L"\\good.key").c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            Check(writer != INVALID_HANDLE_VALUE, "test setup: hold good.key open for writing");
            expectFailure(good, HKDFGUARD_ERR_FILE_IO, "a file open for writing elsewhere is refused");
            if (writer != INVALID_HANDLE_VALUE) CloseHandle(writer);
        }

        {
            // A file this account may not read. Everyone is denied read
            // first; Administrators and SYSTEM keep everything else so the
            // test can still delete it.
            const std::string denied = fileFor(L"denied.key", wrapped);
            PSECURITY_DESCRIPTOR sd = nullptr;
            bool set = ConvertStringSecurityDescriptorToSecurityDescriptorW(
                           L"D:P(D;;FR;;;WD)(A;;FA;;;BA)(A;;FA;;;SY)", SDDL_REVISION_1, &sd, nullptr) &&
                       SetFileSecurityW((dir + L"\\denied.key").c_str(), DACL_SECURITY_INFORMATION, sd);
            if (sd) LocalFree(sd);
            Check(set, "test setup: deny read access on denied.key");
            expectFailure(denied, HKDFGUARD_ERR_FILE_ACCESS_DENIED, "an unreadable file is access denied");
        }

        // A non-ASCII path is passed through as UTF-8.
        const std::string unicode = fileFor(L"clé-ключ.key", wrapped);
        r = open(unicode);
        Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "open_file reads a file whose name is non-ASCII UTF-8");

        // Argument checks.
        int32_t len = HKDFGUARD_WRAPPED_MAX_LEN;
        std::vector<uint8_t> buf(HKDFGUARD_WRAPPED_MAX_LEN);
        Check(hkdfguard_open_file(nullptr, buf.data(), &len) == HKDFGUARD_ERR_INVALID_ARGUMENT, "open_file rejects a null path");
        len = HKDFGUARD_WRAPPED_MAX_LEN;
        Check(hkdfguard_open_file(good.c_str(), nullptr, &len) == HKDFGUARD_ERR_INVALID_ARGUMENT, "open_file rejects a null out");
        Check(hkdfguard_open_file(good.c_str(), buf.data(), nullptr) == HKDFGUARD_ERR_INVALID_ARGUMENT, "open_file rejects a null out_len");
        expectFailure("", HKDFGUARD_ERR_INVALID_ARGUMENT, "an empty path is rejected");
        expectFailure("bad\xC3\x28.key", HKDFGUARD_ERR_INVALID_ARGUMENT, "a path that is not valid UTF-8 is rejected");
        r = open(good, HKDFGUARD_WRAPPED_MAX_LEN - 1);
        Check(r.rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL && r.len == HKDFGUARD_WRAPPED_MAX_LEN,
              "open_file reports BUFFER_TOO_SMALL with the required size");
        Check(AllZero(r.out.data(), r.out.size()), "open_file zeroes a too-small buffer");
        r = open(good, -1);
        Check(r.rc == HKDFGUARD_ERR_INVALID_ARGUMENT && r.len == -1,
              "open_file rejects a negative capacity as an argument error, out_len unchanged");

        // A larger buffer: exactly HKDFGUARD_WRAPPED_MAX_LEN bytes are written and reported, and
        // nothing past them is touched.
        r = open(good, HKDFGUARD_WRAPPED_MAX_LEN + 36);
        Check(r.rc == HKDFGUARD_OK && r.len == HKDFGUARD_WRAPPED_MAX_LEN, "open_file into a larger buffer reports HKDFGUARD_WRAPPED_MAX_LEN bytes");
        Check(std::equal(wrapped.begin(), wrapped.end(), r.out.begin()), "open_file into a larger buffer writes the payload at the start");
        bool tail_untouched = true;
        for (size_t i = HKDFGUARD_WRAPPED_MAX_LEN; i < r.out.size(); ++i) tail_untouched &= (r.out[i] == 0xAA);
        Check(tail_untouched, "open_file leaves bytes past the payload untouched");

        // Every structural rule ParseWrappedDek enforces, one at a time.
        {
            struct Corruption {
                const wchar_t* file;
                size_t offset;
                uint8_t value;
                const char* what;
            };
            const Corruption corruptions[] = {
                {L"provider0.key", hkdfguard::kProviderTypeOffset, 0, "a provider type of 0 is malformed"},
                {L"provider3.key", hkdfguard::kProviderTypeOffset, 3, "a provider type of 3 is malformed"},
                {L"reserved.key", hkdfguard::kReservedOffset, 1, "a non-zero reserved byte is malformed"},
                {L"reserved2.key", hkdfguard::kReservedOffset + 1, 0x80, "a non-zero second reserved byte is malformed"},
                {L"keyid.key", hkdfguard::kKeyIdOffset, 2, "a KeyId other than 1 is malformed"},
                {L"keyidhigh.key", hkdfguard::kKeyIdOffset + 3, 1, "a KeyId with a high byte set is malformed"},
            };
            for (const Corruption& c : corruptions) {
                std::vector<uint8_t> bytes = wrapped;
                bytes[c.offset] = c.value;
                expectFailure(fileFor(c.file, bytes), HKDFGUARD_ERR_FILE_MALFORMED, c.what);
            }
        }

        // More sizes.
        expectFailure(fileFor(L"len1.key", std::vector<uint8_t>(1, 0x01)), HKDFGUARD_ERR_FILE_TOO_SHORT, "a 1-byte file is too short");
        std::vector<uint8_t> doubled = wrapped;
        doubled.insert(doubled.end(), wrapped.begin(), wrapped.end());
        expectFailure(fileFor(L"doubled.key", doubled), HKDFGUARD_ERR_FILE_TOO_LONG,
                      "two valid payloads back to back are too long");

        // open_file never touches a KEK: a payload with a wrong KEK
        // fingerprint is still well-formed, so it opens fine; it is the
        // later, separate unwrap that rejects it.
        {
            std::vector<uint8_t> other_kek = wrapped;
            other_kek[hkdfguard::kFingerprintOffset] ^= 0x01;
            OpenResult o = open(fileFor(L"otherkek.key", other_kek));
            Check(o.rc == HKDFGUARD_OK && o.out == other_kek,
                  "open_file returns a well-formed payload without checking it against any KEK");
            std::vector<uint8_t> dek_out(HKDFGUARD_DEK_LEN);
            int32_t dek_out_len = static_cast<int32_t>(dek_out.size());
            rc = hkdfguard_unwrap_dek(kService, o.out.data(), o.len, dek_out.data(), &dek_out_len);
            Check(rc == HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH, "...and the later unwrap is what rejects it (KEK_FINGERPRINT_MISMATCH)");
        }

        // Sharing: other readers are fine; any writer blocks the read, and
        // the file reads again once the writer is gone.
        {
            const std::wstring goodWide = dir + L"\\good.key";
            HANDLE reader = CreateFileW(goodWide.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                        FILE_ATTRIBUTE_NORMAL, nullptr);
            Check(reader != INVALID_HANDLE_VALUE, "test setup: hold good.key open for reading");
            r = open(good);
            Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "open_file succeeds while another process only reads the file");
            if (reader != INVALID_HANDLE_VALUE) CloseHandle(reader);

            HANDLE sharedWriter = CreateFileW(goodWide.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            Check(sharedWriter != INVALID_HANDLE_VALUE, "test setup: hold good.key open for writing, sharing read and write");
            expectFailure(good, HKDFGUARD_ERR_FILE_IO, "a file open for writing is refused even when the writer shares access");
            if (sharedWriter != INVALID_HANDLE_VALUE) CloseHandle(sharedWriter);

            r = open(good);
            Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "open_file succeeds again once the writer closes the file");
        }

        // Read-only, hidden files are ordinary files to read.
        {
            const std::string ro = fileFor(L"readonly-hidden.key", wrapped);
            SetFileAttributesW((dir + L"\\readonly-hidden.key").c_str(), FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN);
            r = open(ro);
            Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "open_file reads a read-only, hidden file");
        }

        // Path spellings.
        {
            std::string slashes = ToUtf8(dir) + "/good.key";
            r = open(slashes);
            Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "open_file accepts forward slashes in the path");

            r = open("\\\\?\\" + ToUtf8(dir) + "\\good.key");
            Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "open_file accepts a \\\\?\\-prefixed path");

            wchar_t saved_cwd[MAX_PATH + 1] = {};
            const DWORD cwd_len = GetCurrentDirectoryW(MAX_PATH + 1, saved_cwd);
            if (cwd_len == 0 || cwd_len > MAX_PATH) {
                Check(false, "test setup: save the current directory");
            } else if (SetCurrentDirectoryW(dir.c_str())) {
                r = open("good.key");
                Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "open_file resolves a relative path against the current directory");
                Check(SetCurrentDirectoryW(saved_cwd) != FALSE, "test setup: restore the current directory");
            } else {
                Check(false, "test setup: change into the scratch folder");
            }

            expectFailure(std::string(32767 * 3 + 1, 'a'), HKDFGUARD_ERR_INVALID_ARGUMENT,
                          "a path longer than the Win32 limit is rejected before any file access");

            // 8.3 short names are refused, never expanded. The scratch
            // folder ("hkdfguard-openfile-<pid>") and the file below have
            // long names; ShortNameFor finds or assigns their short names.
            // Skipped only on a non-elevated run of a volume that doesn't
            // generate them.
            const std::wstring short_folder = ShortNameFor(dir, L"HKOPEN~1");
            const std::string long_file = fileFor(L"long-file-name.wrapped.key", wrapped);
            const std::wstring short_file = ShortNameFor(dir + L"\\long-file-name.wrapped.key", L"LONGFI~1.KEY");
            if (!short_folder.empty()) {
                expectFailure(ToUtf8(short_folder + L"\\good.key"), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "a path with an 8.3 short folder name is refused");
                expectFailure(ToUtf8(short_folder + L"\\missing.key"), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "a short folder name is refused even when the file doesn't exist (not just NOT_FOUND)");
            } else {
                Skip("open_file refuses an 8.3 short folder name (no short names here, and not elevated to assign one)");
            }
            size_t leaf_sep = short_file.find_last_of(L'\\');
            if (leaf_sep != std::wstring::npos) {
                // Long folder, short file name: only the leaf is short.
                expectFailure(ToUtf8(dir + short_file.substr(leaf_sep)), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "a path with an 8.3 short file name is refused");
            } else {
                Skip("open_file refuses an 8.3 short file name (no short names here, and not elevated to assign one)");
            }
            r = open(long_file);
            Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "the same file opens by its long name");

            // The check is exact, not a "~" heuristic: a real long name that
            // happens to look like a short one is accepted.
            const std::string tilde = fileFor(L"report~1.key", wrapped);
            r = open(tilde);
            Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "a genuine file name containing \"~1\" is accepted");
        }

        // Links are refused, never followed - at the file, and anywhere
        // above it. A junction needs no privilege to create (so it's the
        // tool a non-admin would plant); symbolic links need
        // SeCreateSymbolicLinkPrivilege, which an elevated process has.
        {
            const std::wstring junction = dir + L"\\junction";
            if (CreateJunction(junction, dir)) {
                expectFailure(ToUtf8(junction + L"\\good.key"), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "a file reached through a junction is refused");
                RemoveDirectoryW(junction.c_str());
            } else {
                Check(false, "test setup: create a junction");
            }

            const std::wstring file_link = dir + L"\\link.key";
            if (CreateSymbolicLinkW(file_link.c_str(), (dir + L"\\good.key").c_str(), 0)) {
                expectFailure(ToUtf8(file_link), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "a file symbolic link is refused, not followed");
                DeleteFileW(file_link.c_str());
            } else if (GetLastError() == ERROR_PRIVILEGE_NOT_HELD) {
                Skip("a file symbolic link is refused (needs SeCreateSymbolicLinkPrivilege)");
            } else {
                Check(false, "test setup: create a file symbolic link");
            }

            const std::wstring dir_link = dir + L"\\dirlink";
            if (CreateSymbolicLinkW(dir_link.c_str(), dir.c_str(), SYMBOLIC_LINK_FLAG_DIRECTORY)) {
                expectFailure(ToUtf8(dir_link + L"\\good.key"), HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "a file reached through a directory symbolic link is refused");
                RemoveDirectoryW(dir_link.c_str());
            } else if (GetLastError() == ERROR_PRIVILEGE_NOT_HELD) {
                Skip("a file reached through a directory symbolic link is refused (needs SeCreateSymbolicLinkPrivilege)");
            } else {
                Check(false, "test setup: create a directory symbolic link");
            }

            // A hard link is not a reparse point, and its name is inside
            // this folder, so only the link count gives it away (remediation
            // KEY-9). Both names are refused while there are two, and the
            // original opens again once the link is gone.
            {
                const std::string original = fileFor(L"linked.key", wrapped);
                const std::wstring original_w = dir + L"\\linked.key";
                const std::wstring hard_link = dir + L"\\hardlink.key";
                if (CreateHardLinkW(hard_link.c_str(), original_w.c_str(), nullptr)) {
                    expectFailure(ToUtf8(hard_link), HKDFGUARD_ERR_FILE_UNTRUSTED,
                                  "a hard link to a key file is refused");
                    expectFailure(original, HKDFGUARD_ERR_FILE_UNTRUSTED,
                                  "a key file that has a second name (a hard link) is refused by either name");
                    DeleteFileW(hard_link.c_str());
                    r = open(original);
                    Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "the same file opens once the hard link is gone");
                } else {
                    Check(false, "test setup: create a hard link");
                }
            }

            // A SUBST drive aliases a directory; the handle's canonical path
            // is the real directory, so it's refused too.
            DWORD drives = GetLogicalDrives();
            wchar_t letter = 0;
            for (wchar_t c = L'Z'; c >= L'D'; --c) {
                if (!(drives & (1u << (c - L'A')))) { letter = c; break; }
            }
            if (letter == 0) {
                Skip("a file reached through a SUBST drive is refused (no free drive letter)");
            } else {
                const std::wstring device = std::wstring(1, letter) + L":";
                if (DefineDosDeviceW(0, device.c_str(), dir.c_str())) {
                    expectFailure(ToUtf8(device + L"\\good.key"), HKDFGUARD_ERR_FILE_UNTRUSTED,
                                  "a file reached through a SUBST drive is refused");
                    DefineDosDeviceW(DDD_REMOVE_DEFINITION | DDD_EXACT_MATCH_ON_REMOVE, device.c_str(), dir.c_str());
                } else {
                    Check(false, "test setup: define a SUBST drive");
                }
            }

            // A directory symbolic link to a *share* must be refused without
            // being followed: following it would make this process connect
            // and authenticate to that server (handing it an NTLM
            // challenge-response) before any check on the result could
            // refuse it. Two targets:
            //   - \\localhost\C$\Windows, which really exists, so a refusal
            //     can't be the share simply being unreachable;
            //   - \\192.0.2.1\share (TEST-NET-1, RFC 5737: never routed), where
            //     even trying to connect stalls for many seconds. Refused in
            //     well under that is the evidence no connection was tried.
            // Both need SeCreateSymbolicLinkPrivilege; Windows follows
            // local-to-remote symbolic links by default.
            {
                struct ShareLink {
                    const wchar_t *target;
                    const wchar_t *file;
                    const char *label;
                };
                const ShareLink links[] = {
                    {L"\\\\localhost\\C$\\Windows", L"win.ini",
                     "a file reached through a directory symbolic link to \\\\localhost\\C$ is refused"},
                    {L"\\\\192.0.2.1\\share", L"good.key",
                     "a file reached through a directory symbolic link to an unreachable share is refused"},
                };
                for (const ShareLink &link : links) {
                    const std::wstring share_link = dir + L"\\sharelink";
                    if (CreateSymbolicLinkW(share_link.c_str(), link.target, SYMBOLIC_LINK_FLAG_DIRECTORY)) {
                        const auto start = std::chrono::steady_clock::now();
                        expectFailure(ToUtf8(share_link + L"\\" + link.file), HKDFGUARD_ERR_FILE_UNTRUSTED, link.label);
                        const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - start).count();
                        Check(ms < 2000, (std::string("open_file: ") + link.label + " - at once, without contacting the server").c_str());
                        if (ms >= 2000) std::printf("    (took %lld ms)\n", static_cast<long long>(ms));
                        RemoveDirectoryW(share_link.c_str());
                    } else if (GetLastError() == ERROR_PRIVILEGE_NOT_HELD) {
                        Skip((std::string(link.label) + " (needs SeCreateSymbolicLinkPrivilege)").c_str());
                    } else {
                        Check(false, "test setup: create a directory symbolic link to a share");
                    }
                }
            }

            // The real file at the real path still opens after all that.
            r = open(good);
            Check(r.rc == HKDFGUARD_OK && r.out == wrapped, "open_file still reads the real file at its real path");
        }

        // Reading is read-only: the file is unchanged afterwards, and every
        // read returns the same bytes.
        {
            const std::wstring goodWide = dir + L"\\good.key";
            WIN32_FILE_ATTRIBUTE_DATA before{};
            GetFileAttributesExW(goodWide.c_str(), GetFileExInfoStandard, &before);
            OpenResult first = open(good);
            OpenResult second = open(good);
            WIN32_FILE_ATTRIBUTE_DATA after{};
            GetFileAttributesExW(goodWide.c_str(), GetFileExInfoStandard, &after);
            Check(first.rc == HKDFGUARD_OK && second.rc == HKDFGUARD_OK && first.out == second.out,
                  "repeated open_file calls return identical bytes");
            Check(CompareFileTime(&before.ftLastWriteTime, &after.ftLastWriteTime) == 0 &&
                      before.nFileSizeLow == after.nFileSizeLow,
                  "open_file does not modify the file");
        }

        // The ECDH provider the point gate uses can't be opened: the
        // derivation reports CRYPTO_ERROR (an infrastructure failure), and
        // open_file - which checks only structure - is unaffected. Injected
        // through the test-only SetTestEcdhProviderFault seam, so this calls
        // this test's own compiled copies of DeriveWrappingKey and
        // ReadWrappedKeyFile, not the DLL - the DLL has no such seam, which
        // the unwrap check below confirms.
        {
            std::vector<uint8_t> direct(HKDFGUARD_WRAPPED_MAX_LEN, 0xAA);
            hkdfguard::SetTestEcdhProviderFault(true);
            Check(PointGateResult(valid_point) == HKDFGUARD_ERR_CRYPTO_ERROR,
                  "ECDH provider unavailable: the point gate reports CRYPTO_ERROR rather than a verdict");
            int32_t derive = CodeOf([&] {
                hkdfguard::ResolvedKek kek = hkdfguard::OpenKekForWrap(kServiceWide);
                hkdfguard::SecureBuffer<32> key;
                std::vector<uint8_t> authenticated(wrapped.begin(), wrapped.begin() + hkdfguard::kHeaderLen);
                authenticated.insert(authenticated.end(), wrapped.begin() + hkdfguard::kFingerprintOffset,
                                     wrapped.begin() + hkdfguard::kFingerprintOffset + hkdfguard::kFingerprintLen);
                hkdfguard::DeriveWrappingKey(kek.provider.get(), kek.key.get(), kService, authenticated, key);
            });
            Check(derive == HKDFGUARD_ERR_CRYPTO_ERROR,
                  "ECDH provider unavailable: the wrapping-key derivation reports CRYPTO_ERROR");
            Check(CodeOf([&] { hkdfguard::ReadWrappedKeyFile(good.c_str(), direct.data()); }) == HKDFGUARD_OK,
                  "ECDH provider unavailable: open_file (test copy) still reads a valid file - it checks only structure");
            // The shipped DLL has no seam: its own unwrap is unaffected.
            std::vector<uint8_t> dll_out(HKDFGUARD_DEK_LEN);
            int32_t dll_out_len = static_cast<int32_t>(dll_out.size());
            rc = hkdfguard_unwrap_dek(kService, wrapped.data(), static_cast<int32_t>(wrapped.size()), dll_out.data(), &dll_out_len);
            Check(rc == HKDFGUARD_OK, "the fault is test-only: the DLL's hkdfguard_unwrap_dek still unwraps");
            hkdfguard::SetTestEcdhProviderFault(false);

            Check(PointGateResult(valid_point) == 1, "the point gate works again once the fault is cleared");
        }

        // KEY-5: a key file on removable or optical media is refused. The
        // media type is forced through the test copy's seam; the real
        // check is asked of the walk's handle on the drive root.
        {
            std::vector<uint8_t> direct(HKDFGUARD_WRAPPED_MAX_LEN, 0xAA);
            hkdfguard::SetTestRemovableMediaOverride(true);
            const int32_t removable = CodeOf([&] { hkdfguard::ReadWrappedKeyFile(good.c_str(), direct.data()); });
            hkdfguard::SetTestRemovableMediaOverride(false);
            const int32_t fixed = CodeOf([&] { hkdfguard::ReadWrappedKeyFile(good.c_str(), direct.data()); });
            hkdfguard::SetTestRemovableMediaOverride(std::nullopt);
            Check(removable == HKDFGUARD_ERR_FILE_UNTRUSTED,
                  "open_file (test copy): a key file on removable or optical media is refused (FILE_UNTRUSTED)");
            Check(fixed == HKDFGUARD_OK, "open_file (test copy): ...and the same file on fixed media is read");
            const std::wstring root = dir.substr(0, 3);
            HANDLE root_handle = CreateFileW(root.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                             nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
            bool is_removable = true;
            const bool asked = root_handle != INVALID_HANDLE_VALUE &&
                               hkdfguard_nofollow::IsRemovableOrOpticalVolume(root_handle, is_removable);
            if (root_handle != INVALID_HANDLE_VALUE) CloseHandle(root_handle);
            Check(asked && !is_removable && GetDriveTypeW(root.c_str()) == DRIVE_FIXED,
                  "the test folder's fixed drive is not reported as removable or optical media");
        }

        // KEY-3: a reader holding a batch oplock on the key file and never
        // acknowledging its break makes open_file fail, at once, rather
        // than wait for as long as the holder likes.
        {
            const std::wstring good_path = dir + L"\\good.key";
            HANDLE holder = CreateFileW(good_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                        FILE_FLAG_OVERLAPPED, nullptr);
            HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            OVERLAPPED overlapped{};
            overlapped.hEvent = event;
            const bool oplocked = holder != INVALID_HANDLE_VALUE && event != nullptr &&
                                  !DeviceIoControl(holder, FSCTL_REQUEST_BATCH_OPLOCK, nullptr, 0, nullptr, 0, nullptr,
                                                   &overlapped) &&
                                  GetLastError() == ERROR_IO_PENDING;
            Check(oplocked, "test setup: hold a batch oplock on the key file");
            if (oplocked) {
                std::packaged_task<int32_t()> task([&good] {
                    std::vector<uint8_t> direct(HKDFGUARD_WRAPPED_MAX_LEN, 0xAA);
                    return CodeOf([&] { hkdfguard::ReadWrappedKeyFile(good.c_str(), direct.data()); });
                });
                std::future<int32_t> read = task.get_future();
                const std::jthread reader(std::move(task)); // joined when this block ends, after read.get()
                const bool finished = read.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
                if (!finished) {
                    CloseHandle(holder); // gives up the oplock, so the held-up open completes
                    holder = INVALID_HANDLE_VALUE;
                }
                const int32_t code = read.get();
                Check(finished && code == HKDFGUARD_ERR_FILE_IO,
                      "open_file (test copy): a key file held by an unacknowledged oplock is refused (FILE_IO), not waited on");
                if (!finished || code != HKDFGUARD_ERR_FILE_IO) {
                    std::printf("    (finished within 5 s: %s, returned %d)\n", finished ? "yes" : "no", code);
                }
            }
            if (holder != INVALID_HANDLE_VALUE) CloseHandle(holder);
            if (event != nullptr) CloseHandle(event);
            std::vector<uint8_t> direct(HKDFGUARD_WRAPPED_MAX_LEN, 0xAA);
            Check(CodeOf([&] { hkdfguard::ReadWrappedKeyFile(good.c_str(), direct.data()); }) == HKDFGUARD_OK,
                  "open_file (test copy): ...and read once the holder lets go");
        }
        for (const std::wstring& path : created) {
            SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);
            DeleteFileW(path.c_str());
        }
        RemoveDirectoryW(dir.c_str());
    }
    developer_model_for_24c.restore();

    // ---- 24d. The key-file trust rule and plaintext detector, directly. ----
    // CheckKeyFileSecurity on descriptors built from SDDL, so owners that
    // would need SeRestorePrivilege to set on a real file can be tried
    // without elevation; and the plaintext detector on edge cases that
    // never need a file.
    {
        const std::wstring me = CurrentUserSidString();
        const std::wstring trusted_installer = L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
        // The file itself, a folder between the drive root and the file (its
        // own folder included), and the drive root: each has its own rule.
        constexpr hkdfguard::KeyFileObject kFile = hkdfguard::KeyFileObject::File;
        constexpr hkdfguard::KeyFileObject kFolder = hkdfguard::KeyFileObject::Folder;
        constexpr hkdfguard::KeyFileObject kRoot = hkdfguard::KeyFileObject::DriveRoot;
        auto verdict = [](const std::wstring& sddl, hkdfguard::KeyFileObject object) {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
                return static_cast<int32_t>(1); // the test's own SDDL is wrong
            }
            int32_t code = CodeOf([&] { hkdfguard::CheckKeyFileSecurity(sd, object); });
            LocalFree(sd);
            return code;
        };
        struct Case {
            std::wstring sddl;
            hkdfguard::KeyFileObject object;
            int32_t want;
            const char* what;
        };
        // The shipped ACLs of the folders the rule is about.
        const std::wstring c_drive = L"O:" + trusted_installer +
                                     L"D:P(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICI;0x1200a9;;;BU)"
                                     L"(A;OICIIO;SDGXGWGR;;;AU)(A;;0x4;;;AU)";
        const std::wstring program_data = L"O:SYD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;CO)"
                                          L"(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)";
        const std::wstring windows_temp = L"O:SYD:P(A;OICIIO;FA;;;CO)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
                                          L"(A;CI;0x100026;;;BU)";
        // A folder after `icacls <folder> /inheritance:r /grant:r` of full
        // control to SYSTEM and Administrators and read to Users.
        const std::wstring prepared = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
        const Case cases[] = {
            // Owners.
            {L"O:SYD:P(A;;FA;;;SY)", kFile, HKDFGUARD_OK, "a file owned by SYSTEM is trusted"},
            {L"O:BAD:P(A;;FA;;;BA)", kFile, HKDFGUARD_OK, "a file owned by Administrators is trusted"},
            {L"O:" + trusted_installer + L"D:P(A;;FA;;;SY)", kFile, HKDFGUARD_OK, "a file owned by TrustedInstaller is trusted"},
            {L"O:" + me + L"D:P(A;;FA;;;" + me + L")", kFile, HKDFGUARD_OK, "a file owned by this account is trusted"},
            {L"O:BUD:P(A;;FA;;;SY)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "a file owned by BUILTIN\\Users is untrusted"},
            {L"O:WDD:P(A;;FA;;;SY)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "a file owned by Everyone is untrusted"},
            {L"O:BUD:P(A;;FA;;;SY)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "a folder owned by BUILTIN\\Users is untrusted"},
            {L"O:LSD:P(A;;FA;;;SY)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "a folder owned by LocalService is untrusted"},
            // No DACL, or a NULL one, is unrestricted access.
            {L"O:SY", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "a file with no DACL is untrusted"},
            {L"O:SYD:NO_ACCESS_CONTROL", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "a file with a NULL DACL is untrusted"},
            {L"O:SYD:P", kFile, HKDFGUARD_OK, "a file with an empty DACL is trusted (only its owner can change it)"},
            // File rights, one at a time.
            {L"O:SYD:P(A;;FR;;;WD)", kFile, HKDFGUARD_OK, "Everyone reading a file is fine (it's ciphertext)"},
            {L"O:SYD:P(A;;0x2;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with FILE_WRITE_DATA on a file is untrusted"},
            {L"O:SYD:P(A;;0x4;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with FILE_APPEND_DATA on a file is untrusted"},
            {L"O:SYD:P(A;;0x10;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with FILE_WRITE_EA on a file is untrusted"},
            {L"O:SYD:P(A;;0x100;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with FILE_WRITE_ATTRIBUTES on a file is untrusted"},
            {L"O:SYD:P(A;;SD;;;AU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Authenticated Users with DELETE on a file is untrusted"},
            {L"O:SYD:P(A;;WD;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with WRITE_DAC on a file is untrusted"},
            {L"O:SYD:P(A;;WO;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with WRITE_OWNER on a file is untrusted"},
            {L"O:SYD:P(A;;GW;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with GENERIC_WRITE on a file is untrusted"},
            {L"O:SYD:P(A;;GA;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with GENERIC_ALL on a file is untrusted"},
            {L"O:SYD:P(A;;FA;;;S-1-5-21-1-2-3-1001)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "another user with full control of a file is untrusted"},
            // Trusted principals may hold any right.
            {L"O:SYD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + trusted_installer + L")(A;;FA;;;" + me + L")(A;;FA;;;OW)", kFile,
             HKDFGUARD_OK, "SYSTEM, Administrators, TrustedInstaller, this account and OWNER RIGHTS may write a file"},
            // ACE kinds.
            {L"O:SYD:P(D;;FA;;;WD)(A;;FA;;;SY)", kFile, HKDFGUARD_OK, "a deny ACE is never a reason to refuse"},
            {L"O:SYD:P(A;OIIO;FA;;;WD)", kFolder, HKDFGUARD_OK, "an inherit-only ACE does not apply to the folder itself"},
            {L"O:SYD:P(XA;;FA;;;WD;(Member_of {SID(BA)}))", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "a conditional allow ACE is judged as if its condition held"},
            // Folder rights: replacing entries is refused, on every folder
            // and the drive root alike.
            {L"O:SYD:P(A;;0x40;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with FILE_DELETE_CHILD on a folder is untrusted"},
            {L"O:SYD:P(A;;SD;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with DELETE on a folder is untrusted"},
            {L"O:SYD:P(A;;WD;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with WRITE_DAC on a folder is untrusted"},
            {L"O:SYD:P(A;;WO;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with WRITE_OWNER on a folder is untrusted"},
            {L"O:SYD:P(A;;0x1301bf;;;AU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "Authenticated Users: Modify on a folder (what a new folder under C:\\ inherits) is untrusted"},
            {L"O:SYD:P(A;;0x100;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "Users with FILE_WRITE_ATTRIBUTES on a folder is untrusted"},
            {L"O:SYD:P(A;;0x10;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with FILE_WRITE_EA on a folder is untrusted"},
            {L"O:SYD:P(A;;0x100;;;BU)", kRoot, HKDFGUARD_OK,
             "Users with FILE_WRITE_ATTRIBUTES on the drive root is fine (only the replace rights are refused there)"},
            {L"O:SYD:(A;;FA;;;SY)", kFile, HKDFGUARD_OK,
             "developer: a file whose DACL is not protected is trusted (only the production model requires it)"},
            {L"O:SYD:P(A;;0x40;;;BU)", kRoot, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with FILE_DELETE_CHILD on the drive root is untrusted"},
            {L"O:SYD:P(A;;SD;;;AU)", kRoot, HKDFGUARD_ERR_FILE_UNTRUSTED, "Authenticated Users with DELETE on the drive root is untrusted"},
            {L"O:SYD:P(A;;WD;;;WD)", kRoot, HKDFGUARD_ERR_FILE_UNTRUSTED, "Everyone with WRITE_DAC on the drive root is untrusted"},
            {L"O:BUD:P(A;;FA;;;SY)", kRoot, HKDFGUARD_ERR_FILE_UNTRUSTED, "a drive root owned by BUILTIN\\Users is untrusted"},
            // Folder rights: creating entries is refused too, below the
            // drive root - whoever is granted it, whichever create right.
            {L"O:SYD:P(A;;0x116;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "Users creating files and folders in a folder (C:\\ProgramData-style) is untrusted"},
            {L"O:SYD:P(A;;0x22;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with only FILE_ADD_FILE on a folder is untrusted"},
            {L"O:SYD:P(A;;0x24;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Users with only FILE_ADD_SUBDIRECTORY on a folder is untrusted"},
            {L"O:SYD:P(A;;0x2;;;AU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Authenticated Users with FILE_ADD_FILE on a folder is untrusted"},
            {L"O:SYD:P(A;;0x4;;;AU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Authenticated Users with FILE_ADD_SUBDIRECTORY on a folder is untrusted"},
            {L"O:SYD:P(A;;0x2;;;WD)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Everyone with FILE_ADD_FILE on a folder is untrusted"},
            {L"O:SYD:P(A;;0x4;;;WD)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "Everyone with FILE_ADD_SUBDIRECTORY on a folder is untrusted"},
            {L"O:SYD:P(A;;0x116;;;S-1-5-21-1-2-3-1001)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "another user creating entries in a folder is untrusted"},
            {L"O:SYD:P(A;;GW;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "GENERIC_WRITE on a folder (create files and folders) is untrusted"},
            {L"O:SYD:P(A;CIIO;0x116;;;BU)", kFolder, HKDFGUARD_OK,
             "an inherit-only create ACE (for subfolders only) does not apply to the folder itself"},
            {L"O:SYD:P(A;;0x116;;;BU)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED, "...and the same mask on a file is write access"},
            {L"O:SYD:P(A;;0x116;;;SY)(A;;0x116;;;BA)(A;;0x116;;;" + me + L")(A;;0x116;;;" + trusted_installer + L")",
             kFolder, HKDFGUARD_OK, "SYSTEM, Administrators, TrustedInstaller and this account may create entries in a folder"},
            {L"O:SYD:P(A;;0x1200a9;;;BU)(A;;0x1200a9;;;AU)(A;;0x1200a9;;;WD)", kFolder, HKDFGUARD_OK,
             "Users, Authenticated Users and Everyone reading and traversing a folder is fine"},
            {L"O:SYD:P(A;;0x110;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "write-attributes and write-EA rights on a folder are refused too (their holder could make it fail to open)"},
            // ...but not on the drive root: a default C:\ lets Authenticated
            // Users create folders, and no key file on it could be trusted
            // otherwise.
            {L"O:SYD:P(A;;0x4;;;AU)", kRoot, HKDFGUARD_OK, "Authenticated Users creating folders in the drive root is allowed"},
            {L"O:SYD:P(A;;0x116;;;BU)", kRoot, HKDFGUARD_OK, "Users creating files and folders in the drive root is allowed"},
            {L"O:SYD:P(A;;GW;;;WD)", kRoot, HKDFGUARD_OK, "GENERIC_WRITE (create only) on the drive root is allowed"},
            // The shipped ACLs.
            {c_drive, kRoot, HKDFGUARD_OK, "the system drive root's shipped ACL is trusted as the drive root"},
            {c_drive, kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "...but the same ACL on a folder below the root is untrusted (Authenticated Users may create folders)"},
            {program_data, kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "C:\\ProgramData's shipped ACL is untrusted (Users may create entries)"},
            {windows_temp, kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED, "C:\\Windows\\Temp's shipped ACL is untrusted (Users may create entries)"},
            {prepared, kFolder, HKDFGUARD_OK, "a folder after icacls /inheritance:r with SYSTEM, Administrators and Users-read grants is trusted"},
        };
        // The cases above treat "this account" as trusted: the developer
        // model's rule.
        hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Developer);
        for (const Case& c : cases) {
            int32_t got = verdict(c.sddl, c.object);
            Check(got == c.want, (std::string("key-file trust: ") + c.what).c_str());
            if (got != c.want) std::printf("    (CheckKeyFileSecurity returned %d)\n", got);
        }

        // The production model: this account isn't trusted for being the
        // caller; the deployer groups are. BUILTIN\Performance
        // Log Users (S-1-5-32-559) stands in for a deployer group: a real,
        // host-local, not over-broad group. This account is a member of
        // neither it nor HkdfGuardDeployers on a test machine; if it is, the
        // two "this account" cases can't hold and are skipped.
        hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Production);
        hkdfguard::SetTestDeployerGroupsOverride(std::vector<std::wstring>{L"S-1-5-32-559"});
        bool me_is_deployer = false;
        {
            PSID me_sid = nullptr;
            if (ConvertStringSidToSidW(me.c_str(), &me_sid)) {
                for (const auto& p : hkdfguard::ResolveDeployerPrincipals({L"S-1-5-32-559"}).members) {
                    me_is_deployer = me_is_deployer || EqualSid(me_sid, const_cast<BYTE*>(p.data()));
                }
                LocalFree(me_sid);
            }
        }
        const Case production_cases[] = {
            {L"O:SYD:P(A;;FA;;;SY)", kFile, HKDFGUARD_OK, "production: a file owned by SYSTEM is trusted"},
            {L"O:BAD:P(A;;FA;;;BA)", kFile, HKDFGUARD_OK, "production: a file owned by Administrators is trusted"},
            // KEY-1: a deployer group's ACE reaches the members of every
            // group nested in it, so a group may only create entries in a
            // key folder - never own or write anything.
            {L"O:S-1-5-32-559D:P(A;;FA;;;SY)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "production: a file owned by a deployer group is untrusted"},
            {L"O:S-1-5-32-559D:P(A;;FA;;;SY)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "production: a folder owned by a deployer group is untrusted"},
            {L"O:SYD:P(A;;0x1301bf;;;S-1-5-32-559)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "production: a deployer group with Modify on the key folder is untrusted"},
            {L"O:SYD:P(A;;0x1200af;;;S-1-5-32-559)", kFolder, HKDFGUARD_OK,
             "production: a deployer group that may only create entries in the key folder (RX,WD,AD) is trusted"},
            {L"O:SYD:P(A;;0x1201af;;;S-1-5-32-559)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "production: a deployer group that may also change the key folder's attributes is untrusted"},
            {L"O:SYD:P(A;;0x116;;;S-1-5-32-559)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "production: a deployer group with write access to a key file is untrusted"},
            {L"O:SYD:P(A;;0x40;;;S-1-5-32-559)", kRoot, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "production: a deployer group with FILE_DELETE_CHILD on the drive root is untrusted"},
            {L"O:SYD:P(A;;FR;;;S-1-5-32-559)", kFile, HKDFGUARD_OK,
             "production: a deployer group reading a key file is fine"},
            // A key file inherits nothing from its folder.
            {L"O:SYD:(A;;FA;;;SY)", kFile, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "production: a key file whose DACL is not protected (inherits from its folder) is untrusted"},
            {L"O:SYD:(A;;FA;;;SY)", kFolder, HKDFGUARD_OK,
             "production: a folder whose DACL is not protected is still judged by its ACEs alone"},
            {L"O:SYD:P(A;;0x1301bf;;;BU)", kFolder, HKDFGUARD_ERR_FILE_UNTRUSTED,
             "production: anyone else with Modify on the key folder is untrusted"},
        };
        for (const Case& c : production_cases) {
            int32_t got = verdict(c.sddl, c.object);
            Check(got == c.want, (std::string("key-file trust: ") + c.what).c_str());
            if (got != c.want) std::printf("    (CheckKeyFileSecurity returned %d)\n", got);
        }
        if (!me_is_deployer) {
            Check(verdict(L"O:" + me + L"D:P(A;;FA;;;" + me + L")", kFile) == HKDFGUARD_ERR_FILE_UNTRUSTED,
                  "key-file trust: production: a file owned by this account (not a deployer) is untrusted");
            Check(verdict(L"O:SYD:P(A;;0x116;;;" + me + L")", kFolder) == HKDFGUARD_ERR_FILE_UNTRUSTED,
                  "key-file trust: production: this account (not a deployer) creating entries in the key folder is untrusted");
        } else {
            Skip("production refuses this account's own files (this account is a member of a deployer group)");
        }

        // Policy that fails closed.
        hkdfguard::SetTestDeployerGroupsOverride(std::vector<std::wstring>{L"Everyone"});
        Check(verdict(L"O:SYD:P(A;;FA;;;SY)", kFile) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
              "key-file trust: production: an over-broad DeployerGroups entry fails closed (WIN_GROUP_INVALID)");
        hkdfguard::SetTestDeployerGroupsOverride(std::vector<std::wstring>{L"ThisGroupShouldNotExist12345"});
        Check(verdict(L"O:SYD:P(A;;FA;;;SY)", kFile) == HKDFGUARD_ERR_WIN_GROUP_INVALID,
              "key-file trust: production: an unresolvable DeployerGroups entry fails closed (WIN_GROUP_INVALID)");
        hkdfguard::SetTestSecurityModelOverride(hkdfguard::SecurityModel::Invalid);
        Check(verdict(L"O:SYD:P(A;;FA;;;SY)", kFile) == HKDFGUARD_ERR_POLICY_INVALID,
              "key-file trust: an invalid SecurityModel fails closed (POLICY_INVALID)");
        hkdfguard::SetTestSecurityModelOverride(std::nullopt);
        hkdfguard::SetTestDeployerGroupsOverride(std::nullopt);

        auto plain = [](const std::string& s) {
            return hkdfguard::LooksLikePlaintextKeyForTest(reinterpret_cast<const uint8_t*>(s.data()), s.size());
        };
        std::vector<uint8_t> zeros(HKDFGUARD_DEK_LEN, 0);
        const std::string b64 = Base64Of(zeros, false, true); // "AAAA...A="
        Check(plain(b64), "detector: base64 of a DEK");
        Check(plain(std::string(30, ' ') + b64 + std::string(22, '\n')), "detector: base64 with 96 bytes in all");
        Check(!plain(std::string(31, ' ') + b64 + std::string(22, '\n')), "detector: nothing over 96 bytes is a text DEK");
        Check(!plain(b64.substr(0, 42) + "B="), "detector: base64 whose unused trailing bits are set is not a DEK");
        Check(plain(b64.substr(0, 42) + "E="), "detector: base64 ending in a character with zero trailing bits is a DEK");
        Check(plain("+" + b64.substr(1, 41) + "A"), "detector: 43 characters of standard-alphabet base64 is a DEK");
        Check(!plain("+" + b64.substr(1, 40) + "-A"), "detector: base64 mixing the standard and URL-safe alphabets is not a DEK");
        Check(!plain(b64.substr(0, 42) + "=="), "detector: 44 characters ending \"==\" is not a 32-byte DEK");
        Check(!plain(b64 + "="), "detector: an extra '=' is not a DEK");
        Check(!plain("\v" + b64), "detector: vertical tab is not trimmed (as Rust's trim_ascii)");
        Check(plain(std::string(HKDFGUARD_DEK_LEN, '\0')), "detector: any 32 raw bytes");
        // 32 raw bytes and one line ending, by length and trailing bytes only.
        {
            std::string raw(HKDFGUARD_DEK_LEN, '\0');
            FillRandom(raw.data(), raw.size());
            std::string ends_lf = raw, ends_space = raw;
            ends_lf.back() = '\n';
            ends_space.back() = ' ';
            Check(plain(raw + "\n"), "detector: 32 random bytes + LF");
            Check(plain(raw + "\r\n"), "detector: 32 random bytes + CRLF");
            Check(plain(ends_lf + "\n"), "detector: 32 bytes ending LF, + LF (no trimming)");
            Check(plain(ends_space + "\n"), "detector: 32 bytes ending in a space, + LF (no trimming)");
            Check(plain(ends_lf + "\r\n"), "detector: 32 bytes ending LF, + CRLF (no trimming)");
            Check(plain(std::string(HKDFGUARD_DEK_LEN, '\n') + "\n"), "detector: 32 LF bytes + LF (no trimming)");
            Check(!plain(raw + "\r"), "detector: 32 bytes + CR alone is not a DEK");
            Check(!plain(raw + "\n\n"), "detector: 32 bytes + LF LF is not a DEK");
            Check(!plain(raw + "\n\r"), "detector: 32 bytes + LF CR is not a DEK");
            Check(!plain(raw.substr(2) + "\n"), "detector: 30 bytes + LF (31 in all) is not a DEK");
            Check(!plain(raw.substr(3) + "\r\n"), "detector: 29 bytes + CRLF (31 in all) is not a DEK");
            Check(!plain(raw + " \n"), "detector: 32 bytes + space LF is not a DEK");
        }
        // Further edge cases: trimming, empty input, alphabets, hex.
        Check(plain("\f" + b64 + "\f"), "detector: form feed is trimmed");
        Check(!plain(""), "detector: empty is not a DEK");
        Check(!plain(std::string(50, ' ')), "detector: only whitespace is not a DEK");
        Check(plain(Base64Of(zeros, true, false)), "detector: URL-safe base64 without padding is a DEK");
        Check(plain(std::string(64, 'F')), "detector: 64 uppercase hex digits are a DEK");
        Check(plain("  " + std::string(64, 'a') + "\r\n"), "detector: 64 hex digits with surrounding whitespace are a DEK");
        Check(!plain(std::string(63, 'a') + "g"), "detector: 64 characters with one not hex are not a DEK");
        Check(!plain(std::string(32, 'a') + "\n" + std::string(32, 'a')), "detector: whitespace inside the text is not trimmed");
        Check(!plain(b64.substr(0, 20) + "=" + b64.substr(21)), "detector: '=' anywhere but the end is not a DEK");
    }

    // ---- 24e. The production security model, end to end through the DLL ----
    //           (elevated only). Key files go in an administrator-owned
    //           folder under C:\ with SYSTEM and Administrators full control
    //           and Users read - the deployment layout. A file owned by
    //           Administrators is read; one owned by this account is refused,
    //           until the account is made a direct member of
    //           HkdfGuardDeployers, and refused again once it isn't.
    if (!IsElevated()) {
        Skip("production security model through hkdfguard_open_file (needs elevation)");
    } else {
        ScopedMachinePolicyDword production(L"SecurityModel", 0);
        Check(production.active(), "test setup: pin SecurityModel to production");
        SecurityModelState st = QuerySecurityModel();
        Check(st.rc == HKDFGUARD_OK && st.model == HKDFGUARD_SECURITY_MODEL_PRODUCTION && st.may_write == 1,
              "security_model reports production, under which an elevated administrator may write key files");

        PSID admins = nullptr;
        SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
        AllocateAndInitializeSid(&nt, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &admins);
        std::vector<BYTE> me_buffer;
        {
            DWORD size = 0;
            GetTokenInformation(GetCurrentProcessToken(), TokenUser, nullptr, 0, &size);
            me_buffer.resize(size);
            GetTokenInformation(GetCurrentProcessToken(), TokenUser, me_buffer.data(), size, &size);
        }
        PSID me = reinterpret_cast<TOKEN_USER*>(me_buffer.data())->User.Sid;

        const std::wstring folder = L"C:\\HkdfGuardProdTest-" + std::to_wstring(GetCurrentProcessId());
        const bool folder_ok = CreateDirectoryW(folder.c_str(), nullptr) &&
                               SetProtectedDacl(folder, L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)") &&
                               SetOwner(folder, admins);
        Check(folder_ok, "test setup: an administrator-owned key folder under C:\\");
        // A key file root too (KeyRootPaths), as a deployment's would be;
        // the run's own pin comes back when this section ends.
        ScopedMachinePolicyMultiSz folder_root(L"KeyRootPaths", std::vector<std::wstring>{TestKeyRoot(), folder});
        Check(folder_root.active(), "test setup: allow key files in that folder (KeyRootPaths)");
        const std::wstring admin_file = folder + L"\\deployed.key";
        const std::wstring own_file = folder + L"\\own.key";
        const std::wstring inherited_file = folder + L"\\inherited.key";
        // Each with its own protected DACL, as wrap writes one - except
        // inherited.key, which keeps what it inherited from the folder, as
        // a file copied into it would.
        const bool files_ok = WriteTestFile(admin_file, wrapped) && SetOwner(admin_file, admins) &&
                              SetProtectedDacl(admin_file, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x1200a9;;;BU)") &&
                              WriteTestFile(own_file, wrapped) && SetOwner(own_file, me) &&
                              SetProtectedDacl(own_file, L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)") &&
                              WriteTestFile(inherited_file, wrapped) && SetOwner(inherited_file, admins);
        Check(files_ok, "test setup: one key file owned by Administrators, one by this account, one inheriting its DACL");

        auto open_rc = [](const std::wstring& path) {
            std::vector<uint8_t> out(HKDFGUARD_WRAPPED_MAX_LEN);
            int32_t len = static_cast<int32_t>(out.size());
            return hkdfguard_open_file(ToUtf8(path).c_str(), out.data(), &len);
        };
        if (folder_ok && files_ok) {
            Check(open_rc(admin_file) == HKDFGUARD_OK, "production: a key file owned by Administrators is read");
            Check(open_rc(inherited_file) == HKDFGUARD_ERR_FILE_UNTRUSTED,
                  "production: a key file owned by Administrators whose DACL is inherited from its folder is refused");

            // Is this account already a deployer, through the machine's own
            // policy? Then "refused" can't be shown.
            bool already_deployer = false;
            for (const auto& p : hkdfguard::ResolveDeployerPrincipals(hkdfguard::LoadDeployerGroupsPolicy()).members) {
                already_deployer = already_deployer || EqualSid(me, const_cast<BYTE*>(p.data()));
            }
            if (already_deployer) {
                Skip("production refuses this account's own key file (it is already a deployer on this machine)");
            } else {
                Check(open_rc(own_file) == HKDFGUARD_ERR_FILE_UNTRUSTED,
                      "production: a key file owned by this account (not a deployer) is refused");

                // Make it a deployer: a direct member of HkdfGuardDeployers
                // (created for the test if the MSI hasn't).
                bool created_group = false;
                LOCALGROUP_INFO_1 group_info{const_cast<LPWSTR>(L"HkdfGuardDeployers"),
                                             const_cast<LPWSTR>(L"hkdfguard test")};
                NET_API_STATUS add = NetLocalGroupAdd(nullptr, 1, reinterpret_cast<LPBYTE>(&group_info), nullptr);
                created_group = add == NERR_Success;

                // A group nested in HkdfGuardDeployers is never trusted, nor
                // are its members: Authenticated Users, of which this account
                // is a member, is added first - and this account's key file
                // must stay refused.
                PSID authenticated_users = nullptr;
                ConvertStringSidToSidW(L"S-1-5-11", &authenticated_users);
                LOCALGROUP_MEMBERS_INFO_0 nested{authenticated_users};
                if (authenticated_users != nullptr &&
                    NetLocalGroupAddMembers(nullptr, L"HkdfGuardDeployers", 0, reinterpret_cast<LPBYTE>(&nested), 1) ==
                            NERR_Success) {
                    Check(open_rc(own_file) == HKDFGUARD_ERR_FILE_UNTRUSTED,
                          "production: Authenticated Users nested in HkdfGuardDeployers makes none of its members trusted");
                    bool listed = false;
                    const hkdfguard::DeployerPrincipals resolved = hkdfguard::ResolveDeployerPrincipals({});
                    for (const auto* list : {&resolved.members, &resolved.groups}) {
                        for (const auto& p : *list) {
                            listed = listed || EqualSid(authenticated_users, const_cast<BYTE*>(p.data()));
                        }
                    }
                    Check(!listed, "production: a nested over-broad group is never a trusted deployer principal");
                    NetLocalGroupDelMembers(nullptr, L"HkdfGuardDeployers", 0, reinterpret_cast<LPBYTE>(&nested), 1);
                } else {
                    Check(false, "test setup: add Authenticated Users to HkdfGuardDeployers");
                }
                if (authenticated_users != nullptr) LocalFree(authenticated_users);

                LOCALGROUP_MEMBERS_INFO_0 member{me};
                const bool added = NetLocalGroupAddMembers(nullptr, L"HkdfGuardDeployers", 0,
                                                           reinterpret_cast<LPBYTE>(&member), 1) == NERR_Success;
                Check(added, "test setup: add this account to HkdfGuardDeployers");
                if (added) {
                    Check(open_rc(own_file) == HKDFGUARD_OK,
                          "production: a key file owned by a direct member of HkdfGuardDeployers is read");

                    // KEY-1: the folder may let HkdfGuardDeployers create
                    // entries, as the admin guide's recipe does, but not
                    // modify it: Modify would reach the members of any
                    // group nested in HkdfGuardDeployers.
                    std::wstring deployers_sid;
                    {
                        BYTE sid_buffer[SECURITY_MAX_SID_SIZE] = {};
                        DWORD sid_size = sizeof(sid_buffer);
                        wchar_t domain[256] = {};
                        DWORD domain_size = ARRAYSIZE(domain);
                        SID_NAME_USE use = SidTypeUnknown;
                        wchar_t* text = nullptr;
                        if (LookupAccountNameW(nullptr, L"HkdfGuardDeployers", sid_buffer, &sid_size, domain,
                                               &domain_size, &use) &&
                            ConvertSidToStringSidW(sid_buffer, &text)) {
                            deployers_sid = text;
                            LocalFree(text);
                        }
                    }
                    int group_trust = -1;
                    Check(!deployers_sid.empty() &&
                              hkdfguard_key_file_principal_trusted(ToUtf8(deployers_sid).c_str(), &group_trust) ==
                                  HKDFGUARD_OK &&
                              group_trust == HKDFGUARD_KEY_FILE_PRINCIPAL_CREATE_ONLY,
                          "production: key_file_principal_trusted reports HkdfGuardDeployers as trusted to create "
                          "entries only (2)");
                    const std::wstring folder_base = L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
                    const bool modify_set = !deployers_sid.empty() &&
                                            SetProtectedDacl(folder, folder_base + L"(A;OICI;0x1301bf;;;" + deployers_sid + L")");
                    Check(modify_set, "test setup: grant HkdfGuardDeployers Modify on the key folder");
                    if (modify_set) {
                        Check(open_rc(own_file) == HKDFGUARD_ERR_FILE_UNTRUSTED,
                              "production: a key folder granting HkdfGuardDeployers Modify is refused");
                    }
                    const bool create_set = !deployers_sid.empty() &&
                                            SetProtectedDacl(folder, folder_base + L"(A;CI;0x1200af;;;" + deployers_sid + L")");
                    Check(create_set, "test setup: grant HkdfGuardDeployers create rights only on the key folder");
                    if (create_set) {
                        Check(open_rc(own_file) == HKDFGUARD_OK,
                              "production: a key folder letting HkdfGuardDeployers only create entries (RX,WD,AD) is read");
                    }
                    SetProtectedDacl(folder, folder_base);
                    NetLocalGroupDelMembers(nullptr, L"HkdfGuardDeployers", 0, reinterpret_cast<LPBYTE>(&member), 1);
                    Check(open_rc(own_file) == HKDFGUARD_ERR_FILE_UNTRUSTED,
                          "production: ...and refused again once the account is no longer a member");
                }
                if (created_group) {
                    NetLocalGroupDel(nullptr, L"HkdfGuardDeployers");
                }
            }
        }
        DeleteFileW(admin_file.c_str());
        DeleteFileW(own_file.c_str());
        DeleteFileW(inherited_file.c_str());
        RemoveDirectoryW(folder.c_str());
        FreeSid(admins);
    }

    // ---- 25. KeyStoragePolicy is honored for all three values, forced via ----
    //          a test-only override so this doesn't depend on this
    //          machine's real registry policy setting or TPM/vTPM
    //          availability (see policy.h's SetTestPolicyOverride and
    //          CheckPolicyCreatesKek above). The checks above exercise the
    //          real, registry-reading LoadEffectivePolicy() inside
    //          HkdfGuard.dll; the override lives in a separate copy of
    //          policy.cpp's state compiled into this .exe (see
    //          tests/CMakeLists.txt), so it cannot affect the DLL.
    CheckPolicyCreatesKek(
        hkdfguard::KeyStoragePolicy::SoftwareOnly,
        L"hkdfguardwin.test.policy.softwareonly",
        "SoftwareOnly policy",
        /*tpmMayBeUnavailable=*/false);

    CheckPolicyCreatesKek(
        hkdfguard::KeyStoragePolicy::PreferTpm,
        L"hkdfguardwin.test.policy.prefertpm",
        "PreferTpm policy",
        /*tpmMayBeUnavailable=*/false); // always succeeds: falls back to software when there's no TPM

    CheckPolicyCreatesKek(
        hkdfguard::KeyStoragePolicy::RequireTpm,
        L"hkdfguardwin.test.policy.requiretpm",
        "RequireTpm policy",
        /*tpmMayBeUnavailable=*/true); // no fallback - may legitimately fail without real TPM hardware

    // ---- 25b. An invalid KeyStoragePolicy value fails closed with ----
    //           HKDFGUARD_ERR_POLICY_INVALID, rather than being silently
    //           treated as PreferTpm (see policy.h for why this fails
    //           closed). Forced via the same test-only override as section
    //           25, so this needs neither a real bad registry value nor
    //           elevation: KekExists/CreateKek/OpenKekForWrap read policy
    //           before calling into NCrypt. (OpenKekForUnwrap has the same
    //           guard - see kek_store.cpp - but only after opening a real
    //           key, so it isn't checked separately here.)
    hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::Invalid);

    bool kek_exists_rejects_invalid_policy = false;
    try {
        hkdfguard::KekExists(kServiceLifecycleWide);
    } catch (const hkdfguard::HkdfGuardError &e) {
        kek_exists_rejects_invalid_policy = (e.code() == HKDFGUARD_ERR_POLICY_INVALID);
    } catch (...) {
        // best-effort: the flag keeps its failing default, so the Check below reports it.
    }
    Check(kek_exists_rejects_invalid_policy, "KekExists fails closed with POLICY_INVALID for an unrecognized policy value");

    Check(
        InternalCreateKekResult(kServiceLifecycleWide) == HKDFGUARD_ERR_POLICY_INVALID,
        "create_kek fails closed with POLICY_INVALID for an unrecognized policy value");

    bool wrap_rejects_invalid_policy = false;
    try {
        hkdfguard::OpenKekForWrap(kServiceLifecycleWide);
    } catch (const hkdfguard::HkdfGuardError &e) {
        wrap_rejects_invalid_policy = (e.code() == HKDFGUARD_ERR_POLICY_INVALID);
    } catch (...) {
        // best-effort: the flag keeps its failing default, so the Check below reports it.
    }
    Check(wrap_rejects_invalid_policy, "wrap fails closed with POLICY_INVALID for an unrecognized policy value");

    hkdfguard::SetTestPolicyOverride(std::nullopt);

    // ---- 25c. A machine with no usable TPM (bare server, VM without a ----
    //           vTPM, container) under the default PreferTpm policy: every
    //           entry point must agree on falling through to the software
    //           provider. Simulated by redirecting the "TPM" provider name
    //           at one no provider is registered under (see kek_store.h's
    //           SetTestTpmProviderNameOverride - a test-only seam, absent
    //           from HkdfGuard.dll), so this is deterministic on hardware
    //           that does have a TPM. KekExists must fall back just as
    //           CreateKek and OpenKekForWrap do, or hkdfguard_kek_exists (and
    //           so the CLI's `provision`) would fail on exactly the hosts the
    //           fallback is for. The RequireTpm half checks the opposite contract: with no
    //           TPM, "exists?" must fail closed with PROVIDER_ERROR rather than
    //           answer from the software provider.
    constexpr const wchar_t* kServiceNoTpmWide = L"hkdfguardwin.test.policy.notpm";
    hkdfguard::SetTestTpmProviderNameOverride(L"hkdfguard-native-windows test: no such provider");

    hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::PreferTpm);
    bool no_tpm_exists_is_false = false;
    try {
        no_tpm_exists_is_false = !hkdfguard::KekExists(kServiceNoTpmWide);
    } catch (const hkdfguard::HkdfGuardError &e) {
        std::printf("    (KekExists threw code %d: %s)\n", e.code(), e.what());
    } catch (...) {
        // best-effort: the flag keeps its failing default, so the Check below reports it.
    }
    Check(no_tpm_exists_is_false, "PreferTpm with no TPM: KekExists falls through to software and reports false (not PROVIDER_ERROR)");

    // The create/exists/open/delete sequence needs elevation like every other
    // KEK creation in this suite; without it, it is reported as skipped.
    try {
        hkdfguard::CreateKek(kServiceNoTpmWide);
        Check(true, "PreferTpm with no TPM: create_kek falls back to the software provider");
        Check(hkdfguard::KekExists(kServiceNoTpmWide), "PreferTpm with no TPM: KekExists reports true via the software provider afterward");
        hkdfguard::ResolvedKek kek = hkdfguard::OpenKekForWrap(kServiceNoTpmWide);
        Check(kek.provider_type == hkdfguard::kProviderTypeSoftware, "PreferTpm with no TPM: the KEK actually opened is software-backed");
        hkdfguard::DeleteKek(kServiceNoTpmWide, hkdfguard::kProviderTypeSoftware, hkdfguard::kCurrentKeyId);
    } catch (const std::exception &e) {
        CheckNeedsElevation(false, "PreferTpm with no TPM: create/exists/open/delete sequence should succeed");
        std::printf("    (%s)\n", e.what());
    }

    hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::RequireTpm);
    bool require_tpm_no_tpm_fails_closed = false;
    try {
        hkdfguard::KekExists(kServiceNoTpmWide);
    } catch (const hkdfguard::HkdfGuardError &e) {
        require_tpm_no_tpm_fails_closed = (e.code() == HKDFGUARD_ERR_PROVIDER_ERROR);
    } catch (...) {
        // best-effort: the flag keeps its failing default, so the Check below reports it.
    }
    Check(require_tpm_no_tpm_fails_closed, "RequireTpm with no TPM: KekExists fails closed with PROVIDER_ERROR, never answers from software");

    hkdfguard::SetTestPolicyOverride(std::nullopt);
    hkdfguard::SetTestTpmProviderNameOverride(std::nullopt);

    // ---- 25d. Re-provisioning a KEK whose ACL has been widened since ----
    //           creation (or that was pre-planted with a wide ACL) fails
    //           with HKDFGUARD_ERR_KEK_INVALID, and the key is left
    //           exactly where it was - never deleted or replaced. An
    //           existing key under the service's name only counts as
    //           "already provisioned" if its ACL admits no one it shouldn't.
    //           SoftwareOnly keeps this off the TPM so it's
    //           deterministic; elevated-only (KEK creation), so it's skipped
    //           when not elevated.
    constexpr const wchar_t* kServiceAclWidenedWide = L"hkdfguardwin.test.aclwidened";
    hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::SoftwareOnly);
    bool acl_widened_created = false;
    try {
        hkdfguard::CreateKek(kServiceAclWidenedWide);
        acl_widened_created = true;

        // Baseline: re-provisioning an untouched KEK succeeds - the ACL
        // check must not reject our own keys.
        Check(
            InternalCreateKekResult(kServiceAclWidenedWide) == HKDFGUARD_OK,
            "create_kek accepts its own, unmodified existing KEK");
        Check(CodeOf([&] { hkdfguard::OpenKekForWrap(kServiceAclWidenedWide); }) == HKDFGUARD_OK,
              "wrap's KEK open accepts its own, unmodified KEK (the ACL check doesn't reject our own keys)");

        // Widen the finalized key's DACL to include Everyone, as an
        // administrator (or a pre-planted key) could.
        NCRYPT_PROV_HANDLE prov = 0;
        NCRYPT_KEY_HANDLE key = 0;
        SECURITY_STATUS st = NCryptOpenStorageProvider(&prov, MS_KEY_STORAGE_PROVIDER, 0);
        if (st == ERROR_SUCCESS) {
            st = NCryptOpenKey(prov, &key, L"hkdfguardwin_hkdfguardwin.test.aclwidened_v1", 0,
                               NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
        }
        bool widened = false;
        if (st == ERROR_SUCCESS) {
            BYTE sys[SECURITY_MAX_SID_SIZE], adm[SECURITY_MAX_SID_SIZE], world[SECURITY_MAX_SID_SIZE];
            DWORD s1 = sizeof(sys), s2 = sizeof(adm), s3 = sizeof(world);
            CreateWellKnownSid(WinLocalSystemSid, nullptr, sys, &s1);
            CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm, &s2);
            CreateWellKnownSid(WinWorldSid, nullptr, world, &s3);
            EXPLICIT_ACCESSW ea[3] = {};
            PSID sids[3] = {sys, adm, world};
            ACCESS_MASK masks[3] = {GENERIC_ALL, GENERIC_ALL, GENERIC_READ};
            for (int i = 0; i < 3; ++i) {
                ea[i].grfAccessPermissions = masks[i];
                ea[i].grfAccessMode = GRANT_ACCESS;
                ea[i].grfInheritance = NO_INHERITANCE;
                ea[i].Trustee.TrusteeForm = TRUSTEE_IS_SID;
                ea[i].Trustee.TrusteeType = TRUSTEE_IS_GROUP;
                ea[i].Trustee.ptstrName = static_cast<LPWSTR>(sids[i]);
            }
            PACL acl = nullptr;
            if (SetEntriesInAclW(3, ea, nullptr, &acl) == ERROR_SUCCESS) {
                SECURITY_DESCRIPTOR sd{};
                InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
                SetSecurityDescriptorDacl(&sd, TRUE, acl, FALSE);
                DWORD need = 0;
                MakeSelfRelativeSD(&sd, nullptr, &need);
                std::vector<BYTE> rel(need);
                if (MakeSelfRelativeSD(&sd, rel.data(), &need)) {
                    widened = NCryptSetProperty(key, NCRYPT_SECURITY_DESCR_PROPERTY, rel.data(),
                                                static_cast<DWORD>(rel.size()), DACL_SECURITY_INFORMATION) ==
                              ERROR_SUCCESS;
                }
                LocalFree(acl);
            }
        }
        if (key) NCryptFreeObject(key);
        if (prov) NCryptFreeObject(prov);
        Check(widened, "test setup: existing KEK's ACL widened to grant Everyone read");

        if (widened) {
            Check(
                InternalCreateKekResult(kServiceAclWidenedWide) == HKDFGUARD_ERR_KEK_INVALID,
                "create_kek rejects an existing KEK whose ACL grants an over-broad principal (KEK_INVALID)");
            // Not only at provisioning: wrap and unwrap refuse it too, for a
            // caller that can read the ACL (this elevated test can).
            Check(CodeOf([&] { hkdfguard::OpenKekForWrap(kServiceAclWidenedWide); }) == HKDFGUARD_ERR_KEK_INVALID,
                  "wrap refuses a KEK whose ACL was widened after provisioning (KEK_INVALID)");
            Check(CodeOf([&] {
                      hkdfguard::OpenKekForUnwrap(kServiceAclWidenedWide, hkdfguard::kProviderTypeSoftware,
                                                  hkdfguard::kCurrentKeyId);
                  }) == HKDFGUARD_ERR_KEK_INVALID,
                  "unwrap refuses a KEK whose ACL was widened after provisioning (KEK_INVALID)");
            Check(
                hkdfguard::KekExists(kServiceAclWidenedWide),
                "a KEK rejected for its ACL is left in place, not deleted");
        }
    } catch (const std::exception &e) {
        CheckNeedsElevation(false, "widened-ACL scenario: KEK setup should succeed");
        std::printf("    (%s)\n", e.what());
    }
    if (acl_widened_created) {
        try {
            hkdfguard::DeleteKek(kServiceAclWidenedWide, hkdfguard::kProviderTypeSoftware, hkdfguard::kCurrentKeyId);
        } catch (...) {
            // best-effort: cleanup of this scenario's KEK; it is not what the test checks.
        }
    }
    hkdfguard::SetTestPolicyOverride(std::nullopt);

    const bool elevated = IsElevated();
    const bool hasTpm = HasTpmProvider();
    std::printf("    (elevated: %s, TPM provider available: %s)\n", elevated ? "yes" : "no", hasTpm ? "yes" : "no");

    // ---- 26. PreferTpm falls back to software only when the TPM is ----
    //          provably unusable (kek_store.cpp's TpmUnusableError). Faults
    //          are injected through the test-only SetTestTpmFaults seam.
    {
        hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::PreferTpm);

        // 26a. A TPM that errors while being probed (here: not ready) may
        //      have a KEK behind it, so nothing may fall back: KekExists must
        //      not answer "false" from software, wrap must not open the
        //      software provider, and create must not make a software KEK.
        //      The fault is injected at NCryptOpenKey, which is only reached
        //      once the TPM provider itself has opened. Without one (e.g. a
        //      hosted CI runner), opening the provider fails first - which is
        //      correctly treated as "no TPM" and falls back - so the injected
        //      fault is never hit and this scenario can't be staged.
        constexpr const wchar_t* kServiceProbeFault = L"hkdfguardwin.test.fallback.probefault";
        if (hasTpm) {
            hkdfguard::TestTpmFaults notReady;
            notReady.openKeyStatus = NTE_DEVICE_NOT_READY;
            hkdfguard::SetTestTpmFaults(notReady);
            Check(CodeOf([&] { hkdfguard::KekExists(kServiceProbeFault); }) == HKDFGUARD_ERR_PROVIDER_ERROR,
                  "PreferTpm, TPM probe error: KekExists fails with PROVIDER_ERROR instead of answering from software");
            Check(CodeOf([&] { hkdfguard::OpenKekForWrap(kServiceProbeFault); }) == HKDFGUARD_ERR_PROVIDER_ERROR,
                  "PreferTpm, TPM probe error: wrap fails with PROVIDER_ERROR instead of falling back");
            Check(CodeOf([&] { hkdfguard::CreateKek(kServiceProbeFault); }) == HKDFGUARD_ERR_PROVIDER_ERROR,
                  "PreferTpm, TPM probe error: create_kek fails with PROVIDER_ERROR instead of falling back");
            Check(!MachineKeyExists(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceProbeFault)),
                  "PreferTpm, TPM probe error: no software KEK is created");
        } else {
            Skip("PreferTpm, TPM probe error: no fallback (needs the TPM provider to open on this machine)");
        }
        hkdfguard::SetTestTpmFaults({});
        DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceProbeFault));

        // 26b. A TPM that reports no device does fall back.
        constexpr const wchar_t* kServiceNoDevice = L"hkdfguardwin.test.fallback.nodevice";
        hkdfguard::TestTpmFaults noDevice;
        noDevice.openKeyStatus = TBS_E_TPM_NOT_FOUND;
        hkdfguard::SetTestTpmFaults(noDevice);
        bool noDeviceExists = true;
        Check(CodeOf([&] { noDeviceExists = hkdfguard::KekExists(kServiceNoDevice); }) == HKDFGUARD_OK && !noDeviceExists,
              "PreferTpm, TPM reports no device: KekExists falls back to software and reports false");
        if (elevated) {
            Check(CodeOf([&] { hkdfguard::CreateKek(kServiceNoDevice); }) == HKDFGUARD_OK,
                  "PreferTpm, TPM reports no device: create_kek falls back to the software provider");
            uint8_t openedType = 0;
            Check(CodeOf([&] { openedType = hkdfguard::OpenKekForWrap(kServiceNoDevice).provider_type; }) ==
                          HKDFGUARD_OK &&
                      openedType == hkdfguard::kProviderTypeSoftware,
                  "PreferTpm, TPM reports no device: wrap opens the software KEK");
        } else {
            Skip("PreferTpm, TPM reports no device: create_kek falls back (needs elevation)");
        }
        hkdfguard::SetTestTpmFaults({});
        DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceNoDevice));

        // 26c. An existing TPM KEK that fails verification must not be
        //      sidestepped by a software KEK. Needs a real TPM KEK.
        constexpr const wchar_t* kServiceVerifyFault = L"hkdfguardwin.test.fallback.verifyfault";
        if (elevated && hasTpm) {
            bool tpmCreated = CodeOf([&] { hkdfguard::CreateKek(kServiceVerifyFault); }) == HKDFGUARD_OK &&
                              MachineKeyExists(MS_PLATFORM_CRYPTO_PROVIDER, KekNameFor(kServiceVerifyFault));
            Check(tpmCreated, "test setup: PreferTpm creates a real TPM KEK");
            if (tpmCreated) {
                hkdfguard::TestTpmFaults verifyFails;
                verifyFails.failVerification = true;
                hkdfguard::SetTestTpmFaults(verifyFails);
                Check(CodeOf([&] { hkdfguard::CreateKek(kServiceVerifyFault); }) == HKDFGUARD_ERR_PROVIDER_ERROR,
                      "PreferTpm, existing TPM KEK fails verification: create_kek fails instead of falling back");
                Check(!MachineKeyExists(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceVerifyFault)),
                      "PreferTpm, existing TPM KEK fails verification: no software KEK is created beside it");
                Check(CodeOf([&] { hkdfguard::OpenKekForWrap(kServiceVerifyFault); }) == HKDFGUARD_ERR_PROVIDER_ERROR,
                      "PreferTpm, existing TPM KEK fails verification: wrap fails instead of falling back");
                Check(MachineKeyExists(MS_PLATFORM_CRYPTO_PROVIDER, KekNameFor(kServiceVerifyFault)),
                      "PreferTpm, existing TPM KEK fails verification: the TPM KEK is left in place");
                hkdfguard::SetTestTpmFaults({});
            }
        } else {
            Skip("PreferTpm, existing TPM KEK fails verification: no fallback (needs elevation and a TPM)");
        }
        hkdfguard::SetTestTpmFaults({});
        DeleteMachineKeyQuiet(MS_PLATFORM_CRYPTO_PROVIDER, KekNameFor(kServiceVerifyFault));
        DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceVerifyFault));

        // 26d. Creating the TPM KEK fails: only a status that says the TPM
        //      can't hold one falls back (remediation KEK-8). A busy or
        //      not-ready TPM fails the create, leaving no KEK anywhere.
        constexpr const wchar_t* kServiceCreateFault = L"hkdfguardwin.test.fallback.createfault";
        if (elevated && hasTpm) {
            DeleteMachineKeyQuiet(MS_PLATFORM_CRYPTO_PROVIDER, KekNameFor(kServiceCreateFault));
            DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceCreateFault));
            hkdfguard::TestTpmFaults busy;
            busy.finalizeStatus = NTE_DEVICE_NOT_READY;
            hkdfguard::SetTestTpmFaults(busy);
            Check(CodeOf([&] { hkdfguard::CreateKek(kServiceCreateFault); }) == HKDFGUARD_ERR_PROVIDER_ERROR,
                  "PreferTpm, TPM not ready while creating: create_kek fails with PROVIDER_ERROR");
            Check(!MachineKeyExists(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceCreateFault)) &&
                      !MachineKeyExists(MS_PLATFORM_CRYPTO_PROVIDER, KekNameFor(kServiceCreateFault)),
                  "PreferTpm, TPM not ready while creating: no software KEK is created, and no TPM KEK is left");
            hkdfguard::TestTpmFaults unsupported;
            unsupported.finalizeStatus = NTE_NOT_SUPPORTED;
            hkdfguard::SetTestTpmFaults(unsupported);
            Check(CodeOf([&] { hkdfguard::CreateKek(kServiceCreateFault); }) == HKDFGUARD_OK &&
                      MachineKeyExists(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceCreateFault)) &&
                      !MachineKeyExists(MS_PLATFORM_CRYPTO_PROVIDER, KekNameFor(kServiceCreateFault)),
                  "PreferTpm, TPM can't hold the KEK (NTE_NOT_SUPPORTED): create_kek falls back to software");
        } else {
            Skip("PreferTpm, creating the TPM KEK fails: the allow-list (needs elevation and a TPM)");
        }
        hkdfguard::SetTestTpmFaults({});
        DeleteMachineKeyQuiet(MS_PLATFORM_CRYPTO_PROVIDER, KekNameFor(kServiceCreateFault));
        DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, KekNameFor(kServiceCreateFault));

        hkdfguard::SetTestPolicyOverride(std::nullopt);
    }

    // ---- 27. A pre-planted key under a service's name that this library ----
    //          would never create is refused by create and wrap, and left in
    //          place. SoftwareOnly keeps it deterministic. Planting a
    //          machine key needs elevation.
    {
        struct Planted {
            const wchar_t* service;
            LPCWSTR algorithm;
            LPCWSTR curve;
            DWORD export_policy;
            const char* label;
        };
        const Planted planted[] = {
            {L"hkdfguardwin.test.planted.brainpool", NCRYPT_ECDH_ALGORITHM, BCRYPT_ECC_CURVE_BRAINPOOLP256R1, 0,
             "a brainpoolP256r1 key (256-bit, wrong curve)"},
            {L"hkdfguardwin.test.planted.p384", NCRYPT_ECDH_P384_ALGORITHM, nullptr, 0, "a P-384 key"},
            {L"hkdfguardwin.test.planted.exportable", NCRYPT_ECDH_P256_ALGORITHM, nullptr,
             NCRYPT_ALLOW_EXPORT_FLAG | NCRYPT_ALLOW_PLAINTEXT_EXPORT_FLAG, "an exportable P-256 key"},
            // Archiving allows a one-time export (remediation KEK-4).
            {L"hkdfguardwin.test.planted.archivable", NCRYPT_ECDH_P256_ALGORITHM, nullptr,
             NCRYPT_ALLOW_ARCHIVING_FLAG | NCRYPT_ALLOW_PLAINTEXT_ARCHIVING_FLAG, "an archivable P-256 key"},
        };
        hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::SoftwareOnly);
        for (const Planted& p : planted) {
            const std::wstring name = KekNameFor(p.service);
            const std::string label(p.label);
            if (!elevated) {
                Skip(("pre-planted " + label + " is refused (needs elevation)").c_str());
                continue;
            }
            DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, name);
            bool plantedOk = PlantSoftwareKey(name, p.algorithm, p.curve, p.export_policy);
            Check(plantedOk, ("test setup: plant " + label).c_str());
            if (plantedOk) {
                Check(CodeOf([&] { hkdfguard::CreateKek(p.service); }) == HKDFGUARD_ERR_PROVIDER_ERROR,
                      ("create_kek refuses a pre-planted " + label).c_str());
                Check(CodeOf([&] { hkdfguard::OpenKekForWrap(p.service); }) == HKDFGUARD_ERR_PROVIDER_ERROR,
                      ("wrap refuses a pre-planted " + label).c_str());
                Check(MachineKeyExists(MS_KEY_STORAGE_PROVIDER, name),
                      ("a refused pre-planted " + label + " is left in place").c_str());
            }
            DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, name);
        }
        hkdfguard::SetTestPolicyOverride(std::nullopt);
    }

    // ---- 28. Re-provisioning refuses an existing KEK whose ACL grants an ----
    //          over-broad principal through a conditional (callback) allow
    //          ACE, or grants one of the broad groups on the denylist.
    //          Complements 25d, which covers a plain grant to Everyone.
    {
        constexpr const wchar_t* kServiceAclEntries = L"hkdfguardwin.test.aclentries";
        const std::wstring name = KekNameFor(kServiceAclEntries);
        struct AclCase {
            const wchar_t* sddl;
            const char* label;
        };
        const AclCase cases[] = {
            {L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(XA;;GR;;;WD;(Member_of {SID(BA)}))",
             "a conditional allow ACE for Everyone"},
            {L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;S-1-5-80-0)", "a grant to NT SERVICE\\ALL SERVICES"},
            {L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;S-1-5-113)", "a grant to NT AUTHORITY\\Local account"},
            {L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;S-1-5-64-10)", "a grant to NT AUTHORITY\\NTLM Authentication"},
            // S-1-5-21-1-2-3-513 is nobody's real "None" group, which is the
            // point: the existing-key check must recognize RID 513 by shape,
            // without resolving the SID.
            {L"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GR;;;S-1-5-21-1-2-3-513)", "a grant to a Domain Users/None group (RID 513)"},
        };
        if (!elevated) {
            Skip("existing-KEK ACL checks for conditional and newly denied grants (needs elevation)");
        } else {
            hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::SoftwareOnly);
            DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, name);
            bool created = CodeOf([&] { hkdfguard::CreateKek(kServiceAclEntries); }) == HKDFGUARD_OK;
            Check(created, "test setup: create a KEK for the ACL-entry checks");
            if (created) {
                // A legitimate ACL (no over-broad grants) must still pass, so
                // each case is a real rejection, not a broken check.
                bool baselineSet = SetSoftwareKeyDacl(name, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
                Check(baselineSet && CodeOf([&] { hkdfguard::CreateKek(kServiceAclEntries); }) == HKDFGUARD_OK,
                      "create_kek accepts an existing KEK whose ACL is just SYSTEM and Administrators");
                for (const AclCase& c : cases) {
                    const std::string label(c.label);
                    bool set = SetSoftwareKeyDacl(name, c.sddl);
                    Check(set, ("test setup: set an ACL with " + label).c_str());
                    if (set) {
                        Check(CodeOf([&] { hkdfguard::CreateKek(kServiceAclEntries); }) ==
                                  HKDFGUARD_ERR_KEK_INVALID,
                              ("create_kek rejects an existing KEK whose ACL has " + label).c_str());
                        Check(MachineKeyExists(MS_KEY_STORAGE_PROVIDER, name),
                              ("a KEK rejected for " + label + " is left in place").c_str());
                    }
                }
            }
            DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, name);
            hkdfguard::SetTestPolicyOverride(std::nullopt);
        }
    }

    // ---- 29. Golden payload: the derivation and wire format are pinned. ----
    //          Wrap and unwrap share the library's code, so a change to the
    //          HKDF info, hash, salt, AAD, IKM byte order or layout would
    //          still round-trip - while silently breaking every payload
    //          already deployed (and rollback depends on those). Two checks:
    //          (a) the documented construction, computed independently of
    //          src/ with fixed keys and nonce, reproduces the frozen payload;
    //          (b) the shipped DLL unwraps the frozen payload to the known
    //          DEK, once the golden KEK is imported (needs elevation).
    {
        std::vector<uint8_t> independent;
        bool built = BuildGoldenPayloadIndependently(independent);
        Check(built, "golden payload: the documented construction can be computed independently");
        if (std::string_view(kGoldenPayloadHex).empty()) {
            std::printf("    (golden payload not frozen yet; computed: %s)\n", ToHex(independent).c_str());
            Check(false, "golden payload: kGoldenPayloadHex is frozen in the test source");
        } else {
            std::vector<uint8_t> golden = FromHex(kGoldenPayloadHex);
            Check(built && independent == golden,
                  "golden payload: the documented construction reproduces the frozen payload byte for byte");

            // (c) The library's own derivation, without elevation: the golden
            // KEK imported as an unnamed, in-memory Software KSP key (nothing
            // persisted, no machine key store), run through this test's
            // compiled copy of DeriveWrappingKey over the golden payload's own
            // authenticated bytes. It must give the reference script's
            // wrapping key (kGoldenWrappingKey).
            {
                std::vector<uint8_t> derived;
                int32_t derive_rc = CodeOf([&] {
                    hkdfguard::ScopedNCryptProv prov;
                    hkdfguard::ScopedNCryptKey key;
                    std::vector<uint8_t> blob = EccPrivateBlob(kGoldenKekX, kGoldenKekY, kGoldenKekD);
                    if (NCryptOpenStorageProvider(prov.put(), MS_KEY_STORAGE_PROVIDER, 0) != ERROR_SUCCESS ||
                        NCryptImportKey(prov.get(), 0, BCRYPT_ECCPRIVATE_BLOB, nullptr, key.put(), blob.data(),
                                        static_cast<DWORD>(blob.size()), NCRYPT_SILENT_FLAG) != ERROR_SUCCESS) {
                        throw std::runtime_error("import the golden KEK as an ephemeral key");
                    }
                    std::vector<uint8_t> authenticated(golden.begin(), golden.begin() + hkdfguard::kHeaderLen);
                    authenticated.insert(authenticated.end(), golden.begin() + hkdfguard::kFingerprintOffset,
                                         golden.begin() + hkdfguard::kFingerprintOffset + hkdfguard::kFingerprintLen);
                    hkdfguard::SecureBuffer<32> wrapping_key;
                    hkdfguard::DeriveWrappingKey(prov.get(), key.get(), kGoldenService, authenticated, wrapping_key);
                    derived.assign(wrapping_key.data(), wrapping_key.data() + wrapping_key.size());
                });
                Check(derive_rc == HKDFGUARD_OK && ToHex(derived) == kGoldenWrappingKey,
                      "golden payload: the library's DeriveWrappingKey gives the reference wrapping key");
                if (derive_rc != HKDFGUARD_OK || derived.empty()) {
                    std::printf("    (derivation returned %d)\n", derive_rc);
                } else if (ToHex(derived) != kGoldenWrappingKey) {
                    std::printf("    (derived %s)\n", ToHex(derived).c_str());
                }
            }

            if (elevated) {
                DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, KekNameFor(kGoldenServiceWide));
                bool imported = ImportGoldenKek();
                Check(imported, "test setup: import the golden KEK as a Software KSP machine key");
                if (imported) {
                    std::vector<uint8_t> out(HKDFGUARD_DEK_LEN, 0xAA);
                    int32_t outLen = static_cast<int32_t>(out.size());
                    rc = hkdfguard_unwrap_dek(kGoldenService, golden.data(), static_cast<int32_t>(golden.size()),
                                              out.data(), &outLen);
                    Check(rc == HKDFGUARD_OK, "golden payload: the shipped DLL unwraps the frozen payload");
                    if (rc != HKDFGUARD_OK) {
                        std::printf("    (hkdfguard_unwrap_dek returned %d)\n", rc);
                    }
                    Check(rc == HKDFGUARD_OK && std::memcmp(out.data(), dek.data(), HKDFGUARD_DEK_LEN) == 0,
                          "golden payload: unwrapping it recovers the known DEK");
                }
                DeleteMachineKeyQuiet(MS_KEY_STORAGE_PROVIDER, KekNameFor(kGoldenServiceWide));
            } else {
                Skip("golden payload: the shipped DLL unwraps the frozen payload (needs elevation)");
            }
        }
    }

    // ---- 30. ABI contract sweep: the buffer and argument contracts of ----
    //          every exported function, checked exhaustively where the input
    //          is small enough to allow it (every byte of a payload, every
    //          output capacity), with canaries past each buffer, plus a leak
    //          probe and a thread probe. Expected codes are the header's.
    {
        // Every status this build may return, per include/hkdfguard.h. Any
        // other value - or one the header says is never returned on Windows
        // - is a contract break, however the call was abused.
        auto documented = [](int32_t code) {
            static const int32_t kCodes[] = {
                HKDFGUARD_OK, HKDFGUARD_ERR_INVALID_ARGUMENT, HKDFGUARD_ERR_BUFFER_TOO_SMALL,
                HKDFGUARD_ERR_PROVIDER_UNAVAILABLE, HKDFGUARD_ERR_PROVIDER_ERROR, HKDFGUARD_ERR_CRYPTO_ERROR,
                HKDFGUARD_ERR_INTERNAL_ERROR, HKDFGUARD_ERR_INVALID_SERVICE_NAME, HKDFGUARD_ERR_POLICY_INVALID,
                HKDFGUARD_ERR_PAYLOAD_MALFORMED, HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED, HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED,
                HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED,
                HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH, HKDFGUARD_ERR_KEK_NOT_FOUND, HKDFGUARD_ERR_KEK_ACCESS_DENIED,
                HKDFGUARD_ERR_KEK_INVALID, HKDFGUARD_ERR_PROCESS_HARDENING_FAILED, HKDFGUARD_ERR_FILE_NOT_FOUND,
                HKDFGUARD_ERR_FILE_ACCESS_DENIED, HKDFGUARD_ERR_FILE_IO, HKDFGUARD_ERR_FILE_TOO_SHORT,
                HKDFGUARD_ERR_FILE_TOO_LONG, HKDFGUARD_ERR_FILE_PLAINTEXT_KEY, HKDFGUARD_ERR_FILE_MALFORMED,
                HKDFGUARD_ERR_FILE_UNTRUSTED, HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, HKDFGUARD_ERR_WIN_GROUP_INVALID};
            return std::ranges::any_of(kCodes, [code](int32_t c) { return c == code; });
        };
        static constexpr uint8_t kCanary = 0xA5;
        static constexpr size_t kPad = 64;
        // A buffer of `cap` usable bytes followed by kPad canary bytes: a
        // write past the stated capacity shows up as a damaged canary.
        auto canary_buffer = [&](size_t cap) { return std::vector<uint8_t>(cap + kPad, kCanary); };
        auto canary_intact = [&](const std::vector<uint8_t>& buf, size_t cap) {
            return std::all_of(buf.begin() + static_cast<std::ptrdiff_t>(cap), buf.end(),
                               [](uint8_t b) { return b == kCanary; });
        };

        // A payload that parses - version, provider type, reserved bytes and
        // KeyId all valid - for a service that has no KEK, so every call on
        // it gets exactly as far as the KEK lookup. Its version is the one
        // HkdfGuard.dll uses now (ClassicalMode, read from the same registry
        // value): 1 when this run pinned it, 2 when it couldn't (unelevated).
        // No single-bit flip of either makes the other, so the expectations
        // below hold for both.
        std::vector<uint8_t> synthetic(HKDFGUARD_WRAPPED_MAX_LEN);
        for (size_t i = 0; i < synthetic.size(); ++i) synthetic[i] = static_cast<uint8_t>((i * 37 + 11) & 0xFF);
        synthetic[0] = hkdfguard::LoadPayloadVersionPolicy() == hkdfguard::PayloadVersionPolicy::Version1
                           ? hkdfguard::kFormatVersion1
                           : hkdfguard::kFormatVersion2;
        synthetic[1] = hkdfguard::kProviderTypeSoftware;
        synthetic[2] = synthetic[3] = 0;
        const uint32_t key_id = hkdfguard::kCurrentKeyId;
        std::memcpy(&synthetic[4], &key_id, sizeof(key_id));
        {
            auto out = canary_buffer(HKDFGUARD_DEK_LEN);
            int32_t len = HKDFGUARD_DEK_LEN;
            int32_t r = hkdfguard_unwrap_dek(kServiceNoKek, synthetic.data(), HKDFGUARD_WRAPPED_MAX_LEN, out.data(), &len);
            Check(r == HKDFGUARD_ERR_KEK_NOT_FOUND, "sweep setup: the synthetic payload parses and reaches the KEK lookup");
        }

        // 30a. Every single-bit mutation of every payload byte, through
        //      unwrap: the field's documented code comes back, the output is
        //      zeroed, out_len is untouched and nothing is written past it.
        //      Header bytes are refused by the parser; everything after them
        //      parses, so (with no KEK) the lookup fails next.
        {
            int bad_code = 0, not_zeroed = 0, outlen_moved = 0, overran = 0, undocumented = 0;
            size_t first_bad = SIZE_MAX;
            int32_t first_bad_rc = 0;
            for (size_t off = 0; off < HKDFGUARD_WRAPPED_MAX_LEN; ++off) {
                for (uint8_t mask : {uint8_t{0x01}, uint8_t{0x80}}) {
                    std::vector<uint8_t> mutated = synthetic;
                    mutated[off] ^= mask;
                    const int32_t expected = off == 0   ? HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED
                                             : off < 8  ? HKDFGUARD_ERR_PAYLOAD_MALFORMED
                                                        : HKDFGUARD_ERR_KEK_NOT_FOUND;
                    auto out = canary_buffer(HKDFGUARD_DEK_LEN);
                    int32_t len = HKDFGUARD_DEK_LEN;
                    const int32_t r = hkdfguard_unwrap_dek(kServiceNoKek, mutated.data(), HKDFGUARD_WRAPPED_MAX_LEN,
                                                           out.data(), &len);
                    if (!documented(r)) ++undocumented;
                    if (r != expected) {
                        if (++bad_code == 1) { first_bad = off; first_bad_rc = r; }
                    }
                    if (!AllZero(out.data(), HKDFGUARD_DEK_LEN)) ++not_zeroed;
                    if (len != HKDFGUARD_DEK_LEN) ++outlen_moved;
                    if (!canary_intact(out, HKDFGUARD_DEK_LEN)) ++overran;
                }
            }
            Check(bad_code == 0, "unwrap: every single-bit mutation of every payload byte (264 cases) gets its field's documented code");
            if (bad_code) std::printf("    (%d mismatches; first at offset %zu returned %d)\n", bad_code, first_bad, first_bad_rc);
            Check(undocumented == 0, "unwrap: no mutation produced an undocumented status code");
            Check(not_zeroed == 0, "unwrap: the output buffer is zeroed after every one of those failures");
            Check(outlen_moved == 0, "unwrap: out_len is left unchanged by every one of those failures");
            Check(overran == 0, "unwrap: nothing is written past the stated output capacity in any of them");
        }

        // The same sweep on a real payload under a real KEK: past the
        // header, the salt, nonce, ciphertext and tag fail authentication,
        // and the fingerprint bytes are caught before any decryption.
        if (primary_wrap_ok) {
            int bad_code = 0, not_zeroed = 0;
            size_t first_bad = SIZE_MAX;
            int32_t first_bad_rc = 0;
            for (size_t off = 0; off < HKDFGUARD_WRAPPED_MAX_LEN; ++off) {
                std::vector<uint8_t> mutated = wrapped;
                mutated[off] ^= 0x01;
                const int32_t expected = off == 0     ? HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED
                                         : off < 8    ? HKDFGUARD_ERR_PAYLOAD_MALFORMED
                                         : off < 108  ? HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED
                                                      : HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH;
                auto out = canary_buffer(HKDFGUARD_DEK_LEN);
                int32_t len = HKDFGUARD_DEK_LEN;
                const int32_t r = hkdfguard_unwrap_dek(kService, mutated.data(), HKDFGUARD_WRAPPED_MAX_LEN, out.data(), &len);
                if (r != expected) {
                    if (++bad_code == 1) { first_bad = off; first_bad_rc = r; }
                }
                if (!AllZero(out.data(), HKDFGUARD_DEK_LEN)) ++not_zeroed;
            }
            Check(bad_code == 0, "unwrap: on a real payload, every byte's mutation fails with its field's code (unsupported / malformed / auth failed / fingerprint mismatch)");
            if (bad_code) std::printf("    (%d mismatches; first at offset %zu returned %d)\n", bad_code, first_bad, first_bad_rc);
            Check(not_zeroed == 0, "unwrap: no plaintext is left behind after any of those failures");
        } else {
            Skip("unwrap: the real-payload mutation sweep (needs elevation)");
        }

        // 30b. A wrapped_len that lies about a real 140-byte buffer: refused
        //      as malformed from the length alone, so nothing past the buffer
        //      is read (INT32_MAX would fault if it were).
        {
            int bad = 0;
            for (int32_t lie : {int32_t{0}, int32_t{1}, int32_t{HKDFGUARD_WRAPPED_MAX_LEN - 1},
                                int32_t{HKDFGUARD_WRAPPED_MAX_LEN + 1}, INT32_MAX}) {
                auto out = canary_buffer(HKDFGUARD_DEK_LEN);
                int32_t len = HKDFGUARD_DEK_LEN;
                const int32_t r = hkdfguard_unwrap_dek(kServiceNoKek, synthetic.data(), lie, out.data(), &len);
                if (r != HKDFGUARD_ERR_PAYLOAD_MALFORMED || !AllZero(out.data(), HKDFGUARD_DEK_LEN) || len != HKDFGUARD_DEK_LEN ||
                    !canary_intact(out, HKDFGUARD_DEK_LEN)) {
                    ++bad;
                    std::printf("    (wrapped_len %d: returned %d)\n", lie, r);
                }
            }
            Check(bad == 0, "unwrap: wrapped_len of 0, 1, 139, 141 and INT32_MAX are each refused as malformed without reading past the buffer");
        }

        // 30c. out_len is untouched, nothing is written past the capacity,
        //      and (unwrap, open_file) the output is zeroed, on a failure
        //      that is not BUFFER_TOO_SMALL - here an invalid service name or
        //      a missing file - for each of the five buffer functions, at
        //      capacities from exact to generous.
        {
            const std::string too_long(129, 'a');
            int bad = 0;
            for (size_t cap : {size_t{32}, size_t{140}, size_t{141}, size_t{4096}}) {
                auto out = canary_buffer(cap);
                int32_t len = static_cast<int32_t>(cap);
                int32_t r = hkdfguard_kek_fingerprint(too_long.c_str(), out.data(), &len);
                if (r != HKDFGUARD_ERR_INVALID_SERVICE_NAME || std::cmp_not_equal(len, cap) || !canary_intact(out, cap)) ++bad;

                out = canary_buffer(cap); len = static_cast<int32_t>(cap);
                r = hkdfguard_wrap_dek(too_long.c_str(), dek.data(), HKDFGUARD_DEK_LEN, out.data(), &len);
                if (r != HKDFGUARD_ERR_INVALID_SERVICE_NAME || std::cmp_not_equal(len, cap) || !canary_intact(out, cap)) ++bad;

                out = canary_buffer(cap); len = static_cast<int32_t>(cap);
                r = hkdfguard_generate_and_wrap_dek(too_long.c_str(), out.data(), &len);
                if (r != HKDFGUARD_ERR_INVALID_SERVICE_NAME || std::cmp_not_equal(len, cap) || !canary_intact(out, cap)) ++bad;

                out = canary_buffer(cap); len = static_cast<int32_t>(cap);
                r = hkdfguard_unwrap_dek(too_long.c_str(), synthetic.data(), HKDFGUARD_WRAPPED_MAX_LEN, out.data(), &len);
                if (r != HKDFGUARD_ERR_INVALID_SERVICE_NAME || std::cmp_not_equal(len, cap) || !canary_intact(out, cap) ||
                    !AllZero(out.data(), cap)) ++bad;

                out = canary_buffer(cap); len = static_cast<int32_t>(cap);
                r = hkdfguard_open_file("C:\\hkdfguard-no-such-dir\\absent.key", out.data(), &len);
                const bool open_ok = cap >= HKDFGUARD_WRAPPED_MAX_LEN
                                         ? (r == HKDFGUARD_ERR_FILE_NOT_FOUND && std::cmp_equal(len, cap) && AllZero(out.data(), cap))
                                         : (r == HKDFGUARD_ERR_BUFFER_TOO_SMALL && len == HKDFGUARD_WRAPPED_MAX_LEN);
                if (!open_ok || !canary_intact(out, cap)) ++bad;
            }
            Check(bad == 0, "every buffer function: on a non-size failure, out_len is untouched and nothing is written past the capacity (unwrap/open_file also zero the output), at four capacities");
            if (bad) std::printf("    (%d of 20 calls broke the contract)\n", bad);
        }

        // 30d. The service-name rule, identically through every entry point
        //      that takes one.
        {
            const std::string too_long(129, 'a');
            const char* const names[] = {nullptr, "", too_long.c_str(), "caf\xC3\xA9", ".a", "a..b", "a-b", "a b", "a/b", "\t"};
            int bad = 0;
            for (const char* name : names) {
                int32_t exists = -1, len = 0;
                auto out = canary_buffer(HKDFGUARD_WRAPPED_MAX_LEN);
                if (hkdfguard_kek_exists(name, &exists) != HKDFGUARD_ERR_INVALID_SERVICE_NAME || exists != -1) ++bad;
                len = HKDFGUARD_KEK_FINGERPRINT_LEN;
                if (hkdfguard_kek_fingerprint(name, out.data(), &len) != HKDFGUARD_ERR_INVALID_SERVICE_NAME) ++bad;
                if (hkdfguard_create_kek(name) != HKDFGUARD_ERR_INVALID_SERVICE_NAME) ++bad;
                len = HKDFGUARD_WRAPPED_MAX_LEN;
                if (hkdfguard_wrap_dek(name, dek.data(), HKDFGUARD_DEK_LEN, out.data(), &len) != HKDFGUARD_ERR_INVALID_SERVICE_NAME) ++bad;
                len = HKDFGUARD_DEK_LEN;
                if (hkdfguard_unwrap_dek(name, synthetic.data(), HKDFGUARD_WRAPPED_MAX_LEN, out.data(), &len) != HKDFGUARD_ERR_INVALID_SERVICE_NAME) ++bad;
                len = HKDFGUARD_WRAPPED_MAX_LEN;
                if (hkdfguard_generate_and_wrap_dek(name, out.data(), &len) != HKDFGUARD_ERR_INVALID_SERVICE_NAME) ++bad;
                if (!canary_intact(out, HKDFGUARD_WRAPPED_MAX_LEN)) ++bad;
            }
            Check(bad == 0, "service names: null, empty, 129 bytes, non-ASCII, dot rules and separators are refused identically by all six entry points (60 calls)");
            if (bad) std::printf("    (%d calls broke the rule)\n", bad);
        }

        // 30e. SID strings through key_file_principal_trusted: well-formed
        //      ones answer, everything else is an argument error, and the
        //      answer slot is untouched on failure.
        {
            const std::string long_sid = "S-1-5-21-" + std::string(10000, '1');
            std::string sixteen = "S-1-5";
            for (int i = 0; i < 15; ++i) sixteen += "-1"; // 16 sub-authorities: one over the maximum
            const char* const sids[] = {"", "S", "S-", "S-1", "S-1-", "S-1-5-", "*S-1-5-32-544", "s-1-5-32-544",
                                        "S-1-5-32-544 ", " S-1-5-32-544", "S-1-5-32-544\n", "S-1-5-32-544x",
                                        "S-1-5-4294967296", "S-1-5--1", "S-1-5-32-544-", "S-1-0x5-32-544",
                                        "BUILTIN\\Administrators", "Everyone", "\xFF\xFE", long_sid.c_str(), sixteen.c_str()};
            int bad = 0;
            for (const char* sid : sids) {
                int32_t trusted = -7;
                const int32_t r = hkdfguard_key_file_principal_trusted(sid, &trusted);
                const bool ok = (r == HKDFGUARD_OK && (trusted == 0 || trusted == 1)) ||
                                (r == HKDFGUARD_ERR_INVALID_ARGUMENT && trusted == -7) ||
                                ((r == HKDFGUARD_ERR_POLICY_INVALID || r == HKDFGUARD_ERR_WIN_GROUP_INVALID) && trusted == -7);
                if (!ok) {
                    ++bad;
                    std::printf("    (sid \"%.40s\": returned %d, trusted %d)\n", sid, r, trusted);
                }
            }
            Check(bad == 0, "key_file_principal_trusted: 21 malformed and borderline SID strings each get OK with 0/1 or an argument error with the answer untouched");
        }

        // 30f. Leak probe: a few thousand failing and succeeding calls that
        //      never reach a provider, plus a handful that do, must not
        //      accumulate handles or private memory.
        {
            wchar_t temp[MAX_PATH + 1] = {};
            GetTempPathW(MAX_PATH + 1, temp);
            const std::wstring dir = std::wstring(temp) + L"hkdfguard-abi-" + std::to_wstring(GetCurrentProcessId());
            CreateDirectoryW(dir.c_str(), nullptr);
            const std::wstring malformed_path = dir + L"\\malformed.key";
            std::vector<uint8_t> malformed = synthetic;
            malformed[2] = 1; // reserved byte: FILE_MALFORMED, after the size check, with the bytes read
            const bool have_file = WriteTestFile(malformed_path, malformed);
            const std::string malformed_utf8 = ToUtf8(malformed_path);

            auto one_round = [&](size_t i) {
                auto out = canary_buffer(HKDFGUARD_WRAPPED_MAX_LEN);
                int32_t len = HKDFGUARD_WRAPPED_MAX_LEN;
                if (have_file) hkdfguard_open_file(malformed_utf8.c_str(), out.data(), &len);
                std::vector<uint8_t> mutated = synthetic;
                mutated[8 + (i % 124)] ^= 0x01;
                len = HKDFGUARD_DEK_LEN;
                hkdfguard_unwrap_dek(kServiceNoKek, mutated.data(), HKDFGUARD_WRAPPED_MAX_LEN, out.data(), &len);
                int32_t v = 0;
                hkdfguard_key_file_principal_trusted("S-1-1-0", &v);
                int32_t m = 0, w = 0;
                hkdfguard_security_model(&m, &w);
                hkdfguard_kek_exists("a..b", &v);
            };
            auto handles = []() { DWORD n = 0; GetProcessHandleCount(GetCurrentProcess(), &n); return n; };
            auto private_bytes = []() {
                PROCESS_MEMORY_COUNTERS_EX pmc{};
                pmc.cb = sizeof(pmc);
                GetProcessMemoryInfo(GetCurrentProcess(), reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&pmc), sizeof(pmc));
                return pmc.PrivateUsage;
            };
            // Two equal phases after a warm-up: first-use allocation shows
            // up in the first phase only, a leak grows both phases alike.
            for (size_t i = 0; i < 50; ++i) one_round(i);
            const DWORD handles_before = handles();
            const SIZE_T bytes_before = private_bytes();
            for (size_t i = 0; i < 1500; ++i) one_round(i);
            const DWORD handles_mid = handles();
            const SIZE_T bytes_mid = private_bytes();
            for (size_t i = 0; i < 1500; ++i) one_round(i);
            const SIZE_T bytes_after = private_bytes();
            for (size_t i = 0; i < 1500; ++i) one_round(i);
            const DWORD handles_after = handles();
            const SIZE_T bytes_last = private_bytes();
            auto grew = [](SIZE_T from, SIZE_T to) { return to > from ? to - from : 0; };
            const SIZE_T grew_first = grew(bytes_before, bytes_mid);
            const SIZE_T grew_second = grew(bytes_mid, bytes_after);
            const SIZE_T grew_third = grew(bytes_after, bytes_last);
            Check(handles_after <= handles_before + 8, "leak probe: 4500 rounds of failing ABI calls leave the handle count where it was");
#ifdef __SANITIZE_ADDRESS__
            // AddressSanitizer quarantines freed memory (to catch use after
            // free), so private bytes grow without any leak; ASan does its
            // own memory checking in this build.
            std::printf("[SKIP] leak probe: private-memory growth (AddressSanitizer build)\n");
#else
            Check(grew_third <= (512u << 10), "leak probe: the last 1500 rounds grow private memory by under 512 KB (no per-call leak)");
#endif
            std::printf("    (handles %lu -> %lu -> %lu; private bytes grew %zu KB, %zu KB, then %zu KB)\n", handles_before,
                        handles_mid, handles_after, static_cast<size_t>(grew_first >> 10),
                        static_cast<size_t>(grew_second >> 10), static_cast<size_t>(grew_third >> 10));

            // 30g. Thread probe: the same calls from eight threads at once;
            //      every status must still be a documented one.
            {
                std::atomic<int> undocumented{0};
                std::atomic<int> overran{0};
                std::vector<std::thread> threads;
                threads.reserve(8);
                for (int t = 0; t < 8; ++t) {
                    threads.emplace_back([&, t]() {
                        for (int i = 0; i < 100; ++i) {
                            auto out = canary_buffer(HKDFGUARD_WRAPPED_MAX_LEN);
                            int32_t len = HKDFGUARD_WRAPPED_MAX_LEN;
                            if (have_file && !documented(hkdfguard_open_file(malformed_utf8.c_str(), out.data(), &len))) ++undocumented;
                            std::vector<uint8_t> mutated = synthetic;
                            mutated[static_cast<size_t>(8 + ((i * 8 + t) % 124))] ^= 0x01;
                            len = HKDFGUARD_DEK_LEN;
                            if (!documented(hkdfguard_unwrap_dek(kServiceNoKek, mutated.data(), HKDFGUARD_WRAPPED_MAX_LEN, out.data(), &len))) ++undocumented;
                            int32_t v = 0;
                            if (!documented(hkdfguard_key_file_principal_trusted("S-1-5-32-544", &v))) ++undocumented;
                            int32_t m = 0, w = 0;
                            if (!documented(hkdfguard_security_model(&m, &w))) ++undocumented;
                            if (!canary_intact(out, HKDFGUARD_WRAPPED_MAX_LEN)) ++overran;
                        }
                    });
                }
                for (auto& th : threads) th.join();
                Check(undocumented == 0 && overran == 0, "thread probe: 8 threads x 100 rounds of concurrent ABI calls all return documented codes and stay inside their buffers");
            }

            // With a KEK: concurrent wrap/unwrap round trips must each
            // recover the DEK they wrapped.
            if (primary_wrap_ok) {
                std::atomic<int> wrong{0};
                std::vector<std::thread> threads;
                threads.reserve(4);
                for (int t = 0; t < 4; ++t) {
                    threads.emplace_back([&, t]() {
                        std::vector<uint8_t> my_dek(HKDFGUARD_DEK_LEN);
                        for (size_t i = 0; i < my_dek.size(); ++i) my_dek[i] = static_cast<uint8_t>(i * 7 + t);
                        for (int i = 0; i < 25; ++i) {
                            std::vector<uint8_t> w(HKDFGUARD_WRAPPED_MAX_LEN);
                            int32_t wl = HKDFGUARD_WRAPPED_MAX_LEN;
                            if (hkdfguard_wrap_dek(kService, my_dek.data(), HKDFGUARD_DEK_LEN, w.data(), &wl) != HKDFGUARD_OK) { ++wrong; continue; }
                            std::vector<uint8_t> back(HKDFGUARD_DEK_LEN);
                            int32_t bl = HKDFGUARD_DEK_LEN;
                            if (hkdfguard_unwrap_dek(kService, w.data(), wl, back.data(), &bl) != HKDFGUARD_OK || back != my_dek) ++wrong;
                        }
                    });
                }
                for (auto& th : threads) th.join();
                Check(wrong == 0, "thread probe: 4 threads x 25 concurrent wrap/unwrap round trips each recover their own DEK");
            } else {
                Skip("thread probe: concurrent wrap/unwrap round trips (needs elevation)");
            }

            DeleteFileW(malformed_path.c_str());
            RemoveDirectoryW(dir.c_str());
        }
    }

    // ---- Cleanup. ----
    // Remove the KEKs this test run created so they don't accumulate in the
    // user's key storage across repeated runs. (CheckPolicyCreatesKek above
    // already cleans up after itself.) Each KEK's provider type is read from
    // a payload wrapped under it, so a service whose wrap failed - e.g. no
    // KEK was ever created, as when this runs unelevated - is skipped rather
    // than handed to DeleteKek with a ProviderType byte of 0.
    if (lifecycle_wrap_ok) {
        CleanupKek(kServiceLifecycleWide, lifecycle_wrapped[1], "lifecycle test service");
    }
    if (use_groups_service_created) {
        CleanupKek(kServiceUseGroupsWide, use_groups_wrapped[1], "key-use-policy test service");
    }
    if (primary_wrap_ok) {
        CleanupKek(kServiceWide, provider_type, "primary test service");
    }
    if (other_service_wrapped) {
        // wrapped_other[1] is the second service's own ProviderType byte -
        // may differ from `provider_type` above in principle, so it's read
        // independently rather than assumed to match.
        CleanupKek(kServiceOtherWide, wrapped_other[1], "secondary test service");
    }
    if (service128_wrapped) {
        const std::wstring service128_wide(128, L'a');
        CleanupKek(service128_wide.c_str(), wrapped_128[1], "128-byte-service-name test service");
    }

    if (g_failures == 0) {
        std::printf("\nAll checks passed.\n");
        return 0;
    }
    std::printf("\n%d check(s) failed.\n", g_failures);
    return 1;
}

} // namespace

int main() {
    try {
        return RunTests();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "unhandled exception: %s\n", e.what());
        return 1;
    } catch (...) {
        std::fprintf(stderr, "unhandled exception\n");
        return 1;
    }
}
