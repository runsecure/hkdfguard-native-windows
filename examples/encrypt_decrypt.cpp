// Encrypting and decrypting application data with a key file's DEK, which
// never leaves HkdfGuard.dll (hkdfguard_encrypt / hkdfguard_decrypt; see the
// README, "Encrypt and decrypt").
//
// The key file is one `hkdfguard.exe wrap` wrote for the service, as in
// docs/admin-guide.md, "Set up a service":
//
//   hkdfguard.exe provision -sn myapp                                  (elevated, once)
//   ... | hkdfguard.exe wrap -kf C:\HkdfGuardKeys\myapp\myapp.v1.key -sn myapp --dek-stdin -g App_1234
//
// Run it as an account that can read the key file and use the service's KEK:
//
//   example_encrypt_decrypt.exe myapp C:\HkdfGuardKeys\myapp\myapp.v1.key
//
// It loads the installed DLL by the full path the MSI records under
// HKLM\Software\hkdfguard-native-windows\InstallPath, never by bare name
// (README, "Consuming from other languages"). A third argument names another
// HkdfGuard.dll by full path, such as a build's.
//
// Only the C ABI of include/hkdfguard.h is used, through GetProcAddress, so
// the same calls carry over to any language's FFI.

#include "hkdfguard.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {
    using EncryptFn = int (*)(const char *service, const char *key_file_path, int algorithm, const uint8_t *aad,
                              int aad_len, const uint8_t *plaintext, int plaintext_len, char *out, int *out_len);
    using DecryptFn = int (*)(const char *service, const char *key_file_path, int algorithm, const uint8_t *aad,
                              int aad_len, const char *value, int value_len, uint8_t *out, int *out_len);
    using HardenFn = int (*)();

    struct Api {
        EncryptFn encrypt = nullptr;
        DecryptFn decrypt = nullptr;
        HardenFn harden = nullptr;
    };

    // The AAD the .NET, Go, Java, Node and Python ports bind for an encrypted
    // configuration value named "ConnectionStrings:Db": a fixed prefix and the
    // name with ASCII letters upper-cased. Bind the same bytes to read their
    // values, or for them to read yours.
    constexpr char kAad[] = "HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:DB";
    constexpr char kOtherAad[] = "HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:OTHER";

    const uint8_t *Bytes(const char *text) {
        return reinterpret_cast<const uint8_t *>(text); // NOLINT: the ABI takes AAD and plaintext as bytes
    }

    std::string Narrow(const wchar_t *w) {
        const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, nullptr, 0, nullptr, nullptr);
        std::string s(static_cast<size_t>(n > 0 ? n - 1 : 0), '\0');
        if (n > 1) {
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, s.data(), n, nullptr, nullptr);
        }
        return s;
    }

    // The installed DLL's full path, from the value the MSI writes. Only
    // administrators can change it.
    std::wstring InstalledDll() {
        wchar_t dir[MAX_PATH] = {};
        DWORD size = sizeof(dir);
        if (RegGetValueW(HKEY_LOCAL_MACHINE, L"Software\\hkdfguard-native-windows", L"InstallPath",
                         RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY, nullptr, dir, &size) != ERROR_SUCCESS) {
            return {};
        }
        return std::wstring(dir) + L"HkdfGuard.dll";
    }

    template <typename Fn>
    Fn Get(HMODULE library, const char *name) {
        return reinterpret_cast<Fn>(GetProcAddress(library, name)); // NOLINT: GetProcAddress's contract
    }

    // The host's part of the sessions' memory protection: the library locks
    // each session's keys into RAM with VirtualLock, which draws on the
    // process's minimum working set, and never raises that itself. One
    // session locks 28 KiB, and the process's own keys 4 KiB more, once
    // (docs/admin-guide.md, "Encrypt and decrypt sessions"). This program
    // opens one session; a host raises it for every key file it uses, up to
    // its SessionMaxSessions.
    bool RaiseWorkingSetFor(size_t sessions) {
        SIZE_T min_ws = 0;
        SIZE_T max_ws = 0;
        DWORD flags = 0;
        const SIZE_T more = 4096 + sessions * 28 * 1024;
        return GetProcessWorkingSetSizeEx(GetCurrentProcess(), &min_ws, &max_ws, &flags) != FALSE &&
               SetProcessWorkingSetSizeEx(GetCurrentProcess(), min_ws + more, max_ws + more,
                                          QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE) != FALSE;
    }

    // Encrypts a secret, decrypts it back, and shows that another AAD is
    // refused. Returns 0 on success, 1 on a failure, 2 when this Windows has
    // no CNG provider for `algorithm`.
    int RoundTrip(const Api &api, const char *service, const char *key_file, int algorithm, const char *name) {
        const char *secret = "Server=db.internal;Password=correct horse battery staple";
        const int secret_len = static_cast<int>(std::string_view(secret).size());
        const int aad_len = static_cast<int>(std::string_view(kAad).size());

        // A size probe: `out` NULL, capacity 0. Answered from the lengths
        // alone, without reading the key file. HKDFGUARD_AEAD_VALUE_LEN gives
        // the same answer at compile time.
        int needed = 0;
        int rc = api.encrypt(service, key_file, algorithm, Bytes(kAad), aad_len, Bytes(secret), secret_len, nullptr,
                             &needed);
        if (rc == HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED) {
            std::printf("%s: not available on this Windows build\n", name);
            return 2;
        }
        if (rc != HKDFGUARD_ERR_BUFFER_TOO_SMALL || needed != HKDFGUARD_AEAD_VALUE_LEN(secret_len) + 1) {
            std::fprintf(stderr, "%s: size probe: rc %d, %d bytes\n", name, rc, needed);
            return 1;
        }

        // The value is NUL-terminated base64, safe to store anywhere: it is
        // ciphertext. A port stores it as "enc::v<n>::" + value; the prefix
        // is the caller's to add and to strip.
        std::vector<char> value(static_cast<size_t>(needed));
        int value_len = needed;
        rc = api.encrypt(service, key_file, algorithm, Bytes(kAad), aad_len, Bytes(secret), secret_len, value.data(),
                         &value_len);
        if (rc != HKDFGUARD_OK) {
            std::fprintf(stderr, "%s: encrypt failed: %d\n", name, rc);
            return 1;
        }
        std::printf("%s: %s\n", name, value.data());

        // The plaintext is the decoded value less the 12-byte nonce and the
        // 16-byte tag; the value's length bounds it.
        uint8_t plain[256] = {};
        int plain_len = static_cast<int>(sizeof(plain));
        rc = api.decrypt(service, key_file, algorithm, Bytes(kAad), aad_len, value.data(), value_len, plain,
                         &plain_len);
        const bool same = rc == HKDFGUARD_OK && plain_len == secret_len &&
                          std::memcmp(plain, secret, static_cast<size_t>(secret_len)) == 0;
        SecureZeroMemory(plain, sizeof(plain)); // the plaintext is yours to wipe
        if (!same) {
            std::fprintf(stderr, "%s: decrypt failed: %d\n", name, rc);
            return 1;
        }

        // Another AAD (here: another secret's name) fails authentication, and
        // `out` comes back zeroed. So would the other algorithm.
        plain_len = static_cast<int>(sizeof(plain));
        const int other_aad_len = static_cast<int>(std::string_view(kOtherAad).size());
        rc = api.decrypt(service, key_file, algorithm, Bytes(kOtherAad), other_aad_len,
                         value.data(), value_len, plain, &plain_len);
        if (rc != HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED) {
            std::fprintf(stderr, "%s: decrypt under another AAD returned %d\n", name, rc);
            return 1;
        }
        return 0;
    }
} // namespace

int wmain(int argc, wchar_t **argv) { // NOLINT(misc-use-internal-linkage): process entry point
    if (argc != 3 && argc != 4) {
        std::fprintf(stderr, "usage: example_encrypt_decrypt <service> <key file> [<full path of HkdfGuard.dll>]\n");
        return 2;
    }
    const std::string service = Narrow(argv[1]);
    const std::string key_file = Narrow(argv[2]);
    const std::wstring dll = argc == 4 ? std::wstring(argv[3]) : InstalledDll();
    if (dll.empty()) {
        std::fprintf(stderr, "hkdfguard-native-windows is not installed (no InstallPath value)\n");
        return 1;
    }

    // A full path, searched nowhere else: LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
    // refuses a relative one. Its own dependencies come from System32.
    HMODULE library =
        LoadLibraryExW(dll.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (library == nullptr) {
        std::fprintf(stderr, "could not load HkdfGuard.dll by its full path: error %lu\n", GetLastError());
        return 1;
    }
    Api api;
    api.encrypt = Get<EncryptFn>(library, "hkdfguard_encrypt");
    api.decrypt = Get<DecryptFn>(library, "hkdfguard_decrypt");
    api.harden = Get<HardenFn>(library, "hkdfguard_harden_process");
    if (api.encrypt == nullptr || api.decrypt == nullptr || api.harden == nullptr) {
        std::fprintf(stderr, "this HkdfGuard.dll has no encrypt/decrypt (0.9.3 or later is needed)\n");
        return 1;
    }

    // Recommended for any process holding keys: heap out of crash reports,
    // and no same-user dump, debugger or injected thread.
    if (api.harden() != HKDFGUARD_OK) {
        std::fprintf(stderr, "could not harden the process\n");
        return 1;
    }
    if (!RaiseWorkingSetFor(1)) {
        std::fprintf(stderr, "could not raise the working set: error %lu\n", GetLastError());
        return 1;
    }

    // The first call reads the key file and reveals its DEK into locked
    // memory; the rest reuse it. Nothing to open or close. The DLL stays
    // loaded from here on: its refresher runs its code.
    const int aes = RoundTrip(api, service.c_str(), key_file.c_str(), HKDFGUARD_AEAD_AES_256_GCM, "aesgcm256");
    const int chacha =
        aes == 0 ? RoundTrip(api, service.c_str(), key_file.c_str(), HKDFGUARD_AEAD_CHACHA20_POLY1305, "chachapoly")
                 : 1;
    if (aes != 0 || chacha == 1) {
        return 1;
    }
    std::printf("round trips OK\n");
    return 0;
}
