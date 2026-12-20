// Encrypting and decrypting application data with a wrapped key the
// application holds in memory, in place of a key file
// (hkdfguard_encrypt_wrapped / hkdfguard_decrypt_wrapped /
// hkdfguard_wrapped_key_release; see the README, "Wrapped DEKs held by the
// application", and docs/adr/0005-wrapped-key-sessions.md): generate a
// payload, encrypt, decrypt, rotate to a new payload while the old one still
// decrypts, release.
//
// The service needs a KEK, as for any wrap:
//
//   hkdfguard.exe provision -sn myapp                                  (elevated, once)
//
// Run it as an account that can use the service's KEK:
//
//   example_wrapped_key.exe myapp
//
// It loads the installed DLL by the full path the MSI records under
// HKLM\Software\hkdfguard-native-windows\InstallPath, never by bare name. A
// second argument names another HkdfGuard.dll by full path, such as a
// build's.
//
// The payload is the key. It isn't secret - it opens only through the
// service's KEK, on this host - but whoever keeps a copy can decrypt for as
// long as the KEK exists (and, if the policy sets PayloadMaxAgeSeconds, until
// the DEK is that old). Keep it only in memory and the data lives as long as
// the process; store it and the data is recoverable for as long as both the
// copy and the KEK exist.

#include "hkdfguard.h"

#include <windows.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <utility> // std::cmp_equal
#include <vector>

namespace {
    using GenerateFn = int (*)(const char *service, uint8_t *out, int *out_len);
    using EncryptWrappedFn = int (*)(const char *service, const uint8_t *payload, int payload_len, int algorithm,
                                     const uint8_t *aad, int aad_len, const uint8_t *plaintext, int plaintext_len,
                                     char *out, int *out_len);
    using DecryptWrappedFn = int (*)(const char *service, const uint8_t *payload, int payload_len, int algorithm,
                                     const uint8_t *aad, int aad_len, const char *value, int value_len, uint8_t *out,
                                     int *out_len);
    using ReleaseFn = int (*)(const char *service, const uint8_t *payload, int payload_len);
    using HardenFn = int (*)();

    struct Api {
        GenerateFn generate = nullptr;
        EncryptWrappedFn encrypt = nullptr;
        DecryptWrappedFn decrypt = nullptr;
        ReleaseFn release = nullptr;
        HardenFn harden = nullptr;
    };

    // A wrapped key: the payload bytes, which are what the calls take.
    struct WrappedKey {
        std::array<uint8_t, HKDFGUARD_WRAPPED_MAX_LEN> payload{};
        int len = 0;
    };

    const uint8_t *Bytes(const char *text) {
        return reinterpret_cast<const uint8_t *>(text); // NOLINT: the ABI takes plaintext as bytes
    }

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

    // Each wrapped-key session locks 28 KiB, like a key file's, and the
    // process's own keys 4 KiB more, once. This program holds two at a time.
    bool RaiseWorkingSetFor(size_t sessions) {
        SIZE_T min_ws = 0;
        SIZE_T max_ws = 0;
        DWORD flags = 0;
        const SIZE_T more = 4096 + sessions * 28 * 1024;
        return GetProcessWorkingSetSizeEx(GetCurrentProcess(), &min_ws, &max_ws, &flags) != FALSE &&
               SetProcessWorkingSetSizeEx(GetCurrentProcess(), min_ws + more, max_ws + more,
                                          QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE) != FALSE;
    }

    // A new DEK, generated and wrapped by the library: it never exists
    // outside it in plaintext. Its payload records, authenticated, when it
    // was made.
    bool Generate(const Api &api, const char *service, WrappedKey &key) {
        key.len = static_cast<int>(key.payload.size());
        const int rc = api.generate(service, key.payload.data(), &key.len);
        if (rc != HKDFGUARD_OK) {
            std::fprintf(stderr, "generate failed: %d (no KEK? run hkdfguard.exe provision)\n", rc);
            return false;
        }
        return true;
    }

    // Encrypts `text` with `key`: NUL-terminated base64, safe to store.
    std::string EncryptWith(const Api &api, const char *service, const WrappedKey &key, const char *text) {
        const int text_len = static_cast<int>(std::string_view(text).size());
        std::vector<char> value(static_cast<size_t>(HKDFGUARD_AEAD_VALUE_LEN(text_len)) + 1);
        int value_len = static_cast<int>(value.size());
        const int rc = api.encrypt(service, key.payload.data(), key.len, HKDFGUARD_AEAD_AES_256_GCM, nullptr, 0,
                                   Bytes(text), text_len, value.data(), &value_len);
        if (rc != HKDFGUARD_OK) {
            // HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED or
            // HKDFGUARD_ERR_KEY_ROTATION_REQUIRED: generate a new payload.
            std::fprintf(stderr, "encrypt failed: %d\n", rc);
            return {};
        }
        return {value.data(), static_cast<size_t>(value_len)};
    }

    // Decrypts `value` with `key`: the status, and whether it is `expected`.
    int DecryptWith(const Api &api, const char *service, const WrappedKey &key, const std::string &value,
                    const char *expected) {
        uint8_t plain[256] = {};
        int plain_len = static_cast<int>(sizeof(plain));
        const int rc = api.decrypt(service, key.payload.data(), key.len, HKDFGUARD_AEAD_AES_256_GCM, nullptr, 0,
                                   value.c_str(), static_cast<int>(value.size()), plain, &plain_len);
        const bool same = rc == HKDFGUARD_OK && std::cmp_equal(plain_len, std::string_view(expected).size()) &&
                          std::memcmp(plain, expected, static_cast<size_t>(plain_len)) == 0;
        SecureZeroMemory(plain, sizeof(plain)); // the plaintext is yours to wipe
        return rc != HKDFGUARD_OK ? rc : (same ? HKDFGUARD_OK : HKDFGUARD_ERR_INTERNAL_ERROR);
    }
} // namespace

int wmain(int argc, wchar_t **argv) { // NOLINT(misc-use-internal-linkage): process entry point
    if (argc < 2 || argc > 3) {
        std::fprintf(stderr, "usage: example_wrapped_key.exe <service> [<full path of HkdfGuard.dll>]\n");
        return 2;
    }
    std::string service;
    for (const wchar_t *p = argv[1]; *p != L'\0'; ++p) {
        service.push_back(static_cast<char>(*p)); // service names are ASCII
    }
    const std::wstring dll = argc == 3 ? std::wstring(argv[2]) : InstalledDll();
    HMODULE library =
        dll.empty() ? nullptr
                    : LoadLibraryExW(dll.c_str(), nullptr, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (library == nullptr) {
        std::fprintf(stderr, "could not load HkdfGuard.dll (install it, or pass its full path)\n");
        return 1;
    }
    Api api;
    api.generate = Get<GenerateFn>(library, "hkdfguard_generate_and_wrap_dek");
    api.encrypt = Get<EncryptWrappedFn>(library, "hkdfguard_encrypt_wrapped");
    api.decrypt = Get<DecryptWrappedFn>(library, "hkdfguard_decrypt_wrapped");
    api.release = Get<ReleaseFn>(library, "hkdfguard_wrapped_key_release");
    api.harden = Get<HardenFn>(library, "hkdfguard_harden_process");
    if (api.generate == nullptr || api.encrypt == nullptr || api.decrypt == nullptr || api.release == nullptr ||
        api.harden == nullptr) {
        std::fprintf(stderr, "this HkdfGuard.dll predates wrapped-key sessions (0.9.4)\n");
        return 1;
    }

    // Recommended for any process holding keys: crash reports leave out the
    // heap, and no same-user process can dump, debug or inject into it.
    if (api.harden() != HKDFGUARD_OK || !RaiseWorkingSetFor(2)) {
        std::fprintf(stderr, "could not harden the process or raise its working set\n");
        return 1;
    }
    const char *svc = service.c_str();

    // 1. A payload. The first encrypt or decrypt with it reveals its DEK into
    // locked memory (a session); later calls with the same bytes, from this
    // process and identity, reuse it.
    WrappedKey current;
    if (!Generate(api, svc, current)) {
        return 1;
    }
    const std::string old_value = EncryptWith(api, svc, current, "written before the rotation");
    if (old_value.empty() || DecryptWith(api, svc, current, old_value, "written before the rotation") != HKDFGUARD_OK) {
        return 1;
    }
    std::printf("encrypted and decrypted with payload 1: %s\n", old_value.c_str());

    // 2. Rotation is the caller's: a new payload for new data. The old one
    // is kept for as long as its values must be readable.
    WrappedKey previous = current;
    if (!Generate(api, svc, current)) {
        return 1;
    }
    const std::string new_value = EncryptWith(api, svc, current, "written after the rotation");
    if (new_value.empty() || DecryptWith(api, svc, current, new_value, "written after the rotation") != HKDFGUARD_OK ||
        DecryptWith(api, svc, previous, old_value, "written before the rotation") != HKDFGUARD_OK) {
        return 1;
    }
    std::printf("rotated: payload 2 encrypts, payload 1 still decrypts\n");

    // A value decrypts only with the payload of its DEK.
    const int wrong = DecryptWith(api, svc, current, old_value, "written before the rotation");
    if (wrong != HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED) {
        std::fprintf(stderr, "decrypting with the wrong payload returned %d\n", wrong);
        return 1;
    }

    // 3. Once no value needs the old payload: release its session (its keys
    // are wiped now, not at the idle timeout) and forget the bytes. That ends
    // this process's copy of the key; a stored copy would still open.
    if (api.release(svc, previous.payload.data(), previous.len) != HKDFGUARD_OK) {
        return 1;
    }
    SecureZeroMemory(&previous, sizeof(previous));
    (void)api.release(svc, current.payload.data(), current.len);
    SecureZeroMemory(&current, sizeof(current));
    std::printf("released; round trips OK\n");
    return 0;
}
