// Unloading probe for test_aead_sessions (docs/specs/aead-sessions-v1.md
// section 5.10, spec 11.2 "Unloading"). Doesn't import HkdfGuard.dll, so the
// DLL comes and goes only through LoadLibraryW / FreeLibrary here.
//
//   aead_unload_probe encrypt <dll> <service> <key file> <wait ms>
//       LoadLibraryW, one hkdfguard_encrypt (which opens a session and pins
//       the DLL), FreeLibrary, then wait - past the session's refresh, whose
//       timer callback runs DLL code. Exit 0 if the process is still alive
//       and GetModuleHandleW still finds the DLL.
//
//   aead_unload_probe wrap <dll> <service>
//       LoadLibraryW, wrap and unwrap a DEK, FreeLibrary. Exit 0 if the DLL
//       is gone: a process that never opened a session can still unload it.
//
// Exit codes: 0 as above; 1 the check failed; 2 a call failed (the code is
// printed); 3 usage or setup.
#include "hkdfguard.h"

#include <windows.h>

#include <cstdio>
#include <cstdlib>
#include <string>
#include <vector>

namespace {
    using EncryptFn = int (*)(const char*, const char*, int, const uint8_t*, int, const uint8_t*, int,
                                           char*, int*);
    using WrapFn = int (*)(const char*, const uint8_t*, int, uint8_t*, int*);
    using UnwrapFn = int (*)(const char*, const uint8_t*, int, uint8_t*, int*);

    std::string Narrow(const wchar_t* w) {
        const int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
        std::string s(static_cast<size_t>(n > 0 ? n - 1 : 0), '\0');
        if (n > 1) {
            WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
        }
        return s;
    }

    template <typename Fn>
    Fn Get(HMODULE library, const char* name) {
        return reinterpret_cast<Fn>(GetProcAddress(library, name));
    }
} // namespace

int wmain(int argc, wchar_t** argv) { // NOLINT(misc-use-internal-linkage): process entry point
    if (argc < 4) {
        std::fprintf(stderr, "usage: aead_unload_probe encrypt|wrap <dll> <service> [<key file> <wait ms>]\n");
        return 3;
    }
    const std::wstring mode = argv[1];
    const wchar_t* dll = argv[2];
    const std::string service = Narrow(argv[3]);

    HMODULE library = LoadLibraryW(dll);
    if (library == nullptr) {
        std::fprintf(stderr, "LoadLibraryW failed: %lu\n", GetLastError());
        return 3;
    }

    if (mode == L"encrypt" && argc == 6) {
        const std::string path = Narrow(argv[4]);
        const DWORD wait_ms = static_cast<DWORD>(std::wcstoul(argv[5], nullptr, 10));
        auto encrypt = Get<EncryptFn>(library, "hkdfguard_encrypt");
        if (encrypt == nullptr) {
            return 3;
        }
        const uint8_t plaintext[] = {'u', 'n', 'l', 'o', 'a', 'd'};
        std::vector<char> out(static_cast<size_t>(HKDFGUARD_AEAD_VALUE_LEN(sizeof(plaintext))) + 1);
        int len = static_cast<int>(out.size());
        const int rc = encrypt(service.c_str(), path.c_str(), HKDFGUARD_AEAD_AES_256_GCM, nullptr, 0, plaintext,
                               static_cast<int>(sizeof(plaintext)), out.data(), &len);
        if (rc != HKDFGUARD_OK) {
            std::printf("encrypt returned %d\n", rc);
            FreeLibrary(library);
            return 2;
        }
        FreeLibrary(library);
        Sleep(wait_ms); // the session's refresh timer fires in here
        const bool still_loaded = GetModuleHandleW(dll) != nullptr;
        std::printf("after FreeLibrary and %lu ms: the DLL is %s\n", wait_ms, still_loaded ? "still loaded" : "gone");
        return still_loaded ? 0 : 1;
    }

    if (mode == L"wrap" && argc == 4) {
        auto wrap = Get<WrapFn>(library, "hkdfguard_wrap_dek");
        auto unwrap = Get<UnwrapFn>(library, "hkdfguard_unwrap_dek");
        if (wrap == nullptr || unwrap == nullptr) {
            return 3;
        }
        uint8_t dek[HKDFGUARD_DEK_LEN] = {1, 2, 3, 4};
        std::vector<uint8_t> payload(HKDFGUARD_WRAPPED_MAX_LEN);
        int len = HKDFGUARD_WRAPPED_MAX_LEN;
        int rc = wrap(service.c_str(), dek, HKDFGUARD_DEK_LEN, payload.data(), &len);
        if (rc == HKDFGUARD_OK) {
            uint8_t back[HKDFGUARD_DEK_LEN] = {};
            int back_len = HKDFGUARD_DEK_LEN;
            rc = unwrap(service.c_str(), payload.data(), len, back, &back_len);
            SecureZeroMemory(back, sizeof(back));
        }
        if (rc != HKDFGUARD_OK) {
            std::printf("wrap/unwrap returned %d\n", rc);
            FreeLibrary(library);
            return 2;
        }
        FreeLibrary(library);
        const bool still_loaded = GetModuleHandleW(dll) != nullptr;
        std::printf("after wrap, unwrap and FreeLibrary: the DLL is %s\n", still_loaded ? "still loaded" : "gone");
        return still_loaded ? 1 : 0;
    }

    FreeLibrary(library);
    std::fprintf(stderr, "usage: aead_unload_probe encrypt|wrap <dll> <service> [<key file> <wait ms>]\n");
    return 3;
}
