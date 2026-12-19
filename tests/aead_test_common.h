#pragma once

// Helpers shared by test_aead and test_aead_sessions: the check counter,
// hex and file helpers, and calls into encrypt/decrypt through HkdfGuard.dll
// or the test binary's own copy (with the test seams). Each test program is
// one translation unit, so these are plain inline functions.

#include "hkdfguard.h"
#include "aead.h" // EncryptImpl, DecryptImpl: the test binary's own copy
#include "hkdf_errors.h"

#include <windows.h>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace aead_test {

inline int g_failures = 0;

inline void Check(bool condition, const std::string& what) {
    if (condition) {
        std::printf("[PASS] %s\n", what.c_str());
    } else {
        std::printf("[FAIL] %s\n", what.c_str());
        ++g_failures;
    }
}

inline void Skip(const std::string& what) {
    std::printf("[SKIP] %s\n", what.c_str());
}

// The status a call into the internals would have produced at the ABI:
// HkdfGuardError's code, anything else INTERNAL_ERROR (as every export's
// catch (...) does).
inline int CodeOf(const std::function<void()>& f) {
    try {
        f();
        return HKDFGUARD_OK;
    } catch (const hkdfguard::HkdfGuardError& e) {
        return e.code();
    } catch (...) {
        return HKDFGUARD_ERR_INTERNAL_ERROR;
    }
}

inline void Guarded(const std::string& section, const std::function<void()>& body) {
    try {
        body();
    } catch (const std::exception& e) {
        Check(false, section + ": unexpected exception: " + e.what());
    } catch (...) {
        Check(false, section + ": unexpected non-standard exception");
    }
}

inline std::vector<uint8_t> FromHex(const char* hex) {
    std::vector<uint8_t> out;
    const size_t n = std::string_view(hex).size();
    for (size_t i = 0; i + 1 < n; i += 2) {
        auto nibble = [](char c) -> uint8_t {
            return static_cast<uint8_t>(c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10);
        };
        out.push_back(static_cast<uint8_t>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    }
    return out;
}

inline int CodeByName(const std::string& name) {
    if (name == "CIPHERTEXT_AUTH_FAILED") return HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED;
    if (name == "CIPHERTEXT_MALFORMED") return HKDFGUARD_ERR_CIPHERTEXT_MALFORMED;
    if (name == "ALGORITHM_UNSUPPORTED") return HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED;
    return 1; // no such code: the check fails
}

inline bool WriteBytes(const std::wstring& path, const std::vector<uint8_t>& bytes) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        return false;
    }
    DWORD written = 0;
    const BOOL ok = WriteFile(h, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr);
    CloseHandle(h);
    return ok && written == bytes.size();
}

inline std::string Utf8(const std::wstring& w) {
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n > 0 ? n - 1 : 0), '\0');
    if (n > 1) {
        WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, s.data(), n, nullptr, nullptr);
    }
    return s;
}

struct Sealed {
    int rc;
    std::string value;
    bool terminated = false; // on OK: out[len] is the NUL
};

// Encrypt through the DLL (`dll`) or this binary's own copy with the seams.
inline Sealed EncryptVia(bool dll, const char* service, const std::string& path, int algorithm,
                         const std::vector<uint8_t>& aad, const std::vector<uint8_t>& plaintext) {
    std::vector<char> out(static_cast<size_t>(HKDFGUARD_AEAD_VALUE_LEN(static_cast<int>(plaintext.size()))) + 1,
                          '\x5A');
    int len = static_cast<int>(out.size());
    static const uint8_t kNothing = 0;
    const uint8_t* aad_ptr = aad.empty() ? &kNothing : aad.data();
    const uint8_t* pt_ptr = plaintext.empty() ? &kNothing : plaintext.data();
    const int rc = dll ? hkdfguard_encrypt(service, path.c_str(), algorithm, aad_ptr, static_cast<int>(aad.size()),
                                           pt_ptr, static_cast<int>(plaintext.size()), out.data(), &len)
                       : hkdfguard::aead::EncryptImpl(service, path.c_str(), algorithm, aad_ptr,
                                                       static_cast<int>(aad.size()), pt_ptr,
                                                       static_cast<int>(plaintext.size()), out.data(), &len);
    Sealed r{rc, {}, false};
    if (rc == HKDFGUARD_OK && len >= 0 && static_cast<size_t>(len) < out.size()) {
        r.value.assign(out.data(), static_cast<size_t>(len));
        r.terminated = out[static_cast<size_t>(len)] == '\0';
    }
    return r;
}

struct Opened {
    int rc;
    std::vector<uint8_t> plaintext;
    bool zeroed; // on failure: every byte of `out` zero
};

inline Opened DecryptVia(bool dll, const char* service, const std::string& path, int algorithm,
                         const std::vector<uint8_t>& aad, const std::string& value) {
    std::vector<uint8_t> out(value.size() + 16, 0xAA);
    int len = static_cast<int>(out.size());
    static const uint8_t kNothing = 0;
    const uint8_t* aad_ptr = aad.empty() ? &kNothing : aad.data();
    const int rc = dll ? hkdfguard_decrypt(service, path.c_str(), algorithm, aad_ptr, static_cast<int>(aad.size()),
                                           value.data(), static_cast<int>(value.size()), out.data(), &len)
                       : hkdfguard::aead::DecryptImpl(service, path.c_str(), algorithm, aad_ptr,
                                                       static_cast<int>(aad.size()), value.data(),
                                                       static_cast<int>(value.size()), out.data(), &len);
    Opened r{rc, {}, true};
    if (rc == HKDFGUARD_OK) {
        r.plaintext.assign(out.begin(), out.begin() + len);
    } else {
        for (uint8_t byte : out) {
            r.zeroed = r.zeroed && byte == 0;
        }
    }
    return r;
}

} // namespace aead_test
