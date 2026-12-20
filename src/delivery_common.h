#pragma once

// The small helpers delivery_store.cpp and delivery_setup.cpp both use to
// report a failure: one copy, so their messages can't drift apart.

#include "hkdf_errors.h" // HkdfGuardError

#include <windows.h>

#include <cstdint>
#include <string>

namespace hkdfguard::delivery::common {
    [[noreturn]] inline void Fail(int32_t code, const std::string &message) {
        throw HkdfGuardError(code, message.c_str());
    }

    // A path or message as UTF-8, for an error message.
    inline std::string Utf8(const std::wstring &wide) {
        if (wide.empty()) {
            return {};
        }
        const int len =
            WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
        if (len <= 0) {
            return "(unprintable path)";
        }
        std::string out(static_cast<size_t>(len), '\0');
        WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), out.data(), len, nullptr,
                            nullptr);
        return out;
    }

    // A Win32 error's system text, without its trailing period, and its number.
    inline std::string Win32Text(DWORD error) {
        wchar_t *buffer = nullptr;
        const DWORD len = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr,
            error, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
        std::wstring text = len != 0 && buffer != nullptr ? std::wstring(buffer, len) : std::wstring();
        if (buffer != nullptr) {
            LocalFree(buffer);
        }
        while (!text.empty() && (text.back() == L'\r' || text.back() == L'\n' || text.back() == L'.')) {
            text.pop_back();
        }
        return (text.empty() ? std::string("error") : Utf8(text)) + " (" + std::to_string(error) + ")";
    }

    inline bool NotFound(DWORD error) {
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    }
}
