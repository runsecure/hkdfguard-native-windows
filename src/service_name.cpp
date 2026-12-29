// Service-name validation and normalization, shared by every entry point
// that takes a `service`: wrap, unwrap, the KEK calls, and encrypt/decrypt.
#include "service_name.h"
#include "hkdf_errors.h"

#include <windows.h> // MultiByteToWideChar
#include <cstring>   // strnlen

namespace hkdfguard {
    namespace {
        // Allowed service-name characters: ASCII letters, digits and '.'.
        bool IsValidServiceChar(char c) noexcept {
            return
                    (c >= 'A' && c <= 'Z') ||
                    (c >= 'a' && c <= 'z') ||
                    (c >= '0' && c <= '9') ||
                    c == '.';
        }

        // Lowercases an ASCII letter; anything else is returned unchanged.
        // Avoids <cctype>'s tolower because it is locale-dependent; the
        // service-name charset is pure ASCII (see IsValidServiceChar).
        char ToLowerServiceChar(char c) noexcept {
            return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
        }
    } // namespace

    // Validates `service` (null/length/charset - see IsValidServiceChar) and
    // returns a lowercase-normalized copy of it as a narrow ASCII string.
    // Every entry point's `service` passes through here, so names differing
    // only in case (e.g. "MyApp" and "myapp") are the same service
    // everywhere downstream: the same persisted KEK name (see
    // ServiceToWide/kek_store.cpp's KeyName) and the same HKDF info bytes
    // (see WrapDekCore/hkdfguard_unwrap_dek). Normalizing only the KEK
    // lookup would make unwrap fail whenever the casing differed.
    //
    // Throws HkdfGuardError(HKDFGUARD_ERR_INVALID_SERVICE_NAME) if `service` is null,
    // empty, too long, contains a character outside the allowed charset,
    // starts with '.', or contains "..".
    std::string NormalizeService(const char *service) {
        char buffer[kMaxServiceLen];
        return std::string(NormalizeServiceInto(service, buffer));
    }

    std::string_view NormalizeServiceInto(const char *service, std::span<char, kMaxServiceLen> buffer) {
        if (service == nullptr) {
            throw HkdfGuardError(HKDFGUARD_ERR_INVALID_SERVICE_NAME, "service is null");
        }
        // Bounded read: `service` is a plain C string with no length
        // parameter, so never read more than kMaxServiceLen + 1 bytes of a
        // buffer that may not be null-terminated.
        size_t len = strnlen(service, kMaxServiceLen + 1);
        if (len == 0 || len > kMaxServiceLen) {
            throw HkdfGuardError(HKDFGUARD_ERR_INVALID_SERVICE_NAME, "service is empty or too long");
        }

        const std::span<char> normalized = buffer.first(len);
        for (size_t i = 0; i < len; ++i) {
            char &c = normalized[i];
            c = service[i];
            if (!IsValidServiceChar(c)) {
                throw HkdfGuardError(
                    HKDFGUARD_ERR_INVALID_SERVICE_NAME,
                    "service contains invalid characters");
            }
            c = ToLowerServiceChar(c);
        }

        // Dot rules: a service name may not start with '.' or contain two
        // consecutive dots; a single trailing '.' is allowed. Nothing on
        // Windows uses the name as a path, but the rules are shared across
        // platforms so a name valid on one is valid on all, and they keep
        // names from spelling ".", "..", a hidden-file name, or an empty
        // label between dots.
        const std::string_view name(normalized.data(), len);
        if (name.front() == '.' || name.find("..") != std::string_view::npos) {
            throw HkdfGuardError(
                HKDFGUARD_ERR_INVALID_SERVICE_NAME,
                "service may not start with '.' or contain \"..\"");
        }
        return name;
    }

    bool IsValidSecretName(std::string_view name) noexcept {
        if (name.empty() || name.size() > kMaxSecretNameLen) {
            return false;
        }
        for (const char c : name) {
            const bool valid = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
            if (!valid) {
                return false;
            }
        }
        return true;
    }

    std::string RequireSecretName(const char *secret_name) {
        if (secret_name == nullptr) {
            throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT, "secret_name is null");
        }
        // Bounded, as NormalizeServiceInto's read is. Copied before it is
        // checked: the buffer is the caller's, who may change it.
        std::string name(secret_name, strnlen(secret_name, kMaxSecretNameLen + 1));
        if (!IsValidSecretName(name)) {
            throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT,
                                 "secret_name must be 1 to 64 characters, each a-z, 0-9, '.', '_' or '-'");
        }
        return name;
    }

    // Converts an already-NormalizeService()-validated ASCII string into the
    // wide string used as part of the persisted KEK's name. Every byte in
    // `normalized` is ASCII alphanumeric or '.', so this conversion cannot
    // fail; MB_ERR_INVALID_CHARS and HKDFGUARD_ERR_INVALID_SERVICE_NAME are
    // defense in depth should NormalizeService's contract change.
    std::wstring ServiceToWide(const std::string &normalized) {
        // UTF-8 -> UTF-16 for NCrypt key names: one call for the size, one
        // to convert.
        int wide_len = MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, normalized.c_str(), static_cast<int>(normalized.size()), nullptr, 0);
        if (wide_len <= 0) {
            throw HkdfGuardError(HKDFGUARD_ERR_INVALID_SERVICE_NAME, "service is not valid UTF-8");
        }
        std::wstring wide(static_cast<size_t>(wide_len), L'\0');
        MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS, normalized.c_str(), static_cast<int>(normalized.size()), wide.data(),
            wide_len);
        return wide;
    }
} // namespace hkdfguard
