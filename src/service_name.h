#pragma once

// Service names (hkdfguard.h): validated and lowercased once at each entry
// point, so every name that differs only in case is the same service
// everywhere downstream.

#include <cstddef>
#include <span>
#include <string>
#include <string_view>

namespace hkdfguard {
    // The longest service name, in bytes, excluding the null terminator.
    constexpr size_t kMaxServiceLen = 128;

    // Validates `service` and returns its lowercase-normalized form. Throws
    // HkdfGuardError(HKDFGUARD_ERR_INVALID_SERVICE_NAME) if it is null,
    // empty, too long, has a character other than ASCII letters, digits and
    // '.', starts with '.', or contains "..". Reads at most
    // kMaxServiceLen + 1 bytes of `service`.
    std::string NormalizeService(const char *service);

    // NormalizeService into caller storage, allocating nothing (the
    // encrypt/decrypt hit path): the normalized name is written to `buffer`
    // and returned as a view of it. Same checks, same exception.
    std::string_view NormalizeServiceInto(const char *service, std::span<char, kMaxServiceLen> buffer);

    // The longest secret name, in bytes (HKDFGUARD_SECRET_NAME_MAX_LEN).
    constexpr size_t kMaxSecretNameLen = 64;

    // Whether `name` is a valid name for a wrapped secret: 1 to 64 bytes,
    // each an ASCII lower-case letter, digit, '.', '_' or '-'. Not
    // normalized: a name with a capital letter is refused, never folded.
    bool IsValidSecretName(std::string_view name) noexcept;

    // `secret_name` as a C function's caller passed it, copied and then
    // checked: what is returned is what was checked, whatever another thread
    // does to the caller's buffer meanwhile. Throws HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT) if it is null
    // or IsValidSecretName refuses it. Reads at most kMaxSecretNameLen + 1
    // bytes.
    std::string RequireSecretName(const char *secret_name);

    // The wide form of an already-normalized name, as NCrypt key names use.
    std::wstring ServiceToWide(const std::string &normalized);
} // namespace hkdfguard
