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

    // The wide form of an already-normalized name, as NCrypt key names use.
    std::wstring ServiceToWide(const std::string &normalized);
} // namespace hkdfguard
