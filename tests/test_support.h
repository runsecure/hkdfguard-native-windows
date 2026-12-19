#pragma once

// Helpers shared by the test, probe and benchmark executables.

#include <windows.h>
#include <bcrypt.h>

#include <cstddef>
#include <cstdio>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

// Fills `len` bytes at `out` from the system RNG. A test that cannot get
// random bytes cannot mean anything, so a failure throws, ending the test
// through main's handler.
inline void FillRandom(void* out, std::size_t len) {
    if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, static_cast<PUCHAR>(out), static_cast<ULONG>(len),
                                        BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        throw std::runtime_error("BCryptGenRandom failed");
    }
}

// Whether this process runs elevated. Creating a machine-scoped KEK, and
// setting machine policy, both need it.
inline bool IsElevated() {
    TOKEN_ELEVATION elevation{};
    DWORD size = 0;
    return GetTokenInformation(GetCurrentProcessToken(), TokenElevation, &elevation, sizeof(elevation), &size) &&
           elevation.TokenIsElevated != 0;
}

// Sets a REG_DWORD under HKLM\Software\Policies\HkdfGuard for as long as
// the object lives - or until restore() - and then puts back whatever was
// there: the old value, or nothing. HkdfGuard.dll reads the real registry,
// so this is how a section pins the policy it tests (see policy.h). Needs
// elevation; active() says whether it took effect.
class ScopedMachinePolicyDword {
public:
    ScopedMachinePolicyDword(const wchar_t* name, DWORD value) : name_(name) {
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Policies\\HkdfGuard", 0, nullptr, 0,
                            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key_, nullptr) != ERROR_SUCCESS) {
            key_ = nullptr;
            return;
        }
        DWORD size = 0;
        if (RegQueryValueExW(key_, name_, nullptr, &old_type_, nullptr, &size) == ERROR_SUCCESS) {
            old_.resize(size);
            had_old_ = RegQueryValueExW(key_, name_, nullptr, &old_type_, old_.data(), &size) == ERROR_SUCCESS;
        }
        active_ = RegSetValueExW(key_, name_, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value)) ==
                  ERROR_SUCCESS;
    }
    ~ScopedMachinePolicyDword() { restore(); }
    ScopedMachinePolicyDword(const ScopedMachinePolicyDword&) = delete;
    ScopedMachinePolicyDword& operator=(const ScopedMachinePolicyDword&) = delete;
    ScopedMachinePolicyDword(ScopedMachinePolicyDword&&) = delete;
    ScopedMachinePolicyDword& operator=(ScopedMachinePolicyDword&&) = delete;

    [[nodiscard]] bool active() const { return active_; }

    void restore() {
        if (key_ == nullptr) return;
        if (active_) {
            if (had_old_) {
                RegSetValueExW(key_, name_, 0, old_type_, old_.data(), static_cast<DWORD>(old_.size()));
            } else {
                RegDeleteValueW(key_, name_);
            }
        }
        RegCloseKey(key_);
        key_ = nullptr;
        active_ = false;
    }

private:
    const wchar_t* name_;
    HKEY key_ = nullptr;
    bool active_ = false;
    bool had_old_ = false;
    DWORD old_type_ = 0;
    std::vector<BYTE> old_;
};

// The same, for a REG_MULTI_SZ: `values` stored as one list.
class ScopedMachinePolicyMultiSz {
public:
    ScopedMachinePolicyMultiSz(const wchar_t* name, const std::vector<std::wstring>& values) : name_(name) {
        if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"Software\\Policies\\HkdfGuard", 0, nullptr, 0,
                            KEY_QUERY_VALUE | KEY_SET_VALUE | KEY_WOW64_64KEY, nullptr, &key_, nullptr) != ERROR_SUCCESS) {
            key_ = nullptr;
            return;
        }
        DWORD size = 0;
        if (RegQueryValueExW(key_, name_, nullptr, &old_type_, nullptr, &size) == ERROR_SUCCESS) {
            old_.resize(size);
            had_old_ = RegQueryValueExW(key_, name_, nullptr, &old_type_, old_.data(), &size) == ERROR_SUCCESS;
        }
        std::wstring joined;
        for (const std::wstring& v : values) {
            joined += v;
            joined.push_back(L'\0');
        }
        joined.push_back(L'\0');
        active_ = RegSetValueExW(key_, name_, 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(joined.data()),
                                 static_cast<DWORD>(joined.size() * sizeof(wchar_t))) == ERROR_SUCCESS;
    }
    ~ScopedMachinePolicyMultiSz() { restore(); }
    ScopedMachinePolicyMultiSz(const ScopedMachinePolicyMultiSz&) = delete;
    ScopedMachinePolicyMultiSz& operator=(const ScopedMachinePolicyMultiSz&) = delete;
    ScopedMachinePolicyMultiSz(ScopedMachinePolicyMultiSz&&) = delete;
    ScopedMachinePolicyMultiSz& operator=(ScopedMachinePolicyMultiSz&&) = delete;

    [[nodiscard]] bool active() const { return active_; }

    void restore() {
        if (key_ == nullptr) return;
        if (active_) {
            if (had_old_) {
                RegSetValueExW(key_, name_, 0, old_type_, old_.data(), static_cast<DWORD>(old_.size()));
            } else {
                RegDeleteValueW(key_, name_);
            }
        }
        RegCloseKey(key_);
        key_ = nullptr;
        active_ = false;
    }

private:
    const wchar_t* name_;
    HKEY key_ = nullptr;
    bool active_ = false;
    bool had_old_ = false;
    DWORD old_type_ = 0;
    std::vector<BYTE> old_;
};

// The folder the tests keep their key files under, as KeyRootPaths names
// it: this account's temp folder by its long name, with no trailing
// separator. The library compares roots as written, never resolved, so an
// 8.3 spelling in %TEMP% would match nothing.
inline std::wstring TestKeyRoot() {
    wchar_t temp[MAX_PATH + 1] = {};
    const DWORD len = GetTempPathW(MAX_PATH + 1, temp);
    if (len == 0 || len > MAX_PATH) {
        throw std::runtime_error("GetTempPath failed");
    }
    std::wstring root(32768, L'\0');
    const DWORD long_len = GetLongPathNameW(temp, root.data(), static_cast<DWORD>(root.size()));
    root.resize(long_len != 0 && long_len < 32768 ? long_len : 0);
    if (root.empty()) {
        root = temp;
    }
    while (root.size() > 3 && (root.back() == L'\\' || root.back() == L'/')) {
        root.pop_back();
    }
    return root;
}

// Lets HkdfGuard.dll (and hkdfguard.exe) read the tests' key files: pins
// KeyRootPaths to TestKeyRoot() for as long as it lives, when elevated, and
// puts back what was there. Unelevated it can't, so it says what the
// machine needs: key files outside every root are refused (-40) before any
// other check on them is reached.
class ScopedTestKeyRoots {
public:
    explicit ScopedTestKeyRoots(bool elevated) {
        if (elevated) {
            pin_ = std::make_unique<ScopedMachinePolicyMultiSz>(L"KeyRootPaths", std::vector<std::wstring>{TestKeyRoot()});
            if (!pin_->active()) {
                std::printf("[WARN] could not pin KeyRootPaths to the test key folder for this run\n");
            }
            return;
        }
        std::printf("    (not elevated: HkdfGuard.dll reads key files only under KeyRootPaths, which this run can't "
                    "set; key file checks fail with -40 unless\n     HKLM\\Software\\Policies\\HkdfGuard\\KeyRootPaths "
                    "lists %ls)\n",
                    TestKeyRoot().c_str());
    }

private:
    std::unique_ptr<ScopedMachinePolicyMultiSz> pin_;
};
