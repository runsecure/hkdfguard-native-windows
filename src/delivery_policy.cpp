#include "delivery_policy.h"

#include "../include/hkdfguard.h"
#include "delivery_crypto.h" // DeliverySupported
#include "hkdf_errors.h"
#include "policy.h"          // LoadPayloadVersionPolicy, IsPolicyValueName
#include "service_name.h"    // NormalizeService

#include <windows.h>
#include <shlobj.h> // SHGetKnownFolderPath, FOLDERID_ProgramFiles

#include <algorithm>
#include <cstring>

namespace hkdfguard::delivery {
    namespace {
        constexpr wchar_t kPolicyKey[] = L"Software\\Policies\\HkdfGuard";
        constexpr wchar_t kPinnedSignersKey[] = L"Software\\Policies\\HkdfGuard\\PinnedSigners";
        constexpr wchar_t kPinnedSignersName[] = L"PinnedSigners";
        constexpr wchar_t kKeyDirValue[] = L"DeliveryKeyDir";
        constexpr wchar_t kMaxLifetimeValue[] = L"DeliveryMaxEnvelopeLifetimeSeconds";
        constexpr wchar_t kClockSkewValue[] = L"DeliveryClockSkewSeconds";
        constexpr wchar_t kRequireValue[] = L"RequireSignedDelivery";
        constexpr wchar_t kRequireSecretsValue[] = L"DeliveryRequireSignedSecrets";

        // Bigger than any value this policy has a use for, so a huge value
        // is refused rather than read.
        constexpr DWORD kMaxValueBytes = 64 * 1024;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::optional<DeliveryPolicyValues> g_test_values;
#endif

        [[noreturn]] void Invalid(const std::string &message) {
            throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID,
                                 ("invalid delivery policy under HKLM\\Software\\Policies\\HkdfGuard: " + message).c_str());
        }

        std::string Narrow(const std::wstring &s) {
            std::string out;
            out.reserve(s.size());
            for (const wchar_t ch : s) {
                // Only for messages: anything outside printable ASCII shows as '?'.
                out.push_back(ch >= 0x20 && ch < 0x7F ? static_cast<char>(ch) : '?');
            }
            return out;
        }

        std::optional<uint32_t> AsDword(const RegistryValue &value) {
            if (value.type != REG_DWORD || value.data.size() != sizeof(uint32_t)) {
                return std::nullopt;
            }
            uint32_t v = 0;
            std::memcpy(&v, value.data.data(), sizeof(v));
            return v;
        }

        // A REG_SZ's text: exactly one terminating NUL (or none), and no
        // NUL inside it.
        std::optional<std::wstring> AsString(const RegistryValue &value) {
            if (value.type != REG_SZ || value.data.size() % sizeof(wchar_t) != 0) {
                return std::nullopt;
            }
            std::wstring text(value.data.size() / sizeof(wchar_t), L'\0');
            std::memcpy(text.data(), value.data.data(), value.data.size());
            while (!text.empty() && text.back() == L'\0') {
                text.pop_back();
            }
            if (text.find(L'\0') != std::wstring::npos) {
                return std::nullopt;
            }
            return text;
        }

        // A REG_MULTI_SZ's entries. Strict: entries end with a NUL each, the
        // list with one more (tolerated if missing), and no empty entry
        // inside the list.
        std::optional<std::vector<std::wstring>> AsMultiString(const RegistryValue &value) {
            if (value.type != REG_MULTI_SZ || value.data.size() % sizeof(wchar_t) != 0) {
                return std::nullopt;
            }
            std::wstring all(value.data.size() / sizeof(wchar_t), L'\0');
            std::memcpy(all.data(), value.data.data(), value.data.size());
            // Strip the list terminator(s): at most two trailing NULs end it.
            while (!all.empty() && all.back() == L'\0') {
                all.pop_back();
            }
            std::vector<std::wstring> entries;
            if (all.empty()) {
                return entries;
            }
            size_t start = 0;
            while (true) {
                const size_t nul = all.find(L'\0', start);
                std::wstring entry = all.substr(start, nul == std::wstring::npos ? std::wstring::npos : nul - start);
                if (entry.empty()) {
                    return std::nullopt; // an empty entry inside the list
                }
                entries.push_back(std::move(entry));
                if (nul == std::wstring::npos) {
                    break;
                }
                start = nul + 1;
            }
            return entries;
        }

        // A service name as the policy writes it: valid and normalized, or
        // the policy is invalid (rule 2).
        std::string PolicyService(const std::wstring &name, const std::string &where) {
            std::string narrow;
            for (const wchar_t ch : name) {
                if (ch == 0 || ch >= 0x80) {
                    Invalid(where + ": \"" + Narrow(name) + "\" is not a valid service name");
                }
                narrow.push_back(static_cast<char>(ch));
            }
            try {
                return NormalizeService(narrow.c_str());
            } catch (const HkdfGuardError &) {
                Invalid(where + ": \"" + Narrow(name) + "\" is not a valid service name");
            }
        }

        bool IsHexDigit(wchar_t ch) {
            return (ch >= L'0' && ch <= L'9') || (ch >= L'a' && ch <= L'f') || (ch >= L'A' && ch <= L'F');
        }

        uint8_t HexValue(wchar_t ch) {
            if (ch >= L'0' && ch <= L'9') return static_cast<uint8_t>(ch - L'0');
            if (ch >= L'a' && ch <= L'f') return static_cast<uint8_t>(ch - L'a' + 10);
            return static_cast<uint8_t>(ch - L'A' + 10);
        }

        // The delivery directory as written: an absolute path on a drive
        // letter ("C:\..."), already in the form GetFullPathNameW gives it.
        // Whether that drive is local, and whether the folders can be
        // trusted, is checked where it is used (delivery_store.h).
        bool IsAbsoluteDrivePath(const std::wstring &path) {
            if (path.size() < 4 || path.size() > 32000) {
                return false;
            }
            const wchar_t d = path[0];
            if (!((d >= L'A' && d <= L'Z') || (d >= L'a' && d <= L'z')) || path[1] != L':' || path[2] != L'\\') {
                return false;
            }
            if (path.find(L'/') != std::wstring::npos || path.back() == L'\\' ||
                path.find(L"\\\\") != std::wstring::npos) {
                return false;
            }
            DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
            if (needed == 0) {
                return false;
            }
            std::wstring full(needed, L'\0');
            const DWORD got = GetFullPathNameW(path.c_str(), needed, full.data(), nullptr);
            if (got == 0 || got >= needed) {
                return false;
            }
            full.resize(got);
            return CompareStringOrdinal(full.c_str(), static_cast<int>(full.size()), path.c_str(),
                                        static_cast<int>(path.size()), TRUE) == CSTR_EQUAL;
        }

        // RequireSignedDelivery or DeliveryRequireSignedSecrets, as `name`: a
        // REG_DWORD 0 or 1, or a REG_MULTI_SZ of service names (rules 1, 2, 4,
        // 5 and 6), into `all` or `services`. `item` is what such a service
        // could receive none of ("DEK", "secret").
        void ApplyRequireValue(const std::optional<RegistryValue> &value, const std::string &name, const char *item,
                               const DeliveryCapability &capability,
                               const std::map<std::string, std::vector<Fingerprint>> &pinned_signers, bool &all,
                               std::vector<std::string> &services) {
            if (!value.has_value()) {
                return;
            }
            if (value->type == REG_DWORD) {
                const std::optional<uint32_t> v = AsDword(*value);
                if (!v.has_value() || *v > 1) {
                    Invalid(name + " must be a REG_DWORD 0 or 1, or a REG_MULTI_SZ of service names");
                }
                all = *v == 1;
            } else if (value->type == REG_MULTI_SZ) {
                const std::optional<std::vector<std::wstring>> entries = AsMultiString(*value);
                if (!entries.has_value()) {
                    Invalid(name + " is a malformed REG_MULTI_SZ (an empty entry inside the list)");
                }
                for (const std::wstring &entry : *entries) {
                    const std::string service = PolicyService(entry, name);
                    if (std::ranges::find(services, service) != services.end()) {
                        Invalid(name + " names service \"" + service + "\" twice");
                    }
                    if (!pinned_signers.contains(service)) {
                        Invalid(name + " names service \"" + service +
                                "\", which has no PinnedSigners entry: it could receive no " + item +
                                " at all. Pin its signers first");
                    }
                    services.push_back(service);
                }
            } else {
                Invalid(name + " must be a REG_DWORD 0 or 1, or a REG_MULTI_SZ of service names");
            }
            if (all && pinned_signers.empty()) {
                Invalid(name + " is 1 (every service), but PinnedSigners pins no signer for any service: no service "
                               "could receive a " + item + " at all");
            }
            // Rule 6: requiring envelopes where they can't be delivered.
            if ((all || !services.empty()) && !capability.possible) {
                Invalid(name + " is set, but this host can't do envelope delivery (" + capability.why +
                        "), so the services it covers could receive no " + item + " at all");
            }
        }

        // Reads one value of `key`. Missing: std::nullopt. Present but
        // unreadable (too large, or a read failure): `unreadable` set.
        std::optional<RegistryValue> ReadValue(HKEY key, const wchar_t *name, bool &unreadable) {
            DWORD type = 0;
            DWORD size = 0;
            LONG status = RegQueryValueExW(key, name, nullptr, &type, nullptr, &size);
            if (status == ERROR_FILE_NOT_FOUND) {
                return std::nullopt;
            }
            if (status != ERROR_SUCCESS || size > kMaxValueBytes) {
                unreadable = true;
                return std::nullopt;
            }
            RegistryValue value;
            value.type = type;
            value.data.resize(size);
            status = RegQueryValueExW(key, name, nullptr, &type, value.data.empty() ? nullptr : value.data.data(), &size);
            if (status != ERROR_SUCCESS || type != value.type || size != value.data.size()) {
                unreadable = true;
                return std::nullopt;
            }
            return value;
        }

        // The names of `key`'s values, or of its subkeys, into `names`.
        // False if they can't all be listed.
        bool ListNames(HKEY key, bool subkeys, std::vector<std::wstring> &names) {
            std::wstring name(16384, L'\0'); // the registry's own limit on a value name; a key's is shorter
            for (DWORD index = 0;; ++index) {
                DWORD len = static_cast<DWORD>(name.size());
                const LONG status =
                    subkeys ? RegEnumKeyExW(key, index, name.data(), &len, nullptr, nullptr, nullptr, nullptr)
                            : RegEnumValueW(key, index, name.data(), &len, nullptr, nullptr, nullptr, nullptr);
                if (status == ERROR_NO_MORE_ITEMS) {
                    return true;
                }
                if (status != ERROR_SUCCESS) {
                    return false;
                }
                names.emplace_back(name.data(), len);
            }
        }

        // Whether two registry names are the same name.
        bool SameName(const std::wstring &a, const wchar_t *b) {
            return CompareStringOrdinal(a.c_str(), static_cast<int>(a.size()), b, -1, TRUE) == CSTR_EQUAL;
        }
    } // namespace

    RegistryValue RegistryValue::Dword(uint32_t value) {
        RegistryValue v;
        v.type = REG_DWORD;
        v.data.resize(sizeof(value));
        std::memcpy(v.data.data(), &value, sizeof(value));
        return v;
    }

    RegistryValue RegistryValue::String(const std::wstring &value) {
        RegistryValue v;
        v.type = REG_SZ;
        v.data.resize((value.size() + 1) * sizeof(wchar_t));
        std::memcpy(v.data.data(), value.c_str(), v.data.size());
        return v;
    }

    RegistryValue RegistryValue::MultiString(const std::vector<std::wstring> &values) {
        std::wstring all;
        for (const std::wstring &value : values) {
            all += value;
            all.push_back(L'\0');
        }
        all.push_back(L'\0');
        RegistryValue v;
        v.type = REG_MULTI_SZ;
        v.data.resize(all.size() * sizeof(wchar_t));
        std::memcpy(v.data.data(), all.data(), v.data.size());
        return v;
    }

    bool DeliveryPolicy::RequiresSignedDelivery(const std::string &service) const {
        return require_all || std::ranges::find(require_services, service) != require_services.end();
    }

    bool DeliveryPolicy::RequiresSignedSecrets(const std::string &service) const {
        return require_all_secrets ||
               std::ranges::find(require_secret_services, service) != require_secret_services.end();
    }

    const std::vector<Fingerprint> &DeliveryPolicy::PinnedSigners(const std::string &service) const {
        static const std::vector<Fingerprint> kNone;
        const auto it = pinned_signers.find(service);
        return it == pinned_signers.end() ? kNone : it->second;
    }

    std::vector<std::wstring> UnknownPolicyNames(const std::vector<std::wstring> &value_names,
                                                 const std::vector<std::wstring> &subkey_names) {
        static constexpr const wchar_t *kDeliveryValues[] = {kKeyDirValue, kMaxLifetimeValue, kClockSkewValue,
                                                             kRequireValue, kRequireSecretsValue};
        std::vector<std::wstring> unknown;
        for (const std::wstring &name : value_names) {
            const bool known = std::ranges::any_of(
                                   kDeliveryValues, [&](const wchar_t *value) { return SameName(name, value); }) ||
                               IsPolicyValueName(name);
            if (!known) {
                unknown.push_back(name.empty() ? L"(Default)" : name);
            }
        }
        for (const std::wstring &name : subkey_names) {
            if (!SameName(name, kPinnedSignersName)) {
                unknown.push_back(name + L"\\");
            }
        }
        return unknown;
    }

    DeliveryPolicy ValidateDeliveryPolicy(const DeliveryPolicyValues &values, const DeliveryCapability &capability,
                                          const std::wstring &default_key_dir) {
        if (values.policy_key_unreadable) {
            Invalid("the policy key exists but could not be read");
        }
        DeliveryPolicy policy;

        // Rule 1: unknown names, types and ranges.
        if (!values.unknown_names.empty()) {
            Invalid("\"" + Narrow(values.unknown_names.front()) +
                    "\" is not a setting this version of HkdfGuard has. Correct its spelling or remove it "
                    "(RequireSignedDelivery requires signed DEKs, DeliveryRequireSignedSecrets signed secrets, and "
                    "each service's signers are a value of the PinnedSigners key)");
        }
        if (values.key_dir.has_value()) {
            const std::optional<std::wstring> dir = AsString(*values.key_dir);
            if (!dir.has_value()) {
                Invalid("DeliveryKeyDir must be a REG_SZ");
            }
            if (!IsAbsoluteDrivePath(*dir)) {
                Invalid("DeliveryKeyDir \"" + Narrow(*dir) +
                        "\" must be an absolute path on a drive letter (C:\\...), with no trailing separator, "
                        "\".\" or \"..\"");
            }
            policy.key_dir = *dir;
        } else {
            policy.key_dir = default_key_dir;
        }
        if (values.max_envelope_lifetime_seconds.has_value()) {
            const std::optional<uint32_t> t = AsDword(*values.max_envelope_lifetime_seconds);
            if (!t.has_value() || *t < kMinMaxEnvelopeLifetimeSeconds || *t > kMaxMaxEnvelopeLifetimeSeconds) {
                Invalid("DeliveryMaxEnvelopeLifetimeSeconds must be a REG_DWORD from 60 to 86400");
            }
            policy.max_envelope_lifetime_seconds = *t;
        }
        if (values.clock_skew_seconds.has_value()) {
            const std::optional<uint32_t> s = AsDword(*values.clock_skew_seconds);
            if (!s.has_value() || *s > kMaxClockSkewSeconds) {
                Invalid("DeliveryClockSkewSeconds must be a REG_DWORD from 0 to 3600");
            }
            policy.clock_skew_seconds = *s;
        }

        // Pinned signers (rules 2 and 3).
        if (values.pinned_signers_unreadable) {
            Invalid("the PinnedSigners key exists but could not be read");
        }
        for (const auto &[name, value] : values.pinned_signers) {
            const std::string where = "PinnedSigners value \"" + Narrow(name) + "\"";
            const std::string service = PolicyService(name, "PinnedSigners");
            if (policy.pinned_signers.contains(service)) {
                Invalid("PinnedSigners names service \"" + service + "\" twice");
            }
            const std::optional<std::vector<std::wstring>> entries = AsMultiString(value);
            if (!entries.has_value()) {
                Invalid(where + " (service \"" + service + "\") must be a REG_MULTI_SZ of signer fingerprints");
            }
            if (entries->empty()) {
                Invalid(where + " (service \"" + service + "\") is empty: pin 1 to 16 signer fingerprints, or remove it");
            }
            if (entries->size() > kMaxPinnedSignersPerService) {
                Invalid(where + " (service \"" + service + "\") pins " + std::to_string(entries->size()) +
                        " signers; at most 16 may be pinned");
            }
            std::vector<Fingerprint> fingerprints;
            for (const std::wstring &entry : *entries) {
                if (entry.size() != 2 * kFingerprintLen || !std::ranges::all_of(entry, IsHexDigit)) {
                    Invalid(where + " (service \"" + service + "\"): \"" + Narrow(entry) +
                            "\" is not a signer fingerprint (64 hex characters)");
                }
                Fingerprint fp{};
                for (size_t i = 0; i < kFingerprintLen; ++i) {
                    fp[i] = static_cast<uint8_t>((HexValue(entry[2 * i]) << 4) | HexValue(entry[2 * i + 1]));
                }
                if (std::ranges::find(fingerprints, fp) != fingerprints.end()) {
                    Invalid(where + " (service \"" + service + "\") pins the same fingerprint twice");
                }
                fingerprints.push_back(fp);
            }
            policy.pinned_signers.emplace(service, std::move(fingerprints));
        }

        ApplyRequireValue(values.require_signed_delivery, "RequireSignedDelivery", "DEK", capability,
                          policy.pinned_signers, policy.require_all, policy.require_services);
        ApplyRequireValue(values.require_signed_secrets, "DeliveryRequireSignedSecrets", "secret", capability,
                          policy.pinned_signers, policy.require_all_secrets, policy.require_secret_services);
        return policy;
    }

    DeliveryPolicyValues ReadDeliveryPolicyValues() {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        // Every reader of the policy sees the test's values: LoadDeliveryPolicy
        // and RemoveDeliveryFiles' look at the directory alike.
        if (g_test_values.has_value()) {
            return *g_test_values;
        }
#endif
        DeliveryPolicyValues values;
        HKEY key = nullptr;
        constexpr REGSAM kAccess = KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS | KEY_WOW64_64KEY;
        LONG status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPolicyKey, 0, kAccess, &key);
        if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) {
            return values; // no policy at all: every default
        }
        if (status != ERROR_SUCCESS) {
            values.policy_key_unreadable = true;
            return values;
        }
        bool unreadable = false;
        values.key_dir = ReadValue(key, kKeyDirValue, unreadable);
        values.max_envelope_lifetime_seconds = ReadValue(key, kMaxLifetimeValue, unreadable);
        values.clock_skew_seconds = ReadValue(key, kClockSkewValue, unreadable);
        values.require_signed_delivery = ReadValue(key, kRequireValue, unreadable);
        values.require_signed_secrets = ReadValue(key, kRequireSecretsValue, unreadable);
        std::vector<std::wstring> value_names;
        std::vector<std::wstring> subkey_names;
        if (!ListNames(key, false, value_names) || !ListNames(key, true, subkey_names)) {
            unreadable = true;
        }
        RegCloseKey(key);
        values.unknown_names = UnknownPolicyNames(value_names, subkey_names);
        values.policy_key_unreadable = unreadable;

        HKEY pins = nullptr;
        status = RegOpenKeyExW(HKEY_LOCAL_MACHINE, kPinnedSignersKey, 0, kAccess, &pins);
        if (status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND) {
            return values;
        }
        if (status != ERROR_SUCCESS) {
            values.pinned_signers_unreadable = true;
            return values;
        }
        std::vector<std::wstring> pin_names;
        std::vector<std::wstring> pin_subkeys;
        if (!ListNames(pins, false, pin_names) || !ListNames(pins, true, pin_subkeys)) {
            values.pinned_signers_unreadable = true;
        }
        // Pins are values. A key made for a service here pins nobody.
        for (const std::wstring &name : pin_subkeys) {
            values.unknown_names.push_back(std::wstring(kPinnedSignersName) + L"\\" + name + L"\\");
        }
        for (const std::wstring &name : pin_names) {
            bool value_unreadable = false;
            std::optional<RegistryValue> value = ReadValue(pins, name.c_str(), value_unreadable);
            if (value_unreadable || !value.has_value()) {
                values.pinned_signers_unreadable = true;
                break;
            }
            values.pinned_signers.emplace_back(name, std::move(*value));
        }
        RegCloseKey(pins);
        return values;
    }

    std::wstring DefaultDeliveryKeyDir() {
        PWSTR folder = nullptr;
        const HRESULT hr = SHGetKnownFolderPath(FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, nullptr, &folder);
        if (FAILED(hr) || folder == nullptr) {
            if (folder != nullptr) {
                CoTaskMemFree(folder);
            }
            throw HkdfGuardError(HKDFGUARD_ERR_PROVIDER_ERROR,
                                 "the Program Files folder could not be found; set DeliveryKeyDir in the policy");
        }
        std::wstring dir = folder;
        CoTaskMemFree(folder);
        return dir + L"\\HkdfGuard\\Delivery";
    }

    std::wstring EffectiveDeliveryKeyDir() {
        const DeliveryPolicyValues values = ReadDeliveryPolicyValues();
        if (!values.key_dir.has_value()) {
            return DefaultDeliveryKeyDir();
        }
        DeliveryPolicyValues only_dir;
        only_dir.key_dir = values.key_dir;
        return ValidateDeliveryPolicy(only_dir, DeliveryCapability{}, std::wstring()).key_dir;
    }

    DeliveryCapability CurrentDeliveryCapability() {
        DeliveryCapability capability;
        std::string why;
        if (!DeliverySupported(&why)) {
            capability.possible = false;
            capability.why = why;
            return capability;
        }
        switch (LoadPayloadVersionPolicy()) {
            case PayloadVersionPolicy::Version2:
                break;
            case PayloadVersionPolicy::Version1:
                capability.possible = false;
                capability.why = "ClassicalMode is 1: a delivery key is sealed under the payload version 2 KEK";
                break;
            default:
                capability.possible = false;
                capability.why = "the ClassicalMode policy value is invalid";
                break;
        }
        return capability;
    }

    DeliveryPolicy LoadDeliveryPolicy() {
        const DeliveryPolicyValues values = ReadDeliveryPolicyValues();
        // The default is looked up only when it is used.
        return ValidateDeliveryPolicy(values, CurrentDeliveryCapability(),
                                      values.key_dir.has_value() ? std::wstring() : DefaultDeliveryKeyDir());
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestDeliveryPolicyValues(std::optional<DeliveryPolicyValues> values) {
        g_test_values = std::move(values);
    }
#endif
} // namespace hkdfguard::delivery

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(delivery_policy)
#endif
