#include "policy.h"

#include <windows.h>

#include <algorithm> // std::find, std::ranges::replace
#include <cwctype>   // std::towupper
#include <string_view>

namespace hkdfguard {

    namespace {

        // Administratively managed policy location, deployable via Group
        // Policy Preferences, Intune, DSC, SCCM or manual registry edits.
        constexpr wchar_t kPolicyKey[] =
            L"Software\\Policies\\HkdfGuard";

        constexpr wchar_t kPolicyValue[] =
            L"KeyStoragePolicy";

        // REG_MULTI_SZ under the same key: see LoadKeyUseGroupsPolicy in
        // policy.h.
        constexpr wchar_t kKeyUseGroupsValue[] =
            L"KeyUseGroups";

        // REG_DWORD under the same key: see LoadAuditUnwrapSuccess in
        // policy.h.
        constexpr wchar_t kAuditUnwrapSuccessValue[] =
            L"AuditUnwrapSuccess";

        // REG_DWORD under the same key: see LoadSetupMinDelayMs in policy.h.
        constexpr wchar_t kSetupMinDelayMsValue[] =
            L"SetupMinDelayMs";

        // REG_DWORD under the same key: see LoadSecurityModel in policy.h.
        constexpr wchar_t kSecurityModelValue[] =
            L"SecurityModel";

        // REG_MULTI_SZ under the same key: see LoadDeployerGroupsPolicy in
        // policy.h.
        // REG_DWORD under the same key: see LoadPayloadVersionPolicy in
        // policy.h.
        constexpr wchar_t kClassicalModeValue[] =
            L"ClassicalMode";

        constexpr wchar_t kDeployerGroupsValue[] =
            L"DeployerGroups";

        // Default when no policy is configured: the TPM if available,
        // otherwise the software provider.
        constexpr KeyStoragePolicy kDefaultPolicy =
            KeyStoragePolicy::PreferTpm;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        // See SetTestPolicyOverride in policy.h. Empty by default, so a test
        // binary that never sets it still reads the registry.
        std::optional<KeyStoragePolicy> g_testPolicyOverride;

        // Same, for LoadKeyUseGroupsPolicy.
        std::optional<std::vector<std::wstring>> g_testKeyUseGroupsOverride;

        // Same, for LoadSecurityModel and LoadDeployerGroupsPolicy.
        std::optional<SecurityModel> g_testSecurityModelOverride;
        std::optional<std::vector<std::wstring>> g_testDeployerGroupsOverride;
        // Same, for LoadPayloadVersionPolicy.
        std::optional<PayloadVersionPolicy> g_testPayloadVersionOverride;
        // Same, for LoadSetupMinDelayMs.
        std::optional<unsigned long> g_testSetupMinDelayMsOverride;
#endif

        std::wstring TrimW(const std::wstring& s)
        {
            const wchar_t* ws = L" \t\r\n";
            size_t begin = s.find_first_not_of(ws);
            if (begin == std::wstring::npos)
            {
                return L"";
            }
            size_t end = s.find_last_not_of(ws);
            return s.substr(begin, end - begin + 1);
        }

        // The normalization every source of the key-use list gets: trim
        // surrounding whitespace, drop empties. Applied to the registry
        // value and to the test override alike, so tests exercise exactly
        // the behavior the registry path has.
        std::vector<std::wstring> NormalizeEntries(const std::vector<std::wstring>& raw)
        {
            std::vector<std::wstring> result;
            for (const std::wstring& entry : raw)
            {
                std::wstring trimmed = TrimW(entry);
                if (!trimmed.empty())
                {
                    result.push_back(std::move(trimmed));
                }
            }
            return result;
        }

        // Maps a raw REG_DWORD value to a KeyStoragePolicy, or
        // KeyStoragePolicy::Invalid if it isn't one of the three recognized
        // values (see LoadEffectivePolicy in policy.h for why).
        KeyStoragePolicy ParsePolicyValue(DWORD value) noexcept
        {
            switch (value)
            {
                case static_cast<DWORD>(KeyStoragePolicy::PreferTpm):
                    return KeyStoragePolicy::PreferTpm;

                case static_cast<DWORD>(KeyStoragePolicy::RequireTpm):
                    return KeyStoragePolicy::RequireTpm;

                case static_cast<DWORD>(KeyStoragePolicy::SoftwareOnly):
                    return KeyStoragePolicy::SoftwareOnly;

                default:
                    return KeyStoragePolicy::Invalid;
            }
        }

    } // namespace

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestKeyUseGroupsOverride(std::optional<std::vector<std::wstring>> groups)
    {
        g_testKeyUseGroupsOverride = std::move(groups);
    }
#endif

    namespace {
        // Opens the policy key for reading; the RegOpenKeyExW status.
        //
        // KEY_WOW64_64KEY: read the 64-bit view of HKLM whether this process
        // is 32- or 64-bit, so 32-bit and 64-bit HkdfGuard.dll on one
        // machine see the same policy, never a WOW6432Node copy.
        // Software\Policies is documented as excluded from WOW64
        // redirection; the flag is defense in depth against relying on that.
        LONG OpenPolicyKey(HKEY &key) noexcept
        {
            return RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                kPolicyKey,
                0,
                KEY_QUERY_VALUE | KEY_WOW64_64KEY,
                &key);
        }

        // One REG_DWORD policy value, as read. The loaders differ in what an
        // unopenable key, a missing value or a malformed one means - some
        // fail closed, some keep a default - so this only reports, and each
        // loader decides.
        struct PolicyDword
        {
            LONG openStatus = ERROR_SUCCESS;          // RegOpenKeyExW on the policy key
            LONG queryStatus = ERROR_FILE_NOT_FOUND;  // RegQueryValueExW, if the key opened
            DWORD type = 0;
            DWORD value = 0;
            DWORD size = 0;

            [[nodiscard]] bool opened() const noexcept
            {
                return openStatus == ERROR_SUCCESS;
            }

            // The key opened, the value exists, and it was read as exactly
            // one DWORD - of whatever REG_* type, which the loader checks.
            // A value too large for a DWORD fails here (ERROR_MORE_DATA).
            [[nodiscard]] bool readable() const noexcept
            {
                return opened() && queryStatus == ERROR_SUCCESS && size == sizeof(value);
            }
        };

        PolicyDword ReadPolicyDword(const wchar_t *valueName) noexcept
        {
            PolicyDword result;
            HKEY key = nullptr;

            result.openStatus = OpenPolicyKey(key);
            if (!result.opened())
            {
                return result;
            }

            result.size = sizeof(result.value);
            result.queryStatus = RegQueryValueExW(
                key,
                valueName,
                nullptr,
                &result.type,
                reinterpret_cast<LPBYTE>(&result.value),
                &result.size);

            RegCloseKey(key);
            return result;
        }

        // Reads one REG_MULTI_SZ policy value of group entries - KeyUseGroups
        // or DeployerGroups - normalized (trimmed, empties dropped). A
        // missing value, a value of the wrong type, or any read failure
        // yields an empty list (fail closed: no additional principals),
        // never an exception.
        std::vector<std::wstring> LoadGroupListValue(const wchar_t *valueName)
        {
            std::vector<std::wstring> result;

            HKEY key = nullptr;

            if (OpenPolicyKey(key) != ERROR_SUCCESS)
            {
                return result;
            }

            DWORD type = 0;
            DWORD size = 0;

            LONG status = RegQueryValueExW(
                key,
                valueName,
                nullptr,
                &type,
                nullptr,
                &size);

            if (status != ERROR_SUCCESS || type != REG_MULTI_SZ || size == 0)
            {
                RegCloseKey(key);
                return result;
            }

            // Two extra zeroed wchar_t of padding guarantee the walk below always
            // hits a terminator, even for a value stored without the trailing
            // double NUL that REG_MULTI_SZ is supposed to end with, and even if
            // `size` isn't a whole number of wchar_t.
            std::vector<wchar_t> buffer(size / sizeof(wchar_t) + 2, L'\0');

            status = RegQueryValueExW(
                key,
                valueName,
                nullptr,
                &type,
                reinterpret_cast<LPBYTE>(buffer.data()),
                &size);

            RegCloseKey(key);

            // A size change between the two queries surfaces as ERROR_MORE_DATA
            // here; treated like any other failure - fail closed, grant nothing.
            if (status != ERROR_SUCCESS || type != REG_MULTI_SZ)
            {
                return result;
            }

            // Each entry runs to its NUL; an empty entry ends the list. Every
            // search is bounded by the buffer's end, so the walk can't leave
            // the buffer whatever the value holds - the padding above only
            // makes the final entry's terminator certain.
            const wchar_t* const end = buffer.data() + buffer.size();
            for (const wchar_t* p = buffer.data(); p != end && *p != L'\0';)
            {
                const wchar_t* const nul = std::find(p, end, L'\0');
                result.emplace_back(p, nul);
                if (nul == end)
                {
                    break;
                }
                p = nul + 1;
            }

            return NormalizeEntries(result);
        }
    } // namespace

    std::vector<std::wstring> LoadKeyUseGroupsPolicy()
    {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_testKeyUseGroupsOverride.has_value())
        {
            return NormalizeEntries(*g_testKeyUseGroupsOverride);
        }
#endif
        return LoadGroupListValue(kKeyUseGroupsValue);
    }

    std::vector<std::wstring> LoadDeployerGroupsPolicy()
    {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_testDeployerGroupsOverride.has_value())
        {
            return NormalizeEntries(*g_testDeployerGroupsOverride);
        }
#endif
        return LoadGroupListValue(kDeployerGroupsValue);
    }

    SecurityModel ParseSecurityModel(bool found, unsigned long type, unsigned long value) noexcept
    {
        // Absent: a production install. Present: only an exact REG_DWORD 0
        // or 1 picks a model; anything else is a configuration error, not
        // a default - an administrator who wrote *something* meant a
        // specific model, and guessing could quietly loosen trust.
        if (!found)
        {
            return SecurityModel::Production;
        }
        if (type != REG_DWORD)
        {
            return SecurityModel::Invalid;
        }
        switch (value)
        {
            case static_cast<unsigned long>(SecurityModel::Production):
                return SecurityModel::Production;
            case static_cast<unsigned long>(SecurityModel::Developer):
                return SecurityModel::Developer;
            default:
                return SecurityModel::Invalid;
        }
    }

    SecurityModel LoadSecurityModel() noexcept
    {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_testSecurityModelOverride.has_value())
        {
            return *g_testSecurityModelOverride;
        }
#endif
        const PolicyDword read = ReadPolicyDword(kSecurityModelValue);

        if (!read.opened() || read.queryStatus == ERROR_FILE_NOT_FOUND)
        {
            return ParseSecurityModel(false, 0, 0);
        }
        // Present but unreadable as a DWORD (too large: ERROR_MORE_DATA, or
        // any other failure): never a silent default.
        if (!read.readable())
        {
            return SecurityModel::Invalid;
        }
        return ParseSecurityModel(true, read.type, read.value);
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestSecurityModelOverride(std::optional<SecurityModel> model) noexcept
    {
        g_testSecurityModelOverride = model;
    }

    void SetTestDeployerGroupsOverride(std::optional<std::vector<std::wstring>> groups)
    {
        g_testDeployerGroupsOverride = std::move(groups);
    }
#endif

    bool ParseAuditUnwrapSuccess(bool found, unsigned long type, unsigned long value) noexcept
    {
        // Off only for an unambiguous, deliberate REG_DWORD 0. Everything
        // else - including a value that's present but malformed - keeps
        // auditing on, the direction that can't hide activity.
        return !found || type != REG_DWORD || value != 0;
    }

    bool LoadAuditUnwrapSuccess() noexcept
    {
        const PolicyDword read = ReadPolicyDword(kAuditUnwrapSuccessValue);

        // An unopenable key, a value too large for a DWORD (ERROR_MORE_DATA)
        // or any other read failure is "not found" here, i.e. auditing stays
        // on.
        if (!read.readable())
        {
            return ParseAuditUnwrapSuccess(false, 0, 0);
        }

        return ParseAuditUnwrapSuccess(true, read.type, read.value);
    }

    unsigned long ParseSetupMinDelayMs(bool found, unsigned long type, unsigned long value) noexcept
    {
        // Only a REG_DWORD within range is honored. Anything else keeps the
        // default: a typo must neither remove the floor nor turn application
        // startup into a long hang.
        if (found && type == REG_DWORD && value <= kMaxSetupMinDelayMs)
        {
            return value;
        }
        return kDefaultSetupMinDelayMs;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestSetupMinDelayMsOverride(std::optional<unsigned long> floor_ms) noexcept
    {
        g_testSetupMinDelayMsOverride = floor_ms;
    }
#endif

    unsigned long LoadSetupMinDelayMs() noexcept
    {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_testSetupMinDelayMsOverride.has_value())
        {
            return *g_testSetupMinDelayMsOverride;
        }
#endif

        const PolicyDword read = ReadPolicyDword(kSetupMinDelayMsValue);

        // An unopenable key, a value too large for a DWORD (ERROR_MORE_DATA)
        // or any other read failure is "not found" here, i.e. the default
        // floor.
        if (!read.readable())
        {
            return ParseSetupMinDelayMs(false, 0, 0);
        }

        return ParseSetupMinDelayMs(true, read.type, read.value);
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestPolicyOverride(std::optional<KeyStoragePolicy> policy) noexcept
    {
        g_testPolicyOverride = policy;
    }
#endif

    KeyStoragePolicy LoadEffectivePolicy() noexcept
    {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_testPolicyOverride.has_value())
        {
            return *g_testPolicyOverride;
        }
#endif

        const PolicyDword read = ReadPolicyDword(kPolicyValue);

        // A missing key means the policy was never configured, so the
        // default applies. Any other failure to open it (access denied by a
        // hardened registry ACL, say) leaves a possibly configured policy -
        // maybe RequireTpm - unread, so it fails closed rather than running
        // under PreferTpm.
        if (!read.opened()) {
            return KeyStoragePolicyForUnopenedKey(read.openStatus);
        }

        // Likewise only a missing *value* is "never configured". Any other
        // failure - e.g. a REG_QWORD or long REG_SZ that doesn't fit a DWORD
        // (ERROR_MORE_DATA) - is a value set to *something*, so it is
        // "present but invalid", never the default.
        return ParseKeyStoragePolicy(
            read.queryStatus != ERROR_FILE_NOT_FOUND,
            read.readable(),
            read.type,
            read.value);
    }

    KeyStoragePolicy KeyStoragePolicyForUnopenedKey(long openStatus) noexcept
    {
        return openStatus == ERROR_FILE_NOT_FOUND || openStatus == ERROR_PATH_NOT_FOUND
            ? kDefaultPolicy
            : KeyStoragePolicy::Invalid;
    }

    KeyStoragePolicy ParseKeyStoragePolicy(bool found, bool readable, unsigned long type, unsigned long value) noexcept
    {
        if (!found) {
            return kDefaultPolicy;
        }
        // Present but unreadable as a DWORD, or of another REG_* type: it
        // was deliberately set to something, just not a policy this code
        // knows - report it rather than defaulting.
        if (!readable || type != REG_DWORD) {
            return KeyStoragePolicy::Invalid;
        }
        return ParsePolicyValue(value);
    }

    PayloadVersionPolicy ParsePayloadVersionPolicy(bool found, unsigned long type, unsigned long value) noexcept
    {
        // Absent: the post-quantum default. Present: only an exact
        // REG_DWORD 0 or 1 picks a version; anything else is a
        // configuration error, never a guess.
        if (!found)
        {
            return PayloadVersionPolicy::Version2;
        }
        if (type != REG_DWORD)
        {
            return PayloadVersionPolicy::Invalid;
        }
        switch (value)
        {
            case static_cast<unsigned long>(PayloadVersionPolicy::Version2):
                return PayloadVersionPolicy::Version2;
            case static_cast<unsigned long>(PayloadVersionPolicy::Version1):
                return PayloadVersionPolicy::Version1;
            default:
                return PayloadVersionPolicy::Invalid;
        }
    }

    PayloadVersionPolicy LoadPayloadVersionPolicy() noexcept
    {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_testPayloadVersionOverride.has_value())
        {
            return *g_testPayloadVersionOverride;
        }
#endif
        const PolicyDword read = ReadPolicyDword(kClassicalModeValue);

        // As KeyStoragePolicyForUnopenedKey: a missing policy key is "never
        // configured"; one that exists but can't be opened may hold
        // ClassicalMode, so it fails closed.
        if (!read.opened())
        {
            return read.openStatus == ERROR_FILE_NOT_FOUND || read.openStatus == ERROR_PATH_NOT_FOUND
                ? PayloadVersionPolicy::Version2
                : PayloadVersionPolicy::Invalid;
        }

        if (read.queryStatus == ERROR_FILE_NOT_FOUND)
        {
            return ParsePayloadVersionPolicy(false, 0, 0);
        }
        // Present but unreadable as a DWORD: never a silent default.
        if (!read.readable())
        {
            return PayloadVersionPolicy::Invalid;
        }
        return ParsePayloadVersionPolicy(true, read.type, read.value);
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestPayloadVersionOverride(std::optional<PayloadVersionPolicy> version) noexcept
    {
        g_testPayloadVersionOverride = version;
    }
#endif

    namespace {
        constexpr wchar_t kSessionRefreshSecondsValue[] = L"SessionRefreshSeconds";
        constexpr wchar_t kSessionMaxRefreshFailuresValue[] = L"SessionMaxRefreshFailures";
        constexpr wchar_t kSessionAllowFailOpenValue[] = L"SessionAllowFailOpen";
        constexpr wchar_t kSessionIdleSecondsValue[] = L"SessionIdleSeconds";
        constexpr wchar_t kSessionMaxSessionsValue[] = L"SessionMaxSessions";
        constexpr wchar_t kSessionRequireLockedMemoryValue[] = L"SessionRequireLockedMemory";
        constexpr wchar_t kSessionUseVbsEnclaveValue[] = L"SessionUseVbsEnclave";
        constexpr wchar_t kSessionMaxWrappedSessionsValue[] = L"SessionMaxWrappedSessions";
        constexpr wchar_t kPayloadEncryptMaxAgeSecondsValue[] = L"PayloadEncryptMaxAgeSeconds";
        constexpr wchar_t kPayloadMaxAgeSecondsValue[] = L"PayloadMaxAgeSeconds";

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        SRWLOCK g_testSessionPolicyLock = SRWLOCK_INIT;
        std::optional<SessionPolicy> g_testSessionPolicyOverride;
        SRWLOCK g_testPayloadAgeLock = SRWLOCK_INIT;
        std::optional<PayloadAgePolicy> g_testPayloadAgeOverride;
#endif

        // A missing policy key means "never configured": every value takes
        // its default. One that exists but can't be opened may hold
        // anything, so it fails closed.
        enum class PolicyKeyState { Present, Absent, Unreadable };

        PolicyKeyState ProbePolicyKey() noexcept
        {
            HKEY probe = nullptr;
            const LONG openStatus = OpenPolicyKey(probe);
            if (openStatus == ERROR_SUCCESS)
            {
                RegCloseKey(probe);
                return PolicyKeyState::Present;
            }
            if (openStatus == ERROR_FILE_NOT_FOUND || openStatus == ERROR_PATH_NOT_FOUND)
            {
                return PolicyKeyState::Absent;
            }
            return PolicyKeyState::Unreadable;
        }
    } // namespace

    bool SessionPolicyValid(const SessionPolicy &p) noexcept
    {
        return p.refresh_seconds >= 1 && p.refresh_seconds <= 300 &&
               p.max_refresh_failures <= 100 &&
               (p.max_refresh_failures != 0 || p.allow_fail_open) &&
               p.idle_seconds >= 1 && p.idle_seconds <= 86400 &&
               p.max_sessions >= 1 && p.max_sessions <= kMaxSessionsCeiling &&
               p.max_wrapped_sessions >= 1 && p.max_wrapped_sessions <= kMaxWrappedSessionsCeiling;
    }

    std::optional<uint32_t> ParseSessionDword(bool found, bool readable, unsigned long type, unsigned long value,
                                              uint32_t lo, uint32_t hi, uint32_t default_value) noexcept
    {
        if (!found)
        {
            return default_value;
        }
        // Present: only a whole REG_DWORD in range. Anything else is a
        // configuration error, never a default (spec section 9: fail closed).
        if (!readable || type != REG_DWORD || value < lo || value > hi)
        {
            return std::nullopt;
        }
        return static_cast<uint32_t>(value);
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestSessionPolicyOverride(std::optional<SessionPolicy> policy)
    {
        AcquireSRWLockExclusive(&g_testSessionPolicyLock);
        g_testSessionPolicyOverride = policy;
        ReleaseSRWLockExclusive(&g_testSessionPolicyLock);
    }
#endif

    std::optional<SessionPolicy> LoadSessionPolicy() noexcept
    {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        {
            AcquireSRWLockShared(&g_testSessionPolicyLock);
            const std::optional<SessionPolicy> overridden = g_testSessionPolicyOverride;
            ReleaseSRWLockShared(&g_testSessionPolicyLock);
            if (overridden.has_value())
            {
                return SessionPolicyValid(*overridden) ? overridden : std::nullopt;
            }
        }
#endif
        // As LoadEffectivePolicy: a missing policy key means "never
        // configured", and every value takes its default; a key that exists
        // but can't be opened may hold anything, so it fails closed.
        switch (ProbePolicyKey())
        {
        case PolicyKeyState::Present:
            break;
        case PolicyKeyState::Absent:
            return SessionPolicy{};
        case PolicyKeyState::Unreadable:
        default:
            return std::nullopt;
        }

        bool valid = true;
        auto read = [&valid](const wchar_t *name, uint32_t lo, uint32_t hi, uint32_t default_value) -> uint32_t {
            const PolicyDword dword = ReadPolicyDword(name);
            if (!dword.opened())
            {
                valid = false; // deleted or locked between the probe and now: unknown, so fail closed
                return default_value;
            }
            const std::optional<uint32_t> parsed = ParseSessionDword(
                dword.queryStatus != ERROR_FILE_NOT_FOUND, dword.readable(), dword.type, dword.value,
                lo, hi, default_value);
            if (!parsed.has_value())
            {
                valid = false;
                return default_value;
            }
            return *parsed;
        };

        const SessionPolicy defaults;
        SessionPolicy policy;
        policy.refresh_seconds = read(kSessionRefreshSecondsValue, 1, 300, defaults.refresh_seconds);
        policy.max_refresh_failures = read(kSessionMaxRefreshFailuresValue, 0, 100, defaults.max_refresh_failures);
        policy.allow_fail_open = read(kSessionAllowFailOpenValue, 0, 1, uint32_t{defaults.allow_fail_open}) == 1;
        policy.idle_seconds = read(kSessionIdleSecondsValue, 1, 86400, defaults.idle_seconds);
        policy.max_sessions = read(kSessionMaxSessionsValue, 1, kMaxSessionsCeiling, defaults.max_sessions);
        policy.max_wrapped_sessions =
            read(kSessionMaxWrappedSessionsValue, 1, kMaxWrappedSessionsCeiling, defaults.max_wrapped_sessions);
        policy.require_locked_memory =
            read(kSessionRequireLockedMemoryValue, 0, 1, uint32_t{defaults.require_locked_memory}) == 1;
        policy.use_vbs_enclave = read(kSessionUseVbsEnclaveValue, 0, 1, uint32_t{defaults.use_vbs_enclave}) == 1;

        if (!valid || !SessionPolicyValid(policy))
        {
            return std::nullopt;
        }
        return policy;
    }

    bool PayloadAgePolicyValid(const PayloadAgePolicy &p) noexcept
    {
        const auto in_range = [](const std::optional<uint32_t> &v) {
            return !v.has_value() || (*v >= kPayloadAgeMin && *v <= kPayloadAgeMax);
        };
        if (!in_range(p.encrypt_max_age_seconds) || !in_range(p.max_age_seconds))
        {
            return false;
        }
        // The encrypt limit may not exceed the other.
        return !p.encrypt_max_age_seconds.has_value() || !p.max_age_seconds.has_value() ||
               *p.encrypt_max_age_seconds <= *p.max_age_seconds;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestPayloadAgePolicyOverride(std::optional<PayloadAgePolicy> policy)
    {
        AcquireSRWLockExclusive(&g_testPayloadAgeLock);
        g_testPayloadAgeOverride = policy;
        ReleaseSRWLockExclusive(&g_testPayloadAgeLock);
    }
#endif

    std::optional<PayloadAgePolicy> LoadPayloadAgePolicy() noexcept
    {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        {
            AcquireSRWLockShared(&g_testPayloadAgeLock);
            const std::optional<PayloadAgePolicy> overridden = g_testPayloadAgeOverride;
            ReleaseSRWLockShared(&g_testPayloadAgeLock);
            if (overridden.has_value())
            {
                return PayloadAgePolicyValid(*overridden) ? overridden : std::nullopt;
            }
        }
#endif
        switch (ProbePolicyKey())
        {
        case PolicyKeyState::Present:
            break;
        case PolicyKeyState::Absent:
            return PayloadAgePolicy{};
        case PolicyKeyState::Unreadable:
        default:
            return std::nullopt;
        }

        bool valid = true;
        auto read = [&valid](const wchar_t *name) -> std::optional<uint32_t> {
            const PolicyDword dword = ReadPolicyDword(name);
            if (!dword.opened())
            {
                valid = false;
                return std::nullopt;
            }
            if (dword.queryStatus == ERROR_FILE_NOT_FOUND)
            {
                return std::nullopt; // absent: no limit
            }
            const std::optional<uint32_t> parsed = ParseSessionDword(
                true, dword.readable(), dword.type, dword.value, kPayloadAgeMin, kPayloadAgeMax, 0);
            if (!parsed.has_value())
            {
                valid = false;
            }
            return parsed;
        };

        PayloadAgePolicy policy;
        policy.encrypt_max_age_seconds = read(kPayloadEncryptMaxAgeSecondsValue);
        policy.max_age_seconds = read(kPayloadMaxAgeSecondsValue);
        if (!valid || !PayloadAgePolicyValid(policy))
        {
            return std::nullopt;
        }
        return policy;
    }

    // MARK: Key file roots

    namespace {
        constexpr wchar_t kKeyRootPathsValue[] = L"KeyRootPaths";

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        SRWLOCK g_testKeyFileRootsLock = SRWLOCK_INIT;
        std::optional<std::vector<std::wstring>> g_testKeyFileRootsOverride;
#endif

        // One REG_MULTI_SZ value's entries, as stored (nothing trimmed or
        // dropped): Absent if the policy key or the value doesn't exist;
        // Invalid for a key that exists but can't be opened, a value of
        // another type, or a read that fails.
        enum class MultiSzState { Present, Absent, Invalid };

        MultiSzState ReadPolicyMultiSz(const wchar_t *valueName, std::vector<std::wstring> &entries)
        {
            entries.clear();
            HKEY key = nullptr;
            const LONG openStatus = OpenPolicyKey(key);
            if (openStatus == ERROR_FILE_NOT_FOUND || openStatus == ERROR_PATH_NOT_FOUND)
            {
                return MultiSzState::Absent;
            }
            if (openStatus != ERROR_SUCCESS)
            {
                return MultiSzState::Invalid;
            }
            DWORD type = 0;
            DWORD size = 0;
            LONG status = RegQueryValueExW(key, valueName, nullptr, &type, nullptr, &size);
            if (status == ERROR_FILE_NOT_FOUND)
            {
                RegCloseKey(key);
                return MultiSzState::Absent;
            }
            if (status != ERROR_SUCCESS || type != REG_MULTI_SZ)
            {
                RegCloseKey(key);
                return MultiSzState::Invalid;
            }
            // Padded as LoadGroupListValue pads, so the walk below always
            // finds a terminator.
            std::vector<wchar_t> buffer(size / sizeof(wchar_t) + 2, L'\0');
            status = RegQueryValueExW(key, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buffer.data()), &size);
            RegCloseKey(key);
            if (status != ERROR_SUCCESS || type != REG_MULTI_SZ)
            {
                return MultiSzState::Invalid; // changed between the two reads, or vanished: unknown, so fail closed
            }
            const wchar_t *const end = buffer.data() + buffer.size();
            for (const wchar_t *p = buffer.data(); p != end && *p != L'\0';)
            {
                const wchar_t *const nul = std::find(p, end, L'\0');
                entries.emplace_back(p, nul);
                if (nul == end)
                {
                    break;
                }
                p = nul + 1;
            }
            return MultiSzState::Present;
        }

        // One root, normalized, or empty if it can't be one (see
        // ParseKeyFileRoots in policy.h).
        std::optional<std::wstring> NormalizeKeyFileRoot(const std::wstring &raw)
        {
            std::wstring root = TrimW(raw);
            std::ranges::replace(root, L'/', L'\\');
            while (root.size() > 3 && root.back() == L'\\')
            {
                root.pop_back();
            }
            // "X:\" and at least one folder: absolute, local by form (no
            // UNC, "\\?\" or device path), and not a whole drive.
            const bool letter = root.size() >= 4 && ((root[0] >= L'A' && root[0] <= L'Z') || (root[0] >= L'a' && root[0] <= L'z'));
            if (!letter || root[1] != L':' || root[2] != L'\\' || root.size() > 32767)
            {
                return std::nullopt;
            }
            size_t start = 3;
            while (start <= root.size())
            {
                size_t sep = root.find(L'\\', start);
                if (sep == std::wstring::npos)
                {
                    sep = root.size();
                }
                const std::wstring_view component(root.data() + start, sep - start);
                if (component.empty() || component == L"." || component == L"..")
                {
                    return std::nullopt;
                }
                for (const wchar_t c : component)
                {
                    if (c < 0x20 || std::wstring_view(L"<>:\"|?*").find(c) != std::wstring_view::npos)
                    {
                        return std::nullopt;
                    }
                }
                start = sep + 1;
            }
            root[0] = static_cast<wchar_t>(std::towupper(root[0]));
            return root;
        }
    } // namespace

    std::vector<std::wstring> DefaultKeyFileRoots()
    {
        // The system drive from the Windows folder's own path, which this
        // process's environment can't redirect.
        wchar_t windows[MAX_PATH] = {};
        const UINT len = GetSystemWindowsDirectoryW(windows, MAX_PATH);
        std::wstring drive = L"C:\\";
        if (len >= 3 && len < MAX_PATH && windows[1] == L':' && windows[2] == L'\\')
        {
            drive.assign(windows, 3);
            drive[0] = static_cast<wchar_t>(std::towupper(drive[0]));
        }
        return {drive + L"HkdfGuardKeys"};
    }

    std::optional<std::vector<std::wstring>> ParseKeyFileRoots(const std::vector<std::wstring> &entries)
    {
        std::vector<std::wstring> roots;
        for (const std::wstring &entry : entries)
        {
            if (TrimW(entry).empty())
            {
                continue; // nothing at all, as in the group lists
            }
            std::optional<std::wstring> root = NormalizeKeyFileRoot(entry);
            if (!root.has_value())
            {
                return std::nullopt;
            }
            for (const std::wstring &seen : roots)
            {
                if (CompareStringOrdinal(seen.c_str(), -1, root->c_str(), -1, TRUE) == CSTR_EQUAL)
                {
                    return std::nullopt;
                }
            }
            roots.push_back(std::move(*root));
        }
        if (roots.empty() || roots.size() > kMaxKeyFileRoots)
        {
            return std::nullopt;
        }
        return roots;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestKeyFileRootsOverride(std::optional<std::vector<std::wstring>> roots)
    {
        AcquireSRWLockExclusive(&g_testKeyFileRootsLock);
        g_testKeyFileRootsOverride = std::move(roots);
        ReleaseSRWLockExclusive(&g_testKeyFileRootsLock);
    }
#endif

    std::optional<std::vector<std::wstring>> LoadKeyFileRootsPolicy() noexcept
    {
        try
        {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
            {
                AcquireSRWLockShared(&g_testKeyFileRootsLock);
                std::optional<std::vector<std::wstring>> overridden;
                try
                {
                    overridden = g_testKeyFileRootsOverride;
                }
                catch (...)
                {
                    ReleaseSRWLockShared(&g_testKeyFileRootsLock);
                    throw;
                }
                ReleaseSRWLockShared(&g_testKeyFileRootsLock);
                if (overridden.has_value())
                {
                    return overridden;
                }
            }
#endif
            std::vector<std::wstring> entries;
            switch (ReadPolicyMultiSz(kKeyRootPathsValue, entries))
            {
            case MultiSzState::Absent:
                return DefaultKeyFileRoots();
            case MultiSzState::Present:
                return ParseKeyFileRoots(entries);
            case MultiSzState::Invalid:
            default:
                return std::nullopt;
            }
        }
        catch (...)
        {
            return std::nullopt; // out of memory: unknown, so fail closed
        }
    }

    // MARK: Known value names

    bool IsPolicyValueName(std::wstring_view name) noexcept
    {
        static constexpr const wchar_t *kNames[] = {
            kPolicyValue,
            kKeyUseGroupsValue,
            kAuditUnwrapSuccessValue,
            kSetupMinDelayMsValue,
            kSecurityModelValue,
            kClassicalModeValue,
            kDeployerGroupsValue,
            kSessionRefreshSecondsValue,
            kSessionMaxRefreshFailuresValue,
            kSessionAllowFailOpenValue,
            kSessionIdleSecondsValue,
            kSessionMaxSessionsValue,
            kSessionRequireLockedMemoryValue,
            kSessionUseVbsEnclaveValue,
            kSessionMaxWrappedSessionsValue,
            kPayloadEncryptMaxAgeSecondsValue,
            kPayloadMaxAgeSecondsValue,
            kKeyRootPathsValue,
        };
        return std::ranges::any_of(kNames, [name](const wchar_t *known) {
            return CompareStringOrdinal(name.data(), static_cast<int>(name.size()), known, -1, TRUE) == CSTR_EQUAL;
        });
    }

} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(policy)
#endif
