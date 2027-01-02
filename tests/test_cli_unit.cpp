// Checks on the CLI's own code that running hkdfguard.exe can't reach: a key
// file held by an oplock that is never given up (review finding W-2), a key
// folder's lock file that others can open (W-3), and a TPM that is turned off
// (R-13). The CLI's source is compiled into this test,
// so what runs is its code and not a copy. The section that needs a
// software KEK needs elevation, and so do the key file checks unless the
// machine is in the developer security model already; no retirement is carried out.

#include <windows.h>
#include <ncrypt.h>

namespace {
    // What opening the Platform Crypto Provider fails with; 0 opens it for
    // real. The version 1 code calls NCrypt itself, so its call is replaced
    // here; version 2's has a seam of its own (SetTestV2TpmOpenStatus).
    SECURITY_STATUS g_tpm_open_status = 0;

    SECURITY_STATUS OpenStorageProviderForTest(NCRYPT_PROV_HANDLE *provider, LPCWSTR name, DWORD flags) {
        if (g_tpm_open_status != 0 && wcscmp(name, MS_PLATFORM_CRYPTO_PROVIDER) == 0) {
            return g_tpm_open_status;
        }
        return NCryptOpenStorageProvider(provider, name, flags);
    }
} // namespace

#define NCryptOpenStorageProvider OpenStorageProviderForTest
#define wmain HkdfGuardCliMain
#include "../tools/hkdfguard_cli.cpp" // NOLINT(bugprone-suspicious-include)
#undef wmain
#undef NCryptOpenStorageProvider

#include <winioctl.h>

#include <chrono>
#include <functional>

#include "test_support.h" // IsElevated, ScopedMachinePolicyDword

namespace {
    int g_failures = 0;

    void Check(bool condition, const std::string &what) {
        std::printf("  %s  %s\n", condition ? "ok  " : "FAIL", what.c_str());
        if (!condition) ++g_failures;
    }

    // The message `run` fails with, or nothing if it succeeds.
    std::optional<std::string> ErrorOf(const std::function<void()> &run) {
        try {
            run();
            return std::nullopt;
        } catch (const CliError &e) {
            return e.message;
        } catch (const std::exception &e) {
            return std::string("(std::exception) ") + e.what();
        }
    }

    bool Contains(const std::optional<std::string> &text, const char *part) {
        return text.has_value() && text->find(part) != std::string::npos;
    }

    // ---- W-2 ------------------------------------------------------------

    // A reader of `path` holding an oplock on it that it never gives up.
    class OplockHolder {
    public:
        OplockHolder(const std::wstring &path, DWORD level)
            : file_(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                nullptr, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, nullptr)),
              held_(Request(level)) {}
        ~OplockHolder() {
            if (file_ != INVALID_HANDLE_VALUE) {
                CancelIoEx(file_, &overlapped_);
                DWORD ignored = 0;
                if (held_) GetOverlappedResult(file_, &overlapped_, &ignored, TRUE);
                CloseHandle(file_);
            }
            if (overlapped_.hEvent != nullptr) CloseHandle(overlapped_.hEvent);
        }
        OplockHolder(const OplockHolder &) = delete;
        OplockHolder &operator=(const OplockHolder &) = delete;
        OplockHolder(OplockHolder &&) = delete;
        OplockHolder &operator=(OplockHolder &&) = delete;
        [[nodiscard]] bool held() const { return held_; }

    private:
        // Asks for the oplock; true if it was granted and is now held.
        bool Request(DWORD level) {
            overlapped_.hEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
            input_.StructureVersion = REQUEST_OPLOCK_CURRENT_VERSION;
            input_.StructureLength = sizeof(input_);
            input_.RequestedOplockLevel = level;
            input_.Flags = REQUEST_OPLOCK_INPUT_FLAG_REQUEST;
            return file_ != INVALID_HANDLE_VALUE &&
                   !DeviceIoControl(file_, FSCTL_REQUEST_OPLOCK, &input_, sizeof(input_), &output_, sizeof(output_),
                                    nullptr, &overlapped_) &&
                   GetLastError() == ERROR_IO_PENDING;
        }

        HANDLE file_;
        OVERLAPPED overlapped_{};
        REQUEST_OPLOCK_INPUT_BUFFER input_{};
        REQUEST_OPLOCK_OUTPUT_BUFFER output_{};
        bool held_; // last: Request() uses the members above
    };

    std::string FirstByte(const std::wstring &path) {
        HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
        if (h == INVALID_HANDLE_VALUE) return "(can't open)";
        char byte = '?';
        DWORD got = 0;
        const bool ok = ReadFile(h, &byte, 1, &got, nullptr) && got == 1;
        CloseHandle(h);
        return ok ? std::string(1, byte) : "(can't read)";
    }

    size_t StagedFiles(const std::wstring &dir) {
        WIN32_FIND_DATAW found{};
        size_t count = 0;
        HANDLE h = FindFirstFileW((dir + L"\\.app.key.*").c_str(), &found);
        if (h == INVALID_HANDLE_VALUE) return 0;
        do {
            ++count;
        } while (FindNextFileW(h, &found));
        FindClose(h);
        return count;
    }

    // Gives `path` the access list in `sddl`, inheriting nothing.
    bool SetDacl(const std::wstring &path, const std::wstring &sddl) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
            return false;
        }
        HANDLE h = CreateFileW(path.c_str(), READ_CONTROL | WRITE_DAC,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, 0,
                               nullptr);
        const bool ok = h != INVALID_HANDLE_VALUE &&
                        SetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
        if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        LocalFree(sd);
        return ok;
    }

    void OplockChecks() {
        std::printf("1. A key file held by an oplock\n");
        // The folder is in this account's own profile, which only the
        // developer model trusts. The CLI asks HkdfGuard.dll for the model,
        // and the DLL has no test seams: the registry has to say it.
        const ScopedMachinePolicyDword developer(L"SecurityModel", 1);
        int model = HKDFGUARD_SECURITY_MODEL_PRODUCTION;
        int ignored = 0;
        const bool is_developer = hkdfguard_security_model(&model, &ignored) == HKDFGUARD_OK &&
                                  model == HKDFGUARD_SECURITY_MODEL_DEVELOPER;
        if (!is_developer && !IsElevated()) {
            std::printf("  skip  the key file checks: not elevated, so SecurityModel can't be set for them\n");
            return;
        }
        Check(is_developer, "test setup: the developer security model");
        wchar_t temp[MAX_PATH + 1] = {};
        wchar_t full[MAX_PATH + 1] = {};
        GetTempPathW(MAX_PATH, temp);
        GetLongPathNameW(temp, full, MAX_PATH); // the path walk refuses 8.3 names
        const std::wstring dir = std::wstring(full) + L"hkdfguard-cli-unit-" + std::to_wstring(GetCurrentProcessId());
        if (!CreateDirectoryW(dir.c_str(), nullptr)) {
            Check(false, "test setup: create " + WideToUtf8(dir));
            return;
        }
        hkdfguard::SetTestKeyFileRootsOverride(std::vector<std::wstring>{dir});
        const std::wstring wide = dir + L"\\app.key";
        const std::string path = WideToUtf8(wide);
        const KeyFileSecurity security(GetProcessOwnerSid(), std::nullopt);
        const std::vector<uint8_t> before(140, 'A');
        const std::vector<uint8_t> after(140, 'B');
        const auto seconds = [](const std::function<void()> &run) {
            const auto start = std::chrono::steady_clock::now();
            run();
            return std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        };

        const std::optional<std::string> setup = ErrorOf([&] { WriteWrappedKeyFile(path, before, security); });
        Check(!setup, "test setup: write a key file" + (setup ? " (" + *setup + ")" : std::string()));
        if (!setup) {
            constexpr DWORD kReadHandle = OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE;
            for (const DWORD level : {kReadHandle, kReadHandle | OPLOCK_LEVEL_CACHE_WRITE}) {
                const std::string kind = level == kReadHandle ? "read-handle" : "read-write-handle";
                const OplockHolder holder(wide, level);
                Check(holder.held(), "test setup: hold a " + kind + " oplock");
                std::optional<std::string> error;
                const double took = seconds([&] { error = ErrorOf([&] { ReplaceWrappedKeyFile(path, after, security); }); });
                Check(Contains(error, "failed to replace") && Contains(error, "left unchanged") && took < 15,
                      kind + " oplock: wrap --force's replacement is refused, not waited on (" + std::to_string(took) +
                          " s: " + error.value_or("it succeeded") + ")");
                Check(StagedFiles(dir) == 0, kind + " oplock: ...and leaves no staged file");
            }
            Check(FirstByte(wide) == "A", "the key file is the old one, whole");

            // rewrap's and the delivery store's rename.
            {
                const OplockHolder holder(wide, kReadHandle);
                HANDLE folder = CreateFileW(dir.c_str(), FILE_LIST_DIRECTORY | FILE_TRAVERSE,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
                HANDLE staged = CreateFileW((dir + L"\\staged").c_str(), GENERIC_WRITE | DELETE, 0, nullptr, CREATE_NEW,
                                            FILE_FLAG_DELETE_ON_CLOSE, nullptr);
                DWORD error = 0;
                const double took = seconds([&] {
                    error = hkdfguard::delivery::RenameThroughHandle(staged, folder, L"app.key", /*replace=*/true);
                });
                Check(holder.held() && error == ERROR_SHARING_VIOLATION && took < 5,
                      "RenameThroughHandle: ERROR_SHARING_VIOLATION within a bounded time (" + std::to_string(error) +
                          ", " + std::to_string(took) + " s)");
                CloseHandle(staged);
                CloseHandle(folder);
            }

            const std::optional<std::string> free = ErrorOf([&] { ReplaceWrappedKeyFile(path, after, security); });
            Check(!free && FirstByte(wide) == "B",
                  "once the holder lets go, the file is replaced" + (free ? " (" + *free + ")" : std::string()));

            // W-3: an account that can open the lock file can hold it, and so
            // stop every replacement.
            const std::wstring lock = dir + L"\\.hkdfguard.lock";
            const std::wstring writers = KeyFolderLockSddl();
            Check(SetDacl(lock, writers + L"(A;;FR;;;BU)"), "test setup: let every user read the lock file");
            const std::optional<std::string> open = ErrorOf([&] { ReplaceWrappedKeyFile(path, before, security); });
            Check(Contains(open, "can be opened by") && FirstByte(wide) == "B" && StagedFiles(dir) == 0,
                  "a lock file every user can open is refused, and nothing is changed (" +
                      open.value_or("it succeeded") + ")");
            Check(SetDacl(lock, writers), "test setup: close the lock file again");
            const std::optional<std::string> closed = ErrorOf([&] { ReplaceWrappedKeyFile(path, before, security); });
            Check(!closed && FirstByte(wide) == "A",
                  "a lock file only its writers can open is used" + (closed ? " (" + *closed + ")" : std::string()));
        }
        hkdfguard::SetTestKeyFileRootsOverride(std::nullopt);
        DeleteFileW(wide.c_str());
        DeleteFileW((dir + L"\\.hkdfguard.lock").c_str());
        RemoveDirectoryW(dir.c_str());
    }

    // ---- R-13 -----------------------------------------------------------

    void SetTpmOpenStatus(SECURITY_STATUS status) {
        g_tpm_open_status = status;
        hkdfguard::SetTestV2TpmOpenStatus(status == 0 ? std::nullopt : std::optional<long>(status));
    }

    void TpmTurnedOffChecks() {
        std::printf("2. A TPM that is turned off\n");
        const std::string service = "hkdfguardwin.test.cliunit";
        // Whatever this machine has: on one without a TPM, as CI's are, these
        // statuses would mean that it is absent, not turned off.
        hkdfguard::g_test_tpm_device_present = true;
        struct Case {
            const char *name;
            SECURITY_STATUS status;
        };
        for (const Case &c : {Case{"TBS_E_SERVICE_DISABLED", TBS_E_SERVICE_DISABLED},
                              Case{"TPM_E_DISABLED", TPM_E_DISABLED}, Case{"TPM_E_DEACTIVATED", TPM_E_DEACTIVATED}}) {
            SetTpmOpenStatus(c.status);
            const std::string name = c.name;
            std::optional<std::string> v1;
            std::optional<std::string> v2;
            Check(!ErrorOf([&] { FindKeks(service, std::nullopt, &v1); }) && v1,
                  name + ": the version 1 search goes on, and says the TPM wasn't checked");
            Check(!ErrorOf([&] { FindV2Keks(service, std::nullopt, &v2); }) && v2, name + ": ...and version 2's");
            Check(ErrorOf([&] { FindKeks(service); }) && ErrorOf([&] { FindV2Keks(service); }),
                  name + ": a caller that doesn't ask for that still gets an error, never \"absent\"");

            RetireArgs args;
            args.serviceName = service;
            args.fingerprint = Fingerprint{};
            Check(Contains(ErrorOf([&] { RunRetireV2(args, service); }), "the TPM could not be checked"),
                  name + ": retire with no software KEK doesn't claim that no KEK exists");
            args.provider = KekProvider::Tpm;
            Check(ErrorOf([&] { RunRetireV2(args, service); }).has_value(), name + ": retire --provider tpm fails");

            int32_t exists = 0;
            if (hkdfguard_kek_exists(service.c_str(), &exists) == HKDFGUARD_OK) {
                StatusArgs status;
                status.serviceName = service;
                const std::optional<std::string> error = ErrorOf([&] { RunStatus(status); });
                Check(!error, name + ": status succeeds" + (error ? " (" + *error + ")" : std::string()));
            }
        }

        // Not a lasting state: a KEK may be there in a moment.
        SetTpmOpenStatus(NTE_DEVICE_NOT_READY);
        std::optional<std::string> off;
        Check(ErrorOf([&] { FindKeks(service, std::nullopt, &off); }) &&
                  ErrorOf([&] { FindV2Keks(service, std::nullopt, &off); }) && !off,
              "NTE_DEVICE_NOT_READY: both searches still fail");
        // The same status where there is no TPM device: nothing to find there.
        hkdfguard::g_test_tpm_device_present = false;
        Check(!ErrorOf([&] { FindKeks(service, std::nullopt, &off); }) &&
                  !ErrorOf([&] { FindV2Keks(service, std::nullopt, &off); }) && !off,
              "NTE_DEVICE_NOT_READY with no TPM device: both searches go on, with nothing to say");
        hkdfguard::g_test_tpm_device_present = true;

        SetTpmOpenStatus(TBS_E_SERVICE_DISABLED);
        if (!IsElevated()) {
            std::printf("  skip  retiring a software KEK: needs elevation\n");
        } else {
            const std::wstring wide = Utf8ToWide(service);
            hkdfguard::SetTestPolicyOverride(hkdfguard::KeyStoragePolicy::SoftwareOnly);
            const std::optional<std::string> created = ErrorOf([&] { hkdfguard::CreateV2Kek(wide); });
            Check(!created, "test setup: create a software KEK" + (created ? " (" + *created + ")" : std::string()));
            RetireArgs args;
            args.serviceName = service;
            args.corrupt = true;
            Check(Contains(ErrorOf([&] { RunRetireV2(args, service); }), "--provider software"),
                  "retire --corrupt, TPM turned off: asks for --provider, and deletes nothing");
            args.corrupt = false;
            args.fingerprint = Fingerprint{};
            Check(Contains(ErrorOf([&] { RunRetireV2(args, service); }), "fingerprint mismatch"),
                  "retire --fingerprint, TPM turned off: gets as far as the software KEK's fingerprint");
            Check(hkdfguard::DeleteV2Kek(wide, hkdfguard::kProviderTypeSoftware, hkdfguard::kCurrentKeyId),
                  "test KEK removed");
            hkdfguard::SetTestPolicyOverride(std::nullopt);
        }
        SetTpmOpenStatus(0);
        hkdfguard::g_test_tpm_device_present = std::nullopt;
    }
} // namespace

int main() try {
    OplockChecks();
    TpmTurnedOffChecks();
    if (g_failures == 0) {
        std::printf("\nAll checks passed.\n");
        return 0;
    }
    std::printf("\n%d check(s) failed.\n", g_failures);
    return 1;
} catch (const CliError &e) {
    std::printf("\nFAIL: unexpected error: %s\n", e.message.c_str());
    return 1;
} catch (const std::exception &e) {
    std::printf("\nFAIL: unexpected exception: %s\n", e.what());
    return 1;
}
