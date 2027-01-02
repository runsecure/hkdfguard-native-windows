#include "delivery_store.h"

#include "../include/hkdfguard.h"
#include "delivery_common.h" // Fail, Utf8, Win32Text, NotFound
#include "delivery_crypto.h" // EncapsulationKeyIsValid
#include "hkdf_errors.h"
#include "key_file.h" // CheckObjectTrust, TrustScope
#include "policy.h"   // LoadSecurityModel

#include <windows.h>
#include <aclapi.h> // SetSecurityInfo - resetting the key-management lock's DACL
#include <bcrypt.h> // BCryptGenRandom - temporary file names
#include <sddl.h>   // ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertSidToStringSidW

#include <winternl.h> // IO_STATUS_BLOCK, FILE_INFORMATION_CLASS, RtlNtStatusToDosError

#include <cstring>
#include <memory>
#include <system_error>
#include <thread>

// ntdll's, documented (ntifs.h) but not declared by winternl.h: the rename
// relative to a folder handle (RenameThroughHandle).
extern "C" NTSYSAPI NTSTATUS NTAPI NtSetInformationFile(HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock,
                                                        PVOID FileInformation, ULONG Length,
                                                        FILE_INFORMATION_CLASS FileInformationClass);

namespace hkdfguard::delivery {
    namespace {
        using hkdfguard_nofollow::Failure;
        using hkdfguard_nofollow::FolderChain;
        using hkdfguard_nofollow::Handle;
        using hkdfguard_nofollow::OpenRelative;

        constexpr wchar_t kStateDirName[] = L"state";
        constexpr wchar_t kKeyManagementLockName[] = L".lock";
        constexpr std::chrono::milliseconds kLockWait{30'000};
        constexpr std::chrono::milliseconds kLockPoll{50};
        // How long a replacing rename may wait for an oplock (SetRenameInformation).
        // A holder that means to give it up does so in milliseconds.
        constexpr DWORD kRenameWaitMs = 1'000;
        constexpr ULONG kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::optional<std::chrono::milliseconds> g_test_lock_wait;
#endif

        using common::Fail;
        using common::NotFound;
        using common::Utf8;
        using common::Win32Text;

        std::wstring Wide(const std::string &ascii) {
            return {ascii.begin(), ascii.end()}; // service names are ASCII (service_name.h)
        }

        // How to create the delivery directory and its state directory: the
        // installer's own step, which works by handle and never through a
        // link (delivery_setup.h, INST-1). It sets up the directory
        // DeliveryKeyDir names, else the default: the one the library uses.
        std::string HowToCreate() {
            return "Repair HkdfGuard, which creates both, or run `hkdfguard setup-delivery-dirs` from an elevated "
                   "prompt";
        }

        // OpenRelative for an existing file someone else can read, so could
        // hold an oplock on: a deployer can read the delivery key files and
        // everything in state\. FILE_COMPLETE_IF_OPLOCKED makes an oplock
        // break the holder never acknowledges a sharing violation instead of
        // a wait that lasts as long as they like, and a sharing violation is
        // retried briefly, for a backup or scanning tool that has the file
        // open for a moment, as key_file.cpp does for key files (remediation
        // DEL-4, KEY-3). So a deployer can make an administrator's command
        // fail, never hang. The error is the last open's.
        bool OpenUnheld(HANDLE parent, const std::wstring &name, ACCESS_MASK access, ULONG share, ULONG disposition,
                        ULONG options, PSECURITY_DESCRIPTOR sd, Handle &out, DWORD &error) {
            constexpr int kSharingRetries = 3;
            constexpr auto kSharingRetryDelay = std::chrono::milliseconds(50);
            for (int attempt = 0;; ++attempt) {
                if (OpenRelative(parent, name, access, share, disposition, options | FILE_COMPLETE_IF_OPLOCKED, sd, out,
                                 error)) {
                    return true;
                }
                if (error != ERROR_SHARING_VIOLATION || attempt == kSharingRetries) {
                    return false;
                }
                std::this_thread::sleep_for(kSharingRetryDelay);
            }
        }

        // `handle` is a regular file, not a folder and not a reparse point
        // (OpenRelative opens a link as itself).
        void RequireRegularFile(HANDLE handle, const std::string &what) {
            BY_HANDLE_FILE_INFORMATION info{};
            if (!GetFileInformationByHandle(handle, &info)) {
                Fail(HKDFGUARD_ERR_FILE_IO, what + ": " + Win32Text(GetLastError()));
            }
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, what + " is a symbolic link, junction or other reparse point");
            }
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, what + " is a folder, not a file");
            }
        }

        // Reads at most `max + 1` bytes: one past the largest valid file, so
        // an over-long one is seen as such without reading it whole.
        std::vector<uint8_t> ReadBounded(HANDLE handle, size_t max, const std::string &what) {
            std::vector<uint8_t> bytes(max + 1);
            size_t total = 0;
            while (total < bytes.size()) {
                DWORD got = 0;
                if (!ReadFile(handle, bytes.data() + total, static_cast<DWORD>(bytes.size() - total), &got, nullptr)) {
                    Fail(HKDFGUARD_ERR_FILE_IO, what + " could not be read: " + Win32Text(GetLastError()));
                }
                if (got == 0) {
                    break;
                }
                total += got;
            }
            bytes.resize(total);
            return bytes;
        }

        void DeleteThroughHandle(HANDLE handle) noexcept {
            FILE_DISPOSITION_INFO disposition{};
            disposition.DeleteFile = TRUE;
            SetFileInformationByHandle(handle, FileDispositionInfo, &disposition, sizeof(disposition));
        }

        // Writes `bytes` as `name` in the folder open as `folder`: a new
        // file beside it, flushed to storage, then renamed into place. The
        // new file inherits the folder's ACL. On failure nothing is left
        // behind. Returns the Win32 error, ERROR_ALREADY_EXISTS for a file
        // that is there when `replace` is false.
        DWORD WriteReplacing(HANDLE folder, const std::wstring &name, std::span<const uint8_t> bytes, bool replace,
                             std::string &why) {
            uint8_t random[8] = {};
            if (!BCRYPT_SUCCESS(BCryptGenRandom(nullptr, random, sizeof(random), BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
                why = "the OS random number generator failed";
                return ERROR_GEN_FAILURE;
            }
            std::wstring temp = L"." + name + L".";
            for (const uint8_t b : random) {
                temp.push_back(L"0123456789abcdef"[b >> 4]);
                temp.push_back(L"0123456789abcdef"[b & 0x0F]);
            }
            temp += L".tmp";
            Handle file;
            DWORD error = 0;
            if (!OpenRelative(folder, temp, GENERIC_WRITE | DELETE, 0, FILE_CREATE, FILE_NON_DIRECTORY_FILE, nullptr,
                              file, error)) {
                why = "a temporary file could not be created: " + Win32Text(error);
                return error;
            }
            size_t written_total = 0;
            while (written_total < bytes.size()) {
                DWORD written = 0;
                if (!WriteFile(file.get(), bytes.data() + written_total,
                               static_cast<DWORD>(bytes.size() - written_total), &written, nullptr) ||
                    written == 0) {
                    error = written == 0 ? ERROR_WRITE_FAULT : GetLastError();
                    DeleteThroughHandle(file.get());
                    why = "it could not be written: " + Win32Text(error);
                    return error;
                }
                written_total += written;
            }
            if (!FlushFileBuffers(file.get())) {
                error = GetLastError();
                DeleteThroughHandle(file.get());
                why = "it could not be flushed to storage: " + Win32Text(error);
                return error;
            }
            error = RenameThroughHandle(file.get(), folder, name, replace);
            if (error != ERROR_SUCCESS) {
                DeleteThroughHandle(file.get());
                why = "it could not be put in place: " + Win32Text(error);
                return error;
            }
            // Flushed again now that it has its final name, so the rename
            // itself reaches storage, as spec 5.3 asks ("fsync of the
            // directory"; on NTFS the handle's flush commits the metadata
            // change too). Best effort: the file is already in place, and
            // reporting failure now would say a delivery wasn't recorded when
            // it was (remediation DEL-6).
            static_cast<void>(FlushFileBuffers(file.get()));
            return ERROR_SUCCESS;
        }

        // Removes `name` from the folder open as `folder`, through its own
        // handle. False if there is none.
        bool RemoveChild(HANDLE folder, const std::wstring &name, std::string &why) {
            Handle file;
            DWORD error = 0;
            if (!OpenUnheld(folder, name, DELETE, kShareAll, FILE_OPEN, FILE_NON_DIRECTORY_FILE, nullptr, file,
                            error)) {
                if (NotFound(error)) {
                    return false;
                }
                why = Win32Text(error);
                throw HkdfGuardError(HKDFGUARD_ERR_PROVIDER_ERROR, why.c_str());
            }
            FILE_DISPOSITION_INFO disposition{};
            disposition.DeleteFile = TRUE;
            if (!SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition))) {
                why = Win32Text(GetLastError());
                throw HkdfGuardError(HKDFGUARD_ERR_PROVIDER_ERROR, why.c_str());
            }
            return true;
        }

        // Waits for an exclusive lock on `file`, up to LockWait().
        FileLock Acquire(Handle file, const std::wstring &path, const std::string &what) {
            const auto wait = LockWait();
            const auto deadline = std::chrono::steady_clock::now() + wait;
            while (true) {
                OVERLAPPED at{};
                if (LockFileEx(file.get(), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &at)) {
                    return FileLock(std::move(file));
                }
                const DWORD error = GetLastError();
                if (error != ERROR_LOCK_VIOLATION && error != ERROR_IO_PENDING) {
                    Fail(HKDFGUARD_ERR_PROVIDER_ERROR, what + " (" + Utf8(path) + ") could not be locked: " +
                                                           Win32Text(error));
                }
                if (std::chrono::steady_clock::now() >= deadline) {
                    Fail(HKDFGUARD_ERR_PROVIDER_ERROR,
                         "timed out after " + std::to_string(wait.count() / 1000) + " seconds waiting for " + what +
                             " (" + Utf8(path) + "), which another process holds");
                }
                std::this_thread::sleep_for(kLockPoll);
            }
        }

        // The protected DACL of the key-management lock: SYSTEM and
        // Administrators, and under the developer model this account.
        std::wstring KeyManagementLockSddl() {
            std::wstring sddl = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)";
            if (LoadSecurityModel() == SecurityModel::Developer) {
                DWORD size = 0;
                GetTokenInformation(GetCurrentProcessToken(), TokenUser, nullptr, 0, &size);
                std::vector<BYTE> info(size);
                if (size != 0 && GetTokenInformation(GetCurrentProcessToken(), TokenUser, info.data(), size, &size)) {
                    wchar_t *sid = nullptr;
                    if (ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER *>(info.data())->User.Sid, &sid)) {
                        sddl += L"(A;;FA;;;" + std::wstring(sid) + L")";
                        LocalFree(sid);
                    }
                }
            }
            return sddl;
        }

        // The names in the folder open as `folder`, which must have been
        // opened with FILE_LIST_DIRECTORY. Read through the handle: nothing
        // is looked up by path. Returns the Win32 error.
        DWORD ListFolder(HANDLE folder, std::vector<std::wstring> &names) {
            // Aligned for the FILE_ID_BOTH_DIR_INFO records it receives.
            std::vector<uint64_t> buffer(64 * 1024 / sizeof(uint64_t));
            const auto *const bytes = reinterpret_cast<const uint8_t *>(buffer.data());
            FILE_INFO_BY_HANDLE_CLASS from = FileIdBothDirectoryRestartInfo;
            while (GetFileInformationByHandleEx(folder, from, buffer.data(),
                                                static_cast<DWORD>(buffer.size() * sizeof(uint64_t)))) {
                from = FileIdBothDirectoryInfo;
                size_t offset = 0;
                while (true) {
                    const auto *entry = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO *>(bytes + offset);
                    if ((entry->FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                        names.emplace_back(entry->FileName, entry->FileNameLength / sizeof(wchar_t));
                    }
                    if (entry->NextEntryOffset == 0) {
                        break;
                    }
                    offset += entry->NextEntryOffset;
                }
            }
            const DWORD error = GetLastError();
            return error == ERROR_NO_MORE_FILES ? ERROR_SUCCESS : error;
        }

        std::wstring KeyFileName(const std::string &service, bool previous) {
            return Wide(service) + (previous ? L".dk-prev" : L".dk");
        }
    } // namespace

    // Renames the file open as `handle` to `name` in `folder`, the
    // folder it is in: NtSetInformationFile(FileRenameInformation) with
    // the folder's handle as RootDirectory, so the name is resolved
    // against that handle and nothing is looked up by path. Not
    // SetFileInformationByHandle(FileRenameInfo): kernelbase turns a
    // bare name there into a path relative to the process's current
    // directory, which would move the file out of the folder entirely.
    DWORD RenameThroughHandle(HANDLE handle, HANDLE folder, const std::wstring &name, bool replace) {
        constexpr ULONG kFileRenameInformation = 10; // FILE_INFORMATION_CLASS, ntifs.h
        const size_t name_bytes = name.size() * sizeof(wchar_t);
        std::vector<uint8_t> buffer(sizeof(FILE_RENAME_INFO) + name_bytes);
        auto *info = reinterpret_cast<FILE_RENAME_INFO *>(buffer.data());
        info->ReplaceIfExists = replace ? TRUE : FALSE;
        info->RootDirectory = folder;
        info->FileNameLength = static_cast<DWORD>(name_bytes);
        std::memcpy(info->FileName, name.data(), name_bytes);
        return SetRenameInformation(handle, info, static_cast<ULONG>(buffer.size()), kFileRenameInformation);
    }

    DWORD SetRenameInformation(HANDLE handle, void *info, ULONG length, ULONG information_class) {
        // The handle is synchronous, so the call itself blocks. It runs on a
        // thread of its own, which this one can cancel.
        NTSTATUS status = 0;
        std::thread worker;
        try {
            worker = std::thread([&status, handle, info, length, information_class] {
                IO_STATUS_BLOCK io{};
                status = NtSetInformationFile(handle, &io, info, length,
                                              static_cast<FILE_INFORMATION_CLASS>(information_class));
            });
        } catch (const std::system_error &) {
            return ERROR_NOT_ENOUGH_MEMORY; // no thread: nothing was renamed
        }
        const HANDLE thread = worker.native_handle();
        DWORD wait = kRenameWaitMs;
        while (WaitForSingleObject(thread, wait) == WAIT_TIMEOUT) {
            // Asked again until the thread ends: a request made while it
            // isn't waiting in the rename finds nothing to cancel.
            static_cast<void>(CancelSynchronousIo(thread));
            wait = 50;
        }
        worker.join();
        // The rename may still have won the race with the cancel, so only its
        // own status says what happened.
        if (status >= 0) {
            return ERROR_SUCCESS;
        }
        const DWORD error = RtlNtStatusToDosError(status);
        return error == ERROR_OPERATION_ABORTED ? ERROR_SHARING_VIOLATION : error;
    }

    std::chrono::milliseconds LockWait() {
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        if (g_test_lock_wait.has_value()) {
            return *g_test_lock_wait;
        }
#endif
        return kLockWait;
    }

    std::optional<DeliveryDir> DeliveryDir::OpenIfPresent(const std::wstring &key_dir) {
        const std::string shown = Utf8(key_dir);
        if (!hkdfguard_nofollow::IsLocalDrivePath(key_dir)) {
            Fail(HKDFGUARD_ERR_FILE_UNTRUSTED,
                 "the delivery directory " + shown + " is not on a local drive (a network, SUBST or device path)");
        }
        DeliveryDir dir;
        dir.path_ = key_dir;
        hkdfguard_nofollow::Error error;
        // Walked to a name inside it, so the chain ends with key_dir itself.
        if (!hkdfguard_nofollow::OpenFolderChain(key_dir + L"\\" + kKeyManagementLockName, dir.chain_, error)) {
            const std::string at = Utf8(error.at);
            switch (error.failure) {
                case Failure::OpenFailed:
                    if (NotFound(error.win32)) {
                        return std::nullopt;
                    }
                    if (error.win32 == ERROR_ACCESS_DENIED) {
                        Fail(HKDFGUARD_ERR_FILE_ACCESS_DENIED,
                             "the delivery directory " + shown + " can't be read by this account (" + at +
                                 "). Whoever delivers an envelope must be in HkdfGuardDeployers");
                    }
                    Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "the delivery directory " + shown + ": " + at + ": " +
                                                           Win32Text(error.win32));
                case Failure::ReparsePoint:
                    Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, "the delivery directory " + shown + " can't be trusted: " + at +
                                                           " is a symbolic link, junction or other reparse point");
                case Failure::NotADirectory:
                    Fail(HKDFGUARD_ERR_FILE_UNTRUSTED,
                         "the delivery directory " + shown + " can't be trusted: " + at + " is not a folder");
                case Failure::NotLocalDrive:
                    Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, "the delivery directory " + shown + " is not on a local drive");
                default:
                    Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, "the delivery directory " + shown + " is not a valid path");
            }
        }
        // Not on removable or optical media, then key_dir and every folder
        // above it: the KEK administrators' rule.
        try {
            CheckKeyFileMedia(dir.chain_);
        } catch (const HkdfGuardError &e) {
            Fail(e.code(), "the delivery directory " + shown + " can't be trusted: " + e.what());
        }
        for (size_t i = 0; i < dir.chain_.handles.size(); ++i) {
            const bool root = i == 0;
            CheckObjectTrust(dir.chain_.handles[i].get(), root ? KeyFileObject::DriveRoot : KeyFileObject::Folder,
                             TrustScope::KekAdmins,
                             "the delivery directory " + shown + " can't be trusted: " +
                                 (root ? "the drive root (" : "the folder (") + Utf8(dir.chain_.paths[i]) + ")");
        }
        return dir;
    }

    DeliveryDir DeliveryDir::Open(const std::wstring &key_dir) {
        std::optional<DeliveryDir> dir = OpenIfPresent(key_dir);
        if (!dir.has_value()) {
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR,
                 "the delivery directory " + Utf8(key_dir) + " does not exist. " + HowToCreate());
        }
        return std::move(*dir);
    }

    std::optional<DeliveryKeyFile> DeliveryDir::ReadKeyFile(const std::string &service, bool previous) const {
        const std::wstring name = KeyFileName(service, previous);
        const std::string what = "delivery key file " + Utf8(path_ + L"\\" + name);
        Handle file;
        DWORD error = 0;
        if (!OpenUnheld(chain_.parent(), name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_OPEN,
                        FILE_NON_DIRECTORY_FILE, nullptr, file, error)) {
            if (NotFound(error)) {
                return std::nullopt;
            }
            if (error == ERROR_ACCESS_DENIED) {
                Fail(HKDFGUARD_ERR_FILE_ACCESS_DENIED,
                     what + " can't be read by this account. Whoever delivers an envelope must be in "
                            "HkdfGuardDeployers");
            }
            Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, what + " is present but can't be opened: " + Win32Text(error));
        }
        RequireRegularFile(file.get(), what);
        CheckObjectTrust(file.get(), KeyFileObject::File, TrustScope::KekAdmins, what + " can't be trusted: it");
        const std::vector<uint8_t> bytes = ReadBounded(file.get(), kKeyFileLen, what);
        std::string why;
        std::optional<DeliveryKeyFile> parsed = ParseKeyFile(bytes, why);
        if (!parsed.has_value()) {
            Fail(HKDFGUARD_ERR_FILE_MALFORMED, what + " is not one this tool wrote: " + why);
        }
        // As Linux checks it at this point. Without it `delivery-key show`,
        // which never unseals the seed, could hand out a key nobody can seal to.
        if (!EncapsulationKeyIsValid(parsed->ek)) {
            Fail(HKDFGUARD_ERR_FILE_MALFORMED,
                 what + " is not one this tool wrote: its encapsulation key is not a valid ML-KEM-1024 key");
        }
        return parsed;
    }

    void DeliveryDir::WriteKeyFile(const std::string &service, bool previous, const DeliveryKeyFile &file,
                                   bool replace) const {
        const std::wstring name = KeyFileName(service, previous);
        const std::vector<uint8_t> bytes = SerializeKeyFile(file);
        std::string why;
        const DWORD error = WriteReplacing(chain_.parent(), name, bytes, replace, why);
        if (error == ERROR_SUCCESS) {
            return;
        }
        if (!replace && (error == ERROR_ALREADY_EXISTS || error == ERROR_FILE_EXISTS)) {
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR,
                 "a delivery key file appeared at " + Utf8(path_ + L"\\" + name) +
                     " while this service's key was being created, put there by something other than this command "
                     "(a restore from backup?). It was left as it is; run this again to use it");
        }
        Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "delivery key file " + Utf8(path_ + L"\\" + name) + ": " + why);
    }

    void DeliveryDir::RemoveKeyFile(const std::string &service, bool previous) const {
        const std::wstring name = KeyFileName(service, previous);
        std::string why;
        try {
            static_cast<void>(RemoveChild(chain_.parent(), name, why)); // none there is fine
        } catch (const HkdfGuardError &) {
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "could not remove " + Utf8(path_ + L"\\" + name) + ": " + why);
        }
    }

    FileLock DeliveryDir::LockKeyManagement() const {
        const std::wstring path = path_ + L"\\" + kKeyManagementLockName;
        const std::string what = "the key-management lock " + Utf8(path);
        const std::wstring sddl = KeyManagementLockSddl();
        PSECURITY_DESCRIPTOR raw_sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &raw_sd, nullptr)) {
            Fail(HKDFGUARD_ERR_INTERNAL_ERROR, "the lock file's security descriptor could not be built");
        }
        const std::unique_ptr<void, decltype(&LocalFree)> sd(raw_sd, &LocalFree);
        BOOL present = FALSE;
        BOOL defaulted = FALSE;
        PACL dacl = nullptr;
        if (!GetSecurityDescriptorDacl(sd.get(), &present, &dacl, &defaulted) || !present || dacl == nullptr) {
            Fail(HKDFGUARD_ERR_INTERNAL_ERROR, "the lock file's security descriptor has no DACL");
        }
        Handle file;
        DWORD error = 0;
        if (!OpenUnheld(chain_.parent(), kKeyManagementLockName, GENERIC_READ | READ_CONTROL | WRITE_DAC, kShareAll,
                        FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE, sd.get(), file, error)) {
            if (error == ERROR_ACCESS_DENIED) {
                Fail(HKDFGUARD_ERR_KEK_ACCESS_DENIED,
                     "the delivery directory's key-management lock " + Utf8(path) +
                         " can't be opened by this account: only an elevated administrator manages delivery keys");
            }
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, what + ": " + Win32Text(error));
        }
        RequireRegularFile(file.get(), what);
        CheckObjectTrust(file.get(), KeyFileObject::File, TrustScope::KekAdmins, what + " can't be trusted: it");
        // The descriptor above applies only when this call creates the file.
        // One that was already there - restored from a backup, or copied -
        // can carry the directory's inherited ACL, which lets deployers read
        // it, and a read handle is all LockFileEx needs to hold the lock
        // against every administrator. CheckObjectTrust looks at writers
        // only, so the DACL is set again here, on the handle, every time
        // (remediation DEL-5). A handle opened before this keeps its access,
        // so a lock already held this way still times out, once.
        const DWORD set = SetSecurityInfo(file.get(), SE_FILE_OBJECT,
                                          DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
                                          nullptr, dacl, nullptr);
        if (set != ERROR_SUCCESS) {
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, what + ": its permissions could not be reset: " + Win32Text(set));
        }
        return Acquire(std::move(file), path, "the delivery directory's key-management lock");
    }

    std::optional<StateDir> DeliveryDir::OpenStateIfPresent(bool to_list) const {
        StateDir state;
        state.path_ = path_ + L"\\" + kStateDirName;
        const std::string shown = Utf8(state.path_);
        DWORD error = 0;
        const ACCESS_MASK access = to_list ? READ_CONTROL | FILE_LIST_DIRECTORY : READ_CONTROL;
        if (!OpenRelative(chain_.parent(), kStateDirName, access, kShareAll, FILE_OPEN, FILE_DIRECTORY_FILE, nullptr,
                          state.handle_, error)) {
            if (NotFound(error)) {
                return std::nullopt;
            }
            if (error == ERROR_DIRECTORY) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, shown + " is not a folder");
            }
            if (error == ERROR_ACCESS_DENIED) {
                Fail(HKDFGUARD_ERR_FILE_ACCESS_DENIED, "the replay state directory " + shown +
                                                           " can't be opened by this account. Whoever delivers an "
                                                           "envelope must be in HkdfGuardDeployers");
            }
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "the replay state directory " + shown + ": " + Win32Text(error));
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(state.handle_.get(), &info)) {
            Fail(HKDFGUARD_ERR_FILE_IO, shown + ": " + Win32Text(GetLastError()));
        }
        if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, "the replay state directory " + shown +
                                                   " is a symbolic link, junction or other reparse point");
        }
        CheckObjectTrust(state.handle_.get(), KeyFileObject::Folder, TrustScope::DeliveryState,
                         "the replay state directory " + shown +
                             " can't be trusted (it must be writable only by SYSTEM, Administrators and the deployer "
                             "groups): it");
        return state;
    }

    StateDir DeliveryDir::OpenState() const {
        std::optional<StateDir> state = OpenStateIfPresent();
        if (!state.has_value()) {
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "the delivery directory has no state directory (" +
                                                   Utf8(path_ + L"\\" + kStateDirName) + "). " + HowToCreate());
        }
        return std::move(*state);
    }

    std::optional<ReplayState> StateDir::ReadState(const std::string &item) const {
        const std::wstring name = Wide(item) + L".state";
        const std::string what = "replay state file " + Utf8(path_ + L"\\" + name);
        Handle file;
        DWORD error = 0;
        if (!OpenUnheld(handle_.get(), name, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, FILE_OPEN,
                        FILE_NON_DIRECTORY_FILE, nullptr, file, error)) {
            if (NotFound(error)) {
                return std::nullopt;
            }
            if (error == ERROR_ACCESS_DENIED) {
                Fail(HKDFGUARD_ERR_FILE_ACCESS_DENIED, what + " can't be read by this account");
            }
            Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, what + " is present but can't be opened: " + Win32Text(error));
        }
        RequireRegularFile(file.get(), what);
        CheckObjectTrust(file.get(), KeyFileObject::File, TrustScope::DeliveryState, what + " can't be trusted: it");
        const std::vector<uint8_t> bytes = ReadBounded(file.get(), kMaxStateFileLen, what);
        std::string why;
        std::optional<ReplayState> parsed = ParseState(bytes, why);
        if (!parsed.has_value()) {
            Fail(HKDFGUARD_ERR_FILE_MALFORMED, what + " is not one this tool wrote: " + why);
        }
        return parsed;
    }

    void StateDir::WriteState(const std::string &item, const ReplayState &state) const {
        const std::wstring name = Wide(item) + L".state";
        const std::vector<uint8_t> bytes = SerializeState(state);
        std::string why;
        if (WriteReplacing(handle_.get(), name, bytes, true, why) != ERROR_SUCCESS) {
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR,
                 "the delivery could not be recorded in " + Utf8(path_ + L"\\" + name) + ": " + why);
        }
    }

    FileLock StateDir::LockService(const std::string &service) const {
        const std::wstring name = Wide(service) + L".lock";
        const std::wstring path = path_ + L"\\" + name;
        const std::string what = "delivery lock file " + Utf8(path);
        Handle file;
        DWORD error = 0;
        // Opened if it is there, else created - in two steps, not one
        // FILE_OPEN_IF, so this call knows whether the file is its own. A
        // lock it created and can't trust is deleted again (remediation
        // DEL-9): a nested member of a deployer group creates one it owns,
        // which the trust check refuses, and left in place it would refuse
        // every later delivery for the service until an administrator
        // removed it. One that was already there is left alone: it isn't
        // this call's to remove. Another process creating it between the two
        // steps sends this one round again.
        bool created = false;
        for (int attempt = 0;; ++attempt) {
            if (OpenUnheld(handle_.get(), name, GENERIC_READ, kShareAll, FILE_OPEN, FILE_NON_DIRECTORY_FILE, nullptr,
                           file, error)) {
                break;
            }
            if (NotFound(error)) {
                if (OpenUnheld(handle_.get(), name, GENERIC_READ | DELETE, kShareAll, FILE_CREATE,
                               FILE_NON_DIRECTORY_FILE, nullptr, file, error)) {
                    created = true;
                    break;
                }
                if ((error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS) && attempt < 3) {
                    continue;
                }
            }
            if (error == ERROR_ACCESS_DENIED) {
                Fail(HKDFGUARD_ERR_FILE_ACCESS_DENIED,
                     what + " can't be opened by this account. Whoever delivers an envelope must be able to write "
                            "the state directory (HkdfGuardDeployers)");
            }
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, what + " could not be opened: " + Win32Text(error));
        }
        try {
            RequireRegularFile(file.get(), what);
            CheckObjectTrust(file.get(), KeyFileObject::File, TrustScope::DeliveryState,
                             what + " can't be trusted: it");
        } catch (...) {
            if (created) {
                DeleteThroughHandle(file.get()); // best effort; the refusal stands either way
            }
            throw;
        }
        return Acquire(std::move(file), path, "the delivery lock of service \"" + service + "\"");
    }

    std::vector<std::string> StateDir::RemoveServiceFiles(const std::string &service) const {
        std::vector<std::string> problems;
        std::vector<std::wstring> mine = {Wide(service) + L".state", Wide(service) + L".lock"};
        // The secrets' states, by the names that are there: the secrets'
        // names are not recorded anywhere else.
        std::vector<std::wstring> names;
        const DWORD error = ListFolder(handle_.get(), names);
        if (error != ERROR_SUCCESS) {
            problems.push_back(Utf8(path_) + " could not be listed: " + Win32Text(error) + ". Delete " + service +
                               "@*.state there by hand");
        }
        for (const std::wstring &name : names) {
            std::string narrow;
            for (const wchar_t ch : name) {
                // Outside ASCII, '?', which is in no name this library writes.
                narrow.push_back(ch < 0x80 ? static_cast<char>(ch) : '?');
            }
            // Names on NTFS keep their case but don't differ by it; only the
            // lower-case spelling this library writes is taken as its own.
            if (IsStateFileOf(service, narrow) && name != mine.front()) {
                mine.push_back(name);
            }
        }
        for (const std::wstring &name : mine) {
            std::string why;
            try {
                RemoveChild(handle_.get(), name, why);
            } catch (const HkdfGuardError &) {
                problems.push_back(Utf8(path_ + L"\\" + name) + " could not be removed: " + why + ". Delete it by hand");
            }
        }
        return problems;
    }

    std::vector<std::string> RemoveServiceFiles(const std::wstring &key_dir, const std::string &service) {
        std::vector<std::string> problems;
        try {
            const std::optional<DeliveryDir> dir = DeliveryDir::OpenIfPresent(key_dir);
            if (!dir.has_value()) {
                return problems; // no delivery directory, so no delivery files
            }
            // No lock is taken to remove them: a delivery that is half-way
            // through has read what it needs or fails at the KEK, which is
            // gone, and taking a lock a deployer may hold would let one stall
            // a KEK's retirement.
            for (const bool previous : {false, true}) {
                try {
                    dir->RemoveKeyFile(service, previous);
                } catch (const HkdfGuardError &e) {
                    problems.push_back(std::string(e.what()) + ". Delete it by hand");
                }
            }
            const std::optional<StateDir> state = dir->OpenStateIfPresent(/*to_list=*/true);
            if (state.has_value()) {
                for (std::string &problem : state->RemoveServiceFiles(service)) {
                    problems.push_back(std::move(problem));
                }
            }
        } catch (const HkdfGuardError &e) {
            problems.push_back(e.what());
        }
        return problems;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestLockWait(std::optional<std::chrono::milliseconds> wait) {
        g_test_lock_wait = wait;
    }
#endif
} // namespace hkdfguard::delivery

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(delivery_store)
#endif
