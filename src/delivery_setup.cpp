#include "delivery_setup.h"

#include "../include/hkdfguard.h"
#include "delivery_common.h" // Fail, Utf8, Win32Text, NotFound
#include "hkdf_errors.h"
#include "key_file.h" // CheckObjectTrust, CheckKeyFileMedia, TrustScope
#include "no_follow_open.h"
#include "policy.h"   // LoadSecurityModel

#include <windows.h>
#include <aclapi.h> // GetSecurityInfo
#include <sddl.h>   // ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertSidToStringSidW

#include <cstring>
#include <memory>
#include <string_view>

namespace hkdfguard::delivery {
    namespace {
        using hkdfguard_nofollow::Failure;
        using hkdfguard_nofollow::FolderChain;
        using hkdfguard_nofollow::Handle;
        using hkdfguard_nofollow::OpenRelative;

        constexpr wchar_t kStateDirName[] = L"state";
        constexpr ULONG kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        constexpr ULONG kFileOpenForBackupIntent = 0x00004000; // FILE_OPEN_FOR_BACKUP_INTENT

        // What the sentinel says, for whoever opens it.
        constexpr char kSentinelText[] =
            "HkdfGuard keeps this file here so that this folder is never empty: an empty folder can be turned\r\n"
            "into a junction by anyone who may add files to it. Do not delete it. Only SYSTEM and\r\n"
            "Administrators can; `hkdfguard setup-delivery-dirs` (run by every install, upgrade and repair)\r\n"
            "puts it back.\r\n";

        using common::Fail;
        using common::NotFound;
        using common::Utf8;
        using common::Win32Text;

        // A failure to open or change an object: access refused means the
        // caller isn't SYSTEM or an elevated administrator.
        [[noreturn]] void FailWin32(const std::string &what, DWORD error) {
            if (error == ERROR_ACCESS_DENIED || error == ERROR_INVALID_OWNER || error == ERROR_PRIVILEGE_NOT_HELD) {
                Fail(HKDFGUARD_ERR_FILE_ACCESS_DENIED,
                     what + ": " + Win32Text(error) +
                         ". Run this as an elevated administrator (the installer runs it as SYSTEM)");
            }
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, what + ": " + Win32Text(error));
        }

        // The refusal for a reparse point where a folder must be. Nothing has
        // been changed when it is thrown.
        [[noreturn]] void FailReparsePoint(const std::wstring &path) {
            const std::string shown = Utf8(path);
            Fail(HKDFGUARD_ERR_FILE_UNTRUSTED,
                 shown +
                     " is a junction, symbolic link or other reparse point, not a folder. It was left as it is, "
                     "and nothing was changed through it or inside it. Earlier installers let HkdfGuardDeployers modify the state folder "
                     "itself, so a deployer could turn an empty one into a junction, to redirect the installer's "
                     "permission changes to the folder it points to: treat it as a possible attack. See where it "
                     "points with: fsutil reparsepoint query \"" +
                     shown + "\". Remove the link itself, never what it points to, with: rmdir \"" + shown +
                     "\" (no /s). Then run this again, or repair HkdfGuard. The library refuses a delivery or state "
                     "directory that is a reparse point, so nothing has used it");
        }

        struct LocalFreeDeleter {
            void operator()(void *p) const { LocalFree(p); }
        };
        using LocalSd = std::unique_ptr<void, LocalFreeDeleter>;

        LocalSd SdFromSddl(const std::wstring &sddl) {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
                Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "a security descriptor could not be built: " +
                                                       Win32Text(GetLastError()));
            }
            return LocalSd(sd);
        }

        // SeBackupPrivilege and SeRestorePrivilege, enabled for as long as
        // this lives if the token holds them (SYSTEM and administrators do),
        // so a folder whose DACL no longer grants SYSTEM or Administrators
        // what setup needs can still be opened with
        // FILE_OPEN_FOR_BACKUP_INTENT and reset. Restored afterwards.
        class BackupRestorePrivileges {
        public:
            BackupRestorePrivileges() {
                HANDLE token = nullptr;
                if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) {
                    return;
                }
                token_ = Handle(token);
                struct {
                    DWORD count;
                    LUID_AND_ATTRIBUTES privileges[2];
                } wanted{};
                wanted.count = 2;
                if (!LookupPrivilegeValueW(nullptr, SE_BACKUP_NAME, &wanted.privileges[0].Luid) ||
                    !LookupPrivilegeValueW(nullptr, SE_RESTORE_NAME, &wanted.privileges[1].Luid)) {
                    return;
                }
                wanted.privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
                wanted.privileges[1].Attributes = SE_PRIVILEGE_ENABLED;
                DWORD size = sizeof(previous_);
                // Partial success (ERROR_NOT_ALL_ASSIGNED) still changed
                // something, and `previous_` records exactly what.
                adjusted_ = AdjustTokenPrivileges(token_.get(), FALSE, reinterpret_cast<PTOKEN_PRIVILEGES>(&wanted),
                                                  sizeof(previous_), reinterpret_cast<PTOKEN_PRIVILEGES>(&previous_),
                                                  &size) != FALSE;
            }
            ~BackupRestorePrivileges() {
                if (adjusted_) {
                    AdjustTokenPrivileges(token_.get(), FALSE, reinterpret_cast<PTOKEN_PRIVILEGES>(&previous_), 0,
                                          nullptr, nullptr);
                }
            }
            BackupRestorePrivileges(const BackupRestorePrivileges &) = delete;
            BackupRestorePrivileges &operator=(const BackupRestorePrivileges &) = delete;
            BackupRestorePrivileges(BackupRestorePrivileges &&) = delete;
            BackupRestorePrivileges &operator=(BackupRestorePrivileges &&) = delete;

        private:
            Handle token_;
            struct {
                DWORD count;
                LUID_AND_ATTRIBUTES privileges[2];
            } previous_{};
            bool adjusted_ = false;
        };

        BY_HANDLE_FILE_INFORMATION InfoOf(HANDLE handle, const std::wstring &path) {
            BY_HANDLE_FILE_INFORMATION info{};
            if (!GetFileInformationByHandle(handle, &info)) {
                FailWin32(Utf8(path), GetLastError());
            }
            return info;
        }

        // A folder open as itself is a real folder: not a reparse point, and
        // not a file.
        void RequireRealFolder(HANDLE handle, const std::wstring &path) {
            const BY_HANDLE_FILE_INFORMATION info = InfoOf(handle, path);
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                FailReparsePoint(path);
            }
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, Utf8(path) + " is a file, not a folder; nothing was changed");
            }
        }

        std::wstring SidText(PSID sid) {
            wchar_t *text = nullptr;
            if (!ConvertSidToStringSidW(sid, &text)) {
                Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "a SID could not be converted: " + Win32Text(GetLastError()));
            }
            std::wstring out = text;
            LocalFree(text);
            return out;
        }

        // NT SERVICE\TrustedInstaller's SID: fixed, but no well-known SID type.
        bool TrustedInstallerSid(BYTE *out, DWORD size) {
            PSID sid = nullptr;
            if (!ConvertStringSidToSidW(L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", &sid)) {
                return false;
            }
            const bool copied = CopySid(size, out, sid) != FALSE;
            LocalFree(sid);
            return copied;
        }

        // Whether this process runs as the account `sid`.
        bool IsThisAccount(PSID sid) {
            BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE] = {};
            DWORD size = 0;
            return GetTokenInformation(GetCurrentProcessToken(), TokenUser, buffer, sizeof(buffer), &size) != FALSE &&
                   EqualSid(sid, reinterpret_cast<TOKEN_USER *>(buffer)->User.Sid) != FALSE;
        }

        // A folder already there is set up only if an administrator, or this
        // account, owns it. An ordinary account that made it first owns it
        // (only an administrator can give a folder away), and may hold a
        // handle with WRITE_DAC: that handle outlives the permissions set
        // here, so resetting them would only make the folder look safe.
        void RequireAdministratorsFolder(HANDLE handle, const std::wstring &path) {
            PSID owner = nullptr;
            PSECURITY_DESCRIPTOR raw = nullptr;
            const DWORD rc = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION, &owner, nullptr,
                                             nullptr, nullptr, &raw);
            if (rc != ERROR_SUCCESS) {
                FailWin32("the owner of " + Utf8(path) + " can't be read", rc);
            }
            const LocalSd held(raw);
            if (owner != nullptr) {
                BYTE installer[SECURITY_MAX_SID_SIZE] = {};
                DWORD size = sizeof(installer);
                if (IsWellKnownSid(owner, WinLocalSystemSid) || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) ||
                    IsThisAccount(owner) ||
                    (TrustedInstallerSid(installer, size) && EqualSid(owner, installer))) {
                    return;
                }
            }
            Fail(HKDFGUARD_ERR_FILE_UNTRUSTED,
                 Utf8(path) + " already exists and belongs to " +
                     (owner != nullptr ? "the account " + Utf8(SidText(owner)) : std::string("no account")) +
                     ", not to SYSTEM or Administrators. It was left as it is: whoever made it can still hold it open "
                     "with the right to change its permissions, whatever they are set to now. Look at what is in it, "
                     "delete it - don't take ownership of it instead - and run this again, or repair HkdfGuard");
        }

        // Opens the folder `name` in `parent` as itself (never through a
        // link), creating it with `sd` if it is missing, then sets its owner
        // and DACL to `sd`'s on that handle. Returns the handle, for opening
        // what is inside it.
        Handle SetUpFolder(HANDLE parent, const std::wstring &name, const std::wstring &path,
                           const std::wstring &sddl, std::string &done) {
            constexpr ACCESS_MASK kAccess = READ_CONTROL | WRITE_OWNER | WRITE_DAC;
            const LocalSd sd = SdFromSddl(sddl);
            Handle folder;
            DWORD error = 0;
            bool created = false;
            if (!OpenRelative(parent, name, kAccess, kShareAll, FILE_OPEN, 0, nullptr, folder, error)) {
                if (NotFound(error)) {
                    if (!OpenRelative(parent, name, kAccess, kShareAll, FILE_CREATE, FILE_DIRECTORY_FILE, sd.get(),
                                      folder, error)) {
                        FailWin32(Utf8(path) + " could not be created", error);
                    }
                    created = true;
                } else if (error == ERROR_ACCESS_DENIED) {
                    // The DACL no longer grants Administrators what setup
                    // needs. Backup intent, with SeBackupPrivilege and
                    // SeRestorePrivilege enabled, grants it whatever the DACL
                    // says - still as one open of the folder itself.
                    if (!OpenRelative(parent, name, kAccess, kShareAll, FILE_OPEN, kFileOpenForBackupIntent, nullptr,
                                      folder, error)) {
                        FailWin32(Utf8(path), error);
                    }
                } else {
                    FailWin32(Utf8(path), error);
                }
            }
            RequireRealFolder(folder.get(), path);
            if (!created) {
                RequireAdministratorsFolder(folder.get(), path);
            }
            // SetKernelObjectSecurity, not SetSecurityInfo: the latter would
            // also rewrite the inherited ACEs of everything inside the folder,
            // walking it by name.
            if (!SetKernelObjectSecurity(folder.get(), OWNER_SECURITY_INFORMATION, sd.get())) {
                FailWin32("the owner of " + Utf8(path) + " could not be set", GetLastError());
            }
            if (!SetKernelObjectSecurity(folder.get(), DACL_SECURITY_INFORMATION, sd.get())) {
                FailWin32("the permissions of " + Utf8(path) + " could not be set", GetLastError());
            }
            std::string why;
            if (!SecurityIs(folder.get(), sddl, why)) {
                Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "the permissions of " + Utf8(path) + " read back wrong: " + why);
            }
            done = Utf8(path) + (created ? ": created" : ": permissions reset");
            return folder;
        }

        // Creates the sentinel in the state folder, or checks the one there.
        std::string SetUpSentinel(HANDLE state, const std::wstring &state_path) {
            const std::wstring path = state_path + L"\\" + kStateSentinelName;
            const std::wstring sddl = StateSentinelSddl();
            const LocalSd sd = SdFromSddl(sddl);
            Handle file;
            DWORD error = 0;
            if (OpenRelative(state, kStateSentinelName, READ_CONTROL | FILE_WRITE_DATA, 0, FILE_CREATE,
                             FILE_NON_DIRECTORY_FILE, sd.get(), file, error)) {
                DWORD written = 0;
                const DWORD len = static_cast<DWORD>(std::string_view(kSentinelText).size());
                if (!WriteFile(file.get(), kSentinelText, len, &written, nullptr) || written != len) {
                    FailWin32(Utf8(path) + " could not be written", GetLastError());
                }
                std::string why;
                if (!SecurityIs(file.get(), sddl, why)) {
                    Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "the permissions of " + Utf8(path) + " read back wrong: " + why);
                }
                return Utf8(path) + ": created";
            }
            if (error != ERROR_FILE_EXISTS && error != ERROR_ALREADY_EXISTS) {
                FailWin32(Utf8(path) + " could not be created", error);
            }
            // One is there. Only SYSTEM or an administrator can have made a
            // file owned by Administrators; one that isn't exactly as setup
            // makes it is left for an administrator to look at, not adopted.
            const std::string refused = Utf8(path) + " is present but is not the file setup makes (";
            const std::string remedy =
                "). Nothing was changed. Look at it, delete it as an administrator, and run this again (or repair "
                "HkdfGuard)";
            if (!OpenRelative(state, kStateSentinelName, READ_CONTROL, kShareAll, FILE_OPEN, 0, nullptr, file,
                              error)) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, refused + "it can't be opened: " + Win32Text(error) + remedy);
            }
            const BY_HANDLE_FILE_INFORMATION info = InfoOf(file.get(), path);
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, refused + "it is a reparse point" + remedy);
            }
            if ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, refused + "it is a folder" + remedy);
            }
            if (info.nNumberOfLinks != 1) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, refused + "it has other names: a hard link" + remedy);
            }
            std::string why;
            if (!SecurityIs(file.get(), sddl, why)) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, refused + why + remedy);
            }
            return Utf8(path) + ": present, as setup makes it";
        }

        // An ACE's type, flags (but whether it was inherited), mask and SID.
        struct AceKey {
            BYTE type = 0;
            BYTE flags = 0;
            ACCESS_MASK mask = 0;
            std::vector<BYTE> sid;
            bool operator==(const AceKey &) const = default;
        };

        bool AceKeys(PACL acl, std::vector<AceKey> &out) {
            out.clear();
            if (acl == nullptr) {
                return false;
            }
            for (DWORD i = 0; i < acl->AceCount; ++i) {
                void *raw = nullptr;
                if (!GetAce(acl, i, &raw)) {
                    return false;
                }
                const auto *header = static_cast<const ACE_HEADER *>(raw);
                if (header->AceType != ACCESS_ALLOWED_ACE_TYPE && header->AceType != ACCESS_DENIED_ACE_TYPE) {
                    return false; // setup writes neither object nor callback ACEs
                }
                // ACCESS_ALLOWED_ACE and ACCESS_DENIED_ACE share a layout.
                const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
                const PSID sid = const_cast<DWORD *>(&ace->SidStart);
                if (!IsValidSid(sid)) {
                    return false;
                }
                const auto *bytes = static_cast<const BYTE *>(sid);
                out.push_back({header->AceType, static_cast<BYTE>(header->AceFlags & ~INHERITED_ACE), ace->Mask,
                               std::vector<BYTE>(bytes, bytes + GetLengthSid(sid))});
            }
            return true;
        }
    } // namespace

    std::wstring DeliveryDirSddl(const std::wstring &deployers) {
        // 0x1200a9: FILE_GENERIC_READ | FILE_GENERIC_EXECUTE (icacls RX).
        return L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;" + deployers + L")";
    }

    std::wstring StateDirSddl(const std::wstring &deployers) {
        // On the folder itself, 0x1200ab: FILE_LIST_DIRECTORY |
        // FILE_ADD_FILE | FILE_READ_EA | FILE_TRAVERSE | FILE_READ_ATTRIBUTES
        // | READ_CONTROL | SYNCHRONIZE. Not FILE_ADD_SUBDIRECTORY,
        // FILE_WRITE_ATTRIBUTES, FILE_WRITE_EA, FILE_DELETE_CHILD, DELETE,
        // WRITE_DAC or WRITE_OWNER.
        // On the files added, inherit-only, 0x1301bf: Modify (icacls M).
        return L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200ab;;;" + deployers + L")(A;OIIO;0x1301bf;;;" +
               deployers + L")";
    }

    std::wstring KeyDirSddl(const std::wstring &deployers) {
        // Users 0x1200a9: icacls RX, the application's way in (what it reads
        // is ciphertext). Deployers 0x1200af: RX, FILE_ADD_FILE and
        // FILE_ADD_SUBDIRECTORY - all the library lets a group hold.
        std::wstring sddl = L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)";
        if (!deployers.empty()) {
            sddl += L"(A;CI;0x1200af;;;" + deployers + L")";
        }
        return sddl;
    }

    std::wstring StateSentinelSddl() {
        return L"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    }

    bool SecurityIs(HANDLE handle, const std::wstring &sddl, std::string &why) {
        PSID owner = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR actual = nullptr;
        const DWORD rc = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                         &owner, nullptr, &dacl, nullptr, &actual);
        if (rc != ERROR_SUCCESS) {
            why = "its permissions can't be read: " + Win32Text(rc);
            return false;
        }
        const LocalSd actual_owner(actual);
        const LocalSd expected = SdFromSddl(sddl);
        PSID expected_owner = nullptr;
        BOOL defaulted = FALSE;
        BOOL present = FALSE;
        PACL expected_dacl = nullptr;
        GetSecurityDescriptorOwner(expected.get(), &expected_owner, &defaulted);
        GetSecurityDescriptorDacl(expected.get(), &present, &expected_dacl, &defaulted);
        if (owner == nullptr || expected_owner == nullptr || !EqualSid(owner, expected_owner)) {
            why = "its owner is not Administrators";
            return false;
        }
        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD revision = 0;
        if (!GetSecurityDescriptorControl(actual, &control, &revision) || (control & SE_DACL_PROTECTED) == 0) {
            why = "its permissions are inherited from the folder above";
            return false;
        }
        std::vector<AceKey> have;
        std::vector<AceKey> want;
        if (!AceKeys(dacl, have) || !AceKeys(expected_dacl, want)) {
            why = "it has no permission list, or one with entries setup never writes";
            return false;
        }
        bool same = have.size() == want.size();
        for (size_t i = 0; same && i < want.size(); ++i) {
            size_t count_have = 0;
            size_t count_want = 0;
            for (const AceKey &k : have) count_have += k == want[i] ? 1 : 0;
            for (const AceKey &k : want) count_want += k == want[i] ? 1 : 0;
            same = count_have == count_want;
        }
        if (!same) {
            why = "its permissions are not the ones setup gives it";
            return false;
        }
        return true;
    }

    namespace {
        // Every folder down to the one holding `dir`, none of them a link,
        // and each one the library would trust there under `scope`: for the
        // delivery directory the KEK administrators' rule, as
        // DeliveryDir::OpenIfPresent checks it. Nothing is changed until all
        // of that holds. `what` names `dir` in messages.
        void OpenTrustedParents(const std::wstring &dir, const std::string &what, TrustScope scope,
                                FolderChain &chain) {
            hkdfguard_nofollow::Error error;
            if (!hkdfguard_nofollow::OpenFolderChain(dir, chain, error)) {
                const std::string at = Utf8(error.at);
                switch (error.failure) {
                    case Failure::OpenFailed:
                        if (NotFound(error.win32)) {
                            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "the folder " + at + ", above " + what +
                                                                   ", does not exist");
                        }
                        FailWin32("the folder " + at + ", above " + what, error.win32);
                    case Failure::ReparsePoint:
                        Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, what + " can't be set up: " + at +
                                                               " is a symbolic link, junction or other reparse point; "
                                                               "nothing was changed");
                    case Failure::NotADirectory:
                        Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, what + " can't be set up: " + at + " is not a folder");
                    case Failure::NotLocalDrive:
                        Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, what + " is not on a local drive");
                    default:
                        Fail(HKDFGUARD_ERR_FILE_UNTRUSTED, what + " is not a valid path");
                }
            }
            try {
                CheckKeyFileMedia(chain);
                for (size_t i = 0; i < chain.handles.size(); ++i) {
                    const bool root = i == 0;
                    CheckObjectTrust(chain.handles[i].get(), root ? KeyFileObject::DriveRoot : KeyFileObject::Folder,
                                     scope, (root ? "the drive root (" : "the folder (") + Utf8(chain.paths[i]) + ")");
                }
            } catch (const HkdfGuardError &e) {
                Fail(e.code(), what + " can't be set up, and nothing was changed: " + e.what());
            }
        }
    } // namespace

    void CreateKeyDir(const std::wstring &dir, PSID deployers) {
        const std::string shown = Utf8(dir);
        // Only the production model trusts a deployer group to create key
        // files (key_file.cpp, TrustedPrincipals); under the developer model
        // a folder granting it would be refused by the very check below and
        // by every read of a key file in it.
        if (LoadSecurityModel() != SecurityModel::Production) {
            deployers = nullptr;
        }
        const std::wstring sddl = KeyDirSddl(deployers != nullptr ? SidText(deployers) : std::wstring());
        const LocalSd sd = SdFromSddl(sddl);
        FolderChain chain;
        OpenTrustedParents(dir, "the key folder " + shown, TrustScope::KeyFiles, chain);
        Handle folder;
        DWORD error = 0;
        // FILE_CREATE: made here, now, with these permissions, or not at all.
        if (!OpenRelative(chain.parent(), chain.leaf, READ_CONTROL, kShareAll, FILE_CREATE, FILE_DIRECTORY_FILE,
                          sd.get(), folder, error)) {
            if (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS) {
                Fail(HKDFGUARD_ERR_FILE_UNTRUSTED,
                     shown + " already exists, and was left as it is. Any account can create a folder at a drive's "
                             "root, keep a handle that can change its permissions later, or leave files in it, so an "
                             "existing folder is never adopted. If HkdfGuard's administrators made it, there is "
                             "nothing to do. If you can't be sure of that, move any key files you need out by "
                             "wrapping them again, delete the folder, and run this again");
            }
            FailWin32(shown + " could not be created", error);
        }
        std::string why;
        if (!SecurityIs(folder.get(), sddl, why)) {
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "the permissions of " + shown + " read back wrong: " + why);
        }
    }

    std::vector<std::string> SetUpDeliveryDirs(const std::wstring &key_dir, PSID deployers) {
        if (deployers == nullptr || !IsValidSid(deployers)) {
            Fail(HKDFGUARD_ERR_PROVIDER_ERROR, "no HkdfGuardDeployers group was given");
        }
        const std::wstring deployers_text = SidText(deployers);
        const std::string shown = Utf8(key_dir);

        FolderChain chain;
        OpenTrustedParents(key_dir, "the delivery directory " + shown, TrustScope::KekAdmins, chain);

        const BackupRestorePrivileges privileges;
        std::vector<std::string> done(3);
        const std::wstring state_path = key_dir + L"\\" + kStateDirName;
        const Handle delivery = SetUpFolder(chain.parent(), chain.leaf, key_dir, DeliveryDirSddl(deployers_text),
                                            done[0]);
        const Handle state = SetUpFolder(delivery.get(), kStateDirName, state_path, StateDirSddl(deployers_text),
                                         done[1]);
        done[2] = SetUpSentinel(state.get(), state_path);
        // Still the folders they were: a deployer with a handle opened under
        // the old permissions can't have made either a link meanwhile.
        RequireRealFolder(delivery.get(), key_dir);
        RequireRealFolder(state.get(), state_path);
        return done;
    }

} // namespace hkdfguard::delivery
