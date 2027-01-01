// Reading a wrapped-key file for hkdfguard_open_file (see hkdfguard.h for the
// contract). Its own file, rather than part of hkdfguard.cpp, so the test
// executable can compile and call ReadWrappedKeyFile directly, the same way
// kek_store.cpp is shared.
#include "key_file.h"

#include "../include/hkdfguard.h"
#include "ct_classify.h" // CtEq, CtInRange, CtSelect, CtBase64 - shared with base64_strict.cpp
#include "hkdf_errors.h"
#include "event_log.h"   // LogDeveloperModeKeyFile
#include "key_acl.h"     // ResolveDeployerPrincipals
#include "policy.h"      // LoadSecurityModel, LoadDeployerGroupsPolicy, LoadKeyFileRootsPolicy
#include "wire_format.h" // ParseWrappedDek, kTotalLen

#include "secure_buffer.h" // SecureBuffer - holds a small file's bytes while they're inspected
#include "no_follow_open.h" // OpenFolderChain / OpenRelative - the path walk that never follows a link
#include "dacl_walk.h"      // WalkAllowAces - the ACEs the owner/DACL check judges

#include <windows.h>
#include <aclapi.h> // GetSecurityInfo
#include <algorithm> // std::ranges::any_of
#include <bit>     // std::bit_cast - LARGE_INTEGER to LONGLONG
#include <cstring>
#include <chrono>
#include <optional>
#include <string>
#include <thread>  // std::this_thread::sleep_for - the sharing-violation retry
#include <utility> // std::cmp_*
#include <vector>

namespace hkdfguard {
    namespace {
        // Longest path hkdfguard_open_file reads from its `path` argument, in
        // bytes: the Win32 limit of 32,767 UTF-16 code units, each at most three
        // UTF-8 bytes. Bounds the strnlen below the same way kMaxServiceLen does
        // for a service name.
        constexpr size_t kMaxPathBytes = size_t{32767} * 3;

        // UTF-8 path -> UTF-16 for CreateFileW. Unlike a service name, a path may
        // legitimately contain any Unicode character, so it is converted rather
        // than restricted to a charset - but never with replacement characters,
        // which could silently open a different file than the one named.
        // The length of `path` in bytes, after checking it as PathToWide
        // does, converting nothing; `wide_len` gets its UTF-16 length.
        size_t CheckPath(const char *path, int &wide_len) {
            size_t len = strnlen(path, kMaxPathBytes + 1);
            if (len == 0 || len > kMaxPathBytes) {
                throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT, "path is empty or too long");
            }
            wide_len = MultiByteToWideChar(
                CP_UTF8, MB_ERR_INVALID_CHARS, path, static_cast<int>(len), nullptr, 0);
            if (wide_len <= 0) {
                throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT, "path is not valid UTF-8");
            }
            return len;
        }

        std::wstring PathToWide(const char *path) {
            int wide_len = 0;
            const size_t len = CheckPath(path, wide_len);
            std::wstring wide(static_cast<size_t>(wide_len), L'\0');
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, static_cast<int>(len), wide.data(), wide_len);
            return wide;
        }

        // Maps why CreateFileW failed onto the three file-error codes.
        int32_t FileOpenErrorCode(DWORD error) noexcept {
            switch (error) {
                case ERROR_FILE_NOT_FOUND:
                case ERROR_PATH_NOT_FOUND:
                case ERROR_INVALID_DRIVE:
                case ERROR_BAD_NETPATH:
                case ERROR_BAD_NET_NAME:
                    return HKDFGUARD_ERR_FILE_NOT_FOUND;
                case ERROR_ACCESS_DENIED:
                    return HKDFGUARD_ERR_FILE_ACCESS_DENIED;
                default:
                    // Sharing violations (a writer has it open), invalid names,
                    // and anything else.
                    return HKDFGUARD_ERR_FILE_IO;
            }
        }

        // Drops the "\\?\" extended-length prefix (and turns "\\?\UNC\server"
        // back into "\\server"), so a path spelled with the prefix and the
        // prefixed form GetFinalPathNameByHandle always returns both compare
        // against the plain spelling.
        std::wstring StripExtendedPrefix(std::wstring p) {
            if (p.starts_with(L"\\\\?\\UNC\\")) {
                return L"\\\\" + p.substr(8);
            }
            if (p.starts_with(L"\\\\?\\")) {
                return p.substr(4);
            }
            return p;
        }

        // The fully-qualified path the caller actually spelled - relative paths
        // resolved against the current directory - with no link followed and
        // nothing expanded. GetFullPathNameW works on the text alone. This is
        // what the opened handle's own path is compared against in
        // ReadWrappedKeyFile.
        std::wstring ExpectedFullPath(const std::wstring &path) {
            DWORD needed = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
            if (needed == 0) {
                throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT, "GetFullPathName failed");
            }
            std::wstring full(needed, L'\0');
            DWORD written = GetFullPathNameW(path.c_str(), needed, full.data(), nullptr);
            if (written == 0 || written >= needed) {
                throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT, "GetFullPathName failed");
            }
            full.resize(written);
            return full;
        }

        // Only "<letter>:\..." on a local volume is allowed, decided before
        // anything is opened. Refused: UNC paths (\\server\share, \\?\UNC\...),
        // the device namespace (\\.\pipe\..., \\.\PhysicalDrive0, and DOS device
        // names such as NUL or CON, which GetFullPathName turns into \\.\NUL),
        // mapped network drives and SUBST drives. Opening a path on a server
        // would make this process connect and authenticate to that server - a
        // credential leak if the path is attacker-influenced. Links further
        // down the path are the walk's job (OpenFolderChain).
        void RequireLocalDrivePath(const std::wstring &full) {
            if (!hkdfguard_nofollow::IsLocalDrivePath(full)) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, "path is not on a local drive");
            }
        }

        // The kernel's canonical DOS path for an open handle - reflecting every
        // reparse point traversed to reach it, which is the point - with the
        // extended prefix stripped so it compares against ExpectedFullPath.
        // Sized by retrying: grows to whatever the call last reported, plus one.
        std::wstring FinalPathOfHandle(HANDLE file) {
            std::wstring final_path(MAX_PATH, L'\0');
            for (int attempt = 0; attempt < 4; ++attempt) {
                DWORD written = GetFinalPathNameByHandleW(
                    file, final_path.data(), static_cast<DWORD>(final_path.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                if (written == 0) {
                    // ERROR_PATH_NOT_FOUND here means the file's volume has no
                    // drive letter - reachable only through a volume mount point.
                    throw HkdfGuardError(
                        GetLastError() == ERROR_PATH_NOT_FOUND ? HKDFGUARD_ERR_FILE_UNTRUSTED : HKDFGUARD_ERR_FILE_IO,
                        "GetFinalPathNameByHandle failed");
                }
                if (written < final_path.size()) {
                    final_path.resize(written);
                    return StripExtendedPrefix(final_path);
                }
                final_path.assign(static_cast<size_t>(written) + 1, L'\0');
            }
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "GetFinalPathNameByHandle could not size its result");
        }

        // MARK: Who may have written the file

        // Rights on the key file that let a principal change what it holds,
        // delete or rename it, or take it over. Read access is not here: a
        // wrapped DEK is ciphertext, so reading it gains nothing. GENERIC_*
        // appear because an ACE may carry them unmapped.
        constexpr ACCESS_MASK kFileWriteRights = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                                                 FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
                                                 GENERIC_WRITE | GENERIC_ALL;

        // Rights on a folder in the key's path that let a principal remove
        // or rename an entry in it (FILE_DELETE_CHILD), remove or rename the
        // folder itself (DELETE), or take it over (WRITE_DAC, WRITE_OWNER) -
        // any of which lets them put a file of their choosing where the key
        // was. Refused on every folder in the path, the drive root included.
        constexpr ACCESS_MASK kFolderReplaceRights = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

        // Rights on a folder that let a principal create new entries in it:
        // "create files / write data" (FILE_ADD_FILE), "create folders /
        // append data" (FILE_ADD_SUBDIRECTORY), and GENERIC_WRITE, which
        // maps to both. Refused on the key file's own folder and every folder above it - except the drive root (see
        // kDriveRootRights) - so C:\ProgramData and C:\Windows\Temp, which
        // let Users create entries, and a folder that inherited that from
        // them, are refused.
        constexpr ACCESS_MASK kFolderCreateRights = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | GENERIC_WRITE;

        // Rights on a folder that change its attributes or extended
        // attributes. Nothing is substituted through them, but their holder
        // could make the folder fail to open (read-only, offline, an EA a
        // filter refuses), so only those trusted with the folder hold them.
        constexpr ACCESS_MASK kFolderAttributeRights = FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;

        // What a folder between the drive root and the key file - its own
        // folder included - may grant nobody untrusted. A deployer group may
        // hold kFolderCreateRights here, and nothing else (see
        // TrustedPrincipals).
        constexpr ACCESS_MASK kFolderRights = kFolderReplaceRights | kFolderCreateRights | kFolderAttributeRights;

        // What the drive root may grant nobody untrusted: only the replace
        // rights. A default C:\ lets Authenticated Users create folders in
        // it (FILE_ADD_SUBDIRECTORY), and applying kFolderCreateRights there
        // would mean no key file on the system drive could ever be trusted.
        // Creating a new folder beside the key's top-level folder can't
        // displace that folder, and the folders below the root are held to
        // kFolderRights themselves.
        constexpr ACCESS_MASK kDriveRootRights = kFolderReplaceRights;

        // NT SERVICE\TrustedInstaller, which owns C:\ and much of the system
        // drive: S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464.
        class TrustedInstallerSid {
        public:
            TrustedInstallerSid() {
                SID_IDENTIFIER_AUTHORITY nt = SECURITY_NT_AUTHORITY;
                if (!AllocateAndInitializeSid(&nt, 6, SECURITY_SERVICE_ID_BASE_RID, 956008885, 3418522649,
                                              1831038044, 1853292631, 2271478464, 0, 0, &sid_)) {
                    throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "AllocateAndInitializeSid failed");
                }
            }

            ~TrustedInstallerSid() { FreeSid(sid_); }

            TrustedInstallerSid(const TrustedInstallerSid &) = delete;

            TrustedInstallerSid &operator=(const TrustedInstallerSid &) = delete;

            TrustedInstallerSid(TrustedInstallerSid &&) = delete;

            TrustedInstallerSid &operator=(TrustedInstallerSid &&) = delete;

            [[nodiscard]] PSID get() const { return sid_; }

        private:
            PSID sid_ = nullptr;
        };

        // The SID of the account this process runs as (TokenUser), or the
        // one new files get as their owner (TokenOwner - Administrators when
        // elevated), as an owned buffer.
        std::vector<BYTE> ProcessTokenSid(TOKEN_INFORMATION_CLASS which) {
            DWORD size = 0;
            GetTokenInformation(GetCurrentProcessToken(), which, nullptr, 0, &size);
            std::vector<BYTE> info(size);
            if (size == 0 || !GetTokenInformation(GetCurrentProcessToken(), which, info.data(), size, &size)) {
                throw HkdfGuardError(HKDFGUARD_ERR_INTERNAL_ERROR, "GetTokenInformation failed");
            }
            PSID sid = which == TokenOwner ? reinterpret_cast<const TOKEN_OWNER *>(info.data())->Owner
                                           : reinterpret_cast<const TOKEN_USER *>(info.data())->User.Sid;
            const auto *bytes = static_cast<const BYTE *>(sid);
            return {bytes, bytes + GetLengthSid(sid)};
        }

        // Whether `sid` is one of `sids`.
        bool ContainsSid(const std::vector<std::vector<BYTE>> &sids, PSID sid) {
            return std::ranges::any_of(sids, [sid](const std::vector<BYTE> &entry) {
                return EqualSid(sid, const_cast<BYTE *>(entry.data())) != FALSE;
            });
        }

        // The principals a key file and its folders may be owned by, and
        // the only ones that may hold the write-type rights above. Always
        // SYSTEM, BUILTIN\Administrators and TrustedInstaller
        // (Administrators because an elevated administrator's files are
        // owned by the group, not the user). Then, by security model (see
        // SecurityModel in policy.h):
        //
        //   Production: each direct member of a deployer group
        //     (HkdfGuardDeployers and the DeployerGroups policy) - see
        //     ResolveDeployerPrincipals. The account this process runs as is
        //     trusted only if it is such a member, so an application runner
        //     can't persist a key file its own service would accept. The
        //     deployer groups themselves are trusted for one thing only:
        //     creating files and folders in a folder below the drive root
        //     (kFolderCreateRights). Windows grants a group's ACE to every
        //     token holding the group, members of a nested group included,
        //     so a group may never own a key file or a folder above one, nor
        //     hold any right that could replace, rewrite or re-permission
        //     them. And a key file must carry a protected DACL, as `wrap`
        //     writes it, so it inherits nothing from its folder.
        //   Developer: the account this process runs as.
        //
        // OWNER RIGHTS is accepted in an ACE because it means "whoever owns
        // this", and the owner is checked separately. CREATOR OWNER and
        // CREATOR GROUP are accepted because outside an inherit-only ACE
        // they match nobody.
        class TrustedPrincipals {
        public:
            // Reads the security model (and, for Production, the deployer
            // groups) at construction. Throws HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID)
            // for an invalid SecurityModel value, and
            // HKDFGUARD_ERR_WIN_GROUP_INVALID for a bad DeployerGroups entry.
            //
            // `scope` KekAdmins (the delivery directory, delivery_store.h)
            // trusts only whoever may create KEKs: under Production no
            // deployer, under Developer this account as well. DeliveryState
            // (the delivery state directory, which deployers write) trusts
            // the deployer groups fully, as their own members.
            explicit TrustedPrincipals(TrustScope scope = TrustScope::KeyFiles)
                : model_(LoadSecurityModel()), scope_(scope) {
                switch (model_) {
                    case SecurityModel::Developer:
                        members_.push_back(ProcessTokenSid(TokenUser));
                        break;
                    case SecurityModel::Production:
                        if (scope_ != TrustScope::KekAdmins) {
                            DeployerPrincipals deployers = ResolveDeployerPrincipals(LoadDeployerGroupsPolicy());
                            members_ = std::move(deployers.members);
                            if (scope_ == TrustScope::DeliveryState) {
                                members_.insert(members_.end(), deployers.groups.begin(), deployers.groups.end());
                            } else {
                                groups_ = std::move(deployers.groups);
                            }
                        }
                        break;
                    default:
                        throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID, "invalid SecurityModel policy");
                }
            }

            [[nodiscard]] SecurityModel model() const { return model_; }

            bool MayOwn(PSID sid) const {
                if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
                    EqualSid(sid, trusted_installer_.get())) {
                    return true;
                }
                return ContainsSid(members_, sid);
            }

            bool MayWrite(PSID sid) const {
                return MayOwn(sid) || IsWellKnownSid(sid, WinCreatorOwnerRightsSid) ||
                       IsWellKnownSid(sid, WinCreatorOwnerSid) || IsWellKnownSid(sid, WinCreatorGroupSid);
            }

            // Whether `sid` is a deployer group, trusted only to create
            // entries in a folder below the drive root.
            bool IsCreateOnlyGroup(PSID sid) const { return ContainsSid(groups_, sid); }

            // Whether a key file must carry a protected DACL.
            [[nodiscard]] bool RequiresProtectedFileDacl() const {
                return model_ == SecurityModel::Production && scope_ == TrustScope::KeyFiles;
            }

            // Who, besides SYSTEM, Administrators and TrustedInstaller, is
            // trusted - for error messages, appended to that list.
            [[nodiscard]] const char *Others() const {
                if (model_ == SecurityModel::Developer) {
                    return " or this account";
                }
                switch (scope_) {
                    case TrustScope::KeyFiles:
                        return " or a direct member of a deployer group";
                    case TrustScope::DeliveryState:
                        return " or a deployer group or its member";
                    default:
                        return "";
                }
            }

        private:
            SecurityModel model_;
            TrustScope scope_;
            std::vector<std::vector<BYTE>> members_;
            std::vector<std::vector<BYTE>> groups_;
            TrustedInstallerSid trusted_installer_;
        };

        ACCESS_MASK ForbiddenRights(KeyFileObject object) {
            switch (object) {
                case KeyFileObject::File:
                    return kFileWriteRights;
                case KeyFileObject::Folder:
                    return kFolderRights;
                default:
                    return kDriveRootRights;
            }
        }

        // The owner/DACL test itself, on an already-fetched owner, DACL and
        // DACL protection. `what` names the object for the error message.
        void CheckOwnerAndDacl(PSID owner, PACL dacl, bool dacl_present, bool dacl_protected, KeyFileObject object,
                               const TrustedPrincipals &trusted, const char *what) {
            const ACCESS_MASK forbidden = ForbiddenRights(object);
            if (owner == nullptr || !trusted.MayOwn(owner)) {
                throw HkdfGuardError(
                    HKDFGUARD_ERR_FILE_UNTRUSTED,
                    (std::string(what) + " is not owned by SYSTEM, Administrators, TrustedInstaller" +
                     trusted.Others()).c_str());
            }
            if (!dacl_present || dacl == nullptr) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                     (std::string(what) + " has no DACL, so everyone has full access to it").c_str());
            }
            if (object == KeyFileObject::File && !dacl_protected && trusted.RequiresProtectedFileDacl()) {
                throw HkdfGuardError(
                    HKDFGUARD_ERR_FILE_UNTRUSTED,
                    (std::string(what) + " inherits permissions from its folder; under the production security model "
                                         "a key file must carry its own protected ACL, as wrap writes it").c_str());
            }
            const DaclWalkResult walk = WalkAllowAces(dacl, [&](PSID sid, ACCESS_MASK mask, BYTE) {
                const ACCESS_MASK granted = mask & forbidden;
                if (granted == 0 || trusted.MayWrite(sid)) {
                    return;
                }
                if (trusted.IsCreateOnlyGroup(sid)) {
                    if (object == KeyFileObject::Folder && (granted & ~kFolderCreateRights) == 0) {
                        return; // a deployer group creating entries in a key folder
                    }
                    throw HkdfGuardError(
                        HKDFGUARD_ERR_FILE_UNTRUSTED,
                        (std::string(what) +
                         (object == KeyFileObject::Folder
                              ? " grants a deployer group more than the right to create files and folders in it"
                              : " grants a deployer group write, delete or ownership rights") +
                         "; a group's rights reach the members of every group nested in it, so a deployer group may "
                         "only create entries in a key folder").c_str());
                }
                // Only create rights, perhaps with attribute rights - a
                // folder below the drive root that, like C:\ProgramData,
                // lets others add entries - gets its own message, so the fix
                // (remove those rights) is obvious. (On the file itself the
                // same bits are write access, reported as such.)
                const bool create_only = object == KeyFileObject::Folder && (granted & kFolderCreateRights) != 0 &&
                                         (granted & ~(kFolderCreateRights | kFolderAttributeRights)) == 0;
                throw HkdfGuardError(
                    HKDFGUARD_ERR_FILE_UNTRUSTED,
                    (std::string(what) +
                     (create_only
                          ? " lets an account other than SYSTEM, Administrators, TrustedInstaller"
                          : " grants write, delete or ownership rights to an account other than SYSTEM, "
                            "Administrators, TrustedInstaller") +
                     trusted.Others() + (create_only ? " create files or folders in it" : "")).c_str());
            });
            switch (walk) {
                case DaclWalkResult::Complete:
                    return;
                case DaclWalkResult::UnreadableAce:
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, (std::string(what) + ": GetAce failed").c_str());
                case DaclWalkResult::UnexpectedAce:
                    break;
            }
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                 (std::string(what) + " has an access-allowed ACE of an unexpected type").c_str());
        }

        // CheckOwnerAndDacl on an open handle's live security descriptor.
        void CheckHandleSecurity(HANDLE handle, KeyFileObject object, const TrustedPrincipals &trusted,
                                 const char *what) {
            PSID owner = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            DWORD rc = GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                       &owner, nullptr, &dacl, nullptr, &sd);
            if (rc != ERROR_SUCCESS) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, (std::string(what) + ": its security could not be read").c_str());
            }
            try {
                SECURITY_DESCRIPTOR_CONTROL control = 0;
                DWORD revision = 0;
                if (!GetSecurityDescriptorControl(sd, &control, &revision)) {
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                         (std::string(what) + ": its security could not be read").c_str());
                }
                // GetSecurityInfo reports a missing DACL and a NULL DACL
                // alike, as dacl == nullptr - both mean unrestricted access.
                CheckOwnerAndDacl(owner, dacl, true, (control & SE_DACL_PROTECTED) != 0, object, trusted, what);
            } catch (...) {
                LocalFree(sd);
                throw;
            }
            LocalFree(sd);
        }

        // UTF-16 -> UTF-8, for naming a folder in an error message only.
        std::string NarrowForMessage(const std::wstring &wide) {
            int len = WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), nullptr, 0,
                                          nullptr, nullptr);
            if (len <= 0) {
                return "(unprintable path)";
            }
            std::string narrow(static_cast<size_t>(len), '\0');
            WideCharToMultiByte(CP_UTF8, 0, wide.c_str(), static_cast<int>(wide.size()), narrow.data(), len, nullptr,
                                nullptr);
            return narrow;
        }

        // Every folder above the key file, from its own folder up to the
        // drive root, must pass the same owner test. The folders below the
        // drive root - the key file's own folder included - must grant
        // nobody else kFolderRights: no one else may rename a file of their
        // choosing over the key, move the key's folder out of the way and
        // one of their own into its place, or even create entries there.
        // The drive root itself (chain.handles[0]) is held to
        // kDriveRootRights only: a trusted owner, and no one else may
        // rename or delete what is directly beneath it, but creating new
        // folders there - which a default C:\ allows every authenticated
        // user - is permitted. A key file directly in the drive root gets
        // the drive-root treatment for its folder.
        //
        // Checked on the handles the walk opened each folder through
        // (already confirmed real folders, not reparse points), so it is the
        // folders actually traversed that are judged - nothing is looked up
        // by name again.
        void CheckFolderChain(const hkdfguard_nofollow::FolderChain &chain, const TrustedPrincipals &trusted) {
            for (size_t i = 0; i < chain.handles.size(); ++i) {
                const bool drive_root = i == 0;
                const std::string what = (drive_root ? "the drive root (" : "a folder in the path (") +
                                         NarrowForMessage(chain.paths[i]) + ")";
                CheckHandleSecurity(chain.handles[i].get(), drive_root ? KeyFileObject::DriveRoot : KeyFileObject::Folder,
                                    trusted, what.c_str());
            }
        }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
        std::optional<bool> g_test_removable_media;
#endif

        // Refuses a key file on removable or optical media (see
        // IsRemovableOrOpticalVolume), asked of the walk's handle on the
        // drive root: an NTFS volume prepared on another machine can carry
        // any owner and ACL, SYSTEM and Administrators included.
        void RequireFixedMedia(const hkdfguard_nofollow::FolderChain &chain) {
            bool removable = false;
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
            if (g_test_removable_media.has_value()) {
                removable = *g_test_removable_media;
            } else
#endif
            if (!hkdfguard_nofollow::IsRemovableOrOpticalVolume(chain.handles.front().get(), removable)) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, "the drive's media type could not be read");
            }
            if (removable) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                     "the path is on removable or optical media, which another machine could have "
                                     "prepared with any owner and permissions");
            }
        }

        // MARK: Plaintext keys written as text

        // Longest text form of a DEK recognised, surrounding whitespace
        // included. Every length up to it is below a payload's, so no
        // payload can be mistaken for one.
        constexpr size_t kMaxPlaintextTextLen = 96;
        // Longest raw DEK recognised: 32 bytes and a CRLF line ending.
        constexpr size_t kMaxPlaintextRawLen = HKDFGUARD_DEK_LEN + 2;
        static_assert(kMaxPlaintextTextLen < kTotalLen && HKDFGUARD_DEK_LEN < kTotalLen,
                      "plaintext detection must never be able to refuse a real payload");
        static_assert(kMaxPlaintextRawLen < kMaxPlaintextTextLen && kMaxPlaintextRawLen < kTotalLen,
                      "a raw DEK with its line ending must be read, and never be a real payload");

        // Branch-free byte classification for LooksLikePlaintextDek: the
        // helpers shared with base64_strict.cpp (ct_classify.h), plus two
        // classes only the plaintext detector needs.
        using ct::CtBase64;
        using ct::CtEq;
        using ct::CtInRange;
        using ct::CtSelect;

        // ASCII whitespace: space, tab, LF, form feed, CR.
        uint32_t CtIsWhitespace(uint32_t c) {
            return CtEq(c, ' ') | CtEq(c, '\t') | CtEq(c, '\n') | CtEq(c, '\f') | CtEq(c, '\r');
        }

        uint32_t CtIsHex(uint32_t c) {
            return CtInRange(c, '0', '9') | CtInRange(c, 'a', 'f') | CtInRange(c, 'A', 'F');
        }

        // 32 raw bytes, optionally followed by one line ending (LF or CRLF),
        // or 32 bytes written as text: hex (either case, 64 digits) or
        // base64 (standard or URL-safe, with or without its one '=' of
        // padding - the CLI's own DEK input is standard, padded),
        // with any leading or trailing whitespace an editor or `echo` adds.
        // Every one of these is too short to be a payload anyway;
        // recognising them is what turns "wrong file" into "this key is
        // exposed". The line ending after raw bytes (`echo`, an editor,
        // `> file`) is decided by the total length and the trailing bytes
        // alone, never by trimming: the key's own last bytes may be
        // whitespace values. The 32 key bytes themselves are not examined.
        //
        // Constant-time in the contents: the only
        // branches are on the length, which the file's size already gives
        // away. Every byte is visited twice (once to find the text between
        // the surrounding whitespace, once to test it against all three
        // alphabets at once) and every decision is mask arithmetic, so how
        // long this takes says nothing about where in a would-be key the
        // first non-matching byte sits. Nothing is decoded, so the key is
        // never reassembled. Base64 is 43 characters, or 44 ending in '=',
        // all in one alphabet, whose last character's 2 unused bits are
        // zero - the canonical encoding of 32 bytes.
        bool LooksLikePlaintextDek(const uint8_t *bytes, size_t len) {
            if (len == HKDFGUARD_DEK_LEN) {
                return true;
            }
            if (len > kMaxPlaintextTextLen) {
                return false;
            }
            const uint32_t n = static_cast<uint32_t>(len);

            // 32 raw bytes and one line ending: 33 ending LF, or 34 ending
            // CR LF. The branch is on the length; the bytes are compared
            // without one.
            uint32_t raw_line_end = 0;
            if (len == HKDFGUARD_DEK_LEN + 1) {
                raw_line_end = CtEq(bytes[HKDFGUARD_DEK_LEN], 0x0A);
            } else if (len == kMaxPlaintextRawLen) {
                raw_line_end = CtEq(bytes[HKDFGUARD_DEK_LEN], 0x0D) & CtEq(bytes[HKDFGUARD_DEK_LEN + 1], 0x0A);
            }

            // Pass 1: the first and last non-whitespace positions.
            uint32_t seen = 0, start = 0, end = 0;
            for (uint32_t i = 0; i < n; ++i) {
                uint32_t text = CtIsWhitespace(bytes[i]) ^ 1u;
                start = CtSelect(text & (seen ^ 1u), i, start);
                end = CtSelect(text, i, end);
                seen |= text;
            }
            const uint32_t text_len = (end - start + 1u) & (0u - seen);

            // Pass 2: every byte between them against every alphabet, plus
            // the values of the last two (the last may be the '=' of padding).
            uint32_t hex_ok = 1, std_ok = 1, url_ok = 1, padded = 0;
            uint32_t std_last = 0, std_prev = 0, url_last = 0, url_prev = 0;
            for (uint32_t i = 0; i < n; ++i) {
                const uint32_t c = bytes[i];
                const uint32_t outside = (CtInRange(i, start, end) & seen) ^ 1u;
                const uint32_t is_end = CtEq(i, end);
                const uint32_t is_prev = CtEq(i + 1u, end);
                const uint32_t pad = is_end & CtEq(c, '=');
                uint32_t std_value = 0, url_value = 0;
                const uint32_t std_member = CtBase64(c, '+', '/', std_value);
                const uint32_t url_member = CtBase64(c, '-', '_', url_value);
                hex_ok &= CtIsHex(c) | outside;
                std_ok &= std_member | pad | outside;
                url_ok &= url_member | pad | outside;
                padded |= pad;
                std_last = CtSelect(is_end, std_value, std_last);
                std_prev = CtSelect(is_prev, std_value, std_prev);
                url_last = CtSelect(is_end, url_value, url_last);
                url_prev = CtSelect(is_prev, url_value, url_prev);
            }

            // 43 data characters carry 258 bits: the last one's low 2 must be 0.
            const uint32_t shape = (CtEq(text_len, 43) & (padded ^ 1u)) | (CtEq(text_len, 44) & padded);
            const uint32_t std_canonical = CtEq(CtSelect(padded, std_prev, std_last) & 3u, 0);
            const uint32_t url_canonical = CtEq(CtSelect(padded, url_prev, url_last) & 3u, 0);
            const uint32_t hex = hex_ok & CtEq(text_len, 2 * HKDFGUARD_DEK_LEN);
            const uint32_t base64 = shape & ((std_ok & std_canonical) | (url_ok & url_canonical));
            return ((seen & (hex | base64)) | raw_line_end) == 1u;
        }

        // Reads a file already known to be no longer than
        // kMaxPlaintextTextLen into a buffer that's wiped afterwards, and
        // reports whether it holds a DEK as text. Nothing read here is ever
        // copied to the caller. A read error is FILE_IO, not "too short":
        // an account that can read the file could otherwise hide a plaintext
        // DEK from the check (and from event 2006) by holding a byte-range
        // lock on it.
        bool SmallFileLooksLikePlaintextDek(HANDLE file) {
            SecureBuffer<kMaxPlaintextTextLen + 1> contents;
            DWORD total = 0;
            while (total < contents.size()) {
                DWORD got = 0;
                if (!ReadFile(file, contents.data() + total, static_cast<DWORD>(contents.size() - total), &got, nullptr)) {
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO,
                                         "a short key file could not be read to check whether it holds a plaintext DEK");
                }
                if (got == 0) {
                    break;
                }
                total += got;
            }
            return LooksLikePlaintextDek(contents.data(), total);
        }
    } // namespace

    void CheckKeyFileSecurity(PSECURITY_DESCRIPTOR sd, KeyFileObject object) {
        PSID owner = nullptr;
        BOOL owner_defaulted = FALSE;
        PACL dacl = nullptr;
        BOOL dacl_present = FALSE;
        BOOL dacl_defaulted = FALSE;
        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD revision = 0;
        if (!GetSecurityDescriptorOwner(sd, &owner, &owner_defaulted) ||
            !GetSecurityDescriptorDacl(sd, &dacl_present, &dacl, &dacl_defaulted) ||
            !GetSecurityDescriptorControl(sd, &control, &revision)) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, "security descriptor could not be read");
        }
        TrustedPrincipals trusted;
        const char *what = object == KeyFileObject::File     ? "the file"
                           : object == KeyFileObject::Folder ? "a folder in the path"
                                                             : "the drive root";
        CheckOwnerAndDacl(owner, dacl, dacl_present != FALSE, (control & SE_DACL_PROTECTED) != 0, object, trusted,
                          what);
    }

    void CheckObjectTrust(HANDLE handle, KeyFileObject object, TrustScope scope, const std::string &what) {
        const TrustedPrincipals trusted(scope);
        CheckHandleSecurity(handle, object, trusted, what.c_str());
    }

    void CheckFolderChainTrust(const hkdfguard_nofollow::FolderChain &chain, TrustScope scope) {
        RequireFixedMedia(chain);
        const TrustedPrincipals trusted(scope);
        CheckFolderChain(chain, trusted);
    }

    void CheckKeyFileMedia(const hkdfguard_nofollow::FolderChain &chain) {
        RequireFixedMedia(chain);
    }

    std::optional<std::wstring> KeyFileOutsideRoots(const hkdfguard_nofollow::FolderChain &chain) {
        const std::optional<std::vector<std::wstring>> roots = LoadKeyFileRootsPolicy();
        if (!roots.has_value()) {
            throw HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID,
                                 "KeyRootPaths is not a valid list of key file folders");
        }
        // Folder by folder: every folder the walk opened, from the drive
        // root down to the file's own, is a whole path, so "C:\keys" never
        // matches "C:\keys-old". The file itself is not among them, so a
        // root is never a key file.
        for (const std::wstring &folder : chain.paths) {
            for (const std::wstring &root : *roots) {
                if (CompareStringOrdinal(folder.c_str(), -1, root.c_str(), -1, TRUE) == CSTR_EQUAL) {
                    return std::nullopt;
                }
            }
        }
        std::wstring text;
        for (const std::wstring &root : *roots) {
            text += (text.empty() ? L"" : L"; ") + root;
        }
        return text;
    }

    bool IsTrustedPrincipal(PSID sid, TrustScope scope) {
        return TrustedPrincipals(scope).MayOwn(sid);
    }

    KeyFilePrincipalTrust KeyFilePrincipalTrustOf(PSID sid) {
        const TrustedPrincipals trusted;
        if (trusted.MayOwn(sid)) {
            return KeyFilePrincipalTrust::Trusted;
        }
        return trusted.IsCreateOnlyGroup(sid) ? KeyFilePrincipalTrust::CreateInFolders : KeyFilePrincipalTrust::None;
    }

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    void SetTestRemovableMediaOverride(std::optional<bool> removable) {
        g_test_removable_media = removable;
    }
#endif

    SecurityModel CallerMayWriteKeyFiles(bool &may_write) {
        TrustedPrincipals trusted;
        std::vector<BYTE> owner = ProcessTokenSid(TokenOwner);
        may_write = trusted.MayOwn(owner.data());
        return trusted.model();
    }

    bool LooksLikePlaintextKeyForTest(const uint8_t *bytes, size_t len) {
        return LooksLikePlaintextDek(bytes, len);
    }

    std::wstring KeyFilePathToWide(const char *path) {
        return PathToWide(path);
    }

    size_t CheckKeyFilePath(const char *path) {
        int wide_len = 0;
        return CheckPath(path, wide_len);
    }

    // Reads exactly kTotalLen bytes of a wrapped-key file into `out` and
    // validates them - see hkdfguard_open_file in hkdfguard.h for the
    // contract. Throws HkdfGuardError on every failure; the caller zeroes
    // `out`.
    void ReadWrappedKeyFile(const char *path, uint8_t *out, FILE_ID_INFO *file_id) {
        ReadWrappedKeyFile(PathToWide(path), out, file_id);
    }

    bool IsRelativeKeyFilePath(std::string_view path) noexcept {
        const auto sep = [](char c) { return c == '\\' || c == '/'; };
        if (path.size() >= 2 && sep(path[0]) && sep(path[1])) {
            return false; // \\server\share, \\?\..., \\.\...
        }
        const bool letter = path.size() >= 3 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'));
        return !letter || path[1] != ':' || !sep(path[2]); // not X:\...
    }

    RelativeKeyFilePath ResolveRelativeKeyFilePath(const std::wstring &relative) {
        // One handle on the working directory: its identity and its name
        // both come from it, so a directory change racing this call cannot
        // pair one directory's identity with another's name. Opened without
        // following a reparse point, with no access beyond its attributes,
        // and shared every way, so nothing anyone else does is blocked.
        HANDLE dir = CreateFileW(L".", FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                       nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                                       nullptr);
        if (dir == INVALID_HANDLE_VALUE) {
            throw HkdfGuardError(FileOpenErrorCode(GetLastError()), "opening the working directory failed");
        }
        RelativeKeyFilePath result;
        std::wstring dir_path;
        try {
            FILE_ID_INFO id{};
            if (!GetFileInformationByHandleEx(dir, FileIdInfo, &id, sizeof(id))) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "reading the working directory's identity failed");
            }
            static_assert(sizeof(id.VolumeSerialNumber) + sizeof(id.FileId) == sizeof(result.directory));
            std::memcpy(result.directory.data(), &id.VolumeSerialNumber, sizeof(id.VolumeSerialNumber));
            std::memcpy(result.directory.data() + sizeof(id.VolumeSerialNumber), &id.FileId, sizeof(id.FileId));

            // The name the directory was opened by, links not resolved
            // further: the walk in ReadWrappedKeyFile judges every folder in
            // it, as it would have judged the same path spelled in full.
            DWORD needed = GetFinalPathNameByHandleW(dir, nullptr, 0, FILE_NAME_OPENED | VOLUME_NAME_DOS);
            for (int attempt = 0; needed != 0 && attempt < 2; ++attempt) {
                dir_path.assign(needed, L'\0');
                const DWORD written =
                    GetFinalPathNameByHandleW(dir, dir_path.data(), needed, FILE_NAME_OPENED | VOLUME_NAME_DOS);
                if (written != 0 && written < needed) {
                    dir_path.resize(written);
                    needed = 0;
                    break;
                }
                needed = written;
            }
            if (needed != 0 || dir_path.empty()) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "reading the working directory's path failed");
            }
        } catch (...) {
            CloseHandle(dir);
            throw;
        }
        CloseHandle(dir);
        dir_path = StripExtendedPrefix(std::move(dir_path));
        while (dir_path.size() > 3 && (dir_path.back() == L'\\' || dir_path.back() == L'/')) {
            dir_path.pop_back(); // "C:\" keeps its separator; "C:\keys\" loses it
        }

        // Combined with the text as GetFullPathName would have combined it
        // with the same directory, so a relative path names what it always
        // named. Only a directory on a drive letter can anchor a rooted or
        // drive-relative path; anywhere else (a share), the read refuses the
        // result as not on a local drive.
        const auto sep = [](wchar_t c) { return c == L'\\' || c == L'/'; };
        const bool on_drive = dir_path.size() >= 2 && dir_path[1] == L':';
        std::wstring combined;
        if (!relative.empty() && sep(relative[0])) {
            // "\keys\app.key": the root of the directory's drive.
            if (!on_drive) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, "path is not on a local drive");
            }
            combined = dir_path.substr(0, 2) + relative;
        } else if (relative.size() >= 2 && relative[1] == L':') {
            // "X:keys\app.key": relative to drive X's own directory, which
            // is the working directory only when X is its drive. Another
            // drive's directory has no identity to key a session on (spec
            // 5.1), so it is refused rather than read.
            if (!on_drive || CompareStringOrdinal(dir_path.c_str(), 1, relative.c_str(), 1, TRUE) != CSTR_EQUAL) {
                throw HkdfGuardError(HKDFGUARD_ERR_INVALID_ARGUMENT,
                                     "a drive-relative path must name the working directory's drive");
            }
            combined = dir_path;
            if (relative.size() > 2) {
                if (!sep(combined.back())) {
                    combined += L'\\';
                }
                combined.append(relative, 2);
            }
        } else {
            combined = dir_path;
            if (!sep(combined.back())) {
                combined += L'\\';
            }
            combined += relative;
        }
        result.full = ExpectedFullPath(combined); // ".." and "." collapsed; nothing else read
        return result;
    }

    namespace {
    // Both kinds of file: a wrapped DEK's, or with `secret` a wrapped
    // secret's, which differ in their size, in what a short file may be and
    // in the parser that has the last word.
    void ReadPayloadFile(const std::wstring &wide_path, bool secret, uint8_t *out, FILE_ID_INFO *file_id) {
        const size_t payload_len = secret ? kSecretTotalLen : kTotalLen;
        std::wstring expected = StripExtendedPrefix(ExpectedFullPath(wide_path));
        RequireLocalDrivePath(expected);

        // Walk to the file's folder one component at a time, each opened
        // relative to the one above it and refused if it is a reparse point
        // - so no junction or directory symbolic link is ever followed, and
        // in particular none pointing at \\server\share: nothing is opened
        // on another machine, so no credentials are offered to one. See
        // no_follow_open.h.
        hkdfguard_nofollow::FolderChain chain;
        hkdfguard_nofollow::Error walk;
        if (!hkdfguard_nofollow::OpenFolderChain(expected, chain, walk)) {
            switch (walk.failure) {
                case hkdfguard_nofollow::Failure::NotLocalDrive:
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, "path is not on a local drive");
                case hkdfguard_nofollow::Failure::ReparsePoint:
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                         "a folder in the path is a symbolic link, junction or other reparse point");
                case hkdfguard_nofollow::Failure::NotADirectory:
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_NOT_FOUND, "a component of the path is a file, not a folder");
                case hkdfguard_nofollow::Failure::OpenFailed:
                    // A folder that doesn't exist is "not found"; one that
                    // can't be opened to read its security can't be vouched
                    // for.
                    if (FileOpenErrorCode(walk.win32) == HKDFGUARD_ERR_FILE_NOT_FOUND) {
                        throw HkdfGuardError(HKDFGUARD_ERR_FILE_NOT_FOUND, "a folder in the path does not exist");
                    }
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                         "a folder in the path could not be opened to check its security");
                default:
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                         "the path names an alternate data stream or has an empty component");
            }
        }

        // Short names in the folders: the walk followed no link, so the
        // deepest folder's canonical path differs from the spelled one only
        // if some folder was spelled with its 8.3 short name ("PROGRA~1"),
        // which GetFinalPathNameByHandle expands. Checked before the file is
        // opened, so "C:\PROGRA~1\missing.key" is refused as a short name
        // rather than reported as merely not found. Asked of a local handle,
        // so nothing leaves the machine.
        if (CompareStringOrdinal(FinalPathOfHandle(chain.parent()).c_str(), -1, chain.parentPath().c_str(), -1,
                                 TRUE) != CSTR_EQUAL) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                 "a folder in the path is not named as Windows names it: an 8.3 short name, or a "
                                 "drive letter that leads somewhere else");
        }

        // Removable and optical media are refused, before the file is opened.
        RequireFixedMedia(chain);

        // Only under a folder the policy allows key files in (KeyRootPaths;
        // the counterpart of Linux's key_files.roots). Decided on the walked
        // chain - no folder in it a link, the deepest just checked against
        // Windows' own name for it - and before the file is opened, so
        // nothing outside the roots is opened, not even to see what it is.
        // An allow list on top of the trust checks, never instead of them:
        // a folder someone else could change is FILE_UNTRUSTED wherever it
        // is, so a root listed by mistake admits nothing untrusted. And a
        // missing file is missing, wherever it would have been - asked of
        // the file system's attributes, which opens nothing of the file's.
        if (KeyFileOutsideRoots(chain).has_value()) {
            const TrustedPrincipals outside_trust;
            CheckFolderChain(chain, outside_trust);
            WIN32_FILE_ATTRIBUTE_DATA attributes{};
            const std::wstring query = L"\\\\?\\" + expected;
            if (!GetFileAttributesExW(query.c_str(), GetFileExInfoStandard, &attributes)) {
                const DWORD error = GetLastError();
                if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
                    throw HkdfGuardError(HKDFGUARD_ERR_FILE_NOT_FOUND, "opening the file failed");
                }
            }
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS,
                                 "the file is not under a folder the policy allows key files in (KeyRootPaths)");
        }

        // The file itself, relative to its folder. FILE_SHARE_READ only:
        // while this handle is open nobody can write the file, and if a
        // writer already has it open this fails with a sharing violation
        // instead of reading a half-written payload. FILE_OPEN_REPARSE_POINT
        // (always added by OpenRelative): a symbolic link here opens as the
        // link itself, so the reparse check below sees it.
        //
        // Anyone who can read the file can also hold it open without
        // sharing, or hold an oplock on it, and so deny this open: a denial
        // of service by a reader, never a substitution, since every check
        // below is made on this handle. FILE_COMPLETE_IF_OPLOCKED turns an
        // oplock break the holder never acknowledges into a refusal rather
        // than a wait that lasts as long as they like, and a sharing
        // violation is retried briefly, for a backup or scanning tool that
        // has the file open for a moment.
        hkdfguard_nofollow::Handle file_handle;
        DWORD open_error = 0;
        constexpr int kSharingRetries = 3;
        constexpr auto kSharingRetryDelay = std::chrono::milliseconds(50);
        for (int attempt = 0;; ++attempt) {
            if (hkdfguard_nofollow::OpenRelative(chain.parent(), chain.leaf, GENERIC_READ, FILE_SHARE_READ, FILE_OPEN,
                                                 FILE_SEQUENTIAL_ONLY | FILE_COMPLETE_IF_OPLOCKED, nullptr,
                                                 file_handle, open_error)) {
                break;
            }
            if (open_error != ERROR_SHARING_VIOLATION || attempt == kSharingRetries) {
                throw HkdfGuardError(FileOpenErrorCode(open_error),
                                     open_error == ERROR_SHARING_VIOLATION
                                         ? "opening the file failed: another process holds it open without sharing "
                                           "it, or holds an oplock on it"
                                         : "opening the file failed");
            }
            std::this_thread::sleep_for(kSharingRetryDelay);
        }
        HANDLE file = file_handle.get();

        // Only a regular on-disk file. A pipe, console or other device is
        // refused before any ReadFile, since reading one could block
        // indefinitely or return arbitrary data.
        if (GetFileType(file) != FILE_TYPE_DISK) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "path is not a regular file");
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(file, &info)) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "GetFileInformationByHandle failed");
        }
        // The object at the path itself must not be a link (or any other
        // reparse point - dedup'd and cloud placeholder files included, since
        // their real contents aren't what this handle would read).
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, "path is a symbolic link or other reparse point");
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "path is a directory");
        }
        // Nor may it have a second name. A hard link is not a reparse point,
        // and GetFinalPathNameByHandle reports the name the handle was opened
        // by, so neither the walk nor the roots check can see one: a link
        // made inside a key root to a key file kept elsewhere on the volume -
        // an old one, or one outside KeyRootPaths - would be judged by that
        // file's own, trusted security and read as if it lived here
        // (remediation KEY-9). A key file never legitimately has two names,
        // and the CLI refuses to write over one that does.
        if (info.nNumberOfLinks != 1) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED, "path has more than one name (a hard link)");
        }
        // And the file's own name. Short names are refused rather than
        // accepted: they are a second, auto-generated name for the same file,
        // and a check that matches one spelling can miss the other.
        // Case-insensitive, like the file system.
        std::wstring actual = FinalPathOfHandle(file);
        if (CompareStringOrdinal(actual.c_str(), -1, expected.c_str(), -1, TRUE) != CSTR_EQUAL) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED,
                                 "the path is not the file's name as Windows names it: an 8.3 short name, a "
                                 "trailing separator, or a drive letter that leads somewhere else");
        }

        // Who could have written what is about to be read. A wrapped DEK is
        // ciphertext, so reading it gains nothing - but *replacing* it does:
        // anyone who can write the file, or put another one in its place,
        // and can also wrap under the service's KEK could plant a DEK they
        // know, and unwrap would accept it as genuine. So the file and every
        // folder above it must be owned by SYSTEM, Administrators,
        // TrustedInstaller or a principal the security model trusts, and
        // grant nobody else write, delete or ownership rights - nor, on the
        // folders below the drive root, the right to create entries (see
        // kFileWriteRights, kFolderRights and kDriveRootRights). Checked on
        // the open handle, after the path checks above, so it's the file
        // actually read that is judged. (The OS refusing the open itself is
        // reported as HKDFGUARD_ERR_FILE_ACCESS_DENIED, above.) Who counts
        // as trusted depends on the security model - see TrustedPrincipals;
        // developer mode is announced in the event log.
        TrustedPrincipals trusted;
        if (trusted.model() == SecurityModel::Developer) {
            LogDeveloperModeKeyFile();
        }
        CheckHandleSecurity(file, KeyFileObject::File, trusted, "the file");
        CheckFolderChain(chain, trusted);

        // Decided on the size first. A DEK-sized file is never read at all:
        // if it really is a plaintext key, it never enters this process's
        // memory. A file too short to be a payload but short enough to be a
        // DEK written as text (hex or base64), or raw with a line ending, is
        // read into a wiped buffer to tell which; its bytes are never copied
        // to the caller.
        LARGE_INTEGER size_field{};
        if (!GetFileSizeEx(file, &size_field)) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "GetFileSizeEx failed");
        }
        const auto size = std::bit_cast<LONGLONG>(size_field); // the whole union, not one member
        if (!secret && size == HKDFGUARD_DEK_LEN) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_PLAINTEXT_KEY, "file is the size of a plaintext DEK");
        }
        if (std::cmp_less(size, payload_len)) {
            if (!secret && std::cmp_less_equal(size, kMaxPlaintextTextLen) &&
                SmallFileLooksLikePlaintextDek(file)) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_PLAINTEXT_KEY, "file holds a DEK as text, or raw with a line ending");
            }
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_TOO_SHORT, "file is shorter than a wrapped payload");
        }
        if (std::cmp_greater(size, payload_len)) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_TOO_LONG, "file is longer than a wrapped payload");
        }

        // ReadFile may return fewer bytes than asked for, so loop until the
        // payload is complete or the file runs out.
        DWORD total = 0;
        while (total < payload_len) {
            DWORD got = 0;
            if (!ReadFile(file, out + total, static_cast<DWORD>(payload_len - total), &got, nullptr)) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "ReadFile failed");
            }
            if (got == 0) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_TOO_SHORT, "file ended before a full wrapped payload");
            }
            total += got;
        }
        // The size was checked above and nobody can write while this handle
        // is open, so this should always hit end of file - confirmed rather
        // than assumed, so "exactly payload_len bytes" is a fact about what was
        // read, not just about what GetFileSizeEx reported.
        uint8_t extra = 0;
        DWORD got_extra = 0;
        if (!ReadFile(file, &extra, 1, &got_extra, nullptr)) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_IO, "ReadFile failed");
        }
        if (got_extra != 0) {
            throw HkdfGuardError(HKDFGUARD_ERR_FILE_TOO_LONG, "file is longer than a wrapped payload");
        }

        // The structural checks hkdfguard_unwrap_dek makes before it touches
        // a KEK: version, provider type, reserved bytes, KeyId. (The salt
        // has no structure - any 32 bytes are a valid salt - so there is
        // nothing more to check without the KEK.) Called directly, those
        // throw the payload codes (HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED for an
        // unknown version, HKDFGUARD_ERR_PAYLOAD_MALFORMED for everything
        // else). Here they are re-thrown as HKDFGUARD_ERR_FILE_MALFORMED:
        // what this call reports is a verdict on the *file* - it is the
        // right size but doesn't hold a valid wrapped key - the same code
        // other platforms' builds of this ABI report for a malformed key
        // file, unknown version included.
        try {
            if (secret) {
                ParseWrappedSecret(out, static_cast<int32_t>(payload_len));
            } else {
                ParseWrappedDek(out, static_cast<int32_t>(payload_len));
            }
        } catch (const HkdfGuardError &e) {
            if (e.code() == HKDFGUARD_ERR_PAYLOAD_MALFORMED || e.code() == HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED) {
                throw HkdfGuardError(HKDFGUARD_ERR_FILE_MALFORMED, e.what());
            }
            throw;
        }

        // The file's identity, for an encrypt/decrypt session's change
        // detection (docs/specs/aead-sessions-v1.md section 5.2 step 3.7):
        // from this handle, the one the payload was read through, so it
        // names exactly the file whose bytes are in `out`. FileIdInfo gives
        // the 128-bit ID ReFS needs; a file system that doesn't answer it
        // gets the 64-bit index from GetFileInformationByHandle above,
        // which is unique there.
        if (file_id != nullptr) {
            FILE_ID_INFO id{};
            if (GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id))) {
                *file_id = id;
            } else {
                *file_id = FILE_ID_INFO{};
                file_id->VolumeSerialNumber = info.dwVolumeSerialNumber;
                const DWORD index[2] = {info.nFileIndexLow, info.nFileIndexHigh};
                static_assert(sizeof(index) <= sizeof(file_id->FileId.Identifier));
                std::memcpy(file_id->FileId.Identifier, index, sizeof(index));
            }
        }
    }
    } // namespace

    void ReadWrappedKeyFile(const std::wstring &path, uint8_t *out, FILE_ID_INFO *file_id) {
        ReadPayloadFile(path, false, out, file_id);
    }

    void ReadWrappedSecretFile(const char *path, uint8_t *out) {
        ReadPayloadFile(PathToWide(path), true, out, nullptr);
    }

} // namespace hkdfguard

// The marker tests/test_no_seams.ps1 and Build-Dist.ps1 look for.
#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
#include "test_seam_marker.h"
HKDFGUARD_TEST_SEAM_MARKER(key_file)
#endif
