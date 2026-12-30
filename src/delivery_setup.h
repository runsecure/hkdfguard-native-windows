#pragma once

// Setting up the delivery directory and its replay state directory, as
// `hkdfguard setup-delivery-dirs` does for the installer (INST-1 in
// docs/agents/security-review-2026-12-remediation.md;
// docs/specs/dek-delivery-v1-windows.md section 7).
//
// The installer runs this as LocalSystem, on every install, upgrade and
// repair, on folders a deployer can write into. So nothing is done by
// path: the path to the delivery directory is walked one folder at a time
// without following a link (no_follow_open.h), the two folders are opened
// by handle as themselves, and a folder that is a junction, symbolic link
// or other reparse point is refused with nothing changed. Each folder's
// owner and complete, protected DACL are then set on its handle, which
// never touches anything inside it.
//
// Deployers get no write-type right on the state folder itself beyond
// adding files (FILE_ADD_FILE): no FILE_WRITE_ATTRIBUTES, no DELETE, no
// subfolders. FILE_ADD_FILE is FILE_WRITE_DATA, which is enough to make an
// *empty* folder a mount point (FSCTL_SET_REPARSE_POINT), so the state
// folder always holds a sentinel file that only SYSTEM and Administrators
// can remove: NTFS refuses to make a folder that isn't empty a mount point.

#include <windows.h>

#include <string>
#include <vector>

namespace hkdfguard::delivery {

    // The sentinel in the state directory. Never a service's file: those
    // are <service>.state and <service>.lock.
    inline constexpr wchar_t kStateSentinelName[] = L".sentinel";

    // The owner and DACL setup gives each object, as SDDL. `deployers` is
    // the HkdfGuardDeployers group's SID string.
    //   delivery directory: owner Administrators; SYSTEM and Administrators
    //     full control, deployers read, all inherited by what is created in
    //     it; protected.
    //   state directory: owner Administrators; SYSTEM and Administrators
    //     full control, inherited; deployers list, traverse, read and add
    //     files on the folder itself only, and Modify, inherit-only, on the
    //     files they add; protected.
    //   sentinel: owner Administrators; SYSTEM and Administrators full
    //     control; protected.
    std::wstring DeliveryDirSddl(const std::wstring &deployers);
    std::wstring StateDirSddl(const std::wstring &deployers);
    std::wstring StateSentinelSddl();

    // The key folder's: owner Administrators; SYSTEM and Administrators full
    // control and Users read, all inherited; `deployers` read, and create
    // files and folders, inherited by folders only (key files carry their own
    // access list); protected. An empty `deployers` gets no entry.
    std::wstring KeyDirSddl(const std::wstring &deployers);

    // Creates the key folder `dir`, with KeyDirSddl's owner and permissions
    // from the moment it exists. Never adopts one that is already there,
    // however right it looks: whoever made it may still hold a handle that
    // can change its permissions, or have left files in it. The folder above
    // must exist and pass the check the library makes of a folder above a key
    // file. `deployers`: the HkdfGuardDeployers group's SID, or null; it is
    // granted only under the production security model, the only one that
    // trusts a deployer group in a key folder.
    // Throws HkdfGuardError as SetUpDeliveryDirs does, and FILE_UNTRUSTED if
    // `dir` exists.
    void CreateKeyDir(const std::wstring &dir, PSID deployers);

    // Creates `key_dir` and `key_dir`\state if they are missing, and sets
    // each one's owner and DACL to the above; creates the sentinel if it is
    // missing. Changes nothing else: not the folders above, not the files
    // in either folder (the library checks each of those itself when it
    // opens it). `deployers` is the HkdfGuardDeployers group's SID. Returns
    // one line per object, saying what was done. Throws HkdfGuardError:
    //   FILE_UNTRUSTED: a folder on the way to `key_dir`, `key_dir` itself
    //     or its state folder is a reparse point or not a folder; a folder
    //     above `key_dir` fails the check the library makes of it (the KEK
    //     administrators' rule) or is on removable media; `key_dir` or its
    //     state folder belongs to an account other than SYSTEM,
    //     Administrators, TrustedInstaller or the caller, so that account
    //     made it and may hold a handle to it that outlives any new
    //     permissions; or the sentinel is present and is not one setup made.
    //     Nothing is changed.
    //   FILE_ACCESS_DENIED: the caller is not SYSTEM or an elevated
    //     administrator.
    //   PROVIDER_ERROR: anything else.
    std::vector<std::string> SetUpDeliveryDirs(const std::wstring &key_dir, PSID deployers);

    // Whether the owner and DACL of the object open as `handle` (with
    // READ_CONTROL) are exactly `sddl`'s: the same owner, a protected DACL,
    // and the same ACEs, order aside. If not, `why` says how they differ.
    bool SecurityIs(HANDLE handle, const std::wstring &sddl, std::string &why);

} // namespace hkdfguard::delivery
