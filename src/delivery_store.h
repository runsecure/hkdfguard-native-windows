#pragma once

// The delivery directory and its files (docs/specs/dek-delivery-v1.md
// section 5; docs/specs/dek-delivery-v1-windows.md section 5):
//
//   <key_dir>\                     SYSTEM, Administrators: full; HkdfGuardDeployers: read
//   <key_dir>\.lock                the key-management lock (SYSTEM, Administrators only)
//   <key_dir>\<service>.dk         current delivery key
//   <key_dir>\<service>.dk-prev    previous delivery key, after a rotation
//   <key_dir>\state\               SYSTEM, Administrators: full; HkdfGuardDeployers: modify
//   <key_dir>\state\<service>.state  replay state of the service's DEK
//   <key_dir>\state\<service>@<secret name>.state  and of each of its secrets
//   <key_dir>\state\<service>.lock   the service's delivery lock, which
//                                     deliveries of both kinds take
//
// key_dir and every folder above it, and the .dk files, are held to the
// KekAdmins trust rule (key_file.h): owned and writable only by SYSTEM,
// Administrators and TrustedInstaller (and, under the developer model, this
// account). state\ and its files are held to the key-file rule (KeyFiles):
// deployers too. Nothing is ever looked up by name past the drive root:
// every folder is walked handle by handle without following a reparse
// point (no_follow_open.h), every file is opened relative to its folder's
// handle, and files are replaced by a rename through their own handle.
//
// This library never creates key_dir or state\: the MSI does (section 14).

#include "delivery_format.h"
#include "no_follow_open.h"

#include <chrono>
#include <optional>
#include <string>
#include <vector>

namespace hkdfguard::delivery {
    // An exclusive lock on a file (LockFileEx), held until destroyed.
    class FileLock {
    public:
        FileLock() = default;
        explicit FileLock(hkdfguard_nofollow::Handle handle) : handle_(std::move(handle)) {}
        [[nodiscard]] bool held() const { return handle_.valid(); }

    private:
        hkdfguard_nofollow::Handle handle_; // closing it releases the lock
    };

    // How long a lock is waited for: 30 seconds (spec section 5.4).
    std::chrono::milliseconds LockWait();

    class StateDir;

    // The delivery directory, walked and checked. Holds the handles of
    // every folder from the drive root down to it.
    class DeliveryDir {
    public:
        // Walks to `key_dir` and checks it and every folder above it.
        // Missing: HKDFGUARD_ERR_PROVIDER_ERROR saying how to create it. A
        // link, a non-local drive or an untrusted folder:
        // HKDFGUARD_ERR_FILE_UNTRUSTED.
        static DeliveryDir Open(const std::wstring &key_dir);
        // Open, but std::nullopt when key_dir does not exist (for retire).
        static std::optional<DeliveryDir> OpenIfPresent(const std::wstring &key_dir);

        [[nodiscard]] const std::wstring &path() const { return path_; }

        // <service>.dk, or with `previous` <service>.dk-prev. std::nullopt
        // only when there is no such file: one that is present but
        // untrusted is FILE_UNTRUSTED, unreadable by this account
        // FILE_ACCESS_DENIED, malformed FILE_MALFORMED - never "not found".
        [[nodiscard]] std::optional<DeliveryKeyFile> ReadKeyFile(const std::string &service, bool previous) const;

        // Writes a key file: a new file beside it, flushed, then renamed
        // into place through its own handle. With `replace` false it never
        // replaces an existing file: one that appeared meanwhile is
        // HKDFGUARD_ERR_PROVIDER_ERROR, and is left as it is. The file
        // inherits the directory's ACL.
        void WriteKeyFile(const std::string &service, bool previous, const DeliveryKeyFile &file, bool replace) const;

        // Removes <service>.dk-prev (or .dk), if there is one.
        void RemoveKeyFile(const std::string &service, bool previous) const;

        // The key-management lock, <key_dir>\.lock: created on first use
        // with a protected DACL granting only SYSTEM and Administrators (and,
        // under the developer model, this account).
        [[nodiscard]] FileLock LockKeyManagement() const;

        // The state directory, walked from here and checked under the
        // key-file rule. Missing: HKDFGUARD_ERR_PROVIDER_ERROR saying how to
        // create it.
        [[nodiscard]] StateDir OpenState() const;
        // The same, or std::nullopt when it is missing. With `to_list`, also
        // opened for listing its names, which only RemoveServiceFiles needs.
        [[nodiscard]] std::optional<StateDir> OpenStateIfPresent(bool to_list = false) const;

    private:
        DeliveryDir() = default;
        std::wstring path_;
        hkdfguard_nofollow::FolderChain chain_; // chain_.parent() is key_dir itself
        friend class StateDir;
    };

    class StateDir {
    public:
        [[nodiscard]] const std::wstring &path() const { return path_; }

        // <item>.state, `item` being delivery_format.h's StateItem - the
        // service, or service@name for a secret; std::nullopt when there is
        // none (nothing has been accepted). Same refusals as
        // DeliveryDir::ReadKeyFile, under the key-file rule.
        [[nodiscard]] std::optional<ReplayState> ReadState(const std::string &item) const;

        // Replaces <item>.state: a new file, flushed, renamed over it.
        // Throws HKDFGUARD_ERR_PROVIDER_ERROR (with the reason) on failure.
        void WriteState(const std::string &item, const ReplayState &state) const;

        // The service's delivery lock, <state>\<service>.lock, created on
        // first use (inheriting the state directory's ACL). Waits up to
        // LockWait(); a timeout is HKDFGUARD_ERR_PROVIDER_ERROR naming the
        // file.
        [[nodiscard]] FileLock LockService(const std::string &service) const;

        // Removes every replay state file of exactly this service
        // (IsStateFileOf) - its DEK's and each of its secrets' - and
        // <service>.lock; returns one sentence per file that could not be
        // removed. For a StateDir opened with `to_list`.
        [[nodiscard]] std::vector<std::string> RemoveServiceFiles(const std::string &service) const;

    private:
        friend class DeliveryDir;
        StateDir() = default;
        std::wstring path_;
        hkdfguard_nofollow::Handle handle_; // the state directory itself
    };

    // Renames the file open as `handle` to `name` in the folder open as
    // `folder`, replacing an existing file when `replace` is set, through
    // NtSetInformationFile(FileRenameInformation) with `folder` as
    // RootDirectory: nothing is looked up by path. Returns the Win32 error.
    // Waits for an oplock on the replaced file only as SetRenameInformation
    // does. Shared with the CLI's `rewrap`.
    DWORD RenameThroughHandle(HANDLE handle, HANDLE folder, const std::wstring &name, bool replace);

    // NtSetInformationFile for a rename: `info`, `length` bytes, is the
    // FILE_RENAME_INFORMATION (or its Ex form) that `information_class`
    // names. Returns the Win32 error.
    //
    // A replacing rename waits until whoever holds an oplock on the replaced
    // file gives it up, and anyone who can read the file can hold one. Unlike
    // an open, a rename has no FILE_COMPLETE_IF_OPLOCKED, so one still
    // waiting after a second is cancelled: ERROR_SHARING_VIOLATION, as a
    // refused open gives, with both files as they were (review finding W-2).
    DWORD SetRenameInformation(HANDLE handle, void *info, ULONG length, ULONG information_class);

    // Removes a service's delivery files - both key files, the replay state
    // of its DEK and of its secrets, and its delivery lock - after its KEK was retired. Takes no lock.
    // Best effort: one sentence per file that could not be removed; a
    // missing delivery directory has none.
    std::vector<std::string> RemoveServiceFiles(const std::wstring &key_dir, const std::string &service);

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test-only seam: the lock wait, instead of 30 seconds. std::nullopt
    // clears it.
    void SetTestLockWait(std::optional<std::chrono::milliseconds> wait);
#endif
} // namespace hkdfguard::delivery
