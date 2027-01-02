#pragma once

#include <windows.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace hkdfguard_nofollow {
    struct FolderChain; // no_follow_open.h
}

namespace hkdfguard {
    // Reads exactly kTotalLen (140) bytes of the wrapped-key file at `path`
    // (null-terminated UTF-8) into `out`, after refusing any path that is a
    // link or passes through one, uses an 8.3 short name, or is not on a
    // local drive, any file that it or a folder above it lets an untrusted
    // account write or replace, any file below a folder (other than the
    // drive root) that lets an untrusted account create files or folders in
    // it, and any file whose size isn't exactly a
    // wrapped payload - then validates those bytes as hkdfguard_unwrap_dek
    // would before touching a KEK. Nothing is decrypted and no KEK is
    // opened. See hkdfguard_open_file in hkdfguard.h for the full contract
    // and codes. Throws HkdfGuardError on every failure; the caller zeroes
    // `out`.
    //
    // With `file_id`, also returns the file's identity - its volume serial
    // number and 128-bit file ID (FILE_ID_INFO) - read from the handle the
    // payload was read through, so an encrypt/decrypt session can tell when
    // a different file is at the path. Not secret.
    void ReadWrappedKeyFile(const char *path, uint8_t *out, FILE_ID_INFO *file_id = nullptr);

    // The same, for a path already in UTF-16: an encrypt/decrypt session's
    // resolved path (ResolveRelativeKeyFilePath), read at its open and at
    // every refresh.
    void ReadWrappedKeyFile(const std::wstring &path, uint8_t *out, FILE_ID_INFO *file_id = nullptr);

    // The same for a wrapped secret's file (hkdfguard_open_secret_file):
    // every check on the path, its folders and the file, then exactly
    // kSecretTotalLen (366) bytes, validated as a secret's payload. A
    // secret has no fixed form to recognize, so nothing here is
    // HKDFGUARD_ERR_FILE_PLAINTEXT_KEY: a file too short is only that.
    void ReadWrappedSecretFile(const char *path, uint8_t *out);

    // Whether `path` (UTF-8, already checked by CheckKeyFilePath) depends on
    // the working directory: anything but "X:\..." and "\\..." (either
    // separator). Reads nothing.
    bool IsRelativeKeyFilePath(std::string_view path) noexcept;

    // A relative key-file path as an encrypt/decrypt session keys and reads
    // it (docs/specs/aead-sessions-v1.md 5.1, aead-sessions-v1-windows.md
    // 6.2): the working directory's identity - its volume serial number
    // then its 128-bit file ID, from one handle opened on "." without
    // following a reparse point - and the path resolved against that same
    // handle's name, once, so a later directory change cannot redirect it.
    struct RelativeKeyFilePath {
        std::array<uint8_t, 24> directory{};
        std::wstring full;
    };

    // Resolves `relative` (UTF-16, IsRelativeKeyFilePath true). A rooted
    // path ("\keys\app.key") takes the directory's drive; a
    // drive-relative one ("X:keys\app.key") must name the directory's own
    // drive, or INVALID_ARGUMENT. Throws HkdfGuardError: FILE_NOT_FOUND,
    // FILE_ACCESS_DENIED or FILE_IO if the directory can't be opened or
    // read, FILE_UNTRUSTED for a rooted path from a directory on no drive.
    RelativeKeyFilePath ResolveRelativeKeyFilePath(const std::wstring &relative);

    // Which object in a key file's path a security descriptor belongs to:
    // the file itself, a folder between the drive root and the file (its
    // own folder included), or the drive root. Each is held to its own
    // rights - see key_file.cpp's kFileWriteRights, kFolderRights and
    // kDriveRootRights.
    enum class KeyFileObject { File, Folder, DriveRoot };

    // The owner and DACL test ReadWrappedKeyFile applies to `object`, on a
    // given security descriptor instead of a live object - so tests can
    // try owners and ACEs that would need privileges to set on a real file.
    // Throws HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED) on refusal.
    void CheckKeyFileSecurity(PSECURITY_DESCRIPTOR sd, KeyFileObject object);

    // Whether `len` bytes would be refused as HKDFGUARD_ERR_FILE_PLAINTEXT_KEY
    // by content: 32 raw bytes, optionally followed by one line ending (LF
    // or CRLF), or a DEK as hex or base64 with surrounding
    // whitespace. Exposed for tests.
    bool LooksLikePlaintextKeyForTest(const uint8_t *bytes, size_t len);

    // The security model in force (see SecurityModel in policy.h), and in
    // `may_write` whether a key file this process wrote - owned by its
    // token's default owner: its user, or Administrators when elevated -
    // would pass ReadWrappedKeyFile's owner check under that model. The
    // CLI's wrap asks this before persisting anything. Throws
    // HkdfGuardError (HKDFGUARD_ERR_POLICY_INVALID or
    // HKDFGUARD_ERR_WIN_GROUP_INVALID) for invalid policy.
    enum class SecurityModel : uint32_t;
    SecurityModel CallerMayWriteKeyFiles(bool &may_write);

    // How far ReadWrappedKeyFile, under the security model in force,
    // trusts `sid`:
    //   Trusted: to own a key file or a folder above one, and to hold
    //     write-type rights on them;
    //   CreateInFolders: only to create files and folders in a folder below
    //     the drive root - a deployer group under the production model,
    //     whose rights reach the members of every group nested in it;
    //   None: not at all.
    // The rule itself, so the CLI's pre-check can ask instead of keeping a
    // copy. Same exceptions as CallerMayWriteKeyFiles.
    enum class KeyFilePrincipalTrust { None, Trusted, CreateInFolders };
    KeyFilePrincipalTrust KeyFilePrincipalTrustOf(PSID sid);

    // Whom a trust check trusts, besides SYSTEM, Administrators and
    // TrustedInstaller.
    //   KeyFiles:  ReadWrappedKeyFile's rule - the direct members of the
    //              deployer groups, with the groups themselves trusted only
    //              to create entries in key folders, and key files needing
    //              a protected DACL (Production); or this account
    //              (Developer).
    //   KekAdmins: whoever may create KEKs - nobody else (Production), or
    //              this account (Developer). The envelope delivery
    //              directory and its delivery key files are held to it
    //              (docs/specs/dek-delivery-v1-windows.md).
    //   DeliveryState: the delivery state directory and its files, which
    //              deployers write - the deployer groups and their direct
    //              members, all fully trusted (Production), or this account
    //              (Developer).
    enum class TrustScope { KeyFiles, KekAdmins, DeliveryState };

    // The owner and DACL test, on an open handle, for `object`'s rights
    // (kFileWriteRights, kFolderRights or kDriveRootRights) under `scope`.
    // Throws HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED) naming `what`, or
    // the policy errors of CallerMayWriteKeyFiles.
    void CheckObjectTrust(HANDLE handle, KeyFileObject object, TrustScope scope, const std::string &what);

    // The folder-chain test ReadWrappedKeyFile applies to every folder above
    // a key file (drive root included), under `scope`, after
    // CheckKeyFileMedia. Same exceptions.
    void CheckFolderChainTrust(const hkdfguard_nofollow::FolderChain &chain, TrustScope scope);

    // Refuses, with HkdfGuardError(HKDFGUARD_ERR_FILE_UNTRUSTED), a walked
    // path on removable or optical media (DRIVE_REMOVABLE, DRIVE_CDROM),
    // asked of the walk's own handle on the drive root.
    void CheckKeyFileMedia(const hkdfguard_nofollow::FolderChain &chain);

#ifdef HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE
    // Test only: makes CheckKeyFileMedia, and ReadWrappedKeyFile's own
    // media check, answer `removable` instead of asking the volume;
    // std::nullopt restores the real check.
    void SetTestRemovableMediaOverride(std::optional<bool> removable);
#endif

    // The key file roots check ReadWrappedKeyFile makes on a walked path
    // (KeyRootPaths; see LoadKeyFileRootsPolicy in policy.h): empty if a
    // folder in `chain` - the drive root down to the file's own folder - is
    // one of the roots in force; otherwise those roots, "; "-separated, for
    // a message. Throws HkdfGuardError(HKDFGUARD_ERR_POLICY_INVALID) if
    // KeyRootPaths is invalid. The CLI's wrap asks it before writing.
    std::optional<std::wstring> KeyFileOutsideRoots(const hkdfguard_nofollow::FolderChain &chain);

    // Whether `sid` may own an object under `scope`.
    bool IsTrustedPrincipal(PSID sid, TrustScope scope);

    // `path` (null-terminated UTF-8) converted to UTF-16, exactly as
    // ReadWrappedKeyFile converts it. Throws HkdfGuardError
    // (HKDFGUARD_ERR_INVALID_ARGUMENT) if it is empty, too long or not valid
    // UTF-8. Used to name the file in the plaintext-key audit event.
    std::wstring KeyFilePathToWide(const char *path);

    // The checks KeyFilePathToWide makes, converting and allocating nothing:
    // returns the path's length in bytes. Same exception.
    size_t CheckKeyFilePath(const char *path);
} // namespace hkdfguard
