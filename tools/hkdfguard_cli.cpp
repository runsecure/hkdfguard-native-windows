// CLI tool: provisions a service's machine-wide KEK, separately wraps a
// caller-supplied Data Encryption Key (DEK) under an already-provisioned
// KEK, writing the wrapped payload to a file, and retires (deletes) a KEK
// once nothing needs it.
//
// The main subcommands, strictly separated:
//
//   provision --service-name|-sn <name>
//       Calls hkdfguard_create_kek, which creates the KEK if it is missing
//       or re-verifies an existing one (properties and ACL), then prints
//       its fingerprint (hkdfguard_kek_fingerprint) for the operator to
//       record. Never wraps a DEK, never touches a file.
//       This is the *only* subcommand that may create a KEK.
//
//   retire --service-name|-sn <name> (--fingerprint|-fp <hex> | --corrupt)
//          [--provider tpm|software] [--version 1|2]
//       Deletes the service's KEK of this host's payload version (or
//       --version's), after the operator proves which KEK they mean by
//       supplying its fingerprint - or, with --corrupt, only if the key
//       under the service's name definitely fails its KEK checks (version
//       1: not a P-256 ECDH key; version 2: not the TPM's HMAC key or the
//       software KSP's SP 800-108 key), so has no fingerprint. The *only*
//       subcommand that deletes keys, and
//       deliberately implemented here rather than in the library: the DLL's
//       C ABI offers no delete, so no application that loads it gets a
//       one-call wipe. Requires an elevated process. Every payload wrapped
//       under a retired KEK is permanently unrecoverable. Logged as event
//       1004. --provider exists because a Windows service can have a KEK on
//       each of two providers.
//
//   status --service-name|-sn <name>
//       Reports the payload version this host uses, whether the service has
//       a KEK of it, which provider holds it, and its fingerprint, and lists
//       every other key under the service's name - of either version.
//       Read-only: never creates or deletes a key.
//
//   wrap --key-file-path|-kf <path> --service-name|-sn <name> \
//        (--dek-stdin | --dek-file <path>) [--group|-g <name>] [--force|-f] \
//        [--fingerprint|-fp <hex>]
//       Calls hkdfguard_wrap_dek against the service's *existing* KEK and
//       writes the wrapped payload to <path>. Never provisions a KEK - if
//       none exists yet for this service, this fails with KEK_NOT_FOUND and
//       a hint to run "provision" first. The DEK (32 raw bytes,
//       base64-encoded) is read from stdin or a file, never from argv, so it
//       is not visible to other processes via a command-line/process listing
//       (e.g. a WMI query). Prints the fingerprint of the KEK used; with
//       --fingerprint, writes nothing unless it is that one.
//
//   protect --service-name|-sn <name> --secret-name|-sid <name> \
//           (--secret-stdin | --secret-file <path>) [--base64] |
//            --secret-envelope-stdin | --secret-envelope-file <path> \
//           (--key-file-path|-kf <path> [--group|-g <name>] [--force|-f] |
//            --stdout) [--fingerprint|-fp <hex>]
//       `wrap` for a secret (a password, 1 to 256 bytes), bound to a secret
//       name that must be given again to unwrap it. Calls
//       hkdfguard_wrap_secret - or, for a sealed secret
//       (docs/specs/secret-delivery-v1.md), the library's own delivery code -
//       and writes the payload exactly as wrap writes its key file, or
//       prints it as base64 for the caller to store. Never provisions a KEK,
//       and the plaintext never comes from argv.
//
//   decrypt --key-file-path|-kf <path> --service-name|-sn <name> \
//           --algorithm|-alg aesgcm256|chachapoly \
//           (--value|-v <base64> | --value-stdin | --value-file <path>) \
//           (--secret-name|-sid <name> [--purpose configuration|cache] |
//            --purpose none | --aad-hex <hex>) [--raw | --base64]
//       Decrypts one value - written by hkdfguard_encrypt, or by a .NET, Go,
//       Java, Node or Python port once its enc::v<n>:: prefix is stripped -
//       by calling hkdfguard_decrypt like any other caller, and prints the
//       plaintext (docs/specs/aead-sessions-v1.md section 15). The AAD is the
//       ports' own, built from --purpose and --secret-name. Never handles the
//       DEK: the library's session reveals it, under its own protection and
//       audit. Needs only what an application needs: to read the key file
//       and use the KEK.
//
// Calls into HkdfGuard.dll through its stable C ABI - hkdfguard_kek_exists,
// hkdfguard_create_kek, hkdfguard_kek_fingerprint, hkdfguard_wrap_dek,
// hkdfguard_wrap_secret and hkdfguard_decrypt - for everything it does with the KEK the policy selects. retire and status
// need more than the ABI gives - one provider's key, and a delete - because
// the ABI deliberately has no way to delete a key or address one provider's
// copy. For a payload version 1 KEK they open the persisted key directly
// with NCrypt (see "KEK inspection and retirement" below). A payload
// version 2 KEK can't be inspected that way - its fingerprint needs the KEK
// itself - so for it they use the library's own version 2 key code,
// compiled into this tool (see "Payload version 2 KEKs" below, and
// tools/CMakeLists.txt). Apart from the strict base64 codec decrypt's
// --base64 output uses, nothing else from src/ is compiled in.
//
// The KEK's `service` identity is exactly --service-name's value, passed
// straight through to the hkdfguard_* calls, so every subcommand given the
// same service name operates on the same KEK. The KEK is meant to be
// long-lived: DEKs are re-minted every release under the same service
// name, and a new KEK is obtained by versioning the service name (e.g.
// "myapp.v2") - there is no in-place key rotation.
// Creating a KEK (provision, the first run for a given service name) needs
// an elevated process; wrapping against an existing one (wrap) does not,
// subject to the key's ACL.
//
// The wrapped payload is written to <key-file-path> with an explicit,
// non-inherited DACL: the calling account (the process token's owner SID -
// Administrators when run elevated) gets read+write and no one else is
// granted anything (in POSIX terms, 0600). With --group, that group also
// gets read-only (0640). The DACL is set atomically at file-creation time
// via CreateFileW's security-attributes parameter, not applied after the
// fact. --group governs only the wrapped-key *file's* ACL, not the KEK's:
// which principals may use the KEK is a machine-level registry policy
// (KeyUseGroups; see include/hkdfguard.h), not a command-line option.
//
// With --force against a pre-existing file, the new file is staged beside
// it and renamed over it in one step, so the path never lacks a whole key
// file; only then are the displaced file's old contents overwritten (8
// alternating all-zero/random passes, each flushed before the next starts) -
// see ReplaceWrappedKeyFile below for the exact sequence and its fallbacks.
// Without --force, an existing file is never touched (WriteWrappedKeyFile's
// FILE_CREATE fails instead).
//
// The wrapped-key path must be a real file reached through real directories:
// a symbolic link, junction, or other reparse point at the path or anywhere
// above it is refused outright, never followed, both with and without
// --force. There is no legitimate reason for a secrets file to live behind a
// link, and allowing one would let whoever can plant a link in the output
// directory redirect an elevated `wrap --force` at an arbitrary file. See the
// "output path must be a real file" section below for how that is enforced
// on open handles rather than on re-queried paths. The folders
// above it must be ones hkdfguard_open_file will read from: no account but
// SYSTEM, Administrators, TrustedInstaller and the caller may create, delete
// or rename entries in any of them below the drive root (see "The folders a
// key file may be read from" below) - refused before the DEK is read.

#include "hkdfguard.h"
#include "no_follow_open.h" // the path walk shared with hkdfguard_open_file - see tools/CMakeLists.txt
#include "dacl_walk.h"      // WalkAllowAces - the ACE walk shared with hkdfguard_open_file's trust checks
// The library's version 2 key code, compiled into this tool for retire and
// status only (see "Payload version 2 KEKs" below, and tools/CMakeLists.txt).
#include "base64_strict.h" // Base64Encode - decrypt's --base64 output
// Envelope delivery (docs/specs/dek-delivery-v1.md): the host side and the
// pipeline side, compiled into this tool and never into HkdfGuard.dll.
#include "delivery_crypto.h" // Sha256
#include "delivery_format.h" // Hex, SignerPubkeyFromFile, the envelope's sizes
#include "delivery_host.h"   // WrapFromEnvelope, PlaintextDeliveryAllowed, the delivery key
#include "delivery_policy.h" // EffectiveDeliveryKeyDir - setup-delivery-dirs
#include "delivery_seal.h"   // SealUnsigned, SignEnvelope, AttachSignature
#include "delivery_setup.h"  // SetUpDeliveryDirs - setup-delivery-dirs
#include "delivery_store.h"  // RenameThroughHandle, SetRenameInformation - replacing a key file
#include "service_name.h"    // NormalizeService
#include "status_names.h"    // StatusCodeName - decrypt's messages name the code
#include "wire_format.h"     // kTotalLen
#include "hkdf_errors.h"  // hkdfguard::HkdfGuardError
#include "kek_v2.h"  // InspectV2Kek, DeleteV2Kek
#include "key_acl.h" // IsOverBroadSid, IsHostLocalAccountDomain - the --group check; FindHkdfGuardDeployersSid
#include "key_file.h" // KeyFileOutsideRoots - the library's key file roots rule
#include "policy.h"  // LoadPayloadVersionPolicy
#include "event_log.h" // LogOperationFailure, LogRewrapNotWritten - rewrap's failures
#include "rewrap.h"    // RewrapCore, LogRewrap - rewrap, the library's own re-wrap

#include <windows.h>
#include <aclapi.h> // SetSecurityInfo - protecting the key file's DACL on its handle
#include <bcrypt.h>
#include <ncrypt.h> // retire/status: opening, inspecting and deleting the persisted KEK
#include <sddl.h> // ConvertSidToStringSidW
#include <io.h> // _get_osfhandle: whether stdout/stderr is a console (Print); _setmode
#include <fcntl.h> // _O_BINARY: decrypt's --raw and --base64 output

#include <algorithm>
#include <array>
#include <bit> // std::bit_cast - LARGE_INTEGER to LONGLONG
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstddef> // offsetof - the rename information buffer
#include <cstring>
#include <cwchar> // std::swprintf
#include <exception>
#include <cctype>
#include <memory> // std::unique_ptr
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility> // std::cmp_*
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "advapi32.lib")


namespace {
    constexpr wchar_t kProgramName[] = L"hkdfguard";
    // Narrow twin of kProgramName, for the tool's narrow (std::string)
    // error/hint text; only PrintUsage is wide.
    constexpr char kProgramNameNarrow[] = "hkdfguard";

    // Text in this tool is UTF-8 inside (what the library's ABI takes) and
    // UTF-16 at every Win32 call; these convert between the two, and Print*
    // write output. Defined with the path code below.
    std::wstring Utf8ToWide(const std::string &s);
    std::string WideToUtf8(const std::wstring &w);
    bool EqualsIgnoreCase(const std::string &a, const std::string &b);
    void Print(FILE *stream, const std::string &utf8);
    // printf-style output through Print. Templates rather than C variadic
    // functions; with no arguments the format is printed as it stands (no
    // call passes a '%' without arguments).
    template <typename... Args>
    void Printf(FILE *stream, const char *format, Args... args) {
        if constexpr (sizeof...(Args) == 0) {
            Print(stream, format);
        } else {
            const int len = std::snprintf(nullptr, 0, format, args...);
            std::vector<char> buffer(static_cast<size_t>(len > 0 ? len : 0) + 1, '\0');
            if (len > 0) std::snprintf(buffer.data(), buffer.size(), format, args...);
            Print(stream, std::string(buffer.data(), static_cast<size_t>(len > 0 ? len : 0)));
        }
    }

    template <typename... Args>
    void PrintfW(FILE *stream, const wchar_t *format, Args... args) {
        if constexpr (sizeof...(Args) == 0) {
            Print(stream, WideToUtf8(format));
        } else {
            const int len = _scwprintf(format, args...);
            std::vector<wchar_t> buffer(static_cast<size_t>(len > 0 ? len : 0) + 1, L'\0');
            if (len > 0) std::swprintf(buffer.data(), buffer.size(), format, args...);
            Print(stream, WideToUtf8(std::wstring(buffer.data(), static_cast<size_t>(len > 0 ? len : 0))));
        }
    }
    constexpr size_t kDekLen = 32;
    // Starting capacity for the wrapped payload; WrapDek retries once at the
    // library-reported size on HKDFGUARD_ERR_BUFFER_TOO_SMALL, so this is a
    // common case, not an upper bound.
    constexpr int32_t kInitialWrappedCapacity = 512;
    // Overwrite passes on the key file `wrap --force` displaced, after the
    // new one is in place: all-zero and random-bytes, alternating, four
    // times each.
    constexpr size_t kSecureOverwritePassCount = 8;

    // This tool's operational-error type. Not the DLL's HkdfGuardError
    // (src/hkdf_errors.h): apart from the version 2 key code compiled in for
    // retire and status, whose HkdfGuardErrors are turned into CliErrors
    // where they are caught, this tool depends only on the public C ABI. The
    // message is narrow, so every fprintf of it uses %s, never %ls.
    struct CliError {
        std::string message;

        explicit CliError(std::string m) : message(std::move(m)) {
        }
    };

    // The TPM can't be searched for a KEK because it, or TPM Base Services,
    // is turned off (tpm_status.h's IsNoUsableTpmStatus): a lasting state, in
    // which the library uses the software key store under PreferTpm. A KEK may
    // still be on the TPM, so this is never "absent": FindKeks and FindV2Keks
    // pass it on unless their caller says what it does about it.
    struct TpmTurnedOffError : CliError {
        using CliError::CliError;
    };

    // Renders a Win32 error code (from GetLastError(), or an NTSTATUS cast to
    // DWORD for a BCrypt failure) as a human-readable string.
    std::string FormatWin32Error(DWORD code) {
        LPWSTR buf = nullptr;

        DWORD len = FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER |
            FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr,
            code,
            MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
            reinterpret_cast<LPWSTR>(&buf),
            0,
            nullptr);

        std::string result =
                (len > 0 && buf != nullptr)
                    ? WideToUtf8(std::wstring(buf, len))
                    : "(unknown error)";

        if (buf != nullptr) {
            LocalFree(buf);
        }

        while (!result.empty() &&
               (result.back() == '\r' ||
                result.back() == '\n')) {
            result.pop_back();
        }

        return result;
    }

    // MARK: - Argument parsing

    struct ProvisionArgs {
        std::string serviceName;
    };

    constexpr size_t kFingerprintLen = HKDFGUARD_KEK_FINGERPRINT_LEN;
    using Fingerprint = std::array<uint8_t, kFingerprintLen>;

    struct WrapArgs {
        std::string keyFilePath;
        std::string serviceName;
        std::optional<std::string> groupName; // --group: who besides the owner may read the file
        bool force = false;
        bool dekStdin = false;
        std::optional<std::string> dekFile; // --dek-file: read the DEK from this file instead of stdin
        // --dek-envelope-stdin / --dek-envelope-file: the DEK arrives in a
        // signed, ML-KEM-encrypted envelope (docs/specs/dek-delivery-v1.md).
        bool dekEnvelopeStdin = false;
        std::optional<std::string> dekEnvelopeFile;
        std::optional<Fingerprint> fingerprint; // the KEK the DEK must be wrapped under

        [[nodiscard]] bool envelope() const { return dekEnvelopeStdin || dekEnvelopeFile.has_value(); }
    };

    // `protect`: wrap, for a secret (a password) bound to a secret name.
    struct ProtectArgs {
        std::string serviceName;
        std::string secretName;
        // Exactly one of these four sources.
        bool secretStdin = false;
        std::optional<std::string> secretFile;
        // The secret arrives sealed: signed and ML-KEM-encrypted
        // (docs/specs/secret-delivery-v1.md).
        bool secretEnvelopeStdin = false;
        std::optional<std::string> secretEnvelopeFile;
        bool base64 = false; // a plaintext source holds base64 of the secret, not the secret
        // Where the payload goes: a key file, or - without one - stdout.
        std::optional<std::string> keyFilePath;
        std::optional<std::string> groupName;
        bool force = false;
        std::optional<Fingerprint> fingerprint; // the KEK the secret must be wrapped under

        [[nodiscard]] bool envelope() const { return secretEnvelopeStdin || secretEnvelopeFile.has_value(); }
    };

    // The two key storage providers a service's KEK can live on.
    enum class KekProvider { Tpm, Software };

    struct RetireArgs {
        std::string serviceName;
        std::optional<Fingerprint> fingerprint; // --fingerprint: a valid KEK, by its fingerprint
        bool corrupt = false;                   // --corrupt: a key under the name that fails its KEK checks
        std::optional<KekProvider> provider;    // --provider: which provider's key, when both have one
        std::optional<int> version;             // --version: which payload version's KEK (default: this host's)
    };

    struct StatusArgs {
        std::string serviceName;
    };

    struct RewrapArgs {
        std::string keyFilePath;
        std::string serviceName;
        // --fingerprint: the KEK the key file must be under when rewrap
        // returns (spec 17.6 step 4).
        std::optional<std::array<uint8_t, 32>> fingerprint;
    };

    // Where decrypt's value comes from. Unlike a DEK it may be an argument:
    // it is ciphertext.
    enum class ValueSource { Argument, Stdin, File };

    // decrypt's output (docs/specs/aead-sessions-v1.md section 15.5).
    enum class DecryptOutput { Text, Raw, Base64 };

    struct DecryptArgs {
        std::string keyFilePath;
        std::string serviceName;
        int algorithm = 0; // HKDFGUARD_AEAD_*
        ValueSource valueSource = ValueSource::Argument;
        std::string value;          // --value's text, or --value-file's path
        std::vector<uint8_t> aad; // built from --purpose and --secret-name, or --aad-hex
        DecryptOutput output = DecryptOutput::Text;

        DecryptArgs() = default;
        // The value and the AAD are wiped on every exit (section 15.4 step
        // 5). Neither is secret, but neither is kept either.
        ~DecryptArgs() {
            SecureZeroMemory(value.data(), value.size());
            SecureZeroMemory(aad.data(), aad.size());
        }
        DecryptArgs(const DecryptArgs &) = delete;
        DecryptArgs &operator=(const DecryptArgs &) = delete;
        DecryptArgs(DecryptArgs &&) = delete;
        DecryptArgs &operator=(DecryptArgs &&) = delete;
    };

    enum class ParseOutcome { Run, Help };

    // The one usage text, printed for every help request and after every
    // usage error.
    void PrintUsage() {
        PrintfW(
            stderr,
            L"Usage:\n"
            L"  %ls provision --service-name|-sn <name>\n"
            L"  %ls wrap --key-file-path|-kf <path> --service-name|-sn <name>\n"
            L"       (--dek-stdin | --dek-file <path> | --dek-envelope-stdin | --dek-envelope-file <path>)\n"
            L"       [--group|-g <name>] [--force|-f] [--fingerprint|-fp <hex>]\n"
            L"  %ls protect --service-name|-sn <name> --secret-name|-sid <name>\n"
            L"       (--secret-stdin | --secret-file <path>) [--base64]\n"
            L"        | --secret-envelope-stdin | --secret-envelope-file <path>\n"
            L"       (--key-file-path|-kf <path> [--group|-g <name>] [--force|-f] | --stdout)\n"
            L"       [--fingerprint|-fp <hex>]\n"
            L"  %ls retire --service-name|-sn <name> (--fingerprint|-fp <hex> | --corrupt)\n"
            L"       [--provider tpm|software] [--version 1|2]\n"
            L"  %ls status --service-name|-sn <name>\n"
            L"  %ls rewrap --key-file-path|-kf <path> --service-name|-sn <name> [--fingerprint|-fp <hex>]\n"
            L"  %ls decrypt --key-file-path|-kf <path> --service-name|-sn <name> --algorithm|-alg aesgcm256|chachapoly\n"
            L"       (--value|-v <base64> | --value-stdin | --value-file <path>)\n"
            L"       (--secret-name|-sid <name> [--purpose configuration|cache] | --purpose none | --aad-hex <hex>)\n"
            L"       [--raw | --base64]\n"
            L"  %ls delivery-key create|rotate --service-name|-sn <name> --public-key-out <path>\n"
            L"  %ls delivery-key retire --service-name|-sn <name> --fingerprint|-fp <hex>\n"
            L"  %ls delivery-key show --service-name|-sn <name> (--public-key-out <path> | --stdout) [--previous]\n"
            L"  %ls delivery-signer fingerprint --public-key <path> [--service-name|-sn <name>]\n"
            L"  %ls signer-key create --private-key-out <path> --public-key-out <path>\n"
            L"  %ls seal-dek --service-name|-sn <name> --to <encapsulation-key-file> --to-fingerprint <hex>\n"
            L"       --expires-in <seconds | Ns | Nm | Nh> (--dek-stdin | --dek-file <path>) --out <path>\n"
            L"       (--sign-key <signing-key-file>\n"
            L"        | --unsigned --signer-public-key <path> --message-out <path> --mu-out <path>)\n"
            L"  %ls attach-signature --envelope <unsigned-envelope-file> --signature <path> --out <path>\n"
            L"  %ls setup-delivery-dirs\n"
            L"  %ls setup-key-dir --path <folder>\n"
            L"\n"
            L"provision  ensures a KEK exists for the service. Run once, at deployment time, from an\n"
            L"           elevated prompt; this is the only command that creates keys. Prints the\n"
            L"           KEK's fingerprint -- record it. The KEK is the one for this host's payload\n"
            L"           version: 2 (post-quantum) unless ClassicalMode is 1.\n"
            L"wrap       wraps a DEK under the service's existing KEK and writes the payload to\n"
            L"           --key-file-path, readable by its owner only, or also by --group's\n"
            L"           members (read-only). Fails if the KEK has not been provisioned. With\n"
            L"           --fingerprint, writes nothing unless that is the KEK used.\n"
            L"protect    wraps a secret (a password, 1 to 256 bytes) under the service's existing\n"
            L"           KEK, bound to --secret-name (lowercase letters, digits, '.', '_', '-'),\n"
            L"           which must be given again to unwrap it. Writes it to --key-file-path as\n"
            L"           wrap does (for hkdfguard_open_secret_file), or prints it as base64 with\n"
            L"           --stdout: then store it where only an administrator or a deployer can\n"
            L"           write. The secret is read as is (one trailing newline ignored), or as\n"
            L"           base64 with --base64 -- needed for a binary secret or one ending in a\n"
            L"           newline. With --fingerprint, writes nothing unless that is the KEK used.\n"
            L"retire     deletes the service's KEK, only if its fingerprint matches <hex> (64 hex\n"
            L"           characters, as printed by provision). The only command that deletes keys;\n"
            L"           needs an elevated prompt. Everything wrapped under that KEK becomes\n"
            L"           permanently unrecoverable: migrate to a new service name first. With\n"
            L"           --corrupt instead, deletes the key only if it fails its KEK checks (version\n"
            L"           1: not a P-256 ECDH key; version 2: not the expected HMAC or SP 800-108\n"
            L"           key, but never one whose only fault is its access list - fix that instead).\n"
            L"           --provider picks the key when both providers hold one; --version picks\n"
            L"           the payload version's KEK, by default this host's.\n"
            L"status     reports the payload version, whether the service has a KEK, which provider\n"
            L"           holds it, and its fingerprint, and lists every other key under its name.\n"
            L"           Read-only: never creates or deletes anything.\n"
            L"rewrap     re-wraps a key file's DEK under the service's current KEK, in place: same\n"
            L"           DEK, same dek_created_at, new salt and nonce. For KEK rotation and provider\n"
            L"           migration. The file is replaced atomically, owned by you and readable by\n"
            L"           the one group that could read it before; a file whose access list isn't\n"
            L"           the shape wrap writes is refused. A file already under the current KEK is\n"
            L"           left alone and exits 1, unless --fingerprint names that KEK (then 0);\n"
            L"           with --fingerprint, re-wraps only to that KEK. Who may run it is wrap's rule.\n"
            L"decrypt    decrypts one value written by hkdfguard_encrypt or by a .NET, Go, Java, Node\n"
            L"           or Python port, and prints the plaintext and a newline (--raw: the exact\n"
            L"           bytes; --base64: base64 of them and a newline). The value is bare base64:\n"
            L"           strip an enc::v<n>:: prefix first. The AAD is the ports' own:\n"
            L"           \"HkdfGuard.EncryptedConfiguration:\" (--purpose configuration, the default)\n"
            L"           or \"HkdfGuard.Cache:\" (--purpose cache) plus --secret-name with ASCII a-z\n"
            L"           upper-cased; --purpose none binds no AAD. Needs only what the application\n"
            L"           needs: to read the key file and use the KEK. Text is refused if it isn't\n"
            L"           UTF-8, or holds control characters and stdout is a console.\n"
            L"\n"
            L"Delivering a DEK in an envelope: the DEK is encrypted to an ML-KEM-1024 key this host\n"
            L"holds for the service and signed with an ML-DSA-87 key the policy pins, so no plaintext\n"
            L"DEK travels. wrap --dek-envelope-* verifies the signature before any key is touched, and\n"
            L"wraps the DEK as it wraps a plaintext one. protect --secret-envelope-* does the same\n"
            L"with a secret sealed for one secret name. Either is accepted once, and only until it\n"
            L"expires or is older than the policy allows. Needs Windows 11 24H2 or Windows Server\n"
            L"2025 (CNG ML-KEM and ML-DSA) and payload version 2.\n"
            L"delivery-key     (host, elevated) create makes the service's delivery key, or returns the\n"
            L"                 one it has: it writes the public key to --public-key-out and prints its\n"
            L"                 fingerprint, which the pipeline pins. rotate makes a new current key and\n"
            L"                 keeps the old one accepted until retire removes it. show writes the\n"
            L"                 public key the service already has, changing nothing (--stdout: base64).\n"
            L"delivery-signer  fingerprint prints a signer public key's fingerprint; with\n"
            L"                 --service-name, the reg command that pins it in the policy.\n"
            L"signer-key       (pipeline) create makes an ML-DSA-87 key pair. Use it for delivery\n"
            L"                 envelopes and nothing else.\n"
            L"seal-dek         (pipeline) seals a DEK into an envelope for one service on one host.\n"
            L"                 With --unsigned it writes the envelope unsigned, and the message and\n"
            L"                 its 64-byte mu for a KMS or HSM to sign (ML-DSA-87, pure, empty context).\n"
            L"attach-signature (pipeline) checks such a signature and completes the envelope.\n"
            L"The pipeline commands need no policy, provider or KEK.\n"
            L"setup-delivery-dirs (host, elevated; every install, upgrade and repair runs it) creates\n"
            L"                 the delivery directory and its state folder if they are missing, and\n"
            L"                 resets the owner and permissions of both. Takes no arguments; refuses a\n"
            L"                 folder that is a junction or other link, or that another account\n"
            L"                 made, changing nothing.\n"
            L"setup-key-dir    (host, elevated) creates a folder for key files, such as\n"
            L"                 C:\\HkdfGuardKeys, then one inside it for each application: owned by\n"
            L"                 Administrators, read by Users, and (under the production security model)\n"
            L"                 HkdfGuardDeployers may create files in it. The folder above must exist.\n"
            L"                 Refuses one that already exists.\n"
            L"\n"
            L"The DEK is base64 of exactly 32 bytes, read from stdin or a file -- never\n"
            L"from a command-line argument or an environment variable, both of which are\n"
            L"readable by other processes of the same user. So is protect's secret.\n"
            L"\n"
            L"Examples:\n"
            L"  %ls provision -sn svc\n"
            L"  $dekBase64 | %ls wrap -kf C:\\HkdfGuardKeys\\app\\key.bin -sn svc --dek-stdin\n"
            L"  %ls wrap -kf C:\\HkdfGuardKeys\\app\\key.bin -sn svc --dek-file C:\\Users\\me\\dek.b64\n"
            L"  %ls wrap -kf C:\\HkdfGuardKeys\\app\\key.bin -sn svc --dek-envelope-file dek.envelope\n"
            L"  %ls protect -sn svc -sid vault.password --secret-file C:\\Users\\me\\vault.txt --stdout\n"
            L"  %ls protect -sn svc -sid ssl.certificate --secret-envelope-file cert.sealed\n"
            L"         -kf C:\\HkdfGuardKeys\\app\\cert.pass\n"
            L"\n"
            L"Every folder above --key-file-path, up to but not including the drive root, must let\n"
            L"no account but SYSTEM, Administrators, TrustedInstaller and the reader create, delete\n"
            L"or rename entries in it -- so not C:\\ProgramData or C:\\Windows\\Temp. Create a folder\n"
            L"of its own from an elevated prompt:\n"
            L"  %ls setup-key-dir --path C:\\HkdfGuardKeys\n"
            L"  %ls setup-key-dir --path C:\\HkdfGuardKeys\\app\n"
            L"  %ls status -sn svc\n"
            L"  %ls rewrap -kf C:\\HkdfGuardKeys\\app\\key.bin -sn svc -fp <fingerprint printed by provision>\n"
            L"  %ls retire -sn svc -fp <fingerprint printed by provision>\n"
            L"  %ls decrypt -kf C:\\HkdfGuardKeys\\app\\key.bin -sn svc -alg aesgcm256 -sid ConnectionStrings:Db\n"
            L"         -v ($value -replace '^enc::v\\d+::', '')\n"
            L"  $value -replace '^enc::v\\d+::', '' | %ls decrypt -kf C:\\HkdfGuardKeys\\app\\key.bin -sn svc\n"
            L"         -alg chachapoly --purpose none --value-stdin --raw\n"
            L"\n"
            L"Assigning decrypt's output to a variable, and above all to an environment variable,\n"
            L"hands the secret to every process started from there: pipe --raw straight into the\n"
            L"program that needs it instead.\n",
            kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName,
            kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName,
            kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName,
            kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName, kProgramName);
    }

    // An argument as an error message may show it: as given if it could be
    // a flag, subcommand or action - at most 32 characters, each a letter,
    // digit or '-' - and otherwise only by its length. A value given where a
    // flag was expected may be a secret (a DEK passed positionally, every
    // text form of which is longer), and an error message ends up in
    // terminals and CI logs.
    std::string ShownArgument(const std::string &arg) {
        const bool wordLike = !arg.empty() && arg.size() <= 32 && std::ranges::all_of(arg, [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
        });
        if (wordLike) {
            return "\"" + arg + "\"";
        }
        return "(an argument of " + std::to_string(arg.size()) +
               " characters, not shown in case it is a secret)";
    }

    // The subcommand list every "missing/unknown subcommand" error names.
    // The other platforms' tools word it the same way (tests/test_cli.ps1).
    constexpr char kSubcommandList[] =
        "`provision`, `wrap`, `rewrap`, `protect`, `retire`, `status` or `decrypt`, or a delivery command (`delivery-key`, "
        "`delivery-signer`, `signer-key`, `seal-dek`, `attach-signature`)";

    // Stores a flag's value, refusing a second one rather than letting the
    // last win: `-kf a.key ... -kf b.key` is ambiguous about which file the
    // operator meant, and silently picking one is how the wrong key file gets
    // written or the wrong service's KEK gets used. `flag` is the flag's long
    // name.
    void SetOnce(std::optional<std::string> &slot, const char *flag, const std::string &value) {
        if (slot) {
            throw CliError(std::string("give ") + flag + " at most once");
        }
        slot = value;
    }

    // Reads a flag's value (argv[i + 1]), refusing a missing or empty one.
    // A value starting with '-' is refused for every flag: otherwise
    // `wrap -kf --force ...` names a file "--force" and drops the flag.
    std::string FlagValue(int argc, char *argv[], int &i, const std::string &flag, const char *longName) {
        if (i + 1 >= argc) {
            throw CliError(flag + " requires a value");
        }
        std::string value = argv[++i];
        if (value.empty()) {
            throw CliError(std::string(longName) + " must not be empty");
        }
        if (value.front() == '-') {
            throw CliError(flag + " requires a value, but the next argument starts with '-'");
        }
        return value;
    }

    // Throws CliError on any parse failure; returns ParseOutcome::Help if
    // --help/-h was seen (in which case `out` is left unpopulated - the caller
    // must check the return value before using `out`). Starts at argv[2] -
    // argv[1] is the subcommand name, already consumed by wmain() to dispatch
    // here.
    ParseOutcome ParseProvisionArgs(int argc, char *argv[], ProvisionArgs &out) {
        std::optional<std::string> serviceName;

        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--service-name" || arg == "-sn") {
                std::string value = FlagValue(argc, argv, i, arg, "--service-name");
                SetOnce(serviceName, "--service-name", value);
            } else if (arg == "--key-file-path" || arg == "-kf" || arg == "--dek-stdin" || arg == "--dek-file" ||
                       arg == "--dek-envelope-stdin" || arg == "--dek-envelope-file" || arg == "--force" ||
                       arg == "-f" || arg == "--group" || arg == "-g") {
                throw CliError(arg + " is not valid for `provision`; it belongs to `wrap`");
            } else {
                throw CliError("unrecognized argument for `provision`: " + ShownArgument(arg));
            }
        }

        if (!serviceName) throw CliError("provision: missing required --service-name|-sn");

        out.serviceName = *serviceName;
        return ParseOutcome::Run;
    }

    // Exactly 64 hex digits, either case. No separators or prefixes: the
    // value is meant to be pasted from provision's output, and a strict
    // format keeps a truncated paste from ever looking valid.
    Fingerprint ParseFingerprintHex(const std::string &text) {
        if (text.size() != kFingerprintLen * 2) {
            throw CliError(
                "--fingerprint must be exactly " + std::to_string(kFingerprintLen * 2) + " hex characters, got " +
                std::to_string(text.size()));
        }
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        Fingerprint bytes{};
        for (size_t i = 0; i < kFingerprintLen; ++i) {
            int hi = nibble(text[2 * i]);
            int lo = nibble(text[2 * i + 1]);
            if (hi < 0 || lo < 0) {
                throw CliError("--fingerprint must contain only hex characters (0-9, a-f, A-F)");
            }
            bytes[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return bytes;
    }

    // Same argv[2]-onward convention as ParseProvisionArgs above.
    ParseOutcome ParseWrapArgs(int argc, char *argv[], WrapArgs &out) {
        std::optional<std::string> keyFilePath;
        std::optional<std::string> serviceName;
        std::optional<std::string> groupName;
        bool force = false;
        bool dekStdin = false;
        std::optional<std::string> dekFile;
        bool dekEnvelopeStdin = false;
        std::optional<std::string> dekEnvelopeFile;
        std::optional<std::string> fingerprintText;
        // Rejects a second DEK source rather than letting the last one win:
        // silently ignoring one of two explicitly requested inputs is exactly
        // the kind of ambiguity that leads to wrapping the wrong key.
        auto oneSource = [&]() {
            if (dekStdin || dekFile || dekEnvelopeStdin || dekEnvelopeFile) {
                throw CliError(
                    "give exactly one of --dek-stdin, --dek-file, --dek-envelope-stdin or --dek-envelope-file");
            }
        };

        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--force" || arg == "-f") {
                if (force) {
                    throw CliError("give --force at most once");
                }
                force = true;
            } else if (arg == "--dek-stdin") {
                oneSource();
                dekStdin = true;
            } else if (arg == "--dek-file") {
                std::string value = FlagValue(argc, argv, i, arg, "--dek-file");
                oneSource();
                dekFile = value;
            } else if (arg == "--dek-envelope-stdin") {
                oneSource();
                dekEnvelopeStdin = true;
            } else if (arg == "--dek-envelope-file") {
                std::string value = FlagValue(argc, argv, i, arg, "--dek-envelope-file");
                oneSource();
                dekEnvelopeFile = value;
            } else if (arg == "--key-file-path" || arg == "-kf") {
                std::string value = FlagValue(argc, argv, i, arg, "--key-file-path");
                SetOnce(keyFilePath, "--key-file-path", value);
            } else if (arg == "--service-name" || arg == "-sn") {
                std::string value = FlagValue(argc, argv, i, arg, "--service-name");
                SetOnce(serviceName, "--service-name", value);
            } else if (arg == "--group" || arg == "-g") {
                std::string value = FlagValue(argc, argv, i, arg, "--group");
                SetOnce(groupName, "--group", value);
            } else if (arg == "--fingerprint" || arg == "-fp") {
                SetOnce(fingerprintText, "--fingerprint", FlagValue(argc, argv, i, arg, "--fingerprint"));
            } else {
                throw CliError("unrecognized argument for `wrap`: " + ShownArgument(arg));
            }
        }

        if (!keyFilePath) throw CliError("wrap: missing required --key-file-path|-kf");
        if (!serviceName) throw CliError("wrap: missing required --service-name|-sn");
        if (!dekStdin && !dekFile && !dekEnvelopeStdin && !dekEnvelopeFile) {
            throw CliError(
                "wrap: missing required --dek-stdin or --dek-file <path> (or, for a DEK delivered in an envelope, "
                "--dek-envelope-stdin or --dek-envelope-file <path>)");
        }

        out.keyFilePath = *keyFilePath;
        out.serviceName = *serviceName;
        out.groupName = groupName;
        out.force = force;
        out.dekStdin = dekStdin;
        out.dekFile = dekFile;
        out.dekEnvelopeStdin = dekEnvelopeStdin;
        out.dekEnvelopeFile = dekEnvelopeFile;
        if (fingerprintText) out.fingerprint = ParseFingerprintHex(*fingerprintText);
        return ParseOutcome::Run;
    }

    // Same argv[2]-onward convention as ParseProvisionArgs above.
    ParseOutcome ParseProtectArgs(int argc, char *argv[], ProtectArgs &out) {
        std::optional<std::string> serviceName;
        std::optional<std::string> secretName;
        std::optional<std::string> keyFilePath;
        std::optional<std::string> groupName;
        std::optional<std::string> fingerprintText;
        bool toStdout = false;
        ProtectArgs parsed;
        auto oneSource = [&](bool envelope) {
            if (parsed.secretStdin || parsed.secretFile || parsed.envelope()) {
                throw CliError(envelope || parsed.envelope()
                                   ? "give exactly one of --secret-stdin, --secret-file, --secret-envelope-stdin or "
                                     "--secret-envelope-file"
                                   : "give exactly one of --secret-stdin or --secret-file");
            }
        };
        auto setFlag = [](bool &flag, const char *name) {
            if (flag) {
                throw CliError(std::string("give ") + name + " at most once");
            }
            flag = true;
        };

        for (int i = 2; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--service-name" || arg == "-sn") {
                SetOnce(serviceName, "--service-name", FlagValue(argc, argv, i, arg, "--service-name"));
            } else if (arg == "--secret-name" || arg == "-sid") {
                SetOnce(secretName, "--secret-name", FlagValue(argc, argv, i, arg, "--secret-name"));
            } else if (arg == "--key-file-path" || arg == "-kf") {
                SetOnce(keyFilePath, "--key-file-path", FlagValue(argc, argv, i, arg, "--key-file-path"));
            } else if (arg == "--stdout") {
                setFlag(toStdout, "--stdout");
            } else if (arg == "--secret-stdin") {
                oneSource(false);
                parsed.secretStdin = true;
            } else if (arg == "--secret-file") {
                std::string value = FlagValue(argc, argv, i, arg, "--secret-file");
                oneSource(false);
                parsed.secretFile = std::move(value);
            } else if (arg == "--secret-envelope-stdin") {
                oneSource(true);
                parsed.secretEnvelopeStdin = true;
            } else if (arg == "--secret-envelope-file") {
                std::string value = FlagValue(argc, argv, i, arg, "--secret-envelope-file");
                oneSource(true);
                parsed.secretEnvelopeFile = std::move(value);
            } else if (arg == "--base64") {
                setFlag(parsed.base64, "--base64");
            } else if (arg == "--force" || arg == "-f") {
                setFlag(parsed.force, "--force");
            } else if (arg == "--group" || arg == "-g") {
                SetOnce(groupName, "--group", FlagValue(argc, argv, i, arg, "--group"));
            } else if (arg == "--fingerprint" || arg == "-fp") {
                SetOnce(fingerprintText, "--fingerprint", FlagValue(argc, argv, i, arg, "--fingerprint"));
            } else if (arg == "--dek-stdin" || arg == "--dek-file") {
                throw CliError(arg + " is not valid for `protect`; give the secret with --secret-stdin or --secret-file");
            } else {
                throw CliError("unrecognized argument for `protect`: " + ShownArgument(arg));
            }
        }

        if (!serviceName) throw CliError("protect: missing required --service-name|-sn");
        if (!secretName) throw CliError("protect: missing required --secret-name|-sid");
        if (!parsed.secretStdin && !parsed.secretFile && !parsed.envelope()) {
            throw CliError(
                "protect: missing required --secret-stdin or --secret-file <path> (or, for a secret delivered sealed, "
                "--secret-envelope-stdin or --secret-envelope-file <path>)");
        }
        if (parsed.base64 && parsed.envelope()) {
            throw CliError(
                "protect: --base64 applies only to --secret-stdin and --secret-file: a sealed secret is raw bytes");
        }
        if (keyFilePath && toStdout) throw CliError("protect: give exactly one of --key-file-path or --stdout");
        if (!keyFilePath && !toStdout) {
            throw CliError("protect: missing required --key-file-path|-kf <path> or --stdout");
        }
        if (toStdout && (parsed.force || groupName)) {
            throw CliError("protect: --force and --group apply only to --key-file-path");
        }
        if (fingerprintText) parsed.fingerprint = ParseFingerprintHex(*fingerprintText);

        parsed.serviceName = *serviceName;
        parsed.secretName = *secretName;
        parsed.keyFilePath = keyFilePath;
        parsed.groupName = groupName;
        out = std::move(parsed);
        return ParseOutcome::Run;
    }

    // Same argv[2]-onward convention as ParseProvisionArgs above.
    ParseOutcome ParseRetireArgs(int argc, char *argv[], RetireArgs &out) {
        std::optional<std::string> serviceName;
        std::optional<std::string> fingerprintText;
        std::optional<std::string> providerText;
        std::optional<std::string> versionText;
        bool corrupt = false;

        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--service-name" || arg == "-sn") {
                SetOnce(serviceName, "--service-name", FlagValue(argc, argv, i, arg, "--service-name"));
            } else if (arg == "--fingerprint" || arg == "-fp") {
                SetOnce(fingerprintText, "--fingerprint", FlagValue(argc, argv, i, arg, "--fingerprint"));
            } else if (arg == "--provider") {
                SetOnce(providerText, "--provider", FlagValue(argc, argv, i, arg, "--provider"));
            } else if (arg == "--version") {
                SetOnce(versionText, "--version", FlagValue(argc, argv, i, arg, "--version"));
            } else if (arg == "--corrupt") {
                if (corrupt) {
                    throw CliError("give --corrupt at most once");
                }
                corrupt = true;
            } else {
                throw CliError("unrecognized argument for `retire`: " + ShownArgument(arg));
            }
        }

        if (!serviceName) throw CliError("retire: missing required --service-name|-sn");
        if (fingerprintText && corrupt) {
            throw CliError(
                "retire: --fingerprint and --corrupt are mutually exclusive: a KEK with a readable fingerprint is "
                "not corrupt");
        }
        if (!fingerprintText && !corrupt) {
            throw CliError(
                "retire: missing required --fingerprint|-fp (the 64-hex-character value printed by provision), or "
                "--corrupt for a key under the service's name that fails its KEK checks");
        }

        out.serviceName = *serviceName;
        out.corrupt = corrupt;
        if (fingerprintText) {
            out.fingerprint = ParseFingerprintHex(*fingerprintText);
        }
        if (providerText) {
            if (*providerText == "tpm") {
                out.provider = KekProvider::Tpm;
            } else if (*providerText == "software") {
                out.provider = KekProvider::Software;
            } else {
                throw CliError("--provider must be `tpm` or `software`, got " + ShownArgument(*providerText));
            }
        }
        if (versionText) {
            if (*versionText == "1") {
                out.version = 1;
            } else if (*versionText == "2") {
                out.version = 2;
            } else {
                throw CliError("--version must be `1` or `2`, got " + ShownArgument(*versionText));
            }
        }
        return ParseOutcome::Run;
    }

    // Same argv[2]-onward convention as ParseProvisionArgs above.
    ParseOutcome ParseStatusArgs(int argc, char *argv[], StatusArgs &out) {
        std::optional<std::string> serviceName;
        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--service-name" || arg == "-sn") {
                SetOnce(serviceName, "--service-name", FlagValue(argc, argv, i, arg, "--service-name"));
            } else {
                throw CliError("unrecognized argument for `status`: " + ShownArgument(arg));
            }
        }
        if (!serviceName) throw CliError("status: missing required --service-name|-sn");
        out.serviceName = *serviceName;
        return ParseOutcome::Run;
    }

    // The AAD prefixes the ports bind (docs/specs/aead-sessions-v1.md
    // section 15.3): .NET's ProtectedConfigurationPurpose.AadFor and
    // ProtectedCacheBase.
    constexpr char kAadPrefixConfiguration[] = "HkdfGuard.EncryptedConfiguration:";
    constexpr char kAadPrefixCache[] = "HkdfGuard.Cache:";

    // A decrypt flag's value (argv[i + 1]): present, not empty, and not
    // starting with '-'. Without that last rule a forgotten value swallows
    // the next flag: `-kf --value-stdin` would read a key file named
    // "--value-stdin" and drop the flag. No legitimate value starts with '-':
    // not base64, a service name, an algorithm or a purpose, and a path can
    // be written .\-name. The value itself is never echoed.
    std::string DecryptFlagValue(int argc, char *argv[], int &i, const std::string &flag, const char *longName) {
        return FlagValue(argc, argv, i, flag, longName);
    }

    // rewrap (docs/specs/aead-sessions-v1.md section 17.6): every flag at
    // most once, no value starting with '-', wrap's own flags refused by
    // name - rewrap keeps the key file's DEK and its readers.
    ParseOutcome ParseRewrapArgs(int argc, char *argv[], RewrapArgs &out) {
        std::optional<std::string> keyFilePath;
        std::optional<std::string> serviceName;
        std::optional<std::string> fingerprint;
        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--service-name" || arg == "-sn") {
                SetOnce(serviceName, "--service-name", DecryptFlagValue(argc, argv, i, arg, "--service-name"));
            } else if (arg == "--key-file-path" || arg == "-kf") {
                SetOnce(keyFilePath, "--key-file-path", DecryptFlagValue(argc, argv, i, arg, "--key-file-path"));
            } else if (arg == "--fingerprint" || arg == "-fp") {
                SetOnce(fingerprint, "--fingerprint", DecryptFlagValue(argc, argv, i, arg, "--fingerprint"));
            } else if (arg == "--dek-stdin" || arg == "--dek-file" || arg == "--dek-envelope-stdin" ||
                       arg == "--dek-envelope-file" || arg == "--force" || arg == "-f" || arg == "--group" ||
                       arg == "-g") {
                throw CliError(arg + " is not valid for `rewrap`: it re-wraps the key file's own DEK, in place, "
                                     "keeping its readers");
            } else {
                throw CliError("unrecognized argument for `rewrap`: " + ShownArgument(arg));
            }
        }
        if (!keyFilePath) throw CliError("rewrap: missing required --key-file-path|-kf");
        if (!serviceName) throw CliError("rewrap: missing required --service-name|-sn");
        out.keyFilePath = *keyFilePath;
        out.serviceName = *serviceName;
        if (fingerprint) {
            out.fingerprint = ParseFingerprintHex(*fingerprint);
        }
        return ParseOutcome::Run;
    }

    // Even-length hex, either case, as bytes; nullopt for anything else. An
    // empty string is no bytes.
    std::optional<std::vector<uint8_t>> ParseHexBytes(const std::string &text) {
        if (text.size() % 2 != 0) {
            return std::nullopt;
        }
        auto nibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        std::vector<uint8_t> bytes(text.size() / 2);
        for (size_t i = 0; i < bytes.size(); ++i) {
            const int hi = nibble(text[2 * i]);
            const int lo = nibble(text[2 * i + 1]);
            if (hi < 0 || lo < 0) {
                return std::nullopt;
            }
            bytes[i] = static_cast<uint8_t>((hi << 4) | lo);
        }
        return bytes;
    }

    // The ports' AAD for a secret name: the prefix, then the name's UTF-8
    // with ASCII a-z upper-cased and every other character unchanged - what
    // .NET's ToUpperInvariant does to the names the ports use, without
    // folding anything outside ASCII ("Café" binds "CAFé").
    std::vector<uint8_t> PortAad(const char *prefix, const std::string &secretName) {
        std::vector<uint8_t> aad(prefix, prefix + std::string_view(prefix).size());
        aad.reserve(aad.size() + secretName.size());
        for (const char c : secretName) {
            aad.push_back(static_cast<uint8_t>((c >= 'a' && c <= 'z') ? c - ('a' - 'A') : c));
        }
        return aad;
    }

    // Same argv[2]-onward convention as ParseProvisionArgs above. The rules
    // of docs/specs/aead-sessions-v1.md section 15.1: every flag at most
    // once, no value starting with '-', unknown flags and other commands'
    // flags refused. A --secret-name with an unpaired surrogate never gets
    // here: wmain refuses any argument that isn't valid Unicode, as .NET
    // refuses such a name.
    ParseOutcome ParseDecryptArgs(int argc, char *argv[], DecryptArgs &out) {
        std::optional<std::string> keyFilePath;
        std::optional<std::string> serviceName;
        std::optional<std::string> secretName;
        std::optional<std::string> algorithm;
        std::optional<std::string> purpose;
        std::optional<std::string> aadHex;
        std::optional<ValueSource> source;
        std::string value;
        std::optional<DecryptOutput> output;
        // A second value source or output mode is refused rather than
        // letting the last win, as for wrap's DEK sources.
        auto oneSource = [&](ValueSource s) {
            if (source) {
                throw CliError("give exactly one of --value, --value-stdin or --value-file");
            }
            source = s;
        };
        auto oneOutput = [&](DecryptOutput o) {
            if (output) {
                throw CliError("give at most one of --raw or --base64");
            }
            output = o;
        };

        for (int i = 2; i < argc; ++i) {
            std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--key-file-path" || arg == "-kf") {
                SetOnce(keyFilePath, "--key-file-path", DecryptFlagValue(argc, argv, i, arg, "--key-file-path"));
            } else if (arg == "--service-name" || arg == "-sn") {
                SetOnce(serviceName, "--service-name", DecryptFlagValue(argc, argv, i, arg, "--service-name"));
            } else if (arg == "--secret-name" || arg == "-sid") {
                SetOnce(secretName, "--secret-name", DecryptFlagValue(argc, argv, i, arg, "--secret-name"));
            } else if (arg == "--algorithm" || arg == "-alg") {
                std::string v = DecryptFlagValue(argc, argv, i, arg, "--algorithm");
                // Exactly these names. The older "aes-256-gcm" spellings
                // name other formats elsewhere, so they are not aliases.
                if (v != "aesgcm256" && v != "chachapoly") {
                    throw CliError("--algorithm must be `aesgcm256` or `chachapoly`, got " + ShownArgument(v));
                }
                SetOnce(algorithm, "--algorithm", v);
            } else if (arg == "--purpose") {
                std::string v = DecryptFlagValue(argc, argv, i, arg, "--purpose");
                if (v != "configuration" && v != "cache" && v != "none") {
                    throw CliError("--purpose must be `configuration`, `cache` or `none`, got " + ShownArgument(v));
                }
                SetOnce(purpose, "--purpose", v);
            } else if (arg == "--value" || arg == "-v") {
                std::string v = DecryptFlagValue(argc, argv, i, arg, "--value");
                oneSource(ValueSource::Argument);
                value = std::move(v);
            } else if (arg == "--value-stdin") {
                oneSource(ValueSource::Stdin);
            } else if (arg == "--value-file") {
                std::string v = DecryptFlagValue(argc, argv, i, arg, "--value-file");
                oneSource(ValueSource::File);
                value = std::move(v);
            } else if (arg == "--aad-hex") {
                // May be empty (--aad-hex ""), unlike every other value.
                if (i + 1 >= argc) {
                    throw CliError("--aad-hex requires a value (\"\" for none)");
                }
                std::string v = argv[++i];
                if (!v.empty() && v.front() == '-') {
                    throw CliError("--aad-hex requires a value, but the next argument starts with '-'");
                }
                SetOnce(aadHex, "--aad-hex", v);
            } else if (arg == "--raw") {
                oneOutput(DecryptOutput::Raw);
            } else if (arg == "--base64") {
                oneOutput(DecryptOutput::Base64);
            } else if (arg == "--dek-stdin" || arg == "--dek-file" || arg == "--force" || arg == "-f" ||
                       arg == "--group" || arg == "-g") {
                throw CliError(arg + " is not valid for `decrypt`; it belongs to `wrap`");
            } else if (arg == "--fingerprint" || arg == "-fp" || arg == "--corrupt" || arg == "--provider" ||
                       arg == "--version") {
                throw CliError(arg + " is not valid for `decrypt`; it belongs to `retire`");
            } else {
                throw CliError("unrecognized argument for `decrypt`: " + ShownArgument(arg));
            }
        }

        if (!keyFilePath) throw CliError("decrypt: missing required --key-file-path|-kf");
        if (!serviceName) throw CliError("decrypt: missing required --service-name|-sn");
        if (!algorithm) throw CliError("decrypt: missing required --algorithm|-alg <aesgcm256|chachapoly>");
        if (!source) throw CliError("decrypt: missing required --value, --value-stdin or --value-file <path>");

        if (aadHex) {
            if (secretName || purpose) {
                throw CliError("decrypt: --aad-hex can't be combined with --secret-name or --purpose");
            }
            std::optional<std::vector<uint8_t>> bytes = ParseHexBytes(*aadHex);
            if (!bytes) {
                throw CliError("--aad-hex must be an even number of hex digits (0-9, a-f, A-F)");
            }
            out.aad = std::move(*bytes);
        } else if (purpose && *purpose == "none") {
            if (secretName) {
                throw CliError("decrypt: --purpose none takes no --secret-name");
            }
            // No AAD: out.aad stays empty.
        } else if (!secretName) {
            throw CliError("decrypt: missing required --secret-name|-sid (or --purpose none, or --aad-hex)");
        } else {
            out.aad = PortAad(purpose && *purpose == "cache" ? kAadPrefixCache : kAadPrefixConfiguration, *secretName);
        }

        out.keyFilePath = *keyFilePath;
        out.serviceName = *serviceName;
        out.algorithm = (*algorithm == "aesgcm256") ? HKDFGUARD_AEAD_AES_256_GCM : HKDFGUARD_AEAD_CHACHA20_POLY1305;
        out.valueSource = *source;
        out.value = std::move(value);
        out.output = output.value_or(DecryptOutput::Text);
        return ParseOutcome::Run;
    }

    // MARK: - The plaintext's one buffer

    // One kind of plaintext this tool reads from stdin or a file: `wrap`'s
    // DEK (always base64), or `protect`'s secret. The messages are fixed: no
    // error names a character, offset or bit pattern of the input, so a
    // mistyped DEK or secret never puts part of itself into a log.
    struct InputKind {
        // The most text accepted.
        size_t maxText;
        const char *subject;   // "the DEK"
        const char *stdinFlag; // "--dek-stdin"
        const char *fileFlag;  // "--dek-file"
        const char *fileKind;  // for RequireTrustedDekFile
        const char *expected;  // completes "... is longer than N bytes; expected"
        const char *invalidBase64;
        const char *terminal; // refusing to read it from an interactive console
        const char *utf16;    // refusing UTF-16 input
    };

    // A 32-byte DEK is 44 base64 characters; 64 leaves room for a UTF-8
    // byte-order mark and a trailing CRLF, and nothing longer can be a valid
    // DEK under the rules DecodeBase64 applies.
    constexpr InputKind kDekInput{
        .maxText = 64,
        .subject = "the DEK",
        .stdinFlag = "--dek-stdin",
        .fileFlag = "--dek-file",
        .fileKind = "a plaintext DEK file",
        .expected = "base64 of a 32-byte DEK",
        .invalidBase64 =
            "the DEK input is not valid base64 (standard alphabet, padded, at most one trailing newline)",
        .terminal =
            "refusing to read the DEK from an interactive terminal, where it would be echoed and kept in the "
            "scrollback; pipe it in instead, e.g. $dekBase64 | hkdfguard.exe wrap ... --dek-stdin",
        .utf16 =
            "the DEK input is UTF-16 encoded; send it as ASCII or UTF-8 base64 text "
            "(in PowerShell, set [Console]::OutputEncoding or $OutputEncoding to UTF-8)",
    };

    // A UTF-8 byte-order mark, the base64 of the longest secret, and a CRLF.
    constexpr InputKind kSecretInput{
        .maxText = 3 + (HKDFGUARD_SECRET_MAX_LEN + 2) / 3 * 4 + 2,
        .subject = "the secret",
        .stdinFlag = "--secret-stdin",
        .fileFlag = "--secret-file",
        .fileKind = "a plaintext secret file",
        .expected = "a secret of at most 256 bytes (or its base64, with --base64)",
        .invalidBase64 =
            "the secret input is not valid base64 (standard alphabet, padded, at most one trailing newline)",
        .terminal =
            "refusing to read the secret from an interactive terminal, where it would be echoed and kept in the "
            "scrollback; pipe it in instead, e.g. $secret | hkdfguard.exe protect ... --secret-stdin",
        .utf16 =
            "the secret input is UTF-16 encoded; send it as UTF-8, or as base64 with --base64 "
            "(in PowerShell, set [Console]::OutputEncoding or $OutputEncoding to UTF-8)",
    };
    static_assert(HKDFGUARD_SECRET_MAX_LEN == 256, "kSecretInput's message states the limit");

    // Every copy of the plaintext this program makes - the text it reads,
    // and the bytes that decodes to - lives in one fixed
    // allocation, never grown or moved, wiped before it's freed. It is
    // locked into RAM with VirtualLock, so the plaintext is never written to
    // the page file. One page, well inside the default minimum working set
    // VirtualLock draws on. One allocation, not one per buffer, because locks
    // work on whole pages.
    //
    // This covers the CLI's own copies. Windows has no process-wide memory
    // lock, so the library's transient copies (on its stack, while it wraps)
    // are not locked; process hardening (see main) still keeps them out of
    // crash dumps and away from same-user processes.
    class InputScratch {
    public:
        const InputKind &input;
        // One byte more than accepted, so over-long input is detected
        // without reading past the buffer.
        const size_t textCapacity;
        // Enough for any base64 decoding of input.maxText characters.
        const size_t decodedCapacity;

        explicit InputScratch(const InputKind &kind)
            : input(kind), textCapacity(kind.maxText + 1), decodedCapacity((kind.maxText / 4) * 3 + 3),
              size_(textCapacity + decodedCapacity),
              base_(static_cast<BYTE *>(VirtualAlloc(nullptr, size_, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE))) {
            if (base_ == nullptr) {
                throw CliError(std::string("could not allocate ") + kind.subject + "'s buffer: " + FormatWin32Error(GetLastError()));
            }
            locked_ = VirtualLock(base_, size_) != FALSE;
            if (!locked_) {
                const DWORD lockError = GetLastError();
                Printf(stderr,
                        "warning: could not lock %s's buffer into memory (VirtualLock: %s); it could be "
                        "written to the page file\n",
                        kind.subject, FormatWin32Error(lockError).c_str());
            }
        }

        ~InputScratch() {
            SecureZeroMemory(base_, size_);
            if (locked_) {
                VirtualUnlock(base_, size_);
            }
            VirtualFree(base_, 0, MEM_RELEASE);
        }

        InputScratch(const InputScratch &) = delete;
        InputScratch &operator=(const InputScratch &) = delete;
        InputScratch(InputScratch &&) = delete;
        InputScratch &operator=(InputScratch &&) = delete;

        char *text() { return reinterpret_cast<char *>(base_); }
        BYTE *decoded() { return base_ + textCapacity; }

        // Wipes the text as soon as it has been decoded.
        void WipeText() {
            SecureZeroMemory(base_, textCapacity);
            textLen = 0;
        }

        size_t textLen = 0;
        size_t decodedLen = 0;

    private:
        const size_t size_;
        BYTE *base_ = nullptr;
        bool locked_ = false;
    };

    // Reads at most input.maxText bytes from `in` into scratch's text
    // buffer, refusing more. `what` names the source in errors ("the DEK on
    // stdin", "--dek-file"). Uses ReadFile, not the C runtime's fread: the
    // CRT keeps its own buffer for a FILE stream, which would hold a copy of
    // the text this code could neither lock nor wipe.
    void ReadBoundedInto(HANDLE in, const std::string &what, InputScratch &scratch) {
        for (;;) {
            DWORD got = 0;
            DWORD room = static_cast<DWORD>(scratch.textCapacity - scratch.textLen);
            if (!ReadFile(in, scratch.text() + scratch.textLen, room, &got, nullptr)) {
                DWORD err = GetLastError();
                if (err == ERROR_BROKEN_PIPE) {
                    break; // the writing end of a pipe closed: end of input
                }
                throw CliError("failed to read " + what + ": " + FormatWin32Error(err));
            }
            if (got == 0) {
                break;
            }
            scratch.textLen += got;
            if (scratch.textLen > scratch.input.maxText) {
                // UTF-16 doubles the text, so it may be over the limit
                // before InputText could say why: name it here instead.
                const auto *bytes = reinterpret_cast<const unsigned char *>(scratch.text());
                if ((bytes[0] == 0xFF && bytes[1] == 0xFE) || (bytes[0] == 0xFE && bytes[1] == 0xFF)) {
                    throw CliError(scratch.input.utf16);
                }
                throw CliError(what + " is longer than " + std::to_string(scratch.input.maxText) +
                               " bytes; expected " + scratch.input.expected);
            }
        }
        // Empty input is reported by InputText.
    }

    void ReadInputFromStdin(InputScratch &scratch) {
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        if (in == nullptr || in == INVALID_HANDLE_VALUE) {
            throw CliError(std::string("no stdin to read ") + scratch.input.subject + " from for " +
                           scratch.input.stdinFlag);
        }
        // A DEK or secret typed or pasted at a console is echoed and stays in the
        // console's scrollback: refuse a console outright rather than read
        // it. GetConsoleMode succeeds only on a console input handle - a pipe
        // or a file fails it - so this doesn't refuse NUL or other character
        // devices, which are not consoles.
        DWORD consoleMode = 0;
        if (GetConsoleMode(in, &consoleMode)) {
            throw CliError(scratch.input.terminal);
        }
        ReadBoundedInto(in, std::string(scratch.input.subject) + " on stdin", scratch);
    }

    // All ones if `a` and `b` are both negative, else zero - without a
    // branch: their AND is negative exactly then, and its sign bit, taken
    // through an unsigned shift (fully defined, unlike a signed one), is
    // stretched into a mask by negation.
    inline int32_t BothNegativeMask(int32_t a, int32_t b) {
        return -static_cast<int32_t>(static_cast<uint32_t>(a & b) >> 31);
    }

    // The 6-bit value of a standard-alphabet base64 character, or -1 - in
    // constant time: no branch and no table lookup depends on `c`, which is
    // a character of the secret DEK text. The same arithmetic as base64ct and
    // libsodium: start at -1 and, for each range, add a correction masked to
    // apply only when `c` is in it. Every term is computed for every
    // character.
    inline int32_t Base64ValueCt(uint8_t c) {
        const int32_t ch = c;
        int32_t value = -1;
        value += BothNegativeMask(('A' - 1) - ch, ch - ('Z' + 1)) & (ch - 'A' + 1);      // 'A'..'Z' -> 0..25
        value += BothNegativeMask(('a' - 1) - ch, ch - ('z' + 1)) & (ch - 'a' + 26 + 1); // 'a'..'z' -> 26..51
        value += BothNegativeMask(('0' - 1) - ch, ch - ('9' + 1)) & (ch - '0' + 52 + 1); // '0'..'9' -> 52..61
        value += BothNegativeMask(('+' - 1) - ch, ch - ('+' + 1)) & (62 + 1);            // '+' -> 62
        value += BothNegativeMask(('/' - 1) - ch, ch - ('/' + 1)) & (63 + 1);            // '/' -> 63
        return value;
    }

    // The input text without its framing:
    //
    //   - A leading UTF-8 byte-order mark (EF BB BF) is skipped: some
    //     PowerShell and .NET configurations prepend one when piping text to
    //     a native process. A UTF-16 byte-order mark is refused as such, since
    //     the fix there is on the sending side.
    //   - Exactly one trailing newline (LF or CRLF) is tolerated, as written
    //     by `echo`, `printf '%s\n'` or an editor. Nothing else: no other
    //     whitespace, anywhere.
    //
    // What is left must not be empty.
    std::span<const uint8_t> InputText(InputScratch &scratch) {
        const auto *text = reinterpret_cast<const uint8_t *>(scratch.text());
        size_t len = scratch.textLen;
        if (len >= 3 && text[0] == 0xEF && text[1] == 0xBB && text[2] == 0xBF) {
            text += 3;
            len -= 3;
        } else if (len >= 2 && ((text[0] == 0xFF && text[1] == 0xFE) || (text[0] == 0xFE && text[1] == 0xFF))) {
            throw CliError(scratch.input.utf16);
        }
        if (len >= 1 && text[len - 1] == '\n') {
            --len;
            if (len >= 1 && text[len - 1] == '\r') {
                --len;
            }
        }
        if (len == 0) {
            throw CliError(std::string(scratch.input.subject) + " input is empty");
        }
        return {text, len};
    }

    // Decodes scratch's text into its decoded bytes: InputText's framing,
    // then these rules:
    //
    //   - Strict standard base64 (RFC 4648 section 4, the `+/` alphabet)
    //     with canonical padding: a length that's a multiple of 4, `=` only
    //     as the last one or two characters, and the unused bits before the
    //     padding zero.
    //
    // Constant time with respect to the secret text: every character goes
    // through Base64ValueCt, problems are
    // collected into one flag rather than reported where they're found, and
    // the flag is checked once, after the whole input has been processed.
    // Only public facts decide anything earlier: the length, where the
    // padding is, the byte-order mark and the trailing newline. Any malformed
    // input gets the same fixed message, which names no character, offset or
    // bit pattern. Decodes straight into the locked buffer, so no decoded
    // byte is ever anywhere else, and wipes its own temporaries.
    void DecodeBase64(InputScratch &scratch) {
        const std::span<const uint8_t> framed = InputText(scratch);
        const uint8_t *text = framed.data();
        const size_t len = framed.size();
        if (len % 4 != 0) {
            throw CliError(scratch.input.invalidBase64);
        }
        // How many '=' end the input: a public fact, the plaintext's length
        // (a DEK's always ends in exactly one). A data character there just
        // means no padding, and is decoded like any other.
        const size_t padding = (text[len - 1] == '=') ? ((text[len - 2] == '=') ? 2 : 1) : 0;
        const size_t decodedLen = len / 4 * 3 - padding;
        if (decodedLen > scratch.decodedCapacity) {
            throw CliError(scratch.input.invalidBase64);
        }

        BYTE *out = scratch.decoded();
        size_t written = 0;
        uint32_t bad = 0;    // nonzero once anything is wrong; checked only at the end
        int32_t v[4] = {};   // the current group's four 6-bit values
        uint32_t group = 0;  // and the 24 bits they make
        for (size_t i = 0; i < len; i += 4) {
            const bool last = (i + 4 == len);
            for (size_t j = 0; j < 4; ++j) {
                // Padding positions (public: fixed by the length and the
                // count above) decode as 0. Everywhere else, including any
                // '=' out of place, the constant-time lookup decides, and -1
                // sets the flag.
                const bool isPadding = last && j >= 4 - padding;
                v[j] = isPadding ? 0 : Base64ValueCt(text[i + j]);
                bad |= static_cast<uint32_t>(v[j]) >> 31;
            }
            group = (static_cast<uint32_t>(v[0] & 0x3F) << 18) | (static_cast<uint32_t>(v[1] & 0x3F) << 12) |
                    (static_cast<uint32_t>(v[2] & 0x3F) << 6) | static_cast<uint32_t>(v[3] & 0x3F);
            if (last) {
                // Canonical: the bits the padding leaves unused must be zero.
                const uint32_t unusedBits = (padding == 2) ? 0xFFFFu : (padding == 1) ? 0xFFu : 0u;
                bad |= (group & unusedBits);
            }
            out[written++] = static_cast<BYTE>(group >> 16);
            if (!last || padding != 2) out[written++] = static_cast<BYTE>(group >> 8);
            if (!last || padding < 1) out[written++] = static_cast<BYTE>(group);
        }
        SecureZeroMemory(v, sizeof(v));
        SecureZeroMemory(&group, sizeof(group));
        if (bad != 0) {
            // The partly decoded bytes stay in the locked buffer, which its
            // destructor wipes as this exception unwinds.
            throw CliError(scratch.input.invalidBase64);
        }
        scratch.decodedLen = written;
    }

    // `protect`'s input as the secret it stands for, in scratch's decoded
    // bytes: base64 of it with `base64`, otherwise the text itself, exactly,
    // once InputText has taken its framing off - so a secret that really ends
    // in a newline or starts with a byte-order mark needs --base64. 1 to 256
    // bytes either way.
    void DecodeSecret(InputScratch &scratch, bool base64) {
        size_t len = 0;
        if (base64) {
            DecodeBase64(scratch);
            len = scratch.decodedLen;
        } else {
            const std::span<const uint8_t> text = InputText(scratch);
            len = text.size();
            if (len <= HKDFGUARD_SECRET_MAX_LEN) {
                std::memcpy(scratch.decoded(), text.data(), len);
            }
        }
        scratch.WipeText(); // the text has served its only purpose
        if (len == 0 || len > HKDFGUARD_SECRET_MAX_LEN) {
            throw CliError("the secret must be 1 to " + std::to_string(HKDFGUARD_SECRET_MAX_LEN) + " bytes, got " +
                           std::to_string(len));
        }
        scratch.decodedLen = len;
    }

    // MARK: - Wrap / provision

    // decrypt's own failure categories (docs/specs/aead-sessions-v1.md
    // section 15.6): stable stems that tests on every platform match.
    constexpr char kValueMalformed[] = "value is not a valid encrypted value";
    constexpr char kPlaintextNotText[] = "plaintext is not printable text; use --raw or --base64";

    // The status code's name in include/hkdfguard.h, for messages that name
    // it (decrypt's, per section 15.6).
    std::string StatusName(int32_t code) {
        const char *name = hkdfguard::StatusCodeName(code);
        return name != nullptr ? std::string(name) : "status " + std::to_string(code);
    }

    std::string DescribeStatus(int32_t code) {
        switch (code) {
            case HKDFGUARD_OK: return "success";
            case HKDFGUARD_ERR_INVALID_ARGUMENT: return "invalid argument (null pointer or wrong DEK length)";
            case HKDFGUARD_ERR_BUFFER_TOO_SMALL: return "output buffer too small";
            case HKDFGUARD_ERR_PROVIDER_UNAVAILABLE: return "payload version 2 is unavailable on this host: the TPM can't be used for it, and the KeyStoragePolicy (or an existing TPM KEK) rules out the software key store -- event 2008 in the Application log names the reason";
            case HKDFGUARD_ERR_PROVIDER_ERROR: return "KEK provider/key open or create failed";
            case HKDFGUARD_ERR_CRYPTO_ERROR: return "a cryptographic operation failed";
            case HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED: return "AES-GCM authentication failed";
            case HKDFGUARD_ERR_PAYLOAD_MALFORMED: return "wrapped payload is not valid";
            case HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED: return "wrapped payload uses a format version this build does not understand";
            case HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED: return "wrapped payload is not the payload version this host uses (version 2 unless ClassicalMode is 1): it was wrapped under the other setting, and this host accepts one version only";
            case HKDFGUARD_ERR_INTERNAL_ERROR: return "an internal error occurred in HkdfGuard.dll";
            case HKDFGUARD_ERR_PROCESS_HARDENING_FAILED: return "could not harden this process against memory disclosure (crash-report heap, same-user debugging and code injection)";
            case HKDFGUARD_ERR_INVALID_SERVICE_NAME: return "service name is missing or malformed (ASCII letters, digits and '.' only, 1-128 bytes, not starting with '.', no \"..\")";
            case HKDFGUARD_ERR_POLICY_INVALID: return "invalid machine policy: HKLM\\Software\\Policies\\HkdfGuard\\KeyStoragePolicy is not 0, 1 or 2, SecurityModel or ClassicalMode is not 0 or 1, a Session* value is out of range, or PayloadEncryptMaxAgeSeconds / PayloadMaxAgeSeconds is not 60..315360000 or the encrypt limit is above the other, or KeyRootPaths is not a REG_MULTI_SZ of 1 to 64 distinct absolute folders (none a drive root)";
            case HKDFGUARD_ERR_WIN_GROUP_INVALID: return "a KeyUseGroups or DeployerGroups policy entry is unresolvable, not a group, over-broad, or not host-local (or a deployer group's members could not be read)";
            case HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH: return "wrapped payload was not produced under this service's current KEK";
            case HKDFGUARD_ERR_KEK_NOT_FOUND: return "no KEK is provisioned for this service";
            case HKDFGUARD_ERR_KEK_ACCESS_DENIED: return "this KEK exists, but this account is not authorized to use it";
            case HKDFGUARD_ERR_KEK_INVALID: return "a KEK already exists under this service name, but its ACL is missing, lacks SYSTEM/Administrators, or grants an over-broad principal - it was left untouched; investigate it, or provision under a new (versioned) service name";
            case HKDFGUARD_ERR_FILE_NOT_FOUND: return "the wrapped-key file does not exist";
            case HKDFGUARD_ERR_FILE_ACCESS_DENIED: return "this account may not read the wrapped-key file";
            case HKDFGUARD_ERR_FILE_IO: return "the wrapped-key file is not a regular file, is open for writing, or could not be read";
            case HKDFGUARD_ERR_FILE_TOO_SHORT: return "the wrapped-key file is shorter than a wrapped key";
            case HKDFGUARD_ERR_FILE_TOO_LONG: return "the wrapped-key file is longer than a wrapped key";
            case HKDFGUARD_ERR_FILE_PLAINTEXT_KEY: return "the file looks like an UNWRAPPED 32-byte key (raw, optionally with a line ending, or its hex or base64) - it may hold a plaintext key; treat it as exposed";
            case HKDFGUARD_ERR_FILE_MALFORMED: return "the wrapped-key file is the right size but does not hold a valid wrapped key";
            case HKDFGUARD_ERR_FILE_UNTRUSTED: return "the wrapped-key path is, or passes through, a symbolic link, junction or other reparse point, uses an 8.3 short name, or is not on a local drive (UNC, mapped or SUBST drive, device); or the file or a folder above it is owned by, or lets, an untrusted account write or replace it (trusted are SYSTEM, Administrators and TrustedInstaller, plus the deployer groups and their members under the production security model, or this account under the developer model); or a folder above it, other than the drive root, lets such an account create files or folders in it (as C:\\ProgramData and C:\\Windows\\Temp do)";
            case HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS: return "the wrapped-key file is not under a folder the policy allows key files in (HKLM\\Software\\Policies\\HkdfGuard\\KeyRootPaths; default %SystemDrive%\\HkdfGuardKeys), so it was not opened; move it under one of those folders, or add its folder to KeyRootPaths";
            case HKDFGUARD_ERR_SESSION_SUSPENDED: return "the key file's session is suspended: its keys could not be revealed again from the key file and KEK (events 2009 and 2010 in the Application log say why); retry later";
            case HKDFGUARD_ERR_SESSION_LIMIT_REACHED: return "this process already holds the policy's maximum number of key files";
            case HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED: return "this key has reached its encryption limit in this process; rotate the DEK";
            case HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED: return "the algorithm is not one this HkdfGuard.dll supports";
            case HKDFGUARD_ERR_CIPHERTEXT_MALFORMED: return kValueMalformed;
            case HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED: return "the value failed authentication: wrong key file, service, secret name, purpose or algorithm, or the value was altered";
            case HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED: return "the session's keys could not be locked into memory as the SessionRequireLockedMemory policy requires (event 2005 in the Application log says why)";
            case HKDFGUARD_ERR_KEY_ROTATION_REQUIRED: return "the DEK is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new DEK; values it made still decrypt";
            case HKDFGUARD_ERR_PAYLOAD_EXPIRED: return "the DEK is older than the policy's PayloadMaxAgeSeconds, or dated more than 300 seconds ahead of this host's clock while an age limit is set, and can't be used (event 2014 in the Application log gives its dek_created_at and which limit)";
            case HKDFGUARD_ERR_DELIVERY_UNSUPPORTED: return "envelope delivery is unavailable here: this Windows has no CNG ML-KEM-1024 and ML-DSA-87 (Windows 11 24H2 or Windows Server 2025 and later), or ClassicalMode is 1";
            case HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND: return "the service has no delivery key; run `hkdfguard delivery-key create` first";
            case HKDFGUARD_ERR_ENVELOPE_MALFORMED: return "not a delivery envelope this version understands";
            case HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE: return "the envelope was sealed for another service";
            case HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY: return "the envelope was sealed to a key that is not this service's current or previous delivery key";
            case HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED: return "the envelope's signer is not pinned for this service in the policy (HKLM\\Software\\Policies\\HkdfGuard\\PinnedSigners)";
            case HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID: return "the envelope's signature does not verify";
            case HKDFGUARD_ERR_ENVELOPE_EXPIRED: return "the envelope has expired, is not yet valid, or is older than the policy allows";
            case HKDFGUARD_ERR_ENVELOPE_REPLAYED: return "the envelope was accepted before, or is older than one that was";
            case HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED: return "the envelope's DEK or secret failed authentication after decapsulation";
            case HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED: return "the policy (RequireSignedDelivery or DeliveryRequireSignedSecrets) requires this service's DEK or secrets to be delivered signed and sealed";
            case HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET: return "the sealed secret was sealed under another secret name";
            default: return "unknown status code " + std::to_string(code);
        }
    }

    // The failure an operator is most likely to hit when wrapping, with the
    // command that fixes it.
    std::string NoKekMessage(const std::string &service) {
        return "no KEK is provisioned for service \"" + service + "\"; run `" + kProgramNameNarrow +
               " provision --service-name " + service + "` first";
    }

    // Calls hkdfguard_wrap_dek, retrying once at the library-reported required
    // size if the initial buffer was too small. Never provisions a KEK - a missing
    // KEK surfaces as HKDFGUARD_ERR_KEK_NOT_FOUND, with a hint pointing at
    // this tool's "provision" subcommand.
    std::vector<uint8_t> WrapDek(const std::string &service, const BYTE *dek, size_t dekLen) {
        std::vector<uint8_t> wrapped(static_cast<size_t>(kInitialWrappedCapacity));
        int32_t wrappedLen = static_cast<int32_t>(wrapped.size());

        int32_t rc = hkdfguard_wrap_dek(
            service.c_str(), dek, static_cast<int32_t>(dekLen), wrapped.data(), &wrappedLen);

        if (rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL) {
            // wrappedLen now holds the size the library actually needs; retry once at that size.
            wrapped.assign(static_cast<size_t>(wrappedLen), 0);
            rc = hkdfguard_wrap_dek(
                service.c_str(), dek, static_cast<int32_t>(dekLen), wrapped.data(), &wrappedLen);
        }

        if (rc != HKDFGUARD_OK) {
            if (rc == HKDFGUARD_ERR_KEK_NOT_FOUND) {
                throw CliError(NoKekMessage(service));
            }
            std::string message = "hkdfguard_wrap_dek failed: " + DescribeStatus(rc);
            throw CliError(message);
        }

        wrapped.resize(static_cast<size_t>(wrappedLen));
        return wrapped;
    }

    // The same for `protect`'s secret, bound to `secretName`.
    std::vector<uint8_t> WrapSecret(const std::string &service, const std::string &secretName, const BYTE *secret,
                                    size_t secretLen) {
        std::vector<uint8_t> wrapped(HKDFGUARD_SECRET_WRAPPED_MAX_LEN);
        int32_t wrappedLen = static_cast<int32_t>(wrapped.size());
        const int32_t rc = hkdfguard_wrap_secret(service.c_str(), secretName.c_str(), secret,
                                                 static_cast<int32_t>(secretLen), wrapped.data(), &wrappedLen);
        if (rc == HKDFGUARD_ERR_KEK_NOT_FOUND) {
            throw CliError(NoKekMessage(service));
        }
        if (rc != HKDFGUARD_OK) {
            throw CliError("hkdfguard_wrap_secret failed: " + DescribeStatus(rc));
        }
        wrapped.resize(static_cast<size_t>(wrappedLen));
        return wrapped;
    }

    // Makes sure the service's machine-wide KEK exists and is acceptable,
    // creating it if not. This is "provision"'s entire job - hkdfguard_wrap_dek
    // never creates a KEK, so a service's first deployment must provision one
    // here before "wrap" is ever run for it. Which principals may later
    // unwrap, and whether the KEK is TPM- or software-backed, come from the
    // machine's registry policy, not from this tool - see include/hkdfguard.h.
    //
    // hkdfguard_create_kek is called unconditionally, even when the KEK
    // already exists. It is idempotent, and for an existing key it is the
    // only call that re-verifies the key's properties and its ACL (a real
    // DACL, SYSTEM and Administrators present, nothing granted to an
    // over-broad principal). Skipping it whenever hkdfguard_kek_exists said
    // "yes" would let a pre-planted or later-widened KEK pass provisioning
    // unchecked. hkdfguard_kek_exists only chooses the message printed.
    // Returns true if this call created the KEK.
    bool EnsureKekProvisioned(const std::string &service) {
        int32_t exists = 0;
        int32_t rc = hkdfguard_kek_exists(service.c_str(), &exists);
        if (rc != HKDFGUARD_OK) {
            throw CliError("hkdfguard_kek_exists failed: " + DescribeStatus(rc));
        }

        rc = hkdfguard_create_kek(service.c_str());
        if (rc != HKDFGUARD_OK) {
            std::string message = "hkdfguard_create_kek failed: " + DescribeStatus(rc);
            if (rc == HKDFGUARD_ERR_KEK_ACCESS_DENIED) {
                // For a new KEK, NCryptFinalizeKey rejects a non-elevated
                // process with NTE_PERM (see kek_store.cpp's
                // ThrowForNCryptFailure). For an existing KEK, verification
                // reads its ACL, which a key-use-only account cannot do.
                // Either way, provisioning belongs in an elevated process.
                message += exists != 0
                               ? " (verifying an existing KEK's ACL requires an elevated process)"
                               : " (creating a new KEK requires an elevated process; this account may lack rights)";
            }
            throw CliError(message);
        }

        if (exists != 0) {
            Printf(stdout, "KEK already provisioned for service \"%s\"; verified, nothing to do\n", service.c_str());
        } else {
            Printf(stdout, "KEK provisioned for service \"%s\"\n", service.c_str());
        }
        return exists == 0;
    }

    std::string HexString(const uint8_t *bytes, size_t len) {
        static const char kDigits[] = "0123456789abcdef";
        std::string out;
        out.reserve(len * 2);
        for (size_t i = 0; i < len; ++i) {
            out.push_back(kDigits[bytes[i] >> 4]);
            out.push_back(kDigits[bytes[i] & 0x0F]);
        }
        return out;
    }

    std::string HexString(const Fingerprint &fp) {
        return HexString(fp.data(), fp.size());
    }

    // The library's answer for the KEK `service` resolves to - the one a
    // wrap would use (hkdfguard_kek_fingerprint). Returns the status code;
    // `out` is filled only on HKDFGUARD_OK.
    int32_t ReadKekFingerprint(const std::string &service, Fingerprint &out) {
        int32_t len = static_cast<int32_t>(out.size());
        int32_t rc = hkdfguard_kek_fingerprint(service.c_str(), out.data(), &len);
        if (rc == HKDFGUARD_OK && std::cmp_not_equal(len, out.size())) {
            return HKDFGUARD_ERR_INTERNAL_ERROR;
        }
        return rc;
    }

    // Enforces that --service-name - the exact value passed to
    // the hkdfguard_* calls as `service` - contains only ASCII alphanumeric
    // characters or '.', does not start with '.', and does not contain "..".
    // The library enforces the
    // same rules; checking here first gives the operator a specific message.
    void ValidateServiceCharset(const std::string &service) {
        constexpr size_t kMaxServiceLen = 128; // the ABI's limit
        if (service.size() > kMaxServiceLen) {
            throw CliError(
                "--service-name must be at most " + std::to_string(kMaxServiceLen) + " bytes, got " +
                std::to_string(service.size()));
        }
        for (wchar_t c: service) {
            bool isAsciiAlnum = (c >= L'0' && c <= L'9') || (c >= L'A' && c <= L'Z') || (c >= L'a' && c <= L'z');
            if (!isAsciiAlnum && c != L'.') {
                throw CliError(
                    "combined service name \"" + service + "\" must contain only alphanumeric characters or '.'");
            }
        }
        if (!service.empty() && (service.front() == '.' || service.find("..") != std::string::npos)) {
            throw CliError(
                "combined service name \"" + service + "\" may not start with '.' or contain \"..\"");
        }
    }

    // MARK: - Security descriptor: owner read/write, one named group read-only

    // Fetches the current process token's owner SID (TokenOwner) - the SID
    // Windows itself documents as "the default owner for objects this process
    // creates" - copied out of the token info block.
    std::vector<BYTE> GetProcessOwnerSid() {
        HANDLE hToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
            throw CliError("OpenProcessToken failed: " + FormatWin32Error(GetLastError()));
        }
        DWORD size = 0;
        GetTokenInformation(hToken, TokenOwner, nullptr, 0, &size);
        if (size == 0) {
            DWORD err = GetLastError();
            CloseHandle(hToken);
            throw CliError("GetTokenInformation(TokenOwner) size query failed: " + FormatWin32Error(err));
        }
        std::vector<BYTE> buf(size);
        BOOL ok = GetTokenInformation(hToken, TokenOwner, buf.data(), size, &size);
        DWORD err = ok ? 0 : GetLastError();
        CloseHandle(hToken);
        if (!ok) {
            throw CliError("GetTokenInformation(TokenOwner) failed: " + FormatWin32Error(err));
        }

        auto *tokenOwner = reinterpret_cast<TOKEN_OWNER *>(buf.data());
        DWORD sidLen = GetLengthSid(tokenOwner->Owner);
        std::vector<BYTE> sid(sidLen);
        if (!CopySid(sidLen, sid.data(), tokenOwner->Owner)) {
            throw CliError("CopySid(owner) failed: " + FormatWin32Error(GetLastError()));
        }
        return sid;
    }

    // Resolves `groupName` (a group on this host, e.g. "App_1234" or
    // "BUILTIN\Performance Log Users") to its SID, rejecting anything that
    // isn't actually a group account (a plain user name, for instance) so a
    // typo doesn't silently grant read access to the wrong kind of
    // principal, rejecting an over-broad group (Everyone, Users,
    // Authenticated Users, ...), and rejecting a domain group. The checks
    // are on the resolved SID and domain, so they can't be dodged by
    // spelling (e.g. "BUILTIN\Users").
    //
    // The over-broad and host-local rules are the library's own
    // (key_acl.cpp, compiled into this tool - see tools/CMakeLists.txt), so
    // --group refuses exactly what the DLL refuses as a key-use group. An
    // over-broad group would let almost any process replace a DEK the
    // service will unwrap - see the rollback note in README.md - or copy the
    // file elsewhere.
    std::vector<BYTE> ResolveGroupSid(const std::string &groupName) {
        DWORD sidSize = 0;
        DWORD domainSize = 0;
        SID_NAME_USE sidType = SidTypeUnknown;
        // First call: size query. LookupAccountNameW returns FALSE here even
        // on the expected path (buffers too small); the real signal is that
        // sidSize/domainSize come back non-zero.
        const std::wstring wideName = Utf8ToWide(groupName);
        LookupAccountNameW(nullptr, wideName.c_str(), nullptr, &sidSize, nullptr, &domainSize, &sidType);
        if (sidSize == 0) {
            throw CliError("--group \"" + groupName + "\" could not be resolved: " + FormatWin32Error(GetLastError()));
        }
        std::vector<BYTE> sid(sidSize);
        std::wstring wideDomain(domainSize, L'\0');
        if (!LookupAccountNameW(
            nullptr, wideName.c_str(), sid.data(), &sidSize, wideDomain.data(), &domainSize, &sidType)) {
            throw CliError("--group \"" + groupName + "\" could not be resolved: " + FormatWin32Error(GetLastError()));
        }
        wideDomain.resize(domainSize); // on success, the length without the NUL
        const std::string domain = WideToUtf8(wideDomain);
        if (sidType != SidTypeGroup && sidType != SidTypeAlias && sidType != SidTypeWellKnownGroup) {
            throw CliError("--group \"" + groupName + "\" does not name a group account");
        }
        if (hkdfguard::IsOverBroadSid(sid.data())) {
            throw CliError(
                "--group \"" + groupName + "\" is an over-broad group (it covers essentially every account or "
                "process on this host); name a dedicated group for the service that unwraps this key, such as "
                "a local group created for it");
        }
        // Host-local only, as the library requires of KeyUseGroups: a
        // --group reader must also be granted the KEK, and the library
        // refuses a domain group there, so a domain group here would be a
        // file ACE for readers who can never unwrap it. Judged on the domain
        // the name resolved to, not on how it was spelled, so an unqualified
        // name that falls through to a domain group is caught too.
        if (!hkdfguard::IsHostLocalAccountDomain(wideDomain)) {
            throw CliError(
                "--group \"" + groupName + "\" resolves to a group in domain \"" + domain + "\"; only groups on "
                "this host (local groups, BUILTIN, NT AUTHORITY or NT SERVICE) are accepted, as for the "
                "KeyUseGroups policy");
        }
        return sid;
    }

    // Owns every buffer a security descriptor granting "owner read/write,
    // optionally one group read-only, no one else, no inherited ACEs" needs
    // while it is in use (in POSIX terms, 0600, or 0640 with --group).
    class KeyFileSecurity {
    public:
        KeyFileSecurity(std::vector<BYTE> ownerSid, std::optional<std::vector<BYTE>> groupSid)
            : ownerSid_(std::move(ownerSid)), groupSid_(groupSid ? std::move(*groupSid) : std::vector<BYTE>{}) {
            PSID owner = SidPtr(ownerSid_);
            PSID group = groupSid_.empty() ? nullptr : SidPtr(groupSid_);

            DWORD aclSize = static_cast<DWORD>(
                sizeof(ACL) + (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) + GetLengthSid(owner) +
                (group ? (sizeof(ACCESS_ALLOWED_ACE) - sizeof(DWORD)) + GetLengthSid(group) : 0));
            // ACL buffers must be DWORD-aligned; round up rather than trust
            // the sum above to land on a boundary.
            aclSize = (aclSize + 7) & ~static_cast<DWORD>(7);

            aclBuf_.resize(aclSize);
            PACL acl = reinterpret_cast<PACL>(aclBuf_.data());
            if (!InitializeAcl(acl, aclSize, ACL_REVISION)) {
                throw CliError("InitializeAcl failed: " + FormatWin32Error(GetLastError()));
            }
            // DELETE too, so the owner can replace its own key file with the
            // next release's (`wrap --force` renames a new file over it,
            // which needs DELETE on the file replaced). Without it a
            // deployer - who, by the recommended folder grant, may only
            // create entries in the key folder, not "delete subfolders and
            // files" - couldn't, since this DACL is protected and inherits
            // nothing from the folder.
            // FILE_GENERIC_READ and FILE_GENERIC_WRITE both include
            // STANDARD_RIGHTS_* and SYNCHRONIZE, so their expansions overlap;
            // the mask is intended.
            // NOLINTNEXTLINE(misc-redundant-expression)
            if (!AddAccessAllowedAce(acl, ACL_REVISION, FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE, owner)) {
                throw CliError("AddAccessAllowedAce(owner) failed: " + FormatWin32Error(GetLastError()));
            }
            if (group != nullptr && !AddAccessAllowedAce(acl, ACL_REVISION, FILE_GENERIC_READ, group)) {
                throw CliError("AddAccessAllowedAce(group) failed: " + FormatWin32Error(GetLastError()));
            }

            if (!InitializeSecurityDescriptor(&sd_, SECURITY_DESCRIPTOR_REVISION)) {
                throw CliError("InitializeSecurityDescriptor failed: " + FormatWin32Error(GetLastError()));
            }
            if (!SetSecurityDescriptorOwner(&sd_, owner, FALSE)) {
                throw CliError("SetSecurityDescriptorOwner failed: " + FormatWin32Error(GetLastError()));
            }
            if (!SetSecurityDescriptorDacl(&sd_, TRUE, acl, FALSE)) {
                throw CliError("SetSecurityDescriptorDacl failed: " + FormatWin32Error(GetLastError()));
            }
            // Blocks inherited ACEs from the parent directory, which could
            // otherwise widen access beyond the ACEs just set.
            if (!SetSecurityDescriptorControl(&sd_, SE_DACL_PROTECTED, SE_DACL_PROTECTED)) {
                throw CliError("SetSecurityDescriptorControl failed: " + FormatWin32Error(GetLastError()));
            }
        }

        // The DACL itself, for re-applying it as protected on the open file.
        [[nodiscard]] PACL Dacl() const { return reinterpret_cast<PACL>(const_cast<BYTE *>(aclBuf_.data())); }

        // Valid only while this object is alive: lpSecurityDescriptor points
        // at sd_, which points into ownerSid_/groupSid_/aclBuf_.
        [[nodiscard]] SECURITY_ATTRIBUTES attributes() const {
            SECURITY_ATTRIBUTES sa{};
            sa.nLength = sizeof(sa);
            sa.lpSecurityDescriptor = const_cast<SECURITY_DESCRIPTOR *>(&sd_);
            sa.bInheritHandle = FALSE;
            return sa;
        }

    private:
        static PSID SidPtr(std::vector<BYTE> &sid) { return static_cast<PSID>(static_cast<void *>(sid.data())); }

        std::vector<BYTE> ownerSid_;
        std::vector<BYTE> groupSid_;
        std::vector<BYTE> aclBuf_;
        SECURITY_DESCRIPTOR sd_{};
    };

    // MARK: - Writing the wrapped key file

    // Fills `buffer` with cryptographically random bytes from CNG's system
    // RNG.
    void FillRandom(std::vector<BYTE> &buffer) {
        NTSTATUS status =
                BCryptGenRandom(nullptr, buffer.data(), static_cast<ULONG>(buffer.size()),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG);
        if (!BCRYPT_SUCCESS(status)) {
            throw CliError(
                "BCryptGenRandom failed (status 0x" + std::to_string(static_cast<unsigned long>(status)) + ")");
        }
    }

    // MARK: - The output path must be a real file, exactly where it was spelled

    // The wrapped-key path is the one thing on this tool's command line that
    // names a location the tool will *write to and, with --force, destroy*.
    // Nothing legitimate ever needs that location to be a symbolic link,
    // junction, or any other reparse point, or to be reached through one -
    // but an attacker who can create one in a directory the operator writes
    // to could redirect an (often elevated) `wrap --force` into overwriting
    // and deleting an arbitrary file, or a plain `wrap` into creating one
    // somewhere it never meant to (CREATE_NEW happily follows a *dangling*
    // symlink and creates its target). And a directory symbolic link can
    // point at \\server\share: following one would make this process connect
    // and authenticate to that server before anything could refuse it. So:
    // refuse, don't tolerate - and never follow a link even to find out.
    //
    //   0. The path is walked, never resolved by name (no_follow_open.h):
    //      the drive root, then each folder opened relative to the handle of
    //      the one above it, each refused if it is a reparse point before
    //      anything is opened through it, then the file relative to its
    //      folder. Nothing reached through a link is ever opened.
    //   1. The object itself must not carry FILE_ATTRIBUTE_REPARSE_POINT -
    //      it is opened with FILE_OPEN_REPARSE_POINT, so a link at the path
    //      opens *as the link* and gets caught here.
    //   2. It must be a file, not a directory.
    //   3. The kernel's own resolved path for the handle
    //      (GetFinalPathNameByHandle) must equal the fully-qualified form of
    //      what the caller typed. After (0) the only way they can differ is
    //      a component spelled with its 8.3 short name ("PROGRA~1"), which
    //      is refused.
    //   4. The file must have exactly one name (no hard links), since
    //      neither (1) nor (3) can tell that a file is also reachable at
    //      another path, and overwriting it would change that file too.
    //
    // SUBST and mapped network drives are refused before (0), from the
    // drive letter alone. A secrets file belongs on a real local path.

    // Fully-qualified form of `path`, as the caller spelled it -
    // GetFullPathName works on the text alone, so nothing is opened and no
    // link is followed. This is the "expected" side of check (3) above.
    std::string FullPath(const std::string &path) {
        const std::wstring wide = Utf8ToWide(path);
        DWORD needed = GetFullPathNameW(wide.c_str(), 0, nullptr, nullptr);
        if (needed == 0) {
            throw CliError("GetFullPathName failed for " + path + ": " + FormatWin32Error(GetLastError()));
        }
        std::wstring full(needed, L'\0');
        DWORD written = GetFullPathNameW(wide.c_str(), needed, full.data(), nullptr);
        if (written == 0 || written >= needed) {
            throw CliError("GetFullPathName failed for " + path + ": " + FormatWin32Error(GetLastError()));
        }
        full.resize(written);
        return WideToUtf8(full);
    }

    // Arguments arrive as UTF-16 (wmain) and are held as UTF-8, the encoding
    // the library's ABI takes; every Win32 call is the W form, through these
    // two conversions. Both are exact for well-formed text - nothing is
    // best-fit mapped to a look-alike character - so the library sees the
    // service name and paths exactly as they were typed.
    std::wstring Utf8ToWide(const std::string &s) {
        if (s.empty()) return {};
        const int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (len <= 0) {
            throw CliError("text is not valid UTF-8: " + FormatWin32Error(GetLastError()));
        }
        std::wstring wide(static_cast<size_t>(len), L'\0');
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(), static_cast<int>(s.size()), wide.data(), len);
        return wide;
    }

    // Win32 text (final paths, account names, error messages) to UTF-8. A
    // lone surrogate, which NTFS permits in a name, becomes U+FFFD; such text
    // is only ever shown, never turned back into a path.
    std::string WideToUtf8(const std::wstring &w) {
        if (w.empty()) return {};
        const int len = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
        std::string utf8(static_cast<size_t>(len > 0 ? len : 0), '\0');
        if (len > 0) WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), utf8.data(), len, nullptr, nullptr);
        return utf8;
    }

    // Case-insensitive comparison the way the file system compares names:
    // ordinal and culture-independent, so "É" matches "é" (as it does on
    // disk) while no two distinct characters are folded together.
    bool EqualsIgnoreCase(const std::string &a, const std::string &b) {
        const std::wstring wa = Utf8ToWide(a);
        const std::wstring wb = Utf8ToWide(b);
        return CompareStringOrdinal(wa.c_str(), static_cast<int>(wa.size()), wb.c_str(), static_cast<int>(wb.size()),
                                    TRUE) == CSTR_EQUAL;
    }

    // Output: on a console the text is written as UTF-16 (WriteConsoleW), so
    // it reads correctly whatever the console's code page; redirected to a
    // file or pipe it is UTF-8 bytes.
    void Print(FILE *stream, const std::string &utf8) {
        fflush(stream);
        // _get_osfhandle returns the OS handle as an intptr_t by design.
        HANDLE console = reinterpret_cast<HANDLE>(_get_osfhandle(_fileno(stream))); // NOLINT(performance-no-int-to-ptr)
        DWORD mode = 0;
        if (console != INVALID_HANDLE_VALUE && GetConsoleMode(console, &mode)) {
            // Not Utf8ToWide: output must never throw, so an invalid byte
            // (none is expected) becomes U+FFFD instead of an error.
            const int len = MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            std::wstring wide(static_cast<size_t>(len > 0 ? len : 0), L'\0');
            if (len > 0) MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), wide.data(), len);
            size_t done = 0;
            while (done < wide.size()) {
                DWORD written = 0;
                if (!WriteConsoleW(console, wide.data() + done, static_cast<DWORD>(wide.size() - done), &written,
                                   nullptr) ||
                    written == 0) {
                    break;
                }
                done += written;
            }
            return;
        }
        fwrite(utf8.data(), 1, utf8.size(), stream);
        fflush(stream);
    }

    std::string FinalPathOfHandle(HANDLE file, const std::string &path);
    std::string TrimTrailingSeparators(std::string p);

    // Check (0): opens every folder from the drive root down to the one
    // holding `full`'s last component, never following a link (see
    // no_follow_open.h), then refuses an 8.3 short name anywhere in those
    // folders - check (3) on the deepest one, whose canonical path spells
    // every folder above it. `what` names the path in messages. `full` must
    // already have passed RequireLocalDrivePath. With `hideUnopened`, a
    // folder the walk could not open is shown as "its folder": the path may
    // be a secret typed where a path belongs (OpenInputFile), and a folder
    // that isn't there is part of it. A link or file the walk found is a
    // real entry on disk, and is named.
    hkdfguard_nofollow::FolderChain WalkToParent(
        const std::string &full, const std::string &what, bool hideUnopened = false) {
        hkdfguard_nofollow::FolderChain chain;
        hkdfguard_nofollow::Error error;
        if (!hkdfguard_nofollow::OpenFolderChain(Utf8ToWide(full), chain, error)) {
            const std::string found = WideToUtf8(error.at);
            const std::string at = hideUnopened ? std::string("its folder") : found;
            switch (error.failure) {
                case hkdfguard_nofollow::Failure::NotLocalDrive:
                    throw CliError(
                        what + " is not on a local drive (UNC paths, mapped network and SUBST drives, and devices are "
                        "refused)");
                case hkdfguard_nofollow::Failure::ReparsePoint:
                    throw CliError(
                        what + " resolves through a symbolic link, junction or other reparse point at \"" + found +
                        "\"; it must be a real local path with no links in it (nothing was opened through the link)");
                case hkdfguard_nofollow::Failure::NotADirectory:
                    throw CliError(what + ": \"" + found + "\" is a file, not a folder");
                case hkdfguard_nofollow::Failure::OpenFailed:
                    if (error.win32 == ERROR_FILE_NOT_FOUND || error.win32 == ERROR_PATH_NOT_FOUND) {
                        throw CliError("the directory for " + what + " (" + at + ") does not exist");
                    }
                    throw CliError("cannot open the folder \"" + at + "\" in " + what + ": " + FormatWin32Error(error.win32));
                default:
                    throw CliError(what + " names an alternate data stream or has an empty folder name");
            }
        }
        const std::string parent = WideToUtf8(chain.parentPath());
        const std::string actual = TrimTrailingSeparators(FinalPathOfHandle(chain.parent(), what));
        if (!EqualsIgnoreCase(actual, TrimTrailingSeparators(parent))) {
            throw CliError(
                what + " uses an 8.3 short name (such as PROGRA~1); spell every folder and the file with its full name");
        }
        return chain;
    }

    // The kernel's canonical DOS path for an open handle, with the "\\?\"
    // (or "\\?\UNC\") prefix GetFinalPathNameByHandle always adds stripped
    // back off so it compares directly against FullPath's output. This is
    // the "actual" side of check (3) above - it reflects every reparse point
    // that was traversed to reach the object, which is the whole point.
    std::string FinalPathOfHandle(HANDLE file, const std::string &path) {
        // Sized by retrying rather than by trusting the size query alone:
        // growing to whatever the call last reported, plus one, converges
        // whether or not that count included the terminator.
        const DWORD flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
        std::wstring wide(MAX_PATH, L'\0');
        DWORD written = 0;
        for (int attempt = 0; attempt < 4; ++attempt) {
            written = GetFinalPathNameByHandleW(file, wide.data(), static_cast<DWORD>(wide.size()), flags);
            if (written == 0) {
                throw CliError(
                    "GetFinalPathNameByHandle failed for " + path + ": " + FormatWin32Error(GetLastError()));
            }
            if (written < wide.size()) {
                break;
            }
            wide.assign(static_cast<size_t>(written) + 1, L'\0');
        }
        if (written >= wide.size()) {
            throw CliError("GetFinalPathNameByHandle could not size its result for " + path);
        }
        wide.resize(written);

        std::string final_path = WideToUtf8(wide);
        if (final_path.starts_with("\\\\?\\UNC\\")) {
            final_path = "\\\\" + final_path.substr(8);
        } else if (final_path.starts_with("\\\\?\\")) {
            final_path = final_path.substr(4);
        }
        return final_path;
    }

    // Removes trailing path separators, except on a bare drive root ("C:\"),
    // so a directory path compares equal whether or not it was spelled with
    // one.
    std::string TrimTrailingSeparators(std::string p) {
        while (p.size() > 3 && (p.back() == '\\' || p.back() == '/')) {
            p.pop_back();
        }
        return p;
    }

    // Checks (1)-(4) above against an already-open handle. `expected` is the
    // FullPath form the handle is supposed to be sitting at;
    // `allowDirectory` is set only for the parent-directory pre-check in
    // ValidateOutputPathIsReal, never for the wrapped-key file itself.
    void RequireRealObjectAtExpectedPath(
        HANDLE file, const std::string &expected, const std::string &path, bool allowDirectory) {
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(file, &info)) {
            throw CliError("GetFileInformationByHandle failed for " + path + ": " + FormatWin32Error(GetLastError()));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            throw CliError(
                path + " is a symbolic link, junction, or other reparse point; the wrapped-key path must be a "
                "real file (and a real directory above it), not a link");
        }
        if (!allowDirectory && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
            throw CliError(path + " is a directory, not a file");
        }
        // (4) A hard link is not a reparse point, so (1) cannot see it, and
        // GetFinalPathNameByHandle reports whichever name the handle was
        // opened by, so (3) cannot either. But a file with more than one
        // name is the same data under another path: --force's overwrite
        // passes would destroy that other file's contents. A wrapped-key
        // file never legitimately has a second name, so refuse it. (Creating
        // a hard link needs write access to the target on current Windows,
        // which limits who could plant one, but this check costs nothing.)
        if (!allowDirectory && info.nNumberOfLinks != 1) {
            throw CliError(
                path + " has " + std::to_string(info.nNumberOfLinks) +
                " hard links; the wrapped-key path must be a file with exactly one name, so that "
                "overwriting it cannot alter a file at some other path");
        }

        // Reached only through the walk, so a difference here can only be an
        // 8.3 short name in the last component.
        std::string actual = TrimTrailingSeparators(FinalPathOfHandle(file, path));
        std::string want = TrimTrailingSeparators(expected);
        if (!EqualsIgnoreCase(actual, want)) {
            throw CliError(
                path + " uses an 8.3 short name (such as PROGRA~1), resolving to \"" + actual +
                "\"; spell every folder and the file with its full name");
        }
    }

    // Refuses a path that Win32 would quietly rewrite or redirect, so the
    // file opened is the one typed. In every folder and the file name:
    //   - a trailing '.' or space, which Win32 path handling strips
    //     ("key.bin." would be written as "key.bin");
    //   - a reserved device name (CON, PRN, AUX, NUL, COM0-9, LPT0-9, the
    //     superscript-digit COM/LPT forms, CONIN$, CONOUT$), with or without
    //     an extension, since Win32 programs open the device rather than a
    //     file of that name.
    // And the path must not end in a separator: it has to name a file.
    // `.` and `..` components, a drive ("C:") and the "?" of a \\?\ prefix
    // are left for the other checks.
    void RequireExactPathNames(const std::string &path, const std::string &what) {
        if (!path.empty() && (path.back() == '\\' || path.back() == '/')) {
            throw CliError(what + " ends in a path separator; give the path of a file");
        }
        static const char *const kReserved[] = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"};
        size_t start = 0;
        while (start <= path.size()) {
            size_t end = path.find_first_of("\\/", start);
            if (end == std::string::npos) end = path.size();
            const std::string part = path.substr(start, end - start);
            start = end + 1;
            const bool drive = part.size() == 2 && part[1] == ':';
            if (part.empty() || part == "." || part == ".." || part == "?" || drive) {
                continue;
            }
            if (part.back() == '.' || part.back() == ' ') {
                std::string message = what;
                message.append(": \"").append(part).append("\" ends in a ")
                    .append(part.back() == '.' ? "dot" : "space")
                    .append(", which Windows drops from the name; remove it");
                throw CliError(std::move(message));
            }
            // The device name is the part before the first dot, without
            // trailing spaces: "nul.txt" and "COM1 .key" are devices too.
            std::string stem = part.substr(0, part.find('.'));
            while (!stem.empty() && stem.back() == ' ') stem.pop_back();
            bool reserved = false;
            for (const char *name : kReserved) {
                reserved = reserved || EqualsIgnoreCase(stem, name);
            }
            const std::wstring wide = Utf8ToWide(stem);
            if (wide.size() == 4) {
                const std::wstring prefix = wide.substr(0, 3);
                const wchar_t digit = wide[3];
                const bool comOrLpt = CompareStringOrdinal(prefix.c_str(), 3, L"COM", 3, TRUE) == CSTR_EQUAL ||
                                      CompareStringOrdinal(prefix.c_str(), 3, L"LPT", 3, TRUE) == CSTR_EQUAL;
                const bool deviceDigit = (digit >= L'0' && digit <= L'9') || digit == L'\x00B9' ||
                                         digit == L'\x00B2' || digit == L'\x00B3';
                reserved = reserved || (comOrLpt && deviceDigit);
            }
            if (reserved) {
                std::string message = what;
                message.append(": \"").append(part).append(
                    "\" is a reserved Windows device name; Windows programs would "
                    "open the device rather than a file, so choose another name");
                throw CliError(std::move(message));
            }
        }
    }

    // Refuses `path` unless it names a file on a local drive: never a UNC
    // path (\\server\share\..., \\?\UNC\...), a device or \\?\ path, or a
    // mapped network drive, nor a SUBST drive (whose target is another path,
    // possibly a share). Decided from the path text and the drive letter
    // alone (see hkdfguard_nofollow::IsLocalDrivePath - nothing is opened)
    // and before anything touches the path, so this process never connects
    // or authenticates to a server named in it - which would hand that
    // server the caller's NTLM credentials. Links further down the path are
    // the walk's job (WalkToParent). `what` names the path in the message.
    void RequireLocalDrivePath(const std::string &path, const std::string &what) {
        wchar_t fullBuf[MAX_PATH * 4];
        DWORD fullLen = GetFullPathNameW(Utf8ToWide(path).c_str(), static_cast<DWORD>(std::size(fullBuf)), fullBuf, nullptr);
        if (fullLen == 0 || fullLen >= std::size(fullBuf)) {
            throw CliError("failed to resolve " + what + ": " + FormatWin32Error(GetLastError()));
        }
        if (!hkdfguard_nofollow::IsLocalDrivePath(std::wstring(fullBuf, fullLen))) {
            throw CliError(
                what + " is not on a local drive (UNC paths, mapped network and SUBST drives, and devices are "
                "refused)");
        }
    }

    std::vector<BYTE> GetProcessUserSid();
    std::string AccountNameOf(PSID sid);

    // MARK: - The folders a key file may be read from
    //
    // hkdfguard_open_file refuses a key file (HKDFGUARD_ERR_FILE_UNTRUSTED)
    // unless every folder above it - the drive root included - is owned by
    // SYSTEM, Administrators, TrustedInstaller or the reading account and
    // lets no other account delete, rename or take over its entries, and
    // unless every folder below the drive root - the key file's own folder
    // included - also lets no other account create files or folders in it.
    // The drive root is exempt from that last part only: a default
    // C:\ lets Authenticated Users create folders, and the folders below it
    // are judged themselves. See src/key_file.cpp, whose rule this mirrors
    // ACE for ACE so that wrap never writes a file the library would refuse
    // to read. (The library judges against the account *reading* the file;
    // here "this account" is the one running wrap - the closest this tool
    // can know.)
    //
    // So C:\ProgramData (Users may create entries in it), any folder under
    // it, C:\Windows\Temp, and a folder made directly under C:\ that still
    // inherits Authenticated Users: Modify are all refused, before the DEK
    // is read or a provider is touched, with the fix in the message.

    // Rights the library refuses to anyone untrusted, on every folder (the
    // drive root included) and, below the drive root, also the create
    // rights and the rights to change the folder's attributes. A deployer
    // group may hold the create rights there, and nothing else.
    constexpr ACCESS_MASK kFolderReplaceRights = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;
    constexpr ACCESS_MASK kFolderCreateRights = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | GENERIC_WRITE;
    constexpr ACCESS_MASK kFolderAttributeRights = FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;

    // Shared system folders that let every user create entries. Never the
    // thing to fix - the key belongs somewhere else - so the message says so
    // instead of suggesting icacls on them.
    bool IsSharedSystemFolder(const std::string &folder) {
        auto same = [&folder](const std::string &other) {
            return !other.empty() && EqualsIgnoreCase(TrimTrailingSeparators(other), folder);
        };
        auto env = [](const wchar_t *name) {
            wchar_t value[MAX_PATH * 2] = {};
            DWORD len = GetEnvironmentVariableW(name, value, static_cast<DWORD>(std::size(value)));
            return (len > 0 && len < std::size(value)) ? WideToUtf8(std::wstring(value, len)) : std::string();
        };
        wchar_t windows[MAX_PATH + 1] = {};
        UINT len = GetSystemWindowsDirectoryW(windows, MAX_PATH + 1);
        const std::string windowsTemp = (len > 0 && len <= MAX_PATH) ? WideToUtf8(std::wstring(windows, len)) + "\\Temp" : "";
        return same(env(L"ProgramData")) || same(env(L"PUBLIC")) || same(windowsTemp);
    }

    // Opens a file that may already exist, as every open in this tool must:
    // whoever can read a file can hold an oplock on it, and an ordinary open
    // then waits for as long as they like - with the key folder's lock held,
    // stopping every other writer too. FILE_COMPLETE_IF_OPLOCKED refuses at
    // once instead (ERROR_SHARING_VIOLATION, OpenRelative), and that is retried
    // briefly, for a backup or scanning tool that has the file for a moment -
    // the library's own rule for reading a key file (key_file.cpp).
    bool OpenExisting(HANDLE parent, const std::wstring &name, ACCESS_MASK access, ULONG share, ULONG disposition,
                      ULONG options, PSECURITY_DESCRIPTOR sd, hkdfguard_nofollow::Handle &out, DWORD &err) {
        constexpr int kSharingRetries = 3;
        for (int attempt = 0;; ++attempt) {
            if (hkdfguard_nofollow::OpenRelative(parent, name, access, share, disposition,
                                                 options | FILE_COMPLETE_IF_OPLOCKED, sd, out, err)) {
                return true;
            }
            if (err != ERROR_SHARING_VIOLATION || attempt == kSharingRetries) {
                return false;
            }
            Sleep(50);
        }
    }

    // The fix for a folder that fails the rule, as icacls commands an
    // administrator can paste into an elevated prompt. /inheritance:r drops
    // every inherited ACE and /grant:r sets the three that are wanted; an
    // ACE set on the folder itself (`explicitSid`, as "*S-1-..."; empty when
    // the offending ACE was inherited) survives both, so it is removed first.
    std::string KeyFolderFix(const std::string &folder, const std::string &explicitSid = std::string()) {
        if (IsSharedSystemFolder(folder)) {
            return "; " + folder + " is a shared system folder - do not change its permissions; keep key files in a "
                   "folder of their own instead, for example one directly under the drive root, created from an "
                   "elevated prompt with:\n"
                   "  " + kProgramNameNarrow + " setup-key-dir --path C:\\HkdfGuardKeys\n"
                   "  " + kProgramNameNarrow + " setup-key-dir --path C:\\HkdfGuardKeys\\<app>\n"
                   "(see \"Where to keep key files\" in docs/admin-guide.md)";
        }
        // Never /setowner: taking over a folder another account made only
        // makes it, and what that account left in it, look trusted. The
        // deployer group only under the production model, the only one that
        // trusts it in a key folder.
        const bool production = hkdfguard::LoadSecurityModel() == hkdfguard::SecurityModel::Production;
        return "; if another account made this folder, or could have put files in it, delete it and create it again "
               "with `" + std::string(kProgramNameNarrow) + " setup-key-dir --path \"" + folder + "\"`. If only its "
               "permissions are wrong, remove every other account's rights to it, from an elevated prompt:\n" +
               (explicitSid.empty() ? std::string()
                                    : "  icacls \"" + folder + "\" /remove:g " + explicitSid + "\n") +
               "  icacls \"" + folder + "\" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F "
               "*S-1-5-32-545:(OI)(CI)RX" + (production ? " HkdfGuardDeployers:(CI)(RX,WD,AD)" : "") + "\n"
               "then check that `icacls \"" + folder + "\"` lists only SYSTEM, Administrators" +
               (production ? ", Users (RX) and HkdfGuardDeployers (RX,WD,AD)" : " and Users (RX)") + ", and "
               "that every folder above it passes too (see \"Where to keep key files\" in docs/admin-guide.md)";
    }

    // "*S-1-..." for icacls, or empty if the SID can't be rendered.
    std::string IcaclsSid(PSID sid) {
        LPWSTR text = nullptr;
        if (!ConvertSidToStringSidW(sid, &text)) {
            return {};
        }
        std::string s = "*" + WideToUtf8(text);
        LocalFree(text);
        return s;
    }

    // Applies the library's folder rule to every folder of a walked chain,
    // on the handles the walk opened (so it is the folders actually
    // traversed that are judged). `path` is --key-file-path as given. Who
    // is trusted is the library's answer, under the machine's security
    // model (hkdfguard_key_file_principal_trusted), not a copy of its rule:
    // SYSTEM, Administrators and TrustedInstaller always, then the direct
    // members of the deployer groups (production) or this account
    // (developer). Under production the deployer groups themselves may only
    // create entries in a folder below the drive root. Removable and
    // optical media are refused first, as the library refuses them.
    void RequireTrustedKeyFileFolders(const hkdfguard_nofollow::FolderChain &chain, const std::string &path) {
        bool removable = false;
        if (!hkdfguard_nofollow::IsRemovableOrOpticalVolume(chain.handles.front().get(), removable)) {
            throw CliError("--key-file-path " + path + ": the drive's media type could not be read, so "
                           "hkdfguard_open_file could not vouch for it either");
        }
        if (removable) {
            throw CliError("--key-file-path " + path + ": the drive is removable or optical media, which another "
                           "machine could have prepared with any owner and permissions, so hkdfguard_open_file "
                           "refuses key files there (HKDFGUARD_ERR_FILE_UNTRUSTED, -39); keep key files on a fixed "
                           "drive");
        }
        int model = HKDFGUARD_SECURITY_MODEL_PRODUCTION;
        int ignored = 0;
        int32_t modelRc = hkdfguard_security_model(&model, &ignored);
        if (modelRc != HKDFGUARD_OK) {
            throw CliError("could not read the security model: " + DescribeStatus(modelRc));
        }
        const bool developer = model == HKDFGUARD_SECURITY_MODEL_DEVELOPER;
        const std::string others = developer ? "this account" : "a direct member of a deployer group "
                                                                "(HkdfGuardDeployers or DeployerGroups)";
        std::vector<std::pair<std::vector<BYTE>, int>> cache;
        auto trustOf = [&](PSID sid) {
            for (const auto &entry: cache) {
                if (EqualSid(sid, const_cast<BYTE *>(entry.first.data()))) return entry.second;
            }
            LPWSTR text = nullptr;
            if (!ConvertSidToStringSidW(sid, &text)) {
                throw CliError("ConvertSidToStringSid failed: " + FormatWin32Error(GetLastError()));
            }
            const std::string sidString = WideToUtf8(text);
            LocalFree(text);
            int trusted = HKDFGUARD_KEY_FILE_PRINCIPAL_UNTRUSTED;
            int32_t rc = hkdfguard_key_file_principal_trusted(sidString.c_str(), &trusted);
            if (rc != HKDFGUARD_OK) {
                throw CliError("could not check who may write key files: " + DescribeStatus(rc));
            }
            const auto *bytes = static_cast<const BYTE *>(sid);
            cache.emplace_back(std::vector<BYTE>(bytes, bytes + GetLengthSid(sid)), trusted);
            return trusted;
        };
        auto mayOwn = [&](PSID sid) { return trustOf(sid) == HKDFGUARD_KEY_FILE_PRINCIPAL_TRUSTED; };
        auto mayWrite = [&](PSID sid) {
            return mayOwn(sid) || IsWellKnownSid(sid, WinCreatorOwnerRightsSid) ||
                   IsWellKnownSid(sid, WinCreatorOwnerSid) || IsWellKnownSid(sid, WinCreatorGroupSid);
        };
        const std::string why =
                "hkdfguard_open_file would refuse to read a key file there (HKDFGUARD_ERR_FILE_UNTRUSTED, -39): "
                "every folder from the key file's own up to, but not including, the drive root must let no account "
                "other than SYSTEM, Administrators, TrustedInstaller or " + others + " create, delete or "
                "rename entries in it, or change its attributes or permissions" +
                (developer ? std::string() : std::string(", except that a deployer group may create entries in it")) +
                " (" + (developer ? "developer" : "production") + " security model)";

        for (size_t i = 0; i < chain.handles.size(); ++i) {
            const bool driveRoot = i == 0;
            const std::string folder = TrimTrailingSeparators(WideToUtf8(chain.paths[i]));
            std::string what = "--key-file-path ";
            what.append(path).append(": ").append(driveRoot ? "the drive root " : "the folder ")
                .append("\"").append(folder).append("\"");
            PSID owner = nullptr;
            PACL dacl = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            DWORD rc = GetSecurityInfo(chain.handles[i].get(), SE_FILE_OBJECT,
                                       OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &owner, nullptr, &dacl,
                                       nullptr, &sd);
            if (rc != ERROR_SUCCESS) {
                throw CliError(what + ": its security could not be read (" + FormatWin32Error(rc) +
                               "), so hkdfguard_open_file could not vouch for it either");
            }
            struct FreeSd {
                PSECURITY_DESCRIPTOR p;
                explicit FreeSd(PSECURITY_DESCRIPTOR sd) : p(sd) {}
                ~FreeSd() { LocalFree(p); }
                FreeSd(const FreeSd &) = delete;
                FreeSd &operator=(const FreeSd &) = delete;
                FreeSd(FreeSd &&) = delete;
                FreeSd &operator=(FreeSd &&) = delete;
            } freeSd{sd};
            const std::string fix = driveRoot ? std::string("; keep the key file on a drive whose root is not open "
                                                            "to other accounts")
                                              : KeyFolderFix(folder);
            if (owner == nullptr || !mayOwn(owner)) {
                std::string message = what;
                message.append(" is owned by ")
                    .append(owner ? AccountNameOf(owner) : std::string("no one"))
                    .append(", which is neither SYSTEM, Administrators, TrustedInstaller nor ")
                    .append(others).append("; ").append(why).append(fix);
                throw CliError(std::move(message));
            }
            if (dacl == nullptr) {
                std::string message = what;
                message.append(" has no DACL, so every account has full access to it; ").append(why).append(fix);
                throw CliError(std::move(message));
            }
            const ACCESS_MASK forbidden =
                driveRoot ? kFolderReplaceRights : (kFolderReplaceRights | kFolderCreateRights | kFolderAttributeRights);
            const hkdfguard::DaclWalkResult walk =
                hkdfguard::WalkAllowAces(dacl, [&](PSID sid, ACCESS_MASK mask, BYTE aceFlags) {
                    const ACCESS_MASK granted = mask & forbidden;
                    if (granted == 0 || mayWrite(sid)) {
                        return;
                    }
                    const bool group = trustOf(sid) == HKDFGUARD_KEY_FILE_PRINCIPAL_CREATE_ONLY;
                    if (group && !driveRoot && (granted & ~kFolderCreateRights) == 0) {
                        return; // a deployer group creating entries in a key folder
                    }
                    // Create rights, perhaps with attribute rights, as
                    // C:\ProgramData grants Users: named as create rights.
                    const bool createOnly = (granted & kFolderCreateRights) != 0 &&
                                            (granted & ~(kFolderCreateRights | kFolderAttributeRights)) == 0;
                    const bool inherited = (aceFlags & INHERITED_ACE) != 0;
                    std::string message = what;
                    message.append(" lets ").append(AccountNameOf(sid))
                        .append(createOnly ? " create files or folders in it"
                                           : " delete, rename or replace its entries, or change its attributes or "
                                             "permissions")
                        .append(inherited ? " (an inherited permission)" : "")
                        .append(group ? ", but a deployer group may only create entries in a key folder: a group's "
                                        "rights reach the members of every group nested in it"
                                      : "")
                        .append("; ").append(why)
                        .append(driveRoot || inherited ? fix : KeyFolderFix(folder, IcaclsSid(sid)));
                    throw CliError(std::move(message));
                });
            if (walk == hkdfguard::DaclWalkResult::UnreadableAce) {
                throw CliError(what + ": its ACL could not be read: " + FormatWin32Error(GetLastError()));
            }
            if (walk != hkdfguard::DaclWalkResult::Complete) {
                std::string message = what;
                message.append(" has an access-allowed ACE of an unexpected type; ").append(why).append(fix);
                throw CliError(std::move(message));
            }
        }

        // Then where it is (KeyRootPaths, as Linux's key_files.roots): after
        // the folder checks, as the library makes them, and before any DEK
        // is read or provider reached. The library's own rule, on these
        // handles' paths.
        std::optional<std::wstring> roots;
        try {
            roots = hkdfguard::KeyFileOutsideRoots(chain);
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("--key-file-path " + path + ": " + StatusName(e.code()) + ": " + DescribeStatus(e.code()));
        }
        if (roots.has_value()) {
            throw CliError(path + " is not under a folder the policy allows key files in (" + WideToUtf8(*roots) +
                           "; KeyRootPaths); the library would refuse to open it (HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS, "
                           "-40). Write it under one of those folders, or add its folder to "
                           "HKLM\\Software\\Policies\\HkdfGuard\\KeyRootPaths. Nothing was written");
        }
    }

    // Fail-fast version of the checks above, run before any KEK or DEK work
    // so a bad output path is rejected without touching the key store or
    // reading the DEK: every folder down to the file's must be real
    // (WalkToParent) and pass the library's folder rule
    // (RequireTrustedKeyFileFolders), and if something already exists at the
    // leaf it must pass checks (1)-(4). Returns whether something exists there. The
    // authoritative checks are still the ones made on the actual
    // write/replace handles later (ReplaceWrappedKeyFile /
    // WriteWrappedKeyFile) - this is the friendly early exit, not the
    // security boundary, since a path can always change between a
    // pre-check and a later open.
    bool ValidateOutputPathIsReal(const std::string &path) {
        const std::string full = FullPath(path);
        hkdfguard_nofollow::FolderChain chain = WalkToParent(full, path);
        RequireTrustedKeyFileFolders(chain, path);

        hkdfguard_nofollow::Handle leaf;
        DWORD err = 0;
        if (OpenExisting(
                chain.parent(), chain.leaf, FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, 0, nullptr, leaf, err)) {
            RequireRealObjectAtExpectedPath(leaf.get(), full, path, /*allowDirectory=*/false);
            return true;
        }
        // Not existing yet is the normal first-run case. Anything else
        // (access denied, in use) means something is there; the real
        // write reports what.
        return err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND;
    }

    void WriteWrappedKeyFile(const std::string &path, const std::vector<uint8_t> &bytes,
                             const KeyFileSecurity &security); // below

    // The largest file --force replaces: a key file is 140 bytes, or 366 for
    // a secret's, so anything far larger is not one, and is refused rather than read.
    constexpr LONGLONG kMaxReplacedKeyFileLen = 4096;

    // Renames the staged file open as `staged` over `name` in the folder
    // open as `folder`, in one step, with POSIX semantics
    // (FileRenameInformationEx, FILE_RENAME_REPLACE_IF_EXISTS |
    // FILE_RENAME_POSIX_SEMANTICS): the replaced file is unlinked, but a
    // handle already open on it - opened sharing delete - stays valid, so
    // its old contents can still be overwritten afterwards. A Win32 error,
    // or ERROR_SUCCESS; ERROR_SHARING_VIOLATION if someone holds an oplock on
    // the replaced file and won't give it up (SetRenameInformation).
    DWORD RenameReplacingPosix(HANDLE staged, HANDLE folder, const std::wstring &name) {
        constexpr ULONG kFileRenameInformationEx = 65; // FILE_INFORMATION_CLASS, ntifs.h
        constexpr ULONG kReplaceIfExists = 0x00000001;  // FILE_RENAME_REPLACE_IF_EXISTS
        constexpr ULONG kPosixSemantics = 0x00000002;   // FILE_RENAME_POSIX_SEMANTICS
        struct RenameInformationEx {
            ULONG Flags;
            HANDLE RootDirectory;
            ULONG FileNameLength;
            WCHAR FileName[1];
        };
        const size_t name_bytes = name.size() * sizeof(wchar_t);
        std::vector<uint8_t> buffer(offsetof(RenameInformationEx, FileName) + name_bytes + sizeof(WCHAR), 0);
        auto *info = reinterpret_cast<RenameInformationEx *>(buffer.data());
        info->Flags = kReplaceIfExists | kPosixSemantics;
        info->RootDirectory = folder;
        info->FileNameLength = static_cast<ULONG>(name_bytes);
        std::memcpy(info->FileName, name.data(), name_bytes);
        return hkdfguard::delivery::SetRenameInformation(staged, info, static_cast<ULONG>(buffer.size()),
                                                         kFileRenameInformationEx);
    }

    // Overwrites the first `size` bytes of the file open as `file` -
    // kSecureOverwritePassCount (8) alternating all-zero/random passes, each
    // flushed to the storage medium before the next starts, so they are
    // genuinely sequential rather than coalesced by the page cache. False if
    // a pass fails.
    //
    // Caveat: on SSDs generally (wear leveling) and on any filesystem that
    // does copy-on-write or transparent compression, writing new bytes to a
    // file's logical offsets does not guarantee they land on the physical
    // cells the old bytes occupied. A best-effort measure against casual
    // recovery, not a guarantee against an attacker with the raw storage.
    bool ScrubFileContents(HANDLE file, size_t size) {
        std::vector<BYTE> buffer(size, 0);
        for (size_t pass = 0; pass < kSecureOverwritePassCount; ++pass) {
            if (pass % 2 == 0) {
                std::ranges::fill(buffer, static_cast<BYTE>(0));
            } else {
                FillRandom(buffer);
            }
            LARGE_INTEGER zero{};
            if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) {
                return false;
            }
            DWORD total = 0;
            while (total < buffer.size()) {
                DWORD written = 0;
                if (!WriteFile(file, buffer.data() + total, static_cast<DWORD>(buffer.size() - total), &written,
                               nullptr) ||
                    written == 0) {
                    return false;
                }
                total += written;
            }
            if (!FlushFileBuffers(file)) {
                return false;
            }
        }
        return true;
    }

    // The key folder's writer lock: an exclusive LockFileEx on
    // `.hkdfguard.lock` in the folder, opened through the folder's handle.
    // `wrap --force` and `rewrap` hold it from before they look at the key
    // file they replace until the replacing rename, so neither can replace
    // a file the other installed after it looked: rewrap's "is it still
    // the file I re-wrapped" comparison and its rename are one step to
    // every other writer. Waited for up to LockWait() (30 seconds).
    //
    // The lock file is created on first use with a protected DACL: SYSTEM
    // and Administrators, this account, and - under the production
    // security model - read for each deployer group, which is all
    // LockFileEx needs. Nobody else can open it, so nobody else can hold
    // it, and only an account trusted to create files in a key folder can
    // create it there. `setup-key-dir` creates it up front, as
    // Administrators. An existing one must pass the key-file owner and
    // DACL test, as a key file must, and grant nobody else anything at all:
    // a key file may be readable by others, but whoever can read this one
    // can hold it. It is never removed: a lock file that
    // came and went would let two writers lock two different files.
    class KeyFolderLock {
    public:
        explicit KeyFolderLock(hkdfguard::delivery::FileLock lock) : lock_(std::move(lock)) {}

    private:
        hkdfguard::delivery::FileLock lock_;
    };

    std::wstring KeyFolderLockSddl() {
        auto sidText = [](PSID sid) {
            LPWSTR text = nullptr;
            if (!ConvertSidToStringSidW(sid, &text)) {
                throw CliError("ConvertSidToStringSid failed: " + FormatWin32Error(GetLastError()));
            }
            std::wstring out(text);
            LocalFree(text);
            return out;
        };
        std::vector<BYTE> self = GetProcessOwnerSid();
        std::wstring sddl = L"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + sidText(self.data()) + L")";
        int model = HKDFGUARD_SECURITY_MODEL_PRODUCTION;
        int ignored = 0;
        if (const int32_t rc = hkdfguard_security_model(&model, &ignored); rc != HKDFGUARD_OK) {
            throw CliError("could not read the security model: " + DescribeStatus(rc));
        }
        if (model != HKDFGUARD_SECURITY_MODEL_DEVELOPER) {
            hkdfguard::DeployerPrincipals deployers;
            try {
                deployers = hkdfguard::ResolveDeployerPrincipals(hkdfguard::LoadDeployerGroupsPolicy());
            } catch (const hkdfguard::HkdfGuardError &e) {
                throw CliError("the deployer groups could not be resolved for the key folder's lock: " +
                               StatusName(e.code()) + ": " + DescribeStatus(e.code()));
            }
            for (std::vector<BYTE> &group : deployers.groups) {
                sddl += L"(A;;FR;;;" + sidText(group.data()) + L")";
            }
        }
        return sddl;
    }

    // Refuses a lock file that gives any access to an account other than
    // those KeyFolderLockSddl names, or its owner - trusted already, by
    // CheckObjectTrust.
    void RequireOnlyWritersMayOpen(HANDLE file, const std::wstring &sddl, const std::string &what) {
        struct Free {
            void operator()(void *p) const { LocalFree(p); }
        };
        PSECURITY_DESCRIPTOR raw = nullptr;
        PSID owner = nullptr;
        PACL dacl = nullptr;
        const DWORD rc = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                         &owner, nullptr, &dacl, nullptr, &raw);
        if (rc != ERROR_SUCCESS) {
            throw CliError(what + ": its permissions could not be read: " + FormatWin32Error(rc));
        }
        const std::unique_ptr<void, Free> actual(raw);
        raw = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &raw, nullptr)) {
            throw CliError(what + ": its permissions could not be checked: " + FormatWin32Error(GetLastError()));
        }
        const std::unique_ptr<void, Free> expected(raw);
        BOOL present = FALSE;
        BOOL defaulted = FALSE;
        PACL allowed = nullptr;
        const std::string remedy =
            ", so that account could hold it and stop every wrap --force and rewrap. Nothing was changed. Have an "
            "administrator delete it; the next wrap --force or rewrap makes it again";
        if (dacl == nullptr || !GetSecurityDescriptorDacl(expected.get(), &present, &allowed, &defaulted) ||
            allowed == nullptr) {
            throw CliError(what + " has no access list" + remedy);
        }
        const hkdfguard::DaclWalkResult walk =
            hkdfguard::WalkAllowAces(dacl, [&](PSID sid, ACCESS_MASK mask, BYTE /*flags*/) {
                bool known = mask == 0 || (owner != nullptr && EqualSid(sid, owner) != FALSE);
                const hkdfguard::DaclWalkResult listed =
                    hkdfguard::WalkAllowAces(allowed, [&](PSID named, ACCESS_MASK /*mask*/, BYTE /*flags*/) {
                        known = known || EqualSid(sid, named) != FALSE;
                    });
                if (!known || listed != hkdfguard::DaclWalkResult::Complete) {
                    throw CliError(what + " can be opened by " + AccountNameOf(sid) + remedy);
                }
            });
        if (walk != hkdfguard::DaclWalkResult::Complete) {
            throw CliError(what + " has an access list entry that can't be judged" + remedy);
        }
    }

    KeyFolderLock LockKeyFolder(const hkdfguard_nofollow::FolderChain &chain, const std::string &path) {
        static constexpr wchar_t kLockName[] = L".hkdfguard.lock";
        const size_t separator = path.find_last_of("\\/");
        const std::string what = "the key folder's writer lock " +
                                 (separator == std::string::npos ? std::string() : path.substr(0, separator + 1)) +
                                 ".hkdfguard.lock";
        const std::wstring sddl = KeyFolderLockSddl();
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
            throw CliError("the key folder's lock: its security descriptor could not be built: " +
                           FormatWin32Error(GetLastError()));
        }
        hkdfguard_nofollow::Handle file;
        DWORD err = 0;
        const bool opened = OpenExisting(
            chain.parent(), kLockName, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            FILE_OPEN_IF, FILE_NON_DIRECTORY_FILE, sd, file, err);
        LocalFree(sd);
        if (!opened) {
            if (err == ERROR_ACCESS_DENIED) {
                throw CliError(what + " can't be opened by this account: it is open only to SYSTEM, "
                               "Administrators, the deployer groups and the account that made it; nothing was "
                               "changed");
            }
            throw CliError(what + " could not be opened: " + FormatWin32Error(err) + "; nothing was changed");
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(file.get(), &info)) {
            throw CliError(what + " could not be examined: " + FormatWin32Error(GetLastError()));
        }
        if ((info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) != 0 ||
            GetFileType(file.get()) != FILE_TYPE_DISK) {
            throw CliError(what + " is not a regular file; remove it, and nothing else, then run this again");
        }
        try {
            hkdfguard::CheckObjectTrust(file.get(), hkdfguard::KeyFileObject::File, hkdfguard::TrustScope::KeyFiles,
                                        what + " can't be trusted: it");
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError(std::string(e.what()) + "; nothing was changed");
        }
        RequireOnlyWritersMayOpen(file.get(), sddl, what);
        const auto deadline = std::chrono::steady_clock::now() + hkdfguard::delivery::LockWait();
        while (true) {
            OVERLAPPED at{};
            if (LockFileEx(file.get(), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &at)) {
                return KeyFolderLock(hkdfguard::delivery::FileLock(std::move(file)));
            }
            const DWORD lockError = GetLastError();
            if (lockError != ERROR_LOCK_VIOLATION && lockError != ERROR_IO_PENDING) {
                throw CliError(what + " could not be locked: " + FormatWin32Error(lockError) + "; nothing was changed");
            }
            if (std::chrono::steady_clock::now() >= deadline) {
                throw CliError("timed out waiting for " + what +
                               ", which another wrap --force or rewrap holds; nothing was changed. Run this again "
                               "once it has finished");
            }
            Sleep(50);
        }
    }

    // `wrap --force`: replaces the key file at `path` with one holding
    // `bytes` and `security`'s ACL, so that at every moment the path holds
    // either the old key file, whole, or the new one, whole.
    //
    //   1. The existing file is opened through the walk, vetted
    //      (RequireRealObjectAtExpectedPath) and held - for writing if this
    //      account may, sharing everything so nothing else is blocked. One
    //      over kMaxReplacedKeyFileLen is refused: it is no key file.
    //   2. The new file is staged beside it under a random name, with its
    //      protected ACL, written and flushed.
    //   3. The staged file is renamed over the old one through the folder's
    //      handle (RenameReplacingPosix). A failure up to here leaves the old
    //      file exactly as it was, and removes the staged one.
    //   4. Only then are the displaced file's old contents overwritten
    //      (ScrubFileContents), through the handle held since step 1; it
    //      goes when that handle closes. A failure here is reported, not
    //      fatal: the new key file is already in place.
    //
    // With no file at the path, this is WriteWrappedKeyFile.
    void ReplaceWrappedKeyFile(const std::string &path, const std::vector<uint8_t> &bytes,
                               const KeyFileSecurity &security) {
        const std::string full = FullPath(path);
        hkdfguard_nofollow::FolderChain chain = WalkToParent(full, path);
        RequireTrustedKeyFileFolders(chain, path); // re-checked on these handles
        constexpr ULONG kShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        // Held until the file is replaced: no rewrap can put back an older
        // key file over this one (LockKeyFolder).
        const KeyFolderLock writers = LockKeyFolder(chain, path);

        // 1. The file being replaced.
        hkdfguard_nofollow::Handle old;
        bool scrub = false;
        DWORD err = 0;
        if (OpenExisting(chain.parent(), chain.leaf, FILE_WRITE_DATA, kShareAll, FILE_OPEN,
                                             FILE_NON_DIRECTORY_FILE, nullptr, old, err)) {
            scrub = true;
        } else if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
            // No write access to it: open it without any, to replace it
            // unscrubbed. Gone meanwhile is the same as never there.
            DWORD probeErr = 0;
            if (!OpenExisting(chain.parent(), chain.leaf, 0, kShareAll, FILE_OPEN,
                                                  FILE_NON_DIRECTORY_FILE, nullptr, old, probeErr) &&
                probeErr != ERROR_FILE_NOT_FOUND && probeErr != ERROR_PATH_NOT_FOUND) {
                throw CliError("failed to open " + path + " to replace it: " + FormatWin32Error(probeErr));
            }
        }
        if (!old.valid()) {
            WriteWrappedKeyFile(path, bytes, security);
            return;
        }
        RequireRealObjectAtExpectedPath(old.get(), full, path, /*allowDirectory=*/false);
        LARGE_INTEGER sizeField{};
        if (!GetFileSizeEx(old.get(), &sizeField)) {
            throw CliError("failed to get size of " + path + ": " + FormatWin32Error(GetLastError()));
        }
        const auto oldSize = std::bit_cast<LONGLONG>(sizeField);
        if (oldSize > kMaxReplacedKeyFileLen) {
            throw CliError(path + " is " + std::to_string(oldSize) + " bytes, far larger than a key file (" +
                           std::to_string(HKDFGUARD_WRAPPED_MAX_LEN) + " bytes, or " +
                           std::to_string(HKDFGUARD_SECRET_WRAPPED_MAX_LEN) + " for a secret's); --force replaces only a key file, so it was left unchanged");
        }

        // 2. The new file, staged beside it.
        std::vector<BYTE> random(8);
        FillRandom(random);
        std::wstring temp = L"." + chain.leaf + L".wrap.";
        for (const uint8_t byte : random) {
            temp.push_back(L"0123456789abcdef"[byte >> 4]);
            temp.push_back(L"0123456789abcdef"[byte & 0x0F]);
        }
        SECURITY_ATTRIBUTES sa = security.attributes();
        hkdfguard_nofollow::Handle staged;
        if (!hkdfguard_nofollow::OpenRelative(chain.parent(), temp, GENERIC_WRITE | DELETE | WRITE_DAC, 0, FILE_CREATE,
                                              FILE_NON_DIRECTORY_FILE, sa.lpSecurityDescriptor, staged, err)) {
            throw CliError("could not create the new key file beside " + path + ": " + FormatWin32Error(err) +
                           "; the existing key file was left unchanged");
        }
        auto discard = [&staged](const std::string &message) {
            FILE_DISPOSITION_INFO disposition{};
            disposition.DeleteFile = TRUE;
            SetFileInformationByHandle(staged.get(), FileDispositionInfo, &disposition, sizeof(disposition));
            throw CliError(message + "; the existing key file was left unchanged");
        };
        const DWORD protectError =
            SetSecurityInfo(staged.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            nullptr, nullptr, security.Dacl(), nullptr);
        if (protectError != ERROR_SUCCESS) {
            discard("failed to protect the new key file's ACL: " + FormatWin32Error(protectError));
        }
        DWORD total = 0;
        while (total < bytes.size()) {
            DWORD written = 0;
            if (!WriteFile(staged.get(), bytes.data() + total, static_cast<DWORD>(bytes.size() - total), &written,
                           nullptr) ||
                written == 0) {
                discard("failed to write the new key file: " + FormatWin32Error(GetLastError()));
            }
            total += written;
        }
        if (!FlushFileBuffers(staged.get())) {
            discard("failed to flush the new key file to storage: " + FormatWin32Error(GetLastError()));
        }

        // 3. Renamed over the old one. A reader that has the old file open
        // without sharing delete (hkdfguard_open_file, for a moment), or
        // holds an oplock on it, makes the rename fail; it is retried
        // briefly, never waited on for as long as they like. A volume without POSIX
        // rename semantics gets a plain replacing rename, which needs the
        // old file's handle closed first, so its contents can't be
        // overwritten afterwards.
        DWORD renameError = ERROR_SUCCESS;
        for (int attempt = 0; attempt < 4; ++attempt) {
            renameError = RenameReplacingPosix(staged.get(), chain.parent(), chain.leaf);
            if (renameError == ERROR_INVALID_PARAMETER || renameError == ERROR_NOT_SUPPORTED) {
                old.reset();
                scrub = false;
                renameError =
                    hkdfguard::delivery::RenameThroughHandle(staged.get(), chain.parent(), chain.leaf, /*replace=*/true);
            }
            if (renameError != ERROR_ACCESS_DENIED && renameError != ERROR_SHARING_VIOLATION) {
                break;
            }
            Sleep(50);
        }
        if (renameError != ERROR_SUCCESS) {
            discard("failed to replace " + path + ": " + FormatWin32Error(renameError));
        }

        // 4. The displaced file's old contents.
        if (!scrub) {
            Printf(stderr,
                   "warning: the replaced key file's old contents were not overwritten before it was removed (this "
                   "account could not open it for writing, or the volume can't keep it open across the rename)\n");
        } else if (oldSize > 0 && !ScrubFileContents(old.get(), static_cast<size_t>(oldSize))) {
            Printf(stderr, "warning: the replaced key file's old contents could not be fully overwritten: %s\n",
                   FormatWin32Error(GetLastError()).c_str());
        }
    }

    // Creates `path` fresh (FILE_CREATE atomically fails if it already
    // exists - the guarantee against an exists-then-create race) and writes
    // `bytes` to it, with `security`'s ACL attached from the moment the file
    // is created, so it never briefly exists with broader (e.g. inherited)
    // permissions.
    //
    // Created relative to its folder's handle from the walk (WalkToParent),
    // so no link above it is followed. A link *at* the path is an existing
    // name, so FILE_CREATE fails with "already exists" rather than following
    // a dangling symlink to create its target - which would turn "create my
    // key file here" into "create a file wherever the link points". The
    // resolved-path check right after creation catches an 8.3 short name;
    // on a mismatch the just-created (still empty) file is deleted through
    // its own handle before anything is written to it.
    void WriteWrappedKeyFile(
        const std::string &path, const std::vector<uint8_t> &bytes, const KeyFileSecurity &security) {
        SECURITY_ATTRIBUTES sa = security.attributes();
        const std::string full = FullPath(path);
        hkdfguard_nofollow::FolderChain chain = WalkToParent(full, path);
        RequireTrustedKeyFileFolders(chain, path); // re-checked on the handles the file is created through
        hkdfguard_nofollow::Handle file;
        DWORD err = 0;
        if (!hkdfguard_nofollow::OpenRelative(
                chain.parent(), chain.leaf, GENERIC_WRITE | DELETE | WRITE_DAC, 0, FILE_CREATE,
                FILE_NON_DIRECTORY_FILE, sa.lpSecurityDescriptor, file, err)) {
            if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
                throw CliError(path + " already exists; pass --force|-f to overwrite");
            }
            throw CliError("failed to open " + path + " for writing: " + FormatWin32Error(err));
        }

        try {
            RequireRealObjectAtExpectedPath(file.get(), full, path, /*allowDirectory=*/false);
        } catch (const CliError &) {
            // Nothing has been written yet; don't leave an empty file behind
            // at wherever the path actually resolved to.
            FILE_DISPOSITION_INFO disposition{};
            disposition.DeleteFile = TRUE;
            SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition));
            throw;
        }

        // Protect the DACL on the file itself, before a byte is written. The
        // descriptor CreateFile was given carries SE_DACL_PROTECTED, but a
        // new file's descriptor is built by the kernel from it, and the
        // protection bit isn't reliably kept: an unprotected DACL would pick
        // up a parent folder's inheritable ACEs the next time someone
        // propagates that folder's permissions to its children. Re-applied
        // through the handle with PROTECTED_DACL_SECURITY_INFORMATION, it
        // stays exactly the ACEs built above. Failing that, the (still
        // empty) file is removed.
        DWORD protectError = SetSecurityInfo(
            file.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, nullptr,
            nullptr, security.Dacl(), nullptr);
        if (protectError != ERROR_SUCCESS) {
            FILE_DISPOSITION_INFO disposition{};
            disposition.DeleteFile = TRUE;
            SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition));
            throw CliError("failed to protect the ACL of " + path + ": " + FormatWin32Error(protectError));
        }

        // Write the payload and flush it to storage, so a reported success
        // survives a crash. On any failure the file is deleted through its
        // own handle (it goes when that handle closes): a failed wrap
        // never leaves an empty or truncated key file behind, for the next
        // `wrap` to call "already exists" or a service to read as malformed.
        auto discard = [&file](const std::string &message) {
            FILE_DISPOSITION_INFO disposition{};
            disposition.DeleteFile = TRUE;
            SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition));
            throw CliError(message);
        };
        DWORD totalWritten = 0;
        const DWORD bytesSize = static_cast<DWORD>(bytes.size());
        while (totalWritten < bytesSize) {
            DWORD written = 0;
            if (!WriteFile(file.get(), bytes.data() + totalWritten, bytesSize - totalWritten, &written, nullptr)) {
                discard("failed to write " + path + ": " + FormatWin32Error(GetLastError()));
            }
            if (written == 0) {
                // A successful write of nothing would otherwise loop forever.
                discard("failed to write " + path + ": the write made no progress");
            }
            totalWritten += written;
        }
        if (!FlushFileBuffers(file.get())) {
            discard("failed to flush " + path + " to storage: " + FormatWin32Error(GetLastError()));
        }
    }

    // MARK: - Reading the DEK from a file

    // The SID of the account this process runs as (TokenUser) - for the
    // --dek-file trust check, which accepts a file owned by this account.
    std::vector<BYTE> GetProcessUserSid() {
        HANDLE hToken = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
            throw CliError("OpenProcessToken failed: " + FormatWin32Error(GetLastError()));
        }
        DWORD size = 0;
        GetTokenInformation(hToken, TokenUser, nullptr, 0, &size);
        std::vector<BYTE> buf(size);
        BOOL ok = size != 0 && GetTokenInformation(hToken, TokenUser, buf.data(), size, &size);
        DWORD err = ok ? 0 : GetLastError();
        CloseHandle(hToken);
        if (!ok) {
            throw CliError("GetTokenInformation(TokenUser) failed: " + FormatWin32Error(err));
        }
        PSID user = reinterpret_cast<TOKEN_USER *>(buf.data())->User.Sid;
        std::vector<BYTE> sid(GetLengthSid(user));
        if (!CopySid(static_cast<DWORD>(sid.size()), sid.data(), user)) {
            throw CliError("CopySid(user) failed: " + FormatWin32Error(GetLastError()));
        }
        return sid;
    }

    // An account's name for an error message ("DOMAIN\\name"), or its SID
    // string when it can't be resolved.
    std::string AccountNameOf(PSID sid) {
        wchar_t name[256], domain[256];
        DWORD nameLen = static_cast<DWORD>(std::size(name)), domainLen = static_cast<DWORD>(std::size(domain));
        SID_NAME_USE use = SidTypeUnknown;
        if (LookupAccountSidW(nullptr, sid, name, &nameLen, domain, &domainLen, &use)) {
            return domainLen > 0 ? WideToUtf8(domain) + "\\" + WideToUtf8(name) : WideToUtf8(name);
        }
        LPWSTR text = nullptr;
        if (ConvertSidToStringSidW(sid, &text)) {
            std::string s = WideToUtf8(text);
            LocalFree(text);
            return s;
        }
        return "(unknown account)";
    }

    // A --dek-file holds the plaintext DEK, so it must be readable by
    // nobody but the accounts that could read it anyway. Judged on the open
    // handle, so it's the file actually read:
    //   - the owner is SYSTEM, Administrators or this account;
    //   - the DACL grants nothing (any right, read included) to anyone else.
    //     Deny and inherit-only ACEs don't count; OWNER RIGHTS is the owner,
    //     checked above; CREATOR OWNER and CREATOR GROUP match nobody outside
    //     an inherit-only ACE; any other kind of allow ACE can't be vouched
    //     for, so it is refused.
    // Stricter than the key-file rule, which allows others to read: a key
    // file is ciphertext, this is not.
    void RequireTrustedDekFile(HANDLE file, const std::string &path, const char *flag = "--dek-file",
                               const char *kind = "a plaintext DEK file") {
        PSID owner = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        DWORD rc = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                   &owner, nullptr, &dacl, nullptr, &sd);
        if (rc != ERROR_SUCCESS) {
            throw CliError(std::string("failed to read the security of ") + flag + " " + path + ": " + FormatWin32Error(rc));
        }
        struct FreeSd {
            PSECURITY_DESCRIPTOR p;
            explicit FreeSd(PSECURITY_DESCRIPTOR sd) : p(sd) {}
            ~FreeSd() { LocalFree(p); }
            FreeSd(const FreeSd &) = delete;
            FreeSd &operator=(const FreeSd &) = delete;
            FreeSd(FreeSd &&) = delete;
            FreeSd &operator=(FreeSd &&) = delete;
        } freeSd{sd};

        std::vector<BYTE> user = GetProcessUserSid();
        auto trusted = [&](PSID sid) {
            return IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
                   EqualSid(sid, user.data());
        };
        const std::string fix =
                std::string("; ") + kind + " must be readable by SYSTEM, Administrators and this account only "
                "(for example: icacls \"" + path + "\" /inheritance:r /grant:r \"%USERNAME%:R\")";
        if (owner == nullptr || !trusted(owner)) {
            throw CliError(
                std::string(flag) + " " + path + " is owned by " + (owner ? AccountNameOf(owner) : std::string("no one")) +
                ", which is neither SYSTEM, Administrators nor this account" + fix);
        }
        if (dacl == nullptr) {
            throw CliError(std::string(flag) + " " + path + " has no DACL, so every account can read it" + fix);
        }
        // Any right counts here, read included, so the mask isn't consulted.
        const hkdfguard::DaclWalkResult walk = hkdfguard::WalkAllowAces(dacl, [&](PSID sid, ACCESS_MASK, BYTE) {
            if (!trusted(sid) && !IsWellKnownSid(sid, WinCreatorOwnerRightsSid) &&
                !IsWellKnownSid(sid, WinCreatorOwnerSid) && !IsWellKnownSid(sid, WinCreatorGroupSid)) {
                throw CliError(std::string(flag) + " " + path + " grants access to " + AccountNameOf(sid) + fix);
            }
        });
        if (walk == hkdfguard::DaclWalkResult::UnreadableAce) {
            throw CliError(std::string("failed to read the ACL of ") + flag + " " + path + ": " + FormatWin32Error(GetLastError()));
        }
        if (walk != hkdfguard::DaclWalkResult::Complete) {
            throw CliError(std::string(flag) + " " + path + " has an access-allowed ACE of an unexpected type" + fix);
        }
    }

    hkdfguard_nofollow::Handle OpenInputFile(const std::string &flag, const std::string &path);

    // Reads a plaintext DEK or secret from --dek-file or --secret-file into
    // `scratch`. The path
    // rules are the key file's (see "The output path must be a real file"
    // above), checked before and on the open handle by OpenInputFile:
    //   - exact names, and on a local drive: never UNC, a mapped network
    //     drive or a device, decided before anything is opened, so this
    //     process never connects or authenticates to a server named in the
    //     path;
    //   - reached by the walk (WalkToParent): no symbolic link or junction
    //     above it is ever followed, so nothing is opened on another machine;
    //   - a regular file, opened without following a reparse point;
    //   - no 8.3 short name anywhere in it;
    // then RequireTrustedDekFile, then at most input.maxText bytes. Opened
    // with read sharing only, so nobody can change it while it's read.
    // Unlike the key file, a hard link isn't refused: nothing here writes
    // through it.
    void ReadInputFile(const std::string &path, InputScratch &scratch) {
        const hkdfguard_nofollow::Handle file = OpenInputFile(scratch.input.fileFlag, path);
        RequireTrustedDekFile(file.get(), path, scratch.input.fileFlag, scratch.input.fileKind);
        ReadBoundedInto(file.get(), scratch.input.fileFlag, scratch);
    }

    // The plaintext DEK or secret from `file`, or from stdin without one.
    void ReadInput(const std::optional<std::string> &file, InputScratch &scratch) {
        if (file) {
            ReadInputFile(*file, scratch);
        } else {
            ReadInputFromStdin(scratch);
        }
    }

    // MARK: - KEK inspection and retirement (retire and status only)
    //
    // The library's ABI answers for "the KEK this service resolves to under
    // the KeyStoragePolicy", and deliberately cannot delete anything. Retire
    // needs more than that: the exact persisted key on one specific
    // provider, opened once, checked, and deleted through that same handle.
    // So this section opens the key directly with NCrypt, exactly as
    // kek_store.cpp does (machine scope, silent), and nothing here ever
    // creates or modifies a key.

    // Owns an NCrypt provider or key handle (a copy of src/handle_traits.h's:
    // this version 1 code predates the version 2 key code compiled in from
    // src/, and keeps to the ABI and NCrypt alone).
    class ScopedNCryptHandle {
    public:
        ScopedNCryptHandle() = default;
        ~ScopedNCryptHandle() { reset(); }
        ScopedNCryptHandle(const ScopedNCryptHandle &) = delete;
        ScopedNCryptHandle &operator=(const ScopedNCryptHandle &) = delete;
        ScopedNCryptHandle(ScopedNCryptHandle &&other) noexcept : handle_(other.release()) {
        }
        ScopedNCryptHandle &operator=(ScopedNCryptHandle &&other) noexcept {
            if (this != &other) {
                reset();
                handle_ = other.release();
            }
            return *this;
        }

        void reset() {
            if (handle_ != 0) {
                NCryptFreeObject(handle_);
                handle_ = 0;
            }
        }
        // Forgets the handle without freeing it - for NCryptDeleteKey, which
        // frees the handle itself, even when it fails.
        NCRYPT_HANDLE release() {
            NCRYPT_HANDLE h = handle_;
            handle_ = 0;
            return h;
        }
        [[nodiscard]] NCRYPT_HANDLE get() const { return handle_; }
        NCRYPT_HANDLE *put() {
            reset();
            return &handle_;
        }

    private:
        NCRYPT_HANDLE handle_ = 0;
    };

    LPCWSTR NCryptProviderName(KekProvider p) {
        return p == KekProvider::Tpm ? MS_PLATFORM_CRYPTO_PROVIDER : MS_KEY_STORAGE_PROVIDER;
    }

    const char *ProviderLabel(KekProvider p) {
        return p == KekProvider::Tpm ? "Microsoft Platform Crypto Provider (TPM)"
                                     : "Microsoft Software Key Storage Provider";
    }

    const char *ProviderFlag(KekProvider p) {
        return p == KekProvider::Tpm ? "tpm" : "software";
    }

    // The persisted name of `service`'s KEK. Must equal kek_store.cpp's
    // KeyName(service, kCurrentKeyId) - a FROZEN format there. `service` is
    // already validated and lowercased, so the widen is exact.
    std::wstring KekKeyName(const std::string &service) {
        return L"hkdfguardwin_" + Utf8ToWide(service) + L"_v1";
    }

    std::string NCryptErrorText(SECURITY_STATUS status) {
        char code[16];
        snprintf(code, sizeof(code), "0x%08lX", static_cast<unsigned long>(status));
        return FormatWin32Error(static_cast<DWORD>(status)) + " (" + code + ")";
    }

    struct OpenedKek {
        KekProvider provider;
        ScopedNCryptHandle storage; // kept open for as long as the key handle
        ScopedNCryptHandle key;
    };

    // Opens `service`'s KEK on `provider`, or returns nullopt when that
    // provider definitely holds none: the key name doesn't exist there
    // (NTE_BAD_KEYSET), or - TPM only - this machine has no TPM device, so
    // nothing can be stored on it. Anything else (access denied, a TPM that is
    // busy, errors or can't be opened) throws: a key may well
    // be there, and "can't tell" must never be reported as "absent". A TPM
    // that is turned off throws TpmTurnedOffError.
    std::optional<OpenedKek> OpenKekDirect(const std::string &service, KekProvider provider) {
        OpenedKek result{provider, {}, {}};
        SECURITY_STATUS status = NCryptOpenStorageProvider(
            reinterpret_cast<NCRYPT_PROV_HANDLE *>(result.storage.put()), NCryptProviderName(provider), 0);
        if (status != ERROR_SUCCESS) {
            if (provider == KekProvider::Tpm && hkdfguard::MeansNoTpmDevice(status)) {
                return std::nullopt;
            }
            const std::string message =
                std::string("cannot open the ") + ProviderLabel(provider) + ": " + NCryptErrorText(status);
            if (provider == KekProvider::Tpm && hkdfguard::IsNoUsableTpmStatus(status)) {
                throw TpmTurnedOffError(message);
            }
            throw CliError(message);
        }

        std::wstring name = KekKeyName(service);
        status = NCryptOpenKey(
            static_cast<NCRYPT_PROV_HANDLE>(result.storage.get()),
            reinterpret_cast<NCRYPT_KEY_HANDLE *>(result.key.put()), name.c_str(), 0,
            NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG);
        if (status == ERROR_SUCCESS) {
            return std::move(result);
        }
        if (status == NTE_BAD_KEYSET) {
            return std::nullopt;
        }
        if (provider == KekProvider::Tpm && hkdfguard::MeansNoTpmDevice(status)) {
            return std::nullopt;
        }
        if (status == NTE_PERM || status == static_cast<SECURITY_STATUS>(ERROR_ACCESS_DENIED)) {
            throw CliError(
                "a KEK for service \"" + service + "\" exists on the " + ProviderLabel(provider) +
                ", but this account may not open it (run from an elevated prompt)");
        }
        throw CliError(
            "cannot inspect the KEK for service \"" + service + "\" on the " + ProviderLabel(provider) + ": " +
            NCryptErrorText(status));
    }

    // What a persisted key under a service's name turned out to be.
    struct KeyInspection {
        bool isP256Ecdh = false;
        Fingerprint fingerprint{}; // valid only when isP256Ecdh
        std::string description;   // what it is instead, when not
    };

    // Reads `key`'s algorithm group, length and public key. A P-256 ECDH key
    // gets its fingerprint, computed exactly as the library's
    // ComputeKekFingerprint does: SHA-256 of the raw X || Y coordinates.
    // Anything else is reported as such - but only on a *definite* answer
    // (the properties read fine and describe another kind of key). A query
    // that fails throws instead, so a key that merely couldn't be read right
    // now is never classified as corrupt and deleted for it.
    KeyInspection InspectKey(NCRYPT_KEY_HANDLE key, const std::string &where) {
        KeyInspection result;

        wchar_t group[64] = {};
        DWORD cb = 0;
        SECURITY_STATUS status = NCryptGetProperty(
            key, NCRYPT_ALGORITHM_GROUP_PROPERTY, reinterpret_cast<PBYTE>(group),
            sizeof(group) - sizeof(wchar_t), &cb, 0);
        if (status != ERROR_SUCCESS) {
            throw CliError("cannot read the algorithm of " + where + ": " + NCryptErrorText(status));
        }
        if (wcscmp(group, NCRYPT_ECDH_ALGORITHM_GROUP) != 0) {
            std::string narrow;
            for (const wchar_t *c = group; *c != L'\0'; ++c) {
                narrow.push_back(*c >= 0x20 && *c < 0x7F ? static_cast<char>(*c) : '?');
            }
            result.description = "a key of algorithm group " + (narrow.empty() ? std::string("(unnamed)") : narrow);
            return result;
        }

        DWORD length = 0;
        status = NCryptGetProperty(key, NCRYPT_LENGTH_PROPERTY, reinterpret_cast<PBYTE>(&length), sizeof(length), &cb, 0);
        if (status != ERROR_SUCCESS) {
            throw CliError("cannot read the key length of " + where + ": " + NCryptErrorText(status));
        }
        if (length != 256) {
            result.description = "a " + std::to_string(length) + "-bit ECDH key";
            return result;
        }

        cb = 0;
        status = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, nullptr, 0, &cb, 0);
        std::vector<BYTE> blob;
        if (status == ERROR_SUCCESS && cb >= sizeof(BCRYPT_ECCKEY_BLOB)) {
            blob.resize(cb);
            status = NCryptExportKey(key, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, blob.data(), cb, &cb, 0);
        }
        if (status != ERROR_SUCCESS || cb < sizeof(BCRYPT_ECCKEY_BLOB)) {
            throw CliError(
                "cannot export the public key of " + where + ": " +
                (status != ERROR_SUCCESS ? NCryptErrorText(status) : std::string("short blob")));
        }
        const auto *header = reinterpret_cast<const BCRYPT_ECCKEY_BLOB *>(blob.data());
        constexpr size_t kPointLen = 64;
        if (header->dwMagic != BCRYPT_ECDH_PUBLIC_P256_MAGIC || header->cbKey != 32 ||
            cb < sizeof(BCRYPT_ECCKEY_BLOB) + kPointLen) {
            result.description = "a 256-bit ECDH key on a curve other than P-256";
            return result;
        }

        NTSTATUS hs = BCryptHash(
            BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, blob.data() + sizeof(BCRYPT_ECCKEY_BLOB),
            static_cast<ULONG>(kPointLen), result.fingerprint.data(), static_cast<ULONG>(result.fingerprint.size()));
        if (!BCRYPT_SUCCESS(hs)) {
            throw CliError("cannot hash the public key of " + where + ": " + FormatWin32Error(static_cast<DWORD>(hs)));
        }
        result.isP256Ecdh = true;
        return result;
    }

    // Every persisted key under `service`'s name, on both providers, in that
    // order, each opened and inspected. `only` restricts it to one. With
    // `tpmTurnedOff`, a TPM that is turned off is passed over and the reason
    // stored there, for the caller to report; without it, that throws.
    struct FoundKek {
        OpenedKek opened;
        KeyInspection inspection;
    };

    std::vector<FoundKek> FindKeks(const std::string &service, std::optional<KekProvider> only = std::nullopt,
                                   std::optional<std::string> *tpmTurnedOff = nullptr) {
        std::vector<FoundKek> found;
        for (KekProvider p : {KekProvider::Tpm, KekProvider::Software}) {
            if (only && *only != p) {
                continue;
            }
            std::optional<OpenedKek> opened;
            try {
                opened = OpenKekDirect(service, p);
            } catch (const TpmTurnedOffError &e) {
                if (tpmTurnedOff == nullptr) {
                    throw;
                }
                *tpmTurnedOff = e.message;
            }
            if (!opened) {
                continue;
            }
            std::string where = std::string("the KEK for service \"") + service + "\" on the " + ProviderLabel(p);
            KeyInspection inspection = InspectKey(static_cast<NCRYPT_KEY_HANDLE>(opened->key.get()), where);
            found.push_back(FoundKek{std::move(*opened), std::move(inspection)});
        }
        return found;
    }

    std::string DescribeFound(const FoundKek &k) {
        return std::string(ProviderFlag(k.opened.provider)) + ": " +
               (k.inspection.isP256Ecdh ? "fingerprint " + HexString(k.inspection.fingerprint)
                                        : k.inspection.description);
    }

    // retire with no --provider on a host whose TPM is turned off: the KEK
    // may be there, or a second one, so it says so, and goes on only with a
    // software KEK the operator named by fingerprint. --corrupt names no
    // key, so there it needs --provider.
    void RequireUnambiguousWithoutTpm(const RetireArgs &args, const std::string &service, bool foundAny,
                                      const std::optional<std::string> &tpmTurnedOff) {
        if (!tpmTurnedOff) {
            return;
        }
        if (!foundAny) {
            throw CliError("no KEK for service \"" + service + "\" is in the software key store, and the TPM could not "
                           "be checked: " + *tpmTurnedOff + "; nothing was deleted");
        }
        if (!args.fingerprint) {
            throw CliError("the TPM could not be checked for a KEK for service \"" + service + "\": " + *tpmTurnedOff +
                           "; nothing was deleted. To retire the corrupt key in the software key store, pass "
                           "--provider software");
        }
        Printf(stderr, "note: the TPM could not be checked for a KEK under this name: %s\n", tpmTurnedOff->c_str());
    }

    bool ProcessIsElevated() {
        HANDLE token = nullptr;
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
            return false;
        }
        TOKEN_ELEVATION elevation{};
        DWORD size = 0;
        bool elevated = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &size) &&
                        elevation.TokenIsElevated != 0;
        CloseHandle(token);
        return elevated;
    }

    // Records the retirement as event 1004 (warning) under the library's
    // event source, with this account as the event's user - the same shape
    // as the library's own events (src/event_log.cpp). Returns false if the
    // event could not be written; the caller says so, since a deletion
    // nobody can later find in the log is worth an operator's attention.
    bool LogKekRetired(const std::string &text) {
        constexpr DWORD kEvtKekRetired = 1004; // src/event_messages.mc
        HANDLE source = RegisterEventSourceW(nullptr, L"hkdfguard-native-windows");
        if (source == nullptr) {
            return false;
        }
        std::wstring full = Utf8ToWide(text);
        wchar_t exe[MAX_PATH] = {};
        DWORD n = GetModuleFileNameW(nullptr, exe, MAX_PATH);
        full += L" Process: " + std::wstring(n > 0 && n < MAX_PATH ? exe : L"(unknown)") + L" (PID " +
                std::to_wstring(GetCurrentProcessId()) + L").";
        LPCWSTR strings[1] = {full.c_str()};
        std::vector<BYTE> sid;
        try {
            sid = GetProcessUserSid();
        } catch (const CliError &) {
            sid.clear();
        }
        BOOL ok = ReportEventW(
            source, EVENTLOG_WARNING_TYPE, 0, kEvtKekRetired, sid.empty() ? nullptr : sid.data(), 1, 0, strings,
            nullptr);
        DeregisterEventSource(source);
        return ok != FALSE;
    }

    // Lowercases an already-ValidateServiceCharset-checked name: the exact
    // form the library stores and names its keys by.
    std::string LowercaseService(const std::string &service) {
        std::string out = service;
        for (char &c : out) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return out;
    }

    // MARK: - Payload version 2 KEKs (retire and status only)
    //
    // A version 2 KEK can't be inspected from outside the way a version 1
    // KEK can: it has no public key, and its fingerprint is a PRF output of
    // the KEK itself - an HMAC computed with the TPM's or the Software
    // KSP's key. So for these two
    // subcommands this tool compiles the library's own version 2 key code
    // (src/kek_v2.h and what it needs; see tools/CMakeLists.txt) rather
    // than a second copy of it. It is used only to inspect and delete; the
    // DLL that applications load still has no delete.

    // The payload version this host uses (ClassicalMode), read as the
    // library reads it.
    int HostPayloadVersion() {
        switch (hkdfguard::LoadPayloadVersionPolicy()) {
            case hkdfguard::PayloadVersionPolicy::Version2:
                return 2;
            case hkdfguard::PayloadVersionPolicy::Version1:
                return 1;
            default:
                throw CliError(DescribeStatus(HKDFGUARD_ERR_POLICY_INVALID));
        }
    }

    const char *PayloadVersionDescription(int version) {
        return version == 2 ? "2 (post-quantum; ClassicalMode absent or 0)" : "1 (classical; ClassicalMode 1)";
    }

    uint8_t V2ProviderType(KekProvider p) {
        return p == KekProvider::Tpm ? hkdfguard::kProviderTypeTpm : hkdfguard::kProviderTypeSoftware;
    }

    // Where each provider keeps a version 2 KEK.
    const char *V2ProviderLabel(KekProvider p) {
        return p == KekProvider::Tpm ? "TPM (Microsoft Platform Crypto Provider, an HMAC-SHA-256 key)"
                                     : "Microsoft Software Key Storage Provider (an SP 800-108 HMAC key)";
    }

    struct FoundV2Kek {
        KekProvider provider;
        hkdfguard::V2KekInspection inspection;
    };

    // Every version 2 KEK under `service`'s name, on both providers in that
    // order; `only` restricts it to one. As FindKeks: only a definite answer
    // is accepted - a provider that can't be judged (access denied, a busy
    // TPM, one that can't be opened) throws, so "can't tell" is never reported
    // as "absent". A host with no TPM device holds no TPM KEK, so it is absent
    // there. `tpmTurnedOff` is as FindKeks's.
    std::vector<FoundV2Kek> FindV2Keks(const std::string &service, std::optional<KekProvider> only = std::nullopt,
                                       std::optional<std::string> *tpmTurnedOff = nullptr) {
        std::vector<FoundV2Kek> found;
        for (KekProvider p : {KekProvider::Tpm, KekProvider::Software}) {
            if (only && *only != p) {
                continue;
            }
            hkdfguard::V2KekInspection inspection;
            try {
                inspection = hkdfguard::InspectV2Kek(Utf8ToWide(service), V2ProviderType(p));
            } catch (const hkdfguard::HkdfGuardError &e) {
                // InspectV2Kek's code for a TPM that is turned off, and only
                // for that (kek_v2.h).
                if (p == KekProvider::Tpm && e.code() == HKDFGUARD_ERR_PROVIDER_UNAVAILABLE) {
                    if (tpmTurnedOff == nullptr) {
                        throw TpmTurnedOffError(e.what());
                    }
                    *tpmTurnedOff = e.what();
                    continue;
                }
                throw CliError(
                    "cannot inspect the payload version 2 KEK for service \"" + service + "\" on the " +
                    V2ProviderLabel(p) + ": " + e.what() + " (" + DescribeStatus(e.code()) + ")");
            }
            if (inspection.state != hkdfguard::V2KekInspection::State::Absent) {
                found.push_back(FoundV2Kek{p, std::move(inspection)});
            }
        }
        return found;
    }

    Fingerprint ToFingerprint(const uint8_t *bytes) {
        Fingerprint fp{};
        std::copy(bytes, bytes + kFingerprintLen, fp.begin());
        return fp;
    }

    bool IsValidV2(const FoundV2Kek &k) {
        return k.inspection.state == hkdfguard::V2KekInspection::State::Valid;
    }

    // Fails only on its access control (owner or DACL): not corrupt, and
    // never retired as such - fixing the ACL is the remedy.
    bool IsAccessControlInvalidV2(const FoundV2Kek &k) {
        return k.inspection.state == hkdfguard::V2KekInspection::State::AccessControlInvalid;
    }

    std::string DescribeFoundV2(const FoundV2Kek &k) {
        std::string state;
        if (IsValidV2(k)) {
            state = "fingerprint " + HexString(k.inspection.fingerprint, kFingerprintLen);
        } else if (IsAccessControlInvalidV2(k)) {
            state = "access list invalid (" + k.inspection.problem +
                    "); fix the access list, do not retire it - every DEK wrapped under it would be lost";
        } else {
            state = "invalid (" + k.inspection.problem + ")";
        }
        return std::string(ProviderFlag(k.provider)) + ": " + state;
    }

    // MARK: - Security model

    // The security model in force, and whether this account may persist key
    // files under it (hkdfguard_security_model).
    struct SecurityModelInfo {
        int model = HKDFGUARD_SECURITY_MODEL_PRODUCTION;
        bool mayWriteKeyFiles = false;
    };

    SecurityModelInfo ReadSecurityModel() {
        int model = 0;
        int mayWrite = 0;
        int32_t rc = hkdfguard_security_model(&model, &mayWrite);
        if (rc != HKDFGUARD_OK) {
            throw CliError("could not read the security model: " + DescribeStatus(rc));
        }
        return SecurityModelInfo{model, mayWrite != 0};
    }

    const char *SecurityModelName(int model) {
        return model == HKDFGUARD_SECURITY_MODEL_DEVELOPER ? "developer" : "production";
    }

    void RequireMayPersistKeyFiles() {
        SecurityModelInfo info = ReadSecurityModel();
        if (!info.mayWriteKeyFiles) {
            throw CliError(
                std::string("under the ") + SecurityModelName(info.model) +
                " security model this account may not persist key files: only an elevated administrator or a "
                "member of a deployer group (HkdfGuardDeployers, or a group in "
                "HKLM\\Software\\Policies\\HkdfGuard\\DeployerGroups) may, and a key file this account wrote "
                "would be refused by hkdfguard_open_file. Nothing was written");
        }
    }

    // MARK: - Run: status

    // Read-only. Exits 0 whenever there was a definite answer (present,
    // absent, corrupt or unusable) and 1 when there wasn't (access denied, a
    // provider error), so scripts can tell "no key" from "can't tell".
    // The version 1 part of status: the KEK the KeyStoragePolicy selects,
    // and any other version 1 key under the service's name.
    // `tpmTurnedOff` is FindKeks's: RunStatus reports it.
    void RunStatusV1(const std::string &service, std::optional<std::string> &tpmTurnedOff) {
        int32_t exists = 0;
        int32_t rc = hkdfguard_kek_exists(service.c_str(), &exists);
        if (rc != HKDFGUARD_OK) {
            throw CliError("could not determine the KEK state for service \"" + service + "\": " + DescribeStatus(rc));
        }
        std::vector<FoundKek> found = FindKeks(service, std::nullopt, &tpmTurnedOff);

        if (exists == 0) {
            Printf(stdout, "kek: absent\n");
        } else {
            Fingerprint fp{};
            rc = ReadKekFingerprint(service, fp);
            if (rc == HKDFGUARD_ERR_PROVIDER_ERROR && !found.empty()) {
                // A key exists under the name but fails the library's
                // property checks, so the library won't say which one it
                // selected. List what is there instead of guessing.
                bool anyP256 = false;
                for (const FoundKek &k : found) {
                    anyP256 = anyP256 || k.inspection.isP256Ecdh;
                }
                if (anyP256) {
                    Printf(stdout, "kek: unusable (%s)\n", DescribeStatus(rc).c_str());
                } else {
                    Printf(stdout, "kek: corrupt (not a P-256 ECDH key; see retire --corrupt)\n");
                }
                for (const FoundKek &k : found) {
                    Printf(stdout, "key under this name: %s\n", DescribeFound(k).c_str());
                }
                return;
            }
            if (rc != HKDFGUARD_OK) {
                throw CliError(
                    "a KEK exists for service \"" + service + "\" but its fingerprint could not be read: " +
                    DescribeStatus(rc));
            }

            Printf(stdout, "kek: present\n");
            for (auto it = found.begin(); it != found.end(); ++it) {
                if (it->inspection.isP256Ecdh && it->inspection.fingerprint == fp) {
                    Printf(stdout, "provider: %s\n", ProviderLabel(it->opened.provider));
                    found.erase(it);
                    break;
                }
            }
            Printf(stdout, "fingerprint: %s\n", HexString(fp).c_str());
        }

        // A key on a provider the KeyStoragePolicy doesn't select is unused
        // today but would be picked up if the policy changed - worth seeing.
        for (const FoundKek &k : found) {
            Printf(stdout, "other key under this name (not selected by the KeyStoragePolicy): %s\n",
                    DescribeFound(k).c_str());
        }
    }

    // The version 2 part of status, in the same shape: the KEK the
    // KeyStoragePolicy selects (through the library's ABI), then every other
    // version 2 KEK under the service's name.
    void RunStatusV2(const std::string &service, std::optional<std::string> &tpmTurnedOff) {
        int32_t exists = 0;
        int32_t rc = hkdfguard_kek_exists(service.c_str(), &exists);
        if (rc == HKDFGUARD_ERR_KEK_INVALID) {
            // A key under the name that fails its checks:
            // the library won't even say whether a KEK exists. Show what is
            // there - as version 1's status does for a corrupt key - but a
            // key whose only fault is its access list is not corrupt, and
            // its remedy is the opposite one.
            const std::vector<FoundV2Kek> found = FindV2Keks(service, std::nullopt, &tpmTurnedOff);
            const bool any_corrupt = std::ranges::any_of(found, [](const FoundV2Kek &k) {
                return k.inspection.state == hkdfguard::V2KekInspection::State::Invalid;
            });
            const bool any_access = std::ranges::any_of(found, IsAccessControlInvalidV2);
            if (any_access && !any_corrupt) {
                Printf(stdout, "kek: access list invalid (%s; fix the key's access list - do not retire it)\n",
                        DescribeStatus(rc).c_str());
            } else {
                Printf(stdout, "kek: corrupt (%s; see retire --corrupt)\n", DescribeStatus(rc).c_str());
            }
            for (const FoundV2Kek &k : found) {
                Printf(stdout, "key under this name: %s\n", DescribeFoundV2(k).c_str());
            }
            return;
        }
        if (rc != HKDFGUARD_OK) {
            throw CliError("could not determine the KEK state for service \"" + service + "\": " + DescribeStatus(rc));
        }
        std::vector<FoundV2Kek> found = FindV2Keks(service, std::nullopt, &tpmTurnedOff);

        if (exists == 0) {
            Printf(stdout, "kek: absent\n");
        } else {
            Fingerprint fp{};
            rc = ReadKekFingerprint(service, fp);
            if (rc != HKDFGUARD_OK && !found.empty()) {
                // The library won't use what is there; list it instead of
                // guessing which one it would have selected.
                Printf(stdout, "kek: unusable (%s)\n", DescribeStatus(rc).c_str());
                for (const FoundV2Kek &k : found) {
                    Printf(stdout, "key under this name: %s\n", DescribeFoundV2(k).c_str());
                }
                return;
            }
            if (rc != HKDFGUARD_OK) {
                throw CliError(
                    "a KEK exists for service \"" + service + "\" but its fingerprint could not be read: " +
                    DescribeStatus(rc));
            }

            Printf(stdout, "kek: present\n");
            for (auto it = found.begin(); it != found.end(); ++it) {
                if (IsValidV2(*it) && ToFingerprint(it->inspection.fingerprint) == fp) {
                    Printf(stdout, "provider: %s\n", V2ProviderLabel(it->provider));
                    found.erase(it);
                    break;
                }
            }
            Printf(stdout, "fingerprint: %s\n", HexString(fp).c_str());
        }

        for (const FoundV2Kek &k : found) {
            Printf(stdout, "other key under this name (not selected by the KeyStoragePolicy): %s\n",
                    DescribeFoundV2(k).c_str());
        }
    }

    void RunStatus(const StatusArgs &args) {
        ValidateServiceCharset(args.serviceName);
        const std::string service = LowercaseService(args.serviceName);
        Printf(stdout, "service: %s\n", service.c_str());
        {
            const SecurityModelInfo info = ReadSecurityModel();
            Printf(stdout, "security model: %s (this account %s persist key files)\n",
                    SecurityModelName(info.model), info.mayWriteKeyFiles ? "may" : "may not");
        }
        const int version = HostPayloadVersion();
        Printf(stdout, "payload version: %s\n", PayloadVersionDescription(version));

        std::optional<std::string> tpmTurnedOff;
        if (version == 2) {
            RunStatusV2(service, tpmTurnedOff);
        } else {
            RunStatusV1(service, tpmTurnedOff);
        }

        // A KEK of the other payload version is never used on this host -
        // wrap and unwrap take only this host's version - but would be if
        // ClassicalMode changed. Shown, but its absence or a failure to look
        // is only a note.
        try {
            if (version == 2) {
                for (const FoundKek &k : FindKeks(service, std::nullopt, &tpmTurnedOff)) {
                    Printf(stdout, "other key under this name (payload version 1, unused while ClassicalMode is absent or 0): %s\n",
                            DescribeFound(k).c_str());
                }
            } else {
                for (const FoundV2Kek &k : FindV2Keks(service, std::nullopt, &tpmTurnedOff)) {
                    Printf(stdout, "other key under this name (payload version 2, unused while ClassicalMode is 1): %s\n",
                            DescribeFoundV2(k).c_str());
                }
            }
        } catch (const CliError &e) {
            Printf(stdout, "note: could not check for payload version %d keys under this name: %s\n",
                    version == 2 ? 1 : 2, e.message.c_str());
        }
        if (tpmTurnedOff) {
            Printf(stdout, "note: the TPM could not be checked for keys under this name: %s\n", tpmTurnedOff->c_str());
        }
    }

    // MARK: - Run: retire

    // What retire does once a KEK has been deleted, for either payload
    // version:
    //   - record it in the event log (event 1004) before anything else can
    //     fail: a KEK deleted with no event in the log is the one outcome
    //     this must never have;
    //   - confirm it's gone (`stillPresent` looks the deleted name up again);
    //   - report it (`summary` goes in the parentheses);
    //   - note a key on the other provider, if any (`otherKey` describes it):
    //     it is untouched, and may be the one the service now resolves to.
    //     The deletion has already succeeded, so a failure to look is only a
    //     note, never an error.
    // `where` names the deleted key, `eventText` opens the event's message,
    // and `otherKeyNoun` is what the note calls a key on the other provider.
    template <typename StillPresent, typename OtherKey>
    void FinishRetire(const RetireArgs &args, const std::string &service, const std::string &where,
                      const std::string &eventText, const std::string &summary, const char *otherKeyNoun,
                      StillPresent stillPresent, OtherKey otherKey) {
        const bool logged = LogKekRetired(eventText + " by " + kProgramNameNarrow +
                                          " retire. Every DEK wrapped under it is permanently unrecoverable.");
        if (!logged) {
            Printf(stderr, "warning: the retirement could not be recorded in the Application event log (event 1004)\n");
        }

        if (stillPresent()) {
            throw CliError(where + " was deleted, but a key under its name is still found; investigate before relying on it being gone");
        }

        Printf(stdout, "retired KEK for service \"%s\" (%s)\n", service.c_str(), summary.c_str());
        if (args.fingerprint) {
            Printf(stdout, "every payload wrapped under it is now permanently unrecoverable\n");
        }

        try {
            const std::optional<std::string> other = otherKey();
            if (other) {
                Printf(stdout, "note: service \"%s\" still has %s on the other provider (%s); run `%s status`\n",
                        service.c_str(), otherKeyNoun, other->c_str(), kProgramNameNarrow);
            } else if (!args.fingerprint) {
                Printf(stdout, "service \"%s\" can now be provisioned again\n", service.c_str());
            }
        } catch (const CliError &e) {
            Printf(stdout, "note: could not check the other provider for a key under this name: %s\n",
                    e.message.c_str());
        }
    }

    // Deletes `service`'s KEK on one provider, only after confirming it is
    // the key the operator means: by fingerprint, or (--corrupt) by its not
    // being a P-256 ECDH key at all. The key is opened once and checked, and
    // the delete goes through that same handle, so what is deleted is
    // exactly what was checked. (Replacing a machine key between the check
    // and the delete takes administrator rights, which retire's caller has
    // anyway.) Afterwards the name is re-opened on that provider to confirm
    // the key is gone.
    // retire for a payload version 2 KEK, with the same rules as version 1:
    // exactly one candidate, confirmed by fingerprint - or, with --corrupt,
    // only one that definitely fails its KEK checks - then deleted, logged,
    // and confirmed gone. The checks and the delete are the library's own
    // (InspectV2Kek, DeleteV2Kek). Between them the key is looked up by name
    // again; replacing it in that window takes administrator rights, which
    // retire's caller has anyway.
    void RunRetireV2(const RetireArgs &args, const std::string &service) {
        std::optional<std::string> tpmTurnedOff;
        std::vector<FoundV2Kek> found =
            FindV2Keks(service, args.provider, args.provider ? nullptr : &tpmTurnedOff);
        RequireUnambiguousWithoutTpm(args, service, !found.empty(), tpmTurnedOff);
        if (found.empty()) {
            throw CliError(
                "no payload version 2 KEK exists for service \"" + service + "\"" +
                (args.provider ? std::string(" on the ") + V2ProviderLabel(*args.provider) : std::string()) +
                "; nothing to retire");
        }
        if (found.size() > 1) {
            throw CliError(
                "found a payload version 2 KEK for service \"" + service + "\" on both providers (" +
                DescribeFoundV2(found[0]) + "; " + DescribeFoundV2(found[1]) +
                "); refusing to choose which one to delete -- nothing was deleted. Run `" + kProgramNameNarrow +
                " status` to see which one the KeyStoragePolicy selects, then pass --provider tpm or --provider "
                "software");
        }
        const FoundV2Kek &target = found.front();
        const KekProvider provider = target.provider;
        const std::string where =
            std::string("the payload version 2 KEK for service \"") + service + "\" on the " + V2ProviderLabel(provider);
        const Fingerprint target_fp = ToFingerprint(target.inspection.fingerprint);

        // A key whose only fault is its access list is never deleted: its
        // material may be intact, and deleting it would destroy every DEK
        // wrapped under it. Fixing the ACL is the remedy; once fixed, it has
        // a fingerprint again and can be retired with --fingerprint if that
        // is really wanted.
        if (IsAccessControlInvalidV2(target)) {
            throw CliError(
                where + " fails only its access-list checks (" + target.inspection.problem +
                "), which is not corruption; nothing was deleted. Restore its access list (SYSTEM, Administrators "
                "and HkdfGuardAdmins full control, the key-use groups read, nothing else), then run `" + kProgramNameNarrow + " status` again");
        }
        if (args.fingerprint) {
            if (!IsValidV2(target)) {
                throw CliError(
                    where + " fails its KEK checks (" + target.inspection.problem +
                    "), so it has no fingerprint to confirm; if it is genuinely corrupt, retire it with --corrupt");
            }
            if (target_fp != *args.fingerprint) {
                throw CliError(
                    "fingerprint mismatch for service \"" + service + "\": " + where + " has fingerprint " +
                    HexString(target_fp) + ", not " + HexString(*args.fingerprint) + "; nothing was deleted");
            }
        } else if (IsValidV2(target)) {
            throw CliError(
                where + " is a valid KEK (fingerprint " + HexString(target_fp) +
                "), not corrupt; nothing was deleted -- retire a valid KEK with --fingerprint");
        }

        bool deleted = false;
        try {
            deleted = hkdfguard::DeleteV2Kek(Utf8ToWide(service), V2ProviderType(provider), 1);
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("deleting " + where + " failed: " + e.what() + "; run `" + kProgramNameNarrow +
                           " status` to see whether it remains");
        }
        if (!deleted) {
            throw CliError(where + " disappeared before it could be deleted; run `" + kProgramNameNarrow + " status`");
        }

        const std::string identity =
            args.fingerprint ? "fingerprint " + HexString(*args.fingerprint)
                             : "corrupt: " + target.inspection.problem;
        FinishRetire(
            args, service, where,
            "Payload version 2 KEK retired for service '" + service + "' on the " + V2ProviderLabel(provider) + " (" +
                identity + ")",
            "payload version 2, " + identity + ", " + V2ProviderLabel(provider),
            "a payload version 2 KEK",
            [&] { return !FindV2Keks(service, provider).empty(); },
            [&]() -> std::optional<std::string> {
                std::vector<FoundV2Kek> remaining = FindV2Keks(service);
                if (remaining.empty()) return std::nullopt;
                return DescribeFoundV2(remaining.front());
            });
    }

    // After a version 2 KEK is retired: the service's delivery files - its
    // delivery keys, sealed under that KEK, and its replay state - go too
    // (spec 5.4), once no version 2 KEK is left for the service on either
    // provider (the other provider's KEK may be the one they are sealed
    // under). A file that can't be removed is reported; the retirement
    // stands.
    void RemoveDeliveryFilesAfterRetire(const std::string &service) {
        try {
            if (!FindV2Keks(service).empty()) {
                Printf(stdout,
                       "note: service \"%s\" still has a version 2 KEK, so its delivery files were kept\n",
                       service.c_str());
                return;
            }
        } catch (const CliError &e) {
            Printf(stdout, "note: the delivery files were kept: could not check for another KEK: %s\n",
                   e.message.c_str());
            return;
        }
        for (const std::string &problem : hkdfguard::delivery::RemoveDeliveryFiles(service)) {
            Printf(stderr, "warning: %s\n", problem.c_str());
        }
    }

    void RunRetire(const RetireArgs &args) {
        ValidateServiceCharset(args.serviceName);
        const std::string service = LowercaseService(args.serviceName);

        // Deleting a machine-wide key needs Administrators (or
        // HkdfGuardAdmins) rights, and retire is a security administrator's
        // act, so it refuses up front rather than failing part-way.
        if (!ProcessIsElevated()) {
            throw CliError("retire must run from an elevated prompt (Run as administrator); nothing was deleted");
        }

        // Which version's KEK: --version, or this host's. Each version's KEK
        // is its own key, with its own fingerprint.
        const int version = args.version ? *args.version : HostPayloadVersion();
        if (version == 2) {
            RunRetireV2(args, service);
            RemoveDeliveryFilesAfterRetire(service);
            return;
        }

        std::optional<std::string> tpmTurnedOff;
        std::vector<FoundKek> found = FindKeks(service, args.provider, args.provider ? nullptr : &tpmTurnedOff);
        RequireUnambiguousWithoutTpm(args, service, !found.empty(), tpmTurnedOff);
        if (found.empty()) {
            throw CliError(
                "no KEK exists for service \"" + service + "\"" +
                (args.provider ? std::string(" on the ") + ProviderLabel(*args.provider) : std::string()) +
                "; nothing to retire");
        }
        if (found.size() > 1) {
            throw CliError(
                "found a key for service \"" + service + "\" on both providers (" + DescribeFound(found[0]) + "; " +
                DescribeFound(found[1]) +
                "); refusing to choose which one to delete -- nothing was deleted. Run `" + kProgramNameNarrow +
                " status` to see which one the KeyStoragePolicy selects, then pass --provider tpm or --provider "
                "software");
        }
        FoundKek &target = found.front();
        const KekProvider provider = target.opened.provider;
        const std::string where = std::string("the KEK for service \"") + service + "\" on the " + ProviderLabel(provider);

        if (args.fingerprint) {
            if (!target.inspection.isP256Ecdh) {
                throw CliError(
                    where + " is " + target.inspection.description +
                    ", not a P-256 ECDH key, so it has no fingerprint to confirm; if it is genuinely corrupt, "
                    "retire it with --corrupt");
            }
            if (target.inspection.fingerprint != *args.fingerprint) {
                throw CliError(
                    "fingerprint mismatch for service \"" + service + "\": " + where + " has fingerprint " +
                    HexString(target.inspection.fingerprint) + ", not " + HexString(*args.fingerprint) +
                    "; nothing was deleted");
            }
        } else if (target.inspection.isP256Ecdh) {
            throw CliError(
                where + " is a valid P-256 ECDH key (fingerprint " + HexString(target.inspection.fingerprint) +
                "), not corrupt; nothing was deleted -- retire a valid KEK with --fingerprint");
        }

        // NCryptDeleteKey frees the key handle itself, even on failure.
        SECURITY_STATUS status =
            NCryptDeleteKey(static_cast<NCRYPT_KEY_HANDLE>(target.opened.key.release()), 0);
        if (status != ERROR_SUCCESS) {
            throw CliError(
                "deleting " + where + " failed: " + NCryptErrorText(status) + "; run `" + kProgramNameNarrow +
                " status` to see whether it remains");
        }

        const std::string identity =
            args.fingerprint ? "fingerprint " + HexString(*args.fingerprint)
                             : "corrupt: " + target.inspection.description + ", not a P-256 ECDH key";
        FinishRetire(
            args, service, where,
            "KEK retired for service '" + service + "' on the " + ProviderLabel(provider) + " (" + identity + ")",
            identity + ", " + ProviderLabel(provider),
            "a key",
            // Confirmed gone by reopening the name on that provider.
            [&] { return static_cast<bool>(OpenKekDirect(service, provider)); },
            [&]() -> std::optional<std::string> {
                std::vector<FoundKek> remaining = FindKeks(service);
                if (remaining.empty()) return std::nullopt;
                return DescribeFound(remaining.front());
            });
    }

    // MARK: - Run: provision

    void RunProvision(const ProvisionArgs &args) {
        ValidateServiceCharset(args.serviceName);
        const bool created = EnsureKekProvisioned(args.serviceName);

        Fingerprint fp{};
        int32_t rc = ReadKekFingerprint(args.serviceName, fp);
        if (rc != HKDFGUARD_OK) {
            throw CliError(
                "the KEK for service \"" + args.serviceName + "\" exists but its fingerprint could not be read: " +
                DescribeStatus(rc));
        }
        // A KEK this operator didn't create could have been planted by
        // another administrator; the fingerprint is how to tell.
        if (created) {
            Printf(stdout, "fingerprint: %s -- record this; retire requires it\n", HexString(fp).c_str());
        } else {
            Printf(stdout, "fingerprint: %s -- confirm it matches the one recorded when this service was provisioned\n",
                    HexString(fp).c_str());
        }
        // Which version's KEK that was: the one this host's ClassicalMode
        // selects. Each version has its own KEK and fingerprint.
        Printf(stdout, "payload version: %s\n", PayloadVersionDescription(HostPayloadVersion()));
    }

    // MARK: - Envelope delivery: shared helpers
    //
    // docs/specs/dek-delivery-v1.md and docs/specs/dek-delivery-v1-windows.md.
    // The host side - the delivery key, the policy, the checks before any
    // secret is touched, the replay state - is the library's own code
    // (src/delivery_host.h), compiled into this tool and never into
    // HkdfGuard.dll: no C function delivers an envelope (spec R2). The
    // pipeline side (src/delivery_seal.h) is pure.

    // A refusal from the delivery code, for the operator: its own sentence,
    // then the reason code by name - and, for the delivery codes, what it
    // means.
    std::string DeliveryFailure(const hkdfguard::HkdfGuardError &e) {
        const int code = e.code();
        std::string text = std::string(e.what()) + " (" + StatusName(code);
        if (code <= HKDFGUARD_ERR_DELIVERY_UNSUPPORTED && code >= HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET) {
            text += ": " + DescribeStatus(code);
        }
        return text + ")";
    }

    // --service-name in the form the library keys everything by. The
    // charset check first, for its specific message.
    std::string DeliveryService(const std::string &serviceName) {
        ValidateServiceCharset(serviceName);
        try {
            return hkdfguard::NormalizeService(serviceName.c_str());
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("--service-name \"" + serviceName + "\": " + DeliveryFailure(e));
        }
    }

    // Opens an existing file for reading by the rules --dek-file is opened
    // by (see ReadInputFile): exact names, a local drive, reached by the walk
    // without following a link, a regular file that is not itself a
    // reparse point, and no 8.3 short name. `what` is "<flag> <path>".
    // A folder opens, and is then refused as "not a regular file".
    hkdfguard_nofollow::Handle OpenInputFile(const std::string &flag, const std::string &path) {
        // The path is shown only once a file has been opened there. Until
        // then it may be a secret typed in its place (`--secret-file <the
        // secret>`), and an error naming it would print the secret to the
        // console and to CI logs.
        const std::string what = flag + " " + path;
        const std::string unseen = flag + " " + ShownArgument(path) +
                                   " (this flag takes the path of a file; if a path was meant, check that it "
                                   "exists)";
        RequireExactPathNames(path, unseen);
        RequireLocalDrivePath(path, unseen);
        const std::string expected = FullPath(path);
        const hkdfguard_nofollow::FolderChain chain = WalkToParent(expected, unseen, /*hideUnopened=*/true);
        hkdfguard_nofollow::Handle file;
        DWORD err = 0;
        if (!OpenExisting(chain.parent(), chain.leaf, GENERIC_READ, FILE_SHARE_READ, FILE_OPEN, 0,
                                              nullptr, file, err)) {
            throw CliError("failed to open " + unseen + ": " + FormatWin32Error(err));
        }
        if (GetFileType(file.get()) != FILE_TYPE_DISK) {
            throw CliError(what + " is not a regular file");
        }
        BY_HANDLE_FILE_INFORMATION info{};
        if (!GetFileInformationByHandle(file.get(), &info)) {
            throw CliError("failed to examine " + what + ": " + FormatWin32Error(GetLastError()));
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            throw CliError(what + " is a symbolic link, junction or other reparse point; refusing to follow it");
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
            throw CliError(what + " is not a regular file");
        }
        const std::string actual = TrimTrailingSeparators(FinalPathOfHandle(file.get(), path));
        if (!EqualsIgnoreCase(actual, TrimTrailingSeparators(expected))) {
            throw CliError(what + " uses an 8.3 short name (such as PROGRA~1), resolving to \"" + actual +
                           "\"; give its full local path");
        }
        return file;
    }

    // Reads `in` to its end into `out`, at most `capacity` bytes; returns how
    // many. ReadFile, not the C runtime: no FILE buffer keeps a copy.
    size_t ReadAllInto(HANDLE in, const std::string &what, uint8_t *out, size_t capacity) {
        size_t len = 0;
        while (len < capacity) {
            DWORD got = 0;
            const DWORD room = static_cast<DWORD>((std::min)(capacity - len, size_t{1} << 20));
            if (!ReadFile(in, out + len, room, &got, nullptr)) {
                const DWORD err = GetLastError();
                if (err == ERROR_BROKEN_PIPE) break; // the writing end of a pipe closed: end of input
                throw CliError("failed to read " + what + ": " + FormatWin32Error(err));
            }
            if (got == 0) break;
            len += got;
        }
        return len;
    }

    // A file that holds nothing secret - an envelope, a public key, a
    // signature - of at most `maxLen` bytes. Its owner and DACL are not
    // checked: what it holds is public or ciphertext, and a signature or a
    // pinned fingerprint is what authenticates it (spec 8.2).
    std::vector<uint8_t> ReadPublicFile(const std::string &flag, const std::string &path, size_t maxLen) {
        hkdfguard_nofollow::Handle file = OpenInputFile(flag, path);
        std::vector<uint8_t> bytes(maxLen + 1);
        bytes.resize(ReadAllInto(file.get(), flag + " " + path, bytes.data(), bytes.size()));
        if (bytes.size() > maxLen) {
            throw CliError(flag + " " + path + " is longer than " + std::to_string(maxLen) + " bytes");
        }
        return bytes;
    }

    // One kind of sealed delivery the host reads.
    struct SealedInput {
        const char *subject; // "the envelope"
        const char *stdinFlag;
        const char *fileFlag;
        size_t maxLen;
    };
    constexpr SealedInput kSealedDek{"the envelope", "--dek-envelope-stdin", "--dek-envelope-file",
                                     hkdfguard::delivery::kMaxEnvelopeLen};
    constexpr SealedInput kSealedSecret{"the sealed secret", "--secret-envelope-stdin", "--secret-envelope-file",
                                        hkdfguard::delivery::kMaxSealedSecretLen};

    // The envelope `wrap`, or the sealed secret `protect`, was pointed at:
    // raw bytes from `file`, or from stdin without one, read up to one more
    // than the largest there is, so an over-long one is seen to be and
    // refused by the parser as ENVELOPE_MALFORMED. Never base64; no newline
    // stripped. Standard input may be a pipe or a file, never a console.
    std::vector<uint8_t> ReadSealed(const SealedInput &kind, const std::optional<std::string> &file) {
        std::vector<uint8_t> bytes(kind.maxLen + 1);
        if (file) {
            const hkdfguard_nofollow::Handle opened = OpenInputFile(kind.fileFlag, *file);
            bytes.resize(ReadAllInto(opened.get(), std::string(kind.fileFlag) + " " + *file, bytes.data(), bytes.size()));
            return bytes;
        }
        const std::string subject = kind.subject;
        HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
        if (in == nullptr || in == INVALID_HANDLE_VALUE) {
            throw CliError("no stdin to read " + subject + " from for " + kind.stdinFlag);
        }
        DWORD consoleMode = 0;
        if (GetConsoleMode(in, &consoleMode)) {
            throw CliError("refusing to read " + subject + " from an interactive terminal: it is binary; pipe it in, "
                           "or use " + kind.fileFlag + " <path>");
        }
        bytes.resize(ReadAllInto(in, subject + " on stdin", bytes.data(), bytes.size()));
        return bytes;
    }

    void WriteStdoutOnce(HANDLE out, const BYTE *data, size_t len, const char *what = "the plaintext"); // below

    // MARK: - Run: wrap

    // Where `wrap`, or `protect --key-file-path`, will write its key file.
    struct KeyFileTarget {
        std::string path;
        std::optional<std::string> groupName;
        bool force;
        KeyFileSecurity security;
    };

    // Checks where the key file is to go, before anything secret is read or a
    // provider reached. `inputFlag` and `inputFile` are the plaintext's file,
    // if it comes from one: its name is checked along with this one's.
    KeyFileTarget PrepareKeyFileTarget(const std::string &path, const std::optional<std::string> &groupName, bool force,
                                       const char *inputFlag, const std::optional<std::string> &inputFile) {
        // Before anything touches a path: a UNC or mapped-drive path
        // would make this process connect to the server it names. The same
        // rule as hkdfguard_open_file. Before even that, the names
        // themselves: the path is used exactly as typed or not at all.
        RequireExactPathNames(path, "--key-file-path " + path);
        if (inputFile) {
            RequireExactPathNames(*inputFile, std::string(inputFlag) + " " + *inputFile);
        }
        RequireLocalDrivePath(path, path);
        if (inputFile) {
            RequireLocalDrivePath(*inputFile, std::string(inputFlag) + " " + *inputFile);
        }

        // The output path must be a real file at a real location - no
        // symlink, junction, or other reparse point at or above it, and none
        // followed to find out (see WalkToParent) - in folders
        // hkdfguard_open_file would trust (RequireTrustedKeyFileFolders: no
        // other account may create, delete or rename entries in any folder
        // below the drive root). Checked here, before any KEK or DEK work,
        // so a bad path is rejected cheaply; the write/overwrite code
        // re-checks on its own handles regardless. wrap never creates a
        // missing folder - a folder it made would inherit its parent's
        // rights, create rights included - so the operator prepares the
        // folder (docs/admin-guide.md) and a missing one is an error.
        //
        // Also fail before touching a key storage provider if the output
        // path already exists and --force wasn't passed. WriteWrappedKeyFile's
        // FILE_CREATE is the actual guarantee against the exists-then-create
        // race; this is a fail-fast convenience.
        const bool exists = ValidateOutputPathIsReal(path);
        if (exists && !force) {
            throw CliError(path + " already exists; pass --force|-f to overwrite");
        }

        // Resolved before any key storage provider work, so a bad --group
        // name fails before an expensive (and, with --force, destructive)
        // operation runs. Without --group: owner-only.
        return {path, groupName, force,
                KeyFileSecurity(GetProcessOwnerSid(), groupName ? std::optional<std::vector<BYTE>>(
                                                                      ResolveGroupSid(*groupName))
                                                                : std::nullopt)};
    }

    // Writes the key file; returns who may read it, for the report.
    std::string WriteKeyFile(const KeyFileTarget &target, const std::vector<uint8_t> &wrapped) {
        if (target.force) {
            ReplaceWrappedKeyFile(target.path, wrapped, target.security);
        } else {
            WriteWrappedKeyFile(target.path, wrapped, target.security);
        }
        return target.groupName ? "owner read/write + " + *target.groupName + " read-only"
                                : std::string("owner read/write");
    }

    // Checks that `wrapped` was made under the KEK --fingerprint names, if it
    // was given, and returns the line that reports the KEK used. Called before
    // the payload is written anywhere: under PreferTpm the KEK can be the
    // software one a TPM failure fell back to, and this is what tells the
    // operator, or stops it. `what` is "the DEK" or "the secret".
    std::string ConfirmFingerprint(const std::vector<uint8_t> &wrapped, const std::optional<Fingerprint> &expected,
                                   const std::string &service, const std::string &what) {
        // Every payload ends in its KEK's fingerprint, inside what its tag
        // authenticates.
        Fingerprint used{};
        std::copy(wrapped.end() - static_cast<ptrdiff_t>(kFingerprintLen), wrapped.end(), used.begin());
        if (expected && used != *expected) {
            throw CliError("fingerprint mismatch for service \"" + service + "\": the service's KEK is " +
                           HexString(used) + ", not " + HexString(*expected) + "; nothing was written -- " + what +
                           " was NOT committed to that key");
        }
        return "fingerprint: " + HexString(used) +
               (expected ? " (confirmed)"
                         : " -- confirm it matches the one recorded when this service was provisioned");
    }

    void RunWrapEnvelope(const WrapArgs &args, const KeyFileTarget &target, const std::string &service);

    void RunWrap(WrapArgs &args) {
        // The service name, then - for a plaintext DEK - the policy's
        // RequireSignedDelivery (spec 7.3): a service the policy has opted
        // into envelopes only is refused from the flags and the policy
        // alone, before the DEK is read, a provider reached or a path looked
        // at (event 2013). For every other service this decides nothing,
        // and wrap goes on exactly as it always has (spec R1).
        ValidateServiceCharset(args.serviceName);
        if (!args.envelope()) {
            const std::string normalized = DeliveryService(args.serviceName);
            bool allowed = false;
            try {
                allowed = hkdfguard::delivery::PlaintextDeliveryAllowed(normalized);
            } catch (const hkdfguard::HkdfGuardError &e) {
                throw CliError("the delivery policy could not be read: " + DeliveryFailure(e));
            }
            if (!allowed) {
                throw CliError(
                    "the policy (RequireSignedDelivery) requires service \"" + normalized +
                    "\"'s DEK to be delivered in a signed envelope: use --dek-envelope-stdin or --dek-envelope-file; "
                    "nothing was read or written (" + StatusName(HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED) + ")");
            }
        }

        const KeyFileTarget target =
            PrepareKeyFileTarget(args.keyFilePath, args.groupName, args.force, "--dek-file", args.dekFile);

        if (args.envelope()) {
            RunWrapEnvelope(args, target, DeliveryService(args.serviceName));
            return;
        }

        // `service` is a logical identifier, not secret.
        const std::string &service = args.serviceName;

        std::vector<uint8_t> wrapped;
        {
            // Both the base64 text and the decoded DEK bytes are secret and
            // live only in `scratch` (locked into RAM, see InputScratch), which
            // is wiped when this block ends - right after WrapDek, not
            // through the slow secure-overwrite and file write below.
            // hkdfguard_wrap_dek never zeroes the DEK it is given (see
            // aes_gcm.cpp), so this caller-side wipe is the one that counts.
            InputScratch scratch(kDekInput);
            ReadInput(args.dekFile, scratch);
            DecodeBase64(scratch);
            // The base64 text has served its only purpose.
            scratch.WipeText();

            if (scratch.decodedLen != kDekLen) {
                throw CliError(
                    "the DEK must decode to exactly " + std::to_string(kDekLen) + " bytes, got " +
                    std::to_string(scratch.decodedLen));
            }

            // Never provisions: a missing KEK is reported by WrapDek with a
            // pointer to "provision".
            wrapped = WrapDek(service, scratch.decoded(), scratch.decodedLen);
            // Only the wrapped (encrypted) form survives past this block.
        }

        // Wrapping in memory is open to any account with key use on the KEK;
        // *persisting* the result is not. Under the production security
        // model (the default) only SYSTEM, Administrators, TrustedInstaller
        // and the deployer groups' members are trusted to have written a
        // key file - see hkdfguard_security_model - so a file this account
        // wrote would be refused by hkdfguard_open_file anyway. Asked of
        // the library, which applies exactly the rule it reads files by,
        // and checked before anything on disk is touched (--force's
        // overwrite included). After the wrap, so that every input is
        // still validated first.
        RequireMayPersistKeyFiles();

        const std::string fingerprint = ConfirmFingerprint(wrapped, args.fingerprint, service, "the DEK");
        const std::string access = WriteKeyFile(target, wrapped);
        Printf(
            stdout, "wrapped key written to %s (%zu bytes, %s, service \"%s\")\n",
            target.path.c_str(), wrapped.size(), access.c_str(), service.c_str());
        Printf(stdout, "%s\n", fingerprint.c_str());
    }

    // Why the library refused a delivery, before anything was written.
    std::string NotAccepted(const SealedInput &kind, const std::string &service, const hkdfguard::HkdfGuardError &e) {
        return std::string(kind.subject) + " was not accepted: " +
               (e.code() == HKDFGUARD_ERR_KEK_NOT_FOUND ? NoKekMessage(service) : DeliveryFailure(e)) +
               "; nothing was written";
    }

    // Records a delivery as accepted, once its payload is out. `written` says
    // where that is.
    void CommitDelivery(hkdfguard::delivery::PendingDelivery &pending, const std::string &written,
                        const SealedInput &kind) {
        try {
            pending.Commit();
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError(written + ", but " + kind.subject +
                           " was not recorded as accepted, so it could be delivered again until it expires: " +
                           DeliveryFailure(e));
        }
    }

    std::string DeliveredIn(const char *noun, const hkdfguard::delivery::PendingDelivery &pending) {
        return std::string("delivered in ") + noun + " " + hkdfguard::delivery::Hex(pending.envelope_id()) +
               ", signed by " + hkdfguard::delivery::Hex(pending.signer());
    }

    // wrap --dek-envelope-*: the delivery code verifies everything public,
    // then decrypts the DEK and wraps it with the code a plaintext wrap
    // runs (WrapPayload); only the wrapped payload comes back. The key file
    // is then written exactly as for a plaintext DEK, and only once it is,
    // the envelope is recorded as accepted, so it can never be delivered
    // again. A failure before that records nothing: the envelope may be
    // delivered again until it expires.
    void RunWrapEnvelope(const WrapArgs &args, const KeyFileTarget &target, const std::string &service) {
        // Persisting a key file is a deployer's act (see RunWrap); checked
        // before the envelope is opened, so a refusal here costs no audit
        // record and no provider call.
        RequireMayPersistKeyFiles();

        const std::vector<uint8_t> envelope = ReadSealed(kSealedDek, args.dekEnvelopeFile);
        std::array<uint8_t, hkdfguard::kTotalLen> payload{};
        std::optional<hkdfguard::delivery::PendingDelivery> pending;
        try {
            pending.emplace(hkdfguard::delivery::WrapFromEnvelope(service, envelope, payload));
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError(NotAccepted(kSealedDek, service, e));
        }

        const std::vector<uint8_t> wrapped(payload.begin(), payload.end());
        // Dropping `pending` on a mismatch records nothing: the envelope may
        // be delivered again.
        const std::string fingerprint = ConfirmFingerprint(wrapped, args.fingerprint, service, "the DEK");
        const std::string access = WriteKeyFile(target, wrapped);
        CommitDelivery(*pending, "the wrapped key was written to " + target.path, kSealedDek);

        Printf(stdout, "wrapped key written to %s (%zu bytes, %s, service \"%s\")\n", target.path.c_str(),
               wrapped.size(), access.c_str(), service.c_str());
        Printf(stdout, "%s\n", fingerprint.c_str());
        Printf(stdout, "%s\n", DeliveredIn("envelope", *pending).c_str());
    }

    // MARK: - Run: protect

    // `protect`: `wrap`, for a secret bound to a secret name. Written to a
    // key file exactly as wrap writes one or, with --stdout, printed as
    // base64 for the caller to store.
    void RunProtect(ProtectArgs &args) {
        const std::string service = DeliveryService(args.serviceName);
        try {
            hkdfguard::RequireSecretName(args.secretName.c_str());
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError(std::string("--secret-name: ") + e.what());
        }

        // As in RunWrap: a plaintext secret, for a service the policy has
        // opted into sealed ones only (DeliveryRequireSignedSecrets), is
        // refused before it is read, a provider reached or a path looked at
        // (event 2013).
        if (!args.envelope()) {
            bool allowed = false;
            try {
                allowed = hkdfguard::delivery::PlaintextSecretAllowed(service, args.secretName);
            } catch (const hkdfguard::HkdfGuardError &e) {
                throw CliError("the delivery policy could not be read: " + DeliveryFailure(e));
            }
            if (!allowed) {
                throw CliError(
                    "the policy requires signed secrets for service \"" + service +
                    "\" (DeliveryRequireSignedSecrets): a plaintext secret is refused, and was not read. Deliver it "
                    "sealed, with --secret-envelope-stdin or --secret-envelope-file <path> (" +
                    StatusName(HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED) + ")");
            }
        }

        // Every check that needs nothing secret, first.
        std::unique_ptr<const KeyFileTarget> target; // none: --stdout
        if (args.keyFilePath) {
            target.reset(new KeyFileTarget(PrepareKeyFileTarget(*args.keyFilePath, args.groupName, args.force,
                                                                "--secret-file", args.secretFile)));
            RequireMayPersistKeyFiles();
        }

        std::vector<uint8_t> wrapped;
        std::optional<hkdfguard::delivery::PendingDelivery> pending;
        if (args.envelope()) {
            const std::vector<uint8_t> sealed = ReadSealed(kSealedSecret, args.secretEnvelopeFile);
            std::array<uint8_t, hkdfguard::kSecretTotalLen> payload{};
            try {
                pending.emplace(hkdfguard::delivery::WrapFromSealedSecret(service, args.secretName, sealed, payload));
            } catch (const hkdfguard::HkdfGuardError &e) {
                throw CliError(NotAccepted(kSealedSecret, service, e));
            }
            wrapped.assign(payload.begin(), payload.end());
        } else {
            // As in RunWrap: the plaintext lives only in `scratch`, wiped
            // when this block ends.
            InputScratch scratch(kSecretInput);
            ReadInput(args.secretFile, scratch);
            DecodeSecret(scratch, args.base64);
            wrapped = WrapSecret(service, args.secretName, scratch.decoded(), scratch.decodedLen);
        }

        // Dropping `pending` on a failure from here on records nothing: the
        // sealed secret may be delivered again.
        const std::string fingerprint = ConfirmFingerprint(wrapped, args.fingerprint, service, "the secret");

        if (target) {
            const std::string access = WriteKeyFile(*target, wrapped);
            if (pending) {
                CommitDelivery(*pending, "the protected secret was written to " + target->path, kSealedSecret);
            }
            Printf(stdout, "protected secret written to %s (%zu bytes, %s, service \"%s\", secret \"%s\")\n",
                   target->path.c_str(), wrapped.size(), access.c_str(), service.c_str(), args.secretName.c_str());
            Printf(stdout, "%s\n", fingerprint.c_str());
            if (pending) {
                Printf(stdout, "%s\n", DeliveredIn("sealed secret", *pending).c_str());
            }
            return;
        }

        // stdout carries the payload alone, so it can be captured as is;
        // everything else goes to stderr. WriteFile, checked: the payload is
        // this command's whole product, so if it can't be written the sealed
        // secret must not be recorded as delivered.
        std::string text(hkdfguard::Base64EncodedLen(wrapped.size()), '\0');
        hkdfguard::Base64Encode(wrapped, text.data());
        text += "\n";
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        if (out == nullptr || out == INVALID_HANDLE_VALUE) {
            throw CliError("no stdout to write the protected secret to; nothing was stored");
        }
        WriteStdoutOnce(out, reinterpret_cast<const BYTE *>(text.data()), text.size(), "the protected secret");
        if (pending) {
            CommitDelivery(*pending, "the protected secret was written to standard output", kSealedSecret);
        }
        Printf(stderr,
               "protected secret printed as base64 (%zu bytes wrapped, service \"%s\", secret \"%s\"). Store it where "
               "only an administrator or a deployer can write: anyone who can replace it, and can wrap under this "
               "service's KEK, can substitute a secret they know\n",
               wrapped.size(), service.c_str(), args.secretName.c_str());
        Printf(stderr, "%s\n", fingerprint.c_str());
        if (pending) {
            Printf(stderr, "%s\n", DeliveredIn("sealed secret", *pending).c_str());
        }
    }

    // MARK: - Run: rewrap

    // Seconds since the Unix epoch as RFC 3339 UTC, e.g. 2026-12-16T09:30:00Z
    // (Howard Hinnant's civil_from_days).
    std::string Rfc3339Utc(uint64_t secs) {
        const int64_t days = static_cast<int64_t>(secs / 86400);
        const uint64_t rem = secs % 86400;
        const int64_t z = days + 719468;
        const int64_t era = (z >= 0 ? z : z - 146096) / 146097;
        const int64_t doe = z - era * 146097;
        const int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        const int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        const int64_t mp = (5 * doy + 2) / 153;
        const int64_t day = doy - (153 * mp + 2) / 5 + 1;
        const int64_t month = mp < 10 ? mp + 3 : mp - 9;
        const int64_t year = yoe + era * 400 + (month <= 2 ? 1 : 0);
        char text[32];
        std::snprintf(text, sizeof(text), "%04lld-%02lld-%02lldT%02llu:%02llu:%02lluZ", static_cast<long long>(year),
                      static_cast<long long>(month), static_cast<long long>(day),
                      static_cast<unsigned long long>(rem / 3600), static_cast<unsigned long long>(rem % 3600 / 60),
                      static_cast<unsigned long long>(rem % 60));
        return text;
    }

    // The access list wrap writes (KeyFileSecurity), checked on the
    // original before rewrap replaces it (remediation CLI-5; spec 17.6 step
    // 2's Windows equivalent): a protected DACL of allow ACEs only, none
    // inherited or inheritable; one granting the file's owner exactly
    // wrap's owner rights; and at most one more, granting exactly read to a
    // principal that isn't over-broad. That reader is returned, for the new
    // file. Anything else - a Deny ACE, an extra grant, wider rights, an
    // over-broad reader - is not a file wrap wrote, and is refused, the
    // file unchanged, rather than guessed at.
    // NOLINTNEXTLINE(misc-redundant-expression): the two FILE_GENERIC_* masks share READ_CONTROL and SYNCHRONIZE
    constexpr DWORD kKeyFileOwnerRights = FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE; // KeyFileSecurity's
    constexpr DWORD kKeyFileReaderRights = FILE_GENERIC_READ;

    std::optional<std::vector<BYTE>> RequireWrapShapedAccess(HANDLE file, const std::string &path) {
        PSID owner = nullptr;
        PACL dacl = nullptr;
        PSECURITY_DESCRIPTOR sd = nullptr;
        const DWORD rc = GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                         &owner, nullptr, &dacl, nullptr, &sd);
        if (rc != ERROR_SUCCESS) {
            throw CliError("could not read the access list of " + path + ": " + FormatWin32Error(rc));
        }
        const auto free_sd = std::unique_ptr<void, decltype(&LocalFree)>(sd, &LocalFree);
        auto refuse = [&](const std::string &why) {
            return CliError(path + " " + why + ", so it is not a key file as wrap writes it; nothing was changed. "
                                   "Wrap the DEK again with `wrap --force`, or restore the access list wrap wrote");
        };

        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD revision = 0;
        if (!GetSecurityDescriptorControl(sd, &control, &revision)) {
            throw CliError("could not read the access list of " + path + ": " + FormatWin32Error(GetLastError()));
        }
        if (dacl == nullptr || owner == nullptr) {
            throw refuse("has no access list or no owner");
        }
        if ((control & SE_DACL_PROTECTED) == 0) {
            throw refuse("inherits access from its folder");
        }

        bool ownerGranted = false;
        std::optional<std::vector<BYTE>> reader;
        for (DWORD i = 0; i < dacl->AceCount; ++i) {
            void *raw = nullptr;
            if (!GetAce(dacl, i, &raw)) {
                throw CliError("could not read the access list of " + path + ": " + FormatWin32Error(GetLastError()));
            }
            const auto *header = static_cast<const ACE_HEADER *>(raw);
            if (header->AceType == ACCESS_DENIED_ACE_TYPE || header->AceType == ACCESS_DENIED_OBJECT_ACE_TYPE ||
                header->AceType == ACCESS_DENIED_CALLBACK_ACE_TYPE ||
                header->AceType == ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE) {
                throw refuse("has a Deny entry in its access list");
            }
            if (header->AceType != ACCESS_ALLOWED_ACE_TYPE) {
                throw refuse("has an access-list entry of a kind wrap never writes");
            }
            if (header->AceFlags != 0) {
                throw refuse("has an inherited or inheritable access-list entry");
            }
            const auto *ace = static_cast<const ACCESS_ALLOWED_ACE *>(raw);
            PSID sid = const_cast<DWORD *>(&ace->SidStart);
            if (!ownerGranted && ace->Mask == kKeyFileOwnerRights && EqualSid(sid, owner)) {
                ownerGranted = true;
                continue;
            }
            if (!reader.has_value() && ace->Mask == kKeyFileReaderRights) {
                if (hkdfguard::IsOverBroadSid(sid)) {
                    throw refuse("grants read to an over-broad principal (" + AccountNameOf(sid) + ")");
                }
                reader.emplace(GetLengthSid(sid));
                CopySid(static_cast<DWORD>(reader->size()), reader->data(), sid);
                continue;
            }
            throw refuse("grants " + AccountNameOf(sid) + " access beyond its owner's rights and one read-only "
                         "principal");
        }
        if (!ownerGranted) {
            throw refuse("does not grant its owner the rights wrap gives");
        }
        return reader;
    }

    // Reads up to `out.size()` bytes from the start of `file`; returns how
    // many.
    size_t ReadAllFrom(HANDLE file, std::span<uint8_t> out) {
        size_t total = 0;
        while (total < out.size()) {
            DWORD got = 0;
            if (!ReadFile(file, out.data() + total, static_cast<DWORD>(out.size() - total), &got, nullptr)) {
                throw CliError("read failed: " + FormatWin32Error(GetLastError()));
            }
            if (got == 0) {
                break;
            }
            total += got;
        }
        return total;
    }

    // rewrap (docs/specs/aead-sessions-v1.md section 17.6): the key file's
    // DEK moved by the library's own re-wrap (rewrap.h) to the service's
    // current KEK, then written over the file atomically - a new file
    // beside it with wrap's access list, flushed, and renamed over it
    // through the folder's handle. Any failure leaves the original as it was
    // and removes the new file. Event 1016 is written only once the file
    // holds the new payload; a failure after the re-wrap writes 2005 naming
    // the file instead.
    void RunRewrap(RewrapArgs &args) {
        const std::string service = DeliveryService(args.serviceName); // charset, then normalized
        const std::string &path = args.keyFilePath;
        RequireExactPathNames(path, "--key-file-path " + path);
        RequireLocalDrivePath(path, path);
        if (!ValidateOutputPathIsReal(path)) {
            throw CliError(path + " does not exist; rewrap replaces an existing key file");
        }

        // 1. Authorized as wrap is: only a deployer may persist a key file.
        RequireMayPersistKeyFiles();

        // 2. The key file, with every hkdfguard_open_file check.
        std::array<uint8_t, HKDFGUARD_WRAPPED_MAX_LEN> old{};
        int oldLen = static_cast<int>(old.size());
        if (const int rc = hkdfguard_open_file(path.c_str(), old.data(), &oldLen); rc != HKDFGUARD_OK) {
            throw CliError(path + ": " + StatusName(rc) + ": " + DescribeStatus(rc));
        }

        // 3. Where it is and who may read it, before any provider is
        // reached: a re-wrap that can't be written wastes an unwrap and a
        // wrap, and is audited as one that failed. Its folders must be ones
        // wrap would write a key file in, and its access list the exact
        // shape wrap writes (CLI-5); the new file is owned by this account,
        // with the same reader.
        const std::string full = FullPath(path);
        hkdfguard_nofollow::FolderChain chain = WalkToParent(full, path);
        RequireTrustedKeyFileFolders(chain, path);
        std::optional<std::vector<BYTE>> reader;
        {
            hkdfguard_nofollow::Handle leaf;
            DWORD err = 0;
            if (!OpenExisting(chain.parent(), chain.leaf, READ_CONTROL | FILE_READ_ATTRIBUTES,
                                                  FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN,
                                                  FILE_NON_DIRECTORY_FILE, nullptr, leaf, err)) {
                throw CliError("failed to open " + path + ": " + FormatWin32Error(err));
            }
            RequireRealObjectAtExpectedPath(leaf.get(), full, path, /*allowDirectory=*/false);
            reader = RequireWrapShapedAccess(leaf.get(), path);
        }
        const bool hasReader = reader.has_value();
        const KeyFileSecurity security(GetProcessOwnerSid(), std::move(reader));

        // 4. The KEK the service resolves to now, and the one the operator
        // means, compared with the payload's before any unwrap or wrap.
        Fingerprint oldFingerprint{};
        {
            const hkdfguard::ParsedWrappedDek parsed = hkdfguard::ParseWrappedDek(old.data(), oldLen);
            std::memcpy(oldFingerprint.data(), parsed.fingerprint, oldFingerprint.size());
        }
        Fingerprint current{};
        if (const int32_t rc = ReadKekFingerprint(service, current); rc != HKDFGUARD_OK) {
            if (rc == HKDFGUARD_ERR_KEK_NOT_FOUND) {
                throw CliError("no KEK is provisioned for service \"" + service + "\"; run `" + kProgramNameNarrow +
                               " provision --service-name " + service + "` first; " + path + " was not touched");
            }
            throw CliError("the current KEK for service \"" + service + "\" can't be read: " + StatusName(rc) + ": " +
                           DescribeStatus(rc) + "; " + path + " was not touched");
        }
        if (args.fingerprint && *args.fingerprint != current) {
            throw CliError("fingerprint mismatch for service \"" + service + "\": its current KEK is " +
                           HexString(current) + ", not " + HexString(*args.fingerprint) + "; " + path +
                           " was not touched. Provision the KEK you meant, or set the KeyStoragePolicy that selects "
                           "it, first");
        }
        // Already under it: re-wrapping would change nothing, and a no-op
        // that looked like success could be followed by retiring the only
        // KEK the file opens under.
        if (oldFingerprint == current) {
            const std::string unchanged = path + " is unchanged: it is already under service \"" + service +
                                          "\"'s current KEK " + HexString(current);
            if (args.fingerprint) {
                Printf(stdout, "%s; nothing was re-wrapped\n", unchanged.c_str());
                SecureZeroMemory(old.data(), old.size());
                return;
            }
            throw CliError(unchanged + ", so there was nothing to re-wrap. If a new KEK was to replace it, it does "
                                       "not exist yet: provision it (or set the KeyStoragePolicy that selects it) and "
                                       "run rewrap again. To confirm this KEK is the one meant, pass --fingerprint " +
                           HexString(current));
        }

        // 5. The re-wrap, in the library's code: the DEK never leaves it.
        std::array<uint8_t, hkdfguard::kTotalLen> fresh{};
        hkdfguard::RewrapResult result;
        const std::wstring keyFileWide = Utf8ToWide(path);
        try {
            result = hkdfguard::RewrapCore(service, std::span<const uint8_t>(old.data(), static_cast<size_t>(oldLen)),
                                           fresh);
        } catch (const hkdfguard::HkdfGuardError &e) {
            hkdfguard::LogOperationFailure(hkdfguard::AuditOp::Rewrap, service, e.code());
            throw CliError(path + ": " + StatusName(e.code()) + ": " + DescribeStatus(e.code()) +
                           "; nothing was changed");
        }

        // 6. Replaced atomically. The new file is staged beside the old one
        // under a random name, with wrap's protected access list, flushed;
        // then, if the old file still holds the bytes that were re-wrapped,
        // renamed over it through the folder's handle. Any failure from here
        // on writes 2005 naming the file, never 1016.
        hkdfguard_nofollow::Handle staged;
        bool published = false;
        auto discard = [&]() noexcept {
            if (!published && staged.get() != nullptr) {
                FILE_DISPOSITION_INFO disposition{};
                disposition.DeleteFile = TRUE;
                SetFileInformationByHandle(staged.get(), FileDispositionInfo, &disposition, sizeof(disposition));
            }
        };
        try {
            // The KEK the payload is now under must be the one read in step
            // 4: a KEK that changed in between is not written.
            if (!std::equal(current.begin(), current.end(), result.wrapped.fingerprint)) {
                throw CliError("service \"" + service + "\"'s KEK changed while " + path +
                               " was being re-wrapped (now " +
                               hkdfguard::delivery::Hex(std::span<const uint8_t>(result.wrapped.fingerprint)) +
                               ", was " + HexString(current) + "); " + path + " was not touched. Run rewrap again");
            }

            std::vector<BYTE> random(8);
            FillRandom(random);
            std::wstring temp = L"." + chain.leaf + L".rewrap.";
            for (const uint8_t byte : random) {
                temp.push_back(L"0123456789abcdef"[byte >> 4]);
                temp.push_back(L"0123456789abcdef"[byte & 0x0F]);
            }
            SECURITY_ATTRIBUTES sa = security.attributes();
            DWORD err = 0;
            if (!hkdfguard_nofollow::OpenRelative(chain.parent(), temp, GENERIC_WRITE | DELETE | WRITE_DAC, 0,
                                                  FILE_CREATE, FILE_NON_DIRECTORY_FILE, sa.lpSecurityDescriptor,
                                                  staged, err)) {
                throw CliError("could not create a new key file beside " + path + ": " + FormatWin32Error(err) +
                               "; nothing was changed");
            }
            const DWORD protectError = SetSecurityInfo(
                staged.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, security.Dacl(), nullptr);
            if (protectError != ERROR_SUCCESS) {
                throw CliError("failed to protect the new key file's access list: " + FormatWin32Error(protectError));
            }
            DWORD written = 0;
            if (!WriteFile(staged.get(), fresh.data(), static_cast<DWORD>(fresh.size()), &written, nullptr) ||
                written != fresh.size()) {
                throw CliError("failed to write the new key file: " + FormatWin32Error(GetLastError()));
            }
            if (!FlushFileBuffers(staged.get())) {
                throw CliError("failed to flush the new key file: " + FormatWin32Error(GetLastError()));
            }

            // The file at the path must still be the one re-wrapped: a
            // change since it was read is not overwritten. The writer lock
            // makes that comparison and the rename below one step: no
            // wrap --force can install a newer file between them, only to
            // be replaced by this older DEK (LockKeyFolder).
            const KeyFolderLock writers = LockKeyFolder(chain, path);
            {
                hkdfguard_nofollow::Handle now_handle;
                if (!OpenExisting(chain.parent(), chain.leaf, FILE_READ_DATA | FILE_READ_ATTRIBUTES,
                                                      FILE_SHARE_READ, FILE_OPEN, FILE_NON_DIRECTORY_FILE, nullptr,
                                                      now_handle, err)) {
                    throw CliError("failed to open " + path + " again: " + FormatWin32Error(err));
                }
                RequireRealObjectAtExpectedPath(now_handle.get(), full, path, /*allowDirectory=*/false);
                std::array<uint8_t, HKDFGUARD_WRAPPED_MAX_LEN + 1> now{};
                const size_t nowLen = ReadAllFrom(now_handle.get(), now);
                if (std::cmp_not_equal(nowLen, oldLen) || !std::equal(old.begin(), old.begin() + oldLen, now.begin())) {
                    throw CliError(path + " changed while it was being re-wrapped");
                }
            }

            // Renamed relative to the folder's handle: the name is replaced
            // in that folder, whatever its path now names. A reader that
            // has the file open without sharing delete (hkdfguard_open_file,
            // for a moment) makes the rename fail; retried briefly, as wrap
            // --force does.
            DWORD renameError = ERROR_SUCCESS;
            for (int attempt = 0; attempt < 4; ++attempt) {
                renameError = hkdfguard::delivery::RenameThroughHandle(staged.get(), chain.parent(), chain.leaf,
                                                                       /*replace=*/true);
                if (renameError != ERROR_ACCESS_DENIED && renameError != ERROR_SHARING_VIOLATION) {
                    break;
                }
                Sleep(50);
            }
            if (renameError != ERROR_SUCCESS) {
                throw CliError("failed to replace " + path + ": " + FormatWin32Error(renameError));
            }
            published = true;
        } catch (...) {
            discard();
            SecureZeroMemory(fresh.data(), fresh.size());
            SecureZeroMemory(old.data(), old.size());
            hkdfguard::LogRewrapNotWritten(service, keyFileWide);
            throw;
        }

        // 7. The file holds the new payload: event 1016, naming it.
        hkdfguard::LogRewrap(service, result, fresh, &keyFileWide);

        // 8. One line.
        std::string access = hasReader ? "owner read/write + one group read-only" : "owner read/write";
        Printf(stdout, "re-wrapped %s (service \"%s\", %s): old KEK %s, new KEK %s, dek_created_at %s\n",
               path.c_str(), service.c_str(), access.c_str(), HexString(oldFingerprint).c_str(),
               HexString(current).c_str(), Rfc3339Utc(result.wrapped.dek_created_at).c_str());
        SecureZeroMemory(fresh.data(), fresh.size());
        SecureZeroMemory(old.data(), old.size());
    }

    // MARK: - Run: decrypt

    // Most text a value may be, from stdin or a file (section 15.2).
    constexpr size_t kMaxValueInputLen = size_t{1} << 20;

    // One VirtualAlloc'd region, never grown or moved, wiped before it's
    // freed. With `lock` it is also locked into RAM, so what it holds is
    // never written to the page file - or, if that can't be done, it is not
    // allocated at all: the plaintext's buffer must be locked (section 15.4
    // step 3). VirtualLock counts against the process's minimum working set,
    // which is small by default and which the library's session pages draw on
    // too, so the minimum is first raised by exactly this region's size: the
    // library keeps the headroom it had.
    class WipedRegion {
    public:
        WipedRegion(size_t size, bool lock, const char *what)
            : size_(size == 0 ? 1 : size),
              base_(static_cast<BYTE *>(VirtualAlloc(nullptr, size_, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE))) {
            if (base_ == nullptr) {
                throw CliError(std::string("could not allocate ") + what + ": " + FormatWin32Error(GetLastError()));
            }
            if (!lock) {
                return;
            }
            SIZE_T minimum = 0;
            SIZE_T maximum = 0;
            if (GetProcessWorkingSetSize(GetCurrentProcess(), &minimum, &maximum)) {
                const SIZE_T newMinimum = minimum + size_;
                // Best effort: if the minimum can't be raised, VirtualLock
                // still decides below.
                SetProcessWorkingSetSize(GetCurrentProcess(), newMinimum, (std::max)(maximum, newMinimum));
            }
            if (VirtualLock(base_, size_) == FALSE) {
                const DWORD err = GetLastError();
                VirtualFree(base_, 0, MEM_RELEASE);
                base_ = nullptr;
                throw CliError(
                    std::string("could not lock ") + what + " into memory (VirtualLock: " + FormatWin32Error(err) +
                    "); refusing to decrypt into memory that could be written to the page file");
            }
            locked_ = true;
        }

        ~WipedRegion() {
            if (base_ == nullptr) {
                return;
            }
            SecureZeroMemory(base_, size_);
            if (locked_) {
                VirtualUnlock(base_, size_);
            }
            VirtualFree(base_, 0, MEM_RELEASE);
        }

        WipedRegion(const WipedRegion &) = delete;
        WipedRegion &operator=(const WipedRegion &) = delete;
        WipedRegion(WipedRegion &&) = delete;
        WipedRegion &operator=(WipedRegion &&) = delete;

        [[nodiscard]] BYTE *bytes() const { return base_; }
        [[nodiscard]] size_t size() const { return size_; }

    private:
        size_t size_;
        BYTE *base_ = nullptr;
        bool locked_ = false;
    };

    // Reads `in` to its end into `region` (kMaxValueInputLen + 1 bytes) and
    // returns how many bytes it held, refusing more than kMaxValueInputLen
    // as VALUE_MALFORMED. ReadFile, not the C runtime, so no FILE buffer
    // keeps a copy.
    size_t ReadValueBounded(HANDLE in, const std::string &what, const WipedRegion &region) {
        size_t len = 0;
        for (;;) {
            const size_t room = region.size() - len;
            if (room == 0) {
                throw CliError(kValueMalformed); // over kMaxValueInputLen
            }
            DWORD got = 0;
            if (!ReadFile(in, region.bytes() + len, static_cast<DWORD>(room), &got, nullptr)) {
                const DWORD err = GetLastError();
                if (err == ERROR_BROKEN_PIPE) {
                    break; // the writing end of a pipe closed: end of input
                }
                throw CliError("failed to read " + what + ": " + FormatWin32Error(err));
            }
            if (got == 0) {
                break;
            }
            len += got;
        }
        if (len > kMaxValueInputLen) {
            throw CliError(kValueMalformed);
        }
        return len;
    }

    // --value-file: the path rules of --dek-file (ReadDekFile) - exact
    // names, a local drive, reached by the walk without following a link,
    // a regular file opened as itself, no 8.3 short name - but not its owner
    // and ACL rule: this file holds ciphertext (section 15.2).
    size_t ReadValueFile(const std::string &path, const WipedRegion &region) {
        const hkdfguard_nofollow::Handle file = OpenInputFile("--value-file", path);
        return ReadValueBounded(file.get(), "--value-file " + path, region);
    }

    // The value's text from stdin or --value-file, in `region`, less one
    // trailing LF or CRLF (section 15.2). Nothing else is stripped: no other
    // whitespace, and no byte-order mark, is part of a valid value.
    size_t ReadValueInto(const DecryptArgs &args, const WipedRegion &region) {
        size_t len = 0;
        if (args.valueSource == ValueSource::File) {
            len = ReadValueFile(args.value, region);
        } else {
            HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
            if (in == nullptr || in == INVALID_HANDLE_VALUE) {
                throw CliError(kValueMalformed); // no stdin: empty input
            }
            len = ReadValueBounded(in, "the value on stdin", region);
        }
        const BYTE *text = region.bytes();
        if (len >= 1 && text[len - 1] == '\n') {
            --len;
            if (len >= 1 && text[len - 1] == '\r') {
                --len;
            }
        }
        return len;
    }

    // The plaintext capacity a value needs: its decoded length less the
    // nonce and tag, or 0 for text too malformed to size - which the
    // library then refuses as CIPHERTEXT_MALFORMED before anything else
    // (section 15.4 step 3). Public: decided by the length and the padding.
    size_t PlaintextCapacity(const char *text, size_t len) {
        if (len == 0 || len % 4 != 0) {
            return 0;
        }
        size_t padding = 0;
        if (text[len - 1] == '=') {
            padding = (text[len - 2] == '=') ? 2 : 1;
        }
        const size_t decoded = len / 4 * 3 - padding;
        return decoded > HKDFGUARD_AEAD_OVERHEAD ? decoded - HKDFGUARD_AEAD_OVERHEAD : 0;
    }

    // Whether `bytes` is well-formed UTF-8 (RFC 3629: no overlong form, no
    // surrogate, nothing past U+10FFFF). `hasControls` is set when it holds
    // a character that could rewrite a terminal (section 15.5): a C0 control
    // other than TAB or LF, DEL, or a C1 control (U+0080-U+009F).
    bool IsUtf8Text(const BYTE *bytes, size_t len, bool &hasControls) {
        hasControls = false;
        size_t i = 0;
        while (i < len) {
            const BYTE lead = bytes[i];
            uint32_t cp = 0;
            size_t extra = 0;
            uint32_t minimum = 0;
            if (lead < 0x80) {
                cp = lead;
            } else if ((lead & 0xE0) == 0xC0) {
                cp = lead & 0x1Fu;
                extra = 1;
                minimum = 0x80;
            } else if ((lead & 0xF0) == 0xE0) {
                cp = lead & 0x0Fu;
                extra = 2;
                minimum = 0x800;
            } else if ((lead & 0xF8) == 0xF0) {
                cp = lead & 0x07u;
                extra = 3;
                minimum = 0x10000;
            } else {
                return false;
            }
            if (len - i - 1 < extra) {
                return false;
            }
            for (size_t k = 1; k <= extra; ++k) {
                const BYTE next = bytes[i + k];
                if ((next & 0xC0) != 0x80) {
                    return false;
                }
                cp = (cp << 6) | (next & 0x3Fu);
            }
            if (cp < minimum || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
                return false;
            }
            if ((cp < 0x20 && cp != '\t' && cp != '\n') || cp == 0x7F || (cp >= 0x80 && cp <= 0x9F)) {
                hasControls = true;
            }
            i += 1 + extra;
        }
        return true;
    }

    // Writes `len` bytes to stdout in one WriteFile, which has written all
    // of them or failed: a short or failed write (a closed pipe included) is
    // an error, never retried (section 15.5).
    void WriteStdoutOnce(HANDLE out, const BYTE *data, size_t len, const char *what) {
        if (len == 0) {
            return;
        }
        DWORD written = 0;
        if (!WriteFile(out, data, static_cast<DWORD>(len), &written, nullptr)) {
            throw CliError(std::string("could not write ") + what + " to stdout: " + FormatWin32Error(GetLastError()));
        }
        if (written != len) {
            throw CliError(
                std::string("could not write ") + what + " to stdout: " + std::to_string(written) + " of " +
                std::to_string(len) + " bytes written");
        }
    }

    // Section 15.5. `render` is locked scratch for what is written - the
    // plaintext and its newline, its UTF-16 form, or its base64 - so the
    // plaintext is never copied anywhere unlocked. Every refusal comes
    // before the first byte is written, so a failed run leaves stdout empty.
    void WritePlaintext(DecryptOutput mode, const BYTE *plaintext, size_t len, BYTE *render, size_t renderCapacity) {
        HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
        if (out == nullptr || out == INVALID_HANDLE_VALUE) {
            throw CliError("no stdout to write the plaintext to");
        }

        if (mode == DecryptOutput::Raw || mode == DecryptOutput::Base64) {
            // Bytes go out as they are. WriteFile bypasses the C runtime, so
            // this is belt and braces: nothing may add a CR to the output.
            fflush(stdout);
            if (_setmode(_fileno(stdout), _O_BINARY) == -1) {
                throw CliError("could not put stdout in binary mode");
            }
            if (mode == DecryptOutput::Raw) {
                WriteStdoutOnce(out, plaintext, len);
                return;
            }
            const size_t encoded = hkdfguard::Base64EncodedLen(len);
            hkdfguard::Base64Encode(std::span<const uint8_t>(plaintext, len), reinterpret_cast<char *>(render));
            render[encoded] = '\n';
            WriteStdoutOnce(out, render, encoded + 1);
            return;
        }

        bool hasControls = false;
        if (!IsUtf8Text(plaintext, len, hasControls)) {
            throw CliError(kPlaintextNotText);
        }
        DWORD consoleMode = 0;
        if (GetConsoleMode(out, &consoleMode) == FALSE) {
            // A file or pipe: the UTF-8 bytes and one LF, in one write.
            std::memcpy(render, plaintext, len);
            render[len] = '\n';
            WriteStdoutOnce(out, render, len + 1);
            return;
        }
        // A console: control characters could rewrite it, so they are
        // refused there; and text goes as UTF-16, so it reads correctly
        // whatever the console's code page.
        if (hasControls) {
            throw CliError(kPlaintextNotText);
        }
        auto *wide = reinterpret_cast<wchar_t *>(render);
        const size_t wideCapacity = renderCapacity / sizeof(wchar_t);
        size_t wideLen = 0;
        if (len > 0) {
            const int converted = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                                      reinterpret_cast<const char *>(plaintext), static_cast<int>(len),
                                                      wide, static_cast<int>(wideCapacity - 1));
            if (converted <= 0) {
                throw CliError(kPlaintextNotText);
            }
            wideLen = static_cast<size_t>(converted);
        }
        wide[wideLen++] = L'\n';
        size_t done = 0;
        while (done < wideLen) {
            DWORD written = 0;
            if (!WriteConsoleW(out, wide + done, static_cast<DWORD>(wideLen - done), &written, nullptr) ||
                written == 0) {
                throw CliError("could not write the plaintext to the console: " + FormatWin32Error(GetLastError()));
            }
            done += written;
        }
    }

    // docs/specs/aead-sessions-v1.md section 15.4. The process was hardened
    // with the strict flag before anything was parsed (wmain).
    void RunDecrypt(DecryptArgs &args) {
        ValidateServiceCharset(args.serviceName);

        // The value: --value's own text, or what stdin or --value-file held.
        std::optional<WipedRegion> input;
        const char *value = nullptr;
        size_t valueLen = 0;
        if (args.valueSource == ValueSource::Argument) {
            value = args.value.data();
            valueLen = args.value.size();
        } else {
            input.emplace(kMaxValueInputLen + 1, false, "the value's buffer");
            valueLen = ReadValueInto(args, *input);
            value = reinterpret_cast<const char *>(input->bytes());
        }
        if (valueLen == 0 || valueLen > kMaxValueInputLen) {
            throw CliError(kValueMalformed);
        }

        // One locked region: the plaintext, then the scratch it is
        // rendered into - UTF-16 for a console (at most one unit per UTF-8
        // byte, and a newline) or base64 and a newline.
        const size_t capacity = PlaintextCapacity(value, valueLen);
        const size_t renderOffset = (capacity + 7) & ~size_t{7}; // aligned for UTF-16
        const size_t renderCapacity =
                (std::max)(hkdfguard::Base64EncodedLen(capacity) + 1, (capacity + 1) * sizeof(wchar_t));
        WipedRegion locked(renderOffset + renderCapacity, true, "the plaintext's buffer");
        BYTE *plaintext = locked.bytes();

        int plaintextLen = static_cast<int>(capacity);
        const int rc = hkdfguard_decrypt(
            args.serviceName.c_str(), args.keyFilePath.c_str(), args.algorithm,
            args.aad.empty() ? nullptr : args.aad.data(), static_cast<int>(args.aad.size()),
            value, static_cast<int>(valueLen), capacity == 0 ? nullptr : plaintext, &plaintextLen);
        if (rc == HKDFGUARD_ERR_CIPHERTEXT_MALFORMED || rc == HKDFGUARD_ERR_BUFFER_TOO_SMALL) {
            // BUFFER_TOO_SMALL only for a value the sizing above misread.
            throw CliError(kValueMalformed);
        }
        if (rc != HKDFGUARD_OK) {
            throw CliError("hkdfguard_decrypt failed: " + StatusName(rc) + ": " + DescribeStatus(rc));
        }
        if (plaintextLen < 0 || std::cmp_greater(plaintextLen, capacity)) {
            throw CliError("hkdfguard_decrypt failed: " + StatusName(HKDFGUARD_ERR_INTERNAL_ERROR) + ": " +
                           DescribeStatus(HKDFGUARD_ERR_INTERNAL_ERROR));
        }

        WritePlaintext(args.output, plaintext, static_cast<size_t>(plaintextLen), plaintext + renderOffset,
                       renderCapacity);
        // `locked`, `input` and `args` wipe themselves as they go.
    }

    // MARK: - Envelope delivery: the delivery commands
    //
    // delivery-key create|rotate|retire|show and delivery-signer
    // fingerprint (host), signer-key create, seal-dek and attach-signature
    // (pipeline). Spec section 8. Their argument lists start at argv[3]
    // for the two-word commands (argv[2] is the action), at argv[2] for the
    // others.

    // A flag's value, as FlagValue reads it, refusing a second one.
    void TakeOnce(std::optional<std::string> &slot, int argc, char *argv[], int &i, const std::string &flag,
                  const char *longName) {
        SetOnce(slot, longName, FlagValue(argc, argv, i, flag, longName));
    }

    // A switch, given at most once.
    void SetSwitch(bool &slot, const char *flag) {
        if (slot) {
            throw CliError(std::string("give ") + flag + " at most once");
        }
        slot = true;
    }

    // The action word of a two-word command, or nullopt for --help.
    std::optional<std::string> TakeAction(int argc, char *argv[], const char *command, const char *actions) {
        if (argc < 3) {
            throw CliError(std::string(command) + ": missing action: expected " + actions);
        }
        std::string action = argv[2];
        if (action == "--help" || action == "-h") {
            return std::nullopt;
        }
        return action;
    }

    // ParseFingerprintHex, with its messages naming `flag`.
    Fingerprint ParseFingerprintFlag(const std::string &text, const char *flag) {
        try {
            return ParseFingerprintHex(text);
        } catch (const CliError &e) {
            std::string message = e.message;
            const std::string from = "--fingerprint";
            if (const size_t at = message.find(from); at != std::string::npos) {
                message.replace(at, from.size(), flag);
            }
            throw CliError(message);
        }
    }

    enum class DeliveryKeyAction { Create, Rotate, Retire, Show };

    struct DeliveryKeyArgs {
        DeliveryKeyAction action = DeliveryKeyAction::Create;
        std::string serviceName;
        std::optional<std::string> publicKeyOut;
        std::optional<Fingerprint> fingerprint; // retire
        bool toStdout = false;                  // show
        bool previous = false;                  // show
    };

    ParseOutcome ParseDeliveryKeyArgs(int argc, char *argv[], DeliveryKeyArgs &out) {
        constexpr char kActions[] = "`create`, `rotate`, `retire` or `show`";
        const std::optional<std::string> action = TakeAction(argc, argv, "delivery-key", kActions);
        if (!action) return ParseOutcome::Help;
        if (*action == "create") {
            out.action = DeliveryKeyAction::Create;
        } else if (*action == "rotate") {
            out.action = DeliveryKeyAction::Rotate;
        } else if (*action == "retire") {
            out.action = DeliveryKeyAction::Retire;
        } else if (*action == "show") {
            out.action = DeliveryKeyAction::Show;
        } else {
            throw CliError("unknown action " + ShownArgument(*action) + " for `delivery-key`: expected " + kActions);
        }
        const std::string command = "delivery-key " + *action;
        const bool retire = out.action == DeliveryKeyAction::Retire;
        const bool show = out.action == DeliveryKeyAction::Show;

        std::optional<std::string> serviceName;
        std::optional<std::string> fingerprint;
        for (int i = 3; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--service-name" || arg == "-sn") {
                TakeOnce(serviceName, argc, argv, i, arg, "--service-name");
            } else if (arg == "--public-key-out" && !retire) {
                TakeOnce(out.publicKeyOut, argc, argv, i, arg, "--public-key-out");
            } else if (arg == "--stdout" && show) {
                SetSwitch(out.toStdout, "--stdout");
            } else if (arg == "--previous" && show) {
                SetSwitch(out.previous, "--previous");
            } else if ((arg == "--fingerprint" || arg == "-fp") && retire) {
                TakeOnce(fingerprint, argc, argv, i, arg, "--fingerprint");
            } else {
                std::string message = "unrecognized argument for `";
                message.append(command).append("`: ").append(ShownArgument(arg));
                throw CliError(message);
            }
        }
        if (!serviceName) throw CliError(command + ": missing required --service-name|-sn");
        out.serviceName = *serviceName;
        if (retire) {
            if (!fingerprint) {
                throw CliError(
                    "delivery-key retire: missing required --fingerprint|-fp (the previous delivery key's "
                    "fingerprint, as rotate printed it)");
            }
            out.fingerprint = ParseFingerprintHex(*fingerprint);
        } else if (show) {
            if (out.publicKeyOut && out.toStdout) {
                throw CliError("delivery-key show: give exactly one of --public-key-out or --stdout");
            }
            if (!out.publicKeyOut && !out.toStdout) {
                throw CliError("delivery-key show: missing required --public-key-out <path> or --stdout");
            }
        } else if (!out.publicKeyOut) {
            throw CliError(command + ": missing required --public-key-out <path>");
        }
        return ParseOutcome::Run;
    }

    struct DeliverySignerArgs {
        std::string publicKey;
        std::optional<std::string> serviceName;
    };

    ParseOutcome ParseDeliverySignerArgs(int argc, char *argv[], DeliverySignerArgs &out) {
        const std::optional<std::string> action = TakeAction(argc, argv, "delivery-signer", "`fingerprint`");
        if (!action) return ParseOutcome::Help;
        if (*action != "fingerprint") {
            throw CliError("unknown action " + ShownArgument(*action) + " for `delivery-signer`: expected `fingerprint`");
        }
        std::optional<std::string> publicKey;
        for (int i = 3; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--public-key") {
                TakeOnce(publicKey, argc, argv, i, arg, "--public-key");
            } else if (arg == "--service-name" || arg == "-sn") {
                TakeOnce(out.serviceName, argc, argv, i, arg, "--service-name");
            } else {
                throw CliError("unrecognized argument for `delivery-signer fingerprint`: " + ShownArgument(arg));
            }
        }
        if (!publicKey) throw CliError("delivery-signer fingerprint: missing required --public-key <path>");
        out.publicKey = *publicKey;
        return ParseOutcome::Run;
    }

    struct SignerKeyArgs {
        std::string privateKeyOut;
        std::string publicKeyOut;
    };

    ParseOutcome ParseSignerKeyArgs(int argc, char *argv[], SignerKeyArgs &out) {
        const std::optional<std::string> action = TakeAction(argc, argv, "signer-key", "`create`");
        if (!action) return ParseOutcome::Help;
        if (*action != "create") {
            throw CliError("unknown action " + ShownArgument(*action) + " for `signer-key`: expected `create`");
        }
        std::optional<std::string> privateKeyOut;
        std::optional<std::string> publicKeyOut;
        for (int i = 3; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--private-key-out") {
                TakeOnce(privateKeyOut, argc, argv, i, arg, "--private-key-out");
            } else if (arg == "--public-key-out") {
                TakeOnce(publicKeyOut, argc, argv, i, arg, "--public-key-out");
            } else {
                throw CliError("unrecognized argument for `signer-key create`: " + ShownArgument(arg));
            }
        }
        if (!privateKeyOut) throw CliError("signer-key create: missing required --private-key-out <path>");
        if (!publicKeyOut) throw CliError("signer-key create: missing required --public-key-out <path>");
        out.privateKeyOut = *privateKeyOut;
        out.publicKeyOut = *publicKeyOut;
        return ParseOutcome::Run;
    }

    // An envelope's lifetime, as seal-dek takes it (spec 8.6).
    constexpr uint64_t kMinLifetimeSeconds = 60;
    constexpr uint64_t kMaxLifetimeSeconds = 86400;

    // --expires-in: digits, then an optional s, m or h (seconds when
    // absent), from 60 seconds to 24 hours.
    uint64_t ParseLifetime(const std::string &text) {
        const std::string malformed =
            "--expires-in \"" + text +
            "\" is not a duration: digits, then an optional s, m or h (seconds when absent), e.g. 900, 15m, 1h";
        std::string digits = text;
        uint64_t unit = 1;
        if (!digits.empty()) {
            switch (digits.back()) {
                case 's': unit = 1; digits.pop_back(); break;
                case 'm': unit = 60; digits.pop_back(); break;
                case 'h': unit = 3600; digits.pop_back(); break;
                default: break;
            }
        }
        if (digits.empty() || digits.size() > 9 ||
            !std::ranges::all_of(digits, [](char c) { return c >= '0' && c <= '9'; })) {
            throw CliError(malformed);
        }
        const uint64_t seconds = std::stoull(digits) * unit;
        if (seconds < kMinLifetimeSeconds || seconds > kMaxLifetimeSeconds) {
            throw CliError("--expires-in " + text + " is " + std::to_string(seconds) +
                           " seconds; an envelope's lifetime is from 60 seconds to 24 hours");
        }
        return seconds;
    }

    struct SealDekArgs {
        std::string serviceName;
        std::string to;
        Fingerprint toFingerprint{};
        uint64_t lifetimeSeconds = 0;
        bool dekStdin = false;
        std::optional<std::string> dekFile;
        std::string out;
        std::optional<std::string> signKey; // --sign-key; otherwise --unsigned and the three below
        std::string signerPublicKey;
        std::string messageOut;
        std::string muOut;
    };

    ParseOutcome ParseSealDekArgs(int argc, char *argv[], SealDekArgs &out) {
        std::optional<std::string> serviceName, to, toFingerprint, expiresIn, dekFile, outPath, signKey,
            signerPublicKey, messageOut, muOut;
        bool dekStdin = false;
        bool isUnsigned = false;
        for (int i = 2; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--service-name" || arg == "-sn") {
                TakeOnce(serviceName, argc, argv, i, arg, "--service-name");
            } else if (arg == "--to") {
                TakeOnce(to, argc, argv, i, arg, "--to");
            } else if (arg == "--to-fingerprint") {
                TakeOnce(toFingerprint, argc, argv, i, arg, "--to-fingerprint");
            } else if (arg == "--expires-in") {
                TakeOnce(expiresIn, argc, argv, i, arg, "--expires-in");
            } else if (arg == "--dek-stdin") {
                if (dekStdin || dekFile) throw CliError("give exactly one of --dek-stdin or --dek-file");
                dekStdin = true;
            } else if (arg == "--dek-file") {
                if (dekStdin || dekFile) throw CliError("give exactly one of --dek-stdin or --dek-file");
                dekFile = FlagValue(argc, argv, i, arg, "--dek-file");
            } else if (arg == "--out") {
                TakeOnce(outPath, argc, argv, i, arg, "--out");
            } else if (arg == "--sign-key") {
                TakeOnce(signKey, argc, argv, i, arg, "--sign-key");
            } else if (arg == "--unsigned") {
                SetSwitch(isUnsigned, "--unsigned");
            } else if (arg == "--signer-public-key") {
                TakeOnce(signerPublicKey, argc, argv, i, arg, "--signer-public-key");
            } else if (arg == "--message-out") {
                TakeOnce(messageOut, argc, argv, i, arg, "--message-out");
            } else if (arg == "--mu-out") {
                TakeOnce(muOut, argc, argv, i, arg, "--mu-out");
            } else {
                throw CliError("unrecognized argument for `seal-dek`: " + ShownArgument(arg));
            }
        }
        if (!serviceName) throw CliError("seal-dek: missing required --service-name|-sn");
        if (!to) throw CliError("seal-dek: missing required --to <encapsulation-key-file>");
        if (!toFingerprint) {
            throw CliError(
                "seal-dek: missing required --to-fingerprint (the 64-hex-character fingerprint delivery-key create "
                "printed for the host's key)");
        }
        if (!expiresIn) throw CliError("seal-dek: missing required --expires-in <duration>");
        if (!dekStdin && !dekFile) throw CliError("seal-dek: missing required --dek-stdin or --dek-file <path>");
        if (!outPath) throw CliError("seal-dek: missing required --out <path>");
        if (signKey && isUnsigned) throw CliError("seal-dek: give exactly one of --sign-key or --unsigned");
        if (!signKey && !isUnsigned) {
            throw CliError(
                "seal-dek: missing required --sign-key <signing-key-file>, or --unsigned for a signer outside this "
                "tool");
        }
        if (signKey) {
            const std::pair<const std::optional<std::string> *, const char *> unsignedOnly[] = {
                {&signerPublicKey, "--signer-public-key"}, {&messageOut, "--message-out"}, {&muOut, "--mu-out"}};
            for (const auto &[given, flag] : unsignedOnly) {
                if (given->has_value()) {
                    throw CliError(std::string("seal-dek: ") + flag + " goes with --unsigned, not with --sign-key");
                }
            }
        } else {
            if (!signerPublicKey) throw CliError("seal-dek: --unsigned requires --signer-public-key <path>");
            if (!messageOut) throw CliError("seal-dek: --unsigned requires --message-out <path>");
            if (!muOut) throw CliError("seal-dek: --unsigned requires --mu-out <path>");
            out.signerPublicKey = *signerPublicKey;
            out.messageOut = *messageOut;
            out.muOut = *muOut;
        }
        out.serviceName = *serviceName;
        out.to = *to;
        out.toFingerprint = ParseFingerprintFlag(*toFingerprint, "--to-fingerprint");
        out.lifetimeSeconds = ParseLifetime(*expiresIn);
        out.dekStdin = dekStdin;
        out.dekFile = dekFile;
        out.out = *outPath;
        out.signKey = signKey;
        return ParseOutcome::Run;
    }

    struct AttachSignatureArgs {
        std::string envelope;
        std::string signature;
        std::string out;
    };

    ParseOutcome ParseAttachSignatureArgs(int argc, char *argv[], AttachSignatureArgs &out) {
        std::optional<std::string> envelope, signature, outPath;
        for (int i = 2; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--envelope") {
                TakeOnce(envelope, argc, argv, i, arg, "--envelope");
            } else if (arg == "--signature") {
                TakeOnce(signature, argc, argv, i, arg, "--signature");
            } else if (arg == "--out") {
                TakeOnce(outPath, argc, argv, i, arg, "--out");
            } else {
                throw CliError("unrecognized argument for `attach-signature`: " + ShownArgument(arg));
            }
        }
        if (!envelope) throw CliError("attach-signature: missing required --envelope <unsigned-envelope-file>");
        if (!signature) throw CliError("attach-signature: missing required --signature <path>");
        if (!outPath) throw CliError("attach-signature: missing required --out <path>");
        out.envelope = *envelope;
        out.signature = *signature;
        out.out = *outPath;
        return ParseOutcome::Run;
    }

    // Who may read a file the delivery commands write: its owner only (a
    // signing key, an envelope, M and mu - the POSIX tools' 0600), or also
    // everyone (a public key - 0644).
    enum class OutputAccess { OwnerOnly, EveryoneReads };

    // Fails before any work is done if `path` names anything already; the
    // FILE_CREATE in WriteNewFile is the guarantee.
    void RequireFreeOutput(const std::string &flag, const std::string &path) {
        const std::string what = flag + " " + path;
        RequireExactPathNames(path, what);
        RequireLocalDrivePath(path, what);
        // Asked through the walk, never by name: a by-name probe would
        // follow a link above the path - to \\server\share, offering this
        // account's credentials - before WriteNewFile's walk refused it.
        hkdfguard_nofollow::FolderChain chain = WalkToParent(FullPath(path), what);
        hkdfguard_nofollow::Handle existing;
        DWORD err = 0;
        if (OpenExisting(chain.parent(), chain.leaf, FILE_READ_ATTRIBUTES,
                                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, FILE_OPEN, 0,
                                             nullptr, existing, err) ||
            (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND)) {
            throw CliError(what + " already exists; this command never replaces a file");
        }
    }

    // Creates `path` - never replacing a file, never through a link at or
    // above it - with a protected DACL set from creation, and writes and
    // flushes `bytes`. A file that could not be written in full is removed.
    // Returns the file's handle, opened with DELETE, so a caller can remove
    // it again through that handle (RemoveCreatedFile) rather than by name.
    hkdfguard_nofollow::Handle WriteNewFile(const std::string &flag, const std::string &path,
                                            std::span<const uint8_t> bytes, OutputAccess access) {
        const std::string what = flag + " " + path;
        RequireExactPathNames(path, what);
        RequireLocalDrivePath(path, what);
        std::optional<std::vector<BYTE>> readers;
        if (access == OutputAccess::EveryoneReads) {
            std::vector<BYTE> world(SECURITY_MAX_SID_SIZE);
            DWORD size = static_cast<DWORD>(world.size());
            if (!CreateWellKnownSid(WinWorldSid, nullptr, world.data(), &size)) {
                throw CliError("CreateWellKnownSid(Everyone) failed: " + FormatWin32Error(GetLastError()));
            }
            world.resize(size);
            readers = std::move(world);
        }
        const KeyFileSecurity security(GetProcessOwnerSid(), std::move(readers));
        SECURITY_ATTRIBUTES sa = security.attributes();

        const std::string full = FullPath(path);
        hkdfguard_nofollow::FolderChain chain = WalkToParent(full, what);
        hkdfguard_nofollow::Handle file;
        DWORD err = 0;
        if (!hkdfguard_nofollow::OpenRelative(chain.parent(), chain.leaf, GENERIC_WRITE | DELETE | WRITE_DAC, 0,
                                              FILE_CREATE, FILE_NON_DIRECTORY_FILE, sa.lpSecurityDescriptor, file,
                                              err)) {
            if (err == ERROR_FILE_EXISTS || err == ERROR_ALREADY_EXISTS) {
                throw CliError(what + " already exists; this command never replaces a file");
            }
            throw CliError("failed to create " + what + ": " + FormatWin32Error(err));
        }
        // On any failure the file is deleted through its own handle (it
        // goes when that handle closes): nothing half-written is left.
        auto discard = [&file](const std::string &message) {
            FILE_DISPOSITION_INFO disposition{};
            disposition.DeleteFile = TRUE;
            SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition));
            throw CliError(message);
        };
        try {
            RequireRealObjectAtExpectedPath(file.get(), full, path, /*allowDirectory=*/false);
        } catch (const CliError &e) {
            discard(e.message);
        }
        const DWORD protectError =
            SetSecurityInfo(file.get(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                            nullptr, nullptr, security.Dacl(), nullptr);
        if (protectError != ERROR_SUCCESS) {
            discard("failed to protect the ACL of " + what + ": " + FormatWin32Error(protectError));
        }
        DWORD written = 0;
        if (!WriteFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) ||
            written != bytes.size()) {
            discard("failed to write " + what + ": " + FormatWin32Error(GetLastError()));
        }
        if (!FlushFileBuffers(file.get())) {
            discard("failed to flush " + what + ": " + FormatWin32Error(GetLastError()));
        }
        return file;
    }

    // Removes a file this command created, when a later step failed:
    // overwritten with zeros, flushed, and deleted through the handle
    // WriteNewFile created it with - never by name, which a link planted
    // since could send elsewhere, leaving the file itself on disk.
    void RemoveCreatedFile(const hkdfguard_nofollow::Handle &file, size_t length) {
        std::vector<BYTE> zeros(length, 0);
        LARGE_INTEGER start{};
        DWORD written = 0;
        if (SetFilePointerEx(file.get(), start, nullptr, FILE_BEGIN) &&
            WriteFile(file.get(), zeros.data(), static_cast<DWORD>(zeros.size()), &written, nullptr)) {
            FlushFileBuffers(file.get());
        }
        FILE_DISPOSITION_INFO disposition{};
        disposition.DeleteFile = TRUE;
        SetFileInformationByHandle(file.get(), FileDispositionInfo, &disposition, sizeof(disposition));
    }

    // What create and rotate write and print: the public key to
    // --public-key-out, its fingerprint on stdout.
    void PublishDeliveryKey(const hkdfguard::delivery::DeliveryKey &key, const std::string &publicKeyOut,
                            const std::string &service, const char *done) {
        try {
            WriteNewFile("--public-key-out", publicKeyOut, key.encapsulation_key, OutputAccess::EveryoneReads);
        } catch (const CliError &e) {
            throw CliError(std::string(done) + ", but its public key was not written: " + e.message +
                           ". Write it with `" + kProgramNameNarrow + " delivery-key show --service-name " + service +
                           " --public-key-out <path>`. Its fingerprint is " + HexString(key.id));
        }
        Printf(stdout, "%s\n", HexString(key.id).c_str());
    }

    // setup-delivery-dirs takes no arguments: the installer runs it as
    // LocalSystem, so nothing a user could supply may steer it (INST-1 in
    // docs/agents/security-review-2026-12-remediation.md). The delivery
    // directory comes from DeliveryKeyDir or the Program Files known
    // folder, both of which only an administrator can change.
    struct SetupDeliveryDirsArgs {};

    ParseOutcome ParseSetupDeliveryDirsArgs(int argc, char *argv[], SetupDeliveryDirsArgs & /*out*/) {
        if (argc <= 2) {
            return ParseOutcome::Run;
        }
        const std::string arg = argv[2];
        if (arg == "--help" || arg == "-h") {
            return ParseOutcome::Help;
        }
        throw CliError("`setup-delivery-dirs` takes no arguments; got " + ShownArgument(arg));
    }

    void RunSetupDeliveryDirs(SetupDeliveryDirsArgs & /*args*/) {
        namespace delivery = hkdfguard::delivery;
        std::wstring keyDir;
        try {
            keyDir = delivery::EffectiveDeliveryKeyDir();
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("the delivery directory could not be determined: " + DeliveryFailure(e));
        }
        std::optional<std::vector<BYTE>> deployers = hkdfguard::FindHkdfGuardDeployersSid();
        if (!deployers) {
            throw CliError("the local group HkdfGuardDeployers does not exist; reinstall or repair HkdfGuard, "
                           "which creates it");
        }
        std::vector<std::string> done;
        try {
            done = delivery::SetUpDeliveryDirs(keyDir, deployers->data());
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("the delivery directory was not set up: " + DeliveryFailure(e));
        }
        for (const std::string &line : done) {
            Printf(stdout, "%s\n", line.c_str());
        }
    }

    // setup-key-dir: a folder for key files, created here with the right
    // owner and permissions or not at all.
    struct SetupKeyDirArgs {
        std::string path;
    };

    ParseOutcome ParseSetupKeyDirArgs(int argc, char *argv[], SetupKeyDirArgs &out) {
        std::optional<std::string> path;
        for (int i = 2; i < argc; ++i) {
            const std::string arg = argv[i];
            if (arg == "--help" || arg == "-h") {
                return ParseOutcome::Help;
            }
            if (arg == "--path") {
                SetOnce(path, "--path", FlagValue(argc, argv, i, arg, "--path"));
            } else {
                throw CliError("unrecognized argument for `setup-key-dir`: " + ShownArgument(arg));
            }
        }
        if (!path) throw CliError("setup-key-dir: missing required --path");
        out.path = *path;
        return ParseOutcome::Run;
    }

    void RunSetupKeyDir(SetupKeyDirArgs &args) {
        const std::string what = "--path " + args.path;
        const std::string path = TrimTrailingSeparators(args.path);
        RequireExactPathNames(path, what);
        RequireLocalDrivePath(path, what);
        const std::string full = FullPath(path);
        const std::optional<std::vector<BYTE>> deployers = hkdfguard::FindHkdfGuardDeployersSid();
        std::vector<BYTE> group = deployers.value_or(std::vector<BYTE>());
        try {
            hkdfguard::delivery::CreateKeyDir(Utf8ToWide(full), group.empty() ? nullptr : group.data());
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("the key folder was not created: " + DeliveryFailure(e));
        }
        // The writer lock, made now as Administrators rather than by the
        // first deployer to need it, who would own it.
        try {
            const std::string inside = full + "\\key";
            const hkdfguard_nofollow::FolderChain chain = WalkToParent(inside, what);
            const KeyFolderLock made = LockKeyFolder(chain, inside);
        } catch (const CliError &e) {
            throw CliError(full + " was created, but its writer lock was not: " + e.message);
        }
        Printf(stdout, "%s: created\n", full.c_str());
        if (!deployers) {
            Printf(stderr, "note: this machine has no HkdfGuardDeployers group, so only administrators can write key "
                           "files there\n");
        } else if (hkdfguard::LoadSecurityModel() != hkdfguard::SecurityModel::Production) {
            Printf(stderr, "note: under the developer security model HkdfGuardDeployers is not trusted in a key "
                           "folder, so it was given no access; only administrators can write key files there\n");
        }
    }

    void RunDeliveryKey(DeliveryKeyArgs &args) {
        namespace delivery = hkdfguard::delivery;
        const std::string service = DeliveryService(args.serviceName);
        if (args.publicKeyOut) {
            RequireFreeOutput("--public-key-out", *args.publicKeyOut);
        }
        // ParseDeliveryKeyArgs requires it for create and rotate, the two
        // actions that use it.
        const std::string publicKeyOut = args.publicKeyOut.value_or(std::string());
        switch (args.action) {
            case DeliveryKeyAction::Create: {
                delivery::DeliveryKey key;
                try {
                    key = delivery::CreateDeliveryKey(service);
                } catch (const hkdfguard::HkdfGuardError &e) {
                    if (e.code() == HKDFGUARD_ERR_KEK_NOT_FOUND) {
                        throw CliError("no KEK is provisioned for service \"" + service +
                                       "\", and a delivery key is sealed under it; run `" + kProgramNameNarrow +
                                       " provision --service-name " + service + "` first (" +
                                       StatusName(HKDFGUARD_ERR_KEK_NOT_FOUND) + ")");
                    }
                    throw CliError("could not create a delivery key for service \"" + service + "\": " +
                                   DeliveryFailure(e));
                }
                Printf(stderr,
                       "%s for service \"%s\"; its public key is in %s. Pin the fingerprint printed below in the "
                       "pipeline, sent by another channel than the file\n",
                       key.created ? "delivery key created" : "delivery key already exists", service.c_str(),
                       publicKeyOut.c_str());
                PublishDeliveryKey(key, publicKeyOut, service, "the delivery key exists");
                return;
            }
            case DeliveryKeyAction::Rotate: {
                delivery::RotatedKey rotated;
                try {
                    rotated = delivery::RotateDeliveryKey(service);
                } catch (const hkdfguard::HkdfGuardError &e) {
                    throw CliError("could not rotate the delivery key for service \"" + service + "\": " +
                                   DeliveryFailure(e));
                }
                const std::string previous = HexString(rotated.previous);
                Printf(stderr,
                       "delivery key rotated for service \"%s\"; the new public key is in %s.\n"
                       "previous key: %s -- envelopes sealed to it are still accepted. Once the pipeline seals to "
                       "the new key, remove it with:\n  %s delivery-key retire --service-name %s --fingerprint %s\n",
                       service.c_str(), publicKeyOut.c_str(), previous.c_str(), kProgramNameNarrow,
                       service.c_str(), previous.c_str());
                PublishDeliveryKey(rotated.key, publicKeyOut, service, "the delivery key was rotated");
                return;
            }
            case DeliveryKeyAction::Retire: {
                try {
                    delivery::RetireDeliveryKey(service, *args.fingerprint);
                } catch (const hkdfguard::HkdfGuardError &e) {
                    throw CliError("could not retire a delivery key for service \"" + service + "\": " +
                                   DeliveryFailure(e));
                }
                Printf(stdout,
                       "retired previous delivery key %s for service \"%s\"; envelopes sealed to it are no longer "
                       "accepted\n",
                       HexString(*args.fingerprint).c_str(), service.c_str());
                return;
            }
            case DeliveryKeyAction::Show: {
                delivery::DeliveryKey key;
                try {
                    key = delivery::ShowDeliveryKey(service, args.previous);
                } catch (const hkdfguard::HkdfGuardError &e) {
                    throw CliError("could not read the delivery key for service \"" + service + "\": " +
                                   DeliveryFailure(e));
                }
                const char *which = args.previous ? "previous" : "current";
                if (args.publicKeyOut) {
                    WriteNewFile("--public-key-out", *args.publicKeyOut, key.encapsulation_key,
                                 OutputAccess::EveryoneReads);
                    Printf(stderr,
                           "%s delivery key for service \"%s\" written to %s; its fingerprint is printed below\n",
                           which, service.c_str(), args.publicKeyOut->c_str());
                    Printf(stdout, "%s\n", HexString(key.id).c_str());
                } else {
                    Printf(stderr, "%s delivery key for service \"%s\", fingerprint %s\n", which, service.c_str(),
                           HexString(key.id).c_str());
                    std::string text(hkdfguard::Base64EncodedLen(key.encapsulation_key.size()), '\0');
                    hkdfguard::Base64Encode(key.encapsulation_key, text.data());
                    Printf(stdout, "%s\n", text.c_str());
                }
                return;
            }
        }
    }

    // A signer's public key from a file: raw, or DER SubjectPublicKeyInfo.
    std::array<uint8_t, hkdfguard::delivery::kSignerPubkeyLen> ReadSignerPublicKey(const std::string &flag,
                                                                                    const std::string &path) {
        constexpr size_t kDerLen =
            hkdfguard::delivery::kMlDsa87SpkiPrefix.size() + hkdfguard::delivery::kSignerPubkeyLen;
        const std::vector<uint8_t> bytes = ReadPublicFile(flag, path, kDerLen);
        const auto key = hkdfguard::delivery::SignerPubkeyFromFile(bytes);
        if (!key) {
            throw CliError(flag + " " + path + " is " + std::to_string(bytes.size()) +
                           " bytes; expected an ML-DSA-87 public key: 2592 raw bytes, or the 2614-byte DER "
                           "SubjectPublicKeyInfo a KMS exports");
        }
        return *key;
    }

    void RunDeliverySigner(DeliverySignerArgs &args) {
        std::optional<std::string> service;
        if (args.serviceName) {
            service = DeliveryService(*args.serviceName);
        }
        const auto key = ReadSignerPublicKey("--public-key", args.publicKey);
        const std::string fingerprint = hkdfguard::delivery::Hex(hkdfguard::delivery::Sha256(key));
        if (service) {
            // The command that pins it: one REG_MULTI_SZ value per service
            // under PinnedSigners. Without /f, reg asks before replacing a
            // value the service already has - add this fingerprint to it then.
            Printf(stdout, "reg add HKLM\\Software\\Policies\\HkdfGuard\\PinnedSigners /v %s /t REG_MULTI_SZ /d %s\n",
                   service->c_str(), fingerprint.c_str());
        } else {
            Printf(stdout, "%s\n", fingerprint.c_str());
        }
        // Here the output is the trust anchor, and nothing authenticates the
        // file it came from (ReadPublicFile checks no owner or DACL: a
        // world-readable public key is normal). So the operator is told to
        // check it against the value the pipeline gave out of band. On
        // stderr, so stdout stays the fingerprint or command alone.
        Printf(stderr,
               "note: before pinning, compare this fingerprint with the one the pipeline's owner gave you "
               "over a channel you trust; %s proves nothing by itself\n",
               args.publicKey.c_str());
    }

    void RunSignerKey(SignerKeyArgs &args) {
        namespace delivery = hkdfguard::delivery;
        RequireFreeOutput("--private-key-out", args.privateKeyOut);
        RequireFreeOutput("--public-key-out", args.publicKeyOut);
        WipedRegion seed(delivery::kSignerSeedLen, /*lock=*/true, "the signing key's buffer");
        std::array<uint8_t, delivery::kSignerPubkeyLen> pubkey{};
        try {
            delivery::MakeSignerKey(
                std::span<uint8_t, delivery::kSignerSeedLen>(seed.bytes(), delivery::kSignerSeedLen), pubkey);
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("could not make a signer key: " + DeliveryFailure(e));
        }
        const hkdfguard_nofollow::Handle privateKey =
            WriteNewFile("--private-key-out", args.privateKeyOut,
                         std::span<const uint8_t>(seed.bytes(), delivery::kSignerSeedLen), OutputAccess::OwnerOnly);
        try {
            WriteNewFile("--public-key-out", args.publicKeyOut, pubkey, OutputAccess::EveryoneReads);
        } catch (const CliError &e) {
            // A signing key with no public key beside it would be pinned by nobody.
            RemoveCreatedFile(privateKey, delivery::kSignerSeedLen);
            throw CliError(e.message + "; the signing key was removed again");
        }
        Printf(stdout,
               "signer key created: signing key in %s (owner only), public key in %s\n"
               "fingerprint: %s -- pin it for each service it may sign for, under "
               "HKLM\\Software\\Policies\\HkdfGuard\\PinnedSigners\n"
               "use this key for delivery envelopes and nothing else\n",
               args.privateKeyOut.c_str(), args.publicKeyOut.c_str(),
               delivery::Hex(delivery::Sha256(pubkey)).c_str());
    }

    // A signing key file - the 32-byte FIPS 204 seed - read under
    // --dek-file's rules (owner and DACL included) into `region`, which
    // has room for one byte more, so a longer file is seen to be.
    void ReadSigningKey(const std::string &path, const WipedRegion &region) {
        hkdfguard_nofollow::Handle file = OpenInputFile("--sign-key", path);
        RequireTrustedDekFile(file.get(), path, "--sign-key", "a signing key file");
        const size_t len = ReadAllInto(file.get(), "--sign-key " + path, region.bytes(), region.size());
        if (len != hkdfguard::delivery::kSignerSeedLen) {
            throw CliError("--sign-key " + path +
                           (len > hkdfguard::delivery::kSignerSeedLen ? std::string(" is longer than 32 bytes")
                                                                      : " is " + std::to_string(len) + " bytes") +
                           "; expected the 32-byte signing key that signer-key create wrote");
        }
    }

    void RunSealDek(SealDekArgs &args) {
        namespace delivery = hkdfguard::delivery;
        const std::string service = DeliveryService(args.serviceName);
        RequireFreeOutput("--out", args.out);
        if (!args.signKey) {
            RequireFreeOutput("--message-out", args.messageOut);
            RequireFreeOutput("--mu-out", args.muOut);
            // Three different files: two outputs at one path would write the
            // first and fail the second.
            const std::string out = FullPath(args.out);
            const std::string message = FullPath(args.messageOut);
            const std::string mu = FullPath(args.muOut);
            if (EqualsIgnoreCase(out, message) || EqualsIgnoreCase(out, mu) || EqualsIgnoreCase(message, mu)) {
                throw CliError("seal-dek: --out, --message-out and --mu-out must be three different files");
            }
        }

        // 1. The host's encapsulation key, pinned by its fingerprint.
        const std::vector<uint8_t> ek = ReadPublicFile("--to", args.to, delivery::kEkLen);
        if (ek.size() != delivery::kEkLen) {
            throw CliError("--to " + args.to + " is " + std::to_string(ek.size()) +
                           " bytes; expected the 1568-byte encapsulation key delivery-key create wrote");
        }
        const Fingerprint actual = delivery::Sha256(ek);
        if (actual != args.toFingerprint) {
            throw CliError("--to " + args.to + " has fingerprint " + HexString(actual) + ", not " +
                           HexString(args.toFingerprint) +
                           " (--to-fingerprint); refusing to seal to a key that is not the one pinned");
        }

        // The signer: a signing key in locked memory, or an outside
        // signer's public key.
        WipedRegion seed(delivery::kSignerSeedLen + 1, /*lock=*/true, "the signing key's buffer");
        const std::span<const uint8_t, delivery::kSignerSeedLen> seedSpan(seed.bytes(), delivery::kSignerSeedLen);
        delivery::SealRequest request;
        request.service = service;
        std::ranges::copy(ek, request.encapsulation_key.begin());
        try {
            if (args.signKey) {
                ReadSigningKey(*args.signKey, seed);
                request.signer_pubkey = delivery::SignerPubkeyOf(seedSpan);
            } else {
                request.signer_pubkey = ReadSignerPublicKey("--signer-public-key", args.signerPublicKey);
            }
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("could not read the signer: " + DeliveryFailure(e));
        }
        request.created_at = delivery::Now();
        request.expires_at = request.created_at + args.lifetimeSeconds;

        std::vector<uint8_t> envelope;
        try {
            // 3-4. The DEK, read and decoded as wrap --dek-* reads it, and
            // wiped as this block ends.
            InputScratch scratch(kDekInput);
            ReadInput(args.dekFile, scratch);
            DecodeBase64(scratch);
            scratch.WipeText();
            if (scratch.decodedLen != kDekLen) {
                throw CliError("the DEK must decode to exactly " + std::to_string(kDekLen) + " bytes, got " +
                               std::to_string(scratch.decodedLen));
            }
            envelope = delivery::SealUnsigned(
                request, std::span<const uint8_t, delivery::kDekLen>(scratch.decoded(), delivery::kDekLen));
            // 5. Signed here, with --sign-key.
            if (args.signKey) {
                envelope = delivery::SignEnvelope(envelope, seedSpan);
            }
        } catch (const hkdfguard::HkdfGuardError &e) {
            throw CliError("could not seal the DEK: " + DeliveryFailure(e));
        }

        std::string why;
        const auto parsed = delivery::ParseEnvelopeAs(envelope, args.signKey.has_value(), why);
        if (!parsed) {
            throw CliError("the envelope just sealed does not parse (" + why + "); nothing was written");
        }
        const std::string summary = "service \"" + service + "\", envelope " + delivery::Hex(parsed->envelope_id()) +
                                    ", sealed to delivery key " + HexString(args.toFingerprint) + ", expires in " +
                                    std::to_string(args.lifetimeSeconds) + " seconds";

        const hkdfguard_nofollow::Handle outFile = WriteNewFile("--out", args.out, envelope, OutputAccess::OwnerOnly);
        if (args.signKey) {
            Printf(stdout, "envelope written to %s (%zu bytes; %s)\n", args.out.c_str(), envelope.size(),
                   summary.c_str());
            return;
        }
        // 6. For a signer outside this tool: M, and its mu. All three files
        // or none: one that fails removes those written before it, so a
        // rerun doesn't stop at "already exists".
        const std::vector<uint8_t> message = delivery::MessageOf(envelope);
        const std::array<uint8_t, delivery::kMuLen> mu = delivery::MuOf(envelope);
        hkdfguard_nofollow::Handle messageFile;
        try {
            messageFile = WriteNewFile("--message-out", args.messageOut, message, OutputAccess::OwnerOnly);
            [[maybe_unused]] const hkdfguard_nofollow::Handle muFile =
                WriteNewFile("--mu-out", args.muOut, mu, OutputAccess::OwnerOnly);
        } catch (const CliError &e) {
            if (messageFile.valid()) {
                RemoveCreatedFile(messageFile, message.size());
            }
            RemoveCreatedFile(outFile, envelope.size());
            throw CliError(e.message + "; nothing was written (the files written before it were removed)");
        }
        Printf(stdout,
               "unsigned envelope written to %s (%zu bytes; %s)\n"
               "sign %s (the message), or %s (its 64-byte mu, for a signer that cannot take the message), with "
               "ML-DSA-87, pure, and an empty context; then run %s attach-signature\n",
               args.out.c_str(), envelope.size(), summary.c_str(), args.messageOut.c_str(), args.muOut.c_str(),
               kProgramNameNarrow);
    }

    void RunAttachSignature(AttachSignatureArgs &args) {
        namespace delivery = hkdfguard::delivery;
        RequireFreeOutput("--out", args.out);
        const std::vector<uint8_t> unsignedEnvelope =
            ReadPublicFile("--envelope", args.envelope, delivery::kMaxUnsignedLen);
        const std::vector<uint8_t> signature = ReadPublicFile("--signature", args.signature, delivery::kSignatureLen);
        std::vector<uint8_t> envelope;
        try {
            envelope = delivery::AttachSignature(unsignedEnvelope, signature);
        } catch (const hkdfguard::HkdfGuardError &e) {
            // AttachSignature's own message names the usual causes of a
            // signature that does not verify.
            throw CliError(DeliveryFailure(e) + "; nothing was written");
        }
        WriteNewFile("--out", args.out, envelope, OutputAccess::OwnerOnly);
        Printf(stdout, "signature verified; envelope written to %s (%zu bytes)\n", args.out.c_str(), envelope.size());
    }

    // Parses and runs one subcommand. Exit codes: 0 success, 1 operational
    // failure, 2 usage error (followed by the usage text).
    template <typename Args, typename Parse, typename Run>
    int Dispatch(int argc, char *argv[], Parse parse, Run run) {
        Args args;
        try {
            if (parse(argc, argv, args) == ParseOutcome::Help) {
                PrintUsage();
                return 0;
            }
        } catch (const CliError &e) {
            Printf(stderr, "error: %s\n", e.message.c_str());
            PrintUsage();
            return 2;
        }

        try {
            run(args);
            return 0;
        } catch (const CliError &e) {
            Printf(stderr, "error: %s\n", e.message.c_str());
            return 1;
        } catch (const std::exception &e) {
            Printf(stderr, "error: %hs\n", e.what());
            return 1;
        }
    }
} // namespace

// tests/fuzz/fuzz_cli_decrypt.cpp compiles this file into a libFuzzer
// target, which brings its own entry point, to reach the argument parsers
// above. Never defined in the tool's own build.
#ifndef HKDFGUARD_CLI_NO_WMAIN
int wmain(int argc, wchar_t *wargv[]) { // NOLINT(misc-use-internal-linkage): process entry point
    // First of all: every DLL loaded from now on - by this tool, or by a
    // system component on its behalf (a key storage provider, netapi32,
    // shell32) - comes from System32 alone, never from the current folder or
    // PATH. This tool runs elevated and as SYSTEM, often from a folder other
    // accounts can write, and the legacy search order would load a DLL
    // planted there. HkdfGuard.dll, this tool's one import from its own
    // folder, is already loaded (remediation CLI-7). The link flag
    // /DEPENDENTLOADFLAG:0xA00 covers the static imports.
    if (!SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)) {
        Printf(stderr, "error: the DLL search path could not be restricted to System32 (%lu); refusing to run\n",
               GetLastError());
        return 1;
    }

    // Before anything is read: this process holds a plaintext DEK (wrap), or
    // a secret (protect) or
    // a decrypted secret (decrypt), so it
    // must not be dumpable, debuggable or injectable by other processes of
    // the same user - including through threads the key storage provider
    // starts later, which is what the strict flag adds on Windows (see
    // hkdfguard_harden_process_with_flags). Refuse to run rather than handle
    // a DEK unprotected.
    {
        int rc = hkdfguard_harden_process_with_flags(HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE);
        if (rc != HKDFGUARD_OK) {
            Printf(stderr, "error: %s; refusing to handle key material\n", DescribeStatus(rc).c_str());
            return 1;
        }
    }

    // The arguments as UTF-8, the encoding the rest of the tool and the
    // library's ABI work in. The conversion is exact or it fails: a lone
    // surrogate has no UTF-8 form, and a best-fit substitute would mean
    // acting on a different name than the one typed.
    std::vector<std::string> utf8Args;
    for (int i = 0; i < argc; ++i) {
        const int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wargv[i], -1, nullptr, 0, nullptr, nullptr);
        if (len <= 0) {
            Printf(stderr, "error: argument %d is not valid Unicode text\n", i);
            return 2;
        }
        std::string arg(static_cast<size_t>(len), '\0');
        WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wargv[i], -1, arg.data(), len, nullptr, nullptr);
        arg.resize(static_cast<size_t>(len) - 1); // without the terminator
        utf8Args.push_back(std::move(arg));
    }
    std::vector<char *> argv;
    argv.reserve(utf8Args.size() + 1);
    for (std::string &arg : utf8Args) {
        argv.push_back(arg.data());
    }
    argv.push_back(nullptr);

    if (argc < 2) {
        Printf(stderr, "error: missing subcommand: expected %s\n", kSubcommandList);
        PrintUsage();
        return 2;
    }

    std::string command = argv[1];
    if (command == "--help" || command == "-h" || command == "help") {
        PrintUsage();
        return 0;
    }

    if (command == "provision") {
        return Dispatch<ProvisionArgs>(argc, argv.data(), ParseProvisionArgs, RunProvision);
    }
    if (command == "wrap") {
        return Dispatch<WrapArgs>(argc, argv.data(), ParseWrapArgs, RunWrap);
    }
    if (command == "protect") {
        return Dispatch<ProtectArgs>(argc, argv.data(), ParseProtectArgs, RunProtect);
    }
    if (command == "retire") {
        return Dispatch<RetireArgs>(argc, argv.data(), ParseRetireArgs, RunRetire);
    }
    if (command == "status") {
        return Dispatch<StatusArgs>(argc, argv.data(), ParseStatusArgs, RunStatus);
    }
    if (command == "decrypt") {
        return Dispatch<DecryptArgs>(argc, argv.data(), ParseDecryptArgs, RunDecrypt);
    }
    if (command == "rewrap") {
        return Dispatch<RewrapArgs>(argc, argv.data(), ParseRewrapArgs, RunRewrap);
    }
    if (command == "delivery-key") {
        return Dispatch<DeliveryKeyArgs>(argc, argv.data(), ParseDeliveryKeyArgs, RunDeliveryKey);
    }
    if (command == "delivery-signer") {
        return Dispatch<DeliverySignerArgs>(argc, argv.data(), ParseDeliverySignerArgs, RunDeliverySigner);
    }
    if (command == "signer-key") {
        return Dispatch<SignerKeyArgs>(argc, argv.data(), ParseSignerKeyArgs, RunSignerKey);
    }
    if (command == "seal-dek") {
        return Dispatch<SealDekArgs>(argc, argv.data(), ParseSealDekArgs, RunSealDek);
    }
    if (command == "attach-signature") {
        return Dispatch<AttachSignatureArgs>(argc, argv.data(), ParseAttachSignatureArgs, RunAttachSignature);
    }
    if (command == "setup-delivery-dirs") {
        return Dispatch<SetupDeliveryDirsArgs>(argc, argv.data(), ParseSetupDeliveryDirsArgs, RunSetupDeliveryDirs);
    }
    if (command == "setup-key-dir") {
        return Dispatch<SetupKeyDirArgs>(argc, argv.data(), ParseSetupKeyDirArgs, RunSetupKeyDir);
    }

    Printf(stderr, "error: unknown subcommand %s: expected %s\n", ShownArgument(command).c_str(), kSubcommandList);
    PrintUsage();
    return 2;
}
#endif // HKDFGUARD_CLI_NO_WMAIN
