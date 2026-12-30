// #ifndef / #define / #endif below is an "include guard": if this header
// gets #include'd more than once while compiling a single .cpp file (which
// happens easily once several of your own headers include each other), the
// guard makes every #include after the first one expand to nothing, so the
// compiler never sees the declarations twice.
#ifndef HKDFGUARD_H
#define HKDFGUARD_H

// stdint.h (the C header; <cstdint> is the C++-flavored equivalent) gives us
// uint8_t (unsigned, exactly 8 bits) for byte buffers. Lengths, status codes
// and flags are plain `int` / `unsigned int`, the same as the Linux and
// macOS headers, so one caller's code compiles against all three; `int` is
// 32 bits on every platform this ABI targets (Windows x64/ARM64, Linux,
// macOS), so bindings declare them as 32-bit integers. Windows' own type
// names (BYTE, DWORD, ...) intentionally do NOT appear anywhere in this file -
// the whole point of this header is to be usable from C, C#, Python, Java,
// Go, etc., none of which know what a DWORD is.
#include <stdint.h>

// __declspec(dllexport) / __declspec(dllimport) are MSVC-specific keywords
// that control whether a function's symbol is written into (export) or read
// from (import) a DLL's symbol table. The convention used here - define
// HKDFGUARD_API to dllexport while *building* the DLL, and to dllimport for
// anyone who *consumes* it - is the standard Windows way to share one header
// between the library's own .cpp files and its callers. HKDFGUARD_EXPORTS is
// defined only by this project's own build (see CMakeLists.txt); nobody
// #include-ing this header from outside the project defines it, so they
// automatically get the "import" branch.
#ifdef _WIN32
#  ifdef HKDFGUARD_EXPORTS
#    define HKDFGUARD_API __declspec(dllexport)
#  else
#    define HKDFGUARD_API __declspec(dllimport)
#  endif
#else
// Non-Windows platforms don't have dllexport/dllimport at all, so the macro
// just disappears (this branch exists only so the header doesn't hard-fail
// if some tool ever parses it on another OS; the library itself is
// Windows-only, see CMakeLists.txt).
#  define HKDFGUARD_API
#endif

// extern "C" tells the C++ compiler: "compile everything inside these braces
// using C linkage rules, not C++ ones." Without it, C++ would "mangle" the
// function names (encoding parameter types into the symbol name, e.g.
// hkdfguard_wrap_dek becomes something like ?hkdfguard_wrap_dek@@YAHPEBEH...)
// so that overloaded functions can coexist. A mangled name is compiler- and
// version-specific, so no other language's FFI (C#'s P/Invoke, Python's
// ctypes, Go's cgo, ...) could reliably call it. extern "C" pins the name to
// the plain, predictable string "hkdfguard_wrap_dek", which is what makes
// this a *stable C ABI*. __cplusplus is only defined when a C++ compiler is
// processing the file, so a plain C compiler (which has no notion of linkage
// specifications) skips this block entirely and just sees ordinary
// declarations.
#ifdef __cplusplus
extern "C" {
#endif

/*
 * hkdfguard-native-windows - Windows-native DEK wrapper.
 *
 * Wraps and unwraps a 32-byte Data Encryption Key (DEK) using a persistent,
 * machine-wide-scoped, non-exportable Key Encryption Key (KEK) - an
 * HMAC-SHA-256 key under payload version 2, the default, or a P-256 ECDH key
 * under version 1 (ClassicalMode 1) - held by the Microsoft Platform Crypto
 * Provider (TPM/vTPM) when available, or the Microsoft Software Key Storage
 * Provider otherwise. All Windows-specific
 * details (CNG/NCrypt handles, COM, provider selection) are fully contained
 * behind this ABI. No exception ever crosses this boundary; every function
 * returns one of the HKDFGUARD_* status codes below.
 */

// #define here creates a plain, untyped preprocessor macro: every later
// occurrence of the name HKDFGUARD_DEK_LEN in this file (and any file that
// #includes it) is textually replaced with 32 before the compiler proper
// ever runs. This is the traditional C way of naming a constant so it can
// also be used where the language requires a compile-time literal.
#define HKDFGUARD_DEK_LEN     32
/* Largest wrapped payload hkdfguard_wrap_dek / hkdfguard_generate_and_wrap_dek
 * / hkdfguard_rewrap_dek can produce - the same name as on Linux and macOS, so
 * a buffer of this size never needs a retry on any of them. On Windows every
 * payload is exactly this size (incl. a 32-byte salt, the DEK's 8-byte
 * dek_created_at and a 32-byte KEK fingerprint); the Linux and macOS values
 * differ, since a payload is only ever unwrapped on the host that wrapped it.
 * It was 132 before dek_created_at (ADR-0005): payloads made by those builds
 * fail with HKDFGUARD_ERR_PAYLOAD_MALFORMED and must be wrapped again. */
#define HKDFGUARD_WRAPPED_MAX_LEN 140

/* Longest secret hkdfguard_wrap_secret takes, in bytes, and the capacity
 * hkdfguard_unwrap_secret requires of its `out` buffer. */
#define HKDFGUARD_SECRET_MAX_LEN 256

/* Longest secret name, in bytes (excluding the NUL). */
#define HKDFGUARD_SECRET_NAME_MAX_LEN 64

/* Largest wrapped payload hkdfguard_wrap_secret can produce - the same name
 * as on Linux and macOS, with this platform's own value. Every secret is
 * padded to HKDFGUARD_SECRET_MAX_LEN before encryption, so a payload's size
 * never depends on the secret's length; on Windows every one is exactly this
 * size: a wrapped DEK's fields, with a 258-byte ciphertext (the secret's
 * 2-byte length and 256 bytes) in place of the 32-byte one. */
#define HKDFGUARD_SECRET_WRAPPED_MAX_LEN 366

// Status codes. HKDFGUARD_OK is 0 (following the common C convention that
// "0 means success"); every failure is a distinct *negative* number, so a
// caller can cheaply test "did this fail?" with `if (rc < 0)` without having
// to know the individual codes, while still being able to branch on the
// exact one if they care. The parentheses around the negative numbers, e.g.
// (-1), are just defensive style: they stop the macro from being
// misinterpreted if it's ever substituted next to another operator in a
// caller's expression, e.g. `x - HKDFGUARD_ERR_INVALID_ARGUMENT` — with no
// parens that would textually become `x - -1`.
//
// This table is shared, number for number, by all three implementations of
// this C ABI (hkdfguard-native-windows, -linux and -macos), so a caller - or
// a managed wrapper sitting above all three - can interpret a status code
// the same way on every platform. Every code is #define'd here, including
// ones only another platform returns (marked "not returned on Windows"), so
// portable code can name them without #ifdef'ing per platform. The numbers
// are grouped into bands, with gaps left reserved so each band can grow
// without renumbering anything:
//
//     0           success
//    -1 ..  -7    general: argument, buffer, provider, crypto, internal
//    -8 ..  -9    service name and machine policy
//   -10 .. -15    wrapped payload (malformed / auth failed / unsupported)
//   -16 .. -31    KEK (fingerprint, existence, access, integrity) and
//                 process hardening
//   -32 .. -63    hkdfguard_open_file's key-file checks, then reserved for
//                 future common codes
//   -64 .. -79    Windows-specific
//   -80 .. -95    Linux-specific (none defined yet)
//   -96 .. -111   macOS-specific
//  -112 .. -127   encrypt and decrypt (common to all platforms; -119..-127
//                 reserved)
//
// A code in a platform band is always a more precise *refinement* of one of
// the common codes above it (each one's comment names which). A caller that
// only wants portable handling may treat any code in a platform band exactly
// as the common code it refines - e.g. HKDFGUARD_ERR_WIN_GROUP_INVALID as
// HKDFGUARD_ERR_POLICY_INVALID.
#define HKDFGUARD_OK                              0
// ---- General (-1..-7) ----
#define HKDFGUARD_ERR_INVALID_ARGUMENT           (-1) /* null pointer, wrong dek length, bad path argument, etc. */
#define HKDFGUARD_ERR_BUFFER_TOO_SMALL           (-2) /* *out_len on input is too small for the result */
#define HKDFGUARD_ERR_PROVIDER_UNAVAILABLE       (-3) /* no key storage provider could be used at all; on Windows, payload version 2 is unavailable on this host: the TPM can't be used for it and KeyStoragePolicy, or an existing TPM KEK, rules out the software key store (event 2008 names the reason) */
#define HKDFGUARD_ERR_PROVIDER_ERROR             (-4) /* KEK provider/key open or create failed */
#define HKDFGUARD_ERR_CRYPTO_ERROR               (-5) /* a key derivation (SP 800-108 HMAC under version 2, ECDH/HKDF under version 1), AES or RNG operation failed (not an authentication failure) */
#define HKDFGUARD_ERR_INTERNAL_ERROR             (-6) /* unexpected internal failure */
/* -7 reserved */
// ---- Service name and policy (-8..-9) ----
#define HKDFGUARD_ERR_INVALID_SERVICE_NAME       (-8) /* service is null, empty, too long, not valid UTF-8, or contains a disallowed character */
#define HKDFGUARD_ERR_POLICY_INVALID             (-9) /* a machine policy value (HKLM\Software\Policies\HkdfGuard) is invalid */
// ---- Wrapped payload (-10..-15) ----
#define HKDFGUARD_ERR_PAYLOAD_MALFORMED         (-10) /* wrapped payload is not a valid payload: wrong length, nonzero reserved bytes, or unknown provider type or key id */
#define HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED       (-11) /* AES-GCM authentication tag verification failed */
#define HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED       (-12) /* wrapped payload's version (or suite) is not one this build understands */
#define HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED   (-13) /* wrapped payload is a version this build understands but this host's policy doesn't use (on Windows: version 1 while ClassicalMode is absent or 0, or version 2 while it is 1); refused before any key is opened */
/* -14..-15 reserved */
// ---- KEK and process (-16..-31) ----
#define HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH  (-16) /* payload's KEK fingerprint does not match the KEK it routes to */
#define HKDFGUARD_ERR_KEK_NOT_FOUND             (-17) /* no KEK is provisioned for this service (call hkdfguard_create_kek first) */
#define HKDFGUARD_ERR_KEK_ACCESS_DENIED         (-18) /* this KEK exists, but the calling account is not authorized to use it (or, for a new KEK, the process is not elevated) */
#define HKDFGUARD_ERR_KEK_INVALID               (-19) /* an existing KEK is unusable as found: on Windows, its ACL is missing, lacks SYSTEM/Administrators, or grants an over-broad principal; or, under payload version 2, it is not a non-exportable HMAC key of the expected kind */
#define HKDFGUARD_ERR_PROCESS_HARDENING_FAILED  (-20) /* hkdfguard_harden_process(_with_flags): a hardening step failed (steps already applied stay applied), or (with HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE) the process could not be closed to its own user */
/* -21..-31 reserved */
// ---- Key file, hkdfguard_open_file (-32..-40) ----
#define HKDFGUARD_ERR_FILE_NOT_FOUND            (-32) /* hkdfguard_open_file: the file (or a folder in its path) does not exist */
#define HKDFGUARD_ERR_FILE_ACCESS_DENIED        (-33) /* hkdfguard_open_file: the calling account may not read the file */
#define HKDFGUARD_ERR_FILE_IO                   (-34) /* hkdfguard_open_file: not a regular file, in use by a writer, or a read failed */
#define HKDFGUARD_ERR_FILE_TOO_SHORT            (-35) /* hkdfguard_open_file: file is shorter than HKDFGUARD_WRAPPED_MAX_LEN */
#define HKDFGUARD_ERR_FILE_TOO_LONG             (-36) /* hkdfguard_open_file: file is longer than HKDFGUARD_WRAPPED_MAX_LEN */
#define HKDFGUARD_ERR_FILE_PLAINTEXT_KEY        (-37) /* hkdfguard_open_file: file holds what looks like an unwrapped key - HKDFGUARD_DEK_LEN raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64 */
#define HKDFGUARD_ERR_FILE_MALFORMED            (-38) /* hkdfguard_open_file: file is the right size but its contents are not a valid WrappedDekV1 payload (including an unknown version) */
#define HKDFGUARD_ERR_FILE_UNTRUSTED            (-39) /* hkdfguard_open_file: path is, or passes through, a symbolic link, junction or other reparse point, uses an 8.3 short name, or is not on a local drive (UNC, mapped or SUBST drive, device); or is on removable or optical media; or the file or a folder above it is owned by, or lets, an untrusted account write or replace it - trusted are SYSTEM, Administrators and TrustedInstaller, plus the direct members of the deployer groups under the production security model or the calling account under the developer model (see hkdfguard_security_model); or a folder above it other than the drive root lets such an account create files or folders in it (C:\ProgramData, C:\Windows\Temp) or change its attributes, where a deployer group may only create entries; or, under the production model, the file's DACL is not protected */
#define HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS        (-40) /* hkdfguard_open_file: the key file's path is not under a folder the policy allows key files in (KeyRootPaths, HKLM\Software\Policies\HkdfGuard; default %SystemDrive%\HkdfGuardKeys): it was not opened */
/* -41..-63 reserved for future common codes */
// ---- Windows-specific (-64..-79) ----
#define HKDFGUARD_ERR_WIN_GROUP_INVALID         (-64) /* refines HKDFGUARD_ERR_POLICY_INVALID: a KeyUseGroups policy entry is unresolvable, not a group, not host-local, or over-broad */
// ---- Linux-specific (-80..-95): none defined yet ----
// ---- macOS-specific (-96..-111); each refines HKDFGUARD_ERR_PROVIDER_ERROR, none returned on Windows ----
#define HKDFGUARD_ERR_MAC_ACCESS_CONTROL_CREATION_FAILED  (-96) /* macOS: creating the KEK's keychain access-control object failed; not returned on Windows */
#define HKDFGUARD_ERR_MAC_KEY_GENERATION_FAILED           (-97) /* macOS: generating the KEK failed; not returned on Windows */
#define HKDFGUARD_ERR_MAC_KEYCHAIN_WRITE_FAILED           (-98) /* macOS: storing the KEK in the keychain failed; not returned on Windows */
#define HKDFGUARD_ERR_MAC_KEK_VERIFICATION_FAILED         (-99) /* macOS: verifying an existing KEK's properties failed; not returned on Windows */
#define HKDFGUARD_ERR_MAC_KEYCHAIN_READ_FAILED           (-100) /* macOS: reading the KEK from the keychain failed; not returned on Windows */
// ---- Encrypt and decrypt (-112..-127). Common to all platforms. See hkdfguard_encrypt at the end of this header. ----
#define HKDFGUARD_ERR_SESSION_SUSPENDED (-112)        /* the key file's cached keys are wiped: refreshes have failed; retry later */
#define HKDFGUARD_ERR_SESSION_LIMIT_REACHED (-113)    /* this process already holds the policy's maximum number of key files */
#define HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED (-114) /* this key has reached its encryption limit in this process and must be rotated; decryption still works */
#define HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED (-115)    /* `algorithm` is not an HKDFGUARD_AEAD_* value this build supports */
#define HKDFGUARD_ERR_CIPHERTEXT_MALFORMED (-116)     /* the value is not strict, padded, standard base64, or decodes to fewer than 28 bytes */
#define HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED (-117)   /* tag check failed: tampered, truncated, wrong AAD, wrong algorithm, or another DEK */
#define HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED (-118) /* key memory could not be locked, or put in isolated memory (secretmem / VBS enclave), and the policy requires it */
#define HKDFGUARD_ERR_KEY_ROTATION_REQUIRED (-119)    /* the DEK is older than the policy's PayloadEncryptMaxAgeSeconds: encrypt with a new DEK; decryption still works */
#define HKDFGUARD_ERR_PAYLOAD_EXPIRED (-120)          /* the DEK is older than the policy's PayloadMaxAgeSeconds (or dated in the future while a limit is set) and can't be used */
/* -121..-127 reserved. */

/* ---- Envelope delivery (-128..-143), common to all platforms ----
 * Reason codes of the `hkdfguard` command-line tool's signed, ML-KEM-
 * encrypted DEK delivery (`wrap --dek-envelope-*`, `delivery-key`,
 * `seal-dek`; docs/specs/dek-delivery-v1.md) and of its delivery of sealed
 * secrets (`protect --secret-envelope-*`;
 * docs/specs/secret-delivery-v1.md). NO FUNCTION IN THIS HEADER
 * RETURNS ANY OF THEM: envelope delivery is a feature of the tool, not of
 * the C ABI. They are defined here so that the tool's messages and the
 * audit records (the `reason` of event 2012) use one name and one number
 * on every platform. */
#define HKDFGUARD_ERR_DELIVERY_UNSUPPORTED (-128)        /* CLI reason code: no function returns it. This OS (Windows before 11 24H2 / Server 2025: no CNG ML-KEM or ML-DSA), or this host's ClassicalMode, cannot do envelope delivery */
#define HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND (-129)      /* CLI reason code: no function returns it. The service has no delivery key */
#define HKDFGUARD_ERR_ENVELOPE_MALFORMED (-130)          /* CLI reason code: no function returns it. Not an envelope this version understands */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE (-131)      /* CLI reason code: no function returns it. Sealed for another service */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY (-132) /* CLI reason code: no function returns it. Sealed to a key that is not this service's current or previous one */
#define HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED (-133)   /* CLI reason code: no function returns it. The signer is not pinned for this service */
#define HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID (-134)  /* CLI reason code: no function returns it. The signature does not verify */
#define HKDFGUARD_ERR_ENVELOPE_EXPIRED (-135)            /* CLI reason code: no function returns it. Past the sender's expiry, not yet valid, or older than the policy allows */
#define HKDFGUARD_ERR_ENVELOPE_REPLAYED (-136)           /* CLI reason code: no function returns it. Already accepted, or older than one already accepted */
#define HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED (-137)        /* CLI reason code: no function returns it. The DEK or secret failed AES-GCM authentication after decapsulation */
#define HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED (-138)    /* CLI reason code: no function returns it. A plaintext DEK or secret was refused by the RequireSignedDelivery or DeliveryRequireSignedSecrets policy */
#define HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET (-139)       /* CLI reason code: no function returns it. Sealed under another secret name */
/* -140..-143 reserved. */

/*
 * Reports whether a persistent KEK already exists for `service`, without
 * creating or modifying anything. Subject to the same setup latency floor
 * and serialization as hkdfguard_create_kek below; "exists" and "doesn't
 * exist" take the same time.
 *
 * service     - see hkdfguard_wrap_dek.
 * out_exists  - caller-owned output. On success, set to 1 if the KEK exists,
 *               0 otherwise.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code -
 * including HKDFGUARD_ERR_KEK_ACCESS_DENIED if a KEK is present but the
 * calling account cannot even open it to confirm that (existence could not
 * be determined, as opposed to *out_exists being a reliable 0).
 * *out_exists is left untouched on failure.
 */
HKDFGUARD_API int hkdfguard_kek_exists(
    const char* service,
    int* out_exists);

/* Length of a KEK fingerprint, as written by hkdfguard_kek_fingerprint. */
#define HKDFGUARD_KEK_FINGERPRINT_LEN 32

/*
 * Writes the fingerprint of the KEK `service` currently resolves to under
 * the KeyStoragePolicy - the KEK hkdfguard_wrap_dek would use - to `out`:
 * the same value embedded in every payload wrapped under it (payload bytes
 * 108..139; docs/specs/aead-sessions-v1-windows.md section 2). Under payload
 * version 2, the default, it is a fixed PRF output of the KEK (SP 800-108,
 * label "hkdfguard-kek-fingerprint-v1"); under version 1 it is SHA-256 of the
 * KEK's public key's raw X || Y coordinates (64 bytes, no 0x04 prefix).
 * Either way it identifies the KEK without revealing it: not a secret. Lets
 * an operator record which KEK a service uses after provisioning, and confirm
 * it before retiring it (hkdfguard.exe retire). Never creates a KEK, and is
 * not slowed by the setup floor: it opens the KEK exactly as
 * hkdfguard_wrap_dek does.
 *
 * Shared with the Linux and macOS builds (same name and signature; on
 * Windows the buffer contract is the one every function here follows). Their
 * fingerprints are computed differently, so the values are only ever
 * compared on the host that produced them.
 *
 * service - see hkdfguard_wrap_dek.
 * out     - caller-owned output buffer. May be NULL only if *out_len is 0, to
 *           probe the required size.
 * out_len - in: capacity of out, in bytes (negative returns
 *           HKDFGUARD_ERR_INVALID_ARGUMENT). out: on success
 *           HKDFGUARD_KEK_FINGERPRINT_LEN. On HKDFGUARD_ERR_BUFFER_TOO_SMALL,
 *           the required capacity (HKDFGUARD_KEK_FINGERPRINT_LEN), reported
 *           after the service name is checked, without reaching a provider.
 *           Left unchanged on every other failure.
 *
 * Returns HKDFGUARD_OK, or a negative HKDFGUARD_ERR_* code - notably
 * HKDFGUARD_ERR_KEK_NOT_FOUND if no KEK is provisioned for the service,
 * HKDFGUARD_ERR_KEK_ACCESS_DENIED if the calling account may not open it,
 * and, if a key exists under the service's name but fails the same property
 * checks hkdfguard_wrap_dek applies, HKDFGUARD_ERR_KEK_INVALID under payload
 * version 2 (not a non-exportable HMAC key of the expected kind) or
 * HKDFGUARD_ERR_PROVIDER_ERROR under version 1 (not a non-exportable P-256
 * ECDH key with the expected usage).
 */
HKDFGUARD_API int hkdfguard_kek_fingerprint(
    const char* service,
    uint8_t* out, int* out_len);

/*
 * Creates the persistent KEK for `service` if it does not already exist, or
 * verifies its properties if it does. Safe to call more than once for the
 * same service.
 *
 * Deliberately slow: this and hkdfguard_kek_exists are setup calls, meant
 * to run once per application startup. Each takes at least one second of
 * wall-clock time, whatever its outcome, and they run one at a time across
 * threads. The floor is the REG_DWORD value
 *
 *     HKLM\Software\Policies\HkdfGuard\SetupMinDelayMs
 *
 * in milliseconds: 1000 when absent, 0 disables it, at most 60000. A value
 * of the wrong type or above 60000 keeps the 1000 ms default. Do not call
 * them per request; call once at startup and then use hkdfguard_wrap_dek /
 * hkdfguard_unwrap_dek, which are not slowed. Argument errors (null
 * pointer, invalid service name) return immediately. After more than 10
 * setup calls in one process, event 2007 is logged once. This matches the
 * Linux build's startup_behavior.setup_min_delay_ms.
 *
 * Which principals may use (unwrap with) the KEK is machine policy, not a
 * caller choice. SYSTEM and BUILTIN\Administrators always receive full
 * control. Two optional local groups are honored if they exist - as groups
 * in this machine's own SAM - at the moment the KEK is created:
 * HkdfGuardAdmins receives full control and HkdfGuardUsers receives
 * key-use access. The MSI creates HkdfGuardUsers; HkdfGuardAdmins exists
 * only if an administrator creates it. In addition, every entry of the
 * REG_MULTI_SZ registry value
 *
 *     HKLM\Software\Policies\HkdfGuard\KeyUseGroups
 *
 * is granted key-use access when the KEK is created. An entry is either a
 * name of a group on this machine (e.g. "AppKeyUsers", "Cryptographic
 * Operators") or a SID string (e.g. "S-1-5-21-...-1234"); surrounding whitespace is ignored.
 * Each entry must resolve to a group - a user or computer account is
 * rejected - and must not be an over-broad principal: Everyone,
 * Authenticated Users, Users, Guests, Anonymous, NULL SID, Local account,
 * This Organization, OTHER ORGANIZATION, ALL SERVICES, LOCAL, CONSOLE
 * LOGON, TERMINAL SERVER USER, DIALUP, IUSR, IIS_IUSRS, the logon-type
 * groups INTERACTIVE, NETWORK, BATCH, SERVICE and REMOTE INTERACTIVE LOGON,
 * the authentication-package groups NTLM, SChannel, Digest and Cloud
 * Account Authentication, or a "Domain Users" group (S-1-5-21-...-513,
 * which this machine's SAM names "None").
 * It must also be host-local: a group in this machine's own SAM, or a
 * BUILTIN, NT AUTHORITY or NT SERVICE principal. This protection is host-specific, so domain
 * groups are rejected even on a domain-joined machine, whether written
 * domain-qualified or not. Any entry failing these checks fails the whole
 * call with HKDFGUARD_ERR_WIN_GROUP_INVALID before any key is created. A
 * missing or empty value grants no additional principals.
 *
 * The ACL is applied only when the KEK is first created. Changing the
 * policy afterwards does not alter an existing KEK's ACL; a later call for
 * an already-provisioned service verifies the key and returns HKDFGUARD_OK
 * without modifying access. That verification does check the existing ACL
 * against invariants that hold for every KEK this library creates,
 * independent of policy: it must be a real (non-NULL) DACL, it must include
 * SYSTEM and BUILTIN\Administrators, and it must grant nothing to an
 * over-broad principal (the same list rejected above). A key failing any of
 * these - most plausibly one pre-planted under this service's name, or one
 * whose ACL was later widened - fails the call with
 * HKDFGUARD_ERR_KEK_INVALID and is left exactly as found; it is never
 * modified, replaced or deleted.
 *
 * service - see hkdfguard_wrap_dek.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code -
 * notably HKDFGUARD_ERR_KEK_ACCESS_DENIED, which covers two distinct cases: the
 * service's KEK already exists but the calling account cannot even open it
 * to verify it, or the KEK does not exist yet and this process is not
 * elevated (creating a *new* machine-scoped KEK requires an elevated
 * process - opening/using an existing one does not; see the "Deployment
 * model" note in README.md).
 */
HKDFGUARD_API int hkdfguard_create_kek(
    const char* service);

/*
 * Wraps a 32-byte DEK into a self-contained, versioned payload of
 * HKDFGUARD_WRAPPED_MAX_LEN bytes, stamped with the time of this first wrap
 * (dek_created_at; docs/specs/aead-sessions-v1-windows.md section 3).
 *
 * The wrapping key is derived with the KEK's secret part for each payload's
 * random salt: under payload version 2, the default, as an SP 800-108 PRF
 * output keyed by the KEK; under version 1, from ECDH between the KEK's
 * private key and a point hashed from the salt. Either way only an account
 * authorized to use the KEK can create a payload that hkdfguard_unwrap_dek
 * accepts - nothing public about the KEK is enough. For a TPM-backed KEK
 * that makes every wrap a TPM operation (around 10 ms).
 *
 * service   - null-terminated UTF-8 string identifying which persistent KEK
 *             to use (e.g. an application or tenant name). Different service
 *             names get independent, non-interoperable KEKs. The same
 *             service name must be passed to hkdfguard_unwrap_dek to unwrap
 *             a payload produced with it; the service name itself is not
 *             recorded in the wrapped payload. Must be non-null, non-empty,
 *             and at most 128 bytes (excluding the null terminator), and may
 *             only contain ASCII letters, digits, and '.', may not start with
 *             '.' and may not contain ".."; anything else
 *             (including NULL) fails with HKDFGUARD_ERR_INVALID_SERVICE_NAME,
 *             on this and every other function taking `service`.
 *             Case-insensitive: normalized to lowercase internally, so
 *             "MyApp" and "myapp" identify the same KEK and may
 *             be used interchangeably across hkdfguard_create_kek/
 *             hkdfguard_kek_exists/hkdfguard_wrap_dek/
 *             hkdfguard_unwrap_dek calls for the same logical service.
 *             hkdfguard_create_kek must have already provisioned this
 *             service's KEK; this function never creates one.
 * dek       - pointer to exactly HKDFGUARD_DEK_LEN bytes of plaintext DEK.
 * dek_len   - must equal HKDFGUARD_DEK_LEN.
 * out       - caller-owned output buffer. May be NULL only if *out_len is
 *             0, to probe the required size; a NULL `out` with a positive
 *             *out_len returns HKDFGUARD_ERR_INVALID_ARGUMENT.
 * out_len   - in: capacity of out, in bytes. Negative returns
 *             HKDFGUARD_ERR_INVALID_ARGUMENT.
 *             out: on success, the number of bytes written (always
 *             HKDFGUARD_WRAPPED_MAX_LEN). On HKDFGUARD_ERR_BUFFER_TOO_SMALL,
 *             the required capacity (HKDFGUARD_WRAPPED_MAX_LEN), answered
 *             at once without reaching a provider - after the service name
 *             is checked, so an invalid one is reported first. Left
 *             unchanged on every other failure. The same contract as the
 *             Linux and macOS builds.
 *
 * The payload records when the DEK was first wrapped (dek_created_at: the
 * wall clock, in seconds since the Unix epoch, inside the payload's
 * authenticated header), which the policy's age limits measure. No argument
 * supplies it: the library can't know a plaintext DEK's real age, so every
 * wrap stamps "now". Only hkdfguard_rewrap_dek carries an older one forward.
 * A clock before 2026-01-01 fails the wrap with HKDFGUARD_ERR_INTERNAL_ERROR
 * ("the host's clock is not set"), and nothing is written.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code -
 * notably HKDFGUARD_ERR_KEK_NOT_FOUND if hkdfguard_create_kek has not yet
 * provisioned this service's KEK, or HKDFGUARD_ERR_KEK_ACCESS_DENIED if it has
 * but the calling account is not authorized to use it (see
 * hkdfguard_create_kek's KeyUseGroups policy). On failure, no partial
 * output is left in the caller's buffer.
*/

HKDFGUARD_API int hkdfguard_wrap_dek(
    const char* service,
    const uint8_t* dek, int dek_len,
    uint8_t* out, int* out_len);

/*
 * Unwraps a payload produced by hkdfguard_wrap_dek back into a 32-byte DEK.
 *
 * service     - must be the same service name passed to hkdfguard_wrap_dek
 *               when this payload was produced; see hkdfguard_wrap_dek.
 * wrapped     - pointer to the wrapped payload.
 * wrapped_len - length of the wrapped payload in bytes.
 * out         - caller-owned output buffer. May be NULL only if *out_len
 *               is 0, to probe the required size.
 * out_len     - in: capacity of out, in bytes (must be >= HKDFGUARD_DEK_LEN;
 *               negative returns HKDFGUARD_ERR_INVALID_ARGUMENT).
 *               out: on success, the number of plaintext bytes written
 *               (always HKDFGUARD_DEK_LEN). On
 *               HKDFGUARD_ERR_BUFFER_TOO_SMALL, the required capacity
 *               (HKDFGUARD_DEK_LEN), reported after the service name is
 *               checked but before the payload is even parsed - no
 *               provider is reached. Left unchanged on every other failure.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code -
 * HKDFGUARD_ERR_INVALID_ARGUMENT for a null `wrapped` or `out_len`, a
 * negative `wrapped_len`, or an `out` that overlaps a 140-byte `wrapped`
 * (checked after the capacity; any other `wrapped_len` is
 * HKDFGUARD_ERR_PAYLOAD_MALFORMED instead). `out` is zeroed like on every
 * other failure, so an overlapping part of `wrapped` is zeroed too.
 * `wrapped` is read once, into the library's own copy, before it is
 * parsed.
 * HKDFGUARD_ERR_PAYLOAD_MALFORMED means a structurally invalid payload
 * (wrong length, nonzero reserved bytes, unknown provider type or KeyId).
 * The salt has no structure: a changed salt yields a different wrapping
 * key, so it surfaces as HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED.
 * HKDFGUARD_ERR_PAYLOAD_UNSUPPORTED means the payload's version byte is not
 * one this build understands. HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH
 * means the payload is well-formed but was wrapped under a different KEK
 * than the one this service currently routes to (its embedded KEK
 * fingerprint doesn't match) - detected before any key derivation or decryption is
 * attempted, and distinct from HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED, which now
 * indicates tampering with a payload that *does* belong to this KEK.
 * HKDFGUARD_ERR_KEK_NOT_FOUND and HKDFGUARD_ERR_KEK_ACCESS_DENIED are as
 * described on hkdfguard_wrap_dek.
 * HKDFGUARD_ERR_PAYLOAD_EXPIRED means the payload authenticated, but its DEK
 * is older than the policy's PayloadMaxAgeSeconds, or is dated more than 300
 * seconds ahead of this host's clock while either age limit is set
 * (HKLM\Software\Policies\HkdfGuard; absent, the default, means no limit).
 * PayloadEncryptMaxAgeSeconds is never applied here: the library can't know
 * what the caller does with the DEK, so a caller that encrypts with an
 * unwrapped DEK enforces that limit itself (hkdfguard_encrypt does).
 * HKDFGUARD_ERR_POLICY_INVALID also covers either age value being present
 * but invalid.
 * On any failure (including authentication failure), the output buffer is
 * zeroed before returning; no plaintext is left behind.
 */
HKDFGUARD_API int hkdfguard_unwrap_dek(
    const char* service,
    const uint8_t* wrapped, int wrapped_len,
    uint8_t* out, int* out_len);

/*
 * Wraps a secret - a password, such as a certificate's or a vault's - of
 * 1..=256 bytes under the persistent KEK identified by `service`, bound to
 * the secret name `secret_name`.
 *
 * The wrapping key is derived under a label of the secret's own,
 * "hkdfguard-secret-v1/" followed by `secret_name`, instead of the DEK
 * functions' "hkdfguard-wrap-v1". So the payload opens only through
 * hkdfguard_unwrap_secret with the same `service` and the same
 * `secret_name`: never through hkdfguard_unwrap_dek, and never as a secret
 * of another name. The name is not stored in the payload; supply it again to
 * unwrap.
 *
 * service      - see hkdfguard_wrap_dek.
 * secret_name  - NUL-terminated, 1..=HKDFGUARD_SECRET_NAME_MAX_LEN bytes of
 *                lowercase ASCII letters, digits, '.', '_' and '-' - e.g.
 *                "vault.password", "ssl.certificate". Not normalized:
 *                anything else, uppercase included, returns
 *                HKDFGUARD_ERR_INVALID_ARGUMENT.
 * secret       - pointer to `secret_len` bytes to wrap. Binary-safe; a
 *                password needs no NUL terminator. Zero it yourself once you
 *                are done with it: this function doesn't change it.
 * secret_len   - 1..=HKDFGUARD_SECRET_MAX_LEN; anything else returns
 *                HKDFGUARD_ERR_INVALID_ARGUMENT.
 * out, out_len - as for hkdfguard_wrap_dek, with
 *                HKDFGUARD_SECRET_WRAPPED_MAX_LEN as the capacity that
 *                always fits (and the one a too-small capacity is answered
 *                with, without reaching a provider).
 *
 * The payload records when it was wrapped, as a wrapped DEK does, but no age
 * limit is ever applied to a secret. Writes event 1002, with the secret's
 * name, on success.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code -
 * those of hkdfguard_wrap_dek.
 */
HKDFGUARD_API int hkdfguard_wrap_secret(
    const char* service,
    const char* secret_name,
    const uint8_t* secret, int secret_len,
    uint8_t* out, int* out_len);

/*
 * Unwraps a payload produced by hkdfguard_wrap_secret for the same `service`
 * and `secret_name`, recovering the secret.
 *
 * Errors are those of hkdfguard_unwrap_dek, HKDFGUARD_ERR_PAYLOAD_EXPIRED
 * excepted: the policy's age limits are for DEKs. A `secret_name` (or
 * `service`) other than the one used to wrap returns
 * HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED, indistinguishable from tampering; a
 * payload from hkdfguard_wrap_dek returns HKDFGUARD_ERR_PAYLOAD_MALFORMED.
 *
 * service, secret_name - as for hkdfguard_wrap_secret.
 * wrapped     - pointer to the wrapped payload bytes. Read once, into the
 *               library's own copy, before it is parsed.
 * wrapped_len - length of `wrapped` in bytes. Anything but
 *               HKDFGUARD_SECRET_WRAPPED_MAX_LEN returns
 *               HKDFGUARD_ERR_PAYLOAD_MALFORMED before any of it is parsed.
 * out         - buffer to receive the secret. NOT NUL-terminated: use
 *               *out_len. May be the same buffer as `wrapped`.
 * out_len     - in: capacity of `out`, which must be at least
 *               HKDFGUARD_SECRET_MAX_LEN (256) - the secret's length isn't
 *               known until it is decrypted. A smaller capacity returns
 *               HKDFGUARD_ERR_BUFFER_TOO_SMALL with *out_len set to
 *               HKDFGUARD_SECRET_MAX_LEN, before any provider is reached.
 *               out: on HKDFGUARD_OK, the secret's length. Left unchanged on
 *               every other failure.
 *
 * On ANY non-OK return, every byte of the caller's originally-declared `out`
 * capacity is zeroed, exactly as for hkdfguard_unwrap_dek. Zero the secret
 * yourself once you are done with it.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code.
 */
HKDFGUARD_API int hkdfguard_unwrap_secret(
    const char* service,
    const char* secret_name,
    const uint8_t* wrapped, int wrapped_len,
    uint8_t* out, int* out_len);

/*
 * Generates a fresh random 32-byte DEK and wraps it, in one call; the
 * plaintext DEK never leaves the library. `service`, `out` and `out_len`
 * behave exactly as on hkdfguard_wrap_dek, including the required capacity
 * reported on HKDFGUARD_ERR_BUFFER_TOO_SMALL.
 */
HKDFGUARD_API int hkdfguard_generate_and_wrap_dek(
    const char* service,
    uint8_t* out, int* out_len);

/* Values of hkdfguard_security_model's *out_model. */
#define HKDFGUARD_SECURITY_MODEL_PRODUCTION 0
#define HKDFGUARD_SECURITY_MODEL_DEVELOPER  1

/*
 * Reports this machine's security model and whether this process may
 * persist key files under it. Windows-only; not in the Linux or macOS
 * builds.
 *
 * The model is the REG_DWORD value
 *
 *     HKLM\Software\Policies\HkdfGuard\SecurityModel
 *
 * absent or 0: HKDFGUARD_SECURITY_MODEL_PRODUCTION (the default - this is a
 * production install unless an administrator says otherwise); 1:
 * HKDFGUARD_SECURITY_MODEL_DEVELOPER; anything else fails every call that
 * depends on it with HKDFGUARD_ERR_POLICY_INVALID. It decides whose key
 * files hkdfguard_open_file trusts (see there):
 *
 *   Production: SYSTEM, Administrators, TrustedInstaller, and the deployer
 *     groups - the local group HkdfGuardDeployers (the MSI creates it) and
 *     each entry of the REG_MULTI_SZ value
 *     HKLM\Software\Policies\HkdfGuard\DeployerGroups (vetted like
 *     KeyUseGroups) - and their direct members. The calling account is
 *     trusted only if it is such a member, so an application that unwraps,
 *     and wraps ephemeral keys in memory, cannot persist a key file its own
 *     service would accept.
 *   Developer: SYSTEM, Administrators, TrustedInstaller and the calling
 *     account itself.
 *
 * Wrapping and unwrapping are the same in both models: any account with
 * key use on the KEK may do either, in memory.
 *
 * out_model               - receives HKDFGUARD_SECURITY_MODEL_*.
 * out_may_write_key_files - receives 1 if a key file written by this
 *                           process (owned by its token's default owner:
 *                           its user, or Administrators when elevated)
 *                           would be trusted under that model, else 0.
 *
 * Returns HKDFGUARD_OK; HKDFGUARD_ERR_INVALID_ARGUMENT for a NULL pointer;
 * HKDFGUARD_ERR_POLICY_INVALID for an invalid SecurityModel value; or
 * HKDFGUARD_ERR_WIN_GROUP_INVALID for a DeployerGroups entry that isn't a
 * host-local, non-over-broad group (or whose members can't be read). Both
 * outputs are left unchanged on failure.
 */
HKDFGUARD_API int hkdfguard_security_model(
    int* out_model,
    int* out_may_write_key_files);

/*
 * How far hkdfguard_open_file, under this machine's security model (see
 * hkdfguard_security_model), trusts the account or group `sid` - a SID
 * string such as "S-1-5-32-544" - with key files and their folders. Lets a
 * tool that prepares or writes key files check a folder against the exact
 * rule the library reads by. Windows-only.
 *
 * Returns HKDFGUARD_OK with *out_trusted set to:
 *   HKDFGUARD_KEY_FILE_PRINCIPAL_TRUSTED (1): may own a key file or a
 *     folder above one, and hold rights that could change, replace or
 *     create entries in them;
 *   HKDFGUARD_KEY_FILE_PRINCIPAL_CREATE_ONLY (2): may only create files and
 *     folders in a folder below the drive root. A deployer group under the
 *     production model: a group's rights reach the members of every group
 *     nested in it, so it may not own, write, delete, rename or
 *     re-permission a key file or a folder above one;
 *   HKDFGUARD_KEY_FILE_PRINCIPAL_UNTRUSTED (0): none of these.
 * HKDFGUARD_ERR_INVALID_ARGUMENT for a NULL pointer or a string that isn't a
 * SID in "S-1-..." form (SDDL aliases such as "BA" are refused); or
 * HKDFGUARD_ERR_POLICY_INVALID / HKDFGUARD_ERR_WIN_GROUP_INVALID as
 * hkdfguard_security_model. *out_trusted is left unchanged on failure.
 */
#define HKDFGUARD_KEY_FILE_PRINCIPAL_UNTRUSTED   0
#define HKDFGUARD_KEY_FILE_PRINCIPAL_TRUSTED     1
#define HKDFGUARD_KEY_FILE_PRINCIPAL_CREATE_ONLY 2

HKDFGUARD_API int hkdfguard_key_file_principal_trusted(
    const char* sid,
    int* out_trusted);

/*
 * Reads a wrapped-key file (e.g. one written by hkdfguard.exe
 * wrap) and returns its WRAPPED DEK bytes in `out`, exactly as stored on
 * disk. Reads exactly HKDFGUARD_WRAPPED_MAX_LEN bytes and checks they are a
 * well-formed WrappedDekV1 payload. This call never unwraps: nothing is
 * decrypted, no KEK is opened, and the calling account needs no access to
 * any KEK - only read access to the file. Unwrapping is a separate, later
 * step (hkdfguard_unwrap_dek on the returned bytes), typically by other
 * code.
 *
 * path    - null-terminated UTF-8 path to the file: absolute, or relative to
 *           the process's current directory. The same rules as the CLI's
 *           --key-file-path apply, and fail with
 *           HKDFGUARD_ERR_FILE_UNTRUSTED: it must be a real file on a
 *           local drive ("C:\..."), reached through real directories. A
 *           symbolic link, junction, volume mount point or other reparse
 *           point at the path or anywhere above it is refused, never
 *           followed - so a link planted in the key folder cannot redirect
 *           a privileged reader to some other file. A path that spells any
 *           folder or the file with its 8.3 short name ("PROGRA~1") is
 *           refused too, rather than expanded; a genuine long name that
 *           merely contains "~" is fine. (Files on volumes with
 *           Data Deduplication enabled, and cloud placeholder files, are
 *           reparse points too and are refused for the same reason.) UNC
 *           paths, mapped and SUBST drives, and device paths (\\.\pipe\...,
 *           NUL) are refused before anything is opened, so this process
 *           never connects or authenticates to a server named in a path.
 *           Must also name a regular file: directories are refused. Opened
 *           read-only, sharing read access only, so a file that another
 *           process has open for writing is refused rather than read
 *           mid-write.
 *           The file, and every folder above it up to the drive root,
 *           must be owned by SYSTEM, BUILTIN\Administrators,
 *           TrustedInstaller or - by security model, see
 *           hkdfguard_security_model - a direct member of a deployer group
 *           (production, the default) or the account this process runs as
 *           (developer). A group is never accepted as an owner: Windows
 *           grants a group's rights to the members of every group nested in
 *           it. Under production a deployer group may hold one right, to
 *           create files and folders in a folder below the drive root. And
 *           the file and its folders
 *           must grant no other account the right to change it: on the
 *           file, write, append, write attributes or extended attributes,
 *           delete, change permissions or take ownership; on a folder,
 *           delete entries in it, delete the folder itself, change its
 *           permissions or take ownership.
 *           Every folder below the drive root - the file's own folder and
 *           each one above it, but not the drive root itself - must also
 *           grant no other account the right to create entries in it
 *           ("create files / write data" or "create folders / append
 *           data"), as the Linux build refuses any directory writable by
 *           group or others, sticky or not. So C:\ProgramData and
 *           C:\Windows\Temp, which let Users create entries, and any folder
 *           under them, are refused, and so is a folder created under
 *           C:\ProgramData with its default, inherited permissions. The
 *           drive root is exempt from the create rule only: a default
 *           C:\ lets Authenticated Users create folders in it, which cannot
 *           displace a folder already there, and the folders below it are
 *           judged themselves. A key file directly in the drive root is
 *           judged by the drive-root rule.
 *           Otherwise HKDFGUARD_ERR_FILE_UNTRUSTED: reading a wrapped DEK
 *           gains nothing, but anyone able to replace it, and to wrap
 *           under the service's KEK, could plant a DEK they know. A folder
 *           created directly under C:\ inherits "Authenticated Users:
 *           Modify" and fails this until its inherited permissions are
 *           removed (icacls <folder> /inheritance:r plus explicit grants -
 *           see docs/admin-guide.md, "Where to keep key files").
 *           Read access for other accounts is never a reason to refuse:
 *           the file is ciphertext.
 *           And it must be beneath a folder the machine policy allows key
 *           files in: HKLM\Software\Policies\HkdfGuard\KeyRootPaths, a
 *           REG_MULTI_SZ of folders, by default %SystemDrive%\HkdfGuardKeys
 *           alone (Linux: key_files.roots). Compared folder by folder,
 *           case-insensitively, as written; a root itself is not a key file.
 *           HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS otherwise, decided before the
 *           file is opened, after the folder checks above (a folder others
 *           could change is still HKDFGUARD_ERR_FILE_UNTRUSTED) and the
 *           missing-file check (HKDFGUARD_ERR_FILE_NOT_FOUND); audited as
 *           event 2003. An invalid KeyRootPaths is
 *           HKDFGUARD_ERR_POLICY_INVALID.
 * out     - caller-owned output buffer. May be NULL only if *out_len is
 *           0, to probe the required size.
 * out_len - in: capacity of out, in bytes (must be >= HKDFGUARD_WRAPPED_MAX_LEN;
 *           negative returns HKDFGUARD_ERR_INVALID_ARGUMENT).
 *           out: on success, the number of bytes read (always
 *           HKDFGUARD_WRAPPED_MAX_LEN). On HKDFGUARD_ERR_BUFFER_TOO_SMALL, the
 *           required capacity (HKDFGUARD_WRAPPED_MAX_LEN), answered after
 *           `path` is checked but without opening the file. Left unchanged
 *           on every other failure - the same contract as
 *           hkdfguard_wrap_dek and hkdfguard_unwrap_dek, and as the Linux
 *           and macOS builds.
 *
 * The file's size is checked before any of it is read:
 *   HKDFGUARD_ERR_FILE_PLAINTEXT_KEY - exactly HKDFGUARD_DEK_LEN (32) bytes:
 *       the size of an *unwrapped* DEK, so most likely a plaintext key
 *       written to disk by mistake. Treat it as a key exposure. The file's
 *       contents are never read, so the possible key never enters this
 *       process. Also returned for 32 raw bytes followed by one line
 *       ending (LF or CRLF: 33 bytes ending 0x0A, or 34 ending 0x0D 0x0A),
 *       and for a DEK written as text: 64 hex digits
 *       (either case) or base64 (standard or URL-safe, with or without its
 *       '=' padding), with any leading or trailing whitespace. To tell, a
 *       file of 96 bytes or fewer is read into a buffer that is wiped
 *       afterwards; none of it is returned.
 *   HKDFGUARD_ERR_FILE_TOO_SHORT - any other size below HKDFGUARD_WRAPPED_MAX_LEN,
 *       including an empty file.
 *   HKDFGUARD_ERR_FILE_TOO_LONG - more than HKDFGUARD_WRAPPED_MAX_LEN bytes.
 * A file of exactly HKDFGUARD_WRAPPED_MAX_LEN bytes is then read and validated
 * as hkdfguard_unwrap_dek would before touching a KEK - version, provider
 * type, reserved bytes and KeyId (the salt has no structure to check) -
 * failing with HKDFGUARD_ERR_FILE_MALFORMED otherwise. That includes an
 * unrecognized version: this call reports the *file* as malformed rather
 * than returning the payload codes (HKDFGUARD_ERR_PAYLOAD_MALFORMED /
 * _UNSUPPORTED) hkdfguard_unwrap_dek would, matching the Linux and macOS
 * builds. HKDFGUARD_ERR_FILE_NOT_FOUND, HKDFGUARD_ERR_FILE_ACCESS_DENIED
 * and HKDFGUARD_ERR_FILE_IO report why the file couldn't be opened or read.
 *
 * Returns HKDFGUARD_OK on success, or a negative HKDFGUARD_ERR_* code -
 * HKDFGUARD_ERR_INVALID_ARGUMENT for a null `path` or `out_len`, a negative
 * capacity, a NULL `out` with a positive capacity, or a path that is
 * empty, not valid UTF-8, or longer than Windows allows (32,767
 * characters). On any failure, the output buffer is zeroed before
 * returning (unless `out_len` is NULL: then nothing is written).
 */
HKDFGUARD_API int hkdfguard_open_file(
    const char* path,
    uint8_t* out, int* out_len);

/*
 * hkdfguard_open_file, for a file holding a payload from
 * hkdfguard_wrap_secret - as `hkdfguard protect --key-file-path` writes.
 * Reading it never unwraps it: pass the bytes to hkdfguard_unwrap_secret.
 *
 * The same path, ownership, permission, folder and KeyRootPaths checks as
 * hkdfguard_open_file, and the same status codes, with these differences:
 *   - sizes: HKDFGUARD_SECRET_WRAPPED_MAX_LEN is the capacity that always
 *     fits, and the one a too-small capacity is answered with; the file must
 *     be exactly that size;
 *   - no HKDFGUARD_ERR_FILE_PLAINTEXT_KEY: a secret has no fixed form to
 *     recognize. A secret saved unwrapped is shorter than any secret
 *     payload, so it is HKDFGUARD_ERR_FILE_TOO_SHORT; if that is what the
 *     file holds, treat the secret as exposed;
 *   - a wrapped DEK's file is HKDFGUARD_ERR_FILE_TOO_SHORT here, and a
 *     secret's file is HKDFGUARD_ERR_FILE_TOO_LONG for hkdfguard_open_file.
 */
HKDFGUARD_API int hkdfguard_open_secret_file(
    const char* path,
    uint8_t* out, int* out_len);

/*
 * Hardens the calling process against disclosure of its memory - where DEKs
 * and wrapping keys live while a call is in progress. The Windows
 * counterpart of the Linux build's function of the same name (which turns
 * off core dumps and ptrace attach). Opt-in: the library never calls this
 * itself, since it changes process-wide state the host owns. Call it once,
 * early - before handling any key material, and ideally before starting
 * worker threads (see below).
 *
 * It does three things:
 *   1. Windows Error Reporting leaves the heap out of any crash report it
 *      collects for this process (WerSetFlags NOHEAP).
 *   2. The process object's DACL is replaced: only SYSTEM may read or write
 *      its memory, inject threads, duplicate its handles, or change its
 *      security. The account it runs as - from any of its processes - keeps
 *      only query, synchronize and terminate access, so tools can still list
 *      it, wait on it and stop it, but cannot dump it (Task Manager's "Create
 *      dump file", procdump, MiniDumpWriteDump) or attach a debugger.
 *   3. Every thread that exists at the time of the call is restricted the
 *      same way, so its registers can't be read or its execution redirected.
 *
 * Limits - this is a same-user barrier, not a boundary against
 * administrators:
 *   - Administrators holding SeDebugPrivilege, SYSTEM, and kernel code
 *     bypass a DACL entirely.
 *   - Threads created after the call keep the default thread DACL, so
 *     the same user can read their registers and redirect their execution.
 *     Redirecting a thread is running code in this process, so through
 *     such a thread the process's memory, keys included, is exposed too:
 *     the process DACL does not hold against it. The threads that refresh
 *     this library's encrypt/decrypt sessions start later too. Call again
 *     after starting threads to cover those running then, or pass
 *     HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE (below), which covers
 *     them for good.
 *   - Handles to the process or its threads opened *before* the call keep
 *     the access they were opened with.
 *   - Memory paged to the page file, or written to hiberfil.sys, is outside
 *     the process's control; so are full dumps configured machine-wide by an
 *     administrator (WER LocalDumps, kernel dumps).
 *
 *   - A GUI process can still have code injected by a same-user process
 *     on the same desktop through window hooks (SetWindowsHookEx); no
 *     process or thread DACL covers that. Host key-handling code in a
 *     process without windows (a service or console process).
 *
 * Idempotent: safe to call more than once.
 *
 * Same as hkdfguard_harden_process_with_flags(0).
 *
 * Returns HKDFGUARD_OK, or HKDFGUARD_ERR_PROCESS_HARDENING_FAILED if any
 * step failed. Steps applied before the failure stay applied - there is no
 * rollback.
 */
HKDFGUARD_API int hkdfguard_harden_process(void);

/*
 * Flags for hkdfguard_harden_process_with_flags. Shared by every platform:
 * a flag has the same bit everywhere, and every platform accepts every
 * flag defined here.
 *
 * HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE: fail with
 *     HKDFGUARD_ERR_PROCESS_HARDENING_FAILED unless no other process of the
 *     same user can attach a debugger to, or inject code into, this
 *     process.
 *       macOS: that depends on the host executable's code signature, which
 *         the library can only check.
 *       Linux: PR_SET_DUMPABLE already guarantees it; the flag also fails
 *         if a debugger is already attached.
 *       Windows: the three steps above leave threads created after the
 *         call open (see "Limits"), so this flag adds two more, applied
 *         first:
 *           4. The process token's default DACL - which every unnamed
 *              object the process creates from then on receives, threads
 *              included - is replaced: SYSTEM keeps every right, and the
 *              account only SYNCHRONIZE and READ_CONTROL. Later threads
 *              are then as closed as existing ones.
 *           5. The process token's own DACL is replaced so the account may
 *              only query and duplicate it (the TPM key store duplicates its
 *              own token) - otherwise a same-user process could open the
 *              token and put the old default DACL back.
 *         The cost is the reason it's a flag: everything the process
 *         creates afterwards without an explicit security descriptor -
 *         child processes, named pipes, named events and other named
 *         objects - is closed to its own user too. A same-user client can't
 *         connect to a pipe it created with a NULL security descriptor, and
 *         a child process can't be stopped by Task Manager (its creator's
 *         handle still works). Use it in a service or console process that
 *         doesn't share objects with other processes by name. Window
 *         hooks into a GUI process stay outside it (see "Limits").
 */
#define HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE 0x1u

/*
 * hkdfguard_harden_process, with `flags` - a bitwise OR of
 * HKDFGUARD_HARDEN_* flags, or 0 - choosing how strict it is. Idempotent
 * in either mode, and a call without the flag after one with it leaves the
 * stricter state in place.
 *
 * Returns HKDFGUARD_OK; HKDFGUARD_ERR_INVALID_ARGUMENT if `flags` has a
 * bit this library doesn't know (checked before anything is changed, so a
 * newer flag is never silently ignored); or
 * HKDFGUARD_ERR_PROCESS_HARDENING_FAILED.
 */
HKDFGUARD_API int hkdfguard_harden_process_with_flags(unsigned int flags);

/* ======================================================================
 * Encrypt and decrypt (spec: docs/specs/aead-sessions-v1.md; ADR-0003)
 *
 * hkdfguard_encrypt and hkdfguard_decrypt encrypt and decrypt caller data
 * with the DEK in a key file. The first call for a (service, key file
 * path) pair reads the key file with every check hkdfguard_open_file
 * makes, reveals its DEK as hkdfguard_unwrap_dek would -- the same
 * provider walk, KEK fingerprint check and policy rules -- into locked,
 * dump-excluded (WerRegisterExcludedMemoryBlock), guard-paged memory, and
 * keeps it there. Later calls with the same pair reuse it without reading
 * the file or reaching a provider. The DEK never crosses this ABI, and the
 * KEK never leaves its provider.
 *
 * The library holds that cached DEK (a "session") on its own: there is no
 * handle, and nothing to open or close. Its behaviour is set by machine
 * policy values under HKLM\Software\Policies\HkdfGuard:
 *   - every SessionRefreshSeconds (default 60) a threadpool callback
 *     re-reads the key file and re-reveals the DEK, re-checking the KEK
 *     and the policy;
 *   - after SessionMaxRefreshFailures (default 3) consecutive failures, the
 *     keys are wiped and calls return HKDFGUARD_ERR_SESSION_SUSPENDED until
 *     a refresh succeeds. Independently of the refresher, a call finds a
 *     session whose last successful reveal is older than
 *     SessionRefreshSeconds * (SessionMaxRefreshFailures + 1) on the
 *     boot clock (GetTickCount64, which counts sleep and hibernation)
 *     suspended, so a starved threadpool or a sleeping machine
 *     never extends a key's life;
 *   - a key file whose contents or file ID change ends the session; the
 *     next call reveals the new DEK;
 *   - a session unused for SessionIdleSeconds (default 900) is wiped; the
 *     next call reveals it again;
 *   - a process holds at most SessionMaxSessions (default 8) of them.
 * A session is identified by the caller's identity (the token's logon
 * session, user SID, integrity level, and whether it is restricted or an
 * AppContainer -- the thread's impersonation token if it has one, else
 * the process token), the service and the path exactly as passed: two
 * spellings of one file are two sessions, so use one spelling. A relative
 * path is also identified by the current directory (its volume and file
 * ID) and resolved against it once: after SetCurrentDirectory the same
 * spelling opens another session, and an open session keeps reading the
 * file it was opened on. A drive-relative path ("Q:app.key") must name
 * the current directory's drive, or HKDFGUARD_ERR_INVALID_ARGUMENT. A call
 * made while impersonating another client never uses another identity's
 * session: it opens its own, with every check made for it. The refresher
 * impersonates the token that opened the session, so a revoked KEK grant
 * suspends only that identity's session. A token that can't be
 * duplicated for impersonation (an identification-level token) can't
 * open a session: HKDFGUARD_ERR_KEK_ACCESS_DENIED.
 *
 * Once a process has encrypted or decrypted, the library's own threadpool
 * callbacks run its code, so the first session pins the DLL in the
 * process: FreeLibrary never unloads it after that.
 *
 * Values are bare base64 (the standard alphabet, padded, as .NET's
 * Convert.ToBase64String writes it) of nonce(12) | ciphertext | tag(16),
 * the format the .NET, Go, Java, Node and Python ports write inside
 * "enc::v<n>::<base64>". The enc::v<n>:: prefix is the caller's: it is
 * never written, and never accepted. Nothing in a value records which
 * algorithm made it, so both calls name it:
 *   HKDFGUARD_AEAD_AES_256_GCM        keyed by the DEK itself: exactly the
 *                                     ports' format, both ways;
 *   HKDFGUARD_AEAD_CHACHA20_POLY1305  keyed by a subkey derived from the
 *                                     DEK. Needs CNG's ChaCha20-Poly1305
 *                                     provider (not on Windows 10);
 *                                     without it, the call returns
 *                                     HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED.
 * A value decrypted under the wrong algorithm fails authentication.
 *
 * Buffer conventions, shared by both calls (as unwrap's):
 *   - `out_len` is in/out: in, the capacity of `out` (negative is
 *     HKDFGUARD_ERR_INVALID_ARGUMENT); on HKDFGUARD_ERR_BUFFER_TOO_SMALL,
 *     the exact capacity needed. Sizes depend only on the arguments, so a
 *     size probe (`out` NULL, capacity 0) never reads the key file.
 *   - `out` may be NULL only with a capacity of 0. Every other pointer may
 *     be NULL only when its length is 0; `service` and `key_file_path`
 *     never.
 *   - `out` must not overlap `aad`, `plaintext` or `value`: an overlap is
 *     HKDFGUARD_ERR_INVALID_ARGUMENT, with nothing written.
 *   - On any failure other than HKDFGUARD_ERR_BUFFER_TOO_SMALL, every byte
 *     of the declared capacity of `out` is zeroed (when `out` and `out_len`
 *     are non-NULL and the capacity is not negative). A failed tag check
 *     therefore never leaves plaintext in `out`.
 *   - Inputs are never modified. Wiping the caller's own plaintext is the
 *     caller's job.
 *
 * Both calls are safe from any thread, concurrently, with the same key
 * file or different ones.
 *
 * On the call that opens a session, either function can also return any
 * code hkdfguard_open_file returns for the key file, and any code
 * hkdfguard_unwrap_dek returns for its payload, with the same meaning;
 * HKDFGUARD_ERR_SESSION_LIMIT_REACHED; or
 * HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED when the keys can't be locked in
 * RAM (VirtualLock: the process's minimum working set is too small) and
 * SessionRequireLockedMemory is 1 (the default), or SessionUseVbsEnclave
 * is 1 and this build has no enclave support.
 * ====================================================================== */

/* hkdfguard_encrypt / hkdfguard_decrypt `algorithm`. */
#define HKDFGUARD_AEAD_AES_256_GCM         1  /* keyed by the DEK: the .NET ports' format */
#define HKDFGUARD_AEAD_CHACHA20_POLY1305   2  /* keyed by a subkey derived from the DEK */

/* nonce(12) + tag(16): a decoded value is this much longer than its plaintext. */
#define HKDFGUARD_AEAD_OVERHEAD            28

/* Largest plaintext hkdfguard_encrypt takes: its value, with the NUL, still fits an int. */
#define HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN   1610612705

/* Characters in the value of an n-byte plaintext, not counting the NUL.
 * hkdfguard_encrypt needs HKDFGUARD_AEAD_VALUE_LEN(n) + 1 bytes of `out`. */
#define HKDFGUARD_AEAD_VALUE_LEN(n)        (4 * (((n) + HKDFGUARD_AEAD_OVERHEAD + 2) / 3))

/*
 * Encrypts `plaintext` with the DEK in `key_file_path` under a fresh
 * random nonce, authenticating `aad` with it, and writes the value as
 * NUL-terminated base64.
 *
 * service:        as for hkdfguard_unwrap_dek: the service the key file's
 *                 DEK was wrapped for.
 * key_file_path:  NUL-terminated UTF-8 path of the key file, with
 *                 hkdfguard_open_file's rules. Read with its checks on the
 *                 first call only.
 * algorithm:      HKDFGUARD_AEAD_AES_256_GCM or
 *                 HKDFGUARD_AEAD_CHACHA20_POLY1305.
 * aad, aad_len:   associated data (may be empty); decrypt must be given
 *                 the same bytes. The ports bind
 *                 "HkdfGuard.EncryptedConfiguration:" + NAME.
 * plaintext, plaintext_len:
 *                 0 .. HKDFGUARD_AEAD_MAX_PLAINTEXT_LEN bytes.
 * out, out_len:   receives HKDFGUARD_AEAD_VALUE_LEN(plaintext_len)
 *                 characters and a NUL, so needs that + 1 bytes. On
 *                 HKDFGUARD_OK, *out_len is the character count without
 *                 the NUL.
 *
 * Checks, in this order: arguments (HKDFGUARD_ERR_INVALID_ARGUMENT, which
 * includes plaintext_len over the maximum); the algorithm
 * (HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED); the service
 * (HKDFGUARD_ERR_INVALID_SERVICE_NAME); capacity
 * (HKDFGUARD_ERR_BUFFER_TOO_SMALL); the session (see above); suspension or
 * hard expiry (HKDFGUARD_ERR_SESSION_SUSPENDED); the DEK's age
 * (HKDFGUARD_ERR_PAYLOAD_EXPIRED past PayloadMaxAgeSeconds, which also ends
 * the session; HKDFGUARD_ERR_KEY_ROTATION_REQUIRED past
 * PayloadEncryptMaxAgeSeconds, while decryption still works); the key's
 * encryption budget (HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED). The budget is 2^31
 * encryptions per key and algorithm per process, and ending the key's
 * sessions doesn't reset it. Rotate the DEK to start a new one. An RNG or cipher failure is
 * HKDFGUARD_ERR_CRYPTO_ERROR.
 */
HKDFGUARD_API int hkdfguard_encrypt(
    const char* service,
    const char* key_file_path,
    int algorithm,
    const uint8_t* aad,
    int aad_len,
    const uint8_t* plaintext,
    int plaintext_len,
    char* out,
    int* out_len);

/*
 * Decrypts a value hkdfguard_encrypt wrote -- or a port wrote, without its
 * enc::v<n>:: prefix -- under the DEK in `key_file_path`.
 *
 * service, key_file_path, algorithm, aad, aad_len:  as for encrypt; the
 *                 same algorithm and AAD the value was encrypted with.
 * value, value_len:
 *                 value_len characters of base64; no NUL needed. Anything
 *                 but strict, padded, standard base64 -- whitespace, a line
 *                 ending, the URL-safe alphabet, a prefix -- or fewer than
 *                 28 decoded bytes is HKDFGUARD_ERR_CIPHERTEXT_MALFORMED,
 *                 reported before the key file is read.
 * out, out_len:   receives the plaintext: decoded length - 28 bytes.
 *
 * Checks, in this order: arguments; the algorithm; the service; the value
 * (HKDFGUARD_ERR_CIPHERTEXT_MALFORMED); capacity; the session; suspension
 * or hard expiry; the DEK's age (HKDFGUARD_ERR_PAYLOAD_EXPIRED past
 * PayloadMaxAgeSeconds, ending the session; the encrypt limit never applies
 * to decryption); the tag (HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED: tampered,
 * wrong AAD, wrong algorithm, or another DEK). CNG has no
 * verify-before-decrypt mode, so plaintext may be written to `out` before
 * the tag is found bad; it is then zeroed before the call returns.
 * Authentication failures are audited as event 2011, at most once a
 * minute per key file after the first. Never uses encryption budget.
 */
HKDFGUARD_API int hkdfguard_decrypt(
    const char* service,
    const char* key_file_path,
    int algorithm,
    const uint8_t* aad,
    int aad_len,
    const char* value,
    int value_len,
    uint8_t* out,
    int* out_len);

/* ======================================================================
 * Encrypt and decrypt with a wrapped key (docs/specs/aead-sessions-v1.md
 * section 16; ADR-0005)
 *
 * The same encryption as hkdfguard_encrypt / hkdfguard_decrypt, with the
 * key given as a wrapped payload the caller holds in memory - as
 * hkdfguard_generate_and_wrap_dek returned it - instead of a key file. The
 * payload is the key: it isn't secret (it opens only through the service's
 * KEK, with every check hkdfguard_unwrap_dek makes), so the caller may keep
 * it anywhere it would keep a key file's bytes. The DEK never leaves the
 * library: the first call with a payload reveals it into a session in
 * protected memory, exactly as for a key file, and later calls with the same
 * payload use that session.
 *
 * A session is identified by (the calling identity, the normalized service,
 * the payload's bytes), compared byte for byte; the caller's buffer may be
 * freed or reused as soon as a call returns, since the library keeps its own
 * copy. Two payloads of one DEK (wrapped twice, or re-wrapped) are two
 * sessions, as are a payload passed here and the same payload in a key
 * file; each such pair shares the DEK's encryption budget, and each
 * decrypts the other's values. Values are the format hkdfguard_encrypt
 * writes, so a value made here decrypts with hkdfguard_decrypt given a key
 * file holding the same DEK, and the reverse.
 *
 * Sessions refresh, suspend, expire and go idle as key-file sessions do,
 * except that a refresh re-reveals the stored payload (there is no file to
 * re-read): a revoked KEK or a provider no longer allowed suspends them
 * within SessionRefreshSeconds x (SessionMaxRefreshFailures + 1). At most
 * SessionMaxWrappedSessions (default 16, 1..256) are open per process,
 * counted separately from key-file sessions.
 *
 * Ending a session never destroys a key: the caller still holds the
 * payload, and the next call opens the session again. Data encrypted under
 * a payload is recoverable for as long as a copy of the payload and the
 * service's KEK both exist; a payload kept only in memory, under a KEK that
 * outlives it nowhere else, makes the data ephemeral. Rotation is the
 * caller's: at HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED or
 * HKDFGUARD_ERR_KEY_ROTATION_REQUIRED, make a new payload with
 * hkdfguard_generate_and_wrap_dek, and keep the old one for as long as its
 * values must still decrypt.
 *
 * Arguments, buffers and status codes are those of hkdfguard_encrypt and
 * hkdfguard_decrypt, with `payload` in place of `key_file_path`:
 *   - `payload` is never NULL and `payload_len` is at least 1
 *     (HKDFGUARD_ERR_INVALID_ARGUMENT); a `payload_len` above
 *     HKDFGUARD_WRAPPED_MAX_LEN is HKDFGUARD_ERR_PAYLOAD_MALFORMED, before
 *     any of it is parsed;
 *   - `out` must not overlap `payload` (HKDFGUARD_ERR_INVALID_ARGUMENT,
 *     nothing written);
 *   - the payload is never modified;
 *   - in place of hkdfguard_open_file's codes, the session's open returns
 *     the payload's codes from hkdfguard_unwrap_dek:
 *     HKDFGUARD_ERR_PAYLOAD_MALFORMED, _PAYLOAD_UNSUPPORTED,
 *     _PAYLOAD_VERSION_REFUSED, _KEK_FINGERPRINT_MISMATCH (a payload made
 *     under another KEK: the wrong service, or a KEK since rotated),
 *     _PAYLOAD_AUTH_FAILED (a tampered payload) and _PAYLOAD_EXPIRED.
 * Their audit records carry key_source=payload and payload_sha256 in place
 * of key_file, with op=hkdfguard_encrypt_wrapped / hkdfguard_decrypt_wrapped.
 * ====================================================================== */

/*
 * hkdfguard_encrypt with the DEK in `payload`. Checks, in this order:
 * arguments; the algorithm; the service; payload_len above
 * HKDFGUARD_WRAPPED_MAX_LEN (HKDFGUARD_ERR_PAYLOAD_MALFORMED); capacity
 * (a size probe never looks up or opens a session); the session;
 * suspension or hard expiry; the DEK's age; the budget; the cipher.
 */
HKDFGUARD_API int hkdfguard_encrypt_wrapped(
    const char* service,
    const uint8_t* payload,
    int payload_len,
    int algorithm,
    const uint8_t* aad,
    int aad_len,
    const uint8_t* plaintext,
    int plaintext_len,
    char* out,
    int* out_len);

/*
 * hkdfguard_decrypt with the DEK in `payload`. Checks, in this order:
 * arguments; the algorithm; the service; payload_len above
 * HKDFGUARD_WRAPPED_MAX_LEN; the value (a malformed value never opens a
 * session); capacity; the session; suspension or hard expiry; the DEK's
 * age; the tag. Never uses encryption budget.
 */
HKDFGUARD_API int hkdfguard_decrypt_wrapped(
    const char* service,
    const uint8_t* payload,
    int payload_len,
    int algorithm,
    const uint8_t* aad,
    int aad_len,
    const char* value,
    int value_len,
    uint8_t* out,
    int* out_len);

/*
 * Ends the calling identity's session for (`service`, `payload`), if there
 * is one: removes it, waits for encrypt and decrypt calls already using it,
 * wipes its keys, and abandons any refresh in flight without waiting for
 * it. Returns HKDFGUARD_OK whether or not a session existed - releasing
 * twice, or releasing a payload never used, is OK. Never reads the policy
 * or reaches a provider, and is not audited. A later call with the payload
 * opens a new session.
 *
 * HKDFGUARD_ERR_INVALID_ARGUMENT for a NULL `payload` or a `payload_len`
 * below 1; HKDFGUARD_ERR_INVALID_SERVICE_NAME; HKDFGUARD_ERR_PAYLOAD_MALFORMED
 * for a `payload_len` above HKDFGUARD_WRAPPED_MAX_LEN.
 */
HKDFGUARD_API int hkdfguard_wrapped_key_release(
    const char* service,
    const uint8_t* payload,
    int payload_len);

/*
 * Re-wraps the DEK in `payload` under `service`'s current KEK, with a new
 * salt and nonce, without the DEK leaving the library and without changing
 * its age: the new payload's dek_created_at is copied from the
 * authenticated original. For KEK rotation and provider migration; after
 * every payload is re-wrapped, retiring the old KEK makes the old payloads
 * stop opening. Re-wrapping under the KEK that already wraps the payload is
 * allowed, and pointless.
 *
 * Checks, in this order:
 *   1. `payload` NULL, `payload_len` < 1, `out_len` NULL, a negative
 *      capacity, `out` NULL with a positive capacity, or `out` overlapping
 *      `payload` - HKDFGUARD_ERR_INVALID_ARGUMENT;
 *   2. the service - HKDFGUARD_ERR_INVALID_SERVICE_NAME;
 *   3. capacity below HKDFGUARD_WRAPPED_MAX_LEN -
 *      HKDFGUARD_ERR_BUFFER_TOO_SMALL with *out_len set to it; nothing is
 *      parsed and no provider is reached;
 *   4. a payload_len above HKDFGUARD_WRAPPED_MAX_LEN, or a payload that
 *      fails hkdfguard_unwrap_dek's structural checks -
 *      HKDFGUARD_ERR_PAYLOAD_MALFORMED / _PAYLOAD_UNSUPPORTED;
 *   5. the policy - HKDFGUARD_ERR_POLICY_INVALID;
 *   6. the unwrap, in protected memory, with every check
 *      hkdfguard_unwrap_dek makes, and its codes;
 *   7. PayloadMaxAgeSeconds and the future-date rule -
 *      HKDFGUARD_ERR_PAYLOAD_EXPIRED (the encrypt limit doesn't apply);
 *   8. the wrap, with hkdfguard_wrap_dek's provider selection, policy and
 *      codes.
 * On success writes HKDFGUARD_WRAPPED_MAX_LEN bytes, sets *out_len to that,
 * and writes event 1016. On any failure after step 3, every byte of the
 * declared capacity of `out` is zeroed.
 */
HKDFGUARD_API int hkdfguard_rewrap_dek(
    const char* service,
    const uint8_t* payload,
    int payload_len,
    uint8_t* out,
    int* out_len);

// Closes the extern "C" block opened above.
#ifdef __cplusplus
}
#endif

// Closes the include guard opened at the top of the file.
#endif /* HKDFGUARD_H */
