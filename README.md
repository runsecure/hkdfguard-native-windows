# hkdfguard-native-windows

Windows-native Key Wrapper.
Wraps and unwraps a 32-byte key using a persistent, machine-wide scoped, non-exportable
Key Encryption Key (KEK) held by a TPM/vTPM, or by the Microsoft Software Key Storage
Provider - which one is machine policy (see "Key storage policy" below); the default
prefers the TPM and falls back to software when no TPM is available (bare servers, VMs
without a vTPM, containers).

By default every payload is **version 2, post-quantum**: the KEK is a symmetric key the
provider uses as an HMAC-SHA-256 PRF - an HMAC key in the TPM (Microsoft Platform Crypto
Provider), or an SP 800-108 key in the Software Key Storage Provider, both persisted
NCrypt machine keys - so there is no public key for a quantum computer to break. The construction is the
Linux library's, byte for byte. **Version 1**, the classical construction (a P-256 ECDH
KEK), is used only where an administrator sets `ClassicalMode` (below). See
[docs/adr/0001-post-quantum-payload-version-2.md](docs/adr/0001-post-quantum-payload-version-2.md).

**Key storage policy**: the `REG_DWORD` value `HKLM\Software\Policies\HkdfGuard\KeyStoragePolicy`
selects the provider: `0` = `PreferTpm` (the default when the value is absent - TPM if
available, otherwise software), `1` = `RequireTpm` (TPM or fail; never falls back),
`2` = `SoftwareOnly`. It is read on every call, so it also governs which provider an
existing KEK is *looked for* on. Under `RequireTpm` a payload that routes to a
software-backed KEK is refused on unwrap as well (`VerifyKeyProperties` demands
hardware backing), so the policy is enforced end to end, not just at creation. A value
that is present but not one of `0`/`1`/`2` (or not a `REG_DWORD`) is a configuration
error and fails every call with `HKDFGUARD_ERR_POLICY_INVALID` - it is deliberately
*not* treated as the default, since a typo'd value most likely intended the stricter
setting. The `PreferTpm` fallback is intentional and administrator-chosen: the
`provider_type` byte in every payload records which provider actually protected it,
so a consumer that needs to know can check. It applies only when the TPM is
unusable for the service (no TPM, or the TPM key is absent and could not be created).
An existing TPM KEK that fails verification, or a TPM that errors while being probed,
fails the call instead of quietly creating or using a software KEK beside it.

**Payload version**: the `REG_DWORD` value `HKLM\Software\Policies\HkdfGuard\ClassicalMode`
selects the one payload version a host writes and accepts. Absent or `0` is version 2
(post-quantum), the default; `1` is version 1 (classical). Anything else fails every
call with `HKDFGUARD_ERR_POLICY_INVALID`. A host uses exactly one: unwrap refuses a
payload of the other version with `HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED` before any key
is opened, and nothing falls back from one version to the other. Each version has its
own KEK, so `hkdfguard_create_kek` provisions the one for this host's setting. A TPM is
unusable for version 2 when the Platform Crypto Provider can't be opened, reports no TPM
device, or can't create an HMAC-SHA-256 key. Then `PreferTpm` falls back to the software
key store (event 1001), as it does for version 1, and `RequireTpm` fails with
`HKDFGUARD_ERR_PROVIDER_UNAVAILABLE` and logs event 2008 with the reason - set
`ClassicalMode` to `1` on such a host to keep using version 1.

**Deployment model**: the KEK is created with `NCRYPT_MACHINE_KEY_FLAG`, not tied to
the account that created it, and is meant to be long-lived - there is no key-rotation
mechanism. This is intended for a specific split: a deployment-time utility (running
elevated) calls `hkdfguard_create_kek` once per service, provisioning that service's KEK
if it doesn't already exist (safe to call again on every later deployment - it verifies
rather than re-creating); a separate, lower-privileged service account later calls
`hkdfguard_unwrap_dek` to recover a DEK, without ever needing to create anything itself.
`hkdfguard_wrap_dek` never creates a KEK - it fails with `HKDFGUARD_ERR_KEK_NOT_FOUND` if
`hkdfguard_create_kek` hasn't provisioned one yet; `hkdfguard_kek_exists` lets a caller
check first without side effects. The DEKs actually protected are expected to be re-minted
on every release (bi-weekly/monthly) and wrapped fresh under the same, stable service
name; if a genuinely new KEK is ever wanted, that's done by versioning the *service name*
itself (e.g. `myapp.v2`), not by rotating anything under the existing one.

Creating a KEK for the first time requires the calling process to be elevated -
opening/using an already-created one does not. Who else may use it is machine policy,
not something either the creating tool or a caller chooses: SYSTEM and
`BUILTIN\Administrators` always get full control; the local groups `HkdfGuardAdmins` (full
control), `HkdfGuardUsers` and `HkdfGuardDeployers` (use access) are granted if they exist when
the KEK is created (the MSI creates `HkdfGuardUsers` and `HkdfGuardDeployers`, never
`HkdfGuardAdmins`); every entry of `HKLM\Software\Policies\HkdfGuard\DeployerGroups` gets use
access too; and every entry of the `REG_MULTI_SZ`
registry value `HKLM\Software\Policies\HkdfGuard\KeyUseGroups` is granted use (unwrap)
access when the KEK is created - each entry must resolve to a real, host-local group
(this machine's own SAM, `BUILTIN`, `NT AUTHORITY`, or `NT SERVICE`; domain groups are
rejected even on a domain-joined machine, and broad principals like `Everyone`,
`NT AUTHORITY\Local account`, `NT SERVICE\ALL SERVICES` or
`BUILTIN\Users` are refused outright) - see `include/hkdfguard.h` for the exact rules.
This is a deliberate trade-off: any principal an administrator has explicitly listed is
able to use the key, in exchange for wrap and unwrap not needing to be the same account.
If you need per-user isolation instead, that means leaving `NCRYPT_MACHINE_KEY_FLAG`
unset (current-user scope) - not offered as a build option here, since this project
targets the shared-service deployment model above.

**Security model**: the `REG_DWORD` value `HKLM\Software\Policies\HkdfGuard\SecurityModel`
decides whose *key files* the library trusts. Absent or `0` is **production**, the
default. There, a key file and every folder above it must be owned by SYSTEM,
Administrators, TrustedInstaller, or an individual account that is a direct member of a
deployer group (`HkdfGuardDeployers` and each `DeployerGroups` entry) - a user or a service
account, never a group nested inside it. The deployer groups themselves may only create
files and folders in a key folder, since a group's permissions reach every member of a
group nested in it, and a key file must carry its own protected ACL, as `wrap` writes it.
`1` is **developer**, which also trusts
the reading account's own files, so one account can provision, wrap to a file and read
it back. Anything else fails closed with `HKDFGUARD_ERR_POLICY_INVALID`. Wrapping and
unwrapping in memory are the same under both: any account with key use on the KEK may
do either. What production adds is that an application, which unwraps and may wrap
ephemeral keys, can't *persist* a key file its own service would accept. A file it
wrote is owned by it, so it's refused. The key folder's permissions (deployers create
files, applications Read) and each key file's own ACL stop it overwriting a deployed one. The roles, the folder recipe and
the settings are in [docs/admin-guide.md](docs/admin-guide.md). The CLI's `wrap` refuses
to persist under production for any account but a deployer or an elevated
administrator, and `status` shows the model.

The library exposes a small, stable C ABI (`include/hkdfguard.h`) with twenty functions:
the fourteen below; `hkdfguard_encrypt` and `hkdfguard_decrypt` (see "Encrypt and
decrypt"); `hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped` and
`hkdfguard_wrapped_key_release` (see "Wrapped DEKs held by the application"); and
`hkdfguard_rewrap_dek` (see "Re-wrapping a DEK").
No Windows handle, CNG/NCrypt type, or COM interface crosses that boundary, and no C++
exception ever escapes it - every call returns an integer status code.

```c
int hkdfguard_kek_exists(
    const char* service,
    int* out_exists);

int hkdfguard_security_model(
    int* out_model, int* out_may_write_key_files);

int hkdfguard_key_file_principal_trusted(
    const char* sid, int* out_trusted);

int hkdfguard_kek_fingerprint(
    const char* service,
    uint8_t* out, int* out_len);

int hkdfguard_create_kek(
    const char* service);

int hkdfguard_wrap_dek(
    const char* service,
    const uint8_t* dek, int dek_len,
    uint8_t* out, int* out_len);

int hkdfguard_unwrap_dek(
    const char* service,
    const uint8_t* wrapped, int wrapped_len,
    uint8_t* out, int* out_len);

int hkdfguard_generate_and_wrap_dek(
    const char* service,
    uint8_t* out, int* out_len);

int hkdfguard_open_file(
    const char* path,
    uint8_t* out, int* out_len);

int hkdfguard_wrap_secret(
    const char* service,
    const char* secret_name,
    const uint8_t* secret, int secret_len,
    uint8_t* out, int* out_len);

int hkdfguard_unwrap_secret(
    const char* service,
    const char* secret_name,
    const uint8_t* wrapped, int wrapped_len,
    uint8_t* out, int* out_len);

int hkdfguard_open_secret_file(
    const char* path,
    uint8_t* out, int* out_len);

int hkdfguard_harden_process(void);
int hkdfguard_harden_process_with_flags(unsigned int flags);
```

`service` is a null-terminated UTF-8 string (non-empty, at most 128 bytes, ASCII letters/
digits/`.` only, not starting with `.`, no `..`) identifying which persistent KEK to use - e.g. an application or tenant
name. It's case-insensitive (normalized to lowercase internally, so `"MyApp"` and
`"myapp"` are the same service everywhere). Different service names get independent,
non-interoperable KEKs; the same service name must be passed to both wrap and unwrap a
given payload, since it is not itself recorded in the wrapped bytes (a SHA-256
fingerprint of the KEK's public key is, though - see the Design section below).

A payload is bound to its service name and KEK, and to nothing release-specific, so a
DEK wrapped by any earlier release keeps unwrapping for as long as the KEK exists. That's
deliberate: rolling a deployment back to a previous release has to be able to recover
that release's DEK. It also means anyone who can replace a wrapped-key file can swap in
an older payload for the same service. Protect the file itself, which is what the CLI's
`--group` ACL is for. Every payload records, authenticated, when its DEK was first
wrapped (`dek_created_at`), and the `PayloadEncryptMaxAgeSeconds` and
`PayloadMaxAgeSeconds` policy values can bound how old a DEK may be (see "DEK age
limits"); within those limits an older genuine payload still unwraps.

`dek_len` must be exactly 32 (`HKDFGUARD_DEK_LEN`). On Windows a wrapped payload is always
exactly 140 bytes (`HKDFGUARD_WRAPPED_MAX_LEN`), whichever KEK provider produced it, so a
buffer of that size never needs a retry. (It was 132 before 0.9.4 added `dek_created_at`;
older payloads no longer parse and must be wrapped again.) A payload is only ever unwrapped on the host
that wrapped it. `out` may be NULL only with `*out_len` 0, a
size probe that returns `HKDFGUARD_ERR_BUFFER_TOO_SMALL` with the size to allocate, before
any provider is reached or file opened. A negative capacity or `wrapped_len` is
`HKDFGUARD_ERR_INVALID_ARGUMENT`. An invalid service name is reported before a too-small
buffer. `*out_len` is left unchanged on every failure except `BUFFER_TOO_SMALL`. Lengths
and status codes are plain 32-bit `int`. See `include/hkdfguard.h` for the full set of
`HKDFGUARD_ERR_*` status codes: general codes (-1..-7), service name and policy (-8, -9),
wrapped payload (-10..-12), KEK and process (-16..-20), key file (-32..-39), encrypt and
decrypt (-112..-118, tabled under "Encrypt and decrypt"), DEK age (-119, -120), and
`HKDFGUARD_ERR_WIN_GROUP_INVALID` (-64), a more precise form of
`HKDFGUARD_ERR_POLICY_INVALID` that can be treated as it. The header also reserves a few
codes that this library never returns; each is marked as such there. A NULL, empty, over-long or badly formed `service` fails
with `HKDFGUARD_ERR_INVALID_SERVICE_NAME` on every call.

`hkdfguard_generate_and_wrap_dek` generates its own cryptographically random 32-byte DEK
(via `BCryptGenRandom`) and wraps it in one call, for callers minting a brand new
Ephemeral Data Protection Key - the plaintext DEK never crosses back out to the caller;
it's zeroed internally the moment it's wrapped. Recover it later via
`hkdfguard_unwrap_dek` on the resulting payload, with the same `service`.

`hkdfguard_wrap_secret` and `hkdfguard_unwrap_secret` do the same for a secret of 1 to 256
bytes, such as a certificate's password, bound to a secret name as well as the service. The
name is 1 to 64 lowercase ASCII letters, digits, `.`, `_` and `-`; the payload doesn't
record it, so give it again to unwrap.

- The wrapping key is derived under the secret's own label, so a secret opens under no other
  name and never as a DEK, and a DEK never opens as a secret.
- Every payload is `HKDFGUARD_SECRET_WRAPPED_MAX_LEN` (366) bytes: the secret is padded
  before it is encrypted, so its length doesn't show.
- `hkdfguard_unwrap_secret` needs a buffer of `HKDFGUARD_SECRET_MAX_LEN` (256) bytes and sets
  `*out_len` to the secret's length. The secret is not null-terminated.
- No age limit applies to a secret.
- `hkdfguard_open_secret_file` is `hkdfguard_open_file` for a secret's file, such as one
  written by the CLI's `protect`.

`hkdfguard_open_file` reads a wrapped-key file, such as one written by the CLI's `wrap`,
and returns its 140 bytes **still wrapped**, ready for a later, separate
`hkdfguard_unwrap_dek` call. It never unwraps, opens no KEK, and needs only read access to
the file. `path` is UTF-8, absolute or relative to the current directory, and follows the
same rules as the CLI's `--key-file-path`: it must be a real file on a local drive, reached
through real directories. A symbolic link, junction or other reparse point at the path or
anywhere above it is refused, never followed, and so are 8.3 short names (`PROGRA~1`),
UNC paths, mapped and SUBST drives and device paths - all with
`HKDFGUARD_ERR_FILE_UNTRUSTED`, and the network and device cases before anything
is opened, so the process never connects to a server named in a path. Configure key-file
paths as full long paths, and don't build them from `%TEMP%` or other environment variables
without first expanding them with `GetLongPathNameW`: Windows can set those variables with
short names (for example `C:\Users\RUNNER~1\AppData\Local\Temp` on GitHub-hosted runners),
and a path containing one is refused.

The file and every folder above it must also be owned by SYSTEM, Administrators,
TrustedInstaller or - under the production security model, the default - a direct member
of a deployer group (under the developer model: the account the process runs as), and must
not let any other account write, delete, rename or re-permission them. Every folder
**below the drive root** - the key file's own folder and each one above it - must also not
let any other account **create** files or folders in it, or change its attributes; a
deployer group may create entries there and nothing more. Under the production model the
key file's ACL must be protected (inheriting nothing), and a key file on removable or
optical media is refused under either model. Otherwise it fails with
`HKDFGUARD_ERR_FILE_UNTRUSTED`: reading a wrapped DEK gains nothing, but anyone who could
replace it, and could also wrap under the service's KEK, could plant a DEK they know. Read
access for other accounts is never refused.

What that means in practice:

- `C:\ProgramData` and `C:\Windows\Temp` let Users create entries, so **no key file
  anywhere under them is trusted** - including a folder created under `C:\ProgramData` with
  its default, inherited permissions.
- A folder made directly under `C:\` inherits `Authenticated Users: Modify` and is refused
  until its inherited permissions are removed.
- **The drive root is the one exception to the create rule.** A default `C:\` lets
  Authenticated Users create folders; that can't displace a folder already there, and every
  folder below it is judged itself, so the drive root is held only to the owner and
  write/delete/rename/re-permission rule. (Without this, no key file on `C:` could ever be
  trusted.) A key file directly in the drive root is judged by the drive-root rule.

Keep key files in a folder of their own created with `hkdfguard setup-key-dir` - for example
`C:\HkdfGuardKeys\<app>\`. It never adopts a folder that already exists, since any account
can make one at the drive root first;
[docs/admin-guide.md](docs/admin-guide.md#where-to-keep-key-files) says what to do then.

**Key file roots.** On top of those checks, never instead of them, a key file is read only
beneath a folder `HKLM\Software\Policies\HkdfGuard\KeyRootPaths` (`REG_MULTI_SZ`) lists -
by default just `HkdfGuardKeys` at the root of the system drive (`C:\HkdfGuardKeys`).
Listing roots replaces the default; they are compared folder by folder (`C:\Keys` doesn't
allow `C:\Keys-old`), without regard to case and as written, never resolved, and a root
itself is not a key file. A key file elsewhere fails with
`HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS` (-40) without being opened, and event 2003 records it;
a folder someone else could change is still `HKDFGUARD_ERR_FILE_UNTRUSTED` first, and a
missing file `HKDFGUARD_ERR_FILE_NOT_FOUND`. An empty list, a relative, UNC or device
path, a drive root, a `.` or `..` component, a duplicate or more than 64 roots makes every
key-file read fail with `HKDFGUARD_ERR_POLICY_INVALID`. `wrap` and `rewrap` refuse to
write a key file outside the roots too. The counterpart of the Linux build's
`key_files.roots`; see [docs/admin-guide.md](docs/admin-guide.md#keyrootpaths).

It checks the file's size before reading anything, and fails with
`HKDFGUARD_ERR_FILE_PLAINTEXT_KEY` for a file of exactly 32 bytes (the size of an
*unwrapped* DEK, so probably a plaintext key written to disk - treat it as exposed; its
contents are never read). It also fails with `HKDFGUARD_ERR_FILE_PLAINTEXT_KEY` for 32 raw
bytes followed by one line ending (LF or CRLF), and for a DEK written as text: 64 hex digits, or base64 (standard or URL-safe, padded or not), with any
surrounding whitespace. A file of 96 bytes or fewer is read into a wiped buffer to tell, and
none of it is returned. Any other size under 140 is `HKDFGUARD_ERR_FILE_TOO_SHORT`, and
anything over is `HKDFGUARD_ERR_FILE_TOO_LONG`. A 140-byte file must also pass the same
structural checks unwrap applies before it touches a KEK, or it fails with
`HKDFGUARD_ERR_FILE_MALFORMED` (an unrecognized version included). `HKDFGUARD_ERR_FILE_NOT_FOUND`,
`HKDFGUARD_ERR_FILE_ACCESS_DENIED` and `HKDFGUARD_ERR_FILE_IO` cover a file that can't be
opened or read; directories, pipes and devices are refused, and so is a file another
process has open for writing. On any failure the output buffer is zeroed; `*out_len` is
left unchanged except on `HKDFGUARD_ERR_BUFFER_TOO_SMALL`, as with wrap and unwrap.

`hkdfguard_harden_process` is opt-in, process-wide hardening against memory disclosure.
The library never calls it itself. It does three things:

- It tells Windows Error Reporting to leave the heap out of crash reports
  (`WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)`).
- It replaces the process object's DACL. Only SYSTEM may then read or write the process's
  memory, inject threads or duplicate its handles. The account it runs as keeps query,
  synchronize and terminate access. An OWNER RIGHTS ACE removes the owner's implicit right
  to put the old DACL back.
- It applies the same restriction to every thread that exists at the time of the call.

After the call, a dump from the same account fails, whether it comes from Task Manager,
procdump or `MiniDumpWriteDump`, and so does attaching a debugger.

This is a same-user barrier only. Administrators holding `SeDebugPrivilege`, SYSTEM and
the kernel bypass it. Threads started after the call keep the default thread DACL, so call
it again once worker threads are running, or use the strict flag below. Handles that were
opened before the call keep their access. A GUI process can still be injected into
through window hooks (`SetWindowsHookEx`) by a same-user process on the same desktop, so
host key handling in a service or console process. The page file, hibernation and
machine-wide dump settings (WER `LocalDumps`) are outside its reach. The call is
idempotent. It returns `HKDFGUARD_OK` or `HKDFGUARD_ERR_PROCESS_HARDENING_FAILED`, and
steps applied before a failure stay applied.

`hkdfguard_harden_process_with_flags(flags)` is the same call with options;
`hkdfguard_harden_process()` is `..._with_flags(0)`. Unknown flag bits return
`HKDFGUARD_ERR_INVALID_ARGUMENT` before anything is changed. The one flag,
`HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE` (`0x1`), requires that no other process of
the same user can debug or inject code into this one. It adds two steps, applied first:

- It replaces the process token's **default DACL**, which every unnamed object the process
  creates from then on receives. SYSTEM keeps every right; the account keeps only
  `SYNCHRONIZE` and `READ_CONTROL`. Threads started later are then closed like the
  existing ones.
- It replaces the **token's own DACL**, so the account can only query and duplicate it.
  Without this, a same-user process could open the token and put the old default DACL
  back. Duplicate is kept because the TPM key store duplicates its own process token on
  every key open.

The cost is why it's a flag. Everything the process creates afterwards without an explicit
security descriptor is closed to its own account too: child processes (Task Manager can't
stop them; the creator's own handle still can), and named pipes, events and other named
objects. A same-user client can't connect to a pipe created with a NULL security
descriptor. Pass it in a service or console process that doesn't share objects by name
with other processes. Window hooks into a GUI process stay outside it.

## Encrypt and decrypt

`hkdfguard_encrypt` and `hkdfguard_decrypt` encrypt and decrypt an application's own data
(configuration values, cached secrets) with the DEK in a key file, without the DEK ever
reaching the application. A value is bare base64 of `nonce(12) | ciphertext | tag(16)`:
exactly what the .NET, Go, Java, Node and Python ports write inside `enc::v<n>::<base64>`,
so either side can read the other's values. The `enc::v<n>::` prefix is the caller's to add
and strip; the library never writes or accepts it. The design is in
[ADR-0003](docs/adr/0003-native-aead-sessions.md), and the normative rules, the same on
every platform, in [the spec](docs/specs/aead-sessions-v1.md).

```c
int hkdfguard_encrypt(
    const char* service, const char* key_file_path, int algorithm,
    const uint8_t* aad, int aad_len,
    const uint8_t* plaintext, int plaintext_len,
    char* out, int* out_len);

int hkdfguard_decrypt(
    const char* service, const char* key_file_path, int algorithm,
    const uint8_t* aad, int aad_len,
    const char* value, int value_len,
    uint8_t* out, int* out_len);
```

```c
const char* aad = "HkdfGuard.EncryptedConfiguration:CONNECTIONSTRINGS:DB";
const char* secret = "Server=db;Password=...";
char value[HKDFGUARD_AEAD_VALUE_LEN(22) + 1];
int value_len = sizeof value;
int rc = hkdfguard_encrypt("myapp", "C:\\HkdfGuardKeys\\myapp\\myapp.v1.key",
                           HKDFGUARD_AEAD_AES_256_GCM,
                           (const uint8_t*)aad, (int)strlen(aad),
                           (const uint8_t*)secret, 22, value, &value_len);
/* value: NUL-terminated base64, value_len characters */

uint8_t plain[256];
int plain_len = sizeof plain;
rc = hkdfguard_decrypt("myapp", "C:\\HkdfGuardKeys\\myapp\\myapp.v1.key",
                       HKDFGUARD_AEAD_AES_256_GCM,
                       (const uint8_t*)aad, (int)strlen(aad),
                       value, value_len, plain, &plain_len);
```

[examples/encrypt_decrypt.cpp](examples/encrypt_decrypt.cpp) is a complete program: it
loads the installed DLL by full path, raises its working set for its session (see "Memory
protection" below), and round-trips a value under both algorithms. Nothing in a value
records which algorithm made it, so both calls name it:

| `algorithm` | Name | Key | Use |
|---|---|---|---|
| `HKDFGUARD_AEAD_AES_256_GCM` (1) | `aesgcm256` | the DEK itself | the ports' format, both ways |
| `HKDFGUARD_AEAD_CHACHA20_POLY1305` (2) | `chachapoly` | a subkey: HMAC-SHA-256 of the DEK | values only native callers read |

Buffers follow unwrap's conventions: `*out_len` is the capacity in and the length out, a
size probe (`out` NULL, capacity 0) returns `HKDFGUARD_ERR_BUFFER_TOO_SMALL` with the size
without reading the key file, and on any other failure every byte of `out`'s declared
capacity is zeroed. Encrypt writes `HKDFGUARD_AEAD_VALUE_LEN(plaintext_len)` characters and
a NUL; decrypt writes the decoded length less 28 bytes. `include/hkdfguard.h` documents each
argument and the order of the checks.

| Code | Name | Meaning |
|---|---|---|
| -112 | `HKDFGUARD_ERR_SESSION_SUSPENDED` | The key file's cached keys are wiped because refreshes kept failing, or the last successful one is too old. Calls succeed again once a refresh does. |
| -113 | `HKDFGUARD_ERR_SESSION_LIMIT_REACHED` | The process already holds `SessionMaxSessions` key-file sessions (or `SessionMaxWrappedSessions` wrapped-key sessions); a first call for another is refused. |
| -114 | `HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED` | This key has made 2^31 encryptions in this process (per algorithm). Rotate the DEK. Decryption still works. |
| -115 | `HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED` | `algorithm` isn't one of the two, or this Windows has no CNG provider for it. |
| -116 | `HKDFGUARD_ERR_CIPHERTEXT_MALFORMED` | The value isn't strict, padded, standard base64 (whitespace, a line ending, the URL-safe alphabet and a leftover `enc::v<n>::` prefix all are refused), or decodes to fewer than 28 bytes. Refused before the key file is read. |
| -117 | `HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED` | The tag check failed: the value was altered or truncated, or the AAD, algorithm or DEK is not the one it was encrypted with. |
| -118 | `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED` | The session's keys couldn't be locked into RAM and `SessionRequireLockedMemory` requires it, or `SessionUseVbsEnclave` is `1` (this build has no enclave support). |
| -128 | `HKDFGUARD_ERR_DELIVERY_UNSUPPORTED` | `hkdfguard.exe` only, as are the eleven below; no C function returns them. This Windows has no CNG ML-KEM or ML-DSA (before Windows 11 24H2 / Server 2025), or `ClassicalMode` is `1`: envelope delivery is unavailable. |
| -129 | `HKDFGUARD_ERR_DELIVERY_KEY_NOT_FOUND` | The service has no delivery key: run `delivery-key create`. |
| -130 | `HKDFGUARD_ERR_ENVELOPE_MALFORMED` | Not an envelope, or a sealed secret, this version understands. |
| -131 | `HKDFGUARD_ERR_ENVELOPE_WRONG_SERVICE` | The envelope was sealed for another service. |
| -132 | `HKDFGUARD_ERR_ENVELOPE_WRONG_DELIVERY_KEY` | Sealed to a key that is neither the service's current nor its previous delivery key. |
| -133 | `HKDFGUARD_ERR_ENVELOPE_SIGNER_UNTRUSTED` | The signer is not pinned for this service under `PinnedSigners`. |
| -134 | `HKDFGUARD_ERR_ENVELOPE_SIGNATURE_INVALID` | The ML-DSA-87 signature does not verify. |
| -135 | `HKDFGUARD_ERR_ENVELOPE_EXPIRED` | Not yet valid, past the sender's expiry, or `DeliveryMaxEnvelopeLifetimeSeconds` old or older. |
| -136 | `HKDFGUARD_ERR_ENVELOPE_REPLAYED` | Already accepted, or older than an envelope already accepted for the service (for a sealed secret: for the service and secret name). |
| -137 | `HKDFGUARD_ERR_ENVELOPE_AUTH_FAILED` | The DEK or secret failed AES-GCM authentication after decapsulation. |
| -119 | `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED` | The DEK is older than `PayloadEncryptMaxAgeSeconds`: encrypt is refused, decrypt still works. Rotate the DEK. |
| -120 | `HKDFGUARD_ERR_PAYLOAD_EXPIRED` | The DEK is older than `PayloadMaxAgeSeconds`, or dated more than 300 s ahead while a limit is set. Unwrap, every session open and every encrypt and decrypt refuse it; an open session is ended. |
| -138 | `HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED` | `RequireSignedDelivery` covers the service, so `wrap` refused a plaintext DEK before reading it; or `DeliveryRequireSignedSecrets` does, and `protect` a plaintext secret. |
| -139 | `HKDFGUARD_ERR_ENVELOPE_WRONG_SECRET` | The sealed secret was sealed under another secret name. |

The call that opens a session can also return any code `hkdfguard_open_file` returns for
the key file and any code `hkdfguard_unwrap_dek` returns for its payload, with the same
meaning.

### The key file is the session

There is no handle and nothing to open or close. The first call for a (service, key file
path) pair reads the key file with every check `hkdfguard_open_file` makes, unwraps its DEK
as `hkdfguard_unwrap_dek` would (the same KEK, fingerprint check and policy rules), and
keeps it in protected memory: that is the pair's *session*. Later calls reuse it, reading no
file and reaching no key storage provider. A session is identified by the caller's
identity, the service (case-insensitively, as everywhere) and the path exactly as passed,
so two spellings of one file are two sessions: use one spelling. Threads that make the
first call at once wait for one reveal.

**A session belongs to the identity that opened it**
([ADR-0003](docs/adr/0003-native-aead-sessions.md) decision 9). Whether a key file is
trusted and a KEK may be used depends on who is calling, so on every call the library checks
the calling thread's effective token (its impersonation token if it has one, otherwise the
process token): the logon session, the user SID, the integrity level, whether it is
restricted or an AppContainer, and everything else about it that Windows' access checks
use, such as its groups, privileges and claims (spec §5.1). Each thread keeps the identity it last read, keyed by the
token's `TokenId` and `ModifiedId`. Every call reads those two IDs, and a different or
changed token is read in full. An administrator's elevated and filtered tokens are
therefore two identities, and so are a token and a restricted copy of it. A call under
another identity never uses a session it didn't open; it opens its own, with every check
made for it, and counts against `SessionMaxSessions`.

- **Impersonating services** (IIS, WCF, RPC and named-pipe servers acting for their
  clients) get one session per client identity, each needing that client's own access to
  the key file and the KEK. Size `SessionMaxSessions` for the clients served at once, or
  revert to the service's own identity before calling.
- **The refresher impersonates the opener.** Each session keeps a duplicate of the token
  that opened it, and every refresh runs impersonating it, so a revoked KEK grant or key
  file permission suspends only that identity's session. The token carries the group
  memberships of the logon that made it: removing the account from a group suspends
  nothing until the service restarts (or, for an impersonated client, logs on again). To
  cut off access at once, remove the group's grant on the KEK or the key file, or restart
  the service. A client that allowed only
  identification-level impersonation can't open a session at all
  (`HKDFGUARD_ERR_KEK_ACCESS_DENIED`), since no refresh could re-check it.

What keeps a cached key honest, all set by [session policy](#session-policy):

- **Refresh.** Every `SessionRefreshSeconds` (60) a threadpool callback re-reads the key
  file and reveals the DEK again, re-checking the KEK, its fingerprint and the policy. A
  revoked KEK, a changed policy or an untrusted key file is noticed within one interval. An
  attempt still running when the next is due counts as a failure (`TIMEOUT`).
- **Suspension.** After `SessionMaxRefreshFailures` (3) failures in a row the keys are wiped
  and calls return `HKDFGUARD_ERR_SESSION_SUSPENDED` (event 2009) until a refresh succeeds
  (event 1009). Independently of the refresher, a call that finds the last successful
  reveal older than `SessionRefreshSeconds × (SessionMaxRefreshFailures + 1)` treats the
  session as suspended. That age is measured with `GetTickCount64`, which counts sleep and
  hibernation, so a starved threadpool or a machine that slept never extends a key's
  life. `SessionMaxRefreshFailures` `0` keeps the keys however many refreshes fail; it needs
  `SessionAllowFailOpen` `1` as well, and is audited (event 1010).
- **A new key file.** A refresh that finds different contents, or a different file (volume
  serial number and file ID), at the path ends the session; the next call reveals the new
  DEK. A removed or unreadable key file is a refresh failure, and so is an unchanged file
  whose DEK no longer matches the one the session holds (a substituted KEK or provider:
  event 2003, `INTEGRITY_FAILURE`); the keys never change underneath a session. The key
  file is opened as `hkdfguard_open_file` opens it, refusing a file that another handle may
  change, so a call that opens a session at the moment a deployment replaces the file can
  get `HKDFGUARD_ERR_FILE_IO`. The next call succeeds; sessions already open are unaffected.
- **Idle eviction.** A session unused for `SessionIdleSeconds` (900) is wiped; the next call
  reveals it again.
- **A limit.** A process holds at most `SessionMaxSessions` (8, at most 64) at once; a first
  call past it returns `HKDFGUARD_ERR_SESSION_LIMIT_REACHED`.

Successful refreshes, idle evictions and session ends are not audited. Refresh failures
are, once per attempt, as the failures of the calls they repeat (2000, 2003, 2004, 2005),
with `op=session_refresh`. They are logged while the attempt impersonates the opener, so
the event's User field is the session's identity.

**The DLL is never unloaded once a session opens.** Its threadpool callbacks run its code,
so the first session pins `HkdfGuard.dll` in the process
([ADR-0003](docs/adr/0003-native-aead-sessions.md) decision 10): `FreeLibrary`, or .NET's
`NativeLibrary.Free`, leaves it loaded from then on. A process that only wraps and unwraps
can still unload it.

**Encryption budget.** Both algorithms use random 96-bit nonces, so a key may encrypt at
most 2^31 values per process (event 1011 at 2^28, then
`HKDFGUARD_ERR_ENCRYPTION_LIMIT_REACHED` and event 2010). The count is per key and
algorithm, shared by every session with that DEK, and lasts until the process ends: releasing a
session after each operation doesn't reset it. A count below 2^16 moves, when the key's last
session ends, into a fixed table of 4096 slots that its next session starts from, so a process
using one key per object doesn't accumulate counts. Keys that share a slot share what it holds,
which can refuse a little-used key only after about 2^43 encryptions in one process. Decryption
never uses it. It is not counted across processes or hosts: rotate the DEK well
before the total gets near the limit.

Windows has no `fork()`, so nothing here depends on one; a child process starts with no
sessions.

### Session policy

Eight `REG_DWORD` values under `HKLM\Software\Policies\HkdfGuard`, read when a session
opens and by every refresh attempt, so a change reaches an open session at its next
refresh. An absent value takes its default, and so does every value when the policy key
itself is absent, as for the other policy values. Unlike `SetupMinDelayMs`, a value that is
present but of the wrong type or out of range, or `SessionMaxRefreshFailures` `0` without
`SessionAllowFailOpen` `1`, makes the whole session policy invalid: opens and refreshes
fail with `HKDFGUARD_ERR_POLICY_INVALID` (event 2004), so an open session is suspended
after its next `SessionMaxRefreshFailures` refreshes.

| Value | Default | Range | Meaning |
|---|---|---|---|
| `SessionRefreshSeconds` | 60 | 1-300 | Seconds between refreshes. |
| `SessionMaxRefreshFailures` | 3 | 0-100 | Consecutive refresh failures before suspension; `0` never suspends (fail open). |
| `SessionAllowFailOpen` | 0 | 0-1 | Must be `1` for `SessionMaxRefreshFailures` `0`. |
| `SessionIdleSeconds` | 900 | 1-86400 | Seconds unused before a session is wiped. |
| `SessionMaxSessions` | 8 | 1-64 | Most sessions (key files and identities) per process. Lowering it evicts nothing; new opens are refused until enough end. |
| `SessionMaxWrappedSessions` | 16 | 1-256 | Most wrapped-key sessions (payloads and identities) per process, counted separately from `SessionMaxSessions`. |
| `SessionRequireLockedMemory` | 1 | 0-1 | `1` refuses to open a session whose keys can't be locked into RAM; `0` opens it unlocked and writes event 1012 once per process. |
| `SessionUseVbsEnclave` | 0 | 0-1 | Keep the keys in a VBS enclave. Not in this build: `1` fails every open with `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED` and event 2005 says why. It never falls back. |

[docs/admin-guide.md](docs/admin-guide.md#encrypt-and-decrypt-sessions) has examples and the
working-set sizing.

### Wrapped DEKs held by the application

Not every DEK is provisioned as a file: an application may want a key per process, job,
tenant or connection, made at run time and rotated on its own schedule. For those, the
application holds the DEK **wrapped**, and the library holds it unwrapped
([ADR-0005](docs/adr/0005-wrapped-key-sessions.md), spec §16):

```c
int hkdfguard_encrypt_wrapped(
    const char* service, const uint8_t* payload, int payload_len, int algorithm,
    const uint8_t* aad, int aad_len, const uint8_t* plaintext, int plaintext_len,
    char* out, int* out_len);

int hkdfguard_decrypt_wrapped(
    const char* service, const uint8_t* payload, int payload_len, int algorithm,
    const uint8_t* aad, int aad_len, const char* value, int value_len,
    uint8_t* out, int* out_len);

int hkdfguard_wrapped_key_release(
    const char* service, const uint8_t* payload, int payload_len);
```

[examples/wrapped_key.cpp](examples/wrapped_key.cpp) generates a payload, rotates to a
second while the first still decrypts, and releases both. The application gets a payload
from `hkdfguard_generate_and_wrap_dek`, so the DEK never crosses the ABI, keeps it wherever it likes (it opens only through the service's KEK), and
passes it to every call. They are `hkdfguard_encrypt` and `hkdfguard_decrypt` with the
payload in place of the key file path, and the values are interchangeable: a value made with
a payload decrypts with a key file holding the same DEK, and the reverse.

- **The payload's bytes are the session.** The first call with a payload reveals its DEK
  into protected memory, with every check `hkdfguard_unwrap_dek` makes; later calls with the
  same bytes, from any buffer, reuse it. A different payload, even one of the same DEK, is a
  different session (sharing the DEK's encryption budget).
- **Refresh re-reveals the held payload,** with no file to read, so a revoked KEK suspends
  the session as it does a key file's. Idle eviction loses nothing: the next call reveals
  the payload again.
- **`hkdfguard_wrapped_key_release`** ends the caller's session for a payload at once and
  wipes its keys. It returns `HKDFGUARD_OK` whether or not there was one, isn't audited,
  and is optional.
- **Limits.** `SessionMaxWrappedSessions` (default 16, 1-256), counted separately from key
  files. Each locks 28 KiB, as a key-file session does.
- **Lifetime is the application's.** Data stays decryptable while a copy of its payload
  and the service's KEK both exist (and within `PayloadMaxAgeSeconds`). Kept only in
  memory, the key is ephemeral. To rotate, generate a new payload for new values and keep the
  old one as long as its values must decrypt.
- A `payload_len` above `HKDFGUARD_WRAPPED_MAX_LEN` is `HKDFGUARD_ERR_PAYLOAD_MALFORMED`
  before any of it is read; `out` must not overlap the payload; the payload is never
  modified. The session's open returns the payload's codes from `hkdfguard_unwrap_dek`.
  Audit records (1008-1012, 2009-2011, 2014) carry `key_source=payload` and
  `payload_sha256` in place of `key_file`.

### DEK age limits

Every payload records, in its authenticated header, when its DEK was first wrapped
(`dek_created_at`, seconds since 1970, little-endian at offset 40). The library sets it from
the system clock on a first wrap (`hkdfguard_wrap_dek`, `hkdfguard_generate_and_wrap_dek`,
the CLI's `wrap`, a delivery envelope) and at no other time: no argument, flag, policy or
envelope field supplies it, and re-wrapping copies it. A wrap whose clock reads before
2026-01-01 fails with `HKDFGUARD_ERR_INTERNAL_ERROR`. It is an authenticated claim from the
host's clock, not a trusted timestamp.

Two optional `REG_DWORD` policy values bound a DEK's age (60 to 315360000 seconds, absent by
default; the first above the second makes the policy invalid):

- `PayloadEncryptMaxAgeSeconds`: past it, `hkdfguard_encrypt` and
  `hkdfguard_encrypt_wrapped` return `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED` (-119); decrypt
  continues. `hkdfguard_unwrap_dek` can't apply it.
- `PayloadMaxAgeSeconds`: past it, every use returns `HKDFGUARD_ERR_PAYLOAD_EXPIRED`
  (-120): unwrap, opening a session, re-wrapping, and every encrypt and decrypt on an open
  session, which is ended and wiped.

Sessions compare the wall clock with both deadlines on every call, so a limit takes effect
on time. With a limit set, a payload dated more than 300 seconds ahead is refused as
expired. Event 2014 records each refusal, once per payload and limit per process.

### Re-wrapping a DEK

```c
int hkdfguard_rewrap_dek(
    const char* service, const uint8_t* payload, int payload_len,
    uint8_t* out, int* out_len);
```

Unwraps the payload in protected memory, with every check `hkdfguard_unwrap_dek` makes,
then wraps the same DEK under the service's current KEK with a new salt and nonce, keeping
`dek_created_at`. The DEK never crosses the ABI. It is for KEK rotation and provider
migration: once every payload is re-wrapped, the old KEK can be retired. Values encrypted
under the DEK are unaffected. A payload past `PayloadMaxAgeSeconds` is refused; one past
only the encrypt limit can be re-wrapped, keeping its age. `out` takes
`HKDFGUARD_WRAPPED_MAX_LEN` bytes and must not overlap `payload`; every failure after the
size check zeroes it. Event 1016 records each re-wrap. For key files, the CLI's `rewrap`
does this and replaces the file.

### Memory protection

Each session's keys live in one allocation of dedicated pages, made once when the session
opens and never moved:

| Property | How | When it can't be had |
|---|---|---|
| Locked in RAM | `VirtualLock` | The process's minimum working set is too small: `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`, unless `SessionRequireLockedMemory` is `0`, which opens unlocked and writes event 1012 once per process. The library never raises the working set itself (no `SetProcessWorkingSetSize`): the host does, as below. |
| Out of crash dumps | `WerRegisterExcludedMemoryBlock` | Best effort: Windows Error Reporting's own reports leave the pages out; a dump taken by other tools (`MiniDumpWriteDump`, procdump) does not consult it. `hkdfguard_harden_process` keeps same-user dumpers out. |
| Guard pages | a `PAGE_NOACCESS` page each side | always |
| Out of the kernel's ordinary reach | VBS enclave, only with `SessionUseVbsEnclave` | Not in this build: `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`. |
| Wiped | `SecureZeroMemory` when a session ends, a region is swapped out, or a reveal fails, then `VirtualUnlock` and `VirtualFree` | always |

**Sizing.** One session locks 28 KiB: two key regions (active and staging) of 13,888
bytes each, rounded up to 7 pages. Most of it is CNG key objects: each session pools up to
4 key handles per algorithm, CNG doesn't document one key handle as safe for concurrent
`BCryptEncrypt`/`BCryptDecrypt`, and each handle's key object (3,262 bytes for AES-256-GCM,
166 for ChaCha20-Poly1305) is key material, so it is locked too. The process's own keys add
one 4 KiB page, once. Windows' default minimum working set (200 KiB) fits about 6 sessions,
fewer than the default `SessionMaxSessions` of 8, and less in a process that locks other
memory. A host that uses more than a few key files raises its minimum working set by
`4 KiB + 28 KiB × SessionMaxSessions` before its first call
([docs/admin-guide.md](docs/admin-guide.md#locked-memory-and-the-working-set) shows how).

What a session actually got is recorded in its event 1008 as `memory_protection`: locked
0x01, no-dump 0x02, guard pages 0x10 (0x04 no-fork and 0x08 isolated are never set by this
build). The 4 KiB page, protected the same way, holds two per-process keys: one for a
commitment to each session's DEK, and one that names encryption budgets without
fingerprinting the keys.

### Encrypt and decrypt: reveal path

A cached key is protected for its whole life, so the moment it is made is too. Every
reveal, the first and each refresh, works in the *staging* region of the session's locked
pages: the KEK's provider writes the wrapping key straight into it (`NCryptSignHash` or
`NCryptKeyDerivation` for version 2; for version 1 the ECDH shared secret, then the HKDF,
whose CNG hash objects are placed there too), the DEK is decrypted in place there with an
AES-GCM key object also placed there, the wrapping key is wiped as soon as the decryption
returns, the DEK is checked against the session's commitment and the ChaCha subkey derived,
and only then is staging swapped with the active region under the session's exclusive lock
and the old region wiped. A failed or abandoned reveal wipes staging. Nothing on the way
goes through an ordinary heap buffer of this library's. `hkdfguard_unwrap_dek` runs the
same code, with its working memory on the stack instead, and behaves exactly as before.

Some components keep copies in memory they allocate themselves, which HKDFGuard can't place
or wipe. These are all the ones known:

| Provider | Component | What it holds | For how long | Wiped? |
|---|---|---|---|---|
| TPM | Microsoft Platform Crypto Provider and TBS (in this process) | the `NCryptSignHash` HMAC result (version 2's wrapping key), or the ECDH shared secret (version 1), in their command and response buffers | the call, then until the memory is reused | Unknown: both are opaque |
| TPM, version 1 | Platform Crypto Provider | the shared secret, behind the `NCryptSecretAgreement` secret handle | until the handle is freed, straight after the secret is extracted | Unknown |
| Software KSP | the key isolation service (`lsass.exe`) | the same values, computed there | `lsass`'s choice | Unknown: outside this process |
| Software KSP | the local RPC runtime (in this process) | the same values, marshalled back from `lsass` | until the memory is reused | Unknown |
| All | CNG (`bcrypt.dll`) | temporary cipher and HMAC state on its own stack during each call | the call | Unknown |

CNG has no verify-before-decrypt mode for AES-GCM or ChaCha20-Poly1305: `BCryptDecrypt` may
write plaintext before it reports a bad tag. Decrypt therefore zeroes all of `out`'s
declared capacity on every failure, as unwrap does, and a failed tag check never leaves
plaintext there.

### Support

| Windows | Encrypt and decrypt |
|---|---|
| Windows 11 | Supported. Both algorithms. |
| Windows Server 2022 (20348) and later | Supported. Both algorithms. |
| Windows 10 22H2 (19045), Windows 10 LTSC 2021 (19044) | Not supported. CNG there is expected to lack ChaCha20-Poly1305 (`HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED`); AES-256-GCM calls are not refused, but are neither tested nor supported. |

`SecurityAssumptions.md` section 18 records which builds this was established on.

## Command-line tool

Arguments are taken as the Unicode text they were typed as and handed to the library as
UTF-8, with no code-page conversion in between: a path, service name or group name with
characters outside the system code page is used exactly, never best-fit mapped to a
look-alike (`ā` is not `a`). Output is written as Unicode on a console, whatever its code
page, and as UTF-8 when redirected to a file or pipe. For the same reason `--key-file-path`
and `--dek-file` refuse any name Windows would rewrite or redirect: a folder or file name
ending in a dot or space (Windows drops it), a reserved device name such as `CON`, `NUL`,
`COM1` or `LPT1`, with or without an extension (Windows programs open the device instead),
and a path ending in a separator.

`tools/hkdfguard_cli.cpp` builds `hkdfguard.exe`, a thin
wrapper around the ABI above with these subcommands: `provision`, `wrap`, `rewrap`, `protect`,
`status`, `retire` and `decrypt`, and `delivery-key`, `delivery-signer`, `signer-key`,
`seal-dek` and `attach-signature` for
envelope delivery.

It hardens itself before reading anything. It calls
`hkdfguard_harden_process_with_flags(HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE)`, so
crash reports leave out the heap, and no same-user process can dump, debug or inject into
it, including through threads the key storage provider starts later. If hardening
fails, the CLI refuses to run. Every copy of the DEK (or `protect`'s secret) the CLI makes, both the text it reads
and the decoded bytes, lives in one buffer. That buffer is locked into RAM with
`VirtualLock`, so it is never written to the page file, and it is wiped before it is
freed. Stdin is read with `ReadFile`, not through the C runtime's buffered stream, which
would keep a copy that can't be wiped. If the lock fails, the CLI warns and continues.
Windows has no way to lock a whole process's memory, so the library's own transient
copies while it wraps are not locked. Hardening still keeps them out of crash reports and
away from other processes.

- **`provision`** - always calls `hkdfguard_create_kek`, which creates the KEK if it
  is missing and otherwise re-verifies the existing key's properties and ACL (failing
  with `HKDFGUARD_ERR_KEK_INVALID` on a pre-planted or widened key). Never wraps a
  DEK, never touches a file. This is the *only* subcommand that can create a KEK. Run
  it elevated: creating a KEK requires elevation (see "Deployment model" above), and
  verifying an existing one reads its ACL, which a key-use-only account cannot do.
  Afterwards it prints the KEK's fingerprint (`hkdfguard_kek_fingerprint`). Record it:
  `retire` requires it, and on a later run it lets you confirm that the KEK is still
  the one you provisioned, not one another administrator planted under the same name.

  ```
  hkdfguard.exe provision --service-name|-sn <name>
  ```

- **`wrap`** - calls `hkdfguard_wrap_dek` only, against an *already-provisioned* KEK;
  it never creates one (a missing KEK fails with `HKDFGUARD_ERR_KEK_NOT_FOUND` and a
  hint to run `provision` first). The DEK is 32 raw bytes, base64-encoded, read from
  **stdin** rather than a command-line argument, specifically so it never appears in
  this process's `argv`, where another process on the same host could otherwise read
  it via a command-line/process listing (e.g. a WMI query) for the life of the run.
  The input rules are strict: standard base64 (`+/`, padded,
  as `[Convert]::ToBase64String` writes it), at most 64 bytes, with one trailing newline
  (LF or CRLF) allowed and no other whitespace. A leading UTF-8 byte-order mark is
  skipped, and UTF-16 input is refused with a message saying so.
  `--dek-file <path>` reads the same text from a file instead. The file must be on a
  local drive, a regular file with no link, junction or
  8.3 name at or above it, and owned by SYSTEM, Administrators or you. Its DACL must grant
  nothing to anyone else, not even read, since it holds the plaintext DEK. All of this is
  checked on the open handle; a refusal says how to fix the ACL with `icacls`. Decoding is
  constant time with respect to the DEK text (no branch or table lookup depends on it),
  and any malformed input gets one fixed message that
  names no character or offset, so a mistyped DEK never ends up in a log. `--dek-stdin`
  refuses an interactive console: pipe the DEK in rather than typing or pasting it, so
  it isn't echoed or kept in the scrollback.

  ```
  hkdfguard.exe wrap --key-file-path|-kf <path> --service-name|-sn <name> (--dek-stdin | --dek-file <path>)
                     [--group|-g <name>] [--force|-f] [--fingerprint|-fp <hex>]
  ```

  `wrap` prints the fingerprint of the KEK it used. `--fingerprint` writes nothing unless
  that is the KEK, and leaves an envelope's delivery unrecorded: under `PreferTpm`, it is
  how to be sure a TPM failure didn't put the DEK under a software KEK.

  The wrapped **file's** Windows ACL is protected (nothing inherited) and grants the
  owner read/write and no one else. The owner is the token owner, so Administrators when
  `wrap` runs elevated. The optional `--group|-g` adds that group, read-only. This has
  nothing to do with the KEK's own ACL, which is
  governed entirely by machine policy (see "Deployment model" above), not by anything
  passed on this command line. Name a dedicated group for the service that will read
  the file, for example a local group `App_1234` whose only member is that service's
  account. The group must already exist. Over-broad groups are refused, because anyone
  who can read the file can copy it, and the payload format deliberately allows an
  older payload to be swapped in (see above). Refused groups are `Everyone`,
  `Authenticated Users`, `BUILTIN\Users`, `BUILTIN\Guests`, `NT AUTHORITY\Local account`,
  `NT SERVICE\ALL SERVICES`, `This Organization`, the logon-type groups, the
  authentication-package groups (`NTLM Authentication` and its siblings), `IUSR` and
  `IIS_IUSRS` (every anonymous IIS request and every IIS application pool), `DIALUP`,
  `OTHER ORGANIZATION`, the local SAM's `None` group and the anonymous and NULL
  principals - the same set refused as a
  KEK key-use group. As for a
  key-use group, the group must be on this host (a local group, `BUILTIN`, `NT AUTHORITY`
  or `NT SERVICE`): a domain group is refused, since its members could never be granted
  the KEK to unwrap the file. Repeating any flag (`-kf`, `-sn`, `-g`, `-f`, `-fp`, the DEK source)
  is a usage error rather than the last value winning.

  `--key-file-path` must be a real local file reached through real directories. A
  symbolic link, junction, or other reparse point at the path or anywhere above it
  is refused, never followed, with or without `--force` - so a link planted in the
  output directory cannot redirect a (possibly elevated) `wrap --force` at some other
  file. Paths through a SUBST or mapped network drive are refused for the same
  reason; put the file on a real local path. So is a path that spells any folder with
  its 8.3 short name (`PROGRA~1`): use full names, and expand a path taken from `%TEMP%` or
  another environment variable first, since Windows can set those with short names. An
  existing file with more than one
  hard link is refused too, so `--force` cannot overwrite a file at some other path
  that shares its data.

  The folders above `--key-file-path` must be ones `hkdfguard_open_file` will read from
  (see above): owned by an account it trusts under the security model in force, and -
  below the drive root - letting no other account create, delete or rename entries in
  them. `wrap` asks the library who is trusted, so the two can't disagree. `wrap`
  checks this up front, before it reads the DEK or touches a key storage provider, and
  refuses with the folder, the account and the `icacls` commands that fix it (or, for
  `C:\ProgramData` and `C:\Windows\Temp`, a pointer to a folder of its own instead). `wrap`
  never creates a missing folder - one it made would inherit its parent's permissions,
  create rights included - so prepare the folder first, as
  [docs/admin-guide.md](docs/admin-guide.md#where-to-keep-key-files) describes.

  Under the production security model, `wrap` persists a key file only for an elevated
  administrator or a member of a deployer group; for any other account it refuses before
  touching the file, since `hkdfguard_open_file` would refuse a key file that account
  wrote. Wrapping in memory through the library is not restricted.

- **`protect`** - `wrap`, for a secret (a password, 1 to 256 bytes) bound to
  `--secret-name`, with `hkdfguard_wrap_secret`. `--key-file-path` writes a key file under
  all of `wrap`'s rules, for `hkdfguard_open_secret_file` to read; `--stdout` prints the
  payload as base64 instead, everything else going to stderr. Store that only where an
  administrator or a deployer can write.
  - The secret is read as it is, less a leading UTF-8 byte-order mark and one trailing
    newline (LF or CRLF). Give a binary secret, or one that ends in a newline, with
    `--base64`.
  - `--secret-file` has `--dek-file`'s rules. The secret is never a command-line argument,
    and is never read from a console.
  - `--fingerprint` writes nothing unless the secret was wrapped under that KEK.
  - `--secret-envelope-stdin` and `--secret-envelope-file` take a sealed secret instead: see
    "Delivering a secret sealed" below.

  ```
  hkdfguard.exe protect --service-name|-sn <name> --secret-name|-sid <name>
      (--secret-stdin | --secret-file <path>) [--base64] | --secret-envelope-stdin | --secret-envelope-file <path>
      (--key-file-path|-kf <path> [--group|-g <name>] [--force|-f] | --stdout) [--fingerprint|-fp <hex>]
  ```

- **`rewrap`** - re-wraps a key file's DEK under the service's current KEK, with
  `hkdfguard_rewrap_dek`, so the old KEK can be retired. It runs under `wrap`'s rules
  (an elevated administrator or, under the production model, a deployer), reads the file
  with every check `hkdfguard_open_file` makes, and replaces it atomically in the same
  folder.
  - The original's access list must be the exact shape `wrap` writes: protected, its owner
    with read, write and delete, and at most one non-over-broad reader with read only.
    Anything else is refused, unchanged.
  - The new file is owned by the caller, with `wrap`'s protected DACL and the same reader.
  - It re-reads the original before the swap and refuses if it changed meanwhile.
  - It takes no DEK and no creation time: the DEK's `dek_created_at` is carried over.
  - A file already under the current KEK is left alone: exit 1, or exit 0 when
    `--fingerprint` names that KEK. With `--fingerprint`, it re-wraps only to that KEK.
  - Event 1016 is written once the file holds the new payload. If the new payload was
    never written, event 2005 names the key file instead.
  - It prints the old and new KEK fingerprints and the creation time.

  ```
  hkdfguard.exe rewrap --key-file-path|-kf <path> --service-name|-sn <name> [--fingerprint|-fp <hex>]
  ```

- **`status`** - read-only. Reports the payload version this host uses, whether the
  service has a KEK of that version, which provider holds it and its fingerprint. It also
  lists any other key under the service's name: on the provider the `KeyStoragePolicy`
  doesn't select, or of the other payload version. Such a key is unused today, but a
  policy change would pick it up. Exits `0` whenever it got a definite answer (present,
  absent, corrupt or unusable) and `1` when it couldn't tell (for example, access
  denied, or a TPM that can't be reached to check a version 2 TPM KEK).

  It also prints the security model in force and whether the calling account may persist
  key files under it.

  ```
  hkdfguard.exe status --service-name|-sn <name>
  ```

- **`retire`** - deletes a service's KEK. **Every DEK wrapped under it becomes
  permanently unrecoverable**, so retire a KEK only after the service has moved to a
  new, versioned service name. It is the only command that deletes keys. It lives in
  the CLI, not the library, so no application that loads `HkdfGuard.dll` can wipe a
  KEK in one call. It must run elevated, and it deletes only after the operator proves
  which key they mean:

  - `--fingerprint|-fp <hex>`: the 64 hex characters `provision` printed. The key under
    the service's name must be a valid KEK with exactly that fingerprint.
  - `--corrupt`: for a key under the service's name that definitely fails its KEK
    checks, so has no fingerprint - for version 1, a key that is not a P-256 ECDH key;
    for version 2, a key that is not the TPM's HMAC-SHA-256 key or the software key
    store's SP 800-108 key, or is exportable. A key that merely couldn't be checked is
    never treated as corrupt, and neither is a version 2 key whose only fault is its
    access list: `status` reports that as `access list invalid`, and the fix is to restore
    the ACL, not to retire the key.

  It retires the KEK of this host's payload version; `--version 1|2` picks the other's.
  A service can have a key on both the TPM and the software provider. Then `retire`
  refuses to choose, and `--provider tpm|software` picks one. A version 1 key is opened
  once, checked, and deleted through that same handle, so what is deleted is exactly what
  was checked; a version 2 key is checked and deleted by the library's own version 2
  code, which the CLI compiles in. The name is then re-opened to confirm the key is gone.
  Each retirement is logged as event 1004 with the fingerprint and the calling user.

  ```
  hkdfguard.exe retire --service-name|-sn <name> (--fingerprint|-fp <hex> | --corrupt)
                       [--provider tpm|software] [--version 1|2]
  ```

- **`decrypt`** - decrypts one value and prints the plaintext; see "Decrypting a value"
  below. It calls `hkdfguard_decrypt` like any other caller and never handles the DEK.

  ```
  hkdfguard.exe decrypt --key-file-path|-kf <path> --service-name|-sn <name>
                        --algorithm|-alg aesgcm256|chachapoly
                        (--value|-v <base64> | --value-stdin | --value-file <path>)
                        (--secret-name|-sid <name> [--purpose configuration|cache]
                         | --purpose none | --aad-hex <hex>)
                        [--raw | --base64]
  ```

Example, from an elevated PowerShell prompt - provisioning a KEK once, then wrapping a
freshly-generated DEK under it on every later release:

```powershell
# One-time, elevated: create the KEK for this service if it doesn't already exist.
.\hkdfguard.exe provision --service-name myapp

# One-time: a dedicated local group for the account that will read the wrapped file.
net localgroup App_1234 /add
net localgroup App_1234 "NT SERVICE\MyAppService" /add

# One-time: a key folder no other account can create, delete or rename entries in
# (not under C:\ProgramData - see docs/admin-guide.md, "Where to keep key files").
# Deployers may create files in it, so they can write key files with wrap; everyone else
# reads. Each key file wrap writes carries its own ACL.
.\hkdfguard.exe setup-key-dir --path C:\HkdfGuardKeys
.\hkdfguard.exe setup-key-dir --path C:\HkdfGuardKeys\myapp

# Every release, as a deployer or elevated administrator: mint a random 32-byte DEK and
# wrap it, piping the base64 DEK to the tool's stdin rather than passing it as an argument.
$dekBytes = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($dekBytes)
$dekBase64 = [Convert]::ToBase64String($dekBytes)
$dekBase64 | .\hkdfguard.exe wrap `
    --key-file-path C:\HkdfGuardKeys\myapp\myapp.v1.key --service-name myapp `
    --dek-stdin --group App_1234 --force
```

### Delivering a DEK in an envelope

A plaintext `wrap` means the DEK exists in the pipeline, in transit and in whatever
carries it to the host. With envelope delivery
([ADR-0004](docs/adr/0004-signed-ml-kem-dek-delivery.md), spec
[dek-delivery-v1.md](docs/specs/dek-delivery-v1.md) and its
[Windows companion](docs/specs/dek-delivery-v1-windows.md)), the pipeline instead
encrypts the DEK to an ML-KEM-1024 key held by this host for the service, and signs the
result with an ML-DSA-87 key that the host's policy pins. `wrap --dek-envelope-file`
works in a fixed order:

1. It checks everything public: the service, the delivery key, that the signer is
   pinned, the signature, the validity window and replay.
2. Only after all of that does it unseal the delivery key, decapsulate and decrypt the
   DEK.
3. It wraps the DEK exactly as a plaintext `wrap` does, and writes the same key file.

Applications see no difference.

- Needs Windows 11 24H2 or Windows Server 2025 (CNG ML-KEM and ML-DSA) and payload
  version 2. On older Windows, plaintext `wrap` keeps working.
- The delivery code is in `hkdfguard.exe` only. `HkdfGuard.dll` exports none of it.
- An envelope is refused from its sender's `--expires-in` on, and from the age
  `DeliveryMaxEnvelopeLifetimeSeconds` (an hour by default) on, whichever comes first.
- An unknown value name or subkey under `HKLM\Software\Policies\HkdfGuard` makes `wrap`,
  `protect` and the `delivery-key` commands fail with `POLICY_INVALID`, so a misspelled
  setting is never silently ignored.
- `RequireSignedDelivery` makes the CLI refuse plaintext DEKs for some services or all of
  them (status -138, event 2013). It does not stop an application that calls
  `hkdfguard_wrap_dek` itself.
- A signer key must be used for delivery envelopes and nothing else. A KMS or HSM that
  signs the 64-byte `mu` from `seal-dek --unsigned` signs it blind, so it should sign
  only for this pipeline.
- Deliver envelopes for a service in the order they were sealed: an envelope older than
  one already accepted is refused as replayed.

```
hkdfguard.exe delivery-key create|rotate --service-name|-sn <name> --public-key-out <path>
hkdfguard.exe delivery-key retire --service-name|-sn <name> --fingerprint|-fp <hex>
hkdfguard.exe delivery-key show --service-name|-sn <name> (--public-key-out <path> | --stdout) [--previous]
hkdfguard.exe delivery-signer fingerprint --public-key <path> [--service-name|-sn <name>]
hkdfguard.exe signer-key create --private-key-out <path> --public-key-out <path>
hkdfguard.exe seal-dek --service-name|-sn <name> --to <encapsulation-key-file> --to-fingerprint <hex>
              --expires-in <seconds | Ns | Nm | Nh> (--dek-stdin | --dek-file <path>) --out <path>
              (--sign-key <signing-key-file>
               | --unsigned --signer-public-key <path> --message-out <path> --mu-out <path>)
hkdfguard.exe attach-signature --envelope <unsigned-envelope-file> --signature <path> --out <path>
hkdfguard.exe wrap ... (--dek-envelope-stdin | --dek-envelope-file <path>)
```

```powershell
# Host, one-time, elevated (after provision): make the service's delivery key and hand
# its public key and fingerprint to the pipeline.
.\hkdfguard.exe delivery-key create -sn myapp --public-key-out C:\Temp\myapp.ek

# Pipeline, one-time: a signing key. Pin its fingerprint on the host; the command
# prints the reg add line that does it.
.\hkdfguard.exe signer-key create --private-key-out signer.key --public-key-out signer.pub
.\hkdfguard.exe delivery-signer fingerprint --public-key signer.pub -sn myapp

# Pipeline, every release: seal and sign the DEK for this host.
$dekBase64 | .\hkdfguard.exe seal-dek -sn myapp --to myapp.ek --to-fingerprint <delivery key fingerprint> `
    --expires-in 15m --dek-stdin --sign-key signer.key --out myapp.envelope

# Host, every release, as a deployer: verify, unseal and wrap.
.\hkdfguard.exe wrap -kf C:\HkdfGuardKeys\myapp\myapp.v1.key -sn myapp `
    --dek-envelope-file myapp.envelope --group App_1234 --force
```

The installer creates the delivery directory, `C:\Program Files\HkdfGuard\Delivery`,
and its `state` folder. The administration guide's
"[Deliver DEKs in signed envelopes](docs/admin-guide.md#deliver-deks-in-signed-envelopes)"
section covers its permissions, the policy values, rotation and troubleshooting.

### Delivering a secret sealed

A secret can arrive the same way, each in a file of its own
([ADR-0008](docs/adr/0008-sealed-secrets.md), spec
[secret-delivery-v1.md](docs/specs/secret-delivery-v1.md)): sealed for one service, one
secret name and one host, to the service's delivery key, by a signer pinned for it. `protect`
opens it with the checks above, in the same order, and wraps it as it wraps a plaintext
secret:

```powershell
.\hkdfguard.exe protect -sn myapp -sid ssl.certificate --secret-envelope-file ssl.certificate.sealed `
    -kf C:\HkdfGuardKeys\myapp\ssl.certificate.key --group App_1234
```

- Windows only receives sealed secrets. `hkdfguard-pipeline seal-secret`, on Linux, makes
  them; there is no Windows command for it.
- Each secret has its own replay state, so different secrets and the DEK can arrive in any
  order. Two versions of one secret must arrive in the order they were sealed.
- `DeliveryRequireSignedSecrets` makes `protect` refuse plaintext secrets for some services
  or all of them, as `RequireSignedDelivery` does for `wrap` (status -138, event 2013).
  `hkdfguard_wrap_secret` does not consult it.

### Decrypting a value

`decrypt` reveals one value written by `hkdfguard_encrypt`, or by the .NET, Go, Java,
Node or Python ports, under the DEK in a key file. It is specified in
[`docs/specs/aead-sessions-v1.md`](docs/specs/aead-sessions-v1.md) section 15, the same
on every platform.

- **The value** is bare, strict, padded standard base64. The ports write
  `enc::v<n>::` in front of it: strip that first. Give it as `--value`, which is
  acceptable because it is ciphertext, or with `--value-stdin` or `--value-file <path>`
  (at most 1 MiB, one trailing LF or CRLF ignored). A `--value-file` follows the same
  path rules as `--dek-file`: a local path with no link in it, a regular file, and no
  8.3 name. Its owner and access list are not checked, because it holds ciphertext.
- **The AAD** must be the one the value was bound to. `--secret-name` gives the ports'
  own: `HkdfGuard.EncryptedConfiguration:` (`--purpose configuration`, the default: the
  .NET encrypted configuration, pipeline output, `secrets.json` and per-file secrets) or
  `HkdfGuard.Cache:` (`--purpose cache`), followed by the name with ASCII `a`-`z`
  upper-cased and every other character unchanged. `--purpose none` binds no AAD.
  `--aad-hex <hex>` gives the AAD outright, for interop testing.
- **The output** is the plaintext then a newline. The plaintext must be UTF-8, and when
  stdout is a console it is written as Unicode and refused if it holds a control
  character that could rewrite the console (a C0 control other than tab or line feed,
  DEL, or a C1 control). `--raw` writes the exact bytes and nothing else. `--base64`
  writes their base64 and a newline. Both put stdout in binary mode.

The plaintext is held only in a buffer locked into RAM with `VirtualLock`, and wiped
before the CLI exits. The value and the AAD are wiped too. If the buffer can't be locked,
`decrypt` refuses to run. The CLI hardens itself as for `wrap`. Running `decrypt` needs
no deployer role: only what the application itself needs, which is read access to the
key file and use of the KEK. The library's audit trail covers it: event 1008 for the
session, with `hkdfguard.exe` as the process and `op=hkdfguard_decrypt`, and 2011 when
authentication fails.

On failure it exits `1` and writes nothing to stdout. A value that isn't valid says
`value is not a valid encrypted value`. A plaintext that text mode refuses says
`plaintext is not printable text; use --raw or --base64`. A library failure names its
`HKDFGUARD_ERR_*` code. `HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED` means the key file,
service, secret name, purpose or algorithm is wrong, or the value was altered. No
message contains the value, the plaintext or the AAD.

```powershell
# A value from appsettings.json, as the .NET configuration provider wrote it.
$value = 'enc::v1::cHFyc3R1dnd4eXp7ROLIUda7...'
.\hkdfguard.exe decrypt -kf C:\HkdfGuardKeys\myapp\myapp.v1.key -sn myapp `
    -alg aesgcm256 -sid ConnectionStrings:Db -v ($value -replace '^enc::v\d+::', '')

# Straight into the program that needs it, never through a variable.
$value -replace '^enc::v\d+::', '' |
    .\hkdfguard.exe decrypt -kf C:\HkdfGuardKeys\myapp\myapp.v1.key -sn myapp `
        -alg aesgcm256 -sid ConnectionStrings:Db --value-stdin --raw |
    .\consumer.exe
```

Assigning the output to a variable (`$secret = .\hkdfguard.exe decrypt ...`) keeps the
secret in the shell's memory for as long as the variable lives. Above all, putting it
in an environment variable hands it to every process started from that shell. Prefer
piping `--raw` straight into the program that needs it.

`--help`/`-h` at the top level, or after any subcommand, prints the usage text. Exit code `0` is success, `2` is a usage/argument error (nothing was attempted),
and `1` is an operational failure (parsing succeeded but the operation itself failed -
see the printed `error: ...` text and `include/hkdfguard.h`'s `HKDFGUARD_ERR_*` codes
for what it means). There is no `unwrap` subcommand - `decrypt` reveals a value, never
the DEK, and unwrapping is DLL-only; see
"Consuming from other languages" below for calling `hkdfguard_unwrap_dek` directly.

## Building

Requires CMake 3.20+, a Windows 10/11 SDK, and an MSVC C++20 toolchain (Visual Studio
2022 Build Tools with the "Desktop development with C++" workload, or equivalent).

**Recommended: `scripts\run-build-test-verify.bat`.** Double-click it, or run it from
any shell. It's a thin, self-elevating wrapper: if the shell it's launched from isn't
already Administrator, it relaunches itself with a UAC prompt, then hands off to
`scripts\Build-Test-Verify.ps1` (below) and forwards it any arguments you passed.
Elevation is required up front because both `ctest` and the end-to-end verification
step create machine-wide KEKs.

```
scripts\run-build-test-verify.bat [-Configuration Release] [-Group "Some Group"] [-NoCleanup]
```

**`scripts\Build-Test-Verify.ps1`** does the actual work, and can also be run directly
from an *already*-elevated shell (it checks for Administrator itself and refuses to
proceed otherwise) if you'd rather skip the UAC prompt:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\Build-Test-Verify.ps1 -Configuration Debug -Group App_1234
```

It locates the MSVC/CMake/Ninja toolchain from the Visual Studio Build Tools install,
configures and builds the project, runs the full `ctest` suite (see below), then does
one further end-to-end check outside of `ctest`: provisions a throwaway KEK, wraps a
random 32-byte DEK with the real CLI, and independently unwraps it via a direct
P/Invoke call into the built DLL - proving the CLI's output is actually consumable by
an external caller, not just by the CLI itself. Parameters:

- **`-Configuration`** (`Debug` or `Release`, default `Debug`) - the CMake build
  configuration to use.
- **`-Group`** (default `Administrators`) - the group passed to the verification
  wrap's `--group`, i.e. who gets read-only access to the throwaway wrapped-key file
  it produces. It must be an existing group that `--group` accepts, so not an
  over-broad one such as `Users`; the default is used because it exists on every
  machine.
- **`-NoCleanup`** - skip deleting the verification KEK and wrapped-key file
  afterward, if you want to inspect them.

Every build compiles with `/W4 /permissive- /WX /analyze`: any compiler warning or
static-analysis finding fails it. **`scripts\Build-Analysis.ps1`** (x64, elevated
for the full suite) goes further, in its own `build-analysis\` folder: it builds
every target - tests, fuzzers and benchmark included - with clang-tidy (the checks in
`.clang-tidy`, every finding an error) and AddressSanitizer, then runs `ctest`
against those instrumented binaries. CI runs it on every push. The same switches are
CMake options, for a build of your own: `-DHKDFGUARD_CLANG_TIDY=ON` (Ninja or
Makefile generators only) and `-DHKDFGUARD_ENABLE_ASAN=ON` (x64 only; test builds,
never ship them).

```powershell
powershell -ExecutionPolicy Bypass -File scripts\Build-Analysis.ps1
```

Or build and test manually, from an already-elevated shell:

```
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Debug
cmake --build build --config Debug
ctest --test-dir build -C Debug --output-on-failure
```

**`ctest` must run from an elevated (Administrator) shell.** `hkdfguard_create_kek`
creates a machine-wide KEK (`NCRYPT_MACHINE_KEY_FLAG`) the first time a given service
name is used, and that creation step fails outright without elevation - see "Deployment
model" above.

The suites keep their key files under `%TEMP%`, outside the default key file root. An
elevated run pins `KeyRootPaths` to its own folders and puts back what was there
(`tests/test_support.h`, `tests/KeyRootPaths.ps1`). An unelevated run can't set machine
policy: the checks that read key files through `HkdfGuard.dll` or `hkdfguard.exe` fail with
-40 unless `KeyRootPaths` already lists your temp folder by its long name, the way such a
run already relies on `SecurityModel` being `1`.

This produces `build/HkdfGuard.dll` (+ its `.lib` import library),
`build/tools/hkdfguard.exe` and the example program
`build/examples/example_encrypt_decrypt.exe`, and registers these tests with `ctest`,
among others:

- **`roundtrip`** (`tests/test_roundtrip.cpp`, built to `build/tests/test_roundtrip.exe`)
  exercises the public ABI end to end, by linking directly against the built DLL: KEK
  provisioning (`hkdfguard_kek_exists`/`hkdfguard_create_kek`, including that wrap fails
  with `KEK_NOT_FOUND` before a KEK is provisioned), a basic wrap/unwrap roundtrip and
  KEK reuse across repeated calls, case-insensitive service names, the `KeyUseGroups`
  policy (rejecting over-broad/non-local/non-group entries before touching the key
  store), all three `KeyStoragePolicy` values (`RequireTpm`/`SoftwareOnly`/`PreferTpm`,
  forced via an internal test-only seam so this doesn't depend on the machine's real
  registry policy or TPM availability), invalid-argument and buffer-too-small handling,
  that the output buffer is zeroed on every malformed-payload/authentication-failure/
  KEK-mismatch path, and `hkdfguard_generate_and_wrap_dek`. It never spawns the CLI. Run
  it directly (the DLL must be findable - `ctest` arranges this automatically via
  `tests/CMakeLists.txt`'s `ENVIRONMENT PATH` property, but a direct run needs it on
  `PATH` yourself):

  ```
  build\tests\test_roundtrip.exe
  ```

- **`cli`** (`tests/test_cli.ps1`) exercises `hkdfguard.exe`'s own
  subcommand dispatch, argument parsing, validation, and file-handling by spawning the
  real built `.exe` as a subprocess - including, when elevated, a full
  provision-then-wrap-then-`--force`-overwrite run through it, and (unconditionally,
  since it needs no elevation) that `wrap` against a never-provisioned service reports
  a clear error rather than silently failing or creating a KEK. It takes the CLI's path
  as a required parameter, so it can also be pointed at any build of the tool:

  ```powershell
  powershell -ExecutionPolicy Bypass -File tests\test_cli.ps1 -CliExePath build\tools\hkdfguard.exe
  ```

- **`harden_process`** (`tests/test_harden_process.cpp`) checks
  `hkdfguard_harden_process` from outside the hardened process: it starts a copy of
  itself, hardens it, and confirms a same-user process can no longer dump, debug or
  inject into it.

- **`roles`** (`tests/test_roles.ps1`, with `tests/role_probe.cpp`) checks the
  production security model with real, separate accounts. It creates a throwaway
  deployer account and application account, then runs the CLI and a small probe of the
  public ABI as each: the deployer persists a key file, the application unwraps it and
  wraps ephemeral keys, and the application is refused when it tries to persist or
  overwrite a key file. Elevated only; skipped otherwise.

- **`aead`**, **`aead_sessions`**, **`no_seams`** and **`cli_decrypt`** cover encrypt and
  decrypt. `aead` (`tests/test_aead.cpp`) checks the format and the ABI's argument rules
  against the spec's known-answer vectors, and that the reveal path behind
  `hkdfguard_unwrap_dek` gives the same codes and DEKs as before. `aead_sessions`
  (`tests/test_aead_sessions.cpp`) checks sessions end to end, elevated: refresh,
  suspension, idle eviction, key file replacement, the session limit, memory protection,
  caller identity under restricted and identification-level tokens, unloading, audit
  events and concurrency. A second local account is used too when `HKDFGUARD_TEST_USER` and
  `HKDFGUARD_TEST_PASSWORD` name one. `no_seams` checks that the shipped DLL contains none of
  the test-only seams these tests use. `cli_decrypt` (`tests/test_cli_decrypt.ps1`) runs
  `hkdfguard.exe decrypt` through every case of the spec's section 15.8.

Every test deletes what it creates - KEKs, accounts, groups, folders - and restores any
policy value it set for its run, so repeated runs leave the machine as they found it.
`roundtrip` and `cli` set `SecurityModel` to developer while they run the checks written
for it, and put the previous value back afterwards.

Run the full suite elevated on a machine with an active TPM to exercise the
`RequireTpm`/`PreferTpm` policy checks against the real TPM-backed ECDH + HKDF path
(`provider_type` resolves to 1, the Platform Crypto Provider) rather than just the
software fallback. The Software Key Storage Provider path (`provider_type` 2) shares the
same code apart from which NCrypt provider name is opened, and is exercised by the same
suite's `SoftwareOnly` policy check regardless of whether a TPM is present.

**TPM tests are the developer's and maintainer's responsibility.** CI runners and the
container tests have no TPM, so the TPM-only checks there print `[SKIP]` - a CI pass
does not cover them. Developers changing key storage code, and the maintainer before
tagging every release, must run `scripts\run-build-test-verify.bat -Configuration Release`
on a machine with an active TPM and confirm `TPM provider available: yes` and no
`[SKIP]` lines for the TPM sections (`PreferTpm, TPM probe error` and
`PreferTpm, existing TPM KEK fails verification`) in the roundtrip output.

### Benchmarks

`tests/bench_hkdfguard.cpp` measures latency (min, median, p95, p99, mean) and
throughput. It is built only on request, and only a Release build gives meaningful
numbers:

```powershell
cmake -S . -B build-bench -G Ninja -DCMAKE_BUILD_TYPE=Release -DHKDFGUARD_BUILD_BENCHMARKS=ON
cmake --build build-bench
$env:PATH = "$PWD\build-bench;$env:PATH"
build-bench\tests\bench_hkdfguard.exe --csv bench.csv
```

Not elevated, it times the CPU-only internals (hash-to-curve, the SP 800-108 framing,
AES-GCM, the wire format), plus `hkdfguard_open_file` if the machine is already in the
developer security model. Elevated, it also creates throwaway KEKs for payload versions 1
and 2 on the Software KSP and the TPM, and times `wrap_dek`, `unwrap_dek`,
`generate_and_wrap_dek` and `kek_fingerprint`, single-threaded and from 1/2/4/8 threads.
It then deletes those KEKs and restores the policy values it set (`ClassicalMode`,
`KeyStoragePolicy`, `SetupMinDelayMs`, `SecurityModel`).

Elevated, it also times `hkdfguard_encrypt` and `hkdfguard_decrypt`: the first call for a
key file (which opens its session) per provider and payload version, then 64 B, 1 KiB and
64 KiB under each algorithm with the session open, single-threaded and across threads.
Each is compared with CNG and the base64 codec called directly, which the CPU section
times, together with the caller-identity read every encrypt and decrypt makes.

`--service NAME` measures an existing KEK unelevated, under the machine's own policy; with
`--key-file PATH` as well, encrypt and decrypt against that existing key file.
`--filter TEXT` limits the run to matching rows. `--tpm-iterations`, `--iterations` and
`--threads` control how long the run takes.

`hkdfguard_create_kek` and `hkdfguard_kek_exists` are never timed, because their
deliberate setup floor would dominate the result. Each run records the CPU, the OS build
and the TPM's vendor and firmware, so results can be compared across machines.

`ctest` registers a `bench_smoke` run (`--quick`) when the option is on. It fails only if
an operation errors; timings are never pass/fail.

#### Results: encrypt and decrypt (spec §11.6)

Measured 2026-12-16: Release build, elevated, developer security model, default policy.
AMD Ryzen 5 7600 (6 cores, 12 logical processors), Windows 11 Home build 26300, AMD fTPM
(TPM 2.0, firmware 6.24.0.6). The figures are medians in microseconds, single-threaded,
2,000 iterations. "Direct" means CNG and the base64 codec called directly, with no
session, identity check or C ABI.

| Operation | Size | Library | Direct | Ratio |
|---|---:|---:|---:|---:|
| AES-256-GCM encrypt | 64 B | 0.9 | 0.3 | - |
| AES-256-GCM decrypt | 64 B | 1.3 | 0.6 | - |
| AES-256-GCM encrypt | 1 KiB | 1.4 | 0.8 | **1.75×** |
| AES-256-GCM decrypt | 1 KiB | 5.2 | 4.1 | 1.27× |
| AES-256-GCM encrypt | 64 KiB | 34.0 | 30.7 | 1.11× |
| AES-256-GCM decrypt | 64 KiB | 269.7 | 245.1 | 1.10× |
| ChaCha20-Poly1305 encrypt | 64 B | 1.0 | 0.4 | - |
| ChaCha20-Poly1305 decrypt | 64 B | 1.3 | 0.7 | - |
| ChaCha20-Poly1305 encrypt | 1 KiB | 2.9 | 2.4 | 1.21× |
| ChaCha20-Poly1305 decrypt | 1 KiB | 6.4 | 5.7 | 1.12× |
| ChaCha20-Poly1305 encrypt | 64 KiB | 134.0 | 133.6 | 1.00× |
| ChaCha20-Poly1305 decrypt | 64 KiB | 348.9 | 347.0 | 1.01× |

The spec's budget is at most 1.5× direct at 1 KiB. The ratio is shown only where the
budget applies, and at 64 KiB for scale. At 64 B the fixed cost dominates, at about
0.6 µs.

AES-256-GCM encrypt at 1 KiB misses the budget: 1.75× here, and 2.0× in an earlier run.
**This was accepted on 2026-12-16.** The direct call takes under 1 µs, so the library's
roughly 0.6 µs fixed cost shows up as a large ratio. That cost covers:

- the caller-identity read: 0.3 µs, through the per-thread cache in
  `SecurityAssumptions.md` section 18.4; an uncached read took 1.3-1.5 µs;
- the session lookup;
- the C ABI checks.

The other three 1 KiB rows are within budget.

The caller-identity read is timed on its own as `caller identity read
(ReadCallerIdentity)`: 0.3 µs median.

**The first call for a key file** opens its session: it unwraps the DEK and derives the
keys. It is 64 B, AES-256-GCM, median of 60:

| Payload version and KEK | First call |
|---|---:|
| v2, Software KSP | 1.9 ms |
| v1, Software KSP | 12.5 ms |
| v2, TPM (AMD fTPM) | 30.4 ms |
| v1, TPM (AMD fTPM) | 36.7 ms |

**Across threads**, 1 KiB on the same session, the median per call grows from 1.9 µs at
1 thread to 2.8 µs at 8 threads (AES-256-GCM encrypt). Throughput rises from about
520,000 to 2.26 million calls a second. Decrypt goes from 4.8 to 6.2 µs. ChaCha20-Poly1305
encrypt goes from 3.1 to 6.2 µs.

One open session locks 28 KiB (`BCRYPT_OBJECT_LENGTH`: 3,262 bytes for AES-256-GCM and
166 bytes for ChaCha20-Poly1305, with four handles pooled per algorithm).

## Testing and compatibility

This library has been exercised end to end - KEK creation, wrap, unwrap, and
the `RequireTpm`/`PreferTpm`/`SoftwareOnly` policy paths - against:

- **Intel PTT** (Platform Trust Technology - Intel's firmware TPM), via the
  Microsoft Platform Crypto Provider
- **AMD fTPM** (firmware TPM), via the Microsoft Platform Crypto Provider -
  see `SecurityAssumptions.md` section 4 for the specific provider quirks
  found (and accommodated in `src/kek_store.cpp`) on this vendor
- An **STMicroelectronics discrete TPM** (manufacturer `STM`, firmware
  71.12.17568.4100, TPM 2.0 library revision 1.16), via the Microsoft Platform
  Crypto Provider, on Windows 11 build 26200 - through the test suites
- The **Microsoft Software Key Storage Provider** (the software fallback
  path), which is vendor-independent

Payload version 2's TPM KEK - an HMAC-SHA-256 key in the Platform Crypto
Provider - has run on all three hardware TPMs above: the AMD fTPM, Intel PTT
and the STMicroelectronics discrete TPM. The full test suite has also passed on
a **Hyper-V virtual TPM** (manufacturer `MSFT`, 8213.275.21.18467) in Windows
Server 2022 (build 20348) and Windows Server 2025 (build 26100) guests.

`hkdfguard_encrypt` and `hkdfguard_decrypt` (ADR-0003) were tested on hardware on the
**AMD fTPM** (manufacturer `AMD`, firmware 6.24.0.6, TPM 2.0), on Windows 11 build
26300, on 2026-12-16. Sessions were opened over payload version 1 and version 2 TPM KEKs
through the elevated test suites and the benchmark above. For this project a firmware
TPM counts as a physical TPM.

Discrete TPMs from other vendors - **Infineon**, **Nuvoton** - have **not yet
been tested**. They are legitimate Microsoft Platform Crypto Provider backends
and are expected to work, but a TPM's own firmware could in principle report
key properties or usage flags differently than the TPMs above do - see the
accommodation table in `SecurityAssumptions.md` section 4 before assuming a new
vendor behaves identically. `scripts/hardware-tests` (its README says how)
bundles the test suites and a provider probe to run on such a machine; if you
do exercise this library against one, please fold the result (and any new
quirks) back into that section. On any
discrete TPM, whether version 2's HMAC output is protected on the bus is still
open (`SecurityAssumptions.md` section 17).

## Audit logging

The DLL writes security-relevant events to the Windows **Application** event log, source
`hkdfguard-native-windows`. The MSI registers that source; without it the events are
still recorded, just shown in Event Viewer with a "description cannot be found"
preamble. Each event's text names the API call, the service, the `HKDFGUARD_ERR_*`
code, and the calling process. The event's User field is the calling account,
including the impersonated client when a service acts on someone's behalf.

| ID | Level | When |
|---|---|---|
| 1000 | Information | A KEK was created (not merely found). |
| 1001 | Warning | A KEK was created on the software provider because `PreferTpm`'s TPM attempt failed, so it isn't hardware-protected. |
| 1002 | Information | A DEK was wrapped (`hkdfguard_wrap_dek` or `hkdfguard_generate_and_wrap_dek`), or a secret (`hkdfguard_wrap_secret`, with `secret`, its name). A caller-supplied DEK's record ends `delivery=plaintext`. |
| 1003 | Information | A DEK, or a secret (`hkdfguard_unwrap_secret`), was unwrapped. 1002 and 1003 both record the payload version, the KEK fingerprint, a SHA-256 of the payload and `dek_created_at`. |
| 1004 | Warning | A KEK was retired (deleted) by `hkdfguard.exe retire`. Names the service, the provider and the fingerprint, or why the key was corrupt. Written by the CLI; the library has no delete. |
| 1005 | Warning | `hkdfguard_open_file` read a key file under the developer security model, which trusts the caller's own key files. Once per process. Not expected on a production machine. |
| 2000 | Warning | `KEK_ACCESS_DENIED` on any call: use of a KEK by an unauthorized account, or provisioning without elevation. |
| 2002 | Error | `KEK_INVALID`: an existing KEK under the service name has an ACL this library would never create. Investigate it. |
| 2003 | Warning | `PAYLOAD_AUTH_FAILED`, `KEK_FINGERPRINT_MISMATCH`, `PAYLOAD_MALFORMED`, `PAYLOAD_UNSUPPORTED` or `PAYLOAD_VERSION_REFUSED` on unwrap: a tampered, corrupted, misdirected or unknown-version payload, or one of the payload version this host doesn't use. Also `FILE_OUTSIDE_ROOTS` from `hkdfguard_open_file` or a session (the file and, for `hkdfguard_open_file`, the roots in force); `FILE_UNTRUSTED` or `FILE_MALFORMED` from a session; and `FILE_UNTRUSTED`, `FILE_MALFORMED`, `FILE_TOO_SHORT` or `FILE_TOO_LONG` from `hkdfguard_open_file` or `hkdfguard_open_secret_file`. |
| 2004 | Error | `POLICY_INVALID` or `WIN_GROUP_INVALID`: the registry policy is misconfigured, so calls fail closed. |
| 2005 | Error | `PROVIDER_ERROR`, `CRYPTO_ERROR` or `INTERNAL_ERROR`: the key storage provider or crypto layer failed. |
| 2006 | Error | `hkdfguard_open_file` refused a file that looks like an unwrapped DEK (32 raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64), so possibly a plaintext key on disk. Names the file; none of its contents are logged or returned. Investigate it. |
| 2007 | Warning | A process made more than 10 `hkdfguard_create_kek` / `hkdfguard_kek_exists` calls. They are meant to run once at startup, so a caller is probably looping on them. Logged once per process. |
| 2008 | Error | `PROVIDER_UNAVAILABLE`: payload version 2 is unavailable on this host. Names the reason: the Platform Crypto Provider can't be opened, no TPM device, or the TPM can't create an HMAC-SHA-256 key - and the fixes. Logged on every failing call. |
| 1008 | Information | An encrypt/decrypt session opened: `service`, `key_file` (or `key_source=payload` for a wrapped-key session), `dek_created_at`, `provider`, `payload_version`, `kek_fingerprint`, `payload_sha256`, `refresh_seconds`, `max_refresh_failures`, `idle_seconds` and `memory_protection`. |
| 1009 | Information | A suspended session's refresh succeeded: `failures` before it. |
| 1010 | Warning | A session opened fail-open (`SessionMaxRefreshFailures` 0): it keeps its keys however many refreshes fail. The same fields as 1008. |
| 1011 | Warning | A key reached its encryption warning threshold (2^28) in this process: `algorithm`, `count`, `limit`. Plan to rotate the DEK. |
| 1012 | Warning | Session key memory couldn't be locked and `SessionRequireLockedMemory` 0 allowed it: `reason`. Once per process. |
| 2009 | Error | A session was suspended and its keys wiped: `reason=refresh_failures` or `expired`, `failures`, `last_result` (a code name, or `TIMEOUT`). |
| 2010 | Error | A key reached its encryption limit in this process: `algorithm`, `limit`. Once per key. |
| 2011 | Warning | Decrypt authentication failures on a session: `algorithm`, `failures` since the last 2011. The first failure, then at most one per 60 s per session. |
| 1013 | Information | `delivery-key create` made a service's delivery key: `service`, `delivery_key_id`, `provider`, `kek_fingerprint`. |
| 1014 | Warning | A delivery key was rotated or retired: `action`, `delivery_key_id`, `previous_delivery_key_id` (rotation). |
| 1015 | Information | `wrap` wrapped a DEK from an envelope: `envelope_id`, `signer`, `delivery_key_id`, `created_at`, `expires_at`, `provider`, `kek_fingerprint`, `payload_sha256`. Written instead of 1002. |
| 1017 | Information | `protect` wrapped a secret from a sealed secret: 1015's fields, and `secret`. Written instead of 1002. |
| 2012 | Error or Warning | `wrap` refused an envelope, or `protect` a sealed secret (with `secret`): `reason` and every public field that parsed. Error for `SIGNER_UNTRUSTED`, `SIGNATURE_INVALID`, `REPLAYED` and `AUTH_FAILED`; warning otherwise. |
| 2013 | Warning | `RequireSignedDelivery` refused a plaintext DEK for the service, or `DeliveryRequireSignedSecrets` a plaintext secret. |
| 1016 | Information; Warning when `old_provider` and `provider` differ | A DEK was re-wrapped (`hkdfguard_rewrap_dek` or the CLI's `rewrap`): `old_payload_sha256`, `payload_sha256`, `old_kek_fingerprint`, `kek_fingerprint`, `old_provider`, `provider`, `dek_created_at`, and `key_file` from the CLI, which writes it only once the key file holds the new payload. Failures are audited as the matching unwrap or wrap failure with `op=hkdfguard_rewrap_dek`; a CLI re-wrap whose file was not replaced is 2005 (`HKDFGUARD_ERR_FILE_IO`) naming the key file. |
| 1018 | Warning | Windows only. Under `PreferTpm`, a Software KSP payload was unwrapped or re-wrapped for a service that also has a TPM KEK. Once per process. |
| 2014 | Warning | A DEK was refused or its session ended by an age limit: `limit` (`encrypt` or `max`), `dek_created_at`, `key_file` or `payload_sha256`, and `future=true` for a payload dated ahead. Once per payload and limit per process. |
| 2015 | Warning | `wrap` decrypted and wrapped a DEK from an envelope, or `protect` a secret from a sealed secret, but the command failed or stopped before recording it (no 1015 or 1017): 1015's fields with `result=NOT_RECORDED`. The output may or may not have been written; `payload_sha256` identifies it. The envelope can be delivered again. A process that is killed writes no record. |

The wrap and unwrap events also record the KEK's fingerprint and a SHA-256 of the
wrapped payload. Both are public values that reveal nothing about the DEK. Because the
same payload produces the same hash in its wrap event and in every later unwrap event,
you can tie each unwrap back to the wrap that produced it. That also makes a substituted
older payload visible, which matters because the format deliberately allows rollback
(see the note on what a payload is bound to). To compute a wrapped file's hash for
comparison: `(Get-FileHash <file> -Algorithm SHA256).Hash.ToLower()`.

The session events name the operation as `op=hkdfguard_encrypt`, `hkdfguard_decrypt` or,
for the refresher, `session_refresh`, and every one names the service and the key file. A
refresh failure is logged as the failure of the call it repeats (2000, 2003, 2004, 2005),
with `op=session_refresh` and the session's opener as the User. When a session opens or
refreshes, its key file's and payload's failures are logged as `hkdfguard_open_file`'s and
`hkdfguard_unwrap_dek`'s are.

Deliberately not logged: caller mistakes (`INVALID_ARGUMENT`, `BUFFER_TOO_SMALL`,
`INVALID_SERVICE_NAME`, `ALGORITHM_UNSUPPORTED`, `CIPHERTEXT_MALFORMED`), `KEK_NOT_FOUND`,
`SESSION_SUSPENDED` and `SESSION_LIMIT_REACHED` (their causes are logged as 2009 and by
policy), and a session's successful refreshes, idle evictions and ends.
`hkdfguard_open_file` writes only event 2006;
its other failures (a missing, unreadable, wrong-sized or malformed file, or a rejected
path) involve no KEK and are reported to the caller alone. No key material is ever logged. Every
successful wrap and unwrap writes one event, which suits deployment-time wrapping and
unwrap-at-service-start.

**Turning off unwrap-success events.** For a caller that legitimately unwraps often, an
administrator can turn off event 1003 alone with a REG_DWORD value:

```
reg add HKLM\Software\Policies\HkdfGuard /v AuditUnwrapSuccess /t REG_DWORD /d 0 /f
```

Only an explicit REG_DWORD `0` turns it off. A missing value, any non-zero DWORD, or a
value of the wrong type all leave it on, so a misconfigured value can't silently reduce
auditing. The value is read on every unwrap, so a change takes effect without
restarting the calling process. It affects nothing else: wrap events and every failure
event, including failed unwraps, are always written. With it off, the log no longer
shows who unwrapped successfully or which payload they used. Logging
is best effort and can never change a call's result. Any local user can write to the
Application log, so treat these events as an operational aid, not tamper-proof
evidence. Forward them to your SIEM if you need retention. Running the test suites
writes a burst of these events, since the tests exercise the failure paths on purpose.

To list recent events from PowerShell:

```powershell
Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='hkdfguard-native-windows']]]" -MaxEvents 50 |
    Format-Table TimeCreated, Id, LevelDisplayName, UserId, Message -Wrap
```


## Setup calls are deliberately slow

`hkdfguard_create_kek` and `hkdfguard_kek_exists` are meant to run once per application
startup, so each takes **at least one second** of wall-clock time whatever its outcome
(found, not found, or error), and they run one at a time across threads. This bounds how
fast a buggy or hot-looping caller can drive the TPM: every call opens a fresh key storage
provider handle. Argument errors (null pointer, invalid service name) still return
immediately, since they never reach a provider. After more than 10 setup calls in one
process, event 2007 is logged once.

The floor is about load, not secrecy. `hkdfguard_wrap_dek` is the hot path and is not
slowed, and it answers `KEK_NOT_FOUND` (`-17`) at once for a service with no KEK. Treat
service names as public identifiers, never as secrets.

An administrator can tune the floor per host with a REG_DWORD value, in milliseconds (up
to 60000; `0` disables it):

```
reg add HKLM\Software\Policies\HkdfGuard /v SetupMinDelayMs /t REG_DWORD /d 1000 /f
```

A missing value means 1000. A value above 60000, or of the wrong type, also keeps the
1000 ms default: a typo can neither remove the floor nor turn startup into a long hang.
It is read on every setup call.

## Design

- **Crypto, version 2** (the default): NIST SP 800-108 in counter mode with the KEK as the
  PRF's key, then AES-256-GCM (`src/sp800_108.h`, `src/kek_v2.h`). The wrapping key is
  `PRF(KEK, [1]_32 || "hkdfguard-wrap-v1" || 0x00 || u16le(len(service)) || service ||
  header || [256]_32)` and the KEK fingerprint the same over the label
  `"hkdfguard-kek-fingerprint-v1"` and an empty context - byte for byte the Linux
  library's construction, pinned by its known-answer values in `tests/test_v2_kek.cpp`.
  The PRF is HMAC-SHA-256 keyed by the KEK, and both KEKs are persisted, non-exportable
  NCrypt machine keys with version 1's ACL, so the provider checks the caller on every
  use. In the TPM the KEK is an `HMAC-SHA256` key in the Platform Crypto Provider, with
  the PCP's signature key usage; `NCryptSignHash` over the block returns its HMAC,
  computed in the TPM. In the Software Key Storage Provider the KEK is an
  `SP800_108_CTR_HMAC` key; `NCryptKeyDerivation` builds the same block from the label
  and context and returns the same HMAC. Each process checks the software key store's
  derivation against BCrypt's HMAC-SHA-256 with a throwaway key before first using it.
  The TPM's HMAC can't be checked that way (the PCP won't import a known key); the KEK
  fingerprint, itself a PRF output, pins it instead. Wrapping needs the KEK, as in
  version 1, so **only an account authorized to use the KEK can create a payload**; and
  there is no public key at all. The AES-256-GCM step and the
  fingerprint check are as for version 1, below.
- **Crypto, version 1** (`ClassicalMode` = `1`): ECDH (P-256) between the KEK's private key and a point hashed from a
  random per-payload salt, then HKDF-SHA512 and AES-256-GCM. Each wrap draws a 32-byte
  salt and hashes it to a P-256 point `H(salt)` (`src/hash_to_curve.cpp`: RFC 9380
  `P256_XMD:SHA-256_SSWU_RO_`, checked against the RFC's test vectors). The shared
  secret `Z = ECDH(KEK private key, H(salt))` is computed by `NCryptSecretAgreement` on the
  KEK's own provider - inside the TPM for a Platform Crypto Provider KEK - for wrap and
  unwrap alike, taken out raw (`BCRYPT_KDF_RAW_SECRET`) and reversed to big-endian, then
  fed to one self-contained HKDF-SHA512 implementation: salt = the payload salt, info =
  `"hkdfguard-wrap-v1:"` || `u16le(len(service))` || normalized service || the payload's
  header (bytes 0..47, `dek_created_at` included) || KEK fingerprint, pinned by a golden payload in the test suite.
  Nobody knows the discrete log of
  `H(salt)`, so **only an account authorized to use the KEK can create a payload**:
  knowing the KEK's public key is not enough to forge one. Every wrap is therefore a use
  of the KEK's private key - a TPM operation of about 10 ms for a TPM-backed KEK. See
  `src/ecdh_hkdf.cpp` for the derivation design note. The AES-256-GCM step authenticates
  the same header || fingerprint bytes as additional authenticated data
  (`src/aes_gcm.cpp`'s `AesGcmEncrypt`/`AesGcmDecrypt`, called from `src/hkdfguard.cpp`).
  So the service, the version, the routing fields and the specific KEK are bound into
  the wrapping key itself, and every header byte is also checked by the tag. The
  fingerprint also travels in the payload and is
  checked against the opened KEK before any ECDH or decryption, so "wrong KEK"
  (`HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH`) is distinguishable from tampering
  (`HKDFGUARD_ERR_PAYLOAD_AUTH_FAILED`).
- **Wire format**: `src/wire_format.h` documents the exact 140-byte layout, shared by
  both versions (version, provider type, key id, salt, `dek_created_at`, AES-GCM
  nonce/ciphertext/tag, KEK fingerprint), serialized field-by-field rather than via a packed
  C struct so the format has no dependency on compiler struct-packing rules.
- **KEK lifecycle**: the version 2 KEK lives in `src/kek_v2.cpp`, with the same
  `KeyStoragePolicy` rules, ACL, creation-only and verify-on-every-open behavior as the
  version 1 KEK described here, under its own names (version 1's with `_hmac` for the
  TPM key or `_kdf` for the software key). For
  version 1, `src/kek_store.cpp` creates the KEK (Platform Crypto Provider first,
  falling back to Software KSP under `PreferTpm`) only via `hkdfguard_create_kek`, which
  also applies the `KeyUseGroups`-driven ACL and is idempotent - safe to call again for
  an already-provisioned service, which just re-verifies it - including that the existing
  key's ACL is a real DACL with SYSTEM and Administrators on it and grants nothing to an
  over-broad principal such as Everyone (`HKDFGUARD_ERR_KEK_INVALID` otherwise; the
  key is left untouched). Wrap, unwrap and `hkdfguard_kek_fingerprint` apply the same
  check whenever the calling account can read the KEK's ACL, so a KEK widened after
  provisioning is refused as soon as an administrator or deployer uses it. Key use
  is granted as `GENERIC_READ`, which normally includes reading the ACL, so an
  application account will likely get the check too (untested); if it can't read
  the ACL, the provisioning-time check stands for it. `hkdfguard_wrap_dek` and `hkdfguard_unwrap_dek` only ever *open*
  an existing KEK, never create one; unwrap opens the exact provider/key recorded in the
  payload. Every create/open/delete call passes `NCRYPT_MACHINE_KEY_FLAG` (and
  `NCRYPT_SILENT_FLAG`, so a key with an unexpected UI-requiring protection policy fails
  instead of prompting) - see the Deployment model note above. If a newly created key fails
  any post-finalize verification step, that same call deletes it before reporting the
  error, so a later wrap can't silently end up using a key that was never fully verified.
  An *existing* KEK is never deleted or replaced by any library call. Only the CLI's
  `retire` deletes one, after the operator confirms its fingerprint.
- **Nothing secret is kept between calls, except by encrypt and decrypt.** Wrap, unwrap,
  `hkdfguard_open_file` and the setup calls open the KEK afresh on every call and keep no
  DEK, wrapping key or key handle once they return. `hkdfguard_encrypt` and
  `hkdfguard_decrypt` are the one exception, by design: each key file's DEK is kept, in
  locked memory, as a session (see "Encrypt and decrypt";
  [ADR-0003](docs/adr/0003-native-aead-sessions.md) explains why, and what keeps a cached
  key honest).
- **Memory security**: `src/secure_buffer.h` (RAII `SecureZeroMemory` wrapper) and
  `src/handle_traits.h` (RAII closers for every NCrypt/BCrypt handle type) ensure key
  material and handles are wiped/closed on every exit path, including exceptions. Every
  ABI entry point in `src/hkdfguard.cpp` catches every exception; `hkdfguard_unwrap_dek`
  additionally zeros the caller's output buffer on any failure (it calls into a CNG
  function - `BCryptDecrypt` - that can write unauthenticated plaintext before reporting
  a tag mismatch).

## Installing on target machines

> Administrators deploying a release: see the
> [Installation and Administration Guide](docs/admin-guide.md) for downloading,
> verifying, installing, provisioning services, policy settings and troubleshooting.
> This section covers building the installer.

The DLL and CLI are installed machine-wide by an MSI, not shipped inside application
packages (NuGet or otherwise). Each machine gets exactly one copy, in a folder only
administrators can change, and applications load it from there.

**Building signed distributables** (no elevation needed). One command builds both
architectures, signs everything, and with `-Msi` also builds the signed installers:

```
scripts\build-dist-signed.bat
scripts\build-dist-signed.bat -Msi -Version 0.9.1
```

`scripts\Build-Dist-Signed.ps1` checks the signing setup first, then runs `Build-Dist.ps1
-Sign` (or `Build-Msi.ps1 -Sign` with `-Msi`) for x64 and ARM64. Afterwards it verifies
that every artifact has a valid, timestamped signature and prints each one's SHA-256. Use
`-Arch x64` or `-Arch ARM64` for one architecture. `Build-Dist.ps1` and `Build-Msi.ps1`
also take `-Sign` on their own.

Signing uses [Azure Artifact Signing](https://learn.microsoft.com/azure/artifact-signing/)
through `scripts\ArtifactSigning.ps1`. The signing machine needs:

- The Windows SDK's signtool, version 10.0.22621 or later. The scripts pick the newest x64
  copy automatically.
- .NET 8 or later, for the signtool plugin. The scripts fetch the plugin themselves on first
  use: Microsoft's `Microsoft.ArtifactSigning.Client` NuGet package, pinned by version and
  SHA-256 (the same package the release workflow uses), cached in
  `%LOCALAPPDATA%\HkdfGuard\signing`. Every run re-checks the cached plugin's hash and its
  Microsoft signature. The winget client tools aren't used: their installer ships the
  plugin unsigned. A plugin named with `-SigningDlib` or `HKDFGUARD_SIGNING_DLIB` must be
  Microsoft-signed.
- `scripts\signing\metadata.json`, which names the account's regional endpoint, the
  account and the certificate profile. It holds no secrets. The endpoint must match the
  account's region, or signing fails with a 403.
- An Azure CLI sign-in (`az login`) for an account holding the **Artifact Signing
  Certificate Profile Signer** role.

Artifact Signing certificates are valid for three days, so every signature is
timestamped, and the scripts fail on any signature that isn't. The certificate key never
leaves Microsoft's HSMs, so there is no certificate file or thumbprint to manage.

**Building the MSI on its own** (no elevation needed):

```
scripts\build-msi.bat -Arch x64 -Version 0.9.1 -Sign
```

`scripts\Build-Msi.ps1` clean-builds Release via `Build-Dist.ps1`, signs both binaries
*before* packaging, and writes `dist\hkdfguard-native-windows-<version>-win-<arch>.msi`.
`-Arch` is `x64` or `ARM64`. `-Version` must increase with every release, or the upgrade
won't replace the installed copy. Omitting `-Sign` produces an unsigned MSI, which is for
local testing only.

Before it signs the MSI, the script reads the built MSI back and checks that every table
holds exactly the rows it expects, so a changed `.wxs` or WiX version also needs the lists in
the script updated. It also checks that the files in the MSI's cabinet are byte for byte the
staged binaries. If anything differs, the script fails and nothing is signed.
`-CheckExisting` runs only these checks on an MSI already in `dist`.
`scripts\Test-MsiGate.ps1` tampers with copies of that MSI and checks that each is refused.

The WiX toolset 5.0.2 and its Util extension are downloaded from nuget.org on first use.
They are pinned by version and SHA-256, cached in `%LOCALAPPDATA%\HkdfGuard\wix`, and
re-checked on every run. Only a .NET 6 or newer runtime is required.

**Installing** (elevated; deployable as-is through Intune, SCCM or Group Policy):

```
msiexec /i hkdfguard-native-windows-0.9.1-win-x64.msi /qn /l*v install.log
```

The MSI does four things:

- **Installs both files** to `C:\Program Files\HkdfGuard\v1\`. That folder
  inherits the Program Files ACL, where only Administrators, SYSTEM and TrustedInstaller
  can write. This is what stops a less-privileged user from planting a fake DLL next to
  the CLI and getting code execution the next time an administrator runs the elevated
  `provision` step. The location is deliberately not overridable from the `msiexec`
  command line, so nobody can redirect the install into a user-writable folder.
- **Records the folder** in `HKLM\Software\hkdfguard-native-windows`, value `InstallPath`
  (`REG_SZ`, with a trailing backslash). Only administrators can change it.
- **Registers the event log source** `hkdfguard-native-windows`, so the audit events
  described under "Audit logging" render cleanly in Event Viewer.
- **Creates the local groups `HkdfGuardUsers` and `HkdfGuardDeployers`** if they don't
  already exist. KEKs created while they exist grant both use access. Add application
  accounts to `HkdfGuardUsers`, and the accounts that deploy key files to
  `HkdfGuardDeployers`, which the production security model trusts to have written them.
  A group has to exist before a service's KEK is provisioned to be included, so install
  the MSI first. The MSI does not create the optional
  `HkdfGuardAdmins` group (full control of KEKs created while it exists); create it
  yourself, before provisioning, only if you want to delegate key administration.

Then, once per service, elevated:

```
"C:\Program Files\HkdfGuard\v1\hkdfguard.exe" provision --service-name myapp
```

**Upgrades** remove the previous version before installing the new one. A service with
the DLL loaded keeps it locked, so stop those services first, or Windows Installer will
ask to close them or schedule a reboot.

**Uninstalling** removes the files, the `InstallPath` value and the event source
registration (past events keep their text), and deliberately nothing
else:

- **KEKs are never touched.** Deleting one destroys every DEK wrapped under it.
- **The `HkdfGuardUsers` and `HkdfGuardDeployers` groups are kept.** Every KEK created
  while they existed has their SIDs in its ACL. A recreated group gets a new SID, which
  would silently lock its members out of those KEKs, and make deployers' key files
  untrusted.

No policy value (`KeyStoragePolicy`, `KeyUseGroups`, `SecurityModel`, `DeployerGroups`
and the rest) is set by the MSI. They stay with whatever already manages machine policy
(Group Policy, Intune, SCCM).

## Consuming from other languages

This repository only implements the native Windows library and its C ABI. To call it
from C#, Python, Java, Go, or Node, install the MSI above and bind to the installed
`HkdfGuard.dll` with the platform's standard FFI mechanism.

**Load it by its full, known path - never by a bare filename.** Every binding below that
accepts just a name (`"HkdfGuard.dll"`, `Native.load("HkdfGuard", ...)`, a bare-name
`[DllImport]`, ...) resolves it through the operating system's standard DLL search order,
which - depending on the host process's configuration - can include the current working
directory or other locations a lower-privileged or otherwise unexpected file could
occupy. Since this library exists specifically to protect a Data Encryption Key, a
process that can get a different DLL loaded in its place has effectively compromised
whatever secret the real library would have protected, however carefully the real
library guards it. Resolve the absolute path from the `InstallPath` registry value the MSI
writes (relying on `PATH` search, or on a copy sitting in your own application folder, is
not equivalent) and load *that*, and
prefer an explicit, non-searching load API over a bare-name one wherever the binding
layer offers one (e.g. .NET's `NativeLibrary.Load(absolutePath)` over a bare-name
`[DllImport]`; `LoadLibraryEx` with `LOAD_LIBRARY_SEARCH_APPLICATION_DIR` over a bare
`LoadLibrary`). For any deployment where the host filesystem isn't already fully
trusted, also sign the shipped DLL (Authenticode) and verify that signature before
loading it.

- **C#**: `NativeLibrary.Load(<absolute-path>)` plus `GetExport`/delegates, which never
  performs a name-based search at all. The calling process must match the installed
  architecture: an x64 process for the x64 MSI, an ARM64 process for the ARM64 MSI. A
  32-bit process, or an x64 process on an ARM64 machine with the ARM64 MSI installed,
  cannot load the DLL. Read the path from the 64-bit registry view:

  ```csharp
  using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
  using var key = hklm.OpenSubKey(@"Software\hkdfguard-native-windows")
      ?? throw new InvalidOperationException("hkdfguard-native-windows is not installed");
  string dir = (string)key.GetValue("InstallPath")!;
  IntPtr lib = NativeLibrary.Load(Path.Combine(dir, "HkdfGuard.dll"));
  ```
- **Python**: `ctypes.WinDLL(r"<absolute-path>\HkdfGuard.dll")`
- **Java**: JNA's `NativeLibrary.getInstance("<absolute-path>")`, or a thin JNI shim that
  calls `LoadLibraryW` with an absolute path
- **Go**: `cgo` linking against `HkdfGuard.lib` (resolved at link time, not
  a runtime search - the safest option of all here), or, for dynamic loading,
  `golang.org/x/sys/windows.LoadLibraryEx(absPath, 0,
  LOAD_LIBRARY_SEARCH_APPLICATION_DIR)`
- **Node**: `ffi-napi`/`koffi` given an absolute path, or a native addon (N-API) linking
  `HkdfGuard.lib`

All five bindings map directly onto the twenty exported functions
(`hkdfguard_kek_exists`, `hkdfguard_kek_fingerprint`, `hkdfguard_create_kek`,
`hkdfguard_wrap_dek`, `hkdfguard_unwrap_dek`, `hkdfguard_generate_and_wrap_dek`,
`hkdfguard_open_file`, `hkdfguard_wrap_secret`, `hkdfguard_unwrap_secret`,
`hkdfguard_open_secret_file`, `hkdfguard_harden_process`,
`hkdfguard_harden_process_with_flags`, `hkdfguard_security_model`,
`hkdfguard_key_file_principal_trusted`, `hkdfguard_encrypt`, `hkdfguard_decrypt`,
`hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped`, `hkdfguard_wrapped_key_release`,
`hkdfguard_rewrap_dek`) and the
status codes in
`include/hkdfguard.h`; none of them need to know anything about TPMs, CNG, or NCrypt.

## License

Mozilla Public License 2.0 (MPL-2.0) - see [LICENSE](LICENSE).
