# Specification: signed, ML-KEM-encrypted DEK delivery, version 1 (Windows)

**Status:** Implemented in hkdfguard-native-windows 0.9.4
**Companion to:** [dek-delivery-v1.md](dek-delivery-v1.md) and, for §10,
[secret-delivery-v1.md](secret-delivery-v1.md) (the Linux specification, whose
§4 envelope format, §5.2 and §5.3 file formats, §7.1 check order, §10 reason codes and
§11 audit IDs this library reproduces exactly), and
[ADR-0004](../adr/0004-signed-ml-kem-dek-delivery.md).

This document says only how Windows differs: where the policy lives, which cryptography
is used, how secrets are held, where the files are and who may touch them, and how the
installer prepares them. Anything not mentioned here is as the Linux specification says.
Section numbers below are this document's; "spec §n" means the Linux specification.

---

## 1. Scope

- Envelope delivery is a feature of `hkdfguard.exe` only. The delivery sources
  (`src/delivery_*.cpp`) are compiled into the tool and the tests, **never** into
  `HkdfGuard.dll`. Delivery adds no export to the DLL (R2); `include/hkdfguard.h` gains
  only the reason codes −128 to −139. `wrap_core.cpp`, the one wrap both paths share (R3),
  is compiled into both. (The DLL's three functions for secrets, `hkdfguard_wrap_secret`,
  `hkdfguard_unwrap_secret` and `hkdfguard_open_secret_file`, are not delivery's: they
  wrap, unwrap and read a protected secret however it arrived.)
- The plaintext path (`wrap --dek-stdin | --dek-file`) is unchanged unless
  `RequireSignedDelivery` covers the service (§3).
- The vectors in `dek-delivery-v1-vectors.json` are reproduced byte for byte
  (`tests/test_delivery.cpp`, generated header `tests/delivery_vectors.h`).

## 2. Platform requirements

| Need | Why |
|---|---|
| Windows 11 24H2, or Windows Server 2025, with the November 2025 update or later | CNG's ML-KEM-1024 and ML-DSA-87 |
| Payload version 2 (`ClassicalMode` not 1) | the delivery key's seed is sealed under the version 2 KEK |

- `BCryptEncapsulate` and `BCryptDecapsulate` are resolved from `bcrypt.dll` when first
  used rather than imported, so `hkdfguard.exe` still loads on Windows Server 2022 and
  plaintext delivery keeps working there.
- Where either requirement is missing, every delivery command and every `wrap
  --dek-envelope-*` fails with `HKDFGUARD_ERR_DELIVERY_UNSUPPORTED` (−128), saying
  which one.
- The pipeline commands (`signer-key`, `seal-dek`, `attach-signature`,
  `delivery-signer fingerprint`) need CNG's ML-KEM and ML-DSA, but no policy, no provider
  and no KEK. They run on any such Windows machine.

## 3. Policy

Linux's `[delivery]` table becomes values under `HKLM\Software\Policies\HkdfGuard`:

| Value | Type | Meaning | Default |
|---|---|---|---|
| `DeliveryKeyDir` | `REG_SZ` | the delivery directory: an absolute drive-letter path, no trailing separator, no `.` or `..` | `%ProgramFiles%\HkdfGuard\Delivery` |
| `DeliveryMaxEnvelopeLifetimeSeconds` | `REG_DWORD` | T: the greatest age accepted, counted from `created_at`, 60 to 86400 | 3600 |
| `DeliveryClockSkewSeconds` | `REG_DWORD` | S: the clock skew tolerated, 0 to 3600 | 300 |
| `RequireSignedDelivery` | `REG_DWORD` 0 or 1, or `REG_MULTI_SZ` of service names | refuse plaintext `wrap` for every service (1) or for the services listed | none |
| `DeliveryRequireSignedSecrets` | as `RequireSignedDelivery` | refuse a plaintext `protect` for those services (§10) | none |
| `PinnedSigners\<service>` | `REG_MULTI_SZ` | 1 to 16 signer fingerprints (64 hex characters) | none |

- The policy is read once per command, fresh each time, by `hkdfguard.exe` only. No C
  function consults it (R6): `hkdfguard_wrap_dek` called by an application keeps
  working for every service. `RequireSignedDelivery` governs the deployment workflow;
  it is not a boundary against a local process allowed to call the library.
- Every rule of spec §6 applies. A break of any of them makes the whole delivery policy
  invalid: `HKDFGUARD_ERR_POLICY_INVALID`, event 2004, with a message naming the value
  and the service. Until it is fixed, every delivery-key command and every `wrap`
  (plaintext included) fails. In particular:
  - the `[delivery]` table's unknown-key rule covers the whole of
    `HKLM\Software\Policies\HkdfGuard`, which these values share with the library's other
    settings. A value that is no setting of this version, delivery's or otherwise, a subkey
    other than `PinnedSigners`, or any subkey of `PinnedSigners` makes the policy invalid.
    Names compare ignoring case. The DLL still ignores a name it does not know;
  - each service named in `RequireSignedDelivery`'s list, and every service when it is
    1, must have pins. When it is 1, at least one `PinnedSigners` value must exist;
  - `RequireSignedDelivery` that requires anything is invalid on a host that cannot
    deliver (§2), since it would leave no way to wrap.
- `delivery-signer fingerprint --public-key <file> -sn <service>` prints the `reg add`
  command that pins the key:

  ```text
  reg add HKLM\Software\Policies\HkdfGuard\PinnedSigners /v <service> /t REG_MULTI_SZ /d <fingerprint>
  ```

  To pin more than one signer, separate the fingerprints with `\0` in `/d`.
- Update the library before the policy. A version older than a value refuses the policy
  that sets it, as it does any unknown name.

## 4. Cryptography and memory

- All of it comes from the operating system's CNG: ML-KEM-1024 (FIPS 203), ML-DSA-87
  (FIPS 204, pure, empty context), SHA-256, SHAKE256 and HMAC-SHA-256, with AES-256-GCM
  as the library already uses it. Nothing is vendored (ADR-0004 §7).
- Spec §7.1 step 8 runs in one `SecurePages` mapping (`src/secure_pages.h`) made for the
  call: `VirtualLock`ed, between guard pages, wiped and freed before the command
  returns whatever the outcome. It holds the seed's unwrap key, the seed, the shared
  secret, `K` and the DEK until `WrapPayload` has sealed it. If the mapping cannot be
  made, the call fails with `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`.
- The key blobs that carry a seed into CNG are built in that mapping too. The expanded
  decapsulation key and the ML-DSA signing key live inside CNG's key objects, in
  memory CNG allocates. CNG wipes them when the key handle is destroyed, which happens
  before each function returns. These are the remaining copies the README's reveal-path
  table lists.
- CNG runs on the caller's stack. After each call that handled a seed, shared secret,
  `K`, DEK or signing key, the stack below the caller's frame is overwritten (spec
  §7.2's wiped stack), whether the call succeeded or failed. This applies to the pipeline
  commands too. A failure is caught, the stack is overwritten once its catch block has
  ended, and the error is then rethrown (`src/stack_scrub.h`). A destructor would run too
  early: on x64 MSVC, unwinding runs below the throwing frames, which are released only
  after the catch.
- `delivery-key create` and `rotate` hold the new seed in the same kind of mapping.

### 4.1 The sealed seed

`wrapped_seed` (spec §5.2) is 172 bytes. It is the library's version 2 wrapping of the
64-byte seed under the service's KEK, with the SP 800-108 label
`hkdfguard-delivery-key-v1` in place of the DEK label:

```text
header        48   as a version 2 key file's: format 2, provider, KEK key ID, salt,
                   and dek_created_at (when the seed was sealed)
nonce         12
ciphertext    64   the seed, AES-256-GCM
tag           16
fingerprint   32   the KEK's fingerprint
```

- The AES key comes from the KEK's labeled derivation (`LabeledKey`) over the service
  name and the header. The header and fingerprint are the authenticated data, exactly as
  for a wrapped DEK. A different label means a seed can never open as a DEK and a DEK can
  never open as a seed.
- Unsealing selects the KEK from the routing fields, checks its fingerprint
  (`KEK_FINGERPRINT_MISMATCH`) and fails authentication with `PAYLOAD_AUTH_FAILED`. The
  key pair derived from the seed must reproduce the file's `ek`, or the file is
  `FILE_MALFORMED` and nothing is decapsulated (spec §5.2).
- `.dk` files are therefore 1584 + 172 = 1756 bytes. A file of any other length is
  `FILE_MALFORMED`.

## 5. The delivery directory

```text
<key_dir>\                       SYSTEM, Administrators: full;  HkdfGuardDeployers: read
<key_dir>\.lock                  the key-management lock (SYSTEM, Administrators only)
<key_dir>\<service>.dk           current delivery key
<key_dir>\<service>.dk-prev      previous delivery key, after a rotation
<key_dir>\state\                 as above, plus HkdfGuardDeployers: modify
<key_dir>\state\<service>.state  replay state, of the service's DEKs
<key_dir>\state\<service>@<secret name>.state
                                 replay state, of one of its secrets (§10)
<key_dir>\state\<service>.lock   the service's delivery lock
```

- `key_dir`, every folder above it, and the `.dk` files are held to the **KekAdmins**
  trust rule (`src/key_file.h`). They must be owned by SYSTEM, Administrators or
  TrustedInstaller, and writable only by them. Under the developer security model,
  this account is also trusted.
- `state\` and its files are held to the **key-file** rule (`KeyFiles`), which also
  trusts the deployer groups and their direct members.
- Every account that runs `wrap` with an envelope needs read on `key_dir` and modify on
  `state\`. `HkdfGuardDeployers` has both. A `.dk` file is useless without the
  service's KEK, so reading it grants nothing by itself.
- Nothing is looked up by name past the drive root. Every folder is walked handle by
  handle without following a reparse point, on a local fixed drive. Every file is
  opened relative to its folder's handle. A file is replaced by a rename through its
  own handle, relative to the folder handle (`NtSetInformationFile` with
  `RootDirectory`), never by path.
- The library never creates `key_dir` or `state\`; the MSI does (§7). If either is
  missing, the error (`PROVIDER_ERROR`) gives the `mkdir` and `icacls` commands that
  create them.
- Locks are `LockFileEx` exclusive locks, waited for up to 30 seconds (spec §5.4), then
  `HKDFGUARD_ERR_PROVIDER_ERROR`.
- `retire` of the service's last version 2 KEK also removes the service's `.dk`,
  `.dk-prev` and `state\` files, which the KEK's deletion makes useless. If another
  version 2 KEK remains, they are kept and the CLI says so.

## 6. Command line

The commands and their checks are those of spec §8, with Windows paths and ACLs:

| Command | Who | Output files |
|---|---|---|
| `delivery-key create\|rotate\|retire\|show` | elevated administrator (`show`: anyone who can read `key_dir`) | `--public-key-out`: the 1568-byte encapsulation key; its owner, and Everyone read |
| `delivery-signer fingerprint` | anyone | none |
| `signer-key create` | the pipeline | `--private-key-out`: the 32-byte seed, owner only; `--public-key-out`: 2592 bytes, its owner and Everyone read |
| `seal-dek` | the pipeline | `--out` (and with `--unsigned`, `--message-out` and `--mu-out`), owner only |
| `attach-signature` | the pipeline | `--out`, owner only |
| `wrap --dek-envelope-stdin\|--dek-envelope-file` | a deployer, as for a plaintext `wrap` | the key file, as for a plaintext `wrap` |

- `wrap` prints the fingerprint of the KEK it used, for a plaintext DEK and an envelope
  alike. With `--fingerprint`, any other KEK is an error, found before the key file is
  written and the envelope recorded (spec §7.1 step 10), so the envelope can be delivered
  again. Under `PreferTpm` this is what stops a delivery to a software KEK that is used
  because the TPM could not be.

- No output file is ever replaced: each is created with `FILE_CREATE`, relative to its
  folder's handle, with a protected DACL set at creation: the
  running account, plus read for Everyone on a public key.
- A signing key file and a plaintext DEK file are read under `--dek-file`'s rules: no
  reparse point, a regular file on a local drive, owned and writable only by trusted
  principals, and read with a size limit.
- An envelope file (`--dek-envelope-file`), like a public key or a signature file, gets
  the path checks only: no reparse point, no 8.3 short name, a regular file on a local
  drive. Its owner and DACL are not checked, since what it holds is ciphertext and the
  signature over it is what authenticates it (spec §8.2). It is read up to 9,048 bytes,
  one more than the largest envelope, so that the parser sees an over-long file and
  refuses it as `ENVELOPE_MALFORMED`. `--dek-envelope-stdin` reads the same way and
  refuses a console.
- A plaintext `wrap` that `RequireSignedDelivery` covers is refused after argument
  parsing and before the DEK, the key file or its folder is touched. It exits with
  status 1 and `HKDFGUARD_ERR_SIGNED_DELIVERY_REQUIRED`, and logs event 2013
  (spec §7.3).

## 7. Installer

The MSI (`installer/hkdfguard-native-windows.wxs`) runs a deferred, non-impersonated
custom action after it installs the files and creates the `HkdfGuardUsers` and
`HkdfGuardDeployers` groups. On install, upgrade and repair it runs:

```text
"%ProgramFiles%\HkdfGuard\v1\hkdfguard.exe" setup-delivery-dirs
```

The command takes no arguments (`src/delivery_setup.h`). It:

1. Finds the delivery directory: `DeliveryKeyDir`, else
   `%ProgramFiles%\HkdfGuard\Delivery`. The Program Files folder comes from the known
   folder, never the environment.
2. Walks to it one folder at a time without following a link. It checks every folder
   above it as the library does: the KEK administrators' rule, and not removable media.
3. Opens the delivery directory, then `state` inside it, by handle and as themselves,
   creating either if it is missing.
4. Fails if either is a junction, symbolic link or other reparse point. Nothing is changed
   through it or inside it, and the message says how to remove it. It also fails if a
   folder that was already there belongs to an account other than SYSTEM, Administrators,
   TrustedInstaller or the one running the command. That account made it, and may hold a
   handle that can change its permissions, which outlives any set here.
5. Sets each folder's owner and whole DACL on its handle:

   | Object | Owner | DACL (protected) |
   |---|---|---|
   | delivery directory | Administrators | SYSTEM, Administrators: full `(OI)(CI)`. `HkdfGuardDeployers`: read and execute `(OI)(CI)`. |
   | `state` | Administrators | SYSTEM, Administrators: full `(OI)(CI)`. `HkdfGuardDeployers`, on the folder only: list, traverse, read attributes, read extended attributes, read permissions, add file (`0x1200ab`). `HkdfGuardDeployers`, inherit-only on files: Modify `(OI)(IO)`. |
   | `state\.sentinel` | Administrators | SYSTEM, Administrators: full |

6. Creates `state\.sentinel` if it is missing. It fails if one is there that it did not
   make: not owned by Administrators, other permissions, a folder, a link or a hard link.

Why it is built this way:

- The action runs as LocalSystem on folders deployers write into. So it works by handle,
  and refuses a reparse point, and nothing a deployer does can redirect it.
- Deployers must add files to `state`. That right, `FILE_ADD_FILE`, is the same bit as
  `FILE_WRITE_DATA`, which is enough to make an *empty* folder a mount point. NTFS refuses
  to make a folder that isn't empty a mount point. So `state` always holds the sentinel,
  which deployers can't remove: they have no `DELETE` on it and no `FILE_DELETE_CHILD` on
  `state`.
- Deployers get no other right on `state` itself. They have no `FILE_WRITE_ATTRIBUTES`,
  no subfolders, no `DELETE`, and no permission or owner change.
- The DACLs are set with `SetKernelObjectSecurity`. `SetSecurityInfo` would also rewrite
  the inherited entries of everything inside, walking it by name. The files inside are left
  as they are, and the library checks each one when it opens it.

Consequences:

- A repair resets both folders' owner and DACL completely. `scripts/Build-Msi.ps1` pins
  the command.
- Uninstall leaves both folders and their files, as it leaves KEKs.
- A `DeliveryKeyDir` elsewhere is set up the same way, by `hkdfguard setup-delivery-dirs`
  from an elevated prompt, or by a repair once the policy names it.
- It should be on a fixed local drive that survives restarts. Otherwise the delivery
  keys and replay state are lost, and the pipeline must pin a new key.
- Under the developer security model the library trusts no deployer group to write
  `state`, so envelope delivery there needs `state` without the deployer entries.

## 8. Audit events

Events 1013, 1014, 1015, 2012, 2013 and 2015 (spec §11) are written to the Application log
under the source `hkdfguard-native-windows`, with the usual caller fields. Their texts are in
`src/event_messages.mc`. A plaintext wrap through `hkdfguard_wrap_dek` adds
`delivery=plaintext` to event 1002.

## 9. Tests

| Test | What |
|---|---|
| `delivery` (`tests/test_delivery.cpp`) | the vectors, the parsers, the policy rules, the §7.1 order with every refusal and its audit record, replay, rotation and retirement, the plaintext refusal, and `DELIVERY_UNSUPPORTED`; §7's descriptors, and elevated, setting them up: exact descriptors, a full reset on repair with nothing inside changed, the sentinel holding off a mount point, and a junction (as `state`, as the delivery directory, or above it) refused with its target untouched |
| `cli_delivery` (`tests/test_cli_delivery.ps1`) | usage errors, the pipeline commands against the vectors (reproducing the vector envelope with `attach-signature`), output ACLs, and wrap refusals; `setup-delivery-dirs` refusing an argument; elevated, `setup-delivery-dirs` end to end (a junction `state` refused, its target untouched) and the whole host flow with a scratch `DeliveryKeyDir` |
| `fuzz_delivery_formats` | the envelope, unsigned-envelope, `.dk`, state and signer-key parsers (with `HKDFGUARD_BUILD_FUZZERS=ON`) |

The rows cover sealed secrets (§10) too. The test seams are compiled in only with `HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE`, which
`hkdfguard.exe` and `HkdfGuard.dll` never define.

## 10. Sealed secrets

[secret-delivery-v1.md](secret-delivery-v1.md) applies with the Windows forms above. Below,
"secret spec" means that document.

- **Receiving only.** Windows opens a sealed secret (`protect --secret-envelope-stdin` or
  `--secret-envelope-file`) and never makes one: it has no `seal-secret`, and
  `attach-signature` takes DEK envelopes only.
- **Policy.** `DeliveryRequireSignedSecrets` is the secret spec's `require_signed_secrets`
  (§6.2). It takes the forms of `RequireSignedDelivery` and follows its rules (§3),
  including that every service it covers has pinned signers.
- **Reading.** A sealed-secret file is read under an envelope file's rules (§6), up to 9,339
  bytes. A plaintext `--secret-file` is read under `--dek-file`'s.
- **Payload.** A wrapped secret has a wrapped DEK's fields, with the 258-byte block's
  ciphertext in place of the DEK's 32 bytes: always 366 bytes
  (`HKDFGUARD_SECRET_WRAPPED_MAX_LEN`). It is made and opened under payload versions 1 and 2.
  In both, the label `hkdfguard-secret-v1/<name>` replaces `hkdfguard-wrap-v1`.
- **Files.** The lengths alone tell the two kinds of key file apart: a DEK's file is
  `FILE_TOO_SHORT` to `hkdfguard_open_secret_file`, and a secret's is `FILE_TOO_LONG` to
  `hkdfguard_open_file`.
- **Replay state.** `state\<service>@<secret name>.state`, one per secret. `retire` lists
  `state\` through its own handle and removes the files of exactly that service.
- **Memory.** The block is decrypted, checked and wrapped where it lies, in the mapping that
  holds the seed and K (§4).
- **Events.** 1017 for a secret wrapped from a sealed secret; 2012 and 2013 name the secret as
  `secret=`. The Windows-only lower-provider warning, 1017 before, is now 1018.
