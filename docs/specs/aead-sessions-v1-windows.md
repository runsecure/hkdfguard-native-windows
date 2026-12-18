# Specification: native encrypt and decrypt with implicit sessions, version 1 (Windows)

**Status:** Implemented in hkdfguard-native-windows 0.9.4, except the 2026-12-18
amendments listed in §10 · **Date:** 2026-12-18
**Companion to:** [aead-sessions-v1.md](aead-sessions-v1.md), the canonical specification
(a byte-identical copy of `hkdfguard-native-linux/docs/specs/aead-sessions-v1.md`; never
edit it here), and [ADR-0005](../adr/0005-wrapped-key-sessions.md) for Windows.

This document says only how Windows differs from, or fills in, what the canonical
specification leaves to each platform. It is the authority for the Windows payload layout,
including where `dek_created_at` sits. Anything not mentioned here is as the canonical
specification says. "Spec §n" means a section of `aead-sessions-v1.md`; bare section
numbers are this document's.

---

## 1. Scope

- The canonical specification shows the Linux payload layout (spec §17.1) and says that
  macOS and Windows add the same 8-byte `dek_created_at` field to their own formats. §2
  and §3 are that format for Windows.
- §4 to §9 give the Windows values the canonical specification leaves open: the clock,
  registry names, the relative-path identity, the lower-provider rule, the `rewrap`
  command's file handling and the event log.
- §10 records which 2026-12-18 amendments are implemented here, and which are still to
  do. The remediation brief, `docs/agents/security-review-2026-12-remediation.md`,
  tracks the work by ID.

Payloads are opened only on the host that wrapped them. Nothing here is meant to make
Windows payloads readable on another platform, and the fingerprint is computed
differently (§2.3).

---

## 2. The wrapped payload

### 2.1 Layout

One layout serves both payload versions ([ADR-0001](../adr/0001-post-quantum-payload-version-2.md)).
All integers are little-endian. A payload is exactly **140 bytes**
(`HKDFGUARD_WRAPPED_MAX_LEN`). The source of truth is `src/wire_format.h`.

| Offset | Size | Field | Rules |
|---|---|---|---|
| 0 | 1 | Version | 1 or 2. Must be the one version this host's policy uses (ADR-0001). |
| 1 | 1 | ProviderType | 1 = Microsoft Platform Crypto Provider (TPM); 2 = Microsoft Software Key Storage Provider. Any other value is malformed. |
| 2 | 2 | Reserved | Must be 0. |
| 4 | 4 | KeyId | Must be 1. |
| 8 | 32 | Salt | Random per payload. |
| **40** | **8** | **`dek_created_at`** | **u64, whole seconds since the Unix epoch, UTC: when the DEK inside was first wrapped (§3).** |
| 48 | 12 | Nonce | AES-256-GCM IV, random per payload. |
| 60 | 32 | Ciphertext | The 32-byte DEK, AES-256-GCM encrypted. |
| 92 | 16 | Tag | AES-256-GCM tag. |
| 108 | 32 | KEK fingerprint | Version 1: SHA-256 of the KEK's raw public point X ‖ Y. Version 2: a fixed PRF output of the KEK (`src/kek_v2.h`). |

**Header.** Bytes 0–47, Version through `dek_created_at`, are the header. `dek_created_at`
ends it.

**Authenticated bytes.** These are `header ‖ KEK fingerprint`, 80 bytes. They are built from
the received bytes themselves, never re-serialized from parsed values.

**Parsing.** The length must be exact, with no trailing data. A parser that fails returns
`PAYLOAD_UNSUPPORTED` for a bad version byte and `PAYLOAD_MALFORMED` for any other bad
header field. The parser checks the structure of the bytes in `dek_created_at`, not their
value: any 8 bytes parse.

### 2.2 How `dek_created_at` is bound

`dek_created_at` is in the header, so a payload whose field has been changed cannot unwrap.
It is bound twice in each version: once into the wrapping key and once as AES-GCM
associated data.

| Version | Wrapping key | AES-GCM AAD |
|---|---|---|
| 1 | `HKDF-SHA512(salt, ECDH(KEK, H(salt)), info)`, first 32 bytes, with `info = "hkdfguard-wrap-v1:" ‖ u16le(len(service)) ‖ service ‖ authenticated bytes` (`src/ecdh_hkdf.h`) | authenticated bytes |
| 2 | SP 800-108 counter mode, HMAC-SHA-256 keyed by the KEK, label `hkdfguard-wrap-v1`, context `u16le(len(service)) ‖ service ‖ header` (`src/sp800_108.h`, `src/kek_v2.h`) | authenticated bytes |

A changed `dek_created_at` therefore derives a different wrapping key and fails the tag.
The library returns `PAYLOAD_AUTH_FAILED` and writes nothing to `out`. The same holds for
every other header byte, the service name and the fingerprint.

### 2.3 Sizes

| Value | Was | Is |
|---|---|---|
| `HKDFGUARD_WRAPPED_MAX_LEN` | 132 | 140 |
| A key file `hkdfguard_open_file` accepts | exactly 132 bytes | exactly 140 bytes |
| Delivery seed (the `.dk` file's wrapped seed, [dek-delivery-v1-windows.md](dek-delivery-v1-windows.md)) | 164 | 172 (`.dk` 1756) |

The canonical specification's `HKDFGUARD_SECRET_WRAPPED_MAX_LEN` has no Windows
counterpart: Windows has no secret payloads.

The format changed in place before release. Payloads in the 132-byte layout fail with
`FILE_TOO_SHORT` from `hkdfguard_open_file`, or `PAYLOAD_MALFORMED` from the other
functions. They must be wrapped again from the DEK's source. `rewrap` cannot read them.

---

## 3. `dek_created_at`

### 3.1 Who sets it

Only the library sets the field, from the wall clock (§4), and only on a DEK's first wrap.
No export, CLI flag, registry value, environment variable or envelope field supplies or
changes it.

| Operation | `dek_created_at` |
|---|---|
| `hkdfguard_wrap_dek` | now: the library can't know a caller-supplied DEK's real age |
| `hkdfguard_generate_and_wrap_dek` | now |
| `hkdfguard.exe wrap`, from `--dek-stdin`, `--dek-file` or an envelope | now; an envelope's own `created_at` is not used |
| `hkdfguard_rewrap_dek` and `hkdfguard.exe rewrap` | copied unchanged from the authenticated original |

### 3.2 Reading it

The library uses `dek_created_at` only from a payload whose tag has verified. It appears in:
- the age checks (§5);
- events 1002, 1003, 1008, 1010, 1015, 1016 and 2014 (§9).

No export returns it (spec §14, open question 5).

Spec §17.1 requires the value to be read from the authenticated bytes. Today the unwrap
core parses it from the caller's buffer before copying the bytes it authenticates, so a
second thread writing that buffer during the call could change the value the library
uses. Remediation ABI-1 makes the library copy the 140 bytes once, then parse,
authenticate and read only from that copy (§10).

### 3.3 What it proves

The field records the host's clock at the first wrap, authenticated under the KEK. It is
not a trusted timestamp:
- a host whose clock is wrong stamps a wrong time;
- an account that may use the KEK outside the library can forge a payload with any time;
- an account that may unwrap can wrap the same DEK again as new, which stamps "now".

The age limits therefore bind stored payloads and applications that follow them, not a
process that holds the DEK (ADR-0005, amended 2026-12).

---

## 4. The clock (spec §17.2)

- **Source:** `GetSystemTimePreciseAsFileTime`, converted from 100 ns intervals since 1601
  to whole seconds since 1970 (`src/wall_clock.h`).
- **Unset clock:** a first wrap whose clock reads before 2026-01-01T00:00:00Z
  (1767225600) fails with `HKDFGUARD_ERR_INTERNAL_ERROR` ("the host's clock is not set")
  and produces no payload.
- **Two clocks:** the age checks use this wall clock. Session scheduling (refresh, idle,
  hard expiry) uses the boot clock, as spec §5.8 requires.
- **Test seam:** `SetTestWallClock` exists only in builds with
  `HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE`. It is never in `HkdfGuard.dll` or
  `hkdfguard.exe`.

---

## 5. Age policy (spec §17.3, §17.4)

Both values are `REG_DWORD` under `HKLM\Software\Policies\HkdfGuard`. Both are absent by
default, which means no limit.

| Canonical setting | Registry value | Range |
|---|---|---|
| `encrypt_max_age_seconds` | `PayloadEncryptMaxAgeSeconds` | 60–315360000 |
| `max_age_seconds` | `PayloadMaxAgeSeconds` | 60–315360000 |

**Invalid policy.** Any of the following is `HKDFGUARD_ERR_POLICY_INVALID`, with event
2004, for every operation the limits govern:
- a wrong value type;
- a value out of range;
- `PayloadEncryptMaxAgeSeconds` greater than `PayloadMaxAgeSeconds`.

**Codes.** `HKDFGUARD_ERR_KEY_ROTATION_REQUIRED` (−119) and `HKDFGUARD_ERR_PAYLOAD_EXPIRED`
(−120) have the meanings in spec §17.4.

**Future dates.** While either limit is set, a payload dated more than 300 seconds ahead of
the clock is treated as expired.

**Event 2014.** Written once per payload and limit per process. A process stops recording
new pairs after 65,536 distinct pairs.

---

## 6. Sessions

### 6.1 Wrapped-key sessions (spec §16)

- **Limit:** `SessionMaxWrappedSessions`, `REG_DWORD`, default 16, range 1–256, separate
  from `SessionMaxSessions`.
- **Memory:** a wrapped-key session holds its keys in its own `VirtualLock`ed, dump-excluded
  pages between guard pages, the same as a key-file session (28 KiB each). There is no
  shared slab. The host sizes its minimum working set for every session it holds, of both
  kinds (see `docs/admin-guide.md`).
- **Cache key:** one cache holds both kinds, and the key includes the kind. A path and a
  payload with the same bytes are never the same session.
- **VBS:** `SessionUseVbsEnclave` applies to both kinds. This build doesn't include the
  enclave, so the value 1 fails every open with `MEMORY_PROTECTION_FAILED`.

### 6.2 Relative key-file paths (spec §5.1)

For a key-file path that is not absolute, the Windows identity of the working directory is:
- the volume serial number; plus
- the 128-bit file ID (`FILE_ID_INFO`) of a handle opened on `.` without following reparse
  points.

That identity is part of the session's cache key. The path is resolved against that
directory once, and the session's opens and refreshes read the file it names.

- **Which paths are relative:** every path except `X:\...` and `\\...` (either separator).
- **Resolution:** the name comes from the same handle as the identity
  (`GetFinalPathNameByHandleW`, `FILE_NAME_OPENED`). So a directory change racing the call
  cannot pair one directory's identity with another's name. The relative text is then
  combined with that name the way `GetFullPathNameW` would combine it:
  - a rooted path (`\keys\app.key`) takes the directory's drive;
  - a drive-relative path (`X:keys\app.key`) is accepted only when `X` is the working
    directory's drive. Another drive's directory has no identity to key on, so such a path
    fails with `INVALID_ARGUMENT`.
- The resolved path then gets every `hkdfguard_open_file` check, as an absolute path
  would.

An absolute path makes no directory query.

*Status:* implemented (remediation AEAD-2 with AEAD-5, §10). The caller's path or payload
is copied once per call, and the lookup, the open and the publish all use that copy.

### 6.3 Encryption budget (spec §8, §16.9)

The registry and its keep threshold (2^16) are as spec §8 describes.
- A session takes its entry at its first encryption with an algorithm, and gives it back
  when the session object is destroyed. That happens after it ends and after the last
  call inside it has returned.
- An entry that no session holds is removed if its count is below the threshold.
- Test seams: `SetTestBudgetKeepThreshold` lowers the threshold, and `TestBudgetEntries`
  counts the entries.

*Status:* implemented (remediation AEAD-1, §10).

### 6.4 Age limits on open sessions (spec §17.4)

- Deadlines are stored after every refresh attempt that read the policy, whatever its
  outcome.
- The age verdict comes before the key file is read, so a DEK past
  `PayloadMaxAgeSeconds` ends the session even when the key file or provider fails.
- A session's idle clock starts when it is published, not when its open began. A slow
  open therefore cannot be ended as idle by its own first refresh (remediation AEAD-4).

*Status:* implemented (remediation AEAD-3, §10).

---

## 7. Providers: "lower provider" (spec §17.7)

On Windows the Software Key Storage Provider (ProviderType 2) is lower than the Platform
Crypto Provider (ProviderType 1). An unwrap uses the provider and key that the payload's
authenticated ProviderType names. Which payloads a host accepts depends on its
`KeyStoragePolicy`:

| `KeyStoragePolicy` | Payloads accepted |
|---|---|
| `PreferTpm` (default) | Payloads of either provider, for which that provider's KEK exists. This is the Windows equivalent of Linux's `selection.allow_unwrap_from_lower_provider`, permanently on. |
| `RequireTpm` | TPM payloads only. The hardware-backed check refuses a Software KSP KEK. |
| `SoftwareOnly` | Software KSP payloads only. |

A re-wrap uses the KEK the service's policy selects now. Under `PreferTpm` with a TPM KEK,
re-wrapping a Software KSP payload moves it to the TPM.

**Lower-provider warning.** Windows has no flag like Linux's to key a migration warning
to. It writes one warning per process the first time a Software KSP payload is unwrapped
or re-wrapped for a service that also has a TPM KEK. It adds no policy that blocks such
payloads, so `PreferTpm` hosts keep working (decided 2026-12-18).

*Status:* not yet implemented: spec §17.7's `old_provider` field in event 1016, its
Warning severity when the providers differ, and the warning above (§10).

---

## 8. `hkdfguard.exe rewrap` (spec §17.6)

```text
hkdfguard.exe rewrap --key-file-path|-kf <path> --service-name|-sn <name>
```

Implemented today:

1. **Authorization:** `wrap`'s rules. Under the production model only an elevated
   administrator or a deployer may persist a key file.
2. **The read:** `hkdfguard_open_file`'s checks, on a path walked through handles with no
   reparse points followed.
3. **The re-wrap:** done in the library's own code (`RewrapCore`), so the DEK never leaves
   protected pages.
4. **Replacement:** atomic, in the key file's own folder.
   1. A temporary file is created with `FILE_CREATE` beside the original.
   2. It is given the new file's security descriptor, then the payload is written and
      flushed.
   3. The original is opened again and refused if its bytes changed since they were read.
   4. The temporary file is renamed over the original through the folder's handle
      (`NtSetInformationFile`, `FileRenameInformation` with `RootDirectory`).
   5. Any failure deletes the temporary file and leaves the original unchanged.
5. **Ownership and access** (the Windows equivalent of spec §17.6 steps 2 and 6):
   - The new file is owned by the account that runs the command, as with `wrap`.
   - It gets `wrap`'s protected DACL: the owner with full control, plus one reader taken
     from the original.
   - The reader is the one principal the original allows, other than its owner, the
     caller, SYSTEM and Administrators. That principal gets read only, whatever rights it
     had before. An original that allows more than one such principal is refused,
     unchanged.
   - Access is never widened: no other ACE of the original is copied.
   - So the Linux pre-check that the new file can keep its owner has no Windows step.

Still to do (spec §17.6 as amended; §10):
- `--fingerprint|-fp <64 hex>`;
- a re-wrap that changes nothing exits 1 without `--fingerprint` (or 0 with a matching
  one), leaving the file untouched and writing no event 1016;
- the new payload's fingerprint is checked before the file is replaced;
- event 1016 is written only after the replacement, and a failure after the re-wrap writes
  the operation-failed event naming the key file. Today `RewrapCore` writes 1016 before
  the file is replaced;
- `rewrap` refuses an original whose DACL is not the exact shape `wrap` writes
  (remediation CLI-5).

---

## 9. Audit events (spec §10, §16.10, §17.7)

- **Where:** the Windows Application event log, source `HkdfGuard`. The message table is in
  `HkdfGuard.dll` (`src/event_messages.mc`). Each record is one line of `name=value`
  fields, as the other events are.
- **`dek_created_at`:** recorded as Unix seconds in events 1002 (wrap), 1003 (unwrap), 1008
  and 1010 (session opened), 1015 (envelope delivered), 1016 and 2014.
- **1016, DEK re-wrapped:**
  - Today: Information, with `service`, `old_payload_sha256`, `payload_sha256`,
    `old_kek_fingerprint`, `kek_fingerprint`, `provider`, `dek_created_at`, and `key_file`
    when the CLI re-wrapped a key file.
  - Target: also `old_provider`, and Warning severity when the two providers differ (§7,
    §10).
- **2014, age limit:** Warning, with `service`, `key_file` or `payload_sha256`,
  `dek_created_at`, `limit` (`encrypt` or `max`), and `future=true` for a future-dated
  payload.

---

## 10. Status of the 2026-12-18 amendments

| Spec section | Amendment | Windows status | Remediation ID |
|---|---|---|---|
| §5.1 | Relative paths keyed by working-directory identity | Done | AEAD-2 (with AEAD-5) |
| §8, §16.9 | Budget entries created at first encryption, dropped below 2^16 | Done | AEAD-1 |
| §17.1 | `dek_created_at` read only from authenticated bytes | To do (the field and its binding are implemented) | ABI-1 |
| §17.4 | Age deadlines from every policy read; max age ends a failing session | Done | AEAD-3 |
| §17.6 | `rewrap --fingerprint`, no-op refusal, 1016 after replacement, failure event | To do | Linux F1, F9 (not in the Windows brief) |
| §17.6 | Mode rule | Windows equivalent in §8 item 5; exact-shape check to do | CLI-5 |
| §17.7 | `old_provider` and Warning severity in 1016; the lower-provider warning (§7) | To do | Linux F7 (not in the Windows brief) |
| `dek-delivery-v1.md` §5.3 | Refuse an envelope older than the newest accepted | Done | DEL-1 |

Update the status column, and the matching "Status" notes above, in the same change as
the code.

---

## 11. Decisions

Decided 2026-12-18 and recorded in `docs/agents/security-review-2026-12-remediation.md`:

- **Lower-provider warning (§7):** one warning per process, no blocking policy.
- **`rewrap` ownership (§8):** the caller owns the new file, and an original must have the
  exact DACL shape `wrap` writes.
