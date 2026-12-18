# ADR-0005: Encrypt and decrypt with a caller-held wrapped DEK (Windows)

**Status:** Accepted, implemented in hkdfguard-native-windows 0.9.4
**Date:** 2026-12-17
**Deciders:** HKDFGuard maintainers
**Decision record:** the cross-platform ADR-0005 in hkdfguard-native-linux,
`docs/adr/0005-wrapped-key-sessions.md` (revised 2026-12-16). This file records only how
Windows implements it, and where Windows differs.
**Amends:** [ADR-0003](0003-native-aead-sessions.md) decisions 1 and 2; the wrapped-payload
layout of [ADR-0001](0001-post-quantum-payload-version-2.md)
**Specification:** [docs/specs/aead-sessions-v1.md](../specs/aead-sessions-v1.md) §16
(wrapped-key sessions) and §17 (DEK age and re-wrapping); the Windows payload layout and
other Windows specifics in [aead-sessions-v1-windows.md](../specs/aead-sessions-v1-windows.md)

## Context

ADR-0003 as first implemented on Windows covered key-file sessions only. Applications that
make DEKs at run time (per process, job, tenant or connection) had to unwrap them into
managed memory, which is what ADR-0003 exists to avoid. The cross-platform ADR-0005 closes
that gap with sessions keyed by a wrapped payload the caller holds, and adds an
authenticated DEK creation time, age limits and re-wrapping. Its decisions apply here
unchanged; the sections below are the Windows specifics.

## Decision (Windows specifics)

1. **Four new exports.** `hkdfguard_encrypt_wrapped`, `hkdfguard_decrypt_wrapped`,
   `hkdfguard_wrapped_key_release` and `hkdfguard_rewrap_dek`, with the Linux signatures.
   The DLL exports seventeen functions.

2. **Payload layout.** Windows payloads keep their own layout (ADR-0001: one layout for
   versions 1 and 2). `dek_created_at` is a little-endian u64 at offset 40, ending the
   header, which grows from 40 to 48 bytes:

   | Offset | Length | Field |
   |---|---|---|
   | 0 | 8 | version, provider type, reserved, key id |
   | 8 | 32 | salt |
   | 40 | 8 | `dek_created_at` |
   | 48 | 12 | AES-GCM nonce |
   | 60 | 32 | ciphertext |
   | 92 | 16 | tag |
   | 108 | 32 | KEK fingerprint |

   `HKDFGUARD_WRAPPED_MAX_LEN` goes from 132 to 140. The whole header is the version 2 KDF
   context and the AES-GCM associated data of both versions, so the field is authenticated
   as the Linux ADR requires. Windows has no secret payloads, so decision 11's secret
   payload sizes don't apply. As on Linux, the format changes in place: 132-byte payloads
   no longer parse, and key files must be wrapped again. The delivery seed file, which
   holds a wrapped payload, grows to 172 bytes (`.dk` 1756).

3. **Clock.** `GetSystemTimePreciseAsFileTime`, converted to Unix seconds. A clock before
   2026-01-01 fails a first wrap with `HKDFGUARD_ERR_INTERNAL_ERROR`.

4. **Policy.** As registry values under `HKLM\Software\Policies\HkdfGuard`, read and
   validated like the other session values:
   - `SessionMaxWrappedSessions` (REG_DWORD, default 16, 1-256), part of the session policy;
   - `PayloadEncryptMaxAgeSeconds` and `PayloadMaxAgeSeconds` (REG_DWORD, 60-315360000,
     absent by default). The first above the second, a wrong type or an out-of-range value
     is `HKDFGUARD_ERR_POLICY_INVALID` with event 2004.

5. **Memory.** A wrapped-key session holds its keys in the same `VirtualLock`ed pages as a
   key-file session (28 KiB each); there is no shared slab to grow. The host sizes its
   working set for the sessions it holds of both kinds. `SessionUseVbsEnclave` applies to
   both alike (not in this build).

6. **Sessions.** One cache holds both kinds; the key mixes the kind, so a path and a
   payload with the same bytes never meet. Each kind has its own limit. Release removes the
   session, waits for calls already using it, wipes it, and abandons any refresh in flight
   without waiting for it. A refresh of a payload session re-reveals the stored payload; the
   key-file change detection doesn't apply.

7. **Audit.** The Linux event numbers: session events carry `key_source=payload` and
   `payload_sha256` for payload sessions, and `op=hkdfguard_encrypt_wrapped` /
   `hkdfguard_decrypt_wrapped`. `dek_created_at` is added to 1002, 1003, 1008, 1010 and 1015.
   New messages 1016 (re-wrapped) and 2014 (age limit) are in `src/event_messages.mc`.

8. **CLI.** `hkdfguard.exe rewrap --key-file-path|-kf <path> --service-name|-sn <name>`,
   under `wrap`'s role rules. It reads the file with `hkdfguard_open_file`'s checks, keeps
   its single reader from the DACL, writes a temporary file created with `FILE_CREATE` in
   the same folder, re-reads the original and refuses if it changed, then renames the
   temporary file over the original through the folder's handle (`NtSetInformationFile`,
   `FileRenameInformation`, `RootDirectory`), as delivery files are replaced. No command
   takes a creation time, and `decrypt` doesn't take a payload.

## Consequences

- Every Windows key file and stored payload made before 0.9.4 must be wrapped again from
  its source. Code that hard-coded 132 must use `HKDFGUARD_WRAPPED_MAX_LEN`.
- New tests: wrapped-key argument checks, age policy and clock rules (not elevated), and
  wrapped sessions, age limits on open sessions and `hkdfguard_rewrap_dek` (elevated) in
  `test_aead_sessions`; `rewrap` usage in `test_cli`; the `fuzz_wrapped` libFuzzer target;
  a new golden payload in `test_roundtrip`.
- Everything else (the consequences and the alternatives considered) is as the Linux
  ADR-0005 records.
