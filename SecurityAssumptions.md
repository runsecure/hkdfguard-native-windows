# Security Assumptions

What this library's security relies on that is *not* guaranteed by public
vendor documentation, how each point was established, and what residual risk
remains. Organized so an auditor can check each claim against the code
(`src/`) and the tests (`tests/test_roundtrip.cpp`) without re-deriving it.

Each entry states its status:

- **Verified** - established experimentally, on real hardware/OS, in this
  repository's own history; the test or procedure is named.
- **Documented** - relied upon because Microsoft documents it; not
  independently tested here.
- **Design decision** - a deliberate choice about the trust model, made by
  the project owner, not a property of Windows.
- **Assumed / not verified** - relied upon without direct evidence. These are
  the items most worth attention.

---

## 1. Threat model (design decision)

The KEK protects Data Encryption Keys that are *deployment secrets*: a DEK is
minted fresh on every release, wrapped under a stable service name, and
unwrapped later by a lower-privileged service account on the same host. The
KEK is long-lived and host-bound. Consequences that are accepted, not
defended against:

- **No rotation, escrow or recovery.** A TPM clear, motherboard swap or OS
  reinstall destroys every KEK on the host, and with it every DEK wrapped
  there. Recovery is by re-deployment (a new DEK under the same service
  name), never by recovering the old one. A genuinely new KEK is obtained by
  versioning the service name (`myapp.v2`), so `KeyId` is pinned to `1`
  forever and `ParseWrappedDek` rejects any other value.
- **Deployment rollback is supported, so there is no anti-rollback
  binding.** A payload is bound to the service name and the KEK's
  fingerprint, and to nothing release-specific. Every DEK ever wrapped
  under a service's KEK keeps unwrapping, which is what lets a deployment
  roll back to a previous release and still recover that release's DEK.
  The consequence is accepted: anyone who can replace the wrapped-key file
  can substitute an older payload for the same service, and unwrap will
  return that older DEK. The defense is the wrapped file's ACL, which `hkdfguard_open_file` enforces (section 15) (owner
  read/write, one group read-only - see the CLI's `--group`), not the
  payload format. Since ADR-0005 every payload carries an authenticated
  `dek_created_at`, and the optional `PayloadMaxAgeSeconds` policy refuses
  DEKs older than a bound (section 20); within that bound an older genuine
  payload still unwraps, so rollback is limited, not prevented.
- **Only the KEK's authorized users can create payloads - and all of them
  can.** The wrapping key comes from `Z = ECDH(KEK private key, H(salt))`
  (section 13), so making a payload needs a live use of the KEK's private
  key, governed by its ACL. Knowing the KEK's *public* key is not enough:
  a payload built from it is rejected (verified, test section 24b). This
  replaced, before the first release, an ECIES construction in which the
  public key alone sufficed - so anyone who had ever obtained it (a former
  key-use principal, a copy taken off the host) could forge payloads
  offline, indefinitely, without touching the KEK. Now, for a Platform
  Crypto Provider (TPM) KEK, removing an account from the key-use groups
  really ends its ability to create payloads. For a Software KSP KEK it
  does not: key use there is read access to the key file, which is enough
  to take the private key (section 9).
  What remains is accepted: every principal currently granted key use
  (`KeyUseGroups`, `HkdfGuardUsers`) can wrap, and so can mint a valid
  payload around a DEK of its own choosing. The payload is authenticated as
  "made for this service by a holder of this KEK", never as "made by the
  deployment step". A key-use principal that can also write the
  wrapped-key file can make the service run with a DEK it picked. The audit
  trail only partly helps: a wrap through `hkdfguard_wrap_dek` leaves an
  event (1002) under the caller's account, but one that calls
  `NCryptSecretAgreement` itself leaves none - an unwrap event (1003) whose
  payload SHA-256 matches no wrap event by the deployment account is the
  sign of that. The defenses: keep key-use groups narrow, and keep the
  wrapped file writable only by the deployment account. An application that
  must know a DEK came from its own deployment needs a separate signature
  over the payload.
- **Local Administrators and SYSTEM are fully trusted.** They always hold
  full control of every KEK, can change the registry policy, and can alter a
  key's ACL. Nothing here defends the KEK against a host administrator.
- **The host process is trusted to load the right DLL.** Loading by bare
  filename lets the OS search order pick a planted library; README.md's
  "Consuming from other languages" section is the mitigation, not code.

## 2. Public-key point validation (verified)

**Claim.** No point that is not on P-256 is ever combined with the KEK's
private key.

**Why it matters.** `NCryptSecretAgreement` multiplies the KEK's private key
by whatever point it is given - the classic invalid-curve / small-subgroup
setup if that point were off the curve. P-256 has cofactor 1, so an
on-curve check is sufficient.

**How it holds now.** The point is no longer taken from the payload at all:
it is `H(salt)`, computed by `src/hash_to_curve.cpp` from the salt with
RFC 9380 hash-to-curve (`P256_XMD:SHA-256_SSWU_RO_`, DST
`HkdfGuard-payload-ECDH-point-V01-CS01-with-P256_XMD:SHA-256_SSWU_RO_`), and
lies on the curve by construction - the payload's only input to it is 32
bytes of salt, which have no invalid value. As defense in depth, every
`H(salt)` still goes through `IsValidP256Point` (`src/ecdh_hkdf.cpp`)
before any KSP sees it, so an arithmetic bug in the hash-to-curve could
only fail closed (`HKDFGUARD_ERR_CRYPTO_ERROR`). The salt is copied out of
the caller's buffer exactly once, so the point and HKDF's salt are always
derived from the same bytes, whatever a hostile thread does to the buffer.

**Verified how.** `BCryptImportKeyPair(BCRYPT_ECCPUBLIC_BLOB)` was fuzzed
with valid keys, all-zero and all-0xFF coordinates, random coordinates,
single-bit mutations of valid keys, and 100 fuzzed valid keys: every valid
point imported, every malformed point was rejected. `tests/test_roundtrip.cpp`
re-checks the gate on every run (valid, all-zero, all-0xFF, single-bit
mutations of X and Y), checks the hash-to-curve against every RFC 9380
Appendix J.1.1 vector, and checks 32 random salts all hash to valid,
distinct points. Underneath, the providers refuse bad points themselves
(section 13): the Software KSP and the Platform Crypto Provider both reject
off-curve, (0,0), out-of-range and all-0xFF points at `NCryptImportKey`,
and the PCP does so in software before the TPM.

**Residual risk.** None known.
## 3. Raw ECDH secret byte order (verified)

**Claim.** The shared secret fed to HKDF is the shared point's X coordinate,
**big-endian**, the conventional encoding of a field element (SEC 1).

**Why it matters.** `BCRYPT_KDF_RAW_SECRET` returns the secret
**little-endian** (byte-reversed X). Feeding it as-is would derive a
different key from the documented construction for the same inputs.

**Verified how.** The proof of concept behind section 13 compared
`NCryptDeriveKey(BCRYPT_KDF_RAW_SECRET)` against an independent
`BigInteger` computation of `d·H(salt)` on the Software KSP, and against
`x(KEK public)` / `x(2·KEK public)` for the generator and its double on the
Platform Crypto Provider (AMD fTPM): RAW_SECRET is little-endian on both.
`DeriveWrappingKey` reverses it. Wrap and unwrap now run the same code on
the same provider, so the earlier concern - BCrypt on wrap and NCrypt on
unwrap agreeing on byte order - no longer arises.

**The construction is pinned.** Section 29 of `tests/test_roundtrip.cpp`
rebuilds a frozen golden payload from the documented construction,
independently of `src/` - with `H(salt)` taken from
`tests/reference/golden_reference.py` (an RFC 9380 implementation in Python
integers, checked there against the RFC's vectors), not this project's
hash-to-curve - and checks the shipped DLL
unwraps it to a known DEK. Any change to the hash-to-curve, the IKM byte
order, the HKDF salt, hash or info string, the AAD, or the wire layout fails
that test while ordinary round trips still pass.

**Residual risk.** The PCP path was verified on one TPM vendor/firmware only.
## 4. Platform Crypto Provider quirks on an AMD fTPM (verified)

All observed on `Microsoft Platform Crypto Provider` over an AMD fTPM
(firmware 6.24.0.6), by isolating each call with standalone P/Invoke repros.
Each drove a specific accommodation in `src/kek_store.cpp`. Every
accommodation is written so that the security property is still enforced
by a check that *does* work on that provider.

| Observation | Accommodation | Property still enforced by |
|---|---|---|
| `NCRYPT_ALGORITHM_PROPERTY` ("Algorithm Name") reports `"ECDH"`, not the curve-qualified `"ECDH_P256"` the key was created with. Software KSP reports `"ECDH_P256"`. | `VerifyAlgorithm` checks `NCRYPT_ALGORITHM_GROUP_PROPERTY` (`"ECDH"` on both). | The curve is pinned by `VerifyCurve`: the exported public blob must carry `BCRYPT_ECDH_PUBLIC_P256_MAGIC`, and a reported curve name must be `nistP256`. `VerifyKeyLength` (256) alone would not do it: a brainpoolP256r1 key also reports 256, but exports with the generic ECC magic. **Verified** by probe on this AMD fTPM (PCP reports `nistP256`, exports the P-256 magic) and the Software KSP (no curve-name property for an `ECDH_P256` key, exports the P-256 magic; a brainpoolP256r1 key exports the generic magic). |
| `NCryptSetProperty(NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_ALLOW_KEY_AGREEMENT_FLAG)` returns `NTE_NOT_SUPPORTED` (also for `4\|1`); the key's usage stays pinned at `NCRYPT_ALLOW_DECRYPT_FLAG` (`0x1`). | The set is best-effort; `VerifyUsage` accepts `DECRYPT` as well as `KEY_AGREEMENT`. | `VerifyAlgorithm` runs first, so only a key already proven to be ECDH can pass; an ECDH key has no distinct "decrypt" operation on CNG. **Verified** that `NCryptSecretAgreement` succeeds against such a key and yields a correct 32-byte secret - the label is a provider quirk, not a capability limit. |
| On the creation handle, immediately after `NCryptFinalizeKey`, `NCRYPT_LENGTH_PROPERTY` reads `0`; on a freshly reopened handle it reads `256`. | Post-finalize verification runs on a freshly reopened handle. | `VerifyKeyLength` is unchanged and strict. |
| `NCRYPT_IMPL_TYPE_PROPERTY` returns `NTE_NOT_SUPPORTED` on every *key* handle (creation or reopened); on the *provider* handle it succeeds and reports `NCRYPT_IMPL_HARDWARE_FLAG`. | `VerifyHardwareBacked` falls back to the provider handle only when the key-level query returns exactly `NTE_NOT_SUPPORTED`. | Any other failure, or a non-hardware answer from either handle, still throws. |

**Residual risk.** The provider-level `Impl Type` fallback is weaker than a
per-key check: it asserts the *provider* is hardware-backed, not the
specific key. For the Microsoft Platform Crypto Provider every key is
TPM-resident, so this is acceptable there; a hybrid third-party KSP could
in principle hold software keys behind a hardware-flagged provider. Also,
`VerifyUsage`'s acceptance of `DECRYPT` depends on `VerifyAlgorithm` having
run first inside `VerifyKeyProperties` - that ordering is load-bearing.

## 5. Where elevation is actually enforced (verified)

**Claim.** Creating a machine-scoped (`NCRYPT_MACHINE_KEY_FLAG`) key without
Administrator rights fails at `NCryptFinalizeKey` with `NTE_PERM`
(`0x80090010`, documented by Microsoft as "Access is denied");
`NCryptCreatePersistedKey` and the property-setting calls before it all
succeed regardless of elevation.

**Verified how.** Standalone repro, non-elevated, Software KSP.

**Consequence.** That failure is reported as `HKDFGUARD_ERR_KEK_ACCESS_DENIED`
(not the generic `HKDFGUARD_ERR_PROVIDER_ERROR`), and the CLI's "requires an
elevated process" hint keys on that code. Opening and using an existing
key does not require elevation - only the key's ACL governs it.

## 6. `NCRYPT_SILENT_FLAG` is accepted where it is passed (verified)

**Claim.** `NCryptOpenKey`, `NCryptCreatePersistedKey`, `NCryptFinalizeKey`,
`NCryptImportKey` and `NCryptSecretAgreement` all accept `NCRYPT_SILENT_FLAG`
(none returns `NTE_BAD_FLAGS`), so a key that carries a UI-requiring
protection policy fails instead of displaying a prompt - or blocking on one
- inside a non-interactive service process.

**Verified how.** Standalone repro, each call exercised with the flag;
opening a nonexistent key returned `NTE_BAD_KEYSET`, everything else
succeeded. The flag is not passed to `NCryptOpenStorageProvider`,
`NCryptExportKey` or the property calls, which were not tested.

Payload version 2 (section 17) also passes it to `NCryptSignHash` on the
Platform Crypto Provider's HMAC key and to `NCryptKeyDerivation` on the
Software KSP's SP 800-108 key; both accept it and return the same output as
without it (AMD firmware TPM, 2026-10-30). **`NCryptDeleteKey` is the
exception:** the Platform Crypto Provider refuses it there with
`NTE_BAD_FLAGS` (the Software KSP accepts it), so every delete passes no
flags - the key was already opened silently.

**Residual risk.** Only our own keys are created here and they set no UI
policy; the flag defends against a pre-planted key, which requires an
administrator.

## 7. Registry policy reads (documented + design decision)

- `HKLM\Software\Policies` is documented by Microsoft as excluded from WOW64
  registry redirection, so 32- and 64-bit consumers read the same values.
  `KEY_WOW64_64KEY` is passed anyway so the code does not depend on that
  exclusion. **Documented, not tested.**
- A missing `KeyStoragePolicy` value means "never configured" and yields the
  default (`PreferTpm`). A value that is present but unrecognized yields
  `KeyStoragePolicy::Invalid`, and every reader fails closed with
  `HKDFGUARD_ERR_POLICY_INVALID`. So does a policy key that exists but can't
  be opened (`ERROR_ACCESS_DENIED` from a hardened registry ACL, say): only a
  key that is not found counts as never configured, since an unreadable one
  may hold `RequireTpm`. **Verified** by test (`test_roundtrip.cpp` section
  25b) via the test-only override; the open-status rule by section -2c.
- `ClassicalMode` follows the same rule: absent (value or key) is payload
  version 2, the default; a `REG_DWORD` `0` or `1` is used as is; anything
  else, and a policy key that exists but can't be opened, is `Invalid`, and
  every wrap, unwrap, create, exists and fingerprint call fails closed with
  `HKDFGUARD_ERR_POLICY_INVALID`. A typo must never pick a version.
  **Verified** for the rule by `test_v2_kek` (section 3), and through the DLL
  with the real registry value (`ClassicalMode` 7) in its sections 4 and 5.
- `KeyUseGroups` read failures of any kind yield an empty list (no
  additional principals), never an exception. Entries are trimmed; a bad
  entry fails `hkdfguard_create_kek` before any key is touched.
- `AuditUnwrapSuccess` fails toward auditing: only an explicit REG_DWORD 0
  turns off the unwrap-success event (1003), and absent, non-zero,
  wrong-type or unreadable all leave it on. It never affects failure
  events or wrap events. **Verified** for the value-to-setting rule by
  test (`test_roundtrip.cpp` section -2); the switch's effect on a real
  unwrap is not exercised, since that would mean changing this machine's
  HKLM policy during a test run.
- `SetupMinDelayMs` is the floor on `hkdfguard_create_kek` /
  `hkdfguard_kek_exists`: 1000 ms when absent, a REG_DWORD of 0..60000 used
  as is (0 disables it), and anything else, including above 60000, also
  1000 ms. This is the Linux build's `setup_min_delay_ms`, with the same
  numbers. Setup calls are serialized by a process-wide mutex. The floor is
  waited out by a scope guard, so a throwing call pays it too. Argument
  errors return before the gate. **Verified** by test section 0c2:
  - the value-to-setting rule;
  - both calls take at least the floor, with and without a KEK and on a
    failing `create_kek`;
  - argument errors and `hkdfguard_wrap_dek` return in under half the floor;
  - two concurrent calls take at least twice it.

  This is a **design decision** about load, not secrecy:
  `hkdfguard_wrap_dek` still answers `KEK_NOT_FOUND` at once. The floor
  bounds the rate per process, not per machine: separate processes each
  have their own gate.
- The default `PreferTpm` fallback to software is a **design decision**:
  the policy is the administrator's to set. It falls back only when the TPM
  is provably unusable for the service: the TPM provider cannot be opened
  with a status from the same allow-list (below), or TPM Base Services
  confirm there is no TPM device (`Tbsi_GetDeviceInfo`); the TPM reports no
  device (`TBS_E_TPM_NOT_FOUND`, `NTE_DEVICE_NOT_FOUND`); or the TPM key was
  confirmed absent (`NTE_BAD_KEYSET`) and creating it
  failed, with the partly-created key successfully deleted. Creating it
  counts only when the failing step's status says the TPM can't hold the KEK
  at all (`src/tpm_status.h`: `NTE_NOT_SUPPORTED`, `NTE_BAD_ALGID`, the two
  "no device" codes, `TBS_E_SERVICE_DISABLED`, `TPM_E_DISABLED`,
  `TPM_E_DEACTIVATED`), or when the key it made was read back and is not one
  this library makes (wrong algorithm, curve or usage, exportable, not
  hardware backed). A busy, locked-out or not-ready TPM while creating, or a
  property it couldn't report, fails the create with
  `HKDFGUARD_ERR_PROVIDER_ERROR` instead of leaving a permanent software KEK
  (remediation KEK-8; owner decision, 2026-12-18). The same holds for a
  provider that can't be opened at all: a TPM that is there but not ready,
  TBS still starting, or any other status off the allow-list fails the
  create, the wrap and the existence check with
  `HKDFGUARD_ERR_PROVIDER_ERROR` (remediation KEK-9), in both payload
  versions. Internally these
  are the only failures thrown as `TpmUnusableError`; the public code is
  still `HKDFGUARD_ERR_PROVIDER_ERROR`. Everything else propagates, including an
  *existing* TPM KEK that fails property verification, any other error while
  probing for the TPM key (a busy, locked-out or not-ready TPM), a
  concurrent creation (`NTE_EXISTS`), `KEK_ACCESS_DENIED` and `KEK_INVALID`.
  Each of those may sit in front of a TPM KEK that is in use, and creating a
  second, software KEK beside it would split the service and permanently
  route new wraps to the weaker key. `OpenKekForWrap` (which also falls back
  on `KEK_NOT_FOUND`) and `KekExists` follow the same rule, so an
  unauthorized caller is told `KEK_ACCESS_DENIED`, never `KEK_NOT_FOUND`.
  **Assumed / not verified**: that a host with no TPM fails at
  `NCryptOpenStorageProvider` or reports one of the two "no device" codes.
  If some host instead reports a different code when probing for the key,
  `PreferTpm` there now fails with `HKDFGUARD_ERR_PROVIDER_ERROR` rather than
  falling back. Exercise the default policy on a VM without a vTPM before
  relying on it. The test suite simulates the provider-open failure (section
  25c) and, through a test-only fault-injection seam, a TPM probe error, a
  "no device" report, an existing TPM KEK failing verification, and a
  creation that fails as "not ready" (no fallback) or "not supported"
  (fallback) (section 26); `test_v2_kek` does the same for version 2. It
  cannot show what a real TPM-less host reports.
- Version 2's create verifies an existing KEK on the provider handle that
  found it, fingerprint included, so a later provider open that fails can't
  be taken for "no TPM" (remediation KEK-1: before, it re-opened the
  provider, and a transient failure there created a software KEK beside the
  TPM's). `test_v2_kek` fails that second open through a seam and checks no
  software KEK appears. An existing KEK's ACL is checked against the
  policy-independent invariants only, as version 1's is, so adding a
  `KeyUseGroups` entry doesn't make every later provision fail
  (remediation KEK-2).
- If any post-finalize step fails (reopen, property verification, ACL
  verification), `CreateKekOnProvider` deletes the key *it just created*,
  on its own creation handle, before rethrowing, under every policy. That
  is the only KEK deletion outside test cleanup. An earlier version did
  this in `PreferTpm`'s fallback handler instead, which could also delete
  an *existing*, in-use TPM KEK whose verification failed, destroying every
  DEK wrapped under it; it no longer can. The post-finalize failure path
  itself has no deterministic test (it needs a post-finalize fault). Any
  other exception there (`std::bad_alloc`) deletes the key the same way
  (remediation KEK-6).

## 8. Key-use principals are host-local (verified)

**Claim.** A `KeyUseGroups` entry is accepted only if `LookupAccountName` /
`LookupAccountSid` report its domain as this machine's NetBIOS name,
`BUILTIN`, `NT AUTHORITY` or `NT SERVICE`, and its type is a group
(`SidTypeGroup`/`SidTypeAlias`/`SidTypeWellKnownGroup`), and it is not an
over-broad well-known principal (Everyone, Authenticated Users, Anonymous,
NULL, INTERACTIVE/NETWORK/BATCH/SERVICE/REMOTE INTERACTIVE LOGON,
BUILTIN\Users, BUILTIN\Guests, Local account (S-1-5-113), This Organization
(S-1-5-15), NT SERVICE\ALL SERVICES (S-1-5-80-0), LOCAL (S-1-2-0), CONSOLE
LOGON (S-1-2-1), TERMINAL SERVER USER (S-1-5-13), the
authentication-package groups NTLM/SChannel/Digest/Cloud Account
Authentication (S-1-5-64-10/14/21/36), IUSR (S-1-5-17, every anonymous IIS
request), BUILTIN\IIS_IUSRS (S-1-5-32-568, every IIS application pool),
DIALUP (S-1-5-1), OTHER ORGANIZATION (S-1-5-1000), This Organization
Certificate (S-1-5-65-1), and the asserted-identity groups (S-1-18-1, in
every domain-authenticated token, and S-1-18-2, in every S4U token)), nor
the "Domain Users", "Domain Guests" or "Domain Computers" group of any
domain (S-1-5-21-...-513, -514, -515; the local SAM names 513 `None`). Local account, This Organization, ALL SERVICES, REMOTE INTERACTIVE
LOGON, TERMINAL SERVER USER, IUSR, DIALUP, OTHER ORGANIZATION and the
authentication-package groups resolve as `SidTypeWellKnownGroup` in an
accepted domain (`NT AUTHORITY` or `NT SERVICE`), and IIS_IUSRS as a
`SidTypeAlias` in `BUILTIN`, so the denylist alone excludes them. `None` is worse placed still: it is a real `SidTypeGroup` in
this machine's own domain, the primary group of every local account, and
it has no fixed SID, so it is refused by shape (NT authority, five
sub-authorities starting with 21, RID 513, 514 or 515 -
`IsDomainWideGroupRid`) rather than from a list. Policy validation and the existing-key ACL check share one
implementation (`IsOverBroadSid` in `src/key_acl.cpp`).

**Verified how.** Tests (section 0d) cover Everyone by name and as
`S-1-1-0`, Authenticated Users, BUILTIN\Users, the fifteen broad groups
added above by SID string (Local account and ALL SERVICES by name too), `None` by
name and as its resolved SID string (skipped where the name doesn't resolve
to a local group, i.e. on a domain controller), a user account, an
unresolvable name, a foreign-domain-qualified name, and every branch of
`IsHostLocalAccountDomain`. `IsOverBroadSid` is also checked directly for
S-1-18-1, S-1-18-2, S-1-5-65-1 and RIDs 513-515 (remediation KEK-3), since a
policy entry naming one may fail as unresolvable first. Section 28 checks that an existing KEK granting
NTLM Authentication or an unresolvable RID-513 SID is refused as
`HKDFGUARD_ERR_KEK_INVALID`. Facts established while building it, all by
repro on this host: well-known SIDs such as Everyone report an *empty*
domain (treated as non-local); default local groups live in `BUILTIN` and
`COMPUTERNAME\<builtin alias>` does not resolve at all; SAM accounts are
reported with the computer name in mixed case (`OlympusMons` vs
`OLYMPUSMONS`), hence the case-insensitive comparison; an unqualified name
that has no local match is resolved against the domain by Windows, which
is why the check is on the *resolved* domain and not on spelling.

**Residual risk.** On a domain controller the local SAM *is* the domain, so
only BUILTIN/NT AUTHORITY/NT SERVICE principals qualify there. `NT
AUTHORITY\NETWORK SERVICE` and `LOCAL SERVICE` are permitted; on a server
that is many services at once - an administrator's choice. The two fixed
optional groups (`HkdfGuardAdmins` -> full control, `HkdfGuardUsers` ->
use) are still granted by *name*, now restricted to local groups.

## 9. ACL enforcement and `GENERIC_READ` (design decision + verified)

- The KEK's ACL is applied at creation, and the OS enforces the DACL on every
  use, so an unauthorized caller gets `NTE_PERM` (surfaced as
  `HKDFGUARD_ERR_KEK_ACCESS_DENIED`). **Design decision.** A fresh key's ACL
  is checked for the presence of every
  principal it was granted. An *existing* key found by
  `hkdfguard_create_kek` is checked against policy-independent invariants
  instead: a real (non-NULL) DACL, SYSTEM and Administrators present, and
  no grant of any kind to an over-broad principal, whether through a plain
  or a conditional (callback) allow ACE. An object or compound allow ACE,
  which this library never writes, or an unreadable ACE fails the check
  outright rather than being skipped. Failing that returns
  `HKDFGUARD_ERR_KEK_INVALID` and leaves the key untouched. The same
  invariants are checked again on every wrap, unwrap and fingerprint
  (`VerifyAclIfReadable` in `src/kek_store.cpp`), but only when the caller
  can read the DACL. Reading it needs `READ_CONTROL`. Key use is granted as
  `GENERIC_READ`, which under the standard generic mapping includes
  `READ_CONTROL`, so a key-use account may well be able to read the DACL
  too, and then the check runs for it as well; if the KSP maps
  `GENERIC_READ` without `READ_CONTROL`, the provisioning-time check stands
  for that account. **Assumed / not verified** which of the two holds: the
  tests that exercise this ran elevated. Either outcome is safe, because the
  check can only refuse, never grant. Any caller that can read the DACL gets
  `HKDFGUARD_ERR_KEK_INVALID` (event 2002) as soon as it uses a KEK whose ACL
  was widened. A failure to read the DACL is not itself an error. This
  catches a key widened to e.g. Everyone, and a pre-planted key whose DACL
  breaks the invariants. It does not catch a widening to some other specific
  account, and it reads only the DACL, never the key's owner: a pre-planted
  key with an acceptable DACL passes. Planting a machine key needs elevation
  (section 5), so that is within the trust already given to administrators.
  **Verified** by test
  sections 25d (plain grant to Everyone) and 28 (conditional allow ACE for
  Everyone, grants to ALL SERVICES and Local account), elevated. Section 27
  covers pre-planted keys that fail property verification instead: wrong
  curve, P-384, and exportable.
- Key-use access is granted as `GENERIC_READ` on the key object, on the
  understanding that for CNG KSP keys read access permits using the private
  key (`NCryptSecretAgreement`) while `GENERIC_WRITE`/`GENERIC_ALL` are
  needed to modify or delete it. **Verified.** A genuinely non-administrator
  local account - a member of the local `HkdfGuardUsers` group and nothing
  else (confirmed not in `Administrators`) - successfully wrapped a DEK via
  the CLI and unwrapped it via a direct call into the DLL, with no
  elevation, on the strength of that `GENERIC_READ` grant alone. The same
  account's attempt to *provision* a brand-new KEK failed as expected
  (`HKDFGUARD_ERR_KEK_ACCESS_DENIED`, elevation required), confirming creation
  and use are genuinely governed by separate mechanisms (elevation vs.
  ACL). Both the KEK and the test account/group were removed afterward.
- On the **Software KSP** (provider_type 2), that `GENERIC_READ` grant is
  effectively a grant of the private key itself. A Software KSP machine key
  is a file under `%ProgramData%\Microsoft\Crypto\Keys`, protected with
  machine-scope DPAPI, which any local account can decrypt. A principal that
  can read the file can recover the raw P-256 scalar, whatever
  `NCRYPT_EXPORT_POLICY_PROPERTY` says, and from then on wrap and unwrap
  for that service offline, indefinitely, even after it is removed from
  the key-use groups. So on a Software KSP KEK every key-use principal must
  be treated as holding the KEK, not just as able to use it. A KEK in the
  Platform Crypto Provider keeps its private key in the TPM and does not
  have this property. Where it matters, use `RequireTpm`, and treat a
  `PreferTpm` fallback to the Software KSP (event 1001) as a security
  event. **Not verified on this project:** this rests on documented
  Windows behaviour (Software KSP key storage and machine-scope DPAPI). No
  scalar was extracted from a HkdfGuard KEK.
- Key-use authorization is per host, not per service. Every KEK gets the
  same policy-derived DACL, and the `service` name selects a key and is
  bound into its derivation, but it is never an authorization input. Any
  key-use principal can wrap and unwrap for every service on the host.
  Service separation is cryptographic (independent keys), not access
  control.

## 10. Payload integrity and the KEK fingerprint (verified where noted)

- The payload's *authenticated bytes* are `header || KEK fingerprint`,
  where the header is payload bytes 0..47 (`Version`, `ProviderType`,
  `Reserved`, `KeyId`, `Salt`, `dek_created_at`) and the fingerprint, under
  payload version 1, is `SHA-256(KEK public key, raw X||Y)` (version 2's is
  a PRF output of the KEK, and its wrapping key an SP 800-108 derivation:
  section 17). For version 1 they are the AES-256-GCM
  AAD, **and** they end HKDF's info: `"hkdfguard-wrap-v1:" ||
  u16le(len(service)) || normalized service || authenticated bytes`. The
  payload layout, the authenticated bytes and the fingerprint encoding are
  this build's own: the `KeyId` is a fixed u32le, the nonce is left out
  (below), and the fingerprint hashes raw `X||Y` with no `0x04` prefix.
  Cross-platform payload parity is not a goal (`src/wire_format.h`).
  Every field a parser reads or routes on, the KEK, and the service are
  therefore bound into the wrapping key itself, not only checked by the
  tag. AES-GCM doesn't commit to its key, but here a payload's context
  selects its own key: no context can be swapped and still find a key the
  tag accepts. The service is bound through the key alone, so a wrong
  service fails at the tag. Unwrap copies the caller's payload once, before
  parsing it (`UnwrapCore`, `src/reveal_core.cpp`). The version and routing
  fields, the header, the authenticated bytes, the wrapping key's inputs and
  the returned `dek_created_at` and fingerprint all come from that copy. A
  thread rewriting the caller's buffer during the call therefore cannot pair
  one payload's fields with another's tag. Re-wrap and the audit records
  likewise use the copy. **Verified** (remediation ABI-1) by a test seam
  that rewrites the caller's buffer after the KEK opens. The `Nonce` is not authenticated bytes - it is
  generated inside the encrypt call, after they are fixed - and needs no
  coverage: GCM authenticates it inherently. **Verified** in three ways:
  - The golden-payload test (section 29 of `tests/test_roundtrip.cpp`)
    reproduces the frozen payload from an implementation of the spec written
    in the test, independent of `src/`.
  - Its wrapping key (`25f4ecee...`) is what
    `tests/reference/golden_reference.py` derives with Python's own
    integers, `hashlib` and `hmac` for the same KEK, salt, service and
    authenticated bytes: RFC 9380 `H(salt)`, `Z = x(d·H(salt))`, then
    HKDF-SHA512.
  - Its AES-256-GCM seal under that key was recomputed separately with
    .NET's `AesGcm`.

  The library's `DeriveWrappingKey` is checked against that key without
  elevation, on the golden KEK imported as an in-memory Software KSP key.
  Elevated (2026-10-26), the shipped DLL also unwraps the frozen payload to
  the known DEK, with the golden KEK imported as a Software KSP machine
  key.
  The fingerprint also travels in the payload and is
  compared, before any ECDH, against the fingerprint of the KEK the
  payload's routing fields select; mismatch is `HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH`.
  It is a check on the selected key, never a lookup - searching for a key
  matching an attacker-supplied fingerprint would let the payload steer
  key selection. **Verified** by tests for the mismatch path (elevated).
- The comparison is a plain `memcmp`, deliberately: both operands are
  hashes of *public* keys, so timing reveals nothing secret.
- `Reserved` is required to be zero, `Version` to be `1` and `KeyId` to be
  `1`, so none can currently be varied in a payload that still parses. They
  are authenticated anyway, so that introducing a second version later can
  never let an existing payload be relabelled as it.
- Each wrap draws a fresh random 32-byte salt, which yields a fresh `Z` and
  is HKDF's salt, and therefore a fresh AES key; the random 96-bit nonce
  would have to repeat under the *same* salt to matter (probability of a
  salt collision: about 2^-128 per pair of wraps).
- Concurrent mutation of nonce/ciphertext/tag by a hostile in-process thread
  is not a check-then-use problem: `BCryptDecrypt` reads them in one call
  and GCM authenticates whatever it reads.

## 11. Things established about the build, not the crypto (verified)

- The test-only seams (`SetTestPolicyOverride`,
  `SetTestKeyUseGroupsOverride`, `SetTestSecurityModelOverride`,
  `SetTestDeployerGroupsOverride`, `SetTestTpmProviderNameOverride`,
  `SetTestTpmFaults` and `SetTestEcdhProviderFault`) exist
  only when `HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE` is defined, which only
  `tests/CMakeLists.txt` does; a `strings` scan of the built DLL finds no
  trace of them.
- No `NCRYPT_OVERWRITE_KEY_FLAG` is ever passed, so a concurrent
  `hkdfguard_create_kek` race cannot clobber an existing key - the second
  finalize is expected to fail with `NTE_EXISTS` and the caller to retry.
  **Assumed / not verified**: the race itself has not been exercised.
- Service names are restricted to ASCII letters, digits and `.` (no leading
  `.`, no `..`), lowercased,
  and used inside a fixed prefix/suffix to form the persisted key name. The
  Software KSP and PCP store keys under a hash of the container name, so
  `.` cannot form a path. **Assumed / not verified** beyond standard
  provider behaviour.

## 12. Known gaps (not yet addressed)

- The audit trail (Application event log, source
  `hkdfguard-native-windows`; see README.md "Audit logging") is best
  effort and not tamper-evident. Any local user can write events under
  that source name, and an administrator can clear the log. Treat it as an
  operational aid, not as evidence. The event's User field is supplied by
  the writing process and not validated by Windows, so a forged event can
  name any user.
- Hardening flags: the DLL and CLI are built with `/sdl`, `/Qspectre`,
  Control Flow Guard and, on x64, `/CETCOMPAT` and `/guard:ehcont`
  (`hkdfguard_apply_hardening` in `CMakeLists.txt`); `scripts/Build-Dist.ps1`
  fails a release build whose binaries lack the PE markers for these. The
  statically linked runtime is Spectre-mitigated when the Visual Studio
  component "MSVC Spectre-mitigated libs (Latest)" is installed for the
  target architecture; CMake links it from `lib\spectre\<arch>`, warns when
  it is missing, and fails instead when `HKDFGUARD_REQUIRE_SPECTRE_LIBS` is
  set. The release workflow sets it and installs both architectures'
  components on the runner first, so a release cannot ship an unmitigated
  runtime. Verified on the development machine for x64 and ARM64
  (2026-10-07: the same source gains speculation barriers in the linked
  runtime on both). The workflow's install branch has not yet run on a
  hosted runner. ARM64 builds still get no shadow-stack or EH-continuation
  equivalent. DLL search: `HkdfGuard.dll` imports from System32 only
  (`/DEPENDENTLOADFLAG:0x800`), and `hkdfguard.exe` from its own folder and
  System32 only (`0xA00`), then restricts every later load to System32
  (`SetDefaultDllDirectories`) before it reads its arguments, so neither
  loads a DLL from the current folder or `PATH` (remediation BLD-1, CLI-7).
  `Build-Dist.ps1` checks both flags.
- Only one TPM vendor/firmware has been exercised (section 4); other
  Platform Crypto Provider backends may exhibit different quirks. Payload
  version 2's TPM KEK (section 17), an HMAC-SHA-256 key in the Platform
  Crypto Provider, has run on that AMD firmware TPM, on Intel PTT (firmware
  500.14.0.0), on an STMicroelectronics discrete TPM (manufacturer `STM`,
  firmware 71.12.17568.4100, library revision 1.16, Windows 11 build
  26200.9711), and on a Hyper-V virtual TPM (manufacturer `MSFT`,
  8213.275.21.18467) in Windows Server 2022 (build 20348.587) and Windows
  Server 2025 (build 26100.32230) guests - all but the AMD TPM through the
  test suites only. Discrete TPMs from other vendors (Infineon, Nuvoton) are
  untested. `scripts/hardware-tests` runs the provider probe
  (`tests/v2_provider_probe.cpp`) and the suites on one before relying on it
  there.
- Release binaries and MSIs are Authenticode-signed through Azure Artifact
  Signing (`scripts/ArtifactSigning.ps1`), by a job of
  `.github/workflows/sign.yml` in the "release" environment that signs in to
  Azure over OIDC: no signing certificate or password is stored in the
  repository. `release.yml` runs as the tagged commit holds it, so it calls
  `sign.yml` at the default branch, which holds the tag-signature check, and
  Azure's federated credential matches only `sign.yml` at `main`
  (`job_workflow_ref`), so no other workflow can obtain a signing token. There is no unsigned
  fallback - a release whose signing fails is not published. Every release
  also gets a GitHub build provenance attestation for the signed files
  (`gh attestation verify` with `--signer-workflow` and `--source-ref`, as the
  admin guide gives it), which needs a public repository or GitHub
  Enterprise Cloud. Workflow actions are pinned to commit SHAs, and values a
  tag can influence reach scripts only through environment variables.

## 13. ECDH with a computed point on the Windows providers (verified)

**Claim.** Both KSPs can compute `Z = ECDH(KEK private key, H(salt))` for a
point the library constructs, deterministically, with the private key
staying inside the TPM for a Platform Crypto Provider KEK, and with the
same authorization as any other use of the KEK.

**Verified how.** A standalone proof of concept (not part of the
repository), run on 2026-10-14 on the Microsoft Platform Crypto Provider
over an AMD fTPM (firmware 6.24.0.6) and on the Software KSP, with per-user
keys and, elevated, machine keys:

- `NCryptImportKey` of a constructed `BCRYPT_ECCPUBLIC_BLOB` and
  `NCryptSecretAgreement` succeed on both. On the PCP, ECDH with the
  generator G and with 2G returned exactly `x(KEK public)` and
  `x(2·KEK public)` - computed from the public key alone - so the TPM
  performs genuine scalar multiplication on a supplied point. No key flags
  beyond today's: the PCP refuses `NCRYPT_ALLOW_KEY_AGREEMENT_FLAG` and
  keeps usage `DECRYPT` (section 4), yet the agreement works.
- `NCryptDeriveKey` KDFs: `BCRYPT_KDF_RAW_SECRET`, `HASH`, `HMAC` and
  `SP800_56A_CONCAT` work on both providers; `TLS_PRF` and `HKDF` return
  `NTE_INVALID_PARAMETER`. Passing `NCRYPT_SILENT_FLAG` to `NCryptDeriveKey`
  makes every KDF fail with `NTE_INVALID_PARAMETER`; the library passes 0.
- Deterministic: the same KEK and salt twice give identical output;
  different salts or different KEKs give different output (all four KDFs,
  both providers).
- Independent maths (Software KSP, exportable test key): `d·H(salt)`
  computed with `System.Numerics.BigInteger` matched the provider for two
  salts and three KDFs. (This proof of concept predates the move to RFC
  9380 hash-to-curve; what it shows about the agreement does not depend on
  how the point was derived. The hash-to-curve itself is checked against
  RFC 9380's vectors - section 2.)
- The private key stays in the TPM: exporting the PCP key's private blob is
  refused (`0x8009000A`), as is changing its export policy; the provider
  reports `NCRYPT_IMPL_HARDWARE_FLAG`; one agreement takes ~8.9 ms on the
  PCP against ~0.09 ms in software. A `TPM` ETW trace recorded no command
  events, and Microsoft does not document which TPM command the PCP issues,
  so `TPM2_ECDH_ZGen` is inferred from this evidence, not observed.
- Bad points are refused at import: off-curve, (0,0), X = p and all-0xFF
  points by `BCryptImportKeyPair` (`STATUS_INVALID_PARAMETER`), the Software
  KSP (`NTE_INVALID_PARAMETER`) and the PCP (`TPM_E_PCP_INTERNAL_ERROR`,
  `0x80290407`) - the PCP in 0.07 ms, as fast as a successful import, i.e.
  in software before the TPM.
- Authorization: with a machine KEK whose DACL admits only SYSTEM and
  Administrators, a non-elevated account fails at `NCryptOpenKey`
  (`NTE_PERM` on the PCP, `NTE_BAD_KEYSET` on the Software KSP) and cannot
  read the key file directly, so it can neither run the agreement nor read
  the public key; the elevated administrator can do both. 52 denied
  attempts left the TPM's `LockoutCount` at 0 of 32: the refusal happens at
  the key's ACL, and these keys have no TPM authorization value to fail.
- Cost: import + agreement + raw derive averaged 9.8 ms on the PCP
  (median 9.5, p95 11.0, 100 runs) and 0.17 ms on the Software KSP. Every
  wrap is now one such operation.

**Residual risk.** One TPM vendor/firmware only; a Hyper-V vTPM was not
tested (no Windows guest was available). Note for diagnostics: on the
Software KSP an unauthorized caller gets `NTE_BAD_KEYSET`, the same status
as a missing key.

## 14. Process hardening keeps same-user processes out (verified)

**Claim.** After `hkdfguard_harden_process`, another process running as the
same account cannot read or write the caller's memory, dump it, inject a
thread or duplicate its handles. It also cannot read or change the context
of any thread that existed at the time of the call, and it cannot undo any
of this by rewriting the DACLs. Windows Error Reporting leaves the heap out
of the crash reports it collects. This is the counterpart of the Linux
build's `RLIMIT_CORE = 0` plus `PR_SET_DUMPABLE = 0`. It is opt-in, because
it changes process-wide state that belongs to the host.

**How.** `src/process_hardening.cpp`:

- It calls `WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)`.
- It sets a protected DACL on the process and on every thread in a Toolhelp
  snapshot. SYSTEM is granted the object type's all-access mask. The
  account's SID and OWNER RIGHTS (`S-1-3-4`) are both granted query,
  synchronize and, for the process, terminate. The threads also keep
  `READ_CONTROL`.
- The OWNER RIGHTS ACE replaces the owner's implicit `READ_CONTROL | WRITE_DAC`.
  Without it, a same-user process could simply restore the old DACL.
- The masks are explicit rather than generic `GA`, because the kernel stores
  `GA` mapped to specific rights.
- A repeat call cannot reopen an already-hardened thread for `WRITE_DAC`.
  It reads that thread's DACL back and accepts it only if it is protected
  and matches ACE for ACE, which is what makes the call idempotent.

**Verified how.** `tests/test_harden_process.cpp` starts a copy of itself as a
child process. The child starts a worker thread, calls the function twice
(both calls must return `HKDFGUARD_OK`) and confirms `WerGetFlags` reports
NOHEAP. It then confirms it still works from the inside: it starts another
thread and runs `hkdfguard_kek_exists` against the key storage provider. The
parent, with `SeDebugPrivilege` explicitly disabled, then probes the child:

- These process rights are refused with `ERROR_ACCESS_DENIED`:
  - `PROCESS_VM_READ`;
  - `PROCESS_VM_WRITE | PROCESS_VM_OPERATION`;
  - `PROCESS_CREATE_THREAD`, `PROCESS_DUP_HANDLE`, `PROCESS_SET_INFORMATION` and `PROCESS_SUSPEND_RESUME`;
  - `READ_CONTROL`, `WRITE_DAC` and `WRITE_OWNER`;
  - `PROCESS_ALL_ACCESS`.
- These process rights still succeed: query (plain and limited),
  `SYNCHRONIZE` and `PROCESS_TERMINATE`.
- A full-memory `MiniDumpWriteDump` fails.
- On both pre-existing threads, `THREAD_GET_CONTEXT`, `THREAD_SET_CONTEXT`,
  suspend/resume, terminate, `WRITE_DAC` and `WRITE_OWNER` are refused.
  Limited query and `SYNCHRONIZE` still succeed.

The test passed non-elevated at Medium integrity on the development machine
on 2026-10-15, and elevated (High integrity, `SeDebugPrivilege` disabled as
above) on 2026-10-16. The first run caught the `GA` mapping above, which had made
the second call fail. The test exits with ctest's skip code when run as
SYSTEM.

**Residual risk.** This is a same-user barrier. Under section 1,
administrators and SYSTEM are trusted anyway. Specifically:

- **Bypasses:** an administrator with `SeDebugPrivilege` enabled, SYSTEM and
  kernel code all get past it.
- **Later threads:** a thread created after the call gets the token's
  default DACL, so the same account can read its registers and redirect its
  execution. Redirecting a thread runs that account's code in this process,
  so the process memory, keys included, is exposed through such a thread
  even though the process DACL refuses a direct read. The test pins the
  DACL. Strict mode (below) closes this. The token default DACL is
  deliberately left alone, because it applies to every unnamed object the
  host creates. Hosts should call the function again after starting worker
  threads.
- **Existing handles:** handles opened before the call keep their granted
  access.
- **Outside its reach:** memory paged out or written to `hiberfil.sys`, and
  machine-wide dump configuration (WER `LocalDumps`, kernel and live kernel
  dumps).
- **Not yet run:** in the Server 2022/2025 containers and on ARM64.
- **Window hooks:** a GUI process can be injected into by a same-user
  process on the same desktop through `SetWindowsHookEx`. No process or
  thread DACL covers that, with or without the strict flag below.

**Strict mode: `hkdfguard_harden_process_with_flags(HKDFGUARD_HARDEN_REQUIRE_PROTECTED_SIGNATURE)`
(verified).**

**Claim.** With this flag, the "later threads" gap above is closed too. A same-user
process can't read or redirect any thread of the process, including ones started
after the call, and can't undo that through the process token. It is the same
cross-platform flag the Linux and macOS builds take (bit `0x1`, unknown bits
refused with `INVALID_ARGUMENT` before anything changes). On Linux
`PR_SET_DUMPABLE` already guarantees it; on Windows it takes two more steps.

**How** (`HardenToken` in `src/process_hardening.cpp`, run before the steps
above):

- **Default DACL.** The token's default DACL becomes `SY: 0x1FFFFF`,
  `OW: 0x120000`, user `0x120000`: SYSTEM all rights, and the account and OWNER
  RIGHTS only `SYNCHRONIZE | READ_CONTROL`. The account gets only standard
  rights, because a specific bit means something different per object type.
- **Token DACL.** The token's own DACL becomes protected: SYSTEM gets
  `TOKEN_ALL_ACCESS`, and the account and OWNER RIGHTS get `TOKEN_QUERY |
  TOKEN_QUERY_SOURCE | TOKEN_DUPLICATE | READ_CONTROL`.
- **Why `TOKEN_DUPLICATE` stays.** The Platform Crypto Provider duplicates its
  own process token on every key open and returns `NTE_PERM` without it. This
  was found by a probe on the development machine, granting rights one at a
  time. The Software KSP needs nothing.
- **Idempotency.** A repeat call can't open the token to change it any more.
  It verifies both DACLs instead. The thread sweep accepts a thread created
  under the strict default DACL, which also denies it `WRITE_DAC`, as already
  hardened. So strict and non-strict calls can follow each other in any order.

**Verified how.** `tests/test_harden_process.cpp` runs the child twice, in
default and in strict mode. Both children first confirm that unknown flag bits
return `INVALID_ARGUMENT` and leave WER's NOHEAP off. The strict child then:

- hardens itself;
- starts a thread;
- hardens again, strict and then non-strict, with all calls returning OK;
- starts another thread;
- runs `hkdfguard_kek_exists` against the real providers.

The parent then checks both later threads, and the token:

- **Later threads:** `GET_CONTEXT`, `SET_CONTEXT`, suspend, terminate,
  `WRITE_DAC`, `WRITE_OWNER` and even `QUERY_LIMITED` are denied;
  `SYNCHRONIZE` is allowed.
- **Token:** `TOKEN_ADJUST_DEFAULT`, `WRITE_DAC`, `WRITE_OWNER` and
  `TOKEN_ADJUST_PRIVILEGES` are denied; `TOKEN_QUERY` and `TOKEN_DUPLICATE`
  are allowed.

In default mode it pins the documented gaps: a later thread allows
`GET_CONTEXT`, and the token allows `TOKEN_ADJUST_DEFAULT`. This passed
non-elevated on the development machine on 2026-10-15, and elevated, with a
TPM, on 2026-10-16: the strict child's `hkdfguard_kek_exists` reached the
Platform Crypto Provider with the token locked.

**The CLI uses it.** `hkdfguard.exe` calls the strict form first thing in
`main`, before parsing arguments, and exits with "refusing to handle key
material" if it fails, matching the Linux CLI. Every copy of the DEK the CLI makes lives in
one `VirtualAlloc` buffer (`DekScratch`): the stdin text, read with
`ReadFile` rather than the CRT's buffered `fread`, and the decoded bytes,
decoded straight into it. The buffer is locked with `VirtualLock` and wiped
before it is freed. If the lock fails, the CLI prints a warning, as on Linux.
`tests/test_cli.ps1` passes with this in place: non-elevated, through to
the `hkdfguard_wrap_dek` call; and elevated, on 2026-10-16 with a TPM,
including `provision` creating a TPM KEK and a full `wrap` against it, all
under strict hardening. **Verified.**

**Residual risk (strict).** These are the cost of the flag, documented in the
header:

- **Same-user access is lost:** everything the process creates afterwards
  without an explicit security descriptor is closed to its own account. That
  includes child processes, named pipes and other named objects.
- **Process-scoped:** an impersonating thread's objects follow the
  impersonation token's default DACL, not this one.
- **Not yet run:** in containers, and with hosts (.NET, JVM) that open
  their own threads or processes by ID.

## 15. `hkdfguard_open_file`: who could have written the key file (design decision + verified)

**Claim.** `hkdfguard_open_file` refuses a key file with
`HKDFGUARD_ERR_FILE_UNTRUSTED` (-39) unless the file and every folder above it,
up to the drive root, are owned by SYSTEM, BUILTIN\Administrators,
TrustedInstaller or the process's own account, no other account holds a
right that would let it change what the path names, and - in every folder
below the drive root - no other account may even create entries. This is the
Linux build's owner and mode check (`key_file.rs`: owned by root or this
user, no directory group- or other-writable, sticky or not), in ACL form,
with one Windows-specific exception for the drive root (below). It also refuses a DEK
saved as text, in the same forms the Linux build does, with
`HKDFGUARD_ERR_FILE_PLAINTEXT_KEY` (-37).

**Why.** A wrapped DEK is ciphertext, so reading it gains nothing, and read
access for other accounts is never refused. *Replacing* it does gain
something. Any key-use principal can wrap (section 1). One that can also put a
file at the key's path can make the service run with a DEK it chose.

**How.** `src/key_file.cpp`. These checks run on the open handle, after the
link, short-name and local-drive checks, so the file that is judged is the
file that is read:

- **Owner.** It must be SYSTEM, Administrators, TrustedInstaller (which owns
  `C:\`) or the process token's user. Administrators is included because an
  elevated administrator's files are owned by the group. That is how the CLI's
  `wrap` writes them when run elevated (TokenOwner).
- **File rights.** No ACE for another principal may grant write data, append,
  write EA or attributes, `DELETE`, `WRITE_DAC`, `WRITE_OWNER`,
  `GENERIC_WRITE` or `GENERIC_ALL`.
- **Folder rights (every folder, the drive root included).** No ACE for
  another principal may grant `FILE_DELETE_CHILD`, `DELETE`, `WRITE_DAC`,
  `WRITE_OWNER` or `GENERIC_ALL`.
- **Create rights (every folder below the drive root).** The key file's own
  folder and every folder above it, up to but not including the drive root,
  must also grant no other principal `FILE_ADD_FILE` ("create files / write
  data"), `FILE_ADD_SUBDIRECTORY` ("create folders / append data") or
  `GENERIC_WRITE` (which maps to both). Until 2026-10-19 creating entries was
  allowed everywhere, as the Windows counterpart of the Linux build's sticky
  `/tmp` allowance: a new entry can't displace an existing one, since that
  takes `DELETE` on the entry or `FILE_DELETE_CHILD` on its folder. The Linux
  build dropped that allowance (a key file is now refused if any directory
  above it is group- or other-writable, sticky or not), and this build
  follows: a folder others can create entries in is one an operator doesn't
  control, where a look-alike file or folder can be pre-planted and the
  permissions can't be reasoned about. So `C:\ProgramData` (Users:
  `WD,AD,WEA,WA`, applying to the folder itself), every folder under it
  (whatever its own ACL, since `C:\ProgramData` is above it), a folder
  created under it with inherited permissions, and `C:\Windows\Temp` (Users:
  `WD,AD,X`) are refused. Accepted consequence: operators keep key files in a
  folder of their own with inherited permissions removed
  (`icacls <folder> /inheritance:r` plus explicit grants;
  `docs/admin-guide.md`, "Where to keep key files").
- **Attribute rights (every folder below the drive root, 2026-12-18).** The
  same folders must also grant no other principal `FILE_WRITE_ATTRIBUTES` or
  `FILE_WRITE_EA`. Nothing can be substituted through them, but their holder
  could make the folder fail to open (read-only, offline, an extended
  attribute a filter refuses). The drive root is not held to this: its
  default ACL grants neither.
- **The drive-root exception.** The drive root is held to the owner and
  folder-rights rules only, not the create rule. A default `C:\` grants
  Authenticated Users `FILE_ADD_SUBDIRECTORY` (`AD`); applying the create rule
  to it would mean no key file on the system drive could ever be trusted.
  This is the same concept as the .NET loader's: the drive root has a trusted
  owner and lets no one else rename or delete a folder directly beneath it;
  creating new folders there is permitted. A folder created at the root can't
  displace the key's top-level folder (that needs `FILE_DELETE_CHILD` on the
  root or `DELETE` on the folder, both refused), and every folder below the
  root is judged on its own, create rule included. A key file directly in
  the drive root gets the drive-root rule for its folder. The CLI's `wrap`
  applies the same rule, with the same drive-root treatment, to
  `--key-file-path` before it reads the DEK (`tools/hkdfguard_cli.cpp`,
  `RequireTrustedKeyFileFolders`), so it never writes a file the library
  would refuse; it never creates a missing folder, since one it made would
  inherit its parent's create rights.
- **Ignored ACEs.** Deny ACEs and inherit-only ACEs are skipped. A conditional
  (callback) allow ACE is judged as if its condition held. Any other
  allow-ACE type is refused, as one this code can't read.
- **Special principals.** OWNER RIGHTS counts as the (already checked)
  owner. CREATOR OWNER and CREATOR GROUP match nobody outside an inherit-only
  ACE.
- **Missing DACL.** A missing or NULL DACL is refused, since it means
  unrestricted access.
- **Folder walk.** The path is never resolved by name past the drive letter
  (`src/no_follow_open.h`, shared with the CLI's `--dek-file` and output
  path). The drive must be a local volume: UNC, mapped network and SUBST
  drives are refused from the drive letter alone (`GetDriveTypeW`,
  `QueryDosDeviceW`), before anything is opened. Then the root is opened,
  and each folder in turn is opened *relative to the handle of the one
  above it* (`NtCreateFile` with a `RootDirectory` and
  `FILE_OPEN_REPARSE_POINT`). Each must be a plain folder, not a reparse
  point, before anything is opened through it. The file is then opened
  relative to its folder the same way. The owner and rights checks run on
  those same folder handles. Any folder whose security can't be read is
  refused (the file itself being unreadable is still -33). Because of the
  walk, no link anywhere in the path is ever followed, not even to find
  out where it leads. That includes a directory symbolic link to
  `\\server\share`, which Windows otherwise follows by default
  (local-to-remote evaluation). Following one would make the process
  connect and authenticate to that server, offering an NTLM
  challenge-response it could relay, before any check on the result.
  After the walk the only way the handle's canonical path can differ from
  the spelled one is an 8.3 short name, a trailing separator on the file's
  name, or a drive letter that leads somewhere else, and each is refused.
- **Removable and optical media (2026-12-18).** A key file on a volume that
  Windows reports as removable or optical media (`DRIVE_REMOVABLE`,
  `DRIVE_CDROM`) is refused, asked of the walk's own handle on the drive root
  (`FileFsDeviceInformation`, as `GetDriveTypeW` reads it), so a drive letter
  redefined after the walk changes nothing. An NTFS volume prepared on another
  machine can carry any owner and ACL, and SYSTEM and Administrators are the
  same SIDs everywhere. The CLI's `wrap` and the delivery directory refuse the
  same media; `--dek-file` and `--value-file`, which the owner rule doesn't
  protect, do not. A USB disk that Windows reports as a fixed drive is not
  caught; RAM disks are accepted.
- **Opening the file (2026-12-18).** The file is opened sharing read only, with
  `FILE_COMPLETE_IF_OPLOCKED`: an oplock break the holder never acknowledges
  is a refusal, not a wait. A sharing violation is retried three times, 50 ms
  apart, then refused as `HKDFGUARD_ERR_FILE_IO`.
- **Text keys.** A file of 96 bytes or fewer, other than 32, is read into a
  `SecureBuffer` that is wiped when it goes out of scope. After trimming
  whitespace the way Rust's `trim_ascii` does, it is a plaintext key if it is
  64 hex digits, or 43 characters of standard or URL-safe base64 (not mixed,
  with zero trailing bits, optionally followed by one `=`). That matches what
  the Rust base64 decoders the Linux build uses accept. It is decided without
  decoding, so the key is never rebuilt. None of it reaches the caller. A
  32-byte file is still refused unread. 32 raw bytes followed by one line
  ending (LF or CRLF) are a plaintext key too: 33 bytes ending LF, or 34
  ending CR LF, decided by the length and those trailing bytes alone - never
  by trimming, since a raw key's own last bytes may be whitespace values -
  and compared branch-free like the rest.

**Verified how.** Test sections 24c and 24d:

- **Real files and folders.** A file Everyone may write is refused, while one
  Everyone may only read opens. A folder granting Everyone
  `FILE_DELETE_CHILD`, or `DELETE` on itself, is refused, and so is one
  granting Users, Authenticated Users or Everyone only create rights
  (create files, create folders, or both); the refusal names the folder. A
  folder whose create ACE is inherit-only opens. A folder that *inherited*
  Users' create rights is refused, and the same folder after
  `icacls /inheritance:r /grant:r` (SYSTEM, Administrators, owner) opens. A
  key file in `C:\ProgramData` is refused for its create rights; one in
  `C:\Windows\Temp` is refused (for its create rights when elevated;
  unelevated, the folder's permissions can't even be read, which is refused
  too). The live system drive root passes the drive-root rule, and files
  below it open.
- **Synthetic descriptors** (`CheckKeyFileSecurity` on SDDL):
  - **Owners:** Users, Everyone and LocalService are refused; SYSTEM,
    Administrators, TrustedInstaller and this account pass.
  - **DACLs:** a missing or NULL DACL is refused.
  - **Rights:** each forbidden right is refused one at a time, on files and
    on folders.
  - **ACE kinds:** deny, inherit-only and conditional ACEs are handled as
    described above.
  - **Create rights:** `FILE_ADD_FILE`, `FILE_ADD_SUBDIRECTORY` and
    `GENERIC_WRITE`, for Users, Authenticated Users, Everyone or another
    user, are refused on a folder and allowed on the drive root; the
    replace rights and an untrusted owner are refused on the drive root too.
  - **Shipped ACLs:** the system drive root's ACL passes as the drive root
    but is refused as a folder below it; `C:\ProgramData`'s and
    `C:\Windows\Temp`'s are refused; the `Authenticated Users: Modify` that a
    new folder under `C:\` inherits is refused; a folder after
    `icacls /inheritance:r` with SYSTEM, Administrators and Users-read grants
    passes.
- **CLI (`tests/test_cli.ps1`, section 12e).** `wrap` refuses, before reading
  the DEK, a key-file folder granting Users, Authenticated Users or Everyone
  create rights, a folder that inherited them, and `C:\ProgramData` and
  `C:\Windows\Temp`, naming the folder and printing the fix; it accepts the
  same inherited folder after `icacls /inheritance:r`, accepts folders below a
  drive root that lets others create folders, and never creates a missing
  folder. `tests/container/Test-InContainer.ps1` checks the installed CLI
  refuses a default `C:\ProgramData` subfolder and the installed DLL returns
  -39 for a key file there, while a folder directly under `C:\` prepared with
  the admin guide's `icacls` commands works end to end.
- **Plaintext detector.** All six text forms (base64 padded or not, URL-safe
  padded or not, hex in either case) are refused, each with five whitespace
  variants. These near misses are refused as merely too short: 31 or 33 bytes
  as base64, 63 hex digits, a non-hex character, a newline inside the hex,
  mixed alphabets, set trailing bits, `==`, more than 96 bytes, and a
  vertical tab, which Rust doesn't trim either.

These passed non-elevated on the development machine on 2026-10-15, and
elevated, with a TPM, on 2026-10-16. The create-rights cases passed
non-elevated on 2026-10-19; elevated and in-container runs of them are
pending. The positive cases use the golden payload, so they don't depend on
a KEK.

**Residual risk.**

- **What isn't checked.** Folders that intermediate links point into are not
  walked: links anywhere in the path are refused outright, before anything
  is opened through them. A file with more than one name (a hard link) is
  refused as `HKDFGUARD_ERR_FILE_UNTRUSTED` (remediation KEY-9): a link made
  inside a key root to a key file kept elsewhere on the volume shares that
  file's trusted ACL, and its name is inside the root, so no other check
  would see it.
- **Links to shares, verified 2026-10-19.** On this machine an unprivileged
  junction to `\??\UNC\...` or `\??\GLOBALROOT\Device\Mup\...` is stored by
  NTFS but refused by Windows on every open (`ERROR_INVALID_REPARSE_DATA`).
  A directory symbolic link to a share needs `SeCreateSymbolicLinkPrivilege`
  (or Developer Mode) and *is* followed. Before the walk, `--dek-file`
  through one opened the share's file before refusing it, and one to an
  unroutable address spent 21 s trying to connect. With the walk both are
  refused at the link in under 100 ms. The same holds for the output path and
  `hkdfguard_open_file`, which tests 24c and the CLI's section 16 check.
- **Denial of service by a reader.** Anyone who can read the key file can
  hold it open without sharing, or hold an oplock on it, and so make
  `hkdfguard_open_file` fail with `HKDFGUARD_ERR_FILE_IO` for as long as they
  like. Nothing can be substituted that way: every check is made on the
  handle the payload is read through. Restricting read access to the key file
  (`wrap --group`) and its folder limits who can do it. Test 24c checks that
  an unacknowledged batch oplock is refused within a bounded time.
- **Replacing a held file (2026-12-30).** The same reader can make `wrap --force`,
  `rewrap` and the delivery store fail to replace the file, but never hang. A
  replacing rename waits for an oplock break and has no
  `FILE_COMPLETE_IF_OPLOCKED`, so it is cancelled after one second
  (`SetRenameInformation`) and reported as a sharing violation, with the old
  file left whole. `test_cli_unit` checks it.
- **Window between check and read.** A folder's ACL could in principle be
  widened between the check and the read, but only by someone who already
  holds `WRITE_DAC` on it, which is what was just checked for.
- **Configurations now refused.** Anything already in place that grants other
  accounts delete rights is refused, by design, including a folder created
  directly under `C:\`. Since 2026-10-19 so is anything that lets other
  accounts create entries below the drive root: every key file under
  `C:\ProgramData` (whatever its own folder's ACL) and under
  `C:\Windows\Temp`. Deployments that followed the earlier advice to use
  `C:\ProgramData\<app>\` must move their key files and re-run `wrap`.
  `docs/admin-guide.md` shows where, and how to prepare the folder.
- **The drive-root allowance.** Anyone who may create folders in the drive
  root can create a look-alike top-level folder (`C:\HkdfGuardKeys2`); that
  only matters if an application is configured with the wrong path, which
  is outside what a file check can catch.
- **Not yet run:** in the Server 2022/2025 containers, where
  ContainerAdministrator's ownership of `C:\` needs to be confirmed.

**Key file roots (`KeyRootPaths`).** On top of the checks above, never
instead of them, a key file is read only beneath a folder
`HKLM\Software\Policies\HkdfGuard\KeyRootPaths` lists - by default
`%SystemDrive%\HkdfGuardKeys` - and refused otherwise with
`HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS` (-40), audited as 2003. The Linux build's
`key_files.roots`, in registry form. It narrows *where* an application can be
pointed: a misconfigured or attacker-influenced path can no longer reach a
trusted-looking file elsewhere on the machine (an old key file left in a
backup folder, say).

- **Where it is decided.** On the walked folder chain, after the walk (no
  folder a reparse point), the short-name check of the file's folder and the
  media check, and before the file is opened: nothing outside the roots is
  opened, not even to see what it is. A root matches one of the chain's own
  folder paths, case-insensitively, so the comparison is folder by folder,
  and the file itself is never a root. For a file outside every root the
  folder trust check runs first (a folder someone else could change is -39
  wherever it is), then a missing file is -32, from its attributes alone.
- **As written, never resolved.** The walk refuses links, junctions, SUBST
  and mapped drives and short names anywhere in a key file's path, so a
  root that names a folder any other way than Windows' own long name
  matches nothing: it fails closed, never open.
- **Validated whole.** An empty list, a relative, UNC, `\\?\` or device
  path, a drive root, an empty, `.` or `..` component, a reserved
  character, a duplicate, more than 64 entries, a value of another type or
  an unreadable policy key make the policy invalid (-9) for every read.
- **What it doesn't do.** It doesn't stop anyone writing a file inside a
  root - that is the trust checks' job - and the installer doesn't create
  the default root, since its ACL depends on the deployer groups.
- **Verified:** `tests/test_aead_sessions.cpp` ("key file roots", on the
  library's own read and a session's), `tests/test_cli.ps1` 7b2 (wrap and
  rewrap refuse outside the roots).

## 16. Security models: who may persist a key file (design decision + verified)

**Claim.** Under the production security model (`SecurityModel` absent or `0`, the
default), an account that may unwrap - and wrap ephemeral keys in memory - but is not a
deployer cannot persist a key file that `hkdfguard_open_file` accepts. Under the developer
model (`1`) the caller's own key files are trusted, as before.

**Why.** Wrap and unwrap are the same operation on the KEK (ECDH with its private key),
so no key ACL can let an account unwrap without letting it wrap. Wrapping in memory is
harmless on its own. What must be kept from an application runner is turning a payload
for a DEK it knows into a key file its own service will load. That's a file-system
question, so it's answered with file ownership and permissions, not cryptography. No
payload format change is needed.

**How.**

- **Trusted owners and writers** (`src/key_file.cpp`, `TrustedPrincipals`). Always
  SYSTEM, Administrators and TrustedInstaller. Production adds each *direct* member of a
  deployer group (`HkdfGuardDeployers` if present, and each `DeployerGroups` entry,
  vetted like `KeyUseGroups`) that is a single account: a user, or one service's own
  `NT SERVICE` SID reported as a well-known group (`ResolveDeployerPrincipals`,
  `src/key_acl.cpp`). Developer adds the calling account instead. The rule is applied to
  the file and every folder above it, as in section 15.
- **Deployer groups themselves (2026-12-18, KEY-1).** Windows grants an ACE naming a
  group to every token that carries the group, and a token carries it for members of a
  nested group too. So a deployer group is trusted for one thing only: holding create
  rights (`FILE_ADD_FILE`, `FILE_ADD_SUBDIRECTORY`, `GENERIC_WRITE`) on a folder below
  the drive root, so deployers can write new key files. A group may not own a key file
  or a folder above one, nor hold any other write-type right on them. Until 2026-12-18
  the groups were trusted fully, and the admin guide's recipe gave `HkdfGuardDeployers`
  Modify on the key folder, which its files inherited: a member of a group nested in
  `HkdfGuardDeployers` could rewrite a key file copied into that folder. The recipe
  now grants `(CI)(RX,WD,AD)`. `hkdfguard_key_file_principal_trusted` reports a deployer
  group as `HKDFGUARD_KEY_FILE_PRINCIPAL_CREATE_ONLY` (2). The delivery state directory
  (`TrustScope::DeliveryState`) keeps the old rule; see the residual risks.
- **Protected key-file DACL (production).** A key file's DACL must be protected
  (`SE_DACL_PROTECTED`), as `wrap` writes it, so it inherits nothing from its folder. A
  file copied into a key folder is refused until it is written again with `wrap`. The
  developer model doesn't require it: there the only principals trusted besides the
  system ones are the caller itself.
- **Membership** is read when the file is opened (`NetLocalGroupGetMembers`, level 1),
  by SID, from this machine's own group database. Level 1 reports each member's account
  type, and for a domain member Windows resolves that type by asking its domain
  controller over LSA (never SMB). A member whose type can't be determined is not
  trusted, so while the domain controller is unreachable a domain deployer's key files
  are refused with `HKDFGUARD_ERR_FILE_UNTRUSTED`. `HkdfGuardDeployers` and the other
  fixed groups are looked up as `<COMPUTERNAME>\<group>`, so a machine without the group
  never asks a domain controller for it. A group nested in a deployer group contributes
  no members and is not trusted as a principal. The owner decided on 2026-12-18 to keep
  level 1 (the stricter reading) and correct this section, which said level 0.
- **KEK access.** Deployer groups get key use on KEKs created while they exist, since
  deployers wrap.
- **The CLI** asks the library rather than keeping a copy of the rule.
  `hkdfguard_security_model` tells `wrap` whether a file it writes would be trusted, and
  `wrap` refuses before touching anything if not. `hkdfguard_key_file_principal_trusted`
  answers its folder pre-check.
- **Fail closed.** An invalid `SecurityModel` is `HKDFGUARD_ERR_POLICY_INVALID`. An
  invalid `DeployerGroups` entry, or members that can't be read, is
  `HKDFGUARD_ERR_WIN_GROUP_INVALID`. Developer mode logs event 1005 once per reading
  process.

**Verified how.**

- `test_roundtrip` 24d: the rule on synthetic descriptors under each model, and the
  fail-closed policy cases. Under production, a deployer group owning a file or folder,
  holding Modify or attribute rights on a folder, or holding write access to a file is
  refused, and the same group holding only create rights on a folder passes. An
  unprotected key-file DACL is refused under production and accepted under developer.
- `test_roundtrip` 24e: end to end through the DLL. A key file owned by this account is
  refused, accepted once the account is a direct member of `HkdfGuardDeployers`, and
  refused again after it leaves. A key file whose DACL is inherited is refused, a key
  folder granting `HkdfGuardDeployers` Modify is refused, and the same folder granting
  it only `RX,WD,AD` is accepted. `key_file_principal_trusted` reports the group as 2.
- `test_roles.ps1`: real, separate throwaway accounts.
  - The deployer persists a key file, owned by its own account.
  - The application unwraps that file and wraps and unwraps ephemeral keys.
  - The CLI refuses to persist for the application.
  - Windows refuses the application write access to the deployed file.
  - A key file the application persists elsewhere is refused by
    `hkdfguard_open_file`.
  - Once the deployer leaves the group, the deployer's file is refused.
  - The key folder uses the admin guide's recipe, and the deployer's `wrap` refuses a
    folder granting `HkdfGuardDeployers` Modify.

**Residual risk.**

- **Administrators.** A local administrator can do everything, including joining
  `HkdfGuardDeployers` or setting `SecurityModel` to `1`. Security admins and deployers
  are separate only if deployers are not local administrators.
- **Direct membership only.** A deployer reached only through a nested group is not
  trusted. That's deliberate: a nested group's members are never expanded.
- **Domain deployers depend on the domain controller.** Resolving a domain member's
  account type needs its domain controller, on every open and every session refresh.
  Membership isn't cached. A short cache was considered and not added: it would keep a
  removed deployer trusted for its lifetime.
- **Nested members may still create files.** A member of a group nested in a deployer
  group can create files and folders in a key folder. They are owned by that member,
  who is not trusted, so they are refused; it lets them clutter the folder, not
  substitute a key file.
- **Nested members can hold the key folder's writer lock.** `.hkdfguard.lock` grants
  read to each deployer group, which is all `LockFileEx` needs, and Windows grants a
  group's ACE to members of nested groups too. Such a member can hold the lock, so every
  `wrap --force` and `rewrap` in that folder fails after 30 seconds for as long as they
  keep it. Nothing can be substituted that way. Accepted (owner decision, 2026-12-29,
  remediation CLI-6): granting the resolved direct members instead would need the lock
  rebuilt whenever membership changes. `setup-key-dir` creates the lock as
  Administrators, and a lock anyone else can open is refused.
- **The delivery state directory** still trusts the deployer groups fully, as its
  installer ACL grants them Modify. A member of a nested group could delete or rewrite
  a service's replay state there. That is tracked separately from KEY-1. Such a member's
  own delivery creates the service's `state\<service>.lock` owned by them, which the
  trust check refuses; that delivery fails, and the lock it created is deleted again, so
  it doesn't refuse every later delivery for the service (remediation DEL-9). A lock that
  was already there and can't be trusted is still refused and left for an administrator.
- **Removed deployers.** Key files owned by a deployer who leaves the group stop being
  trusted. Redeploy them under a current deployer before removing one.

## 17. Payload version 2: the post-quantum KEK (design decision + verified where noted)

**Claim.** A version 2 payload - the default - can't be unwrapped or forged by
anyone without the use of its KEK, even with a quantum computer: the KEK is a
symmetric key used as an HMAC-SHA-256 PRF, so there is no public key for Shor's
algorithm to work on. As in version 1, only an account allowed to use the KEK can
wrap, and the provider checks that on every use. The full design and the options
rejected (a hybrid, ML-KEM, a DPAPI secret) are in
`docs/adr/0001-post-quantum-payload-version-2.md`.

**Design.**

- **Construction.** NIST SP 800-108 in counter mode with HMAC-SHA-256 keyed by the
  KEK, then AES-256-GCM (`src/sp800_108.h`). The labels, framing and order are the
  Linux library's, byte for byte, and one HMAC block is the whole 32-byte output.
- **One version per host.** `ClassicalMode` (section 7) picks the version; unwrap
  refuses the other version (`HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED`) before any key
  is opened, and nothing falls back from one to the other. The version byte is also
  bound into each version's key derivation and AAD.
- **Both KEKs are NCrypt machine keys** (`src/kek_v2.cpp`): persisted,
  non-exportable, created only by `hkdfguard_create_kek`, with version 1's ACL
  (section 9), so the provider checks the caller on every use, exactly as for a
  version 1 KEK. Their names are version 1's with `_hmac` (TPM) or `_kdf`
  (software) appended.
- **The TPM KEK** is an `HMAC-SHA256` key in the Platform Crypto Provider, created
  with the PCP's signature key usage (`NCRYPT_PCP_SIGNATURE_KEY` - the PCP refuses to
  finalize an HMAC key with any other). `NCryptSignHash` over the SP 800-108 block
  returns HMAC-SHA-256 of it, computed in the TPM. Every open checks the algorithm
  name (`HMAC-SHA256`; the PCP reports no algorithm group for it), the signature
  usage, hardware backing (from the provider handle, as section 4 describes), the
  export policy and the ACL.
- **The software KEK** is an `SP800_108_CTR_HMAC` key in the Software KSP (key length
  256). `NCryptKeyDerivation`, given the label, the context and SHA-256, builds the
  same block and returns the same HMAC; for the fingerprint the context is left out,
  which the KSP frames exactly as an empty one. Every open checks the algorithm name,
  the export policy and the ACL.
- **The software derivation is checked once per process** before first use
  (`CheckSoftwareKdfImplementation`): a throwaway, exportable key made the same way
  must export as 32 bytes, and its derivation must equal BCrypt's HMAC-SHA-256 over
  the fingerprint block and a wrap block.
- **The TPM's HMAC can't be checked against a known key**: the PCP won't import one.
  The fingerprint, itself a PRF output, pins it instead. A TPM whose output changed
  would no longer match any payload's fingerprint, and unwrap fails with
  `HKDFGUARD_ERR_KEK_FINGERPRINT_MISMATCH` before any decryption.
- **Exactly 32 bytes, always.** Given a shorter output buffer, the PCP's
  `NCryptSignHash` reports success and 32 bytes without writing the result. Every
  call passes a 32-byte buffer and requires 32 bytes back.
- **Provider choice** follows `KeyStoragePolicy` as version 1's does: the TPM is
  unusable for version 2 when the PCP can't be opened, reports no TPM device, or
  can't create the key (anything this call made deleted first), the last only for
  a status on `src/tpm_status.h`'s allow-list or a key that came out other than
  asked for (remediation KEK-8). `PreferTpm` then
  falls back to the software KEK (event 1001); `RequireTpm`, and any TPM payload or
  KEK, fail with `HKDFGUARD_ERR_PROVIDER_UNAVAILABLE` and event 2008. A key of
  another type under a version 2 name is `HKDFGUARD_ERR_KEK_INVALID`, never used,
  and `retire --corrupt` may remove it.

**Verified how** (AMD firmware TPM, Windows 11 build 26300, 2026-10-30, except
where Intel PTT, the STMicroelectronics discrete TPM or the Hyper-V virtual TPM is
named).

- Standalone probes, unelevated and elevated: both key types created, stored,
  reopened and used; private export, making the key exportable, widening its DACL
  and deleting it all refused to an unelevated key-use account, which can still open
  and use a machine key an administrator created; the Software KSP's derivation equal
  to a hand-built HMAC-SHA-256 block for service names of 0 to 128 bytes (inputs of
  68 to 196 bytes); the TPM's output 32 bytes, deterministic, different for two keys
  and different from SHA-256 or an unkeyed HMAC of the same input, for inputs of 1 to
  1,024 bytes, with 1,025 refused. These probes are now one program,
  `tests/v2_provider_probe.cpp`, which `scripts/hardware-tests` runs on each
  machine it qualifies; its unelevated side is a copy of itself on this token
  restricted as UAC restricts an administrator's.
- On Intel PTT (firmware 500.14.0.0, Windows 11 build 26300, 2026-10-30), the full
  `ctest` suite elevated in Release - including `test_v2_kek`, `test_cli_v2.ps1` and
  `test_roles.ps1` below, with no TPM check skipped - and the end-to-end check of
  `scripts/Build-Test-Verify.ps1` on the TPM KEK. The standalone probes above were
  not rerun there.
- On a Hyper-V virtual TPM (manufacturer `MSFT`, 8213.275.21.18467), in Windows
  Server 2022 (build 20348.587) and Windows Server 2025 (build 26100.32230) guests,
  2026-10-30: the same suites elevated in Release, run from each VM's console -
  `test_v2_kek`, `test_roundtrip`, `test_cli.ps1`, `test_cli_v2.ps1`,
  `test_harden_process` and `test_roles.ps1` - all passing, with no check skipped.
  The standalone probes above were not run there.
- On an STMicroelectronics discrete TPM (manufacturer `STM`, firmware
  71.12.17568.4100, TPM 2.0 library revision 1.16), Windows 11 Pro build
  26200.9711, 2026-10-30: the same six suites elevated in Release, from the
  console - all passing, with no check skipped, including every TPM check of
  `test_v2_kek` and `test_cli_v2.ps1`. The standalone probes above were not run
  there, and the bus question below is not answered by it. `tpmtool` flags this
  firmware for ADV190024 (ECDSA key generation, "TPM-Fail"); HkdfGuard creates no
  ECDSA key on the TPM, but an updated firmware is the advisory's remedy.
- `test_v2_kek`: the construction against the Linux known answers and the Software
  KSP's derivation against it, offline; and elevated, through the DLL, both KEKs end
  to end - tampering, relabeling, the version rule both ways, an invalid
  `ClassicalMode`, a widened ACL inspected as an access-control failure and not as
  corrupt, a key of another type under the software KEK's name inspected as invalid,
  and `PreferTpm`'s fallback and `RequireTpm`'s refusal with the TPM made unusable.
- `test_cli_v2.ps1`: provision, status and retire on both providers, including a key
  of another type planted under each KEK's name and removed by `retire --corrupt`.
- libFuzzer targets under AddressSanitizer (`tests/fuzz`, built with
  `-DHKDFGUARD_BUILD_FUZZERS=ON`): the SP 800-108 framing (injective, never the
  fingerprint block, and the wrap block exactly the label and context the software
  KSP is given) and the two DACL walks behind "access list invalid" and the
  provisioning grant check.
- `test_roles.ps1`, under version 2: a real key-use account uses the KEK, and an
  account outside every group can't.

**Assumed / not verified.**

- **That the PCP's `NCryptSignHash` is HMAC-SHA-256.** It is shown to be a keyed
  function of its input, under a key that never leaves the TPM, and its 1,024-byte
  input limit matches the TPM 2.0 HMAC command's. That it is exactly HMAC-SHA-256 can't be shown
  without a known key. Nothing in the payload depends on it being so - only on its
  being a PRF the TPM computes, and on its staying the same, which the fingerprint
  checks.
- **The PCP's HMAC key is documented only in part.** `ncrypt.h` names
  `HMAC-SHA256` for persistent HMAC keys in the TPM KSP, but not the signature usage
  it needs or that signing means HMAC. A Windows update could change either; a
  changed output is caught by the fingerprint, and a refused one fails closed.
- **The key length can't be read back.** Both providers report
  `NCRYPT_LENGTH_PROPERTY` as 0 for these keys. The software KEK's length is shown by
  the per-process check above; the PCP chooses its HMAC key's size.
- **Other TPMs and Windows builds** (section 12).

**Residual risk.**

- **The PRF's output crossing a discrete TPM's bus.** Whether the PCP encrypts the
  HMAC response on its way out of the TPM is not known. On a discrete TPM, someone
  who can record the bus could capture wrapping keys as they are computed. Firmware
  and virtual TPMs have no bus.
- **A cleared TPM** loses every version 2 TPM KEK, as it does a version 1 TPM KEK;
  the payloads are unrecoverable.
- **The software KEK** is protected at rest by the Software KSP's machine DPAPI, as a
  version 1 software KEK is (section 9); it doesn't benefit from a TPM.

## 18. Encrypt and decrypt sessions (design decision + verified where noted)

**Claim.** `hkdfguard_encrypt` and `hkdfguard_decrypt` keep each key file's DEK in the
library, in locked, dump-excluded, guard-paged memory, and never hand it to the caller.
Every copy of the DEK or of the wrapping key that this library makes while revealing it
lies in that memory. A session is used only by callers with the identity that opened it
(18.4: logon session, user, integrity level, whether the token is restricted or an
AppContainer's, whether it can act as its user, and a digest of its groups, restricting
SIDs, enabled privileges and AppContainer capabilities), is re-checked against the KEK, the key file and the policy every `SessionRefreshSeconds`,
and stops being usable within `SessionRefreshSeconds × (SessionMaxRefreshFailures + 1)`
of its last successful check. The design is in
`docs/adr/0003-native-aead-sessions.md`, and the normative rules in
`docs/specs/aead-sessions-v1.md`; the README's "Encrypt and decrypt" describes the
behaviour. This section records what the spec asks the Windows implementation to
establish. Unless another build is named, everything below was established on Windows 11
build 26300 (x64, AMD firmware TPM), 2026-12-15.

**18.1 ChaCha20-Poly1305 availability (spec §4.6).**

| Build | CNG ChaCha20-Poly1305 | How established |
|---|---|---|
| Windows 11, build 26300 | Available | `BCryptOpenAlgorithmProvider(BCRYPT_CHACHA20_POLY1305_ALGORITHM)` succeeds; `test_aead` checks it (a failure, not a skip) and runs every `chachapoly` known-answer vector of `docs/specs/aead-sessions-v1-vectors.json` through it; the fuzz harnesses report it available. |
| Windows Server 2022 (20348), Server 2025 (26100) | **Not yet verified** | `scripts/Test-Containers.ps1` runs `test_aead` in both; it has not yet been run with these tests. |
| Windows 10 22H2 (19045), LTSC 2021 (19044) | **Not established** | No Windows 10 host was available. The spec's expectation (absent) stands, and Windows 10 is outside the README's support matrix. |

The build requires a Windows SDK that defines `BCRYPT_CHACHA20_POLY1305_ALGORITHM`
(10.0.22000 or later): `src/aead_format.cpp` stops the build with an `#error` otherwise,
rather than naming the provider by a hard-coded string. A host whose CNG can't open the
provider returns `HKDFGUARD_ERR_ALGORITHM_UNSUPPORTED` for that algorithm only.

**18.2 Key object sizes and locked memory (spec §6.2, §7.2) - verified.**

`BCRYPT_OBJECT_LENGTH` on build 26300 (a standalone probe, and the values
`src/aead_format.cpp` reads at run time):

| Object | Bytes |
|---|---|
| AES-256-GCM key (`BCRYPT_AES_ALGORITHM`, GCM) | 3,262 |
| ChaCha20-Poly1305 key | 166 |
| HMAC-SHA-512 hash (version 1's HKDF, during a reveal) | 582 |
| HMAC-SHA-256 hash (`K_chacha`, during a reveal) | 422 |

A session's key region is the DEK and `K_chacha` (64 bytes) and 4 key objects per
algorithm, each at a 64-byte boundary: 64 + 4 × 3,264 + 4 × 192 = 13,888 bytes. A session
holds two regions (active and staging, spec §7.4), so it commits and locks 27,776 bytes
rounded to 7 pages: **28,672 bytes (28 KiB)**, between two reserved `PAGE_NOACCESS`
guard pages. The per-process keys (`process_key` and the budget key) lock one more page,
once. The sizes are read from CNG at run time, so another build's object lengths change
the region size rather than overflowing it.

The default minimum working set of a process on build 26300 is 200 KiB (maximum
1,380 KiB). A probe that locked the per-process page and then sessions' allocations,
through `src/secure_pages.cpp`, locked **6** before `VirtualLock` failed. The default
`SessionMaxSessions` (8) therefore needs the host to raise its minimum working set;
`docs/admin-guide.md` ("Locked memory and the working set") says by how much, and the
tests, the fuzz harnesses and the benchmark raise their own the same way, unelevated,
which also shows that an ordinary account holds `SeIncreaseWorkingSetPrivilege` by
default. The library never calls `SetProcessWorkingSetSize`.

One allocation per session, rather than one slab for 64 sessions (spec §7.4), follows
from these sizes: 64 sessions would lock about 1.8 MiB up front, which no default working
set allows. Spec §7.2 permits growing the key-object area in locked chunks; here each
chunk is a session.

**18.3 Concurrent use of one key handle (spec §6.2) - documented (absence).** No
Microsoft documentation was found stating that concurrent `BCryptEncrypt` or
`BCryptDecrypt` calls on one authenticated-mode (GCM or ChaCha20-Poly1305) key handle are
safe. So, as the spec requires without such a citation, key handles are pooled
(`src/aead_slab.h`): at most 4 per algorithm per region, created lazily, each key object
in the session's locked pages; a call that finds none free waits, and never creates a key
object in ordinary memory. A refresh builds the new pool in staging before the swap and
destroys the old one (`BCryptDestroyKey`, then wipes its key objects) after. The
algorithm provider handles are opened once per process and shared, as Microsoft
recommends for them (the remarks of `BCryptOpenAlgorithmProvider`); a key handle is never
used by two calls at once.

Searched again on 2026-12-16, with the same result for CNG. The `BCryptEncrypt`,
`BCryptGenerateSymmetricKey` and `BCryptDuplicateKey` pages and the CNG programming
overview say nothing about concurrent use of one key handle. The nearest statement is one
layer down, in the header of SymCrypt, the library under CNG's primitives
(`inc/symcrypt.h`, section "MULTI_THREADING"). It says two threads may use the same data
element as long as both only read it, and that "multiple threads can perform multiple
encryptions/decryptions in parallel using the same expanded key". That covers SymCrypt's
expanded keys, not what a `BCRYPT_KEY_HANDLE` holds above them, so the pool stays.
Verified under AddressSanitizer on build 26300: `test_aead_sessions --stress-seconds 60`
ran 8,339,033 encrypt/decrypt pairs on 20 threads, through refreshes, idle evictions and
reopens, with no failure and no ASan report.

**18.4 Caller identity across token variants (spec §5.1) - verified, except another
user.** The identity is the thread's effective token, reduced to (logon session
`AuthenticationId`, user SID, integrity level RID, restricted, AppContainer, can act,
token-state digest) (`src/aead_identity.cpp`). The last two were added after review
(December 2026); the table below is the probe of the first five. A standalone probe read it through the library's own
`ReadCallerIdentity` while impersonating each variant, unelevated, as a member of
Administrators under UAC:

| Token (impersonated) | Elements that differ from the process token |
|---|---|
| The UAC linked (elevated) token of the filtered process token | logon session, integrity level (Medium to High) |
| A restricted copy (`CreateRestrictedToken`, the user's SID restricting) | restricted |
| An AppContainer process's token | integrity level (Medium to Low), AppContainer |
| Another user | user SID, logon session: `test_aead_sessions`'s second-account check, which runs only when `HKDFGUARD_TEST_USER` and `HKDFGUARD_TEST_PASSWORD` name one. **Not yet run.** |

So each variant the spec names is a distinct identity, and gets its own session. The same
probe checked that the restricted element equals `IsTokenRestricted` for the process
token, a token with restricting SIDs, a write-restricted token, a token with only
deny-only SIDs, and an impersonated unrestricted copy. `test_aead_sessions` checks, end to
end and elevated, that a thread impersonating a restricted token opens its own session,
that revoking its access to the key file suspends only that session, that the refresher's
threads revert to the process token after every attempt, and that an
identification-level token fails the open with `HKDFGUARD_ERR_KEK_ACCESS_DENIED` before
reading anything.

**What the identity covers beyond the five elements (remediation DOC-3, revised December
2026).** An earlier version recorded only the five elements above, so tokens that
differed in groups, restricting SIDs, AppContainer package or capabilities, privileges
or impersonation level shared a session: a narrower token, or an identification-level
one, could use a session a broader token of the same user and logon session had opened,
without the checks being run for it. The identity now also holds:

- **Can act**: whether the token is a primary token or an impersonation token at
  `SecurityImpersonation` or above. An identification-level (or anonymous) token is
  never the identity of one that can act, so it can't reach a warm session, and its own
  open fails with `HKDFGUARD_ERR_KEK_ACCESS_DENIED` (spec §5.2 step 3.8).

  **A client impersonated by reference (remediation AEAD-11).** A named-pipe, RPC or
  ALPC client that connects with `SECURITY_CONTEXT_TRACKING` is impersonated through its
  own token, not a copy. The level it allowed is kept on the thread. Verified on build
  26300: through the pseudo-handles, such a token reads as `TokenPrimary` at
  identification level as well as at impersonation level, so the token alone would say
  "can act". When the effective token is a primary token and the thread is impersonating
  (a query of the `GetCurrentThreadToken()` pseudo-handle succeeds), the level is read
  from a real `OpenThreadToken` handle, which Windows copies at the thread's level. Only
  this case opens a handle. An anonymous-level client's token can't be queried at all
  (`ERROR_CANT_OPEN_ANONYMOUS`), so the call fails with `HKDFGUARD_ERR_INTERNAL_ERROR`
  and nothing is shared. `test_aead` covers all three with a pipe client in the same
  process.
- **A SHA-256 digest of the token's access-relevant state**, over a tagged, counted
  encoding of: its groups with their attributes (enabled, deny-only, integrity), in the
  token's order; its restricting SIDs with their attributes; its enabled privileges, by
  LUID (not their `SE_PRIVILEGE_USED_FOR_ACCESS` bit, which records use, not access);
  and its AppContainer SID and capabilities. Two restricted tokens with different
  restricting SIDs, a token with a group disabled or set to deny-only, two AppContainers,
  and a token with a privilege enabled are each their own identity.
- **More of that state, in the same digest (N-3 in the 27 December 2026 review).** On
  build 26300, tokens that differed only in one of the first three below read as one
  identity while Windows let one open a file and denied it to the other:
  - whether the user's own SID is deny-only (`TOKEN_USER`'s attributes);
  - whether the restricting SIDs apply to writes only (`WRITE_RESTRICTED`). This is bit
    0x8 of `TOKEN_ACCESS_INFORMATION.Flags`, **a field Microsoft documents only as
    reserved**;
  - whether an AppContainer is a less-privileged one, which grants to ALL APPLICATION
    PACKAGES don't reach: the attribute `WIN://NOALLAPPPKG` in `TokenSecurityAttributes`,
    **also documented only as reserved**, so it is looked for by name and the buffer's
    layout is not relied on (`TokenIsLessPrivilegedAppContainer`, in the SDK's header, fails
    with `ERROR_INVALID_PARAMETER` on this build);
  - its process trust level, user claims, device claims and device groups. **Not
    verified on real tokens:** only a domain controller issues claims, and no token here
    had any. Claims are encoded by content (`EncodeClaims`), tested on buffers built as
    documented; one it can't interpret fails the call with `HKDFGUARD_ERR_INTERNAL_ERROR`;
  - its mandatory policy (`TokenMandatoryPolicy`: no-write-up, new-process-min), which
    decides whether it may write to an object labelled above its integrity level (added
    from the 2026-12-29 review's info items).

  A session's refresh token is checked against this identity when the session opens: the
  identity is read before the token is opened, so another thread adjusting the shared
  process token in between would otherwise cache a session whose refreshes run as
  another identity. A mismatch fails the open with `HKDFGUARD_ERR_INTERNAL_ERROR`, and the
  next call reads the identity again.

  `test_aead`'s "narrower tokens" checks create the first three and fail if a Windows
  build stops reporting them. If one did, those two tokens would share a session again;
  nothing else would change. Still outside the identity: restricted claims (reserved) and
  restricted device groups (`TokenRestrictedDeviceGroups` fails with
  `ERROR_INVALID_PARAMETER` here), and other token attributes a conditional ACE could name,
  such as a package identity (`WIN://SYSAPPID`).

`TokenId` and `ModifiedId` stay out of the identity: a service impersonating its clients
gets a new token object per call or connection, and keying sessions by it would make
every call a new session, at a reveal each. Two token objects with the same digest and
fixed elements are, for every check a reveal makes, the same caller. Tokens listing the
same groups in another order would be two identities - more sessions, never a shared
one. `test_aead`'s identity checks (unelevated) confirm that two tokens restricted by
different SIDs, and an identification-level copy of the process token, read as distinct
identities; `test_aead_sessions` (elevated) confirms both end to end with a warm cache:
the second restricted token, denied the key file, is refused while the first token's
session carries on, and the identification-level copy gets
`HKDFGUARD_ERR_KEK_ACCESS_DENIED` with the process token's session open.

**How the identity is read (design decision).** The brief asked for `OpenThreadToken` on
every call. Instead, every call queries the calling thread's effective token through the
`GetCurrentThreadEffectiveToken()` pseudo-handle, which names the same token (the
impersonation token if the thread has one, otherwise the process token) without opening
a handle. The restricted element is a `TokenRestrictedSids` query, the test
`IsTokenRestricted` makes, since that function needs a real handle. A real handle is
opened (`TOKEN_QUERY | TOKEN_DUPLICATE`) only when a call has to open a session, to
duplicate it for the refresher. One consequence: a thread whose effective token can't be
opened for `TOKEN_DUPLICATE` used to fail every call with `HKDFGUARD_ERR_INTERNAL_ERROR`;
now it fails only when it would open a session. It can use only a session opened earlier
by an identical identity (same logon session, user, integrity level, flags and token
state), which
already passed every check, so it gains no access it lacked.

**The identity is cached per thread, keyed by the token (design decision, approved
2026-12-16).** Every call queries `TokenStatistics`, which carries the token's
`AuthenticationId`, `TokenId` and `ModifiedId`. The other queries (user, integrity
level, AppContainer, groups, restricting SIDs, privileges, AppContainer SID and
capabilities, access information, claims, device groups, token type and impersonation
level) are made only when the thread's
(`TokenId`, `ModifiedId`) differs from the one its last call saw
(`src/aead_identity.cpp`, `ReadCallerIdentity`). The key also holds the thread's
impersonation level when the token is impersonated by reference (AEAD-11, above). One
token is then used at whatever level each client allowed, and an identification-level
client of a token must not be served the answer cached for an impersonation-level client
of the same token. This is sound because:

- **`TokenId` names one token object.** It is a locally unique identifier, never reused
  before the next boot, so a different token on the thread (impersonating another
  client, reverting to the process token) always reads afresh.
- **`ModifiedId` changes whenever the token is changed.** Microsoft's `TOKEN_STATISTICS`
  documentation says it "changes each time the token is modified".
  Verified on build 26300: lowering an impersonation token's integrity with
  `SetTokenInformation(TokenIntegrityLevel)` changed its `ModifiedId` and left its
  `TokenId` alone.
- **The rest can't change without one of the two changing.** The user SID and its
  attributes, the restricting SIDs, the AppContainer SID, capabilities and
  less-privileged state, the token type and the impersonation level are fixed when a
  token is created (except a level kept on the thread, which is part of the key); the integrity level, the groups' attributes, the enabled privileges
  and the claims change only through
  `SetTokenInformation`, `AdjustTokenGroups` and `AdjustTokenPrivileges`, which update
  `ModifiedId`.

The cache is `thread_local` (no lock) and holds nothing secret. `test_aead`'s "identity
cache" checks run unelevated. On one thread they:

- impersonate a copy of the process token;
- lower that token's integrity in place;
- revert to the process token;
- impersonate a restricted token, and a token restricted by other SIDs;
- impersonate an identification-level copy of the process token;
- check that the identity changes, or doesn't, after each step.

A mutant that ignores `ModifiedId` fails the in-place check.

Measured (`bench_hkdfguard`, Release, build 26300, AMD Ryzen 5 7600), median per call:

| Read | Time |
|---|---|
| Opening the token (`OpenThreadToken`) | 2.6 µs |
| Pseudo-handle, five queries | 1.3–1.5 µs |
| Cached, one query | 0.3 µs |

**18.5 Absent policy values (spec §9) - verified.** `LoadSessionPolicy`
(`src/policy.cpp`) reads the seven `Session*` values as the existing values are read:
with no `HKLM\Software\Policies\HkdfGuard` key, every value takes its default; with the
key, an absent value takes its default; a key that exists but can't be opened fails
closed (`HKDFGUARD_ERR_POLICY_INVALID`), as `LoadEffectivePolicy` does for
`KeyStoragePolicy`, `ClassicalMode` and `SecurityModel`. Where they differ from
`SetupMinDelayMs` and `AuditUnwrapSuccess`, which fall back to their defaults on a bad
value, is deliberate (spec §9): a present but invalid session value, or
`SessionMaxRefreshFailures` 0 without `SessionAllowFailOpen` 1, makes the whole session
policy invalid. `test_aead` checks the parsing (absent, in range, out of range, wrong
type, unreadable) and the cross-value rule.

**18.6 Copies of `K_wrap` and the DEK outside the session's pages (spec §7.4) -
verified for this library's own copies; the rest is opaque.** Every buffer this library
writes `K_wrap`, version 1's shared secret `Z` (and its byte-reversed form), the HKDF PRK
and `T(1)`, the DEK, or a CNG hash or key object into during a reveal is registered with a
test-build probe (`HKDFGUARD_REVEAL_PROBE`, compiled out of the shipped DLL). `test_aead`
runs both payload versions on every provider the machine has, elevated, through the
shared reveal core with its staging in protected pages, as sessions call it, and through
`hkdfguard_unwrap_dek`. It checks that the two return identical codes and DEKs for a
corpus of good and bad payloads, that the probe saw every one of those secrets, and that
every probed range lies inside the protected pages. Copies this library can't place or
wipe:

- **TPM (Platform Crypto Provider).** Version 2's `NCryptSignHash` result, or version 1's
  shared secret, passes through the provider's and TBS's own command and response buffers
  in this process before reaching the caller's buffer. For version 1 the provider's secret
  handle holds the shared secret until it is freed, straight after extraction. Their
  lifetime and wiping are unknown.
- **Software KSP.** The same values are computed in the key isolation service
  (`lsass.exe`) and returned over local RPC, so copies exist in `lsass` and in the RPC
  runtime's marshalling buffers in this process. Opaque.
- **CNG.** Temporary cipher and HMAC state on `bcrypt.dll`'s own stack during each call.
  Whether it is wiped is unknown.
- **The caller's own buffers**, by design: the plaintext it passes to encrypt or receives
  from decrypt. CNG has no verify-before-decrypt mode, so `BCryptDecrypt` may write
  plaintext into the caller's `out` before reporting a bad tag; decrypt zeroes all of
  `out`'s declared capacity on every failure.

The README's "Encrypt and decrypt: reveal path" table lists the same. `hkdfguard_unwrap_dek`
uses the same reveal code with its working memory on the stack, wiped on return; its DEK
goes to the caller, as before.

**18.7 No test seams in the shipped DLL (spec §11.3) - verified.** Every seam (clock,
nonce, budget and policy overrides, refresh injection, the manual refresher, counters, the
audit capture, the reveal probe) compiles only under
`HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE`, which no shipped target defines. The `no_seams`
test (`tests/test_no_seams.ps1`) searches the built `HkdfGuard.dll` for marker strings
that exist only in seam code, and requires them to be present in a binary built with the
seams, so a broken search can't pass.

**Assumed / not verified.**

- **ChaCha20-Poly1305 on Server 2022 and 2025, and its absence on Windows 10** (18.1).
- **Another user's identity** (18.4), until the second-account check runs.
- **The opaque copies** of 18.6: that the TPM provider, TBS, the RPC runtime and CNG don't
  keep `K_wrap` or the shared secret longer than the call. Nothing here can check it.
- **`WerRegisterExcludedMemoryBlock` covers Windows Error Reporting only.** A dump taken
  by `MiniDumpWriteDump` or a debugger includes the pages. `hkdfguard_harden_process`
  keeps same-user processes from taking one (section 14); an administrator with
  `SeDebugPrivilege` can.

**Residual risk.**

- **Session limits are per process, not per caller.** `SessionMaxSessions` and
  `SessionMaxWrappedSessions` count every identity's sessions together. In a service
  that impersonates its clients, one authorised client can hold every slot by calling
  once per `SessionIdleSeconds`, and each network logon of the same user is a new
  identity, so a new session. Other callers then get
  `HKDFGUARD_ERR_SESSION_LIMIT_REACHED` until a slot is free. Accepted (owner decision,
  2026-12-29): a per-identity cap would diverge from the shared spec. A service exposed
  to many clients should raise the limits or open sessions under its own identity.
- **A cached DEK is in memory for the life of its session**, by design (ADR-0003). Locked
  pages keep it out of the page file, but not out of hibernation files, and not from the
  kernel, SYSTEM or an administrator. The VBS enclave mode that would (spec §7.5) is not
  in this build: `SessionUseVbsEnclave` 1 fails closed.
- **Revocation is not immediate**: up to `SessionRefreshSeconds × (SessionMaxRefreshFailures
  + 1)` (4 minutes by default), or never under fail-open (`SessionMaxRefreshFailures` 0
  with `SessionAllowFailOpen` 1, audited as event 1010).
- **`SessionRequireLockedMemory` 0** lets a session's keys be paged out (event 1012).
- **The encryption budget is per process.** Random 96-bit nonces bound a key to 2^31
  encryptions per process, but many processes or hosts sharing one DEK are not counted
  together; the DEK must be rotated before their total nears that.

## 19. Signed, ML-KEM-encrypted DEK delivery (design decision + verified where noted)

**Claim.** `hkdfguard.exe wrap --dek-envelope-*` wraps a DEK only if the envelope meets
every one of these conditions:

- it is for this service;
- it was sealed to this machine's current or previous delivery key for the service;
- it was signed with ML-DSA-87 by a signer pinned under
  `HKLM\Software\Policies\HkdfGuard\PinnedSigners\<service>`;
- it is inside its validity window;
- it has not been accepted before, and it was not created before any envelope already
  accepted for the service (envelopes sealed in the same second may arrive in either
  order). An envelope held back and dated between the replay floor and a newer one already
  accepted is refused too, so it cannot put the older DEK back (spec §5.3).

All of that is checked before any secret is touched: no KEK, seed or provider is used
until the signature and the replay state pass (spec §7.1 steps 0 to 7). The DEK is
then wrapped by the same `WrapPayload` that a plaintext wrap uses, so the key file is
indistinguishable from one. The design is
`docs/adr/0004-signed-ml-kem-dek-delivery.md`. The format and order are
`docs/specs/dek-delivery-v1.md`, and the Windows specifics are
`docs/specs/dek-delivery-v1-windows.md`.

**Secrets.** `hkdfguard.exe protect --secret-envelope-*` holds a sealed secret to the same
conditions, in the same order, and to one more: it was sealed under the secret name given
(`docs/adr/0008-sealed-secrets.md`, `docs/specs/secret-delivery-v1.md`). Its magic, signing
label and key-derivation label differ from an envelope's, so nothing made for one format is
valid for the other. Its replay state is its own. The secret is wrapped under a label holding
its name, so its payload opens under no other name and never as a DEK.

**Verified** (`tests/test_delivery.cpp`, `tests/test_cli_delivery.ps1`,
`fuzz_delivery_formats`):

- **Vectors.** Every vector of `dek-delivery-v1-vectors.json` is reproduced byte for
  byte through CNG: key derivation from seeds, encapsulation, `K`, sealing, `M`, `mu`
  and signatures. `attach-signature` rebuilds the vector envelope from its unsigned form
  and signature. Each invalid vector is refused with its own reason. The vectors of
  `secret-delivery-v1-vectors.json` are opened and refused the same way; Windows makes none.
- **Time.** One rule for both formats, at each of its three boundaries: not from the
  future, not past the sender's expiry, not as old as `DeliveryMaxEnvelopeLifetimeSeconds`.
- **Order.** The order of checks holds with a counting fake KEK. An envelope refused
  at any of steps 1 to 7 makes no `LabeledKey` call. Each refusal writes exactly one
  2012 record with the right severity and leaves the replay state unchanged.
- **Commit.** Replay state is committed only after the key file is written, and a
  failed write leaves the envelope usable.
- **Seed.** The sealed seed uses the label `hkdfguard-delivery-key-v1`, so it cannot open
  as a DEK and a DEK cannot open as it. A `.dk` whose seed does not derive its `ek` is
  `FILE_MALFORMED`.
- **Step 8 mapping.** The mapping is read-write while in use and no longer mapped
  afterwards (test seam `TestLastMapping`).
- **Plaintext refusal.** `RequireSignedDelivery` refuses a plaintext DEK, and
  `DeliveryRequireSignedSecrets` a plaintext secret, before it is read, with event 2013. The policy rules of spec §6 hold, including that a requirement
  without pins is invalid, and that a value or subkey no part of the policy has is: a
  misspelled requirement is refused, not ignored.
- **The KEK used is named.** `wrap` and `protect` print the KEK's fingerprint and, with
  `--fingerprint`, write and record nothing under any other. That is the operator's control
  over `PreferTpm`'s software fallback, which is otherwise a design decision.
- **Exports.** `HkdfGuard.dll` exports no delivery function. The delivery sources are linked into
  `hkdfguard.exe` and the tests only.
- **File replacement.** Delivery files are replaced by renaming through the file's own
  handle relative to its folder handle (`NtSetInformationFile`, `RootDirectory`). A
  bare-name `SetFileInformationByHandle(FileRenameInfo)` turned out to resolve the name
  against the process's current directory, not the file's folder, so it is not used.

**Assumed / not verified.**

- **CNG's ML-KEM and ML-DSA** are correct and constant-time. The vectors check
  correctness only.
- **CNG's own copies.** CNG wipes the expanded decapsulation and signing keys held in
  its key objects when the handle is destroyed. Its allocations are outside this
  library's locked mapping.
- **The elevated host flow** of `test_cli_delivery.ps1`, with the real KEK, real
  `Program Files` ACLs and the MSI's folders, runs only from an elevated prompt.
  `test_delivery` covers the same procedure with a fake KEK.

**Residual risk.**

- **`RequireSignedDelivery` and `DeliveryRequireSignedSecrets` bind the CLI only** (R6). An
  account allowed to call `hkdfguard_wrap_dek` or `hkdfguard_wrap_secret` can still wrap a
  DEK or secret of its choosing.
- **A deployer can delete a service's replay state** (it must be able to write it).
  Replay is then bounded by the envelope's age (`DeliveryMaxEnvelopeLifetimeSeconds`),
  the pinned signature and the binding to this host's delivery key.
- **A signer key must have no other use.** A KMS signing `mu` signs blind.
- **The delivery folder must persist.** Losing it loses the delivery keys, and the
  pipeline must pin new ones.

## 20. Wrapped-key sessions, DEK age and re-wrapping (design decision + verified where noted)

**Claim.** `hkdfguard_encrypt_wrapped` and `hkdfguard_decrypt_wrapped` grant nothing
`hkdfguard_unwrap_dek` doesn't: their first call with a payload runs every check unwrap
runs, on the protected reveal path, and the DEK never crosses the ABI. A payload's
`dek_created_at` can't be changed without the KEK. `hkdfguard_rewrap_dek` moves a DEK to the
current KEK without it leaving protected memory and without changing its age. The design is
`docs/adr/0005-wrapped-key-sessions.md` (Windows notes) and the Linux ADR-0005, the rules spec
§16-17.

**Verified.**

- **Session identity is the payload's bytes** (with the caller's identity, the service and
  the kind), compared in full, so a payload one byte off opens a separate session and fails
  authentication; a key-file path can never name a payload session or the reverse
  (`test_aead_sessions`, elevated: "wrapped").
- **`dek_created_at` is authenticated.** It sits at offset 40, inside the 48-byte header
  that is both the KDF context and the AES-GCM associated data; changing it is
  `PAYLOAD_AUTH_FAILED` (`test_aead_sessions`, elevated; golden vector in
  `test_roundtrip` section 30).
- **It is set only on a first wrap,** from `GetSystemTimePreciseAsFileTime`, refused before
  2026-01-01; no exported function, CLI flag (`test_cli`), policy or envelope field supplies
  it. `hkdfguard_rewrap_dek` copies it from the authenticated original.
- **Age limits** are checked against the wall clock on every encrypt and decrypt of an open
  session, not only at refresh; past `PayloadMaxAgeSeconds` the session is ended and its
  keys wiped (`test_aead_sessions`: "DEK age policy", and elevated "DEK age limits").
- **Payload length is bounded before parsing:** above `HKDFGUARD_WRAPPED_MAX_LEN` is
  `PAYLOAD_MALFORMED` without reading the bytes; a structurally bad payload never reaches a
  provider (`fuzz_wrapped`).
- **Rewrap zeroes `out`** across its declared capacity on every failure after the size
  check, and refuses an `out` that overlaps the payload (`fuzz_wrapped`,
  `test_aead_sessions`).
- **The CLI's `rewrap` replaces the file atomically.**
  - It renames a temporary file, created with `FILE_CREATE` in the same folder, over the
    original through the folder's handle (`NtSetInformationFile` with `RootDirectory`, as
    delivery files are). It first re-reads the original, and refuses if it changed.
  - The new file is owned by the caller, with a protected DACL granting the original's
    single reader.
  - The original must have the exact DACL `wrap` writes (remediation CLI-5). A Deny ACE, an
    extra or inherited ACE, wider rights, or an over-broad reader is refused, so access is
    never carried over from a file `wrap` didn't write.
  - A re-wrap that changes nothing is refused unless `--fingerprint` names the current KEK.
    The new payload's KEK is checked against the one read beforehand.
  - Event 1016 is written only after the rename. Otherwise event 2005 names the key file
    (spec 17.6, Linux F1 and F9).
- **A re-wrap across key stores is visible** (spec 17.7, Linux F7).
  - Event 1016 names `old_provider` and is a warning when it differs from `provider`.
  - Under `PreferTpm`, the first Software KSP payload a process opens for a service that
    also has a TPM KEK writes event 1018, once. Each service is probed at most once per
    process, after the unwrap's transient secrets are wiped.
  - No policy blocks such payloads: `PreferTpm` hosts keep working while they migrate.
  - Tests: `test_aead_sessions` (lower provider, with a TPM) and `test_cli.ps1` 13c and
    13d.
- **Exports.** `HkdfGuard.dll` exports four new functions: the three wrapped-key functions
  and `hkdfguard_rewrap_dek`. The wall-clock seam compiles only under
  `HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE` (section 18.7).

**Assumed / not verified.**

- **The host clock** is right when a DEK is first wrapped and when a limit is checked. A
  host whose clock is wrong, or an administrator who moves it, shifts every age.
- **The elevated paths** (real KEK: wrapped sessions, age limits on open sessions, rewrap
  through the DLL and the CLI) run only from an elevated prompt.

**Residual risk.**

- **`dek_created_at` is a claim from the host, not a trusted timestamp.** Anyone who can
  use the KEK outside the library can make a payload with any time.
- **A payload in managed memory can be copied.** Anyone who copies it and can use the KEK as
  the same identity can unwrap it; that was already true of every payload.
- **Rollback within the age limits** is still possible (section 1).
- **Payloads made before 0.9.4 (132 bytes)** no longer parse and must be wrapped again from
  their source; `rewrap` can't read them.
