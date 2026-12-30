# Remediation brief: 29 December 2026 security review of hkdfguard-native-windows

This brief is for the engineer or agent fixing the findings on a real Windows machine.
It assumes you have this repository checked out (branch `bugfix/MsiSignOrder`, head
`52955f3`, or later). It does not assume you saw the review.

The review was a **source-only audit**: six reviewers each read one area in full
(core crypto, key-file trust and policy, AEAD sessions, delivery and sealed secrets,
the CLI, the installer and release pipeline). Nothing was built, installed or run. The
one exception: the git ref clash in REL-2 was reproduced in a throwaway repository.
Statements about Windows runtime behaviour are reasoned from the code and API
documentation; confirm those marked *Confirm on Windows* before fixing, and downgrade
or close them if Windows behaves differently.

It follows the first review of this month,
[`security-review-2026-12-remediation.md`](security-review-2026-12-remediation.md).
Finding IDs continue that brief's numbering, so `KEY-9` follows its `KEY-8`.

**Headline.** No way was found for an unprivileged local user to recover a DEK, forge a
payload, or get a substituted key file accepted. Every finding from the first review is
fixed, except three that are only partly fixed (AEAD-3, KEK-8, BLD-4; see AEAD-10,
KEK-9 and REL-3). There are:

- two medium findings, both in the release workflow, that weaken the check that only a
  signed tag on `main` is released (REL-2, REL-3);
- a set of low findings: availability of admin and deploy commands, a key-root bypass
  that needs confirming, CLI hardening, and session refresh edge cases;
- info items and documentation drift.

## Ground rules

The ground rules of the first brief apply unchanged: never edit
`docs/specs/aead-sessions-v1.md`, `docs/specs/dek-delivery-v1.md` or any test vectors;
check Linux parity for any change to an error code, check order or message; use a
disposable Hyper-V VM with a checkpoint for anything that installs the MSI, creates
machine keys, groups or ACLs; use the `hgdeploy`, `hgapp` and `hgnested` test accounts;
every fix ships with a test that fails before it and passes after, unless the finding
says a test is impractical.

Two additions for this brief:

- **Release workflow changes** (group REL) cannot be fully tested locally. Test the git
  logic in a scratch repository, and the workflow itself in a scratch GitHub repository
  with the same rulesets, never by pushing tags to this one.
- **Status labels** are as before:
  - *Verified*: a reviewer traced it and it was re-checked against the code
    independently.
  - *Reported*: one reviewer found it; re-read the code before acting.
  - *Confirm on Windows* (or *on GitHub*): it depends on runtime behaviour nobody has
    observed.

## Groups and resolution order

| Order | Group | Highest severity | Why here |
|---|---|---|---|
| 1 | **REL**: Release tag authentication and MSI gate | Medium | Supply chain. REL-2 and REL-4 are small shell changes; REL-3 needs an owner decision and GitHub settings. |
| 2 | **KEY**: Key-file read path and its audit | Low | KEY-9 is the only possible bypass of `KeyRootPaths`. One-line fix. |
| 3 | **DEL**: Delivery store | Low | Admin commands a deployer can hang. Small, self-contained. |
| 4 | **CLI**: CLI hardening | Low | The exe runs elevated and as SYSTEM. |
| 5 | **AEAD**: Session refresh and identity | Low | AEAD-10 finishes AEAD-3. AEAD-11 needs confirming first. |
| 6 | **KEK**: KEK provisioning | Low | KEK-9 finishes KEK-8. |
| 7 | **DOC**: Documentation corrections | Info | Last; some depend on how earlier groups land. |

Groups 2 to 6 are independent of each other and of group 1, and can be worked in
parallel.

### Owner decisions needed

Ask these before starting the group they belong to. They are not engineering calls.

1. **REL-3.** Move signing into a reusable workflow called at `@main` (durable), or
   accept the `release` environment's reviewers as the gate and say so in the workflow
   header (interim)? Who are the required reviewers, and what is the environment's tag
   restriction? Neither can be read from the repository.
2. **KEY-10.** `hkdfguard_open_file` deliberately does not audit `FILE_UNTRUSTED` and
   `FILE_MALFORMED` (comment at `src/hkdfguard.cpp:610-615`). Keep that, or audit them as
   the session path does?
3. **CLI-6.** Who may read the key folder's `.hkdfguard.lock`: the resolved direct
   deployer members only, or keep the group? Should an administrator pre-create it when
   preparing the folder?
4. **AEAD info: session limits.** Add a per-identity cap on sessions, or only document
   that one authorised client can fill the process-wide table?

### Decisions (2026-12-29)

| # | Decision |
|---|---|
| REL-3 | Durable fix: signing moves into a reusable workflow called at `@main`; the Entra federated credential is changed to match `job_workflow_ref`. Add CODEOWNERS. |
| KEY-10 | Audit them: `open_file` and `open_secret_file` write 2003 for `FILE_UNTRUSTED` and `FILE_MALFORMED`, as the session path does. |
| CLI-6 | Keep the group read ACE. Document the residual denial of service by nested members in SecurityAssumptions §16. |
| Session limits | Document only, in SecurityAssumptions §18 and `aead-sessions-v1-windows.md`. No per-identity cap. |

### Remediation progress (2026-12-29, uncommitted on `bugfix/MsiSignOrder`)

| ID | Status |
|---|---|
| REL-2 | Fixed in `sign.yml` `tag-signature`: refuses unless `GITHUB_REF == refs/tags/$TAG`; fetches `main` and the tag with `--no-tags` into private `refs/hkdfguard-trusted/*` refs and compares only those. |
| REL-3 | Code done: `tag-signature`, `version`, `sign-binaries`, `msi`, `sign-msi` moved to reusable `.github/workflows/sign.yml`, called from `release.yml` at `@main`. **Owner still owes:** set the repository OIDC `sub` customisation to include `job_workflow_ref`; add the Entra federated credential for the `sign.yml@refs/heads/main` subject and delete the environment-only one; merge `sign.yml` to `main` before the next release; add CODEOWNERS for `.github/` (needs the owning handle or team). Test in a scratch repository. |
| REL-4 | Fixed: the tag object's own `tag` header must equal the pushed tag name; object type must be `tag`. |
| REL-5 | Fixed: `Build-Msi.ps1` `Test-CabinetDirectory` parses the CFHEADER and CFFILE entries before `expand.exe` runs. It requires one cabinet (not part of a set), with a size that matches the stream, as many entries as File rows, each name a File key (identifier characters only, no path), no duplicates, and valid folder indexes. The cabinet is not extracted otherwise. `Test-MsiGate.ps1` has three new cabinet cases (a duplicate entry, a `..\` name, an unknown name); all 22 cases pass locally. Not tested: what Windows Installer itself installs from a hostile cabinet (no longer reachable through the gate). |
| KEY-9 | Fixed: `ReadPayloadFile` refuses `nNumberOfLinks != 1` with `FILE_UNTRUSTED`. Test in `test_roundtrip` §24c; needs an elevated run (unelevated, `%TEMP%` is outside `KeyRootPaths`). DOC-11's §15 part done. |
| KEY-10 | Fixed per decision: `LogKeyFileRefused` writes 2003 for `FILE_UNTRUSTED`, `FILE_MALFORMED`, `FILE_TOO_SHORT`, `FILE_TOO_LONG` from `open_file` and `open_secret_file`. Tested in `test_aead_sessions`. README and admin guide event tables updated. |
| KEY-11 | Fixed by commit `a798785` (`QuotedPath` truncation). |
| DEL-4 | Fixed: `OpenUnheld` (`FILE_COMPLETE_IF_OPLOCKED`, short sharing-violation retry) in the store's opens. Residual: the rename over an existing `.dk` can still wait for a handle holding an RH oplock to break. |
| DEL-5 | Fixed: `LockKeyManagement` re-applies the expected protected DACL on every open. |
| DEL-6 | Fixed: best-effort `FlushFileBuffers` after the replacing rename. |
| DEL-7 | Fixed per decision (new event). `PendingDelivery`'s destructor writes new warning event 2015 (`result=NOT_RECORDED`, the envelope's fields, `payload_sha256`) when a decrypted delivery is dropped uncommitted, including after a failed commit (which also writes 2005). Its move assignment is deleted so nothing can drop one silently. Event 2012 now says how far a refusal got: `AUTH_FAILED` used the delivery key; `MALFORMED` after decryption decrypted and wiped the secret. Spec §11 (DEK and secret), the Windows spec, README and admin guide updated; **Linux owes 2015 and the reworded 2012.** Residual: a killed process writes no record. Tested in `test_delivery`. |
| DEL-8 | Fixed: `SealSeed` takes the call's `Staging`; the sealing key and CNG's key object (new staging overload of `AesGcmEncrypt`) are in the protected mapping and wiped. |
| DEL-9 | Fixed: `LockService` opens the lock, else creates it, so it knows whether the file is its own; a lock it created that fails the trust check is deleted again. A pre-existing untrusted lock is still left for an administrator. Tested in `test_delivery` (both cases, plus the next delivery getting past the lock). |
| CLI-6 | Kept by decision; residual documented in SecurityAssumptions §16. |
| CLI-7 | Fixed: `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` first in `wmain`; `/DEPENDENTLOADFLAG:0xA00` on the exe, checked by `Build-Dist.ps1`. |
| CLI-8 | Fixed (warning, not a check): `delivery-signer fingerprint` prints on stderr that the operator must compare the fingerprint with the pipeline's out-of-band value. An owner/DACL check was not used, because the public key `signer-key create` writes is world-readable by design. Tested in `test_cli_delivery.ps1`. |
| AEAD-10 | Fixed: `ApplyAgePolicy` stores the deadlines as soon as they are read; `Tick` applies the age policy on a timeout and ends an expired session; the late store in `FinishAttempt` is gone. |
| AEAD-11 | Confirmed on build 26300 and fixed. Through the pseudo-handles, a context-tracking pipe client's token reads as `TokenPrimary` at identification level too. A tracked client's token also has the same `TokenId` at both levels, so the per-thread cache could serve one level's answer to the other. `ReadCallerIdentity` now reads the level from a real `OpenThreadToken` handle when the effective token is primary and the thread is impersonating, and the cache key includes it. Tested in `test_aead` with same-process pipe clients at identification, impersonation and anonymous level; the identification-level check fails against the old code. Anonymous clients already failed closed (`INTERNAL_ERROR`; the token can't be queried). |
| Session limits | Documented (SecurityAssumptions §18, spec §11). |
| KEK-9 | Fixed in `kek_v2.cpp` `OpenProvider` and `kek_store.cpp` `ThrowProviderOpenFailure`: a PCP open failure falls back only for "no TPM device" or an allow-listed status; otherwise `PROVIDER_ERROR`. `MeansNoTpmDevice` moved to `tpm_status.h`. Test in `test_v2_kek` §6; needs an elevated run. |
| KEK-10 | Fixed: all-zero PRF/KDF output and all-zero ECDH Z are `CRYPTO_ERROR` (`ct::CtAllZero`). Untested: needs a provider seam. |
| DOC-7 | Done: the admin guide drops `/f`, explains adding to an existing list, and says to compare the fingerprint out of band. |
| DOC-6, DOC-8, DOC-9 | Open. |
| DOC-10 | Done with REL-3 (`release.yml` and `sign.yml` headers); CODEOWNERS still to add. |
| DOC-11 | Done: §15 (KEY-9), §16 lock-file text (CLI-6); the DEL-9 delivery lock no longer outlives a nested member's refused delivery. |

---

## Group 1: REL, Release tag authentication and MSI gate

### REL-2 · Medium · Verified (git behaviour reproduced locally), confirm on GitHub: a tag named `origin/main` bypasses the tag-signature check

- **Where:** `.github/workflows/release.yml:158-172` (`tag-signature` job).
- **Defect:**
  - Both lookups use the short name `origin/${DEFAULT_BRANCH}`:
    ```bash
    git show "origin/${DEFAULT_BRANCH}:.github/release-signers" > "$signers"
    git merge-base --is-ancestor "$commit" "origin/${DEFAULT_BRANCH}"
    ```
  - Git resolves a short name to `refs/tags/<name>` before `refs/remotes/<name>`, with
    only a "refname is ambiguous" warning.
  - The checkout uses `fetch-depth: 0`, which fetches every tag into `refs/tags/*`
    (`actions/checkout` `getRefSpecForAllHistory`).
- **Scenario:**
  1. Someone who can push tags pushes a tag `origin/main` at their own commit X. A tag
     ruleset that covers only `v*.*.*` does not stop this.
  2. X holds a `.github/release-signers` listing their key, a matching `project()`
     version, and an unmodified `release.yml`.
  3. They push an annotated `vX.Y.Z` on X, SSH-signed with their own key.
  4. `tag-signature` reads the signer list from X, accepts the signature, and finds X is
     an ancestor of itself. The job reports "signed by a release signer and is on main".
  5. Only the `release` environment's reviewers, if configured, remain.
- **Evidence:** in a scratch repository holding both `refs/remotes/origin/main` and
  `refs/tags/origin/main`, `git show origin/main:<file>` returned the tag's file and
  `merge-base --is-ancestor` returned 0 (git 2.56.1).
- **Confirm on GitHub:** in a scratch repository, push a tag `origin/main` and print
  `git rev-parse origin/main` in the job.
- **Fix:**
  - Fetch the default branch into a private ref and use only that:
    `git fetch --no-tags origin "+refs/heads/${DEFAULT_BRANCH}:refs/trusted/default"`,
    then `refs/trusted/default` in both commands.
  - At minimum, use the full name `refs/remotes/origin/${DEFAULT_BRANCH}`.
  - Consider a tag ruleset that refuses any tag outside `v*.*.*`.
- **Done when:** a scratch-repository run with a hostile `origin/main` tag fails the job,
  and a genuine signed tag still passes.

### REL-3 · Medium · Verified (code); impact depends on GitHub settings: the signature gate lives in the workflow the tag author controls

- **Where:** `.github/workflows/release.yml:79-82` (trigger), `:114` (`tag-signature`),
  `:213` and `:329` (`needs:`), header `:57-74`. No CODEOWNERS file exists.
- **Defect:**
  - A tag push runs the `release.yml` of the tagged commit. The signature, ancestry and
    signer-list checks are enforced only by `needs: [..., tag-signature]` in that same
    file.
  - The Azure federated credential trusts `environment:release`, not a workflow or ref.
  - The header lists "a CODEOWNERS entry for .github/" as a control; the file does not
    exist. This is the open part of BLD-4.
- **Scenario:** anyone who can push a `v*.*.*` tag on a commit of their own removes the
  `tag-signature` job or its `needs:` in that commit. The signing jobs ask for the
  `release` environment exactly as a real release does. What actually limits signing is
  the environment's tag restriction and reviewers, and the tag ruleset.
- **Fix** (owner decision 1):
  - Durable: move both signing jobs, with the tag check inside them, into a reusable
    workflow called at a protected ref (`uses: <org>/<repo>/.github/workflows/sign.yml@main`).
    Make the Entra federated credential match the OIDC `job_workflow_ref` claim as well
    as the environment.
  - Interim: state in the header that reviewer approval is the real gate.
  - Either way: add `.github/CODEOWNERS` covering `.github/`, and require code-owner
    review on `main`.
- **Done when:** a tag on a commit whose `release.yml` drops `tag-signature` cannot
  obtain a signing token (scratch repository), and CODEOWNERS exists.

### REL-4 · Low · Verified: a signed tag object is not bound to the ref name it was pushed under

- **Where:** `.github/workflows/release.yml:151-169`.
- **Defect:** `git verify-tag` checks the signature over the tag object, not that its
  `tag <name>` line equals the ref it was pushed as.
- **Scenario:** a maintainer signs `v0.9.5-rc1` on a `main` commit whose `project()`
  version is 0.9.5. The `version` job refuses it, so nothing ships. Anyone who can push
  tags then pushes the same tag object as `refs/tags/v0.9.5`. Signature, ancestry and
  version all pass, and the candidate ships as 0.9.5. The same works to re-release a
  withdrawn tag.
- **Fix:** after the fetch, require
  `[ "$(git cat-file tag "$ref" | sed -n 's/^tag //p' | head -n1)" = "$TAG" ]`.
- **Test:** scratch repository: a signed `v1.0.0-rc1` object pushed as `v1.0.0` fails.

### REL-5 · Low · Reported, confirm on Windows: the MSI gate judges the cabinet by what `expand.exe` writes, not by the cabinet's directory

- **Where:** `scripts/Build-Msi.ps1:541-554`.
  ```powershell
  & "$env:SystemRoot\System32\expand.exe" $cabPath "-F:*" $extractDir | Out-Null
  $cabOk = @(Get-ChildItem -File -LiteralPath $extractDir).Count -eq $fileRows.Count
  ```
- **Defect:**
  - Two entries with the same name leave one file on disk. If `expand.exe` keeps the last
    and Windows Installer installs the first, the gate hashes the genuine DLL while the
    MSI installs the other. There is no `MsiFileHash` table, and `File.FileSize` is not
    enforced at install.
  - Entry names are not validated before extraction. If `expand.exe` honours `..\`, this
    is a file write inside the job that holds the signing token.
- **Attacker:** a compromised `msi` job, the adversary REL-1's job split was meant to
  contain. WiX itself is hash-pinned.
- **Confirm on Windows:** build a cabinet with a duplicate `HkdfGuardDllFile` entry
  (hostile first, genuine second), embed it, run `Build-Msi.ps1 -CheckExisting`, then
  install on the VM and hash the installed DLL.
- **Fix:** parse the cabinet header in-process before extracting. Require the entry count
  to equal the `File` row count, the names to be exactly the File keys, no duplicates,
  no path separators. Add this case to `scripts/Test-MsiGate.ps1`.

### REL info items (reported)

- **`Test-MsiGate.ps1` covers table rows only.** None of its 19 cases covers a cabinet
  that differs from the staged binaries, a replaced `Binary` stream, an added stream or
  storage, or a changed summary. The checks fail closed by construction, but a
  regression would not be caught. Add a case for each.
- **GPG and X.509 tag signatures are refused only because the runner has no keyring**
  (`release.yml:164-169`). Require the signature block to begin
  `-----BEGIN SSH SIGNATURE-----`, or set `gpg.program` and `gpg.x509.program` to
  `false`.
- **The WiX custom-action DLL is accepted on signer subject alone**
  (`Build-Msi.ps1:515-516`). Since WiX 5.0.2 is hash-pinned, pin the SHA-256 of
  `Wix4UtilCA_X64` and `_A64` too.
- **The local signed path is weaker than CI:**
  - `scripts/build-dist-signed.bat` does not set `HKDFGUARD_REQUIRE_SPECTRE_LIBS`.
  - The dynamic-CRT dependency check in `Build-Dist.ps1:251-253` only warns.
  - `Build-Msi.ps1 -Sign -SkipBuild` signs staged binaries that skipped the PE and seam
    checks, and runs WiX in the session holding the Azure sign-in.
- **`scripts/Test-Containers.ps1:47` defaults `-Version` to 0.9.1**; the project is
  0.9.4, so `Build-Msi.ps1` refuses it. Functional only.

---

## Group 2: KEY, Key-file read path and its audit

### KEY-9 · Low · Verified (missing check), confirm on Windows (exploit): the key-file read path does not refuse hard links

- **Where:** `src/key_file.cpp:1000-1012` (`ReadPayloadFile`). The CLI write path
  (`tools/hkdfguard_cli.cpp:2136`) and `src/delivery_setup.cpp:242` both refuse
  `nNumberOfLinks != 1`; this path never looks at it.
- **Defect:** a hard link is not a reparse point, and `GetFinalPathNameByHandle` reports
  the name the handle was opened by. So the walk, the short-name check and the roots
  check all pass for a link to a file elsewhere on the volume.
- **Scenario:**
  1. Under KEY-1's decision, every token carrying a deployer group, nested members
     included, keeps `FILE_ADD_FILE` in key folders (`key_file.cpp:399-402`).
  2. `hgnested` creates `C:\HkdfGuardKeys\app\app.key` as a hard link to a genuine but
     old key file elsewhere on the volume, such as a backup outside `KeyRootPaths`
     (the example SecurityAssumptions §15 gives).
  3. `hkdfguard_open_file` sees a trusted owner and protected DACL on the shared file
     and a name inside a root, and returns the old payload.
  4. Result: a `KeyRootPaths` bypass and a rollback by an account not trusted to write key
     files. It cannot replace an existing key file, only add a name where none exists.
- **Confirm on Windows:** the CLI's own comment says current Windows requires write
  access to the link target, which a `wrap`-written file does not grant. As `hgnested`,
  try `New-Item -ItemType HardLink`, and `NtSetInformationFile(FileLinkInformation)` on a
  read-only handle, against a `wrap`-written file, on each supported OS including
  Server 2016/2019. Fix regardless; the check costs nothing.
- **Fix:** throw `HKDFGUARD_ERR_FILE_UNTRUSTED` when `info.nNumberOfLinks != 1`, next to
  the reparse-point check. Update §15's "hard-link siblings" residual-risk note. Match
  Linux (`st_nlink`) or say why not.
- **Test:** in `test_aead_sessions` or `test_roundtrip`, an elevated case that hard-links
  a valid key file into a root and expects `FILE_UNTRUSTED` from `hkdfguard_open_file`
  and from a key-file session.

### KEY-10 · Low · Verified: `hkdfguard_open_file` writes no event for `FILE_UNTRUSTED` or `FILE_MALFORMED`

- **Where:** `src/hkdfguard.cpp:638-660`; compare `src/event_log.cpp:870-894`
  (`LogSessionKeyFileRefused`). `hkdfguard_open_secret_file` (`:695-700`) logs only
  `FILE_OUTSIDE_ROOTS`.
- **Defect:** the session path writes 2003 for `FILE_UNTRUSTED`, `FILE_MALFORMED` and
  `FILE_OUTSIDE_ROOTS`; the direct call logs only -37 and -40. The comment at `:610-615`
  shows this is deliberate.
- **Scenario:** someone replaces a key file or re-permissions a key folder. `open_file`
  correctly returns -39, but the one refusal that signals an attempted substitution
  reaches the event log only if the host application logs it.
- **Fix** (owner decision 2): route -39 and -38 through the same 2003 text the session
  path uses, with the quoted path, from both `open_file` and `open_secret_file`.

### KEY-11 · Low · Reported: an event with a long path is dropped whole, not truncated

- **Where:** `src/event_log.cpp:371-390` (`Write`; the `ReportEventW` result is
  ignored), inputs from `:631-657` and `src/hkdfguard.cpp:230-246`.
- **Defect:** `ReportEvent` documents a limit of 31,839 characters per string. The
  logged path is the caller's raw spelling (up to 32,767 UTF-16 units,
  `key_file.cpp:37`), and `QuotedPath` expands each C1 character to four.
- **Scenario:**
  - Whoever influences the path an application passes pads it
    (`C:\HkdfGuardKeys\a\..\a\..\...\plain.key`). The call returns -37 or -40 as normal,
    and event 2006 or 2003 is silently lost.
  - Separately, a long `KeyRootPaths` (up to 64 entries, `policy.cpp:841`) loses every
    outside-roots event, because all roots are appended.
- **Confirm on Windows:** call `open_file` on a 32-byte hex file through a
  32,000-character spelling and look for event 2006.
- **Fix:** cap each variable field (keep the tail of a path with a
  `[truncated, N chars]` marker) and cap the roots list, so the total stays under the
  limit.

### KEY info items (reported)

- **A reader can hide a plaintext key.** An account with read access holding an
  exclusive `LockFileEx` on a 33-96 byte text DEK makes `ReadFile` fail with
  `ERROR_LOCK_VIOLATION`; the detector returns false and the caller gets -35
  (`FILE_TOO_SHORT`) with no event 2006 (`key_file.cpp:651-665`, `:1060-1066`). Report a
  read failure in the small-file path as `FILE_IO`.
- **Possible omissions from the over-broad SID list** (`key_acl.cpp:70-109`):
  S-1-5-64-32 (Microsoft account authentication) and S-1-18-3 to S-1-18-6. Confirm with
  `whoami /groups` on a Microsoft-account and a Hello for Business logon before adding.
  Only `VerifyExistingKekDacl` depends on the list alone.
- **Event text is not escaped for bidi and zero-width characters** (`event_log.cpp:306-327`):
  U+202A-202E, U+2066-2069 and U+FEFF can make a path display misleadingly in Event
  Viewer. Escape them as C1 characters are.
- **Thread ID reuse in process hardening** (`process_hardening.cpp:260-286`): threads are
  opened by ID from a snapshot, so in a tiny window the restricted DACL could land on
  another same-user process's thread. `NtGetNextThread` on the own process avoids it.

---

## Group 3: DEL, Delivery store

### DEL-4 · Low · Verified (missing flag), confirm on Windows (hang): the KEY-3 oplock fix was not carried into the delivery store

- **Where:** `src/delivery_store.cpp:348-349` (`ReadKeyFile`), `:158` (`RemoveChild`),
  `:481` (`ReadState`), `:518` (`LockService`), and the rename over an existing `.dk` in
  `WriteReplacing` (`:144`). `src/key_file.cpp:979` is the only caller that passes
  `FILE_COMPLETE_IF_OPLOCKED`; `OpenRelative` (`src/no_follow_open.h:206-216`) only
  turns a pending oplock break into a sharing violation when it is passed.
- **Scenario:**
  1. `HkdfGuardDeployers` has read on `<key_dir>\<service>.dk` (`DeliveryDirSddl`,
     `src/delivery_setup.cpp:301`).
  2. A deployer opens `svc.dk`, takes a batch or level 1 oplock, and never acknowledges
     the break.
  3. An elevated administrator runs `delivery-key create`, `rotate`, `retire` or `show`.
     The key-management lock is taken (`src/delivery_host.cpp:163`), then `ReadKeyFile`
     blocks in `NtCreateFile` with no timeout. Every other administrator command then
     times out on `.lock`.
  4. `hkdfguard retire` also blocks, in `RemoveKeyFile`, after the KEK is already deleted.
- **Why it matters:** spec §5.3 and §5.4 promise a delivering account cannot hold key
  management against an administrator.
- **Confirm on Windows:** repeat the first review's KEY-3 test (24c) against
  `<key_dir>\svc.dk` while running `delivery-key show`.
- **Fix:** pass `FILE_COMPLETE_IF_OPLOCKED` on every delivery-store open and delete, and
  treat `ERROR_SHARING_VIOLATION` as a bounded retry then a refusal, as `key_file.cpp`
  does.

### DEL-5 · Low · Reported: an existing key-management `.lock` is not checked for who can read it

- **Where:** `src/delivery_store.cpp:414-428` (`LockKeyManagement`).
- **Defect:** the protected SYSTEM/Administrators descriptor applies only when this call
  creates the file. For an existing file, `CheckObjectTrust` looks at the owner and write
  rights only.
- **Scenario:** `.lock` is restored from a backup without ACLs, or copied, and inherits
  the directory's ACL, which gives deployers read. It still passes the trust check. A
  deployer opens it for read and holds an exclusive `LockFileEx`; every
  `delivery-key create`, `rotate` and `retire` fails after 30 seconds. Not reachable on a
  fresh install.
- **Fix:** after opening, require the descriptor to be exactly `KeyManagementLockSddl()`
  (`SecurityIs`), or reset it on the handle.

### DEL info items (reported)

- **DEL-6: the replay record is not made durable after the rename**
  (`delivery_store.cpp:138-150`). Spec §5.3 asks for "temporary file, fsync, rename,
  fsync of the directory". Call `FlushFileBuffers` on the same handle again after the
  rename.
- **DEL-7: a delivery opened but abandoned before `Commit()` leaves no audit record**
  (`delivery_host.cpp:563-583`; `hkdfguard_cli.cpp:4310`, `:4383`). A wrong
  `--fingerprint`, a failed write, or a kill (including after `protect --stdout` has
  printed the payload) leaves no 1015, 1017 or 2012. Event 2012 also says "nothing was
  unwrapped or written" for `ENVELOPE_AUTH_FAILED` and a bad block, which are raised
  after decapsulation. Have `PendingDelivery`'s destructor log "opened, not recorded"
  when uncommitted, and reword 2012 for refusals after step 8.
- **DEL-8: `SealSeed` keeps its key outside the protected mapping**
  (`delivery_host.cpp:384-387`): a stack `SecureBuffer` and a CNG heap key object, where
  `UnsealSeed` uses `Staging`. Pass the staging area in.
- **DEL-9: a nested deployer member leaves a lock that blocks the service**
  (`delivery_store.cpp:518-528`). Their first delivery creates `state\svc.lock` owned by
  them; it fails the trust check and stays, refusing every later delivery for that
  service until an administrator deletes it. Fails closed; delete a lock this call just
  created when it fails the trust check.

---

## Group 4: CLI, CLI hardening

### CLI-6 · Low · Verified: the key folder's lock file lets an untrusted nested member block every `wrap --force` and `rewrap`

- **Where:** `tools/hkdfguard_cli.cpp:2619-2649` (`KeyFolderLockSddl`), `:2651-2708`
  (`LockKeyFolder`), used at `:2737` and `:4710`.
- **Defect:**
  - `.hkdfguard.lock` grants `FR` to each deployer *group* SID. An exclusive `LockFileEx`
    needs only a read handle.
  - After KEY-1, a member of a group nested in a deployer group is untrusted, and
    SecurityAssumptions §16 says such a member can only "clutter the folder".
- **Scenario:** `hgnested` opens the lock for read and holds an exclusive lock, or opens
  it with share mode 0. Every `wrap --force` and `rewrap` in that folder fails for as
  long as they hold it. The admin guide's every-release command always passes `--force`
  (`docs/admin-guide.md:278-280`). Or, before the first deployment, they pre-create the
  lock under their own ownership or as a directory, which fails the trust check until an
  administrator deletes it. Availability only, the same class as KEY-3.
- **Also:** a lock first created by a non-admin deployer is owned by them; once they leave
  the group, it fails the trust check for everyone.
- **Confirm on Windows:** as `hgnested`, run
  `[IO.File]::Open("C:\HkdfGuardKeys\myapp\.hkdfguard.lock",'Open','Read','None')`, then
  `wrap --force` as `hgdeploy`.
- **Fix** (owner decision 3): grant the resolved direct-member SIDs instead of the group
  SIDs. Have an administrator pre-create the lock when preparing the folder. Document the
  residual risk in §16.

### CLI-7 · Low · Verified (missing hardening): `hkdfguard.exe` has none of the DLL's search hardening

- **Where:** `CMakeLists.txt:320-322` (`/DEPENDENTLOADFLAG:0x800` on the DLL only);
  `tools/CMakeLists.txt:67-90`; `wmain` at `tools/hkdfguard_cli.cpp:5915-5930`. No
  `SetDefaultDllDirectories` anywhere in `src/` or `tools/`.
- **Defect:** the exe's imports that are not KnownDLLs (ncrypt, bcrypt, netapi32, wer,
  HkdfGuard.dll) resolve from the application folder first. Any later bare-name
  `LoadLibrary` inside system components uses the legacy search order, which includes
  the current directory and `PATH`.
- **Scenario:** the tool runs elevated and as SYSTEM, often from a working folder others
  can write (the admin guide's examples use `C:\Temp`). A DLL Windows looks for and does
  not find in System32 would be loaded from there and run as the administrator. An
  installed copy in Program Files is safe for its static imports.
- **Confirm on Windows:** Process Monitor on elevated `hkdfguard.exe status`, `wrap` and
  `setup-delivery-dirs`, filtering for `NAME NOT FOUND` on `*.dll` outside System32. Fix
  regardless.
- **Fix:**
  - Link the exe with `/DEPENDENTLOADFLAG:0xA00` (application directory plus System32;
    `0x800` alone would stop it finding HkdfGuard.dll).
  - Call `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)` as the first statement
    of `wmain`.
  - Extend `Build-Dist.ps1`'s PE check (BLD-1) to the exe.

### CLI-8 · Low · Reported: `delivery-signer fingerprint` derives the trust anchor from an unauthenticated file

- **Where:** `tools/hkdfguard_cli.cpp:5708-5724` (`RunDeliverySigner`), via
  `ReadSignerPublicKey` (`:5694-5706`) and `ReadPublicFile` (`:4037-4045`), whose comment
  says the owner and DACL are not checked because a signature or pin authenticates the
  content.
- **Defect:** here the output *is* the pin, so nothing authenticates the input. The admin
  guide (`docs/admin-guide.md:589-595`) offers "its public key file" as an alternative
  to the fingerprint, with no instruction to compare.
- **Scenario:** the administrator keeps `signer.pub` in a folder a local user can write.
  The user swaps it; the administrator pastes the printed `reg add` and pins the
  attacker's ML-DSA key. The attacker seals a DEK of their choosing to the host's
  delivery key and substitutes it for an envelope a deployer is about to `wrap`.
- **Fix:** apply `RequireTrustedDekFile` to `--public-key`, or print a line telling the
  operator to compare the fingerprint with the pipeline's out-of-band value. Add the
  same instruction to the guide (see DOC-7).

### CLI info items (reported)

- **CLI-4's redaction covers positional arguments only.** `OpenInputFile`
  (`:3983-3992`) and the `got "<value>"` messages (`:903`, `:912`, `:1084`, `:1090`) echo
  flag values, so `--secret-file <the secret>` prints the secret to stderr and CI logs.
  Redact on not-found, or add a "this flag takes a path" hint without echoing.
- **`seal-dek --unsigned` can exit 1 with partial outputs** (`:5845-5855`). A failed later
  write leaves earlier files, and a rerun fails with "already exists"; two flags with the
  same path triggers it. Remove earlier outputs on failure, as `signer-key create` does
  (`RemoveCreatedFile`), and refuse duplicate output paths up front.
- **`rewrap`'s replacing rename is not retried** (`:4728-4732`); `wrap --force` retries
  four times (`:2820-2832`). A service reading the file at that instant makes `rewrap`
  fail and write event 2005. Reuse the retry loop.
- **`wrap`, `protect`, `retire` and the delivery parsers accept a flag value that starts
  with `-`** (`FlagValue` `:744-753`, `ParseWrapArgs` `:663-717`).
  `wrap -kf --force ...` targets a file named `--force` and drops the flag. Use
  `DecryptFlagValue`'s rule (`:949-961`) everywhere.

---

## Group 5: AEAD, Session refresh and identity

### AEAD-10 · Low · Verified: AEAD-3 is incomplete; a timed-out or hung refresh drops the age verdict and new deadlines

- **Where:** `src/aead_refresh.cpp:271-281`, `:309-312` (deadlines stored only when
  `!discard`), `:210-214` (`Tick` starts no attempt while `in_flight`), `:362-364` (R, F
  and I are stored as soon as the policy is read).
- **Defect:**
  - An attempt that returns after its deadline is discarded, and with it the new age
    deadlines and `outcome.expired`.
  - An attempt that never returns never reaches `FinishAttempt`, so the policy is never
    read again for that session.
  - Spec §17.4 says deadlines are stored "after every refresh attempt that read the
    policy whatever the attempt's outcome", and that a DEK past max age ends the session
    "whether or not the provider answered".
- **Scenario:** a fail-open host (`SessionMaxRefreshFailures=0`,
  `SessionAllowFailOpen=1`) whose TPM or KSP call hangs or takes longer than R. The
  administrator tightens `PayloadMaxAgeSeconds` or `PayloadEncryptMaxAgeSeconds`; the
  session keeps using the over-age DEK while it is not idle. With a hung attempt, no
  later policy change reaches the session, including switching fail-open off. With F > 0
  the timeouts suspend the session within R×(F+1), so only fail-open is exposed.
- **Test:** `RefreshInjection::Hang` with `hang_ms` > R, F = 0, then tighten the age
  policy: encrypt must fail after the next tick. It returns OK today.
- **Fix:**
  - Store the deadlines in `RunAttempt` straight after `LoadPayloadAgePolicy`, as R, F
    and I already are, and check them there.
  - Honour `outcome.expired` for a timed-out attempt (end the session).
  - Consider a policy-only re-read when a tick counts a timeout.

### AEAD-11 · Low · Reported, confirm on Windows: "can act" is read from the token, not the thread's effective impersonation level

- **Where:** `src/aead_identity.cpp:197-211` (`CanAct`), used at `:336` on the cache-hit
  path.
- **Defect:** `raw` is the `GetCurrentThreadEffectiveToken()` pseudo-handle. With
  dynamic context tracking, the kernel may attach the client's primary token to the
  thread and keep the impersonation level on the thread. The queries would then report
  `TokenPrimary`, and `CanAct` returns true at identification level.
- **Scenario:** a named-pipe client connects with
  `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION | SECURITY_CONTEXT_TRACKING`. A warm
  session already exists for the same user and logon session. The identification-level
  call computes the same identity and uses that session, which spec §5.1 and
  SecurityAssumptions §18.4 say cannot happen. The miss path is safe: `OpenThreadToken`
  copies at the thread's level and `DuplicateForRefresh` refuses it. The gain is only
  bypassing the client's own identification-only restriction.
- **Why untested:** existing tests use `DuplicateTokenEx(..., SecurityIdentification)`
  copies, where the level is in the token.
- **Confirm on Windows:** in a pipe server, `ImpersonateNamedPipeClient` for such a
  client, then query `TokenType`, `TokenImpersonationLevel` and `TokenStatistics`
  through the pseudo-handle, and compare `ReadCallerIdentity()` with the same client at
  impersonation level. Close the finding if the pseudo-handle reports the
  identification level.
- **Fix if confirmed:** when the thread is impersonating, take the level from a real
  `OpenThreadToken` handle, and add the pipe case to the tests.

### AEAD info items (reported)

- **Identity is read before the open** (`aead.cpp:232`, then `aead_cache.cpp:194-195`,
  `:261`). Another thread's `AdjustTokenGroups` or `AdjustTokenPrivileges` on the shared
  process token in between caches a session under state S0 that was revealed and is
  refreshed under S1. After `DuplicateForRefresh`, recompute the digest from the
  duplicate (or re-read `ModifiedId`) and retry or fail if it differs.
- **The nonce is generated in the caller's `out` buffer** (`aead.cpp:626-632`), and CNG
  reads it from there. Two threads encrypting into the same `out` (a caller bug) can
  reuse a nonce, which the budget counts as two. Generate it in a stack array and copy
  it out.
- **Session limits are process-wide across identities** (`aead_cache.cpp:224-229`). In an
  impersonating service, one authorised client can hold every slot, and each network
  logon is a new identity. See owner decision 4.
- **`TokenMandatoryPolicy` is not in the identity digest** (`aead_identity.cpp:123-191`)
  and is not in §18.4's "outside the identity" list. Add it to one or the other.
- **Decrypt has no upper bound on `value_len`** (`aead.cpp:697`): it allocates and zeroes
  up to about 1.6 GB before the session lookup. Failure is handled; consider a bound.
- **The per-call `key_bytes` copy of a payload is freed unwiped** (`aead.cpp:237`),
  unlike the stored copies fixed under AEAD-7. Not secret; wipe for consistency.

---

## Group 6: KEK, KEK provisioning

### KEK-9 · Low · Verified (code), confirm on Windows (transient statuses): KEK-8 is incomplete at the provider-open step

- **Where:**
  - Version 2: `src/kek_v2.cpp:129-132` (`OpenProvider`), consumed at `:713-732`
    (`CreateV2Kek`), `:756-765` (`OpenV2KekForWrap`), `:674-681` (`V2KekExists`).
  - Version 1: `src/kek_store.cpp:191-196` (`ThrowProviderOpenFailure`) and `:262-270`
    (`OpenStorageProvider` discards the status), consumed at `:1102-1148`,
    `:1192-1223`, `:962-993`.
- **Defect:** KEK-8 limited the `PreferTpm` creation fallback to `IsNoUsableTpmStatus`
  (`src/tpm_status.h`) at create, set-property, ACL and finalize. Any
  `NCryptOpenStorageProvider` failure on the PCP still throws a "TPM unusable" error,
  whatever the status. The KEK-8 test uses `NTE_DEVICE_NOT_READY` at finalize as a status
  that must not fall back; the same status at open does.
- **Scenario** (`PreferTpm`, a TPM KEK already exists): an elevated provisioning step
  calls `hkdfguard_create_kek` while the PCP open fails transiently (early boot, TBS
  starting). A permanent software KEK is created beside the TPM KEK, and later wraps
  during another transient open failure silently use it. This is the split service
  SecurityAssumptions §7 says cannot happen. No unprivileged trigger is known.
- **Confirm on Windows:** on the vTPM VM, log the status of
  `NCryptOpenStorageProvider(MS_PLATFORM_CRYPTO_PROVIDER)` with TBS stopped and while it
  starts.
- **Fix:** keep the open status in version 1. Treat an open failure as "no usable TPM"
  only for `IsNoUsableTpmStatus` plus the "provider not registered" codes seen on a host
  without a TPM; everything else is `PROVIDER_ERROR`, in create, wrap and exists. Add a
  test-seam case: open fails with `NTE_DEVICE_NOT_READY`, create must not fall back.

### KEK-10 · Low · Reported, needs a misbehaving provider: an all-zero PRF or ECDH result is accepted

- **Where:** `src/kek_v2.cpp:268-280` (`TpmPrf`), `:241-261` (`KspDerive`), `:292-301`
  (`FingerprintOn`); `src/ecdh_hkdf.cpp:136-145` (`ExtractRawSecretFromNCrypt`).
  Destinations are pre-zeroed (`src/wrap_core.cpp:88`, `src/reveal_core.cpp:202`).
- **Defect:** provider output is trusted on status and length alone. The `TpmPrf` comment
  and §17 record that the PCP "reports success and 32 bytes without writing the result"
  with a short buffer (AMD fTPM). If any firmware does that at 32 bytes:
  - version 2: `K_wrap` and the fingerprint are all zeros;
  - version 1: Z is zero, so `K_wrap` is computable from the payload.
  Wrap and unwrap agree and every round-trip test passes. The software KSP has a
  known-answer test; the TPM path has none.
- **Scenario:** no attacker action; on such a host anyone who can read a key file
  decrypts its DEK offline.
- **Test:** point `SetTestV2KekOpener` at a `V2Kek` whose `LabeledKey` and `Fingerprint`
  write nothing; wrap and unwrap must fail.
- **Fix:**
  - Reject an all-zero output in `TpmPrf`, `KspDerive` and `ExtractRawSecretFromNCrypt`
    with `CRYPTO_ERROR`.
  - In `CreateKekOn`'s verify and each `V2Kek` constructor, compute the PRF over two
    different blocks and require the outputs to be non-zero and to differ.

### KEK info items (reported)

- **An existing KEK is accepted on a shape check that admits extra specific principals,
  and the owner is not checked** (`kek_store.cpp:719-737`, `kek_v2.cpp:433-446`,
  `:462-468`). Exploitable only if a non-administrator can finalise a machine key on the
  PCP, which §5 verifies as `NTE_PERM` for the Software KSP only. Add the PCP case to
  `tests/v2_provider_probe.cpp`; longer term, KEK-3's allow-list shape.
- **Wrap-side audit events hash the caller's `out` buffer after writing it**
  (`hkdfguard.cpp:182-183`, `:222-223`, `:926`), and `Audit` (`:115-124`) re-reads the
  caller's `service`. ABI-2 was fixed for unwrap only. Serialise into a local array, hash
  that, then copy out.
- **Secret hygiene is uneven between wrap and reveal:**
  - wrap's AES key object is CNG-allocated on the heap (`aes_gcm.cpp:148`);
  - the generated DEK sits on the ordinary stack (`hkdfguard.cpp:372`), while
    `RewrapCore` uses `SecurePages`;
  - `WithStackScrubbed` is used only in delivery.
  Add a staging overload of `AesGcmEncrypt` and run wrap, generate and unwrap through
  `WithStackScrubbed`.
- **Small inconsistencies:** `hkdfguard_rewrap_dek` checks overlap with an unvalidated
  `payload_len` (`hkdfguard.cpp:890-896`), returning `INVALID_ARGUMENT` instead of
  `PAYLOAD_MALFORMED`; `kek_v2.cpp:435-440` runs `VerifyExistingKeyAcl` twice;
  `wire_format.h:175-176` and `wire_format.cpp:122-125,176` still say parsed pointers
  alias the caller's buffer.

---

## Group 7: DOC, Documentation corrections

| ID | Where | Correction |
|---|---|---|
| DOC-6 | `include/hkdfguard.h:687-692`, `src/policy.h:143-146` | Still say a key file or folder may be owned by "a deployer group or a direct member of one". The code refuses a group owner (`key_file.cpp:316-322`). |
| DOC-7 | `docs/admin-guide.md:589-595` | Remove `/f` from the `reg add ... PinnedSigners` example (it replaces the whole list; the CLI omits it deliberately, `hkdfguard_cli.cpp:5716-5718`). Tell the operator to compare the printed fingerprint with the pipeline's out-of-band value (CLI-8). |
| DOC-8 | `include/hkdfguard.h:826-828`, SecurityAssumptions §14 | In default hardening mode, later threads being "redirectable" means code execution in the process, so memory is exposed through them. Strict mode closes this. Reword. |
| DOC-9 | `docs/agents/security-review-2026-12-remediation.md` (F7 entry) | Calls the lower-provider warning 1017; the code uses 1018 for it and 1017 for "secret wrapped from sealed" (`event_log.cpp:96`, `:140-144`). Record 1018 as taken in the Linux event table. |
| DOC-10 | `.github/workflows/release.yml:57-74` | The header names a CODEOWNERS control that doesn't exist, and calls `tag-signature` the gate. Update with REL-3. |
| DOC-11 | SecurityAssumptions §15, §16 | After KEY-9, remove or revise the "hard-link siblings" residual risk. After CLI-6 and DEL-9, state what a nested deployer member can still do with lock files. |

---

## Status of the first review's findings

| ID | Status |
|---|---|
| INST-1 (both fixes), INST-2, INST-3, REL-1 | Fixed |
| BLD-1, BLD-2, BLD-3 | Fixed |
| BLD-4 | Partial: signer pin done; tag check has REL-2 to REL-4; no CODEOWNERS (REL-3) |
| DEL-1, DEL-2 | Fixed (DEL-3 needed no code) |
| AEAD-1, AEAD-2, AEAD-4 to AEAD-8 | Fixed (AEAD-9 optional, not done) |
| AEAD-3 | Partial: see AEAD-10 |
| ABI-1 to ABI-5 | Fixed (ABI-2 for unwrap only; wrap-side analogue in KEK info items) |
| KEK-1 to KEK-7 | Fixed |
| KEK-8 | Partial: see KEK-9 |
| KEY-1 to KEY-8, `KeyRootPaths` | Implemented (KEY-9 is the one way round the roots) |
| CLI-1 to CLI-5 | Fixed (CLI-4 for positional arguments only; see CLI info items) |

## Checked and found sound

Do not spend time re-auditing these unless a fix touches them. This adds to the first
brief's list, which still holds.

- **C ABI:** null, negative and capacity checks before use; `*out_len` read once; `out`
  zeroed on every failure; no exception crosses the ABI.
- **Key derivation separation:** DEK, secret-by-name, delivery-seed and fingerprint
  labels cannot collide, in either payload version.
- **Key-file trust:** handle-relative walk, ACL evaluation (inherit-only, callback,
  object and unknown ACE types, OWNER RIGHTS, CREATOR OWNER), drive and device path
  refusals, removable-volume refusal, `KeyRootPaths` parsing and enforcement.
- **Delivery and sealed secrets:** order (signature verified before any secret work),
  full signature coverage, DEK and sealed-secret separation by magic, label and length
  range, ML-KEM key consistency check, parsers, replay invariant, file names.
- **AEAD sessions:** nonce budget, base64 strictness, buffer handling, session lifetime
  and lock order, refresher timer, cache key completeness, the identity code from
  `52955f3` apart from AEAD-11, key memory in guarded locked pages.
- **CLI:** no secret from argv or the environment; no process spawning or `LoadLibrary`;
  every file created handle-relative with its DACL at creation; exit codes.
- **Installer:** per-machine, private directory ids, deferred no-impersonate custom
  actions with fully qualified paths and no public properties.
- **Workflows:** no `pull_request_target`, `workflow_run` or `issue_comment`; least
  privilege; untrusted values only through `env:`; all action pins match upstream tags;
  no caches in the build or release path; fuzz corpus split by trust.
- **CMake:** hardening flags on both shipped targets; test-seam define only in tests; no
  downloads at configure time.
