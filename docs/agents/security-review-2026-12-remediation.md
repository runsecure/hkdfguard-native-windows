# Remediation brief: December 2026 security review of hkdfguard-native-windows

This brief is for the engineer or agent fixing the findings on a real Windows machine.
It assumes you have this repository checked out (branch `feature/NativeDecrypt` or
later). It does not assume you saw the review.

The review was a **source-only audit run on Linux**: nothing was built or run. Every
statement about Windows runtime behaviour below is reasoned from the code and API
knowledge. Some findings are marked as needing confirmation on Windows; confirm those
before fixing, and downgrade or close them if Windows behaves differently.

**Headline.** No way was found for an unprivileged local user to recover a DEK, forge a
payload, or get a substituted key file accepted. There is:

- one probable privilege escalation, in the installer (INST-1);
- two medium findings where the code lags the spec amendments of 2026-12-18 (DEL-1,
  AEAD-1);
- a set of low and info items.

## Ground rules

- **Specs.** `docs/specs/aead-sessions-v1.md` and `docs/specs/dek-delivery-v1.md` are
  byte-identical copies of the Linux repository's files. Never edit them here.
  - The working tree has **uncommitted amendments** to both, dated 2026-12-18 ("December
    2026 security review"). Those amendments are the target behaviour for DEL-1,
    AEAD-1, AEAD-2 and AEAD-3. Commit them before or with the code that implements them.
  - `docs/specs/dek-delivery-v1-windows.md` is Windows-owned and may be edited.
  - Never edit the test vectors to make a test pass.
- **Linux parity.** Where a fix changes an error code, check order or message,
  check how `hkdfguard-native-linux` behaves and match it, or say why not in the PR.
  Several comments in `src/hkdfguard.cpp` promise identical codes on both platforms.
- **Machine.** Use a disposable Hyper-V VM with a checkpoint for anything that installs
  the MSI, creates machine keys, creates groups or changes ACLs.
  `scripts/hardware-tests/Enable-HyperVTpm.ps1` gives the VM a vTPM. KEK-1 needs a TPM;
  KEK-3 and KEY-2 need a domain-joined machine.
- **Test accounts.** Create these on the VM (standard users, never administrators):

  | Account | Membership | Plays |
  |---|---|---|
  | `hgdeploy` | `HkdfGuardDeployers` | a deployer |
  | `hgapp` | `HkdfGuardUsers` | an application runner |
  | `hgnested` | reaches `HkdfGuardDeployers` only through a nested group | KEY-1's attacker |

- **Build and test** (elevated shell, as the README describes):
  - `scripts\Build-Test-Verify.ps1`: configure, build, `ctest`, end-to-end check.
  - `ctest --test-dir build -C Debug --output-on-failure`
  - `scripts\Build-Analysis.ps1`: clang-tidy and AddressSanitizer.
  - `scripts\Build-Msi.ps1`: the MSI and its content gate.
  - `tests\test_cli*.ps1` and `tests\test_roles.ps1`: CLI and role tests.
- **Every fix ships with a test** that fails before the fix and passes after, unless the
  finding says a test is impractical.
- **Status labels used below:**
  - *Verified*: the defect was confirmed by reading the code twice, independently.
  - *Reported*: one reviewer found it; re-read the code before acting.
  - *Confirm on Windows*: the defect depends on runtime behaviour that has not been observed.

## Groups and resolution order

| Order | Group | Highest severity | Why here |
|---|---|---|---|
| 1 | **INST**: Installer and release pipeline | High | The only privilege escalation. The MSI gate is already stale, so release packaging is blocked until this group is done anyway. |
| 2 | **DEL**: Delivery replay and secret hygiene | Medium | A DEK rollback (integrity). Small, self-contained, and the spec text is already written. |
| 3 | **AEAD**: Session spec amendments and lifecycle | Medium | Unbounded memory growth and wrong-key use. Larger change; the spec amendment describes the target. |
| 4 | **ABI**: Caller buffers at the core C ABI | Low | One "copy the input once" refactor. It changes `UnwrapCore`'s return type, which AEAD code consumes, so do it after AEAD to avoid editing the same call sites twice. |
| 5 | **KEK**: KEK lifecycle and key-ACL verification | Low | Correctness and availability of provisioning. Independent of the groups above. |
| 6 | **KEY**: Key-file trust model | Low | Needs owner decisions first (listed below). Raise them at the start of the work so answers are ready by the time you get here. |
| 7 | **CLI**: CLI robustness | Low | Operator-side robustness; no attacker gain except CLI-2. |
| 8 | **BLD**: Build hardening and repo hygiene | Low | Defence in depth. BLD-3 takes five minutes and can be done at any time. |
| 9 | **DOC**: Documentation corrections | Info | Last, because several depend on how earlier groups and decisions land. |

Groups 5, 7 and 8 do not depend on each other or on groups 1 to 4, and can be
worked in parallel by separate people.

### Owner decisions needed

Ask these before starting group 6. They are not engineering calls.

1. **KEY-1.** Should nested deployer membership be refused outright, or should group SIDs
   stop counting as trusted writers on key files?
2. **KEY-2.** Keep the stricter level-1 membership lookup, which contacts the domain
   controller, and correct the document? Or switch to level 0 as documented?
3. **KEY-5.** Refuse key files on removable and optical drives?
4. **KEK-8.** Restrict the creation-time `PreferTpm` fallback to an allow-list of
   "no TPM" statuses?
5. **INST-1.** Use the minimal fix now and the durable fix later, or go straight to the
   durable one?

### Decisions (2026-12-18)

| # | Decision |
|---|---|
| INST-1 | Both: ship the minimal fix (`icacls /L`) first, then the durable handle-based fix as a follow-up. |
| KEY-1 | (b): group SIDs stop counting as trusted writers on key files. A key file needs a protected DACL whose writers are SYSTEM, Administrators or its owner. Deployer groups stay trusted for folder create rights only. The admin-guide recipe deploys with `wrap` instead of copying. |
| KEY-2 | Keep the level-1 lookup and correct SecurityAssumptions §16 (DOC-3). Look up the fixed group as `<COMPUTERNAME>\HkdfGuardDeployers`, and consider a short membership cache. |
| KEY-5 | Refuse key files on `DRIVE_REMOVABLE` and `DRIVE_CDROM`, for reads and CLI writes. |
| KEK-8 | Fall back to software at creation only on an allow-list of "no usable TPM" statuses. Any other TPM error fails with `PROVIDER_ERROR`. |

Two further decisions cover the Linux remediation items this brief doesn't list
(`hkdfguard-native-linux/docs/specs/security-review-2026-12-remediation.md` F1, F7, F9).
The shared spec's §17.6 and §17.7 require them here too.

| Item | Decision |
|---|---|
| F7 | Event 1016 gains `old_provider` and is a Warning when it differs from `provider`. Also, one warning per process the first time a Software KSP payload is unwrapped or re-wrapped for a service that also has a TPM KEK. No new blocking policy. |
| `rewrap` ownership | The re-wrapped file is owned by the caller, as with `wrap`: the Windows equivalent of §17.6's owner and mode rules. With CLI-5, refuse an original with Deny ACEs, an extra ACE that isn't `wrap --group`'s read-only grant, or an over-broad principal. F1 (`--fingerprint`, no-op refusal) and F9 (1016 only after the file is replaced) apply as the shared spec says. |

The Windows details are in `docs/specs/aead-sessions-v1-windows.md`.

**Rewrap group status (2026-12-18):** done in code; the user still has to run the elevated
`aead_sessions` and `cli` tests.
- **F1:** `rewrap --fingerprint|-fp`.
  - A file already under the current KEK is left alone and writes no 1016. That exits 1,
    naming `--fingerprint`, or exits 0 when `--fingerprint` names that KEK.
  - A `--fingerprint` that isn't the current KEK exits 1, file untouched.
  - The new payload's KEK is checked against the one read beforehand.
  - Messages follow Linux's.
- **F9:**
  - `RewrapCore` no longer writes 1016. `hkdfguard_rewrap_dek` writes it at once (through
    `LogRewrap`), and the CLI writes it only after the rename.
  - Any failure after the re-wrap writes 2005 (`FILE_IO`), naming the quoted key file
    (`LogRewrapNotWritten`), as Linux's `PendingRewrap` drop does.
- **F7:**
  - 1016 carries `old_provider` and is a Warning when it differs from `provider`.
  - Under `PreferTpm`, `UnwrapCore` checks a Software KSP payload that opened against the
    TPM, after the transient secrets are wiped.
    - It uses `TpmKekExists` (version 1) or `V2TpmKekExists`.
    - Each service is probed once per process, for at most 256 services.
    - If the service has a TPM KEK, it writes the new Windows-only event 1017 (Warning),
      once per process.
  - Linux numbers its events after the Windows table, so 1017 needs to be recorded as
    taken there.
- **CLI-5:**
  - Before any provider call, `RequireWrapShapedAccess` requires the original's DACL to be
    exactly what `wrap` writes:
    - protected;
    - allow ACEs only, with no inheritance flags;
    - the file's owner with `FILE_GENERIC_READ | FILE_GENERIC_WRITE | DELETE`;
    - at most one `FILE_GENERIC_READ` reader that isn't over-broad.
  - The new file is owned by the caller (`KeyFileSecurity`). The folder trust check also
    moved before the provider call.
- **Tests:**
  - `test_aead_sessions` (unelevated):
    - the 2005 record;
    - the 1016 fields and Information severity through the C ABI.
  - `test_aead_sessions` (elevated):
    - `lower provider`, with a TPM: no 1017 under SoftwareOnly; under PreferTpm with a TPM
      KEK beside the software one, one 1017 for two unwraps;
    - a re-wrap to the TPM with a Warning 1016.
  - `test_cli.ps1`:
    - parse cases for `-fp`;
    - 13c, elevated: the no-op, `-fp` and a wrong fingerprint, plus four CLI-5 refusals (a
      Deny entry, an extra reader, wider rights, Everyone);
    - 13d, elevated, with a TPM: software to TPM through the CLI, with the 1016 Warning
      after the rename and 1017.
  - Not tested: the 2005 path in the CLI. Forcing a failed rename isn't practical, so the
    record's text is tested directly.
  - The 1016 and lower-provider checks call this binary's own `RewrapCore`, `LogRewrap`
    and `UnwrapCore`, not `HkdfGuard.dll`'s: the DLL's events bypass the capture seam and
    it ignores the policy override.

**Linux alignment (2026-12-18), against `hkdfguard-native-linux` `develop` at `b3f5cfc`
(was `c618b38`):**
- `docs/specs/aead-sessions-v1.md` copied from Linux (blob `da0d581`): §10 now names
  `FILE_OUTSIDE_ROOTS`. `dek-delivery-v1.md` and the vectors were already identical.
- **Key file roots** (Linux #74, `key_files.roots`), as the registry value
  `HKLM\Software\Policies\HkdfGuard\KeyRootPaths` (`REG_MULTI_SZ`):
  - Owner decision: enforced by default, as on Linux. Absent means
    `%SystemDrive%\HkdfGuardKeys` alone. Key files anywhere else need `KeyRootPaths`
    before upgrading. The installer doesn't create the default root (its ACL depends on
    the deployer groups); Linux's packages create theirs.
  - `HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS (-40)`; reserved range now -41..-63.
  - `KeyFileOutsideRoots` (`src/key_file.cpp`) on the walked chain, before the file is
    opened; folder trust first, then a missing file, as Linux orders them. Audited as
    2003 by `hkdfguard_open_file` (with the roots) and sessions. `wrap` and `rewrap`
    refuse after the folder checks, with Linux's message.
  - Tests: `test_aead_sessions` "key file roots" (the rule, the read, the audit);
    `test_cli.ps1` 7b2. Elevated runs pin `KeyRootPaths` and put it back
    (`tests/test_support.h`, `tests/KeyRootPaths.ps1`); unelevated runs need it set on
    the machine.
  - Spec: `aead-sessions-v1-windows.md` §6.5.
- **Fuzz cache poisoning** (Linux code scanning alert #39): `.github/workflows/fuzz.yml`
  drops the `ref` input, checks out `main` on a schedule and `github.sha` otherwise, and
  keeps `trusted` and `untrusted` corpora apart. Relies on `main` taking only reviewed
  pull requests.
- Not ported, Linux-only: `flock` `LOCK_UN`, Miri annotations, PKCS#11.

---

## Group 1: INST, Installer and release pipeline

### INST-1 · High · Verified in code, confirm on Windows: deployer can redirect the installer's SYSTEM `icacls` through a junction

- **Where:** `installer/hkdfguard-native-windows.wxs:174-187` (sequenced at `:192`). The
  same commands are printed for administrators by `src/delivery_store.cpp:84-90`
  (`HowToCreate`).
- **Defect:**
  - On every install, upgrade and repair, a deferred, non-impersonated (LocalSystem)
    custom action runs
    `icacls "[HkdfGuardRootDir]Delivery\state" /grant:r HkdfGuardDeployers:(OI)(CI)M` by path.
  - That ACE has no `(IO)`, so it also gives deployers Modify on the `state` folder
    itself. With that, a deployer can empty the folder (its files inherit Modify) and turn
    it into a mount point in place with `FSCTL_SET_REPARSE_POINT`, which needs no privilege.
  - `if not exist ...\state` is then satisfied through the junction, and `icacls`
    without `/L` follows it.
  - The library refuses a reparse-point `state` (`delivery_store.cpp:449`), so the
    junction sits dormant until the next upgrade or repair.
- **Impact:**
  - A deployer, who by the admin guide is not a local administrator, points `state` at
    `C:\Program Files\HkdfGuard\v1`.
  - The next upgrade or repair grants them Modify on the install directory.
  - They replace `HkdfGuard.dll` and get code execution in every service that loads it,
    and in the administrator's elevated `provision`. That compromises every KEK.
  - This contradicts the installer's own stated guarantee at `wxs:20-26`.
- **Confirm on Windows** (VM, checkpoint first):
  1. Build and install the MSI. Run
     `icacls "C:\Program Files\HkdfGuard\Delivery\state"` and confirm that
     `HkdfGuardDeployers` has `(OI)(CI)(M)` with no `(IO)`.
  2. Create `hgdeploy` and run `runas /user:hgdeploy powershell`.
  3. As `hgdeploy`, empty `state` if it has files, then convert it in place to a mount
     point targeting `C:\Program Files\HkdfGuard\v1`.
     - `mklink /J` will not work: it needs create rights in `Delivery`.
     - Use a tool that calls `DeviceIoControl(FSCTL_SET_REPARSE_POINT)` with
       `IO_REPARSE_TAG_MOUNT_POINT` on the existing directory. Either
       `CreateMountPoint.exe` from Google Project Zero's symboliclink-testing-tools, or a
       short C#/P/Invoke snippet.
     - Whether this step succeeds as `hgdeploy` is itself part of the confirmation.
  4. As administrator, run `msiexec /fa <path-to.msi> /qn` (repair).
  5. Run `icacls "C:\Program Files\HkdfGuard\v1"`. Then, as `hgdeploy`, try
     `copy nul "C:\Program Files\HkdfGuard\v1\probe.txt"`.
  - If the grant appears there, the finding is confirmed as High. If step 3 or step 4
    does not behave as described, record what happened, downgrade the finding, and still
    apply the minimal fix as defence in depth.
- **Fix, minimal (ship first):** add `/L` to the `icacls` call on `state`, so it acts on
  the link object rather than its target. Change both the `.wxs` and `HowToCreate`.
- **Fix, durable:**
  - Stop operating by path, as SYSTEM, on an object a deployer can write.
  - Recommended approach: have the custom action run a dedicated, argument-free
    subcommand of the installed `hkdfguard.exe`. That subcommand reuses
    `no_follow_open.h` to:
    - open `Delivery` and `state` by handle with `FILE_FLAG_OPEN_REPARSE_POINT`;
    - fail the install with a clear message if `state` is a reparse point;
    - set a complete, protected security descriptor with `SetSecurityInfo` on each handle.
  - The subcommand runs as SYSTEM. It must take no input a user controls: no arguments,
    environment variables or files outside Program Files.
  - Also stop granting deployers rights on the `state` folder object itself. Give them
    inherit-only rights for children, plus only the folder rights they need to create
    files. Check whether `FILE_ADD_FILE` alone is enough to set a reparse point on the
    folder; if it is, keep an administrator-owned sentinel file in `state`, since NTFS
    refuses a mount point on a non-empty directory.
  - An existing install may already carry a junction. The durable fix must detect it
    and fail loudly rather than repair through it. Document how to clean it up.
- **Test:** an installer test (or `tests/test_roles.ps1` extension) that runs the
  step-3 conversion as `hgdeploy`, repairs, and asserts that `v1`'s ACL is unchanged and
  the repair either fails or leaves the junction untouched.
- **Done when:** the repro no longer changes any ACL outside `Delivery`, and INST-2's gate
  pins the new command.
- **Status (2026-12-18):**
  - Minimal fix applied: `/L` is now on the `state` `icacls` in the `.wxs` and
    `HowToCreate`, and in the `dek-delivery-v1-windows.md` §7 listing.
  - Tests:
    - `Build-Msi.ps1` pins the command (INST-2). It failed on the old `.wxs`, and only
      on the missing `/L`.
    - `test_cli_delivery.ps1` (elevated part) checks the printed fix. It passed
      elevated on 2026-12-18.
  - Local observation, unelevated, Windows 11 26300:
    - `icacls <junction> /grant:r ...` *without* `/L` changed the junction's own DACL,
      not its target's.
    - A directory symbolic link could not be made unelevated, so the follow behaviour
      for symlinks was not checked. A deployer could not make one either.
    - So step 4 of the repro may not grant anything on `v1` even before the fix.
  - Still to do: the VM repro, as SYSTEM through an MSI repair, to decide whether to
    downgrade. The durable fix stays planned either way: the `(OI)(CI)M` on the
    `state` object itself is still wrong, and so is INST-3.
- **Status (2026-12-19):** durable fix applied. The owner reported the elevated
  `delivery` and `cli_delivery` runs and `Build-Msi.ps1` (which pins the new command)
  as completed.
  - The custom action now runs `"[#HkdfGuardCliFile]" setup-delivery-dirs`, a new
    subcommand of the installed `hkdfguard.exe` (`src/delivery_setup.h/.cpp`).
    - It takes no arguments. The directory comes from `DeliveryKeyDir`, else the Program
      Files known folder; only administrators can change either.
    - It walks to the directory with `OpenFolderChain` and applies the library's
      KEK-administrators check to every folder above it.
    - It opens `Delivery` and `state` with `OpenRelative` (`FILE_OPEN_REPARSE_POINT`) and
      refuses either if it is a reparse point, saying how to clean up. The message is in
      the admin guide's Upgrade and Troubleshooting sections.
    - It sets owner `BA` and a complete protected DACL with `SetKernelObjectSecurity` on
      each handle. `SetSecurityInfo` would propagate by name into the folder.
      Each folder is opened once with `WRITE_OWNER | WRITE_DAC`. If its DACL refuses
      that, it is opened again with `FILE_OPEN_FOR_BACKUP_INTENT`, with
      `SeBackupPrivilege` and `SeRestorePrivilege` enabled.
      Two earlier approaches failed when run elevated:
      - `ReOpenFile` was refused.
      - Taking ownership through a `WRITE_OWNER`-only handle was refused, because the open
        always adds `SYNCHRONIZE`, which a DACL with no Administrators entry doesn't
        grant.
  - Deployers on `state` now get `0x1200ab` on the folder only. That is list, add file,
    read EA, traverse, read attributes, read control and synchronize. They also get
    Modify `(OI)(IO)` on files.
  - **`FILE_ADD_FILE` alone does allow a mount point.** Checked here, unelevated, on
    Windows 11 26300: a handle with only `FILE_WRITE_DATA` (or only
    `FILE_WRITE_ATTRIBUTES`) set `IO_REPARSE_TAG_MOUNT_POINT` on an empty folder.
    - On a non-empty folder it failed with `ERROR_DIR_NOT_EMPTY` (145).
    - So `state` always holds `.sentinel`, owned by `BA`, with `D:P(A;;FA;;;SY)(A;;FA;;;BA)`.
    - A sentinel that is present but not exactly that (or is a folder, a link or a hard
      link) fails setup rather than being adopted.
  - `HowToCreate` now names `setup-delivery-dirs` instead of printing `icacls` commands.
  - Linux parity: not applicable. Its postinst `chown`s and `chmod`s only directories
    that are still dpkg's `root:root 0755`. Deployers can't write `delivery/`, so they
    can't replace `state`, and Linux has no in-place conversion of a folder to a link.
  - Tests:
    - `test_delivery` section 6. Unelevated: the descriptors grant deployers nothing
      that could redirect, which fails on the old `(OI)(CI)M`, and setup is refused with
      nothing created. Elevated: exact descriptors; a `FILE_WRITE_DATA` handle can't
      mount `state`; a repair resets an added ACE, an inherited DACL and another owner,
      while a file inside keeps its descriptor; a foreign sentinel is refused; a junction
      as `state`, as `Delivery` or above it is refused, with the target's descriptor
      unchanged.
    - `test_cli_delivery.ps1`: an argument is a usage error. Elevated, the same flow
      end to end through `hkdfguard.exe`, using `mklink /J`.
  - Not covered: a test as a real deployer account (the brief's `test_roles.ps1`
    idea). The MSI repair as SYSTEM is left to the VM repro.

### INST-2 · Low · Verified: the MSI content gate is stale and does not cover the delivery custom action

- **Where:** `scripts/Build-Msi.ps1:283-287` (type assertion) and `:302-308`
  ("runs exactly the four expected custom actions").
- **Defect:** commit e4695b7 added `SetCreateHkdfGuardDeliveryDirs` and
  `CreateHkdfGuardDeliveryDirs` to the `.wxs`, which now has six custom-action rows. The
  gate still expects four. It should now fail the build, which fails closed, but the new
  SYSTEM action has never passed review by the gate.
- **Confirm on Windows:** run `scripts\Build-Msi.ps1`. It should fail at "runs exactly
  the four expected custom actions".
- **Fix:**
  - Add the two rows with their exact `Type` and command, after INST-1 has changed the
    command.
  - Add `CreateHkdfGuardDeliveryDirs` to the deferred, non-impersonated, checked
    type-assertion loop.
  - Update the message text.
  - Do not paste whatever the MSI currently contains into the expected list without
    reviewing it against INST-1.
- **Done when:** `Build-Msi.ps1` passes with the INST-1 command pinned.
- **Status (2026-12-18):** done.
  - The gate lists the two delivery rows with the INST-1 minimal command, checks
    `CreateHkdfGuardDeliveryDirs` is deferred, non-impersonated and checked, and prints
    any unexpected or missing row.
  - `Build-Msi.ps1` (unsigned, x64) passes.
  - The durable INST-1 fix changes the command, and must update this list.
  - 2026-12-19: updated for the durable fix. The pinned row is now
    `SetCreateHkdfGuardDeliveryDirs|51|CreateHkdfGuardDeliveryDirs|"[#HkdfGuardCliFile]" setup-delivery-dirs`.
    Rerun `Build-Msi.ps1` to confirm.
  - 2026-12-28: the gate now pins every row of every table but `_Validation`, not only
    the custom actions (R-2 in the 27 December review: added `Registry` rows and a
    redirected component passed). `scripts/Test-MsiGate.ps1` checks that it refuses
    tampered copies, and runs in `ci.yml`.

### INST-3 · Info · Reported: a repair does not fully reset the Delivery ACLs

- **Where:** `wxs:176`; `docs/admin-guide.md:127` ("A repair resets these permissions").
- **Defect:** `icacls /inheritance:r /grant:r` replaces only the named principals' ACEs.
  Other explicit ACEs, and the owner, survive a repair. `scripts/Build-Test-Verify.ps1`
  avoids `icacls` for this reason.
- **Fix:** INST-1's durable fix, which sets the whole descriptor, resolves this.
  Otherwise correct the admin-guide sentence (DOC-4).
- **Status (2026-12-19):** resolved by INST-1's durable fix. Each folder's owner and
  DACL are set whole. The files inside are deliberately left alone, and the library
  checks each when it opens it. `test_delivery` section 6 checks both.

### REL-1 · Low · Reported: WiX runs unverified inside the signing job, and the MSI is signed before its contents are checked

- **Where:** `.github/workflows/release.yml:127-132` (`azure/login`) and `:191-201`;
  `scripts/Build-Msi.ps1:159-161` (tool restore), `:179-182` (sign), `:184` onwards
  (verify); `dotnet-tools.json`.
- **Defect:**
  - `wix` and `WixToolset.Util.wixext` are pinned by version only, with no hash.
  - They execute after the OIDC login, in a job holding `id-token: write` and
    `attestations: write`.
  - The MSI is signed with the production identity before the content gate runs.
  - nuget.org versions are immutable, which is why this is only low.
- **Fix:**
  - Move the verification step (5) before signing (step 4) in `Build-Msi.ps1`.
  - Hash-pin both packages, as is already done for `Microsoft.ArtifactSigning.Client`.
  - Better still, split the work into three jobs: build and verify the MSI with no
    credentials, then sign the binaries and the MSI in jobs that run no third-party tools.
- **Done when:** no third-party build tool runs in a job that holds signing credentials,
  and nothing is signed before the gate passes.
- **Status (2026-12-18):** done in code; the first tagged release will be the first run.
  - `Build-Msi.ps1`:
    - The content gate runs before the MSI is signed. An MSI that fails is not signed.
    - The gate also extracts the embedded cabinet and requires each file to be byte for
      byte the staged binary. Without this, a WiX that had been tampered with, in a job
      without credentials, could put other files into an MSI the signing job then signs.
    - WiX and `WixToolset.Util.wixext` 5.0.2 are pinned by SHA-256. The SHA-512 of each
      was checked against nuget.org's catalog. The packages are cached in
      `%LOCALAPPDATA%\HkdfGuard\wix`, re-hashed on every run, and run from a fresh
      extraction. `dotnet-tools.json` and `wix extension add` are gone, so the NuGet and
      `.wix` caches are no longer trusted.
    - New switches:
      - `-RequireSignedBinaries`: package only binaries that are already signed, and
        sign nothing.
      - `-CheckExisting`: run the gate on an MSI already built.
      - `-SignExisting -Sign`: the gate, then signing, with no WiX.
  - `release.yml`:
    - The jobs are now `version`, `sign-binaries`, `msi` (no credentials, the only job
      that runs WiX), `sign-msi` (re-checks with `-SignExisting`, then signs and attests)
      and `publish`.
    - The pinned plugin step moved to `.github/actions/artifact-signing-plugin`, which
      both signing jobs share.
  - Tested locally: unsigned x64 builds, checks and refusals, plus three cases that must
    fail and did:
    - a staged binary that differs from the one in the MSI;
    - a tampered cached package;
    - unsigned binaries under `-RequireSignedBinaries`.
  - Not tested here: the workflow itself, and `-Sign` (needs Azure).
  - Operational: if the `release` environment requires a reviewer, a release now asks for
    approval twice.

---

## Group 2: DEL, Delivery replay and secret hygiene

### DEL-1 · Medium · Verified: the replay check does not implement amended §5.3, so an older envelope can roll back a newer DEK

- **Where:** `src/delivery_format.cpp:374-403` (`AcceptEnvelope`), called from
  `src/delivery_host.cpp:296-330` (`CheckReplay`). Also the comment at
  `src/delivery_format.h:246-250` and the test at `tests/test_delivery.cpp:572`.
- **Defect:**
  - Amended §5.3 adds a third rule: refuse an envelope whose `created_at` is earlier
    than the latest `created_at` in `entries` (equal is allowed). The code checks only
    the envelope ID and the floor.
  - SecurityAssumptions §19 already claims the stronger rule ("newer than every envelope
    already accepted").
- **Scenario** (sender's clock ahead of the host's, within the skew S, default 300 s):
  1. The pipeline seals E_old (DEK1, `created_at` = 1200), then E_new (DEK2,
     `created_at` = 1300).
  2. E_old is withheld in the delivery channel.
  3. The host, at now = 1100, accepts E_new. The floor becomes min(1300, 1100) = 1100.
  4. E_old is then presented: 1200 ≥ 1100 and its ID is unknown, so it is accepted and
     `wrap --force` restores the retired DEK1.
  - Attacker: anyone who can hold back and reorder envelopes in the delivery channel.
    They do not need to be a deployer.
- **Confirm on Windows:** write the new unit test first in `tests/test_delivery.cpp`,
  using the existing clock seam, with exactly the sequence above. It must fail on the
  current code.
- **Fix:**
  - In `AcceptEnvelope`, refuse when `created_at < max(entries[].created_at)`. Add a new
    `ReplayRefusal` value, mapped to `ENVELOPE_REPLAYED`.
  - In `CheckReplay`, give the message the amended spec requires: it names the time
    deliveries resume, which is the newest accepted `created_at`.
  - Update the header comment and the test at `:572`.
  - Add every replay case the amended §12.3 test list names:
    - an envelope dated above the floor but before a fast-clock envelope accepted
      earlier;
    - a correctly dated envelope that is refused until the clock passes the newer one,
      then accepted.
  - Match Linux's reason text.
- **Done when:** the scenario test passes, the §12.3 replay tests exist and pass, and
  `tests\test_cli_delivery.ps1` still passes.
- **Status (2026-12-18):** done.
  - `AcceptEnvelope` adds `ReplayRefusal::BeforeANewerOne`: `created_at` earlier than any
    entry's is refused, equal is allowed, and it maps to `ENVELOPE_REPLAYED`.
  - `CheckReplay`'s message matches Linux's text and names the newest `created_at`, when
    deliveries resume.
  - Tests in `test_delivery.cpp`:
    - The scenario, with E_old at 1200 and E_new at 1300 accepted at now = 1100.
    - The §12.3 cases: above the floor but before a fast-clock envelope; a correctly
      dated envelope refused until the clock reaches the fast one, then accepted; equal
      times accepted.
    - A host-level check of the code and the message.
  - Before the rule existed, five of these checks failed, including the host flow
    accepting E_old (`got 0`).
  - The fuzz target gains two invariants: no accepted envelope is older than one
    remembered, and the accepted one is the newest. A 90 s run made 460k executions and
    found nothing.
  - `SecurityAssumptions.md` and the admin guide's `ENVELOPE_REPLAYED` row now state the
    rule precisely.

### DEL-2 · Low · Verified: the stack scrub is skipped on every failure path

- **Where:** `src/delivery_host.cpp:689` (`ScrubStack()` after the secrets block,
  `:646-688`), also `:195`; `src/delivery_seal.cpp:155, 178, 218, 227`.
- **Defect:**
  - `ScrubStack()` is a plain statement after the block, so any exception inside the
    block bypasses it. That includes `ENVELOPE_AUTH_FAILED`, the seed-mismatch
    `FILE_MALFORMED`, and a `WrapPayload` failure after the DEK was decrypted.
  - Residue CNG left on the stack then remains until the process exits. This
    contradicts the Windows spec §4: the stack is overwritten "after each call that
    handled a seed, shared secret, K, DEK or signing key".
- **Fix:** run the scrub from a scope guard (a small RAII type whose destructor calls
  `ScrubStack()`), placed so that it runs after the `SecretMapping` is destroyed. Apply
  it at every listed call site.
- **Test:** impractical to observe directly. Review, then run the delivery tests and the
  delivery fuzz target.
- **Status (2026-12-18):** done.
  - `src/stack_scrub.h` holds the one `ScrubStack`, plus `WithStackScrubbed(f)`, which now
    covers all six secret blocks: `Generate`, step 8, and the four in `delivery_seal.cpp`.
  - Not the suggested RAII guard. On x64 MSVC, unwinding destructors run below the
    throwing frames, which stay in place until the catch ends. So the helper catches,
    lets the catch end, scrubs from its own frame, then rethrows.
  - The delivery and CLI tests pass in the debug and fuzz trees, including
    `fuzz_delivery_formats`.
  - The Windows spec §4 says the scrub also runs on failure.

### DEL-3 · Note · Verified: commit af68002 changed the `.dk` format in place

- **Where:** `src/delivery_format.h:195-198`, `src/delivery_format.cpp:297-300`.
- **Detail:** the wrapped seed grew from 164 to 172 bytes, so earlier `.dk` files are
  refused as `FILE_MALFORMED`. No release tag contains af68002 (latest is v0.9.2), so
  only development and test `.dk` files are affected.
- **Action:** none in code. Before the release that includes delivery, make sure no test
  host keeps an old `.dk` file, and mention the change in the release notes if a preview
  build ever shipped one.
- **Status (2026-12-18):** nothing to change in code. It's a release checklist item.

---

## Group 3: AEAD, Session spec amendments and lifecycle

Read the amended `docs/specs/aead-sessions-v1.md` §5.1, §8, §16.9 and §17.4 (see
`git diff`) before starting; they are the target behaviour. AEAD-2 and AEAD-5 both
change how the session cache key is built, so do them together.

### AEAD-1 · Medium · Verified: budget registry entries are created at every open and never removed

- **Where:** `src/aead_keys.cpp:93-107` (`BudgetFor`), called from
  `src/aead.cpp:439-440`. The stale contract is in `src/aead_keys.h:32-34`.
- **Defect:**
  - Every successful reveal creates two `Budget` entries per distinct DEK. That
    includes decrypt-only sessions, and opens that then fail `EnforceMaxAge`.
  - Nothing ever erases from `Budgets()`.
  - Amended §8 and §16.9: an entry is created at a session's first encryption, and
    removed at session end if no live session holds it and its count is below the keep
    threshold given in §8.
- **Impact:** a service that uses one wrapped DEK per object or tenant, as ADR-0005
  intends, grows memory for the life of the process; any key-use principal can drive
  this deliberately. Nonce safety is not affected.
- **Confirm on Windows:**
  1. Add a test-only accessor for `Budgets().size()` behind
     `HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE`.
  2. In `tests/test_aead_sessions.cpp`, open and release N distinct wrapped payloads
     with decrypt only, and assert the size stays 0. It will not, on current code.
- **Fix:**
  - Create the entry lazily in the encrypt path, under `g_budget_lock`.
  - Keep a holder count per entry. Sessions currently hold a raw `Budget*`, so
    holding and releasing an entry must be reference-counted under the registry lock.
  - At session end, erase the entry when it has no holders and its count is below the
    keep threshold.
  - Update `aead_keys.h`.
- **Tests:**
  - decrypt-only: no entry is created;
  - encrypt then release: the entry is removed;
  - a count at or above the threshold (use the budget test override): the entry is kept;
  - two sessions on one DEK: the entry survives until both end.
- **Done when:** the size stays bounded in a loop over 10,000 distinct DEKs.
- **Status (2026-12-18):** done; the elevated `aead_sessions` run passes.
  - `BudgetFor` is replaced by `BudgetIndexOf` (computed at open),
    `AcquireBudget` / `ReleaseBudget` (holder count under the registry lock), and
    `SessionBudget` in `aead.cpp` (taken at the first encryption).
  - A session gives its budgets back in `~Session`, not when it ends. A call already
    inside an ended session may still be counting.
  - Tests: `BudgetRegistryChecks`, which covers all four cases plus the 10,000-DEK loop.
    Seams: `SetTestBudgetKeepThreshold` and `TestBudgetEntries`.

### AEAD-2 · Low to Medium · Verified: relative key-file paths are cached without the working directory

- **Where:** `src/aead_cache.cpp:74-78` (key equality), `src/aead.cpp:205` and `:359`,
  `src/key_file.cpp:100-112` (each read resolves against the current directory),
  `src/aead_refresh.cpp:359`.
- **Defect:**
  - Amended §5.1 says a relative path also keys on the working directory's identity,
    and must "find another session, never the DEK of the file it named before".
  - The cache key has no directory component.
- **Impact:**
  - A process opens `keys\app.key` in directory A, then `SetCurrentDirectory(B)` runs.
    That call is process-wide and can come from any thread or library.
  - Calls naming `keys\app.key` keep using A's session until the next refresh notices
    the different file: up to R (default 60 s). If that session's refresher is not
    running (see AEAD-4), the window has no bound.
  - Data meant for B's key is sealed under A's.
- **Confirm on Windows:**
  1. Wrap two different DEKs into `A\keys\app.key` and `B\keys\app.key`.
  2. Set the current directory to A and encrypt; set it to B and encrypt again.
  3. Decrypt the second value using the absolute path to B's file. Today this fails the
     tag check; after the fix it must succeed.
- **Fix:**
  - For a non-absolute path, add the working directory's identity to the lookup key:
    volume serial number plus `FILE_ID_INFO` from a handle opened on `.`.
  - Resolve the path once and use the resolved form for the open and for every later
    refresh, so that a directory change between building the key and reading the file
    cannot split them.
  - Refusing relative paths instead would break the shared contract, so do that only if
    Linux does the same.
- **Done when:** the confirm test passes, and a refresh after a directory change reads
  the file the session was opened on.
- **Status (2026-12-18):** done, together with AEAD-5; the elevated
  `aead_sessions` run passes.
  - `key_file.cpp`:
    - `IsRelativeKeyFilePath` decides; `ResolveRelativeKeyFilePath` makes one handle on
      `.` and takes both the identity and the directory's name from it.
    - A new `ReadWrappedKeyFile(std::wstring)` overload reads the resolved path.
  - Cache key: `SessionKeyView::directory`.
  - Each session stores `read_path`, which its open and every refresh read.
  - One behaviour is new and has no Linux counterpart, because Linux has no drives. A
    drive-relative path to another drive (`Q:app.key` when the working directory is on
    `C:`) fails with `INVALID_ARGUMENT`. That directory has no handle to key a session
    on. Note it in the PR.
  - Tests: `RelativePathChecks`: the confirm scenario, a refresh while in the other
    directory, and resolver unit cases.

### AEAD-3 · Low · Verified: age deadlines are updated only by a successful refresh, and an unreadable key file skips the max-age check

- **Where:** `src/aead_refresh.cpp:275-290` (deadlines are stored only in the install
  branch) and `:355-383` (the age check comes after the key-file read);
  `src/aead_session.h:110-113`.
- **Defect:** amended §17.4 has two requirements the code misses.
  - Deadlines must be stored after every refresh attempt that read the policy,
    whatever the attempt's outcome.
  - A DEK found past `max_age_seconds` must end the session whether or not the provider
    answered. Today `ReadWrappedKeyFile` throws at `:359` before the age block runs.
- **Impact:** a fail-open session (`SessionMaxRefreshFailures = 0`) whose key file or KEK
  is unavailable keeps encrypting with a DEK the administrator has just placed over a
  tightened encrypt-age limit.
- **Fix:**
  - Compute `outcome.deadlines` and `outcome.expired` immediately after
    `LoadPayloadAgePolicy` succeeds, before the key-file read, and record that the
    policy was read.
  - In `FinishAttempt`, store the deadlines in every non-discard branch when the policy
    was read.
  - Update `aead_session.h:110`.
- **Test:** using the clock seam:
  1. Open a key-file session.
  2. Rename the key file away.
  3. Set an encrypt-age limit the DEK exceeds.
  4. Advance past the refresh period.
  5. Assert encrypt is refused with the code §17.4 names.
- **Done when:** that test passes, and the same test with the provider failing instead
  of the key file also passes.
- **Status (2026-12-18):** done; the elevated `aead_sessions` run passes.
  - `AttemptOutcome::policy_read`.
  - The age verdict is now made before the key file is read, which is skipped once the
    DEK has expired.
  - `FinishAttempt` stores deadlines in every branch except discard.
  - Tests: `AgeOnFailedRefreshChecks`, for both a key file renamed away and
    `RefreshInjection::FailReveal`.

### AEAD-4 · Low · Verified in code, trigger needs a slow open: a session can permanently stop refreshing

- **Where:** `src/aead_refresh.cpp:128-134` (`EndCallback`) and `:186-196` (`Tick`);
  `src/aead.cpp:353` and `:461-463`.
- **Defect:**
  - `last_used` is set to the time the open began, and the timer is armed before the
    cache publishes the session.
  - If the open takes longer than `SessionIdleSeconds`, `Tick` sets `end_requested` and
    queues `EndCallback`.
  - `SessionCache::Remove` returns false while the entry is still the opening
    placeholder. When that happens, nothing clears `end_requested`, and every later
    `Tick` returns at once without re-arming the timer.
- **Impact:** the session is never refreshed again: no key-file change detection and no
  policy re-read. With F = 0 and continuous use, it serves the cached DEK forever.
- **Fix:**
  - Set `last_used = NowMs()` immediately before `StartRefresher`, or arm the timer only
    after the session is published.
  - In `EndCallback`, when `Remove` fails and the session has not ended, clear
    `end_requested` under `sched` and re-arm the timer.
- **Test:** add a test seam that delays `OpenSession`. With `SessionIdleSeconds = 1` and
  a 2-second delay, assert the refresh counter (`g_test_reveals`) still advances after
  the refresh period.
- **Status (2026-12-18):** done, with both fixes; the elevated `aead_sessions` run
  passes.
  - Seams: `SetTestOpenHook` and `TestRefreshTickOne`.
  - Test: `SlowOpenChecks`. It requires the same session to keep revealing, so an idle
    reopen cannot pass it.

### AEAD-5 · Low · Reported: payload and path are re-read from caller memory, which can permanently poison a cache entry

- **Where:** `src/aead.cpp:205`, `:359-365`, `:392-398`; `src/aead_cache.cpp:214-218`,
  `:249-256`, `:161-168`.
- **Defect:**
  - The cache's stored key, the session's `path` and `payload`, and the publish-time
    lookup each read the caller's buffer separately.
  - If another thread changes the buffer during an open, the publish lookup misses. The
    `{session = null, opening = mine}` entry then stays forever and counts against the
    session limit.
  - For key-file paths, `ReadWrappedKeyFile(request.path)` re-runs `strnlen` on caller
    memory.
- **Impact:** availability within one caller identity. No privilege is gained.
- **Fix:**
  - Copy the payload (at most 140 bytes) or the path once into a local buffer at the top
    of the encrypt and decrypt cores, including the wrapped variants, and build every
    view from that copy.
  - Publish and erase using the iterator or the `StoredKey` saved at insertion, never a
    new lookup over caller memory.
- **Status (2026-12-18):** done, with AEAD-2.
  - `UsableSession` copies the key once.
  - Every view is built from that copy: the lookup, the stored key, the open, the
    session's fields, and the publish lookup. So the publish lookup no longer reads
    caller memory.
  - A path found to contain a NUL after its length was taken fails with
    `INVALID_ARGUMENT`.
  - No test: a racing writer is not reproducible deterministically.

### AEAD info items

| ID | Where | Item | Fix |
|---|---|---|---|
| AEAD-6 | `src/aead.cpp:490-500`, `:597-607` | With two caller errors at once (for example a negative `aad_len` plus `out` overlapping `plaintext`), `fail` zeroes `out` before the overlap check runs, wiping the caller's plaintext. §4.3 says inputs are never modified. *Verified.* | Do the overlap checks first, treating negative lengths as 0. |
| AEAD-7 | `src/aead.cpp:317`; `aead_cache.cpp` `StoredKey` | `Session::path` (a second full copy of a wrapped-key session's payload) and the cache's `StoredKey::path` are freed without being wiped (§16.4 step 7). They are not secret. *Reported.* | Wipe both when the session ends. |
| AEAD-8 | `src/aead.cpp:528-529`, `:636-637`; `aead_cache.cpp:199` | `std::optional<SharedUse> use` is declared before `session`, so on an exception the owning pointer is released before the lock. Safe today. On the out-of-memory path at `aead_cache.cpp:199`, sessions already evicted are dropped without being retired. *Reported.* | Swap the two declarations; retire evicted sessions on that path. |
| AEAD-9 | `src/wrap_core.cpp:78-103`, `src/aes_gcm.cpp:148` | On re-wrap, the new payload's wrapping key and its CNG key object are not in protected pages. The spec does not require it; `hkdfguard_wrap_dek` has the same exposure. *Reported.* | Optional: route through staging. |

**Status of the info items (2026-12-18):**
- **AEAD-6:** done.
  - `OutOverlapsInput` runs first in both cores, the payload included, with negative
    lengths taken as 0.
  - Tests: four cases in the overlap block, and one wrapped case.
- **AEAD-7:** done. `~Session` wipes `path`, and `StoredKey`'s destructor wipes its own.
- **AEAD-8:** done.
  - `session` is declared before `use` in both cores.
  - `UsableSession` releases the lock before its own throw.
  - `FindOrOpen` retires evicted sessions when the insert throws.
- **AEAD-9:** not done. It is optional.

---

## Group 4: ABI, Caller buffers at the core C ABI

### ABI-1 · Low · Verified: `UnwrapCore` returns fields decoded from the caller's buffer, not the ones that were authenticated

- **Where:** `src/reveal_core.cpp:58-139`; consumers at `src/rewrap.cpp:46-48` and
  `src/hkdfguard.cpp:386-415`. Also check the AEAD call sites.
- **Defect:**
  - `ParseWrappedDek` decodes `dek_created_at`, the version and the provider from the
    caller's buffer and keeps pointers into it.
  - The authenticated bytes are copied later, at `:107`.
  - Version 2 derives the wrapping key from a third read of the header, at `:118`.
  - The returned fields come from the first read, so a thread that writes the buffer
    during the call can present an expired genuine payload with a fresh
    `dek_created_at`.
    - The tag still verifies, over the genuine bytes.
    - The age check passes.
    - `hkdfguard_rewrap_dek` then stamps the forged time into a new, authenticated
      payload.
  - The comment at `src/rewrap.cpp:47` ("authenticated: read only after the tag check")
    is false. The code also contradicts SecurityAssumptions §2 and §10.
- **Fix:**
  - At the top of `UnwrapCore`, after the length check, copy the 140 bytes into a local
    array, and parse, compare, build the AAD, derive and decrypt from that copy only.
  - `ParsedWrappedDek` must stop holding pointers into caller memory: give it owned
    arrays, or have the caller pass the copy buffer and keep it alive.
  - For version 2, pass the header bytes from `authenticated`.
  - Fix the comment at `rewrap.cpp:47`.
- **Test:** add a test seam invoked after the KEK opens that rewrites bytes 40..47 of the
  caller's buffer. Assert that the returned `dek_created_at` equals the value in the
  authenticated payload, or that the call fails.
- **Status (2026-12-18):** done; the elevated `aead`, `aead_sessions` and `roundtrip` runs pass.
  - `UnwrapCore` returns a new `RevealedPayload`: its own copy of the 140 bytes, and
    the version, provider, key ID, `dek_created_at` and fingerprint taken from it.
    It holds no pointer into caller memory. `ParsedWrappedDek` now points only into
    that copy.
  - Using the copy: the session open, `hkdfguard_unwrap_dek` (age check and event 1003)
    and `RewrapCore` (age check, old fingerprint, event 1016). The false comment in
    `rewrap.cpp` is gone.
  - SecurityAssumptions §10 and companion spec §3.2 are updated.
  - Seam: `SetTestUnwrapAfterKekOpenHook`.
  - Tests: two in `KeyedRevealChecks` (`tests/test_aead.cpp`), run for each version and
    provider:
    - a time rewritten after the KEK opens still returns the authenticated time and
      bytes;
    - a forged time put back to the genuine one fails `PAYLOAD_AUTH_FAILED`.

### ABI-2 · Low · Verified: `hkdfguard_unwrap_dek` allows `out` to overlap `wrapped`, and its audit reads caller memory after the DEK is written

- **Where:** `src/hkdfguard.cpp:326-417` (no overlap check; compare rewrap at
  `:665-670`) and `:412-415` (`LogDekOperation(..., parsed.fingerprint, wrapped, ...)`).
- **Defect:** if `out` overlaps `wrapped[108..140)`, decryption still succeeds, and event
  1003 records the plaintext DEK, in hex, as the "KEK fingerprint". If `out == wrapped`,
  the logged payload hash no longer matches the one in the wrap event.
- **Fix:**
  - Reject overlap with `HKDFGUARD_ERR_INVALID_ARGUMENT`, as rewrap does, and document
    it in `include/hkdfguard.h`. Check Linux for parity of check order and code.
  - Log `expected_fingerprint`, and a payload hash taken from ABI-1's private copy.
- **Test:** `out == wrapped` and `out == wrapped + 108` both return `INVALID_ARGUMENT`,
  with `out` zeroed.
- **Status (2026-12-18):** done; the elevated `aead`, `aead_sessions` and `roundtrip` runs pass.
  - The check applies only when `wrapped_len` is 140. Any other length is
    `PAYLOAD_MALFORMED` from the length alone, so a lying length (INT32_MAX) still
    gets that code rather than `INVALID_ARGUMENT`.
  - The overlap check comes after the capacity and `out` checks, so a size probe is
    unchanged. `out` is zeroed, as for every other unwrap failure.
  - Event 1003 logs the opened KEK's fingerprint and the copy's hash.
  - The `hkdfguard.h` contract is updated.
  - **Linux parity:** Linux has no overlap check. It copies the payload first, so an
    overlapping call there succeeds. Windows refuses it as the brief asks. Note the
    difference in the PR, or raise it for Linux.
  - Tests: in `KeyedRevealChecks`, both cases.

### ABI info items

| ID | Where | Item | Fix |
|---|---|---|---|
| ABI-3 | `src/hkdfguard.cpp:479-486` | The `loggable = L"(unprintable path)"` assignment inside a catch handler can throw `bad_alloc` out of the `extern "C"` function. *Verified.* | Put the logging block in its own `try { } catch (...) { }`. |
| ABI-4 | `src/ecdh_hkdf.cpp:82-100` | The 64-byte copy is bounded by the provider-reported `cb`, not by the buffer's actual size. *Reported.* | Also check `blob.size()`. |
| ABI-5 | `src/reveal_staging.h:69-73`, `:85-88` | Calling `Wipe()` inside a live `Scope` would make `~Scope` underflow its length. No current call site does this. *Reported.* | Clamp in `~Scope`. |

**Status of the info items (2026-12-18):**
- **ABI-3:** done.
  - The plaintext-key logging block has its own `try`/`catch (...)`.
  - No test: it needs an allocation failure inside a catch handler.
- **ABI-4:** done.
  - `cb > blob.size()` is refused before the header is read.
  - No test: it needs a misbehaving provider.
- **ABI-5:** done.
  - `~Scope` gives back only when the top is above its mark.
  - Test: the staging checks in `tests/test_aead.cpp`, which crashed before the fix.

---

## Group 5: KEK, KEK lifecycle and key-ACL verification

### KEK-1 · Low · Verified: under `PreferTpm`, version 2 can create a software KEK beside an existing TPM KEK

- **Where:** `src/kek_v2.cpp:375-380` (the `verify` lambda calls
  `OpenKek(service, provider_type)`, which re-opens the provider), the `NTE_EXISTS`
  paths at `:410-413` and `:458-461`, and the fallback at `:627-643`.
- **Defect:**
  - A transient Platform Crypto Provider or TBS failure on that second open throws
    `V2TpmUnusable` for a key that already exists.
  - `CreateV2Kek` then creates a software KEK, logging only event 1001.
  - From then on, `OpenV2KekForWrap` (`:667-676`) silently wraps under the software KEK
    whenever the provider open fails. That is the "split service" SecurityAssumptions §7
    says cannot happen.
  - The comment at `:633-639` is false. Version 1 does not have this bug: it reuses a
    single provider handle.
  - An unprivileged user has no known way to trigger it.
- **Fix:** compute the fingerprint on the provider and key handles already open (build
  the `V2Kek` from them). Failing that, catch `V2TpmUnusable` inside `verify` and
  `verify_existing` and rethrow it as `HkdfGuardError(PROVIDER_ERROR)` once a key is
  known to exist. Fix the comment.
- **Test** (vTPM VM):
  1. Add a seam that fails only the Nth provider open; the existing
     `g_test_tpm_unusable` fails every open.
  2. Provision a TPM KEK.
  3. Call create again with the second open failing.
  4. Assert an error is returned, and that `NCryptOpenKey` on the Software KSP for
     `hkdfguardwin_<svc>_v1_kdf` (machine key flag) returns `NTE_BAD_KEYSET`.
- **Status (2026-12-18):** done; the elevated `v2_kek` run passes.
  - Took the preferred fix: `CreateKekOn` checks an existing key on the provider handle
    that found it, fingerprint included (`FingerprintOn`), so the provider is never
    re-opened. Once a key is known to exist, a `V2TpmUnusable` from the checks becomes
    `PROVIDER_ERROR`. The false comment is fixed.
  - Test: new seam `SetTestV2TpmFailOpenAt`. With a TPM KEK in place, the second
    provider open fails; create succeeds (there is no second open now) and no software
    KEK appears. Before the fix, that open was verify's, and a software KEK was created.

### KEK-2 · Low · Verified, easy to confirm on Windows: `create_kek` on an existing version 2 KEK enforces current policy

- **Where:** `src/kek_v2.cpp:377` (`VerifyKeyAcl(key, groups)` for an existing key),
  compared with version 1 at `src/kek_store.cpp:664-671` (`VerifyExistingKeyAcl` only)
  and the contract in `include/hkdfguard.h:311-322`.
- **Defect:** after an administrator adds a `KeyUseGroups` entry, or creates
  `HkdfGuardAdmins`, every later `hkdfguard_create_kek` for an existing service fails
  with `PROVIDER_ERROR` and event 2005. Applications that call it at startup stop
  starting. It fails closed.
- **Confirm on Windows** (elevated, VM):
  1. `hkdfguard.exe provision` a test service.
  2. Run `net localgroup HgExtra /add`, and add `HgExtra` to
     `HKLM\Software\Policies\HkdfGuard\KeyUseGroups`.
  3. Provision again. Today this fails.
- **Fix:** for an existing key, run `VerifyExistingKeyAcl` only, as version 1 does. Keep
  `VerifyKeyAcl` for a freshly created key.
- **Test:** add the confirm steps to `tests/test_v2_kek.cpp` or `tests/test_roles.ps1`.
- **Status (2026-12-18):** done; the elevated `v2_kek` run passes.
  - An existing version 2 key gets `VerifyExistingKeyAcl` only. `VerifyKeyAcl` runs only
    on a key this call created.
  - Test (`test_v2_kek` 6b): create a software KEK, add local group `HkdfGuardTestKek2`
    to `KeyUseGroups` through the test override, and create again: OK. A KEK created
    afterwards grants the group.

### KEK-3 · Low · Verified (list); impact needs a domain-joined machine: S-1-18-1 and S-1-18-2 are missing from the over-broad SID list

- **Where:** `src/key_acl.cpp:69-103` (`kOverBroadSids`, `kOverBroadSidStrings`).
- **Defect:**
  - S-1-18-1 ("Authentication authority asserted identity") is in every
    domain-authenticated token.
  - S-1-18-2 ("Service asserted identity") is in every S4U token.
  - A KEK DACL that grants either one passes the every-use check.
- **Confirm on Windows** (domain-joined):
  1. Run `whoami /groups` as a domain user and note the two SIDs.
  2. Run
     `([Security.Principal.SecurityIdentifier]'S-1-18-1').Translate([Security.Principal.NTAccount])`
     to see what domain name Windows reports for it.
  3. Put that name in `KeyUseGroups` and provision. If it is accepted, the finding is
     worse than a detection gap.
- **Fix:**
  - Add `WinAuthenticationAuthorityAssertedSid` and `WinAuthenticationServiceAssertedSid`.
  - Consider adding S-1-5-65-1 (`WinThisOrganizationCertificateSid`), and extending the
    domain RID shape test beyond 513 to cover 514 and 515.
  - Longer term, consider an allow-list shape for the existing-key check: any allow ACE
    that is not SYSTEM, Administrators or a host-local group is suspicious.
- **Test:** unit-test `IsOverBroadSid` for each SID added.
- **Status (2026-12-18):** done; the new unit checks pass unelevated.
  - Added S-1-18-1, S-1-18-2 and S-1-5-65-1. The RID shape test (now
    `IsDomainWideGroupRid`) covers 513, 514 and 515.
  - The allow-list shape for the existing-key check is not done (it was "longer term").
  - Test: `test_roundtrip` checks `IsOverBroadSid` directly for each, plus negatives (RID
    512, an ordinary RID, S-1-18-3). The domain-joined confirmation was not run.

### KEK-4 · Low · Verified: the version 1 export-policy check ignores the archiving flags

- **Where:** `src/kek_store.cpp:452-454`, compared with `src/kek_v2.cpp:199-200`.
- **Fix:** use version 2's four-flag mask. This only matters for a KEK an administrator
  planted.
- **Status (2026-12-18):** done; the elevated `roundtrip` run passes.
  - Version 1 uses the four-flag mask.
  - Test: section 27 plants an archivable P-256 key and expects create and wrap to refuse
    it. A probe showed the Software KSP still reports the archiving flags (0xC) on a
    reopened handle, so version 1 accepted that key before the fix.

### KEK-5 · Info · Verified (version 2), Reported (version 1): the ACL verification swallows more than "cannot read the DACL"

- **Where:** `src/kek_v2.cpp:209-215`, `src/kek_store.cpp:542-555`
  (`VerifyAclIfReadable`).
- **Defect:** every error except `KEK_INVALID` is ignored, including `PROVIDER_ERROR`
  from SID construction and "unable to parse key ACL". The check then silently does not
  run.
- **Confirm on Windows first:** as `hgapp`, a key-use account without `READ_CONTROL` on
  the key, find out exactly which code an unreadable DACL produces. Narrowing the
  swallow to the wrong code would break unwrap for every application account.
- **Fix:** swallow only the code confirmed in that step, presumably
  `HKDFGUARD_ERR_KEK_ACCESS_DENIED`.
- **Test:** `tests\test_roles.ps1`: `hgapp` can still unwrap after the change.
- **Status (2026-12-18):** done in code; the elevated `roles` run passes, but the
  `kekacl` statuses it prints have not been seen yet.
  - Both versions now skip the every-use ACL check only on `KEK_ACCESS_DENIED`. Any
    other failure to check it fails the use.
  - The confirmation step is in the test: `role_probe kekacl` reads the KEK's DACL as the
    application account. `test_roles.ps1` prints the statuses and checks that the read
    succeeds or is refused as access-denied (`NTE_PERM` or `ERROR_ACCESS_DENIED`). The
    existing checks that the application still unwraps cover the regression.
- **Status (2026-12-19):** done, confirmed. In an elevated `roles` run under the
  production model, the application account read the KEK's DACL with
  `tpm=0x00000000/0x00000000`: the key opened, and the DACL read succeeded.
  - So the every-use ACL check runs for an application account, and the
    `KEK_ACCESS_DENIED` skip is not reached in practice.
  - The software provider showed `0x80090016` (no such key) only because that
    service's KEK was on the TPM.
  - `roles` and `v2_kek` passed.

### KEK info items (reported)

| ID | Where | Item | Fix |
|---|---|---|---|
| KEK-6 | `src/kek_store.cpp:822-873`, `src/kek_v2.cpp:469-489` | The post-finalize handlers catch only `HkdfGuardError`. A `bad_alloc` leaves a just-created, unverified KEK persisted. | Add `catch (...)` with the same delete-then-rethrow. |
| KEK-7 | `src/key_acl.cpp:410-447`, `:794-837`; `src/kek_store.cpp:845` | A freshly created key's DACL is checked for presence of each SID only, not for masks, extra ACEs or `SE_DACL_PROTECTED`. | After finalize, also run `VerifyExistingKekDacl`, compare masks, and set the protected bit. Dump a new key's `NCRYPT_SECURITY_DESCR_PROPERTY` on Windows (start from `tests/v2_provider_probe.cpp`) to see whether any provider adds ACEs. |
| KEK-8 | `src/kek_store.cpp:714-736`, `:808-812`; `src/kek_v2.cpp:356-362` | Creation-time `PreferTpm` fallback fires on any create, set-property or finalize error, including a busy TPM, leaving a permanent software KEK. This is documented, so it is an owner decision. | If the owner agrees, fall back only on an allow-list such as `NTE_NOT_SUPPORTED`, `NTE_BAD_ALGID` and the no-device codes. |

- **Status (2026-12-18):**
  - **KEK-6:** done. Both post-finalize handlers have `catch (...)` that deletes the key
    and rethrows. No test: it needs an allocation failure after finalize.
  - **KEK-7:** partly done. `VerifyKeyAcl` (a freshly created key) now also runs
    `VerifyExistingKekDacl`, reported as `PROVIDER_ERROR` so it never falls back.
    Exact masks and `SE_DACL_PROTECTED` wait for the dump: `test_v2_kek` now prints each
    provider's DACL as created.
  - **KEK-7, 2026-12-19:** done.
    - The dump, from an elevated `v2_kek` run, with groups `-1003` and `-1004` being
      HkdfGuardUsers and HkdfGuardDeployers:
      - PCP: `D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;...-1003)(A;;FR;;;...-1004)`.
      - Software KSP: `D:(A;;0xd01f01ff;;;SY)(A;;0xd01f01ff;;;BA)(A;;0x80120089;;;...-1003)(A;;0x80120089;;;...-1004)`.
      - Neither provider adds an entry. The PCP maps `GENERIC_ALL`/`GENERIC_READ` to
        `FA`/`FR` and marks the DACL protected; the KSP keeps the generic bits and does
        not mark it.
    - `VerifyKekDaclGrants`, which only checks a fresh key, now requires exactly that
      shape:
      - every expected principal is present;
      - only `ACCESS_ALLOWED_ACE` entries, with no flags;
      - every SID is a full-control or key-use principal;
      - a key-use entry holds no bit outside `kKekUseStoredAccess` (`0x80120089`).
      - The principals come from the new `ExpectedKekPrincipals`, which
        `BuildSecurityDescriptor` now uses too, so the two can't drift.
    - `SE_DACL_PROTECTED` is not required and not set. A key's descriptor inherits from
      nothing, and the KSP drops the bit. Setting it would need another elevated run to
      see what the KSP does with it, for no gain.
    - Test: `test_roundtrip` section 0d builds both stored forms from
      `ExpectedKekPrincipals` and checks they are accepted. It also checks these are
      refused:
      - an extra principal (fails before the fix);
      - a deny entry;
      - an inheritable entry;
      - a missing Administrators entry;
      - a key-use entry with `GENERIC_WRITE` or a specific write right (fails before
        the fix).
      It runs unelevated. `fuzz_kek_dacl` builds.
  - **KEK-8:** done (owner decision); the elevated `roundtrip` and `v2_kek` runs pass.
    - `src/tpm_status.h` holds the allow-list: `NTE_NOT_SUPPORTED`, `NTE_BAD_ALGID`,
      `NTE_DEVICE_NOT_FOUND`, `TBS_E_TPM_NOT_FOUND`, `TBS_E_SERVICE_DISABLED`,
      `TPM_E_DISABLED` and `TPM_E_DEACTIVATED`.
    - It applies to create, set-property, ACL apply (`ApplyKeyAcl` now throws
      `ProviderStatusError` with the status) and finalize.
    - A key that was created, then read back and found unsuitable, still falls back:
      version 1 `KekPropertyMismatch`, version 2 `KEK_INVALID`. A property that can't be
      read, or an HMAC that fails, no longer does. The owner accepted this
      split (2026-12-18).
    - Tests: new finalize seams on both versions. `NTE_DEVICE_NOT_READY` fails the create
      and leaves no KEK; `NTE_NOT_SUPPORTED` falls back.

---

## Group 6: KEY, Key-file trust model

Start this group only once owner decisions 1 to 3 have been answered.

### KEY-1 · Low · Verified in code, confirm on Windows: deployer-group ACEs trust everyone whose token carries the group, including nested members

- **Where:** `src/key_acl.cpp:931-934` (the group SID is added to the trusted set);
  `src/key_file.cpp:292-295` (`MayWrite` accepts any ACE naming it); the contract in
  `src/key_acl.h:127-129`; the folder recipe in `docs/admin-guide.md:340-356`.
- **Defect:**
  - The header says a group nested in a deployer group "is not trusted at all". That is
    true for the owner check only.
  - A write ACE naming `HkdfGuardDeployers` is granted by Windows to every token that
    holds the group, including members reached through a nested group.
  - The admin guide puts exactly such an ACE, `HkdfGuardDeployers:(OI)(CI)M`, on the key
    folder, and files inherit it.
- **Confirm on Windows** (VM, standalone; no domain needed, because a well-known group
  can be nested in a local group):
  1. Elevated:
     - Run `net localgroup HkdfGuardDeployers "NT AUTHORITY\INTERACTIVE" /add`. This
       simulates an administrator nesting a group.
     - Create `C:\HkdfGuardKeys\myapp` using the admin-guide recipe.
     - Provision service `myapp` and wrap a key file elsewhere.
     - `copy` the file into the folder so that it inherits the folder's ACL. It is owned
       by Administrators.
  2. Create `hgnested`, a standard user who is not a direct member, and add them to
     `HkdfGuardUsers` for key use. In `runas /user:hgnested powershell`, confirm that
     `whoami /groups` lists `HkdfGuardDeployers`.
  3. As `hgnested`:
     - Get a payload for a DEK of their choosing under `myapp`'s KEK by calling
       `hkdfguard_wrap_dek` through P/Invoke; `scripts/Build-Test-Verify.ps1` has the
       pattern.
     - Overwrite the key file's contents in place, keeping the owner and DACL. Use the
       same text encoding the CLI writes; compare with an existing file.
  4. Elevated, call `hkdfguard_open_file` and then `hkdfguard_unwrap_dek`. If this
     returns `hgnested`'s DEK, the finding is confirmed.
  - Key files written by `wrap` carry a protected DACL and are not exposed.
- **Fix** (owner decision 1):
  - **(a)** Fail with `HKDFGUARD_ERR_WIN_GROUP_INVALID` when a deployer group has any
    member that `IsTrustableDeployerMember` rejects, so that token membership equals the
    trusted set.
  - **(b)** Stop accepting group SIDs as trusted writers on key *files*: keep them for
    folder create rights only, and require key files to carry a protected DACL.
  - **(c)** Documentation only: state that nested members are write-trusted wherever an
    ACE names the group.
- **Test:** the confirm steps, added to `tests/test_roles.ps1`.
- **Status (2026-12-18):** done (decision (b)); the elevated `roundtrip` and `roles` runs pass.
  - `ResolveDeployerPrincipals` returns two tiers: `groups` and `members`. Under
    production, only SYSTEM, Administrators, TrustedInstaller and direct members may
    own anything or hold write rights. A deployer group may hold only
    `kFolderCreateRights` on a folder below the drive root.
  - A key file needs `SE_DACL_PROTECTED` under production. Under developer it doesn't:
    there the only principals trusted besides the system ones are the caller.
  - `hkdfguard_key_file_principal_trusted` returns 2 (`..._CREATE_ONLY`) for a
    deployer group, and the CLI's folder pre-check uses it. The recipe in the admin
    guide, the README and the CLI's fix text is now
    `HkdfGuardDeployers:(CI)(RX,WD,AD)`.
  - The delivery state directory keeps the old rule under the new
    `TrustScope::DeliveryState`, because its installer ACL gives the group Modify. The
    same nested-member exposure applies to replay state there. It is listed as a
    residual risk in SecurityAssumptions §16 and needs its own item.
  - Tests: `test_roundtrip` 24d synthetic cases (these pass unelevated). 24e: an
    inherited key file is refused, a folder granting the group Modify is refused, and
    one granting `RX,WD,AD` is read. `test_roles.ps1` uses the new recipe, and the
    deployer's `wrap` refuses a Modify folder.
  - Linux has no nested groups, so it keeps trusting group write. This divergence is
    deliberate.

### KEY-2 · Low · Verified: SecurityAssumptions §16 contradicts the code on how membership is read

- **Where:**
  - Code: `src/key_acl.cpp:895-900` (level 1; resolving a domain member's type asks its
    domain controller) and `:923` (an unqualified `LookupAccountNameW` for the fixed
    group).
  - Document: `SecurityAssumptions.md` lines 967-970 and 1003-1004 (level 0, "no domain
    controller is contacted", a nested group "is trusted as a principal").
- **Impact:** the code is stricter than the document. But every Production
  `open_file`, and every session refresh, performs LSA lookups. A domain deployer's key
  files become `FILE_UNTRUSTED` while the domain controller is unreachable.
- **Confirm on Windows** (domain-joined): make a domain user a direct member of
  `HkdfGuardDeployers`, have them deploy a key file, cut the machine off from the domain
  controller, and call `open_file`.
- **Fix** (owner decision 2):
  - Correct the document (DOC-3).
  - Or use level 0 and classify member SIDs structurally.
  - Either way, look up the fixed group as `<COMPUTERNAME>\HkdfGuardDeployers`, and
    consider caching the resolved membership.
- **Status (2026-12-18):** done (decision: keep level 1).
  - SecurityAssumptions §16 now describes level 1 and the LSA lookup, and that a domain
    deployer's files are refused while the domain controller is unreachable.
  - `TryResolveAccountSid` qualifies every fixed group name with the computer name.
  - No membership cache: it would keep a removed deployer trusted for the cache's
    lifetime (noted in §16).
  - No automated test: it needs a domain.

### KEY-3 · Low · Reported, confirm on Windows: any account that can read the key file can block or hang `open_file`

- **Where:** `src/key_file.cpp:681-683` (opened with `FILE_SHARE_READ`).
- **Confirm on Windows:**
  - As `hgapp`, run `$h = [IO.File]::Open('C:\HkdfGuardKeys\myapp\app.key','Open','Read','None')`
    and keep it open. A service's `open_file` now returns `FILE_IO`.
  - For the hang, take a batch oplock on the file (for example `SetOpLock.exe` from the
    same Project Zero tools) and never acknowledge the break.
- **Fix:**
  - Document it as denial of service by a reader.
  - Optionally retry sharing violations briefly, and open with
    `FILE_COMPLETE_IF_OPLOCKED`, treating a pending break as a refusal.
  - Every check is anchored to the handle, so this allows no substitution.
- **Status (2026-12-18):** done.
  - The key file is opened with `FILE_COMPLETE_IF_OPLOCKED`. `OpenRelative` turns
    `STATUS_OPLOCK_BREAK_IN_PROGRESS` into a sharing violation, and a sharing violation
    is retried 3 times, 50 ms apart, then reported as `FILE_IO`.
  - Documented in SecurityAssumptions §15 as denial of service by a reader.
  - Test: 24c holds an unacknowledged batch oplock and requires a refusal within 5 s.
    It passes unelevated.

### KEY info items

| ID | Where | Item | Fix |
|---|---|---|---|
| KEY-4 | `src/key_acl.cpp:857-868` | Any `S-1-5-80-*` member is trusted even when its type is unknown or deleted. That contradicts the comment above it. *Verified.* | Also require `use == SidTypeWellKnownGroup`. |
| KEY-5 | `src/no_follow_open.h:166-167` | Removable, CD-ROM and RAM-disk drives are accepted. An NTFS volume prepared on another machine satisfies the owner checks, because the SYSTEM and Administrators SIDs are the same everywhere. *Verified.* | Owner decision 3: refuse `DRIVE_REMOVABLE` and `DRIVE_CDROM`, or document. This also affects CLI writes. |
| KEY-6 | `src/key_file.cpp:168`, `:177` | The folder write-rights mask omits `FILE_WRITE_ATTRIBUTES` and `FILE_WRITE_EA`. An untrusted holder of those could make opens fail; no substitution. *Reported.* | Add both to the mask. Re-run the admin-guide recipe and the role tests first, to make sure no legitimate principal holds them. |
| KEY-7 | `src/event_log.cpp:540, 616, 766, 772, 826` | The caller-supplied key-file path is logged unescaped. A path containing newlines or quote characters can forge fields in events 2003, 2006 and 1008. `ProcessDescription` (`:301-316`) leaves an empty buffer for module paths over 2,080 characters. *Reported.* | Escape the path as `Quoted()` does; handle the long-path case. |
| KEY-8 | `src/key_file.cpp:712-713`; `src/hkdfguard.cpp:522`; `src/dek_age.cpp:75` | A trailing backslash, or a redirected drive letter, is reported as "8.3 short name". `ConvertStringSidToSidA` also accepts SDDL aliases such as `BA`. Event 2014 stops after 65,536 distinct payload and limit pairs. *Reported.* | Fix the message; require an `S-` prefix or document the aliases; leave the cap. |

- **Status (2026-12-18):**
  - **KEY-4:** done. `IsTrustableDeployerMember` accepts a service SID only when it is
    reported as `SidTypeWellKnownGroup`. No test: a local group won't take a member whose
    SID doesn't resolve.
  - **KEY-5:** done (owner decision 3).
    - `IsRemovableOrOpticalVolume` (`no_follow_open.h`) asks the walk's handle on the
      drive root.
    - Refused for library reads, the CLI's key-file writes and the delivery directory.
      `--dek-file` and `--value-file` are not refused: a DEK on a USB stick is a normal
      handover.
    - Test: 24c, through a test seam on the test copy, plus a check that the fixed
      test drive isn't reported as removable.
    - Linux documents removable mounts instead of refusing them, because only root
      mounts them there. This divergence is deliberate.
  - **KEY-6:** done.
    - `FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA` are refused on folders below the drive
      root, in both the library and the CLI. A default `C:\` root grants neither.
    - The existing 24d case that accepted these rights now expects a refusal.
    - `C:\ProgramData`, which grants them along with create rights, is still reported
      as a create-rights refusal.
  - **KEY-7:** done.
    - `QuotedPath` escapes `"`, C0, DEL, C1 and U+2028/2029 as `\xNN` or `\uNNNN` in
      events 2003, 2006, the 1008 session fields and the rewrap event.
    - The executable path in `ProcessDescription` grows to 32,768 characters and is
      quoted.
    - Unlike Linux, backslashes and non-ASCII are kept: `\` is the separator and the
      event log is UTF-16. Neither can end the field.
    - Tests: `test_aead_sessions` (passes unelevated); two existing expectations moved
      from `'...'` to `"..."`.
  - **KEY-8:** done. Both short-name messages now name the other causes, and
    `hkdfguard_key_file_principal_trusted` refuses anything not starting with `S-` or
    `s-`. The 2014 cap is left as it is. The test is in 0b3.

---

## Group 7: CLI, CLI robustness

### CLI-1 · Low · Verified: `wrap --force` destroys the old key file before the new one exists

- **Where:** `tools/hkdfguard_cli.cpp:3705-3709`; `SecureOverwriteAndRemoveIfExists` at
  `:2258-2342`.
- **Defect:** the old file is overwritten and deleted, then the new one is created with
  `FILE_CREATE`. Any failure in between leaves the service with no key file. If another
  process holds the old file open, its name stays delete-pending and the create fails.
- **Confirm on Windows:**
  1. Open the existing key file with
     `[IO.File]::Open($p,'Open','Read','ReadWrite, Delete')` in another PowerShell and
     keep it open.
  2. Run `hkdfguard.exe wrap --force` to the same path. Observe the failure.
  3. Close the handle from step 1. The file is gone.
- **Fix:** write a staged file and rename it over the old one, as `rewrap` already does
  (`RenameThroughHandle(..., replace = true)`, around `:3929-3998`). If scrubbing is
  still wanted, scrub the displaced file afterwards.
- **Test:** the confirm steps, added to `tests\test_cli.ps1`. The old file must survive
  a failed write.
- **Status (2026-12-18):** done; the elevated `cli` run passes.
  - `ReplaceWrappedKeyFile`:
    1. Opens and vets the old file and holds it (for writing if it can).
    2. Stages the new file beside it with the protected ACL, then writes and flushes it.
    3. Renames the new file over the old with `FileRenameInformationEx`
       (`REPLACE_IF_EXISTS | POSIX_SEMANTICS`), retrying briefly on a sharing
       violation.
    4. Only then scrubs the displaced file through the handle from step 1.
  - Any failure before step 4 leaves the old file whole and removes the staged file.
    A scrub failure is a warning.
  - On a volume without POSIX rename, it falls back to a plain replacing rename,
    without the scrub.
  - `SecureOverwriteAndRemoveIfExists` and `DeleteViaHandle` are removed. This matches
    the Linux CLI's stage, rename and shred design.
  - Tests: `test_cli.ps1` 13a, elevated. A holder sharing delete no longer blocks the
    replace, and the new file survives its close. A holder not sharing delete makes the
    replace fail, with the old bytes unchanged and no staged file left.

### CLI-2 · Low · Verified: two by-name file operations follow junctions

- **Where:** `tools/hkdfguard_cli.cpp:4743` (`RequireFreeOutput`, `GetFileAttributesExW`)
  and `:4812` (`RemoveCreatedFile`, `DeleteFileW`).
- **Impact:**
  - The probe can follow a planted directory symlink to an SMB share, offering NTLM
    credentials, before `WriteNewFile`'s walk refuses the link.
  - The cleanup delete can be redirected to a same-named file elsewhere, and leave the
    just-written signing seed on disk.
- **Fix:**
  - Probe with `WalkToParent` plus `OpenRelative(FILE_OPEN)`, as `ValidateOutputPathIsReal`
    (`:2196`) does.
  - Delete through the handle `WriteNewFile` created, which already has `DELETE`, using
    `SetFileInformationByHandle(FileDispositionInfo)`. Alternatively, write the public
    key first.
- **Status (2026-12-18):** done.
  - `RequireFreeOutput` probes through `WalkToParent` + `OpenRelative`.
  - `WriteNewFile` returns its handle. `RemoveCreatedFile` zeroes the seed, flushes it
    and deletes it through that handle.
  - Tests: `test_cli_delivery.ps1`, both passing unelevated. A junction above
    `--public-key-out` is refused as a link and nothing is written; the old code
    followed it and reported "already exists". When the public key can't be created,
    the signing key is removed.

### CLI info items (reported)

| ID | Where | Item | Fix |
|---|---|---|---|
| CLI-3 | `tools/hkdfguard_cli.cpp:2300`, `:2317` | `--force` reads the whole existing file into memory and truncates its size to a `DWORD`: at 4 GiB or more, only the remainder is overwritten. | Refuse `--force` when the existing file is larger than a small bound, such as 4 KiB. |
| CLI-4 | `tools/hkdfguard_cli.cpp:494`, `:588`, `:4653` and similar | "unrecognized argument" echoes the stray value, so a DEK passed positionally lands in stderr and CI logs. | Do not echo arguments that are not flags. |
| CLI-5 | `tools/hkdfguard_cli.cpp:3806-3849` | `rewrap` turns any single non-owner allow ACE into `FILE_GENERIC_READ`, drops Deny ACEs, and does not re-check the SID with `IsOverBroadSid`. | Require exactly the ACE shape `wrap --group` writes; refuse a file with Deny ACEs. |

- **Status (2026-12-18):**
  - **CLI-3:** done. `wrap --force` refuses to replace a file over 4 KiB, before
    anything is written. It reads only that file's size, never its contents. The scrub
    is bounded by the same size. Test: `test_cli.ps1` 13b, elevated.
  - **CLI-4:** done.
    - `ShownArgument` echoes an argument only if it is at most 32 characters of letters,
      digits and `-`. Every DEK text form is longer.
    - It covers every "unrecognized argument" message, the unknown subcommand and the
      three unknown-action messages.
    - Test: `test_cli.ps1` 5a, which passes unelevated: a base64 or hex DEK given
      positionally is never echoed.
    - The Linux CLI still echoes such arguments; worth raising there.
  - **CLI-5:** done, with the rewrap group (see "Rewrap group status" under the
    decisions).

---

## Group 8: BLD, Build hardening and repo hygiene

| ID | Severity | Where | Item | Fix and check on Windows |
|---|---|---|---|---|
| BLD-1 | Low, *Verified absent* | `CMakeLists.txt:295-309`; `tools/CMakeLists.txt:63-64` | No `/DEPENDENTLOADFLAG`. The DLL's static imports (`ncrypt`, `bcrypt`, `wer`, `netapi32`) resolve through the host's default search order, application directory first. | First list `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs` to see which imports are already protected. Add `/DEPENDENTLOADFLAG:0x800` to the DLL. Verify with `dumpbin /loadconfig HkdfGuard.dll`, and add that check to `scripts/Build-Dist.ps1` beside the PE checks at `:207-222`. |
| BLD-2 | Info, *Reported* | `tests/test_no_seams.ps1:30-32`; `tests/CMakeLists.txt:203-208` | The seam scan checks only the DLL, against one marker, and only the `build\` tree, never the shipped `build-release-<arch>` binaries. `hkdfguard.exe` compiles many seam-bearing sources. | In `Build-Dist.ps1`, scan both staged binaries with a marker from each seam family. |
| BLD-3 | Info, *Verified* | `crash-5e14d35084c325e0dad331049c2597b0ecfe52df` (tracked); `.gitignore` | A libFuzzer artifact from `fuzz_cli_decrypt`, byte-identical to the `value-then-unknown` seed. A read-through found no live bug. | Build the fuzz targets per `tests/fuzz/README.md` and replay: `.\fuzz_cli_decrypt.exe <path>\crash-5e14...`. If it is clean, `git rm` it and add `crash-*`, `leak-*`, `timeout-*` and `oom-*` to `.gitignore`. If it crashes, it becomes a finding of its own. |
| BLD-4 | Info | GitHub settings; `scripts/ArtifactSigning.ps1` | Any `v*.*.*` tag push signs that commit; tag rulesets and required reviewers on the `release` environment are only recommended. `Assert-ArtifactSignature` does not pin the expected signer subject. | Add a tag ruleset and required reviewers; pin the signer subject. Never use a self-hosted runner for `pull_request` workflows. |

- **Status (2026-12-18):**
  - **BLD-1:** done.
    - KnownDLLs on the dev machine covers `advapi32` and `kernel32`, but not `ncrypt`,
      `bcrypt`, `wer` or `netapi32`.
    - `HkdfGuard.dll` links with `/DEPENDENTLOADFLAG:0x800` (not in ASan builds), and
      `dumpbin /loadconfig` shows "0800 Dependent Load Flag".
    - `Build-Dist.ps1` requires that flag on the DLL. The CLI doesn't get the flag,
      because it loads `HkdfGuard.dll` from its own folder.
    - Linux: not applicable.
  - **BLD-2:** done.
    - Every seam-bearing source (19 of them) ends with
      `HKDFGUARD_TEST_SEAM_MARKER(<file>)` from `src/test_seam_marker.h`. The marker puts
      `hkdfguard-test-seam:<file>` into any binary that compiles that file's seams.
      `/INCLUDE` keeps it, so `/OPT:REF` can't drop it.
    - `test_no_seams.ps1` checks four things:
      - every such source has its marker;
      - every marker is in at least one seam build (`test_roundtrip`, `test_v2_kek`,
        `test_aead_sessions`, `test_delivery`);
      - neither the DLL nor the CLI contains the prefix;
      - neither contains the refresh injection's message.
    - `Build-Dist.ps1` runs the absence check on both staged release binaries.
    - Checked on Debug and on the Release build `Build-Dist.ps1` made. The script fails,
      as it should, when given a seam build as the CLI.
    - Linux: not applicable. Its seams are Rust `cfg`-gated, with no PE marker
      mechanism to match.
  - **BLD-3:** done.
    - The `build-fuzz` `fuzz_cli_decrypt.exe` replays the artifact clean: exit 0,
      3 ms, no ASan report.
    - The artifact is deleted from the working tree.
    - `.gitignore` adds `crash-*`, `leak-*`, `timeout-*`, `oom-*` and `slow-unit-*`.
  - **BLD-4:** code done; the GitHub settings are the owner's to apply.
    - `Assert-ArtifactSignature` now calls `Assert-ArtifactSigner`, which pins three
      things:
      - the signer subject;
      - the Artifact Signing identity-validation EKU (`1.3.6.1.4.1.311.97.<id>`, the
        same across the 3-day renewals);
      - the chain's root, Microsoft Identity Verification Root CA 2020.
    - Forks override the subject and EKU with `HKDFGUARD_SIGNING_SUBJECT` and
      `HKDFGUARD_SIGNING_IDENTITY_EKU`.
    - The values come from the installed, validly signed v1 binaries.
    - Tested: those binaries pass; a file signed by someone else, and a wrong EKU, are
      refused.
    - `release.yml`'s header lists the settings: the `release` environment limited to
      `v*.*.*` tags with required reviewers, and a tag ruleset restricting
      create/update/delete.
    - `build.yml` no longer suggests a self-hosted ARM64 runner, since `ci.yml` runs it
      for pull requests.
  - **BLD-4, 2026-12-19:** release tags must now be signed (owner request).
    - New `release.yml` job `tag-signature` (ubuntu-24.04, `contents: read`). Both
      `sign-binaries` and `sign-msi` need it, so nothing is signed before it passes.
    - It requires the pushed tag to:
      - be annotated, not lightweight;
      - point at `GITHUB_SHA`;
      - be SSH-signed by a key in `.github/release-signers`, read from the default
        branch, never from the tagged commit (`git verify-tag` with
        `gpg.ssh.allowedSignersFile`). A GPG or X.509 signature fails, because the
        runner has no keyring.
      - be on a commit the default branch contains.
    - The signer list starts empty, so every release fails until the owner adds a key.
    - Dry-run of the script, locally, against a scratch repo: a signed tag on `main`
      passes; a lightweight tag, a tag signed by an unlisted key, a signed tag off
      `main`, and a mismatched SHA all fail with their own message. Not yet run under
      actionlint (CI runs it) or on GitHub.
    - Still the owner's in GitHub: the tag ruleset, required reviewers on `release`, a
      branch ruleset on the default branch, and CODEOWNERS for `.github/` (there is no
      CODEOWNERS file yet). Without those, anyone who can push to the default branch
      can add a signer.

---

## Group 9: DOC, Documentation corrections

Do these last. Each states what the text must say once the earlier groups are done.
Code comments named in earlier findings, such as `rewrap.cpp:47` and
`kek_v2.cpp:633-639`, are fixed with their code, not here.

| ID | File | Correction |
|---|---|---|
| DOC-1 | `include/hkdfguard.h:226-230`, `:253-255`, `:340-344` | *Verified for lines 226-230.* The fingerprint is at payload bytes **108..139**, not 100..131. For version 2, the default, it is a PRF output, not a SHA-256 of a public key. Version 2 returns `KEK_INVALID`, not `PROVIDER_ERROR`, for a KEK that fails its checks. The `hkdfguard_wrap_dek` description should not describe ECDH only. |
| DOC-2 | `include/hkdfguard.h:293` | Replace the `"MYDOMAIN\KeyUsers"` example: domain groups are rejected. |
| DOC-3 | `SecurityAssumptions.md` | Four sections: §16 membership lookup, per KEY-2's decision. §18's headline "used only by the caller identity that opened it" must state the identity tuple's limits: deny-only groups, the restricting SIDs, the AppContainer package and capabilities, and the impersonation level are not in it. §2 and §10's "copied once" claims become true after ABI-1; check them. §7's "split service" claim becomes true after KEK-1. |
| DOC-4 | `docs/admin-guide.md:127`, `:340-356` | "A repair resets these permissions" is true only after INST-1's durable fix. Update the key-folder recipe per KEY-1's decision: deploy key files with `wrap`, which writes a protected DACL, not by copying. |
| DOC-5 | `docs/specs/dek-delivery-v1-windows.md` §6 | It says an envelope file is read like `--dek-file`: owner and DACL checked, up to 9,047 bytes. The CLI checks neither and reads 9,048 bytes so the parser can reject an over-long file. That is safe, because the signature authenticates the file. Correct the document to match. |

**Group 9 status (2026-12-19):** done; documentation only, no code or tests changed.
- **DOC-1:** the fingerprint text (bytes 108..139, version 2's PRF, `KEK_INVALID`) and
  `hkdfguard_wrap_dek`'s description were already right. Also fixed: the header's opening
  comment (it described a P-256 KEK only), `KEK_INVALID`'s and `CRYPTO_ERROR`'s one-line
  meanings, "before any ECDH" in `hkdfguard_unwrap_dek`, and a doubled "and". Found on
  the way: SecurityAssumptions §10 and the README said the header is bytes 0..39; since
  `dek_created_at` it is 0..47. §10 now also says its fingerprint is version 1's.
- **DOC-2:** the example is now a local group (`"AppKeyUsers"`). The admin guide's
  `CONTOSO\...` examples add domain *users* to local groups, which is supported.
- **DOC-3:** §16 was done with KEY-2, §10's copy and §7's split service with ABI-1 and
  KEK-1. §18 now says what the identity leaves out (groups and deny-only groups,
  restricting SIDs, the AppContainer package and capabilities, privileges, the
  impersonation level beyond identification), what sharing grants, and what to use
  instead. The shared spec's §5.1 Windows row already says the same.
- **DOC-4:** INST-1's durable fix isn't done, so the admin guide no longer says a repair
  resets the delivery folders' permissions: it grants the installer's entries again but
  removes nothing and resets no owner. The key-folder recipe now says to deploy key files
  with `wrap`, never by copying (KEY-1). Restore "resets" when the durable fix lands.
  - Restored 2026-12-19 with the durable fix: the admin guide says a repair resets both
    folders' owner and permissions completely, though not the files in them.
- **DOC-5:** `dek-delivery-v1-windows.md` §6 now says an envelope file gets the path
  checks only, is read up to 9,048 bytes, and why. Signing keys and DEK files do get
  the owner and DACL check, as it said.

---

## Checked and found sound

Do not spend time re-auditing these unless a fix touches them:

- **Wire format:** exact-length parse, no trailing data, all offsets constant.
- **Cryptography:** AES-GCM use (fresh salt per payload, fixed 16-byte tag, tag checked
  before output is kept); the version 1 HKDF and version 2 SP 800-108 framing and label
  separation; hash-to-curve against RFC 9380.
- **Version 1 and 2 separation:** the policy version is checked before any key opens.
- **Service names:** strict charset and bounded read; no key-name collisions.
- **Registry policy:** HKLM only, 64-bit view, fails closed on wrong types and on
  access denied.
- **Process hardening:** ordering and verification are correct.
- **Key-file path handling:** handle-relative walk with no reparse following, owner and
  DACL checked on the same handle that is read, alternate data streams, UNC paths, 8.3
  names and drive redirection all refused.
- **Delivery:** signature verified before any secret is touched, full header coverage,
  ML-KEM and ML-DSA parameter sets fixed, parsers bounded.
- **AEAD:** random nonces with an enforced budget, strict base64, lock ordering.
- **Secret zeroisation** on normal paths throughout.
- **CI:** no `pull_request_target`, untrusted values passed only through `env:`, actions
  pinned to commits, OIDC credentials only in the signing job.
