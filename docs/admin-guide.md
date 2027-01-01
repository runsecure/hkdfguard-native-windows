# Installation and Administration Guide

This guide is for administrators who install hkdfguard-native-windows on Windows machines
and manage the keys it protects. For building from source, the C API, and design details,
see the [README](../README.md).

> **Pre-release:** version 0.9.x is for pre-release testing. Releases numbered `v0.x.y`
> are marked as pre-releases on the GitHub Releases page.

## Contents

- [What it is](#what-it-is)
- [Requirements](#requirements)
- [Download and verify](#download-and-verify)
- [Install](#install)
- [Set up a service](#set-up-a-service)
- [Check or retire a KEK](#check-or-retire-a-kek)
- [Deliver DEKs in signed envelopes](#deliver-deks-in-signed-envelopes)
- [Machine policy settings](#machine-policy-settings)
- [Encrypt and decrypt sessions](#encrypt-and-decrypt-sessions)
- [Monitoring and auditing](#monitoring-and-auditing)
- [Upgrade](#upgrade)
- [Uninstall](#uninstall)
- [Troubleshooting](#troubleshooting)

## What it is

hkdfguard-native-windows protects a 32-byte data encryption key (DEK) by wrapping it with a
key encryption key (KEK) that never leaves the machine. Each KEK is a non-exportable
machine key, held by the TPM when one is available, or by the Windows software key store
otherwise. By default the KEK is a symmetric, post-quantum key (payload version 2); a
machine can be set to use the classical P-256 KEK (version 1) instead - see
[ClassicalMode](#classicalmode).

You install two files:

| File | Used by | Purpose |
|---|---|---|
| `HkdfGuard.dll` | Applications | Wraps and unwraps DEKs, and encrypts and decrypts data with the DEK in a key file without handing the DEK to the application. Applications load it at runtime. |
| `hkdfguard.exe` | Administrators | Creates a service's KEK (`provision`), wraps a DEK to a file (`wrap`), and decrypts one encrypted value (`decrypt`). |

The usual flow is:

1. **Once per machine:** install the MSI.
2. **Once per service:** an administrator provisions that service's KEK.
3. **Every release:** a deployment step wraps a fresh DEK into a key file.
4. **At runtime:** the service's account unwraps the key file through the DLL, or
   encrypts and decrypts its data with the key file's DEK.

## Requirements

- 64-bit Windows, x64 or ARM64. Pick the MSI that matches the processor architecture of
  the applications that will load the DLL. An x64 process can't load the ARM64 DLL, and
  an ARM64 process can't load the x64 DLL. 32-bit processes aren't supported.
- For encrypt and decrypt: Windows 11, or Windows Server 2022 or later. Windows 10 isn't
  supported for them: its CNG is expected to lack ChaCha20-Poly1305. Wrap and unwrap
  aren't affected.
- Administrator rights to install, and to provision each service's KEK.
- A TPM is optional. Without one, keys are held by the Microsoft Software Key Storage
  Provider, unless policy requires a TPM (see [`KeyStoragePolicy`](#keystoragepolicy)).
  For the default, post-quantum payload version 2, the TPM must be able to hold an
  HMAC-SHA-256 key through the Microsoft Platform Crypto Provider; see
  [ClassicalMode](#classicalmode).

## Download and verify

Download from the repository's
[Releases page](https://github.com/runsecure/hkdfguard-native-windows/releases). Each
release has:

| Asset | Contents |
|---|---|
| `hkdfguard-native-windows-<version>-win-x64.msi` | Installer for x64 |
| `hkdfguard-native-windows-<version>-win-arm64.msi` | Installer for ARM64 |
| `hkdfguard-native-windows-v<version>-win-x64.zip` / `-win-arm64.zip` | The two binaries, unpackaged |
| `*.sha256` | SHA-256 checksum of each file above |

Before installing, check that the MSI is validly signed and timestamped, and that its
checksum matches:

```powershell
$msi = ".\hkdfguard-native-windows-0.9.1-win-x64.msi"

# Status must be "Valid", and TimeStamperCertificate must not be empty.
Get-AuthenticodeSignature $msi | Format-List Status, SignerCertificate, TimeStamperCertificate

# Must match the contents of the .sha256 file.
(Get-FileHash $msi -Algorithm SHA256).Hash.ToLower()
Get-Content "$msi.sha256"
```

Each release also carries a build provenance attestation, which shows that the file was
built by this repository's signing workflow (`sign.yml`, which the release workflow calls). If you have the GitHub CLI installed, you can
check it with:

```powershell
gh attestation verify $msi --repo runsecure/hkdfguard-native-windows `
    --signer-workflow runsecure/hkdfguard-native-windows/.github/workflows/sign.yml `
    --source-ref refs/tags/<tag>
```

`<tag>` is the release's tag, such as `v0.9.4`. Give all three options: `--repo` alone also
accepts a file that any other workflow, on any branch of the repository, attested.

> MSIs built by CI runs, from a run's "Artifacts" section, are **unsigned** and for
> testing only. Don't deploy them.

## Install

The MSI installs for the whole machine and must run elevated.

**Interactive:** double-click the MSI and accept the UAC prompt.

**Silent:** from an elevated prompt.

```powershell
msiexec /i hkdfguard-native-windows-0.9.1-win-x64.msi /qn /l*v install.log
```

You can deploy the same command as-is through Intune, Configuration Manager (SCCM) or
Group Policy software installation. Exit code `0` means success and `3010` means success
with a restart required. For anything else, see `install.log`.

### What the installer changes

| Change | Detail |
|---|---|
| Files | `C:\Program Files\HkdfGuard\v1\HkdfGuard.dll` and `hkdfguard.exe`. The folder inherits the Program Files ACL, so only Administrators, SYSTEM and TrustedInstaller can write to it. The location can't be changed. |
| Registry | `HKLM\Software\hkdfguard-native-windows`, value `InstallPath` (`REG_SZ`). Applications read it to find the DLL. |
| Event log | Registers the Application log source `hkdfguard-native-windows`. |
| Local groups | Creates `HkdfGuardUsers` (applications: wrap and unwrap) and `HkdfGuardDeployers` (deployers: wrap, unwrap, and write key files) if they don't already exist. |
| Delivery folders | Runs `hkdfguard setup-delivery-dirs`, which creates `C:\Program Files\HkdfGuard\Delivery` and its `state` subfolder for [envelope delivery](#deliver-deks-in-signed-envelopes) and sets their permissions: owned by Administrators, SYSTEM and Administrators full control, `HkdfGuardDeployers` read on `Delivery` and add-files on `state`, nothing inherited (see [The delivery folder](#the-delivery-folder)). A repair resets both folders' owner and permissions completely, though not the files in them. The install, upgrade or repair fails if either folder has been replaced by a junction or other link, or was made by an account other than SYSTEM or an administrator: see [Troubleshooting](#troubleshooting). |

The installer doesn't set any policy values. Those are left to whatever already manages
machine policy, such as Group Policy, Intune or SCCM.

### Check the install

```powershell
Get-ItemProperty HKLM:\Software\hkdfguard-native-windows | Select-Object InstallPath
Get-ChildItem "C:\Program Files\HkdfGuard\v1"
net localgroup HkdfGuardUsers
net localgroup HkdfGuardDeployers
& "C:\Program Files\HkdfGuard\v1\hkdfguard.exe" --help
```

## Set up a service

A **service name** identifies one KEK, for example `myapp` or `contoso.billing`. Service
names may contain only ASCII letters, digits and `.`, may not start with `.` or contain `..`, are 1 to 128
characters long, and are
case-insensitive. The same name must be used to wrap and to unwrap.

### 1. Decide who can use the key

A machine runs one of two **security models**, set by the
[`SecurityModel`](#securitymodel) policy. **Production is the default**: it applies unless
an administrator sets the value to `1`.

| Role | Production model | Who, on Windows |
|---|---|---|
| **Security admin** | Provisions and retires KEKs. | A local administrator, from an elevated prompt. |
| **Deployer** | Wraps DEKs into key files and deploys them. May also unwrap. | A member of `HkdfGuardDeployers` (or of a group in [`DeployerGroups`](#deployergroups)). Not a local administrator, or the separation from the security admin is only on paper. |
| **Application** | Unwraps key files, and wraps and unwraps ephemeral keys in memory. **Can't persist a key file its own service would accept.** | The service's account, a member of `HkdfGuardUsers`. |

The application's limit is enforced two ways:

- **By Windows:** the key folder lets deployers create files and applications only read
  (see [Where to keep key files](#where-to-keep-key-files)), and each key file `wrap`
  writes carries its own ACL, so an application can't overwrite a deployed key file.
- **By the library:** `hkdfguard_open_file` trusts a key file only if it, and every
  folder above it, is owned by SYSTEM, Administrators, TrustedInstaller, or a direct
  member of a deployer group. A key file the application wrote anywhere else is owned by
  the application, so it's refused.

Under the **developer** model (`SecurityModel` = `1`) the caller's own key files are
trusted too, so one account can provision, wrap to a file and read it back. Use it on
development machines only. Each process that reads a key file under it logs event 1005.

A KEK's access list is fixed **when the KEK is created**. Set up groups and policy *before*
provisioning.

| Who | Access | How they get it |
|---|---|---|
| SYSTEM, `BUILTIN\Administrators` | Full control | Always |
| Local group `HkdfGuardAdmins` | Full control | Only if the group exists when the KEK is created. The installer doesn't create it. |
| Local group `HkdfGuardUsers` | Use (wrap and unwrap) | If the group exists when the KEK is created. The installer creates it. |
| Local group `HkdfGuardDeployers` | Use (wrap and unwrap) | If the group exists when the KEK is created. The installer creates it. |
| Groups listed in [`DeployerGroups`](#deployergroups) | Use (wrap and unwrap) | Policy in force when the KEK is created |
| Groups listed in [`KeyUseGroups`](#keyusegroups) | Use (wrap and unwrap) | Policy in force when the KEK is created |

Usually you add the service's account to `HkdfGuardUsers`, and the account that deploys
key files to `HkdfGuardDeployers`:

```powershell
net localgroup HkdfGuardUsers "NT SERVICE\MyAppService" /add
net localgroup HkdfGuardDeployers "CONTOSO\deploy-agent" /add
```

Deployer membership is read every time a key file is opened. Only **individual accounts**
added **directly** to `HkdfGuardDeployers` count: user accounts (local or domain) and
service accounts (`NT SERVICE\<name>`). A group added to it - local, domain or built-in,
such as `Domain Users` or `Authenticated Users` - is ignored, and so are its members, so
adding a broad group can never make everyone a deployer. Add each deploying account
itself. Remove someone from `HkdfGuardDeployers` and the key files they own stop being
trusted, so redeploy them under a current deployer.

Because the KEK's access list names the group, you can change who has access later by
changing the group's membership. You don't need a new KEK. A running service only picks up
a change of its group membership after it restarts, and that goes for removal too: a service
you take out of the group keeps using the KEK, and the keys it has cached, until you restart
it.

`HkdfGuardAdmins` is optional and for delegating key administration: its members get full
control of every KEK created while the group exists, including the ability to delete those
KEKs, without being local administrators. Most deployments don't need it, since
Administrators and SYSTEM already have full control. If you do, create it **before**
provisioning any service, because a KEK's access list is fixed when it's created:

```powershell
net localgroup HkdfGuardAdmins /add
net localgroup HkdfGuardAdmins "CONTOSO\KeyAdmin" /add
```

Both groups must be local groups on this machine. The installer never creates
`HkdfGuardAdmins`.

> Don't delete and recreate `HkdfGuardUsers` or `HkdfGuardAdmins`. A recreated group gets a
> new SID, so its members would silently lose access to every KEK created earlier.

### 2. Provision the KEK (elevated, once per service)

```powershell
& "C:\Program Files\HkdfGuard\v1\hkdfguard.exe" provision --service-name myapp
```

`provision` creates the KEK if it's missing. If the KEK already exists, `provision` checks
its properties and access list and changes nothing, so it's safe to run on every
deployment.

`provision` then prints the KEK's **fingerprint**, 64 hex characters. Record it with the
service's deployment records:

- `retire` requires it before it will delete the KEK.
- On a later run, `provision` prints it again. If it ever differs from what you recorded,
  the KEK under that service name has been replaced. **Investigate** before wrapping
  anything new under it.

There is no key rotation. If you need a new KEK, provision a new, versioned service name
(for example `myapp.v2`) and wrap new DEKs under it. **Never delete a KEK that is still
needed.** Deleting it makes every DEK wrapped under it unrecoverable.

### 3. Wrap a DEK into a key file (every release)

Run `wrap` as a **deployer** (a member of `HkdfGuardDeployers`) or as an elevated
administrator. Under the production model it refuses any other account before writing
anything: an application can wrap in memory, but not persist the result.

`wrap` uses an existing KEK and never creates one. It reads the DEK as base64 from
**stdin**, so the key never appears on a command line. The key file's ACL lets the owner
read and write and no one else (the owner is Administrators when `wrap` runs elevated).
The optional `--group` adds one group that can only read it. Use it when the application
runs as a different account, and use a dedicated group whose members are only the
service's account. The group must be on this host, as for `KeyUseGroups`; a domain
group is refused. Without `--group`, only the owner can read the file, so an
application running as another account can't open it.

```powershell
$exe = "C:\Program Files\HkdfGuard\v1\hkdfguard.exe"

# One-time: a group for the account that reads the key file.
net localgroup App_1234 /add
net localgroup App_1234 "NT SERVICE\MyAppService" /add

# One-time: the key folder - see "Where to keep key files" below.
& $exe setup-key-dir --path C:\HkdfGuardKeys
& $exe setup-key-dir --path C:\HkdfGuardKeys\myapp

# Every release, as a deployer: generate a random 32-byte DEK and wrap it.
$dek = New-Object byte[] 32
[System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($dek)
[Convert]::ToBase64String($dek) | & $exe wrap `
    --key-file-path C:\HkdfGuardKeys\myapp\myapp.key --service-name myapp `
    --dek-stdin --group App_1234 --force
```

`--force` replaces an existing key file in one step: the new file is written beside it and
renamed over it, so the path always holds one whole key file, old or new. If the
replacement fails, the old file is left as it was. `wrap --force` and `rewrap` take turns
through a lock file, `.hkdfguard.lock`, in the key folder, which `setup-key-dir` makes (or
the first of them to run) and which stays there: one waits up to 30 seconds for the other, so neither can undo the other's
update. They refuse one that any account but SYSTEM, Administrators, its owner and the
deployer groups can open, since whoever can open it can hold it. Don't delete it while
either might be running. The old file's contents are then
overwritten before it is removed. A file at the path larger than 4 KiB is not a key file,
and `--force` refuses to replace it. The wrapped file is always 140 bytes, and records,
authenticated, when its DEK was first wrapped (see [Payload age limits](#payload-age-limits)).
The key
file must be on a real local path. Symbolic links, junctions, SUBST drives, mapped network
drives and hard-linked files are refused, and so are 8.3 short names such as `PROGRA~1`:
spell every folder with its full name. Don't build the path from `%TEMP%` or another
environment variable without expanding it first: Windows can set those variables with short
names (for example `C:\Users\RUNNER~1\AppData\Local\Temp` on GitHub-hosted runners), and a
path containing one is refused.

#### Where to keep key files

Applications read the key file back through the library with the same rules, so the path
must be a plain local NTFS folder that no other account can tamper with - **not**
`C:\ProgramData` (see below). In addition to links and network paths, the
library refuses files on volumes with **Data Deduplication** enabled and **cloud
placeholder files** (OneDrive, Dropbox and similar), because Windows stores both as
reparse points. An application that hits this reports `HKDFGUARD_ERR_FILE_UNTRUSTED`
(-39). Move the file to a plain local folder and wrap it again there.

Configure applications with the key file's **full long path**, the same one you passed to
`wrap`. If an application builds the path from `%TEMP%`, `%USERPROFILE%` or another
environment variable, it must expand it to its long form first with the Windows
`GetLongPathNameW` function, or the library refuses it with -39. Don't assume a framework's
path helpers do this: some keep short names (PowerShell's `Resolve-Path`, for one).

**Who may own and change the folders.** The library also refuses the file with -39 unless:

- the file and every folder above it, **up to and including the drive root**, are owned by
  SYSTEM, Administrators, TrustedInstaller or - under the production model - a direct
  member of a deployer group (under the developer model: the account the application
  runs as), and no other account may write the file or delete, rename, re-permission or
  take ownership of it or those folders;
- every folder **below the drive root** - the key file's own folder and each folder above
  it - lets no other account **create** files or folders in it ("Create files / write
  data" or "Create folders / append data") or change its attributes ("Write attributes",
  "Write extended attributes"). This is the Windows form of the Linux build's rule that
  no directory above a key file may be writable by group or others, sticky (`/tmp`-style)
  or not;
- under the production model, a **deployer group** itself (`HkdfGuardDeployers` or a
  `DeployerGroups` entry) holds nothing on the key file or the folders but, on a folder
  below the drive root, the right to create files and folders in it. Windows grants a
  group's permissions to every member of every group nested in it, and the library can
  vouch only for the group's direct members, so a group may not own, write, delete,
  rename or re-permission anything in the path;
- under the production model, the key file's own ACL is **protected**: it inherits
  nothing from its folder, as the ACL `wrap` writes. A key file copied into the folder
  inherits the folder's ACL and is refused: deploy with `wrap`, or remove the
  inheritance with `icacls <file> /inheritance:r` after checking what is left; and
- the drive is not **removable or optical media** (what Windows reports as a removable or
  CD-ROM drive). A volume prepared on another machine can carry any owner and
  permissions, SYSTEM and Administrators included. A USB disk that Windows reports as a
  fixed drive is judged like any other.

Read access for other accounts is fine everywhere: the file is ciphertext.

The **drive root** is the one exception to the create rule. A default `C:\` lets
Authenticated Users create folders in it; that can't displace a folder already there, and
every folder below the root is judged on its own, so the root is held only to the owner and
write/delete/rename/re-permission rule. (If the create rule applied to the root too, no key
file on `C:` could ever be trusted.) A key file placed directly in the drive root is judged
by the drive-root rule - but keep it in a folder of its own anyway.

What this rules out:

- **`C:\ProgramData` and everything under it.** `C:\ProgramData` itself lets Users create
  files and folders, so a key file anywhere below it is refused, whatever the permissions of
  its own folder. Don't change the permissions of `C:\ProgramData`.
- **`C:\Windows\Temp`**, which lets Users create files and folders.
- **A folder created directly under `C:\` with its default permissions** (such as
  `C:\secrets`): it inherits `Authenticated Users: Modify`, which lets any signed-in user
  create entries in it, or rename the folder away and put their own in its place.
- Any folder that inherited create rights from one of those.

**Only under a key file root.** The library reads key files only beneath a folder the
[`KeyRootPaths`](#keyrootpaths) setting lists - by default just `HkdfGuardKeys` at the
root of the system drive (`C:\HkdfGuardKeys`) - and `wrap` and `rewrap` won't write one
anywhere else. A key file elsewhere is refused with `HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS`
(-40) without being opened. The roots are an allow list **on top of** the rules above, not
instead of them: a folder someone else could change is refused as -39 wherever it is.

**Recommended location: a folder per application under `C:\HkdfGuardKeys`, with inherited
permissions removed**, for example `C:\HkdfGuardKeys\<app>\`. The installer does not create
`C:\HkdfGuardKeys`. From an elevated prompt, on a new host:

```powershell
$exe = "C:\Program Files\HkdfGuard\v1\hkdfguard.exe"
& $exe setup-key-dir --path C:\HkdfGuardKeys
& $exe setup-key-dir --path C:\HkdfGuardKeys\myapp
```

`setup-key-dir` creates one folder, whose parent must exist, together with the writer lock
in it. The folder has its permissions from the moment it exists: owned by Administrators,
nothing inherited, SYSTEM and Administrators full control, Users read, and
`HkdfGuardDeployers` read and create files and folders (to write key files with `wrap`) in
this folder and every subfolder, not on files - each key file `wrap` writes carries its own
ACL. The `HkdfGuardDeployers` entry is added only under the production security model.
The developer model doesn't trust a deployer group in a key folder, so there the group gets
no access, and `setup-key-dir` says so.

**It refuses a folder that already exists, and so should you.** Any local account can create
`C:\HkdfGuardKeys` before you do. It then owns the folder, can leave key files in it, and
can keep a handle open that is allowed to change the folder's permissions. That handle goes
on working after the permissions and the owner are corrected, so a folder "repaired" with
`icacls` looks right and is not. `New-Item -Force` and `icacls /setowner /T` hide exactly
this.

If the folder is already there and you don't know that an administrator made it:

1. Look at its owner and contents: `icacls C:\HkdfGuardKeys` and
   `Get-ChildItem C:\HkdfGuardKeys -Recurse -Force | Get-Acl | Format-Table Path, Owner`.
   Treat key files you didn't deploy as an attack, and investigate.
2. Stop the applications that read from it, and delete the folder. Restart the host if
   something still holds it open.
3. Run `setup-key-dir` as above, and write every key file again with `wrap`, from your own
   DEKs or envelopes. Don't copy the old files back.

**Hosts set up with an earlier version of this guide** used `New-Item -Force` followed by
`icacls /setowner /T`. That leaves no trace of who made the folder. If any non-administrator
could sign in to the host before it was set up, follow the three steps above.

To check a folder at any time:

```powershell
# Only SYSTEM, Administrators, Users (RX) and HkdfGuardDeployers (RX,WD,AD) are listed,
# none of them (I)nherited.
icacls C:\HkdfGuardKeys
icacls C:\HkdfGuardKeys\myapp
```

The application's account needs
read access to every folder on the way (the library reads each folder's permissions), which
the Users grant gives. To restrict that to the application, replace the entry with its
group's on the application's folder:
`icacls C:\HkdfGuardKeys\myapp /remove:g "*S-1-5-32-545" /grant "App_1234:(OI)(CI)RX"`. The key file itself is
protected separately: `wrap` gives it its own non-inherited ACL (the owner, plus
`--group`, read-only).

**Deploy key files with `wrap` (or `rewrap`), never by copying them into place.** Under the
production model a key file needs a protected ACL whose only writers are SYSTEM,
Administrators and its owner: a deployer group's own entry on a file trusts every member of
every group nested in it, so the library doesn't accept one. A copied file inherits the
folder's ACL, the deployer group's create rights included, and is refused (-39). `wrap`
writes the protected ACL itself.

**Key folders prepared by an earlier release** gave `HkdfGuardDeployers` Modify
(`(OI)(CI)M`). The library now refuses them under the production model: Modify lets the
group, and so every member of a group nested in it, rename the folder or change its
attributes. Replace that grant with
`icacls C:\HkdfGuardKeys /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" "HkdfGuardDeployers:(CI)(RX,WD,AD)"`. Key files written by `wrap` keep their own ACL and need
nothing; a key file that was copied into the folder inherits the folder's ACL and must be
written again with `wrap`.

If you must use a folder that already exists, use only one that an administrator made and that
no other account could ever write to, and apply that `icacls` command to it.
`/inheritance:r` drops only *inherited* entries; an entry set on the folder itself survives,
so remove it first with `icacls <folder> /remove:g <account>` - `wrap` names the account
and prints these commands when it refuses a folder. Every folder above it, below the drive
root, must pass too.

`wrap` checks all of this before it reads the DEK or touches a key store, so it never
writes a key file the library would then refuse. It never creates a missing folder (a
folder it made would inherit its parent's permissions, create rights included): create and
prepare the folder first.

If the key file was written by `wrap` run without elevation, it is owned by that user, and
an application running as a different account refuses it. Run `wrap` elevated, or as the
application's own account.

Protect the key file. An older key file for the same service still unwraps, so anyone who
can replace the file can roll it back to an earlier DEK.

### 4. Unwrap at runtime

Applications unwrap the key file by calling `hkdfguard_unwrap_dek` in `HkdfGuard.dll`, or
pass its path to `hkdfguard_encrypt` and `hkdfguard_decrypt`, which keep its DEK inside the
library (see [Encrypt and decrypt sessions](#encrypt-and-decrypt-sessions)). The
command-line tool has no unwrap command; its `decrypt` reveals one encrypted value, never
the DEK. Applications must load the DLL by the full path built from the `InstallPath`
registry value, never by bare file name. See
[Consuming from other languages](../README.md#consuming-from-other-languages) in the README.

## Check or retire a KEK

To see a service's KEK, run `status` from any account that can use the key:

```powershell
& "C:\Program Files\HkdfGuard\v1\hkdfguard.exe" status --service-name myapp
```

It prints the payload version this machine uses (see [ClassicalMode](#classicalmode)), and
whether the KEK of that version is `present`, `absent`, `corrupt`, `unusable`, or, for a
version 2 KEK, `access list invalid`. It also
prints which key store holds the KEK (TPM or software) and its fingerprint. It also lists
any other key under the service's name: in the key store the `KeyStoragePolicy` doesn't
select, or of the other payload version. It never changes anything. It exits `0` when it
got an answer and `1` when it couldn't tell, for example because access was denied.

If the TPM, or Windows' TPM Base Services, is turned off, `status` still reports the software
key store. It adds a note that the TPM could not be checked: a KEK may still be on it.

### Re-wrap key files under a new KEK

`rewrap` moves a key file's DEK to the service's **current** KEK, with a new salt and
nonce, without the DEK ever leaving the library. Use it to migrate DEKs before retiring a KEK,
or after moving a service from the software key store to the TPM. Values encrypted under the
DEK are unaffected, and the DEK keeps its age: the new file carries the original
`dek_created_at`. It is not DEK rotation, which is a new DEK and re-encrypted data.

```powershell
& "C:\Program Files\HkdfGuard\v1\hkdfguard.exe" rewrap --key-file-path C:\HkdfGuardKeys\myapp\myapp.key --service-name myapp --fingerprint <the new KEK's fingerprint, from provision>
```

- **Who may run it:** the same accounts as `wrap`: an elevated administrator or, under the
  production model, a member of a `DeployerGroups` group.
- **What it reads:** the file, with every check an application's read makes. Its access list
  must be the one `wrap` writes: a protected list that grants its owner read, write and
  delete, plus read for at most one account or group that isn't over-broad. A file with a
  Deny entry, any other grant, or wider rights is refused and left unchanged. Wrap the DEK
  again with `wrap --force` instead.
- **`--fingerprint`:** names the KEK the file must be under when `rewrap` returns, as
  `provision` printed it. If the service's current KEK is a different one, nothing changes.
- **A file already under the current KEK** is left alone. That exits `1`, because a re-wrap
  that changes nothing usually means the new KEK was never created. With `--fingerprint`
  naming that KEK, it exits `0`, so a re-run of a migration script succeeds.
- **The result:** the file is replaced in one step in the same folder. The new file is owned
  by the account that ran `rewrap`, and readable by the same single account or group as
  before.
- **What it prints:** the old and new KEK fingerprints and the DEK's creation time.
- **Running applications** pick up the new bytes at their next session refresh, and carry on
  with the same DEK.
- **An old DEK:** a file whose DEK is past `PayloadMaxAgeSeconds` can't be re-wrapped. Mint a
  new DEK instead.
- **Events:** each re-wrap writes event **1016**, but only once the file holds the new
  payload. It is a **warning** when the file moved between key stores, for example from the
  software key store to the TPM: check each one against the key files you meant to move. A
  re-wrap whose new file could not be written writes event **2005**, naming the key file,
  which is unchanged.

**Moving to the TPM.** Under `PreferTpm`, a host that has a TPM KEK for a service still
accepts that service's key files wrapped under its older software KEK, so applications keep
working during the move. The first such file a process opens writes event **1018** (a
warning, once per process). To finish the move:

1. Re-wrap each remaining key file.
2. Check each re-wrap's event 1016.
3. Retire the software KEK with `retire --provider software`.

Applications that hold wrapped DEKs in memory or in their own storage re-wrap them with
`hkdfguard_rewrap_dek` (see the README).

### Retire a KEK

**Retiring a KEK deletes it, and every DEK wrapped under it becomes permanently
unrecoverable.** Retire a KEK only after every key file and stored payload wrapped under it
has been re-wrapped under a newer KEK (above), or every application has moved to a new,
versioned service name (for example from `myapp` to `myapp.v2`), and no payload wrapped
under the old KEK is still needed. From an elevated prompt:

```powershell
& "C:\Program Files\HkdfGuard\v1\hkdfguard.exe" retire --service-name myapp --fingerprint <recorded fingerprint>
```

`retire` deletes the KEK only if its fingerprint matches the one you give. Otherwise it
deletes nothing. It is the only way this product deletes a KEK. Applications can't delete
one: the library has no delete function.

- If a key under the service's name fails its KEK checks, it has no fingerprint. `status`
  reports it as `corrupt`. Retire it with `--corrupt` instead of `--fingerprint`. For a
  version 1 KEK that means a key that isn't a valid P-256 key; for a version 2 KEK, a key
  that isn't the TPM's HMAC-SHA-256 key or the software key store's SP 800-108 key, or that
  is exportable. `--corrupt` refuses a valid KEK, and refuses any key it couldn't check.
- If a version 2 KEK fails only because of its access list - someone widened its ACL -
  `status` reports `access list invalid`, not `corrupt`. The key itself may be fine, so
  `retire --corrupt` refuses it: deleting it would destroy every DEK wrapped under it for a
  problem you can fix. Restore the access list instead (SYSTEM, Administrators and
  `HkdfGuardAdmins` full control, the key-use groups read, nothing else) and run `status`
  again.
- If the service has a key in both the TPM and the software key store, `retire` won't
  choose between them. Run `status`, then add `--provider tpm` or `--provider software`.
- If the TPM is turned off, `retire --fingerprint` still retires a matching KEK in the software
  key store, and notes that the TPM could not be checked. `retire --corrupt` needs
  `--provider software` as well. The service's delivery files are kept, because a KEK on the
  TPM may still need them.
- `retire` acts on the KEK of this machine's payload version. Add `--version 1` or
  `--version 2` to retire the other version's KEK, which `status` lists as unused.

Each retirement is logged as event **1004**, with the service, key store, fingerprint and
the account that ran it. Afterwards the service name can be provisioned again, which
creates a new KEK with a new fingerprint.

## Deliver DEKs in signed envelopes

With a plaintext `wrap`, the DEK passes through the deployment pipeline and travels to the
host. With envelope delivery, the pipeline instead **seals** the DEK. It encrypts the DEK
to an ML-KEM-1024 *delivery key* that this machine holds for the service, and signs the
result with an ML-DSA-87 *signer key*. Then:

1. `wrap --dek-envelope-file` (or `--dek-envelope-stdin`) checks that the signer is
   pinned in this machine's policy, the signature, the service, the validity window and
   replay.
2. Only after those checks does it unseal the delivery key and decrypt the DEK.
3. It wraps the DEK into the same key file that a plaintext `wrap` writes.

The design is in [ADR-0004](adr/0004-signed-ml-kem-dek-delivery.md). The formats are in
[dek-delivery-v1.md](specs/dek-delivery-v1.md), and the Windows specifics in
[dek-delivery-v1-windows.md](specs/dek-delivery-v1-windows.md).

**Requirements.**

- Windows 11 24H2 or Windows Server 2025, with the November 2025 update (CNG's ML-KEM
  and ML-DSA).
- Payload version 2 (`ClassicalMode` not `1`). The delivery key's private half is
  sealed under the service's version 2 KEK.

Elsewhere, the delivery commands fail with `DELIVERY_UNSUPPORTED` and plaintext `wrap`
works as before.

### On the host (elevated, once per service)

```powershell
$exe = "C:\Program Files\HkdfGuard\v1\hkdfguard.exe"
& $exe provision -sn myapp                                  # if not done already
& $exe delivery-key create -sn myapp --public-key-out C:\Temp\myapp.ek
```

`create` prints the delivery key's fingerprint. Send the `.ek` file and the fingerprint
to the pipeline; neither is secret. Running `create` again returns the existing key.
`delivery-key show` writes it out again at any time.

Pin the pipeline's signer key. The pin is the only thing that makes this machine trust the
signer, so get the fingerprint from the pipeline's owner over a channel you already trust
(not alongside the public key file). If you have the public key file,
`delivery-signer fingerprint` prints the command; compare the fingerprint in it with the
one the pipeline gave you before you run it. A public key file proves nothing by itself:
anyone who could change it, or the folder it is in, would choose whom you pin.

```powershell
& $exe delivery-signer fingerprint --public-key signer.pub -sn myapp
reg add HKLM\Software\Policies\HkdfGuard\PinnedSigners /v myapp /t REG_MULTI_SZ /d <fingerprint>
```

The command has no `/f`. If the service already pins a signer, `reg` asks before it
replaces the value. Answer no, and add the new fingerprint to the existing list instead
(for example with `regedit`, or `reg add` with every fingerprint, separated by `\0`).

### In the pipeline

```powershell
# Once: a signer key. Use it for delivery envelopes and nothing else.
hkdfguard.exe signer-key create --private-key-out signer.key --public-key-out signer.pub

# Every release: seal and sign the DEK for one service on one host.
$dekBase64 | hkdfguard.exe seal-dek -sn myapp --to myapp.ek --to-fingerprint <delivery key fingerprint> `
    --expires-in 15m --dek-stdin --sign-key signer.key --out myapp.envelope
```

The pipeline commands need no policy, KEK or elevation.

To sign in a KMS or HSM instead, run `seal-dek --unsigned --signer-public-key <pub>
--message-out m.bin --mu-out mu.bin`. Then sign the message, or the 64-byte `mu` (for
example with AWS KMS's `EXTERNAL_MU`), with ML-DSA-87 (pure, empty context). Finally,
run `attach-signature --envelope <unsigned> --signature <sig> --out <envelope>`, which
verifies the signature before writing the envelope. A signer given only `mu` signs
blind, so keep that key for this one purpose.

### Wrapping from an envelope (every release, as a deployer)

```powershell
& $exe wrap -kf C:\HkdfGuardKeys\myapp\myapp.v1.key -sn myapp `
    --dek-envelope-file myapp.envelope --group App_1234 --force `
    --fingerprint <the KEK's fingerprint, from provision>
```

With `--fingerprint`, nothing is written and the envelope stays usable unless the DEK was
wrapped under that KEK, so a TPM failure can't quietly put it under a software KEK.
`wrap` prints the KEK's fingerprint, the envelope's ID and its signer, and writes event 1015. Deliver a
service's envelopes in the order they were sealed: an envelope that is already used, or
older than one already used, is refused as replayed.

### Receiving a sealed secret (as a deployer)

A password, such as a certificate's, can be delivered the same way, in a file sealed for one
service, one secret name and this host. It uses the service's delivery key and pinned
signers, so there is nothing more to set up. The file is made on Linux, by
`hkdfguard-pipeline seal-secret`; Windows only receives it.

```powershell
& $exe protect -sn myapp -sid ssl.certificate --secret-envelope-file ssl.certificate.sealed `
    -kf C:\HkdfGuardKeys\myapp\ssl.certificate.key --group App_1234
```

`protect` runs the checks `wrap` runs, writes a key file under `wrap`'s rules, and writes
event 1017. The application reads the file with `hkdfguard_open_secret_file` and
`hkdfguard_unwrap_secret`, giving the same secret name. Different secrets, and the DEK, can
arrive in any order; two versions of one secret must arrive in the order they were sealed.

`protect --secret-stdin` or `--secret-file` wraps a plaintext secret instead, unless
`DeliveryRequireSignedSecrets` covers the service.

### Delivery settings

| Value | Type | Default | Meaning |
|---|---|---|---|
| `DeliveryKeyDir` | `REG_SZ` | `%ProgramFiles%\HkdfGuard\Delivery` | Where delivery keys and replay state are kept. Prepare another folder as the installer prepares the default (below). |
| `DeliveryMaxEnvelopeLifetimeSeconds` | `REG_DWORD` | 3600 | 60 to 86400. The age, counted from when it was sealed, from which an envelope or a sealed secret is refused, whatever its own expiry. |
| `DeliveryClockSkewSeconds` | `REG_DWORD` | 300 | 0 to 3600. Clock difference tolerated between pipeline and host. |
| `RequireSignedDelivery` | `REG_DWORD` or `REG_MULTI_SZ` | none | `1`: refuse plaintext `wrap` for every service. A list of service names: for those services only. Every service it covers must have pinned signers. |
| `DeliveryRequireSignedSecrets` | `REG_DWORD` or `REG_MULTI_SZ` | none | The same, for `protect` and plaintext secrets. |
| `PinnedSigners\<service>` | `REG_MULTI_SZ` | none | 1 to 16 signer fingerprints accepted for the service. |

- Any invalid value makes **every** `wrap`, `protect` and delivery-key command fail with
  `POLICY_INVALID` (event 2004), plaintext included, until it is fixed. The message
  names the value.
- A name HkdfGuard doesn't know counts as invalid too, anywhere under
  `HKLM\Software\Policies\HkdfGuard`: a misspelled setting is reported, not ignored. The
  two names above differ in form, so copy them: `RequireSignedDelivery`, but
  `DeliveryRequireSignedSecrets`.
- `RequireSignedDelivery` and `DeliveryRequireSignedSecrets` are deployment controls, not
  security boundaries. `hkdfguard.exe` enforces them; an application calling
  `hkdfguard_wrap_dek` or `hkdfguard_wrap_secret` is not bound by them.
- Upgrade HkdfGuard before setting a value that is new in a version.

### The delivery folder

```text
Delivery\                   SYSTEM, Administrators: full; HkdfGuardDeployers: read
Delivery\<service>.dk       the delivery key (its private half sealed under the KEK)
Delivery\<service>.dk-prev  the previous key, after a rotation
Delivery\state\             SYSTEM, Administrators: full; HkdfGuardDeployers: add files,
                            and modify the files they add
Delivery\state\<service>.state, .lock   replay state and lock
Delivery\state\<service>@<secret>.state  replay state of one secret
Delivery\state\.sentinel   keeps state from ever being empty; only an administrator
                            can delete it, and setup-delivery-dirs puts it back
```

- The folder and everything above it must be owned and writable only by SYSTEM,
  Administrators and TrustedInstaller. `state` may also be written by deployers.
- If the folder is missing, `wrap` and `delivery-key` say how to create it: repair the
  install, or run `hkdfguard setup-delivery-dirs` from an elevated prompt. Either one
  creates both folders and resets their owner and permissions completely. That also
  applies to a `DeliveryKeyDir` elsewhere. Neither one changes the files in the folders;
  the library checks each file when it opens it.
- Deployers can add files to `state` and change the files they added, but can't delete,
  rename or re-permission the folder, or make subfolders in it. Don't add rights for them
  there: with only add-files on an *empty* folder, an account can turn it into a junction.
  The `.sentinel` file keeps it from being empty.
- Keep it on a local disk that survives restarts. Losing it loses the delivery keys,
  and the pipeline must then pin a new one.
- A deployer can delete a service's replay state, so the state cannot stop replay
  against a deployer. Each envelope still needs a pinned signer's signature, has a short
  lifetime, and is bound to this host's delivery key.

### Rotation and retirement

- `delivery-key rotate -sn <name> --public-key-out <path>` makes a new current key. The
  previous key is still accepted, so envelopes already sealed to it still work.
- Once the pipeline uses the new key, `delivery-key retire -sn <name> -fp <old
  fingerprint>` removes the previous one. Both changes are logged as event 1014.
- Retiring the service's last version 2 KEK also deletes its delivery files.
- To stop trusting a signer, remove its fingerprint from `PinnedSigners`. The next
  `wrap` refuses its envelopes.

## Machine policy settings

All settings are values under `HKLM\Software\Policies\HkdfGuard`. Set them with Group
Policy, Intune or SCCM, or with `reg add` for testing. The eight below are read on every
call, so a change takes effect without a restart. The seven `Session*` values for encrypt
and decrypt are described in [Encrypt and decrypt sessions](#encrypt-and-decrypt-sessions).

### ClassicalMode

`REG_DWORD`. Selects the payload version - the cryptography - this machine uses for every
KEK, wrap and unwrap.

| Value | Payload version | KEK |
|---|---|---|
| absent or `0` | **2, post-quantum** (the default) | A symmetric key used as an HMAC-SHA-256 PRF: an HMAC key in the TPM, or an SP 800-108 key in the software key store. No public key, so nothing a quantum computer could break. |
| `1` | 1, classical | A P-256 ECDH key in the TPM or the software key store. |

Anything else, or a value of the wrong type, makes every call fail with
`invalid machine policy`.

**Set it before the first `provision` and leave it.** A machine uses exactly one version.
Each version has its own KEK, and a key file wraps under one: unwrap refuses a key file of
the other version (`HKDFGUARD_ERR_PAYLOAD_VERSION_REFUSED`) before it opens any key, and
nothing falls back from one version to the other. Changing the setting later makes every
existing key file unreadable until it is changed back. To move a service to the other
version, set the value, provision the service (which creates that version's KEK, with a
new fingerprint) and wrap its DEKs again.

Where a version 2 KEK lives - like every KEK, a non-exportable machine key with the usual
KEK access list, which the key store checks on every use:

| Key store | Version 2 KEK |
|---|---|
| TPM | An HMAC-SHA-256 key named `hkdfguardwin_<service>_v1_hmac` in the Microsoft Platform Crypto Provider. The TPM made the key and only it can use it. |
| Software | An SP 800-108 HMAC key named `hkdfguardwin_<service>_v1_kdf` in the Microsoft Software Key Storage Provider. |

A TPM is used for version 2 only if the Microsoft Platform Crypto Provider can be opened,
reports a TPM, and can create the HMAC-SHA-256 key. If not:

- Under `PreferTpm`, the KEK goes in the software key store instead (event 1001), as it
  does for version 1.
- Under `RequireTpm`, the call fails with `HKDFGUARD_ERR_PROVIDER_UNAVAILABLE` and event
  **2008** names the reason.

Either way, nothing falls back to version 1. On a machine whose TPM can't do version 2 and
that must keep using the TPM, set `ClassicalMode` to `1` before provisioning.

If the TPM is cleared, every TPM KEK - of either version - is lost, and the key files
wrapped under it can't be recovered. Retire it, provision again, and wrap new DEKs.

```powershell
reg add HKLM\Software\Policies\HkdfGuard /v ClassicalMode /t REG_DWORD /d 1 /f   # classical (version 1) only
```

### KeyStoragePolicy

`REG_DWORD`. Selects where KEKs are stored.

| Value | Name | Behavior |
|---|---|---|
| absent or `0` | PreferTpm | Use the TPM if it's available, otherwise the software key store. |
| `1` | RequireTpm | TPM only. Fails rather than falling back, and refuses to unwrap payloads protected by a software KEK. |
| `2` | SoftwareOnly | Always use the software key store. |

Any other value, or a value of the wrong type, makes **every call fail** with
`invalid key storage policy`. It isn't treated as the default.

The policy also decides where an existing KEK is *looked for*. Changing it after keys
exist can make those keys unreachable. For example, switching to `RequireTpm` blocks KEKs
held in the software key store.

```powershell
reg add HKLM\Software\Policies\HkdfGuard /v KeyStoragePolicy /t REG_DWORD /d 1 /f
```

### KeyUseGroups

`REG_MULTI_SZ`. Extra groups that are granted use access on **newly created** KEKs. The
setting doesn't affect KEKs that already exist. Each entry must be a group name or an
`S-1-...` SID that:

- resolves to a real group, not a user account;
- is host-local, meaning in this machine's own accounts, `BUILTIN`, `NT AUTHORITY` or
  `NT SERVICE`. Domain groups are refused, even on a domain-joined machine;
- isn't over-broad. `Everyone`, `Authenticated Users`, `BUILTIN\Users`, `BUILTIN\Guests`,
  `NT AUTHORITY\Local account`, `NT SERVICE\ALL SERVICES`, `This Organization`, the
  logon-type groups (including `TERMINAL SERVER USER`), the authentication-package
  groups (`NTLM Authentication`, `SChannel Authentication`, `Digest Authentication`,
  `Cloud Account Authentication`), `IUSR` (every anonymous IIS request), `IIS_IUSRS`
  (every IIS application pool), `DIALUP`, `OTHER ORGANIZATION`, the local SAM's `None`
  group (every local account's primary group; `Domain Users` on a domain), and the
  anonymous and NULL principals are all refused.

One invalid entry makes provisioning fail, and no KEK is created.

```powershell
reg add HKLM\Software\Policies\HkdfGuard /v KeyUseGroups /t REG_MULTI_SZ /d "App_1234\0App_5678" /f
```

### SecurityModel

`REG_DWORD`. Selects whose key files the library trusts. See
[Decide who can use the key](#1-decide-who-can-use-the-key) for the roles.

| Value | Model | Key files trusted when owned by |
|---|---|---|
| absent or `0` | Production | SYSTEM, Administrators, TrustedInstaller, or a direct member of a deployer group (a deployer group itself may only create entries in a key folder) |
| `1` | Developer | SYSTEM, Administrators, TrustedInstaller, or the account reading the file |

Any other value, or a value of the wrong type, makes every key-file read and every `wrap`
fail with `invalid machine policy`. It isn't treated as the default. Wrapping and
unwrapping in memory work the same under both models. `hkdfguard.exe status` shows the
model in force.

```powershell
reg add HKLM\Software\Policies\HkdfGuard /v SecurityModel /t REG_DWORD /d 1 /f   # developer machines only
```

### DeployerGroups

`REG_MULTI_SZ`. Groups whose direct members are trusted, under the production model, to
have written key files, in addition to `HkdfGuardDeployers`. Each entry is vetted exactly
like a [`KeyUseGroups`](#keyusegroups) entry: a host-local group, not over-broad. One
invalid entry makes every key-file read and every `wrap` fail. Each group is also granted
use access on KEKs created while it is listed, since deployers wrap.

```powershell
reg add HKLM\Software\Policies\HkdfGuard /v DeployerGroups /t REG_MULTI_SZ /d "Deploy_1234" /f
```

### KeyRootPaths

`REG_MULTI_SZ`. The folders key files may be in. The library reads a key file only if one
of these folders is in its path - the file's own folder or any folder above it - and
`wrap` and `rewrap` refuse to write one anywhere else, after the folder checks and before
the DEK is read. A key file outside every root gets `HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS`
(-40). It is never opened, not even to see what it is, and event 2003 records the refusal
with the path and the roots in force. The counterpart of the Linux build's
`key_files.roots`.

- **Default.** Without the value, `HkdfGuardKeys` at the root of the system drive
  (`C:\HkdfGuardKeys`), the location [Where to keep key files](#where-to-keep-key-files)
  recommends. The installer doesn't create it.
- **Listing roots replaces the default.** To keep it, list it too.
- **Any depth.** `C:\HkdfGuardKeys` allows `C:\HkdfGuardKeys\orders\dek.key`. A root itself
  is not a key file.
- **Compared folder by folder**, without regard to case, not as text: `C:\Keys` does not
  allow `C:\Keys-old\a.key`.
- **Compared as written, never resolved.** Name each folder by its long name on a local
  drive (`C:\Program Files\...`, not `C:\PROGRA~1\...`, and not a mapped or SUBST drive).
  The library already refuses key-file paths that pass through a link, a short name or a
  SUBST drive, so a root spelled any other way would match nothing.
- **Invalid values.** An empty list, a relative path, a UNC, `\\?\` or device path, a drive
  root (`D:\`), a path with an empty, `.` or `..` component or any of `<>:"|?*`, the same
  folder twice, more than 64 roots, or a value that isn't a `REG_MULTI_SZ` make every
  key-file read and every `wrap` fail with `POLICY_INVALID` (-9). An allow list
  that allows nothing, or everything, is almost certainly a mistake.

A session re-reads its key file at every refresh with the setting as it is then, so a key
file whose folder is removed from the roots fails each refresh, and after
`SessionMaxRefreshFailures` its session is suspended, as for any key file that stops
passing its checks.

```powershell
# Allow key files under D:\AppKeys as well as the default.
reg add HKLM\Software\Policies\HkdfGuard /v KeyRootPaths /t REG_MULTI_SZ /d "C:\HkdfGuardKeys\0D:\AppKeys" /f
```

### AuditUnwrapSuccess

`REG_DWORD`. Only an explicit `0` turns off the "DEK unwrapped" event (1003), for example
for an application that unwraps often. Every other event, including failed unwraps, is
always logged.

```powershell
reg add HKLM\Software\Policies\HkdfGuard /v AuditUnwrapSuccess /t REG_DWORD /d 0 /f
```

### SetupMinDelayMs

`REG_DWORD`, in milliseconds. The minimum time each setup call (`hkdfguard_create_kek`,
`hkdfguard_kek_exists`) takes, whatever its outcome. Setup calls also run one at a time.
This limits how hard a misbehaving application can drive the TPM. Wrapping and unwrapping
are never slowed.

| Value | Behavior |
|---|---|
| absent | 1000 ms. |
| `0` to `60000` | That many milliseconds. `0` turns the delay off. |
| anything else (above `60000`, or the wrong type) | 1000 ms, the same as absent. |

Provisioning with the CLI makes two setup calls, so it takes about two seconds.

```powershell
reg add HKLM\Software\Policies\HkdfGuard /v SetupMinDelayMs /t REG_DWORD /d 1000 /f
```

### Payload age limits

Every wrapped DEK records, inside the authenticated part of the payload, when it was first
wrapped (`dek_created_at`, from the machine's clock). Nothing can change it without the KEK,
and re-wrapping keeps it, so it is the DEK's age. Two optional values bound that age, for
key files, in-memory wrapped DEKs and `hkdfguard_unwrap_dek` alike:

| Value | Range | Meaning |
|---|---|---|
| `PayloadEncryptMaxAgeSeconds` | 60-315360000 | A DEK older than this can no longer encrypt (`HKDFGUARD_ERR_KEY_ROTATION_REQUIRED`, -119); it still decrypts. Prompts rotation without making data unreadable. `hkdfguard_unwrap_dek` can't apply it. |
| `PayloadMaxAgeSeconds` | 60-315360000 | A DEK older than this can't be used at all (`HKDFGUARD_ERR_PAYLOAD_EXPIRED`, -120): unwrap, opening a session, and every encrypt and decrypt on an open one, which is ended and wiped. |

Both are REG_DWORD values, absent by default (no limit). `PayloadEncryptMaxAgeSeconds`
above `PayloadMaxAgeSeconds`, or a value out of range, makes the policy invalid
(`HKDFGUARD_ERR_POLICY_INVALID`, event 2004). While either is set, a payload dated more than
300 seconds in the future is refused as expired. Open sessions apply the limits to the
second; a policy change reaches them at their next refresh.

```powershell
# Stop encrypting with DEKs older than 30 days; refuse DEKs older than a year.
reg add HKLM\Software\Policies\HkdfGuard /v PayloadEncryptMaxAgeSeconds /t REG_DWORD /d 2592000 /f
reg add HKLM\Software\Policies\HkdfGuard /v PayloadMaxAgeSeconds /t REG_DWORD /d 31536000 /f
```

The time is only as right as the machine's clock when the DEK was wrapped, and a wrap whose
clock reads before 2026-01-01 fails. It is an authenticated claim from the host, not a
trusted timestamp. The limits bound how old a genuine payload can be; they don't stop an
older copy of a key file being put back within them. Event 2014 records each DEK refused or
ended by a limit, once per payload and limit per process.

## Encrypt and decrypt sessions

`hkdfguard_encrypt` and `hkdfguard_decrypt` let an application encrypt and decrypt its own
data, such as configuration values, with the DEK in a key file, without the DEK ever
reaching the application. The first call for a key file reads it with every check an
unwrap makes and keeps its DEK in locked memory inside the library: that is the key file's
*session*. Later calls reuse it without reading the file or reaching the key store. The
[README](../README.md#encrypt-and-decrypt) describes the calls; this section covers what an
administrator configures.

A session is kept honest in the background:

- **Refresh.** Every `SessionRefreshSeconds` the library re-reads the key file and unwraps
  the DEK again, re-checking the KEK, its access list and the policy. Revoking an account's
  KEK access, or making its key file untrusted, takes effect within one interval.
- **Suspension.** After `SessionMaxRefreshFailures` failed refreshes in a row, the keys are
  wiped and calls fail with `HKDFGUARD_ERR_SESSION_SUSPENDED` (event 2009) until a refresh
  succeeds (event 1009). However the refresher is delayed, and even across sleep or
  hibernation, keys are never used more than
  `SessionRefreshSeconds × (SessionMaxRefreshFailures + 1)` after their last successful
  refresh. With the defaults, that is 4 minutes.
- **A new key file** at the path - a new release's DEK - ends the session at the next
  refresh; the next call uses the new DEK.
- **Idle eviction.** A session unused for `SessionIdleSeconds` is wiped.

### Session settings

Seven `REG_DWORD` values under `HKLM\Software\Policies\HkdfGuard`. They're read when a
session opens and by every refresh, so a change reaches open sessions within one refresh
interval, without a restart. An absent value takes its default; with no policy key at all,
every value takes its default, as for the other settings.

Unlike `SetupMinDelayMs`, a session value that is present but of the wrong type or out of
range makes the whole session policy invalid: no session opens, refreshes fail, and open
sessions are suspended after their next `SessionMaxRefreshFailures` refreshes. Event 2004
is logged. The same applies to `SessionMaxRefreshFailures` `0` without
`SessionAllowFailOpen` `1`.

| Value | Default | Range | Meaning |
|---|---|---|---|
| `SessionRefreshSeconds` | 60 | 1-300 | Seconds between refreshes. Lower notices revocation sooner, at the cost of a key store operation (a TPM command for a TPM KEK) per session per interval. |
| `SessionMaxRefreshFailures` | 3 | 0-100 | Failed refreshes in a row before a session is suspended. Higher rides out a longer key store or TPM outage; lower stops using revoked keys sooner. `0` never suspends (see `SessionAllowFailOpen`). |
| `SessionAllowFailOpen` | 0 | 0-1 | Must be `1` before `SessionMaxRefreshFailures` may be `0`. A fail-open session keeps its keys however many refreshes fail, so a revoked or deleted KEK doesn't stop it; each one is logged as event 1010. Use only where availability matters more than revocation. |
| `SessionIdleSeconds` | 900 | 1-86400 | Seconds a session may go unused before its keys are wiped. |
| `SessionMaxSessions` | 8 | 1-64 | Most sessions one process may hold. A session is one key file used by one identity (see [Impersonating services](#impersonating-services)). A first call past the limit fails with `HKDFGUARD_ERR_SESSION_LIMIT_REACHED`. Lowering it ends no open session. Raising it needs more locked memory: see below. |
| `SessionMaxWrappedSessions` | 16 | 1-256 | Most wrapped-key sessions one process may hold: DEKs an application passes in memory to `hkdfguard_encrypt_wrapped` / `hkdfguard_decrypt_wrapped` rather than as a key file. Counted separately from `SessionMaxSessions`, so neither kind can use up the other's places. Each needs locked memory, as a key-file session does. |
| `SessionRequireLockedMemory` | 1 | 0-1 | `1` refuses to open a session whose keys can't be locked into RAM (`HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`). `0` opens it anyway, with keys that may be paged out, and logs event 1012 once per process. Prefer raising the working set to setting `0`. |
| `SessionUseVbsEnclave` | 0 | 0-1 | Keep the keys in a VBS enclave. This release has no enclave support: `1` makes every session open fail with `HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`, and event 2005 says why. It never silently falls back to ordinary memory. |

```powershell
# Notice revocation within 30 seconds, and suspend after 2 minutes of failures.
reg add HKLM\Software\Policies\HkdfGuard /v SessionRefreshSeconds /t REG_DWORD /d 30 /f
reg add HKLM\Software\Policies\HkdfGuard /v SessionMaxRefreshFailures /t REG_DWORD /d 3 /f

# Wipe keys unused for 5 minutes.
reg add HKLM\Software\Policies\HkdfGuard /v SessionIdleSeconds /t REG_DWORD /d 300 /f

# A host that uses up to 16 key files (raise its working set to match - see below).
reg add HKLM\Software\Policies\HkdfGuard /v SessionMaxSessions /t REG_DWORD /d 16 /f

# Fail open: keep keys through any key store outage. Both values are needed.
reg add HKLM\Software\Policies\HkdfGuard /v SessionAllowFailOpen /t REG_DWORD /d 1 /f
reg add HKLM\Software\Policies\HkdfGuard /v SessionMaxRefreshFailures /t REG_DWORD /d 0 /f
```

### Locked memory and the working set

Each session's keys are locked into RAM with `VirtualLock`, so they're never written to
the page file. Windows limits how much a process can lock by its **minimum working set**,
and the library never raises that itself: the application (the host) does.

- One session locks **28 KiB**. Most of it is the CNG key objects of the session's pooled
  key handles, which are key material too.
- The process locks **4 KiB** more, once, for the library's own per-process keys.
- Windows' default minimum working set is 200 KiB, which fits about **6 sessions** in a
  process that locks nothing else - fewer than the default `SessionMaxSessions` of 8.

So an application that uses more than two or three key files (counting each identity that
uses one separately) should raise its minimum and maximum working set, once, before its
first encrypt or decrypt call, by:

```
4 KiB + 28 KiB × (SessionMaxSessions + wrapped-key sessions it holds at once)
```

That is 228 KiB for the default of 8 key files and no wrapped keys, and 1,796 KiB for the
ceiling of 64. A wrapped-key session (one per in-memory DEK in use) locks the same 28 KiB. Add room for
anything else the process locks. If it doesn't, the first call past what fits fails with
`HKDFGUARD_ERR_MEMORY_PROTECTION_FAILED`, and event 2005 says to raise the working set.

In C or C++:

```c
SIZE_T min_ws, max_ws;
DWORD flags;
const SIZE_T more = 4096 + 8 * 28 * 1024;   /* SessionMaxSessions = 8 */
GetProcessWorkingSetSizeEx(GetCurrentProcess(), &min_ws, &max_ws, &flags);
SetProcessWorkingSetSizeEx(GetCurrentProcess(), min_ws + more, max_ws + more,
                           QUOTA_LIMITS_HARDWS_MIN_DISABLE | QUOTA_LIMITS_HARDWS_MAX_DISABLE);
```

In .NET (raise the maximum first: the minimum can't exceed it):

```csharp
var self = System.Diagnostics.Process.GetCurrentProcess();
nint more = 4096 + 8 * 28 * 1024;            // SessionMaxSessions = 8
self.MaxWorkingSet = self.MaxWorkingSet + more;
self.MinWorkingSet = self.MinWorkingSet + more;
```

Raising the working set needs the "Increase a process working set" right
(`SeIncreaseWorkingSetPrivilege`), which Windows grants to Users by default; a service
account normally has it. `QUOTA_LIMITS_HARDWS_*_DISABLE` keeps both limits soft, as they
are by default: the process isn't held to them, and only the locked pages are guaranteed to
stay in RAM. [examples/encrypt_decrypt.cpp](../examples/encrypt_decrypt.cpp) shows it in a
complete program.

Event 1008, logged when each session opens, records what the session got as
`memory_protection`: `0x13` is locked (0x01), kept out of Windows Error Reporting's crash
reports (0x02) and between guard pages (0x10), which is what every session should show. A
session without 0x01 was opened unlocked under `SessionRequireLockedMemory` `0`.

### Impersonating services

A session belongs to the identity that opened it: the calling thread's token, which for a
service acting for its clients (IIS, WCF, RPC or named-pipe servers that impersonate) is
the client's. Each client identity gets its own session, needs its own read access to the
key file and use of the KEK, and counts against `SessionMaxSessions`. The identity is the
token's logon session, user, integrity level, whether it is restricted or an
AppContainer, and its groups, privileges and claims, so even one account's elevated and non-elevated tokens are two identities.

- Size `SessionMaxSessions`, and the working set, for the clients served at once, or have
  the service revert to its own identity (`RevertToSelf`) before encrypting or decrypting
  its own data, so all its calls share one session.
- The background refresh of a client's session runs impersonating that client, so removing
  the client's access suspends only its session. Its failures are logged with the client as
  the event's User.
- A client that allows only identification-level impersonation can't open a session: the
  call fails with `HKDFGUARD_ERR_KEK_ACCESS_DENIED`, since its session could never be
  refreshed as it.

### Replacing a key file

Deploy a new key file as usual (`hkdfguard.exe wrap --force`, or write it elsewhere in the
folder and rename it over the old one). Open sessions keep using the old DEK until their
next refresh notices the new file, then end; the next call uses the new DEK. A refresh
that finds the old file gone, or unreadable, counts as a failure, so replace the file
rather than deleting it first.

While the file is being replaced, it is open for writing, and the library never reads a key
file that another handle can change. A call that opens a session at that instant fails with
`HKDFGUARD_ERR_FILE_IO`; the next call succeeds. Applications that retry on a failed call
need no change. A refresh that lands in that instant counts as one failed refresh.

## Monitoring and auditing

Events go to the Windows **Application** log, source `hkdfguard-native-windows`. Each
event names the operation, the service, the result and the calling process. The event's
User field is the calling account.

| ID | Level | Meaning |
|---|---|---|
| 1000 | Information | A KEK was created. |
| 1001 | Warning | A KEK was created in the software key store because the TPM couldn't be used under `PreferTpm`. It isn't hardware-protected. |
| 1002 | Information | A DEK was wrapped. |
| 1003 | Information | A DEK was unwrapped. Wrap and unwrap events record the payload version and the DEK's `dek_created_at`. |
| 1004 | Warning | A KEK was retired (deleted) with `hkdfguard.exe retire`. Every DEK wrapped under it is now unrecoverable. Names the service, key store, fingerprint and account. |
| 1005 | Warning | A process read a key file under the **developer** security model, which trusts the caller's own key files. Logged once per process. **Investigate** on any production machine and remove `SecurityModel`. |
| 2000 | Warning | Access denied: an unauthorized account used a KEK, or provisioning ran without elevation. |
| 2002 | Error | An existing KEK has an access list this library would never create. **Investigate.** |
| 2003 | Warning | Unwrap rejected a tampered, corrupted or misdirected payload, or one of the payload version this machine doesn't use. Also: a key file was refused as outside every [`KeyRootPaths`](#keyrootpaths) folder (`HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS`, naming the file and the roots), or as untrusted or malformed by a session, `hkdfguard_open_file` or `hkdfguard_open_secret_file` (for those two, also as too short or too long to be a payload). A key file refused as untrusted can mean someone replaced it, or changed the permissions of its folder. |
| 2004 | Error | Policy is misconfigured (`KeyStoragePolicy`, `ClassicalMode`, `SecurityModel`, `KeyUseGroups` or a `Session*` value), so calls fail. |
| 2005 | Error | The key store or cryptography layer failed. Also: a session's keys couldn't be locked into RAM (raise the working set - see [Locked memory and the working set](#locked-memory-and-the-working-set)), or `SessionUseVbsEnclave` is `1`. |
| 2006 | Error | An application asked the library to read a key file that looks like an *unwrapped* key (32 raw bytes, optionally followed by one line ending (LF or CRLF), or its hex or base64), so it may be a plaintext key on disk. The event names the file; none of its contents are logged. **Investigate**, remove the file and re-mint that DEK. |
| 2007 | Warning | An application made more than 10 setup calls (`create_kek` / `kek_exists`) in one process. These should run once at startup; it is probably calling them per request. Logged once per process. |
| 2008 | Error | Payload version 2 is unavailable: the TPM can't be used for it, and the `KeyStoragePolicy` (or a TPM KEK or key file) rules out the software key store. Names the reason - the Platform Crypto Provider can't be opened, no TPM, or the TPM can't create the HMAC-SHA-256 key - and the fixes. See [ClassicalMode](#classicalmode). |
| 1008 | Information | An [encrypt and decrypt session](#encrypt-and-decrypt-sessions) opened. Names the key file (or, for a DEK passed in memory, `key_source=payload`), `dek_created_at`, KEK fingerprint, a SHA-256 of the key file, the session settings, and `memory_protection` (`0x13` expected). |
| 1009 | Information | A suspended session's refresh succeeded; calls work again. |
| 1010 | Warning | A session opened fail-open (`SessionMaxRefreshFailures` 0): it keeps its keys even if its KEK is revoked. |
| 1011 | Warning | A key has made 2^28 encryptions in one process. Plan to rotate the DEK: at 2^31 encryption with it stops in that process. |
| 1012 | Warning | A session's keys couldn't be locked into RAM and `SessionRequireLockedMemory` 0 allowed it, so they may be paged out. Once per process. Raise the process's working set. |
| 2009 | Error | A session was suspended and its keys wiped: its refreshes kept failing (`reason=refresh_failures`, with the last failure's code) or were overdue (`reason=expired`). The refresh failures themselves are logged as 2000, 2003, 2004 or 2005 with `op=session_refresh`. |
| 2010 | Error | A key reached its encryption limit (2^31) in one process; encryption with it now fails there. Rotate the DEK. |
| 2011 | Warning | Values failed authentication on decrypt: tampered with, or decrypted with the wrong key file, name, purpose or algorithm. The first failure, then at most one event per minute per session, with a count. |
| 1013 | Information | A service's delivery key was created. |
| 1014 | Warning | A delivery key was rotated or retired. |
| 1015 | Information | A DEK was wrapped from a signed envelope: names the envelope, signer and delivery key. Written instead of 1002. |
| 1017 | Information | A secret was wrapped from a sealed secret: names the secret, the sealed secret, its signer and the delivery key. Written instead of 1002. |
| 2012 | Error or Warning | `wrap` refused an envelope, or `protect` a sealed secret; `reason` says why. Error (investigate) for an unpinned signer, a bad signature, a replay or a failed decryption; warning for expiry, wrong service and the like. |
| 2013 | Warning | `RequireSignedDelivery` refused a plaintext DEK, or `DeliveryRequireSignedSecrets` a plaintext secret. |
| 2015 | Warning | `wrap` or `protect` decrypted a delivery but stopped before recording it, for example after a wrong `--fingerprint` or a failed write. The key file may or may not have been written: compare `payload_sha256` with it. The same envelope can be delivered again. |
| 1016 | Information or Warning | A DEK was re-wrapped under the service's current KEK (`hkdfguard.exe rewrap` or `hkdfguard_rewrap_dek`): old and new payload SHA-256 and KEK fingerprints, old and new key store, `dek_created_at`, and the key file when the CLI did it. A warning when the key store changed: check that the file was one meant to move. The CLI writes it only once the key file holds the new payload. |
| 1018 | Warning | Under `PreferTpm`, a payload wrapped under the software key store was used for a service that also has a TPM KEK. Re-wrap the remaining key files, then retire the software KEK. Once per process. |
| 2014 | Warning | A DEK was refused or its session ended by a [payload age limit](#payload-age-limits): `limit=encrypt` or `limit=max`, `dek_created_at`, the key file or `payload_sha256`, and `future=true` for a payload dated ahead. Once per payload and limit per process. |

Wrap and unwrap events include a SHA-256 of the wrapped payload, so each unwrap can be
traced to the wrap that produced it. To compare against a key file:
`(Get-FileHash C:\HkdfGuardKeys\myapp\myapp.key -Algorithm SHA256).Hash.ToLower()`.

```powershell
Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='hkdfguard-native-windows']]]" -MaxEvents 50 |
    Format-Table TimeCreated, Id, LevelDisplayName, UserId, Message -Wrap
```

Any local user can write to the Application log, so treat these events as an operational
aid, not tamper-proof evidence. Forward them to your SIEM for retention and alerting. Events
2002, 2006, 2003, 2008, 2009, 2010, 2011, 2012, 2014, 1010, 1005, 1004 and 1001 are good candidates for
alerts.

## Upgrade

Install the newer MSI the same way as the first install. It removes the previous version
first. Existing KEKs, groups and policy settings aren't affected.

**Key files must be under a key file root.** Builds from this release on read key files
only beneath a [`KeyRootPaths`](#keyrootpaths) folder, by default `C:\HkdfGuardKeys`. Before
upgrading a machine whose key files are anywhere else, set `KeyRootPaths` to list their
folders, or move them: otherwise every read fails with `HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS`
(-40) and event 2003.

**Upgrading resets the delivery folders, and stops at a junction.** Earlier versions let
`HkdfGuardDeployers` modify the `state` folder itself. A deployer could therefore have
emptied it and turned it into a junction pointing elsewhere. The library never used such a
folder, but the installer would have changed permissions through it. The upgrade now
refuses a `Delivery` or `state` folder that is a junction or other link: the install fails
with a message naming it, and nothing is changed through it.

Treat that as a possible attack. To clean up:

1. See where it points: `fsutil reparsepoint query "C:\Program Files\HkdfGuard\Delivery\state"`.
2. Check the target folder's permissions with `icacls`.
3. Remove the link itself, never its target, with `rmdir "C:\Program Files\HkdfGuard\Delivery\state"`. Do not use `/s`.
4. Upgrade again.

The replay state goes with it; see [The delivery folder](#the-delivery-folder) for what that
means.

**0.9.4 changes the wrapped-key format.** Payloads now record when their DEK was created,
and grow from 132 to 140 bytes. Key files written by earlier builds fail with
`HKDFGUARD_ERR_FILE_TOO_SHORT` and must be wrapped again with `wrap` from the DEK's source
(or a new DEK); `rewrap` can't read them. Pending delivery envelopes are unaffected.

Applications that have the DLL loaded keep it locked. Stop those services before
upgrading, or Windows Installer will ask to close them or schedule a restart. Installing an
older version over a newer one is blocked.

## Uninstall

```powershell
msiexec /x hkdfguard-native-windows-0.9.1-win-x64.msi /qn /l*v uninstall.log
```

You can also uninstall **HkdfGuard for Windows** from **Settings → Apps**. Uninstalling removes the files, the
`InstallPath` value and the event source registration. It deliberately keeps:

- **All KEKs.** Deleting a KEK destroys every DEK wrapped under it.
  To remove one on purpose, [retire](#check-or-retire-a-kek) it before you uninstall.
- **The `HkdfGuardUsers` group.** A recreated group would get a new SID and lose access to
  existing KEKs.
- **Policy values** under `HKLM\Software\Policies\HkdfGuard`.
- **The delivery folder** `C:\Program Files\HkdfGuard\Delivery`, with its delivery keys and
  replay state.

## Troubleshooting

The command-line tool exits with `0` on success, `2` for a usage or argument error (nothing
was attempted) and `1` for an operational failure. On failure it prints an `error:` line.

| Message contains | Likely cause | What to do |
|---|---|---|
| `no KEK is provisioned for this service` | `wrap` ran before `provision`, or the service name differs. | Run `provision` elevated with the same service name. |
| `this account is not authorized to use it` | Not elevated during `provision`, or the account isn't in a group on the KEK's access list. | Run `provision` from an elevated prompt. For `wrap`/unwrap, add the account to `HkdfGuardUsers` and restart the service. |
| `KEK provider/key open or create failed` | Under `RequireTpm`: no usable TPM. Otherwise, the key store failed. | Check the TPM (`Get-Tpm`) and event 2005 for details. |
| `a KEK already exists under this service name, but its ACL is ...` | The existing KEK's access list was changed, or a key was planted under that name. It was left untouched. | Investigate it as a security event. To move on, provision a new versioned service name. |
| `wrapped payload was not produced under this service's current KEK` | The key file belongs to a different service or a different KEK. | Check the service name, and that the file was wrapped on this machine. |
| `hkdfguard_open_file would refuse to read a key file there` | `wrap`'s `--key-file-path` is in a folder that another account can create, delete or rename entries in (for example anywhere under `C:\ProgramData`), or that isn't owned by SYSTEM, Administrators, TrustedInstaller or you. Nothing was read or written. | Use a folder prepared as in [Where to keep key files](#where-to-keep-key-files); the message names the folder and account and prints the `icacls` commands. |
| `this account may not persist key files` | Under the production model, `wrap` ran as an account that is neither an elevated administrator nor a member of `HkdfGuardDeployers` or a `DeployerGroups` group. Nothing was written. | Run `wrap` as a deployer: add the account to `HkdfGuardDeployers`, then sign in again. |
| `invalid machine policy` | `KeyStoragePolicy` isn't a `REG_DWORD` of `0`, `1` or `2`, or `SecurityModel` or `ClassicalMode` isn't a `REG_DWORD` of `0` or `1`. | Correct or remove the value. |
| `payload version 2 is unavailable on this host` | The TPM can't be used for version 2 and the `KeyStoragePolicy` (or a TPM KEK or key file) rules out the software key store. Event 2008 names the reason. | Fix what event 2008 names. Or set `KeyStoragePolicy` to allow the software key store, or set [ClassicalMode](#classicalmode) to `1` before provisioning. |
| `DELIVERY_UNSUPPORTED` | This Windows has no CNG ML-KEM / ML-DSA, or `ClassicalMode` is `1`. | Use Windows 11 24H2 or Server 2025 with current updates, or keep plaintext `wrap`. |
| `DELIVERY_KEY_NOT_FOUND` | The service has no delivery key on this machine. | Run `delivery-key create` elevated and give the pipeline the new key. |
| `ENVELOPE_WRONG_SERVICE` / `ENVELOPE_WRONG_DELIVERY_KEY` | The envelope was sealed for another service, or to another machine's (or a retired) delivery key. | Seal again with this service and this machine's current `.ek` file. |
| `ENVELOPE_WRONG_SECRET` | The secret was sealed under a name other than `--secret-name`. | Give the name it was sealed under, or seal again. |
| `ENVELOPE_SIGNER_UNTRUSTED` | The signer isn't in `PinnedSigners\<service>`. | Pin it (`delivery-signer fingerprint ... -sn`) if it should be trusted; otherwise investigate (event 2012). |
| `ENVELOPE_SIGNATURE_INVALID` / `ENVELOPE_AUTH_FAILED` | The envelope was altered, or signed or sealed wrongly. | Investigate (event 2012), then seal again. |
| `ENVELOPE_EXPIRED` | Past the sender's `--expires-in`, or `DeliveryMaxEnvelopeLifetimeSeconds` old or older; or made more than `DeliveryClockSkewSeconds` ahead of this host's clock. The message says which. | Check both clocks, then seal again and deliver it sooner. |
| `ENVELOPE_REPLAYED` | This envelope, or a newer one for the service, was already used. | Seal a new envelope. Deliver envelopes in the order they were sealed. If the message says envelopes are accepted again once the clock reaches a time, the newer envelope was sealed by a clock running ahead of this host's: retry after that time, at most `DeliveryClockSkewSeconds` away. |
| `SIGNED_DELIVERY_REQUIRED` | `RequireSignedDelivery` covers the service, so plaintext `--dek-stdin`/`--dek-file` is refused; or `DeliveryRequireSignedSecrets` does, so `--secret-stdin`/`--secret-file` is. | Use `--dek-envelope-file` or `--dek-envelope-stdin`; for a secret, `--secret-envelope-file` or `--secret-envelope-stdin`. |
| `is a junction, symbolic link or other reparse point` from `setup-delivery-dirs`, or an install, upgrade or repair that fails at the delivery folders (in the `/l*v` log) | The delivery directory or its `state` folder was replaced by a link, which a deployer could do under earlier versions. Nothing was changed through it. | Treat it as a possible attack, and clean up as in [Upgrade](#upgrade): `fsutil reparsepoint query` to see the target, `rmdir` (without `/s`) to remove the link, then run it again. |
| `already exists and belongs to the account ...` from `setup-delivery-dirs`, or an install, upgrade or repair that fails with it | Another account created the delivery folder, or its `state` folder, first. It may still hold it open with the right to change its permissions, so it isn't adopted. | Look at what is in it, delete it as an administrator, and repair HkdfGuard. Don't take ownership of it instead. |
| `already exists, and was left as it is` from `setup-key-dir` | The key folder is already there, and nothing shows who made it. | See [Where to keep key files](#where-to-keep-key-files). |
| `.sentinel is present but is not the file setup makes` | Someone other than SYSTEM or an administrator created, or changed, `state\.sentinel`. Nothing was changed. | Look at it, delete it as an administrator, and run `setup-delivery-dirs` (or repair) again. |
| `not the payload version this host uses` | The key file was wrapped while `ClassicalMode` had the other value. | Set `ClassicalMode` back to what it was when the file was wrapped, or provision this version's KEK and wrap the DEK again. |
| `kek: access list invalid` from `status` | The ACL on a version 2 KEK grants someone it shouldn't, such as use for an over-broad group like Users or Everyone. | Restore the access list; do not retire the key. |
| `a KeyUseGroups or DeployerGroups policy entry is ...` | An entry in either value is invalid, or a deployer group's members couldn't be read. | Fix the entry. See [KeyUseGroups](#keyusegroups) and [DeployerGroups](#deployergroups). |
| `service name is missing or malformed` | The name uses characters other than ASCII letters, digits and `.`, starts with `.`, contains `..`, or is longer than 128. | Use a valid name. |
| `value is not a valid encrypted value` | `decrypt`'s value isn't strict, padded, standard base64, or is too short. Most often the `enc::v<n>::` prefix is still on it, or it picked up whitespace or a line break. | Strip the prefix (`-replace '^enc::v\d+::', ''`) and pass the value exactly. |
| `HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED` from `decrypt` | The key file, service, `--secret-name`, `--purpose` or `--algorithm` isn't the one the value was encrypted with, or the value was altered. | Check each against the application's configuration. The secret name is the configuration key exactly, such as `ConnectionStrings:Db`. |
| `plaintext is not printable text; use --raw or --base64` | The decrypted value is binary, or holds a control character, and stdout is a console. | Use `--raw` (piped to the program that needs it) or `--base64`. |

An application that can't load the DLL usually has an architecture mismatch (see
[Requirements](#requirements)) or is loading by bare file name instead of the
`InstallPath` location.

Applications that read the key file through the library may report these codes. The
command-line tool's `decrypt` names them in its `error:` line too; its other commands never
produce them:

| Code | Meaning | What to do |
|---|---|---|
| -40 `FILE_OUTSIDE_ROOTS` | The key file is not under a folder [`KeyRootPaths`](#keyrootpaths) lists (by default only `C:\HkdfGuardKeys`). It was not opened. Event 2003 names the file and the roots in force. | Move the file under one of those folders (wrap it again there), or add its folder to `KeyRootPaths`. Check the root is spelled as Windows names the folder: its long name, on the drive the file is on. |
| -39 `FILE_UNTRUSTED` | The key file's path is a link, passes through a junction or SUBST drive, uses an 8.3 short name (`PROGRA~1`), is on a network or deduplicated volume, or is a cloud placeholder. Or the file or a folder above it is owned by, or can be changed, deleted or renamed by, an account other than SYSTEM, Administrators, TrustedInstaller or the application's own. Or a folder above it, other than the drive root, lets such an account create files or folders in it - every folder under `C:\ProgramData` or `C:\Windows\Temp`, and a folder under `C:\` with its default permissions. | Configure the application with the full long path (if it comes from `%TEMP%` or another environment variable, expand it first), or move the file to a plain local folder. For an ownership or permissions refusal, move the file to a folder prepared with `icacls /inheritance:r` (or prepare its folder that way) and re-run `wrap` elevated. See [Where to keep key files](#where-to-keep-key-files). |
| -38 `FILE_MALFORMED` | The file is 140 bytes but does not hold a valid wrapped key (corrupted, edited, or not a key file at all). | Re-run `wrap` to rewrite the file. |
| -37 `FILE_PLAINTEXT_KEY` | The file is 32 raw bytes, optionally followed by one line ending (LF or CRLF), or 32 bytes as hex or base64: probably an unwrapped key on disk. Event 2006 names it. | Treat the key as exposed. Find out how the file was written, remove it, and re-mint the DEK. |
| -35 / -36 `FILE_TOO_SHORT` / `FILE_TOO_LONG` | The file isn't 140 bytes, so it isn't a wrapped key. A 132-byte file was made by a build before 0.9.4, which didn't record `dek_created_at`. | Check the application is pointed at the right file; re-run `wrap`. |
| -32 / -33 / -34 `FILE_NOT_FOUND` / `FILE_ACCESS_DENIED` / `FILE_IO` | The file is missing, the service account can't read it, or another process has it open for writing. | Check the path and the file's `--group` ACL, and that nothing is rewriting the file while the service starts. A single `FILE_IO` from encrypt or decrypt while a key file is being replaced is expected; see [Replacing a key file](#replacing-a-key-file). |
| -112 `SESSION_SUSPENDED` | The key file's session stopped refreshing: event 2009 names the last failure, and the 2000-2005 events with `op=session_refresh` before it say why (KEK access revoked, key file removed or untrusted, key store or TPM failing, invalid policy). | Fix the cause; the next successful refresh resumes it (event 1009). |
| -113 `SESSION_LIMIT_REACHED` | The process already holds `SessionMaxSessions` key-file sessions (counted once per identity that uses them), or `SessionMaxWrappedSessions` sessions of DEKs passed in memory. | Raise the matching value in [Session settings](#session-settings) and the process's working set, use fewer key files or identities, or have the application release wrapped DEKs it has finished with (`hkdfguard_wrapped_key_release`). |
| -114 `ENCRYPTION_LIMIT_REACHED` | The DEK has made 2^31 encryptions in this process (event 2010). | Rotate the DEK: wrap a new one into the key file. Decryption of existing values still works meanwhile. |
| -115 `ALGORITHM_UNSUPPORTED` | The application named ChaCha20-Poly1305 on a Windows build whose CNG lacks it (expected on Windows 10), or an unknown algorithm. | Run on Windows 11 or Server 2022 or later. |
| -116 / -117 `CIPHERTEXT_MALFORMED` / `CIPHERTEXT_AUTH_FAILED` | A value isn't valid base64 of an encrypted value, or it fails authentication (event 2011): altered, or decrypted with the wrong key file, AAD or algorithm. | Check the value's source and the application's configuration, as for the CLI's messages above. |
| -118 `MEMORY_PROTECTION_FAILED` | The session's keys couldn't be locked into RAM (event 2005), or `SessionUseVbsEnclave` is `1`. | Raise the process's working set ([Locked memory and the working set](#locked-memory-and-the-working-set)); remove `SessionUseVbsEnclave`. |
| -119 `KEY_ROTATION_REQUIRED` | The DEK is older than [`PayloadEncryptMaxAgeSeconds`](#payload-age-limits) (event 2014, `limit=encrypt`). Encryption with it stops; decryption still works. | Rotate the DEK: wrap a new one into the key file (or have the application generate a new wrapped DEK). Keep the old one while values encrypted under it must still decrypt. |
| -120 `PAYLOAD_EXPIRED` | The DEK is older than [`PayloadMaxAgeSeconds`](#payload-age-limits), or dated more than 5 minutes in the future while a limit is set (event 2014, `limit=max`, `future=true` for the latter). Nothing can use it. | Mint a new DEK and re-encrypt what needs keeping. For a future date, check the clock of the machine that wrapped it. Raising or removing the limit makes it usable again. |

For security assumptions and known TPM vendor behavior, see
[SecurityAssumptions.md](../SecurityAssumptions.md).
