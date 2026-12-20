<#
The production security model, checked with real, separate accounts - the
only way to show that the boundary is enforced by Windows and the library
rather than by who happens to run the test. Registered as ctest's "roles"
test; see tests/CMakeLists.txt.

Needs elevation (it creates local accounts and groups, a KEK, and an
administrator-owned key folder); skipped, not failed, otherwise. Also skipped
when this machine's SecurityModel policy is set to anything but production,
since that is the model under test.

The roles, as an administrator deploys them:
  security admin   - this elevated process: provisions the KEK and retires it.
  deployer         - a throwaway account in HkdfGuardDeployers: may persist
                     key files, and wrap/unwrap.
  application      - a throwaway account in HkdfGuardUsers: may unwrap, and
                     wrap ephemeral keys in memory, but must not be able to
                     persist a key file its own service would accept.

Key folder layout (the one docs/admin-guide.md describes): a folder under
C:\ owned by Administrators, full control for SYSTEM and Administrators,
Modify for HkdfGuardDeployers, read for HkdfGuardUsers. Each step runs the
CLI or role_probe.exe (the public ABI) as the account it is about.

Everything created is removed afterwards: the accounts, any group this test
had to create, the folders, and the KEK (retired by fingerprint).
#>
param(
    [Parameter(Mandatory = $true)][string]$CliExePath,
    [Parameter(Mandatory = $true)][string]$ProbeExePath,
    [Parameter(Mandatory = $true)][string]$DllPath,
    # How long one process run as a test account may take before it is
    # killed and its check fails. Generous: an ASan build or a TPM is slow.
    [int]$ChildTimeoutMs = 180000
)

# No PowerShell module is used - neither LocalAccounts nor Security
# (Get-Acl / Set-Acl): Windows PowerShell started by ctest from a PowerShell
# 7 session can fail to load either, even by full path. Accounts and groups
# go through ADSI (WinNT://) and file permissions through .NET's ACL API.

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "KeyRootPaths.ps1") # Set-TestKeyRootPaths, Restore-TestKeyRootPaths
$failures = 0
function Check($condition, $what) {
    if ($condition) {
        Write-Host "[PASS] $what" -ForegroundColor Green
    } else {
        Write-Host "[FAIL] $what" -ForegroundColor Red
        $script:failures++
    }
}

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "[SKIP] role checks: not elevated (they create local accounts, groups and a KEK)"
    exit 0
}
$model = $null
try { $model = (Get-ItemProperty -Path "HKLM:\Software\Policies\HkdfGuard" -Name SecurityModel -ErrorAction Stop).SecurityModel } catch { }
if ($null -ne $model -and $model -ne 0) {
    Write-Host "[SKIP] role checks: this machine's SecurityModel policy is $model, not production. If that isn't deliberate, an interrupted test run may have left it: remove HKLM\Software\Policies\HkdfGuard\SecurityModel." -ForegroundColor Yellow
    exit 0
}

$tag = [Guid]::NewGuid().ToString("N").Substring(0, 6)
$service = "hkdfguardroles$tag"
$root = "C:\HkdfGuardRoleTest-$tag"
$plantDir = "C:\HkdfGuardRolePlant-$tag"
$bin = Join-Path $root "bin"
$keys = Join-Path $root "keys"
$keyFile = Join-Path $keys "service.key"
$depName = "hkdfgdep$tag"
$appName = "hkdfgapp$tag"
$outName = "hkdfgout$tag"
$createdGroups = @()
$createdUsers = @()
$fingerprint = $null

# A password that meets any complexity policy, never written anywhere.
function New-Password {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return ([Convert]::ToBase64String($bytes) -replace '[+/=]', 'x') + "Aa1!"
}

# Runs $FilePath as $Credential with $Arguments, stdin from $StdIn (text, or
# nothing), and returns its exit code and output, read through pipes.
#
# Not Start-Process -Credential -Wait: that keeps only the new process's ID
# and reopens it afterwards to wait on it, so a child that has already
# exited - role_probe's quick queries, on a fast runner - fails the call
# with "Cannot process request because the process (N) has exited".
# Process.Start keeps the handle CreateProcessWithLogonW returns, so there
# is nothing to race.
function Invoke-As {
    param([System.Management.Automation.PSCredential]$Credential, [string]$FilePath, [string[]]$Arguments, [string]$StdIn = "")
    $quoted = $Arguments | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
    $network = $Credential.GetNetworkCredential()
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $quoted -join " "
    $psi.WorkingDirectory = $bin
    $psi.UserName = $network.UserName
    $psi.Domain = $network.Domain
    $psi.Password = $Credential.Password
    $psi.LoadUserProfile = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = [System.Diagnostics.Process]::Start($psi)
    try {
        # Both streams are read concurrently, so a child that fills one
        # pipe while the parent waits on the other can't deadlock.
        $stdout = $p.StandardOutput.ReadToEndAsync()
        $stderr = $p.StandardError.ReadToEndAsync()
        # A child that exits without reading its input closes the pipe;
        # its exit code and output are still the result.
        try {
            $p.StandardInput.Write($StdIn)
            $p.StandardInput.Close()
        } catch [System.IO.IOException] { }
        # Bounded: a child that never exits (e.g. stopped by the loader on a
        # modal "DLL not found" error, which nobody can dismiss on a CI
        # runner) fails the check instead of hanging the whole run.
        if (-not $p.WaitForExit($ChildTimeoutMs)) {
            try { $p.Kill() } catch { }
            return [PSCustomObject]@{
                ExitCode = -1
                StdOut   = ""
                StdErr   = "timed out after $($ChildTimeoutMs / 1000) s running $FilePath as $($network.UserName) - killed"
            }
        }
        $p.WaitForExit() # also waits for the redirected streams to drain
        return [PSCustomObject]@{
            ExitCode = $p.ExitCode
            StdOut   = $stdout.GetAwaiter().GetResult() + ""
            StdErr   = $stderr.GetAwaiter().GetResult() + ""
        }
    } finally {
        $p.Dispose()
    }
}

# ---- Local accounts and groups, through ADSI. ----
$computer = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
# A SecureString for a PSCredential, built directly (ConvertTo-SecureString
# lives in the Security module).
function ConvertTo-Secure([string]$Plain) {
    $secure = New-Object System.Security.SecureString
    foreach ($c in $Plain.ToCharArray()) { $secure.AppendChar($c) }
    $secure.MakeReadOnly()
    return $secure
}
# DirectoryEntry.Exists actually checks; binding [ADSI] to a missing name
# returns a placeholder instead of failing.
function Test-LocalGroupExists([string]$Name) {
    return [System.DirectoryServices.DirectoryEntry]::Exists("WinNT://$env:COMPUTERNAME/$Name,group")
}
function New-TestLocalGroup([string]$Name) {
    $group = $computer.Create("group", $Name)
    $group.Put("description", "created by hkdfguard test_roles.ps1")
    $group.SetInfo()
}
# The password is set through ADSI, never on a command line.
function New-TestLocalUser([string]$Name, [string]$Password, [string]$Description) {
    $user = $computer.Create("user", $Name)
    $user.SetPassword($Password)
    $user.Put("description", $Description)
    $user.SetInfo()
}
function Add-TestGroupMember([string]$Group, [string]$User) {
    ([ADSI]"WinNT://$env:COMPUTERNAME/$Group,group").Add("WinNT://$env:COMPUTERNAME/$User,user")
}
function Remove-TestGroupMember([string]$Group, [string]$User) {
    ([ADSI]"WinNT://$env:COMPUTERNAME/$Group,group").Remove("WinNT://$env:COMPUTERNAME/$User,user")
}
function Get-AccountSid([string]$Name) {
    return (New-Object System.Security.Principal.NTAccount($Name)).Translate([System.Security.Principal.SecurityIdentifier]).Value
}

# ---- File permissions, through .NET. PowerShell 7 exposes them as
#      FileSystemAclExtensions, Windows PowerShell as instance methods. ----
$aclExtensions = [Type]::GetType("System.IO.FileSystemAclExtensions, System.IO.FileSystem.AccessControl", $false)
# Sets a folder's owner and DACL from SDDL (no SACL, which would need
# SeSecurityPrivilege).
function Set-ProtectedAcl([string]$Path, [string]$Sddl) {
    $info = New-Object System.IO.DirectoryInfo($Path)
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm($Sddl, [System.Security.AccessControl.AccessControlSections]"Owner, Access")
    if ($aclExtensions) { $aclExtensions::SetAccessControl($info, $security) } else { $info.SetAccessControl($security) }
}
# A key file's owner SID and content hash, read as $Credential's account:
# the CLI's key file DACL admits only its owner and the -g group, so this
# script's own (admin) account can't open it.
function Get-KeyFileAs([System.Management.Automation.PSCredential]$Credential, [string]$Path) {
    $r = Invoke-As $Credential $probe @("inspect", $Path)
    if ($r.StdOut -match "inspect=0 owner=(\S+) sha256=([0-9a-f]{64})") {
        return [pscustomobject]@{ Owner = $Matches[1]; Sha256 = $Matches[2] }
    }
    Write-Host ("    inspect: exit 0x{0:X8}: {1} {2}" -f $r.ExitCode, $r.StdOut, $r.StdErr)
    return $null
}

# The run tests payload version 2, the default, whatever this machine has
# set: ClassicalMode is pinned to 0 and put back in the finally block. Set
# inside the try, so it always is.
$classicalKey = "HKLM:\Software\Policies\HkdfGuard"
$priorClassical = $null
try { $priorClassical = (Get-ItemProperty -Path $classicalKey -Name ClassicalMode -ErrorAction Stop).ClassicalMode } catch { }
$pinnedClassical = $false

try {
    if (-not (Test-Path $classicalKey)) { New-Item -Path $classicalKey -Force | Out-Null }
    $pinnedClassical = $true
    Set-ItemProperty -Path $classicalKey -Name ClassicalMode -Type DWord -Value 0

    # ---- Groups and accounts. ----
    foreach ($group in "HkdfGuardUsers", "HkdfGuardDeployers") {
        if (-not (Test-LocalGroupExists $group)) {
            New-TestLocalGroup $group
            $createdGroups += $group
        }
    }
    $depPlain = New-Password
    $appPlain = New-Password
    $outPlain = New-Password
    $depPassword = ConvertTo-Secure $depPlain
    $appPassword = ConvertTo-Secure $appPlain
    $outPassword = ConvertTo-Secure $outPlain
    New-TestLocalUser $depName $depPlain "hkdfguard role test: deployer"
    $createdUsers += $depName
    New-TestLocalUser $appName $appPlain "hkdfguard role test: application"
    $createdUsers += $appName
    # An account in neither group: it must get no use of the KEK at all.
    New-TestLocalUser $outName $outPlain "hkdfguard role test: outsider"
    $createdUsers += $outName
    $depPlain = $null; $appPlain = $null; $outPlain = $null
    Add-TestGroupMember "HkdfGuardDeployers" $depName
    Add-TestGroupMember "HkdfGuardUsers" $appName
    $dep = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$depName", $depPassword)
    $app = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$appName", $appPassword)
    $out = New-Object System.Management.Automation.PSCredential("$env:COMPUTERNAME\$outName", $outPassword)

    # ---- Folders: binaries everyone may run, and the key folder. ----
    New-Item -ItemType Directory -Path $root, $bin, $keys | Out-Null
    # Key files are read and written only under KeyRootPaths: the key
    # folder, put back in the finally block. The planted file below is
    # outside it, and still FILE_UNTRUSTED: trust is judged first.
    Set-TestKeyRootPaths -Roots @($keys)
    Set-ProtectedAcl $root "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)"
    $deployers = Get-AccountSid "HkdfGuardDeployers"
    $users = Get-AccountSid "HkdfGuardUsers"
    # The admin guide's recipe: deployers may create entries in the key
    # folder (RX,WD,AD), nothing more - a group's rights reach the members
    # of every group nested in it.
    Set-ProtectedAcl $keys "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;CI;0x1200af;;;$deployers)(A;OICI;0x1200a9;;;$users)"
    foreach ($file in $CliExePath, $ProbeExePath, $DllPath) { Copy-Item -LiteralPath $file -Destination $bin }
    # An AddressSanitizer build (HKDFGUARD_ENABLE_ASAN) also needs the ASan
    # runtime, which CMake puts next to HkdfGuard.dll. The test accounts
    # find DLLs only in $bin (their own PATH doesn't reach the build tree),
    # and a missing one stops the process at load time on a modal error.
    Get-ChildItem -LiteralPath (Split-Path -Parent $DllPath) -Filter "clang_rt.asan*.dll" |
        ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $bin }
    $cli = Join-Path $bin (Split-Path -Leaf $CliExePath)
    $probe = Join-Path $bin (Split-Path -Leaf $ProbeExePath)

    # ---- Security admin: provision, after the groups exist, so the KEK's ----
    #      ACL grants both of them key use.
    $env:PATH = "$bin;$env:PATH"
    $pr = & $cli provision --service-name $service 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0) "security admin provisions the service's KEK"
    if ($pr -match "fingerprint: ([0-9a-f]{64})") { $fingerprint = $Matches[1] }
    Check ($null -ne $fingerprint) "security admin: provision prints the KEK's fingerprint (retire needs it)"

    # ---- Deployer. ----
    $r = Invoke-As $dep $probe @("model")
    Check ($r.StdOut -match "model=0 may_write=1 rc=0") "deployer: production model, and may persist key files"
    if ($r.StdOut -notmatch "may_write=1") { Write-Host ("    exit 0x{0:X8}: {1} {2}" -f $r.ExitCode, $r.StdOut, $r.StdErr) }

    $dekBytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($dekBytes)
    $r = Invoke-As $dep $cli @("wrap", "-kf", $keyFile, "-sn", $service, "--dek-stdin", "-g", "HkdfGuardUsers") -StdIn ([Convert]::ToBase64String($dekBytes))
    Check (($r.ExitCode -eq 0) -and (Test-Path -LiteralPath $keyFile)) "deployer: wrap persists a key file in the key folder"
    if ($r.ExitCode -ne 0) { Write-Host "    stderr: $($r.StdErr)" }
    $before = Get-KeyFileAs $dep $keyFile
    Check ($before -and $before.Owner -eq (Get-AccountSid "$env:COMPUTERNAME\$depName")) "deployer: the key file is owned by the deployer's own account (not Administrators)"

    $r = Invoke-As $dep $probe @("unwrap", $service, $keyFile)
    Check ($r.StdOut -match "open=0 unwrap=0") "deployer: may unwrap the key file it deployed"

    # The next release: the deployer replaces its own key file with
    # `wrap --force` - which stages the new file beside it and renames it
    # over the old one - not elevated, as a deployer runs it.
    $nextDek = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($nextDek)
    $r = Invoke-As $dep $cli @("wrap", "-kf", $keyFile, "-sn", $service, "--dek-stdin", "-g", "HkdfGuardUsers", "--force") -StdIn ([Convert]::ToBase64String($nextDek))
    $after = Get-KeyFileAs $dep $keyFile
    Check (($r.ExitCode -eq 0) -and $before -and $after -and $after.Sha256 -ne $before.Sha256) "deployer: wrap --force replaces its own key file with the next release's"
    if ($r.ExitCode -ne 0) { Write-Host "    stderr: $($r.StdErr)" }
    $r = Invoke-As $dep $probe @("unwrap", $service, $keyFile)
    Check ($r.StdOut -match "open=0 unwrap=0") "deployer: the replaced key file reads and unwraps"

    # A key folder that grants HkdfGuardDeployers Modify, as the admin guide
    # once recommended: refused before anything is written, because Modify
    # would reach the members of any group nested in HkdfGuardDeployers.
    $modifyKeys = Join-Path $root "keys-modify"
    New-Item -ItemType Directory -Path $modifyKeys | Out-Null
    Set-ProtectedAcl $modifyKeys "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;$deployers)(A;OICI;0x1200a9;;;$users)"
    $modifyKeyFile = Join-Path $modifyKeys "service.key"
    $r = Invoke-As $dep $cli @("wrap", "-kf", $modifyKeyFile, "-sn", $service, "--dek-stdin", "-g", "HkdfGuardUsers") -StdIn ([Convert]::ToBase64String($nextDek))
    Check (($r.ExitCode -ne 0) -and -not (Test-Path -LiteralPath $modifyKeyFile) -and ($r.StdErr -match "deployer group may only create entries")) "deployer: wrap refuses a key folder that grants HkdfGuardDeployers Modify"
    if ($r.ExitCode -eq 0 -or $r.StdErr -notmatch "deployer group may only create entries") { Write-Host "    exit $($r.ExitCode), stderr: $($r.StdErr)" }

    # ---- Application runner. ----
    $r = Invoke-As $app $probe @("model")
    Check ($r.StdOut -match "model=0 may_write=0 rc=0") "application: production model, and may not persist key files"

    $r = Invoke-As $app $probe @("unwrap", $service, $keyFile)
    Check ($r.StdOut -match "open=0 unwrap=0") "application: reads and unwraps the deployer's key file (a deployer group member's file is trusted)"
    if ($r.StdOut -notmatch "open=0 unwrap=0") { Write-Host "    $($r.StdOut) $($r.StdErr)" }

    $r = Invoke-As $app $probe @("ephemeral", $service)
    Check ($r.StdOut -match "generate=0 unwrap=0 wrap=0 unwrap2=0") "application: wraps and unwraps ephemeral keys in memory"
    if ($r.StdOut -notmatch "generate=0 unwrap=0 wrap=0 unwrap2=0") { Write-Host "    $($r.StdOut) $($r.StdErr)" }

    # What reading the KEK's DACL gives a key-use account. The KEK ACL check
    # on every use runs it when it can and skips it only when the read is
    # refused as access-denied (KEK_ACCESS_DENIED: NTE_PERM 0x80090010, or
    # ERROR_ACCESS_DENIED); any other read failure fails the use
    # (remediation KEK-5). So the read must succeed or be refused that way,
    # on whichever provider holds the KEK - the unwrap checks above are the
    # proof that the application still works.
    $r = Invoke-As $app $probe @("kekacl", $service)
    Write-Host "    application reading the KEK's DACL (open/read): $($r.StdOut.Trim())"
    $held = [regex]::Matches($r.StdOut, "(tpm|software)=0x00000000/(0x[0-9A-F]{8})")
    Check (($held.Count -eq 1) -and ($held[0].Groups[2].Value -in @("0x00000000", "0x80090010", "0x00000005"))) "application: reading the KEK's DACL succeeds or is refused as access-denied, nothing else"

    $appKey = Join-Path $keys "app.key"
    $r = Invoke-As $app $cli @("wrap", "-kf", $appKey, "-sn", $service, "--dek-stdin") -StdIn ([Convert]::ToBase64String($dekBytes))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match "may not persist key files") -and -not (Test-Path -LiteralPath $appKey)) "application: the CLI refuses to persist a key file for it, and writes nothing"
    if ($r.StdErr -notmatch "may not persist") { Write-Host "    stderr: $($r.StdErr)" }

    $r = Invoke-As $app $probe @("overwrite", $keyFile)
    Check ($r.StdOut -match "write=5") "application: Windows refuses it write access to the deployed key file (ERROR_ACCESS_DENIED)"

    # Bypassing the CLI: a key file the application persists itself, in a
    # folder it creates at the drive root (any user may), is refused by
    # hkdfguard_open_file - its own files aren't trusted in production.
    $r = Invoke-As $app $probe @("plant", $keyFile, $plantDir, "planted.key")
    Check ($r.StdOut -match "mkdir=0 write=0") "application: can write a copy of a key file somewhere it may write"
    $r = Invoke-As $app $probe @("open", (Join-Path $plantDir "planted.key"))
    Check ($r.StdOut -match "open=-39") "application: hkdfguard_open_file refuses the key file it persisted itself (FILE_UNTRUSTED)"
    if ($r.StdOut -notmatch "open=-39") { Write-Host "    $($r.StdOut) $($r.StdErr)" }

    # ---- Outsider: in neither group, so no use of the KEK at all. ----
    #      A TPM KEK's key file refuses it read access (KEK_ACCESS_DENIED,
    #      -18); a software KEK isn't even visible to it (KEK_NOT_FOUND,
    #      -17, as the Software KSP reports a key it may not open).
    $r = Invoke-As $out $probe @("ephemeral", $service)
    Check ($r.StdOut -match "generate=-1[78] ") "outsider: can't wrap under the KEK (KEK_ACCESS_DENIED or KEK_NOT_FOUND)"
    if ($r.StdOut -notmatch "generate=-1[78] ") { Write-Host "    $($r.StdOut) $($r.StdErr)" }

    # The run used payload version 2, as pinned.
    $st = & $cli status --service-name $service 2>&1 | Out-String
    Check (($st -match "payload version: 2") -and ($st -match "kek: present") -and ($st -match "fingerprint: $fingerprint")) "security admin: status reports the payload version 2 KEK and its fingerprint"
    if ($st -notmatch "payload version: 2") { Write-Host "    $st" }

    # Membership is read when the file is opened: once its author leaves
    # HkdfGuardDeployers, the author's files aren't trusted.
    Remove-TestGroupMember "HkdfGuardDeployers" $depName
    $r = Invoke-As $app $probe @("open", $keyFile)
    Check ($r.StdOut -match "open=-39") "application: once its author leaves HkdfGuardDeployers, the key file is refused"
}
catch {
    Check $false "role test setup or run: $($_.Exception.Message)"
}
finally {
    # Every step stands alone, so one failure can't skip the rest. And none
    # runs under "Stop": in Windows PowerShell a native command's stderr
    # output (retire's warnings, say) would otherwise become a terminating
    # error and end this block early, leaving accounts behind.
    $ErrorActionPreference = "Continue"
    Restore-TestKeyRootPaths

    # The KEK: by the fingerprint provision printed, or - if that was never
    # captured - by the one status reports now, so it is never left behind.
    try {
        if (-not $fingerprint) {
            $statusText = & $CliExePath status --service-name $service 2>&1 | Out-String
            if ($statusText -match "fingerprint: ([0-9a-f]{64})") { $fingerprint = $Matches[1] }
        }
        if ($fingerprint) {
            $retireText = & $CliExePath retire --service-name $service --fingerprint $fingerprint 2>&1 | Out-String
            Check ($LASTEXITCODE -eq 0) "cleanup: the security admin retires the test KEK"
            if ($LASTEXITCODE -ne 0) { Write-Host "    $retireText" }
        }
    } catch {
        Write-Host "[WARN] could not retire the test KEK for ${service}: $($_.Exception.Message)"
    }
    # After the retire above, which needed version 1.
    if ($pinnedClassical) {
        try {
            if ($null -eq $priorClassical) {
                Remove-ItemProperty -Path $classicalKey -Name ClassicalMode -ErrorAction SilentlyContinue
            } else {
                Set-ItemProperty -Path $classicalKey -Name ClassicalMode -Type DWord -Value $priorClassical
            }
        } catch {
            Write-Host "[WARN] could not restore ClassicalMode: $($_.Exception.Message)"
        }
    }
    foreach ($user in $createdUsers) { try { $computer.Delete("user", $user) } catch { Write-Host "[WARN] could not remove test account ${user}: $($_.Exception.Message)" } }
    foreach ($group in $createdGroups) { try { $computer.Delete("group", $group) } catch { Write-Host "[WARN] could not remove group ${group}: $($_.Exception.Message)" } }
    # The deployer's key files are protected and grant the deployer alone the
    # right to delete them - Administrators have no entry on them at all - so
    # each folder is first taken back: Administrators made the owner of
    # everything in it (icacls enables the restore privilege to do that),
    # then its permissions reset, then it's deleted and confirmed gone.
    foreach ($dir in $root, $plantDir) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        try {
            & icacls.exe $dir /setowner "*S-1-5-32-544" /T /C /Q *> $null
            & icacls.exe $dir /reset /T /C /Q *> $null
            Remove-Item -Recurse -Force -LiteralPath $dir -ErrorAction SilentlyContinue
        } catch { }
        if (Test-Path -LiteralPath $dir) { Write-Host "[WARN] could not remove $dir; remove it by hand" -ForegroundColor Yellow }
    }
}

if ($failures -eq 0) {
    Write-Host "`nAll role checks passed."
    exit 0
} else {
    Write-Host "`n$failures role check(s) failed."
    exit 1
}
