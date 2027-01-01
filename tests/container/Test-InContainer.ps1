<#
.SYNOPSIS
    Runs on a clean, disposable Windows Server machine: installs the MSI,
    runs the test suites against the INSTALLED binaries, then uninstalls.
    Started by scripts\Test-Containers.ps1 (Server Core containers) and by
    .github\workflows\ci.yml's install-test job (hosted windows-2022 and
    windows-2025 runners) - not meant to be run on a developer machine (it
    installs and uninstalls the product machine-wide).

.DESCRIPTION
    What a fresh server deployment would actually go through:
      1. msiexec /i the MSI; check the files, the InstallPath value, the event
         log source registration and the HkdfGuardUsers group it creates.
      2. Run test_roundtrip.exe, test_aead.exe and test_aead_sessions.exe
         (encrypt/decrypt and their sessions, with aead_unload_probe.exe)
         with only the installed folder on the DLL search path, so they
         exercise the installed HkdfGuard.dll.
      3. Run tests\test_cli.ps1 against the installed CLI.
      4. Check the audit events render through the registered event source.
      5. msiexec /x; check the files and InstallPath are gone and the
         HkdfGuardUsers group is kept, as documented.

    Containers have no TPM, so every KEK lands on the Software Key Storage
    Provider - the same as a VM or server without a vTPM.

.PARAMETER Payload
    Read-only folder holding the MSI, test_roundtrip.exe, test_aead.exe,
    test_aead_sessions.exe, aead_unload_probe.exe, test_cli.ps1 and the
    KeyRootPaths.ps1 it dot-sources.

.PARAMETER Out
    Writable folder for logs (install/uninstall logs, test output).

.PARAMETER Work
    Writable scratch folder for the test executable's copy and the files the
    tests create.
#>
param(
    [string]$Payload = "C:\payload",
    [string]$Out = "C:\out",
    [string]$Work = "C:\work"
)

$ErrorActionPreference = "Stop"
$failures = 0
function Write-Section($title) { Write-Host ""; Write-Host "==== $title ====" -ForegroundColor Cyan }
$failedChecks = New-Object System.Collections.Generic.List[string]
# Under GitHub Actions each failed check also becomes an annotation on the
# run's summary page - the suites' own [FAIL] lines are annotated by
# ci.yml, but this script's checks (install, chain, events, uninstall) would
# otherwise only be visible by reading the raw step log.
function Check($condition, $what) {
    if ($condition) { Write-Host "[PASS] $what" -ForegroundColor Green }
    else {
        Write-Host "[FAIL] $what" -ForegroundColor Red
        $script:failures++
        $script:failedChecks.Add($what)
        if ($env:GITHUB_ACTIONS -eq "true") { Write-Host "::error title=Test-InContainer::$what" }
    }
}

# Anything that aborts the script (an exception, or under Windows
# PowerShell 5.1 a native tool writing to stderr while
# $ErrorActionPreference is Stop) is reported as what it is - with the line
# that failed - instead of ending the run with a bare exit code 1 and no
# summary.
trap {
    $where = "$($_.InvocationInfo.ScriptName):$($_.InvocationInfo.ScriptLineNumber)"
    Write-Host "[ABORT] $($_.Exception.Message) (at $where)" -ForegroundColor Red
    if ($env:GITHUB_ACTIONS -eq "true") { Write-Host "::error title=Test-InContainer aborted::$($_.Exception.Message) (at $where)" }
    if ($script:failedChecks.Count -gt 0) { Write-Host "Checks failed before the abort: $($script:failedChecks -join '; ')" }
    exit 2
}

# msiexec: 0 is success, 3010 is success with a restart required (e.g. a
# file was in use) - both are installs or removals that took effect.
function Test-MsiSuccess([int]$code) { return $code -eq 0 -or $code -eq 3010 }

# Where the MSI installs (installer/hkdfguard-native-windows.wxs): a "v1"
# folder under Program Files\HkdfGuard, the one place the major version
# appears, so a future major version installs beside it.
$InstallDir = Join-Path $env:ProgramFiles "HkdfGuard\v1"
$InstallKey = "HKLM:\Software\hkdfguard-native-windows"
$EventSourceKey = "HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\hkdfguard-native-windows"
New-Item -ItemType Directory -Force -Path $Out | Out-Null

Write-Section "Container"
$os = Get-CimInstance Win32_OperatingSystem
Write-Host "OS:       $($os.Caption) (build $($os.BuildNumber))"
Write-Host "User:     $([Security.Principal.WindowsIdentity]::GetCurrent().Name)"
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host "Elevated: $elevated"
Check $elevated "running elevated (needed to install and to create machine-wide KEKs)"

$msi = @(Get-ChildItem -Path $Payload -Filter *.msi)
if ($msi.Count -ne 1) { throw "expected exactly one .msi in $Payload, found $($msi.Count)" }
$msi = $msi[0].FullName

# ---- 1. Install --------------------------------------------------------------
Write-Section "Installing $(Split-Path -Leaf $msi)"
$proc = Start-Process msiexec.exe -ArgumentList @("/i", "`"$msi`"", "/qn", "/norestart", "/l*v", "`"$Out\install.log`"") -Wait -PassThru
Check (Test-MsiSuccess $proc.ExitCode) "msiexec /i succeeds (exit $($proc.ExitCode); 0 or 3010)"

foreach ($f in "HkdfGuard.dll", "hkdfguard.exe") {
    Check (Test-Path (Join-Path $InstallDir $f)) "installed $InstallDir\$f"
}
$installPath = (Get-ItemProperty -Path $InstallKey -Name InstallPath -ErrorAction SilentlyContinue).InstallPath
Check ($installPath -and ($installPath.TrimEnd('\') -eq $InstallDir)) "InstallPath registry value points at $InstallDir (got '$installPath')"
$msgFile = (Get-ItemProperty -Path $EventSourceKey -Name EventMessageFile -ErrorAction SilentlyContinue).EventMessageFile
Check ($msgFile -and ([Environment]::ExpandEnvironmentVariables($msgFile) -eq (Join-Path $InstallDir "HkdfGuard.dll"))) "event source registered with the installed DLL as its message file"
& net.exe localgroup HkdfGuardUsers *> $null
Check ($LASTEXITCODE -eq 0) "local group HkdfGuardUsers exists"

$testStart = Get-Date

# ---- 2. The test executables against the installed DLL --------------------------
# Copied to their own folder with no DLL beside them, and only the install
# folder added to PATH, so the loader can only find the installed
# HkdfGuard.dll. test_aead and test_aead_sessions compile their own copy of
# the library with its test seams, and call the installed DLL too;
# aead_unload_probe loads the installed DLL by its full path.
$work = $Work
New-Item -ItemType Directory -Force -Path $work | Out-Null
function Invoke-TestExe([string]$Name, [string[]]$Arguments = @()) {
    Write-Section "$Name.exe (installed DLL)"
    Copy-Item (Join-Path $Payload "$Name.exe") $work -Force
    $savedPath = $env:PATH
    $env:PATH = "$InstallDir;$env:PATH"
    try {
        & (Join-Path $work "$Name.exe") @Arguments 2>&1 | Tee-Object -FilePath "$Out\$Name.log" | Out-Host
        $exit = $LASTEXITCODE
    } finally {
        $env:PATH = $savedPath
    }
    $fails = @(Select-String -Path "$Out\$Name.log" -Pattern '^\[FAIL\] (.*)$' | ForEach-Object { $_.Matches[0].Groups[1].Value })
    foreach ($f in $fails) { Write-Host "  failed check: $f" -ForegroundColor Red }
    Check ($exit -eq 0) "$Name.exe exits 0 (got $exit, $($fails.Count) failed check(s))"
}
Invoke-TestExe "test_roundtrip"
Invoke-TestExe "test_aead"
Copy-Item (Join-Path $Payload "aead_unload_probe.exe") $work -Force
Invoke-TestExe "test_aead_sessions" @("--probe", (Join-Path $work "aead_unload_probe.exe"))

# ---- 3. test_cli.ps1 against the installed CLI ----------------------------------
Write-Section "test_cli.ps1 (installed CLI)"
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $Payload "test_cli.ps1") `
    -CliExePath (Join-Path $InstallDir "hkdfguard.exe") 2>&1 |
    Tee-Object -FilePath "$Out\test_cli.log" | Out-Host
$cliExit = $LASTEXITCODE
Check ($cliExit -eq 0) "test_cli.ps1 exits 0 (got $cliExit)"

# ---- 3b. Installed CLI wrap -> installed DLL open_file -> unwrap ----------------
# The consumer's path end to end: the installed CLI writes a wrapped-key
# file, and code loading the installed DLL by full path reads it back with
# hkdfguard_open_file (still wrapped) and unwraps it in a separate call.
Write-Section "CLI wrap -> hkdfguard_open_file -> hkdfguard_unwrap_dek (installed binaries)"
$cli = Join-Path $InstallDir "hkdfguard.exe"
$dll = Join-Path $InstallDir "HkdfGuard.dll"
$chainService = "hkdfguardcontainerchain"
# The key files live in a folder of their own directly under the system
# drive's root, prepared exactly as docs/admin-guide.md ("Where to keep key
# files") tells deployments to: inherited permissions removed, then full
# control for SYSTEM and Administrators and read for Users, owned by
# Administrators. hkdfguard_open_file refuses a file if any folder above it,
# below the drive root (which itself may let others create folders), lets
# another account create, delete or rename entries. $work fails that: it is
# under D:\a on the hosted runners and C:\work in the containers, and a new
# folder at a drive root inherits "Authenticated Users: Modify". So does
# C:\ProgramData, which lets Users create files and folders. test_roundtrip's
# own open_file checks pass because they use %TEMP%, inside the user profile.
$keyDir = Join-Path $env:SystemDrive "\hkdfguard-container-chain"
Remove-Item -Recurse -Force $keyDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $keyDir | Out-Null
& icacls.exe $keyDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" *> "$Out\chain-icacls.log"
Check ($LASTEXITCODE -eq 0) "icacls /inheritance:r /grant:r prepares the key folder $keyDir (as the admin guide says)"
& icacls.exe $keyDir /setowner "*S-1-5-32-544" /T *>> "$Out\chain-icacls.log"
Check ($LASTEXITCODE -eq 0) "icacls /setowner Administrators on $keyDir"
$keyFile = Join-Path $keyDir "chain.key"
# Key files are read and written only under KeyRootPaths (default
# %SystemDrive%\HkdfGuardKeys): this folder. The container is thrown away
# afterwards, so it is not put back. The ProgramData copy below is outside
# it, and still FILE_UNTRUSTED (-39): trust is judged first.
$rootsKey = "HKLM:\Software\Policies\HkdfGuard"
if (-not (Test-Path $rootsKey)) { New-Item -Path $rootsKey | Out-Null }
New-ItemProperty -Path $rootsKey -Name KeyRootPaths -PropertyType MultiString -Value @($keyDir) -Force | Out-Null

# The same wrap into a folder made under C:\ProgramData with its default,
# inherited permissions is refused up front - before the DEK is read - with
# the reason and the fix, and writes nothing.
$defaultDir = Join-Path $env:ProgramData "hkdfguard-container-default"
Remove-Item -Recurse -Force $defaultDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $defaultDir | Out-Null
$defaultKey = Join-Path $defaultDir "chain.key"
& $cli provision --service-name $chainService *> "$Out\chain-provision.log"
Check ($LASTEXITCODE -eq 0) "installed CLI provisions a KEK"
$dek = New-Object byte[] 32
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($dek)
[Convert]::ToBase64String($dek) | & $cli wrap --key-file-path $keyFile --service-name $chainService `
    --dek-stdin --group Administrators --force *> "$Out\chain-wrap.log"
Check ($LASTEXITCODE -eq 0) "installed CLI wraps a DEK to a file"

$savedPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $refusal = "not-base64!!" | & $cli wrap --key-file-path $defaultKey --service-name $chainService --dek-stdin 2>&1 | ForEach-Object { "$_" }
    $refusalExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $savedPreference
}
$refusalText = $refusal -join "`n"
$refusal | Set-Content -Path "$Out\chain-wrap-programdata.log"
Check ($refusalExit -eq 1 -and $refusalText -match "create files or folders in it" -and $refusalText -match "setup-key-dir --path" -and
       $refusalText -notmatch "not valid base64") "installed CLI refuses to wrap into a default C:\ProgramData subfolder, before reading the DEK, with the setup-key-dir fix"
Check (-not (Test-Path $defaultKey)) "the refused wrap wrote nothing under C:\ProgramData"
# A copy of the good key file there, for the probe: hkdfguard_open_file must
# refuse it (-39) because of the folders, not the file.
Copy-Item -LiteralPath $keyFile -Destination $defaultKey

# A 32-byte file - the size of a plaintext DEK - must be flagged, not read.
$plainFile = Join-Path $keyDir "plain.key"
[IO.File]::WriteAllBytes($plainFile, (New-Object byte[] 32))

# Under the production security model (the CI runners' model) a key file must
# carry its own protected ACL, as wrap writes it; one that inherits from its
# folder is refused as untrusted (-39) before its size is looked at. A file
# copied or written here inherits, so give both test files the protected
# SYSTEM/Administrators ACL: the plaintext check must see plain.key, and the
# ProgramData copy must be refused for its folders, not for its own ACL.
foreach ($protectedFile in @($plainFile, $defaultKey)) {
    & icacls.exe $protectedFile /inheritance:r /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" *> $null
    Check ($LASTEXITCODE -eq 0) "test setup: icacls /inheritance:r gives $protectedFile its own protected ACL"
}

# The P/Invoke calls run in a CHILD PowerShell process: a loaded DLL stays
# loaded until its process exits, so loading HkdfGuard.dll here would hold it
# in use through the uninstall below, and on a machine with an interactive
# session (the hosted CI runners) Windows Installer's Restart Manager would
# shut down the process holding it - this script. The child unloads the DLL
# by exiting before the uninstall starts. It prints one "RESULT|1|..." or
# "RESULT|0|..." line per check, recorded here as ordinary checks. The DEK
# goes to the child on stdin, never on its command line.
$probe = Join-Path $work "chain-probe.ps1"
Set-Content -Path $probe -Encoding ascii -Value @'
param([string]$Dll, [string]$KeyFile, [string]$PlainFile, [string]$DefaultKeyFile, [string]$Service)
$ErrorActionPreference = "Stop"
$dekBase64 = [Console]::In.ReadLine()
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class InstalledHkdfGuard {
    [DllImport(@"$Dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int hkdfguard_open_file(byte[] path, byte[] out_buf, ref int out_len);
    [DllImport(@"$Dll", CallingConvention = CallingConvention.Cdecl)]
    public static extern int hkdfguard_unwrap_dek(
        [MarshalAs(UnmanagedType.LPStr)] string service, byte[] wrapped, int wrapped_len, byte[] out_buf, ref int out_len);
}
"@
function Result([bool]$ok, [string]$what) { Write-Output ("RESULT|{0}|{1}" -f [int]$ok, $what) }
function Open-WrappedFile([string]$path) {
    $buf = New-Object byte[] 140
    $len = 140
    $rc = [InstalledHkdfGuard]::hkdfguard_open_file([Text.Encoding]::UTF8.GetBytes($path + [char]0), $buf, [ref]$len)
    return [PSCustomObject]@{ Rc = $rc; Len = $len; Bytes = $buf }
}

$opened = Open-WrappedFile $KeyFile
$onDisk = [IO.File]::ReadAllBytes($KeyFile)
Result ($opened.Rc -eq 0 -and $opened.Len -eq 140) "hkdfguard_open_file reads the CLI's file (rc $($opened.Rc), $($opened.Len) bytes)"
Result ([Convert]::ToBase64String($opened.Bytes) -eq [Convert]::ToBase64String($onDisk)) "hkdfguard_open_file returns the file's wrapped bytes unchanged"
$plain = New-Object byte[] 32
$plainLen = 32
$rc = [InstalledHkdfGuard]::hkdfguard_unwrap_dek($Service, $opened.Bytes, $opened.Len, $plain, [ref]$plainLen)
Result ($rc -eq 0 -and [Convert]::ToBase64String($plain) -eq $dekBase64) "a separate hkdfguard_unwrap_dek call recovers the original DEK"
[Array]::Clear($plain, 0, $plain.Length)

$opened = Open-WrappedFile $PlainFile
Result ($opened.Rc -eq -37 -and $opened.Len -eq 140) "hkdfguard_open_file reports a 32-byte file as HKDFGUARD_ERR_FILE_PLAINTEXT_KEY (rc $($opened.Rc)), out_len unchanged"

$opened = Open-WrappedFile $DefaultKeyFile
Result ($opened.Rc -eq -39) "hkdfguard_open_file refuses the same key file under C:\ProgramData as HKDFGUARD_ERR_FILE_UNTRUSTED (rc $($opened.Rc)): Users may create entries there"
'@
# Continue, not Stop, around the child: under Windows PowerShell 5.1, 2>&1
# on a native process turns each stderr line into an error, which Stop would
# make terminating - the child's output is what should explain a failure.
$savedPreference = $ErrorActionPreference
$ErrorActionPreference = "Continue"
try {
    $probeOutput = [Convert]::ToBase64String($dek) | & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $probe `
        -Dll $dll -KeyFile $keyFile -PlainFile $plainFile -DefaultKeyFile $defaultKey -Service $chainService 2>&1
    $probeExit = $LASTEXITCODE
} finally {
    $ErrorActionPreference = $savedPreference
}
[Array]::Clear($dek, 0, $dek.Length)
$results = @($probeOutput | ForEach-Object { "$_" } | Where-Object { $_ -like "RESULT|*" })
foreach ($line in $results) {
    $parts = $line.Split("|", 3)
    Check ($parts[1] -eq "1") $parts[2]
}
Check ($probeExit -eq 0 -and $results.Count -eq 5) "the installed-DLL probe ran all 5 checks in its own process (exit $probeExit, $($results.Count) results)"
if ($probeExit -ne 0 -or $results.Count -ne 5) {
    $probeOutput | ForEach-Object { Write-Host "    probe: $_" }
}
Remove-Item -Force $probe -ErrorAction SilentlyContinue

Remove-Item -Recurse -Force $keyDir -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $defaultDir -ErrorAction SilentlyContinue

# ---- 4. Audit events render through the registered source -------------------------
Write-Section "Event log"
$events = @(Get-WinEvent -FilterHashtable @{ LogName = "Application"; ProviderName = "hkdfguard-native-windows"; StartTime = $testStart } -ErrorAction SilentlyContinue)
Write-Host "events written during the tests: $($events.Count)"
Check (@($events | Where-Object Id -eq 1000).Count -gt 0) "KEK-created events (1000) were logged"
Check (@($events | Where-Object Id -eq 1002).Count -gt 0) "DEK-wrapped events (1002) were logged"
$plaintextEvents = @($events | Where-Object Id -eq 2006)
Check ($plaintextEvents.Count -gt 0 -and $plaintextEvents[0].Message -match 'plain\.key') "hkdfguard_open_file logged the 32-byte file as a plaintext-key finding (2006), naming the file"
$unrendered = @($events | Where-Object { [string]::IsNullOrEmpty($_.Message) })
Check ($events.Count -gt 0 -and $unrendered.Count -eq 0) "every event's message renders through the installed message table"

# ---- 5. Uninstall ----------------------------------------------------------------
Write-Section "Uninstalling"
# MSIRESTARTMANAGERCONTROL=Disable: Windows Installer must never close an
# application to free a file - on a machine with an interactive session it
# would otherwise shut down whatever holds the DLL, which could be this
# script. A file still in use is instead replaced at the next restart and
# reported as 3010; the removal checks below then show it.
$proc = Start-Process msiexec.exe -ArgumentList @(
    "/x", "`"$msi`"", "/qn", "/norestart", "MSIRESTARTMANAGERCONTROL=Disable", "/l*v", "`"$Out\uninstall.log`"") -Wait -PassThru
Check (Test-MsiSuccess $proc.ExitCode) "msiexec /x succeeds (exit $($proc.ExitCode); 0 or 3010)"
Check (-not (Test-Path (Join-Path $InstallDir "HkdfGuard.dll"))) "installed DLL removed"
Check (-not (Test-Path (Join-Path $InstallDir "hkdfguard.exe"))) "installed CLI removed"
$afterInstallPath = (Get-ItemProperty -Path $InstallKey -Name InstallPath -ErrorAction SilentlyContinue).InstallPath
Check (-not $afterInstallPath) "InstallPath registry value removed"
Check (-not (Test-Path $EventSourceKey)) "event source registration removed"
& net.exe localgroup HkdfGuardUsers *> $null
Check ($LASTEXITCODE -eq 0) "HkdfGuardUsers group kept after uninstall (by design)"

Write-Section "Summary"
if ($failures -gt 0) {
    Write-Host "$failures check(s) failed on $($os.Caption) (build $($os.BuildNumber)):" -ForegroundColor Red
    foreach ($f in $failedChecks) { Write-Host "  [FAIL] $f" -ForegroundColor Red }
    exit 1
}
Write-Host "All checks passed on $($os.Caption) (build $($os.BuildNumber))." -ForegroundColor Green
exit 0
