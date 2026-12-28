<#
.SYNOPSIS
    Checks that Build-Msi.ps1's content gate refuses a tampered MSI.

.DESCRIPTION
    Takes the MSI already in dist, changes one thing in a copy of it per case,
    and runs Build-Msi.ps1 -CheckExisting on the copy. Each must be refused by
    the check named for it, and by no other; the unchanged MSI must pass. The
    copies live under %TEMP%. Nothing is built, signed, installed or changed
    in dist.

    Run Build-Msi.ps1 first. Exits 1 if any case goes wrong.

.PARAMETER Arch
    x64 or ARM64. Default: x64.
#>
param(
    [ValidateSet("x64", "ARM64")]
    [string]$Arch = "x64"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
if ((Get-Content -Raw (Join-Path $RepoRoot "CMakeLists.txt")) -notmatch 'project\(hkdfguard-native-windows\s+VERSION\s+(\d+\.\d+\.\d+)') {
    throw "Could not read the project() VERSION from CMakeLists.txt."
}
$dist = "win-$($Arch.ToLower())"
$msiName = "hkdfguard-native-windows-$($Matches[1])-$dist.msi"
if (-not (Test-Path (Join-Path $RepoRoot "dist\$msiName"))) { throw "no MSI at dist\$msiName; run Build-Msi.ps1 -Arch $Arch first" }

$registry = "INSERT INTO ``Registry`` (``Registry``, ``Root``, ``Key``, ``Name``, ``Value``, ``Component_``) VALUES"
$zeroWidth = [string][char]0x200B
# Name; the check that must refuse it (the start of its message, or '' for
# none); the SQL that makes the change.
$cases = @(
    , @('unchanged', '', @())
    , @('weakens the policy', 'Registry holds', @("$registry ('evil', 2, 'Software\Policies\HkdfGuard', 'SecurityModel', '#1', 'HkdfGuardDll')"))
    , @('adds a Run value', 'Registry holds', @("$registry ('evil', 2, 'Software\Microsoft\Windows\CurrentVersion\Run', 'x', 'C:\Users\Public\x.exe', 'HkdfGuardDll')"))
    , @('moves InstallPath', 'Registry holds', @("UPDATE ``Registry`` SET ``Value``='C:\Users\Public' WHERE ``Name``='InstallPath'"))
    , @('hides a zero-width character', 'Registry holds', @("UPDATE ``Registry`` SET ``Value``='[HkdfGuardInstallDir]$zeroWidth' WHERE ``Name``='InstallPath'"))
    , @('installs the CLI elsewhere', 'Component holds', @("UPDATE ``Component`` SET ``Directory_``='TARGETDIR' WHERE ``Component``='HkdfGuardCli'"))
    , @('renames the install folder', 'Directory holds', @("UPDATE ``Directory`` SET ``DefaultDir``='v2' WHERE ``Directory``='HkdfGuardInstallDir'"))
    , @('adds a directory', 'Directory holds', @("INSERT INTO ``Directory`` (``Directory``, ``Directory_Parent``, ``DefaultDir``) VALUES ('CommonAppDataFolder', 'TARGETDIR', '.')"))
    , @('adds a property', 'Property holds', @("INSERT INTO ``Property`` (``Property``, ``Value``) VALUES ('REINSTALLMODE', 'amus')"))
    , @('has a malformed ProductCode', 'Property holds', @("UPDATE ``Property`` SET ``Value``='x' WHERE ``Property``='ProductCode'"))
    , @('drops the downgrade check', 'LaunchCondition holds', @("DELETE FROM ``LaunchCondition``"))
    , @('removes another product', 'Upgrade holds', @("INSERT INTO ``Upgrade`` (``UpgradeCode``, ``VersionMin``, ``VersionMax``, ``Language``, ``Attributes``, ``Remove``, ``ActionProperty``) VALUES ('{11111111-1111-1111-1111-111111111111}', '0', '', '', 1, '', 'OTHER')"))
    , @('turns the feature off', 'Feature holds', @("UPDATE ``Feature`` SET ``Level``=0 WHERE ``Feature``='Main'"))
    , @('skips the delivery setup', 'InstallExecuteSequence holds', @("UPDATE ``InstallExecuteSequence`` SET ``Condition``='0' WHERE ``Action``='CreateHkdfGuardDeliveryDirs'"))
    , @('changes the UI sequence', 'InstallUISequence holds', @("DELETE FROM ``InstallUISequence`` WHERE ``Action``='LaunchConditions'"))
    , @('adds a custom action', 'CustomAction holds', @("INSERT INTO ``CustomAction`` (``Action``, ``Type``, ``Source``, ``Target``) VALUES ('evil', 51, 'A', 'b')"))
    , @('ignores a failed action', 'CustomAction holds', @("UPDATE ``CustomAction`` SET ``Type``=3137 WHERE ``Action``='CreateHkdfGuardUsersGroup'"))
    , @('adds a table', 'holds exactly the expected tables', @("CREATE TABLE ``RemoveFile`` (``FileKey`` CHAR(72) NOT NULL PRIMARY KEY ``FileKey``)", "INSERT INTO ``RemoveFile`` (``FileKey``) VALUES ('x')"))
    , @('adds a column', 'Feature has the columns', @("ALTER TABLE ``Feature`` ADD ``Extra`` CHAR(72)"))
)

$work = Join-Path ([IO.Path]::GetTempPath()) "hkdfguard-msi-gate-$([guid]::NewGuid().ToString('N'))"
$running = @()
$failures = 0
try {
    for ($n = 0; $n -lt $cases.Count; $n++) {
        # Build-Msi.ps1 works on the tree it is in: give each case its own.
        $root = Join-Path $work "$n"
        New-Item -ItemType Directory -Path "$root\scripts", "$root\dist" | Out-Null
        Copy-Item (Join-Path $RepoRoot "CMakeLists.txt") $root
        Copy-Item (Join-Path $PSScriptRoot "Build-Msi.ps1") "$root\scripts"
        Copy-Item (Join-Path $RepoRoot "dist\$dist") "$root\dist" -Recurse
        Copy-Item (Join-Path $RepoRoot "dist\$msiName") "$root\dist"

        if ($cases[$n][2].Count -gt 0) {
            $installer = New-Object -ComObject WindowsInstaller.Installer
            $db = $installer.OpenDatabase([string]"$root\dist\$msiName", 1) # 1 = msiOpenDatabaseModeTransact
            foreach ($sql in $cases[$n][2]) {
                $view = $db.OpenView([string]$sql)
                [void]$view.Execute()
                [void]$view.Close()
                [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
            }
            [void]$db.Commit()
            # Released by hand: each keeps the file open until it is, and
            # garbage collection may leave the last ones for later.
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
            [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
        }
    }

    # A few at a time: each is a PowerShell process of its own.
    for ($n = 0; $n -lt $cases.Count; $n += 4) {
        $running = @($n..([Math]::Min($n + 3, $cases.Count - 1)) | ForEach-Object {
            $root = Join-Path $work "$_"
            $process = Start-Process powershell -PassThru -WindowStyle Hidden -RedirectStandardOutput "$root\out.txt" -RedirectStandardError "$root\err.txt" `
                -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$root\scripts\Build-Msi.ps1`" -Arch $Arch -CheckExisting"
            [void]$process.Handle # or ExitCode is lost once it exits
            [pscustomobject]@{ Case = $cases[$_]; Root = $root; Process = $process }
        })
        foreach ($run in $running) {
            $name, $check = $run.Case[0], $run.Case[1]
            $finished = $run.Process.WaitForExit(120000)
            $output = @(Get-Content "$($run.Root)\out.txt")
            $refusals = @($output | Where-Object { $_ -like '`[FAIL`]*' })
            $ok = $finished -and $(if ($check) {
                $run.Process.ExitCode -eq 1 -and $refusals.Count -eq 1 -and $refusals[0].StartsWith("[FAIL] $check", [StringComparison]::Ordinal)
            } else {
                $run.Process.ExitCode -eq 0 -and $refusals.Count -eq 0
            })
            if ($ok) {
                Write-Host "[PASS] $name$(if ($check) { ': refused' } else { ': accepted' })" -ForegroundColor Green
            } else {
                $failures++
                Write-Host "[FAIL] ${name}: expected $(if ($check) { "only '$check...' to refuse it" } else { 'it to pass' })" -ForegroundColor Red
                $output + @(Get-Content "$($run.Root)\err.txt") | ForEach-Object { Write-Host "    $_" }
            }
        }
    }
} finally {
    foreach ($run in $running) { if (-not $run.Process.HasExited) { $run.Process.Kill(); $run.Process.WaitForExit() } }
    # A file can stay open for a moment after its process has exited.
    for ($try = 0; (Test-Path $work) -and $try -lt 10; $try++) {
        if ($try -gt 0) { Start-Sleep -Milliseconds 300 }
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $work
    }
}

Write-Host "$($cases.Count) case(s), $failures failure(s)"
if ($failures -gt 0) { exit 1 }
