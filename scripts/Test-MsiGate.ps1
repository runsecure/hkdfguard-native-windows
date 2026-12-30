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
# none); the SQL that makes the change; optionally, names to change in the
# embedded cabinet's directory (old = new, the same length), or a script
# block run on the copy as { param($msi, $root) }.
$cabCheck = "the cabinet's directory names"
$caBinary = if ($Arch -eq "ARM64") { "Wix4UtilCA_A64" } else { "Wix4UtilCA_X64" }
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
    , @('holds a file twice in the cabinet', $cabCheck, @(), @{ 'HkdfGuardCliFile' = 'HkdfGuardDllFile' })
    , @('puts a path in a cabinet name', $cabCheck, @(), @{ 'HkdfGuardCliFile' = '..\kdfGuardCliFi' })
    , @('renames a cabinet entry', $cabCheck, @(), @{ 'HkdfGuardCliFile' = 'HkdfGuardExeFile' })
    # The staged CLI changed after the MSI was built: the cabinet no longer
    # holds the binaries about to be signed.
    , @('installs another CLI than the staged one', 'installs exactly the staged binaries', @(), {
        param($msi, $root)
        $cli = "$root\dist\$dist\hkdfguard.exe"
        $bytes = [IO.File]::ReadAllBytes($cli)
        $bytes[$bytes.Length - 1] = $bytes[$bytes.Length - 1] -bxor 0xFF
        [IO.File]::WriteAllBytes($cli, $bytes)
    })
    # A WiX-signed custom-action DLL, but not the one this WiX version
    # embeds: the x86 build from the same package.
    , @('replaces the custom-action DLL', "$caBinary is the one WiX", @(), {
        param($msi, $root)
        [HkdfGuardGateMsi]::SetStream($msi, 'Binary', $caBinary, (Get-WixX86CustomActionDll $root))
    })
    , @('adds a stream', 'embeds only its cabinet', @(), {
        param($msi, $root)
        $file = "$root\extra.bin"
        [IO.File]::WriteAllBytes($file, [byte[]](1..64))
        [HkdfGuardGateMsi]::AddRow($msi, '_Streams', 'evil', $file)
    })
    , @('adds a storage', 'embeds no transform or other storage', @(), {
        param($msi, $root)
        # Any compound file will do as a storage: a copy of this MSI.
        $file = "$root\storage.bin"
        Copy-Item -LiteralPath (Join-Path $RepoRoot "dist\$msiName") $file
        [HkdfGuardGateMsi]::AddRow($msi, '_Storages', 'evil', $file)
    })
    , @('changes the summary', 'is a compressed', @(), {
        param($msi, $root)
        $installer = New-Object -ComObject WindowsInstaller.Installer
        $db = $installer.OpenDatabase([string]$msi, 1) # 1 = msiOpenDatabaseModeTransact
        $summary = $db.SummaryInformation(4)
        $summary.Property(15) = 0 # source type: uncompressed, short names, no elevation
        [void]$summary.Persist()
        [void]$db.Commit()
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
        [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    })
)

# Writes streams into `msi` in place, through msi.dll: SetStream replaces the
# data of an existing row of `table`, AddRow inserts a row into _Streams or
# _Storages.
Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices;
public static class HkdfGuardGateMsi {
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiOpenDatabaseW(string path, IntPtr persist, out IntPtr db);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiDatabaseOpenViewW(IntPtr db, string query, out IntPtr view);
    [DllImport("msi.dll")] static extern uint MsiViewExecute(IntPtr view, IntPtr record);
    [DllImport("msi.dll")] static extern uint MsiViewFetch(IntPtr view, out IntPtr record);
    [DllImport("msi.dll")] static extern uint MsiViewModify(IntPtr view, int mode, IntPtr record);
    [DllImport("msi.dll")] static extern IntPtr MsiCreateRecord(uint fields);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiRecordSetStringW(IntPtr record, uint field, string value);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiRecordSetStreamW(IntPtr record, uint field, string path);
    [DllImport("msi.dll")] static extern uint MsiDatabaseCommit(IntPtr db);
    [DllImport("msi.dll")] static extern uint MsiCloseHandle(IntPtr handle);
    static void Ok(uint rc, string what) { if (rc != 0) throw new IOException(what + " failed: " + rc); }
    public static void SetStream(string msi, string table, string name, string path) {
        IntPtr db, view = IntPtr.Zero, record = IntPtr.Zero;
        Ok(MsiOpenDatabaseW(msi, (IntPtr)1, out db), "MsiOpenDatabase");
        try {
            Ok(MsiDatabaseOpenViewW(db, "SELECT `Name`, `Data` FROM `" + table + "` WHERE `Name`='" + name.Replace("'", "") + "'", out view), "MsiDatabaseOpenView");
            Ok(MsiViewExecute(view, IntPtr.Zero), "MsiViewExecute");
            Ok(MsiViewFetch(view, out record), "MsiViewFetch");
            Ok(MsiRecordSetStreamW(record, 2, path), "MsiRecordSetStream");
            Ok(MsiViewModify(view, 2, record), "MsiViewModify"); // 2 = MSIMODIFY_UPDATE
            Ok(MsiDatabaseCommit(db), "MsiDatabaseCommit");
        } finally {
            if (record != IntPtr.Zero) MsiCloseHandle(record);
            if (view != IntPtr.Zero) MsiCloseHandle(view);
            MsiCloseHandle(db);
        }
    }
    public static void AddRow(string msi, string table, string name, string path) {
        IntPtr db, view = IntPtr.Zero, record = IntPtr.Zero;
        Ok(MsiOpenDatabaseW(msi, (IntPtr)1, out db), "MsiOpenDatabase");
        try {
            Ok(MsiDatabaseOpenViewW(db, "SELECT `Name`, `Data` FROM `" + table + "`", out view), "MsiDatabaseOpenView");
            Ok(MsiViewExecute(view, IntPtr.Zero), "MsiViewExecute");
            record = MsiCreateRecord(2);
            Ok(MsiRecordSetStringW(record, 1, name), "MsiRecordSetString");
            Ok(MsiRecordSetStreamW(record, 2, path), "MsiRecordSetStream");
            Ok(MsiViewModify(view, 1, record), "MsiViewModify"); // 1 = MSIMODIFY_INSERT
            Ok(MsiDatabaseCommit(db), "MsiDatabaseCommit");
        } finally {
            if (record != IntPtr.Zero) MsiCloseHandle(record);
            if (view != IntPtr.Zero) MsiCloseHandle(view);
            MsiCloseHandle(db);
        }
    }
}
'@

# The x86 custom-action DLL from the WiX Util extension Build-Msi.ps1 pinned
# and cached: WiX-signed, but not the one an x64 or ARM64 MSI embeds.
function Get-WixX86CustomActionDll([string]$Root) {
    $pkg = Join-Path $env:LOCALAPPDATA "HkdfGuard\wix\wixtoolset.util.wixext.5.0.2.nupkg"
    if (-not (Test-Path $pkg)) { throw "no cached $pkg; run Build-Msi.ps1 first" }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($pkg)
    try {
        $entry = $zip.GetEntry("wixext5/WixToolset.Util.wixext.dll")
        $stream = $entry.Open(); $bytes = New-Object IO.MemoryStream; $stream.CopyTo($bytes); $stream.Dispose()
    } finally { $zip.Dispose() }
    $resource = [Reflection.Assembly]::Load($bytes.ToArray()).GetManifestResourceStream("WixToolset.Util.util.wixlib")
    $wixlib = New-Object IO.MemoryStream; $resource.CopyTo($wixlib); $resource.Dispose()
    $lib = New-Object IO.Compression.ZipArchive($wixlib)
    try {
        $out = "$Root\utilca-x86.dll"
        $entry = $lib.GetEntry("wix-ir/utilca.dll-2")
        $stream = $entry.Open(); $file = [IO.File]::Create($out); $stream.CopyTo($file); $file.Dispose(); $stream.Dispose()
    } finally { $lib.Dispose() }
    return $out
}

# Changes entry names in the embedded cabinet of `msi`, in place. Only the
# directory (the CFFILE names) is touched; no checksum covers it. Through
# msi.dll: the automation interface can't hand binary data back intact.
function Edit-CabinetNames([string]$Msi, [hashtable]$Renames) {
    if (-not ("HkdfGuardGateCab" -as [type])) {
        Add-Type -TypeDefinition @'
using System; using System.IO; using System.Text; using System.Runtime.InteropServices;
public static class HkdfGuardGateCab {
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiOpenDatabaseW(string path, IntPtr persist, out IntPtr db);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiDatabaseOpenViewW(IntPtr db, string query, out IntPtr view);
    [DllImport("msi.dll")] static extern uint MsiViewExecute(IntPtr view, IntPtr record);
    [DllImport("msi.dll")] static extern uint MsiViewFetch(IntPtr view, out IntPtr record);
    [DllImport("msi.dll")] static extern uint MsiViewModify(IntPtr view, int mode, IntPtr record);
    [DllImport("msi.dll")] static extern uint MsiRecordReadStream(IntPtr record, uint field, byte[] buffer, ref uint size);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiRecordSetStreamW(IntPtr record, uint field, string path);
    [DllImport("msi.dll")] static extern uint MsiDatabaseCommit(IntPtr db);
    [DllImport("msi.dll")] static extern uint MsiCloseHandle(IntPtr handle);
    static void Ok(uint rc, string what) { if (rc != 0) throw new IOException(what + " failed: " + rc); }
    public static void Rename(string msi, string cab, string[] olds, string[] news) {
        IntPtr db, view = IntPtr.Zero, record = IntPtr.Zero;
        Ok(MsiOpenDatabaseW(msi, (IntPtr)1, out db), "MsiOpenDatabase"); // 1 = MSIDBOPEN_TRANSACT
        string tmp = msi + ".cab";
        try {
            Ok(MsiDatabaseOpenViewW(db, "SELECT `Name`, `Data` FROM `_Streams` WHERE `Name`='" + cab.Replace("'", "") + "'", out view), "MsiDatabaseOpenView");
            Ok(MsiViewExecute(view, IntPtr.Zero), "MsiViewExecute");
            Ok(MsiViewFetch(view, out record), "MsiViewFetch");
            var all = new MemoryStream();
            var buffer = new byte[65536];
            while (true) {
                uint read = (uint)buffer.Length;
                Ok(MsiRecordReadStream(record, 2, buffer, ref read), "MsiRecordReadStream");
                if (read == 0) break;
                all.Write(buffer, 0, (int)read);
            }
            byte[] b = all.ToArray();
            int coffFiles = BitConverter.ToInt32(b, 16);
            for (int i = 0; i < olds.Length; i++) {
                byte[] from = Encoding.ASCII.GetBytes(olds[i] + "\0"), to = Encoding.ASCII.GetBytes(news[i] + "\0");
                if (from.Length != to.Length) throw new ArgumentException("a new name must be as long as the old");
                int at = -1;
                for (int p = coffFiles; p + from.Length <= b.Length && at < 0; p++) {
                    int k = 0;
                    while (k < from.Length && b[p + k] == from[k]) k++;
                    if (k == from.Length) at = p;
                }
                if (at < 0) throw new IOException("no entry named " + olds[i] + " in " + cab);
                Array.Copy(to, 0, b, at, to.Length);
            }
            File.WriteAllBytes(tmp, b);
            Ok(MsiRecordSetStreamW(record, 2, tmp), "MsiRecordSetStream");
            Ok(MsiViewModify(view, 2, record), "MsiViewModify"); // 2 = MSIMODIFY_UPDATE
            Ok(MsiDatabaseCommit(db), "MsiDatabaseCommit");
        } finally {
            if (record != IntPtr.Zero) MsiCloseHandle(record);
            if (view != IntPtr.Zero) MsiCloseHandle(view);
            MsiCloseHandle(db);
            File.Delete(tmp);
        }
    }
}
'@
    }
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.OpenDatabase([string]$Msi, 0) # 0 = msiOpenDatabaseModeReadOnly
    $view = $db.OpenView("SELECT ``Cabinet`` FROM ``Media``")
    [void]$view.Execute()
    $cab = $view.Fetch().StringData(1).TrimStart('#')
    [void]$view.Close()
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($view)
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($db)
    [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($installer)
    [GC]::Collect(); [GC]::WaitForPendingFinalizers()
    [HkdfGuardGateCab]::Rename($Msi, $cab, [string[]]@($Renames.Keys), [string[]]@($Renames.Values))
}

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
        if ($cases[$n].Count -gt 3) {
            [GC]::Collect(); [GC]::WaitForPendingFinalizers()
            if ($cases[$n][3] -is [scriptblock]) {
                & $cases[$n][3] "$root\dist\$msiName" $root
                [GC]::Collect(); [GC]::WaitForPendingFinalizers()
            } else {
                Edit-CabinetNames "$root\dist\$msiName" $cases[$n][3]
            }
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
