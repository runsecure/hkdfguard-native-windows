<#
.SYNOPSIS
    Builds the machine-wide MSI installer for hkdfguard-native-windows.

.DESCRIPTION
    1. Runs Build-Dist.ps1 for -Arch (clean Release build, staged into
       dist\win-<arch>) unless -SkipBuild is passed.
    2. With -Sign, the staged DLL and CLI are Authenticode-signed through
       Azure Artifact Signing (scripts\ArtifactSigning.ps1) *before*
       packaging, so the files the MSI installs are the signed ones. Build-Dist
       does that signing when it runs. With -SkipBuild the staged binaries
       must already be validly signed and timestamped: they skipped
       Build-Dist.ps1's checks, so nothing here signs them. With
       -RequireSignedBinaries (and no -Sign), they must be signed too.
    3. Fetches WiX 5.0.2 and its Util extension from nuget.org, pinned by
       version and SHA-256 (the packages are kept in
       %LOCALAPPDATA%\HkdfGuard\wix and re-hashed on every run), then builds
       installer\hkdfguard-native-windows.wxs into
       dist\hkdfguard-native-windows-<version>-win-<arch>.msi.
    4. Reads the built MSI back and checks that every table holds exactly the
       expected rows, and that the files in its embedded cabinet are
       byte for byte the staged binaries. A packaging mistake fails here
       rather than on a target machine, and an MSI that fails is never signed.
    5. With -Sign, signs the MSI itself, after it has passed step 4.

    Building does not need elevation. *Installing* the MSI does (it writes to
    Program Files and HKLM, and creates a local group); see README.md.

    WiX 5.0.2 is pinned deliberately: later major versions require accepting
    a separate maintenance-fee EULA before they will build.

.PARAMETER Arch
    x64 or ARM64. Default: x64.

.PARAMETER Version
    MSI ProductVersion, major.minor.build (major and minor at most 255, build
    at most 65535). Must increase for every release, or the major upgrade
    will not replace the installed version. Default, and the only value
    accepted: the project() VERSION in CMakeLists.txt, which is also stamped
    into the binaries' version resources - so the MSI can't disagree with
    the files it installs.

.PARAMETER Manufacturer
    Manufacturer shown in Apps & Features. Default: HkdfGuard.

.PARAMETER Sign
    Sign the binaries and the MSI through Azure Artifact Signing, and verify
    every signature is valid and timestamped. The signing setup is checked
    before anything is built. When omitted, nothing is signed and a warning
    is printed - fine for local testing, not for deployment.

.PARAMETER SigningMetadata
    Artifact Signing metadata JSON. Default: scripts\signing\metadata.json
    (or the HKDFGUARD_SIGNING_METADATA environment variable).

.PARAMETER SigningDlib
    Path to a Microsoft-signed x64 Azure.CodeSigning.Dlib.dll. Default:
    HKDFGUARD_SIGNING_DLIB, else the pinned NuGet plugin ArtifactSigning.ps1
    fetches and verifies.

.PARAMETER SkipBuild
    Package whatever is already staged in dist\win-<arch> instead of
    rebuilding it first.

.PARAMETER RequireSignedBinaries
    Refuse to package staged binaries that aren't already validly signed and
    timestamped, without signing anything. For a job that holds no signing
    access, such as the release workflow's MSI job.

.PARAMETER CheckExisting
    Skip the build and WiX (steps 1 and 3) and sign nothing: check the MSI
    already in dist against the staged binaries.

.PARAMETER SignExisting
    -CheckExisting, then sign the MSI if it passes. Requires -Sign. The
    release workflow signs MSIs this way, so no third-party build tool runs
    in a job that holds the signing credentials.
#>
param(
    [ValidateSet("x64", "ARM64")]
    [string]$Arch = "x64",
    [ValidatePattern('^\d{1,3}\.\d{1,3}\.\d{1,5}$')]
    [string]$Version,
    [string]$Manufacturer = "HkdfGuard",
    [switch]$Sign,
    [string]$SigningMetadata,
    [string]$SigningDlib,
    [switch]$SkipBuild,
    [switch]$RequireSignedBinaries,
    [switch]$CheckExisting,
    [switch]$SignExisting
)

$ErrorActionPreference = "Stop"
if ($SignExisting -and -not $Sign) { throw "-SignExisting signs an MSI that is already built; give -Sign with it." }
if ($CheckExisting -and $Sign) { throw "-CheckExisting signs nothing; use -SignExisting -Sign to sign the MSI." }
$Existing = $CheckExisting -or $SignExisting
if ($Existing) { $SkipBuild = [switch]$true }
$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

$cmakeLists = Get-Content -Raw (Join-Path $RepoRoot "CMakeLists.txt")
if ($cmakeLists -notmatch 'project\(hkdfguard-native-windows\s+VERSION\s+(\d+\.\d+\.\d+)') {
    throw "Could not read the project() VERSION from CMakeLists.txt."
}
$ProjectVersion = $Matches[1]
if (-not $Version) {
    $Version = $ProjectVersion
} elseif ($Version -ne $ProjectVersion) {
    throw "-Version $Version is not the project() VERSION in CMakeLists.txt ($ProjectVersion), which is what the binaries carry. Change it there instead."
}

$parts = $Version.Split('.') | ForEach-Object { [int]$_ }
if ($parts[0] -gt 255 -or $parts[1] -gt 255 -or $parts[2] -gt 65535) {
    throw "-Version $Version is outside MSI limits (major.minor <= 255, build <= 65535)."
}

$ArchLower = $Arch.ToLower()
$StageDir = Join-Path $RepoRoot "dist\win-$ArchLower"
$WixArch = if ($Arch -eq "ARM64") { "arm64" } else { "x64" }
$MsiPath = Join-Path $RepoRoot "dist\hkdfguard-native-windows-$Version-win-$ArchLower.msi"
$WxsPath = Join-Path $RepoRoot "installer\hkdfguard-native-windows.wxs"
$Binaries = "HkdfGuard.dll", "hkdfguard.exe"

function Write-Section($title) {
    Write-Host ""
    Write-Host "==== $title ====" -ForegroundColor Cyan
}
function Write-Ok($msg) { Write-Host "[OK]   $msg" -ForegroundColor Green }

# ---- Signing preflight (only with -Sign) ----------------------------------
# Checked before the build, so a signing misconfiguration fails in seconds.
if ($Sign) {
    Write-Section "Checking the Artifact Signing setup"
    . (Join-Path $PSScriptRoot "ArtifactSigning.ps1")
    $signingConfig = Initialize-ArtifactSigning -MetadataPath $SigningMetadata -DlibPath $SigningDlib
    Write-Ok "signing setup is ready"
} elseif ($RequireSignedBinaries) {
    . (Join-Path $PSScriptRoot "ArtifactSigning.ps1") # Test-ArtifactSignature only: no signing access needed
}

# ---- 1. Release build -------------------------------------------------------
if (-not $SkipBuild) {
    Write-Section "Release build ($Arch) via Build-Dist.ps1"
    $distArgs = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", (Join-Path $PSScriptRoot "Build-Dist.ps1"), "-Arch", $Arch)
    if ($Sign) {
        $distArgs += "-Sign"
        if ($signingConfig) { $distArgs += @("-SigningMetadata", $signingConfig.Metadata.Path, "-SigningDlib", $signingConfig.Dlib) }
    }
    & powershell @distArgs
    if ($LASTEXITCODE -ne 0) { throw "Build-Dist.ps1 failed (exit $LASTEXITCODE)" }
}
foreach ($b in $Binaries) {
    if (-not (Test-Path (Join-Path $StageDir $b))) { throw "staged binary missing: $StageDir\$b (run without -SkipBuild)" }
}
Write-Ok "staged binaries present in $StageDir"
# With -SkipBuild the staged binaries come from elsewhere (the release
# workflow's build job, or an older local build); an MSI must never install
# files whose version disagrees with its ProductVersion, or that the SDK
# loaders would refuse for having no version resource.
foreach ($b in $Binaries) {
    $info = [Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $StageDir $b))
    $fixed = "{0}.{1}.{2}.{3}" -f $info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart
    if ($fixed -ne "$Version.0") {
        throw "staged $b carries file version '$fixed', not $Version. Rebuild it (run without -SkipBuild)."
    }
}
Write-Ok "staged binaries carry version $Version"

# ---- 2. The binaries must be signed before packaging ---------------------------
$stagedFiles = @($Binaries | ForEach-Object { Join-Path $StageDir $_ })
if ($Sign) {
    Write-Section "Checking the staged binaries' signatures"
    $unsigned = @($stagedFiles | Where-Object { -not (Test-ArtifactSignature -File $_) })
    if ($unsigned.Count -gt 0) {
        # An MSI already built holds its own copies: signing the staged
        # files now would only make them differ from what it installs.
        if ($SignExisting) { throw "-SignExisting: the staged binaries must already be signed: $($unsigned -join ', ')" }
        # Staged by something else, they skipped Build-Dist.ps1's PE,
        # dependency and seam checks: signed only by the build that ran them.
        if ($SkipBuild) { throw "-Sign -SkipBuild: the staged binaries are not signed, and only a build that checked them (run without -SkipBuild) signs them: $($unsigned -join ', ')" }
        Write-Host "Signing $($unsigned.Count) staged binary(ies) that aren't validly signed yet..."
        Invoke-ArtifactSigning -Files $unsigned -Config $signingConfig
    }
    Assert-ArtifactSignature -Files $stagedFiles -Config $signingConfig
} elseif ($RequireSignedBinaries) {
    Write-Section "Checking the staged binaries' signatures"
    $unsigned = @($stagedFiles | Where-Object { -not (Test-ArtifactSignature -File $_) })
    if ($unsigned.Count -gt 0) { throw "-RequireSignedBinaries: not validly signed and timestamped: $($unsigned -join ', ')" }
    Write-Ok "staged binaries are validly signed and timestamped"
    Write-Host "[WARN] -Sign not given: the MSI will be UNSIGNED (sign it with -SignExisting -Sign)" -ForegroundColor Yellow
} else {
    Write-Host "[WARN] -Sign not given: binaries and MSI will be UNSIGNED (local testing only)" -ForegroundColor Yellow
}

# ---- 3. Build the MSI ------------------------------------------------------------
# WiX and its Util extension come from nuget.org, pinned by version AND
# SHA-256: a version alone names whatever the feed serves. They run straight
# from a fresh extraction of the checked packages, not through `dotnet tool
# restore` or `wix extension add`, which would use (and trust) whatever is
# already in the NuGet and WiX caches. To move to a new version, download its
# packages, check them against the SHA-512 nuget.org's catalog lists, and
# update the version and both hashes.
$WixVersion = "5.0.2"
$WixPackages = [ordered]@{
    "wix"                    = "F30EF0C74E2A986126539C5780BE93AC24E8136EAF723B1937B26272703AE173"
    "wixtoolset.util.wixext" = "DDA1CC1B4D3B2305B1246F167C6AF6FCDED5000BE84B3BBFF3DDA4F442BF4740"
}
# The custom-action DLL each MSI embeds (the Binary table), as
# wixtoolset.util.wixext 5.0.2 ships it: wixext5/WixToolset.Util.wixext.dll,
# resource WixToolset.Util.util.wixlib, entries wix-ir/utilca.dll-1 (x64) and
# wix-ir/utilca.dll (ARM64). Pinned beside the signer check, so a DLL WiX
# signed for another version or purpose is refused too. Update with
# $WixVersion.
$WixCaSha256 = @{
    "Wix4UtilCA_X64" = "7AACD4C18710E9BC4FF2034895A0A0C8F80F21809FB177D520E93F7688216E6D"
    "Wix4UtilCA_A64" = "7DFD7025EFE11CEA6B5EEEA54F34C8B712492E2B7B689AFFAB292E58ADC1950E"
}

# The package `Id` at $WixVersion, from a per-user cache (downloaded on first
# use), checked against its pinned SHA-256 on every call; returns the path of
# a fresh extraction under `ExtractRoot`.
function Expand-PinnedWixPackage([string]$Id, [string]$ExtractRoot) {
    $cache = Join-Path $env:LOCALAPPDATA "HkdfGuard\wix"
    $pkg = Join-Path $cache "$Id.$WixVersion.nupkg"
    $pinned = $WixPackages[$Id]
    if (-not (Test-Path $pkg)) {
        New-Item -ItemType Directory -Force -Path $cache | Out-Null
        $partial = "$pkg.partial"
        Write-Host "Downloading $Id $WixVersion into $cache"
        $savedProgress = $ProgressPreference
        $ProgressPreference = "SilentlyContinue" # Windows PowerShell's progress bar slows Invoke-WebRequest badly
        try {
            Invoke-WebRequest -UseBasicParsing -TimeoutSec 300 -OutFile $partial `
                -Uri "https://api.nuget.org/v3-flatcontainer/$Id/$WixVersion/$Id.$WixVersion.nupkg"
        } finally {
            $ProgressPreference = $savedProgress
        }
        $actual = (Get-FileHash -Path $partial -Algorithm SHA256).Hash
        if ($actual -ne $pinned) {
            Remove-Item -Force $partial
            throw "$Id $WixVersion from nuget.org has SHA-256 $actual, not the pinned $pinned."
        }
        Move-Item -Path $partial -Destination $pkg
    }
    $actual = (Get-FileHash -Path $pkg -Algorithm SHA256).Hash
    if ($actual -ne $pinned) {
        throw "The cached $pkg has SHA-256 $actual, not the pinned $pinned. Delete it to download it again."
    }
    $dir = Join-Path $ExtractRoot $Id
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [IO.Compression.ZipFile]::ExtractToDirectory($pkg, $dir)
    return $dir
}

if ($Existing) {
    if (-not (Test-Path $MsiPath)) { throw "no MSI at $MsiPath to check" }
    Write-Ok "checking the MSI already built$(if ($Sign) { ', then signing it' }): $MsiPath"
} else {
    Write-Section "Fetching WiX $WixVersion (pinned by SHA-256)"
    $wixRoot = Join-Path ([IO.Path]::GetTempPath()) "hkdfguard-wix-$([guid]::NewGuid().ToString('N'))"
    try {
        $wixDll = Join-Path (Expand-PinnedWixPackage "wix" $wixRoot) "tools\net6.0\any\wix.dll"
        $utilExt = Join-Path (Expand-PinnedWixPackage "wixtoolset.util.wixext" $wixRoot) "wixext5\WixToolset.Util.wixext.dll"
        foreach ($f in $wixDll, $utilExt) { if (-not (Test-Path $f)) { throw "$f is missing from its package" } }
        Write-Ok "wix and WixToolset.Util.wixext $WixVersion match their pinned SHA-256"

        Write-Section "Building $(Split-Path -Leaf $MsiPath)"
        if (Test-Path $MsiPath) { Remove-Item -Force $MsiPath }
        dotnet $wixDll build $WxsPath `
            -arch $WixArch `
            -ext $utilExt `
            -d "SourceDir=$StageDir" `
            -d "ProductVersion=$Version" `
            -d "Manufacturer=$Manufacturer" `
            -o $MsiPath
        if ($LASTEXITCODE -ne 0) { throw "wix build failed (exit $LASTEXITCODE)" }
    } finally {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $wixRoot
    }
    # wix writes a .wixpdb debug file next to the MSI; it isn't shipped.
    Remove-Item -Force -ErrorAction SilentlyContinue ([IO.Path]::ChangeExtension($MsiPath, ".wixpdb"))
    Write-Ok "built $MsiPath"
}

# ---- 4. Verify what the MSI actually contains --------------------------------------
# Before signing: an MSI that fails here is never signed.
Write-Section "Verifying MSI contents"
$installer = New-Object -ComObject WindowsInstaller.Installer
# 0 = msiOpenDatabaseModeReadOnly.
$db = $installer.OpenDatabase([string]$MsiPath, 0)
# Returns each row as a string array of `$columns` fields. Fields are read
# with a plain for-loop and an explicit [int]: an index piped through
# ForEach-Object reaches COM as a wrapped object, which the Windows Installer
# automation interface rejects (DISP_E_TYPEMISMATCH) or misreads. The [void]
# casts keep the $null each automation call emits out of the returned rows.
function Get-Rows([string]$sql, [int]$columns) {
    $view = $db.OpenView($sql)
    [void]$view.Execute()
    $rows = New-Object System.Collections.Generic.List[object]
    while ($true) {
        $rec = $view.Fetch()
        if ($null -eq $rec) { break }
        $fields = New-Object string[] $columns
        for ($c = 1; $c -le $columns; $c++) {
            $fields[$c - 1] = $rec.StringData([int]$c)
        }
        [void]$rows.Add($fields)
    }
    [void]$view.Close()
    return , $rows.ToArray()
}
# Copies the stream in the `Data` column of row `Name` of `Table` (Binary,
# or _Streams for an embedded cabinet) to a file. The automation interface
# can't hand back binary data intact, so this goes through msi.dll.
function Export-MsiStream([string]$MsiPath, [ValidateSet("Binary", "_Streams")][string]$Table, [string]$Name, [string]$OutPath) {
    if (-not ("HkdfGuardMsiBinary" -as [type])) {
        Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices;
public static class HkdfGuardMsiBinary {
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiOpenDatabaseW(string path, IntPtr persist, out IntPtr db);
    [DllImport("msi.dll", CharSet = CharSet.Unicode)] static extern uint MsiDatabaseOpenViewW(IntPtr db, string query, out IntPtr view);
    [DllImport("msi.dll")] static extern uint MsiViewExecute(IntPtr view, IntPtr record);
    [DllImport("msi.dll")] static extern uint MsiViewFetch(IntPtr view, out IntPtr record);
    [DllImport("msi.dll")] static extern uint MsiRecordReadStream(IntPtr record, uint field, byte[] buffer, ref uint size);
    [DllImport("msi.dll")] static extern uint MsiCloseHandle(IntPtr handle);
    public static void Export(string msi, string table, string name, string outPath) {
        IntPtr db, view = IntPtr.Zero, record = IntPtr.Zero;
        if (MsiOpenDatabaseW(msi, IntPtr.Zero, out db) != 0) throw new IOException("cannot open " + msi);
        try {
            if (MsiDatabaseOpenViewW(db, "SELECT `Data` FROM `" + table + "` WHERE `Name`='" + name.Replace("'", "") + "'", out view) != 0 ||
                MsiViewExecute(view, IntPtr.Zero) != 0 || MsiViewFetch(view, out record) != 0)
                throw new IOException("no " + table + " row named " + name);
            using (var file = File.Create(outPath)) {
                var buffer = new byte[65536];
                while (true) {
                    uint read = (uint)buffer.Length;
                    if (MsiRecordReadStream(record, 1, buffer, ref read) != 0) throw new IOException("cannot read " + name);
                    if (read == 0) break;
                    file.Write(buffer, 0, (int)read);
                }
            }
        } finally {
            if (record != IntPtr.Zero) MsiCloseHandle(record);
            if (view != IntPtr.Zero) MsiCloseHandle(view);
            MsiCloseHandle(db);
        }
    }
}
'@
    }
    [HkdfGuardMsiBinary]::Export($MsiPath, $Table, $Name, $OutPath)
}

# Reads a cabinet's directory (MS-CAB: the CFHEADER, then one CFFILE per
# entry) without extracting anything, and returns why it is not exactly one
# entry per key in $Keys, each named by its key, or $null if it is. Run
# before expand.exe, so what expand.exe writes is never the judge (REL-5):
#   - a duplicate name would leave one file on disk while the cabinet holds
#     two, and nothing says which one Windows Installer installs;
#   - a name with a path in it could make expand.exe write outside the
#     folder it was given, in a job that can sign.
# A File key is an identifier (letters, digits, '_', '.'), so a name that
# isn't one is refused before it is compared.
function Test-CabinetDirectory([string]$Path, [string[]]$Keys) {
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 36 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -cne 'MSCF') { return "the cabinet has no MSCF header" }
    $cbCabinet = [BitConverter]::ToUInt32($b, 8)
    $coffFiles = [BitConverter]::ToUInt32($b, 16)
    $cFolders = [BitConverter]::ToUInt16($b, 26)
    $cFiles = [BitConverter]::ToUInt16($b, 28)
    $flags = [BitConverter]::ToUInt16($b, 30)
    if ($cbCabinet -ne $b.Length) { return "the cabinet header says $cbCabinet bytes; the stream is $($b.Length)" }
    if ($flags -band 0x0003) { return "the cabinet is one of a set (flags 0x$($flags.ToString('x4')))" }
    if ($cFiles -ne $Keys.Count) { return "the cabinet holds $cFiles entries; the File table has $($Keys.Count) rows" }
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $at = [long]$coffFiles
    for ($i = 0; $i -lt $cFiles; $i++) {
        if ($at + 16 -ge $b.Length) { return "the cabinet's directory runs past its end" }
        $iFolder = [BitConverter]::ToUInt16($b, [int]$at + 8)
        $attribs = [BitConverter]::ToUInt16($b, [int]$at + 14)
        $end = [Array]::IndexOf($b, [byte]0, [int]$at + 16)
        if ($end -lt 0) { return "a name in the cabinet's directory has no end" }
        $name = [Text.Encoding]::ASCII.GetString($b, [int]$at + 16, $end - ([int]$at + 16))
        $at = $end + 1
        if ($iFolder -ge $cFolders) { return "entry $i is in folder $iFolder of $cFolders (or continues across cabinets)" }
        if ($attribs -band 0x80) { return "entry $i has a UTF-8 name" }
        if ($name -cnotmatch '^[A-Za-z_][A-Za-z0-9_.]*$') { return "entry $i is named '$name', which is no File key" }
        if (-not $seen.Add($name)) { return "the cabinet holds '$name' more than once" }
        if ($Keys -cnotcontains $name) { return "the cabinet holds '$name', which is not a File key" }
    }
    return $null
}

$failures = 0
function Expect($cond, $what) {
    if ($cond) { Write-Ok $what } else { Write-Host "[FAIL] $what" -ForegroundColor Red; $script:failures++ }
}

# ---- Every row of every table ----
# WiX and its Util extension run in a job without signing access, but what
# they write is signed here: a tampered MSI could add a Run key, weaken the
# policy under HKLM\Software\Policies, or install hkdfguard.exe where users
# can write - which CreateHkdfGuardDeliveryDirs then runs as LocalSystem. So
# the MSI must hold exactly these tables, columns and rows, for every table
# but _Validation (used only by authoring tools). Rows WiX generates from the
# .wxs (hashed ids and short names, component GUIDs) are the same in every
# build; only ProductCode and the package code are new each time.
#
# A new WiX version or a change to the .wxs updates these lists. Review each
# row that changes; don't paste in what the MSI holds. In particular, the
# delivery command runs as LocalSystem on a folder (Delivery\state)
# HkdfGuardDeployers write into. It must be the installed hkdfguard.exe's
# argument-free setup-delivery-dirs, which works by handle and refuses a
# junction, never a command that acts by path (INST-1 in
# docs/agents/security-review-2026-12-remediation.md).

# Rows are compared ordinally: -eq and -ceq follow the culture's rules, which
# ignore some characters (a zero-width space, say). The separator is a control
# character, since values hold '|' and spaces; one inside a value is spelled
# out, so it can't pass for a separator.
$FieldSeparator = [string][char]0x1F
function Join-Row([string[]]$fields) {
    return ($fields | ForEach-Object { "$_".Replace($FieldSeparator, '<0x1F>') }) -join $FieldSeparator
}
function Expect-Rows($expected, $actual, [string]$what) {
    $want = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $have = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($row in $expected) { [void]$want.Add((Join-Row $row)) }
    foreach ($row in $actual) { [void]$have.Add((Join-Row $row)) }
    $same = $want.SetEquals($have) -and @($actual).Count -eq $want.Count
    Expect $same $what
    if (-not $same) {
        foreach ($row in $have) { if (-not $want.Contains($row)) { Write-Host "  unexpected: $($row.Replace($FieldSeparator, ' | '))" } }
        foreach ($row in $want) { if (-not $have.Contains($row)) { Write-Host "  missing:    $($row.Replace($FieldSeparator, ' | '))" } }
    }
}

$caBinary = if ($WixArch -eq "arm64") { "Wix4UtilCA_A64" } else { "Wix4UtilCA_X64" }
$upgradeCode = '{77210BC5-3A24-48F2-8266-5642DA27ACC6}'
$eventSourceKey = 'SYSTEM\CurrentControlSet\Services\EventLog\Application\hkdfguard-native-windows'
$guidPattern = '^\{[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}\}\z'
$dllSize = (Get-Item -LiteralPath (Join-Path $StageDir "HkdfGuard.dll")).Length
$cliSize = (Get-Item -LiteralPath (Join-Path $StageDir "hkdfguard.exe")).Length

# ProductCode is random per build: any GUID is accepted, and nothing else.
$productCode = @((Get-Rows "SELECT ``Value`` FROM ``Property`` WHERE ``Property``='ProductCode'" 1) | ForEach-Object { $_[0] })
$productCode = if ($productCode.Count -eq 1 -and $productCode[0] -cmatch $guidPattern) { $productCode[0] } else { '<a GUID>' }

# Table -> its columns, then its rows.
$expectedTables = [ordered]@{
    AdminExecuteSequence = @(('Action', 'Condition', 'Sequence'),
        ('CostInitialize', '', '800'), ('FileCost', '', '900'), ('CostFinalize', '', '1000'), ('InstallValidate', '', '1400'),
        ('InstallInitialize', '', '1500'), ('InstallAdminPackage', '', '3900'), ('InstallFiles', '', '4000'),
        ('InstallFinalize', '', '6600'))
    AdminUISequence = @(('Action', 'Condition', 'Sequence'),
        ('CostInitialize', '', '800'), ('FileCost', '', '900'), ('CostFinalize', '', '1000'), ('ExecuteAction', '', '1300'))
    AdvtExecuteSequence = @(('Action', 'Condition', 'Sequence'),
        ('CostInitialize', '', '800'), ('CostFinalize', '', '1000'), ('InstallValidate', '', '1400'),
        ('InstallInitialize', '', '1500'), ('PublishFeatures', '', '6300'), ('PublishProduct', '', '6400'),
        ('InstallFinalize', '', '6600'))
    # WiX's own helper only; its signature is checked below. Data is a stream.
    Binary = @(('Name', 'Data'), ($caBinary, '<stream>'))
    # Every component installs into HkdfGuardInstallDir. 256 = 64-bit; 4 = the
    # key path is a registry value.
    Component = @(('Component', 'ComponentId', 'Directory_', 'Attributes', 'Condition', 'KeyPath'),
        ('HkdfGuardDll', '{AD942F91-F951-54C3-AEB0-02122DE9C882}', 'HkdfGuardInstallDir', '256', '', 'HkdfGuardDllFile'),
        ('HkdfGuardCli', '{ED73418D-8D82-53FB-9D32-7AE549405248}', 'HkdfGuardInstallDir', '256', '', 'HkdfGuardCliFile'),
        ('HkdfGuardInstallPathValue', '{3F8C13A4-BFF2-50CA-9A63-4B515A6EA0BD}', 'HkdfGuardInstallDir', '260', '', 'regDNo8S9Ruh6.Fctf5dh1JW.P9uUc'),
        ('HkdfGuardEventSource', '{54CC4E47-94B3-54C9-8568-15B81948061E}', 'HkdfGuardInstallDir', '260', '', 'regSEiEzgdAq0zWVeBc4agG0tB_CHU'))
    # 3073 = a DLL entry point, deferred, as LocalSystem, whose failure fails
    # the install; 51 = sets a property.
    CustomAction = @(('Action', 'Type', 'Source', 'Target', 'ExtendedType'),
        ('SetCreateHkdfGuardUsersGroup', '51', 'CreateHkdfGuardUsersGroup', '"[System64Folder]cmd.exe" /d /c ""[System64Folder]net.exe" localgroup HkdfGuardUsers >nul 2>&1 || "[System64Folder]net.exe" localgroup HkdfGuardUsers /add"', ''),
        ('CreateHkdfGuardUsersGroup', '3073', $caBinary, 'WixQuietExec', ''),
        ('SetCreateHkdfGuardDeployersGroup', '51', 'CreateHkdfGuardDeployersGroup', '"[System64Folder]cmd.exe" /d /c ""[System64Folder]net.exe" localgroup HkdfGuardDeployers >nul 2>&1 || "[System64Folder]net.exe" localgroup HkdfGuardDeployers /add"', ''),
        ('CreateHkdfGuardDeployersGroup', '3073', $caBinary, 'WixQuietExec', ''),
        ('SetCreateHkdfGuardDeliveryDirs', '51', 'CreateHkdfGuardDeliveryDirs', '"[#HkdfGuardCliFile]" setup-delivery-dirs', ''),
        ('CreateHkdfGuardDeliveryDirs', '3073', $caBinary, 'WixQuietExec', ''))
    # ...\Program Files\HkdfGuard\v1. The HkdfGuard* ids are not all uppercase:
    # a public id could be redirected from the msiexec command line into a
    # user-writable folder, undoing the ACL the install location exists for.
    Directory = @(('Directory', 'Directory_Parent', 'DefaultDir'),
        ('TARGETDIR', '', 'SourceDir'), ('ProgramFiles64Folder', 'TARGETDIR', 'PFiles64'),
        ('HkdfGuardRootDir', 'ProgramFiles64Folder', '_rxi8nid|HkdfGuard'), ('HkdfGuardInstallDir', 'HkdfGuardRootDir', 'v1'))
    Feature = @(('Feature', 'Feature_Parent', 'Title', 'Description', 'Display', 'Level', 'Directory_', 'Attributes'),
        ('Main', '', 'hkdfguard-native-windows', '', '2', '1', '', '0'))
    FeatureComponents = @(('Feature_', 'Component_'),
        ('Main', 'HkdfGuardDll'), ('Main', 'HkdfGuardCli'), ('Main', 'HkdfGuardInstallPathValue'), ('Main', 'HkdfGuardEventSource'))
    File = @(('File', 'Component_', 'FileName', 'FileSize', 'Version', 'Language', 'Attributes', 'Sequence'),
        ('HkdfGuardDllFile', 'HkdfGuardDll', 'ngkcgk9x.dll|HkdfGuard.dll', "$dllSize", "$Version.0", '1033', '512', '1'),
        ('HkdfGuardCliFile', 'HkdfGuardCli', '2yz_uqku.exe|hkdfguard.exe', "$cliSize", "$Version.0", '1033', '512', '2'))
    # Upgrades remove the previous version (1501) before installing files.
    InstallExecuteSequence = @(('Action', 'Condition', 'Sequence'),
        ('FindRelatedProducts', '', '25'), ('LaunchConditions', '', '100'), ('ValidateProductID', '', '700'),
        ('CostInitialize', '', '800'), ('FileCost', '', '900'), ('CostFinalize', '', '1000'), ('MigrateFeatureStates', '', '1200'),
        ('InstallValidate', '', '1400'), ('InstallInitialize', '', '1500'), ('RemoveExistingProducts', '', '1501'),
        ('ProcessComponents', '', '1600'), ('UnpublishFeatures', '', '1800'), ('RemoveRegistryValues', '', '2600'),
        ('RemoveFiles', '', '3500'), ('RemoveFolders', '', '3600'), ('CreateFolders', '', '3700'), ('InstallFiles', '', '4000'),
        ('SetCreateHkdfGuardUsersGroup', 'NOT REMOVE', '4001'), ('CreateHkdfGuardUsersGroup', 'NOT REMOVE', '4002'),
        ('SetCreateHkdfGuardDeployersGroup', 'NOT REMOVE', '4003'), ('CreateHkdfGuardDeployersGroup', 'NOT REMOVE', '4004'),
        ('SetCreateHkdfGuardDeliveryDirs', 'NOT REMOVE', '4005'), ('CreateHkdfGuardDeliveryDirs', 'NOT REMOVE', '4006'),
        ('WriteRegistryValues', '', '5000'), ('RegisterUser', '', '6000'), ('RegisterProduct', '', '6100'),
        ('PublishFeatures', '', '6300'), ('PublishProduct', '', '6400'), ('InstallFinalize', '', '6600'))
    InstallUISequence = @(('Action', 'Condition', 'Sequence'),
        ('FindRelatedProducts', '', '25'), ('LaunchConditions', '', '100'), ('ValidateProductID', '', '700'),
        ('CostInitialize', '', '800'), ('FileCost', '', '900'), ('CostFinalize', '', '1000'), ('MigrateFeatureStates', '', '1200'),
        ('ExecuteAction', '', '1300'))
    LaunchCondition = @(('Condition', 'Description'),
        ('NOT WIX_DOWNGRADE_DETECTED', 'A newer version of [ProductName] is already installed.'))
    # One cabinet, embedded ('#').
    Media = @(('DiskId', 'LastSequence', 'DiskPrompt', 'Cabinet', 'VolumeLabel', 'Source'),
        ('1', '2', '', '#cab1.cab', '', ''))
    Property = @(('Property', 'Value'),
        ('ALLUSERS', '1'), ('Manufacturer', $Manufacturer), ('ProductCode', $productCode), ('ProductLanguage', '1033'),
        ('ProductName', 'HkdfGuard for Windows'), ('ProductVersion', $Version),
        ('SecureCustomProperties', 'WIX_DOWNGRADE_DETECTED;WIX_UPGRADE_DETECTED'), ('UpgradeCode', $upgradeCode))
    # Root 2 = HKLM. Value's prefix is its type: "#%" = REG_EXPAND_SZ, "#" = REG_DWORD.
    Registry = @(('Registry', 'Root', 'Key', 'Name', 'Value', 'Component_'),
        ('regDNo8S9Ruh6.Fctf5dh1JW.P9uUc', '2', 'Software\hkdfguard-native-windows', 'InstallPath', '[HkdfGuardInstallDir]', 'HkdfGuardInstallPathValue'),
        ('regSEiEzgdAq0zWVeBc4agG0tB_CHU', '2', $eventSourceKey, 'EventMessageFile', '#%[#HkdfGuardDllFile]', 'HkdfGuardEventSource'),
        ('reg4l.wbCZK.sReoCCthT66B_EHHkM', '2', $eventSourceKey, 'TypesSupported', '#7', 'HkdfGuardEventSource'))
    Upgrade = @(('UpgradeCode', 'VersionMin', 'VersionMax', 'Language', 'Attributes', 'Remove', 'ActionProperty'),
        ($upgradeCode, '', $Version, '', '1', '', 'WIX_UPGRADE_DETECTED'),
        ($upgradeCode, $Version, '', '', '2', '', 'WIX_DOWNGRADE_DETECTED'))
}

Expect-Rows (@($expectedTables.Keys) + '_Validation' | ForEach-Object { , @($_) }) (Get-Rows "SELECT ``Name`` FROM ``_Tables``" 1) `
    "holds exactly the expected tables (no services, permissions, files removed, self-registration or anything else)"
foreach ($table in $expectedTables.Keys) {
    $columns = $expectedTables[$table][0]
    $rows = @($expectedTables[$table] | Select-Object -Skip 1)
    # The columns first: one this didn't name would otherwise go unread.
    $actualColumns = (Get-Rows "SELECT ``Number``, ``Name`` FROM ``_Columns`` WHERE ``Table``='$table'" 2) |
        Sort-Object { [int]$_[0] } | ForEach-Object { $_[1] }
    if (-not [string]::Equals((Join-Row $columns), (Join-Row $actualColumns), [StringComparison]::Ordinal)) {
        Expect $false "$table has the columns $($columns -join ', ') (found: $($actualColumns -join ', '))"
        continue
    }
    if ($table -eq 'Binary') {
        $actual = @((Get-Rows "SELECT ``Name`` FROM ``Binary``" 1) | ForEach-Object { , @($_[0], '<stream>') })
    } else {
        $columnList = '`' + ($columns -join '`, `') + '`'
        $actual = Get-Rows "SELECT $columnList FROM ``$table``" $columns.Count
    }
    Expect-Rows $rows $actual "$table holds exactly the $($rows.Count) expected row(s)"
}

# Data outside the tables: only the cabinet and the helper DLL (and, on an
# MSI that is already signed, its signature), and no embedded transform.
$streams = @((Get-Rows "SELECT ``Name`` FROM ``_Streams``" 1) |
    Where-Object { $_[0] -notin "$([char]5)DigitalSignature", "$([char]5)MsiDigitalSignatureEx" })
Expect-Rows (@('cab1.cab'), @("Binary.$caBinary"), @("$([char]5)SummaryInformation")) $streams "embeds only its cabinet and $caBinary"
Expect ((Get-Rows "SELECT ``Name`` FROM ``_Storages``" 1).Count -eq 0) "embeds no transform or other storage"

# The summary properties Windows Installer acts on: 7 = platform and language,
# 9 = package code (random per build), 14 = minimum installer version, 15 =
# source type (2: compressed, long file names, needs elevation).
$summary = [__ComObject].InvokeMember('SummaryInformation', 'GetProperty', $null, $db, @(0))
$summaryRow = foreach ($id in 7, 9, 14, 15) { "$([__ComObject].InvokeMember('Property', 'GetProperty', $null, $summary, @($id)))" }
$platform = if ($WixArch -eq "arm64") { "Arm64;1033" } else { "x64;1033" }
if ($summaryRow[1] -cmatch $guidPattern) { $summaryRow[1] = '<a GUID>' }
Expect-Rows (, @($platform, '<a GUID>', '500', '2')) (, $summaryRow) "is a compressed $WixArch package that installs elevated"
[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($summary) # or it could keep the MSI open

$caPath = Join-Path ([IO.Path]::GetTempPath()) "hkdfguard-msi-$([guid]::NewGuid())-$caBinary.dll"
try {
    Export-MsiStream -MsiPath $MsiPath -Table Binary -Name $caBinary -OutPath $caPath
    $caSig = Get-AuthenticodeSignature -FilePath $caPath
    $caSigned = $caSig.Status -eq "Valid" -and $caSig.SignerCertificate.Subject -match '^CN=WiX Toolset \(\.NET Foundation\), O=WiX Toolset \(\.NET Foundation\),'
    $caHash = (Get-FileHash -LiteralPath $caPath -Algorithm SHA256).Hash
    $caPinned = $caHash -eq $WixCaSha256[$caBinary]
    if (-not $caPinned) { Write-Host "  $caBinary has SHA-256 $caHash, not the pinned $($WixCaSha256[$caBinary])" }
} catch {
    $caSigned = $false
    $caPinned = $false
    Write-Host "  could not read $caBinary from the MSI: $($_.Exception.Message)"
} finally {
    Remove-Item -Force -ErrorAction SilentlyContinue $caPath
}
Expect $caSigned "$caBinary is validly signed by the WiX Toolset (.NET Foundation)"
Expect $caPinned "$caBinary is the one WiX $WixVersion ships, byte for byte"

# The files the MSI installs are the staged binaries, byte for byte: one
# cabinet, embedded, holding exactly one file per File row, each named by
# its File key. The tables alone don't show this, and with -SignExisting the
# MSI was built elsewhere (by WiX, in a job without signing access), so this
# is what ties the signature about to be made to the signed binaries.
$media = Get-Rows "SELECT ``DiskId``, ``Cabinet`` FROM ``Media``" 2
$fileRows = Get-Rows "SELECT ``File``, ``FileName`` FROM ``File``" 2
$cabDirOk = $false
$cabOk = $false
$cabDir = Join-Path ([IO.Path]::GetTempPath()) "hkdfguard-msi-cab-$([guid]::NewGuid().ToString('N'))"
try {
    if ($media.Count -eq 1 -and $media[0][1] -match '^#([A-Za-z0-9_]+\.cab)$') {
        $cabStream = $Matches[1]
        $extractDir = Join-Path $cabDir "files"
        New-Item -ItemType Directory -Path $extractDir -Force | Out-Null
        $cabPath = Join-Path $cabDir $cabStream
        Export-MsiStream -MsiPath $MsiPath -Table _Streams -Name $cabStream -OutPath $cabPath
        $cabProblem = Test-CabinetDirectory -Path $cabPath -Keys @($fileRows | ForEach-Object { $_[0] })
        if ($cabProblem) { throw $cabProblem }
        $cabDirOk = $true
        & "$env:SystemRoot\System32\expand.exe" $cabPath "-F:*" $extractDir | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "expand.exe failed (exit $LASTEXITCODE)" }
        $cabOk = @(Get-ChildItem -File -LiteralPath $extractDir).Count -eq $fileRows.Count
        if (-not $cabOk) { Write-Host "  the cabinet does not hold exactly one file per File row" }
        foreach ($row in $fileRows) {
            $inCab = Join-Path $extractDir $row[0]
            $staged = Join-Path $StageDir (($row[1] -split '\|')[-1])
            $same = (Test-Path -LiteralPath $inCab) -and (Test-Path -LiteralPath $staged) -and
                ((Get-FileHash -LiteralPath $inCab -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash)
            if (-not $same) {
                Write-Host "  $($row[0]) in the cabinet is missing or differs from $staged"
                $cabOk = $false
            }
        }
    } else {
        Write-Host "  expected one Media row with an embedded cabinet, found: $(($media | ForEach-Object { $_ -join ' ' }) -join '; ')"
    }
} catch {
    Write-Host "  could not read the MSI's cabinet: $($_.Exception.Message)"
    $cabOk = $false
} finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $cabDir
}
Expect $cabDirOk "the cabinet's directory names each File key once, and nothing else"
# Judged only on a cabinet whose directory passed: otherwise it wasn't extracted.
if ($cabDirOk) { Expect $cabOk "installs exactly the staged binaries, byte for byte" }

[System.Runtime.InteropServices.Marshal]::ReleaseComObject($db) | Out-Null
[System.Runtime.InteropServices.Marshal]::ReleaseComObject($installer) | Out-Null
# Every View and Record that Get-Rows made is a COM object of its own, and
# each one keeps the database - and the MSI file - open until .NET collects
# it. Collect them now: otherwise signtool, run next, can find the MSI still
# open ("The file is being used by another process").
$db = $null; $installer = $null
[GC]::Collect()
[GC]::WaitForPendingFinalizers()
[GC]::Collect()

if ($failures -gt 0) {
    Write-Host "$failures MSI content check(s) failed$(if ($Sign) { '; the MSI was not signed' })." -ForegroundColor Red
    exit 1
}

# ---- 5. Sign the MSI, now that it has passed -------------------------------------
if ($Sign) {
    Write-Section "Signing the MSI"
    Invoke-ArtifactSigning -Files @($MsiPath) -Config $signingConfig
}

Write-Section "Done"
Write-Host "MSI: $MsiPath"
Write-Host "Install (elevated):   msiexec /i `"$MsiPath`" /qn /l*v install.log"
