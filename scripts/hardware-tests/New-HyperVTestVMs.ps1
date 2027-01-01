<#
.SYNOPSIS
    Creates the Windows Server 2022 and 2025 Hyper-V test VMs with a vTPM and
    starts Windows Setup in each from its ISO.

.DESCRIPTION
    Run on the Hyper-V host, elevated. For each ISO it creates a Generation 2
    VM named hkdfguard-win-<release> (the names Enable-HyperVTpm.ps1 expects)
    with Secure Boot, a local key protector and a vTPM, boots it from the ISO
    and opens a VMConnect window on it.

    Unless -Iso2022 / -Iso2025 are given, every *.iso in -SearchPath is mounted
    read-only and identified by the Windows build in its install image
    (20348 = Server 2022, 26100 = Server 2025), so the file names do not matter.

    A VM that already exists is left alone, so the script is safe to rerun.

    Setup asks you to "Press any key to boot from CD or DVD" for a few seconds.
    If the window opened too late and the VM reports no bootable device, use
    Action > Reset in VMConnect and press a key at the prompt.

    Once Windows is installed: sign in, check Get-Tpm shows TpmPresent and
    TpmReady True, then run Enable-HyperVTpm.ps1 to take the clean checkpoint.

.PARAMETER Iso2022
    Path to the Windows Server 2022 ISO. Default: found in -SearchPath.

.PARAMETER Iso2025
    Path to the Windows Server 2025 ISO. Default: found in -SearchPath.

.PARAMETER SearchPath
    Folder searched for ISOs. Default: your Downloads folder. When the elevated
    prompt runs as a different account, pass this or the ISO paths.

.PARAMETER VMPath
    Where the VMs and their disks go. Default: the Hyper-V host's default
    virtual machine path.

.PARAMETER SwitchName
    Virtual switch for the network adapter. Default: "Default Switch" (NAT).

.PARAMETER MemoryBytes
    Startup memory, static. Default: 4GB.

.PARAMETER ProcessorCount
    Virtual processors. Default: 2.

.PARAMETER DiskBytes
    Maximum size of the dynamically expanding system disk. Default: 60GB.

.PARAMETER NoConnect
    Do not open VMConnect windows.

.EXAMPLE
    scripts\hardware-tests\New-HyperVTestVMs.ps1

.EXAMPLE
    scripts\hardware-tests\New-HyperVTestVMs.ps1 -Iso2025 D:\ISOs\ws2025.iso -MemoryBytes 8GB
#>
#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$Iso2022,
    [string]$Iso2025,
    [string]$SearchPath = (Join-Path $env:USERPROFILE "Downloads"),
    [string]$VMPath,
    [string]$SwitchName = "Default Switch",
    [long]$MemoryBytes = 4GB,
    [int]$ProcessorCount = 2,
    [long]$DiskBytes = 60GB,
    [switch]$NoConnect
)
$ErrorActionPreference = "Stop"

# Windows build in the install image -> Windows Server release.
$releases = [ordered]@{ "10.0.20348" = "2022"; "10.0.26100" = "2025" }

if (-not (Get-Command New-VM -ErrorAction SilentlyContinue)) {
    throw "The Hyper-V PowerShell module is not available. Enable Hyper-V and reboot: " +
          "Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All"
}
if (-not (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue)) {
    throw "No virtual switch named '$SwitchName'. Pass -SwitchName with one of: " +
          ((Get-VMSwitch).Name -join ", ")
}
if (-not $VMPath) { $VMPath = (Get-VMHost).VirtualMachinePath }

# Returns "2022", "2025" or $null for an ISO, by reading its install image.
function Get-ServerIsoRelease([string]$Path) {
    if ((Get-DiskImage -ImagePath $Path).Attached) {
        Write-Warning "$Path is already mounted; skipped. Dismount it or pass it explicitly."
        return $null
    }
    $image = Mount-DiskImage -ImagePath $Path -Access ReadOnly -StorageType ISO -PassThru
    try {
        $volume = $image | Get-Volume
        $letter = $volume.DriveLetter
        if (-not $letter) { Write-Warning "$Path mounted without a drive letter; skipped."; return $null }
        $wim = Get-ChildItem "${letter}:\sources\install.wim", "${letter}:\sources\install.esd" `
                   -ErrorAction SilentlyContinue | Select-Object -First 1
        if (-not $wim) {
            # e.g. the Languages and Optional Features ISO (label SERVER_FOD_LP_...)
            # is listed beside the install ISO on the Evaluation Center.
            Write-Host "  no Windows Setup image (\sources\install.wim) - volume label '$($volume.FileSystemLabel)'; not installation media"
            return $null
        }
        $version = (Get-WindowsImage -ImagePath $wim.FullName -Index 1).Version
        foreach ($build in $releases.Keys) {
            if ($version -like "$build*") { return $releases[$build] }
        }
        Write-Host "  install image is Windows $version"
        return $null
    } finally {
        Dismount-DiskImage -ImagePath $Path | Out-Null
    }
}

# --- Find the ISOs ---------------------------------------------------------
$isos = [ordered]@{}
if ($Iso2022) { $isos["2022"] = (Resolve-Path $Iso2022).Path }
if ($Iso2025) { $isos["2025"] = (Resolve-Path $Iso2025).Path }

# A VM made by an earlier run needs no ISO: mark its release as taken so no
# ISO is mounted for it (its own ISO may be attached to the running VM).
foreach ($release in $releases.Values) {
    if (-not $isos.Contains($release) -and (Get-VM -Name "hkdfguard-win-$release" -ErrorAction SilentlyContinue)) {
        Write-Host "hkdfguard-win-$release already exists; no ISO needed for it"
        $isos[$release] = $null
    }
}

if ($isos.Count -lt $releases.Count) {
    if (-not (Test-Path $SearchPath)) { throw "Search folder not found: $SearchPath" }
    # -Include needs a wildcard in the path when not recursing.
    $partial = Get-ChildItem (Join-Path $SearchPath "*") -File -Include *.crdownload, *.part, *.partial
    if ($partial) {
        Write-Warning ("Downloads still in progress in ${SearchPath}: " + ($partial.Name -join ", ") +
                       ". An unfinished ISO is not found until its download completes.")
    }
    $attached = @(Get-VM | Get-VMDvdDrive | Where-Object Path | ForEach-Object Path)
    foreach ($file in Get-ChildItem $SearchPath -Filter *.iso -File) {
        Write-Host "Inspecting $($file.Name)"
        if ($attached -contains $file.FullName) { Write-Host "  attached to a VM's DVD drive; skipped"; continue }
        try {
            $release = Get-ServerIsoRelease $file.FullName
        } catch {
            Write-Warning "  could not inspect it: $($_.Exception.Message)"
            continue
        }
        if (-not $release) { Write-Host "  not Windows Server 2022 or 2025"; continue }
        if ($isos.Contains($release)) { Write-Host "  Windows Server $release, already chosen; skipped"; continue }
        Write-Host "  Windows Server $release"
        $isos[$release] = $file.FullName
    }
}

foreach ($release in $releases.Values) {
    if (-not $isos.Contains($release)) { Write-Warning "No Windows Server $release ISO found; that VM is not created." }
}
if ($isos.Count -eq 0) { throw "No Windows Server ISO to install from." }

# --- Create and start the VMs ----------------------------------------------
foreach ($release in $isos.Keys) {
    $name = "hkdfguard-win-$release"
    $iso = $isos[$release]
    Write-Host "== $name  ($iso)"

    if (Get-VM -Name $name -ErrorAction SilentlyContinue) {
        Write-Host "  already exists; left as it is. To recreate it: Remove-VM $name, then delete its folder."
        continue
    }

    $vhdDir = Join-Path $VMPath "$name\Virtual Hard Disks"
    $vhd = Join-Path $vhdDir "$name.vhdx"
    if (Test-Path $vhd) { throw "$vhd exists but no VM named $name does; move or delete it first." }
    New-Item -ItemType Directory -Path $vhdDir -Force | Out-Null

    Write-Host "  creating Generation 2 VM"
    New-VM -Name $name -Generation 2 -Path $VMPath -MemoryStartupBytes $MemoryBytes `
           -NewVHDPath $vhd -NewVHDSizeBytes $DiskBytes -SwitchName $SwitchName | Out-Null
    # No automatic checkpoints: the only checkpoint wanted is the clean one
    # Enable-HyperVTpm.ps1 takes after Setup.
    Set-VM -Name $name -ProcessorCount $ProcessorCount -AutomaticCheckpointsEnabled $false

    Write-Host "  attaching ISO; boot order DVD, then disk"
    Add-VMDvdDrive -VMName $name -Path $iso
    Set-VMFirmware -VMName $name `
        -BootOrder (Get-VMDvdDrive -VMName $name), (Get-VMHardDiskDrive -VMName $name) `
        -EnableSecureBoot On -SecureBootTemplate MicrosoftWindows

    Write-Host "  adding a local key protector and enabling vTPM"
    Set-VMKeyProtector -VMName $name -NewLocalKeyProtector
    Enable-VMTPM -VMName $name

    if (-not $NoConnect) {
        # Open the console first so the "Press any key to boot from CD or DVD"
        # prompt is on screen when the VM starts.
        Start-Process vmconnect.exe -ArgumentList "localhost", $name
        Start-Sleep -Seconds 3
    }
    Write-Host "  starting - press a key in its window to boot Setup"
    Start-VM -Name $name
    Get-VMSecurity -VMName $name | Format-List TpmEnabled, KsdEnabled, Shielded | Out-Host
}

Write-Host @"

Next, in each VM:
  1. Finish Windows Setup (choose a "Desktop Experience" edition) and set the Administrator password.
  2. In an elevated PowerShell: Get-Tpm   -> TpmPresent and TpmReady True, manufacturer MSFT.
Then on this host:
  3. scripts\hardware-tests\Enable-HyperVTpm.ps1   (takes the pre-hkdfguard checkpoint)
  4. Follow scripts\hardware-tests\README.md to copy in and run the test bundle.
"@
