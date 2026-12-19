# Dot-sourced by the CLI and role test scripts: pins
# HKLM\Software\Policies\HkdfGuard\KeyRootPaths for a test run, and puts
# back whatever was there.
#
# HkdfGuard.dll and hkdfguard.exe read key files only beneath a folder
# KeyRootPaths lists (default %SystemDrive%\HkdfGuardKeys), and refuse
# every other one with HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS (-40) before any
# other check on it. The tests keep their key files under %TEMP%, so an
# elevated run lists its own work folder for as long as it runs. An
# unelevated run can't set machine policy: Write-KeyRootPathsNote says what
# the machine needs instead.

$script:keyRootPathsKey = 'HKLM:\Software\Policies\HkdfGuard'
$script:keyRootPathsPinned = $false
$script:keyRootPathsHad = $false
$script:keyRootPathsKind = $null
$script:keyRootPathsPrior = $null

# Called again while pinned, it changes the roots and keeps what is to be
# put back: the value from before the first call.
function Set-TestKeyRootPaths {
    param([Parameter(Mandatory)][string[]]$Roots)
    if ($script:keyRootPathsPinned) {
        New-ItemProperty -LiteralPath $script:keyRootPathsKey -Name KeyRootPaths -PropertyType MultiString -Value $Roots -Force -ErrorAction Stop | Out-Null
        return
    }
    $script:keyRootPathsHad = $false
    $item = Get-Item -LiteralPath $script:keyRootPathsKey -ErrorAction SilentlyContinue
    if ($null -ne $item -and ($item.GetValueNames() -contains 'KeyRootPaths')) {
        $script:keyRootPathsHad = $true
        $script:keyRootPathsKind = $item.GetValueKind('KeyRootPaths')
        $script:keyRootPathsPrior = $item.GetValue('KeyRootPaths', $null, 'DoNotExpandEnvironmentNames')
    }
    if ($null -eq $item) {
        # Only when missing: New-Item -Force on an existing key would empty it.
        New-Item -Path $script:keyRootPathsKey -ErrorAction Stop | Out-Null
    }
    New-ItemProperty -LiteralPath $script:keyRootPathsKey -Name KeyRootPaths -PropertyType MultiString -Value $Roots -Force -ErrorAction Stop | Out-Null
    $script:keyRootPathsPinned = $true
}

function Restore-TestKeyRootPaths {
    if (-not $script:keyRootPathsPinned) { return }
    try {
        if ($script:keyRootPathsHad) {
            New-ItemProperty -LiteralPath $script:keyRootPathsKey -Name KeyRootPaths -PropertyType $script:keyRootPathsKind -Value $script:keyRootPathsPrior -Force -ErrorAction Stop | Out-Null
        } else {
            Remove-ItemProperty -LiteralPath $script:keyRootPathsKey -Name KeyRootPaths -ErrorAction Stop
        }
        $script:keyRootPathsPinned = $false
    } catch {
        Write-Host "[WARN] could not restore KeyRootPaths: $($_.Exception.Message)" -ForegroundColor Yellow
    }
}

# Unelevated: whether the machine's KeyRootPaths already lets the tests'
# key files under $Folder be read, and if not, what to set.
function Write-KeyRootPathsNote {
    param([Parameter(Mandatory)][string]$Folder)
    $roots = @()
    try { $roots = @((Get-ItemProperty -LiteralPath $script:keyRootPathsKey -Name KeyRootPaths -ErrorAction Stop).KeyRootPaths) } catch { }
    $covered = $false
    foreach ($root in $roots) {
        $r = $root.Trim().TrimEnd('\', '/')
        if ($r -ne '' -and ($Folder.TrimEnd('\') -ieq $r -or $Folder.StartsWith($r + '\', [StringComparison]::OrdinalIgnoreCase))) { $covered = $true }
    }
    if (-not $covered) {
        Write-Host "[WARN] not elevated, and HKLM\Software\Policies\HkdfGuard\KeyRootPaths doesn't list a folder above $Folder - so the key files this run reads are refused with HKDFGUARD_ERR_FILE_OUTSIDE_ROOTS (-40). Run elevated (the run pins it), or add your temp folder to KeyRootPaths once." -ForegroundColor Yellow
    }
}
