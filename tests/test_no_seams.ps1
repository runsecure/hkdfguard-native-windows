<#
.SYNOPSIS
    Checks that HkdfGuard.dll and hkdfguard.exe carry none of the test seams
    (docs/specs/aead-sessions-v1.md section 11.3).

.DESCRIPTION
    The seams - clock, nonce and budget overrides, refresh injection,
    counters, the manual refresher, the audit capture, the policy, TPM and
    media overrides - compile only with HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE,
    which no shipped target defines.

    Every source file with seams ends with HKDFGUARD_TEST_SEAM_MARKER(<file>)
    (src/test_seam_marker.h), which puts "hkdfguard-test-seam:<file>" into
    any binary that compiles that file's seams. This checks:

      - every src\*.cpp that uses HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE has
        its marker, so a new seam file can't go unscanned;
      - every family's marker is in at least one of the seam builds
        (-SeamBinaries), so the search can't pass vacuously;
      - neither shipped binary contains "hkdfguard-test-seam:", nor the
        refresh injection's own message (a check that doesn't rely on the
        marker macro).

    scripts\Build-Dist.ps1 runs the absence half on the release binaries it
    stages.
#>
param(
    [Parameter(Mandatory = $true)][string]$DllPath,
    [Parameter(Mandatory = $true)][string]$CliPath,
    # Seam builds, separated by ';' (one -File argument can't carry an array).
    [Parameter(Mandatory = $true)][string]$SeamBinaries,
    [Parameter(Mandatory = $true)][string]$SourceDir
)

$ErrorActionPreference = 'Stop'
$failures = 0

function Get-Latin1Text([string]$Path) {
    # Latin-1: one char per byte, so a byte string is found as itself.
    return [System.Text.Encoding]::GetEncoding(28591).GetString([System.IO.File]::ReadAllBytes($Path))
}

# The families, from the sources: each seam-bearing file must name itself.
$families = @()
foreach ($src in Get-ChildItem -Path $SourceDir -Filter *.cpp) {
    $text = [System.IO.File]::ReadAllText($src.FullName)
    if (-not $text.Contains('HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE')) { continue }
    $family = $src.BaseName
    if ($text -notmatch "HKDFGUARD_TEST_SEAM_MARKER\($([regex]::Escape($family))\)") {
        Write-Host "[FAIL] $($src.Name) has test seams but no HKDFGUARD_TEST_SEAM_MARKER($family)"
        $failures++
    }
    $families += $family
}
if ($families.Count -eq 0) {
    Write-Host "[FAIL] no seam-bearing sources found under $SourceDir"
    $failures++
} else {
    Write-Host "[PASS] $($families.Count) seam families have markers: $($families -join ', ')"
}

$seamTexts = @($SeamBinaries -split ';' | Where-Object { $_ } | ForEach-Object { Get-Latin1Text $_ })
foreach ($family in $families) {
    $marker = "hkdfguard-test-seam:$family"
    if (-not ($seamTexts | Where-Object { $_.Contains($marker) })) {
        Write-Host "[FAIL] no seam build contains '$marker' (otherwise the absence check means nothing)"
        $failures++
    }
}
if ($failures -eq 0) { Write-Host "[PASS] the seam builds contain every family's marker" }

$refreshMessage = 'injected refresh failure'  # aead_refresh.cpp: SetTestRefreshInjection(Fail)
if (-not ($seamTexts | Where-Object { $_.Contains($refreshMessage) })) {
    Write-Host "[FAIL] no seam build contains '$refreshMessage'"
    $failures++
}

foreach ($shipped in $DllPath, $CliPath) {
    $name = Split-Path -Leaf $shipped
    $text = Get-Latin1Text $shipped
    foreach ($needle in 'hkdfguard-test-seam:', $refreshMessage) {
        if ($text.Contains($needle)) {
            Write-Host "[FAIL] $name ($shipped) contains '$needle': test seams are compiled in"
            $failures++
        } else {
            Write-Host "[PASS] $name contains no '$needle'"
        }
    }
}

if ($failures -eq 0) {
    Write-Host "`nAll checks passed."
    exit 0
}
Write-Host "`n$failures check(s) failed."
exit 1
