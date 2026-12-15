<#
.SYNOPSIS
    Checks that HkdfGuard.dll carries none of the encrypt/decrypt test seams
    (docs/specs/aead-sessions-v1.md section 11.3).

.DESCRIPTION
    The seams - clock, nonce and budget overrides, refresh injection,
    counters, the manual refresher, the audit capture - compile only with
    HKDFGUARD_ENABLE_TEST_POLICY_OVERRIDE, which no shipped target defines.
    This looks for marker strings that exist only in seam code: absent from
    the DLL, and - so a broken search can't pass - present in a test binary
    built with the seams (test_aead_sessions.exe).

    Every seam sits behind the same macro, so a marker from the refresh
    injection stands for all of them.
#>
param(
    [Parameter(Mandatory = $true)][string]$DllPath,
    [Parameter(Mandatory = $true)][string]$SeamExePath
)

$ErrorActionPreference = 'Stop'
$failures = 0

function Test-Contains([byte[]]$Haystack, [string]$Needle) {
    $text = [System.Text.Encoding]::GetEncoding(28591).GetString($Haystack) # Latin-1: one char per byte
    return $text.Contains($Needle)
}

$markers = @(
    'injected refresh failure'  # aead_refresh.cpp: SetTestRefreshInjection(Fail)
)

$dll = [System.IO.File]::ReadAllBytes($DllPath)
$exe = [System.IO.File]::ReadAllBytes($SeamExePath)

foreach ($marker in $markers) {
    if (-not (Test-Contains $exe $marker)) {
        Write-Host "[FAIL] the seam build ($SeamExePath) contains '$marker' (otherwise this check means nothing)"
        $failures++
    } else {
        Write-Host "[PASS] the seam build contains '$marker'"
    }
    if (Test-Contains $dll $marker) {
        Write-Host "[FAIL] HkdfGuard.dll ($DllPath) contains the seam marker '$marker'"
        $failures++
    } else {
        Write-Host "[PASS] HkdfGuard.dll contains no '$marker': the test seams are not in the shipped DLL"
    }
}

if ($failures -eq 0) {
    Write-Host "`nAll checks passed."
    exit 0
}
Write-Host "`n$failures check(s) failed."
exit 1
