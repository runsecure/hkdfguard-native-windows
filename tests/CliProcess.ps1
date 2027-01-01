# Dot-sourced by test_cli_delivery.ps1 and test_cli_decrypt.ps1.
# test_cli.ps1 has the same logic inline: it is copied, by name, into
# containers and the hardware-test bundle.

# Starts $StartInfo, whose stdin is redirected, so that the child reads only
# the bytes the caller writes to StandardInput.BaseStream.
#
# Windows PowerShell 5.1 gives StandardInput the console's input encoding,
# and when that is UTF-8 with a preamble (code page 65001, as on GitHub's
# ARM64 runners) it writes a byte-order mark into the pipe as soon as
# Process.Start creates it - ahead of bytes written to BaseStream too. So the
# encoding is BOM-less UTF-8 just around Process.Start, then restored.
function Start-ProcessWithRawStdIn {
    param([Parameter(Mandatory)][System.Diagnostics.ProcessStartInfo]$StartInfo)
    $savedInputEncoding = $null
    try {
        $current = [Console]::InputEncoding
        if ($current.GetPreamble().Length -gt 0) {
            [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
            $savedInputEncoding = $current
        }
    } catch {
        $savedInputEncoding = $null # no console to adjust; nothing to restore
    }
    try {
        return [System.Diagnostics.Process]::Start($StartInfo)
    } finally {
        if ($null -ne $savedInputEncoding) { try { [Console]::InputEncoding = $savedInputEncoding } catch { } }
    }
}
