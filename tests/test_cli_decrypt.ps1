<#
.SYNOPSIS
    hkdfguard.exe decrypt: every test of docs/specs/aead-sessions-v1.md
    section 15.8, driven from the vectors' `cli` section.

.DESCRIPTION
    Part 1, at any privilege level: usage errors (exit 2) and malformed
    values (exit 1, VALUE_MALFORMED), the value checked before the key file
    is read, so these run against a key file that doesn't exist. Also
    --value-file's path rules.

    Part 2, elevated only (it provisions a KEK and sets SecurityModel and
    KeyStoragePolicy, restored afterwards; skipped otherwise):
      - the vectors' DEK wrapped with the CLI's own `wrap`, then every
        `cli.valid` case from each value source (argument, stdin, file) in
        each output mode, every `cli.equivalent_names` case, and every
        `cli.invalid` case (exit 1, its category, empty stdout);
      - --aad-hex and --purpose none;
      - values written by hkdfguard_encrypt itself (called here through
        P/Invoke), for both algorithms and an empty plaintext;
      - terminal safety: a plaintext holding ESC [ 2 J, or a C1 control, is
        refused on a console (a ConPTY pseudo-console) and allowed through a
        pipe;
      - hygiene: no plaintext on stderr or in the Application log's
        HkdfGuard events, and the decrypt and authentication-failure events
        are there.

    Not tested: "hardening failure refuses to run". wmain hardens the process
    before any subcommand is parsed and exits 1 if that fails, but nothing
    outside the process can make hkdfguard_harden_process_with_flags fail,
    and the release CLI has no test seam to force it.

    Exit code 0 means every check that ran passed.
#>
param(
    [Parameter(Mandatory = $true)][string]$CliExePath,
    [Parameter(Mandatory = $true)][string]$DllPath,
    [Parameter(Mandatory = $true)][string]$VectorsPath
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "KeyRootPaths.ps1") # Set-TestKeyRootPaths, Restore-TestKeyRootPaths
$failures = 0
function Check([bool]$Condition, [string]$What) {
    if ($Condition) { Write-Host "[PASS] $What" } else { Write-Host "[FAIL] $What"; $script:failures++ }
}

# As test_cli.ps1: quotes one argument for CreateProcess's command line.
function Format-CliArg([string]$arg) {
    if ($arg -eq "" -or $arg -match '[\s"]') {
        return '"' + ($arg -replace '"', '\"') + '"'
    }
    return $arg
}

# Runs the CLI with stdin redirected (and closed after $StdInBytes), and
# returns its exit code, stdout as bytes and as UTF-8 text, and stderr.
# Bytes go straight to the pipe, around Windows PowerShell's habit of writing
# a byte-order mark first (see test_cli.ps1's Invoke-Cli).
function Invoke-Cli {
    param([string[]]$CliArgs, [byte[]]$StdInBytes = @())
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $CliExePath
    $psi.Arguments = ($CliArgs | ForEach-Object { Format-CliArg $_ }) -join " "
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardErrorEncoding = New-Object System.Text.UTF8Encoding($false)
    $psi.RedirectStandardInput = $true
    $psi.UseShellExecute = $false
    $savedInputEncoding = $null
    try {
        $savedInputEncoding = [Console]::InputEncoding
        if ($savedInputEncoding.GetPreamble().Length -gt 0) {
            [Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
        } else {
            $savedInputEncoding = $null
        }
    } catch {
        $savedInputEncoding = $null
    }
    try {
        $proc = [System.Diagnostics.Process]::Start($psi)
    } finally {
        if ($null -ne $savedInputEncoding) { try { [Console]::InputEncoding = $savedInputEncoding } catch { } }
    }
    $errTask = $proc.StandardError.ReadToEndAsync()
    $stdinStream = $proc.StandardInput.BaseStream
    try {
        if ($StdInBytes.Length -gt 0) { $stdinStream.Write($StdInBytes, 0, $StdInBytes.Length) }
        $stdinStream.Flush()
    } catch [System.IO.IOException] {
    } finally {
        try { $stdinStream.Close() } catch [System.IO.IOException] { }
    }
    $ms = New-Object System.IO.MemoryStream
    $proc.StandardOutput.BaseStream.CopyTo($ms)
    $proc.WaitForExit()
    $bytes = $ms.ToArray()
    return [pscustomobject]@{
        ExitCode = $proc.ExitCode
        StdOutBytes = $bytes
        StdOut = [System.Text.Encoding]::UTF8.GetString($bytes)
        StdErr = $errTask.Result
    }
}

function HexToBytes([string]$hex) {
    $bytes = New-Object byte[] ($hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($hex.Substring(2 * $i, 2), 16) }
    return ,$bytes
}
function Utf8([string]$s) { return ,([System.Text.Encoding]::UTF8.GetBytes($s)) }
function Join-Bytes([byte[]]$a, [byte[]]$b) { $r = New-Object byte[] ($a.Length + $b.Length); [Array]::Copy($a, $r, $a.Length); [Array]::Copy($b, 0, $r, $a.Length, $b.Length); return ,$r }
function Same-Bytes([byte[]]$a, [byte[]]$b) { return [Convert]::ToBase64String($a) -eq [Convert]::ToBase64String($b) }
function First-Set { foreach ($v in $args) { if ($null -ne $v) { return $v } }; return $null }

$valueMalformed = "value is not a valid encrypted value"
$plaintextNotText = "plaintext is not printable text; use --raw or --base64"
$lf = [byte[]]@(10)

$vectors = Get-Content -Raw -LiteralPath $VectorsPath -Encoding UTF8 | ConvertFrom-Json
$cli = $vectors.cli
$validById = @{}
foreach ($case in $cli.valid) { $validById[$case.id] = $case }

# Long-form %TEMP% (the CLI refuses 8.3 short names), as in test_cli.ps1.
Add-Type -Namespace HkdfGuardDecryptTest -Name Path -MemberDefinition @"
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
public static extern uint GetLongPathNameW(string shortPath, System.Text.StringBuilder longPath, uint size);
"@
$tempLong = New-Object System.Text.StringBuilder 32768
$tempLen = [HkdfGuardDecryptTest.Path]::GetLongPathNameW($env:TEMP, $tempLong, 32768)
$tempDir = if ($tempLen -gt 0 -and $tempLen -lt 32768) { $tempLong.ToString() } else { $env:TEMP }
$workDir = Join-Path $tempDir ("hkdfguard-decrypt-test-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $workDir | Out-Null

$isAdmin = (New-Object System.Security.Principal.WindowsPrincipal(
    [System.Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
$policyKey = "HKLM:\Software\Policies\HkdfGuard"
$policyNames = "SecurityModel", "KeyStoragePolicy"
$saved = @{}
$pinned = $false
$service = "hkdfguarddecrypt" + [Guid]::NewGuid().ToString("N").Substring(0, 8)
$provisioned = $false

# Part 2: needs elevation. Its machine changes are undone in the main
# finally block, through $script:pinned and $script:provisioned.
function Invoke-ElevatedChecks {
    foreach ($name in $policyNames) {
        try { $saved[$name] = (Get-ItemProperty -Path $policyKey -Name $name -ErrorAction Stop).$name } catch { $saved[$name] = $null }
    }
    if (-not (Test-Path $policyKey)) { New-Item -Path $policyKey -Force | Out-Null }
    $script:pinned = $true
    # Developer model: the key file lives in this account's %TEMP% (see
    # test_cli.ps1). The software key store: fast, and on every machine.
    Set-ItemProperty -Path $policyKey -Name SecurityModel -Type DWord -Value 1
    Set-ItemProperty -Path $policyKey -Name KeyStoragePolicy -Type DWord -Value 2
    # Key files are read only under KeyRootPaths: this run's folder.
    Set-TestKeyRootPaths -Roots @($workDir)
    $start = Get-Date

    $r = Invoke-Cli @("provision", "-sn", $service)
    $script:provisioned = $r.ExitCode -eq 0
    Check $script:provisioned "setup: provision a KEK for $service"
    if (-not $script:provisioned) { Write-Host "    $($r.StdErr)"; return }

    $keyFile = Join-Path $workDir "vectors.key"
    $dekB64 = [Convert]::ToBase64String((HexToBytes $vectors.dek))
    $r = Invoke-Cli @("wrap", "-kf", $keyFile, "-sn", $service, "--dek-stdin") -StdInBytes (Utf8 $dekB64)
    Check ($r.ExitCode -eq 0) "setup: wrap the vectors' DEK with the CLI's own wrap"
    if ($r.ExitCode -ne 0) { Write-Host "    $($r.StdErr)"; return }

    $texts = New-Object System.Collections.Generic.List[string] # every text plaintext, for the hygiene checks
    function Decrypt-Args($alg, $purpose, $name, [string[]]$source, [string[]]$mode) {
        $a = @("decrypt", "-kf", $keyFile, "-sn", $service, "-alg", $alg)
        if ($purpose -eq "none") { $a += @("--purpose", "none") }
        elseif ($purpose -eq "cache") { $a += @("--purpose", "cache", "-sid", $name) }
        else { $a += @("-sid", $name) } # configuration: the default
        return , @(($a + $source + $mode) | Where-Object { $null -ne $_ })
    }
    # Runs one decrypt from each value source and returns the three results.
    function Invoke-EachSource($alg, $purpose, $name, $value, [string[]]$mode) {
        $file = Join-Path $workDir ("value-" + [Guid]::NewGuid().ToString("N") + ".b64")
        [System.IO.File]::WriteAllBytes($file, (Utf8 "$value`r`n"))
        $results = @(
            @{ Source = "argument"; R = (Invoke-Cli (Decrypt-Args $alg $purpose $name @("-v", $value) $mode)) },
            @{ Source = "stdin"; R = (Invoke-Cli (Decrypt-Args $alg $purpose $name @("--value-stdin") $mode) -StdInBytes (Utf8 "$value`n")) },
            @{ Source = "file"; R = (Invoke-Cli (Decrypt-Args $alg $purpose $name @("--value-file", $file) $mode)) })
        Remove-Item -LiteralPath $file -Force
        return $results
    }

    # ---- cli.valid: each source, each output mode. ----
    foreach ($case in $cli.valid) {
        $plain = HexToBytes $case.plaintext
        if ($case.plaintext_is_text) { $texts.Add([System.Text.Encoding]::UTF8.GetString($plain)) }
        foreach ($mode in @(@{ Name = "text"; Flags = @() }, @{ Name = "--raw"; Flags = @("--raw") }, @{ Name = "--base64"; Flags = @("--base64") })) {
            foreach ($run in (Invoke-EachSource $case.algorithm $case.purpose $case.secret_name $case.value $mode.Flags)) {
                $r = $run.R
                $label = "$($case.id), value from $($run.Source), $($mode.Name)"
                if ($mode.Name -eq "text" -and -not $case.plaintext_is_text) {
                    $ok = ($r.ExitCode -eq 1) -and ($r.StdErr -match [regex]::Escape($plaintextNotText)) -and ($r.StdOutBytes.Length -eq 0)
                    Check $ok "${label}: PLAINTEXT_NOT_TEXT, nothing on stdout"
                } else {
                    $expected = switch ($mode.Name) {
                        "text" { Join-Bytes $plain $lf }
                        "--raw" { , $plain }
                        "--base64" { Join-Bytes (Utf8 ([Convert]::ToBase64String($plain))) $lf }
                    }
                    $ok = ($r.ExitCode -eq 0) -and (Same-Bytes $r.StdOutBytes $expected) -and ($r.StdErr.Length -eq 0)
                    Check $ok "${label}: exactly the expected bytes"
                }
                if (-not $ok) { Write-Host "    exit $($r.ExitCode); stdout $([BitConverter]::ToString($r.StdOutBytes)); stderr: $($r.StdErr.Trim())" }
            }
        }
    }

    # ---- cli.equivalent_names. ----
    foreach ($eq in $cli.equivalent_names) {
        $of = $validById[$eq.of]
        foreach ($run in (Invoke-EachSource $of.algorithm $of.purpose $eq.secret_name $of.value @("--raw"))) {
            Check (($run.R.ExitCode -eq 0) -and (Same-Bytes $run.R.StdOutBytes (HexToBytes $of.plaintext))) "$($eq.id) ($($eq.secret_name)), value from $($run.Source): decrypts as $($eq.of)"
        }
    }

    # ---- cli.invalid: exit 1, the category, empty stdout. ----
    foreach ($inv in $cli.invalid) {
        $of = if ($inv.of) { $validById[$inv.of] } else { $null }
        $alg = First-Set $inv.algorithm $of.algorithm "aesgcm256"
        $purpose = First-Set $inv.purpose $of.purpose "configuration"
        $name = First-Set $inv.secret_name $of.secret_name "Name"
        $value = First-Set $inv.value $of.value
        if ($inv.value_prefix) { $value = $inv.value_prefix + $value }
        # Not `$mode = if ... else { @() }`: an if statement that outputs an
        # empty array assigns $null, which would become an empty argument.
        [string[]]$mode = @()
        if ($inv.output -eq "raw") { $mode = @("--raw") } elseif ($inv.output -eq "base64") { $mode = @("--base64") }
        $want = switch ($inv.expect) {
            "VALUE_MALFORMED" { [regex]::Escape($valueMalformed) }
            "PLAINTEXT_NOT_TEXT" { [regex]::Escape($plaintextNotText) }
            default { "HKDFGUARD_ERR_$($inv.expect)" }
        }
        foreach ($run in (Invoke-EachSource $alg $purpose $name $value $mode)) {
            $r = $run.R
            $ok = ($r.ExitCode -eq 1) -and ($r.StdErr -match $want) -and ($r.StdOutBytes.Length -eq 0)
            Check $ok "$($inv.id), value from $($run.Source): exit 1, $($inv.expect), empty stdout"
            if (-not $ok) { Write-Host "    exit $($r.ExitCode); stderr: $($r.StdErr.Trim())" }
            if ($inv.expect -eq "CIPHERTEXT_AUTH_FAILED") {
                Check ($r.StdErr -match "wrong key file, service, secret name, purpose or algorithm, or the value was altered") "$($inv.id), value from $($run.Source): the authentication failure says what to check"
            }
        }
    }

    # ---- --aad-hex and --purpose none. ----
    $r = Invoke-Cli @("decrypt", "-kf", $keyFile, "-sn", $service, "-alg", $sample.algorithm, "--aad-hex", $sample.aad.ToUpperInvariant(), "-v", $sample.value, "--raw")
    Check (($r.ExitCode -eq 0) -and (Same-Bytes $r.StdOutBytes (HexToBytes $sample.plaintext))) "--aad-hex with the ports' AAD (upper-case hex) decrypts"
    foreach ($aadArgs in @(@("--aad-hex", ""), @("--purpose", "none"))) {
        $r = Invoke-Cli (@("decrypt", "-kf", $keyFile, "-sn", $service, "-alg", $sample.algorithm, "-v", $sample.value) + $aadArgs)
        Check (($r.ExitCode -eq 1) -and ($r.StdErr -match "HKDFGUARD_ERR_CIPHERTEXT_AUTH_FAILED") -and ($r.StdOutBytes.Length -eq 0)) "$($aadArgs -join ' ') binds no AAD, so a value bound to a name fails authentication"
    }

    # ---- Values hkdfguard_encrypt writes, through P/Invoke. ----
    $escapedDll = $DllPath -replace '"', '""'
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;

public static class HkdfGuardDecryptNative {
    [DllImport(@"$escapedDll", CallingConvention = CallingConvention.Cdecl)]
    static extern int hkdfguard_encrypt(byte[] service, byte[] keyFilePath, int algorithm, byte[] aad, int aadLen,
                                        byte[] plaintext, int plaintextLen, byte[] output, ref int outputLen);

    public static string Encrypt(string service, string keyFilePath, int algorithm, byte[] aad, byte[] plaintext) {
        byte[] s = Encoding.UTF8.GetBytes(service + "\0");
        byte[] p = Encoding.UTF8.GetBytes(keyFilePath + "\0");
        int capacity = 4 * ((plaintext.Length + 28 + 2) / 3) + 1;
        byte[] output = new byte[capacity];
        int len = capacity;
        int rc = hkdfguard_encrypt(s, p, algorithm, aad.Length == 0 ? null : aad, aad.Length,
                                   plaintext.Length == 0 ? null : plaintext, plaintext.Length, output, ref len);
        if (rc != 0) { throw new InvalidOperationException("hkdfguard_encrypt returned " + rc); }
        return Encoding.ASCII.GetString(output, 0, len);
    }

    // ConPTY: runs commandLine on a pseudo-console, so its stdout is a
    // console, and returns its exit code and everything the console showed.
    [StructLayout(LayoutKind.Sequential)] struct COORD { public short X; public short Y; }
    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFO {
        public int cb; public IntPtr lpReserved, lpDesktop, lpTitle;
        public int dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
        public short wShowWindow, cbReserved2; public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }
    [StructLayout(LayoutKind.Sequential)] struct STARTUPINFOEX { public STARTUPINFO StartupInfo; public IntPtr lpAttributeList; }
    [StructLayout(LayoutKind.Sequential)] struct PROCESS_INFORMATION { public IntPtr hProcess, hThread; public int dwProcessId, dwThreadId; }
    [DllImport("kernel32.dll", SetLastError = true)] static extern int CreatePseudoConsole(COORD size, SafeFileHandle input, SafeFileHandle output, uint flags, out IntPtr pc);
    [DllImport("kernel32.dll")] static extern void ClosePseudoConsole(IntPtr pc);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool CreatePipe(out SafeFileHandle read, out SafeFileHandle write, IntPtr sa, int size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, int flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr attribute, IntPtr value, IntPtr size, IntPtr previous, IntPtr returnSize);
    [DllImport("kernel32.dll")] static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)] static extern bool CreateProcessW(string app, StringBuilder commandLine, IntPtr pa, IntPtr ta, bool inherit, uint flags, IntPtr env, string dir, ref STARTUPINFOEX si, out PROCESS_INFORMATION pi);
    [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr handle, uint ms);
    [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr process, uint code);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr handle);

    public static int RunOnPseudoConsole(string commandLine, out string shown) {
        SafeFileHandle inRead, inWrite, outRead, outWrite;
        if (!CreatePipe(out inRead, out inWrite, IntPtr.Zero, 0) || !CreatePipe(out outRead, out outWrite, IntPtr.Zero, 0)) {
            throw new InvalidOperationException("CreatePipe failed: " + Marshal.GetLastWin32Error());
        }
        COORD size; size.X = 200; size.Y = 50;
        IntPtr pc;
        int hr = CreatePseudoConsole(size, inRead, outWrite, 0, out pc);
        if (hr != 0) { throw new InvalidOperationException("CreatePseudoConsole failed: 0x" + hr.ToString("X8")); }
        inRead.Dispose();
        outWrite.Dispose();
        StringBuilder text = new StringBuilder();
        Thread reader = new Thread(() => {
            try {
                using (FileStream stream = new FileStream(outRead, FileAccess.Read)) {
                    byte[] buffer = new byte[4096];
                    int n;
                    while ((n = stream.Read(buffer, 0, buffer.Length)) > 0) {
                        lock (text) { text.Append(Encoding.UTF8.GetString(buffer, 0, n)); }
                    }
                }
            } catch (IOException) { }
        });
        reader.IsBackground = true;
        reader.Start();

        IntPtr listSize = IntPtr.Zero;
        InitializeProcThreadAttributeList(IntPtr.Zero, 1, 0, ref listSize);
        IntPtr list = Marshal.AllocHGlobal(listSize);
        uint exitCode = 0xFFFFFFFF;
        try {
            if (!InitializeProcThreadAttributeList(list, 1, 0, ref listSize) ||
                !UpdateProcThreadAttribute(list, 0, (IntPtr)0x20016, pc, (IntPtr)IntPtr.Size, IntPtr.Zero, IntPtr.Zero)) {
                throw new InvalidOperationException("the pseudo-console attribute failed: " + Marshal.GetLastWin32Error());
            }
            STARTUPINFOEX si = new STARTUPINFOEX();
            si.StartupInfo.cb = Marshal.SizeOf(typeof(STARTUPINFOEX));
            si.lpAttributeList = list;
            // STARTF_USESTDHANDLES with null handles: otherwise the child
            // inherits this process's (redirected) standard handles and
            // never writes to the pseudo-console. With none, a console
            // process opens the console it is attached to.
            si.StartupInfo.dwFlags = 0x100;
            PROCESS_INFORMATION pi;
            if (!CreateProcessW(null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, false, 0x00080000, IntPtr.Zero, null, ref si, out pi)) {
                throw new InvalidOperationException("CreateProcess failed: " + Marshal.GetLastWin32Error());
            }
            if (WaitForSingleObject(pi.hProcess, 60000) != 0) { TerminateProcess(pi.hProcess, 0xFFFFFFFF); }
            GetExitCodeProcess(pi.hProcess, out exitCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } finally {
            ClosePseudoConsole(pc);
            reader.Join(10000);
            inWrite.Dispose();
            DeleteProcThreadAttributeList(list);
            Marshal.FreeHGlobal(list);
        }
        lock (text) { shown = text.ToString(); }
        return (int)exitCode;
    }
}
"@

    function Port-Aad([string]$name) {
        $upper = -join ($name.ToCharArray() | ForEach-Object { if ($_ -ge [char]'a' -and $_ -le [char]'z') { [char]([int]$_ - 32) } else { $_ } })
        return , (Utf8 ("HkdfGuard.EncryptedConfiguration:" + $upper))
    }
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    foreach ($alg in @(@{ Id = 1; Name = "aesgcm256" }, @{ Id = 2; Name = "chachapoly" })) {
        $plain = New-Object byte[] 1000
        $rng.GetBytes($plain)
        $value = [HkdfGuardDecryptNative]::Encrypt($service, $keyFile, $alg.Id, (Port-Aad "Round:Trip"), $plain)
        $r = Invoke-Cli @("decrypt", "-kf", $keyFile, "-sn", $service, "-alg", $alg.Name, "-sid", "round:trip", "-v", $value, "--raw")
        Check (($r.ExitCode -eq 0) -and (Same-Bytes $r.StdOutBytes $plain)) "$($alg.Name): a value hkdfguard_encrypt wrote decrypts to its 1000 random bytes"
        $empty = [HkdfGuardDecryptNative]::Encrypt($service, $keyFile, $alg.Id, (Port-Aad "Empty"), [byte[]]@())
        $r = Invoke-Cli @("decrypt", "-kf", $keyFile, "-sn", $service, "-alg", $alg.Name, "-sid", "Empty", "-v", $empty)
        Check (($r.ExitCode -eq 0) -and (Same-Bytes $r.StdOutBytes $lf)) "$($alg.Name): an empty plaintext prints just the newline"
        $r = Invoke-Cli @("decrypt", "-kf", $keyFile, "-sn", $service, "-alg", $alg.Name, "-sid", "Empty", "-v", $empty, "--raw")
        Check (($r.ExitCode -eq 0) -and ($r.StdOutBytes.Length -eq 0)) "$($alg.Name): an empty plaintext with --raw prints nothing, and succeeds"
    }

    # ---- Terminal safety (section 15.8 item 3). ----
    # "zqxj" marks the plaintext: on a refused run none of it may show.
    $esc = Join-Bytes (Join-Bytes (Utf8 "zqxjbefore") ([byte[]]@(0x1B))) (Utf8 "[2Jzqxjafter")
    $c1 = Join-Bytes (Join-Bytes (Utf8 "zqxjnext") ([byte[]]@(0xC2, 0x85))) (Utf8 "zqxjline")
    $printable = Utf8 "Hello from a console"
    $texts.Add("Hello from a console")
    $termValues = @{}
    foreach ($item in @(@{ Name = "esc"; Bytes = $esc }, @{ Name = "c1"; Bytes = $c1 }, @{ Name = "printable"; Bytes = $printable })) {
        $termValues[$item.Name] = [HkdfGuardDecryptNative]::Encrypt($service, $keyFile, 1, (Port-Aad "Term"), $item.Bytes)
    }
    foreach ($item in @(@{ Name = "esc"; What = "ESC [ 2 J"; Bytes = $esc }, @{ Name = "c1"; What = "a C1 control (U+0085)"; Bytes = $c1 })) {
        $r = Invoke-Cli @("decrypt", "-kf", $keyFile, "-sn", $service, "-alg", "aesgcm256", "-sid", "Term", "-v", $termValues[$item.Name])
        Check (($r.ExitCode -eq 0) -and (Same-Bytes $r.StdOutBytes (Join-Bytes $item.Bytes $lf))) "a plaintext holding $($item.What) is written through a pipe, exactly"
    }
    $ptyArgs = { param($value) ((@($CliExePath, "decrypt", "-kf", $keyFile, "-sn", $service, "-alg", "aesgcm256", "-sid", "Term", "-v", $value) | ForEach-Object { Format-CliArg $_ }) -join " ") }
    $shown = $null
    $code = $null
    try {
        $code = [HkdfGuardDecryptNative]::RunOnPseudoConsole((& $ptyArgs $termValues["printable"]), [ref]$shown)
    } catch {
        Write-Host "[SKIP] terminal safety on a console: no pseudo-console here ($($_.Exception.Message))"
    }
    if ($null -ne $code) {
        Check (($code -eq 0) -and ($shown -match "Hello from a console")) "on a console, printable text is written (WriteConsoleW)"
        if ($code -ne 0) { Write-Host "    exit $code; console: $shown" }
        foreach ($item in @(@{ Name = "esc"; What = "ESC [ 2 J" }, @{ Name = "c1"; What = "a C1 control (U+0085)" })) {
            $code = [HkdfGuardDecryptNative]::RunOnPseudoConsole((& $ptyArgs $termValues[$item.Name]), [ref]$shown)
            Check (($code -eq 1) -and ($shown -match [regex]::Escape($plaintextNotText)) -and ($shown -notmatch "zqxj")) "on a console, a plaintext holding $($item.What) is refused, and none of it is shown"
            if ($code -ne 1) { Write-Host "    exit $code; console: $shown" }
        }
    }

    # ---- Hygiene: the audit trail has the events and none of the plaintext. ----
    # XPath, not -FilterHashtable, which throws when the source isn't
    # registered (see test_cli.ps1's Find-HkdfEvent).
    Start-Sleep -Milliseconds 500
    $sinceUtc = $start.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
    $xpath = "*[System[Provider[@Name='hkdfguard-native-windows'] and TimeCreated[@SystemTime>='$sinceUtc']]]"
    $events = @()
    try { $events = @(Get-WinEvent -LogName Application -FilterXPath $xpath -ErrorAction Stop) } catch { }
    $records = @($events | ForEach-Object {
        [pscustomobject]@{ Id = $_.Id; Text = ((@($_.Properties | ForEach-Object { [string]$_.Value }) + @([string]$_.Message)) -join " ") }
    })
    Check (@($records | Where-Object { $_.Id -eq 1008 -and $_.Text -match "hkdfguard_decrypt" }).Count -ge 1) "event 1008 records a decrypt session (op=hkdfguard_decrypt)"
    Check (@($records | Where-Object { $_.Id -eq 2011 }).Count -ge 1) "event 2011 records an authentication failure"
    foreach ($t in $texts) {
        Check (@($records | Where-Object { $_.Text.Contains($t) }).Count -eq 0) "no audit record holds the plaintext `"$t`""
    }
}

try {
    # ===================== Part 1: any privilege level =====================
    $missingKey = Join-Path $workDir "absent.key"
    # A value that is accepted goes on to the key file, which is refused.
    # How depends on the machine's policy, which this part (any privilege)
    # can't pin: under the production model, a %TEMP% folder this account
    # owns is FILE_UNTRUSTED (as on a fresh CI runner), outside KeyRootPaths
    # FILE_OUTSIDE_ROOTS, and otherwise the file is FILE_NOT_FOUND. Any of
    # them shows the value got past parsing and into the library.
    $reachedKeyFile = "HKDFGUARD_ERR_FILE_(NOT_FOUND|UNTRUSTED|OUTSIDE_ROOTS)"
    $sample = $validById["aesgcm256-configuration"]
    $base = @("decrypt", "-kf", $missingKey, "-sn", "svc", "-alg", "aesgcm256")

    $r = Invoke-Cli @("decrypt", "--help")
    Check (($r.ExitCode -eq 0) -and ($r.StdErr -match "hkdfguard decrypt --key-file-path") -and ($r.StdErr -match "enc::v")) "decrypt --help prints the usage, with the prefix-stripping example (exit 0)"
    $r = Invoke-Cli @("frobnicate")
    Check (($r.ExitCode -eq 2) -and ($r.StdErr -match '`status` or `decrypt`')) "the unknown-subcommand message lists decrypt"

    # ---- Usage errors: exit 2, the usage text, nothing on stdout. ----
    $usageCases = @(
        @(@("decrypt", "-sn", "svc", "-alg", "aesgcm256", "-sid", "N", "-v", "AAAA"), "missing required --key-file-path"),
        @(@("decrypt", "-kf", $missingKey, "-alg", "aesgcm256", "-sid", "N", "-v", "AAAA"), "missing required --service-name"),
        @(@("decrypt", "-kf", $missingKey, "-sn", "svc", "-sid", "N", "-v", "AAAA"), "missing required --algorithm"),
        @(($base + @("-sid", "N")), "missing required --value, --value-stdin or --value-file"),
        @(($base + @("-v", "AAAA")), "missing required --secret-name"),
        @(($base + @("-v", "AAAA", "--purpose", "cache")), "missing required --secret-name"),
        @(($base + @("-sid", "N", "-v", "AAAA", "--value-stdin")), "give exactly one of --value, --value-stdin or --value-file"),
        @(($base + @("-sid", "N", "--value-stdin", "--value-file", "x.b64")), "give exactly one of"),
        @(($base + @("-sid", "N", "--value-stdin", "--value-stdin")), "give exactly one of"),
        @(($base + @("-sid", "N", "-v", "AAAA", "--raw", "--base64")), "give at most one of --raw or --base64"),
        @(($base + @("-sid", "N", "-v", "AAAA", "--raw", "--raw")), "give at most one of --raw or --base64"),
        @(($base + @("-sid", "N", "-v", "AAAA", "--aad-hex", "00")), "--aad-hex can't be combined"),
        @(($base + @("--purpose", "cache", "-v", "AAAA", "--aad-hex", "00")), "--aad-hex can't be combined"),
        @(($base + @("--purpose", "none", "-sid", "N", "-v", "AAAA")), "--purpose none takes no --secret-name"),
        @(("decrypt", "-kf", $missingKey, "-sn", "svc", "-alg", "aes-256-gcm", "-sid", "N", "-v", "AAAA"), "--algorithm must be"),
        @(("decrypt", "-kf", $missingKey, "-sn", "svc", "-alg", "aes-256-gcm-legacy", "-sid", "N", "-v", "AAAA"), "--algorithm must be"),
        @(("decrypt", "-kf", $missingKey, "-sn", "svc", "-alg", "AESGCM256", "-sid", "N", "-v", "AAAA"), "--algorithm must be"),
        @(($base + @("-sid", "N", "-v", "AAAA", "--purpose", "config")), "--purpose must be"),
        @(($base + @("-v", "AAAA", "--aad-hex", "abc")), "--aad-hex must be an even number of hex digits"),
        @(($base + @("-v", "AAAA", "--aad-hex", "zz")), "--aad-hex must be an even number of hex digits"),
        @(($base + @("-sid", "N", "-v", "AAAA", "-kf", $missingKey)), "give --key-file-path at most once"),
        @(($base + @("-sid", "N", "-v", "AAAA", "-sn", "svc")), "give --service-name at most once"),
        @(($base + @("-sid", "N", "-v", "AAAA", "-alg", "aesgcm256")), "give --algorithm at most once"),
        @(($base + @("-sid", "N", "-sid", "N", "-v", "AAAA")), "give --secret-name at most once"),
        @(($base + @("-sid", "N", "-v", "AAAA", "--purpose", "cache", "--purpose", "cache")), "give --purpose at most once"),
        @(($base + @("-v", "AAAA", "--aad-hex", "00", "--aad-hex", "00")), "give --aad-hex at most once"),
        @(("decrypt", "-kf", "--value-stdin", "-sn", "svc", "-alg", "aesgcm256", "-sid", "N"), "-kf requires a value, but the next argument starts with '-'"),
        @(($base + @("-sid", "N", "-v")), "-v requires a value"),
        @(($base + @("-sid", "", "-v", "AAAA")), "--secret-name must not be empty"),
        @(($base + @("-sid", "N", "-v", "AAAA", "--bogus")), "unrecognized argument for ``decrypt``"))
    foreach ($flag in "--dek-stdin", "--force", "-f") {
        $usageCases += , @(($base + @("-sid", "N", "-v", "AAAA", $flag)), [regex]::Escape($flag) + " is not valid for ``decrypt``; it belongs to ``wrap``")
    }
    foreach ($pair in @(@("--dek-file", "d.b64"), @("--group", "Administrators"), @("-g", "Administrators"))) {
        $usageCases += , @(($base + @("-sid", "N", "-v", "AAAA") + $pair), [regex]::Escape($pair[0]) + " is not valid for ``decrypt``; it belongs to ``wrap``")
    }
    foreach ($pair in @(@("--fingerprint", ("0" * 64)), @("-fp", ("0" * 64)), @("--corrupt"), @("--provider", "tpm"), @("--version", "2"))) {
        $usageCases += , @(($base + @("-sid", "N", "-v", "AAAA") + $pair), [regex]::Escape($pair[0]) + " is not valid for ``decrypt``; it belongs to ``retire``")
    }
    foreach ($case in $usageCases) {
        $r = Invoke-Cli $case[0]
        $ok = ($r.ExitCode -eq 2) -and ($r.StdErr -match $case[1]) -and ($r.StdErr -match "Usage:") -and ($r.StdOutBytes.Length -eq 0)
        Check $ok "usage error (exit 2, empty stdout): $(($case[0] | Select-Object -Skip 1) -join ' ')"
        if (-not $ok) { Write-Host "    exit $($r.ExitCode); stderr: $($r.StdErr.Trim())" }
    }

    # ---- Malformed values: exit 1, VALUE_MALFORMED, before the key file. ----
    # The key file doesn't exist, so anything that reached it would say
    # FILE_NOT_FOUND instead: these also check the library's order.
    $good = $sample.value
    $oneMiB = 1 -shl 20
    $malformed = @(
        @{ What = "not base64 (cli.invalid bad-base64)"; Args = @("-v", "not*base64") },
        @{ What = "an enc::v3:: prefix (cli.invalid enc-prefix)"; Args = @("-v", "enc::v3::$good") },
        @{ What = "too short to hold a nonce and tag"; Args = @("-v", "AAAA") },
        @{ What = "the URL-safe alphabet"; Args = @("-v", ($good -replace '\+', '-' -replace '/', '_')) },
        @{ What = "a space inside the argument"; Args = @("-v", ($good.Substring(0, 8) + " " + $good.Substring(8))) },
        @{ What = "a trailing newline in the argument (only stdin and files have one stripped)"; Args = @("-v", "$good`n") },
        @{ What = "empty stdin"; Args = @("--value-stdin"); In = [byte[]]@() },
        @{ What = "stdin holding only a newline"; Args = @("--value-stdin"); In = [byte[]]@(13, 10) },
        @{ What = "stdin with two trailing newlines"; Args = @("--value-stdin"); In = (Utf8 "$good`n`n") },
        @{ What = "stdin with a leading space"; Args = @("--value-stdin"); In = (Utf8 " $good") },
        @{ What = "stdin with a UTF-8 byte-order mark"; Args = @("--value-stdin"); In = (Join-Bytes ([byte[]]@(0xEF, 0xBB, 0xBF)) (Utf8 $good)) },
        @{ What = "stdin over 1 MiB"; Args = @("--value-stdin"); In = (Utf8 ("A" * ($oneMiB + 4))) })
    foreach ($case in $malformed) {
        [byte[]]$in = @()
        if ($case.ContainsKey("In")) { $in = $case.In }
        $r = Invoke-Cli ($base + @("-sid", "N") + $case.Args) -StdInBytes $in
        $ok = ($r.ExitCode -eq 1) -and ($r.StdErr -match [regex]::Escape($valueMalformed)) -and ($r.StdOutBytes.Length -eq 0)
        Check $ok "VALUE_MALFORMED, before the key file is read: $($case.What)"
        if (-not $ok) { Write-Host "    exit $($r.ExitCode); stderr: $($r.StdErr.Trim())" }
        Check (-not ($r.StdErr.Contains($good))) "the value is not echoed: $($case.What)"
    }

    # Exactly 1 MiB is within the limit: "AAAA..." is valid base64 (zero
    # bytes), so it reaches the key file - after the CLI has locked a buffer
    # of over 2 MiB for its plaintext, past the default minimum working set.
    $r = Invoke-Cli ($base + @("-sid", "N", "--value-stdin")) -StdInBytes (Utf8 ("A" * $oneMiB))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match $reachedKeyFile)) "exactly 1 MiB of input is accepted as a value, its plaintext buffer locked"
    if ($r.StdErr -notmatch $reachedKeyFile) { Write-Host "    exit $($r.ExitCode); stderr: $($r.StdErr.Trim())" }

    # One trailing LF or CRLF is stripped from stdin and files: a valid value
    # so passed gets as far as the (missing) key file.
    foreach ($ending in @(@{ Name = "LF"; Bytes = [byte[]]@(10) }, @{ Name = "CRLF"; Bytes = [byte[]]@(13, 10) }, @{ Name = "nothing"; Bytes = [byte[]]@() })) {
        $r = Invoke-Cli ($base + @("-sid", "N", "--value-stdin")) -StdInBytes (Join-Bytes (Utf8 $good) $ending.Bytes)
        Check (($r.ExitCode -eq 1) -and ($r.StdErr -match $reachedKeyFile)) "stdin ending in $($ending.Name): accepted as a value, reaching the key file"
        $file = Join-Path $workDir "value-$($ending.Name).b64"
        [System.IO.File]::WriteAllBytes($file, (Join-Bytes (Utf8 $good) $ending.Bytes))
        $r = Invoke-Cli ($base + @("-sid", "N", "--value-file", $file))
        Check (($r.ExitCode -eq 1) -and ($r.StdErr -match $reachedKeyFile)) "--value-file ending in $($ending.Name): accepted as a value, reaching the key file"
    }
    $r = Invoke-Cli ($base + @("-sid", "N", "-v", $good))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match "${reachedKeyFile}: ") -and ($r.StdOutBytes.Length -eq 0)) "a library failure names its HKDFGUARD_ERR_* code; stdout stays empty"

    # ---- --value-file's own rules. ----
    $emptyFile = Join-Path $workDir "empty.b64"
    [System.IO.File]::WriteAllBytes($emptyFile, [byte[]]@())
    $r = Invoke-Cli ($base + @("-sid", "N", "--value-file", $emptyFile))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match [regex]::Escape($valueMalformed))) "--value-file: an empty file is VALUE_MALFORMED"
    $bigFile = Join-Path $workDir "big.b64"
    [System.IO.File]::WriteAllBytes($bigFile, (Utf8 ("A" * ($oneMiB + 4))))
    $r = Invoke-Cli ($base + @("-sid", "N", "--value-file", $bigFile))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match [regex]::Escape($valueMalformed))) "--value-file: a file over 1 MiB is VALUE_MALFORMED"
    $r = Invoke-Cli ($base + @("-sid", "N", "--value-file", (Join-Path $workDir "nope.b64")))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match "failed to open --value-file")) "--value-file: a missing file is refused"
    $r = Invoke-Cli ($base + @("-sid", "N", "--value-file", $workDir))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match "not a regular file")) "--value-file: a folder is not a regular file"
    $r = Invoke-Cli ($base + @("-sid", "N", "--value-file", (Join-Path $workDir "value.b64.")))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match "ends in a dot")) "--value-file: a name Windows would rewrite is refused"
    $r = Invoke-Cli ($base + @("-sid", "N", "--value-file", "\\localhost\c$\value.b64"))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match "not on a local drive")) "--value-file: a UNC path is refused before anything is opened"
    $realDir = Join-Path $workDir "real"
    New-Item -ItemType Directory -Path $realDir | Out-Null
    [System.IO.File]::WriteAllBytes((Join-Path $realDir "v.b64"), (Utf8 $good))
    $junction = Join-Path $workDir "junction"
    New-Item -ItemType Junction -Path $junction -Target $realDir | Out-Null
    $r = Invoke-Cli ($base + @("-sid", "N", "--value-file", (Join-Path $junction "v.b64")))
    Check (($r.ExitCode -eq 1) -and ($r.StdErr -match "reparse point")) "--value-file: a junction above the file is refused, not followed"

    if ($isAdmin) {
        Invoke-ElevatedChecks
    } else {
        Write-Host "[SKIP] the vector, round-trip, terminal and audit checks: not elevated (they provision a KEK and set machine policy)"
    }
}
catch {
    Check $false "decrypt CLI checks: $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))"
}
finally {
    $ErrorActionPreference = "Continue"
    if ($script:provisioned) {
        $st = & $CliExePath status -sn $service 2>&1 | Out-String
        if ($st -match "fingerprint: ([0-9a-f]{64})") {
            & $CliExePath retire -sn $service -fp $Matches[1] 2>&1 | Out-Null
        }
    }
    Restore-TestKeyRootPaths
    if ($script:pinned) {
        foreach ($name in $policyNames) {
            if ($null -eq $saved[$name]) {
                Remove-ItemProperty -Path $policyKey -Name $name -ErrorAction SilentlyContinue
            } else {
                Set-ItemProperty -Path $policyKey -Name $name -Type DWord -Value $saved[$name]
            }
        }
    }
    $junctionPath = Join-Path $workDir "junction"
    if (Test-Path -LiteralPath $junctionPath) { cmd /c rmdir "$junctionPath" | Out-Null }
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
}

if ($failures -eq 0) { Write-Host "`nAll checks passed."; exit 0 }
Write-Host "`n$failures check(s) failed."
exit 1
