<#
.SYNOPSIS
    hkdfguard.exe's envelope delivery commands (docs/specs/dek-delivery-v1.md
    section 8): wrap --dek-envelope-*, delivery-key, delivery-signer,
    signer-key, seal-dek and attach-signature; and protect, which wraps a
    secret, plaintext or sealed (docs/specs/secret-delivery-v1.md section 8.2).

.DESCRIPTION
    Part 1 runs at any privilege level: the pipeline commands - which need no
    policy, provider or KEK - against the spec's vectors (the signer's raw and
    DER public keys and fingerprint, attach-signature reproducing the signed
    envelope); the files they write and the access they grant; their refusals;
    wrap's DEK-source rules; and the envelope refusals wrap makes before it
    looks at the delivery directory.

    Part 2 needs elevation: the whole host flow on the software key store. A
    service is provisioned; its delivery key created, shown and rotated; a
    signer pinned; an envelope sealed, wrapped, and refused the second time;
    a plaintext DEK refused by RequireSignedDelivery; the previous key
    retired; and the service's delivery files removed with its KEK. protect
    is run with plaintext secrets, and with the vectors' sealed ones as far as
    their refusals: this Windows makes no sealed secret, so accepting one is
    test_delivery's to check. The
    delivery directory and the key files are in a fresh folder under the
    system drive's root (DeliveryKeyDir points into it), and every policy
    value touched is restored afterwards.

    Both parts need CNG's ML-KEM and ML-DSA (Windows 11 24H2, Windows Server
    2025); on an older Windows the delivery commands are checked to refuse
    and nothing else runs. Exit code 0 means every check passed.
#>
param(
    [Parameter(Mandatory = $true)][string]$CliExePath,
    [Parameter(Mandatory = $true)][string]$VectorsPath,
    [Parameter(Mandatory = $true)][string]$SecretVectorsPath
)

$ErrorActionPreference = "Stop"
. (Join-Path $PSScriptRoot "KeyRootPaths.ps1") # Set-TestKeyRootPaths, Restore-TestKeyRootPaths
. (Join-Path $PSScriptRoot "CliProcess.ps1") # Start-ProcessWithRawStdIn
$failures = 0
function Check([bool]$Condition, [string]$What) {
    if ($Condition) { Write-Host "[PASS] $What" } else { Write-Host "[FAIL] $What"; $script:failures++ }
}

function Run-Cli([string[]]$Arguments, [byte[]]$StdIn = $null) {
    # Standard input as raw bytes (an envelope is binary), and stdout and
    # stderr apart: the fingerprint commands print only on stdout.
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $CliExePath
    $psi.Arguments = ($Arguments | ForEach-Object { if ($_ -match '[\s"]' -or $_ -eq "") { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join " "
    $psi.UseShellExecute = $false
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $p = Start-ProcessWithRawStdIn $psi
    $outTask = $p.StandardOutput.ReadToEndAsync()
    $errTask = $p.StandardError.ReadToEndAsync()
    try {
        if ($null -ne $StdIn) {
            $p.StandardInput.BaseStream.Write($StdIn, 0, $StdIn.Length)
        }
        $p.StandardInput.Close()
    } catch [System.IO.IOException] {
        # The CLI refused before reading its input (a path check, say) and
        # closed the pipe: its exit code and stderr say why.
    }
    $p.WaitForExit()
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Out = $outTask.Result; Err = $errTask.Result }
}

function From-Hex([string]$Hex) {
    $bytes = New-Object byte[] ($Hex.Length / 2)
    for ($i = 0; $i -lt $bytes.Length; $i++) { $bytes[$i] = [Convert]::ToByte($Hex.Substring(2 * $i, 2), 16) }
    return ,$bytes
}

function Same-Bytes([byte[]]$A, [byte[]]$B) {
    if ($A.Length -ne $B.Length) { return $false }
    for ($i = 0; $i -lt $A.Length; $i++) { if ($A[$i] -ne $B[$i]) { return $false } }
    return $true
}

# Who a file's DACL grants anything to, as account names.
function Grantees([string]$Path) {
    return @((Get-Acl -LiteralPath $Path).Access | ForEach-Object { $_.IdentityReference.Value })
}

$vectors = Get-Content -Raw -LiteralPath $VectorsPath | ConvertFrom-Json
$secretVectors = Get-Content -Raw -LiteralPath $SecretVectorsPath | ConvertFrom-Json
$workDir = Join-Path ([System.IO.Path]::GetTempPath()) ("hkdfguard-cli-delivery-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $workDir | Out-Null
$dekB64 = [Convert]::ToBase64String((From-Hex $vectors.dek))
$dekBytes = [System.Text.Encoding]::ASCII.GetBytes($dekB64)
$ekPath = Join-Path $workDir "host.ek"
[System.IO.File]::WriteAllBytes($ekPath, (From-Hex $vectors.delivery_key.ek))
$ekFp = $vectors.delivery_key.id

$supported = [Environment]::OSVersion.Version.Build -ge 26100
$principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
$elevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)

try {
    # Key files are read and written only under KeyRootPaths: this run's
    # folder (and, below, the host checks' key folder), put back in the
    # finally block. Unelevated, the machine's own setting applies.
    if ($elevated) { Set-TestKeyRootPaths -Roots @($workDir) } else { Write-KeyRootPathsNote -Folder $workDir }

    # ===================== Part 1: any privilege level =====================

    # ---- Usage. ----
    $r = Run-Cli @("wrap", "-kf", (Join-Path $workDir "k.bin"), "-sn", "svc", "--dek-stdin", "--dek-envelope-stdin")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "give exactly one of --dek-stdin, --dek-file, --dek-envelope-stdin or --dek-envelope-file")) "wrap: a plaintext and an envelope source together is a usage error"
    $r = Run-Cli @("wrap", "-kf", (Join-Path $workDir "k.bin"), "-sn", "svc", "--dek-envelope-stdin", "--dek-envelope-file", "x")
    Check ($r.ExitCode -eq 2) "wrap: two envelope sources is a usage error"
    $r = Run-Cli @("wrap", "-kf", (Join-Path $workDir "k.bin"), "-sn", "svc")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "--dek-envelope-stdin or --dek-envelope-file")) "wrap: no DEK source names the envelope sources too"
    $r = Run-Cli @("wrap", "-kf", (Join-Path $workDir "k.bin"), "-sn", "svc", "--dek-stdin", "-fp", "abc")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "--fingerprint must be exactly 64 hex characters")) "wrap: a --fingerprint that is not 64 hex characters is a usage error"
    $r = Run-Cli @("wrap", "-kf", (Join-Path $workDir "k.bin"), "-sn", "svc", "--dek-stdin", "-fp", ("00" * 32), "--fingerprint", ("00" * 32))
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "give --fingerprint at most once")) "wrap: --fingerprint twice is a usage error"

    # ---- protect's usage: exactly one source, exactly one output. ----
    $protect = @("protect", "-sn", "svc", "-sid", "db.password")
    $kf = Join-Path $workDir "p.pass"
    foreach ($case in @(
            @{ Args = @("protect", "-sid", "a", "--secret-stdin", "--stdout"); Match = "missing required --service-name" },
            @{ Args = @("protect", "-sn", "svc", "--secret-stdin", "--stdout"); Match = "missing required --secret-name" },
            @{ Args = $protect + @("--stdout"); Match = "missing required --secret-stdin or --secret-file <path>.*--secret-envelope-file" },
            @{ Args = $protect + @("--secret-stdin"); Match = "missing required --key-file-path\|-kf <path> or --stdout" },
            @{ Args = $protect + @("--secret-stdin", "--stdout", "-kf", $kf); Match = "exactly one of --key-file-path or --stdout" },
            @{ Args = $protect + @("--secret-stdin", "--secret-file", "x", "--stdout"); Match = "exactly one of --secret-stdin or --secret-file" },
            @{ Args = $protect + @("--secret-stdin", "--secret-envelope-stdin", "--stdout"); Match = "exactly one of --secret-stdin, --secret-file, --secret-envelope-stdin or --secret-envelope-file" },
            @{ Args = $protect + @("--secret-envelope-file", "x", "--base64", "--stdout"); Match = "--base64 applies only to --secret-stdin and --secret-file" },
            @{ Args = $protect + @("--secret-stdin", "--stdout", "--force"); Match = "--force and --group apply only to --key-file-path" },
            @{ Args = $protect + @("--secret-stdin", "--stdout", "-g", "x"); Match = "--force and --group apply only to --key-file-path" },
            @{ Args = $protect + @("--secret-stdin", "--stdout", "--stdout"); Match = "give --stdout at most once" },
            @{ Args = $protect + @("-sid", "b", "--secret-stdin", "--stdout"); Match = "give --secret-name at most once" },
            @{ Args = $protect + @("--secret-stdin", "--stdout", "-fp", "abc"); Match = "--fingerprint must be exactly 64 hex characters" },
            @{ Args = $protect + @("--dek-stdin", "--stdout"); Match = "--dek-stdin is not valid for ``protect``" },
            @{ Args = $protect + @("hunter2 is my password", "--stdout"); Match = "not shown in case it is a secret" })) {
        $r = Run-Cli $case.Args
        Check (($r.ExitCode -eq 2) -and ($r.Err -match $case.Match) -and ($r.Out -eq "")) "protect usage error: $($case.Match)"
    }
    $r = Run-Cli @("protect", "-sn", "svc", "-sid", "Db.Password", "--secret-stdin", "--stdout")
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "--secret-name") -and ($r.Out -eq "")) "protect refuses a secret name with upper-case letters"

    $r = Run-Cli @("delivery-key")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "delivery-key: missing action")) "delivery-key with no action is a usage error"
    $r = Run-Cli @("delivery-key", "destroy", "-sn", "svc")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match 'unknown action "destroy"')) "delivery-key with an unknown action is a usage error"
    $r = Run-Cli @("delivery-key", "show", "-sn", "svc")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "--public-key-out <path> or --stdout")) "delivery-key show needs exactly one output"
    $r = Run-Cli @("delivery-key", "retire", "-sn", "svc", "--public-key-out", "x")
    Check ($r.ExitCode -eq 2) "delivery-key retire takes no --public-key-out"
    $r = Run-Cli @("seal-dek", "-sn", "svc", "--to", $ekPath, "--to-fingerprint", $ekFp, "--expires-in", "1h", "--dek-stdin", "--out", "x", "--sign-key", "k", "--unsigned")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "exactly one of --sign-key or --unsigned")) "seal-dek: --sign-key and --unsigned together is a usage error"
    $r = Run-Cli @("seal-dek", "-sn", "svc", "--to", $ekPath, "--to-fingerprint", $ekFp, "--expires-in", "1h", "--dek-stdin", "--out", "x", "--unsigned")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "--unsigned requires --signer-public-key")) "seal-dek --unsigned needs the signer's public key"
    foreach ($bad in "59", "25h", "1d", "", "10x", "-5") {
        $r = Run-Cli @("seal-dek", "-sn", "svc", "--to", $ekPath, "--to-fingerprint", $ekFp, "--expires-in", $bad, "--dek-stdin", "--out", "x", "--sign-key", "k")
        Check ($r.ExitCode -eq 2) "seal-dek --expires-in '$bad' is a usage error"
    }
    $r = Run-Cli @("frobnicate")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "a delivery command \(``delivery-key``")) "the unknown-subcommand message names the delivery commands"
    # The installer runs it as SYSTEM: nothing on its command line may steer
    # it (INST-1).
    $r = Run-Cli @("setup-key-dir")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "missing required --path")) "setup-key-dir without --path is a usage error"
    $r = Run-Cli @("setup-key-dir", "--force", "--path", "C:\Windows")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "unrecognized argument")) "setup-key-dir has no --force"
    $r = Run-Cli @("setup-delivery-dirs", "C:\Windows")
    Check (($r.ExitCode -eq 2) -and ($r.Err -match "takes no arguments")) "setup-delivery-dirs takes no arguments: a path is a usage error"

    if (-not $supported) {
        $r = Run-Cli @("signer-key", "create", "--private-key-out", (Join-Path $workDir "s.key"), "--public-key-out", (Join-Path $workDir "s.pub"))
        Check ($r.ExitCode -eq 1) "no CNG ML-DSA on this Windows: signer-key create fails"
        Write-Host "[SKIP] the rest: this Windows has no CNG ML-KEM and ML-DSA (Windows 11 24H2 / Server 2025)"
        exit $(if ($failures -eq 0) { 0 } else { 1 })
    }

    # ---- delivery-signer fingerprint: the vectors' signer, raw and DER. ----
    $rawPub = Join-Path $workDir "vector-signer.pub"
    $derPub = Join-Path $workDir "vector-signer.der"
    [System.IO.File]::WriteAllBytes($rawPub, (From-Hex $vectors.signer.public_key))
    [System.IO.File]::WriteAllBytes($derPub, (From-Hex $vectors.signer.public_key_der))
    $r = Run-Cli @("delivery-signer", "fingerprint", "--public-key", $rawPub)
    Check (($r.ExitCode -eq 0) -and ($r.Out.Trim() -eq $vectors.signer.fingerprint)) "delivery-signer fingerprint of the raw key is the vectors' fingerprint, alone on stdout"
    Check ($r.Err -match "compare this fingerprint with the one the pipeline's owner gave you") "and stderr tells the operator to compare it out of band (CLI-8)"
    $r = Run-Cli @("delivery-signer", "fingerprint", "--public-key", $derPub)
    Check (($r.ExitCode -eq 0) -and ($r.Out.Trim() -eq $vectors.signer.fingerprint)) "and of the DER SubjectPublicKeyInfo the same"
    $r = Run-Cli @("delivery-signer", "fingerprint", "--public-key", $derPub, "-sn", "Com.Company.Orders")
    Check (($r.ExitCode -eq 0) -and ($r.Out -match "PinnedSigners /v com\.company\.orders /t REG_MULTI_SZ /d $($vectors.signer.fingerprint)")) "with --service-name: the reg command that pins it, for the normalized service"
    $r = Run-Cli @("delivery-signer", "fingerprint", "--public-key", $ekPath)
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "expected an ML-DSA-87 public key")) "a file that is no signer key is refused"

    # ---- signer-key create. ----
    $signKey = Join-Path $workDir "signer.key"
    $signPub = Join-Path $workDir "signer.pub"
    $r = Run-Cli @("signer-key", "create", "--private-key-out", $signKey, "--public-key-out", $signPub)
    Check (($r.ExitCode -eq 0) -and ($r.Out -match "fingerprint: ([0-9a-f]{64})")) "signer-key create makes a key pair and prints its fingerprint"
    $signerFp = $Matches[1]
    Check (((Get-Item $signKey).Length -eq 32) -and ((Get-Item $signPub).Length -eq 2592)) "the signing key is the 32-byte seed, the public key 2592 bytes"
    $me = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $keyGrantees = Grantees $signKey
    Check (($keyGrantees.Count -eq 1) -and -not ((Get-Acl $signKey).AreAccessRulesProtected -eq $false)) "the signing key's DACL is protected and grants its owner only"
    Check ((Grantees $signPub) -contains "Everyone") "the public key is readable by everyone"
    $r = Run-Cli @("delivery-signer", "fingerprint", "--public-key", $signPub)
    Check ($r.Out.Trim() -eq $signerFp) "delivery-signer fingerprint agrees with signer-key create"
    $r = Run-Cli @("signer-key", "create", "--private-key-out", $signKey, "--public-key-out", (Join-Path $workDir "other.pub"))
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "already exists; this command never replaces a file")) "signer-key create never replaces a file"

    # CLI-2: whether an output exists is asked through the walk, never by
    # name. A junction above --public-key-out is refused as a link - not
    # followed to find the file in its target "already exists" - and
    # nothing is written.
    $junctionReal = Join-Path $workDir "junction-real"
    $junctionLink = Join-Path $workDir "junction-link"
    New-Item -ItemType Directory -Force -Path $junctionReal | Out-Null
    [IO.File]::WriteAllBytes((Join-Path $junctionReal "s.pub"), [byte[]](1, 2, 3))
    New-Item -ItemType Junction -Path $junctionLink -Target $junctionReal | Out-Null
    $viaJunctionKey = Join-Path $workDir "via-junction.key"
    $r = Run-Cli @("signer-key", "create", "--private-key-out", $viaJunctionKey, "--public-key-out", (Join-Path $junctionLink "s.pub"))
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "reparse point|resolves through") -and ($r.Err -notmatch "already exists") -and
           -not (Test-Path -LiteralPath $viaJunctionKey)) "signer-key create refuses a junction above an output as a link, without following it, and writes nothing"
    if ($r.ExitCode -ne 1 -or $r.Err -notmatch "reparse point|resolves through") { Write-Host "    stderr: $($r.Err)" }
    (Get-Item -LiteralPath $junctionLink).Delete()

    # CLI-2: when the public key can't be written after the signing key
    # was, the signing key is removed through the handle that created it.
    # Here the public key's folder lets this account read it but not
    # create files in it.
    $noCreate = Join-Path $workDir "no-create"
    New-Item -ItemType Directory -Force -Path $noCreate | Out-Null
    $meSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    & icacls $noCreate /deny "*${meSid}:(WD)" | Out-Null
    $orphanKey = Join-Path $workDir "orphan.key"
    $r = Run-Cli @("signer-key", "create", "--private-key-out", $orphanKey, "--public-key-out", (Join-Path $noCreate "s.pub"))
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "the signing key was removed again") -and
           -not (Test-Path -LiteralPath $orphanKey)) "signer-key create removes the signing key again when its public key can't be written"
    if ($r.Err -notmatch "the signing key was removed again") { Write-Host "    stderr: $($r.Err)" }
    & icacls $noCreate /remove:d "*${meSid}" | Out-Null

    # ---- seal-dek. ----
    $env1 = Join-Path $workDir "one.envelope"
    $r = Run-Cli @("seal-dek", "-sn", "Com.Company.Orders", "--to", $ekPath, "--to-fingerprint", $ekFp, "--expires-in", "15m", "--dek-stdin", "--out", $env1, "--sign-key", $signKey) -StdIn $dekBytes
    Check (($r.ExitCode -eq 0) -and ($r.Out -match "envelope written") -and ($r.Out -match 'service "com\.company\.orders"') -and ($r.Out -match "expires in 900 seconds")) "seal-dek --sign-key writes a signed envelope for the normalized service"
    Check ((Get-Item $env1).Length -eq 8919 + "com.company.orders".Length) "the envelope is 8919 bytes plus the service name"
    Check ((Grantees $env1).Count -eq 1) "the envelope is readable by its owner only"
    $r = Run-Cli @("seal-dek", "-sn", "svc", "--to", $ekPath, "--to-fingerprint", ("00" * 32), "--expires-in", "15m", "--dek-stdin", "--out", (Join-Path $workDir "x.envelope"), "--sign-key", $signKey) -StdIn $dekBytes
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "refusing to seal to a key that is not the one pinned") -and -not (Test-Path (Join-Path $workDir "x.envelope"))) "seal-dek refuses an encapsulation key that is not the one pinned"
    $r = Run-Cli @("seal-dek", "-sn", "svc", "--to", $signPub, "--to-fingerprint", $ekFp, "--expires-in", "15m", "--dek-stdin", "--out", (Join-Path $workDir "x.envelope"), "--sign-key", $signKey) -StdIn $dekBytes
    Check ($r.ExitCode -eq 1) "seal-dek refuses a --to that is not an encapsulation key"
    $r = Run-Cli @("seal-dek", "-sn", "svc", "--to", $ekPath, "--to-fingerprint", $ekFp, "--expires-in", "15m", "--dek-stdin", "--out", (Join-Path $workDir "x.envelope"), "--sign-key", $signPub) -StdIn $dekBytes
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "--sign-key")) "seal-dek refuses a signing key file that is not 32 bytes"

    $dupOut = Join-Path $workDir "dup.unsigned"
    $dupM = Join-Path $workDir "dup.m"
    $r = Run-Cli @("seal-dek", "-sn", "svc", "--to", $ekPath, "--to-fingerprint", $ekFp, "--expires-in", "1h", "--dek-stdin", "--out", $dupOut, "--unsigned", "--signer-public-key", $derPub, "--message-out", $dupM, "--mu-out", $dupM) -StdIn $dekBytes
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "three different files") -and -not (Test-Path $dupOut) -and -not (Test-Path $dupM)) "seal-dek --unsigned refuses two outputs at one path, writing nothing"

    $unsignedEnv = Join-Path $workDir "two.unsigned"
    $msg = Join-Path $workDir "two.m"
    $mu = Join-Path $workDir "two.mu"
    $r = Run-Cli @("seal-dek", "-sn", "svc", "--to", $ekPath, "--to-fingerprint", $ekFp, "--expires-in", "1h", "--dek-stdin", "--out", $unsignedEnv, "--unsigned", "--signer-public-key", $derPub, "--message-out", $msg, "--mu-out", $mu) -StdIn $dekBytes
    Check (($r.ExitCode -eq 0) -and ($r.Out -match "attach-signature")) "seal-dek --unsigned writes the unsigned envelope, M and mu"
    Check (((Get-Item $unsignedEnv).Length -eq 4292 + 3) -and ((Get-Item $mu).Length -eq 64) -and ((Get-Item $msg).Length -eq 26 + 4292 + 3)) "their sizes: the unsigned envelope, the label and it, and 64 bytes"

    # ---- attach-signature: the vectors' signature completes their envelope. ----
    $valid = $vectors.valid[0]
    $vUnsigned = Join-Path $workDir "vector.unsigned"
    $vSig = Join-Path $workDir "vector.sig"
    [System.IO.File]::WriteAllBytes($vUnsigned, (From-Hex $valid.unsigned_envelope))
    [System.IO.File]::WriteAllBytes($vSig, (From-Hex $valid.signature))
    $vOut = Join-Path $workDir "vector.envelope"
    $r = Run-Cli @("attach-signature", "--envelope", $vUnsigned, "--signature", $vSig, "--out", $vOut)
    Check (($r.ExitCode -eq 0) -and (Same-Bytes ([System.IO.File]::ReadAllBytes($vOut)) (From-Hex $valid.envelope))) "attach-signature reproduces the vectors' envelope byte for byte"
    $badSig = From-Hex $valid.signature
    $badSig[100] = $badSig[100] -bxor 1
    [System.IO.File]::WriteAllBytes($vSig, $badSig)
    $vBad = Join-Path $workDir "vector-bad.envelope"
    $r = Run-Cli @("attach-signature", "--envelope", $vUnsigned, "--signature", $vSig, "--out", $vBad)
    Check (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_SIGNATURE_INVALID") -and ($r.Err -match "non-empty context") -and -not (Test-Path $vBad)) "a signature that does not verify: exit 1, the usual causes, nothing written"

    # ===================== Part 2: elevated - the host flow =====================
    if (-not $elevated) {
        Write-Host "[SKIP] the host flow: not elevated (it provisions a KEK and sets machine policy)"
        exit $(if ($failures -eq 0) { 0 } else { 1 })
    }

    # A host check that fails shows what the last command printed.
    function HostCheck([bool]$Condition, [string]$What) {
        Check $Condition $What
        if (-not $Condition -and $script:r -and $script:r.Err) { Write-Host "    $($script:r.Err.Trim())" }
    }

    $policyKey = "HKLM:\Software\Policies\HkdfGuard"
    $pinKey = "$policyKey\PinnedSigners"
    $names = "ClassicalMode", "KeyStoragePolicy", "DeliveryKeyDir", "RequireSignedDelivery", "DeliveryRequireSignedSecrets", "RequireSignedSecrets"
    $saved = @{}
    if (-not (Test-Path $policyKey)) { New-Item -Path $policyKey -Force | Out-Null }
    foreach ($name in $names) {
        $item = Get-ItemProperty -Path $policyKey -Name $name -ErrorAction SilentlyContinue
        $saved[$name] = if ($null -ne $item) { @{ Value = $item.$name; Kind = (Get-Item $policyKey).GetValueKind($name) } } else { $null }
    }
    $pinKeyExisted = Test-Path $pinKey
    $tag = [Guid]::NewGuid().ToString("N").Substring(0, 8)
    $service = "hkdfguardclidelivery$tag"
    # One fresh folder directly under the system drive's root, holding both
    # the delivery directory and the key files: not under C:\ProgramData,
    # where any account can create entries, so the folder-chain checks of
    # the delivery directory and of the key files would (rightly) refuse it.
    $testRoot = Join-Path "$env:SystemDrive\" "HkdfGuardDeliveryTest$tag"
    $deliveryDir = Join-Path $testRoot "Delivery"
    $keyDir = Join-Path $testRoot "Keys"
    $kekFp = $null
    try {
        Set-ItemProperty -Path $policyKey -Name ClassicalMode -Type DWord -Value 0
        Set-ItemProperty -Path $policyKey -Name KeyStoragePolicy -Type DWord -Value 2
        # SYSTEM and Administrators only, owned by Administrators, inherited
        # by the delivery directory (with its state folder, as the installer
        # makes them) and the key folder. The whole owner and DACL are set
        # in one step and read back, as Build-Test-Verify.ps1 does for its
        # key folder: icacls can leave an Authenticated Users entry on a new
        # folder under C:\ on GitHub's hosted runners, which every key-file
        # check below would (rightly) refuse.
        $testRootInfo = New-Item -ItemType Directory -Path $testRoot -Force
        $rootSecurity = New-Object System.Security.AccessControl.DirectorySecurity
        $rootSecurity.SetSecurityDescriptorSddlForm("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", [System.Security.AccessControl.AccessControlSections]::Access)
        $rootSecurity.SetOwner((New-Object System.Security.Principal.SecurityIdentifier("S-1-5-32-544")))
        $aclExtensions = [Type]::GetType("System.IO.FileSystemAclExtensions, System.IO.FileSystem.AccessControl", $false)
        if ($aclExtensions) {
            $aclExtensions::SetAccessControl($testRootInfo, $rootSecurity)
            $rootSddl = $aclExtensions::GetAccessControl($testRootInfo).GetSecurityDescriptorSddlForm("Owner, Access")
        } else {
            $testRootInfo.SetAccessControl($rootSecurity)
            $rootSddl = $testRootInfo.GetAccessControl().GetSecurityDescriptorSddlForm("Owner, Access")
        }
        $rootAceSids = @([regex]::Matches($rootSddl, '\(([^;]*;){5}([^)]*)\)') | ForEach-Object { $_.Groups[2].Value })
        if ($rootSddl -notmatch '^O:BAD:P' -or $rootAceSids.Count -eq 0 -or @($rootAceSids | Where-Object { $_ -notin 'SY', 'BA' }).Count -gt 0) {
            throw "the test folder $testRoot didn't get the intended permissions: got '$rootSddl'"
        }
        New-Item -ItemType Directory -Path (Join-Path $deliveryDir "state") -Force | Out-Null
        New-Item -ItemType Directory -Path $keyDir -Force | Out-Null
        # The key folder too, for the host checks.
        Set-TestKeyRootPaths -Roots @($workDir, $keyDir)
        & icacls.exe $testRoot /setowner "*S-1-5-32-544" /T | Out-Null
        Set-ItemProperty -Path $policyKey -Name DeliveryKeyDir -Type String -Value $deliveryDir

        # ---- wrap's envelope refusals, before the delivery directory. ----
        # wrap checks its output path first (folder chain, then
        # KeyRootPaths), so these need a key folder that passes under any
        # security model: $keyDir, not the run's %TEMP% folder - a user
        # profile is untrusted under the production model.
        $keyOut = Join-Path $keyDir "never.key"
        $r = Run-Cli @("wrap", "-kf", $keyOut, "-sn", "other.service", "--dek-envelope-file", $env1)
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_WRONG_SERVICE") -and -not (Test-Path $keyOut)) "wrap: an envelope sealed for another service is ENVELOPE_WRONG_SERVICE"
        $r = Run-Cli @("wrap", "-kf", $keyOut, "-sn", "svc", "--dek-envelope-file", $unsignedEnv)
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_MALFORMED") -and -not (Test-Path $keyOut)) "wrap: an unsigned envelope is ENVELOPE_MALFORMED"
        $r = Run-Cli @("wrap", "-kf", $keyOut, "-sn", "com.company.orders", "--dek-envelope-stdin") -StdIn ([System.IO.File]::ReadAllBytes($env1) + [byte[]](0))
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_MALFORMED")) "wrap: an envelope on stdin with a byte too many is ENVELOPE_MALFORMED"
        $r = Run-Cli @("wrap", "-kf", $keyOut, "-sn", "svc", "--dek-envelope-file", (Join-Path $workDir "absent.envelope"))
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "failed to open --dek-envelope-file")) "wrap: a missing envelope file is reported as such"

        $r = Run-Cli @("provision", "-sn", $service)
        if ($r.Out -match "fingerprint: ([0-9a-f]{64})") { $kekFp = $Matches[1] }
        HostCheck (($r.ExitCode -eq 0) -and $kekFp) "host: provision a version 2 KEK on the software key store"

        # A missing delivery directory: the refusal names the installer's
        # own step, which works by handle and never through a junction
        # (INST-1) - not icacls commands that act by path.
        $missingDir = Join-Path $testRoot "NoDelivery"
        Set-ItemProperty -Path $policyKey -Name DeliveryKeyDir -Type String -Value $missingDir
        $r = Run-Cli @("delivery-key", "create", "-sn", $service, "--public-key-out", (Join-Path $workDir "never.ek"))
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "does not exist") -and ($r.Err -match "hkdfguard setup-delivery-dirs") -and ($r.Err -notmatch "icacls")) "host: a missing delivery directory is refused, naming setup-delivery-dirs"

        # setup-delivery-dirs (INST-1), the installer's step, run here as an
        # administrator on a delivery directory of this test's own. The
        # host flow below uses its own folder, which grants deployers
        # nothing, so it runs under either security model.
        $setupDir = Join-Path $testRoot "SetupDelivery"
        $setupState = Join-Path $setupDir "state"
        Set-ItemProperty -Path $policyKey -Name DeliveryKeyDir -Type String -Value $setupDir
        # By name lookup, not net.exe: under ErrorActionPreference Stop,
        # Windows PowerShell turns net.exe's "group not found" on stderr
        # into a terminating error.
        $hasDeployers = $true
        try {
            [void](New-Object System.Security.Principal.NTAccount("HkdfGuardDeployers")).Translate([System.Security.Principal.SecurityIdentifier])
        } catch {
            $hasDeployers = $false
        }
        # setup-key-dir: the folder and its writer lock, both made by
        # Administrators; an existing folder is refused.
        $keyDir = Join-Path $testRoot "SetupKeys"
        $r = Run-Cli @("setup-key-dir", "--path", $keyDir)
        HostCheck (($r.ExitCode -eq 0) -and $r.Out.Contains("$keyDir`: created")) "host: setup-key-dir creates a key folder"
        # The key files below are written there, so it is a key root too.
        Set-TestKeyRootPaths -Roots @($workDir, (Join-Path $testRoot "Keys"), $keyDir)
        $keySddl = (Get-Acl -LiteralPath $keyDir).Sddl
        $keyLock = Join-Path $keyDir ".hkdfguard.lock"
        HostCheck ($keySddl.StartsWith("O:BA") -and $keySddl.Contains("D:P") -and $keySddl.Contains("(A;OICI;0x1200a9;;;BU)")) "host: it is owned by Administrators, protected, and Users may only read it (got $keySddl)"
        if ($hasDeployers) {
            # Granted to HkdfGuardDeployers only under the production model,
            # which alone trusts the group in a key folder; under the
            # developer model a grant would make the folder refuse its own
            # key files, and the CLI says the group was left out.
            $leftOut = $r.Err -match "under the developer security model HkdfGuardDeployers is not trusted"
            HostCheck (($leftOut -and -not $keySddl.Contains(";0x1200af;")) -or (-not $leftOut -and $keySddl.Contains("(A;CI;0x1200af;"))) "host: HkdfGuardDeployers may create key files there only under the production model (got $keySddl)"
        }
        HostCheck ((Test-Path -LiteralPath $keyLock) -and ((Get-Acl -LiteralPath $keyLock).Sddl -notmatch ";;;(WD|AU|BU|IU)\)")) "host: its writer lock is there, closed to every broad group"
        $r = Run-Cli @("setup-key-dir", "--path", $keyDir)
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "already exists") -and ((Get-Acl -LiteralPath $keyDir).Sddl -eq $keySddl)) "host: run again, it refuses the existing folder and changes nothing"

        $r = Run-Cli @("setup-delivery-dirs")
        if (-not $hasDeployers) {
            HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "HkdfGuardDeployers does not exist")) "host: setup-delivery-dirs needs the HkdfGuardDeployers group"
        } else {
            HostCheck (($r.ExitCode -eq 0) -and $r.Out.Contains("$setupDir`: created") -and $r.Out.Contains("$setupState`: created") -and $r.Out.Contains("$setupState\.sentinel: created")) "host: setup-delivery-dirs creates the delivery directory, its state folder and the sentinel"
            $depSid = (New-Object System.Security.Principal.NTAccount("HkdfGuardDeployers")).Translate([System.Security.Principal.SecurityIdentifier]).Value
            $dirSddl = (Get-Acl -LiteralPath $setupDir).Sddl
            $stateSddl = (Get-Acl -LiteralPath $setupState).Sddl
            HostCheck ($dirSddl.StartsWith("O:BA") -and $dirSddl.Contains("D:P") -and $dirSddl.Contains("(A;OICI;0x1200a9;;;$depSid)")) "host: the delivery directory is owned by Administrators, protected, read-only for deployers"
            HostCheck ($stateSddl.StartsWith("O:BA") -and $stateSddl.Contains("D:P") -and $stateSddl.Contains("(A;;0x1200ab;;;$depSid)") -and $stateSddl.Contains("(A;OIIO;0x1301bf;;;$depSid)") -and -not $stateSddl.Contains("(A;OICI;0x1301bf;;;$depSid)")) "host: deployers may add files to state, with Modify on those files only"
            $r = Run-Cli @("setup-delivery-dirs")
            HostCheck (($r.ExitCode -eq 0) -and ($r.Out -match "permissions reset") -and ($r.Out -match "present, as setup makes it")) "host: run again, it resets both folders and keeps the sentinel"

            # The attack: state replaced by a junction to another folder.
            $target = Join-Path $testRoot "SetupTarget"
            New-Item -ItemType Directory -Path $target | Out-Null
            $targetBefore = (Get-Acl -LiteralPath $target).Sddl
            Remove-Item -LiteralPath (Join-Path $setupState ".sentinel") -Force
            [System.IO.Directory]::Delete($setupState)
            & cmd.exe /d /c mklink /J $setupState $target | Out-Null
            $r = Run-Cli @("setup-delivery-dirs")
            HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "reparse point") -and ($r.Err -match "rmdir")) "host: a state folder that is a junction fails setup-delivery-dirs, saying how to remove it"
            HostCheck (((Get-Acl -LiteralPath $target).Sddl -eq $targetBefore) -and -not (Test-Path -LiteralPath (Join-Path $target ".sentinel"))) "host: and the folder it points to is untouched"
            & cmd.exe /d /c rmdir $setupState | Out-Null # the junction itself, not its target
        }
        Set-ItemProperty -Path $policyKey -Name DeliveryKeyDir -Type String -Value $deliveryDir

        $hostEk = Join-Path $workDir "host-real.ek"
        $r = Run-Cli @("delivery-key", "create", "-sn", $service, "--public-key-out", $hostEk)
        $dkFp = $r.Out.Trim()
        HostCheck (($r.ExitCode -eq 0) -and ($dkFp -match "^[0-9a-f]{64}$") -and ($r.Err -match "delivery key created") -and ((Get-Item $hostEk).Length -eq 1568)) "host: delivery-key create writes the public key and prints its fingerprint"
        HostCheck (Test-Path (Join-Path $deliveryDir "$service.dk")) "host: the key file is in the delivery directory"
        $again = Join-Path $workDir "host-again.ek"
        $r = Run-Cli @("delivery-key", "create", "-sn", $service, "--public-key-out", $again)
        HostCheck (($r.ExitCode -eq 0) -and ($r.Out.Trim() -eq $dkFp) -and ($r.Err -match "already exists")) "host: create again returns the same key"
        $r = Run-Cli @("delivery-key", "show", "-sn", $service, "--stdout")
        HostCheck (($r.ExitCode -eq 0) -and (Same-Bytes ([Convert]::FromBase64String($r.Out.Trim())) ([System.IO.File]::ReadAllBytes($hostEk))) -and ($r.Err -match $dkFp)) "host: show --stdout prints the same key as base64, the fingerprint on stderr"

        # An envelope from an unpinned signer is refused; pinned, accepted.
        $sealed = Join-Path $workDir "host.envelope"
        $r = Run-Cli @("seal-dek", "-sn", $service, "--to", $hostEk, "--to-fingerprint", $dkFp, "--expires-in", "10m", "--dek-stdin", "--out", $sealed, "--sign-key", $signKey) -StdIn $dekBytes
        HostCheck ($r.ExitCode -eq 0) "host: seal-dek to the host's delivery key"
        $hostKey = Join-Path $keyDir "app.key"
        $r = Run-Cli @("wrap", "-kf", $hostKey, "-sn", $service, "--dek-envelope-file", $sealed)
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_SIGNER_UNTRUSTED") -and -not (Test-Path $hostKey)) "host: an envelope from a signer not pinned is refused, nothing written"
        if (-not (Test-Path $pinKey)) { New-Item -Path $pinKey -Force | Out-Null }
        New-ItemProperty -Path $pinKey -Name $service -PropertyType MultiString -Value @($signerFp) -Force | Out-Null
        # Another KEK's --fingerprint: nothing written or recorded, so the
        # same envelope is accepted next.
        $r = Run-Cli @("wrap", "-kf", $hostKey, "-sn", $service, "--dek-envelope-file", $sealed, "-fp", ("00" * 32))
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "fingerprint mismatch") -and ($r.Err -match "the DEK was NOT committed to that key") -and -not (Test-Path $hostKey) -and -not (Test-Path (Join-Path $deliveryDir "state\$service.state"))) "host: another KEK's --fingerprint: the envelope's DEK is not written, and the envelope not recorded"
        $r = Run-Cli @("wrap", "-kf", $hostKey, "-sn", $service, "--dek-envelope-file", $sealed, "-fp", $kekFp)
        HostCheck (($r.ExitCode -eq 0) -and ($r.Out -match "wrapped key written") -and $r.Out.Contains("fingerprint: $kekFp (confirmed)") -and ($r.Out -match "delivered in envelope [0-9a-f]{32}, signed by $signerFp")) "host: pinned, the envelope is wrapped into the key file"
        HostCheck (Test-Path (Join-Path $deliveryDir "state\$service.state")) "host: the envelope is recorded in the replay state"
        $r = Run-Cli @("wrap", "-kf", (Join-Path $keyDir "again.key"), "-sn", $service, "--dek-envelope-file", $sealed)
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_REPLAYED")) "host: the same envelope again is ENVELOPE_REPLAYED"

        # The plaintext path still works, until the policy refuses it.
        $plainKey = Join-Path $keyDir "plain.key"
        $r = Run-Cli @("wrap", "-kf", $plainKey, "-sn", $service, "--dek-stdin") -StdIn $dekBytes
        HostCheck (($r.ExitCode -eq 0) -and $r.Out.Contains("fingerprint: $kekFp -- confirm")) "host: a plaintext DEK still wraps when the policy allows it, naming the KEK"
        $plainBefore = [System.IO.File]::ReadAllBytes($plainKey)
        $r = Run-Cli @("wrap", "-kf", $plainKey, "-sn", $service, "--dek-stdin", "--force", "-fp", ("00" * 32)) -StdIn $dekBytes
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "fingerprint mismatch") -and (Same-Bytes $plainBefore ([System.IO.File]::ReadAllBytes($plainKey)))) "host: another KEK's --fingerprint leaves the key file --force would replace as it was"
        New-ItemProperty -Path $policyKey -Name RequireSignedDelivery -PropertyType MultiString -Value @($service) -Force | Out-Null
        $refused = Join-Path $keyDir "refused.key"
        $r = Run-Cli @("wrap", "-kf", $refused, "-sn", $service, "--dek-file", (Join-Path $workDir "no-such-dek-file"))
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "SIGNED_DELIVERY_REQUIRED") -and -not (Test-Path $refused)) "host: RequireSignedDelivery refuses a plaintext DEK before reading it"
        Remove-ItemProperty -Path $policyKey -Name RequireSignedDelivery

        # A misspelled setting is refused, never ignored.
        New-ItemProperty -Path $policyKey -Name RequireSignedSecrets -PropertyType DWord -Value 1 -Force | Out-Null
        $r = Run-Cli @("wrap", "-kf", $refused, "-sn", $service, "--dek-stdin") -StdIn $dekBytes
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "POLICY_INVALID") -and ($r.Err -match '"RequireSignedSecrets" is not a setting') -and -not (Test-Path $refused)) "host: a misspelled policy value makes the policy invalid, naming it"
        Remove-ItemProperty -Path $policyKey -Name RequireSignedSecrets
        New-Item -Path "$pinKey\$service" -Force | Out-Null
        $r = Run-Cli @("wrap", "-kf", $refused, "-sn", $service, "--dek-stdin") -StdIn $dekBytes
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "POLICY_INVALID") -and -not (Test-Path $refused)) "host: a key, not a value, for a service under PinnedSigners is refused too"
        Remove-Item -Path "$pinKey\$service"

        # ---- protect: a plaintext secret, to a key file and to stdout. ----
        $secretFile = Join-Path $keyDir "db.pass"
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        $secretBytes = $utf8.GetBytes("hunter2`r`n")
        $r = Run-Cli @("protect", "-sn", $service, "-sid", "db.password", "--secret-stdin", "-kf", $secretFile, "-fp", $kekFp) -StdIn $secretBytes
        HostCheck (($r.ExitCode -eq 0) -and ($r.Out -match "protected secret written to") -and $r.Out.Contains("fingerprint: $kekFp (confirmed)") -and ((Get-Item $secretFile).Length -eq 366)) "host: protect writes a secret's key file of 366 bytes, naming the KEK"
        HostCheck (-not ($r.Out + $r.Err).Contains("hunter2")) "host: and prints nothing of the secret"
        $r = Run-Cli @("protect", "-sn", $service, "-sid", "db.password", "--secret-stdin", "-kf", $secretFile) -StdIn $secretBytes
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "already exists; pass --force")) "host: protect replaces no key file without --force"
        $before = [System.IO.File]::ReadAllBytes($secretFile)
        $r = Run-Cli @("protect", "-sn", $service, "-sid", "db.password", "--secret-stdin", "-kf", $secretFile, "--force") -StdIn $secretBytes
        HostCheck (($r.ExitCode -eq 0) -and -not (Same-Bytes $before ([System.IO.File]::ReadAllBytes($secretFile)))) "host: with --force it does"
        $r = Run-Cli @("protect", "-sn", $service, "-sid", "db.password", "--secret-stdin", "--stdout") -StdIn $secretBytes
        HostCheck (($r.ExitCode -eq 0) -and ([Convert]::FromBase64String($r.Out.Trim()).Length -eq 366) -and ($r.Err -match "protected secret printed as base64")) "host: --stdout prints the payload alone, as base64"
        $r = Run-Cli @("protect", "-sn", $service, "-sid", "db.password", "--secret-stdin", "--stdout", "-fp", ("00" * 32)) -StdIn $secretBytes
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "NOT committed to that key") -and ($r.Out -eq "")) "host: another KEK's --fingerprint: nothing is printed"
        $r = Run-Cli @("protect", "-sn", $service, "-sid", "db.password", "--secret-stdin", "--base64", "--stdout") -StdIn ($utf8.GetBytes("AAEC/w=="))
        HostCheck ($r.ExitCode -eq 0) "host: --base64 takes a binary secret"
        foreach ($case in @(
                @{ Bytes = $utf8.GetBytes("`n"); Args = @(); Match = "the secret input is empty"; What = "an empty secret" },
                @{ Bytes = $utf8.GetBytes("x" * 257); Args = @(); Match = "must be 1 to 256 bytes, got 257"; What = "a secret of 257 bytes" },
                @{ Bytes = $utf8.GetBytes("x" * 400); Args = @(); Match = "is longer than \d+ bytes"; What = "far too long a secret" },
                @{ Bytes = $utf8.GetBytes("not base64!"); Args = @("--base64"); Match = "the secret input is not valid base64"; What = "bad base64" },
                @{ Bytes = [byte[]](0xFF, 0xFE, 0x61, 0x00); Args = @(); Match = "UTF-16"; What = "UTF-16" })) {
            $r = Run-Cli (@("protect", "-sn", $service, "-sid", "db.password", "--secret-stdin", "--stdout") + $case.Args) -StdIn $case.Bytes
            HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match $case.Match) -and ($r.Out -eq "")) "host: protect refuses $($case.What)"
        }

        # Sealed secrets: the refusals that come before any key.
        $sv = $secretVectors.valid | Where-Object { $_.name -eq "signed-from-mu" }
        $sealedSecret = Join-Path $workDir "vector.secret"
        [System.IO.File]::WriteAllBytes($sealedSecret, (From-Hex $sv.envelope))
        $r = Run-Cli @("protect", "-sn", "other.service", "-sid", $sv.secret_name, "--secret-envelope-file", $sealedSecret, "--stdout")
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "the sealed secret was not accepted.*ENVELOPE_WRONG_SERVICE") -and ($r.Out -eq "")) "host: a sealed secret for another service is ENVELOPE_WRONG_SERVICE"
        $r = Run-Cli @("protect", "-sn", $sv.service, "-sid", "another.name", "--secret-envelope-file", $sealedSecret, "--stdout")
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_WRONG_SECRET") -and ($r.Out -eq "")) "host: under another secret name, ENVELOPE_WRONG_SECRET"
        $r = Run-Cli @("protect", "-sn", $sv.service, "-sid", $sv.secret_name, "--secret-envelope-stdin", "--stdout") -StdIn ((From-Hex $sv.envelope) + [byte[]](0))
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_MALFORMED")) "host: a sealed secret on stdin with a byte too many is ENVELOPE_MALFORMED"
        $r = Run-Cli @("protect", "-sn", $service, "-sid", "db.password", "--secret-envelope-file", $sealed, "--stdout")
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_MALFORMED") -and ($r.Err -match "wrap --dek-envelope-file")) "host: protect given a DEK envelope names wrap"
        $r = Run-Cli @("wrap", "-sn", $service, "-kf", (Join-Path $keyDir "never2.key"), "--dek-envelope-file", $sealedSecret)
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "ENVELOPE_MALFORMED") -and ($r.Err -match "protect --secret-envelope-file")) "host: wrap given a sealed secret names protect"

        New-ItemProperty -Path $policyKey -Name DeliveryRequireSignedSecrets -PropertyType MultiString -Value @($service) -Force | Out-Null
        $r = Run-Cli @("protect", "-sn", $service, "-sid", "db.password", "--secret-file", (Join-Path $workDir "no-such-secret"), "--stdout")
        HostCheck (($r.ExitCode -eq 1) -and ($r.Err -match "DeliveryRequireSignedSecrets") -and ($r.Err -match "SIGNED_DELIVERY_REQUIRED") -and ($r.Err -match "--secret-envelope-file") -and ($r.Out -eq "")) "host: DeliveryRequireSignedSecrets refuses a plaintext secret before reading it, for --stdout too"
        $r = Run-Cli @("wrap", "-kf", $plainKey, "-sn", $service, "--dek-stdin", "--force") -StdIn $dekBytes
        HostCheck ($r.ExitCode -eq 0) "host: and says nothing of a plaintext DEK"
        Remove-ItemProperty -Path $policyKey -Name DeliveryRequireSignedSecrets
        # Two secrets' replay states, one of them another service's, for
        # retire below.
        $myState = Join-Path $deliveryDir "state\$service@db.password.state"
        $otherState = Join-Path $deliveryDir "state\${service}x@db.password.state"
        [System.IO.File]::WriteAllBytes($myState, [byte[]](1))
        [System.IO.File]::WriteAllBytes($otherState, [byte[]](1))

        # Rotation.
        $rotated = Join-Path $workDir "host-rotated.ek"
        $r = Run-Cli @("delivery-key", "rotate", "-sn", $service, "--public-key-out", $rotated)
        $newFp = $r.Out.Trim()
        HostCheck (($r.ExitCode -eq 0) -and ($newFp -ne $dkFp) -and ($r.Err -match "previous key: $dkFp") -and ($r.Err -match "delivery-key retire")) "host: rotate makes a new key and names the retire command for the old one"
        $r = Run-Cli @("delivery-key", "rotate", "-sn", $service, "--public-key-out", (Join-Path $workDir "x.ek"))
        HostCheck ($r.ExitCode -eq 1) "host: a second rotate before retire is refused"
        $r = Run-Cli @("delivery-key", "retire", "-sn", $service, "-fp", $newFp)
        HostCheck ($r.ExitCode -eq 1) "host: retire refuses the current key"
        $r = Run-Cli @("delivery-key", "retire", "-sn", $service, "-fp", $dkFp)
        HostCheck (($r.ExitCode -eq 0) -and -not (Test-Path (Join-Path $deliveryDir "$service.dk-prev"))) "host: retire removes the previous key"

        # Retiring the KEK removes the delivery files.
        $r = Run-Cli @("retire", "-sn", $service, "-fp", $kekFp)
        HostCheck ($r.ExitCode -eq 0) "host: retire the KEK"
        HostCheck (-not (Test-Path (Join-Path $deliveryDir "$service.dk")) -and -not (Test-Path (Join-Path $deliveryDir "state\$service.state"))) "host: and the service's delivery files go with it"
        HostCheck (-not (Test-Path -LiteralPath $myState) -and (Test-Path -LiteralPath $otherState)) "host: its secrets' replay states too, and no other service's"
        $kekFp = $null
    } finally {
        if ($kekFp) { Run-Cli @("retire", "-sn", $service, "-fp", $kekFp) | Out-Null }
        foreach ($name in $names) {
            if ($null -eq $saved[$name]) {
                Remove-ItemProperty -Path $policyKey -Name $name -ErrorAction SilentlyContinue
            } else {
                New-ItemProperty -Path $policyKey -Name $name -PropertyType $saved[$name].Kind -Value $saved[$name].Value -Force | Out-Null
            }
        }
        if ($pinKeyExisted) {
            Remove-ItemProperty -Path $pinKey -Name $service -ErrorAction SilentlyContinue
            Remove-Item -Path "$pinKey\$service" -ErrorAction SilentlyContinue
        } else {
            Remove-Item -Path $pinKey -Recurse -ErrorAction SilentlyContinue
        }
        Remove-Item -Recurse -Force $testRoot -ErrorAction SilentlyContinue
    }
} finally {
    Restore-TestKeyRootPaths
    Remove-Item -Recurse -Force $workDir -ErrorAction SilentlyContinue
}

if ($failures -eq 0) { Write-Host "All delivery CLI checks passed."; exit 0 }
Write-Host "$failures delivery CLI check(s) failed."
exit 1
