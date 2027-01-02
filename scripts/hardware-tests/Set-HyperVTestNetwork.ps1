<#
.SYNOPSIS
    Creates a Hyper-V internal switch on a fixed subnet for the test VMs, and
    turns their internet access on or off.

.DESCRIPTION
    Run on the Hyper-V host, elevated.

    Hyper-V's "Default Switch" picks a new subnet, and so a new x.x.x.1
    gateway, every time the host restarts. This script makes an Internal
    switch instead, with a subnet and gateway that never change:

      switch   HkdfGuard-Test (Internal)
      subnet   192.168.250.0/24
      gateway  192.168.250.1  - the host's own vEthernet adapter

    Internet access is a WinNAT rule from that subnet out through the host.
    -Internet On creates the rule and -Internet Off removes it; with it off
    the VMs can still reach the host and each other, but nothing beyond.
    Turning it off also drops connections already open.

    There is no DHCP server on an Internal switch, so each VM needs a static
    address; the script prints the commands to run in the guest. DNS goes to
    public resolvers through the NAT, so with internet off name resolution
    fails too, which is what a gated test wants.

    Safe to rerun: with no -Internet it only creates or repairs the switch and
    the host address, leaving internet access as it is. A new switch starts
    with internet off.

.PARAMETER Internet
    On or Off. Omit to leave it as it is.

.PARAMETER SwitchName
    Name of the Internal switch. Default: HkdfGuard-Test.

.PARAMETER Subnet
    The network in CIDR form. Default: 192.168.250.0/24. Must not overlap a
    network the host is already on, or another NAT.

.PARAMETER Gateway
    The host's address on the switch, which the VMs use as their gateway.
    Default: the first address in -Subnet (.1 for the default).

.PARAMETER ConnectVM
    Names of VMs whose network adapters are connected to the switch.

.PARAMETER Remove
    Removes the NAT rule and the switch. VMs connected to it are left with a
    disconnected adapter.

.EXAMPLE
    scripts\hardware-tests\Set-HyperVTestNetwork.ps1 -ConnectVM hkdfguard-win-2022, hkdfguard-win-2025
    Creates the switch (internet off) and moves both test VMs onto it.

.EXAMPLE
    scripts\hardware-tests\Set-HyperVTestNetwork.ps1 -Internet On
    Lets the VMs reach the internet, for Windows Update or downloads.

.EXAMPLE
    scripts\hardware-tests\Set-HyperVTestNetwork.ps1 -Internet Off
    Cuts them off again for a gated test run.

.EXAMPLE
    scripts\hardware-tests\Set-HyperVTestNetwork.ps1
    Shows the current state.

.EXAMPLE
    scripts\hardware-tests\Set-HyperVTestNetwork.ps1 -Remove
#>
#Requires -RunAsAdministrator
[CmdletBinding(DefaultParameterSetName = "Set")]
param(
    [Parameter(ParameterSetName = "Set")]
    [ValidateSet("On", "Off")]
    [string]$Internet,

    [string]$SwitchName = "HkdfGuard-Test",

    [Parameter(ParameterSetName = "Set")]
    [string]$Subnet = "192.168.250.0/24",

    [Parameter(ParameterSetName = "Set")]
    [string]$Gateway,

    [Parameter(ParameterSetName = "Set")]
    [string[]]$ConnectVM,

    [Parameter(ParameterSetName = "Remove", Mandatory = $true)]
    [switch]$Remove
)
$ErrorActionPreference = "Stop"

if (-not (Get-Command New-VMSwitch -ErrorAction SilentlyContinue)) {
    throw "The Hyper-V PowerShell module is not available. Enable Hyper-V and reboot: " +
          "Enable-WindowsOptionalFeature -Online -FeatureName Microsoft-Hyper-V-All"
}

$natName = "$SwitchName-NAT"

# --- IPv4 helpers (uint64 arithmetic, so PowerShell 5.1 never goes signed) --
function ConvertTo-IPNumber([string]$Address) {
    $ip = [System.Net.IPAddress]::Parse($Address)
    if ($ip.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "$Address is not an IPv4 address."
    }
    $bytes = $ip.GetAddressBytes()
    [array]::Reverse($bytes)
    return [uint64][BitConverter]::ToUInt32($bytes, 0)
}

function ConvertFrom-IPNumber([uint64]$Number) {
    $bytes = [BitConverter]::GetBytes([uint32]$Number)
    [array]::Reverse($bytes)
    return ([System.Net.IPAddress]::new($bytes)).ToString()
}

function Get-PrefixMask([int]$Length) {
    if ($Length -eq 0) { return [uint64]0 }
    return ([uint64]4294967295 -shl (32 - $Length)) -band [uint64]4294967295
}

# Returns @{ Network; Length; Mask; Cidr } for "a.b.c.d/n".
function Get-Cidr([string]$Text) {
    $parts = $Text -split "/"
    if ($parts.Count -ne 2) { throw "'$Text' is not in CIDR form, such as 192.168.250.0/24." }
    $length = [int]$parts[1]
    if ($length -lt 8 -or $length -gt 30) { throw "Prefix length in '$Text' must be between 8 and 30." }
    $mask = Get-PrefixMask $length
    $address = ConvertTo-IPNumber $parts[0]
    $network = $address -band $mask
    if ($network -ne $address) {
        throw "'$Text' is not a network address. Did you mean $(ConvertFrom-IPNumber $network)/${length}?"
    }
    return @{ Network = $network; Length = $length; Mask = $mask
              Cidr = "$(ConvertFrom-IPNumber $network)/$length" }
}

function Test-CidrOverlap($A, $B) {
    $mask = Get-PrefixMask ([Math]::Min($A.Length, $B.Length))
    return ($A.Network -band $mask) -eq ($B.Network -band $mask)
}

function Get-SwitchHostAdapter {
    # The host's vNIC can take a moment to appear after New-VMSwitch.
    for ($i = 0; $i -lt 20; $i++) {
        $adapter = Get-NetAdapter -Name "vEthernet ($SwitchName)" -ErrorAction SilentlyContinue
        if ($adapter) { return $adapter }
        Start-Sleep -Milliseconds 500
    }
    throw "The host adapter 'vEthernet ($SwitchName)' did not appear."
}

function Show-State {
    $switch = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
    if (-not $switch) { Write-Host "No switch named '$SwitchName'."; return }
    $adapter = Get-NetAdapter -Name "vEthernet ($SwitchName)" -ErrorAction SilentlyContinue
    $hostIp = $null
    if ($adapter) {
        $hostIp = Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                  Where-Object { $_.PrefixOrigin -eq "Manual" } | Select-Object -First 1
    }
    $nat = Get-NetNat -Name $natName -ErrorAction SilentlyContinue
    $vms = @(Get-VM | Get-VMNetworkAdapter | Where-Object { $_.SwitchName -eq $SwitchName } |
             ForEach-Object { $_.VMName } | Sort-Object -Unique)

    Write-Host ""
    Write-Host "Switch    $SwitchName ($($switch.SwitchType))"
    if ($hostIp) { Write-Host "Gateway   $($hostIp.IPAddress)/$($hostIp.PrefixLength)  (vEthernet ($SwitchName))" }
    else         { Write-Host "Gateway   not set - rerun without -Remove to repair" }
    if ($nat)    { Write-Host "Internet  ON   (NAT $($nat.Name): $($nat.InternalIPInterfaceAddressPrefix))" }
    else         { Write-Host "Internet  OFF" }
    if ($vms.Count) { Write-Host "VMs       $($vms -join ', ')" }
    else            { Write-Host "VMs       none connected" }
}

# --- Remove ----------------------------------------------------------------
if ($Remove) {
    if (Get-NetNat -Name $natName -ErrorAction SilentlyContinue) {
        Write-Host "Removing NAT $natName"
        Remove-NetNat -Name $natName -Confirm:$false
    }
    if (Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue) {
        $vms = @(Get-VM | Get-VMNetworkAdapter | Where-Object { $_.SwitchName -eq $SwitchName } |
                 ForEach-Object { $_.VMName } | Sort-Object -Unique)
        if ($vms.Count) { Write-Warning "Left with a disconnected network adapter: $($vms -join ', ')" }
        Write-Host "Removing switch $SwitchName"
        Remove-VMSwitch -Name $SwitchName -Force
    } else {
        Write-Host "No switch named '$SwitchName'."
    }
    return
}

# --- Work out the addresses -------------------------------------------------
$net = Get-Cidr $Subnet
$broadcast = $net.Network + [uint64][Math]::Pow(2, 32 - $net.Length) - 1
if ($Gateway) {
    $gw = ConvertTo-IPNumber $Gateway
    if (($gw -band $net.Mask) -ne $net.Network -or $gw -eq $net.Network -or $gw -eq $broadcast) {
        throw "Gateway $Gateway is not a host address in $($net.Cidr)."
    }
} else {
    $gw = $net.Network + 1
}
$gatewayText = ConvertFrom-IPNumber $gw

# --- Switch ----------------------------------------------------------------
$switch = Get-VMSwitch -Name $SwitchName -ErrorAction SilentlyContinue
$newSwitch = $false
if ($switch) {
    if ($switch.SwitchType -ne "Internal") {
        throw "A $($switch.SwitchType) switch named '$SwitchName' already exists. Pass another -SwitchName."
    }
} else {
    # Refuse a subnet the host already uses elsewhere (a real LAN, a VPN, or the
    # Default Switch's current pick) before creating anything.
    $clash = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
        $_.InterfaceAlias -ne "vEthernet ($SwitchName)" -and
        (Test-CidrOverlap $net @{ Network = ConvertTo-IPNumber $_.IPAddress; Length = [int]$_.PrefixLength })
    } | Select-Object -First 1
    if ($clash) {
        throw "$($net.Cidr) overlaps $($clash.IPAddress)/$($clash.PrefixLength) on '$($clash.InterfaceAlias)'. Pass another -Subnet."
    }
    Write-Host "Creating Internal switch $SwitchName"
    New-VMSwitch -Name $SwitchName -SwitchType Internal | Out-Null
    $newSwitch = $true
}

# --- Host address (the VMs' gateway) ----------------------------------------
$adapter = Get-SwitchHostAdapter
$existing = @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)
$wanted = $existing | Where-Object { $_.IPAddress -eq $gatewayText -and $_.PrefixLength -eq $net.Length }
foreach ($old in $existing | Where-Object { -not ($_.IPAddress -eq $gatewayText -and $_.PrefixLength -eq $net.Length) }) {
    # Typically the 169.254.x.x address a new adapter gives itself.
    Write-Host "Removing $($old.IPAddress)/$($old.PrefixLength) from vEthernet ($SwitchName)"
    Remove-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $old.IPAddress -Confirm:$false
}
if (-not $wanted) {
    Write-Host "Setting host address $gatewayText/$($net.Length) on vEthernet ($SwitchName)"
    # No -DefaultGateway: the host must keep routing out through its real adapter.
    New-NetIPAddress -InterfaceIndex $adapter.ifIndex -IPAddress $gatewayText -PrefixLength $net.Length | Out-Null
}

# --- Internet (NAT) ---------------------------------------------------------
$nat = Get-NetNat -Name $natName -ErrorAction SilentlyContinue
if ($nat -and $nat.InternalIPInterfaceAddressPrefix -ne $net.Cidr) {
    # The subnet changed: rebuild the rule on the new one, keeping it on.
    Write-Host "NAT $natName is on $($nat.InternalIPInterfaceAddressPrefix); moving it to $($net.Cidr)"
    Remove-NetNat -Name $natName -Confirm:$false
    $nat = $null
    if (-not $Internet) { $Internet = "On" }
}
if ($newSwitch -and -not $Internet) { $Internet = "Off" }

if ($Internet -eq "On" -and -not $nat) {
    $other = Get-NetNat -ErrorAction SilentlyContinue | Where-Object {
        Test-CidrOverlap $net (Get-Cidr $_.InternalIPInterfaceAddressPrefix)
    } | Select-Object -First 1
    if ($other) {
        throw "NAT '$($other.Name)' already covers $($other.InternalIPInterfaceAddressPrefix). " +
              "Remove it (Remove-NetNat '$($other.Name)') or pass another -Subnet."
    }
    Write-Host "Internet ON: creating NAT $natName for $($net.Cidr)"
    New-NetNat -Name $natName -InternalIPInterfaceAddressPrefix $net.Cidr | Out-Null
} elseif ($Internet -eq "Off" -and $nat) {
    Write-Host "Internet OFF: removing NAT $natName"
    Remove-NetNat -Name $natName -Confirm:$false
}

# --- Connect VMs ------------------------------------------------------------
foreach ($name in $ConnectVM) {
    $vmAdapters = @(Get-VMNetworkAdapter -VMName $name)
    if (-not $vmAdapters.Count) { Write-Warning "$name has no network adapter."; continue }
    foreach ($vmAdapter in $vmAdapters) {
        if ($vmAdapter.SwitchName -ne $SwitchName) {
            Write-Host "Connecting $name ($($vmAdapter.Name)) to $SwitchName"
            Connect-VMNetworkAdapter -VMNetworkAdapter $vmAdapter -SwitchName $SwitchName
        }
    }
}

Show-State

if ($newSwitch -or $ConnectVM) {
    $first = ConvertFrom-IPNumber ($net.Network + 10)
    Write-Host @"

No DHCP on this switch: give each VM its own static address. In the guest,
elevated (use .10, .11, ... for each VM):

  New-NetIPAddress -InterfaceAlias Ethernet -IPAddress $first -PrefixLength $($net.Length) -DefaultGateway $gatewayText
  Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 1.1.1.1, 8.8.8.8

Check the alias with Get-NetAdapter. Then toggle access from this host with
-Internet On / -Internet Off.
"@
}
