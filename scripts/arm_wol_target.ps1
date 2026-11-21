<#
    arm_wol_target.ps1 - make a Windows 7 / 10 / 11 PC wake up from a
    NetPulse Wake-on-LAN magic packet.

    Run this ON THE TARGET PC, once, as Administrator:
        powershell -ExecutionPolicy Bypass -File arm_wol_target.ps1

    It does not touch WinRM, firewall rules, users or passwords - only the
    power/NIC settings that decide whether a magic packet can wake this box.

    What it changes:
      * NIC driver      : Wake on Magic Packet / Shutdown Wake-On-Lan  -> Enabled
      * NIC driver      : Energy-Efficient Ethernet / Green Ethernet /
                          Power Saving Mode / Ultra Low Power Mode    -> Disabled
      * NIC power mgmt  : "allow the computer to turn off this device" disabled
                          (otherwise Windows unarms the NIC when powered off)
      * Windows         : Fast Startup (HiberbootEnabled) -> 0
      * Power           : powercfg -deviceenablewake for every wake-capable device

    It then prints a report so you can see exactly what is still wrong.
#>

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'

function Write-Head($text) {
    Write-Host ""
    Write-Host ("=" * 72) -ForegroundColor DarkGray
    Write-Host " $text" -ForegroundColor Cyan
    Write-Host ("=" * 72) -ForegroundColor DarkGray
}

function Write-Ok($text)   { Write-Host "  [OK]   $text" -ForegroundColor Green }
function Write-Warn($text) { Write-Host "  [WARN] $text" -ForegroundColor Yellow }
function Write-Bad($text)  { Write-Host "  [FAIL] $text" -ForegroundColor Red }
function Write-Info($text) { Write-Host "  $text" -ForegroundColor Gray }

$principal = New-Object Security.Principal.WindowsPrincipal(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Bad "Run this script as Administrator (right-click -> Run as administrator)."
    exit 1
}

Write-Head "1. Physical network adapters"
$nics = @(Get-NetAdapter -Physical | Where-Object { $_.Status -ne 'Disabled' })
if ($nics.Count -eq 0) {
    Write-Bad "No enabled physical adapter found. Is the Ethernet cable connected?"
    exit 1
}

$candidates = @()
foreach ($nic in $nics) {
    $wakeProp = Get-NetAdapterAdvancedProperty -Name $nic.Name -DisplayName 'Wake on Magic Packet'
    $supports = $null -ne $wakeProp
    Write-Info ("{0}  [{1}]  {2}  {3}" -f $nic.Name, $nic.Status, $nic.InterfaceDescription, $nic.LinkSpeed)
    if ($supports) {
        Write-Ok  ("{0}: driver supports 'Wake on Magic Packet' (currently: {1})" -f $nic.Name, $wakeProp.DisplayValue)
        $candidates += $nic
    } else {
        Write-Warn ("{0}: driver has no 'Wake on Magic Packet' setting (old/Realtek NIC?)" -f $nic.Name)
    }
}

Write-Head "2. Applying wake settings"
foreach ($nic in $nics) {
    $n = $nic.Name

    foreach ($prop in @('Wake on Magic Packet', 'Shutdown Wake-On-Lan', 'Wake on pattern match')) {
        $current = Get-NetAdapterAdvancedProperty -Name $n -DisplayName $prop
        if ($null -eq $current) { continue }
        Set-NetAdapterAdvancedProperty -Name $n -DisplayName $prop -DisplayValue 'Enabled' -NoRestart
        $after = (Get-NetAdapterAdvancedProperty -Name $n -DisplayName $prop).DisplayValue
        if ($after -eq 'Enabled') { Write-Ok "$n : $prop = Enabled" }
        else { Write-Warn "$n : $prop is '$after' (driver refused)"; }
    }

    foreach ($prop in @('Energy-Efficient Ethernet', 'Green Ethernet', 'Power Saving Mode',
                        'Ultra Low Power Mode', 'Advanced EEE', 'Gigabit Lite')) {
        $current = Get-NetAdapterAdvancedProperty -Name $n -DisplayName $prop
        if ($null -eq $current) { continue }
        Set-NetAdapterAdvancedProperty -Name $n -DisplayName $prop -DisplayValue 'Disabled' -NoRestart
        $after = (Get-NetAdapterAdvancedProperty -Name $n -DisplayName $prop).DisplayValue
        if ($after -eq 'Disabled') { Write-Ok "$n : $prop = Disabled" }
        else { Write-Warn "$n : $prop is '$after' - set it to Disabled manually in Device Manager" }
    }

    # "Allow the computer to turn off this device to save power" must be OFF.
    $pm = Get-NetAdapterPowerManagement -Name $n
    if ($null -ne $pm) {
        if ($pm.DeviceSleepOnDisconnect -ne 'Disabled') {
            Set-NetAdapterPowerManagement -Name $n -DeviceSleepOnDisconnect Disabled -NoRestart
        }
        Set-NetAdapterPowerManagement -Name $n -WakeOnMagicPacket Enabled -WakeOnPattern Disabled -NoRestart
        Write-Ok "$n : power management armed for magic packet"
    } else {
        Write-Info "$n : driver exposes no power-management object (skipped)"
    }
}

Write-Head "3. Windows settings"
$powerKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power'
$hiberboot = (Get-ItemProperty -Path $powerKey -Name HiberbootEnabled).HiberbootEnabled
if ($hiberboot -ne 0) {
    Set-ItemProperty -Path $powerKey -Name HiberbootEnabled -Value 0 -Type DWord
    Write-Ok "Fast Startup disabled (HiberbootEnabled=0)"
} else {
    Write-Ok "Fast Startup already disabled"
}

$armedBefore = @(powercfg -devicequery wake_armed)
foreach ($device in @(powercfg -devicequery wake_programmable)) {
    powercfg -deviceenablewake "$device" 2>$null | Out-Null
}

Write-Head "4. Verification"
$armed = @(powercfg -devicequery wake_armed | Where-Object { $_.Trim() -ne '' })
if ($armed.Count -eq 0) {
    Write-Bad "No device is armed to wake this PC. WoL cannot work until this is fixed."
} else {
    foreach ($device in $armed) { Write-Ok "armed: $device" }
}

$ethernetArmed = $false
foreach ($device in $armed) {
    if ($device -match 'Ethernet|Realtek|Intel|Broadcom|Killer|Atheros|LAN') { $ethernetArmed = $true }
}
if (-not $ethernetArmed) {
    Write-Bad "The Ethernet adapter is NOT in the wake_armed list."
    Write-Info "That means the motherboard/NIC is not providing standby power for WoL."
    Write-Info "Fix in BIOS/UEFI (this cannot be set from Windows):"
    Write-Info "  - Enable  : Wake on LAN / Wake on PCI-E / PME / Resume by LAN"
    Write-Info "  - Disable : ErP / ErP Ready / Deep Sleep Control / S5 Maximum Power Savings"
    Write-Info "  - Disable : Energy Lake / EuP 2013 (HP)"
} else {
    Write-Ok "Ethernet adapter is armed: this PC should wake from a magic packet."
}

Write-Head "Done"
Write-Info "Now shut the PC down, then send Wake-on-LAN from NetPulse."
Write-Info "If it still does not boot, the NIC has no standby power - go back to BIOS."
Write-Host ""
