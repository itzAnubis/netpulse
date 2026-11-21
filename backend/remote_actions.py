"""Remote orchestration helpers for PC groups: WoL, WinRM browser launch,
per-PC asynchronous Wake & Launch, and Win7/Win10 workgroup setup script generation.
"""

import asyncio
import base64
import ipaddress
import os
import re
import subprocess
import time
from typing import Any, Dict, List, Optional, Tuple

import scanner
from utils import normalize_mac

_CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)
_VALID_BROWSERS = {"chrome", "edge", "ie"}
_VALID_WINDOW_MODES = {"normal", "maximized", "fullscreen", "kiosk", "app"}
_FORBIDDEN_URL_CHARS = ('"', "'", "`", "\r", "\n", "\t", "\x00")


def build_target_url(
    *,
    url_mode: str = "structured",
    protocol: str = "http",
    target_ip: str = "",
    target_port: Optional[int] = None,
    path: str = "",
    custom_url: str = "",
) -> str:
    """Validates and resolves either a structured (protocol+ip+port+path) or custom URL."""
    mode = str(url_mode or "structured").strip().lower()
    if mode not in ("structured", "custom"):
        raise ValueError(f"Unsupported URL mode: {mode}")

    if mode == "custom":
        raw = str(custom_url or "").strip()
        if not raw:
            raise ValueError("Custom URL is required")
        if any(ch in raw for ch in _FORBIDDEN_URL_CHARS) or " " in raw:
            raise ValueError("URL contains invalid whitespace or quote characters")
        lower = raw.lower()
        if "://" in lower:
            if not (lower.startswith("http://") or lower.startswith("https://")):
                raise ValueError("Only http:// and https:// URLs are supported")
            return raw
        return f"http://{raw}"

    proto = str(protocol or "http").strip().lower()
    if proto not in ("http", "https"):
        raise ValueError("Protocol must be http or https")

    host = str(target_ip or "").strip()
    if not host:
        raise ValueError("Target IP or hostname is required")
    if any(ch in host for ch in _FORBIDDEN_URL_CHARS) or any(ch in host for ch in (" ", "/", "\\", "?")):
        raise ValueError("Target IP/host contains invalid characters")

    port_suffix = ""
    if target_port is not None and str(target_port).strip() != "":
        try:
            port_num = int(target_port)
        except (TypeError, ValueError) as exc:
            raise ValueError("Port must be a valid integer") from exc
        if port_num < 1 or port_num > 65535:
            raise ValueError("Port must be between 1 and 65535")
        port_suffix = f":{port_num}"

    clean_path = str(path or "").strip()
    if any(ch in clean_path for ch in _FORBIDDEN_URL_CHARS) or " " in clean_path:
        raise ValueError("Path contains invalid whitespace or quote characters")
    if clean_path and not clean_path.startswith("/"):
        clean_path = f"/{clean_path}"

    return f"{proto}://{host}{port_suffix}{clean_path}"


def build_browser_args(
    browser: str,
    url: str,
    window_mode: str = "normal",
    incognito: bool = False,
) -> List[str]:
    """Builds CLI flags for Chrome, Edge, or Internet Explorer based on window mode and privacy flag."""
    clean_browser = str(browser or "chrome").strip().lower()
    if clean_browser not in ("chrome", "edge", "ie"):
        raise ValueError("Browser must be 'chrome', 'edge', or 'ie'")

    clean_mode = str(window_mode or "normal").strip().lower()
    if clean_mode not in ("normal", "kiosk", "fullscreen", "app"):
        raise ValueError("Window mode must be normal, kiosk, fullscreen, or app")

    if clean_browser == "ie":
        args: List[str] = []
        if incognito:
            args.append("-private")
        if clean_mode == "kiosk":
            args.extend(["-k", url])
        else:
            args.append(url)
        return args

    args = []
    if incognito:
        args.append("--incognito" if clean_browser == "chrome" else "--inprivate")

    if clean_mode == "kiosk":
        args.extend(["--kiosk", url])
    elif clean_mode == "fullscreen":
        args.extend(["--start-fullscreen", "--new-window", url])
    elif clean_mode == "app":
        args.append(f"--app={url}")
    else:
        args.extend(["--new-window", url])
    return args


def resolve_member_credentials(
    member: Dict[str, Any],
    group: Optional[Dict[str, Any]] = None,
) -> Tuple[str, str, str]:
    """Resolves credentials using per-device values first, falling back to group credentials."""
    dev_user = str(member.get("remote_user") or "").strip()
    dev_pass = str(member.get("remote_password") or "")
    grp_user = str((group or {}).get("remote_user") or "").strip()
    grp_pass = str((group or {}).get("remote_password") or "")

    if dev_user and dev_pass:
        return dev_user, dev_pass, "device"

    final_user = dev_user or grp_user
    final_pass = dev_pass or grp_pass
    if not final_user or not final_pass:
        return "", "", "none"

    if dev_user or dev_pass:
        return final_user, final_pass, "mixed"
    return final_user, final_pass, "group"


def _member_display_name(member: Dict[str, Any]) -> str:
    return (
        str(member.get("custom_name") or "").strip()
        or str(member.get("hostname") or "").strip()
        or str(member.get("current_ip") or "").strip()
        or str(member.get("mac_address") or "")
    )


def _directed_broadcast_ip(ip_str: str) -> Optional[str]:
    """Directed broadcast for the target IP, using the local interface's real netmask.

    Falls back to /24 only when the target is not on any of this host's subnets.
    """
    clean = str(ip_str or "").strip()
    if not clean:
        return None
    try:
        ip_obj = ipaddress.IPv4Address(clean)
    except ValueError:
        return None

    for local_ip, prefix, broadcast in scanner.get_local_ipv4_subnets():
        try:
            net = ipaddress.IPv4Network(f"{local_ip}/{prefix}", strict=False)
        except ValueError:
            continue
        if ip_obj in net:
            return broadcast

    try:
        return str(ipaddress.IPv4Network(f"{ip_obj}/24", strict=False).broadcast_address)
    except ValueError:
        return None


def send_wol_for_member(
    mac_address: str,
    current_ip: str = "",
    wol_port: int = 9,
    wol_ports: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Sends a WoL burst to every broadcast address that can reach the target.

    The limited broadcast (255.255.255.255) is not routed and is dropped by some
    switches/APs, so every directed broadcast of this host is used as well. This
    no longer depends on the member having a current IP.
    """
    norm_mac = normalize_mac(mac_address)
    targets: List[str] = []
    for broadcast in scanner.get_local_ipv4_broadcasts():
        if broadcast not in targets:
            targets.append(broadcast)

    subnet_bcast = _directed_broadcast_ip(current_ip)
    if subnet_bcast and subnet_bcast not in targets:
        targets.append(subnet_bcast)

    ports: List[int] = []
    for candidate in (wol_ports or [wol_port]):
        try:
            value = int(candidate)
        except (TypeError, ValueError):
            continue
        if 1 <= value <= 65535 and value not in ports:
            ports.append(value)
    if not ports:
        ports = [wol_port]

    sent: List[str] = []
    for port in ports:
        for broadcast in targets:
            if scanner.send_wake_on_lan(norm_mac, broadcast_ip=broadcast, port=port):
                sent.append(broadcast)

    ok = bool(sent)
    return {
        "mac_address": norm_mac,
        "ip_address": str(current_ip or ""),
        "ok": ok,
        "port": wol_port,
        "ports": ports,
        "broadcasts": sent,
        "attempted": targets,
    }


def wake_group_members(
    members: List[Dict[str, Any]],
    wol_port: int = 9,
    wol_ports: Optional[List[int]] = None,
) -> Dict[str, Any]:
    """Sends Wake-on-LAN magic packets to every member in a group."""
    results: List[Dict[str, Any]] = []
    sent_count = 0
    for m in members:
        res = send_wol_for_member(
            m.get("mac_address", ""),
            current_ip=str(m.get("current_ip") or ""),
            wol_port=wol_port,
            wol_ports=wol_ports,
        )
        res["name"] = _member_display_name(m)
        if res["ok"]:
            sent_count += 1
        results.append(res)
    return {
        "ok": sent_count > 0 or len(members) == 0,
        "sent_count": sent_count,
        "total": len(members),
        "port": wol_port,
        "ports": [int(p) for p in (wol_ports or [wol_port]) if str(p).strip().isdigit()],
        "results": results,
    }


_REMOTE_LAUNCH_PS = r"""
$ErrorActionPreference = 'Stop'
$targetIp = $env:NP_TARGET_IP
$rawUser = $env:NP_USER
$rawPass = $env:NP_PASS
$browser = $env:NP_BROWSER
$targetUrl = $env:NP_URL
$windowMode = $env:NP_WINDOW_MODE
$incognito = $env:NP_INCOGNITO
$closeExisting = $env:NP_CLOSE_EXISTING

if (-not $targetIp -or -not $rawUser -or -not $rawPass) {
    Write-Output "ERR:Missing target IP or credentials"
    exit 1
}

$fullUser = if ($rawUser -match '\\|@') { $rawUser } else { "$targetIp\$rawUser" }
$secPass = ConvertTo-SecureString $rawPass -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($fullUser, $secPass)

# Ensure local WinRM service and TrustedHosts are ready when running elevated on the dashboard host
try {
    $winrmSvc = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    if ($winrmSvc -and $winrmSvc.Status -ne 'Running') {
        Start-Service -Name WinRM -ErrorAction SilentlyContinue
    }
    $th = (Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction SilentlyContinue).Value
    if ($th -ne '*') {
        Set-Item WSMan:\localhost\Client\TrustedHosts -Value '*' -Force -ErrorAction SilentlyContinue
    }
} catch {}

$remoteScript = {
    param($Browser, $Url, $WindowMode, $Incognito, $CloseExisting)
    $ErrorActionPreference = 'Stop'

    function Resolve-BrowserPath($targetBrowser) {
        $pName = if ($targetBrowser -eq 'edge') { 'msedge' } elseif ($targetBrowser -eq 'ie') { 'iexplore' } else { 'chrome' }
        $eName = "$pName.exe"
        $cands = @()
        if ($targetBrowser -eq 'edge') {
            $cands = @(
                "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
                "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
                "$env:LocalAppData\Microsoft\Edge\Application\msedge.exe"
            )
        } elseif ($targetBrowser -eq 'ie') {
            $cands = @(
                "$env:ProgramFiles\Internet Explorer\iexplore.exe",
                "${env:ProgramFiles(x86)}\Internet Explorer\iexplore.exe"
            )
        } else {
            $cands = @(
                "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
                "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
                "$env:LocalAppData\Google\Chrome\Application\chrome.exe"
            )
        }
        foreach ($c in $cands) {
            if ($c -and (Test-Path $c)) { return $c }
        }
        foreach ($hive in @('HKLM:', 'HKCU:')) {
            $regPath = "$hive\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\$eName"
            if (Test-Path $regPath) {
                $val = (Get-Item $regPath -ErrorAction SilentlyContinue).GetValue('')
                if ($val -and (Test-Path $val)) { return $val }
            }
        }
        return $null
    }

    $effectiveBrowser = $Browser
    $exePath = Resolve-BrowserPath $effectiveBrowser
    $usedFallback = $false
    if (-not $exePath -and $Browser -ne 'ie') {
        $iePath = Resolve-BrowserPath 'ie'
        if ($iePath) {
            $exePath = $iePath
            $effectiveBrowser = 'ie'
            $usedFallback = $true
        }
    }
    if (-not $exePath) {
        Write-Output "REMOTE_ERR:Browser executable for '$Browser' (and IE fallback) not found on target PC"
        return
    }

    $procName = if ($effectiveBrowser -eq 'edge') { 'msedge' } elseif ($effectiveBrowser -eq 'ie') { 'iexplore' } else { 'chrome' }

    if ($CloseExisting -eq '1') {
        Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 400
    }

    $argParts = @()
    if ($effectiveBrowser -eq 'ie') {
        if ($Incognito -eq '1') { $argParts += '-private' }
        if ($WindowMode -eq 'kiosk') { $argParts += '-k'; $argParts += "`"$Url`"" } else { $argParts += "`"$Url`"" }
    } else {
        if ($Incognito -eq '1') {
            if ($effectiveBrowser -eq 'edge') { $argParts += '--inprivate' } else { $argParts += '--incognito' }
        }
        switch ($WindowMode) {
            'kiosk'      { $argParts += '--kiosk'; $argParts += "`"$Url`"" }
            'fullscreen' { $argParts += '--start-fullscreen'; $argParts += '--new-window'; $argParts += "`"$Url`"" }
            'app'        { $argParts += "--app=`"$Url`"" }
            default      { $argParts += '--new-window'; $argParts += "`"$Url`"" }
        }
    }
    $argLine = $argParts -join ' '

    $activeUser = ''
    try {
        $cs = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction SilentlyContinue
        if ($cs -and $cs.UserName) { $activeUser = [string]$cs.UserName }
    } catch {}
    if (-not $activeUser) {
        try {
            $exp = Get-WmiObject -Class Win32_Process -Filter "Name='explorer.exe'" -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($exp) {
                $owner = $exp.GetOwner()
                if ($owner -and $owner.User) {
                    $activeUser = if ($owner.Domain) { "$($owner.Domain)\$($owner.User)" } else { $owner.User }
                }
            }
        } catch {}
    }

    $launched = $false
    $methodUsed = ''

    # Preferred: Task Scheduler 2.0 COM API with TASK_LOGON_INTERACTIVE_TOKEN (works Win7 & Win10, avoids Session 0)
    if ($activeUser) {
        try {
            $svc = New-Object -ComObject Schedule.Service
            $svc.Connect()
            $root = $svc.GetFolder('\')
            $taskName = 'NetPulseBrowserLaunch'
            $td = $svc.NewTask(0)
            $td.RegistrationInfo.Description = 'NetPulse remote browser launch'
            $td.Principal.UserId = $activeUser
            $td.Principal.LogonType = 3
            $td.Settings.Enabled = $true
            $td.Settings.AllowDemandStart = $true
            $td.Settings.DisallowStartIfOnBatteries = $false
            $td.Settings.StopIfGoingOnBatteries = $false
            $act = $td.Actions.Create(0)
            $act.Path = $exePath
            $act.Arguments = $argLine
            $registered = $root.RegisterTaskDefinition($taskName, $td, 6, $null, $null, 3)
            $null = $registered.Run($null)
            Start-Sleep -Milliseconds 500
            try { $root.DeleteTask($taskName, 0) } catch {}
            $launched = $true
            $methodUsed = "taskcom:$activeUser"
        } catch {
            $launched = $false
        }
    }

    # Fallback 1: schtasks /IT for the WinRM user's interactive session
    if (-not $launched) {
        try {
            $taskCmd = "`"$exePath`" $argLine"
            $tn = 'NetPulseBrowserLaunch'
            $null = & schtasks.exe /Create /F /TN $tn /SC ONCE /ST 00:00 /TR $taskCmd /IT 2>&1
            if ($LASTEXITCODE -eq 0) {
                $null = & schtasks.exe /Run /TN $tn 2>&1
                Start-Sleep -Milliseconds 500
                $null = & schtasks.exe /Delete /TN $tn /F 2>&1
                $launched = $true
                $methodUsed = 'schtasks'
            }
        } catch {
            $launched = $false
        }
    }

    # Fallback 2: direct Start-Process
    if (-not $launched) {
        Start-Process -FilePath $exePath -ArgumentList $argLine
        $methodUsed = 'start-process'
    }

    if ($usedFallback) {
        Write-Output "OK:$methodUsed (fallback:ie)"
    } else {
        Write-Output "OK:$methodUsed"
    }
}

try {
    $sessOpt = New-PSSessionOption -OpenTimeout 8000 -CancelTimeout 5000 -OperationTimeout 12000
    $out = Invoke-Command -ComputerName $targetIp -Credential $cred -SessionOption $sessOpt -ScriptBlock $remoteScript -ArgumentList $browser, $targetUrl, $windowMode, $incognito, $closeExisting
    $line = ($out | Out-String).Trim()
    if ($line -match 'REMOTE_ERR:(.*)') {
        Write-Output ("ERR:" + $Matches[1].Trim())
        exit 1
    }
    if ($line -match 'OK:') {
        Write-Output $line
        exit 0
    }
    throw "Unexpected empty response from remote WinRM command"
} catch {
    $winrmErr = $_.Exception.Message
    try {
        # WMI fallback (Win32_Process.Create) when WinRM is unreachable
        $bEsc = $browser -replace "'", "''"
        $uEsc = $targetUrl -replace "'", "''"
        $wEsc = $windowMode -replace "'", "''"
        $iEsc = $incognito -replace "'", "''"
        $cEsc = $closeExisting -replace "'", "''"
        $wmiInner = "& { " + $remoteScript.ToString() + " } '$bEsc' '$uEsc' '$wEsc' '$iEsc' '$cEsc'"
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($wmiInner))
        $wmiCmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $encoded"
        $wmiRes = Invoke-WmiMethod -ComputerName $targetIp -Credential $cred -Class Win32_Process -Name Create -ArgumentList $wmiCmd -ErrorAction Stop
        if ($wmiRes -and $wmiRes.ReturnValue -eq 0) {
            Write-Output "OK:wmi-fallback"
            exit 0
        }
        $rv = if ($wmiRes) { $wmiRes.ReturnValue } else { "null" }
        Write-Output "ERR:WinRM failed ($winrmErr); WMI returned code $rv"
        exit 1
    } catch {
        $wmiErr = $_.Exception.Message
        $port5985Open = $false
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $iar = $tcp.BeginConnect($targetIp, 5985, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(1500, $false)) {
                $tcp.EndConnect($iar)
                $port5985Open = $true
            }
            $tcp.Close()
        } catch {}
        if ($winrmErr -match 'TrustedHosts') {
            Write-Output "ERR:Local PC WinRM TrustedHosts is not set. Run as Administrator on this dashboard PC: winrm quickconfig -q & winrm set winrm/config/client @{TrustedHosts=`"*`"} (or restart NetPulse as Administrator). Details: $winrmErr"
        } elseif (-not $port5985Open) {
            Write-Output "ERR:WinRM port 5985 is closed on $targetIp and WMI access was denied — run netpulse_target_setup.bat as Administrator on that PC (WinRM: $winrmErr; WMI: $wmiErr)"
        } else {
            Write-Output "ERR:WinRM failed ($winrmErr); WMI fallback failed ($wmiErr)"
        }
        exit 1
    }
}
"""

_REMOTE_LAUNCH_PS_B64 = base64.b64encode(_REMOTE_LAUNCH_PS.encode("utf-16le")).decode("ascii")

_REMOTE_SLEEP_PS = r"""
$ErrorActionPreference = 'Stop'
$targetIp = $env:NP_TARGET_IP
$rawUser = $env:NP_USER
$rawPass = $env:NP_PASS

if (-not $targetIp -or -not $rawUser -or -not $rawPass) {
    Write-Output "ERR:Missing target IP or credentials"
    exit 1
}

$fullUser = if ($rawUser -match '\\|@') { $rawUser } else { "$targetIp\$rawUser" }
$secPass = ConvertTo-SecureString $rawPass -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($fullUser, $secPass)

try {
    $winrmSvc = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    if ($winrmSvc -and $winrmSvc.Status -ne 'Running') {
        Start-Service -Name WinRM -ErrorAction SilentlyContinue
    }
    $th = (Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction SilentlyContinue).Value
    if ($th -ne '*') {
        Set-Item WSMan:\localhost\Client\TrustedHosts -Value '*' -Force -ErrorAction SilentlyContinue
    }
} catch {}

$sleepScript = {
    $ErrorActionPreference = 'Stop'
    $taskName = 'NetPulseSleepOnce'

    # Inner payload runs detached as SYSTEM (escapes WinRM Job Object kill-on-close)
    $innerPs = @'
Start-Sleep -Seconds 2
try { schtasks.exe /Delete /TN "NetPulseSleepOnce" /F 2>$null | Out-Null } catch {}
$code = @"
using System;
using System.Runtime.InteropServices;
public static class NpPower {
    [StructLayout(LayoutKind.Sequential, Pack = 1)]
    struct TokPriv1Luid { public int Count; public long Luid; public int Attr; }
    [DllImport("kernel32.dll", ExactSpelling = true)]
    static extern IntPtr GetCurrentProcess();
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr h, int acc, ref IntPtr phtok);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool LookupPrivilegeValue(string host, string name, ref long pluid);
    [DllImport("advapi32.dll", ExactSpelling = true, SetLastError = true)]
    static extern bool AdjustTokenPrivileges(IntPtr htok, bool disall, ref TokPriv1Luid newst, int len, IntPtr prev, IntPtr relen);
    [DllImport("powrprof.dll", SetLastError = true)]
    static extern bool SetSuspendState(bool hibernate, bool forceCritical, bool disableWakeEvent);
    public static bool SleepNow() {
        IntPtr htok = IntPtr.Zero;
        if (OpenProcessToken(GetCurrentProcess(), 0x28, ref htok)) {
            TokPriv1Luid tp = new TokPriv1Luid { Count = 1, Luid = 0, Attr = 2 };
            if (LookupPrivilegeValue(null, "SeShutdownPrivilege", ref tp.Luid)) {
                AdjustTokenPrivileges(htok, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
            }
        }
        return SetSuspendState(false, true, false);
    }
}
"@
try {
    Add-Type -TypeDefinition $code -ErrorAction Stop
    $ok = [NpPower]::SleepNow()
    if (-not $ok) {
        Start-Process -FilePath 'rundll32.exe' -ArgumentList 'powrprof.dll,SetSuspendState 0,1,0' -WindowStyle Hidden
    }
} catch {
    Start-Process -FilePath 'rundll32.exe' -ArgumentList 'powrprof.dll,SetSuspendState 0,1,0' -WindowStyle Hidden
}
'@
    $innerB64 = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($innerPs))
    $psArgs = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $innerB64"

    # Method 1: Task Scheduler COM API as SYSTEM (detached from WinRM job object, Win7 + Win10)
    try {
        $svc = New-Object -ComObject Schedule.Service
        $svc.Connect()
        $root = $svc.GetFolder('\')
        try { $root.DeleteTask($taskName, 0) } catch {}
        $td = $svc.NewTask(0)
        $td.Principal.UserId = 'SYSTEM'
        $td.Principal.LogonType = 5
        $td.Principal.RunLevel = 1
        $td.Settings.Enabled = $true
        $td.Settings.AllowDemandStart = $true
        $td.Settings.DisallowStartIfOnBatteries = $false
        $td.Settings.StopIfGoingOnBatteries = $false
        $td.Settings.Hidden = $true
        $act = $td.Actions.Create(0)
        $act.Path = 'powershell.exe'
        $act.Arguments = $psArgs
        $regTask = $root.RegisterTaskDefinition($taskName, $td, 6, 'SYSTEM', $null, 5)
        $regTask.Run($null) | Out-Null
        Write-Output 'OK:sleeping:taskcom'
        return
    } catch {}

    # Method 2: schtasks.exe fallback
    try {
        schtasks.exe /Create /TN $taskName /SC ONCE /ST 23:59 /RU SYSTEM /RL HIGHEST /F /TR "powershell.exe $psArgs" 2>$null | Out-Null
        schtasks.exe /Run /TN $taskName 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-Output 'OK:sleeping:schtasks'
            return
        }
    } catch {}

    Write-Output 'REMOTE_ERR:Failed to schedule detached sleep task on target PC'
}

try {
    $sessOpt = New-PSSessionOption -OpenTimeout 8000 -CancelTimeout 5000 -OperationTimeout 12000
    $out = Invoke-Command -ComputerName $targetIp -Credential $cred -SessionOption $sessOpt -ScriptBlock $sleepScript
    $line = ($out | Out-String).Trim()
    if ($line -match 'REMOTE_ERR:(.*)') {
        Write-Output ("ERR:" + $Matches[1].Trim())
        exit 1
    }
    if ($line -match 'OK:') {
        Write-Output $line
        exit 0
    }
    throw "Unexpected empty response from remote WinRM command"
} catch {
    $winrmErr = $_.Exception.Message
    try {
        $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($sleepScript.ToString()))
        $wmiCmd = "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -EncodedCommand $encoded"
        $wmiRes = Invoke-WmiMethod -ComputerName $targetIp -Credential $cred -Class Win32_Process -Name Create -ArgumentList $wmiCmd -ErrorAction Stop
        if ($wmiRes -and $wmiRes.ReturnValue -eq 0) {
            Write-Output "OK:wmi-sleeping"
            exit 0
        }
        $rv = if ($wmiRes) { $wmiRes.ReturnValue } else { "null" }
        Write-Output "ERR:WinRM failed ($winrmErr); WMI returned code $rv"
        exit 1
    } catch {
        $wmiErr = $_.Exception.Message
        if ($winrmErr -match 'TrustedHosts') {
            Write-Output "ERR:Local PC WinRM TrustedHosts is not set. Run as Administrator on this dashboard PC: Set-Item WSMan:\localhost\Client\TrustedHosts -Value * -Force. Details: $winrmErr"
        } else {
            Write-Output "ERR:WinRM failed ($winrmErr); WMI fallback failed ($wmiErr)"
        }
        exit 1
    }
}
"""

_REMOTE_SLEEP_PS_B64 = base64.b64encode(_REMOTE_SLEEP_PS.encode("utf-16le")).decode("ascii")

_REMOTE_SHUTDOWN_PS = r"""
$ErrorActionPreference = 'Stop'
$targetIp = $env:NP_TARGET_IP
$rawUser = $env:NP_USER
$rawPass = $env:NP_PASS

if (-not $targetIp -or -not $rawUser -or -not $rawPass) {
    Write-Output "ERR:Missing target IP or credentials"
    exit 1
}

$fullUser = if ($rawUser -match '\\|@') { $rawUser } else { "$targetIp\$rawUser" }
$secPass = ConvertTo-SecureString $rawPass -AsPlainText -Force
$cred = New-Object System.Management.Automation.PSCredential($fullUser, $secPass)

try {
    $winrmSvc = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    if ($winrmSvc -and $winrmSvc.Status -ne 'Running') {
        Start-Service -Name WinRM -ErrorAction SilentlyContinue
    }
    $th = (Get-Item WSMan:\localhost\Client\TrustedHosts -ErrorAction SilentlyContinue).Value
    if ($th -ne '*') {
        Set-Item WSMan:\localhost\Client\TrustedHosts -Value '*' -Force -ErrorAction SilentlyContinue
    }
} catch {}

$shutdownScript = {
    $ErrorActionPreference = 'SilentlyContinue'
    # shutdown.exe registers directly with wininit.exe (survives WinRM session close)
    $p = Start-Process -FilePath 'shutdown.exe' -ArgumentList '/s /f /t 3 /c "NetPulse remote shutdown"' -Wait -PassThru -WindowStyle Hidden
    if ($p -and ($p.ExitCode -eq 0 -or $p.ExitCode -eq 1190)) {
        Write-Output 'OK:shutting-down'
        return
    }
    # Fallback: WMI Win32_OperatingSystem.Win32Shutdown(5) = Forced Shutdown (1 + 4)
    try {
        $os = Get-WmiObject -Class Win32_OperatingSystem -EnableAllPrivileges
        $r = $os.Win32Shutdown(5)
        if ($r -and $r.ReturnValue -eq 0) {
            Write-Output 'OK:shutting-down:wmi-os'
            return
        }
    } catch {}
    $code = if ($p) { $p.ExitCode } else { 'unknown' }
    Write-Output "REMOTE_ERR:shutdown.exe exited with code $code"
}

try {
    $sessOpt = New-PSSessionOption -OpenTimeout 8000 -CancelTimeout 5000 -OperationTimeout 12000
    $out = Invoke-Command -ComputerName $targetIp -Credential $cred -SessionOption $sessOpt -ScriptBlock $shutdownScript
    $line = ($out | Out-String).Trim()
    if ($line -match 'REMOTE_ERR:(.*)') {
        Write-Output ("ERR:" + $Matches[1].Trim())
        exit 1
    }
    if ($line -match 'OK:') {
        Write-Output $line
        exit 0
    }
    throw "Unexpected empty response from remote WinRM command"
} catch {
    $winrmErr = $_.Exception.Message
    try {
        # Direct WMI OS forced shutdown (1 + 4 = 5)
        $os = Get-WmiObject -Class Win32_OperatingSystem -ComputerName $targetIp -Credential $cred -EnableAllPrivileges -ErrorAction Stop
        $r = $os.Win32Shutdown(5)
        if ($r -and $r.ReturnValue -eq 0) {
            Write-Output "OK:wmi-shutting-down"
            exit 0
        }
    } catch {}
    try {
        $wmiRes = Invoke-WmiMethod -ComputerName $targetIp -Credential $cred -Class Win32_Process -Name Create -ArgumentList 'shutdown.exe /s /f /t 3' -ErrorAction Stop
        if ($wmiRes -and $wmiRes.ReturnValue -eq 0) {
            Write-Output "OK:wmi-proc-shutting-down"
            exit 0
        }
        $rv = if ($wmiRes) { $wmiRes.ReturnValue } else { "null" }
        Write-Output "ERR:WinRM failed ($winrmErr); WMI returned code $rv"
        exit 1
    } catch {
        $wmiErr = $_.Exception.Message
        if ($winrmErr -match 'TrustedHosts') {
            Write-Output "ERR:Local PC WinRM TrustedHosts is not set. Run as Administrator on this dashboard PC: Set-Item WSMan:\localhost\Client\TrustedHosts -Value * -Force. Details: $winrmErr"
        } else {
            Write-Output "ERR:WinRM failed ($winrmErr); WMI fallback failed ($wmiErr)"
        }
        exit 1
    }
}
"""

_REMOTE_SHUTDOWN_PS_B64 = base64.b64encode(_REMOTE_SHUTDOWN_PS.encode("utf-16le")).decode("ascii")


async def _run_encoded_ps(b64_script: str, env: Dict[str, str], timeout_sec: float) -> Dict[str, Any]:
    """Executes an encoded PowerShell script and requires explicit OK: confirmation."""
    proc = None
    try:
        proc = await asyncio.create_subprocess_exec(
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            b64_script,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
            creationflags=_CREATE_NO_WINDOW,
        )
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(),
            timeout=timeout_sec,
        )
        stdout_txt = stdout_b.decode("utf-8", errors="ignore").strip()
        stderr_txt = stderr_b.decode("utf-8", errors="ignore").strip()

        if proc.returncode == 0 and "OK:" in stdout_txt and "ERR:" not in stdout_txt:
            return {"ok": True, "message": stdout_txt}

        err_msg = ""
        for line in stdout_txt.splitlines():
            if line.startswith("ERR:"):
                err_msg = line[4:].strip()
                break
        if not err_msg:
            err_msg = stderr_txt or stdout_txt or f"PowerShell exited with code {proc.returncode} without OK confirmation"
        return {"ok": False, "message": re.sub(r"\s+", " ", err_msg)[:400]}
    except asyncio.TimeoutError:
        if proc is not None:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
        return {"ok": False, "message": f"Timed out after {int(timeout_sec)}s waiting for WinRM"}
    except Exception as exc:
        return {"ok": False, "message": str(exc)}


async def launch_browser_on_host(
    ip_address: str,
    username: str,
    password: str,
    *,
    browser: str = "chrome",
    url: str,
    window_mode: str = "normal",
    incognito: bool = False,
    close_existing: bool = False,
    timeout_sec: float = 20.0,
) -> Dict[str, Any]:
    """Connects to a Windows host over WinRM/PowerShell and launches Chrome/Edge/IE in the active desktop session."""
    clean_ip = str(ip_address or "").strip()
    if not clean_ip:
        return {"ok": False, "message": "No IP address available"}
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return {"ok": False, "message": "Invalid target IP address"}
    if not username or not password:
        return {"ok": False, "message": "Missing remote credentials"}

    clean_browser = str(browser or "chrome").strip().lower()
    if clean_browser not in _VALID_BROWSERS:
        return {"ok": False, "message": f"Unsupported browser: {clean_browser}"}
    clean_mode = str(window_mode or "normal").strip().lower()
    if clean_mode not in _VALID_WINDOW_MODES:
        return {"ok": False, "message": f"Unsupported window mode: {clean_mode}"}
    try:
        clean_url = build_target_url(url_mode="custom", custom_url=url)
    except ValueError as exc:
        return {"ok": False, "message": str(exc)}

    env = os.environ.copy()
    env.update(
        {
            "NP_TARGET_IP": clean_ip,
            "NP_USER": username,
            "NP_PASS": password,
            "NP_BROWSER": clean_browser,
            "NP_URL": clean_url,
            "NP_WINDOW_MODE": clean_mode,
            "NP_INCOGNITO": "1" if incognito else "0",
            "NP_CLOSE_EXISTING": "1" if close_existing else "0",
        }
    )
    return await _run_encoded_ps(_REMOTE_LAUNCH_PS_B64, env, timeout_sec)


async def sleep_host(
    ip_address: str,
    username: str,
    password: str,
    *,
    timeout_sec: float = 15.0,
) -> Dict[str, Any]:
    """Puts a remote Windows PC into S3 Sleep over WinRM (with WMI fallback)."""
    clean_ip = str(ip_address or "").strip()
    if not clean_ip:
        return {"ok": False, "message": "No IP address available"}
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return {"ok": False, "message": "Invalid target IP address"}
    if not username or not password:
        return {"ok": False, "message": "Missing remote credentials"}

    env = os.environ.copy()
    env.update(
        {
            "NP_TARGET_IP": clean_ip,
            "NP_USER": username,
            "NP_PASS": password,
        }
    )
    return await _run_encoded_ps(_REMOTE_SLEEP_PS_B64, env, timeout_sec)


async def sleep_group_members(
    group: Dict[str, Any],
    members: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Concurrently puts all target PCs in a group to Sleep."""

    async def _sleep_member(member: Dict[str, Any]) -> Dict[str, Any]:
        mac = normalize_mac(str(member.get("mac_address") or ""))
        ip = str(member.get("current_ip") or "").strip()
        name = _member_display_name(member)

        if not ip:
            return {
                "mac_address": mac,
                "ip_address": "",
                "name": name,
                "ok": False,
                "stage": "no_ip",
                "credential_source": "none",
                "message": "No known IP address for this PC",
            }

        user, pw, cred_src = resolve_member_credentials(member, group)
        if not user or not pw:
            return {
                "mac_address": mac,
                "ip_address": ip,
                "name": name,
                "ok": False,
                "stage": "missing_credentials",
                "credential_source": "none",
                "message": "No device or group Windows credentials configured",
            }

        res = await sleep_host(ip, user, pw)
        return {
            "mac_address": mac,
            "ip_address": ip,
            "name": name,
            "ok": bool(res.get("ok")),
            "stage": "sleeping" if res.get("ok") else "sleep_failed",
            "credential_source": cred_src,
            "message": str(res.get("message") or ""),
        }

    results = list(await asyncio.gather(*(_sleep_member(m) for m in members)))
    succeeded = sum(1 for r in results if r["ok"])
    return {
        "ok": succeeded == len(results) and len(results) > 0,
        "total": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
        "results": results,
    }


async def shutdown_host(
    ip_address: str,
    username: str,
    password: str,
    *,
    timeout_sec: float = 15.0,
) -> Dict[str, Any]:
    """Shuts down a remote Windows PC over WinRM (with WMI fallback)."""
    clean_ip = str(ip_address or "").strip()
    if not clean_ip:
        return {"ok": False, "message": "No IP address available"}
    try:
        ipaddress.ip_address(clean_ip)
    except ValueError:
        return {"ok": False, "message": "Invalid target IP address"}
    if not username or not password:
        return {"ok": False, "message": "Missing remote credentials"}

    env = os.environ.copy()
    env.update(
        {
            "NP_TARGET_IP": clean_ip,
            "NP_USER": username,
            "NP_PASS": password,
        }
    )
    return await _run_encoded_ps(_REMOTE_SHUTDOWN_PS_B64, env, timeout_sec)


async def shutdown_group_members(
    group: Dict[str, Any],
    members: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Concurrently shuts down all target PCs in a group."""

    async def _shutdown_member(member: Dict[str, Any]) -> Dict[str, Any]:
        mac = normalize_mac(str(member.get("mac_address") or ""))
        ip = str(member.get("current_ip") or "").strip()
        name = _member_display_name(member)

        if not ip:
            return {
                "mac_address": mac,
                "ip_address": "",
                "name": name,
                "ok": False,
                "stage": "no_ip",
                "credential_source": "none",
                "message": "No known IP address for this PC",
            }

        user, pw, cred_src = resolve_member_credentials(member, group)
        if not user or not pw:
            return {
                "mac_address": mac,
                "ip_address": ip,
                "name": name,
                "ok": False,
                "stage": "missing_credentials",
                "credential_source": "none",
                "message": "No device or group Windows credentials configured",
            }

        res = await shutdown_host(ip, user, pw)
        return {
            "mac_address": mac,
            "ip_address": ip,
            "name": name,
            "ok": bool(res.get("ok")),
            "stage": "shutting_down" if res.get("ok") else "shutdown_failed",
            "credential_source": cred_src,
            "message": str(res.get("message") or ""),
        }

    results = list(await asyncio.gather(*(_shutdown_member(m) for m in members)))
    succeeded = sum(1 for r in results if r["ok"])
    return {
        "ok": succeeded == len(results) and len(results) > 0,
        "total": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
        "results": results,
    }


async def _ping_once(ip_address: str, timeout_ms: int = 1000) -> bool:
    """Single ICMP echo check used for async Wake & Launch polling."""
    proc = None
    try:
        ipaddress.ip_address(str(ip_address).strip())
        proc = await asyncio.create_subprocess_exec(
            "ping",
            "-n",
            "1",
            "-w",
            str(int(timeout_ms)),
            str(ip_address).strip(),
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
            creationflags=_CREATE_NO_WINDOW,
        )
        rc = await asyncio.wait_for(proc.wait(), timeout=(timeout_ms / 1000.0) + 2.0)
        return rc == 0
    except Exception:
        if proc is not None:
            try:
                proc.kill()
                await proc.wait()
            except Exception:
                pass
        return False


async def launch_browser_on_group(
    group: Dict[str, Any],
    members: List[Dict[str, Any]],
    *,
    browser: str,
    url: str,
    window_mode: str = "normal",
    incognito: bool = False,
    close_existing: bool = False,
) -> Dict[str, Any]:
    """Concurrently launches Chrome/Edge across all specified group member PCs."""

    async def _run_member(member: Dict[str, Any]) -> Dict[str, Any]:
        mac = normalize_mac(str(member.get("mac_address") or ""))
        ip = str(member.get("current_ip") or "").strip()
        name = _member_display_name(member)

        if not ip:
            return {
                "mac_address": mac,
                "ip_address": "",
                "name": name,
                "ok": False,
                "stage": "no_ip",
                "credential_source": "none",
                "message": "No known IP address for this PC",
            }

        user, pw, cred_src = resolve_member_credentials(member, group)
        if not user or not pw:
            return {
                "mac_address": mac,
                "ip_address": ip,
                "name": name,
                "ok": False,
                "stage": "missing_credentials",
                "credential_source": "none",
                "message": "No device or group Windows credentials configured",
            }

        res = await launch_browser_on_host(
            ip,
            user,
            pw,
            browser=browser,
            url=url,
            window_mode=window_mode,
            incognito=incognito,
            close_existing=close_existing,
        )
        return {
            "mac_address": mac,
            "ip_address": ip,
            "name": name,
            "ok": bool(res.get("ok")),
            "stage": "launched" if res.get("ok") else "launch_failed",
            "credential_source": cred_src,
            "message": str(res.get("message") or ""),
        }

    results = list(await asyncio.gather(*(_run_member(m) for m in members)))
    succeeded = sum(1 for r in results if r["ok"])
    return {
        "ok": succeeded == len(results) and len(results) > 0,
        "browser": browser,
        "target_url": url,
        "window_mode": window_mode,
        "incognito": incognito,
        "close_existing": close_existing,
        "total": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
        "results": results,
    }


async def wake_and_launch_group(
    group: Dict[str, Any],
    members: List[Dict[str, Any]],
    *,
    browser: str,
    url: str,
    window_mode: str = "normal",
    incognito: bool = False,
    close_existing: bool = False,
    boot_delay_sec: float = 10.0,
    wake_timeout_sec: float = 120.0,
    wol_port: int = 9,
    wol_ports: Optional[List[int]] = None,
    poll_interval_sec: float = 2.5,
) -> Dict[str, Any]:
    """Per-PC asynchronous Wake + Ping Wait + Shell Boot Delay + Browser Launch."""

    async def _wake_and_launch_single_pc(member: Dict[str, Any]) -> Dict[str, Any]:
        started = time.monotonic()
        mac = normalize_mac(str(member.get("mac_address") or ""))
        ip = str(member.get("current_ip") or "").strip()
        name = _member_display_name(member)

        user, pw, cred_src = resolve_member_credentials(member, group)
        if not user or not pw:
            return {
                "mac_address": mac,
                "ip_address": ip,
                "name": name,
                "ok": False,
                "stage": "missing_credentials",
                "credential_source": "none",
                "wake_seconds": None,
                "total_seconds": round(time.monotonic() - started, 1),
                "message": "No device or group Windows credentials configured",
            }

        send_wol_for_member(mac, current_ip=ip, wol_port=wol_port, wol_ports=wol_ports)

        if not ip:
            return {
                "mac_address": mac,
                "ip_address": "",
                "name": name,
                "ok": False,
                "stage": "no_ip",
                "credential_source": cred_src,
                "wake_seconds": None,
                "total_seconds": round(time.monotonic() - started, 1),
                "message": "WoL sent, but PC has no known IP address to poll",
            }

        last_wol_at = started
        awake = False
        while True:
            if await _ping_once(ip):
                awake = True
                break
            now = time.monotonic()
            if now - started >= wake_timeout_sec:
                break
            if now - last_wol_at >= 15.0:
                send_wol_for_member(mac, current_ip=ip, wol_port=wol_port, wol_ports=wol_ports)
                last_wol_at = now
            await asyncio.sleep(poll_interval_sec)

        wake_seconds = round(time.monotonic() - started, 1)
        if not awake:
            return {
                "mac_address": mac,
                "ip_address": ip,
                "name": name,
                "ok": False,
                "stage": "wake_timeout",
                "credential_source": cred_src,
                "wake_seconds": None,
                "total_seconds": wake_seconds,
                "message": f"Did not respond to ping within {int(wake_timeout_sec)}s after WoL",
            }

        if boot_delay_sec > 0:
            await asyncio.sleep(boot_delay_sec)

        res = await launch_browser_on_host(
            ip,
            user,
            pw,
            browser=browser,
            url=url,
            window_mode=window_mode,
            incognito=incognito,
            close_existing=close_existing,
        )
        if not res.get("ok"):
            # WinRM / desktop shell can still be finishing startup right after boot; retry once.
            await asyncio.sleep(min(5.0, max(1.0, boot_delay_sec / 2.0)))
            res = await launch_browser_on_host(
                ip,
                user,
                pw,
                browser=browser,
                url=url,
                window_mode=window_mode,
                incognito=incognito,
                close_existing=close_existing,
            )

        total_seconds = round(time.monotonic() - started, 1)
        return {
            "mac_address": mac,
            "ip_address": ip,
            "name": name,
            "ok": bool(res.get("ok")),
            "stage": "launched" if res.get("ok") else "launch_failed",
            "credential_source": cred_src,
            "wake_seconds": wake_seconds,
            "total_seconds": total_seconds,
            "message": str(res.get("message") or ""),
        }

    results = list(await asyncio.gather(*(_wake_and_launch_single_pc(m) for m in members)))
    succeeded = sum(1 for r in results if r["ok"])
    return {
        "ok": succeeded == len(results) and len(results) > 0,
        "browser": browser,
        "target_url": url,
        "window_mode": window_mode,
        "incognito": incognito,
        "close_existing": close_existing,
        "boot_delay_sec": boot_delay_sec,
        "wake_timeout_sec": wake_timeout_sec,
        "total": len(results),
        "succeeded": succeeded,
        "failed": len(results) - succeeded,
        "results": results,
    }


def generate_target_setup_bat() -> str:
    """Generates a Windows 7 & Windows 10 workgroup setup batch script for WinRM + Wake-on-LAN."""
    lines = [
        "@echo off",
        "setlocal EnableExtensions",
        "title NetPulse Target PC Setup (WinRM + Wake-on-LAN - Win7/Win10)",
        "",
        ":: Check Administrator privileges",
        "net session >nul 2>&1",
        "if %errorlevel% neq 0 (",
        "    echo [ERROR] Please right-click this file and choose 'Run as administrator'.",
        "    pause",
        "    exit /b 1",
        ")",
        "",
        "echo =====================================================================",
        "echo  NetPulse Target PC Setup - Windows 7 ^& Windows 10 (Workgroup/LAN)",
        "echo =====================================================================",
        "echo.",
        "",
        "echo [1/6] Setting Public network profiles to Private (required for WinRM on Win7/Win10)...",
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-ChildItem \'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\Profiles\' -ErrorAction SilentlyContinue | ForEach-Object { if ((Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).Category -eq 0) { Set-ItemProperty $_.PSPath -Name Category -Value 1 -ErrorAction SilentlyContinue } }"',
        "",
        "echo [2/6] Enabling LocalAccountTokenFilterPolicy for non-domain WinRM/WMI...",
        'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System" /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f',
        "",
        "echo [3/6] Configuring WinRM service, HTTP listener, and PowerShell Remoting (Win7 ^& Win10)...",
        "sc config WinRM start= auto >nul 2>&1",
        "net start WinRM >nul 2>&1",
        "call winrm quickconfig -q -force >nul 2>&1",
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "try { Enable-PSRemoting -SkipNetworkProfileCheck -Force -ErrorAction Stop } catch { Enable-PSRemoting -Force -ErrorAction SilentlyContinue }"',
        'call winrm enumerate winrm/config/listener | findstr /I "Transport = HTTP" >nul 2>&1 || call winrm create winrm/config/Listener?Address=*+Transport=HTTP >nul 2>&1',
        'call winrm set winrm/config/service/auth @{Basic="true"} >nul 2>&1',
        'call winrm set winrm/config/service @{AllowUnencrypted="true"} >nul 2>&1',
        'call winrm set winrm/config/client @{TrustedHosts="*"} >nul 2>&1',
        "",
        "echo [4/6] Opening Windows Firewall for WinRM (5985), WMI, Remote Admin, and ICMP Ping...",
        'netsh advfirewall firewall add rule name="NetPulse WinRM HTTP (TCP 5985)" dir=in action=allow protocol=TCP localport=5985 >nul 2>&1',
        'netsh advfirewall firewall set rule group="Windows Remote Management" new enable=Yes >nul 2>&1',
        'netsh advfirewall firewall set rule group="Windows Management Instrumentation (WMI)" new enable=Yes >nul 2>&1',
        'netsh advfirewall firewall set rule group="Remote Administration" new enable=Yes >nul 2>&1',
        'netsh advfirewall firewall set rule group="File and Printer Sharing" new enable=Yes >nul 2>&1',
        'netsh advfirewall firewall add rule name="NetPulse ICMPv4 Ping" dir=in action=allow protocol=icmpv4:8,any >nul 2>&1',
        "",
        "echo [5/6] Disabling Windows 10 Fast Startup (HiberbootEnabled=0) for reliable WoL...",
        'reg add "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power" /v HiberbootEnabled /t REG_DWORD /d 0 /f >nul 2>&1',
        "",
        "echo [6/6] Enabling Wake-on-LAN on wake-programmable network adapters...",
        "for /f \"delims=\" %%A in ('powercfg -devicequery wake_programmable 2^>nul') do (",
        "    echo   Enabling wake for: %%A",
        '    powercfg -deviceenablewake "%%A" >nul 2>&1',
        ")",
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-WmiObject MSPower_DeviceWakeEnable -Namespace root\\wmi -ErrorAction SilentlyContinue | ForEach-Object { $_.Enable = $true; $_.Put() | Out-Null }"',
        'powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference=\'SilentlyContinue\'; Get-NetAdapter -Physical | Where-Object { $_.Status -ne \'Disabled\' } | ForEach-Object { $n=$_.Name; foreach ($p in \'Wake on Magic Packet\',\'Shutdown Wake-On-Lan\',\'Wake on pattern match\') { Set-NetAdapterAdvancedProperty -Name $n -DisplayName $p -DisplayValue \'Enabled\' }; foreach ($p in \'Energy-Efficient Ethernet\',\'Green Ethernet\',\'Power Saving Mode\',\'Ultra Low Power Mode\',\'Advanced EEE\') { Set-NetAdapterAdvancedProperty -Name $n -DisplayName $p -DisplayValue \'Disabled\' }; Set-NetAdapterPowerManagement -Name $n -WakeOnMagicPacket Enabled -WakeOnPattern Disabled }"',
        "",
        "echo.",
        "echo Verifying what is actually allowed to wake this PC...",
        "powercfg -devicequery wake_armed",
        "echo.",
        "echo If the Ethernet adapter is NOT listed above, Wake-on-LAN is still disabled",
        "echo in BIOS/UEFI (see: Wake on LAN / PME / Resume by PCI-E).",
        "echo.",
        "echo Verifying WinRM HTTP listener (port 5985)...",
        'netstat -an | findstr ":5985" >nul 2>&1 && (echo [OK] WinRM is listening on TCP 5985.) || (echo [WARN] Port 5985 is not listening yet. Check WinRM service.)',
        "echo [DONE] WinRM and Wake-on-LAN setup finished.",
        "echo NOTE: Make sure Wake-on-LAN (PME / Magic Packet) is also enabled in BIOS/UEFI.",
        "pause",
    ]
    return "\r\n".join(lines) + "\r\n"


_SAFE_WIN_USER_RE = re.compile(r"^[A-Za-z0-9._-]{1,20}$")
_FORBIDDEN_BAT_PW_CHARS = ('"', "'", "%", "^", "&", "|", "<", ">", "\r", "\n", "\x00")


def generate_add_user_bat(
    username: str = "netpulse",
    password: str = "",
    hide_from_login: bool = True,
) -> str:
    """Generates a Windows 7 & Windows 10 .bat script to create a local admin user for NetPulse."""
    clean_user = str(username or "").strip()
    if not _SAFE_WIN_USER_RE.match(clean_user):
        raise ValueError("Username must be 1-20 characters using letters, numbers, '.', '_', or '-'")

    clean_pw = str(password or "")
    if not clean_pw or len(clean_pw) > 64:
        raise ValueError("Password must be 1-64 characters")
    if any(ch in clean_pw for ch in _FORBIDDEN_BAT_PW_CHARS):
        raise ValueError("Password cannot contain quotes or batch shell characters (% ^ & | < >)")

    lines = [
        "@echo off",
        "setlocal EnableExtensions",
        f"title NetPulse Add Management User ({clean_user})",
        "",
        ":: Check Administrator privileges",
        "net session >nul 2>&1",
        "if %errorlevel% neq 0 (",
        "    echo [ERROR] Please right-click this file and choose 'Run as administrator'.",
        "    pause",
        "    exit /b 1",
        ")",
        "",
        f'echo [1/3] Creating or updating local user "{clean_user}"...',
        f'net user "{clean_user}" "{clean_pw}" /add /Y >nul 2>&1 || net user "{clean_user}" "{clean_pw}" /Y',
        "if %errorlevel% neq 0 (",
        f'    echo [ERROR] Failed to create or update user "{clean_user}".',
        "    pause",
        "    exit /b 1",
        ")",
        "",
        f'echo [2/3] Adding "{clean_user}" to local Administrators group...',
        f'net localgroup Administrators "{clean_user}" /add >nul 2>&1',
        f'powershell -NoProfile -ExecutionPolicy Bypass -Command "try {{ $sid = New-Object System.Security.Principal.SecurityIdentifier(\'S-1-5-32-544\'); $grp = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split(\'\\\\\')[-1]; net localgroup $grp \'{clean_user}\' /add 2>$null | Out-Null }} catch {{}}"',
        "",
        f'echo [3/3] Setting password for "{clean_user}" to never expire...',
        f'wmic useraccount where "name=\'{clean_user}\'" set PasswordExpires=FALSE >nul 2>&1',
    ]

    if hide_from_login:
        lines.extend([
            f'echo Hiding "{clean_user}" from the Windows login screen...',
            f'reg add "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\SpecialAccounts\\UserList" /v "{clean_user}" /t REG_DWORD /d 0 /f >nul 2>&1',
        ])

    lines.extend([
        "",
        "echo.",
        f'echo [DONE] User "{clean_user}" is ready for NetPulse WinRM.',
        f'echo Enter "{clean_user}" and its password in your NetPulse PC Group credentials.',
        "pause",
    ])
    return "\r\n".join(lines) + "\r\n"
