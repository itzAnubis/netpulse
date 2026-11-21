# Lab PC Setup Guide — Skip F1 Prompt, Wake-on-LAN (BIOS & Windows), and NetPulse User

A practical step-by-step guide for preparing older Windows 7 / Windows 10 lab PCs for unattended boot, Wake-on-LAN (WoL), and NetPulse remote orchestration (**PC Groups & Labs**).

---

## 1. How to Skip the "Press F1 to Continue" Prompt on Old PCs

Old PCs pause at **"Press F1 to continue"** because of a hardware or POST warning (dead CMOS battery, missing keyboard/fan sensor, chassis intrusion, or floppy drive check).

### Quick Hardware Fix First (Most Common Cause)
- If the PC asks for **F1** every time power is unplugged and the clock resets to an old year (e.g. `2009` or `2012`), replace the **CR2032 coin battery** on the motherboard.

### Disable the F1 Halt in BIOS
Enter BIOS right after powering on (`F2`, `F10`, `Del`, or `F1`) and change the setting matching your PC brand:

| Brand / BIOS | Menu Path | Setting to Change |
|---|---|---|
| **Dell (OptiPlex / Vostro)** | `POST Behavior` → `Keyboard Errors` / `Warnings and Errors` | Set to **`Continue on Warnings`** or **`Disable Keyboard Error Reporting`** |
| **HP (Compaq / ProDesk / EliteDesk)** | `Advanced` → `Boot Options` → `POST Messages` / `Prompt on Memory Size Change` | Set **`Halt On`** to **`No Errors`**, disable **`POST Hotkeys/Prompts`** |
| **Lenovo (ThinkCentre)** | `Startup` → `Boot` or `Advanced` → `POST` | Set **`Error Halt`** → **`Disabled`** / **`Continue`** |
| **ASUS / AMI BIOS** | `Boot` → `Wait For 'F1' If Error` | Set to **`Disabled`** |
| **Gigabyte / Award BIOS** | `Standard CMOS Features` → `Halt On` | Set to **`No Errors`** |
| **MSI** | `Settings` → `Boot` → `Boot Configuration` | Disable **`Wait for F1 if error`** |

**Other common F1 triggers to disable in BIOS if present:**
- **Chassis Intrusion**: `Security` → `Chassis Intrusion` → `Disabled` (or `Clear`).
- **CPU / Case Fan Warning**: `Hardware Monitor` / `Power` → `CPU Fan Speed` → `Ignore` *(only if the fan is physically working or intentionally unplugged)*.
- **Floppy Drive Seek / Drive A**: `Standard CMOS` → `Drive A` → `None`.

Press **`F10`** → **`Yes`** to Save & Exit.

---

## 2. How to Search & Enable Wake-on-LAN (WoL) in BIOS

### Step A: Enter BIOS
Restart the PC and repeatedly tap:
- **Dell**: `F2`
- **HP**: `F10` (or `Esc`, then `F10`)
- **Lenovo**: `F1` (or `F2`)
- **ASUS / Gigabyte / MSI / Generic**: `Del` or `F2`

### Step B: Locate Wake-on-LAN & Disable Power Blockers
On newer UEFI screens, press **`F9`** (or click the **Search** icon) and search for: `Wake`, `LAN`, `PME`, `PCI-E`, or `ErP`. On older BIOS screens, check **`Power Management`**, **`Advanced`**, or **`Integrated Peripherals`**:

| Brand | Where to Enable Wake-on-LAN | Must-Disable Blockers (Critical!) |
|---|---|---|
| **Dell** | `Power Management` → `Wake on LAN` → **`LAN Only`** | `Power Management` → `Deep Sleep Control` → **`Disabled`**<br>`Block Sleep` → **`Disabled`** |
| **HP** | `Advanced` → `Built-In Device Options` → `Wake On LAN` → **`Boot to Hard Drive`** | `Power` → `Hardware Power Management` → `S5 Maximum Power Savings` → **`Disabled`**<br>`Extended Idle Power States` → **`Disabled`** |
| **Lenovo** | `Power` → `Automatic Power On` → `Wake on LAN` → **`Primary`** or **`Automatic`** | `Power` → `Enhanced Power Saving Mode` → **`Disabled`** |
| **ASUS** | `Advanced` → `APM Configuration` → `Power On By PCI-E` → **`Enabled`** | `APM Configuration` → **`ErP Ready`** → **`Disabled`** |
| **Gigabyte** | `Power Management` → `Wake on LAN` / `Resume by PCI-E` → **`Enabled`** | **`ErP`** → **`Disabled`** |
| **MSI** | `Settings` → `Advanced` → `Wake Up Event Setup` → `Resume By PCI-E Device` → **`Enabled`** | `Power Management` → **`ErP Ready`** → **`Disabled`** |

> **Important:** If **ErP** or **Deep Sleep** is enabled, the motherboard cuts power completely to the Ethernet port when shut down, so Wake-on-LAN will not work.

Press **`F10`** → **`Yes`** to Save & Exit.

---

## 3. Enable Wake-on-LAN & Remote Control in Windows

### Option A: Automatic via NetPulse (Recommended)
1. Open NetPulse → **PC Groups & Labs** (`/groups`).
2. Click **Target Setup Script** and download `netpulse_target_setup.bat`.
3. Copy it to the target PC and **right-click → Run as administrator**.
4. The script automatically:
   - Disables Windows Fast Startup (`HiberbootEnabled = 0`, which otherwise blocks WoL on Windows 10)
   - Enables wake capability on network adapters (`powercfg -deviceenablewake`)
   - Enables `Wake on Magic Packet` / `Shutdown Wake-On-Lan` and disables
     `Energy-Efficient Ethernet`, `Green Ethernet` and `Power Saving Mode`
     (these NIC power features silently break WoL on Realtek/Intel adapters)
   - Configures WinRM / PSRemoting and Windows Firewall rules for remote browser launch and Sleep.
5. At the end it prints `powercfg -devicequery wake_armed`. **The Ethernet adapter must
   appear in that list**, otherwise WoL is still blocked by BIOS/UEFI.

### Option A2: WoL-only script (no WinRM, safe to run anywhere)
`scripts/arm_wol_target.ps1` only touches the power/NIC settings:

```powershell
powershell -ExecutionPolicy Bypass -File arm_wol_target.ps1
```

Run it **as Administrator on the PC that refuses to wake**, then shut that PC down and
send Wake-on-LAN from NetPulse. The script ends with a report that tells you whether the
Ethernet adapter is armed or whether the cause is in BIOS (ErP / Deep Sleep).

### Option B: Manual Network Adapter Check (If a PC Still Won't Wake)
1. Open **Device Manager** (`Win + X` → `Device Manager`, or run `devmgmt.msc`).
2. Expand **Network adapters** → right-click the **Ethernet (LAN)** adapter → **Properties**.
3. **Power Management** tab:
   - Check **`Allow this device to wake the computer`**
   - Check **`Only allow a magic packet to wake the computer`**
4. **Advanced** tab:
   - **`Wake on Magic Packet`** → **`Enabled`**
   - **`Shutdown Wake-On-Lan`** (if available) → **`Enabled`**
   - **`Energy-Efficient Ethernet (EEE)`** / **`Green Ethernet`** → **`Disabled`**
5. Click **OK**.

---

## 4. How to Add the New NetPulse Management User

Create a dedicated local Administrator account on each target PC so NetPulse can run remote browser launches and Sleep commands reliably across Windows 7 & Windows 10 workgroup machines.

### Option A: NetPulse Built-in Script Generator (Recommended)
1. Open NetPulse → **PC Groups & Labs** (`/groups`).
2. Click **Add User Script**.
3. Enter:
   - **Username** (e.g. `netpulse`)
   - **Password** (strong password; avoid `% ^ & | < > " '`)
   - Optionally check **Hide user from Windows login screen** so students/users don't see the management account at logon.
4. Click **Download `.bat`** (`netpulse_add_netpulse.bat`).
5. On each target PC, **right-click → Run as administrator**.
6. In NetPulse, open your **PC Group** (or individual device) and save that same username and password (encrypted at rest with Windows DPAPI).

### Option B: Manual Command Prompt (Run as Administrator)
```cmd
net user "netpulse" "YourStrongPass123!" /add /Y
net localgroup Administrators "netpulse" /add
wmic useraccount where "name='netpulse'" set PasswordExpires=FALSE
```

*(Optional — hide the account from the Windows login screen):*
```cmd
reg add "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList" /v "netpulse" /t REG_DWORD /d 0 /f
```

---

## 5. Quick Verification Checklist per PC

1. **Shut down** the PC cleanly from Windows (do not pull the power plug).
2. Check the Ethernet port LED on the back of the PC:
   - **LED lit/blinking** → WoL is ready; test waking from NetPulse (**Wake-on-LAN**).
   - **LED off** → Re-check BIOS (**ErP / Deep Sleep / S5 Power Saving** disabled) and Windows (**Fast Startup** disabled).
3. Verify the PC boots straight into Windows without pausing at **Press F1**.
4. In NetPulse **PC Groups & Labs**, test **Launch Browser** and **Sleep** to confirm the new user and WinRM work end-to-end.
