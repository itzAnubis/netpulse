# Security Policy

NetPulse IP is an operations console for a **trusted LAN**. It is not hardened for exposure to the
public internet — if you deploy it that way, that is outside the intended threat model.

## Reporting a vulnerability

Open a private security advisory on GitHub
(https://github.com/itzAnubis/netpulse/security/advisories/new) or contact the maintainer directly at
the address on the GitHub profile (https://github.com/itzAnubis).

Please include the version/commit, the affected endpoint or module, and a reproduction if possible.
You can expect an acknowledgement within a few days.

## Scope worth testing

- Authentication and session handling (`backend/auth.py`, `/api/auth/*`)
- DPAPI credential storage and reveal endpoints (`backend/crypto.py`, `/api/devices/{mac}/reveal-password`)
- Authorization boundaries between `admin` and `viewer` roles
- PowerShell command construction for firewall rules and remote actions
  (`backend/access_control.py`, `backend/remote_actions.py`)
- Path handling for uploads, restores and exports
