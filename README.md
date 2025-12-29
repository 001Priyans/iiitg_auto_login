IIITG Auto Firewall Auth (Windows)
=================================

Tiny Windows-only Python client to automatically authenticate to IIITG's captive-portal firewall.

Usage
-----
- Manage accounts: `python iiitg_auth_windows.py --manage`
- Run daemon (monitor & auto-auth): `python iiitg_auth_windows.py`
- Authenticate once: `python iiitg_auth_windows.py --once`
- Install auto-start: `python iiitg_auth_windows.py --install`
- Uninstall auto-start: `python iiitg_auth_windows.py --uninstall`
- Check install status: `python iiitg_auth_windows.py --status`

- See all CLI options: `python iiitg_auth_windows.py --help` (or `-h`)

Notes
-----
- Credentials are stored under `%APPDATA%\\iiitg-auth\\credentials.json` (or `~/.iiitg-auth` fallback).
- Passwords are XOR-obfuscated (simple obfuscation, not strong encryption).
- This script uses Windows-specific tools: `netsh`, `schtasks`, and PowerShell — run on Windows only.
- No external Python dependencies; requires Python 3.x.

Security & Permissions
----------------------
- Installing auto-start may require elevated (Administrator) privileges.
- Treat the credentials file as sensitive.

Files
-----
- `iiitg_auth_windows.py`: main script