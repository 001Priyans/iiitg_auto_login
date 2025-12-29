#!/usr/bin/env python3
"""
IIITG Auto Firewall Auth - Windows Version (Python)

This script provides the same core functionality as the Rust version:
  - Secure credential storage (XOR-based obfuscation)
  - Automatic authentication when connected to a Wi-Fi network
  - Multiple account support with primary account selection
  - Daemon mode and interactive account management
  - AUTO-START ON WINDOWS BOOT via Task Scheduler

Usage:
  python iiitg_auth_windows.py --manage    # Add/remove/manage accounts
  python iiitg_auth_windows.py             # Run in daemon mode
  python iiitg_auth_windows.py --install   # Install auto-start on boot
  python iiitg_auth_windows.py --uninstall # Remove auto-start

NO EXTERNAL DEPENDENCIES REQUIRED - uses only Python standard library!
"""

import os
import sys
import json
import time
import subprocess
import argparse
import getpass
import base64
import hashlib
import ssl
import urllib.request
import urllib.parse
import urllib.error
from pathlib import Path
from datetime import datetime

# Create SSL context that doesn't verify certificates (for captive portals)
SSL_CONTEXT = ssl.create_default_context()
SSL_CONTEXT.check_hostname = False
SSL_CONTEXT.verify_mode = ssl.CERT_NONE


# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

CONFIG_DIR = Path(os.environ.get('APPDATA', Path.home())) / 'iiitg-auth'
CREDENTIALS_FILE = CONFIG_DIR / 'credentials.json'

# Static key for obfuscation
STATIC_KEY = b"IIITG-AUTH-CLIENT-STATIC-KEY-32BYTE!"

# Logging and auth refresh
LOG_FILE = CONFIG_DIR / 'iiitg_auth.log'
# Re-authenticate every 10 minutes when connected to refresh session
AUTH_REFRESH_INTERVAL = 600

def log(msg: str):
    ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with open(LOG_FILE, 'a', encoding='utf-8') as f:
            f.write(f"[{ts}] {msg}\n")
    except Exception:
        # best-effort logging; ignore failures
        pass


# ─────────────────────────────────────────────────────────────────────────────
# Encryption helpers (XOR-based obfuscation - simple but effective)
# ─────────────────────────────────────────────────────────────────────────────

def xor_encrypt(data: bytes, key: bytes) -> bytes:
    """XOR encrypt/decrypt data with key."""
    key_len = len(key)
    return bytes([data[i] ^ key[i % key_len] for i in range(len(data))])


def encrypt_password(password: str) -> str:
    """Encrypt password using XOR and base64."""
    encrypted = xor_encrypt(password.encode('utf-8'), STATIC_KEY)
    return base64.b64encode(encrypted).decode('ascii')


def decrypt_password(encrypted: str) -> str:
    """Decrypt password."""
    decoded = base64.b64decode(encrypted.encode('ascii'))
    decrypted = xor_encrypt(decoded, STATIC_KEY)
    return decrypted.decode('utf-8')


# ─────────────────────────────────────────────────────────────────────────────
# Wi-Fi detection (Windows)
# ─────────────────────────────────────────────────────────────────────────────

def get_current_wifi():
    """
    Get current Wi-Fi connection status using netsh.
    Returns (is_connected, ssid_name).
    """
    try:
        result = subprocess.run(
            ['netsh', 'wlan', 'show', 'interfaces'],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0
        )
        
        if result.returncode != 0:
            return False, ""
        
        output = result.stdout
        state_connected = False
        ssid = ""
        
        for line in output.split('\n'):
            line = line.strip()
            
            # Check for "State : connected"
            if line.lower().startswith('state'):
                parts = line.split(':', 1)
                if len(parts) == 2 and 'connected' in parts[1].lower():
                    state_connected = True
            
            # Check for "SSID : NetworkName" (but not BSSID)
            if line.upper().startswith('SSID') and not line.upper().startswith('BSSID'):
                parts = line.split(':', 1)
                if len(parts) == 2:
                    ssid = parts[1].strip()
        
        return state_connected, ssid
        
    except Exception as e:
        print(f"[ERROR] Failed to check Wi-Fi status: {e}")
        return False, ""


# ─────────────────────────────────────────────────────────────────────────────
# Authentication (using urllib - no external dependencies)
# ─────────────────────────────────────────────────────────────────────────────

def authenticate(username: str, password: str):
    """
    Authenticate with IIITG firewall.
    Returns (success, message).
    """
    timestamp = int(time.time() * 1000)
    
    url = "https://secure.iiitg.ac.in:8090/login.xml"
    
    headers = {
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
        "Connection": "keep-alive",
        "Content-Type": "application/x-www-form-urlencoded",
        "Origin": "https://secure.iiitg.ac.in:8090",
        "Referer": "https://secure.iiitg.ac.in:8090/",
        "Sec-Fetch-Dest": "empty",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Site": "same-origin",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "sec-ch-ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "sec-ch-ua-mobile": "?0",
        "sec-ch-ua-platform": '"Windows"',
    }
    
    data = {
        "mode": "191",
        "username": username,
        "password": password,
        "a": str(timestamp),
        "producttype": "0",
    }
    
    try:
        # Encode form data
        encoded_data = urllib.parse.urlencode(data).encode('utf-8')
        
        # Create request
        req = urllib.request.Request(url, data=encoded_data, headers=headers, method='POST')
        
        # Send request with SSL context that ignores certificate errors
        with urllib.request.urlopen(req, context=SSL_CONTEXT, timeout=15) as response:
            response_text = response.read().decode('utf-8')
            
            if "signed in" in response_text.lower():
                return True, f"Successfully signed in as {username}"
            else:
                return False, f"Authentication failed for {username}"
            
    except urllib.error.HTTPError as e:
        return False, f"HTTP error: {e.code}"
    except urllib.error.URLError as e:
        return False, f"Connection error: {e.reason}"
    except TimeoutError:
        return False, "Connection timeout"
    except Exception as e:
        return False, f"Error: {e}"


# ─────────────────────────────────────────────────────────────────────────────
# Account management
# ─────────────────────────────────────────────────────────────────────────────

def load_accounts():
    """Load accounts from credentials file."""
    if not CREDENTIALS_FILE.exists():
        return {"accounts": [], "primary_index": 0}
    
    try:
        with open(CREDENTIALS_FILE, 'r') as f:
            data = json.load(f)
            
        # Handle old single-credential format
        if "username" in data and "accounts" not in data:
            return {
                "accounts": [data],
                "primary_index": 0
            }
        
        return data
    except Exception as e:
        print(f"[ERROR] Failed to load accounts: {e}")
        return {"accounts": [], "primary_index": 0}


def save_accounts(data):
    """Save accounts to credentials file."""
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    with open(CREDENTIALS_FILE, 'w') as f:
        json.dump(data, f, indent=2)


def add_account():
    """Interactively add a new account."""
    print("\nPlease enter your IIITG credentials:")
    
    username = input("IIITG Username: ").strip()
    if not username:
        print("[ERROR] Username cannot be empty.")
        return
    
    password = getpass.getpass("IIITG Password: ")
    if not password:
        print("[ERROR] Password cannot be empty.")
        return
    
    encrypted = encrypt_password(password)
    
    data = load_accounts()
    data["accounts"].append({
        "username": username,
        "encrypted_password": encrypted
    })
    data["primary_index"] = len(data["accounts"]) - 1
    
    save_accounts(data)
    print(f"\n[SUCCESS] Account '{username}' added successfully!")


def manage_accounts():
    """Interactive account management menu."""
    data = load_accounts()
    
    if not data["accounts"]:
        print("\nNo accounts found. Let's add one!")
        add_account()
        return
    
    while True:
        data = load_accounts()
        
        print("\n" + "=" * 50)
        print("IIITG Auth - Account Management")
        print("=" * 50)
        print("\nCurrent accounts:")
        
        for i, acc in enumerate(data["accounts"]):
            primary = " (primary)" if i == data["primary_index"] else ""
            print(f"  {i + 1}. {acc['username']}{primary}")
        
        print("\nOptions:")
        print("  1. Add new account")
        print("  2. Set primary account")
        print("  3. Remove account")
        print("  4. Test authentication")
        print("  5. Exit")
        
        choice = input("\nSelect option [1-5]: ").strip()
        
        if choice == "1":
            add_account()
            
        elif choice == "2":
            if len(data["accounts"]) < 2:
                print("[INFO] Only one account exists.")
                continue
            
            print("\nSelect primary account:")
            for i, acc in enumerate(data["accounts"]):
                print(f"  {i + 1}. {acc['username']}")
            
            try:
                idx = int(input("Enter number: ").strip()) - 1
                if 0 <= idx < len(data["accounts"]):
                    data["primary_index"] = idx
                    save_accounts(data)
                    print(f"[SUCCESS] Primary account set to: {data['accounts'][idx]['username']}")
                else:
                    print("[ERROR] Invalid selection.")
            except ValueError:
                print("[ERROR] Please enter a number.")
                
        elif choice == "3":
            if not data["accounts"]:
                print("[INFO] No accounts to remove.")
                continue
            
            print("\nSelect account to remove:")
            for i, acc in enumerate(data["accounts"]):
                print(f"  {i + 1}. {acc['username']}")
            
            try:
                idx = int(input("Enter number: ").strip()) - 1
                if 0 <= idx < len(data["accounts"]):
                    removed = data["accounts"].pop(idx)
                    
                    # Adjust primary index
                    if not data["accounts"]:
                        data["primary_index"] = 0
                    elif idx == data["primary_index"]:
                        data["primary_index"] = 0
                    elif idx < data["primary_index"]:
                        data["primary_index"] -= 1
                    
                    save_accounts(data)
                    print(f"[SUCCESS] Removed account: {removed['username']}")
                else:
                    print("[ERROR] Invalid selection.")
            except ValueError:
                print("[ERROR] Please enter a number.")
                
        elif choice == "4":
            if not data["accounts"]:
                print("[INFO] No accounts to test.")
                continue
            
            acc = data["accounts"][data["primary_index"]]
            password = decrypt_password(acc["encrypted_password"])
            print(f"\n[INFO] Testing authentication for: {acc['username']}")
            
            success, msg = authenticate(acc["username"], password)
            if success:
                print(f"[SUCCESS] {msg}")
            else:
                print(f"[FAILED] {msg}")
                
        elif choice == "5":
            print("\nGoodbye!")
            break
        else:
            print("[ERROR] Invalid option. Please select 1-5.")


# ─────────────────────────────────────────────────────────────────────────────
# Daemon mode
# ─────────────────────────────────────────────────────────────────────────────

def run_daemon():
    """Run in daemon mode - monitor Wi-Fi and auto-authenticate."""
    print("=" * 50)
    print("IIITG Auth Client - Daemon Mode (Windows)")
    print("=" * 50)
    print("Press Ctrl+C to stop.\n")
    
    data = load_accounts()
    
    if not data["accounts"]:
        print("[ERROR] No accounts found. Run with --manage to add accounts first.")
        return
    
    print(f"[INFO] Loaded {len(data['accounts'])} account(s)")
    print(f"[INFO] Primary account: {data['accounts'][data['primary_index']]['username']}")
    print(f"[INFO] Monitoring Wi-Fi connection...\n")
    
    last_ssid = None
    last_connected = False
    last_auth_time = 0

    # Initial authentication attempt
    is_connected, ssid = get_current_wifi()
    if is_connected and ssid:
        print(f"[INFO] Currently connected to: {ssid}")
        log(f"Detected connection at start: {ssid}")
        attempt_authentication(data)
        last_ssid = ssid
        last_connected = True
        last_auth_time = int(time.time())

    while True:
        try:
            time.sleep(5)

            is_connected, ssid = get_current_wifi()
            now = int(time.time())

            if is_connected and ssid:
                # If we just connected or SSID changed, authenticate
                if (not last_connected) or (last_ssid != ssid):
                    if last_ssid:
                        print(f"[INFO] Network changed: {last_ssid} -> {ssid}")
                        log(f"Network changed: {last_ssid} -> {ssid}")
                    else:
                        print(f"[INFO] Connected to: {ssid}")
                        log(f"Connected to: {ssid}")

                    attempt_authentication(data)
                    last_auth_time = now
                    last_connected = True
                    last_ssid = ssid
                else:
                    # already connected to same SSID — periodically refresh auth
                    if now - last_auth_time > AUTH_REFRESH_INTERVAL:
                        log(f"Refreshing authentication for SSID: {ssid}")
                        attempt_authentication(data)
                        last_auth_time = now
            else:
                if last_connected:
                    print(f"[INFO] Disconnected from: {last_ssid}")
                    log(f"Disconnected from: {last_ssid}")
                last_ssid = None
                last_connected = False

        except KeyboardInterrupt:
            print("\n[INFO] Stopping daemon...")
            break
        except Exception as e:
            log(f"Daemon loop error: {e}")
            print(f"[ERROR] {e}")
            time.sleep(5)


def attempt_authentication(data):
    """Attempt authentication with all accounts, starting with primary."""
    accounts = data["accounts"]
    primary_idx = data["primary_index"]
    
    # Build order: primary first, then others
    order = [primary_idx] + [i for i in range(len(accounts)) if i != primary_idx]
    
    for idx in order:
        acc = accounts[idx]
        username = acc["username"]
        
        try:
            password = decrypt_password(acc["encrypted_password"])
        except Exception as e:
            print(f"[ERROR] Failed to decrypt password for {username}: {e}")
            continue
        
        log(f"Attempting authentication for: {username}")
        print(f"[INFO] Attempting authentication for: {username}")
        success, msg = authenticate(username, password)

        if success:
            log(f"Authentication success: {username}")
            print(f"[SUCCESS] {msg}")
            show_notification("IIITG Network", f"Signed in as {username}")
            return True
        else:
            log(f"Authentication failed for {username}: {msg}")
            print(f"[FAILED] {msg}")
    
    print("[WARNING] All accounts failed authentication.")
    show_notification("IIITG Network", "Authentication failed with all accounts.")
    return False


def show_notification(title, message):
    """Show a Windows notification (if possible)."""
    try:
        # Try using PowerShell for toast notification
        ps_script = f'''
        Add-Type -AssemblyName System.Windows.Forms
        $notification = New-Object System.Windows.Forms.NotifyIcon
        $notification.Icon = [System.Drawing.SystemIcons]::Information
        $notification.BalloonTipTitle = "{title}"
        $notification.BalloonTipText = "{message}"
        $notification.Visible = $true
        $notification.ShowBalloonTip(5000)
        Start-Sleep -Milliseconds 5100
        $notification.Dispose()
        '''
        subprocess.run(
            ['powershell', '-WindowStyle', 'Hidden', '-Command', ps_script],
            capture_output=True,
            timeout=10,
            creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0
        )
    except Exception:
        # Fallback: just print to console (already done)
        pass


# ─────────────────────────────────────────────────────────────────────────────
# Auto-start installation (Windows Task Scheduler)
# ─────────────────────────────────────────────────────────────────────────────

TASK_NAME = "IIITGAutoAuth"

def get_script_path():
    """Get the absolute path to this script."""
    return os.path.abspath(__file__)


def get_python_path():
    """Get the path to the Python executable."""
    return sys.executable


def install_autostart():
    """Install the script to run automatically on Windows startup using Task Scheduler."""
    script_path = get_script_path()
    python_path = get_python_path()
    
    # Copy script to a permanent location in AppData
    install_dir = CONFIG_DIR / 'bin'
    install_dir.mkdir(parents=True, exist_ok=True)
    installed_script = install_dir / 'iiitg_auth_windows.py'
    
    # Copy current script to install location
    import shutil
    shutil.copy2(script_path, installed_script)
    
    print(f"[INFO] Installing IIITG Auth to run on Windows startup...")
    print(f"[INFO] Script location: {installed_script}")
    
    # Create a VBS wrapper to run Python script hidden (no console window)
    vbs_script = install_dir / 'iiitg_auth_launcher.vbs'
    vbs_content = f'''Set WshShell = CreateObject("WScript.Shell")
WshShell.Run """{python_path}"" ""{installed_script}""", 0, False
'''
    with open(vbs_script, 'w') as f:
        f.write(vbs_content)
    
    # Create Task Scheduler task using schtasks command
    # This runs at user logon with highest privileges
    task_xml = f'''<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>IIITG Auto Firewall Authentication - Automatically authenticates to IIITG network on Wi-Fi connection</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
    <RestartOnFailure>
      <Interval>PT1M</Interval>
      <Count>3</Count>
    </RestartOnFailure>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>wscript.exe</Command>
      <Arguments>"{vbs_script}"</Arguments>
    </Exec>
  </Actions>
</Task>'''
    
    # Save task XML to temp file
    task_xml_path = install_dir / 'task.xml'
    with open(task_xml_path, 'w', encoding='utf-16') as f:
        f.write(task_xml)
    
    # Delete existing task if present
    subprocess.run(
        ['schtasks', '/Delete', '/TN', TASK_NAME, '/F'],
        capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0
    )
    
    # Create new task
    result = subprocess.run(
        ['schtasks', '/Create', '/TN', TASK_NAME, '/XML', str(task_xml_path)],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0
    )
    
    if result.returncode == 0:
        print(f"\n[SUCCESS] Auto-start installed successfully!")
        print(f"[INFO] Task name: {TASK_NAME}")
        print(f"[INFO] The script will now run automatically when you log in to Windows.")
        print(f"\n[TIP] To start the service now without rebooting, run:")
        print(f"      schtasks /Run /TN {TASK_NAME}")
        print(f"\n[TIP] To remove auto-start later, run:")
        print(f"      python iiitg_auth_windows.py --uninstall")
    else:
        print(f"[ERROR] Failed to create scheduled task:")
        print(result.stderr)
        print("\n[TIP] Try running this command as Administrator.")


def uninstall_autostart():
    """Remove the auto-start task from Windows Task Scheduler."""
    print(f"[INFO] Removing IIITG Auth from Windows startup...")
    
    # Delete the scheduled task
    result = subprocess.run(
        ['schtasks', '/Delete', '/TN', TASK_NAME, '/F'],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0
    )
    
    if result.returncode == 0:
        print(f"[SUCCESS] Auto-start removed successfully!")
    else:
        if "cannot find" in result.stderr.lower() or "does not exist" in result.stderr.lower():
            print(f"[INFO] No auto-start task found (already removed or never installed).")
        else:
            print(f"[ERROR] Failed to remove scheduled task:")
            print(result.stderr)
    
    # Clean up installed files
    install_dir = CONFIG_DIR / 'bin'
    if install_dir.exists():
        import shutil
        try:
            shutil.rmtree(install_dir)
            print(f"[INFO] Cleaned up installation files.")
        except Exception as e:
            print(f"[WARNING] Could not clean up {install_dir}: {e}")


def check_autostart_status():
    """Check if auto-start is currently installed."""
    result = subprocess.run(
        ['schtasks', '/Query', '/TN', TASK_NAME],
        capture_output=True,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW if sys.platform == 'win32' else 0
    )
    return result.returncode == 0


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="IIITG Auto Firewall Authentication Client (Windows)"
    )
    parser.add_argument(
        "--manage", "-m",
        action="store_true",
        help="Open account management interface"
    )
    parser.add_argument(
        "--once", "-o",
        action="store_true",
        help="Authenticate once and exit (don't run as daemon)"
    )
    parser.add_argument(
        "--install", "-i",
        action="store_true",
        help="Install auto-start on Windows boot"
    )
    parser.add_argument(
        "--uninstall", "-u",
        action="store_true",
        help="Remove auto-start from Windows boot"
    )
    parser.add_argument(
        "--status", "-s",
        action="store_true",
        help="Check auto-start installation status"
    )
    
    args = parser.parse_args()
    
    if args.install:
        install_autostart()
    elif args.uninstall:
        uninstall_autostart()
    elif args.status:
        if check_autostart_status():
            print("[INFO] Auto-start is INSTALLED and active.")
        else:
            print("[INFO] Auto-start is NOT installed.")
    elif args.manage:
        manage_accounts()
    elif args.once:
        data = load_accounts()
        if data["accounts"]:
            attempt_authentication(data)
        else:
            print("[ERROR] No accounts found. Run with --manage to add accounts.")
    else:
        run_daemon()


if __name__ == "__main__":
    main()
