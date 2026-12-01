"""Read-only probes that collect Facts from the running system.

Nothing in this module changes system state.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Optional

from .model import Facts
from .runner import Runner, SystemRunner

# UEFI global variables (EFI_GLOBAL_VARIABLE) and the image security database GUID.
EFI_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_SECURITY_GUID = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"
DEFAULT_EFI_ROOT = Path("/sys/firmware/efi")

WINDOWS_PROBE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$o = [ordered]@{}
$principal = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
$o.is_admin = [bool]$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
try {
  $o.secure_boot = [bool](Confirm-SecureBootUEFI)
  $o.firmware_mode = 'uefi'
} catch {
  $msg = [string]$_.Exception.Message
  if ($msg -match 'not supported') { $o.firmware_mode = 'bios' } else { $o.firmware_mode = 'unknown' }
  $o.error = $msg
}
foreach ($n in 'PK', 'KEK', 'db', 'dbx', 'SetupMode') {
  try {
    $v = Get-SecureBootUEFI -Name $n
    $o[$n] = @($v.Bytes).Count
    if ($n -eq 'SetupMode') { $o.setup_mode_byte = [int]@($v.Bytes)[0] }
  } catch { $o[$n] = $null }
}
$sb = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot'
$o.available_updates = (Get-ItemProperty -Path $sb -Name AvailableUpdates -ErrorAction SilentlyContinue).AvailableUpdates
$o.cert_status = (Get-ItemProperty -Path "$sb\Servicing" -Name UEFICA2023Status -ErrorAction SilentlyContinue).UEFICA2023Status
$o | ConvertTo-Json -Compress
"""


def _read_efivar_payload(efivars: Path, name: str, guid: str) -> Optional[bytes]:
    """Return the variable's data (attributes stripped), or None if unreadable/absent."""
    try:
        raw = (efivars / f"{name}-{guid}").read_bytes()
    except OSError:
        return None
    return raw[4:]  # first 4 bytes are the EFI attribute field


def _enrolled(efivars: Path, name: str, guid: str) -> Optional[bool]:
    payload = _read_efivar_payload(efivars, name, guid)
    if payload is None:
        return None
    return len(payload) > 0


def _is_root() -> Optional[bool]:
    geteuid = getattr(os, "geteuid", None)
    return geteuid() == 0 if geteuid else None


def probe_linux(efi_root: Path = DEFAULT_EFI_ROOT) -> Facts:
    facts = Facts(platform="linux", is_admin=_is_root())
    if not efi_root.is_dir():
        facts.firmware_mode = "bios"
        return facts

    facts.firmware_mode = "uefi"
    efivars = efi_root / "efivars"

    sb = _read_efivar_payload(efivars, "SecureBoot", EFI_GLOBAL_GUID)
    if sb:
        facts.secure_boot = sb[0] == 1
    sm = _read_efivar_payload(efivars, "SetupMode", EFI_GLOBAL_GUID)
    if sm:
        facts.setup_mode = sm[0] == 1

    facts.pk_enrolled = _enrolled(efivars, "PK", EFI_GLOBAL_GUID)
    facts.kek_enrolled = _enrolled(efivars, "KEK", EFI_GLOBAL_GUID)
    facts.db_enrolled = _enrolled(efivars, "db", EFI_SECURITY_GUID)
    facts.dbx_enrolled = _enrolled(efivars, "dbx", EFI_SECURITY_GUID)
    if facts.secure_boot is None:
        facts.notes.append("SecureBoot variable not readable; efivarfs may not be mounted.")
    return facts


def _parse_windows_json(out: str, facts: Facts) -> None:
    data = json.loads(out)
    facts.is_admin = data.get("is_admin")
    facts.firmware_mode = data.get("firmware_mode", "unknown")
    facts.secure_boot = data.get("secure_boot")
    if data.get("setup_mode_byte") is not None:
        facts.setup_mode = data["setup_mode_byte"] == 1
    for key, attr in (("PK", "pk_enrolled"), ("KEK", "kek_enrolled"),
                      ("db", "db_enrolled"), ("dbx", "dbx_enrolled")):
        count = data.get(key)
        setattr(facts, attr, None if count is None else count > 0)
    facts.windows_available_updates = data.get("available_updates")
    facts.windows_cert_status = data.get("cert_status")
    if data.get("error") and facts.firmware_mode != "bios":
        facts.notes.append(f"Secure Boot query error: {data['error']}")


def probe_windows(runner: Runner) -> Facts:
    facts = Facts(platform="windows")
    result = runner.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", WINDOWS_PROBE_SCRIPT],
        timeout=120,
    )
    if result.returncode != 0 or not result.stdout.strip():
        facts.notes.append(f"Windows probe failed (exit {result.returncode}): {result.stderr.strip()}")
        return facts
    try:
        _parse_windows_json(result.stdout, facts)
    except (ValueError, TypeError) as exc:
        facts.notes.append(f"Could not parse Windows probe output: {exc}")
    return facts


def probe_current(runner: Optional[Runner] = None) -> Facts:
    """Probe the machine this process is running on."""
    if sys.platform.startswith("win"):
        return probe_windows(runner or SystemRunner())
    if sys.platform.startswith("linux"):
        return probe_linux()
    return Facts(platform="other")
