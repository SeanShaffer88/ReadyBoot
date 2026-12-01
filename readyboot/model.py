"""Plain data types shared by the probe, diagnosis, fixer and UIs."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional

SUPPORTED_PLATFORMS = ("windows", "linux")


@dataclass
class Facts:
    """Raw, read-only observations about the machine. ``None`` means unknown."""

    platform: str = "other"  # "windows" | "linux" | "other"
    is_admin: Optional[bool] = None
    firmware_mode: str = "unknown"  # "uefi" | "bios" | "unknown"
    secure_boot: Optional[bool] = None
    setup_mode: Optional[bool] = None
    pk_enrolled: Optional[bool] = None
    kek_enrolled: Optional[bool] = None
    db_enrolled: Optional[bool] = None
    dbx_enrolled: Optional[bool] = None
    windows_available_updates: Optional[int] = None
    windows_cert_status: Optional[str] = None
    notes: List[str] = field(default_factory=list)


@dataclass
class Finding:
    """One result of the diagnosis.

    severity: "pass" | "info" | "warn" | "fail"
    fix_id:   id of an automatic action in ``readyboot.fixer`` that can address
              this finding, or None when the user must act manually.
    """

    id: str
    severity: str
    title: str
    detail: str = ""
    fix_id: Optional[str] = None
    manual_steps: List[str] = field(default_factory=list)


@dataclass
class Report:
    facts: Facts
    findings: List[Finding]

    @property
    def verdict(self) -> str:
        """One of: "secure", "action_needed", "unknown", "unsupported"."""
        if self.facts.platform not in SUPPORTED_PLATFORMS:
            return "unsupported"
        if any(f.severity in ("fail", "warn") for f in self.findings):
            return "action_needed"
        if self.facts.secure_boot is None:
            return "unknown"
        return "secure"
