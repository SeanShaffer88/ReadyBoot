"""Turn raw Facts into human-readable Findings. Pure logic, no I/O."""

from __future__ import annotations

from .model import Facts, Finding, Report

WINDOWS_CERT_NOTE = ("Secure Boot certificates from 2011 expire in 2026. Microsoft's schedule: "
                         "KEK CA 2011 on June 24, 2026, UEFI CA 2011 on June 27, 2026, and "
                         "Windows Production PCA 2011 on October 19, 2026.")


def diagnose(facts: Facts) -> Report:
    findings: list[Finding] = []

    if facts.platform not in ("windows", "linux"):
        findings.append(Finding(
            "platform", "info", "Operating system not supported",
            "ReadyBoot checks Secure Boot on Windows and Linux only.",
        ))
        return Report(facts, findings)

    if facts.is_admin is False:
        findings.append(Finding(
            "admin", "info", "Not running as administrator / root",
            "Checks still work, but fixes need elevated rights. Re-run as administrator (Windows) "
            "or with sudo (Linux) to apply them.",
        ))

    if facts.firmware_mode == "bios":
        findings.append(Finding(
            "firmware-mode", "fail", "Computer is booted in legacy BIOS mode",
            "Secure Boot only exists under UEFI firmware, so it cannot be enabled in this mode.",
            manual_steps=[
                "Restart into firmware setup and set Boot Mode (or UEFI/Legacy boot) to UEFI.",
                "Changing to UEFI needs a GPT-partitioned system disk. Back up first; converting "
                "an MBR disk can make it unbootable. Use Microsoft MBR2GPT (Windows) or your "
                "distribution's tools.",
            ],
        ))
        return Report(facts, findings)

    if facts.firmware_mode == "unknown":
        findings.append(Finding(
            "firmware-mode-unknown", "warn", "Could not determine firmware mode",
            "The firmware interface could not be queried. Results may be incomplete.",
        ))

    if facts.secure_boot is None:
        findings.append(Finding(
            "secure-boot-unknown", "info", "Secure Boot state could not be read",
            "; ".join(facts.notes) or "No information returned by the system.",
        ))
    elif facts.setup_mode is True:
        findings.append(Finding(
            "setup-mode", "fail", "Firmware is in Setup Mode (no Platform Key enrolled)",
            "Secure Boot cannot be enforced until a Platform Key is enrolled. ReadyBoot does not "
            "write firmware keys because a wrong change can prevent the PC from booting.",
            manual_steps=[
                "Restart into firmware setup and use the Secure Boot option to restore the "
                "factory keys (often labelled 'Restore factory keys' or 'Install default "
                "Secure Boot keys').",
                "Then re-run ReadyBoot to confirm Secure Boot is enabled.",
            ],
        ))
    elif facts.secure_boot is False:
        findings.append(Finding(
            "secure-boot-disabled", "fail", "Secure Boot is turned off",
            "Secure Boot is supported but disabled in firmware.",
            fix_id="reboot_to_firmware",
            manual_steps=[
                "Restart into firmware setup (ReadyBoot can do this for you).",
                "Open the Security or Boot page and set Secure Boot to Enabled.",
                "Save and exit.",
            ],
        ))

    for attr, label in (("pk_enrolled", "Platform Key (PK)"),
                        ("kek_enrolled", "Key Exchange Key (KEK)"),
                        ("db_enrolled", "Signature database (db)")):
        if getattr(facts, attr) is False and facts.setup_mode is not True:
            findings.append(Finding(
                f"missing-{attr}", "fail", f"{label} is missing",
                "Secure Boot keys are incomplete, so the firmware cannot verify boot software.",
                manual_steps=["Restore the factory Secure Boot keys from firmware setup, or "
                              "reinstall the OEM keys with your vendor's tools."],
            ))
    if facts.dbx_enrolled is False and facts.setup_mode is not True:
        findings.append(Finding(
            "missing-dbx", "warn", "Revocation list (dbx) is empty",
            "Known-vulnerable boot software is not blocked. Update firmware or the OS "
            "revocation list.",
            manual_steps=["Install the latest BIOS/UEFI update from your PC vendor and the "
                          "latest Windows or Linux security updates."],
        ))

    if facts.platform == "windows":
        if facts.windows_cert_status == "Updated":
            findings.append(Finding(
                "windows-cert-updated", "pass", "2023 Secure Boot certificates are installed",
                WINDOWS_CERT_NOTE,
            ))
        elif facts.windows_available_updates not in (None, 0):
            findings.append(Finding(
                "windows-cert-pending", "warn",
                "2023 Secure Boot certificate update is pending",
                WINDOWS_CERT_NOTE + " Installing it now keeps the PC receiving Secure Boot "
                "security updates. Back up BitLocker recovery keys before continuing.",
                fix_id="windows_cert_update",
                manual_steps=["Restart the PC two or more times so the update finishes.",
                              "Confirm Windows Event ID 1808 appears in the System log."],
            ))

    if not any(f.severity in ("fail", "warn") for f in findings) and facts.secure_boot is True:
        findings.append(Finding(
            "secure-boot-ok", "pass", "Secure Boot is correctly configured",
            "UEFI mode is active, Secure Boot is enabled, and the required keys are present.",
        ))

    return Report(facts, findings)
