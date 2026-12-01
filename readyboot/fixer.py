"""Safe, allowlisted automatic fixes.

ReadyBoot deliberately does NOT:
  * write Platform Key / KEK / db / dbx variables,
  * switch Secure Boot on or off directly (firmware-only setting),
  * repartition disks or change boot mode.

Every fix is a fixed, hard-coded argv list. Nothing is built from user input and no shell is used.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from .model import Facts, Report
from .runner import CommandResult, Runner

Command = List[str]


@dataclass(frozen=True)
class Action:
    id: str
    title: str
    description: str
    platforms: tuple
    requires_admin: bool
    reboots_machine: bool
    commands: Callable[[str], List[Command]]  # takes platform name
    needs_reboot_after: bool = False


def _windows_cert_commands(_platform: str) -> List[Command]:
    return [
        # Documented Microsoft trigger for the 2023 certificate update (0x5944 = combined step 1).
        ["reg", "add", r"HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot",
         "/v", "AvailableUpdates", "/t", "REG_DWORD", "/d", "0x5944", "/f"],
        ["schtasks", "/Run", "/TN", r"\Microsoft\Windows\PI\Secure-Boot-Update"],
    ]


def _reboot_to_firmware_commands(platform: str) -> List[Command]:
    if platform == "windows":
        return [["shutdown", "/r", "/fw", "/t", "0"]]
    return [["systemctl", "reboot", "--firmware-setup"]]


ACTIONS: Dict[str, Action] = {
    "windows_cert_update": Action(
        id="windows_cert_update",
        title="Install the 2023 Secure Boot certificates",
        description="Sets the Windows AvailableUpdates trigger and starts Microsoft's "
                    "Secure-Boot-Update task. Changes are applied by Windows over the next reboots.",
        platforms=("windows",),
        requires_admin=True,
        reboots_machine=False,
        commands=_windows_cert_commands,
        needs_reboot_after=True,
    ),
    "reboot_to_firmware": Action(
        id="reboot_to_firmware",
        title="Restart into firmware setup",
        description="Reboots the PC into UEFI firmware settings so Secure Boot can be enabled. "
                    "Unsaved work in other programs will be lost.",
        platforms=("windows", "linux"),
        requires_admin=True,
        reboots_machine=True,
        commands=_reboot_to_firmware_commands,
    ),
}


@dataclass
class PlannedStep:
    action: Action
    commands: List[Command]
    skipped_reason: Optional[str] = None


@dataclass
class StepResult:
    action_id: str
    status: str  # "planned" | "skipped" | "ok" | "failed"
    message: str = ""
    results: List[CommandResult] = field(default_factory=list)


def plan_fixes(report: Report) -> List[PlannedStep]:
    """Return the automatic fixes that address the report's warnings and failures."""
    platform = report.facts.platform
    seen: List[str] = []
    steps: List[PlannedStep] = []
    for finding in report.findings:
        if finding.fix_id is None or finding.severity not in ("fail", "warn"):
            continue
        if finding.fix_id in seen:
            continue
        seen.append(finding.fix_id)
        action = ACTIONS.get(finding.fix_id)
        if action is None or platform not in action.platforms:
            continue
        steps.append(PlannedStep(action, action.commands(platform)))
    # Reboot-to-firmware always goes last so other changes are staged first.
    steps.sort(key=lambda s: s.action.reboots_machine)
    return steps


def apply_fixes(steps: List[PlannedStep], facts: Facts, runner: Optional[Runner],
                dry_run: bool = True, allow_reboot: bool = False) -> List[StepResult]:
    """Execute planned steps. Dry-run never calls the runner."""
    results: List[StepResult] = []
    if not dry_run and facts.is_admin is not True:
        return [StepResult(s.action.id, "skipped", "Requires administrator / root rights.")
                for s in steps]

    for step in steps:
        action = step.action
        if dry_run:
            results.append(StepResult(action.id, "planned",
                                      "; ".join(" ".join(c) for c in step.commands)))
            continue
        if action.reboots_machine and not allow_reboot:
            results.append(StepResult(action.id, "skipped",
                                      "Restart not confirmed; run again with reboot permission."))
            continue

        command_results: List[CommandResult] = []
        failed = False
        for argv in step.commands:
            cr = runner.run(argv, timeout=120)  # type: ignore[union-attr]
            command_results.append(cr)
            if cr.returncode != 0:
                failed = True
                break
        if failed:
            last = command_results[-1]
            msg = (last.stderr or last.stdout or "command failed").strip()
            results.append(StepResult(action.id, "failed", msg, command_results))
            break  # do not continue after a failure
        note = "Restart the PC to finish." if action.needs_reboot_after else "Done."
        results.append(StepResult(action.id, "ok", note, command_results))
    return results
