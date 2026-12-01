import unittest

from readyboot.diagnose import diagnose
from readyboot.fixer import apply_fixes, plan_fixes
from readyboot.model import Facts
from readyboot.runner import CommandResult


class RecordingRunner:
    def __init__(self, returncodes=None):
        self.calls = []
        self.returncodes = list(returncodes or [])

    def run(self, argv, timeout=120):
        self.calls.append(list(argv))
        rc = self.returncodes.pop(0) if self.returncodes else 0
        return CommandResult(rc, "", "")


def windows_pending(is_admin=True):
    return Facts(platform="windows", is_admin=is_admin, firmware_mode="uefi", secure_boot=True,
                 setup_mode=False, pk_enrolled=True, kek_enrolled=True, db_enrolled=True,
                 dbx_enrolled=True, windows_available_updates=0x5944,
                 windows_cert_status="NotStarted")


def linux_secure_boot_off(is_admin=True):
    return Facts(platform="linux", is_admin=is_admin, firmware_mode="uefi", secure_boot=False,
                 setup_mode=False, pk_enrolled=True, kek_enrolled=True, db_enrolled=True,
                 dbx_enrolled=True)


class PlanTests(unittest.TestCase):
    def test_windows_plan_uses_documented_trigger(self):
        steps = plan_fixes(diagnose(windows_pending()))
        self.assertEqual([s.action.id for s in steps], ["windows_cert_update"])
        self.assertEqual(steps[0].commands[0][-3:], ["/d", "0x5944", "/f"])
        self.assertEqual(steps[0].commands[1][-1], r"\Microsoft\Windows\PI\Secure-Boot-Update")

    def test_linux_disabled_plans_reboot_to_firmware_last(self):
        steps = plan_fixes(diagnose(linux_secure_boot_off()))
        self.assertEqual([s.action.id for s in steps], ["reboot_to_firmware"])
        self.assertEqual(steps[0].commands, [["systemctl", "reboot", "--firmware-setup"]])

    def test_no_plan_when_secure(self):
        facts = linux_secure_boot_off()
        facts.secure_boot = True
        self.assertEqual(plan_fixes(diagnose(facts)), [])

    def test_setup_mode_has_no_automatic_fix(self):
        facts = linux_secure_boot_off()
        facts.setup_mode = True
        facts.pk_enrolled = False
        self.assertEqual(plan_fixes(diagnose(facts)), [])


class ApplyTests(unittest.TestCase):
    def test_dry_run_never_executes(self):
        report = diagnose(windows_pending())
        runner = RecordingRunner()
        results = apply_fixes(plan_fixes(report), report.facts, runner, dry_run=True)
        self.assertEqual(runner.calls, [])
        self.assertEqual(results[0].status, "planned")

    def test_apply_refused_without_admin(self):
        report = diagnose(windows_pending(is_admin=False))
        runner = RecordingRunner()
        results = apply_fixes(plan_fixes(report), report.facts, runner, dry_run=False)
        self.assertEqual(runner.calls, [])
        self.assertEqual(results[0].status, "skipped")

    def test_apply_runs_commands_in_order(self):
        report = diagnose(windows_pending())
        runner = RecordingRunner()
        results = apply_fixes(plan_fixes(report), report.facts, runner, dry_run=False)
        self.assertEqual(results[0].status, "ok")
        self.assertEqual(runner.calls[0][0], "reg")
        self.assertEqual(runner.calls[1][0], "schtasks")

    def test_failure_stops_further_commands(self):
        report = diagnose(windows_pending())
        runner = RecordingRunner(returncodes=[1])
        results = apply_fixes(plan_fixes(report), report.facts, runner, dry_run=False)
        self.assertEqual(results[0].status, "failed")
        self.assertEqual(len(runner.calls), 1)

    def test_reboot_requires_explicit_permission(self):
        report = diagnose(linux_secure_boot_off())
        runner = RecordingRunner()
        results = apply_fixes(plan_fixes(report), report.facts, runner, dry_run=False,
                              allow_reboot=False)
        self.assertEqual(results[0].status, "skipped")
        self.assertEqual(runner.calls, [])

        results = apply_fixes(plan_fixes(report), report.facts, runner, dry_run=False,
                              allow_reboot=True)
        self.assertEqual(results[0].status, "ok")
        self.assertEqual(runner.calls, [["systemctl", "reboot", "--firmware-setup"]])


if __name__ == "__main__":
    unittest.main()
