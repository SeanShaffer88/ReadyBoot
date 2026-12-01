import unittest

from readyboot.diagnose import diagnose
from readyboot.model import Facts


def healthy_linux(**overrides) -> Facts:
    base = dict(platform="linux", is_admin=True, firmware_mode="uefi", secure_boot=True,
                setup_mode=False, pk_enrolled=True, kek_enrolled=True, db_enrolled=True,
                dbx_enrolled=True)
    base.update(overrides)
    return Facts(**base)


def ids(report):
    return {f.id: f for f in report.findings}


class DiagnoseTests(unittest.TestCase):
    def test_healthy_linux_is_secure(self):
        report = diagnose(healthy_linux())
        self.assertEqual(report.verdict, "secure")
        self.assertIn("secure-boot-ok", ids(report))

    def test_legacy_bios_is_action_needed_without_auto_fix(self):
        report = diagnose(healthy_linux(firmware_mode="bios", secure_boot=None))
        self.assertEqual(report.verdict, "action_needed")
        finding = ids(report)["firmware-mode"]
        self.assertEqual(finding.severity, "fail")
        self.assertIsNone(finding.fix_id)

    def test_disabled_secure_boot_offers_reboot_fix(self):
        report = diagnose(healthy_linux(secure_boot=False))
        finding = ids(report)["secure-boot-disabled"]
        self.assertEqual(report.verdict, "action_needed")
        self.assertEqual(finding.fix_id, "reboot_to_firmware")

    def test_setup_mode_is_manual_only(self):
        report = diagnose(healthy_linux(secure_boot=False, setup_mode=True,
                                        pk_enrolled=False))
        found = ids(report)
        self.assertIn("setup-mode", found)
        self.assertNotIn("secure-boot-disabled", found)  # avoid duplicate reporting
        self.assertIsNone(found["setup-mode"].fix_id)
        self.assertNotIn("missing-pk_enrolled", found)  # suppressed while in setup mode

    def test_missing_kek_is_reported(self):
        report = diagnose(healthy_linux(kek_enrolled=False))
        self.assertEqual(ids(report)["missing-kek_enrolled"].severity, "fail")
        self.assertEqual(report.verdict, "action_needed")

    def test_empty_dbx_is_a_warning(self):
        report = diagnose(healthy_linux(dbx_enrolled=False))
        self.assertEqual(ids(report)["missing-dbx"].severity, "warn")

    def test_unknown_secure_boot_is_unknown_verdict(self):
        report = diagnose(healthy_linux(secure_boot=None))
        self.assertEqual(report.verdict, "unknown")

    def test_windows_pending_cert_update_offers_fix(self):
        facts = Facts(platform="windows", is_admin=True, firmware_mode="uefi",
                      secure_boot=True, setup_mode=False, pk_enrolled=True, kek_enrolled=True,
                      db_enrolled=True, dbx_enrolled=True, windows_available_updates=0x5944,
                      windows_cert_status="NotStarted")
        report = diagnose(facts)
        finding = ids(report)["windows-cert-pending"]
        self.assertEqual(finding.fix_id, "windows_cert_update")
        self.assertEqual(report.verdict, "action_needed")

    def test_windows_completed_cert_update_passes(self):
        facts = Facts(platform="windows", is_admin=True, firmware_mode="uefi",
                      secure_boot=True, setup_mode=False, pk_enrolled=True, kek_enrolled=True,
                      db_enrolled=True, dbx_enrolled=True, windows_available_updates=0,
                      windows_cert_status="Updated")
        report = diagnose(facts)
        self.assertEqual(ids(report)["windows-cert-updated"].severity, "pass")
        self.assertEqual(report.verdict, "secure")

    def test_unsupported_platform(self):
        report = diagnose(Facts(platform="other"))
        self.assertEqual(report.verdict, "unsupported")


if __name__ == "__main__":
    unittest.main()
