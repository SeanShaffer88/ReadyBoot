import json
import tempfile
import unittest
from pathlib import Path

from readyboot.probe import (EFI_GLOBAL_GUID, EFI_SECURITY_GUID, probe_linux, probe_windows)
from readyboot.runner import CommandResult


def write_var(efivars: Path, name: str, guid: str, payload: bytes) -> None:
    attrs = (0x7).to_bytes(4, "little")  # NV | BS | RT
    (efivars / f"{name}-{guid}").write_bytes(attrs + payload)


class LinuxProbeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "efi"
        self.efivars = self.root / "efivars"
        self.efivars.mkdir(parents=True)

    def tearDown(self):
        self.tmp.cleanup()

    def populate_enabled(self):
        write_var(self.efivars, "SecureBoot", EFI_GLOBAL_GUID, b"\x01")
        write_var(self.efivars, "SetupMode", EFI_GLOBAL_GUID, b"\x00")
        write_var(self.efivars, "PK", EFI_GLOBAL_GUID, b"keydata")
        write_var(self.efivars, "KEK", EFI_GLOBAL_GUID, b"keydata")
        write_var(self.efivars, "db", EFI_SECURITY_GUID, b"keydata")
        write_var(self.efivars, "dbx", EFI_SECURITY_GUID, b"keydata")

    def test_missing_efi_directory_means_bios(self):
        facts = probe_linux(Path(self.tmp.name) / "does-not-exist")
        self.assertEqual(facts.firmware_mode, "bios")
        self.assertIsNone(facts.secure_boot)

    def test_enabled_secure_boot_is_read(self):
        self.populate_enabled()
        facts = probe_linux(self.root)
        self.assertEqual(facts.firmware_mode, "uefi")
        self.assertTrue(facts.secure_boot)
        self.assertFalse(facts.setup_mode)
        self.assertTrue(all([facts.pk_enrolled, facts.kek_enrolled, facts.db_enrolled,
                             facts.dbx_enrolled]))

    def test_disabled_secure_boot_is_read(self):
        self.populate_enabled()
        write_var(self.efivars, "SecureBoot", EFI_GLOBAL_GUID, b"\x00")
        self.assertFalse(probe_linux(self.root).secure_boot)

    def test_empty_key_variable_counts_as_not_enrolled(self):
        self.populate_enabled()
        write_var(self.efivars, "KEK", EFI_GLOBAL_GUID, b"")
        self.assertFalse(probe_linux(self.root).kek_enrolled)

    def test_setup_mode_is_read(self):
        self.populate_enabled()
        write_var(self.efivars, "SetupMode", EFI_GLOBAL_GUID, b"\x01")
        self.assertTrue(probe_linux(self.root).setup_mode)


class FakeRunner:
    def __init__(self, result):
        self.result = result
        self.calls = []

    def run(self, argv, timeout=120):
        self.calls.append(argv)
        return self.result


class WindowsProbeTests(unittest.TestCase):
    def test_parses_json_output(self):
        payload = {"is_admin": True, "firmware_mode": "uefi", "secure_boot": True,
                   "setup_mode_byte": 0, "PK": 900, "KEK": 1200, "db": 3000, "dbx": 1500,
                   "available_updates": 22852, "cert_status": "NotStarted"}
        facts = probe_windows(FakeRunner(CommandResult(0, json.dumps(payload))))
        self.assertTrue(facts.is_admin)
        self.assertTrue(facts.secure_boot)
        self.assertFalse(facts.setup_mode)
        self.assertTrue(facts.pk_enrolled)
        self.assertEqual(facts.windows_available_updates, 22852)
        self.assertEqual(facts.windows_cert_status, "NotStarted")

    def test_bios_is_reported(self):
        payload = {"is_admin": False, "firmware_mode": "bios", "error": "not supported"}
        facts = probe_windows(FakeRunner(CommandResult(0, json.dumps(payload))))
        self.assertEqual(facts.firmware_mode, "bios")
        self.assertIsNone(facts.secure_boot)

    def test_failed_probe_records_note(self):
        facts = probe_windows(FakeRunner(CommandResult(1, "", "boom")))
        self.assertIsNone(facts.secure_boot)
        self.assertTrue(any("boom" in n for n in facts.notes))

    def test_invalid_json_is_handled(self):
        facts = probe_windows(FakeRunner(CommandResult(0, "not json")))
        self.assertTrue(any("parse" in n.lower() for n in facts.notes))


if __name__ == "__main__":
    unittest.main()
