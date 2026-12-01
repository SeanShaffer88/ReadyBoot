import contextlib
import io
import unittest
from unittest import mock

from readyboot import cli
from readyboot.model import Facts


def secure_facts():
    return Facts(platform="linux", is_admin=True, firmware_mode="uefi", secure_boot=True,
                 setup_mode=False, pk_enrolled=True, kek_enrolled=True, db_enrolled=True,
                 dbx_enrolled=True)


class CliTests(unittest.TestCase):
    def run_cli(self, argv, facts):
        out = io.StringIO()
        with mock.patch.object(cli, "probe_current", return_value=facts), \
                contextlib.redirect_stdout(out):
            code = cli.main(argv)
        return code, out.getvalue()

    def test_check_secure_exit_zero(self):
        code, out = self.run_cli(["check"], secure_facts())
        self.assertEqual(code, 0)
        self.assertIn("correctly configured", out)

    def test_check_action_needed_exit_one(self):
        facts = secure_facts()
        facts.secure_boot = False
        code, _ = self.run_cli(["check"], facts)
        self.assertEqual(code, 1)

    def test_check_unsupported_exit_two(self):
        facts = Facts(platform="other")
        code, _ = self.run_cli(["check"], facts)
        self.assertEqual(code, 2)

    def test_check_json_is_valid(self):
        import json
        code, out = self.run_cli(["check", "--json"], secure_facts())
        data = json.loads(out)
        self.assertEqual(data["verdict"], "secure")

    def test_fix_default_is_dry_run(self):
        facts = secure_facts()
        facts.secure_boot = False
        with mock.patch.object(cli, "SystemRunner") as runner_cls:
            code, out = self.run_cli(["fix"], facts)
        runner_cls.assert_called_once()
        self.assertIn("Dry run", out)
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
