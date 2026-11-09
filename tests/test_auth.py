import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import call, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
import topsag_ssh as app
from config import AppConfig, HostConfig, load_config, write_config

KEYCHAIN_DELETE = app.keychain_delete


class AuthTests(unittest.TestCase):
    def start_patch(self, patcher):
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.config_path = Path(self.tmp.name) / "config.toml"
        self.start_patch(patch.dict(os.environ, {
            "TOPSAG_SSH_CONFIG": str(self.config_path),
            "TOPSAG_SSH_HOSTS_FILE": str(Path(self.tmp.name) / "hosts"),
            "TOPSAG_PASSWORD": "",
            "TOPSAG_USERNAME": "",
        }))
        # Isolate from the existing terminal test's module-level replacements.
        self.start_patch(patch.object(app, "sys", sys))
        self.start_patch(patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: True)))
        self.password = self.start_patch(patch.object(app.getpass, "getpass", return_value="test-secret"))
        self.keychain_set = self.start_patch(patch.object(app, "keychain_set"))
        self.keychain_delete = self.start_patch(patch.object(app, "keychain_delete"))
        self.save_session = self.start_patch(patch.object(app, "save_cached_session"))
        self.make_session = self.start_patch(patch.object(app, "make_session"))
        self.state = app.SessionState("test-token", {"userName": "alice@default"}, "default")
        self.login = self.start_patch(patch.object(app, "login", return_value=self.state))

    def run_main(self, arguments, inputs=()):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(sys, "argv", ["topsag_ssh.py", *arguments]), patch(
            "builtins.input", side_effect=inputs
        ), contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = app.main()
        return status, output.getvalue(), errors.getvalue()

    def existing_config(self):
        config = AppConfig(
            base_url="https://bastion.example.com", username="alice@default", insecure=True,
            hosts=[HostConfig(name="db", asset_name="database"), HostConfig(name="web")],
        )
        write_config(config)
        return self.config_path.read_text()

    def test_first_login_prompts_and_saves_only_after_authentication(self):
        def authenticate(_session, args, username, password):
            self.assertFalse(self.config_path.exists())
            self.keychain_set.assert_not_called()
            self.save_session.assert_not_called()
            self.assertEqual(args.base_url, "https://bastion.example.com")
            self.assertEqual(username, "alice@default")
            self.assertEqual(password, "test-secret")
            return self.state

        self.login.side_effect = authenticate
        status, output, _ = self.run_main(
            ["--login"], ["bastion.example.com/devops_hosts", "alice", "y"]
        )
        self.assertEqual(status, 0)
        config = load_config()
        self.assertEqual(config.base_url, "https://bastion.example.com")
        self.assertEqual(config.username, "alice@default")
        self.assertTrue(config.insecure)
        self.keychain_set.assert_called_once_with(
            app.PASSWORD_SERVICE, "test-secret", "https://bastion.example.com|alice@default"
        )
        self.assertEqual(self.save_session.call_args.args[1:], (self.state, "alice@default"))
        self.assertIn("登录成功", output)
        self.assertNotIn("test-secret", output + self.config_path.read_text())
        self.assertNotIn("test-token", output + self.config_path.read_text())

    def test_configure_can_edit_defaults_and_preserves_hosts(self):
        self.existing_config()
        status, _, _ = self.run_main(["--configure"], ["", "", "n"])
        self.assertEqual(status, 0)
        config = load_config()
        self.assertFalse(config.insecure)
        self.assertEqual([host.name for host in config.hosts], ["db", "web"])
        self.assertEqual(config.hosts[0].asset_name, "database")
        self.keychain_delete.assert_called_once_with(
            app.SESSION_SERVICE, "https://bastion.example.com|alice@default"
        )
        self.login.assert_not_called()

    def test_failed_login_leaves_existing_configuration_and_credentials(self):
        before = self.existing_config()
        self.login.side_effect = app.LauncherError("Login rejected")
        status, output, errors = self.run_main(["--login"], ["", "", ""])
        self.assertEqual(status, 2)
        self.assertEqual(self.config_path.read_text(), before)
        self.keychain_set.assert_not_called()
        self.keychain_delete.assert_not_called()
        self.save_session.assert_not_called()
        self.assertNotIn("登录成功", output)
        self.assertIn("Login rejected", errors)

    def test_cancelled_login_does_not_write(self):
        status, _, errors = self.run_main(["--login"], [KeyboardInterrupt()])
        self.assertEqual(status, 130)
        self.assertIn("已取消", errors)
        self.assertFalse(self.config_path.exists())
        self.keychain_set.assert_not_called()

    def test_noninteractive_configuration_remains_supported(self):
        self.start_patch(patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: False)))
        with patch.dict(os.environ, TOPSAG_PASSWORD="from-env"):
            status, _, _ = self.run_main([
                "--configure", "--base-url", "https://bastion.example.com",
                "--username", "alice", "--verify-tls",
            ])
        self.assertEqual(status, 0)
        self.assertFalse(load_config().insecure)
        self.password.assert_not_called()

    def test_noninteractive_login_requires_missing_fields(self):
        self.start_patch(patch.object(sys, "stdin", SimpleNamespace(isatty=lambda: False)))
        status, _, errors = self.run_main(["--login"])
        self.assertEqual(status, 2)
        self.assertIn("interactive terminal", errors)
        self.login.assert_not_called()

    def test_logout_is_account_scoped_and_preserves_configuration(self):
        before = self.existing_config()
        status, output, _ = self.run_main(["--logout"])
        self.assertEqual(status, 0)
        self.keychain_delete.assert_has_calls([
            call(app.SESSION_SERVICE, "https://bastion.example.com|alice@default"),
            call(app.PASSWORD_SERVICE, "https://bastion.example.com|alice@default"),
        ])
        self.assertEqual(self.keychain_delete.call_count, 2)
        self.assertEqual(self.config_path.read_text(), before)
        self.make_session.assert_not_called()
        self.password.assert_not_called()
        self.assertIn("已退出本地登录", output)

    def test_logout_attempts_both_deletions_and_reports_failure(self):
        self.existing_config()
        self.keychain_delete.side_effect = [app.LauncherError("Keychain locked"), None]
        status, output, errors = self.run_main(["--logout"])
        self.assertEqual(status, 2)
        self.assertEqual(self.keychain_delete.call_count, 2)
        self.assertNotIn("已退出本地登录", output)
        self.assertIn("Keychain locked", errors)

    def test_logout_without_config_accepts_explicit_account(self):
        status, _, _ = self.run_main([
            "--logout", "--base-url", "https://bastion.example.com", "--username", "alice",
        ])
        self.assertEqual(status, 0)
        self.assertFalse(self.config_path.exists())
        self.keychain_delete.assert_any_call(
            app.PASSWORD_SERVICE, "https://bastion.example.com|alice@default"
        )

    def test_invalid_existing_config_is_not_overwritten(self):
        self.config_path.write_text('username = "alice"\n')
        status, _, _ = self.run_main(["--login"])
        self.assertEqual(status, 2)
        self.assertEqual(self.config_path.read_text(), 'username = "alice"\n')
        self.password.assert_not_called()

    def test_tls_override_and_default(self):
        with patch.object(sys, "argv", ["topsag_ssh.py", "--login"]):
            self.assertFalse(app.parse_args().insecure)
        self.existing_config()
        with patch.object(sys, "argv", ["topsag_ssh.py", "--login", "--verify-tls"]):
            self.assertFalse(app.parse_args().insecure)

    def test_keychain_deletion_is_idempotent_but_does_not_hide_errors(self):
        self.start_patch(patch.object(sys, "platform", "darwin"))
        for code in (0, 44, 1):
            with self.subTest(returncode=code), patch.object(
                app.subprocess, "run", return_value=subprocess.CompletedProcess([], code, "", "locked")
            ) as run:
                if code == 1:
                    with self.assertRaisesRegex(app.LauncherError, "locked"):
                        KEYCHAIN_DELETE(app.SESSION_SERVICE, "specific-account")
                else:
                    KEYCHAIN_DELETE(app.SESSION_SERVICE, "specific-account")
                self.assertEqual(run.call_args.args[0], [
                    "security", "delete-generic-password", "-s", app.SESSION_SERVICE,
                    "-a", "specific-account",
                ])
