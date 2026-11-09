import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "python"))
import topsag_ssh as app


def response(items, token=None):
    return SimpleNamespace(
        headers={"token": token} if token else {},
        json=lambda: {"status": 200, "data": {"list": items}},
    )


class ListAssetsTests(unittest.TestCase):
    def setUp(self):
        # The existing terminal test replaces app.sys during module import.
        sys_patch = patch.object(app, "sys", sys)
        sys_patch.start()
        self.addCleanup(sys_patch.stop)

    def test_flag_does_not_require_a_host(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = Path(tmp) / "config.toml"
            config.write_text('base_url = "https://bastion.example.com"\n')
            with patch.dict(os.environ, TOPSAG_SSH_CONFIG=str(config)), patch.object(
                sys, "argv", ["topsag_ssh.py", "--list-assets"]
            ):
                args = app.parse_args()
        self.assertTrue(args.list_assets)
        self.assertIsNone(args.host)

    def test_pagination_uses_refreshed_token(self):
        first = [{"assetName": f"host-{i}"} for i in range(100)]
        state = app.SessionState("old", {}, "default")
        with patch.object(app, "request_json", side_effect=[
            response(first, "refreshed"), response([{"assetName": "last"}]),
        ]) as request:
            _, payload = app.list_assets(None, SimpleNamespace(list_assets=True), state)
        self.assertEqual(len(payload["data"]["list"]), 101)
        self.assertEqual(state.token, "refreshed")
        second = request.call_args_list[1].kwargs
        self.assertEqual(second["token"], "refreshed")
        self.assertEqual(second["json_body"]["page"], {
            "limit": 100, "curPage": 2, "startIndex": 100,
        })

    def test_connect_mode_still_queries_only_first_page(self):
        state = app.SessionState("token", {}, "default")
        with patch.object(app, "request_json", return_value=response([{}] * 100)) as request:
            app.list_assets(None, SimpleNamespace(list_assets=False), state)
        request.assert_called_once()

    def test_empty_list(self):
        with patch.object(app, "request_json", return_value=response([])):
            _, payload = app.list_assets(
                None, SimpleNamespace(list_assets=True), app.SessionState("t", {}, "d")
            )
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            app.print_assets(payload)
        self.assertIn("共 0 个资产", output.getvalue())

    def test_list_mode_exits_without_creating_a_connection(self):
        args = SimpleNamespace(
            login=False, logout=False,
            insecure=False, write_hosts_file=False, configure=False,
            token_stdin=True, no_cache_session=True, list_assets=True,
        )
        state = app.SessionState("token", {"userName": "alice"}, "default")
        asset = {
            "assetName": "web", "assetIp": "192.0.2.1",
            "account": [{"account": "ops", "protocol": "SSH", "password": "secret"}],
        }
        output = io.StringIO()
        with patch.object(app, "parse_args", return_value=args), patch.object(
            app, "make_session"
        ), patch.object(app, "run_from_stdin", return_value=state), patch.object(
            app, "list_assets", return_value=(response([asset]), {"data": {"list": [asset]}})
        ), patch.object(app, "build_agent_scheme") as build, patch.object(
            app, "launch_scheme"
        ) as launch, contextlib.redirect_stdout(output):
            self.assertEqual(app.main(), 0)
        build.assert_not_called()
        launch.assert_not_called()
        self.assertIn("0\tweb\t192.0.2.1\tops (SSH)", output.getvalue())
        self.assertNotIn("secret", output.getvalue())

    def test_repeated_page_fails_instead_of_looping(self):
        repeated = response([{"assetName": "host"}] * 100)
        with patch.object(app, "request_json", return_value=repeated) as request:
            with self.assertRaisesRegex(app.LauncherError, "repeated a page"):
                app.list_assets(None, SimpleNamespace(list_assets=True), app.SessionState("t", {}, "d"))
        self.assertEqual(request.call_count, 2)
