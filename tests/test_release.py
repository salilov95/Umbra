import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from umbra.controller import Controller, ApiError
from umbra.links import parse_link
from umbra.store import Store
from umbra.tun import configuration, attach_inbound
from umbra.xrayconf import build_config


class ReleaseTests(unittest.TestCase):
    @unittest.skipUnless(sys.platform == "win32", "Windows DPAPI")
    def test_migration(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            path = home / "state.json"
            path.write_text(json.dumps({"servers": [{"link": "socks5://secret@test:1080"}],
                                        "subscriptions": ["https://test/secret"]}))
            first = Store(home)
            self.assertNotIn("secret", path.read_text())
            self.assertEqual(first.data, Store(home).data)
            saved = path.read_bytes()
            with patch("umbra.vault.decrypt", side_effect=OSError), self.assertRaises(OSError):
                Store(home)
            self.assertEqual(saved, path.read_bytes())

    def test_apps(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Controller(Path(tmp))
            try:
                c.set_settings(tun=True, direct_apps=["game.exe"], proxy_apps=["Browser.exe"])
                with self.assertRaises(ApiError):
                    c.set_settings(direct_apps=["browser.exe"])
                with self.assertRaises(ApiError):
                    c.set_settings(proxy_apps=["*"])
                cfg = configuration(c.data, 13000)
                self.assertEqual(cfg["route"]["rules"][-1]["outbound"], "forced")
                self.assertEqual(cfg["outbounds"][-1]["server_port"], 13000)
                exe = Path("dist/tun/sing-box.exe")
                if exe.exists():
                    subprocess.run([exe, "check", "-c", "stdin"], input=json.dumps(cfg).encode(), check=True)
            finally:
                c.quit_event.set()

    def test_tun_rollback(self):
        with tempfile.TemporaryDirectory() as tmp:
            c = Controller(Path(tmp))
            try:
                c.add_links("socks5://proxy.example:1080")
                c.set_settings(tun=True)
                with patch.object(c, "core") as core, patch.object(c, "_proxy_on") as proxy, \
                        patch.object(c.tunnel, "start", side_effect=OSError("test")):
                    with self.assertRaises(ApiError):
                        c.connect()
                    self.assertFalse(c.connected)
                    core.stop.assert_called_once()
                    proxy.assert_not_called()
            finally:
                c.quit_event.set()

    def test_upstreams(self):
        for scheme, protocol in [("socks5", "socks"), ("http-proxy", "http"), ("https-proxy", "http")]:
            link = parse_link(f"{scheme}://user:p%40ss@proxy.example:8080")
            cfg = build_config(link)
            attach_inbound(cfg, 13000)
            self.assertEqual(cfg["routing"]["rules"][0]["inboundTag"], ["apps-in"])
            outbound = cfg["outbounds"][0]
            self.assertEqual(outbound["protocol"], protocol)
            self.assertEqual(outbound["settings"]["servers"][0]["users"][0]["pass"], "p@ss")
            self.assertEqual(link.security == "tls", scheme == "https-proxy")
            if os.environ.get("XRAY_DIR"):
                root = Path(os.environ["XRAY_DIR"]).resolve()
                subprocess.run([str(root / "xray"), "run", "-test", "-format", "json", "-c", "stdin:"],
                               cwd=root, input=json.dumps(cfg).encode(), check=True)
