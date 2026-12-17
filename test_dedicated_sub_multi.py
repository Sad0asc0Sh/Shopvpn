# -*- coding: utf-8 -*-
"""تست ساب اختصاصی برای سرویس‌های چندپنلی: همه‌ی پنل‌ها باید در خروجی باشند (حتی با کلاینت Clash/JSON)."""
import asyncio
import base64
import time
import unittest
from unittest.mock import patch

from test_dedicated_sub import CHROME, VLESS, add_service, b64, make_db

try:
    from starlette.testclient import TestClient
    HAVE_CLIENT = True
except Exception:  # pragma: no cover
    HAVE_CLIENT = False

YAML = b"proxies:\n  - name: a\n    type: vless\n    server: x.example.com\n"
V2 = "vless://11111111-1111-1111-1111-111111111111@p2.example.com:443?type=ws#p2"
V3 = "vless://22222222-2222-2222-2222-222222222222@p3.example.com:443?type=ws#p3"


@unittest.skipUnless(HAVE_CLIENT, "starlette TestClient/httpx not installed")
class MultiPanelSubTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sub_server import server
        cls.server = server

    def setUp(self):
        s = self.server
        self.db = make_db()
        s.db = self.db
        s.limiter = s.RateLimiter()
        s.cache = s.UpstreamCache()
        self.up = {}

        async def fake(url, ua):
            if url not in self.up:
                raise ConnectionError("down")
            entry = self.up[url]
            return entry["yaml"] if "clash" in ua.lower() and "yaml" in entry else entry["uris"]

        s._http_get = fake
        self.u1, self.u2, self.u3 = (f"https://p{i}.example.com/sub/K{i}" for i in (1, 2, 3))
        self.cid = add_service(self.db, url=self.u1)
        self.token = self.db.ds_get_or_create_token(self.cid)
        self.up[self.u1] = {"uris": (200, {}, b64(VLESS)), "yaml": (200, {}, YAML)}
        self.up[self.u2] = {"uris": (200, {}, b64(V2)), "yaml": (200, {}, YAML)}
        self.up[self.u3] = {"uris": (200, {}, b64(V3)), "yaml": (200, {}, YAML)}
        self.db.add_config_panel_link(self.cid, 2, "u2", self.u2)
        self.db.add_config_panel_link(self.cid, 3, "u3", self.u3)
        self.db.set_setting("dsub_enabled", "1")
        self.db.set_setting("dsub_base_url", "https://sub.example.com")
        self.client = TestClient(s.app, base_url="http://sub.example.com")

    def _uris(self, r):
        return base64.b64decode(r.content).decode().splitlines()

    def test_v2ray_client_gets_all_panels(self):
        r = self.client.get(f"/s/{self.token}", headers={"user-agent": "v2rayNG/1.8.29"})
        self.assertEqual(self._uris(r), [VLESS, V2, V3])

    def test_clash_client_gets_all_panels(self):
        r = self.client.get(f"/s/{self.token}", headers={"user-agent": "clash.meta"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self._uris(r), [VLESS, V2, V3])

    def test_clash_client_with_dsub_off_gets_all_panels(self):
        self.db.set_setting("dsub_enabled", "0")
        r = self.client.get(f"/s/{self.token}", headers={"user-agent": "clash.meta"})
        self.assertEqual(self._uris(r), [VLESS, V2, V3])

    def test_web_page_lists_all_panels(self):
        r = self.client.get(f"/s/{self.token}", headers=CHROME)
        self.assertIn("p2.example.com", r.text)
        self.assertIn("p3.example.com", r.text)

    def test_doctordns_primary_page_lists_other_panels(self):
        s = self.server
        orig = s._dns_bundle

        async def fake_dns(cc, ttl=30):
            return {"servers": [{"ip": "1.2.3.4", "n": 1}], "ips": [], "max_ips": 0, "wg": [], "info": {}, "live": True}

        s._dns_bundle = fake_dns
        try:
            r = self.client.get(f"/s/{self.token}", headers=CHROME)
            self.assertIn("p2.example.com", r.text)
            self.assertIn("p3.example.com", r.text)
        finally:
            s._dns_bundle = orig


@unittest.skipUnless(HAVE_CLIENT, "starlette TestClient/httpx not installed")
class DoctorDNSLinkedSubTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from sub_server import server
        cls.server = server

    def setUp(self):
        s = self.server
        self.db = make_db()
        s.db = self.db
        s.limiter = s.RateLimiter()
        s.cache = s.UpstreamCache()
        s._dns_cache.clear()
        self.up = {}
        self.dns_users = []

        async def fake(url, ua):
            if url not in self.up:
                raise ConnectionError("down")
            return self.up[url]

        s._http_get = fake
        self.db.set_setting("dsub_enabled", "1")
        self.db.set_setting("dsub_base_url", "https://sub.example.com")
        self.client = TestClient(s.app, base_url="http://sub.example.com")

    def _make_service(self, primary_type, username="alice"):
        from datetime import datetime, timedelta
        self.panel_id = self.db.add_panel_server("P1", primary_type, "https://primary.example.com", "u", "p")
        if primary_type == "doctordns":
            self.url = f"https://dns.example.com/?u={username}"
        else:
            self.url = "https://primary.example.com/sub/SECRET"
        self.cid = self.db.add_custom_config(
            100, self.panel_id, username, 50, 30, self.url,
            expires_at=(datetime.utcnow() + timedelta(days=10)).isoformat())
        self.token = self.db.ds_get_or_create_token(self.cid)
        self.now = int(time.time())

    def _set_upstream(self):
        self.up[self.url] = (
            200,
            {"subscription-userinfo": f"upload=0; download=123; total={10 * 1024 ** 3}; expire={self.now + 5 * 86400}",
             "content-type": "text/plain; charset=utf-8"},
            b64(VLESS),
        )

    def _add_linked_dns(self, username="dns_client_7"):
        self.dns_panel = self.db.add_panel_server("DNS", "doctordns", "https://dns.example.com", "u", "p")
        self.db.add_config_panel_link(self.cid, self.dns_panel, username, f"https://dns.example.com/?u={username}")
        return username

    def _provider_patch(self):
        from panel_providers.doctordns_provider import DoctorDNSProvider
        self.dns_users = []
        self.login_users = []
        bundle = {
            "servers": [{"ip": "203.0.113.4", "n": 1, "note": "تهران",
                         "dot": "d1.example.com", "doh": "https://d1.example.com/dns-query/tok"}],
            "ips": ["5.120.1.2"], "max_ips": 2, "status": "active",
            "wg": [{"remark": "سرور 1 · تهران", "filename": "doctor-dns-1.conf",
                    "profile": "[Interface]\nPrivateKey = secret\nAddress = 10.0.0.2/32\n"}],
            "info": {"upload": 0, "download": 5, "total": 100, "expire": 0},
        }

        async def fake_bundle(provider_self, username):
            self.dns_users.append(username)
            return dict(bundle, wg=[dict(item) for item in bundle["wg"]])

        async def fake_login(provider_self, username):
            self.login_users.append(username)
            return f"https://dns.example.com/l/{username}"

        return patch.multiple(DoctorDNSProvider, get_dns_bundle=fake_bundle, login_link=fake_login)

    def test_browser_page_3xui_primary_with_linked_doctordns(self):
        self._make_service("threexui")
        self._set_upstream()
        self._add_linked_dns("dns_client_7")
        with self._provider_patch():
            r = self.client.get(f"/s/{self.token}", headers=CHROME)
        self.assertEqual(r.status_code, 200)
        self.assertIn("text/html", r.headers["content-type"])
        self.assertIn("const D=", r.text)
        self.assertIn("203.0.113.4", r.text)
        self.assertIn("d1.example.com", r.text)
        self.assertIn("https://d1.example.com/dns-query/tok", r.text)
        self.assertIn("5.120.1.2", r.text)
        self.assertIn("doctor-dns-1.conf", r.text)
        self.assertIn("host.example.com", r.text)
        self.assertEqual(self.dns_users, ["dns_client_7"])

    def test_linked_doctordns_wireguard_file_download(self):
        self._make_service("threexui")
        self._set_upstream()
        self._add_linked_dns("dns_client_7")
        with self._provider_patch():
            r = self.client.get(f"/s/{self.token}/wg/1")
        self.assertEqual(r.status_code, 200)
        self.assertIn("[Interface]", r.text)
        self.assertIn("PrivateKey = secret", r.text)
        self.assertIn("doctor-dns-1.conf", r.headers.get("content-disposition", ""))
        self.assertEqual(self.dns_users, ["dns_client_7"])

    def test_v2ray_app_output_3xui_primary_with_linked_doctordns_is_clean(self):
        self._make_service("threexui")
        self._set_upstream()
        self._add_linked_dns("dns_client_7")
        with self._provider_patch():
            r = self.client.get(f"/s/{self.token}", headers={"user-agent": "v2rayNG/1.8.29"})
        self.assertEqual(r.status_code, 200)
        text = base64.b64decode(r.content).decode()
        self.assertEqual(text.splitlines(), [VLESS])
        self.assertNotIn("DNS 1:", text)
        self.assertNotIn("203.0.113.4", text)
        self.assertIn("subscription-userinfo", r.headers)
        self.assertIn("total=", r.headers["subscription-userinfo"])
        self.assertEqual(self.dns_users, [])

    def test_dns_login_endpoint_uses_linked_doctordns_username(self):
        self._make_service("threexui")
        self._set_upstream()
        self._add_linked_dns("dns_client_7")
        with self._provider_patch():
            r = self.client.get(f"/s/{self.token}/dns/login", follow_redirects=False)
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["location"], "https://dns.example.com/l/dns_client_7")
        self.assertEqual(self.login_users, ["dns_client_7"])

    def test_delivery_extras_collects_linked_doctordns_wireguard(self):
        import delivery_extras
        self._make_service("threexui")
        self._add_linked_dns("dns_client_7")
        link = f"https://sub.example.com/s/{self.token}"
        with self._provider_patch():
            files = asyncio.run(delivery_extras.collect_vpn_files(self.db, link))
        self.assertEqual(self.dns_users, ["dns_client_7"])
        item = next((f for f in files if f["filename"] == "doctor-dns-1.conf"), None)
        self.assertIsNotNone(item)
        self.assertIn("[Interface]", item["content"].decode("utf-8"))

    def test_primary_doctordns_single_panel_behavior_preserved(self):
        self._make_service("doctordns", username="alice")
        with self._provider_patch():
            page = self.client.get(f"/s/{self.token}", headers=CHROME)
            app = self.client.get(f"/s/{self.token}", headers={"user-agent": "v2rayNG/1.8.29"})
            login = self.client.get(f"/s/{self.token}/dns/login", follow_redirects=False)
        self.assertEqual(page.status_code, 200)
        self.assertIn("203.0.113.4", page.text)
        self.assertEqual(app.status_code, 200)
        self.assertIn("DNS 1: 203.0.113.4", app.text)
        self.assertIn("DOT 1: d1.example.com", app.text)
        self.assertIn("DOH 1: https://d1.example.com/dns-query/tok", app.text)
        self.assertNotIn("DNS 1:", page.text)
        self.assertEqual(login.status_code, 302)
        self.assertEqual(login.headers["location"], "https://dns.example.com/l/alice")
        self.assertEqual(self.dns_users, ["alice"])
        self.assertEqual(self.login_users, ["alice"])


if __name__ == "__main__":
    unittest.main()
