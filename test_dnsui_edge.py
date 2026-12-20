import os
import unittest
from unittest.mock import AsyncMock, patch
from starlette.requests import Request
from sub_server import server as sub_server
from dnsui_edge import collect, eligible, init_rules, transaction, TABLE
from test_dnsui_adapter import DNSContract


class EdgeTests(unittest.IsolatedAsyncioTestCase):
    async def test_shopvpn_provision_rebind_and_suspend(self):
        dns = DNSContract({"id": 1})
        with patch.dict(os.environ, {"DNSUI_RESOLVER_IP": "8.8.4.4"}):
            await dns.create_user("edge-test", 1, 14)

        async def register_from_subscription(ip):
            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}
            request = Request({"type": "http", "method": "POST", "path": "/s/fixture/dns-bind",
                               "client": (ip, 40000),
                               "headers": [(b"x-sub-reveal", b"1"), (b"sec-fetch-site", b"same-origin")]}, receive)
            with (patch.object(sub_server, "_cc_for", AsyncMock(return_value={"id": 901, "status": "active"})),
                  patch.object(sub_server, "_profile", AsyncMock(return_value=None)),
                  patch.object(sub_server.ds, "is_enabled", return_value=True),
                  patch.object(sub_server, "_dns_target", AsyncMock(return_value=({"id": 1, "panel_type": "dnsui"}, "edge-test", False))),
                  patch.object(sub_server, "get_provider", return_value=dns)):
                response = await sub_server.dns_bind_ip_endpoint(request)
            self.assertEqual(response.status_code, 200)
        self.assertEqual((await collect(dns))["ips"], [])
        await register_from_subscription("1.1.1.1")
        self.assertEqual((await collect(dns))["ips"], ["1.1.1.1"])
        await register_from_subscription("8.8.8.8")
        state = await collect(dns)
        rules = transaction(state)
        self.assertNotIn("1.1.1.1", rules)
        self.assertIn("8.8.8.8 timeout ", rules)
        await dns.set_enabled("edge-test", False)
        self.assertEqual((await collect(dns))["ips"], [])
        self.assertNotIn("add element", transaction(await collect(dns)))

    async def test_public_panel_is_rejected(self):
        fake = type("Panel", (), {"_call": AsyncMock(return_value={"dnsui_shopvpn": 1, "whitelist": False})})()
        with self.assertRaises(ValueError):
            await collect(fake)

    def test_duplicate_and_noncustomers_never_grant(self):
        active = {"name": "shopvpn:a", "enabled": True, "blocked": False, "ips": ["1.1.1.1"]}
        self.assertEqual(eligible([active]), ["1.1.1.1"])
        self.assertEqual(eligible([active, dict(active, name="manual", blocked=True)]), [])
        self.assertEqual(eligible([dict(active, blocked=True)]), [])
        self.assertEqual(eligible([dict(active, ips=["127.0.0.1"])]), [])
        self.assertEqual(eligible([dict(active, ips=["1.1.1.0/24"])]), [])
        self.assertEqual(eligible([dict(active, ips=["1.1.1.1", "8.8.8.8"])]), [])

    def test_two_families_exact_lease_and_scoped_rules(self):
        obj = {"version": 1, "issued": 100, "ips": ["1.1.1.1", "2606:4700:4700::1111"]}
        rendered = transaction(obj, now=105)
        self.assertIn("1.1.1.1 timeout 25s", rendered)
        self.assertIn("2606:4700:4700::1111 timeout 25s", rendered)
        self.assertEqual(rendered.count("flush set inet " + TABLE), 2)
        self.assertIn("th dport 1054 counter drop", init_rules())
        with self.assertRaises(ValueError):
            transaction(obj, now=116)
        with self.assertRaises(ValueError):
            transaction(obj, now=99)
        with self.assertRaises(ValueError):
            transaction(dict(obj, ips=["8.8.8.8 ; flush ruleset"]), now=100)
