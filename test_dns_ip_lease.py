"""Timed leases are checked through the actual Shopvpn registration handler."""
import json
import os
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import AsyncMock, patch

from starlette.requests import Request
import dns_ip_lease as lease
from dnsui_edge import collect, init_rules, transaction
from sub_server import server
from test_dnsui_adapter import DNSContract


def expiry(hours):
    return (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()


class TimedLeaseTests(unittest.IsolatedAsyncioTestCase):
    def test_default_and_plan_cap(self):
        self.assertEqual(lease.deadline(24, 300_000, 100), 86_500)
        self.assertEqual(lease.deadline(168, 900, 100), 900)
        self.assertEqual(lease.deadline("plan", 900, 100), 900)
        for value in (-1, 0, 8761, "24", True):
            with self.assertRaises(ValueError):
                lease.deadline(value, 900, 100)
        with self.assertRaises(ValueError):
            lease.deadline("plan", 99, 100)

    def test_edge_blocks_vpn_egress_before_allow(self):
        rules = init_rules(["1.1.1.1", "2606:4700::1111"])
        self.assertLess(rules.index("1.1.1.1 counter drop"), rules.index("@allow4 return"))
        self.assertLess(rules.index("2606:4700::1111 counter drop"), rules.index("@allow6 return"))
        self.assertIn("th dport 1054", rules)
        self.assertNotIn("dport 443", rules)

    def test_atomic_nft_lease_expiry_and_old_receiver_input(self):
        state = {"version": 2, "issued": 100, "ips": {
            "1.1.1.1": 105, "8.8.8.8": 99, "9.9.9.9": 500}}
        out = transaction(state, now=103, require_timed=True)
        self.assertIn("1.1.1.1 timeout 2s", out)
        self.assertNotIn("8.8.8.8", out)
        self.assertIn("9.9.9.9 timeout 27s", out)
        with self.assertRaises(ValueError):
            transaction({"version": 1, "issued": 100, "ips": ["1.1.1.1"]}, 103, require_timed=True)

    async def test_subscription_default_swap_plan_cutoff_and_vpn_rejection(self):
        with tempfile.TemporaryDirectory() as d:
            db = str(Path(d, "leases.sqlite"))
            dns = DNSContract({"id": 17})
            cc = {"id": 92, "status": "active", "enabled": 1, "expires_at": expiry(28)}
            env = {"DNSUI_EDGE_LEASE_DB": db, "DNSUI_RESOLVER_IP": "8.8.4.4",
                   "DNSUI_VPN_EXIT_IPS": "9.9.9.9"}
            async def visit(ip, data=None):
                async def receive():
                    return {"type": "http.request", "body": b"" if data is None else json.dumps(data).encode(),
                            "more_body": False}
                req = Request({"type": "http", "method": "POST", "path": "/s/fixture/dns/bind-ip",
                               "client": (ip, 40000),
                               "headers": [(b"x-sub-reveal", b"1"), (b"sec-fetch-site", b"same-origin")]}, receive)
                return await server.dns_bind_ip_endpoint(req)
            with (patch.dict(os.environ, env),
                  patch.object(server, "_cc_for", AsyncMock(return_value=cc)),
                  patch.object(server, "_profile", AsyncMock(return_value=None)),
                  patch.object(server.ds, "is_enabled", return_value=True),
                  patch.object(server, "_dns_target", AsyncMock(return_value=({"id": 17, "panel_type": "dnsui"}, "timed", False))),
                  patch.object(server, "get_provider", return_value=dns),
                  patch.object(server.limiter, "allow", return_value=True)):
                await dns.create_user("timed", 2, 2)
                self.assertEqual((await collect(dns, db, 17))["ips"], {})
                response = await visit("1.1.1.1")
                self.assertEqual(response.status_code, 200, response.body)
                first = json.loads(response.body)["ip_valid_until"]
                self.assertLessEqual(abs(first - int(time.time()) - 86400), 2)
                self.assertEqual((await collect(dns, db, 17))["ips"], {"1.1.1.1": first})
                response = await visit("9.9.9.9", {"duration": 1})
                self.assertEqual(response.status_code, 409, response.body)
                self.assertEqual(dns.row["ips"], ["1.1.1.1"])
                response = await visit("8.8.8.8", {"duration": 168})
                self.assertEqual(response.status_code, 200, response.body)
                cap = server.ds.parse_dt(cc["expires_at"])
                self.assertEqual(json.loads(response.body)["ip_valid_until"], cap)
                self.assertEqual((await collect(dns, db, 17))["ips"], {"8.8.8.8": cap})
                lease.replace(db, 17, "shopvpn:timed", 1, "8.8.8.8", int(time.time()) - 1)
                self.assertEqual((await collect(dns, db, 17))["ips"], {})
                response = await visit("8.8.8.8", {"duration": "plan"})
                self.assertEqual(response.status_code, 200)
                self.assertEqual((await collect(dns, db, 17))["ips"], {"8.8.8.8": cap})
                await dns.set_enabled("timed", False)
                self.assertEqual((await collect(dns, db, 17))["ips"], {})

    def test_ui_default_and_custom_units(self):
        html = Path(server.PAGE_TEMPLATE_PATH).read_text(encoding="utf-8")
        for text in ('value="24" selected', 'تا پایان پلن', 'id="dnsunit"', '>روز</option>', '>هفته</option>'):
            self.assertIn(text, html)
