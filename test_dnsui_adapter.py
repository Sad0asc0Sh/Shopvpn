import os
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from test_multi_target import make_world
import dedicated_sub as ds
import direct_panel_provision as provision
from panel_providers import get_provider, PanelError
from panel_providers.dnsui_provider import DNSUIProvider, public_address
from quota_reconciler import QuotaReconciler


class DNSContract(DNSUIProvider):
    """Stateful fixture for the DNS-UI API, not a running DNS service."""
    def __init__(self, server):
        super().__init__(server)
        self.row = None

    async def _call(self, method, path, body=None):
        if method == "GET" and path == "/status":
            return {"dnsui_shopvpn": 1, "whitelist": True}
        if method == "GET" and path.startswith("/clients"):
            name = parse_qs(urlsplit(path).query).get("name", [None])[0]
            return [dict(self.row)] if self.row and name in (None, self.row["name"]) else []
        if method == "POST" and path == "/clients":
            assert body["ips"] == [] and body["pending_ip"]
            self.row = dict(body, id=1, blocked=False, used_bytes=0)
        elif path == "/clients/1/bind-ip":
            assert method == "POST" and not self.row["blocked"]
            self.row["ips"] = [body["ip"]]
        elif path == "/clients/1" and method == "PATCH":
            self.row["enabled"] = body["enabled"]
            self.row["blocked"] = not body["enabled"]
        elif path == "/clients/1" and method == "PUT":
            assert body["preserve_ips"]
            self.row["limit_gb"] = body["limit_gb"]
        elif path == "/clients/1" and method == "DELETE":
            self.row = None
            return None
        else:
            raise AssertionError((method, path))
        return dict(self.row)


class DNSUIIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_paid_product_provision_and_shared_quota_cutoff(self):
        db, ids, fakes, product = make_world(panels=1)
        vpn = fakes[ids[0]]
        dns_id = db.add_panel_server("DNS pilot", "dnsui", "https://dns.example.com/hidden", "", "fake")
        self.assertIsInstance(get_provider(db.get_panel_server(dns_id)), DNSUIProvider)
        dns = DNSContract(db.get_panel_server(dns_id))
        db.set_product_extra_targets(product["id"], [dns_id], [])
        before = provision.get_provider
        provider = lambda row: dns if int(row["id"]) == dns_id else vpn
        try:
            with patch.dict(os.environ, {"DNSUI_RESOLVER_IP": "8.8.4.4"}), patch.object(provision, "get_provider", provider):
                built = await provision.provision_direct(db, db.get_product(product["id"]), 1, user_id=100)
                cc_id = built[0]["custom_config_id"]
                (link,) = db.panel_links_for_config(cc_id)
                self.assertEqual(link["subscription_url"], "")
                self.assertEqual(dns.row["ips"], [])
                await dns.bind_ip(link["username"], "1.1.1.1")
                detail = ds.dns_for_page(await dns.get_dns_bundle(link["username"]))
                self.assertEqual(detail["ips"], ["1.1.1.1"])
                self.assertTrue(detail["registerIp"])
                pool = db.quota_pool_for_custom_config(cc_id)
                self.assertEqual(len(db.get_quota_members(pool["id"])), 2)
                first_usage = 6 * 2**30
                async def vpn_usage(_):
                    return {"used_bytes": first_usage, "data_limit_bytes": 0, "status": "active"}
                disabled = []
                async def vpn_toggle(_, enabled):
                    disabled.append(enabled)
                vpn.get_user_usage, vpn.set_enabled = vpn_usage, vpn_toggle
                dns.row["used_bytes"] = 4 * 2**30
                out = await QuotaReconciler(db, vpn_provider_factory=provider).reconcile_pool(pool)
                self.assertEqual(out["used_bytes"], 10 * 2**30)
                self.assertEqual(out["state"], "exceeded")
                self.assertEqual(disabled, [False])
                self.assertEqual(dns.row["enabled"], False)
        finally:
            provision.get_provider = before

    def test_address_must_be_a_single_public_peer(self):
        for addr in ("10.0.0.1", "127.0.0.1", "100.64.1.2", "1.1.1.0/24", "::1", "224.0.0.1"):
            with self.subTest(addr=addr), self.assertRaises(PanelError):
                public_address(addr)
        self.assertEqual(public_address("::ffff:1.1.1.1"), "1.1.1.1")


if __name__ == "__main__":
    unittest.main()
