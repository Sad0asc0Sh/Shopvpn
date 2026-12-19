"""Subscription page coverage with real quota DB and a stand-in VPN response."""
import json
import re
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from test_dedicated_sub import CHROME, GB, VLESS, add_service, b64, make_db
from starlette.testclient import TestClient

import dedicated_sub as ds
from sub_server import server


class SharedDNSQuotaPageTests(unittest.TestCase):
    def setUp(self):
        self.db = make_db()
        self.db.set_setting("dsub_enabled", "1")
        self.db.set_setting("dsub_base_url", "https://sub.example.com")
        self.u = "https://vpn.example.com/sub/fixture"
        self.cid = add_service(self.db, url=self.u)
        self.token = self.db.ds_get_or_create_token(self.cid)
        dns = self.db.add_panel_server("DNS test", "dnsui", "https://dns.example.com", "", "fixture")
        link = self.db.add_config_panel_link(self.cid, dns, "preview-only", "")
        self.pool = self.db.create_quota_pool(100, 100)
        self.db.attach_custom_config_to_quota_pool(self.pool, self.cid)
        self.db.attach_quota_service(self.pool, "vpn", f"panel_link:{link}", node_id=dns)
        self.vpn_id, self.dns_id = f"custom_config:{self.cid}", f"panel_link:{link}"
        self.url = f"/s/{self.token}"
        self.upstream = False

        async def fake_get(url, ua):
            if not self.upstream or url != self.u:
                raise ConnectionError("fixture unavailable")
            return (200, {"subscription-userinfo": "upload=0; download=5; total=0"}, b64(VLESS))

        async def fake_dns(cc, ttl=30):
            return None

        self.stack = patch.multiple(server, db=self.db, limiter=server.RateLimiter(),
                                    cache=server.UpstreamCache(), _http_get=fake_get,
                                    _dns_bundle=fake_dns)
        self.stack.start()
        self.addCleanup(self.stack.stop)
        self.client = TestClient(server.app, base_url="http://sub.example.com")

    def _page(self):
        response = self.client.get(self.url + "?view=1", headers=CHROME)
        self.assertEqual(response.status_code, 200)
        self.assertIn("تفکیک مصرف حجم مشترک", response.text)
        return json.loads(re.search(r"const D=(.*?);\s*\n", response.text).group(1))

    def _report(self, sid, gigabytes, source):
        self.db.record_usage_snapshot("vpn", sid, gigabytes * GB, source=source)

    def test_shared_page_works_when_vpn_upstream_is_down(self):
        self._report(self.vpn_id, 30, "panel:3xui")
        self._report(self.dns_id, 20, "panel:dnsui")
        result = self._page()
        self.assertEqual(result["used"], 50)
        self.assertEqual(result["total"], 100)
        display = result["quotaBreakdown"]
        self.assertEqual(display["remainingBytes"], 50 * GB)
        self.assertEqual(display["balanceState"], "confirmed")
        self.assertEqual({k: v["bytes"] for k, v in display["groups"].items()},
                         {"vpn": 30 * GB, "dns": 20 * GB})
        self.assertFalse(display["incomplete"])

    def test_missing_dns_measurement_is_not_zero(self):
        self._report(self.vpn_id, 30, "panel:3xui")
        breakdown = self._page()["quotaBreakdown"]
        self.assertTrue(breakdown["incomplete"])
        self.assertFalse(breakdown["groups"]["dns"]["available"])
        self.assertTrue(breakdown["groups"]["vpn"]["available"])
        self.assertEqual(breakdown["balanceState"], "pending")
        self.assertIsNone(breakdown["remainingBytes"])

    def test_aged_dns_snapshot_hides_balance_in_active_pool(self):
        self._report(self.vpn_id, 30, "panel:3xui")
        old = (datetime.now(timezone.utc) - timedelta(minutes=6)).isoformat()
        self.db.record_usage_snapshot("vpn", self.dns_id, 20 * GB,
                                      source="panel:dnsui", reported_at=old)
        breakdown = self._page()["quotaBreakdown"]
        self.assertEqual(breakdown["status"], "active")
        self.assertEqual(breakdown["balanceState"], "stale")
        self.assertIsNone(breakdown["remainingBytes"])
        self.assertTrue(breakdown["groups"]["dns"]["available"])

    def test_exceeded_pool_keeps_totals_in_browser(self):
        self._report(self.vpn_id, 75, "panel:3xui")
        self._report(self.dns_id, 25, "panel:dnsui")
        self.db.set_quota_pool_status(self.pool, "exceeded")
        self.assertIsNone(ds.quota_info_for_config(self.db, self.cid))
        result = self._page()
        self.assertEqual(result["quotaBreakdown"]["remainingBytes"], 0)
        self.assertEqual(result["state"], "limited")

    def test_vpn_config_requests_keep_standard_shared_header(self):
        self.upstream = True
        self._report(self.vpn_id, 30, "panel:3xui")
        self._report(self.dns_id, 20, "panel:dnsui")
        r = self.client.get(self.url + "?raw=1", headers={"user-agent":"v2rayNG/1.8.29"})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(ds.parse_userinfo(r.headers["subscription-userinfo"])["upload"], 50 * GB)
        self.assertNotIn("quotaBreakdown", r.text)


if __name__ == "__main__":
    unittest.main()
