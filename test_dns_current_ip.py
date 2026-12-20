import json
import unittest
from unittest.mock import AsyncMock, patch

from starlette.requests import Request
from sub_server import server


def make_request(peer, method="GET", header=None, expected=None):
    async def receive():
        obj = {} if expected is None else {"expected_ip": expected}
        return {"type":"http.request","body":json.dumps(obj).encode(),"more_body":False}
    headers = [(b"x-sub-reveal", b"1"), (b"sec-fetch-site", b"same-origin")]
    if header is not None:
        headers.append((b"x-real-ip", header.encode()))
    return Request({"type":"http","method":method,"path":"/s/fixture/dns/current-ip",
                    "headers":headers,"client":(peer,53100)}, receive)


class CurrentIPTests(unittest.IsolatedAsyncioTestCase):
    async def test_preview_not_saved_and_mismatch_cannot_register(self):
        provider = type("Provider", (), {"bind_ip": AsyncMock()})()
        with (patch.object(server, "_cc_for", AsyncMock(return_value={"id":7,"status":"active"})),
              patch.object(server, "_profile", AsyncMock(return_value=None)),
              patch.object(server.ds, "is_enabled", return_value=True),
              patch.object(server.limiter, "allow", return_value=True),
              patch.object(server, "_dns_target", AsyncMock(return_value=({"id":2,"panel_type":"dnsui"},"demo",False))),
              patch.object(server, "get_provider", return_value=provider)):
            ans=await server.dns_current_ip_endpoint(make_request("1.1.1.1",header="9.9.9.9"))
            self.assertEqual(json.loads(ans.body),{"ip":"1.1.1.1"})
            self.assertEqual(ans.headers["cache-control"],"no-store")
            provider.bind_ip.assert_not_awaited()
            ans=await server.dns_bind_ip_endpoint(make_request("127.0.0.1","POST","8.8.8.8","1.1.1.1"))
            self.assertEqual(ans.status_code,409)
            self.assertEqual(json.loads(ans.body)["ip"],"8.8.8.8")
            provider.bind_ip.assert_not_awaited()
            ans=await server.dns_current_ip_endpoint(make_request("127.0.0.1",header="8.8.8.8"))
            self.assertEqual(json.loads(ans.body),{"ip":"8.8.8.8"})
