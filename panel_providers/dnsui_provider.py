"""DNS-UI adapter for dedicated-sub bundles. DNS identity is an IP binding."""
import asyncio
import ipaddress
import os
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote, urlsplit

import aiohttp
from .base import BasePanelProvider, PanelError, PanelUserResult, PanelUsernameTakenError
from ._http import server_value

GB = 10**9  # DNS-UI uses decimal GB; Shopvpn's product GiB uses 2**30.
FIELDS = ("name", "enabled", "ips", "groups", "all_groups", "limit_gb", "speed_mbps", "reset", "expires")


class DNSUIConflict(PanelError):
    pass


def public_address(value):
    try:
        addr = ipaddress.ip_address(value)
        addr = getattr(addr, "ipv4_mapped", None) or addr
    except ValueError as exc:
        raise PanelError("آدرس عمومی کاربر مشخص نشد.") from exc
    if not addr.is_global or addr.is_multicast or getattr(addr, "scope_id", None):
        raise PanelError("آدرس عمومی کاربر مشخص نشد.")
    return str(addr)


def https_url(value):
    url = urlsplit(str(value or ""))
    if url.scheme != "https" or not url.hostname or url.username or url.password or url.query or url.fragment:
        raise PanelError("DNS-UI به آدرس HTTPS معتبر نیاز دارد.")
    return url.geturl().rstrip("/")


class DNSUIProvider(BasePanelProvider):
    supports_data_limit_sync = True

    def _resolver(self):
        ip = public_address(os.getenv("DNSUI_RESOLVER_IP", ""))
        dot = os.getenv("DNSUI_DOT_HOST", "").strip()
        doh = os.getenv("DNSUI_DOH_URL", "").strip()
        if doh:
            doh = https_url(doh)
        return {"n": 1, "ip": ip, "dot": dot, "doh": doh}

    async def _call(self, method, path, body=None):
        base = https_url(server_value(self.server, "api_url"))
        if not base.endswith("/api/v1"):
            base += "/api/v1"
        token = server_value(self.server, "api_password")
        if not token:
            raise PanelError("توکن DNS-UI تنظیم نشده.")
        try:
            async with aiohttp.ClientSession(
                connector=self._build_connector(ssl=True), timeout=aiohttp.ClientTimeout(total=15),
                headers={"Authorization": "Bearer " + str(token)},
            ) as session:
                async with session.request(method, base + path, json=body, allow_redirects=False) as response:
                    if response.status == 409:
                        raise DNSUIConflict("این آدرس قبلاً برای سرویس دیگری ثبت شده.")
                    if response.status == 404 and method == "DELETE":
                        return None
                    if not 200 <= response.status < 300:
                        raise PanelError(f"DNS-UI درخواست را نپذیرفت (HTTP {response.status}).")
                    return await response.json() if response.status != 204 else None
        except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as exc:
            raise PanelError("پاسخ معتبر از DNS-UI دریافت نشد.") from exc

    async def _find(self, username, required=True):
        rows = await self._call("GET", "/clients?name=" + quote("shopvpn:" + username, safe=""))
        if not isinstance(rows, list):
            raise PanelError("فهرست مشتریان DNS-UI معتبر نیست.")
        matches = [row for row in rows if row.get("name") == "shopvpn:" + username]
        if len(matches) > 1 or (required and not matches):
            raise PanelError("شناسهٔ DNS این سرویس یکتا نیست یا پیدا نشد.")
        return matches[0] if matches else None

    @staticmethod
    def _path(row):
        return "/clients/" + str(int(row["id"]))

    @staticmethod
    def _result(username, row):
        # DNS-only links are excluded from VPN subscription fetches.
        return PanelUserResult(username, "", row)

    async def create_user(self, username, volume_gb, duration_days, start_on_first_use=False):
        await self._check_panel()
        if start_on_first_use:
            raise PanelError("پلن DNS-UI باید از زمان خرید شروع شود.")
        if await self._find(username, False):
            raise PanelUsernameTakenError("حساب DNS با این نام وجود دارد.")
        expiry = datetime.now(timezone.utc).date() + timedelta(days=int(duration_days))
        try:
            row = await self._call("POST", "/clients", {
                "name": "shopvpn:" + username, "enabled": True, "ips": [], "pending_ip": True,
                "all_groups": True, "limit_gb": float(volume_gb) * 2**30 / GB,
                "speed_mbps": 0, "reset": "never", "expires": expiry.isoformat() if duration_days else "",
            })
        except DNSUIConflict as exc:
            raise PanelUsernameTakenError("حساب DNS با این نام وجود دارد.") from exc
        return self._result(username, row)

    async def delete_user(self, username):
        row = await self._find(username, False)
        if row:
            await self._call("DELETE", self._path(row))
        return True

    async def get_user(self, username):
        return self._result(username, await self._find(username))

    async def get_user_usage(self, username):
        row = await self._find(username)
        used = row.get("used_bytes")
        if type(used) is not int or used < 0:
            raise PanelError("شمارندهٔ DNS-UI نامعتبر است.")
        return {"used_bytes": used, "data_limit_bytes": round(float(row["limit_gb"]) * GB),
                "status": "disabled" if row["blocked"] else "active"}

    async def get_dns_bundle(self, username):
        row = await self._find(username)
        return {"servers": [self._resolver()], "ips": row["ips"], "max_ips": 1, "wg": [],
                "register_ip": True, "info": {"upload": 0, "download": row["used_bytes"],
                "total": round(float(row["limit_gb"]) * GB), "expire": 0}}

    async def bind_ip(self, username, address):
        row = await self._find(username)
        return await self._call("POST", self._path(row) + "/bind-ip", {"ip": public_address(address)})

    async def set_enabled(self, username, enabled):
        row = await self._find(username)
        await self._call("PATCH", self._path(row), {"enabled": bool(enabled)})

    async def _update(self, row, **changes):
        payload = {key: row[key] for key in FIELDS}
        payload["preserve_ips"] = True
        payload.update(changes)
        return await self._call("PUT", self._path(row), payload)

    async def set_data_limit_bytes(self, username, limit_bytes, reenable=False):
        # Pool explicitly controls suspension; do not undo that here.
        row = await self._find(username)
        await self._update(row, limit_gb=int(limit_bytes) / GB)

    async def update_user(self, username, add_volume_gb=0, add_days=0, reset_usage=False,
                          preserve_remaining=False, unlimited_volume=False):
        row = await self._find(username)
        changed = {}
        if add_days and row["expires"]:
            now = datetime.now(timezone.utc).date()
            changed["expires"] = (max(now, date.fromisoformat(row["expires"])) +
                                  timedelta(days=int(add_days))).isoformat()
        if unlimited_volume:
            changed["limit_gb"] = 0
        elif add_volume_gb:
            current = float(row["limit_gb"])
            if reset_usage:
                current = max(current - row["used_bytes"] / GB, 0) if preserve_remaining else 0
            changed["limit_gb"] = (current + float(add_volume_gb) * 2**30 / GB) if current or reset_usage else 0
        if changed:
            row = await self._update(row, **changed)
        if reset_usage:
            row = await self._call("POST", self._path(row) + "/reset")
        return self._result(username, row)

    async def revoke_credentials(self, username):
        row = await self._find(username)
        updated = await self._call("POST", self._path(row) + "/bind-ip", {"ip": ""})
        return self._result(username, updated)

    async def _check_panel(self):
        self._resolver()
        status = await self._call("GET", "/status")
        if status.get("dnsui_shopvpn") != 1:
            raise PanelError("نسخهٔ DNS-UI سازگار با Shopvpn نصب نشده.")
        if not status.get("whitelist"):
            raise PanelError("ابتدا لیست سفید DNS-UI را فعال کنید.")

    async def test_connection(self):
        try:
            await self._check_panel()
            await self._call("GET", "/clients?name=shopvpn%3Aconnection-check")
        except PanelError as exc:
            self.last_error = str(exc)
            return False
        return True
