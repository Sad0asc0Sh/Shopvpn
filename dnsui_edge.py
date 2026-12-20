"""Private DNS-UI allowlist sync for the Shopvpn staging edge.

This module does not create a public listener or change an existing tunnel.
Run apply only over a trusted, pinned SSH channel with exactly one sender.
"""
import argparse
import asyncio
import ipaddress
import json
import os
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

LEASE = 30
MAX_AGE = 15
MAX_BYTES = 262144
MAX_IPS = 4096
TABLE = "shopvpn_dns_pilot"
PORT = 1054


def public_ip(value):
    if not isinstance(value, str) or "%" in value:
        raise ValueError("expected one public IP")
    addr = ipaddress.ip_address(value)
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if not addr.is_global or addr.is_multicast:
        raise ValueError("expected one public IP")
    return addr


def eligible(rows):
    if not isinstance(rows, list):
        raise ValueError("unexpected DNS-UI client list")
    owners = Counter()
    candidates = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("unexpected DNS-UI client")
        ips = row.get("ips")
        if not isinstance(ips, list):
            raise ValueError("unexpected DNS-UI IP list")
        public = []
        for ip in ips:
            try:
                public.append(public_ip(ip))
            except ValueError:
                continue
        owners.update(set(public))
        if (str(row.get("name", "")).startswith("shopvpn:") and row.get("enabled") is True
                and row.get("blocked") is False and len(ips) == len(public) == 1):
            candidates.add(public[0])
    return sorted((str(ip) for ip in candidates if owners[ip] == 1))


async def collect(provider):
    # Timestamp before the upstream read, not after a slow or stalled request.
    issued = int(time.time())
    panel = await provider._call("GET", "/status")
    if not isinstance(panel, dict) or panel.get("dnsui_shopvpn") != 1 or panel.get("whitelist") is not True:
        raise ValueError("DNS-UI pilot and whitelist must be enabled")
    return {"version": 1, "issued": issued, "ips": eligible(await provider._call("GET", "/clients"))}


def transaction(snapshot, now=None):
    if type(snapshot) is not dict or set(snapshot) != {"version", "issued", "ips"}:
        raise ValueError("invalid snapshot")
    if type(snapshot["version"]) is not int or snapshot["version"] != 1:
        raise ValueError("unknown snapshot version")
    now = int(time.time()) if now is None else now
    issued = snapshot["issued"]
    if type(issued) is not int or not 0 <= now - issued <= MAX_AGE:
        raise ValueError("stale or future snapshot")
    if not isinstance(snapshot["ips"], list) or len(snapshot["ips"]) > MAX_IPS:
        raise ValueError("invalid lease list")
    families = {4: set(), 6: set()}
    for value in snapshot["ips"]:
        addr = public_ip(value)
        families[addr.version].add(str(addr))
    lines = []
    for family in (4, 6):
        sel = f"inet {TABLE} allow{family}"
        lines.append(f"flush set {sel}")
        items = ", ".join(f"{ip} timeout {issued + LEASE - now}s" for ip in sorted(families[family]))
        if items:
            lines.append(f"add element {sel} {{ {items} }}")
    return "\n".join(lines) + "\n"


def init_rules():
    return f"""table inet {TABLE} {{
    set allow4 {{ type ipv4_addr; flags timeout; }}
    set allow6 {{ type ipv6_addr; flags timeout; }}
    chain check {{
        type filter hook input priority -25; policy accept;
        meta l4proto {{ tcp, udp }} th dport {PORT} ip saddr @allow4 return
        meta l4proto {{ tcp, udp }} th dport {PORT} ip6 saddr @allow6 return
        meta l4proto {{ tcp, udp }} th dport {PORT} counter drop
    }}
}}
"""


async def export_snapshot(url, key_path):
    from panel_providers.dnsui_provider import DNSUIProvider
    path = Path(key_path)
    if path.stat().st_mode & 0o077:
        raise ValueError("the API token file must be private")
    key = path.read_text(encoding="utf-8").strip()
    if not key:
        raise ValueError("missing DNS-UI API token")
    payload = await collect(DNSUIProvider({"api_url": url, "api_password": key}))
    transaction(payload)  # validate before emitting and never send an expired snapshot
    return payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    exp = sub.add_parser("export")
    exp.add_argument("--url", required=True)
    exp.add_argument("--token-file", required=True)
    sub.add_parser("init-rules", help="print empty, fail-closed staging rules; never applies them")
    sub.add_parser("apply", help="read the snapshot from stdin; touch only the preinstalled staging sets")
    args = parser.parse_args()
    try:
        if args.action == "export":
            result = asyncio.run(export_snapshot(args.url, args.token_file))
            print(json.dumps(result, separators=(",", ":")))
        elif args.action == "init-rules":
            print(init_rules(), end="")
        else:
            # The forced-command SSH wrapper is the writer; do not expose this on the web.
            if os.geteuid() != 0:
                raise ValueError("apply requires the staging rule owner's privileges")
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("snapshot is too large")
            rules = transaction(json.loads(raw))
            # An nft batch is atomic: failure leaves both old sets until their leases expire.
            subprocess.run(["/usr/sbin/nft", "-f", "-"], input=rules, text=True,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           check=True, timeout=5)
    except Exception as exc:
        # Avoid writing token material, upstream URL, or customer IPs to shared logs.
        print(f"DNS edge sync failed: {type(exc).__name__}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
