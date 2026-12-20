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


def eligible(rows, include_ids=False):
    if not isinstance(rows, list):
        raise ValueError("unexpected DNS-UI client list")
    owners = Counter()
    candidates = {}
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
            candidates[public[0]] = (row.get("name"), row.get("id"))
    unique = {str(ip): pair for ip, pair in candidates.items() if owners[ip] == 1}
    return unique if include_ids else sorted(unique)


async def collect(provider, lease_db=None, panel_id=None):
    # Timestamp before the upstream read, not after a slow or stalled request.
    issued = int(time.time())
    panel = await provider._call("GET", "/status")
    if not isinstance(panel, dict) or panel.get("dnsui_shopvpn") != 1 or panel.get("whitelist") is not True:
        raise ValueError("DNS-UI pilot and whitelist must be enabled")
    rows = await provider._call("GET", "/clients")
    if lease_db is None:
        return {"version": 1, "issued": issued, "ips": eligible(rows)}
    from dns_ip_lease import for_panel
    leases = await asyncio.to_thread(for_panel, lease_db, panel_id)
    ips = {}
    for ip, (name, dns_id) in eligible(rows, include_ids=True).items():
        lease_id, lease_ip, until = leases.get(name, (None, None, 0))
        if type(dns_id) is int and dns_id == lease_id and ip == lease_ip and until > int(time.time()):
            ips[ip] = until
    return {"version": 2, "issued": issued, "ips": ips}


def transaction(snapshot, now=None, require_timed=False):
    if type(snapshot) is not dict or set(snapshot) != {"version", "issued", "ips"}:
        raise ValueError("invalid snapshot")
    ver = snapshot["version"]
    if type(ver) is not int or ver not in ((2,) if require_timed else (1, 2)):
        raise ValueError("unknown snapshot version")
    now = int(time.time()) if now is None else now
    issued = snapshot["issued"]
    if type(issued) is not int or not 0 <= now - issued <= MAX_AGE:
        raise ValueError("stale or future snapshot")
    ips = snapshot["ips"]
    if (ver == 1 and not isinstance(ips, list)) or (ver == 2 and not isinstance(ips, dict)):
        raise ValueError("invalid lease list")
    if len(ips) > MAX_IPS:
        raise ValueError("too many leases")
    pairs = ((ip, issued + LEASE) for ip in ips) if ver == 1 else ips.items()
    families = {4: {}, 6: {}}
    for value, until in pairs:
        addr = public_ip(value)
        if type(until) is not int:
            raise ValueError("invalid expiry")
        ttl = min(issued + LEASE, until) - now
        if ttl > 0:
            key = str(addr)
            families[addr.version][key] = min(ttl, families[addr.version].get(key, ttl))
    lines = []
    for family in (4, 6):
        sel = f"inet {TABLE} allow{family}"
        lines.append(f"flush set {sel}")
        items = ", ".join(f"{ip} timeout {ttl}s" for ip, ttl in sorted(families[family].items()))
        if items:
            lines.append(f"add element {sel} {{ {items} }}")
    return "\n".join(lines) + "\n"


def init_rules(vpn_exit_ips=()):
    # VPN exclusions come before allows. An accidental lease cannot win.
    denies = []
    for value in vpn_exit_ips:
        addr = public_ip(value)
        family = "ip" if addr.version == 4 else "ip6"
        denies.append(f"        meta l4proto {{ tcp, udp }} th dport {PORT} {family} saddr {addr} counter drop\n")
    return f"""table inet {TABLE} {{
    set allow4 {{ type ipv4_addr; flags timeout; }}
    set allow6 {{ type ipv6_addr; flags timeout; }}
    chain check {{
        type filter hook input priority -25; policy accept;
{"".join(denies)}        meta l4proto {{ tcp, udp }} th dport {PORT} ip saddr @allow4 return
        meta l4proto {{ tcp, udp }} th dport {PORT} ip6 saddr @allow6 return
        meta l4proto {{ tcp, udp }} th dport {PORT} counter drop
    }}
}}
"""


async def export_snapshot(url, key_path, lease_db, panel_id):
    from panel_providers.dnsui_provider import DNSUIProvider
    path = Path(key_path)
    if path.stat().st_mode & 0o077:
        raise ValueError("the API token file must be private")
    key = path.read_text(encoding="utf-8").strip()
    if not key:
        raise ValueError("missing DNS-UI API token")
    payload = await collect(DNSUIProvider({"api_url": url, "api_password": key}), lease_db, panel_id)
    transaction(payload)  # validate before emitting and never send an expired snapshot
    return payload


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    exp = sub.add_parser("export")
    exp.add_argument("--url", required=True)
    exp.add_argument("--token-file", required=True)
    exp.add_argument("--lease-db", required=True)
    exp.add_argument("--panel-id", required=True, type=int)
    rules = sub.add_parser("init-rules", help="print empty, fail-closed staging rules; never applies them")
    rules.add_argument("--vpn-exit-ip", action="append", default=[])
    sub.add_parser("apply", help="read the snapshot from stdin; touch only the preinstalled staging sets")
    args = parser.parse_args()
    try:
        if args.action == "export":
            result = asyncio.run(export_snapshot(args.url, args.token_file, args.lease_db, args.panel_id))
            print(json.dumps(result, separators=(",", ":")))
        elif args.action == "init-rules":
            print(init_rules(args.vpn_exit_ip), end="")
        else:
            # The forced-command SSH wrapper is the writer; do not expose this on the web.
            if os.geteuid() != 0:
                raise ValueError("apply requires the staging rule owner's privileges")
            raw = sys.stdin.buffer.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("snapshot is too large")
            rules = transaction(json.loads(raw), require_timed=True)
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
