"""Generate, never install, a scoped Xray block for dedicated Smart DNS addresses."""
import argparse
import ipaddress
import json
import re


def rule_fragment(inbound, endpoints):
    if not re.fullmatch(r"[A-Za-z0-9_.:-]{1,80}", inbound):
        raise ValueError("use one explicit VPN inbound tag")
    tag = "shopvpn-pilot-smartdns-block"
    rules = []
    seen = set()
    for addr, port in endpoints:
        address = ipaddress.ip_address(addr)
        if "%" in addr or not address.is_global or address.is_multicast:
            raise ValueError("use one dedicated public resolver or relay address")
        if not 1 <= int(port) <= 65535:
            raise ValueError("invalid port")
        key = (str(address), int(port))
        if key in seen:
            continue
        seen.add(key)
        rules.append({"type": "field", "inboundTag": [inbound], "ip": [str(address)],
                      "port": int(port), "network": "tcp,udp", "outboundTag": tag})
    if not rules:
        raise ValueError("at least one dedicated endpoint is required")
    return {"routing": {"rules": rules}, "outbounds": [{"tag": tag, "protocol": "blackhole"}]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--inbound-tag", required=True)
    p.add_argument("--endpoint", nargs=2, action="append", metavar=("IP", "PORT"), required=True,
                   help="Use only dedicated Smart DNS endpoints; never a shared website or admin panel.")
    cfg = p.parse_args()
    print(json.dumps(rule_fragment(cfg.inbound_tag, cfg.endpoint), indent=2))


if __name__ == "__main__":
    main()
