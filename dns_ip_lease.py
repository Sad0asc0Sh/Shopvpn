"""Shopvpn pilot IP leases. DNS-UI remains the source for approved IP ownership."""
import asyncio
import os
import sqlite3
import stat
from contextlib import asynccontextmanager, closing
from pathlib import Path


class LeaseBusy(Exception):
    pass


def deadline(value, plan_end, now):
    if type(plan_end) is not int or plan_end <= now:
        raise ValueError("no active plan with a known expiry")
    if value == "plan":
        return plan_end
    if type(value) is not int or not 1 <= value <= 24 * 365:
        raise ValueError("choose 1 to 8760 hours, or plan end")
    return min(plan_end, now + value * 3600)


def _connect(path):
    p = Path(path)
    if not p.is_absolute() or not p.parent.is_dir() or p.parent.stat().st_mode & 0o077:
        raise ValueError("lease storage must be in a private, pre-created directory")
    fd = os.open(p, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        mode = os.fstat(fd).st_mode
        if not stat.S_ISREG(mode) or mode & 0o077:
            raise ValueError("lease storage must be a private file")
    finally:
        os.close(fd)
    cx = sqlite3.connect(p, timeout=2.0)
    try:
        with cx:
            cx.execute("""CREATE TABLE IF NOT EXISTS ip_lease (
                panel_id INTEGER NOT NULL, dns_name TEXT NOT NULL, dns_id INTEGER NOT NULL,
                ip TEXT NOT NULL, until INTEGER NOT NULL, PRIMARY KEY(panel_id,dns_name))""")
    except BaseException:
        cx.close()
        raise
    return cx


@asynccontextmanager
async def serialized(path, panel_id, config_id):
    import fcntl
    with closing(_connect(path)):
        pass
    name = Path(path).with_name(f".dns-lease-{int(panel_id)}-{int(config_id)}.lock")
    fd = os.open(name, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        for _ in range(20):
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                await asyncio.sleep(0.1)
        else:
            raise LeaseBusy()
        yield
    finally:
        os.close(fd)


def replace(path, panel_id, dns_name, dns_id, ip, until):
    with closing(_connect(path)) as cx, cx:
        cx.execute("""INSERT INTO ip_lease(panel_id,dns_name,dns_id,ip,until) VALUES(?,?,?,?,?)
                ON CONFLICT(panel_id,dns_name) DO UPDATE SET
                dns_id=excluded.dns_id, ip=excluded.ip, until=excluded.until""",
                   (int(panel_id), dns_name, int(dns_id), ip, int(until)))


def for_panel(path, panel_id):
    with closing(_connect(path)) as cx:
        return {name: (dns_id, ip, until) for name, dns_id, ip, until in cx.execute(
            "SELECT dns_name,dns_id,ip,until FROM ip_lease WHERE panel_id=?", (int(panel_id),))}


def registered(path, panel_id, dns_name, ip):
    with closing(_connect(path)) as cx:
        row = cx.execute("SELECT until FROM ip_lease WHERE panel_id=? AND dns_name=? AND ip=?",
                         (int(panel_id), dns_name, ip)).fetchone()
        return row[0] if row else None
