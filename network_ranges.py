"""Offline provider-published address ranges, for display only."""
from bisect import bisect_right
from dataclasses import dataclass
from datetime import date, datetime, timezone
from ipaddress import ip_address, ip_network
import re


# UTC retrieval date. The review interval is local, not a promise by a provider.
AS_OF = date(2026, 12, 31)
REVIEW_BY = date(2027, 1, 30)
# https://www.cloudflare.com/ips-v4 and https://www.cloudflare.com/ips-v6
# https://api.fastly.com/public-ip-list
# https://www.gstatic.com/ipranges/goog.json (syncToken 1798726136293)
PUBLISHED = {
    "Cloudflare": """
        173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18
        108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17
        162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 2400:cb00::/32
        2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32
    """.split(),
    "Fastly": """
        23.235.32.0/20 43.249.72.0/22 90.98.0.0/17 90.98.128.0/18 103.244.50.0/24 103.245.222.0/23
        103.245.224.0/24 104.156.80.0/20 140.248.64.0/18 140.248.128.0/17 146.75.0.0/17
        151.101.0.0/16 157.52.64.0/18 167.82.0.0/17 167.82.128.0/20 167.82.160.0/20 167.82.224.0/20
        172.111.64.0/18 185.31.16.0/22 199.27.72.0/21 199.232.0.0/16 2a04:4e40::/32 2a04:4e42::/31
        2a04:4e44::/32
    """.split(),
    "Google": """
        8.8.4.0/24 8.8.8.0/24 8.34.208.0/20 8.35.192.0/20 8.228.0.0/14 8.232.0.0/14 8.236.0.0/15
        23.236.48.0/20 23.251.128.0/19 34.0.0.0/15 34.2.0.0/16 34.3.0.0/23 34.3.3.0/24 34.3.4.0/24
        34.3.8.0/21 34.3.16.0/20 34.3.32.0/19 34.3.64.0/18 34.4.0.0/14 34.8.0.0/13 34.16.0.0/12
        34.32.0.0/11 34.64.0.0/10 34.128.0.0/10 35.184.0.0/13 35.192.0.0/14 35.196.0.0/15
        35.198.0.0/16 35.199.0.0/17 35.199.128.0/18 35.200.0.0/13 35.208.0.0/12 35.224.0.0/12
        35.240.0.0/13 35.252.0.0/14 64.15.112.0/20 64.233.160.0/19 66.102.0.0/20 66.249.64.0/19
        70.32.128.0/19 72.14.192.0/18 74.114.24.0/21 74.125.0.0/16 104.154.0.0/15 104.196.0.0/14
        104.237.160.0/19 107.167.160.0/19 107.178.192.0/18 108.59.80.0/20 108.170.192.0/18
        108.177.0.0/17 130.211.0.0/16 136.22.2.0/23 136.22.4.0/23 136.22.8.0/21 136.22.16.0/20
        136.22.160.0/20 136.22.176.0/21 136.22.184.0/23 136.22.186.0/24 136.23.0.0/17 136.64.0.0/11
        136.107.0.0/16 136.108.0.0/14 136.112.0.0/13 136.120.0.0/22 136.121.8.0/21 136.124.0.0/15
        142.250.0.0/15 146.148.0.0/17 152.238.0.0/16 152.239.128.0/17 162.120.128.0/17
        162.216.148.0/22 162.222.176.0/21 172.102.8.0/21 172.110.32.0/21 172.217.0.0/16
        172.253.0.0/16 173.194.0.0/16 173.255.112.0/20 177.176.0.0/16 177.178.0.0/15 177.208.0.0/15
        179.67.0.0/17 179.69.128.0/17 179.193.128.0/17 179.199.0.0/17 185.150.148.0/22
        186.242.0.0/17 186.245.0.0/16 187.78.0.0/17 187.79.0.0/17 187.126.128.0/17 189.24.128.0/17
        189.48.0.0/16 189.49.128.0/17 189.70.0.0/15 189.82.0.0/15 189.105.128.0/17 189.106.0.0/15
        191.0.128.0/17 191.2.0.0/15 191.40.128.0/17 191.44.128.0/17 191.45.128.0/17 191.46.0.0/15
        191.212.0.0/15 191.216.128.0/17 191.218.0.0/17 191.220.0.0/15 192.104.160.0/23
        192.158.28.0/22 192.178.0.0/15 193.186.4.0/24 199.36.154.0/23 199.36.156.0/24
        199.192.112.0/22 199.223.232.0/21 200.226.0.0/16 207.175.0.0/16 207.223.160.0/20
        208.65.152.0/22 208.68.108.0/22 208.81.188.0/22 208.117.224.0/19 209.85.128.0/17
        209.107.176.0/20 216.58.192.0/19 216.73.80.0/20 216.239.32.0/19 216.252.220.0/22
        2001:4860::/32 2404:6800::/32 2404:f340::/32 2600:1900::/29 2605:ef80::/32 2606:40::/32
        2606:73c0::/32 2607:1c0:241:40::/60 2607:1c0:300::/40 2607:f8b0::/32 2620:11a:a000::/40
        2620:120:e000::/40 2800:3f0::/32 2a00:1450::/32 2a03:ace0::/32 2c0f:fb50::/32
    """.split(),
}


def hostname(value):
    if not isinstance(value, str) or not value.isascii():
        return None
    host = value.lower().removesuffix(".")
    if len(host) > 253 or "." not in host or host.split(".")[-1].isdigit():
        return None
    if any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", part) for part in host.split(".")):
        return None
    try:
        ip_address(host)
    except ValueError:
        return host
    return None


@dataclass(frozen=True)
class Hint:
    provider: str
    prefix: str

    def current(self, today):
        return AS_OF <= today < REVIEW_BY

    def describe(self, today):
        state = "advisory" if self.current(today) else "stale" if today >= REVIEW_BY else "future dated"
        return (f"Network hint · {self.provider} published {self.prefix} · low confidence · "
                f"snapshot {AS_OF} · review by {REVIEW_BY} · {state} · recipient unverified")


def today():
    return datetime.now(timezone.utc).date()


def _index():
    # The bundled snapshot has no overlapping ranges. Keep only public
    # reference data here, never addresses seen in a watch.
    tables = {}
    for version in (4, 6):
        rows = []
        for name, prefixes in PUBLISHED.items():
            for prefix in prefixes:
                if (":" in prefix) != (version == 6):
                    continue
                net = ip_network(prefix)
                rows.append((int(net.network_address), int(net.broadcast_address), Hint(name, prefix)))
        rows.sort(key=lambda r: r[0])
        if any(a[1] >= b[0] for a, b in zip(rows, rows[1:])):
            raise ValueError("overlapping provider ranges")
        tables[version] = tuple(r[0] for r in rows), rows
    return tables


_INDEX = _index()


def lookup(address):
    """Identify a published range only. No hostname, service or tenant binding."""
    ip = ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    starts, rows = _INDEX[ip.version]
    value = int(ip)
    index = bisect_right(starts, value) - 1
    if index >= 0 and value <= rows[index][1]:
        return rows[index][2]
