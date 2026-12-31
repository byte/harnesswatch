"""A bounded, opt-in activity window. All buckets are based on receipt time."""
from collections import OrderedDict
from dataclasses import dataclass
import time

import versions


MAX_BUCKETS = 16384
MAX_SECONDS = 7 * 86400


@dataclass(frozen=True)
class Bucket:
    second: int
    app: str
    peer: tuple
    service: str
    version: str
    sent: int
    received: int
    flows: int
    blocks: int
    recent: tuple
    partial: bool
    source: str = "events"
    watch: int = 0


def add(a, b):
    if a is None and b is None:
        return None
    return (a or 0) + (b or 0)


class History:
    """Owned by one Session. Callers use the session lock."""
    def __init__(self, wall=False):
        self.sink = None
        self.wall = wall
        self.rows = OrderedDict()
        self.dropped = 0
        self.cutoff = None

    def trim(self, now):
        while self.rows:
            oldest = next(iter(self.rows))
            if oldest[0] > now - MAX_SECONDS and len(self.rows) <= MAX_BUCKETS:
                break
            self.rows.popitem(last=False)
            self.dropped += 1

    def clear(self, app):
        if app:
            self.rows = OrderedDict((key, row) for key, row in self.rows.items() if row.app != app)
        else:
            self.rows.clear()
            self.dropped = 0

    def record(self, row, peer=None, group=None):
        if self.sink is not None:
            self.sink.record(row, peer, group)
        second = int(time.time() if self.wall else time.monotonic())
        kind = row["event"]
        if kind == "GAP":
            self.rows[second, None] = Bucket(second, None, (), None, None, None, None, 0, 0, (), True, row["source"])
            self.trim(second)
            return
        if not peer or kind not in ("FIRST", "TRANSFER", "TCP_IO", "DECISION", "TARGET"):
            return
        sent = received = None
        if kind == "TRANSFER" and peer.key[3].startswith("tcp"):
            sent, received = row.get("sent_delta"), row.get("received_delta")
        elif kind == "TCP_IO":
            if row["operation"] == "write":
                sent = row["tcp_bytes"]
            else:
                received = row["tcp_bytes"]
        # Delta records generally carry no attribution of their own. Use
        # only the group bound to this flow, never the latest peer owner.
        owner = group.owner if group else row.get("subject", {})
        destination = group.destination if group else row.get("destination", {})
        version = owner.get("version")
        service = destination.get("service")
        key = second, peer.key, version, service
        old = self.rows.get(key)
        recent = old.recent if old else ()
        if "flow" in row and row["flow"] not in recent:
            recent = (row["flow"], *recent[:11])
        self.rows[key] = Bucket(second, peer.key[0], peer.key, service, version,
                                add(old.sent if old else None, sent),
                                add(old.received if old else None, received),
                                (old.flows if old else 0) + int(kind == "FIRST"),
                                add(old.blocks if old else None,
                                    int(row["outcome"] == "blocked") if kind == "DECISION" else None),
                                recent, bool(row.get("discontinuity") or (old and old.partial)), row["source"])
        self.trim(second)

    def snapshot(self):
        now = int(time.monotonic()) if self.cutoff is None else self.cutoff
        self.trim(now)
        return now, tuple(self.rows.values()), self.dropped


def address(row):
    _, host, port, _ = row.peer
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def series(snapshot, app, minutes, width, *, gaps=None, top=None, limit=None):
    """Filter at receipt-second resolution before merging into display bars."""
    if type(minutes) is not int or not 1 <= minutes <= MAX_SECONDS // 60:
        raise ValueError("invalid range")
    end, rows, _ = snapshot
    first = end - minutes * 60 + 1
    step = max(1, (minutes * 60 + width - 1) // width)
    bins = [{} for _ in range((minutes * 60 + step - 1) // step)]
    if gaps is None:
        gaps = {r.second for r in rows if not r.app and r.partial}
    seen = set()
    for row in rows:
        if not first <= row.second <= end or (app and row.app and app != row.app):
            continue
        cell = bins[(row.second - first) // step]
        detail = cell.setdefault("rows", [])
        detail.append(row)
        if limit and len(detail) > limit:
            del detail[0]
            cell["truncated"] = True
        marker = row.app, row.version
        if versions.numeric(row.version) and marker not in seen and len(seen) < 512:
            seen.add(marker)
            cell.setdefault("versions", []).append(marker)
        incomplete = row.partial or row.second in gaps
        cell["partial"] = incomplete or cell.get("partial", False)
        for field in ("sent", "received", "flows", "blocks"):
            value = getattr(row, field)
            if incomplete and field in ("sent", "received"):
                value = None
            cell[field] = add(cell.get(field), value)
        if top is not None and not incomplete and (row.sent or row.received):
            name = row.service or address(row)
            if name in top or len(top) < MAX_BUCKETS:
                top[name] += (row.sent or 0) + (row.received or 0)
            else:
                cell["rank_limit"] = True
    return first, step, bins
