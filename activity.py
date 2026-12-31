"""A bounded, opt-in activity window. All buckets are based on receipt time."""
from collections import OrderedDict
from dataclasses import dataclass
import time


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


def add(a, b):
    if a is None and b is None:
        return None
    return (a or 0) + (b or 0)


class History:
    """Owned by one Session. Callers use the session lock."""
    def __init__(self):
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

    def record(self, row, peer=None):
        second = int(time.monotonic())
        kind = row["event"]
        if kind == "GAP":
            self.rows[second, None] = Bucket(second, None, (), None, None, None, None, 0, 0, (), True)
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
        owner = row.get("subject", {})
        version = owner.get("version")
        service = row.get("destination", {}).get("service")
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
                                recent, bool(row.get("discontinuity") or (old and old.partial)))
        self.trim(second)

    def snapshot(self):
        now = int(time.monotonic()) if self.cutoff is None else self.cutoff
        self.trim(now)
        return now, tuple(self.rows.values()), self.dropped


def series(snapshot, app, minutes, width):
    """Empty buckets stay unknown. A gap is never rendered as a zero."""
    if type(minutes) is not int or not 1 <= minutes <= MAX_SECONDS // 60:
        raise ValueError("invalid range")
    end, rows, _ = snapshot
    first = end - minutes * 60 + 1
    step = max(1, (minutes * 60 + width - 1) // width)
    bins = [{} for _ in range((minutes * 60 + step - 1) // step)]
    for row in rows:
        if row.second < first or (app and row.app and app != row.app):
            continue
        cell = bins[(row.second - first) // step]
        cell.setdefault("rows", []).append(row)
        cell["partial"] = row.partial or cell.get("partial", False)
        for field in ("sent", "received", "flows", "blocks"):
            cell[field] = add(cell.get(field), getattr(row, field))
    return first, step, bins
