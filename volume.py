"""Optional per-watch TCP sent-byte threshold. Does not inspect content."""
from collections import Counter


def receive_only_gap(kind, fields):
    """Accept only explicit, consistent evidence that sent growth is intact."""
    return (kind == "TRANSFER" and fields.get("receive_only_gap") is True
            and fields.get("protocol") in ("tcp4", "tcp6")
            and fields.get("discontinuity") is True
            and "received_delta" in fields and fields["received_delta"] is None
            and type(fields.get("sent_delta")) is int and 0 <= fields["sent_delta"] < 2**64
            and "next_flow" not in fields and "prior_flow" not in fields
            and fields.get("destination_known", True) is True and fields.get("counter_scope") != "socket")


class UploadWatch:
    def __init__(self, threshold):
        if type(threshold) is not int or not 1 <= threshold <= 2**63 - 1:
            raise ValueError("invalid upload threshold")
        self.threshold = threshold
        self.totals = Counter()
        self.crossings = {}

    def observe(self, kind, app, fields):
        if (fields.get("protocol") not in ("tcp4", "tcp6") or "next_flow" in fields
                or fields.get("destination_known") is False or fields.get("counter_scope") == "socket"):
            return
        if (fields.get("discontinuity") or "receive_only_gap" in fields) and not receive_only_gap(kind, fields):
            return
        if kind == "TRANSFER":
            value = fields.get("sent_delta")
        elif kind == "TCP_IO" and fields.get("operation") == "write":
            value = fields.get("tcp_bytes")
        else:
            return
        if type(value) is not int or value < 0:
            return
        before = self.totals[app]
        self.totals[app] += value
        if before < self.threshold <= self.totals[app]:
            alert = (f"TCP upload threshold reached · {self.totals[app]:,} B observed across the harness"
                     f" · threshold {self.threshold:,} B · content and delivery unknown")
            self.crossings[app] = alert
            return alert

    def show(self):
        print(f"TCP upload threshold per harness {self.threshold:,} B | growth or socket writes only")
        print("First readings, interrupted sends and UDP excluded. Missing observations can undercount.")
        if not self.totals:
            print("No eligible measurements")
        for app, total in sorted(self.totals.items()):
            print(f"  {app} · {total:,} B measured")
            if app in self.crossings:
                print("   ", self.crossings[app])
