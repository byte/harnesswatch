"""Transport-neutral lifecycle accounting. A source removal need not mean TCP FIN."""
from collections import Counter, OrderedDict
from datetime import datetime
import ipaddress
import os
import time

from reports import APPS, OWNER_GAPS, bundle_function, image_id
import toolmap


def scoped_peer(address, port, include_local=False):
    ip = ipaddress.ip_address(address)
    ip = getattr(ip, "ipv4_mapped", None) or ip
    if (0 < port <= 65535 and not ip.is_multicast and not ip.is_unspecified
            and (include_local or ip.is_global)):
        return str(ip), port


def delta(value, before):
    if value is not None and before is not None and value >= before:
        return value - before


def mark_receive_gap(fields, old_rx, rx, sent_delta):
    # Only the receive observation is missing. A reset or ownership change
    # cannot establish continuity, even if the new sent count is higher.
    if sent_delta is not None and (old_rx is None or rx is None):
        fields["receive_only_gap"] = True


def byte_count(value):
    return "unknown" if value is None else f"{value} B"


class Continuity:
    """Compare adjacent clock samples in delivery order, independently of UI lag."""
    def __init__(self):
        self.previous = None

    def check(self, wall, continuous_ms, uptime_ms, span_ms, wall_limit=3000):
        previous = self.previous
        sleep = continuous_ms - uptime_ms
        offset = wall * 1000 - continuous_ms
        self.previous = wall, sleep, offset, span_ms
        if previous is None and span_ms < 250:
            return None
        before, old_sleep, old_offset, old_span = previous or self.previous
        uncertainty = span_ms + old_span
        elapsed = sleep - old_sleep
        shift = offset - old_offset
        if max(span_ms, old_span) >= 250:
            # Isolate an event if the clock reads themselves were interrupted.
            reason = "clock sample uncertain"
        elif abs(elapsed) > 250 + uncertainty:
            reason = "possible sleep or resume"
        elif abs(shift) > wall_limit + uncertainty:
            reason = "wall clock jump"
        else:
            return None
        return dict(reason=reason, previous_time=before if previous else None,
                    next_time=wall, clock_uncertainty_ms=round(uncertainty, 3),
                    sleep_change_ms=round(elapsed), wall_shift_ms=round(shift),
                    missing_flows=None)


def system_clocks():
    """Return paired sleep-inclusive and awake clocks in nanoseconds, if available."""
    if os.name == "nt":
        import ctypes as c
        kernel = c.WinDLL("kernel32")
        def timer(name):
            query = getattr(kernel, name)
            query.argtypes = [c.POINTER(c.c_uint64)]
            query.restype = None
            def read():
                count = c.c_uint64()
                query(c.byref(count))
                return count.value * 100
            return read
        return timer("QueryInterruptTimePrecise"), timer("QueryUnbiasedInterruptTimePrecise")
    if hasattr(time, "CLOCK_BOOTTIME"):
        return lambda: time.clock_gettime_ns(time.CLOCK_BOOTTIME), time.monotonic_ns
    return None


class WatchClock:
    """Check continuity in the collector thread, before any display queue."""
    def __init__(self):
        self.clock = Continuity()
        self.wall = self.stamp = None
        try:
            self.timers = system_clocks()
        except (OSError, AttributeError):
            self.timers = None

    def sample(self):
        start = time.monotonic_ns()
        if self.timers:
            try:
                boot = self.timers[0]()
                awake = self.timers[1]()
            except OSError:
                self.timers = None
        if not self.timers:
            # Retain wall-clock checks when no separate sleep clock exists.
            boot = awake = start
        self.wall = time.time_ns() / 1e9
        self.stamp = time.monotonic_ns()
        span = (self.stamp - start) / 1e6
        return self.clock.check(self.wall, boot / 1e6, awake / 1e6, span, wall_limit=2000)


def udp_measurement(fields):
    """The kernel can keep an earlier sendto peer even as counters advance."""
    fields.pop("ip", None)
    fields.pop("port", None)
    fields.update(counter_scope="socket", destination_known=False)


class SampledFlows:
    """Compare adjacent samples only. A tuple is not a kernel socket ID."""
    def __init__(self, monitor, time_basis="sampled process timestamp"):
        self.monitor = monitor
        self.time_basis = time_basis
        self.active = {}
        self.holders = {}
        self.processes = {}
        self.serial = self.process_serial = self.sample = 0
        self.interval = 1
        self.before = None

    def reset(self):
        self.interval += 1
        self.active.clear()
        self.holders.clear()
        self.processes.clear()
        self.monitor.sockets.clear()
        self.monitor.recent.clear()

    def begin(self):
        self.sample += 1
        self.before = sum(self.monitor.losses.values())

    def end(self, sock, reason):
        flow, _, _, _ = self.active.pop(sock)
        self.monitor.sockets.pop(sock, None)
        self.monitor.recent.discard(sock)
        self.monitor.send("END", sock[0][0], f"sampled flow {flow} | {reason} (estimated)",
                          flow=flow, reason=reason, estimated=True, interval=self.interval,
                          sample=self.sample, time_basis="sample processing")

    def complete(self):
        if self.before is None:
            return
        incomplete = sum(self.monitor.losses.values()) != self.before
        keep = {}
        self.holders.clear()
        for sock, (_, sample, process, socket_id) in list(self.active.items()):
            if sample != self.sample:
                reason = "missing from incomplete sample" if incomplete else "absent from next sample"
                self.end(sock, reason)
            else:
                keep[process] = self.processes[process]
                if socket_id is not None:
                    # An inherited TCP socket can keep its cumulative counters
                    # across a change of executable or process. Index only the
                    # preceding sweep and never select between multiple holders.
                    (_, *peer), _, proto, local = sock
                    key = proto, local, tuple(peer), socket_id
                    self.holders[key] = None if key in self.holders else sock
        self.processes = keep
        self.before = None

    def observe(self, stamp, app, pid, proto, local, peer, rx, tx, component, local_port=None,
                socket_id=None, counter_layer=None, function=None, process_identity=None):
        sock = (app, *peer), pid, proto, local
        hint = bundle_function(dict(component=component, function=function)) if function else None
        process = app, pid, component, hint, process_identity
        previous_sock = sock
        previous = self.active.get(sock)
        if previous is None and socket_id is not None:
            other = self.holders.get((proto, local, peer, socket_id))
            prior = self.active.get(other)
            if prior and prior[1] == self.sample - 1:
                previous_sock, previous = other, prior
        if previous is None and process_identity is not None:
            # An inherited tuple can also move between two harness families.
            # Check only the same PID/start pair and exact socket addresses.
            for family in APPS:
                other = (family, *peer), pid, proto, local
                if other in self.active:
                    previous_sock, previous = other, self.active[other]
                    break
        old = self.monitor.sockets.get(sock)
        reset = old is not None and any(
            value is not None and prior is not None and value < prior
            for value, prior in zip((rx, tx), old))
        replaced = bool(previous and previous[3] is not None and socket_id is not None
                        and previous[3] != socket_id)
        changed = bool(previous and (previous_sock != sock or previous[2][-1] != process_identity or
                                     (socket_id is not None and not replaced and process != previous[2])))
        if previous and (reset or replaced or process != previous[2]):
            if changed:
                reason = "process identity changed or unavailable"
                self.monitor.losses["owner discontinuity"] += 1
                self.monitor.send("GAP", "Monitor", "Sampled process identity changed or became unavailable. "
                                  "Bytes across the change withheld.", flow=previous[0], interval=self.interval)
            else:
                reason = "socket identity changed" if replaced else (
                    "counters decreased" if reset else "component changed")
                self.monitor.discontinuities[app] += 1
            self.end(previous_sock, reason)
            previous = None
        if not previous:
            self.serial += 1
            if process not in self.processes:
                self.process_serial += 1
                self.processes[process] = self.process_serial
        flow = previous[0] if previous else self.serial
        if socket_id is None and previous:
            socket_id = previous[3]
        self.active[sock] = flow, self.sample, process, socket_id
        self.monitor.observe(stamp, app, pid, proto, local, peer, rx, tx, component,
                             prior_socket=(None, None) if changed else None, sampled_flow=flow)
        fields = dict(at=stamp, flow=flow, ip=peer[0], port=peer[1], protocol=proto,
                      sample=self.sample, interval=self.interval, direction=None,
                      time_basis=self.time_basis,
                      counter_scope="sampled tuple")
        if counter_layer:
            fields["counter_layer"] = counter_layer
        label = f"sampled flow {flow} | {proto} {peer[0]} port {peer[1]}"
        if proto.startswith("udp"):
            fields.update(counter_scope="socket", peer_may_be_cached=True)
            label += " | socket address may be cached"
        if not previous:
            if self.monitor.include_local:
                fields["local_port"] = local_port
            owner = dict(component=component, confidence="inferred", method="sampled kernel path",
                         process=self.processes[process], lifetime="process start time",
                         user_scope="current user",
                         role="shared" if component == "shared ChatGPT host" else "socket-owner")
            if hint:
                owner["function"] = hint
                label += " | inferred " + hint
            if changed:
                # These cumulative counters may include the previous image's
                # traffic. Keep them only as a reference for the next sample.
                fields["counter_continuation"] = True
                label += " | process identity break, earlier bytes withheld"
                rx = tx = None
            self.monitor.send("FIRST", app, label, **fields, first_sent=tx, first_received=rx,
                              subject=owner, discontinuity=reset or replaced or changed)
        elif old != (rx, tx):
            ds, dr = delta(tx, old[1]), delta(rx, old[0])
            if proto.startswith("udp"):
                udp_measurement(fields)
                label = f"sampled flow {flow} | {proto} socket only | datagram peer unknown"
            else:
                mark_receive_gap(fields, old[0], rx, ds)
            self.monitor.send("TRANSFER", app,
                              f"{label} | sent {byte_count(ds)} received {byte_count(dr)} growth",
                              **fields, sent_delta=ds, received_delta=dr, discontinuity=None in (ds, dr))


class Flows:
    def __init__(self, monitor, include_local=False):
        self.monitor = monitor
        self.include_local = include_local
        self.active = {}
        # A UDP source can outlive a peer or idle timeout. Remember only the
        # last socket counters and flow token, never a filtered destination.
        self.udp_previous = {}
        self.inventory = {}
        self.processes = OrderedDict()
        self.serial = 0
        self.counts = Counter()
        self.tokens = {}
        self.next_process = 0
        self.dropped = 0
        self.undescribed = 0
        self.watch_failures = 0
        self.host_failures = Counter()
        self.diagnostics = None
        self.late_flows = 0
        self.interval = 1
        self.clock = Continuity()

    def reset(self, reason, **details):
        # Do not bridge counters or parent associations across missing data.
        self.interval += 1
        self.monitor.send("GAP", "Monitor", reason + ", starting a new coverage interval",
                          interval=self.interval, interrupted=len(self.active), **details)
        self.active.clear()
        self.udp_previous.clear()
        self.inventory.clear()
        self.processes.clear()
        self.tokens.clear()
        self.monitor.sockets.clear()
        self.monitor.recent.clear()

    def close(self, source, at, reason):
        item = self.active.pop(source, None)
        if not item:
            return
        self.monitor.sockets.pop(item["counter"], None)
        self.monitor.recent.discard(item["counter"])
        self.counts["closed"] += 1
        self.monitor.send("END", item["app"], f"flow {item['token']} | {reason}",
                          at=at, flow=item["token"], reason=reason)

    def expire(self, now):
        while self.processes:
            first = next(iter(self.processes))
            if now - self.processes[first]["seen"] < 60:
                break
            del self.processes[first]
            self.tokens.pop(first)

    def remember(self, owner):
        # Join only on kernel lifetime IDs within a short rolling window.
        now = time.monotonic()
        self.expire(now)
        name = owner["process"]
        identity = (owner["image"], owner.get("birth"), owner["app"])
        prior = self.processes.get(name)
        if prior and prior["identity"] != identity:
            del self.processes[name]
            self.tokens.pop(name)
        if name not in self.processes:
            if len(self.processes) >= 4096:
                stale, _ = self.processes.popitem(last=False)
                self.tokens.pop(stale)
            self.next_process += 1
            self.tokens[name] = self.next_process
            self.processes[name] = dict(identity=identity, parent=owner["parent"],
                                        edge=None, created=now)
        item = self.processes[name]
        item["seen"] = now
        self.processes.move_to_end(name)
        return item

    def subject(self, owner):
        name = owner["process"]
        item = self.remember(owner)
        if owner.get("component") == "tool":
            item["tool"] = True
            return dict(component=toolmap.component(owner), process=self.tokens[name], parent=None,
                        user_scope="current user", lifetime="kernel unique ID and executable image",
                        role="tool", image=owner["image"], version="unknown", confidence="inferred",
                        method=toolmap.METHOD, parents=[owner["app"]], root=owner["app"])
        chain = []
        visited = {name}
        parent_token = None
        while len(chain) < 12:
            parent = item["parent"]
            if parent in visited or parent not in self.processes or self.processes[parent].get("tool"):
                break
            token = self.tokens[parent]
            if item["edge"] is None:
                if time.monotonic() - item["created"] > 15:
                    break
                item["edge"] = token
            # A later exec or replacement must not inherit the previous edge.
            if item["edge"] != token:
                break
            visited.add(parent)
            parent_token = parent_token or token
            item = self.processes[parent]
            chain.append(item["identity"][2])
        image = image_id(owner["image"])
        lifetime = "kernel unique ID and executable image" if image else "kernel unique ID only"
        method = "kernel-path"
        if owner.get("exit_snapshot"):
            method = "exit snapshot and recent CLI image"
        elif owner.get("retired"):
            method = "recent kernel-path and socket image"
        function = bundle_function(owner)
        return dict(component=owner["component"], version=owner["version"],
                    process=self.tokens[name], parent=parent_token,
                    user_scope="current user", lifetime=lifetime,
                    role="shared" if owner["component"] == "shared-host" else "socket-owner",
                    image=image, confidence="inferred",
                    method=method,
                    parents=chain, root=chain[-1] if chain else None,
                    **({"function": function} if function else {}))

    def accept(self, e):
        if "uptimeMs" in e:
            gap = self.clock.check(e["at"], e["callbackNs"] / 1e6, e["uptimeMs"], e["spanMs"])
            if gap:
                self.reset(**gap)
        # Initial descriptions can contain placeholder zeros. Keep the final
        # counters from the initial update, never charge them as live growth.
        if e["kind"] == "flow" and e["initial"]:
            self.inventory[e["id"]] = e
            return
        if e["kind"] == "pulse":
            self.expire(time.monotonic())
            # Parent descriptions can follow children in startup inventory.
            for item in self.inventory.values():
                self.remember(item["owner"])
            for item in self.inventory.values():
                self.apply(item)
            self.inventory.clear()
        elif e.get("id") in self.inventory:
            self.apply(self.inventory.pop(e["id"]))
        self.apply(e)

    def apply(self, e):
        kind = e["kind"]
        if kind == "resumed" or (kind == "gap" and e["reason"] == "late native heartbeat"):
            age = e["heartbeat_age_ms"]
            previous = e["last_heartbeat"]
            last = (datetime.fromtimestamp(previous).astimezone().isoformat(timespec="seconds")
                    if previous is not None else "awaiting first heartbeat")
            fields = dict(interval=self.interval, last_heartbeat=previous,
                          heartbeat_age_ms=age, missing_flows=None)
            if kind == "resumed":
                self.monitor.send("RECOVER", "Monitor",
                                  f"Event heartbeat resumed | interval {age / 1000:.2f}s",
                                  recovered_at=e["at"], **fields)
            else:
                self.monitor.losses[e["reason"]] += 1
                self.monitor.send("GAP", "Monitor",
                                  f"Event heartbeat delayed over 5s, coverage degraded | last {last}"
                                  f" | elapsed {age / 1000:.2f}s | missing flows unknown", **fields)
            return
        if kind == "gap":
            self.monitor.loss(e["reason"], e.get("count", 1))
            if e["reason"] == "sequence":
                self.reset("missing native events")
            return
        at = datetime.fromtimestamp(e["at"]).astimezone().isoformat(timespec="milliseconds")
        if kind in ("pulse", "stale_pulse"):
            if "hostFailures" in e:
                available = e["hostFailures"] is not None
                if available != self.diagnostics:
                    if not available:
                        self.monitor.send("GAP", "Monitor", "System delivery counters unavailable")
                    elif self.diagnostics is False:
                        self.monitor.send("RECOVER", "Monitor", "System delivery counters resumed")
                    self.diagnostics = available
                if e["hostFailures"]:
                    self.host_failures.update(e["hostFailures"])
                    self.monitor.send("GAP", "Monitor",
                                      "macOS socket event delivery failed for one or more listeners. "
                                      "Affected apps and missing flow count unknown.",
                                      system_delivery_failures=e["hostFailures"], interval=self.interval)
            if e.get("watchFailures", 0) > self.watch_failures:
                self.watch_failures = e["watchFailures"]
                self.monitor.send("GAP", "Monitor",
                                  "Process notifications unavailable for some owners. "
                                  "Fast executable changes may be missed.",
                                  unavailable_process_watches=self.watch_failures)
            if e.get("undescribed", 0) > self.undescribed:
                self.undescribed = e["undescribed"]
                self.monitor.send("GAP", "Monitor",
                                  "OS removed a source before metadata arrived, affected app unknown")
            if e["dropped"] > self.dropped:
                self.monitor.loss("native pipe drops", e["dropped"] - self.dropped)
                self.dropped = e["dropped"]
            if kind == "stale_pulse":
                return
            for source, item in list(self.active.items()):
                if item["udp"] and e["at"] - item["last"] >= 60:
                    self.close(source, at, "UDP idle 60s (estimated)")
            return
        source = e["id"]
        if kind in ("end", "owner_changed"):
            self.udp_previous.pop(source, None)
        if kind == "owner_changed":
            name = e["process"]
            previous = self.processes.get(name)
            if previous and previous["identity"][0] == e["image"]:
                del self.processes[name]
                self.tokens.pop(name, None)
            item = self.active.get(source)
            if item:
                self.close(source, at, "owner identity changed or could not be revalidated")
            self.monitor.losses["owner discontinuity"] += 1
            self.monitor.send("GAP", "Monitor",
                              "Socket ownership changed or could not be revalidated. "
                              "Further bytes on this socket withheld.",
                              at=at, flow=item["token"] if item else None, interval=self.interval)
            return
        if kind == "unverified":
            self.serial += 1
            self.monitor.loss("unverified owner")
            hint = e["hint"] if e["hint"] in APPS else "unknown"
            proto = e["proto"] if e["proto"] in ("TCP", "UDP") else "unknown"
            code = e.get("gap")
            if not isinstance(code, str) or code not in OWNER_GAPS:
                code = "lookup"
            self.monitor.send("UNVERIFIED", "Monitor",
                              f"flow {self.serial} | {proto} | name hint {hint} | "
                              f"{OWNER_GAPS[code]}, destination withheld", at=at, flow=self.serial,
                              subject=dict(confidence="name-only", candidate=hint),
                              protocol=proto.lower(), owner_gap=code, source_sequence=e["seq"])
            return
        if kind == "end":
            self.close(source, at, "source removed")
            return
        if kind != "flow":
            raise ValueError("unknown event")
        owner = e["owner"]
        app = owner["app"]
        if not e["port"] or not e["ip"]:
            prior = self.udp_previous.get(source)
            continued = prior is not None
            self.udp_previous[source] = (None, e["rx"], e["tx"])
            proto = "udp"
            if e["ip"]:
                proto += str(ipaddress.ip_address(e["ip"]).version)
            previous = self.active.get(source)
            if previous and previous["peer"] is not None:
                self.close(source, at, "peer no longer visible")
            elif previous and previous["protocol"] != proto:
                self.close(source, at, "UDP address family changed or unavailable")
            counters = e["rx"], e["tx"]
            fields = dict(at=at, protocol=proto, source_sequence=e["seq"],
                          initial_inventory=bool(e["initial"]), interval=self.interval,
                          time_basis="native callback", destination_known=False, counter_scope="socket")
            if source not in self.active:
                self.serial += 1
                self.counts["unknown"] += 1
                # An estimated idle end or a family change can split one
                # addressless socket. Only bridge readings from that same scope.
                before = prior[1:] if prior and prior[0] is None and prior[1:] != (None, None) else counters
                self.active[source] = dict(token=self.serial, app=app, peer=None, counter=None,
                                           udp=True, last=e["at"], counters=before, protocol=proto)
                self.monitor.loss("unknown UDP destination")
                self.monitor.send_missing_udp(
                    "UNKNOWN", app, f"flow {self.serial} | {proto} sent, peer unavailable"
                    f" | {'continued' if continued else 'first'} sent counter {byte_count(e['tx'])}", flow=self.serial,
                    subject=self.subject(owner), first_sent=e["tx"], counter_continuation=continued,
                    first_received=e["rx"], **fields)
            item = self.active[source]
            item["last"] = e["at"]
            if item["counters"] != counters:
                rx, tx = item["counters"]
                dr, ds = delta(e["rx"], rx), delta(e["tx"], tx)
                item["counters"] = counters
                self.monitor.send_missing_udp(
                    "TRANSFER", app, f"flow {item['token']} | {proto} peer unavailable | "
                    f"sent {byte_count(ds)} received {byte_count(dr)} growth", flow=item["token"],
                    sent_delta=ds, received_delta=dr, **fields, discontinuity=dr is None or ds is None)
            return
        addr = ipaddress.ip_address(e["ip"])
        addr = getattr(addr, "ipv4_mapped", None) or addr
        peer = (str(addr), e["port"])
        proto = e["proto"].lower() + str(addr.version)
        current = self.active.get(source)
        if current and current["peer"] != peer:
            self.close(source, at, "peer changed")
            current = None
        if addr.is_multicast or addr.is_unspecified or (not self.include_local and not addr.is_global):
            if e["proto"] == "UDP":
                self.udp_previous[source] = (None, None, None)
            return
        if current is None:
            self.serial += 1
            token = self.serial
            counter = ((app, *peer), owner["process"], proto, token)
            current = dict(token=token, app=app, peer=peer, counter=counter,
                           udp=proto.startswith("udp"), states=set(), last=e["at"])
            self.active[source] = current
            self.counts["first"] += 1
        else:
            token = current["token"]
        current["last"] = e["at"]
        old = self.monitor.sockets.get(current["counter"])
        rx, tx = e["rx"], e["tx"]
        prior = None
        if current["udp"]:
            if old is None:
                prior = self.udp_previous.get(source)
                if prior and prior[0] is None:
                    # Never carry addressless or filtered traffic into peer totals.
                    prior = (None, None, None)
            self.udp_previous[source] = token, rx, tx
        self.monitor.observe(at, app, owner["process"], proto, token, peer, rx, tx,
                             owner["component"], prior[1:] if prior else None)
        fields = dict(at=at, flow=token, protocol=proto, ip=peer[0], port=peer[1],
                      time_basis="native callback", transport_state=e["state"] or None,
                      source_sequence=e["seq"], interval=self.interval, initial_inventory=bool(e["initial"]),
                      direction="outbound" if e["state"] == "SynSent" or e["attempts"] else None)
        label = f"flow {token} | {proto} {peer[0]} port {peer[1]}"
        if current["udp"]:
            fields.update(counter_scope="socket", peer_may_be_cached=True)
            label += " | socket address may be cached"
        if old is None:
            subject = self.subject(owner)
            if owner.get("exit_snapshot"):
                label += " | inferred from exit snapshot and recent CLI image"
                self.counts["exit_snapshot"] += 1
            if not subject["image"]:
                label += " | image ID unavailable"
                self.counts["missing_image"] += 1
            age = e.get("ageMs")
            fields["socket_age_ms"] = age
            if "callbackNs" in e and "pipeNs" in e:
                fields.update(native_callback_ns=e["callbackNs"], pipe_read_ns=e["pipeNs"],
                              clock_sample_span_ms=e.get("spanMs"))
            if self.include_local:
                fields["local_port"] = e.get("local") or None
            if not e["initial"] and age is not None and age >= 500:
                self.late_flows += 1
                if self.late_flows == 1:
                    self.monitor.send("GAP", "Monitor",
                                      "Peer first seen over 500 ms after socket creation. "
                                      "Delayed callbacks or socket reuse possible.")
            if prior:
                fields.update(counter_continuation=True, counter_scope="socket")
                label += " | continued UDP socket, counters span peer intervals"
            function = subject.get("function")
            self.monitor.send("FIRST", app, label + " | " + subject["component"] +
                              (" | inferred " + function if function else "") +
                              (" | inferred from local tool map and live ancestry" if subject["role"] == "tool" else "") +
                              (" | startup inventory" if e["initial"] else ""),
                              **fields, subject=subject, first_received=rx, first_sent=tx)
        if prior:
            previous, before_rx, before_tx = prior
            dr, ds = delta(rx, before_rx), delta(tx, before_tx)
            if (rx, tx) != (before_rx, before_tx) or previous is None:
                # A callback may cover multiple datagrams on either side of
                # the transition. Keep this delta off both peer records.
                self.monitor.send("TRANSFER", app, f"{proto} socket across peer intervals | "
                                  f"sent {byte_count(ds)} received {byte_count(dr)} growth | peer unavailable",
                                  at=at, protocol=proto, interval=self.interval,
                                  prior_flow=previous, next_flow=token, source_sequence=e["seq"],
                                  counter_scope="socket", destination_known=False,
                                  sent_delta=ds, received_delta=dr,
                                  discontinuity=dr is None or ds is None)
        if current["udp"]:
            states = ()
        else:
            states = (
                ("ATTEMPT", e["state"] == "SynSent" or e["attempts"]),
                ("CONNECTED", e["state"] == "Established" or e["established"]),
                ("CLOSED", e["state"] == "Closed"))
        for event, supported in states:
            if supported and event not in current["states"]:
                current["states"].add(event)
                if e["initial"]:
                    continue
                self.counts[event] += 1
                self.monitor.send(event, app, label, **fields)
        if old and old != (rx, tx):
            dr, ds = delta(rx, old[0]), delta(tx, old[1])
            if current["udp"]:
                udp_measurement(fields)
                label = f"flow {token} | {proto} socket only | datagram peer unknown"
            else:
                mark_receive_gap(fields, old[0], rx, ds)
            self.monitor.send("TRANSFER", app, label + f" | sent {byte_count(ds)} received {byte_count(dr)} growth",
                              **fields, sent_delta=ds, received_delta=dr,
                              discontinuity=dr is None or ds is None)
