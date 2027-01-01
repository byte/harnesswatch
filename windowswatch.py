"""Windows owner-PID TCP and UDP tables. Bind native functions only on Windows."""
from collections import Counter
import ctypes as c
import ipaddress
import struct
import time

from flows import scoped_peer
from portable import NAMES, Snapshot


DWORD = c.c_uint32
PTR = c.c_void_p


def function(lib, name, result, *arguments):
    call = getattr(lib, name)
    call.argtypes = arguments
    call.restype = result
    return call


def check(success):
    if not success:
        raise c.WinError(c.get_last_error())


class Api:
    def __init__(self):
        self.kernel = c.WinDLL("kernel32", use_last_error=True)
        self.security = c.WinDLL("advapi32", use_last_error=True)
        self.close = function(self.kernel, "CloseHandle", c.c_int, PTR)
        self.free = function(self.kernel, "LocalFree", PTR, PTR)
        self.sid = self.user(PTR(-1))  # GetCurrentProcess pseudo-handle

    def user(self, process):
        token = PTR()
        check(function(self.security, "OpenProcessToken", c.c_int, PTR, DWORD, PTR)(
            process, 8, c.byref(token)))  # TOKEN_QUERY
        try:
            info = c.create_string_buffer(1024)
            length = DWORD()
            check(function(self.security, "GetTokenInformation", c.c_int, PTR, DWORD, PTR, DWORD, PTR)(
                token, 1, info, len(info), c.byref(length)))  # TokenUser
            sid = PTR.from_buffer(info)
            return self.sid_string(sid)
        finally:
            self.close(token)

    def sid_string(self, sid):
        string = c.c_wchar_p()
        check(function(self.security, "ConvertSidToStringSidW", c.c_int, PTR, PTR)(
            sid, c.byref(string)))
        try:
            return string.value
        finally:
            self.free(string)


class Tables(Api):
    def __init__(self):
        super().__init__()
        self.ip = ip = c.WinDLL("iphlpapi", use_last_error=True)
        self.tcp = function(ip, "GetExtendedTcpTable", DWORD, PTR, PTR, c.c_int, DWORD, DWORD, DWORD)
        self.udp = function(ip, "GetExtendedUdpTable", DWORD, PTR, PTR, c.c_int, DWORD, DWORD, DWORD)
        self.open = function(self.kernel, "OpenProcess", PTR, DWORD, c.c_int, DWORD)
        self.times = function(self.kernel, "GetProcessTimes", c.c_int, PTR, PTR, PTR, PTR, PTR)
        self.image = function(self.kernel, "QueryFullProcessImageNameW", c.c_int, PTR, DWORD, PTR, PTR)
        self.clock = function(self.kernel, "GetSystemTimePreciseAsFileTime", None, PTR)
        self.wait = function(self.kernel, "WaitForSingleObject", DWORD, PTR, DWORD)

    def timestamp(self):
        value = c.c_uint64()
        self.clock(c.byref(value))
        return value.value

    def read(self, v6, udp=False, *, module=False):
        size = DWORD()
        data = None
        for _ in range(4):
            # UDP_TABLE_OWNER_PID or TCP_TABLE_OWNER_{PID,MODULE}_CONNECTIONS.
            query, kind = (self.udp, 1) if udp else (self.tcp, 7 if module else 4)
            error = query(data, c.byref(size), False, 23 if v6 else 2, kind, 0)
            if error == 0 and data is not None:
                if not 4 <= size.value <= len(data):
                    raise ValueError
                return data[:size.value]
            if error != 122 or not 4 <= size.value <= 16 * 1024 * 1024:
                raise c.WinError(error)
            data = c.create_string_buffer(size.value)
        raise OSError("unstable socket table")

    def connections(self, v6):
        return self.read(v6, module=True)

    def statistics(self, v6, key):
        # TCP_ESTATS_DATA_RW_v0 and TCP_ESTATS_DATA_ROD_v0. The latter
        # is undefined even on success unless EnableCollection is TRUE.
        name = "GetPerTcp6ConnectionEStats" if v6 else "GetPerTcpConnectionEStats"
        try:
            query = function(self.ip, name, DWORD, PTR, DWORD, PTR, DWORD, DWORD,
                             PTR, DWORD, DWORD, PTR, DWORD, DWORD)
        except AttributeError as exc:
            raise OSError("EStats unavailable") from exc
        enabled = c.c_ubyte()
        data = (c.c_uint64 * 12)()
        error = query(c.create_string_buffer(key), 1, c.byref(enabled), 0, 1,
                      None, 0, 0, c.byref(data), 0, c.sizeof(data))
        if error == 5:
            raise PermissionError
        if error or enabled.value != 1:
            return None
        return data[2], data[0]  # DataBytesIn, DataBytesOut

    def owner(self, pid, before, *, expected_image=None):
        # PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
        process = self.open(0x101000, False, pid)
        check(process)
        try:
            if self.user(process) != self.sid:
                return None
            created, exited, kernel, user = (c.c_uint64() for _ in range(4))
            check(self.times(process, c.byref(created), c.byref(exited),
                             c.byref(kernel), c.byref(user)))
            if not 0 < created.value < before or exited.value:
                raise ProcessLookupError
            image = c.create_unicode_buffer(32768)
            size = DWORD(len(image))
            # Security audit events supply an NT device path. Query the same
            # representation and compare the entire image, never just the name.
            native = expected_image is not None
            check(self.image(process, int(native), image, c.byref(size)))
            if native and image.value.lower() != expected_image.lower():
                raise ProcessLookupError
            if self.wait(process, 0) != 258:  # WAIT_TIMEOUT means still running
                raise ProcessLookupError
            shared = image.value.lower().endswith("\\chatgpt.exe")
            return identify(image.value), created.value, shared
        finally:
            self.close(process)


def identify(path):
    name = path.rsplit("\\", 1)[-1].lower()
    if not name.endswith(".exe"):
        return None
    if path.lower().endswith((r"\.grok\downloads\grok-windows-x86_64.exe",
                              r"\.grok\downloads\grok-windows-aarch64.exe")):
        return "Grok"
    return NAMES.get(name[:-4]) or {"chatgpt.exe": "Codex"}.get(name)


def rows(data, v6, include_local=False):
    for pid, local, peer, _, _ in tcp_rows(data, v6, include_local):
        yield pid, local, peer


def tcp_rows(data, v6, include_local, module=False):
    # OWNER_MODULE appends an aligned bind FILETIME and 16 opaque
    # ULONGLONGs to the OWNER_PID prefix. Skip the opaque array.
    prefix = 56 if v6 else 24
    offset = 8 if module else 4
    stride = prefix + (136 if module else 0)
    if len(data) < 4:
        raise ValueError
    count, = struct.unpack_from("<I", data)
    if count and count * stride + offset > len(data):
        raise ValueError
    starts = range(offset, offset + count * stride, stride)
    return parse_tcp(data, v6, include_local, module, prefix, starts)


def parse_tcp(data, v6, include_local, module, prefix, starts):
    for start in starts:
        row = data[start:start + prefix]
        if v6:
            local, remote = row[:16], row[24:40]
            port, target = 20, 44
            state, pid = struct.unpack_from("<II", row, 48)
            # MIB_TCP6ROW puts State first. Retain both scope IDs.
            key = row[48:52] + row[:48]
        else:
            local, remote = row[4:8], row[12:16]
            port, target = 8, 16
            state, = struct.unpack_from("<I", row)
            pid, = struct.unpack_from("<I", row, 20)
            key = row[:20]
        number = int.from_bytes(row[port:port+2], "big")
        if not pid or not number or not 3 <= state <= 10:
            continue
        peer = scoped_peer(remote, int.from_bytes(row[target:target+2], "big"), include_local)
        if peer:
            born = struct.unpack_from("<Q", data, start + prefix)[0] if module else 0
            yield pid, (str(ipaddress.ip_address(local)), number), peer, born, key


def connections(api, v6, include_local):
    # Both iterators use the same immutable OS table, even on fallback.
    def passes(data, module):
        return (tcp_rows(data, v6, include_local, module),
                tcp_rows(data, v6, include_local, module))

    if hasattr(api, "connections"):
        try:
            return passes(api.connections(v6), True)
        except (ValueError, OSError):
            pass  # Retain peer visibility via the smaller OWNER_PID table.
    return passes(api.read(v6), False)


def exclude_conflicts(candidates, entries, result):
    # Revisit the same buffered table. Keep only candidate endpoint pairs.
    # A conflicting PID may have been unreadable or outside harness scope.
    # TCP state is not part of the endpoint, and can change during a read.
    owners = {(row[3], row[4]): row[1][0] for row in candidates}
    for pid, local, peer, _, _ in entries:
        pair = local, peer
        if pair in owners and owners[pair] != pid:
            owners[pair] = None
    for row in tuple(candidates):
        if owners[row[3], row[4]] is None:
            result.unresolved += 1
            del candidates[row]


def measure(api, v6, before, owners, candidates, result):
    # Limit secondary lookups per family. A table row by itself has no
    # byte counts. Only read an established tuple with a unique bind.
    pending = {}
    keys = Counter()
    for row, info in candidates.items():
        if info:
            result.socket_ids[row] = info[0]
            keys[info[1]] += 1
    deadline = time.monotonic() + .1
    attempts = 0
    for row, info in candidates.items():
        if not info:
            continue
        born, key = info
        if attempts >= 64 or time.monotonic() >= deadline:
            break
        if keys[key] != 1 or key[0] != 5:
            continue
        attempts += 1
        try:
            reading = api.statistics(v6, key)
        except PermissionError:
            result.counter_status = "permission denied"
            break
        except OSError:
            break
        if reading is not None:
            pending[row[3], row[4]] = row, born, key, reading
    if not pending:
        return

    # EStats looks up the tuple alone. Require the same tuple, bind time,
    # PID and live owner on the far side of the measurement.
    try:
        confirmed = {}
        for pid, local, peer, born, key in tcp_rows(api.connections(v6), v6, True, module=True):
            pair = local, peer
            if pair in pending:
                confirmed[pair] = (pid, born, key) if pair not in confirmed else None
    except (ValueError, OSError):
        return
    verified = {}
    for pair, (row, born, key, reading) in pending.items():
        pid = row[1][0]
        if pair in confirmed and confirmed[pair] is None:
            result.unresolved += 1
        if confirmed.get(pair) != (pid, born, key):
            continue
        if pid not in verified:
            try:
                verified[pid] = api.owner(pid, before) == owners[pid]
            except OSError:
                verified[pid] = False
        if verified[pid]:
            result.counters[row] = (born, *reading)

def udp_rows(data, v6):
    # MIB_UDP[6]ROW_OWNER_PID exposes a binding only. Discard the local
    # address and port. Never infer whether a datagram was exchanged.
    stride = 28 if v6 else 12
    if len(data) < 4:
        raise ValueError
    count, = struct.unpack_from("<I", data)
    if count > (len(data) - 4) // stride:
        raise ValueError
    for index in range(count):
        end = 4 + (index + 1) * stride
        pid, = struct.unpack_from("<I", data, end - 4)
        if pid and any(data[end-8:end-6]):
            yield pid, None, None


def snapshot(api=None, *, include_local=False):
    api = api or Tables()
    result = Snapshot()
    protocols = ("tcp4", "tcp6", "udp4", "udp6") if include_local else ("tcp4", "tcp6")
    for proto in protocols:
        v6, udp = proto.endswith("6"), proto.startswith("udp")
        try:
            before = api.timestamp()
            if udp:
                entries = ((pid, local, peer, 0, None) for pid, local, peer
                           in udp_rows(api.read(v6, udp=True), v6))
            else:
                entries, recheck = connections(api, v6, include_local)
            after = api.timestamp()
            owners, candidates = {}, {}
            for pid, local, peer, born, key in entries:
                if pid not in owners:
                    try:
                        owners[pid] = api.owner(pid, before)
                    except PermissionError:
                        result.denied += 1
                        owners[pid] = None
                    except OSError:
                        result.unresolved += 1
                        owners[pid] = None
                match = owners[pid]
                if match and match[0]:
                    app, created, shared = match
                    if udp:
                        result.bindings["shared ChatGPT host" if shared else app, pid, proto] += 1
                        continue
                    component = "shared ChatGPT host" if shared else "Windows executable candidate"
                    if born and not created < born <= after:
                        result.unresolved += 1
                        continue
                    row = (app, (pid, created), proto, local, peer, component)
                    candidates[row] = (born, key) if born and row not in candidates else None
            if not udp:
                if candidates:
                    exclude_conflicts(candidates, recheck, result)
                del recheck
            if candidates:
                result.rows.update(candidates)
                measure(api, v6, before, owners, candidates, result)
            status = "sampled"
        except PermissionError:
            status = "permission denied"
        except (OSError, ValueError):
            status = "unavailable"
        if udp:
            result.binding_status[proto] = status
        else:
            result.protocols[proto] = status
    if result.counters:
        result.counter_status = "sampled"
    elif not result.rows and "sampled" in result.protocols.values():
        result.counter_status = "untested"
    return result
