"""Linux same-user socket holders in the observer's network namespace."""
import ipaddress
import os
from pathlib import Path
import re
import sys
import time

import linuxdiag

from flows import scoped_peer
from portable import NAMES, Snapshot, installed_cli


def endpoint(value, v6):
    address, port = value.split(b":")
    if len(address) != (32 if v6 else 8) or len(port) != 4:
        raise ValueError
    data = b"".join(int(address[i:i+8], 16).to_bytes(4, sys.byteorder)
                    for i in range(0, len(address), 8))
    return str(ipaddress.ip_address(data)), int(port, 16)


def candidate(image):
    app = NAMES.get(image.rsplit("/", 1)[-1])
    if not app and re.search(r"/\.local/share/claude/versions/[0-9]+\.[0-9]+\.[0-9]+\Z", image):
        app = "Claude"
    return app or installed_cli(image, "linux")


def identity(path, uid, namespace):
    image = os.readlink(path / "exe")
    # procfs marks an unlinked executable. Retain the raw link for identity rechecks.
    app = candidate(image.removesuffix(" (deleted)"))
    if not app:
        return None
    if os.readlink(path / "ns/net") != namespace:
        return None
    with (path / "status").open("rb") as stream:
        ids = next((line.split()[1:] for line in stream if line.startswith(b"Uid:")), [])
    if len(ids) != 4 or any(int(value) != uid for value in ids):
        return None
    # comm can contain spaces, newlines and parentheses. Field 22 follows
    # the final closing parenthesis and the fields starting with state (3).
    fields = (path / "stat").read_bytes().rsplit(b")", 1)[-1].split()
    if len(fields) < 20:
        raise ValueError
    info = (path / "exe").stat()
    return app, int(path.name), int(fields[19]), info.st_dev, info.st_ino, image


def holders(root, uid, namespace, result):
    sockets = {}
    for entry in root.iterdir():
        if not entry.name.isdecimal():
            continue
        try:
            if entry.stat().st_uid != uid:
                continue
            owner = identity(entry, uid, namespace)
            if not owner:
                continue
            for handle in (entry / "fd").iterdir():
                try:
                    target = os.readlink(handle)
                except FileNotFoundError:
                    continue
                match = re.fullmatch(r"socket:\[(\d+)\]", target)
                if match:
                    # A duplicate can survive the original descriptor. Keep
                    # bounded alternatives from this same ownership snapshot.
                    handles = sockets.setdefault(int(match[1]), {}).setdefault(owner, [])
                    if len(handles) < 4:
                        handles.append(handle)
        except (FileNotFoundError, ProcessLookupError):
            continue
        except PermissionError:
            result.denied += 1
        except (OSError, ValueError):
            result.unresolved += 1
    return sockets


def confirmed_handle(handles, inode):
    for handle in handles:
        try:
            if os.readlink(handle) == f"socket:[{inode}]":
                return handle
        except FileNotFoundError:
            continue
    return None


def table(stream, proto, uid, sockets, namespace, result, include_local, *, retry=False):
    header = stream.readline().split()
    if b"local_address" not in header or b"inode" not in header:
        raise ValueError
    v6 = proto.endswith("6")
    # procfs iterates a changing table by position. Drain candidate rows
    # promptly, without interleaving expensive per-process lookups. Keep
    # only already matched user/inode pairs, never the whole system table.
    candidates = {}
    visited = set()
    length = 0
    for line in stream:
        length += len(line)
        try:
            fields = line.split()
            if int(fields[7]) != uid:
                continue
            inode = int(fields[9])
            if not inode or inode not in sockets:
                continue
            visited.add(inode)
            remote = endpoint(fields[2], v6)
            peer = scoped_peer(*remote, include_local=include_local)
            binding = (include_local and proto.startswith("udp") and remote[1] == 0
                       and ipaddress.ip_address(remote[0]).is_unspecified)
            if not peer and not binding:
                continue
            local = endpoint(fields[1], v6), inode
            owners = sockets[inode]
            if len(owners) != 1:
                result.unresolved += 1
                continue
            (before, handles), = owners.items()
            # Recheck promptly. A second descriptor only counts when it
            # still refers to the same inode in the same process.
            handle = confirmed_handle(handles, inode)
            if handle is None:
                result.changed_fds += 1
                continue
            candidates.setdefault((before, handle.parent.parent), {})[inode] = local, peer
        except PermissionError:
            result.denied += 1
        except OSError:
            result.unresolved += 1
        except (ValueError, OverflowError, IndexError):
            result.malformed += 1

    for (before, process), entries in candidates.items():
        # One lifetime/credential recheck brackets every descriptor check
        # for this process. Reject its entire batch on an identity change.
        try:
            if identity(process, uid, namespace) != before:
                result.unresolved += len(entries)
                continue
        except PermissionError:
            result.denied += len(entries)
            continue
        except (OSError, ValueError):
            result.unresolved += len(entries)
            continue
        app, pid, started, device, image, _ = before
        for local, peer in entries.values():
            if peer:
                result.rows.add((app, (pid, started, device, image), proto, local,
                                 peer, "Linux executable candidate"))
                if retry:
                    result.recovered_udp += 1
            elif local[0][1]:
                result.bindings[app, pid, proto] += 1

    # In a multi-page UDP table, removals between reads can move an
    # unvisited socket behind the kernel's position cursor. Spend at most
    # one extra pass on inodes already held but absent from this table.
    if not retry and proto.startswith("udp") and length >= 4096 and len(visited) < len(sockets):
        missing = {key: value for key, value in sockets.items() if key not in visited}
        stream.seek(0)
        table(stream, proto, uid, missing, namespace, result, include_local, retry=True)


def measure_tcp(result, sockets, uid, namespace):
    """Read counters only after a confirmed procfs join. Keep sightings on failure."""
    rows = [row for row in result.rows if row[2].startswith("tcp")]
    result.counter_status = "untested" if not rows else "unavailable"
    if not rows:
        return
    # Keep per-descriptor checks immediate. Recheck the process after a
    # small batch, as for table rows, before publishing any of its bytes.
    pending = {}

    def confirm():
        for (before, process), readings in pending.items():
            try:
                if identity(process, uid, namespace) == before:
                    result.counters.update(readings)
                    result.counter_status = "sampled"
            except (ValueError, OSError):
                continue
        pending.clear()

    deadline = time.monotonic() + 0.1
    try:
        with linuxdiag.channel() as sock:
            for sequence, row in enumerate(rows, 1):
                if (sequence - 1) % 16 == 0 and pending:
                    confirm()
                if time.monotonic() >= deadline:
                    break
                local, inode = row[3]
                (before, handles), = sockets[inode].items()
                reading = linuxdiag.read(sock, sequence, local, row[4], uid, inode)
                if reading is None:
                    continue
                try:
                    handle = confirmed_handle(handles, inode)
                except OSError:
                    continue
                if handle is not None:
                    pending.setdefault((before, handle.parent.parent), {})[row] = reading
    except PermissionError:
        if not result.counters:
            result.counter_status = "permission denied"
    except (AttributeError, OSError, ValueError):
        # AF_NETLINK or TCP_INFO may be absent, blocked or truncated.
        # End this pass so a late response cannot be used for another row.
        pass
    confirm()


def snapshot(root=Path("/proc"), *, include_local=False):
    uid = os.geteuid()
    if os.getuid() != uid:
        raise PermissionError
    namespace = os.readlink(root / "self/ns/net")
    result = Snapshot()
    sockets = holders(root, uid, namespace, result)
    for proto in ("tcp4", "tcp6", "udp4", "udp6"):
        name = proto.removesuffix("4")
        try:
            with (root / "self/net" / name).open("rb") as stream:
                table(stream, proto, uid, sockets, namespace, result, include_local)
            status = "sampled"
        except PermissionError:
            status = "permission denied"
        except (OSError, ValueError):
            status = "unavailable"
        result.protocols[proto] = status
        if include_local and proto.startswith("udp"):
            result.binding_status[proto] = status
    if sys.platform == "linux" and root == Path("/proc"):
        measure_tcp(result, sockets, uid, namespace)
    return result
