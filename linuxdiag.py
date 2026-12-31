"""Read Linux TCP_INFO for one already attributed endpoint pair via local netlink."""
import errno
import ipaddress
import socket
import struct


# Linux UAPI netlink.h, inet_diag.h and tcp.h. Family numbers are Linux
# values even when decoding captured replies on another system.
NETLINK_SOCK_DIAG = 4
SOCK_DIAG_BY_FAMILY = 20
INET_DIAG_INFO = 2
HEADER = struct.Struct("=IHHII")
NO_COOKIE = b"\xff" * 8


def channel():
    # No multicast subscriptions or IP destination. Only the kernel (port 0)
    # can answer. Do not request a dump of other processes' connections.
    sock = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_SOCK_DIAG)
    try:
        sock.bind((0, 0))
        sock.settimeout(0.025)
        return sock
    except BaseException:
        sock.close()
        raise


def request(local, peer, sequence):
    src = ipaddress.ip_address(local[0])
    dst = ipaddress.ip_address(peer[0])
    if src.version == 6 and dst.version == 4 and src.ipv4_mapped:
        dst = ipaddress.IPv6Address("::ffff:" + str(dst))
    if src.version != dst.version:
        raise ValueError("mixed endpoint families")
    family = 2 if src.version == 4 else 10
    req = struct.pack("=BBBBI", family, socket.IPPROTO_TCP, 1 << (INET_DIAG_INFO - 1),
                      0, 0xffffffff)
    pair = struct.pack("!HH16s16s", local[1], peer[1], src.packed, dst.packed)
    body = req + pair + bytes(4) + NO_COOKIE
    return HEADER.pack(HEADER.size + len(body), SOCK_DIAG_BY_FAMILY, 1, sequence, 0) + body


def decode(data, query, uid, inode):
    if len(data) < HEADER.size:
        raise ValueError("short netlink header")
    size, kind, flags, sequence, _ = HEADER.unpack_from(data)
    if size != len(data) or sequence != HEADER.unpack_from(query)[3] or flags & 2:
        raise ValueError("unexpected netlink frame")
    payload = memoryview(data)[HEADER.size:]
    if kind == 2 and len(payload) >= 4:  # NLMSG_ERROR, including expired sockets
        code, = struct.unpack_from("=i", payload)
        if -code in (errno.EACCES, errno.EPERM):
            raise PermissionError
        return None
    if kind != SOCK_DIAG_BY_FAMILY or len(payload) < 72:
        raise ValueError("invalid inet_diag_msg")
    # inet_diag_msg: four bytes of state, socket ID, queue lengths, UID and inode.
    if (payload[0] != query[16] or payload[4:40] != query[24:60]
            or struct.unpack_from("=II", payload, 64) != (uid, inode)):
        return None
    cookie = bytes(payload[44:52])
    if cookie in (NO_COOKIE, bytes(8)):
        return None
    pos = 72
    result = None
    while pos < len(payload):
        if len(payload) - pos < 4:
            raise ValueError("short netlink attribute")
        length, attribute = struct.unpack_from("=HH", payload, pos)
        padded = (length + 3) & ~3
        if length < 4 or pos + padded > len(payload):
            raise ValueError("invalid netlink attribute")
        if attribute == INET_DIAG_INFO:
            if result is not None:
                raise ValueError("ambiguous TCP_INFO")
            info = payload[pos+4:pos+length]
            # UAPI grows by appending fields. Never substitute queue sizes,
            # segment counts or bytes acknowledged for bytes sent.
            if len(info) < 208:
                return None
            received, = struct.unpack_from("=Q", info, 128)
            sent, = struct.unpack_from("=Q", info, 200)
            result = cookie, received, sent
        pos += padded
    return result


def read(sock, sequence, local, peer, uid, inode):
    query = request(local, peer, sequence)
    if sock.sendto(query, (0, 0)) != len(query):
        raise OSError("short diagnostic request")
    data, _, flags, sender = sock.recvmsg(16384)
    if sender != (0, 0) or flags:
        raise ValueError("untrusted netlink reply")
    return decode(data, query, uid, inode)
