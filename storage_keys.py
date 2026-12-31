"""Read Claude diagnostic keys from bounded LevelDB data. Never search values."""
import struct


def _entry(n):
    for _ in range(8):
        n = (n >> 1) ^ (0x82F63B78 if n & 1 else 0)
    return n


_CRC32C = tuple(map(_entry, range(256)))


def checksum(data):
    """LevelDB's masked CRC32C for accidental damage, not authentication."""
    n = 0xffffffff
    for byte in data:
        n = (n >> 8) ^ _CRC32C[(n ^ byte) & 255]
    n ^= 0xffffffff
    return ((n >> 15 | n << 17) + 0xa282ead8) & 0xffffffff


def _batches(data):
    view = memoryview(data)
    pos = 0
    pending = None
    while pos < len(view):
        space = 32768 - pos % 32768
        if space < 7:
            if any(view[pos:pos+space]):
                raise ValueError("invalid block padding")
            pos += space
            continue
        if len(view) - pos < 7:
            raise ValueError("partial record header")
        expected, length, kind = struct.unpack_from("<IHB", view, pos)
        pos += 7
        end = pos + length
        if (length > space - 7 or end > len(view) or
                checksum(view[pos-1:end]) != expected):
            raise ValueError("damaged log fragment")
        payload = view[pos:end]
        if kind == 1 and pending is None:
            yield payload
        elif kind == 2 and pending is None and not end % 32768:
            pending = bytearray(payload)
        elif kind == 3 and pending is not None and not end % 32768:
            pending.extend(payload)
        elif kind == 4 and pending is not None:
            pending.extend(payload)
            yield memoryview(pending)
            pending = None
        else:
            raise ValueError("invalid fragment sequence")
        pos = end
    if pending is not None:
        raise ValueError("unfinished batch")


def _field(batch, pos):
    length = 0
    for shift in range(0, 35, 7):
        if pos == len(batch):
            break
        b = batch[pos]
        pos += 1
        length |= (b & 127) << shift
        if b < 128:
            if length > len(batch) - pos or (shift and not b):
                break
            return pos, pos + length
    raise ValueError("invalid batch field")


def log_keys(data):
    """Yield Put and Delete keys. Consume the entire iterator before reporting."""
    remaining = 250_000
    for batch in _batches(data):
        if len(batch) < 12:
            raise ValueError("short write batch")
        sequence, count = struct.unpack_from("<QI", batch)
        remaining -= count
        if remaining < 0 or sequence >= 1 << 56 or sequence + count > 1 << 56:
            raise ValueError("invalid batch size or sequence")
        pos = 12
        for _ in range(count):
            if pos >= len(batch) or batch[pos] not in (0, 1):
                raise ValueError("invalid write operation")
            put = batch[pos]
            start, pos = _field(batch, pos + 1)
            key = batch[start:pos]
            if put:
                _, pos = _field(batch, pos)
            yield key
        if pos != len(batch):
            raise ValueError("batch count mismatch")


def _markers():
    for label in ("next", "last"):
        name = "cai_glistening_summit." + label
        yield name.encode(), label
        prefix = b"_https://claude.ai\0"
        yield prefix + b"\x01" + name.encode(), label
        yield prefix + b"\x00" + name.encode("utf-16-le"), label


MARKERS = dict(_markers())


def marker(key, table):
    if table:
        # LevelDB internal keys append one operation byte and seven sequence bytes.
        if len(key) < 8 or key[-8] not in (0, 1):
            raise ValueError("invalid internal key")
        key = key[:-8]
    if len(key) <= 80:
        return MARKERS.get(bytes(key))
