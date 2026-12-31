"""Small pulse glyph for the two non-Aqua desktop status areas."""
from functools import lru_cache


@lru_cache(maxsize=2)
def pixels(warning):
    """32 × 32, four bytes per pixel in network-order ARGB."""
    points = [(4, 16), (10, 16), (14, 8), (18, 24), (22, 16), (27, 16)]
    line = set()
    for (x, y), (xx, yy) in zip(points, points[1:]):
        steps = max(abs(xx - x), abs(yy - y))
        for i in range(steps + 1):
            u = round(x + (xx - x) * i / steps)
            v = round(y + (yy - y) * i / steps)
            for dx in (-1, 0, 1):
                for dy in (-1, 0, 1):
                    line.add((u + dx, v + dy))
    background = bytes.fromhex("ff914710" if warning else "ff086b65")
    data = bytearray()
    for y in range(32):
        for x in range(32):
            if (x - 15.5)**2 + (y - 15.5)**2 > 245:
                data.extend(bytes(4))
            else:
                data.extend(b"\xff" * 4 if (x, y) in line else background)
    return bytes(data)
