"""One launch's authenticated CONNECT proxy. Never terminates TLS."""
import asyncio
import base64
from contextlib import asynccontextmanager
import hmac
import ipaddress
import re
import secrets
import sys


def endpoint(authority):
    match = re.fullmatch(r"(\[[0-9a-fA-F:.]+\]|[a-zA-Z0-9.-]{1,253}):([1-9][0-9]{0,4})", authority)
    if not match or int(match[2]) > 65535:
        raise ValueError("expected host:port or [IPv6]:port")
    host = match[1].lower()
    if host.startswith("["):
        host = str(ipaddress.IPv6Address(host[1:-1]))
    elif not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                 for label in host.split(".")):
        raise ValueError("invalid host")
    elif re.fullmatch(r"[0-9.]+", host):
        host = str(ipaddress.IPv4Address(host))
    return host, int(match[2])


async def copy_stream(reader, writer):
    while True:
        chunk = await reader.read(65536)
        if not chunk:
            writer.write_eof()
            return
        writer.write(chunk)
        await writer.drain()


@asynccontextmanager
async def proxy(allowed):
    password = secrets.token_urlsafe(32)
    expected = b"Basic " + base64.b64encode(b"hw:" + password.encode())
    active = set()
    opened = denied = 0

    async def connect(reader, writer):
        nonlocal opened, denied
        if len(active) >= 64:
            writer.close()
            return
        task = asyncio.current_task()
        active.add(task)
        remote = None
        pumps = []
        try:
            data = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
            request, *headers = data[:-4].split(b"\r\n")
            auth = [value.strip() for name, _, value in (line.partition(b":") for line in headers)
                    if name.lower() == b"proxy-authorization"]
            if len(auth) != 1 or not hmac.compare_digest(auth[0], expected):
                writer.write(b'HTTP/1.1 407 Proxy Authentication Required\r\n'
                             b'Proxy-Authenticate: Basic realm="HarnessWatch"\r\n\r\n')
                return
            match = re.fullmatch(rb"CONNECT ([!-~]+) HTTP/1\.[01]", request)
            target = endpoint(match[1].decode("ascii")) if match else None
            if target not in allowed:
                denied += 1
                if denied == 1:
                    print("HarnessWatch: denied unlisted destination or unsupported method", file=sys.stderr)
                writer.write(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                return
            # Resolve only an approved authority. Never forward proxy headers.
            try:
                incoming, remote = await asyncio.wait_for(asyncio.open_connection(*target), 10)
            except (OSError, asyncio.TimeoutError):
                writer.write(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                return
            opened += 1
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            pumps = [asyncio.create_task(copy_stream(reader, remote)),
                     asyncio.create_task(copy_stream(incoming, writer))]
            await asyncio.gather(*pumps)
        except (OSError, ValueError, asyncio.TimeoutError, asyncio.IncompleteReadError,
                asyncio.LimitOverrunError):
            pass  # Malformed, oversized or interrupted. Never log request bytes.
        finally:
            for pump in pumps:
                pump.cancel()
            if remote:
                remote.close()
            writer.close()
            active.discard(task)

    async with await asyncio.start_server(connect, "127.0.0.1", 0, limit=16384) as server:
        port = server.sockets[0].getsockname()[1]
        try:
            yield f"http://hw:{password}@127.0.0.1:{port}", port
        finally:
            server.close()
            for task in active:
                task.cancel()
            await asyncio.gather(*active, return_exceptions=True)
            print(f"HarnessWatch: {opened} tunnels opened, {denied} policy denials. "
                  "Direct traffic is not filtered.", file=sys.stderr)
