"""Opt-in loopback check. Run as a normal user after reviewing the guard and sudo -v."""
import argparse
from contextlib import ExitStack
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys


# This runs only as the unprivileged target. A detached descendant also tries
# every blocked form and stays alive until the supervisor cleans it up.
CLIENT = """
import errno, os, pwd, signal, socket, sys

uid, gid, port, other = map(int, sys.argv[1:5])
ip, alternate, mode, *blocked = sys.argv[5:]
assert os.getresuid() == (uid,) * 3 and os.getresgid() == (gid,) * 3
assert uid and gid and not os.getgroups()
user = pwd.getpwuid(uid)
assert os.environ['HOME'] == user.pw_dir and os.environ['USER'] == os.environ['LOGNAME'] == user.pw_name
status = dict(line.strip().split(':', 1) for line in open('/proc/self/status'))
assert int(status['NoNewPrivs']) == 1
assert not any(int(status[k], 16) for k in ('CapInh', 'CapPrm', 'CapEff', 'CapAmb'))
group = open('/proc/self/cgroup').read().strip()[3:]
assert group.endswith('/harnesswatch-' + str(os.getppid()))
assert not os.access('/sys/fs/cgroup' + group + '/cgroup.procs', os.W_OK)

def attempt(addr, dest, kind, payload):
    with socket.socket(socket.AF_INET6 if ':' in addr else socket.AF_INET, kind) as client:
        client.settimeout(2)
        error = client.connect_ex((addr, dest))
        if payload:
            assert not error, (addr, dest, error)
            client.sendall(payload)
        else:
            assert error == errno.EPERM, (addr, dest, error)

signal.alarm(15)
read, write = os.pipe()
pid = os.fork()
if not pid:
    os.setsid()
    signal.alarm(15)
    os.close(read)
    for addr in blocked:
        attempt(addr, port, socket.SOCK_STREAM, None)
    os.write(write, b'1')
    signal.pause()
    os._exit(1)
os.close(write)
assert os.read(read, 1) == b'1'
for addr in blocked:
    attempt(addr, port, socket.SOCK_STREAM, None)
attempt(ip, other, socket.SOCK_STREAM, b'P')
attempt(alternate, port, socket.SOCK_STREAM, b'A')
attempt(ip, port, socket.SOCK_DGRAM, b'U')
print(pid, group, flush=True)
if mode == 'interrupt':
    signal.pause()
assert input() == 'finish'
sys.exit(37)
"""


def trial(guard, rule, ip, alternate, blocked, interrupt=False):
    with ExitStack() as stack:
        def listen(address, port=0, kind=socket.SOCK_STREAM):
            family = socket.AF_INET6 if ':' in address else socket.AF_INET
            receiver = stack.enter_context(socket.socket(family, kind))
            receiver.settimeout(2)
            receiver.bind((address, port))
            if kind == socket.SOCK_STREAM:
                receiver.listen()
            return receiver

        def receive(receiver, expected):
            conn, _ = receiver.accept()
            with conn:
                conn.settimeout(2)
                assert conn.recv(8) == expected

        def outside():
            with socket.create_connection((ip, port), timeout=2) as client:
                client.sendall(b'O')
            receive(denied, b'O')

        denied = listen(ip)
        port = denied.getsockname()[1]
        other = listen(ip)
        different = listen(alternate, port)
        udp = listen(ip, port, socket.SOCK_DGRAM)
        outside()
        command = ['sudo', '-n', '--', guard, rule, str(port), '--', sys.executable, '-I',
                   '-c', CLIENT, str(os.getuid()), str(os.getgid()), str(port),
                   str(other.getsockname()[1]), ip, alternate,
                   'interrupt' if interrupt else 'exit', *blocked]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True) as proc:
            try:
                assert select.select([proc.stdout], [], [], 8)[0], 'client timed out'
                line = proc.stdout.readline().strip()
                assert line, 'guard or fixture failed before readiness'
                pid, path = line.split(maxsplit=1)
                group = Path('/sys/fs/cgroup' + path)
                assert group.is_dir() and group.stat().st_uid == 0
                assert Path('/proc', pid, 'cgroup').read_text().strip() == '0::' + path
                receive(other, b'P')
                receive(different, b'A')
                assert udp.recv(8) == b'U'
                assert not select.select([denied], [], [], .1)[0], 'blocked connection arrived'
                outside()  # Same user, same endpoint, concurrent but outside the private group.
                if interrupt:
                    proc.terminate()  # sudo forwards SIGTERM to its supervised command.
                proc.communicate(None if interrupt else 'finish\n', timeout=5)
                assert proc.returncode == (128 + signal.SIGTERM if interrupt else 37), proc.returncode
            finally:
                if proc.poll() is None:
                    proc.terminate()
        assert not group.exists() and not Path('/proc', pid).exists(), 'incomplete cleanup'
        outside()
        print(rule, 'denied', 2 * len(blocked), 'connections, zero accepted;',
              'other port/address, UDP and outside before/during/after delivered;',
              'SIGTERM' if interrupt else 'exit 37', 'cleaned up')


def refusals(guard):
    sudo = ['sudo', '-n', '--', guard]
    for prefix, ip, port, separator in [([guard], '127.0.0.1', '80', '--'),
                                         (sudo, 'localhost', '80', '--'),
                                         (sudo, '127.0.0.1', '0', '--'),
                                         (sudo, '::1', '65536', '--'),
                                         (sudo, '::1', '+80', '--'),
                                         (sudo, '::1', '80', '-')]:
        result = subprocess.run([*prefix, ip, port, separator, '/bin/echo', 'unexpected launch'],
                                capture_output=True, timeout=5)
        assert result.returncode == 125 and not result.stdout, result
    result = subprocess.run([*sudo, '::1', '80', '--', '/dev/null/nonexistent'],
                            capture_output=True, timeout=5)
    assert result.returncode == 126 and b'linuxguard: exec' in result.stderr, result
    print('Unprivileged invocation, malformed rules and missing executable refused')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('guard', nargs='?', type=Path, default=Path('./harnesswatch-linuxguard'))
    guard = parser.parse_args().guard.resolve(strict=True)
    if not __debug__ or os.getuid() == 0 or os.getuid() != os.geteuid():
        parser.error('run as an ordinary user with Python assertions enabled')
    membership = Path('/proc/self/cgroup').read_text()
    base = Path('/sys/fs/cgroup' + membership.strip()[3:])
    before = set(base.glob('harnesswatch-*'))
    refusals(guard)
    ip = '127.0.0.129'  # Exercises an address word with the high bit set on little-endian Linux.
    mapped = '::ffff:' + ip
    trial(guard, ip, ip, '127.0.0.1', [ip, mapped])
    trial(guard, mapped, ip, '::1', [ip, mapped], interrupt=True)
    trial(guard, '::1', '::1', ip, ['::1'])
    assert membership == Path('/proc/self/cgroup').read_text()
    assert before == set(base.glob('harnesswatch-*')), 'leftover private cgroup'


if __name__ == '__main__':
    main()
