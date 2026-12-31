#!/bin/sh
# Build a local binary only. Never install it or assign privileges.
set -eu
case "$0" in */*) cd "${0%/*}" ;; esac
python3 - <<'PY'
import os
import platform
import subprocess
import tempfile
from pathlib import Path

if platform.system() != 'Linux' or platform.machine() != 'x86_64':
    raise SystemExit("Linux x86-64 required")
clang = os.getenv("CLANG", "clang")
with tempfile.TemporaryDirectory(dir=".") as folder:
    obj = Path(folder) / "linuxevents.o"
    subprocess.run([clang, "-target", "bpf", "-g", "-O2", "-I/usr/include/x86_64-linux-gnu",
                    "-c", "linuxevents.bpf.c", "-o", obj], check=True)
    data = ",".join(map(str, obj.read_bytes()))
    (obj.parent / "embedded.h").write_text("static const unsigned char program[]={" + data + "};\n")
    binary = obj.parent / "harnesswatch-events"
    subprocess.run([clang, "-O2", "-Wall", "-Wextra", "-Werror", "-I", folder,
                    "linuxevents.c", "-o", binary, "-lbpf"], check=True)
    os.link(binary, binary.name)
PY
