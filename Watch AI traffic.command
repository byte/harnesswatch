#!/bin/zsh
set -eu
cd -- "${0:A:h}"
args=()
if [[ -r Destinations.csv ]]; then
  args+=(--baseline Destinations.csv)
fi
exec /usr/bin/env python3 -B ./harnesswatch.py "${args[@]}"
