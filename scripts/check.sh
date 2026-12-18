#!/usr/bin/env bash
set -euo pipefail

for sh_file in scripts/*.sh; do
  [ -f "$sh_file" ] || continue
  bash -n "$sh_file"
done

cargo build --locked --workspace
cargo test --locked --workspace

echo "CHECK OK"
