#!/usr/bin/env bash
set -euo pipefail

for sh_file in scripts/*.sh; do
  [ -f "$sh_file" ] || continue
  bash -n "$sh_file"
done

bash scripts/test_pgbackrest.sh
bash scripts/test_es_ops.sh

cargo build --locked --workspace
cargo test --locked --workspace

echo "CHECK OK"
