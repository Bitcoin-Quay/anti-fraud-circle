#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
cargo run -p scenario-runner --release
if command -v docker >/dev/null && docker compose -f harness/docker-compose.yml ps -q bitcoind-circle 2>/dev/null | grep -q .; then
  echo "bitcoind-circle is up, running the priority spike and drill 1:"
  "$ROOT/harness/spike/prioritize-spike.sh"
else
  echo "bitcoind-circle is not running; in-process scenarios only"
fi
