#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$ROOT"
cargo run -p scenario-runner --release
if command -v docker >/dev/null && docker compose -f harness/docker-compose.yml ps -q bitcoind-institution 2>/dev/null | grep -q .; then
  echo "docker regtest up — run prioritisation spike:"
  "$ROOT/harness/spike/prioritize-spike.sh" || true
else
  echo "docker not running; in-process scenarios only"
fi