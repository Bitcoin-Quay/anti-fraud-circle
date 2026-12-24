#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR Apache-2.0
# Runs the priority spike and drill 1, and writes RESULTS.md next to this file.
# Needs a running regtest node. Options are passed on, see --help.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec cargo run -p regtest-drill -- "$@"
