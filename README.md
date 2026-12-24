# Anti-Fraud Circle (pre-alpha)

Open-source, **100% opt-in** coordination for registered institutions and Circle miners when unauthorized spends hit registered coins on Bitcoin. Members sign a Compact and bilateral MOUs; the software does not custody wallet keys or describe itself as insurance.

**Networks:** `regtest` and `signet` only in this release. Mainnet is refused at startup.

## Crates

| Crate | Role |
|-------|------|
| `afc-core` | Protocol types, trigger rules, claim math, evidence chain |
| `afc-node` | Bitcoin Core–compatible JSON-RPC client and mempool watcher |
| `afc-transport` | Distress transport (in memory only; the Nostr relay client is a stub) |
| `afc-watch` | Institution sidecar |
| `afc-miner` | Miner / pool sidecar |
| `afc-cli` | Registry and evidence utilities |
| `mock-custody` | **Test only** — builds pre-signed recovery ladders |
| `regtest-drill` | **Test only** — runs the priority spike and drill 1 on a regtest node |

## Quick start

```bash
rustup toolchain install 1.91.0
cargo test --workspace
cargo run -p afc-cli -- help
```

Regtest harness (requires Docker):

```bash
docker compose -f harness/docker-compose.yml up -d bitcoind-circle
./harness/scripts/run-scenarios.sh
```

See [docs/TESTING.md](docs/TESTING.md) and [docs/PRE_ALPHA_ROUND1.md](docs/PRE_ALPHA_ROUND1.md).

## Governance

Draft agreements live under `governance/` (**not legal advice**). Production use requires counsel review.

## License

MIT OR Apache-2.0, at your option. See `LICENSE-MIT` and `LICENSE-APACHE`.