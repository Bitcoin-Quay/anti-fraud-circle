# Testing

## Unit / logic (no Docker)

```bash
cargo test --workspace
cargo run -p scenario-runner --release
```

## Regtest harness

```bash
docker compose -f harness/docker-compose.yml up -d
chmod +x harness/scripts/run-scenarios.sh harness/spike/prioritize-spike.sh
./harness/scripts/run-scenarios.sh
```

## blvm (optional)

Build a blvm regtest image from BTCDecoded/blvm and attach `afc-miner` with the same RPC env as `bitcoind-circle`.

## Evidence

Export JSON evidence from sidecars and verify:

```bash
afc-cli verify-evidence --log evidence.json
```