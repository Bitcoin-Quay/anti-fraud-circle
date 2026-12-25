# Testing

## Unit / logic (no Docker)

```bash
cargo test --workspace
cargo run -p scenario-runner --release
```

## Recovery ladder (test keys only)

`mock-custody` signs the recovery transactions that `afc-watch` needs. It works on regtest and signet and refuses mainnet.

```bash
printf '03%.0s' {1..32} > coin.key   # a publicly known key, for regtest only
cargo run -p mock-custody -- \
  --network regtest \
  --utxo TXID:VOUT:SATS \
  --key-file coin.key \
  --recovery-address bcrt1q3zxmh4ue370cp48c9d8eeek43qhnzzhvquj2zm \
  --fee-sats 100000,1000000,5000000 \
  --out ladder.json
```

- One ladder covers one coin, so `--utxo` is given once. Build a ladder for every coin in the registration record. A rung for two coins would also move, or burn, the one that was not stolen.
- The coin must be at the P2WPKH address of the key, which the tool prints (`bcrt1qg975h6gdx5mryeac72h6lj2nzygugxhy5n57q2` for the key above), and the value must be exact. Otherwise the signatures are not valid. The tool does not ask a node.
- The key file holds a test WIF key or 64 hex digits. A mainnet WIF key is refused. Hex does not say which network it is for, so never use a key that holds real money.
- The coin and the recovery address must be the ones in the registration record, or the watcher refuses to start.
- Fees must rise from rung to rung. A node only replaces one rung with the next if the fee also rises by its incremental relay fee, by default 1 sat/vB in Bitcoin Core 28.
- The watcher sends the first rung of the stolen coin. Its fee has to be above the Circle's fee threshold (see `spec/PROTOCOL.md`) at the time of the theft.
- The last rung is always added. It gives everything to fees, through one zero-value OP_RETURN output.
- Anyone who has `ladder.json` can broadcast any rung, including the last. The tool creates the file readable by its owner only, and refuses to replace an existing one. `afc-cli keygen` does the same with key files.
- Git ignores `*.key`, `ladder*.json`, `coin-*.json` and `evidence*.json*` in this repository. Keep to these names, so that none is committed by accident.

Then pass every ladder to the watcher: `afc-watch --recovery-ladder coin-0.json --recovery-ladder coin-1.json`. It refuses to start if a registered coin has no ladder, if the first rung pays nothing to the recovery address, or if the value of the outputs does not fall from rung to rung.

## Your own spends

Pass `--authorized-manifest manifest.json` to `afc-watch`, a file such as `{ "txids_hex": ["TXID"] }`. Without it the watcher warns at startup and treats every spend of a registered coin as theft, your own included.

- Add the txid of a spend before you broadcast it. The watcher reads the file again after it finds a spend and before it reports one, so no restart is needed.
- A fee bump makes a new transaction with a new txid. Add that txid before you broadcast the replacement. Turn off wallet features that raise fees by themselves.
- Write the new manifest to another file and rename it into place. While a half-written file is there, the watcher uses the last good one, which lacks the new txid.

## Watcher evidence log

- `afc-watch` continues the log at `--evidence-log` if it is valid, so a restart with the same command works. Anything else at that path is renamed to `NAME.unusable-1` and so on. A lock file, `NAME.lock`, stops a second watcher from using the same log.
- A theft that is still in the mempool is signed and recorded again after a restart.
- If the log can not be written, the distress is printed to standard output as one line of JSON, and the watcher keeps trying to save it.
- If the authorized manifest goes missing or is not valid while the watcher runs, it logs an error on every check and uses the last good one.
- `distress.withdrawn` means that the spend was authorized before its distress was published. Do not pass that distress on to miners.

## Regtest drill (needs Docker)

`regtest-drill` runs the priority spike and drill 1 against Bitcoin Core 28.0, and writes what the node answered to `harness/spike/RESULTS.md`. It fails if any step fails.

```bash
docker compose -f harness/docker-compose.yml up -d bitcoind-circle
./harness/spike/prioritize-spike.sh
```

`./harness/scripts/run-scenarios.sh` runs the in-process scenarios first, and then the drill if `bitcoind-circle` is up. CI runs the drill on every pull request and on every push to `main`, and keeps `RESULTS.md` as an artifact.

What it does not cover: the watcher and the miner share one node, the distress is handed over in memory, and the `afc-watch` and `afc-miner` programs themselves are not started. Its unit tests run against a small simulated node, which shows that the drill can pass and fail, not what Bitcoin Core does.

See `harness/spike/README.md` for the steps and options.

## blvm (optional)

Build a blvm regtest image from BTCDecoded/blvm and attach `afc-miner` with the same RPC env as `bitcoind-circle`.

## Evidence

Export JSON evidence from sidecars and verify:

```bash
afc-cli verify-evidence --log evidence.json
```
