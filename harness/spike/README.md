# `prioritisetransaction` spike and drill 1

Pre-alpha gate for miner design. `regtest-drill` (in `harness/regtest-drill`) talks to a regtest node by RPC and runs two parts.

## Questions

1. **Priority spike.** A theft with a higher fee is already in the mempool. Can a recovery with a lower fee replace it, once `prioritisetransaction` has raised it, and does it get into the block template? The spike first shows that the node refuses the same recovery without priority.
2. **Drill 1.** A coin is registered and stolen. The watcher code signs the distress, the miner code acts on it, and one block is mined. Is the recovery confirmed at the registered address?

Both use the code of `afc-watch`, `afc-miner` and `mock-custody`, but one node for everybody and no relay. The keys are public test keys, and the program refuses any chain but regtest.

## Run

```bash
docker compose -f harness/docker-compose.yml up -d bitcoind-circle
./harness/spike/prioritize-spike.sh
```

The script passes its options on: `--rpc-url`, `--rpc-user`, `--rpc-password`, `--wait-secs` and `--out`.

Every step and what the node answered go to `harness/spike/RESULTS.md`, also when a step fails. The exit code is 0 only if everything passed. The program writes that file; do not edit it by hand. If it is not there, the drill has not been run here. CI runs the drill against Bitcoin Core 28.0 and keeps the file as the artifact `regtest-drill-results`.

Each run mines about 200 blocks, and regtest halves the block reward every 150. After several runs the coins are too small and the drill says so. Start again with an empty chain:

```bash
docker compose -f harness/docker-compose.yml rm -sfv bitcoind-circle
docker compose -f harness/docker-compose.yml up -d bitcoind-circle
```

## Fallback

If priority does not win selection on a given implementation, Circle miners MUST prefer the recovery tx via custom block templates (`blvm-stratum-v2`, `blvm-datum`, or pool-internal template assembly).
