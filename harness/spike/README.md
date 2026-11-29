# `prioritisetransaction` spike

Pre-alpha gate for miner design. Run against Bitcoin Core regtest (and blvm when image is available).

## Question

Does a positive `fee_delta` on the recovery txid cause block template / mempool selection to prefer that tx over a conflicting higher-fee theft tx?

## Run

```bash
docker compose -f harness/docker-compose.yml up -d bitcoind-circle
./harness/spike/prioritize-spike.sh
```

Results are written to `harness/spike/RESULTS.md`.

## Fallback

If priority does not win selection on a given implementation, Circle miners MUST prefer the recovery tx via custom block templates (`blvm-stratum-v2`, `blvm-datum`, or pool-internal template assembly).