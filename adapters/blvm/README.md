# blvm adapter

Package `afc-miner` and `afc-watch` into the node `modules_dir` as separate processes (same pattern as `quay` and `blvm-payment`).

```toml
[modules.anti-fraud-circle]
enabled = true
```

Requires capabilities `read_mempool` and `subscribe_events` per [blvm-node MODULE_SYSTEM](https://github.com/BTCDecoded/blvm-node/blob/main/docs/MODULE_SYSTEM.md).

Not listed in BTCDecoded `registry/modules.json` until Decoded approves publication.