# Anti-Fraud Circle protocol (v0.1 pre-alpha)

## Scope

Members opt in via a Compact and bilateral MOUs. The Circle **honors** registered coins; it does not guarantee recovery, insure balances, or custody wallet keys.

Networks: `regtest` and `signet` only until mainnet gating is explicitly removed.

## Objects

See JSON schemas under `spec/schemas/`. Implementations MUST pass `spec/test-vectors/`.

| Object | Purpose |
|--------|---------|
| `MemberIdentity` | BIP340 x-only pubkey (not a wallet key) |
| `RegistrationRecord` | Outpoints, recovery address, `effective_height`, signature |
| `RegistrySnapshot` | Signed steward snapshot; hash anchored on signet via OP_RETURN (harness) |
| `DistressEnvelope` | Offending txids, recovery raw tx, height, institution signature |
| `AuthorizedSpendManifest` | Txids the watcher ignores |

## Trigger (all required)

1. Outpoint registered and `effective_height` at least `registration_confirmations` before spend.
2. Fee exceeds `median_feerate * vsize * fee_anomaly_multiplier`.
3. Valid signed distress received by a Circle miner sidecar.

## Claim

`return = fee - normal_fee - bounty(capped) - return_tx_fee` unless miner Altruist mode (miner pays return fee).

## Portability

Sidecars use Bitcoin Core JSON-RPC (`prioritisetransaction`, `getrawmempool`, `sendrawtransaction`, `getblocktemplate`). ZMQ is optional; polling is supported.