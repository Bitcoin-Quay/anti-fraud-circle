# Anti-Fraud Circle protocol (v0.1 pre-alpha)

## Scope

Members opt in via a Compact and bilateral MOUs. The Circle **honors** registered coins; it does not guarantee recovery, insure balances, or custody wallet keys.

Networks: `regtest` and `signet` only until mainnet gating is explicitly removed.

## Objects

See JSON schemas under `spec/schemas/`. Implementations MUST pass `spec/test-vectors/`.

| Object | Purpose |
|--------|---------|
| `MemberIdentity` | BIP340 x-only pubkey (not a wallet key) |
| `RegistrationRecord` | Network, outpoints, recovery address, `effective_height`, member signature |
| `RegistrySnapshot` | Network and records, signed by the steward; hash anchored on signet via OP_RETURN (harness) |
| `DistressEnvelope` | Network, offending txids, recovery raw tx, height, institution signature |
| `AuthorizedSpendManifest` | Txids the watcher ignores |

## Canonical bytes and signatures

JSON carries these objects but is never signed. The signed bytes are the fields below, in the order listed, with nothing between them.

| Type | Encoding |
|------|----------|
| `u32`, `u64` | Fixed width, little-endian |
| `str` | Length in bytes as `u32`, then UTF-8 |
| `hex` | The hex text converted to lowercase, encoded as `str` |
| `list` | Item count as `u32`, then each item |

| Object | Tag | Signed fields, in order |
|--------|-----|-------------------------|
| `RegistrationRecord` | `AFC/registration/v1` | version `u32`, `network` `str`, `record_id` `str`, `member.pubkey_xonly_hex` `hex`, `outpoints` `list` of (`txid_hex` `hex`, `vout` `u32`), `recovery_address` `str`, `effective_height` `u64`, `signed_at` `str` |
| `RegistrySnapshot` | `AFC/snapshot/v1` | version `u32`, `network` `str`, `snapshot_id` `str`, `chain_height` `u64`, `content_hash_hex` `hex`, `steward_pubkey_xonly_hex` `hex` |
| `DistressEnvelope` | `AFC/distress/v1` | `protocol_version` `u32`, `network` `str`, `registry_snapshot_id` `str`, `registration_record_id` `str`, `offending_txids_hex` `list` of `hex`, `recovery_tx_hex` `hex`, `first_seen_height` `u64` |

- The protocol version is `1`. Records and snapshots have no version field in JSON; the version is still part of their signed bytes.
- `network` is `regtest` or `signet`.
- The hash to sign is `SHA256(SHA256(tag) || SHA256(tag) || signed bytes)`, the BIP340 tagged hash. Signatures are BIP340 over that hash, written as 64 bytes of hex. A signature is never part of the bytes it signs.
- `content_hash_hex` is the plain SHA256 of the `list` of records, where each item is the record's signed bytes followed by its `signature_hex` as `hex`.
- Txids are 64 hex characters in the usual display order, compared without regard to case.

### Verification

Any failed check rejects the object.

- **Record:** every txid is well formed, and the signature is valid for `member`.
- **Snapshot:** `steward_pubkey_xonly_hex` equals the steward key the operator configured, which is never taken from the snapshot itself; `content_hash_hex` matches the records; the steward signature is valid; record ids are unique; every record is on the snapshot's network and passes its own check.
- **Distress:** the version is supported; `network` and `registration_record_id` match a record from a verified snapshot; at least one offending txid is given and all are well formed; `recovery_tx_hex` is non-empty hex; the signature is valid for that record's `member`.

The operator's own network MUST equal the snapshot's network.

## Trigger (all required)

1. Outpoint registered and `effective_height` at least `registration_confirmations` before spend.
2. Fee exceeds `median_feerate * vsize * fee_anomaly_multiplier`.
3. Valid signed distress received by a Circle miner sidecar.

## Claim

`return = fee - normal_fee - bounty(capped) - return_tx_fee` unless miner Altruist mode (miner pays return fee).

## Portability

Sidecars use Bitcoin Core JSON-RPC (`prioritisetransaction`, `getrawmempool`, `sendrawtransaction`, `getblocktemplate`). ZMQ is optional; polling is supported.