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
- **Snapshot:** `steward_pubkey_xonly_hex` equals the steward key the operator configured, which is never taken from the snapshot itself; `content_hash_hex` matches the records; the steward signature is valid; record ids are unique; no outpoint appears twice, in one record or in two; every record is on the snapshot's network and passes its own check.
- **Distress:** the version is supported; `network` and `registration_record_id` match a record from a verified snapshot; at least one offending txid is given and all are well formed; `recovery_tx_hex` is non-empty hex; the signature is valid for that record's `member`.

The operator's own network MUST equal the snapshot's network.

## Trigger (all required)

A Circle miner sidecar acts on a distress message only if every check passes. Anything missing or malformed is a rejection.

What the checks compare the distress with comes from the operator, not from the message:

- The snapshot MUST be the operator's own current one, never one supplied with a distress. An old snapshot still verifies, but may hold a registration that has since changed.
- The offending transactions and the outputs that the recovery spends MUST be read from the operator's node. Those outputs are read without the mempool, where the theft has already spent them.

1. The snapshot and the distress are both for the network the operator runs on, and the protocol version is supported.
2. The snapshot verifies against the operator's configured steward key, and its id equals `registry_snapshot_id`.
3. The snapshot holds the record named in the distress, and the distress verifies against it.
4. The offending transactions the sidecar holds are exactly those in `offending_txids_hex`, and every one of them spends a registered outpoint of that record. The recovery transaction is not among them.
5. The recovery transaction decodes with no bytes left over. Every input is a registered outpoint of that record and has a script signature or a witness, none is repeated, and at least one is also spent by an offending transaction.
6. `recovery_address` is valid on this network. The recovery has at least one output, and every output pays it or is a zero-value OP_RETURN. A recovery may give everything to fees.
7. The output spent by each recovery input is known from the operator's node. Values are never taken from a message.
8. No offending transaction is in the operator's `AuthorizedSpendManifest`.
9. The spend height is at least `effective_height + registration_confirmations`.
10. The recovery fee, which is the sum of its spent outputs minus the sum of its outputs, exceeds `median_feerate * vsize * fee_anomaly_multiplier`. `vsize` is that of the recovery transaction. A threshold of zero is a rejection, because it means there is no feerate.

Fee checks use whole satoshis. `fee_anomaly_multiplier` is a decimal of at least 1 with at most three places, and is held as integer thousandths. Script validity is left to the node that is given the recovery transaction.

`spec/test-vectors/trigger-armed.json` holds one signed case that passes, with its fee, size and threshold. Its keys are public test keys.

## Claim

`return = fee - normal_fee - bounty(capped) - return_tx_fee` unless miner Altruist mode (miner pays return fee).

A claim is computed only for a recovery transaction that the miner's own node holds: its broadcast succeeded, or it was already in that mempool. Registration does not prove who owns a coin, so a refused broadcast ends the claim. `fee` is the recovery fee from trigger check 10, without any priority the miner gave it.

## Portability

Sidecars poll Bitcoin Core JSON-RPC, version 24 or later. They refuse a node on another chain than their own.

- Watcher: `getblockchaininfo`, `getblockcount`, `gettxspendingprevout`.
- Miner: `getblockchaininfo`, `getblockcount`, `getrawtransaction`, `gettxout`, `estimatesmartfee`, `getmempoolinfo`, `getmempoolentry`, `prioritisetransaction`, `sendrawtransaction`, `getblocktemplate`.

The miner calls `prioritisetransaction` before `sendrawtransaction`, because the node counts the priority when it decides on a replacement. It sets `maxfeerate` to 0: the default limit would refuse a recovery that pays a large fee.