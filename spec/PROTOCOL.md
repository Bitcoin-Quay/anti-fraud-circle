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
| `AuthorizedSpendManifest` | Txids of the member's own spends, which are never a theft |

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

The sidecar waits a bounded time, about half a minute, for an offending transaction that its node does not know yet. After that the distress fails.

Fee checks use whole satoshis. `fee_anomaly_multiplier` is a decimal of at least 1 with at most three places, and is held as integer thousandths. Script validity is left to the node that is given the recovery transaction.

`spec/test-vectors/trigger-armed.json` holds one signed case that passes, with its fee, size and threshold. Its keys are public test keys.

## Recovery ladders

A ladder is a list of pre-signed recovery transactions, lowest fee first. The last one may give everything to fees.

- One ladder covers exactly one registered coin, and every rung spends that coin and nothing else. A rung for two coins would also move, or burn, the one that was not stolen.
- A watcher holds one ladder for every coin in the record. It refuses to start if a coin has none, or if any rung is unsigned, has no outputs, spends another coin, or pays anything but the registered recovery address or fees.
- The first rung MUST pay a positive value to the recovery address, because it is the one that gets sent. The total value of the outputs MUST fall from each rung to the next, so that the fees rise. The watcher refuses any other ladder at startup.
- A watcher signs one distress for each stolen coin, with the first rung of that coin's ladder. One theft of two coins gives two distresses that name the same transaction.

## Authorized spends

The member lists the txid of its own spend of a registered coin in its `AuthorizedSpendManifest` **before** it broadcasts that spend. A spend that is not listed is a theft to the watcher.

- Raising the fee of a transaction gives it a new txid. The new txid MUST be listed before the replacement is broadcast, also when a wallet raises the fee by itself.
- The watcher asks its node which transactions spend the coins, and only then reads the manifest and signs. A spend that was listed before its broadcast is therefore always seen as authorized. If the manifest can not be read, the last good one stays in use.
- A signed distress that is not published yet is dropped if its spend is authorized by then, and the evidence log gets a `distress.withdrawn` event. One that is already published can not be taken back.

## Watcher alarms

A distress answers a spend that is still in the mempool. When a registered coin is already spent in a block, the watcher raises an alarm instead: a log line and an `alarm.coin_lost_in_block` evidence event, once for each coin.

It asks `gettxout` without the mempool. If the coin is gone, it looks for the spender in the last 144 blocks, and then asks the node for the ladder's and the authorized transactions, which works only with a transaction index. If one of those spent the coin, there is no alarm. An old spend by the member that the node can no longer show does raise one.

## Claim

`return = fee - normal_fee - bounty(capped) - return_tx_fee` unless miner Altruist mode (miner pays return fee).

The claim is owed only by the miner that mines the recovery. A sidecar works it out as soon as its node holds the recovery, before any block, and records it as a `claim.if_mined` event. That event is no debt by itself: if another miner mines the recovery, or nobody does, this miner owes nothing.

`bounty` is `fee * bounty_rate` in whole satoshis, rounded down, and at most `bounty_cap_sats`. `bounty_rate` is a decimal from 0 to 1 with at most six places, and is held as integer millionths. Any other value is refused when the parameters load.

A claim is computed only for a recovery transaction that the miner's own node holds: its broadcast succeeded, or it was already in that mempool. Registration does not prove who owns a coin, so a refused broadcast ends the claim. `fee` is the recovery fee from trigger check 10, without any priority the miner gave it.

If a broadcast fails and the node also does not say whether it holds the recovery, the result is unknown. The miner keeps the priority, reports the case and claims nothing.

## Portability

Sidecars poll Bitcoin Core JSON-RPC. They refuse a node on another chain than their own.

- A watcher needs version 24 or later, for `gettxspendingprevout`.
- A miner needs version 28 or later, or an older one that runs with `mempoolfullrbf=1`. Any other node keeps a theft that does not signal replaceability (BIP125), whatever priority the recovery has.

The methods they call:

- Watcher: `getblockchaininfo`, `getblockcount`, `gettxspendingprevout`, `gettxout`, `getmempoolentry`, `getblockhash`, `getblock`, `getrawtransaction`.
- Miner: `getblockchaininfo`, `getblockcount`, `getrawtransaction`, `gettxout`, `estimatesmartfee`, `getmempoolinfo`, `getmempoolentry`, `prioritisetransaction`, `sendrawtransaction`, `getblocktemplate`.

The miner calls `prioritisetransaction` before `sendrawtransaction`, because the node counts the priority when it decides on a replacement. It sets `maxfeerate` to 0: the default limit would refuse a recovery that pays a large fee.

## Open limitations

- **A dishonest member can take back its own payment.** A member can pay someone from a registered coin and, while the payment is unconfirmed, call it a theft. Its distress is valid, and miners can not tell it from a real one: only the member's own statement separates a theft from a payment. The recovery then replaces the payment and the person who was paid gets nothing. An unconfirmed payment from a registered coin is therefore worth no more than the member's word. The protocol limits this only through the Compact and the MOUs, the cost of the recovery fee, and the signed distress, which stays as evidence of who made the claim.
- **A miner that no longer has the offending transaction can not verify or claim.** A node never holds both a theft and a recovery that conflicts with it. Once any recovery has replaced the theft in a miner's mempool, `getrawtransaction` no longer finds the theft, and the distress carries only its txid. The miner reports that its node already holds the recovery, changes nothing and claims nothing, even if it later mines the recovery. This also stops a miner that handles the same distress twice. Solving it needs a change to the distress format, for example carrying the raw offending transaction.
- **One theft of several coins is answered one coin at a time.** The recovery of the first coin removes the theft from the miner's mempool, so the distresses for the other coins fail there for the same reason. Those coins are then unspent again, still under a key that the thief has. A new theft of one of them gives a new distress. The member can also broadcast its first rungs itself.
