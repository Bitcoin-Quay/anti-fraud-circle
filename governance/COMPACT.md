# Anti-Fraud Circle Compact (DRAFT)

**Not legal advice. Counsel review required before any production use.**

## Parties

Institutions and miner/pool operators who execute bilateral MOUs and adopt this Compact.

## Opt-in

Membership is voluntary. Only coins registered before an incident are honored. The Circle is not insurance and does not guarantee outcomes.

## Trigger

A return obligation arises only when all of the following are true:

1. The spent outpoint appears on a current `RegistrySnapshot` with `effective_height` at least `registration_confirmations` before the spend.
2. The fee exceeds `fee_anomaly_multiplier` times the normal fee estimate. This applies to the recovery transaction's fee when a miner decides to act, and to the mined transaction's fee at claim time.
3. A signed `DistressEnvelope` is received.

## Destination

Returns are sent only to the `recovery_address` on the active registration. Destination changes require `destination_change_delay` blocks.

## Amount

`return = fee_received - normal_fee - bounty (capped) - return_tx_fee`, unless the miner operates in Altruist mode for that claim.

## Timing

Claims mature after `claim_maturity_depth` confirmations. Orphaned blocks void the claim for that attempt.

## Withholding

Pools using FPPS-style payouts withhold flagged fees from daily miner distribution until resolved. Pass-through schemes require equivalent MOU terms.

## Disputes

Competing claims go to the steward's dispute process. Payment per protocol discharges the pool when terms are met.

## Legal override

Pools may freeze returns when law or sanctions screening requires it, without breaching this Compact.

## Bounty cap

Bounty is capped at `bounty_cap_sats` and forfeited if the pool is linked to the compromise.