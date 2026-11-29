# Pre-alpha round 1

## Participants

- Institution tester (CU persona)
- Circle miner on Bitcoin Core regtest
- Circle miner on blvm regtest (optional)
- Outside miner
- Steward for registry snapshots

## Drills

| # | Drill | Pass criteria |
|---|-------|----------------|
| 1 | Recovery tx mined | Funds reach registered destination |
| 2 | Fee war → refund | Claim math matches `afc-core`; PSBT stub emitted |
| 3 | Altruist mode | Higher return than default |
| 4 | Outside miner wins | Loss recorded in evidence |
| 5 | Forged distress | Miner rejects |

## Metrics

Record:

- Spend seen → distress published (ms)
- Distress received → `prioritisetransaction` (ms)

## Signet

See [signet/README.md](../signet/README.md).

## Feedback

Use GitHub issues with labels `round1` and `evidence-attached`.