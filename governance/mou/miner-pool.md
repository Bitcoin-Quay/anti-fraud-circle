# Miner / pool MOU (DRAFT)

**Not legal advice.**

Pool agrees to:

- Run `afc-miner` (or a compatible implementation) on signet/regtest for testing; production criteria defined in Compact.
- Withhold flagged fees from FPPS distributions per payout scheme.
- Best-effort `prioritisetransaction` on recovery txids; use custom templates when RPC priority is insufficient (per spike results).
- Emit unsigned return PSBTs after claim maturity; operator signs outside the sidecar.
- Support Altruist mode as an optional configuration.
- Comply with sanctions and legal override without breaching good-faith return attempts.