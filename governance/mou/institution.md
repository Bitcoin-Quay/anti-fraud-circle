# Institution MOU (DRAFT)

**Not legal advice.**

Institution agrees to:

- Register only coins it owns or controls via a custody vendor.
- Dual-control registry and destination changes; enforce `destination_change_delay`.
- Maintain pre-signed recovery ladders outside this software (custody vendor).
- Publish an `AuthorizedSpendManifest` for routine operational spends, and list each txid in it before broadcasting, also when a fee bump gives a spend a new txid.
- Warrant registration accuracy and indemnify Circle miners for false distress caused by institution error.
- Never describe membership as deposit insurance or a guarantee of recovery.