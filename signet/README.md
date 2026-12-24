# Private signet (round 1)

## Challenge

Use a 1-of-N signet challenge; one key per test miner. For blvm:

```bash
export BLVM_SIGNET_CHALLENGE=<hex script>
```

## Topology

- One seed node (public IP or tunnel)
- No relay yet: the sidecars can not use one, so the distress is passed from the watcher's evidence log to the miners by hand
- Institution runs `afc-watch` + institution node
- Miners run `afc-miner` + mining stack

## Onboarding

1. Sign `governance/TEST_COMPACT.md` (non-binding).
2. Receive steward-signed `RegistrySnapshot` JSON.
3. Run drills in `docs/PRE_ALPHA_ROUND1.md`.
4. File results using the round 1 issue template (create in your forge).

## Registry anchor

Steward publishes snapshot `content_hash_hex` in an OP_RETURN on signet so registrations predate incidents.