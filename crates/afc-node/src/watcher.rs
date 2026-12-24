//! Finds spends of a member's registered outpoints that the member did not
//! authorize, and writes the signed distress message about them.

use std::collections::BTreeSet;

use afc_core::{
    AuthorizedSpendManifest, CircleNetwork, DistressEnvelope, MemberIdentity, PROTOCOL_VERSION,
    RegistrySnapshot, SigningError,
};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{OutPoint, Transaction, Txid};

use crate::rpc::{NodeRpc, RpcError, get_block_count, spending_txid};

/// Why a [`Watcher`] can not start. These are found at startup, because at the
/// time of a theft it is too late to fix them.
#[derive(Debug, PartialEq, thiserror::Error)]
pub enum WatcherError {
    #[error("registry snapshot: {0}")]
    Snapshot(#[from] SigningError),
    #[error("the snapshot has no record {0}")]
    NotRegistered(String),
    #[error("the recovery ladder is empty")]
    EmptyLadder,
    #[error("recovery ladder entry {0} is not a transaction")]
    BadLadderEntry(usize),
    #[error("recovery ladder entry {index} spends {outpoint}, which the record does not register")]
    LadderSpendsUnregistered { index: usize, outpoint: OutPoint },
}

/// Watches one registration record.
pub struct Watcher {
    network: CircleNetwork,
    snapshot_id: String,
    record_id: String,
    outpoints: Vec<OutPoint>,
    member_key: SecretKey,
    first_rung_hex: String,
    ladder_txids: BTreeSet<Txid>,
}

impl Watcher {
    /// `ladder` holds the raw recovery transactions as hex, first rung first.
    pub fn new(
        snapshot: &RegistrySnapshot,
        trusted_steward_xonly_hex: &str,
        network: CircleNetwork,
        record_id: &str,
        member_key: SecretKey,
        ladder: &[String],
    ) -> Result<Self, WatcherError> {
        if snapshot.network != network {
            return Err(SigningError::NetworkMismatch {
                expected: network,
                found: snapshot.network,
            }
            .into());
        }
        snapshot.verify(trusted_steward_xonly_hex)?;
        let record = snapshot
            .find_record(record_id)
            .ok_or_else(|| WatcherError::NotRegistered(record_id.to_string()))?;
        if !MemberIdentity::from_secret(&member_key).same_key(&record.member) {
            return Err(SigningError::MemberKeyMismatch.into());
        }

        let mut outpoints = Vec::with_capacity(record.outpoints.len());
        for registered in &record.outpoints {
            let txid: Txid = registered
                .txid_hex
                .parse()
                .map_err(|_| SigningError::BadTxid(registered.txid_hex.clone()))?;
            outpoints.push(OutPoint {
                txid,
                vout: registered.vout,
            });
        }

        let first_rung_hex = ladder.first().ok_or(WatcherError::EmptyLadder)?.clone();
        let mut ladder_txids = BTreeSet::new();
        for (index, tx_hex) in ladder.iter().enumerate() {
            let tx: Transaction =
                deserialize_hex(tx_hex).map_err(|_| WatcherError::BadLadderEntry(index))?;
            let stray = tx
                .input
                .iter()
                .map(|txin| txin.previous_output)
                .find(|outpoint| !outpoints.contains(outpoint));
            if let Some(outpoint) = stray {
                return Err(WatcherError::LadderSpendsUnregistered { index, outpoint });
            }
            ladder_txids.insert(tx.compute_txid());
        }

        Ok(Self {
            network,
            snapshot_id: snapshot.snapshot_id.clone(),
            record_id: record.record_id.clone(),
            outpoints,
            member_key,
            first_rung_hex,
            ladder_txids,
        })
    }

    /// Asks the node about every registered outpoint. Returns one signed
    /// distress that names all unauthorized spends, or `None` if there are
    /// none.
    ///
    /// A theft that is still in the mempool gives the same txids on every call.
    pub async fn check(
        &self,
        rpc: &dyn NodeRpc,
        authorized: &AuthorizedSpendManifest,
    ) -> Result<Option<DistressEnvelope>, RpcError> {
        let mut offending = BTreeSet::new();
        for outpoint in &self.outpoints {
            let Some(txid) = spending_txid(rpc, outpoint).await? else {
                continue;
            };
            // Once a recovery has replaced the theft, it is what spends the
            // outpoint.
            if !self.ladder_txids.contains(&txid) && !authorized.is_authorized(&txid.to_string()) {
                offending.insert(txid);
            }
        }
        if offending.is_empty() {
            return Ok(None);
        }

        let mut distress = DistressEnvelope {
            protocol_version: PROTOCOL_VERSION,
            network: self.network,
            registry_snapshot_id: self.snapshot_id.clone(),
            registration_record_id: self.record_id.clone(),
            offending_txids_hex: offending.iter().map(ToString::to_string).collect(),
            recovery_tx_hex: self.first_rung_hex.clone(),
            first_seen_height: get_block_count(rpc).await?,
            institution_signature_hex: String::new(),
        };
        distress.sign(&self.member_key);
        Ok(Some(distress))
    }
}

#[cfg(test)]
mod tests {
    use afc_core::TriggerVerdict;
    use afc_core::test_support::{
        MEMBER, RECOVERY, THIEF, TriggerCase, coin, pay, recovery, secret_key, signed_spend, theft,
    };
    use bitcoin::consensus::encode::serialize_hex;
    use serde_json::json;

    use super::*;
    use crate::test_support::MockNode;

    fn second_rung() -> Transaction {
        signed_spend(&[coin(0)], vec![pay(RECOVERY, 5_000_000)])
    }

    fn ladder() -> Vec<String> {
        vec![serialize_hex(&recovery()), serialize_hex(&second_rung())]
    }

    /// Watches record `rec-1`, which registers coins 0 and 1.
    fn start(member_seed: u8, ladder: &[String]) -> Result<Watcher, WatcherError> {
        let case = TriggerCase::armed();
        Watcher::new(
            &case.snapshot,
            &case.trusted_steward_xonly_hex,
            CircleNetwork::Regtest,
            "rec-1",
            secret_key(member_seed),
            ladder,
        )
    }

    fn node(coin_0_spender: Option<Txid>, coin_1_spender: Option<Txid>) -> MockNode {
        MockNode::default()
            .answer("getblockcount", json!(200))
            .with_spend(&coin(0), coin_0_spender)
            .with_spend(&coin(1), coin_1_spender)
    }

    #[tokio::test]
    async fn unauthorized_spend_gives_a_distress_that_arms() {
        let mut case = TriggerCase::armed();
        let distress = start(MEMBER, &ladder())
            .expect("starts")
            .check(&node(Some(theft().compute_txid()), None), &case.authorized)
            .await
            .expect("node answers")
            .expect("theft found");

        assert_eq!(distress.recovery_tx_hex, ladder()[0]);
        assert_eq!(distress.first_seen_height, 200);
        case.distress = distress;
        assert_eq!(case.evaluate(), TriggerVerdict::Armed);
    }

    #[tokio::test]
    async fn every_outpoint_is_checked_and_named_once() {
        let other = signed_spend(&[coin(1)], vec![pay(THIEF, 1)]).compute_txid();
        let watcher = start(MEMBER, &ladder()).expect("starts");
        let authorized = AuthorizedSpendManifest::default();

        let both = watcher
            .check(
                &node(Some(theft().compute_txid()), Some(other)),
                &authorized,
            )
            .await
            .expect("node answers")
            .expect("thefts found");
        let named: BTreeSet<String> = both.offending_txids_hex.into_iter().collect();
        assert_eq!(
            named,
            BTreeSet::from([theft().compute_txid().to_string(), other.to_string()])
        );

        let same = watcher
            .check(&node(Some(other), Some(other)), &authorized)
            .await
            .expect("node answers")
            .expect("theft found");
        assert_eq!(same.offending_txids_hex, [other.to_string()]);
    }

    #[tokio::test]
    async fn unspent_authorized_and_recovery_spends_are_quiet() {
        let watcher = start(MEMBER, &ladder()).expect("starts");
        let mut authorized = AuthorizedSpendManifest::default();
        authorized
            .txids_hex
            .insert(theft().compute_txid().to_string().to_uppercase());

        for spender in [
            None,
            Some(theft().compute_txid()),
            Some(recovery().compute_txid()),
            Some(second_rung().compute_txid()),
        ] {
            let distress = watcher
                .check(&node(spender, None), &authorized)
                .await
                .expect("node answers");
            assert_eq!(distress, None);
        }
    }

    #[tokio::test]
    async fn recovery_is_never_named_beside_a_theft() {
        let other = signed_spend(&[coin(1)], vec![pay(THIEF, 1)]).compute_txid();
        let distress = start(MEMBER, &ladder())
            .expect("starts")
            .check(
                &node(Some(recovery().compute_txid()), Some(other)),
                &AuthorizedSpendManifest::default(),
            )
            .await
            .expect("node answers")
            .expect("theft found");
        assert_eq!(distress.offending_txids_hex, [other.to_string()]);
    }

    #[tokio::test]
    async fn node_failure_is_not_reported_as_quiet() {
        let watcher = start(MEMBER, &ladder()).expect("starts");
        // The mock refuses the question about coin 1.
        let node = MockNode::default().with_spend(&coin(0), None);
        assert!(
            watcher
                .check(&node, &AuthorizedSpendManifest::default())
                .await
                .is_err()
        );
    }

    #[test]
    fn wrong_key_refused() {
        assert_eq!(
            start(THIEF, &ladder()).err(),
            Some(WatcherError::Snapshot(SigningError::MemberKeyMismatch))
        );
    }

    #[test]
    fn unusable_ladder_refused() {
        assert_eq!(start(MEMBER, &[]).err(), Some(WatcherError::EmptyLadder));
        assert_eq!(
            start(MEMBER, &[serialize_hex(&recovery()), "deadbeef00".into()]).err(),
            Some(WatcherError::BadLadderEntry(1))
        );

        let stray = signed_spend(&[coin(0), coin(9)], vec![pay(RECOVERY, 1)]);
        assert_eq!(
            start(MEMBER, &[serialize_hex(&stray)]).err(),
            Some(WatcherError::LadderSpendsUnregistered {
                index: 0,
                outpoint: coin(9),
            })
        );
    }

    #[test]
    fn unusable_registry_refused() {
        let case = TriggerCase::armed();
        let start = |steward: &str, network, record_id: &str| {
            Watcher::new(
                &case.snapshot,
                steward,
                network,
                record_id,
                secret_key(MEMBER),
                &ladder(),
            )
            .err()
        };
        let steward = case.trusted_steward_xonly_hex.as_str();
        assert_eq!(start(steward, CircleNetwork::Regtest, "rec-1"), None);
        assert_eq!(
            start(steward, CircleNetwork::Regtest, "rec-9"),
            Some(WatcherError::NotRegistered("rec-9".into()))
        );
        assert!(matches!(
            start(steward, CircleNetwork::Signet, "rec-1"),
            Some(WatcherError::Snapshot(SigningError::NetworkMismatch { .. }))
        ));
        assert_eq!(
            start(&"11".repeat(32), CircleNetwork::Regtest, "rec-1"),
            Some(WatcherError::Snapshot(SigningError::StewardKeyMismatch))
        );
    }
}
