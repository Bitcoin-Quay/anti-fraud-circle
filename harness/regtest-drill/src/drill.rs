//! The priority spike and drill 1, run through the same code as the watcher and
//! the miner.

use std::time::Duration;

use afc_core::test_support::{MEMBER, RECOVERY, STEWARD, THIEF, pay, secret_key};
use afc_core::{
    AuthorizedSpendManifest, CircleNetwork, DistressEnvelope, EvidenceLog, MemberIdentity,
    OutpointRef, RegistrationRecord, RegistrySnapshot, SigningError, load_params_toml,
};
use afc_miner::flow::{
    MinerConfig, OFFENDING_TX_CHECK_INTERVAL, OFFENDING_TX_CHECKS, Outcome, handle_distress,
    wait_for_template,
};
use afc_node::rpc::{
    confirmed_output, get_block, get_block_count, mempool_fee, prioritize_transaction,
    send_raw_transaction, template_contains,
};
use afc_node::{BlockSpend, NodeRpc, RpcError, Watcher};
use bitcoin::{Amount, OutPoint, Sequence, Transaction, Txid};
use mock_custody::{Coin, LadderFile, build_ladder, coin_address, sign_spend};
use serde_json::json;

use crate::report::{Report, Stopped};

const NETWORK: CircleNetwork = CircleNetwork::Regtest;
const PARAMS_TOML: &str = include_str!("../../../governance/params.toml");

/// Seed of the wallet key that holds the coins. The blocks that make a coinbase
/// output spendable pay to another key.
const WALLET: u8 = 3;
const MINER: u8 = 6;

/// Blocks on top of a coinbase output before it can be spent.
const COINBASE_MATURITY: u32 = 100;

/// The theft pays more than the first rung, so that the recovery can only win
/// through its priority.
const THEFT_FEE_SATS: u64 = 200_000;
const LADDER_FEES_SATS: [u64; 2] = [100_000, 400_000];
const PRIORITY_DELTA_SATS: u32 = 1_000_000;

/// Block rewards halve every 150 blocks on regtest, so a node that is used for
/// many runs ends up with coins that are too small.
const LEAST_COIN: Amount = Amount::from_sat(1_000_000);

/// Runs everything. The report says what happened, also if it went wrong.
/// `template_check_interval` is the pause between looks at the template.
pub async fn run(rpc: &dyn NodeRpc, report: &mut Report, template_check_interval: Duration) {
    // The second part does not need the first, and shows more if that fails.
    report.start_part("Priority spike");
    if spike(rpc, report, template_check_interval).await.is_ok() {
        report.finish_part();
    }
    report.start_part("Drill 1, recovery mined");
    if drill_1(rpc, report, template_check_interval).await.is_ok() {
        report.finish_part();
    }
}

/// Can a prioritized recovery with a lower fee replace a theft that is already
/// in the mempool, and get into the block template?
async fn spike(rpc: &dyn NodeRpc, report: &mut Report, interval: Duration) -> Result<(), Stopped> {
    let coin = new_coin(rpc, report).await?;
    let theft = steal(rpc, report, &coin).await?;
    let theft_txid = theft.compute_txid();
    let in_template = wait_for_template(rpc, &theft_txid, interval).await;
    let in_template = report.need("read the block template", in_template)?;
    report.check(
        "the theft is in the block template",
        in_template,
        in_template,
    )?;

    let recovery = build_recoveries(report, &coin)?.swap_remove(0);
    let txid = recovery.compute_txid();

    // Without this the spike could pass on a node that takes any replacement.
    let (refused, seen) = match send_raw_transaction(rpc, &recovery).await {
        Err(error @ RpcError::Rpc { .. }) => (true, error.to_string()),
        Err(error) => (false, format!("no clear answer: {error}")),
        Ok(()) => (false, "accepted".to_string()),
    };
    report.check(
        "without priority, the node refuses the recovery, which pays 100,000 sats",
        refused,
        seen,
    )?;

    let prioritized = prioritize_transaction(rpc, &txid, PRIORITY_DELTA_SATS.into()).await;
    report.need("call prioritisetransaction", prioritized)?;
    let sent = send_raw_transaction(rpc, &recovery).await;
    report.check(
        "with a priority of 1,000,000 sats, the node accepts the recovery",
        sent.is_ok(),
        sent.map_or_else(|error| error.to_string(), |()| format!("txid {txid}")),
    )?;

    check_replaced(rpc, report, &theft_txid, &txid).await?;
    let in_template = wait_for_template(rpc, &txid, interval).await;
    let in_template = report.need("read the block template", in_template)?;
    report.check(
        "the recovery is in the block template",
        in_template,
        in_template,
    )?;
    let theft_left = template_contains(rpc, &theft_txid).await;
    let theft_left = report.need("read the block template", theft_left)?;
    report.check(
        "the theft is not in the block template",
        !theft_left,
        !theft_left,
    )?;

    report.need("mine a block", mine(rpc, 1, MINER).await)?;
    check_recovered(rpc, report, &recovery).await
}

/// Register a coin, steal it, let the watcher and the miner act, mine a block.
async fn drill_1(
    rpc: &dyn NodeRpc,
    report: &mut Report,
    interval: Duration,
) -> Result<(), Stopped> {
    let params = report.need("read governance/params.toml", load_params_toml(PARAMS_TOML))?;
    let steward = MemberIdentity::from_secret(&secret_key(STEWARD)).pubkey_xonly_hex;
    let authorized = AuthorizedSpendManifest::default();

    let coin = new_coin(rpc, report).await?;
    let height = report.need("read the height", get_block_count(rpc).await)?;
    let snapshot = report.need("sign the registration", register(&coin, height))?;
    let ladder = build_recoveries(report, &coin)?;
    let watcher = Watcher::new(
        &snapshot,
        &steward,
        NETWORK,
        &snapshot.records[0].record_id,
        secret_key(MEMBER),
        &[LadderFile::new(&ladder).raw_tx_hex],
    );
    let watcher = report.need("start the watcher", watcher)?;
    let confirmed = mine(rpc, params.registration_confirmations, MINER).await;
    report.need("mine the registration confirmations", confirmed)?;

    let thefts = watcher.check(rpc, &authorized).await;
    let thefts = report.need("let the watcher check the mempool", thefts)?;
    let in_block = watcher.check_blocks(rpc, &coin.outpoint, &authorized).await;
    let in_block = report.need("let the watcher check the blocks", in_block)?;
    report.check(
        "the watcher is quiet before the theft",
        thefts.is_empty() && in_block == BlockSpend::None,
        format!("{} thefts, block spend {in_block:?}", thefts.len()),
    )?;

    let theft_txid = steal(rpc, report, &coin).await?.compute_txid();
    let thefts = watcher.check(rpc, &authorized).await;
    let thefts = report.need("let the watcher check the mempool", thefts)?;
    report.check(
        "the watcher signs one distress, for this coin and this theft",
        matches!(thefts.as_slice(), [found] if found.coin == coin.outpoint && found.txid == theft_txid),
        format!("{} distresses", thefts.len()),
    )?;
    // The way an operator passes it on today.
    let message = report.need(
        "write the distress",
        serde_json::to_string(&thefts[0].distress),
    )?;
    let distress: DistressEnvelope =
        report.need("read the distress", serde_json::from_str(&message))?;

    let config = MinerConfig {
        network: NETWORK,
        trusted_steward_xonly_hex: steward,
        params,
        authorized: authorized.clone(),
        priority_delta_sats: PRIORITY_DELTA_SATS,
        altruist: false,
        offending_tx_checks: OFFENDING_TX_CHECKS,
        offending_tx_check_interval: OFFENDING_TX_CHECK_INTERVAL,
        template_check_interval: interval,
    };
    let mut evidence = EvidenceLog::new();
    let outcome = handle_distress(rpc, &config, &snapshot, &distress, &mut evidence).await;
    let outcome = report.need("let the miner handle the distress", outcome)?;
    let recovery = &ladder[0];
    let txid = recovery.compute_txid();
    report.check(
        "the miner accepts the first rung and sees it in the block template",
        matches!(
            &outcome,
            Outcome::Accepted { recovery_txid, in_template: true, .. } if *recovery_txid == txid
        ),
        format!("{outcome:?}"),
    )?;
    let events: Vec<&str> = evidence.events().iter().map(|e| e.kind.as_str()).collect();
    report.check(
        "the miner's evidence log is intact",
        evidence.verify_chain(),
        events.join(", "),
    )?;
    check_replaced(rpc, report, &theft_txid, &txid).await?;

    report.need("mine a block", mine(rpc, 1, MINER).await)?;
    check_recovered(rpc, report, recovery).await?;
    let in_block = watcher.check_blocks(rpc, &coin.outpoint, &authorized).await;
    let in_block = report.need("let the watcher check the blocks", in_block)?;
    report.check(
        "the watcher sees its own recovery in a block and raises no alarm",
        in_block == BlockSpend::Expected(txid),
        format!("{in_block:?}"),
    )
}

/// Mines a coin to the wallet key and makes it spendable.
async fn new_coin(rpc: &dyn NodeRpc, report: &mut Report) -> Result<Coin, Stopped> {
    report.need("mine a coin", mine(rpc, 1, WALLET).await)?;
    let height = report.need("read the height", get_block_count(rpc).await)?;
    let block = report.need("read the block", get_block(rpc, height).await)?;
    let coinbase = block.txdata.first().ok_or("the block is empty");
    let coinbase = report.need("read the coinbase transaction", coinbase)?;
    let output = coinbase.output.first().ok_or("it has no output");
    let output = report.need("read the coinbase output", output)?;
    let coin = Coin {
        outpoint: OutPoint {
            txid: coinbase.compute_txid(),
            vout: 0,
        },
        value: output.value,
    };
    let expected_script = pay(WALLET, 0).script_pubkey;
    report.check(
        "a coin of the wallet key is mined (if it is too small, start with an empty chain)",
        output.script_pubkey == expected_script && coin.value >= LEAST_COIN,
        format!("{} of {}", coin.outpoint, coin.value),
    )?;
    report.need(
        "make the coin spendable",
        mine(rpc, COINBASE_MATURITY, MINER).await,
    )?;
    Ok(coin)
}

/// Broadcasts a spend of the coin to the thief. It does not signal that it can
/// be replaced, since a thief would not.
async fn steal(
    rpc: &dyn NodeRpc,
    report: &mut Report,
    coin: &Coin,
) -> Result<Transaction, Stopped> {
    let output = pay(THIEF, coin.value.to_sat().saturating_sub(THEFT_FEE_SATS));
    let theft = sign_spend(&secret_key(WALLET), coin, output, Sequence::MAX);
    let theft = report.need("sign the theft", theft)?;
    let sent = send_raw_transaction(rpc, &theft).await;
    report.check(
        "a theft that pays 200,000 sats and does not signal RBF is in the mempool",
        sent.is_ok(),
        sent.map_or_else(
            |error| error.to_string(),
            |()| format!("txid {}", theft.compute_txid()),
        ),
    )?;
    Ok(theft)
}

fn build_recoveries(report: &mut Report, coin: &Coin) -> Result<Vec<Transaction>, Stopped> {
    let ladder = build_ladder(
        &secret_key(WALLET),
        coin,
        &pay(RECOVERY, 0).script_pubkey,
        &LADDER_FEES_SATS,
    );
    report.need("sign the recovery ladder", ladder)
}

fn register(coin: &Coin, height: u64) -> Result<RegistrySnapshot, SigningError> {
    let mut record = RegistrationRecord {
        network: NETWORK,
        record_id: "drill-1".into(),
        member: MemberIdentity::from_secret(&secret_key(MEMBER)),
        outpoints: vec![OutpointRef {
            txid_hex: coin.outpoint.txid.to_string(),
            vout: coin.outpoint.vout,
        }],
        recovery_address: coin_address(&secret_key(RECOVERY), NETWORK).to_string(),
        effective_height: height,
        signed_at: format!("block {height}"),
        signature_hex: String::new(),
    };
    record.sign(&secret_key(MEMBER))?;
    let mut snapshot = RegistrySnapshot {
        network: NETWORK,
        snapshot_id: format!("drill-{height}"),
        chain_height: height,
        records: vec![record],
        content_hash_hex: String::new(),
        steward_pubkey_xonly_hex: String::new(),
        steward_signature_hex: String::new(),
    };
    snapshot.sign(&secret_key(STEWARD));
    Ok(snapshot)
}

/// The mempool holds the recovery in place of the theft.
async fn check_replaced(
    rpc: &dyn NodeRpc,
    report: &mut Report,
    theft: &Txid,
    recovery: &Txid,
) -> Result<(), Stopped> {
    let theft_fee = report.need("look up the theft", mempool_fee(rpc, theft).await)?;
    let recovery_fee = report.need("look up the recovery", mempool_fee(rpc, recovery).await)?;
    let show = |fee: Option<Amount>| fee.map_or("absent".to_string(), |fee| fee.to_string());
    report.check(
        "the mempool holds the recovery, at its real fee, and not the theft",
        theft_fee.is_none() && recovery_fee == Some(Amount::from_sat(LADDER_FEES_SATS[0])),
        format!("theft {}, recovery {}", show(theft_fee), show(recovery_fee)),
    )
}

/// The coin is at the recovery address, in a block.
async fn check_recovered(
    rpc: &dyn NodeRpc,
    report: &mut Report,
    recovery: &Transaction,
) -> Result<(), Stopped> {
    let outpoint = OutPoint {
        txid: recovery.compute_txid(),
        vout: 0,
    };
    let output = confirmed_output(rpc, &outpoint).await;
    let output = report.need("look for the recovery in the chain", output)?;
    report.check(
        "after one block, the recovery is confirmed and pays the recovery address",
        output.as_ref() == recovery.output.first(),
        output.map_or("not confirmed".to_string(), |output| {
            format!("{} at {outpoint}", output.value)
        }),
    )
}

/// Mines blocks that pay to the address of a key seed.
async fn mine(rpc: &dyn NodeRpc, blocks: u32, seed: u8) -> Result<(), RpcError> {
    let address = coin_address(&secret_key(seed), NETWORK).to_string();
    rpc.call("generatetoaddress", json!([blocks, address]))
        .await
        .map(drop)
}

#[cfg(test)]
mod tests {
    use afc_node::RpcError;

    use super::*;
    use crate::simulated_node::SimulatedNode;

    async fn run_on(node: &dyn NodeRpc) -> Report {
        let mut report = Report::default();
        run(node, &mut report, Duration::ZERO).await;
        report
    }

    #[tokio::test]
    async fn passes_when_the_node_counts_priority() {
        let node = SimulatedNode::default();
        for _ in 0..2 {
            let report = run_on(&node).await;
            assert!(report.passed(), "{}", report.to_markdown());
        }
    }

    #[tokio::test]
    async fn fails_when_the_node_ignores_priority() {
        let node = SimulatedNode {
            ignores_priority: true,
            ..SimulatedNode::default()
        };
        let report = run_on(&node).await;
        assert!(!report.passed());
        let text = report.to_markdown();
        assert!(text.contains("## Priority spike: FAILED"));
        assert!(text.contains("| FAILED | with a priority of 1,000,000 sats"));
        assert!(text.contains("## Drill 1, recovery mined: FAILED"));
        assert!(text.contains("| FAILED | the miner accepts the first rung"));
    }

    #[tokio::test]
    async fn fails_when_any_replacement_is_accepted() {
        let node = SimulatedNode {
            replaces_always: true,
            ..SimulatedNode::default()
        };
        let text = run_on(&node).await.to_markdown();
        assert!(text.contains("| FAILED | without priority, the node refuses"));
    }

    #[tokio::test]
    async fn fails_when_the_node_does_not_answer() {
        struct Dead;

        #[async_trait::async_trait]
        impl NodeRpc for Dead {
            async fn call(
                &self,
                method: &str,
                _: serde_json::Value,
            ) -> Result<serde_json::Value, RpcError> {
                Err(RpcError::UnexpectedAnswer {
                    method: method.to_string(),
                    detail: "gone".to_string(),
                })
            }
        }

        let report = run_on(&Dead).await;
        assert!(!report.passed());
        assert!(
            report
                .to_markdown()
                .contains("| FAILED | mine a coin | error:")
        );
    }
}
