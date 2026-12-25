//! Bitcoin Core-compatible JSON-RPC client.
//!
//! Every helper checks the shape of the answer. A field that is missing or
//! malformed is an error, never a default.
//!
//! A watcher needs Bitcoin Core 24 or later, for `gettxspendingprevout`. A
//! miner needs Bitcoin Core 28 or later, or an older one that runs with
//! `mempoolfullrbf=1`: any other node keeps a theft that does not signal
//! replaceability, whatever priority the recovery has.

use std::fmt;
use std::time::Duration;

use afc_core::CircleNetwork;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Amount, Block, BlockHash, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use reqwest::StatusCode;
use reqwest::redirect::Policy;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

/// Without a limit, a node that hangs would stop the sidecar silently.
const RPC_TIMEOUT: Duration = Duration::from_secs(30);

/// Blocks within which an ordinary transaction is expected to confirm.
const FEE_TARGET_BLOCKS: u32 = 6;

/// Bitcoin Core's code for a transaction it does not know.
const RPC_INVALID_ADDRESS_OR_KEY: i64 = -5;

#[derive(Clone)]
pub struct RpcConfig {
    pub url: String,
    pub user: String,
    pub password: String,
}

/// Leaves the password out, so that it can not end up in a log.
impl fmt::Debug for RpcConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RpcConfig")
            .field("url", &self.url)
            .field("user", &self.user)
            .field("password", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    /// The server refused the request before any method ran, for example 401
    /// for a wrong user or password.
    #[error("http status {0}")]
    HttpStatus(StatusCode),
    #[error("rpc error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("unexpected answer to {method}: {detail}")]
    UnexpectedAnswer { method: String, detail: String },
    #[error("node runs on chain {found}, expected {expected}")]
    WrongChain {
        expected: &'static str,
        found: String,
    },
}

impl RpcError {
    /// Whether the node answered that it does not know the transaction, as
    /// opposed to giving no usable answer.
    pub fn is_unknown_transaction(&self) -> bool {
        matches!(
            self,
            Self::Rpc {
                code: RPC_INVALID_ADDRESS_OR_KEY,
                ..
            }
        )
    }
}

fn unexpected(method: &str, detail: impl ToString) -> RpcError {
    RpcError::UnexpectedAnswer {
        method: method.to_string(),
        detail: detail.to_string(),
    }
}

#[async_trait::async_trait]
pub trait NodeRpc: Send + Sync {
    async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError>;
}

pub struct HttpNodeRpc {
    client: reqwest::Client,
    config: RpcConfig,
}

impl HttpNodeRpc {
    /// Talks to the configured address and to nothing else: a proxy named in
    /// the environment, or a server that redirects, would get the password and
    /// could answer in place of the node.
    pub fn new(config: RpcConfig) -> Result<Self, RpcError> {
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .build()?;
        Ok(Self { client, config })
    }
}

#[async_trait::async_trait]
impl NodeRpc for HttpNodeRpc {
    async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body = json!({
            "jsonrpc": "1.0",
            "id": "afc",
            "method": method,
            "params": params,
        });
        let response = self
            .client
            .post(&self.config.url)
            .basic_auth(&self.config.user, Some(&self.config.password))
            .timeout(RPC_TIMEOUT)
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        read_response(method, status, &response.bytes().await?)
    }
}

/// JSON-RPC 1.x answers carry `"error": null` on success. Bitcoin Core sends an
/// RPC error with HTTP status 500 or 404, so the body comes before the status.
fn read_response(method: &str, status: StatusCode, body: &[u8]) -> Result<Value, RpcError> {
    let parsed = serde_json::from_slice::<Value>(body);
    if let Ok(response) = &parsed
        && let Some(error) = response.get("error")
        && let Some(code) = error.get("code").and_then(Value::as_i64)
    {
        return Err(RpcError::Rpc {
            code,
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_string(),
        });
    }
    if !status.is_success() {
        return Err(RpcError::HttpStatus(status));
    }
    let mut response = parsed.map_err(|error| unexpected(method, error))?;
    if response.get("error").is_some_and(|error| !error.is_null()) {
        return Err(unexpected(method, "an error without a code"));
    }
    response
        .get_mut("result")
        .map(Value::take)
        .ok_or_else(|| unexpected(method, "no result"))
}

async fn call_as<T: DeserializeOwned>(
    rpc: &dyn NodeRpc,
    method: &str,
    params: Value,
) -> Result<T, RpcError> {
    let answer = rpc.call(method, params).await?;
    serde_json::from_value(answer).map_err(|error| unexpected(method, error))
}

/// Bitcoin Core writes amounts as decimal bitcoin.
fn btc_amount(method: &str, btc: f64) -> Result<Amount, RpcError> {
    Amount::from_btc(btc).map_err(|error| unexpected(method, error))
}

/// Refuses a node on any other chain, so that `--network regtest` with the
/// address of a mainnet node does nothing.
pub async fn check_chain(rpc: &dyn NodeRpc, network: CircleNetwork) -> Result<(), RpcError> {
    #[derive(Deserialize)]
    struct ChainInfo {
        chain: String,
    }

    let info: ChainInfo = call_as(rpc, "getblockchaininfo", json!([])).await?;
    if info.chain == network.as_str() {
        Ok(())
    } else {
        Err(RpcError::WrongChain {
            expected: network.as_str(),
            found: info.chain,
        })
    }
}

pub async fn get_block_count(rpc: &dyn NodeRpc) -> Result<u64, RpcError> {
    call_as(rpc, "getblockcount", json!([])).await
}

/// Reads a transaction from the mempool, or from any block if the node keeps
/// a transaction index.
pub async fn get_transaction(rpc: &dyn NodeRpc, txid: &Txid) -> Result<Transaction, RpcError> {
    const METHOD: &str = "getrawtransaction";

    let tx_hex: String = call_as(rpc, METHOD, json!([txid.to_string()])).await?;
    let tx: Transaction = deserialize_hex(&tx_hex).map_err(|error| unexpected(METHOD, error))?;
    if tx.compute_txid() != *txid {
        return Err(unexpected(METHOD, "a different transaction"));
    }
    Ok(tx)
}

/// An output that is in a block and that no block spends, whatever the mempool
/// says about it. `None` if there is no such output.
pub async fn confirmed_output(
    rpc: &dyn NodeRpc,
    outpoint: &OutPoint,
) -> Result<Option<TxOut>, RpcError> {
    const METHOD: &str = "gettxout";

    #[derive(Deserialize)]
    struct Coin {
        value: f64,
        #[serde(rename = "scriptPubKey")]
        script_pubkey: Script,
    }

    #[derive(Deserialize)]
    struct Script {
        hex: ScriptBuf,
    }

    let params = json!([outpoint.txid.to_string(), outpoint.vout, false]);
    let coin: Option<Coin> = call_as(rpc, METHOD, params).await?;
    coin.map(|coin| {
        Ok(TxOut {
            value: btc_amount(METHOD, coin.value)?,
            script_pubkey: coin.script_pubkey.hex,
        })
    })
    .transpose()
}

/// Reads an output that a transaction wants to spend. The mempool is left out,
/// because there the coin already looks spent by the theft. An output that is
/// not in a block yet is taken from its parent transaction.
pub async fn get_prevout(rpc: &dyn NodeRpc, outpoint: &OutPoint) -> Result<TxOut, RpcError> {
    if let Some(output) = confirmed_output(rpc, outpoint).await? {
        return Ok(output);
    }

    let parent = get_transaction(rpc, &outpoint.txid).await?;
    let index = usize::try_from(outpoint.vout).unwrap_or(usize::MAX);
    parent
        .output
        .into_iter()
        .nth(index)
        .ok_or_else(|| unexpected("gettxout", format!("{outpoint} does not exist")))
}

/// Reads the block at a height. A node that prunes has only the latest ones.
pub async fn get_block(rpc: &dyn NodeRpc, height: u64) -> Result<Block, RpcError> {
    const METHOD: &str = "getblock";
    const AS_HEX: u32 = 0;

    let hash: BlockHash = call_as(rpc, "getblockhash", json!([height])).await?;
    let block_hex: String = call_as(rpc, METHOD, json!([hash.to_string(), AS_HEX])).await?;
    deserialize_hex(&block_hex).map_err(|error| unexpected(METHOD, error))
}

/// The mempool transaction that spends an output, if there is one. Needs
/// Bitcoin Core 24 or later.
pub async fn spending_txid(
    rpc: &dyn NodeRpc,
    outpoint: &OutPoint,
) -> Result<Option<Txid>, RpcError> {
    const METHOD: &str = "gettxspendingprevout";

    #[derive(Deserialize)]
    struct Spend {
        txid: Txid,
        vout: u32,
        spendingtxid: Option<Txid>,
    }

    let params = json!([[{ "txid": outpoint.txid.to_string(), "vout": outpoint.vout }]]);
    let spends: Vec<Spend> = call_as(rpc, METHOD, params).await?;
    match spends.as_slice() {
        [spend] if spend.txid == outpoint.txid && spend.vout == outpoint.vout => {
            Ok(spend.spendingtxid)
        }
        _ => Err(unexpected(METHOD, "not about the requested output")),
    }
}

/// The feerate an ordinary transaction pays now, rounded up to whole satoshis
/// per virtual byte and never below 1.
///
/// The node has no estimate until it has seen enough blocks, which is usual on
/// regtest. Its mempool minimum is used then.
pub async fn median_feerate_sats_per_vb(rpc: &dyn NodeRpc) -> Result<u64, RpcError> {
    const ESTIMATE: &str = "estimatesmartfee";
    const MEMPOOL: &str = "getmempoolinfo";

    #[derive(Deserialize)]
    struct Estimate {
        feerate: Option<f64>,
    }

    #[derive(Deserialize)]
    struct MempoolInfo {
        mempoolminfee: f64,
    }

    let estimate: Estimate = call_as(rpc, ESTIMATE, json!([FEE_TARGET_BLOCKS])).await?;
    let mempool: MempoolInfo = call_as(rpc, MEMPOOL, json!([])).await?;
    let mut per_kvb = btc_amount(MEMPOOL, mempool.mempoolminfee)?;
    if let Some(feerate) = estimate.feerate {
        per_kvb = per_kvb.max(btc_amount(ESTIMATE, feerate)?);
    }
    Ok(per_kvb.to_sat().div_ceil(1000).max(1))
}

/// The fee a mempool transaction pays, leaving out any priority given to it.
/// `None` if it is not in the mempool.
pub async fn mempool_fee(rpc: &dyn NodeRpc, txid: &Txid) -> Result<Option<Amount>, RpcError> {
    const METHOD: &str = "getmempoolentry";

    #[derive(Deserialize)]
    struct Entry {
        fees: Fees,
    }

    #[derive(Deserialize)]
    struct Fees {
        base: f64,
    }

    match call_as::<Entry>(rpc, METHOD, json!([txid.to_string()])).await {
        Ok(entry) => btc_amount(METHOD, entry.fees.base).map(Some),
        Err(error) if error.is_unknown_transaction() => Ok(None),
        Err(error) => Err(error),
    }
}

/// Makes the node treat a transaction as paying this much more, both when it
/// replaces another and when a block is built. Repeated calls add up.
pub async fn prioritize_transaction(
    rpc: &dyn NodeRpc,
    txid: &Txid,
    fee_delta_sats: i64,
) -> Result<(), RpcError> {
    const METHOD: &str = "prioritisetransaction";

    let params = json!([txid.to_string(), null, fee_delta_sats]);
    let accepted: bool = call_as(rpc, METHOD, params).await?;
    if accepted {
        Ok(())
    } else {
        Err(unexpected(METHOD, "false"))
    }
}

/// Submits a transaction with the node's fee limit off. The default limit of
/// 0.1 BTC per 1000 vbytes would refuse a recovery that pays most of its value
/// in fees.
pub async fn send_raw_transaction(rpc: &dyn NodeRpc, tx: &Transaction) -> Result<(), RpcError> {
    const METHOD: &str = "sendrawtransaction";
    const NO_FEE_LIMIT: u32 = 0;

    let accepted: Txid = call_as(rpc, METHOD, json!([serialize_hex(tx), NO_FEE_LIMIT])).await?;
    if accepted == tx.compute_txid() {
        Ok(())
    } else {
        Err(unexpected(METHOD, "a different txid"))
    }
}

/// Whether the block the node would build now includes a transaction.
pub async fn template_contains(rpc: &dyn NodeRpc, txid: &Txid) -> Result<bool, RpcError> {
    #[derive(Deserialize)]
    struct Template {
        transactions: Vec<TemplateTx>,
    }

    #[derive(Deserialize)]
    struct TemplateTx {
        txid: Txid,
    }

    // A signet node refuses a request without the signet rule. Other chains
    // ignore it.
    let params = json!([{ "rules": ["segwit", "signet"] }]);
    let template: Template = call_as(rpc, "getblocktemplate", params).await?;
    Ok(template.transactions.iter().any(|tx| tx.txid == *txid))
}

#[cfg(test)]
mod tests {
    use afc_core::test_support::{THIEF, coin, pay, recovery, signed_spend, theft};

    use super::*;
    use crate::test_support::MockNode;

    #[test]
    fn response_with_null_error_is_a_success() {
        let read = |response: Value| {
            read_response(
                "getblockcount",
                StatusCode::OK,
                response.to_string().as_bytes(),
            )
        };
        assert_eq!(
            read(json!({ "result": 7, "error": null, "id": "afc" })).expect("success"),
            json!(7)
        );
        assert_eq!(
            read(json!({ "result": null, "error": null })).expect("success"),
            Value::Null
        );
        assert!(matches!(
            read(json!({ "result": null, "error": { "code": -8, "message": "bad" } })),
            Err(RpcError::Rpc { code: -8, message }) if message == "bad"
        ));
        for malformed in [
            json!({ "id": "afc" }),
            json!({ "result": 7, "error": "no" }),
        ] {
            assert!(matches!(
                read(malformed),
                Err(RpcError::UnexpectedAnswer { .. })
            ));
        }
    }

    #[test]
    fn http_status_is_reported_unless_the_body_holds_an_rpc_error() {
        // Bitcoin Core sends no body with 401 and plain text with 503. Something
        // in front of it may send JSON of its own.
        for (status, body) in [
            (401, ""),
            (403, ""),
            (503, "Work queue depth exceeded"),
            (401, r#"{"error":"unauthorized"}"#),
            (502, r#"{"result":7,"error":null}"#),
        ] {
            let status = StatusCode::from_u16(status).expect("valid status");
            let error =
                read_response("getblockcount", status, body.as_bytes()).expect_err("refused");
            assert!(matches!(error, RpcError::HttpStatus(found) if found == status));
        }
        assert!(matches!(
            read_response(
                "getmempoolentry",
                StatusCode::INTERNAL_SERVER_ERROR,
                br#"{"result":null,"error":{"code":-5,"message":"not in mempool"},"id":"afc"}"#,
            ),
            Err(RpcError::Rpc { code: -5, .. })
        ));
    }

    /// A client for a server that gives one HTTP answer.
    fn node_that_answers(answer: &str) -> (HttpNodeRpc, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};

        let server = std::net::TcpListener::bind("127.0.0.1:0").expect("binds");
        let url = format!("http://{}", server.local_addr().expect("has an address"));
        let answer = answer.replace("SELF", &url);
        let answering = std::thread::spawn(move || {
            let (mut stream, _) = server.accept().expect("connects");
            let _ = stream.read(&mut [0; 4096]);
            stream.write_all(answer.as_bytes()).expect("answers");
        });
        let node = HttpNodeRpc::new(RpcConfig {
            url,
            user: "afc".into(),
            password: "wrong".into(),
        })
        .expect("builds");
        (node, answering)
    }

    #[tokio::test]
    async fn wrong_password_is_reported_as_status_401() {
        let (node, answering) =
            node_that_answers("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n");
        let error = get_block_count(&node).await.expect_err("refused");
        assert_eq!(error.to_string(), "http status 401 Unauthorized");
        answering.join().expect("answered");
    }

    /// Following it could take the password to another server.
    #[tokio::test]
    async fn redirect_is_not_followed() {
        let (node, answering) = node_that_answers(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: SELF/other\r\n\
             Content-Length: 0\r\nConnection: close\r\n\r\n",
        );
        let error = get_block_count(&node).await.expect_err("refused");
        assert_eq!(error.to_string(), "http status 307 Temporary Redirect");
        answering.join().expect("answered");
    }

    /// Runs another test of this file where the environment names a proxy that
    /// does not exist.
    #[test]
    fn proxy_of_the_environment_is_not_used() {
        const TEST: &str = "rpc::tests::wrong_password_is_reported_as_status_401";

        let this_program = std::env::current_exe().expect("has a path");
        let output = std::process::Command::new(this_program)
            .args([TEST, "--exact"])
            .env("http_proxy", "http://127.0.0.1:1")
            .env_remove("no_proxy")
            .env_remove("NO_PROXY")
            .output()
            .expect("runs");
        let text = String::from_utf8_lossy(&output.stdout);
        assert!(text.contains("1 passed"), "{text}");
    }

    #[test]
    fn debug_output_has_no_password() {
        let config = RpcConfig {
            url: "http://127.0.0.1:18443".into(),
            user: "afc".into(),
            password: "hunter2".into(),
        };
        let text = format!("{config:?}");
        assert!(text.contains("afc") && !text.contains("hunter2"));
    }

    #[tokio::test]
    async fn node_on_another_chain_refused() {
        let node = MockNode::default().answer("getblockchaininfo", json!({ "chain": "regtest" }));
        assert!(check_chain(&node, CircleNetwork::Regtest).await.is_ok());
        assert!(check_chain(&node, CircleNetwork::Signet).await.is_err());

        let mainnet = MockNode::default().answer("getblockchaininfo", json!({ "chain": "main" }));
        assert!(matches!(
            check_chain(&mainnet, CircleNetwork::Regtest).await,
            Err(RpcError::WrongChain { found, .. }) if found == "main"
        ));
    }

    #[tokio::test]
    async fn transaction_must_match_its_txid() {
        let tx = theft();
        let node = MockNode::default().with_transaction(&tx);
        assert_eq!(
            get_transaction(&node, &tx.compute_txid())
                .await
                .expect("known"),
            tx
        );

        let lying = MockNode::default().answer("getrawtransaction", json!(serialize_hex(&tx)));
        assert!(matches!(
            get_transaction(&lying, &recovery().compute_txid()).await,
            Err(RpcError::UnexpectedAnswer { .. })
        ));
    }

    #[tokio::test]
    async fn prevout_is_read_without_the_mempool() {
        let output = pay(THIEF, 12_345_678);
        let node = MockNode::default().with_coin(&coin(1), &output);
        assert_eq!(get_prevout(&node, &coin(1)).await.expect("known"), output);
        assert_eq!(
            node.calls(),
            [(
                "gettxout".to_string(),
                json!([coin(1).txid.to_string(), 1, false])
            )]
        );
    }

    #[tokio::test]
    async fn unconfirmed_prevout_comes_from_its_parent() {
        let parent = signed_spend(&[coin(0)], vec![pay(THIEF, 1), pay(THIEF, 2)]);
        let node = MockNode::default()
            .answer("gettxout", Value::Null)
            .with_transaction(&parent);
        let outpoint = |vout| OutPoint {
            txid: parent.compute_txid(),
            vout,
        };
        assert_eq!(
            get_prevout(&node, &outpoint(1)).await.expect("known"),
            parent.output[1]
        );
        assert!(get_prevout(&node, &outpoint(2)).await.is_err());
        assert!(get_prevout(&node, &coin(0)).await.is_err());
    }

    #[tokio::test]
    async fn malformed_prevout_rejected() {
        for answer in [
            json!({ "scriptPubKey": { "hex": "6a" } }),
            json!({ "value": 1.0 }),
            json!({ "value": -1.0, "scriptPubKey": { "hex": "6a" } }),
            json!({ "value": "1.0", "scriptPubKey": { "hex": "6a" } }),
        ] {
            let node = MockNode::default().answer("gettxout", answer);
            assert!(matches!(
                get_prevout(&node, &coin(0)).await,
                Err(RpcError::UnexpectedAnswer { .. })
            ));
        }
    }

    #[tokio::test]
    async fn spending_txid_reads_the_requested_output() {
        let spender = theft().compute_txid();
        let node = MockNode::default()
            .with_spend(&coin(0), Some(spender))
            .with_spend(&coin(1), None);
        assert_eq!(
            spending_txid(&node, &coin(0)).await.expect("answered"),
            Some(spender)
        );
        assert_eq!(
            spending_txid(&node, &coin(1)).await.expect("answered"),
            None
        );

        for answer in [
            json!([]),
            json!([{ "txid": coin(1).txid.to_string(), "vout": 1 }]),
        ] {
            let node = MockNode::default().answer("gettxspendingprevout", answer);
            assert!(matches!(
                spending_txid(&node, &coin(0)).await,
                Err(RpcError::UnexpectedAnswer { .. })
            ));
        }
    }

    #[tokio::test]
    async fn feerate_rounds_up_and_has_a_floor() {
        for (estimate, mempool_min, expected) in [
            // Bitcoin per 1000 vbytes, so 0.00001 is 1 sat/vB.
            (json!({ "feerate": 0.00005, "blocks": 6 }), 0.00001, 5),
            (json!({ "feerate": 0.00005001, "blocks": 6 }), 0.00001, 6),
            (json!({ "feerate": 0.00001, "blocks": 6 }), 0.00003, 3),
            (
                json!({ "errors": ["Insufficient data"], "blocks": 0 }),
                0.0,
                1,
            ),
        ] {
            let node = MockNode::default()
                .answer("estimatesmartfee", estimate)
                .answer("getmempoolinfo", json!({ "mempoolminfee": mempool_min }));
            assert_eq!(
                median_feerate_sats_per_vb(&node).await.expect("answered"),
                expected
            );
        }

        let failing = MockNode::default()
            .refuse("estimatesmartfee", -32603, "Fee estimation disabled")
            .answer("getmempoolinfo", json!({ "mempoolminfee": 0.00001 }));
        assert!(median_feerate_sats_per_vb(&failing).await.is_err());
    }

    #[tokio::test]
    async fn mempool_fee_converts_bitcoin_to_satoshis() {
        let txid = theft().compute_txid();
        let node =
            MockNode::default().answer("getmempoolentry", json!({ "fees": { "base": 0.02 } }));
        assert_eq!(
            mempool_fee(&node, &txid).await.expect("answered"),
            Some(Amount::from_sat(2_000_000))
        );

        let absent = MockNode::default().refuse("getmempoolentry", -5, "not in mempool");
        assert_eq!(mempool_fee(&absent, &txid).await.expect("answered"), None);

        let broken = MockNode::default().refuse("getmempoolentry", -28, "loading");
        assert!(mempool_fee(&broken, &txid).await.is_err());
        let incomplete = MockNode::default().answer("getmempoolentry", json!({ "vsize": 140 }));
        assert!(mempool_fee(&incomplete, &txid).await.is_err());
    }

    #[tokio::test]
    async fn broadcast_turns_the_fee_limit_off() {
        let tx = recovery();
        let node =
            MockNode::default().answer("sendrawtransaction", json!(tx.compute_txid().to_string()));
        send_raw_transaction(&node, &tx).await.expect("accepted");
        assert_eq!(
            node.calls(),
            [(
                "sendrawtransaction".to_string(),
                json!([serialize_hex(&tx), 0])
            )]
        );
    }

    #[tokio::test]
    async fn template_is_searched_by_txid() {
        let node = MockNode::default().answer(
            "getblocktemplate",
            json!({ "transactions": [{ "txid": recovery().compute_txid().to_string() }] }),
        );
        assert!(
            template_contains(&node, &recovery().compute_txid())
                .await
                .expect("answered")
        );
        assert!(
            !template_contains(&node, &theft().compute_txid())
                .await
                .expect("answered")
        );

        let malformed = MockNode::default().answer("getblocktemplate", json!({}));
        assert!(
            template_contains(&malformed, &theft().compute_txid())
                .await
                .is_err()
        );
    }
}
