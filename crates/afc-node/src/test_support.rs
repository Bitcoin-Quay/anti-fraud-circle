//! A node that answers from a table and records its calls. Built only for this
//! crate's tests or with the `test-support` feature.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Block, OutPoint, Transaction, TxOut, Txid};
use serde_json::{Value, json};

use crate::rpc::{NodeRpc, RpcError};

/// Give it answers with the builder methods. When several fit a call, the one
/// added last is used. A call without an answer is refused.
#[derive(Default)]
pub struct MockNode {
    answers: Vec<Answer>,
    calls: Mutex<Vec<(String, Value)>>,
}

struct Answer {
    method: &'static str,
    /// `None` answers the method whatever its parameters are.
    params: Option<Value>,
    result: Result<Value, Failure>,
    /// How many more calls this answers. `None` is no limit.
    uses_left: Option<AtomicU32>,
}

#[derive(Clone, Copy)]
enum Failure {
    /// The node answers with this error code and message.
    Refused(i64, &'static str),
    /// The node's answer does not arrive, so the caller can not tell what the
    /// node did.
    Lost,
}

impl Answer {
    /// Whether this answers the call. Counts the use if it does.
    fn take(&self, method: &str, params: &Value) -> bool {
        self.method == method
            && self.params.as_ref().is_none_or(|asked| asked == params)
            && self.uses_left.as_ref().is_none_or(|left| {
                left.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
                    .is_ok()
            })
    }
}

impl MockNode {
    fn with(
        mut self,
        method: &'static str,
        params: Option<Value>,
        result: Result<Value, Failure>,
    ) -> Self {
        self.answers.push(Answer {
            method,
            params,
            result,
            uses_left: None,
        });
        self
    }

    pub fn answer(self, method: &'static str, result: Value) -> Self {
        self.with(method, None, Ok(result))
    }

    pub fn refuse(self, method: &'static str, code: i64, message: &'static str) -> Self {
        self.with(method, None, Err(Failure::Refused(code, message)))
    }

    /// Refuses only the first calls, and then answers as it would have.
    pub fn refuse_first(
        mut self,
        times: u32,
        method: &'static str,
        code: i64,
        message: &'static str,
    ) -> Self {
        self.answers.push(Answer {
            method,
            params: None,
            result: Err(Failure::Refused(code, message)),
            uses_left: Some(times.into()),
        });
        self
    }

    /// The node may do what it is asked, but its answer never arrives.
    pub fn lose_answer(self, method: &'static str) -> Self {
        self.with(method, None, Err(Failure::Lost))
    }

    /// The transaction can be read with `getrawtransaction`.
    pub fn with_transaction(self, tx: &Transaction) -> Self {
        self.with(
            "getrawtransaction",
            Some(json!([tx.compute_txid().to_string()])),
            Ok(json!(serialize_hex(tx))),
        )
    }

    /// The output is confirmed and no block spends it.
    pub fn with_coin(self, outpoint: &OutPoint, output: &TxOut) -> Self {
        self.with(
            "gettxout",
            Some(json!([outpoint.txid.to_string(), outpoint.vout, false])),
            Ok(json!({
                "confirmations": 101,
                "value": output.value.to_btc(),
                "scriptPubKey": { "hex": output.script_pubkey.to_hex_string() },
                "coinbase": false,
            })),
        )
    }

    /// A block spends the output, or it never existed.
    pub fn without_coin(self, outpoint: &OutPoint) -> Self {
        self.with(
            "gettxout",
            Some(json!([outpoint.txid.to_string(), outpoint.vout, false])),
            Ok(Value::Null),
        )
    }

    /// The block at this height of the node's chain.
    pub fn with_block(self, height: u64, block: &Block) -> Self {
        let hash = block.block_hash().to_string();
        self.with("getblockhash", Some(json!([height])), Ok(json!(hash)))
            .with(
                "getblock",
                Some(json!([hash, 0])),
                Ok(json!(serialize_hex(block))),
            )
    }

    /// What `gettxspendingprevout` says about the output.
    pub fn with_spend(self, outpoint: &OutPoint, spender: Option<Txid>) -> Self {
        let asked = json!({ "txid": outpoint.txid.to_string(), "vout": outpoint.vout });
        let mut answer = asked.clone();
        if let Some(spender) = spender {
            answer["spendingtxid"] = json!(spender.to_string());
        }
        self.with(
            "gettxspendingprevout",
            Some(json!([[asked]])),
            Ok(json!([answer])),
        )
    }

    /// Every call so far, in order.
    pub fn calls(&self) -> Vec<(String, Value)> {
        self.calls.lock().expect("no test panicked here").clone()
    }

    /// The methods called so far, in order.
    pub fn methods(&self) -> Vec<String> {
        self.calls().into_iter().map(|(method, _)| method).collect()
    }
}

#[async_trait::async_trait]
impl NodeRpc for MockNode {
    async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let result = self
            .answers
            .iter()
            .rev()
            .find(|answer| answer.take(method, &params))
            .map_or(
                Err(Failure::Refused(-32601, "no answer in the mock")),
                |answer| answer.result.clone(),
            );
        self.calls
            .lock()
            .expect("no test panicked here")
            .push((method.to_string(), params));
        result.map_err(|failure| match failure {
            Failure::Refused(code, message) => RpcError::Rpc {
                code,
                message: message.to_string(),
            },
            Failure::Lost => RpcError::UnexpectedAnswer {
                method: method.to_string(),
                detail: "the connection closed".to_string(),
            },
        })
    }
}
