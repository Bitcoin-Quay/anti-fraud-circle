//! A node that answers from a table and records its calls. Built only for this
//! crate's tests or with the `test-support` feature.

use std::sync::Mutex;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{OutPoint, Transaction, TxOut, Txid};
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
    /// The result, or an error code and message.
    result: Result<Value, (i64, &'static str)>,
}

impl MockNode {
    fn with(
        mut self,
        method: &'static str,
        params: Option<Value>,
        result: Result<Value, (i64, &'static str)>,
    ) -> Self {
        self.answers.push(Answer {
            method,
            params,
            result,
        });
        self
    }

    pub fn answer(self, method: &'static str, result: Value) -> Self {
        self.with(method, None, Ok(result))
    }

    pub fn refuse(self, method: &'static str, code: i64, message: &'static str) -> Self {
        self.with(method, None, Err((code, message)))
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
            .find(|answer| {
                answer.method == method
                    && answer.params.as_ref().is_none_or(|asked| *asked == params)
            })
            .map_or(Err((-32601, "no answer in the mock")), |answer| {
                answer.result.clone()
            });
        self.calls
            .lock()
            .expect("no test panicked here")
            .push((method.to_string(), params));
        result.map_err(|(code, message)| RpcError::Rpc {
            code,
            message: message.to_string(),
        })
    }
}
