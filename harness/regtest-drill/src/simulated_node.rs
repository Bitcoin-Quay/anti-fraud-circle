//! A small model of a regtest node, to test the drill itself. It says nothing
//! about what Bitcoin Core does: that is what the drill is for. Scripts and
//! signatures are not checked.

use std::collections::HashMap;
use std::sync::Mutex;

use afc_node::{NodeRpc, RpcError};
use bitcoin::block::{self, Block};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::{
    Address, Amount, BlockHash, CompactTarget, Network, OutPoint, Transaction, TxIn, TxMerkleNode,
    TxOut, Txid, absolute, transaction,
};
use serde_json::{Value, json};

#[derive(Default)]
pub struct SimulatedNode {
    /// `prioritisetransaction` succeeds but changes nothing.
    pub ignores_priority: bool,
    /// A later transaction replaces an earlier one whatever it pays.
    pub replaces_always: bool,
    pub state: Mutex<State>,
}

#[derive(Default)]
pub struct State {
    /// The first one is at height 1.
    blocks: Vec<Block>,
    coins: HashMap<OutPoint, TxOut>,
    mempool: HashMap<Txid, (Transaction, i64)>,
    priorities: HashMap<Txid, i64>,
}

type Answer = Result<Value, (i64, &'static str)>;

impl State {
    fn modified_fee(&self, txid: &Txid, fee: i64) -> i64 {
        fee + self.priorities.get(txid).copied().unwrap_or(0)
    }

    fn mine(&mut self, script_pubkey: bitcoin::ScriptBuf) {
        let height = u32::try_from(self.blocks.len() + 1).expect("few blocks");
        let coinbase = Transaction {
            version: transaction::Version::TWO,
            // Makes every txid different.
            lock_time: absolute::LockTime::from_height(height).expect("low height"),
            input: vec![TxIn::default()],
            output: vec![TxOut {
                value: Amount::from_int_btc(50),
                script_pubkey,
            }],
        };
        let mut txdata = vec![coinbase];
        txdata.extend(self.mempool.drain().map(|(_, (tx, _))| tx));
        for tx in &txdata {
            for txin in &tx.input {
                self.coins.remove(&txin.previous_output);
            }
            let txid = tx.compute_txid();
            for (vout, output) in (0..).zip(&tx.output) {
                self.coins.insert(OutPoint { txid, vout }, output.clone());
            }
        }
        self.blocks.push(Block {
            header: block::Header {
                version: block::Version::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::all_zeros(),
                time: 0,
                bits: CompactTarget::from_consensus(0),
                nonce: height,
            },
            txdata,
        });
    }

    fn submit(&mut self, tx: Transaction, replaces_always: bool) -> Answer {
        let txid = tx.compute_txid();
        let mut value_in = Amount::ZERO;
        for txin in &tx.input {
            value_in += self
                .coins
                .get(&txin.previous_output)
                .ok_or((-25, "bad-txns-inputs-missingorspent"))?
                .value;
        }
        let value_out: Amount = tx.output.iter().map(|output| output.value).sum();
        let fee = i64::try_from((value_in - value_out).to_sat()).expect("small fee");

        let conflicts: Vec<Txid> = self
            .mempool
            .iter()
            .filter(|(_, (other, _))| {
                other.input.iter().any(|a| {
                    tx.input
                        .iter()
                        .any(|b| a.previous_output == b.previous_output)
                })
            })
            .map(|(txid, _)| *txid)
            .collect();
        for other in &conflicts {
            let (_, other_fee) = &self.mempool[other];
            if !replaces_always
                && self.modified_fee(&txid, fee) <= self.modified_fee(other, *other_fee)
            {
                return Err((-26, "insufficient fee, rejecting replacement"));
            }
        }
        for other in &conflicts {
            self.mempool.remove(other);
        }
        self.mempool.insert(txid, (tx, fee));
        Ok(json!(txid.to_string()))
    }
}

fn txid(value: &Value) -> Txid {
    text(value).parse().expect("txid")
}

fn text(value: &Value) -> &str {
    value.as_str().expect("string")
}

fn outpoint(txid_hex: &Value, vout: &Value) -> OutPoint {
    let vout = vout.as_u64().expect("number");
    OutPoint {
        txid: txid(txid_hex),
        vout: u32::try_from(vout).expect("small"),
    }
}

impl SimulatedNode {
    fn answer(&self, method: &str, params: &Value) -> Answer {
        let mut state = self.state.lock().expect("no test panicked here");
        match method {
            "getblockcount" => Ok(json!(state.blocks.len())),
            "generatetoaddress" => {
                let address: Address<_> = text(&params[1]).parse().expect("address");
                let address = address.require_network(Network::Regtest).expect("regtest");
                for _ in 0..params[0].as_u64().expect("count") {
                    state.mine(address.script_pubkey());
                }
                Ok(json!([]))
            }
            "getblockhash" => {
                let height = params[0].as_u64().expect("height");
                let block = usize::try_from(height)
                    .ok()
                    .and_then(|height| state.blocks.get(height.checked_sub(1)?))
                    .ok_or((-8, "Block height out of range"))?;
                Ok(json!(block.block_hash().to_string()))
            }
            "getblock" => {
                let block = state
                    .blocks
                    .iter()
                    .find(|block| block.block_hash().to_string() == text(&params[0]))
                    .ok_or((-5, "Block not found"))?;
                Ok(json!(serialize_hex(block)))
            }
            "gettxout" => {
                assert_eq!(params[2], false, "the mempool is left out");
                let coin = state.coins.get(&outpoint(&params[0], &params[1]));
                Ok(coin.map_or(Value::Null, |coin| {
                    json!({
                        "value": coin.value.to_btc(),
                        "scriptPubKey": { "hex": coin.script_pubkey.to_hex_string() },
                    })
                }))
            }
            "getrawtransaction" => state
                .mempool
                .get(&txid(&params[0]))
                .map(|(tx, _)| json!(serialize_hex(tx)))
                .ok_or((-5, "No such mempool transaction")),
            "gettxspendingprevout" => {
                let mut answer = params[0][0].clone();
                let asked = outpoint(&answer["txid"], &answer["vout"]);
                let spender = state
                    .mempool
                    .iter()
                    .find(|(_, (tx, _))| tx.input.iter().any(|i| i.previous_output == asked));
                if let Some((txid, _)) = spender {
                    answer["spendingtxid"] = json!(txid.to_string());
                }
                Ok(json!([answer]))
            }
            "estimatesmartfee" => Ok(json!({ "errors": ["Insufficient data"], "blocks": 0 })),
            "getmempoolinfo" => Ok(json!({ "mempoolminfee": 0.00001 })),
            "getmempoolentry" => state
                .mempool
                .get(&txid(&params[0]))
                .map(|(_, fee)| {
                    let fee = Amount::from_sat(u64::try_from(*fee).expect("positive"));
                    json!({ "fees": { "base": fee.to_btc() } })
                })
                .ok_or((-5, "Transaction not in mempool")),
            "prioritisetransaction" => {
                if !self.ignores_priority {
                    let delta = params[2].as_i64().expect("number");
                    *state.priorities.entry(txid(&params[0])).or_default() += delta;
                }
                Ok(json!(true))
            }
            "sendrawtransaction" => {
                let tx = deserialize_hex(text(&params[0])).expect("transaction");
                state.submit(tx, self.replaces_always)
            }
            "getblocktemplate" => {
                let transactions: Vec<Value> = state
                    .mempool
                    .keys()
                    .map(|txid| json!({ "txid": txid.to_string() }))
                    .collect();
                Ok(json!({ "transactions": transactions }))
            }
            _ => Err((-32601, "Method not found")),
        }
    }
}

#[async_trait::async_trait]
impl NodeRpc for SimulatedNode {
    async fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        self.answer(method, &params)
            .map_err(|(code, message)| RpcError::Rpc {
                code,
                message: message.to_string(),
            })
    }
}
