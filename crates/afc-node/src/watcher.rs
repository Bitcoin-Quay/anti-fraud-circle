use serde_json::{json, Value};
use tokio::time::{sleep, Duration};

use crate::rpc::{NodeRpc, RpcError};

#[derive(Debug, Clone)]
pub struct MempoolTxSummary {
    pub txid: String,
    pub fee_sats: u64,
    pub vsize: u64,
}

pub struct PollingWatcher {
    poll_interval: Duration,
}

impl PollingWatcher {
    pub fn new(poll_interval_ms: u64) -> Self {
        Self {
            poll_interval: Duration::from_millis(poll_interval_ms),
        }
    }

    pub async fn run<F, Fut>(&self, rpc: &dyn NodeRpc, mut on_tx: F) -> Result<(), RpcError>
    where
        F: FnMut(MempoolTxSummary) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        loop {
            let ids = rpc.call("getrawmempool", json!([])).await?;
            if let Some(arr) = ids.as_array() {
                for id in arr {
                    if let Some(txid) = id.as_str() {
                        if let Ok(entry) = self.fetch_entry(rpc, txid).await {
                            on_tx(entry).await;
                        }
                    }
                }
            }
            sleep(self.poll_interval).await;
        }
    }

    async fn fetch_entry(&self, rpc: &dyn NodeRpc, txid: &str) -> Result<MempoolTxSummary, RpcError> {
        let v: Value = rpc.call("getmempoolentry", json!([txid])).await?;
        let fee = v
            .pointer("/fees/base")
            .or_else(|| v.pointer("/fee"))
            .and_then(|f| f.as_f64())
            .unwrap_or(0.0);
        let vsize = v
            .get("vsize")
            .and_then(|n| n.as_u64())
            .unwrap_or(140);
        Ok(MempoolTxSummary {
            txid: txid.to_string(),
            fee_sats: fee as u64,
            vsize,
        })
    }
}