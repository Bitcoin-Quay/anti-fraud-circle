use serde::de::DeserializeOwned;
use serde_json::{json, Value};

#[derive(Debug, Clone)]
pub struct RpcConfig {
    pub url: String,
    pub user: String,
    pub password: String,
}

#[derive(Debug, thiserror::Error)]
pub enum RpcError {
    #[error("http: {0}")]
    Http(#[from] reqwest::Error),
    #[error("rpc error {code}: {message}")]
    Rpc { code: i64, message: String },
    #[error("invalid json: {0}")]
    Json(#[from] serde_json::Error),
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
    pub fn new(config: RpcConfig) -> Self {
        Self {
            client: reqwest::Client::new(),
            config,
        }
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
        let resp = self
            .client
            .post(&self.config.url)
            .basic_auth(&self.config.user, Some(&self.config.password))
            .json(&body)
            .send()
            .await?
            .json::<Value>()
            .await?;
        if let Some(err) = resp.get("error") {
            return Err(RpcError::Rpc {
                code: err.get("code").and_then(|v| v.as_i64()).unwrap_or(-1),
                message: err
                    .get("message")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string(),
            });
        }
        Ok(resp
            .get("result")
            .cloned()
            .unwrap_or(Value::Null))
    }
}

pub async fn get_block_count(rpc: &dyn NodeRpc) -> Result<u64, RpcError> {
    let v = rpc.call("getblockcount", json!([])).await?;
    v.as_u64().ok_or_else(|| RpcError::Rpc {
        code: -1,
        message: "getblockcount: bad result".into(),
    })
}

pub async fn prioritize_transaction(
    rpc: &dyn NodeRpc,
    txid: &str,
    fee_delta_sats: i64,
) -> Result<(), RpcError> {
    rpc
        .call(
            "prioritisetransaction",
            json!([txid, null, fee_delta_sats]),
        )
        .await?;
    Ok(())
}

pub async fn send_raw_transaction(rpc: &dyn NodeRpc, hex: &str) -> Result<String, RpcError> {
    let v = rpc.call("sendrawtransaction", json!([hex])).await?;
    v.as_str()
        .map(ToString::to_string)
        .ok_or_else(|| RpcError::Rpc {
            code: -1,
            message: "sendrawtransaction: bad result".into(),
        })
}

pub fn decode_rpc<T: DeserializeOwned>(value: &Value) -> Result<T, RpcError> {
    Ok(serde_json::from_value(value.clone())?)
}