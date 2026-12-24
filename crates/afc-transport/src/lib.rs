use std::sync::Arc;

use afc_core::DistressEnvelope;
use async_trait::async_trait;
use tokio::sync::broadcast;

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("broadcast lagged")]
    Lagged,
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
}

#[async_trait]
pub trait DistressTransport: Send + Sync {
    async fn publish(&self, envelope: &DistressEnvelope) -> Result<(), TransportError>;
    async fn subscribe(&self) -> Result<broadcast::Receiver<Vec<u8>>, TransportError>;
}

pub struct InMemoryTransport {
    tx: broadcast::Sender<Vec<u8>>,
}

impl InMemoryTransport {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(capacity);
        Self { tx }
    }
}

#[async_trait]
impl DistressTransport for InMemoryTransport {
    async fn publish(&self, envelope: &DistressEnvelope) -> Result<(), TransportError> {
        let bytes = serde_json::to_vec(envelope)?;
        let _ = self.tx.send(bytes);
        Ok(())
    }

    async fn subscribe(&self) -> Result<broadcast::Receiver<Vec<u8>>, TransportError> {
        Ok(self.tx.subscribe())
    }
}

/// Nostr relay transport (harness). Events use kind `31924` (experimental) with JSON content.
/// Relay auth is expected to follow NIP-42 against member identity keys — enforced by the relay
/// configuration in `harness/docker-compose.yml`, not in this minimal client.
#[derive(Debug, Clone)]
pub struct NostrRelayConfig {
    pub ws_url: String,
}

pub struct NostrTransport {
    #[allow(dead_code)]
    config: NostrRelayConfig,
    fallback: Arc<InMemoryTransport>,
}

impl NostrTransport {
    pub fn new(config: NostrRelayConfig) -> Self {
        Self {
            config,
            fallback: Arc::new(InMemoryTransport::new(256)),
        }
    }

    pub fn inner_memory(&self) -> Arc<InMemoryTransport> {
        self.fallback.clone()
    }
}

#[async_trait]
impl DistressTransport for NostrTransport {
    async fn publish(&self, envelope: &DistressEnvelope) -> Result<(), TransportError> {
        tracing::info!(
            relay = %self.config.ws_url,
            "nostr publish (pre-alpha uses in-process fan-out; wire relay in round 1 signet)"
        );
        self.fallback.publish(envelope).await
    }

    async fn subscribe(&self) -> Result<broadcast::Receiver<Vec<u8>>, TransportError> {
        self.fallback.subscribe().await
    }
}
