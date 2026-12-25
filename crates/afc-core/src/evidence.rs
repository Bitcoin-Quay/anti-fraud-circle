use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EvidenceEvent {
    pub seq: u64,
    pub at: String,
    pub actor: String,
    pub kind: String,
    pub detail: serde_json::Value,
    pub prev_hash_hex: String,
    pub event_hash_hex: String,
}

pub struct EvidenceLog {
    events: Vec<EvidenceEvent>,
}

impl EvidenceLog {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub fn append(
        &mut self,
        at: &str,
        actor: &str,
        kind: &str,
        detail: serde_json::Value,
    ) -> &EvidenceEvent {
        let seq = u64::try_from(self.events.len()).unwrap_or(u64::MAX) + 1;
        let prev = self
            .events
            .last()
            .map(|e| e.event_hash_hex.clone())
            .unwrap_or_else(|| "genesis".to_string());

        let body = serde_json::json!({
            "seq": seq,
            "at": at,
            "actor": actor,
            "kind": kind,
            "detail": detail,
            "prev_hash_hex": prev,
        });
        let hash = hash_hex(body.to_string().as_bytes());

        let event = EvidenceEvent {
            seq,
            at: at.to_string(),
            actor: actor.to_string(),
            kind: kind.to_string(),
            detail,
            prev_hash_hex: prev,
            event_hash_hex: hash,
        };
        self.events.push(event);
        self.events.last().expect("just pushed")
    }

    pub fn events(&self) -> &[EvidenceEvent] {
        &self.events
    }

    pub fn from_events(events: Vec<EvidenceEvent>) -> Self {
        Self { events }
    }

    pub fn verify_chain(&self) -> bool {
        let mut expected_prev = "genesis".to_string();
        for ev in &self.events {
            if ev.prev_hash_hex != expected_prev {
                return false;
            }
            let body = serde_json::json!({
                "seq": ev.seq,
                "at": ev.at,
                "actor": ev.actor,
                "kind": ev.kind,
                "detail": ev.detail,
                "prev_hash_hex": ev.prev_hash_hex,
            });
            let hash = hash_hex(body.to_string().as_bytes());
            if hash != ev.event_hash_hex {
                return false;
            }
            expected_prev = ev.event_hash_hex.clone();
        }
        true
    }
}

impl Default for EvidenceLog {
    fn default() -> Self {
        Self::new()
    }
}

fn hash_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chain_verifies() {
        let mut log = EvidenceLog::new();
        log.append("t1", "watch", "distress.sent", serde_json::json!({}));
        log.append("t2", "miner", "priority.set", serde_json::json!({}));
        assert!(log.verify_chain());
    }
}
