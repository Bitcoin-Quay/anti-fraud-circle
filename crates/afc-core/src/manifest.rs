use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

/// Authorized spends the watcher must not treat as theft.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedSpendManifest {
    pub txids_hex: BTreeSet<String>,
}

impl AuthorizedSpendManifest {
    pub fn is_authorized(&self, txid: &str) -> bool {
        self.txids_hex.iter().any(|t| t.eq_ignore_ascii_case(txid))
    }
}
