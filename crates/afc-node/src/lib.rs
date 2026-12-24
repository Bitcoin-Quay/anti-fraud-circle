pub mod rpc;
pub mod watcher;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

pub use rpc::{HttpNodeRpc, NodeRpc, RpcConfig, RpcError};
pub use watcher::{BlockSpend, Theft, Watcher, WatcherError};
