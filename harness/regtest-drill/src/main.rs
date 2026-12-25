//! TEST ONLY. Runs the priority spike and drill 1 against a regtest node and
//! writes down what happened. It mines blocks and uses publicly known keys, so
//! it refuses every other chain.

use std::error::Error;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use afc_core::CircleNetwork;
use afc_miner::flow::TEMPLATE_CHECK_INTERVAL;
use afc_node::rpc::check_chain;
use afc_node::{HttpNodeRpc, NodeRpc, RpcConfig, RpcError};
use clap::Parser;
use serde_json::json;

use crate::report::{Report, Stopped};

mod drill;
mod report;
#[cfg(test)]
mod simulated_node;

/// Bitcoin Core's code while it is still starting.
const RPC_IN_WARMUP: i64 = -28;

#[derive(Parser)]
#[command(
    name = "regtest-drill",
    about = "TEST ONLY: runs the priority spike and drill 1 on a regtest node"
)]
struct Cli {
    /// The default is `bitcoind-circle` of harness/docker-compose.yml.
    #[arg(long, default_value = "http://127.0.0.1:18444")]
    rpc_url: String,
    #[arg(long, default_value = "afc")]
    rpc_user: String,
    #[arg(long, default_value = "afc")]
    rpc_password: String,
    /// How long to wait for the node to start.
    #[arg(long, default_value_t = 60)]
    wait_secs: u64,
    /// Where to write the results. An older file is replaced.
    #[arg(long, default_value = "harness/spike/RESULTS.md")]
    out: PathBuf,
}

#[tokio::main]
async fn main() -> Result<ExitCode, Box<dyn Error>> {
    let cli = Cli::parse();
    let rpc = HttpNodeRpc::new(RpcConfig {
        url: cli.rpc_url,
        user: cli.rpc_user,
        password: cli.rpc_password,
    })?;

    let mut report = Report::default();
    let unix_time = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    report.fact("unix time", unix_time);
    if connect(&rpc, &mut report, Duration::from_secs(cli.wait_secs))
        .await
        .is_ok()
    {
        drill::run(&rpc, &mut report, TEMPLATE_CHECK_INTERVAL).await;
    }

    std::fs::write(&cli.out, report.to_markdown())
        .map_err(|error| format!("{}: {error}", cli.out.display()))?;
    println!("\nwrote {}", cli.out.display());
    Ok(if report.passed() {
        ExitCode::SUCCESS
    } else {
        eprintln!("regtest-drill: FAILED");
        ExitCode::FAILURE
    })
}

/// Waits for a regtest node, and records what it is.
async fn connect(rpc: &dyn NodeRpc, report: &mut Report, wait: Duration) -> Result<(), Stopped> {
    report.start_part("Node");
    let ready = wait_for_node(rpc, wait).await;
    report.need("reach a regtest node", ready)?;
    let network = rpc.call("getnetworkinfo", json!([])).await;
    let network = report.need("read the node version", network)?;
    report.check(
        "a regtest node answers",
        true,
        network["subversion"].as_str().unwrap_or("unknown version"),
    )?;
    report.finish_part();
    Ok(())
}

/// Tries again while the node can not be reached or is starting. Any other
/// answer, such as a wrong password or another chain, is final.
async fn wait_for_node(rpc: &dyn NodeRpc, wait: Duration) -> Result<(), RpcError> {
    let start = Instant::now();
    loop {
        match check_chain(rpc, CircleNetwork::Regtest).await {
            Err(
                RpcError::Http(_)
                | RpcError::Rpc {
                    code: RPC_IN_WARMUP,
                    ..
                },
            ) if start.elapsed() < wait => tokio::time::sleep(Duration::from_secs(1)).await,
            result => return result,
        }
    }
}
