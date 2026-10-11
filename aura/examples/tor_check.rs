//! End-to-end check of the Tor engine: bootstrap, publish our onion service, then send a message
//! to it over Tor and receive it. Uses its own Arti directories, not the app's.
//!
//!   cargo run --release --example tor_check -- direct
//!   cargo run --release --example tor_check -- snowflake   # or obfs4; needs lyrebird on PATH
use aura::mesh_engine::{NodeDirs, StallPolicy, TorMeshNode, builtin_bridges};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // Arti's own logs: RUST_LOG=info (or e.g. tor_dirmgr=debug) to see them.
    if std::env::var_os("RUST_LOG").is_some() {
        tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::from_default_env()).with_writer(std::io::stderr).init();
    }
    let mode = std::env::args().nth(1).unwrap_or_else(|| "direct".into());
    let fallback = mode == "fallback";
    let assist = mode == "assist";
    let bridges = match mode.as_str() {
        "direct" | "fallback" => vec![],
        // An unreachable plain bridge: the client never gets anywhere (used to hold the state lock).
        "dead" => vec!["192.0.2.1:9 0123456789ABCDEF0123456789ABCDEF01234567".to_string()],
        // A bridge line from HERMES_CHECK_BRIDGE (e.g. one behind a throttling proxy).
        "line" | "assist" | "health" => vec![std::env::var("HERMES_CHECK_BRIDGE").expect("set HERMES_CHECK_BRIDGE")],
        _ => builtin_bridges(&mode).expect("direct, fallback, dead, obfs4 or snowflake"),
    };
    // HERMES_CHECK_DIR lets two runs share Arti directories (to test the state lock).
    let base = std::env::var_os("HERMES_CHECK_DIR").map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("hermes-tor-check-{mode}")));
    let dirs = NodeDirs { pt_state: base.join("pt"), arti: Some(base.join("arti")) };

    let started = Instant::now();
    let node = TorMeshNode::new(&bridges, dirs).await?;
    if fallback {
        // What the app does when a direct connection stalls: switch the running client to Snowflake.
        let quick = StallPolicy { grace: Duration::from_secs(1), no_progress_for: Duration::from_secs(1) };
        let err = node.bootstrap(Some(quick), |_| ControlFlow::Continue(())).await.expect_err("should stall");
        println!("direct start gave up: {err}");
        node.set_bridges(&builtin_bridges("snowflake").unwrap()).await?;
    }
    if assist {
        // The app's connection-assist policy: give up on a method that can't get the consensus.
        let policy = StallPolicy { grace: Duration::from_secs(120), no_progress_for: Duration::from_secs(300) };
        let err = node.bootstrap(Some(policy), |s| {
            println!("[{:>5.1}s] {:>3}% via {} | {}", started.elapsed().as_secs_f32(), s.percent, s.via, s.blocked.as_deref().unwrap_or(&s.summary));
            ControlFlow::Continue(())
        }).await.expect_err("the blackholed bridge should be judged stuck");
        println!("[{:>5.1}s] assist gave up: {err}; switching to built-in Snowflake", started.elapsed().as_secs_f32());
        node.set_bridges(&builtin_bridges("snowflake").unwrap()).await?;
    }
    let mut last = String::new();
    node.bootstrap(None, |s| {
        let line = format!("{:>3}% via {} | {}", s.percent, s.via, s.blocked.as_deref().unwrap_or(&s.summary));
        if line != last {
            println!("[{:>5.1}s] {line}", started.elapsed().as_secs_f32());
            last = line;
        }
        ControlFlow::Continue(())
    })
    .await?;
    println!("bootstrapped in {:.1}s; consensus lists {:?} usable relays", started.elapsed().as_secs_f32(), node.status().relays);

    if mode == "health" {
        let took = node.check_circuits(Duration::from_secs(40)).await?;
        println!("circuit check passed in {:.1}s; ready={}", took.as_secs_f32(), node.status().ready);
        let kill = std::env::var("HERMES_CHECK_KILL").expect("set HERMES_CHECK_KILL");
        std::fs::write(&kill, b"")?; // tells the test script to cut the bridge off
        tokio::time::sleep(Duration::from_secs(5)).await;
        let err = node.check_circuits(Duration::from_secs(40)).await.expect_err("bridge is gone");
        let s = node.status();
        println!("after the bridge died: check failed ({err:#}); ready={} blocked={:?}", s.ready, s.blocked);
        // Keep using Tor while the bridge is gone so every guard gets marked down.
        while std::path::Path::new(&kill).exists() {
            let _ = node.check_circuits(Duration::from_secs(10)).await;
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let back = Instant::now();
        loop {
            if node.check_circuits(Duration::from_secs(30)).await.is_ok() {
                println!("recovered {:.0}s after the bridge came back", back.elapsed().as_secs_f32());
                return Ok(());
            }
            if back.elapsed() > Duration::from_secs(600) {
                anyhow::bail!("no recovery within 10 minutes of the bridge coming back");
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }
    let addr = node.start_hidden_service().await?;
    let mut rx = node.take_receiver().unwrap();
    println!("onion service {addr}");
    loop {
        let state = node.status().onion.unwrap_or_default();
        println!("[{:>5.1}s] onion: {state}", started.elapsed().as_secs_f32());
        if state.starts_with("Reachable") { break; }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }

    let mut attempt = 1;
    while let Err(e) = node.send_direct_message(&addr, b"ping over tor").await {
        println!("[{:>5.1}s] send attempt {attempt} failed: {e:#}", started.elapsed().as_secs_f32());
        attempt += 1;
        if attempt > 4 { return Err(e); }
    }
    let got = tokio::time::timeout(Duration::from_secs(60), rx.recv()).await?.unwrap();
    assert_eq!(got, b"ping over tor");
    println!("message delivered through our own onion service; rtt {:?} ms; total {:.1}s",
        node.status().peer_rtt_ms, started.elapsed().as_secs_f32());
    Ok(())
}
