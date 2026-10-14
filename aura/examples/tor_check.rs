//! End-to-end check of the Tor engine: bootstrap, publish our onion service, then send a message
//! to it over Tor and receive it. Uses its own Arti directories, not the app's.
//!
//!   cargo run --release --example tor_check -- direct
//!   cargo run --release --example tor_check -- snowflake   # or obfs4; needs lyrebird on PATH
//!
//! QUICK CONSENSUS CHECK (fresh cache every run, never touches the app's data):
//!
//!   cargo run --release --example tor_check -- consensus            # direct
//!   cargo run --release --example tor_check -- consensus snowflake  # or obfs4 / line
//!   cargo run --release --example tor_check -- consensus all        # direct, obfs4, snowflake in turn
//!
//!   HERMES_CHECK_TIMEOUT=300   seconds to wait per route (default 180)
//!   HERMES_CHECK_DIR=<dir>     reuse a dir instead of a fresh temp one (its cache is wiped first)
//!   HERMES_CHECK_BRIDGE=<line> bridge line for the `line` route
use aura::mesh_engine::{NodeDirs, StallPolicy, TorMeshNode, builtin_bridges};
use std::ops::ControlFlow;
use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "direct".into());
    let consensus_mode = mode == "consensus";

    // Arti's own logs: extensive debug logs for directory manager, guard manager, circuit manager, channel manager.
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| {
        if consensus_mode {
            "tor_dirclient=info,tor_dirmgr=debug,tor_guardmgr=info,tor_chanmgr=info,arti_client=info,warn".to_string()
        } else {
            "tor_circmgr=debug,tor_dirmgr=debug,tor_guardmgr=debug,tor_chanmgr=debug,tor_proto=debug,tor_netdir=debug,arti_client=debug,info".to_string()
        }
    });
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_writer(std::io::stderr)
        .init();

    if consensus_mode {
        return consensus_main(std::env::args().nth(2).unwrap_or_else(|| "direct".into())).await;
    }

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

// ---------------------------------------------------------------------------------------------
// `consensus` mode: a fast yes/no on "can this machine fetch the Tor consensus right now?"
// ---------------------------------------------------------------------------------------------

/// `consensus all` runs each route in its own process (so a stuck route can't keep eating CPU
/// and bandwidth during the next one) and prints a summary. `consensus <route>` runs one route.
async fn consensus_main(route: String) -> anyhow::Result<()> {
    if route != "all" {
        let code = match consensus_single(&route).await {
            Ok(true) => 0,
            Ok(false) => 1,
            Err(e) => {
                println!("\nSETUP ERROR: {e:#}");
                2
            }
        };
        std::process::exit(code);
    }

    let exe = std::env::current_exe()?;
    let mut results = Vec::new();
    for r in ["direct", "obfs4", "snowflake"] {
        println!("\n################ route: {r} ################");
        let t = Instant::now();
        let ok = std::process::Command::new(&exe).args(["consensus", r]).status()?.success();
        results.push((r, ok, t.elapsed()));
    }
    println!("\n================ SUMMARY ================");
    for (r, ok, took) in &results {
        println!("{:<10} {}   ({:.0}s)", r, if *ok { "PASS" } else { "FAIL" }, took.as_secs_f32());
    }
    let any = results.iter().any(|(_, ok, _)| *ok);
    if any {
        println!("\nAt least one route works: use the PASS route(s) as your default or fallback.");
    } else {
        println!("\nNo route got a consensus on this machine. See the per-route diagnosis above.");
    }
    std::process::exit(if any { 0 } else { 1 });
}

/// Fresh client, fresh directories (so no cache can be reused), full bootstrap with a live
/// progress line, then one circuit through the network. Returns true only if both succeed.
async fn consensus_single(route: &str) -> anyhow::Result<bool> {
    let limit: u64 = std::env::var("HERMES_CHECK_TIMEOUT").ok().and_then(|v| v.parse().ok()).unwrap_or(180);
    println!("== Hermes consensus check ==");
    println!(
        "route: {route} | build: {} | giving up after {limit}s",
        if cfg!(debug_assertions) { "DEBUG (Tor crypto is very slow here, use --release)" } else { "release" }
    );

    let bridges = match route {
        "direct" => vec![],
        "line" => vec![std::env::var("HERMES_CHECK_BRIDGE")
            .map_err(|_| anyhow::anyhow!("route `line` needs HERMES_CHECK_BRIDGE set to a bridge line"))?],
        other => builtin_bridges(other)
            .ok_or_else(|| anyhow::anyhow!("route must be direct, obfs4, snowflake, line or all"))?,
    };
    if !bridges.is_empty() {
        ensure_lyrebird()?;
    }

    // Fresh directories every run, so the old cache is bypassed by construction. If the caller
    // points at an existing dir, wipe its cache and saved guards first.
    let (base, is_temp) = match std::env::var_os("HERMES_CHECK_DIR") {
        Some(d) => {
            let b = PathBuf::from(d);
            let _ = std::fs::remove_dir_all(b.join("arti").join("cache"));
            let _ = std::fs::remove_file(b.join("arti").join("state").join("guards.json"));
            (b, false)
        }
        None => {
            let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
            (std::env::temp_dir().join(format!("hermes-consensus-{route}-{secs}")), true)
        }
    };
    println!("dirs: {}", base.display());
    let dirs = NodeDirs { pt_state: base.join("pt"), arti: Some(base.join("arti")) };

    let started = Instant::now();
    let node = TorMeshNode::new(&bridges, dirs).await?;
    println!("[{:>6.1}s] client created, bootstrapping...", started.elapsed().as_secs_f32());

    let mut last_key = String::new();
    let mut last_print = Instant::now();
    let mut best = 0u32;
    let mut last_blocked: Option<String> = None;
    let result = tokio::time::timeout(
        Duration::from_secs(limit),
        node.bootstrap(None, |s| {
            best = best.max(s.percent);
            last_blocked = s.blocked.clone();
            let note = s.blocked.as_deref().map(|b| format!("  [blocked: {b}]")).unwrap_or_default();
            let key = format!("via {} | {}{}", s.via, s.summary, note);
            // Print on every change, and a heartbeat every 10s so you can see it is alive.
            if key != last_key || last_print.elapsed() >= Duration::from_secs(10) {
                println!("[{:>6.1}s] {key}", started.elapsed().as_secs_f32());
                last_key = key;
                last_print = Instant::now();
            }
            ControlFlow::Continue(())
        }),
    )
    .await;

    let mut pass = false;
    match result {
        Ok(Ok(())) => {
            println!(
                "\n[{:>6.1}s] CONSENSUS OK: {:?} relays listed",
                started.elapsed().as_secs_f32(),
                node.status().relays
            );
            println!("building a circuit through the network (60s max)...");
            match node.check_circuits(Duration::from_secs(60)).await {
                Ok(t) => {
                    println!("CIRCUIT OK in {:.1}s", t.as_secs_f32());
                    println!("\nRESULT: PASS   route={route}   total {:.1}s", started.elapsed().as_secs_f32());
                    pass = true;
                }
                Err(e) => {
                    println!("CIRCUIT FAILED: {e:#}");
                    println!("\nRESULT: PARTIAL   consensus arrived but no circuit could be built via {route}");
                }
            }
        }
        Ok(Err(e)) => {
            println!("\nRESULT: FAIL   route={route}   bootstrap error: {e}");
        }
        Err(_) => {
            println!("\nRESULT: FAIL   route={route}   no consensus after {limit}s (best progress {best}%)");
            if let Some(b) = &last_blocked {
                println!("Arti says it is blocked on: {b}");
            }
            println!("{}", diagnose(best));
        }
    }

    drop(node); // stops lyrebird too
    if is_temp {
        let _ = std::fs::remove_dir_all(&base);
    }
    Ok(pass)
}

fn diagnose(best: u32) -> String {
    let mut out = String::new();
    if best < 8 {
        out.push_str("Diagnosis: never reached a first hop. The network, firewall or bridge is blocking the connection itself.\n");
        out.push_str("  - Try another route (`consensus all`), and check Windows Defender Firewall / antivirus / VPN for this exe.\n");
    } else if best <= 15 {
        out.push_str("Diagnosis: connected to a first hop, but the consensus never arrived (the same spot your app gets stuck).\n");
        out.push_str("  - If you ran a DEBUG build, rerun with --release: unoptimized Tor crypto can be too slow to finish.\n");
        out.push_str("  - Antivirus / firewall filtering this exe after the first connection. Allow it, or test with them off.\n");
        out.push_str("  - Wrong system clock breaks consensus checks: run `w32tm /resync`.\n");
        out.push_str("  - Compare with the official `arti proxy` binary on the same machine and a default config.\n");
    } else {
        out.push_str("Diagnosis: part of the directory arrived, then it stalled. Likely a slow/throttled link or a bridge that is overloaded.\n");
        out.push_str("  - Raise HERMES_CHECK_TIMEOUT, or try another route (`consensus all`).\n");
    }
    if cfg!(debug_assertions) {
        out.push_str("NOTE: this was a DEBUG build, so a failure here may just be slowness. Rerun with --release before concluding anything.\n");
    }
    out
}

/// Release builds look for lyrebird only next to the executable. Find one (PATH, or the Tor
/// Browser folder under the user's Desktop) and copy it next to this test exe if needed.
fn ensure_lyrebird() -> anyhow::Result<()> {
    let name = format!("lyrebird{}", std::env::consts::EXE_SUFFIX);
    let exe_dir = std::env::current_exe()?
        .parent()
        .map(PathBuf::from)
        .ok_or_else(|| anyhow::anyhow!("cannot find the test exe's folder"))?;
    let usable = |p: &PathBuf| p.metadata().map(|m| m.is_file() && m.len() > 0).unwrap_or(false);

    let here = exe_dir.join(&name);
    if usable(&here) {
        return Ok(());
    }
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(d) = std::env::var_os("HERMES_LYREBIRD_DIR") {
        dirs.push(PathBuf::from(d));
    }
    if let Some(path) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path));
    }
    if let Some(home) = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME")) {
        let home = PathBuf::from(home);
        for root in ["Desktop", "Downloads", ""] {
            dirs.push(home.join(root).join("Tor Browser").join("Browser").join("TorBrowser").join("Tor").join("PluggableTransports"));
        }
    }
    for d in dirs {
        let cand = d.join(&name);
        if usable(&cand) {
            std::fs::copy(&cand, &here)?;
            println!("copied {} next to the test exe", cand.display());
            return Ok(());
        }
    }
    anyhow::bail!(
        "{name} not found next to {} or on PATH. Copy it there (Tor Browser keeps one in \
         Browser\\TorBrowser\\Tor\\PluggableTransports), or set HERMES_LYREBIRD_DIR, and rerun.",
        exe_dir.display()
    )
}
