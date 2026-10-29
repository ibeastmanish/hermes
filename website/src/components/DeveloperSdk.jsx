import React, { useState } from 'react'
import { Terminal, Copy, Check, Code2, BookOpen, Layers, ShieldCheck, Cpu } from 'lucide-react'

export default function DeveloperSdk() {
  const [activeRecipe, setActiveRecipe] = useState('cargo')
  const [copied, setCopied] = useState(false)

  const codeSnippets = {
    cargo: {
      title: "Cargo.toml Dependency Configuration",
      lang: "toml",
      code: `[dependencies]
# Lift and drop the Aura standalone crate
aura = { path = "./aura" }
tokio = { version = "1.38", features = ["full"] }
anyhow = "1.0"

# Patched upstream Tor Project crates for resilient bridge retries
[patch.crates-io]
tor-guardmgr = { path = "./patches/tor-guardmgr" }
tor-dirclient = { path = "./patches/tor-dirclient" }
tor-dirmgr = { path = "./patches/tor-dirmgr" }
tor-netdoc = { path = "./patches/tor-netdoc" }`
    },
    receiver: {
      title: "Recipe 1: Minimal Serverless P2P Receiver Daemon",
      lang: "rust",
      code: `use anyhow::Result;
use aura::mesh_engine::{NodeDirs, TorMeshNode};
use std::ops::ControlFlow;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<()> {
    println!("[*] Initializing Aura Privacy Engine...");

    let dirs = NodeDirs {
        cache_dir: PathBuf::from("./node_data/cache"),
        state_dir: PathBuf::from("./node_data/state"),
        pt_state_dir: PathBuf::from("./node_data/pt_state"),
    };

    // 1. Instantiate the node (direct Tor connection without bridges)
    let node = TorMeshNode::new(&[], dirs).await?;

    // 2. Bootstrap Tor connection with live progress callback
    node.bootstrap(None, |status| {
        println!("    Bootstrap: {}% ({})", status.percent, status.summary);
        ControlFlow::Continue(())
    }).await.map_err(|e| anyhow::anyhow!("Bootstrap error: {e:?}"))?;

    // 3. Launch authenticated v3 Onion Service
    let onion_address = node.start_hidden_service().await?;
    println!("[+] P2P Onion Service Online: {onion_address}");

    // 4. Listen for incoming cell-aligned peer messages
    let mut receiver = node.take_receiver()
        .expect("Failed to acquire message receiver");

    while let Some(raw_payload) = receiver.recv().await {
        if let Ok(msg) = String::from_utf8(raw_payload.clone()) {
            println!("[+] Received UTF-8 Message: {}", msg);
        }
    }

    Ok(())
}`
    },
    sender: {
      title: "Recipe 2: HPAD 514-Byte Cell-Aligned Sender",
      lang: "rust",
      code: `use anyhow::Result;
use aura::mesh_engine::{NodeDirs, TorMeshNode};
use std::ops::ControlFlow;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<()> {
    let target_onion = "2jv44cvyf3wawomcmsjhnfkvjhzili37zrpwci3bu4i6kbczdfenvdad.onion";
    let message = b"Hello from autonomous Aura node!";

    let dirs = NodeDirs {
        cache_dir: PathBuf::from("./client_data/cache"),
        state_dir: PathBuf::from("./client_data/state"),
        pt_state_dir: PathBuf::from("./client_data/pt_state"),
    };

    let node = TorMeshNode::new(&[], dirs).await?;
    node.bootstrap(None, |_| ControlFlow::Continue(())).await?;

    // Transmit cell-aligned HPAD frame with OsRng CSPRNG padding
    println!("[*] Transmitting cell-aligned payload to {target_onion}...");
    node.send_chat_message(target_onion, message).await?;
    println!("[+] Frame delivered over 6-hop Tor rendezvous circuit.");

    Ok(())
}`
    },
    fountain: {
      title: "Recipe 3: High-Throughput CTP Fountain File Transfer",
      lang: "rust",
      code: `use anyhow::Result;
use aura::transfer::{FountainEngine, TransferMode};
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    // 1. Initialize rateless erasure-coded fountain session (T=1960B)
    let file_bytes = std::fs::read("./payload.tar.zst")?;
    
    // 2. Multi-circuit scheduler: parallel rendezvous circuits
    let engine = FountainEngine::new(
        &file_bytes,
        TransferMode::Fountain, // 4-cell aligned rateless symbols
        0.35 // 35% proactive repair redundancy
    );

    println!("[*] Streaming erasure symbols across 3 parallel Tor circuits...");
    // Survives arbitrary circuit drops with 0 retransmission round-trips!
    engine.dispatch_parallel_streams().await?;

    Ok(())
}`
    },
    vault: {
      title: "Recipe 4: Argon2id Vault & MaskedMemory Secret Protection",
      lang: "rust",
      code: `use anyhow::Result;
use aura::vault::Vault;
use aura::memory_guard::MaskedMemory;

fn main() -> Result<()> {
    let password = "SuperSecretMasterPassphrase!";
    
    // 1. Create or open AVLT v2 vault (64 MiB Argon2id + XChaCha20-Poly1305)
    let vault = Vault::open_or_create("./identity.vault", password)?;
    println!("[+] Vault authenticated and decrypted successfully.");

    // 2. Protect ephemeral session keys in RAM via XOR one-time pads
    let ephemeral_secret: [u8; 32] = rand::random();
    let protected = MaskedMemory::new(&ephemeral_secret);
    
    // Secret exists in RAM only as two disjoint random XOR buffers
    // M = D ^ K. Zeroized instantly when dropped!
    drop(protected);

    Ok(())
}`
    }
  }

  const activeSnippet = codeSnippets[activeRecipe]

  const handleCopy = () => {
    navigator.clipboard.writeText(activeSnippet.code)
    setCopied(true)
    setTimeout(() => setCopied(false), 2000)
  }

  return (
    <section id="developer-sdk" className="py-24 relative border-t border-white/5">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8">
        
        {/* Section Header */}
        <div className="text-center max-w-3xl mx-auto mb-16">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-mono font-medium mb-4">
            <Code2 className="w-3.5 h-3.5" />
            DEVELOPER INTEGRATION SDK
          </div>
          <h2 className="text-3xl sm:text-5xl font-extrabold text-white tracking-tight">
            Embed Aura into Your Stack
          </h2>
          <p className="mt-4 text-base sm:text-lg text-slate-400 leading-relaxed">
            Runnable Rust code recipes for building serverless Tor v3 daemons, cell-aligned sender clients, and rateless fountain file streaming pipelines.
          </p>
        </div>

        {/* Tab Selection Bar */}
        <div className="flex flex-wrap items-center justify-center gap-2 mb-8">
          <button
            onClick={() => setActiveRecipe('cargo')}
            className={`px-4 py-2 rounded-xl text-xs font-mono font-semibold transition-all ${
              activeRecipe === 'cargo'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-lg'
                : 'bg-slate-900/60 text-slate-400 hover:text-white border border-white/5'
            }`}
          >
            Cargo.toml Setup
          </button>
          <button
            onClick={() => setActiveRecipe('receiver')}
            className={`px-4 py-2 rounded-xl text-xs font-mono font-semibold transition-all ${
              activeRecipe === 'receiver'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-lg'
                : 'bg-slate-900/60 text-slate-400 hover:text-white border border-white/5'
            }`}
          >
            Recipe 1: Receiver Daemon
          </button>
          <button
            onClick={() => setActiveRecipe('sender')}
            className={`px-4 py-2 rounded-xl text-xs font-mono font-semibold transition-all ${
              activeRecipe === 'sender'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-lg'
                : 'bg-slate-900/60 text-slate-400 hover:text-white border border-white/5'
            }`}
          >
            Recipe 2: HPAD Sender
          </button>
          <button
            onClick={() => setActiveRecipe('fountain')}
            className={`px-4 py-2 rounded-xl text-xs font-mono font-semibold transition-all ${
              activeRecipe === 'fountain'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-lg'
                : 'bg-slate-900/60 text-slate-400 hover:text-white border border-white/5'
            }`}
          >
            Recipe 3: Fountain Transfer
          </button>
          <button
            onClick={() => setActiveRecipe('vault')}
            className={`px-4 py-2 rounded-xl text-xs font-mono font-semibold transition-all ${
              activeRecipe === 'vault'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 shadow-lg'
                : 'bg-slate-900/60 text-slate-400 hover:text-white border border-white/5'
            }`}
          >
            Recipe 4: Vault & Memory
          </button>
        </div>

        {/* Code Display Container */}
        <div className="rounded-2xl bg-slate-950 border border-white/10 shadow-2xl overflow-hidden">
          {/* Top Header */}
          <div className="px-6 py-4 bg-slate-900/80 border-b border-white/5 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <div className="w-3 h-3 rounded-full bg-red-500/40" />
              <div className="w-3 h-3 rounded-full bg-yellow-500/40" />
              <div className="w-3 h-3 rounded-full bg-emerald-500/40" />
              <span className="text-xs font-mono text-slate-400 ml-2 font-medium">
                {activeSnippet.title}
              </span>
            </div>

            <button
              onClick={handleCopy}
              className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono rounded-lg bg-white/5 hover:bg-white/10 text-slate-300 border border-white/10 transition-colors"
            >
              {copied ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="text-emerald-400">Copied!</span>
                </>
              ) : (
                <>
                  <Copy className="w-3.5 h-3.5" />
                  <span>Copy Code</span>
                </>
              )}
            </button>
          </div>

          {/* Code Box */}
          <div className="p-6 overflow-x-auto text-xs sm:text-sm font-mono text-slate-300 leading-relaxed bg-[#07090e]">
            <pre>
              <code>{activeSnippet.code}</code>
            </pre>
          </div>
        </div>

        {/* Build Requirements Pill */}
        <div className="mt-8 flex flex-wrap items-center justify-center gap-4 text-xs font-mono text-slate-400">
          <span className="flex items-center gap-1.5">
            <Check className="w-3.5 h-3.5 text-emerald-400" />
            Rust 1.92.0+ Toolchain
          </span>
          <span className="text-slate-600">|</span>
          <span className="flex items-center gap-1.5">
            <Check className="w-3.5 h-3.5 text-emerald-400" />
            Windows MSVC (CNG)
          </span>
          <span className="text-slate-600">|</span>
          <span className="flex items-center gap-1.5">
            <Check className="w-3.5 h-3.5 text-emerald-400" />
            Linux / macOS (OpenSSL 3)
          </span>
        </div>

      </div>
    </section>
  )
}
