# Developer Integration Guide: Embedding the Aura Engine

This guide walks you through lifting the **Aura Privacy Engine** (`aura`) out of Hermes and dropping it directly into your own Rust applications, background daemons, autonomous bots, IoT microservices, or CLI utilities.

---

## 📦 1. Adding Aura to Your Project

### Option A: Local Workspace Dependency (Recommended for Monorepos)
Include the `aura/` and `patches/` folders in your repository:

```toml
[dependencies]
aura = { path = "./aura" }
tokio = { version = "1.38", features = ["full"] }
anyhow = "1.0"

# Patches for resilient Tor consensus downloads and guard recovery
[patch.crates-io]
tor-dirclient = { path = "./patches/tor-dirclient" }
tor-guardmgr = { path = "./patches/tor-guardmgr" }
tor-dirmgr = { path = "./patches/tor-dirmgr" }
tor-netdoc = { path = "./patches/tor-netdoc" }
```

### Option B: Git Dependency
If you are consuming Aura from a separate repository:

```toml
[dependencies]
aura = { git = "https://github.com/futuretonight/hermes.git", package = "aura" }
tokio = { version = "1.38", features = ["full"] }
```

### Compiler Requirements
* **Rust Toolchain:** 1.92.0 or newer (`rustup update stable`).
* **Windows:** Visual Studio 2022 C++ Build Tools (MSVC toolchain; native Microsoft CNG cryptography).
* **macOS:** OpenSSL 3 headers (`brew install openssl@3 pkg-config`).
* **Linux:** OpenSSL headers (`sudo apt install libssl-dev pkg-config`).

---

## 🏗️ 2. High-Level Integration Architecture

```mermaid
flowchart TD
    subgraph HostApp ["Your Host Application / Daemon"]
        AppLogic["Application Business Logic"]
        EventLoop["Async Tokio Event Loop"]
    end

    subgraph AuraSDK ["Aura Privacy Engine SDK (aura)"]
        Mesh["aura::mesh_engine<br/>(Tor Client & Hidden Service)"]
        Transfer["aura::transfer<br/>(CTP File Streaming: Std/Turbo/Fountain)"]
        HermesID["aura::hermes_id<br/>(97B Shielded Addressing)"]
        Crypto["aura::lib<br/>(Sequoia OpenPGP & Vault)"]
        Memory["aura::memory_guard<br/>(MaskedMemory XOR Pads)"]
    end

    subgraph ExternalTor ["Decentralized Tor Network"]
        Bridges["WebTunnel / Snowflake / Obfs4"]
        Relays["Onion Relays & Rendezvous Points"]
    end

    AppLogic --> Mesh
    AppLogic --> Transfer
    AppLogic --> HermesID
    AppLogic --> Crypto
    AppLogic --> Memory

    Mesh --> Bridges
    Mesh --> Relays
```

---

## 🛠️ 3. Complete Standalone Code Recipes

### Recipe 1: Minimal Serverless P2P Receiver Daemon
Creates an embedded Tor client, connects to the network, hosts an authenticated v3 Onion Service, and receives incoming peer messages.

```rust
use anyhow::Result;
use aura::mesh_engine::{NodeDirs, TorMeshNode};
use std::ops::ControlFlow;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<()> {
    println!("[*] Initializing Aura Privacy Engine...");

    // 1. Configure persistent directory paths for Tor state and cache
    let dirs = NodeDirs {
        cache_dir: PathBuf::from("./node_data/cache"),
        state_dir: PathBuf::from("./node_data/state"),
        pt_state_dir: PathBuf::from("./node_data/pt_state"),
    };

    // 2. Instantiate the node (empty slice = direct Tor connection without bridges)
    let node = TorMeshNode::new(&[], dirs).await?;

    // 3. Bootstrap Tor connection with live progress logger
    println!("[*] Bootstrapping Tor circuits...");
    node.bootstrap(None, |status| {
        println!("    Bootstrap progress: {}% ({})", status.percent, status.summary);
        ControlFlow::Continue(())
    }).await.map_err(|e| anyhow::anyhow!("Bootstrap error: {e:?}"))?;

    println!("[+] Tor network connected successfully!");

    // 4. Launch your authenticated v3 Onion Service
    let onion_address = node.start_hidden_service().await?;
    println!("\n=======================================================");
    println!("  YOUR P2P ONION SERVICE ADDRESS:");
    println!("  {onion_address}");
    println!("=======================================================\n");

    // 5. Take ownership of the incoming message channel receiver
    let mut receiver = node.take_receiver()
        .expect("Failed to acquire incoming message receiver");

    println!("[*] Listening for incoming peer messages over Tor...");
    while let Some(raw_payload) = receiver.recv().await {
        if let Ok(msg_text) = String::from_utf8(raw_payload.clone()) {
            println!("\n[+] Received UTF-8 Message ({} bytes): {}", raw_payload.len(), msg_text);
        } else {
            println!("\n[+] Received Binary Payload ({} bytes)", raw_payload.len());
        }
    }

    Ok(())
}
```

---

### Recipe 2: Client Sender with HPAD 514-Byte Cell Alignment
Connects to a remote peer's `.onion` service and transmits a message protected by discrete cell-aligned bucket padding.

```rust
use anyhow::Result;
use aura::mesh_engine::{NodeDirs, TorMeshNode};
use std::ops::ControlFlow;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<()> {
    let target_onion = "2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53yd.onion";
    let message = b"Hello from standalone Aura engine!";

    let dirs = NodeDirs {
        cache_dir: PathBuf::from("./client_data/cache"),
        state_dir: PathBuf::from("./client_data/state"),
        pt_state_dir: PathBuf::from("./client_data/pt_state"),
    };

    let node = TorMeshNode::new(&[], dirs).await?;
    node.bootstrap(None, |_| ControlFlow::Continue(())).await
        .map_err(|e| anyhow::anyhow!("Bootstrap error: {e:?}"))?;

    println!("[*] Sending cell-aligned padded message to {target_onion}...");
    
    // Automatically wraps with 'HPAD' framing and pads to exact Tor cell multiples
    node.send_direct_message(target_onion, message).await?;

    println!("[+] Message dispatched across Tor rendezvous circuit!");
    Ok(())
}
```

---

### Recipe 3: Generating & Parsing 97-Byte Shielded Hermes IDs
Generates a canonical 97-byte Hermes ID incorporating Layer-2 Restricted Discovery keys, and validates incoming peer IDs.

```rust
use anyhow::Result;
use aura::hermes_id::{create_hermes_id_from_pgp, parse_hermes_id};

fn main() -> Result<()> {
    let onion_address = "2jv44cvyf3wawomcmsjhnfkvjhzili37zrpwci3bu4i6kbczdfenvdad.onion";
    let pgp_pubkey_bytes = std::fs::read("alice_public.pgp")?;

    // 1. Pack onion address, client-auth key, and bundle commitment into 97B Hermes ID
    let hermes_id = create_hermes_id_from_pgp(onion_address, &pgp_pubkey_bytes, None, None)?;
    println!("[+] Generated Shielded Hermes ID:\n{}", hermes_id);

    // 2. Parse and validate incoming peer Hermes ID
    let bundle = parse_hermes_id(&hermes_id)?;
    println!("[+] Decoded Bundle:");
    println!("    Derived Onion:     {}", bundle.onion);
    println!("    Client-Auth Key:   {:?}", bundle.client_auth_pub_key_hex);
    println!("    Verification Code: {:?}", bundle.short_verification_code());

    // 3. Bit-flip corruption detection
    let corrupted_id = format!("{}x", &hermes_id[..hermes_id.len() - 1]);
    assert!(parse_hermes_id(&corrupted_id).is_err());
    println!("[+] Corruption check passed: invalid CRC32 rejected immediately.");

    Ok(())
}
```

---

### Recipe 4: High-Throughput CTP File Transfer (Standard, Turbo, Fountain)
Transmits files across 1 to 4 Tor circuits using the Concurrent Tor Transfer Protocol:

```rust
use anyhow::Result;
use aura::transfer::{send_file_over_tor, TransferMode, TransferProgress};
use std::path::PathBuf;
use std::sync::Arc;

#[tokio::main]
async fn main() -> Result<()> {
    let file_to_send = PathBuf::from("./distribution_archive.tar.gz");
    let target_onion = "2jv44cvyf3wawomcmsjhnfkvjhzili37zrpwci3bu4i6kbczdfenvdad.onion";

    // Progress callback closure
    let progress_callback = Arc::new(|progress: TransferProgress| {
        println!(
            "[*] Progress: {:.1}% ({}/{} chunks) - Speed: {:.1} KiB/s",
            progress.percentage,
            progress.chunk_index + 1,
            progress.total_chunks,
            progress.speed_bps as f64 / 1024.0
        );
    });

    println!("[*] Initiating Turbo CTP Transfer across 3 parallel circuits...");

    // Send using Turbo Mode (3 parallel work-stealing circuits)
    let stats = send_file_over_tor(
        &file_to_send,
        target_onion,
        TransferMode::Turbo,
        3, // 3 parallel circuits
        progress_callback,
    ).await?;

    println!("[+] Transfer Complete!");
    println!("    Total Bytes Transferred: {}", stats.total_bytes);
    println!("    Duration:                {:.2}s", stats.duration_secs);
    println!("    Average Speed:           {:.2} KiB/s", stats.bytes_per_sec / 1024.0);

    Ok(())
}
```

---

### Recipe 5: Authenticated Local Vault (`AVLT`)
Saves and loads sensitive cryptographic identities with Argon2id key derivation and XChaCha20-Poly1305 AEAD:

```rust
use anyhow::Result;
use aura::{create_identity, load_identity_from_vault, save_identity_to_vault};
use std::path::Path;

fn main() -> Result<()> {
    let vault_path = Path::new("./secrets/identity.vault");
    let master_passphrase = "correct horse battery staple 2026!";

    // 1. Create Curve25519 identity
    let id = create_identity(master_passphrase, "operator@mesh.local", "ecc")?;

    // 2. Save identity to vault:
    //    - Uses Argon2id key derivation (64 MiB RAM, 3 iterations)
    //    - Uses XChaCha20-Poly1305 with 24-byte random nonce and AAD header binding
    //    - 4-phase atomic commit via .vault-tmp and hardware sync
    save_identity_to_vault(&id, master_passphrase, vault_path)?;
    println!("[+] Vault saved successfully at {}", vault_path.display());

    // 3. Load identity from vault
    let loaded_id = load_identity_from_vault(master_passphrase, vault_path)?;
    assert_eq!(loaded_id.public_key.bytes, id.public_key.bytes);
    println!("[+] Vault unlocked and identity verified!");

    // 4. Verify wrong passphrases fail closed
    assert!(load_identity_from_vault("incorrect_password", vault_path).is_err());
    println!("[+] Authentication check verified: wrong passphrases fail closed.");

    Ok(())
}
```

---

### Recipe 6: In-Memory Anti-Forensic Protection (`MaskedMemory`)
Stores secret keys obfuscated with ephemeral XOR one-time pads in physical RAM:

```rust
use aura::memory_guard::MaskedMemory;

fn main() {
    let secret_api_key = b"super_secret_session_token_xyz_987654321";

    // 1. Ingest secret into MaskedMemory:
    //    - Generates a random XOR mask via thread_rng
    //    - Stores: masked_data = data ^ mask
    let memory_guard = MaskedMemory::new(secret_api_key);

    // 2. Plaintext is not present in contiguous RAM
    println!("[*] Secret is obfuscated with random XOR pads in physical RAM.");

    // 3. Temporarily unmask only when performing crypto operations
    {
        let unmasked = memory_guard.unmask();
        assert_eq!(unmasked.as_slice(), secret_api_key);
        // Sensitive crypto operations execute here...
    } // `unmasked` is zeroized and freed immediately

    // 4. When dropped, memory buffers are overwritten with zeros
    drop(memory_guard);
    println!("[+] Memory buffer dropped and zeroized.");
}
```

---

### Recipe 7: Pluggable Transports & Censorship Circumvention
Bypasses network DPI by routing through WebTunnel or Snowflake bridges:

```rust
use anyhow::Result;
use aura::mesh_engine::{builtin_bridges, NodeDirs, TorMeshNode};
use std::ops::ControlFlow;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<()> {
    let dirs = NodeDirs {
        cache_dir: PathBuf::from("./pt_node/cache"),
        state_dir: PathBuf::from("./pt_node/state"),
        pt_state_dir: PathBuf::from("./pt_node/pt_state"),
    };

    // 1. Retrieve built-in WebTunnel or Snowflake bridge lines
    let bridges = builtin_bridges("webtunnel")
        .expect("WebTunnel bridges available");

    // 2. Initialize node configured to route over bridges
    let node = TorMeshNode::new(&bridges, dirs).await?;

    // 3. Connect via Pluggable Transport
    println!("[*] Connecting to Tor network via WebTunnel bridge...");
    node.bootstrap(None, |status| {
        println!("    Bridge bootstrap: {}% (Via: {})", status.percent, status.via);
        ControlFlow::Continue(())
    }).await.map_err(|e| anyhow::anyhow!("Bootstrap error: {e:?}"))?;

    println!("[+] Successfully connected through bridge!");

    Ok(())
}
```

---

## 🎯 Next Steps

* Study the underlying system architecture in **[Aura Engine Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Aura-Engine-Architecture.md)**.
* Consult formal security properties in **[Security Architecture & Threat Model](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Security-Architecture-&-Threat-Model.md)**.
* Return to the **[Wiki Home](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Home.md)**.
