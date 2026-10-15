# Developer Integration Guide: Lifting & Embedding the Aura Engine

This guide walks you through lifting the **Aura Privacy Engine** (`aura`) out of Hermes and dropping it directly into your own Rust applications, daemons, bots, microservices, or CLI tools.

---

## 📦 1. Adding Aura to Your Project

### Option A: Local Workspace Dependency (Recommended for Monorepos)
Copy the `aura/` and `patches/` folders into your repository:

```toml
[dependencies]
aura = { path = "./aura" }
tokio = { version = "1.38", features = ["full"] }
anyhow = "1.0"

# Patches for resilient Tor consensus downloads
[patch.crates-io]
tor-dirclient = { path = "./patches/tor-dirclient" }
tor-guardmgr = { path = "./patches/tor-guardmgr" }
tor-dirmgr = { path = "./patches/tor-dirmgr" }
tor-netdoc = { path = "./patches/tor-netdoc" }
```

### Option B: Git Submodule or Git Dependency
If you are consuming Aura from a separate repository:

```toml
[dependencies]
aura = { git = "https://github.com/futuretonight/hermes.git", package = "aura" }
tokio = { version = "1.38", features = ["full"] }
```

### Compiler Requirements
* **Rust:** 1.92.0 or newer (`rustup update stable`).
* **Windows:** Visual Studio 2022 C++ Build Tools (MSVC toolchain).
* **macOS:** OpenSSL 3 headers (`brew install openssl@3 pkg-config`).
* **Linux:** OpenSSL headers (`sudo apt install libssl-dev pkg-config`).

---

## 🛠️ 2. Standalone Code Recipes

### Recipe 1: Minimal Serverless P2P Receiver Daemon
This standalone program creates an embedded Tor client, connects to the network, hosts an authenticated v3 Onion Service, and prints any incoming peer messages.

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

    // 3. Bootstrap Tor connection with a live progress logger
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

### Recipe 2: Client Sender / CLI Tool
This recipe demonstrates how to connect to a remote peer's `.onion` service and transmit a message protected by discrete bucket size padding.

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

    println!("[*] Sending padded message to {target_onion}...");
    
    // Automatically adds 'HPAD' framing and pads to discrete bucket size (1 KiB, 4 KiB, etc.)
    node.send_direct_message(target_onion, message).await?;

    println!("[+] Message dispatched across Tor rendezvous circuit!");
    Ok(())
}
```

---

### Recipe 3: End-to-End Encrypted Onion Messaging
Combining **Sequoia OpenPGP** with **Tor Rendezvous Circuits**:

```rust
use anyhow::Result;
use aura::mesh_engine::{NodeDirs, TorMeshNode};
use aura::{create_identity, decrypt_message, encrypt_message, PublicKey};
use std::ops::ControlFlow;
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<()> {
    // 1. Generate an ephemeral Curve25519 identity (Ed25519/X25519)
    let alice = create_identity("alice_passphrase", "alice@aura.local", "ecc")?;
    let bob = create_identity("bob_passphrase", "bob@aura.local", "ecc")?;

    // 2. Encrypt Alice's message for Bob's public key
    let plaintext = b"Classified payload intended exclusively for Bob.";
    let encrypted_bytes = encrypt_message(plaintext, &[PublicKey { bytes: bob.public_key.bytes.clone() }])?;

    println!("[+] Plaintext ({} bytes) encrypted into OpenPGP ciphertext ({} bytes)",
             plaintext.len(), encrypted_bytes.len());

    // 3. Transmit encrypted ciphertext across Tor wire using discrete padding
    // node.send_direct_message(bob_onion, &encrypted_bytes).await?;

    // 4. On Bob's side, decrypt using Bob's private key
    let decrypted = decrypt_message(&encrypted_bytes, &bob.private_key, "bob_passphrase")?;
    assert_eq!(decrypted, plaintext);
    println!("[+] Bob successfully decrypted the payload: {}", String::from_utf8(decrypted)?);

    Ok(())
}
```

---

### Recipe 4: Zero-Knowledge Local Vault (Argon2id + XChaCha20-Poly1305)
How to store sensitive identities and keyrings on disk with authenticated encryption:

```rust
use anyhow::Result;
use aura::{create_identity, load_identity_from_vault, save_identity_to_vault};
use std::path::Path;

fn main() -> Result<()> {
    let vault_path = Path::new("./secrets/identity.vault");
    let master_passphrase = "correct horse battery staple 2026!";

    // 1. Create a Curve25519 identity
    let id = create_identity(master_passphrase, "operator@mesh.local", "ecc")?;

    // 2. Save identity to vault:
    //    - Uses Argon2id key derivation with 16-byte random salt
    //    - Uses XChaCha20-Poly1305 AEAD with 24-byte random nonce
    //    - Atomic save via temporary file and fsync
    //    - Unix file permissions set to 0o600
    save_identity_to_vault(&id, master_passphrase, vault_path)?;
    println!("[+] Vault saved successfully at {}", vault_path.display());

    // 3. Load identity from vault
    let loaded_id = load_identity_from_vault(master_passphrase, vault_path)?;
    assert_eq!(loaded_id.public_key.bytes, id.public_key.bytes);
    println!("[+] Vault unlocked and verified!");

    // 4. Verify that incorrect passphrases fail closed
    assert!(load_identity_from_vault("wrong_password", vault_path).is_err());
    println!("[+] Authentication check verified: wrong passphrases fail closed.");

    Ok(())
}
```

---

### Recipe 5: In-Memory Anti-Forensic Protection (`MaskedMemory`)
When keeping private keys or API tokens in RAM, protect against cold-boot attacks and memory scrapers:

```rust
use aura::MaskedMemory;

fn main() {
    let secret_api_key = b"super_secret_session_token_xyz_987654321";

    // 1. Ingest secret into MaskedMemory:
    //    - Generates a random XOR mask via thread_rng
    //    - Stores: masked_data = data ^ mask
    let memory_guard = MaskedMemory::new(secret_api_key);

    // 2. At this point, scanning RAM will NOT find "super_secret_session_token"
    println!("[*] Secret is obfuscated with random XOR pads in physical RAM.");

    // 3. Temporarily unmask only when performing crypto operations
    {
        let unmasked = memory_guard.unmask();
        assert_eq!(unmasked.as_slice(), secret_api_key);
        // Sensitive operation occurs here...
    } // `unmasked` is freed immediately

    // 4. When `memory_guard` is dropped, both mask and data are overwritten with zeros
    //    via the `Zeroize` and `ZeroizeOnDrop` traits.
    drop(memory_guard);
    println!("[+] Memory buffer dropped and zeroized.");
}
```

---

### Recipe 6: Pluggable Transports & Censorship Circumvention
Connect through obfuscated bridges when Tor relays are blocked:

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

    // 1. Retrieve built-in obfs4 or Snowflake bridge lines
    let bridges = builtin_bridges("obfs4")
        .expect("obfs4 bridges available");

    // 2. Initialize node configured to route over bridges
    let node = TorMeshNode::new(&bridges, dirs).await?;

    // 3. Connect via Pluggable Transport
    println!("[*] Connecting to Tor network via obfs4 bridge...");
    node.bootstrap(None, |status| {
        println!("    Bridge bootstrap: {}% (Via: {})", status.percent, status.via);
        ControlFlow::Continue(())
    }).await.map_err(|e| anyhow::anyhow!("Bootstrap error: {e:?}"))?;

    println!("[+] Successfully connected through bridge!");

    // 4. Hot-switch bridges at runtime
    let snowflake_bridges = builtin_bridges("snowflake").unwrap();
    node.set_bridges(&snowflake_bridges).await?;
    println!("[+] Dynamically reconfigured route to Snowflake!");

    Ok(())
}
```

---

## 🎯 Next Steps

* Study the wire protocol and discrete padding specifications in **[Wire Protocol & Traffic Padding](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Wire-Protocol-&-Traffic-Padding.md)**.
* Learn about the internal binary serialization format in **[Cryptographic Vault & Memory Guard](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Cryptographic-Vault-&-Memory-Guard.md)**.
