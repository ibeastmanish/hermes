//! The whole chat pipeline between two independent Tor clients, as the Hermes UI runs it:
//! each peer has its own identity and onion service; the sender signs the text, wraps it with
//! the signature and its public key in JSON, encrypts that to the recipient's key and sends the
//! ciphertext to the recipient's onion address; the recipient decrypts, then accepts the message
//! only if the signature verifies against the sender key it pinned.
//!
//!   cargo run --release --example two_peers
use aura::mesh_engine::{NodeDirs, TorMeshNode};
use aura::{PrivateKey, PublicKey};
use std::ops::ControlFlow;
use std::time::{Duration, Instant};

struct Peer {
    name: &'static str,
    node: TorMeshNode,
    onion: String,
    rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    public: Vec<u8>,
    secret: Vec<u8>,
    passphrase: &'static str,
}

async fn start(name: &'static str, passphrase: &'static str, t0: Instant) -> anyhow::Result<Peer> {
    let base = std::env::temp_dir().join(format!("hermes-peer-{name}"));
    let node = TorMeshNode::new(&[], NodeDirs { pt_state: base.join("pt"), arti: Some(base.join("arti")) }).await?;
    node.bootstrap(None, |_| ControlFlow::Continue(())).await?;
    node.check_circuits(Duration::from_secs(60)).await?;
    let onion = node.start_hidden_service().await?;
    let rx = node.take_receiver().unwrap();
    let id = aura::create_identity(passphrase, name, "ecc")?;
    println!("[{:>5.0}s] {name}: online, consensus has {:?} relays, onion {onion}", t0.elapsed().as_secs_f32(), node.status().relays);
    Ok(Peer { name, node, onion, rx, public: id.public_key.bytes.clone(), secret: id.unmask_private_key().bytes.clone(), passphrase })
}

/// What SecureChat's sendSigned does: sign with `secret`, claim `claimed_public` as the sender.
fn seal_with(secret: &[u8], passphrase: &str, claimed_public: &[u8], to_public: &[u8], text: &str) -> anyhow::Result<Vec<u8>> {
    let sig = aura::sign_message(text.as_bytes(), &PrivateKey { bytes: secret.to_vec() }, passphrase)?;
    let payload = serde_json::json!({ "text": text, "signatureHex": hex::encode(sig), "pubHex": hex::encode(claimed_public) });
    aura::encrypt_message(payload.to_string().as_bytes(), &[PublicKey { bytes: to_public.to_vec() }])
}

fn seal(from: &Peer, to_public: &[u8], text: &str) -> anyhow::Result<Vec<u8>> {
    seal_with(&from.secret, from.passphrase, &from.public, to_public, text)
}

/// What SecureChat's message listener does. Returns the text if it is authentic.
fn open(to: &Peer, pinned_sender: &[u8], ciphertext: &[u8]) -> anyhow::Result<String> {
    let plain = aura::decrypt_message(ciphertext, &PrivateKey { bytes: to.secret.clone() }, to.passphrase)?;
    let v: serde_json::Value = serde_json::from_slice(&plain)?;
    let text = v["text"].as_str().unwrap_or_default().to_string();
    let claimed = hex::decode(v["pubHex"].as_str().unwrap_or_default())?;
    anyhow::ensure!(claimed == pinned_sender, "signed by a key other than the pinned peer key");
    let sig = hex::decode(v["signatureHex"].as_str().unwrap_or_default())?;
    aura::verify_message(text.as_bytes(), &sig, &PublicKey { bytes: pinned_sender.to_vec() })?;
    Ok(text)
}

async fn wait_reachable(p: &Peer, t0: Instant) {
    loop {
        let state = p.node.status().onion.unwrap_or_default();
        if state.starts_with("Reachable") {
            println!("[{:>5.0}s] {}: onion service {state}", t0.elapsed().as_secs_f32(), p.name);
            return;
        }
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

async fn deliver(from: &Peer, to: &mut Peer, text: &str, t0: Instant) -> anyhow::Result<()> {
    let sealed = seal(from, &to.public, text)?;
    for attempt in 1..=4 {
        match from.node.send_direct_message(&to.onion, &sealed).await {
            Ok(()) => break,
            Err(e) if attempt < 4 => println!("[{:>5.0}s] {} -> {}: attempt {attempt} failed: {e:#}", t0.elapsed().as_secs_f32(), from.name, to.name),
            Err(e) => return Err(e),
        }
    }
    let got = tokio::time::timeout(Duration::from_secs(120), to.rx.recv()).await?.expect("channel open");
    let opened = open(to, &from.public, &got)?;
    anyhow::ensure!(opened == text, "text changed in transit");
    println!("[{:>5.0}s] {} -> {}: delivered over Tor, decrypted, signature verified: {opened:?} (rtt {:?} ms)",
        t0.elapsed().as_secs_f32(), from.name, to.name, from.node.status().peer_rtt_ms);
    Ok(())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let t0 = Instant::now();
    let (alice, bob) = tokio::join!(start("alice", "alice pass", t0), start("bob", "bob pass", t0));
    let (alice, mut bob) = (alice?, bob?);
    tokio::join!(wait_reachable(&alice, t0), wait_reachable(&bob, t0));
    deliver(&alice, &mut bob, "hello bob, this is alice", t0).await?;
    let mut alice = alice;
    deliver(&bob, &mut alice, "hi alice, got it", t0).await?;

    // Forgeries reach Bob's decryption but must be rejected, as the UI does.
    let mallory = aura::start_temporary_chat()?;
    let (m_secret, m_public) = (mallory.unmask_private_key().bytes.clone(), mallory.public_key.bytes.clone());
    let own_key = seal_with(&m_secret, "", &m_public, &bob.public, "hi bob, it's alice (honest)")?;
    let stolen_name = seal_with(&m_secret, "", &alice.public, &bob.public, "hi bob, it's alice (forged)")?;
    anyhow::ensure!(open(&bob, &alice.public, &own_key).is_err(), "message from another key accepted");
    anyhow::ensure!(open(&bob, &alice.public, &stolen_name).is_err(), "forged signature accepted");
    println!("forgeries rejected: a different key, and alice's key claimed with mallory's signature");
    println!("all good: two independent Tor clients exchanged signed, encrypted messages ({:.0}s)", t0.elapsed().as_secs_f32());
    Ok(())
}
