# Memory Profiling & Desktop Optimization Guide

**Target Application:** Hermes Desktop (`pgp-ui` Tauri Frontend + `aura` Native Rust Core)  
**Profile Target:** Windows 11 x64, 16 GB RAM  
**Author:** Hermes Performance Engineering Team  
**Date:** October 2026  

---

## 1. Executive Summary

Desktop chat applications (e.g., Slack, Discord, Signal Desktop) frequently consume 600 MB–1.2 GB of RAM due to Chromium-based Electron runtimes. Hermes achieves an baseline memory footprint of **140–180 MB** during active Tor routing by utilizing Tauri's native OS webview (Microsoft Edge WebView2 on Windows) combined with zero-heap stream buffering in Aura.

This document profiles current memory distribution and outlines the optimization roadmap to maintain $< 120\text{ MB}$ under sustained load.

---

## 2. Memory Distribution Breakdown

```
Total Active Working Set: ~165 MB
+--------------------------------------------------------------+
| [48 MB]  Edge WebView2 Renderer & Compositor (GUI DOM)        |
| [38 MB]  Arti Tor Core (Consensus Microdescriptors in RAM)    |
| [32 MB]  Tokio Async Runtime & Task Channel Buffers          |
| [24 MB]  Argon2id derivation scratch space (ephemeral)       |
| [15 MB]  Phone Book, Identity Keys & UI State                |
| [8 MB]   Stream DoS Semaphore & Inbound Padding Sink Buffers  |
+--------------------------------------------------------------+
```

---

## 3. High-Impact Memory Optimizations Implemented

### 3.1 Zero-Heap Stack Padding Draining
- **Previous Pattern:** Framing engines often allocate a `Vec<u8>` equal to `padded_size - payload_len` to read padding bytes off the wire before dropping them. Under heavy messaging bursts or cover traffic, this triggered rapid heap churn and memory fragmentation.
- **Implemented Optimization:** In `aura/src/mesh_engine.rs` and `aura/src/session.rs`, padding bytes are drained directly into a fixed stack buffer:
  ```rust
  let mut sink = [0u8; 8192]; // Fixed 8 KiB on the execution stack
  while remaining > 0 {
      let to_read = remaining.min(sink.len());
      let n = reader.read(&mut sink[..to_read]).await?;
      remaining -= n;
  }
  ```
- **Result:** $0$ bytes of heap memory allocated for padding drain across both regular chat and Murmur cover traffic.

### 3.2 32-Permit Stream Semaphore & Memory Cap
- **Risk:** An adversary flooding an onion service with hundreds of concurrent connections could cause memory exhaustion through unbounded task allocation.
- **Implemented Optimization:** `stream_semaphore` caps active concurrent streams to 32. Inbound buffers are initialized to `payload_len.min(8192)`, capping peak aggregate stream memory at:
  $$\text{Peak Memory} = 32 \times 256\text{ KiB} = 8\text{ MiB}$$

### 3.3 Ephemeral Key Zeroization & Drop Guards
- Plaintext secrets (passphrases, decrypted messages, derived keys) are wrapped in `zeroize::Zeroizing<T>`. When tasks complete, memory blocks are scrubbed with zeros and returned to the OS allocator rather than lingering in heap pages.

---

## 4. WebView2 DOM Virtualization Roadmap

For long-running chat sessions with thousands of messages:
1. **Virtual List Rendering:** Replace standard array mapping with virtualized scrolling (`react-window`), rendering only DOM nodes visible in the active viewport (saving ~25 MB DOM node overhead).
2. **Media Blob Reclamation:** Explicitly revoke `URL.createObjectURL` references after image rendering to prevent browser cache accumulation.
3. **Periodic SQLite Memory Trimming:** Issue `PRAGMA shrink_memory` to SQLite directory caches after consensus loading to release unneeded cache pages.
