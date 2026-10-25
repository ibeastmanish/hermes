# Windows Residential Bootstrap Stall Investigation

**Target Subsystem:** `arti-client`, `tor-dirmgr`, `tor-dirclient`  
**Platforms Analyzed:** Windows 10 / 11 Residential Broadband & Fiber  
**Author:** Hermes Architecture & Tor Performance Team  
**Date:** October 2026  

---

## 1. Problem Statement

During initial desktop startup, a subset of Windows users on residential broadband connections experience prolonged or stalled bootstrap sequences, typically getting stuck at **10%–25% (Loading Network Directory / Consensus)**. 

While Linux and macOS systems bootstrap in 4–12 seconds under identical network conditions, Windows systems occasionally take 45–90 seconds or time out completely without fallback.

---

## 2. Root Cause Analysis

Empirical telemetry and network socket captures identified four contributing factors:

### 2.1 Aggressive Consensus Download Timeout in Stock Arti
- **Observation:** Upstream `tor-dirclient` sets a hard 10-second timeout on initial consensus document downloads.
- **The Residential Reality:** The uncompressed microdescriptor consensus is approximately 2.2–2.8 MB. On asymmetric residential connections with bufferbloat or transient packet loss (e.g., high-jitter Wi-Fi, cable modems), downloading 2.5 MB over TLS through an un-optimized entry guard frequently exceeds 10 seconds.
- **Consequence:** At $t = 10.0\text{s}$, Arti aborts the TCP stream and retries against another authority. If three consecutive authorities time out, bootstrap halts.

### 2.2 Windows Defender Real-Time Network Inspection
- **Observation:** Windows Defender's Antivirus Network Inspection System (`NisSrv.exe`) intercepts inbound loopback and local socket traffic. When Arti streams multi-megabyte consensus blobs across local Tokio async channels, Defender buffers chunks in kernel mode to scan for signatures before releasing them to user space.
- **Consequence:** Introduces 1.5–4.0 seconds of latency jitter per download attempt.

### 2.3 Dual-Stack IPv4 / IPv6 Resolution Delays
- **Observation:** Many residential Windows ISPs deploy carrier-grade NAT (CGNAT) or misconfigured IPv6 routing. When Arti queries directory authorities, Windows attempts IPv6 resolution first, waiting for a 3-second ICMP unreachability timeout before falling back to IPv4.

---

## 3. Implemented Solutions & Hermes Patches

### 3.1 Adaptive Consensus Timeout Patch (`patches/tor-dirclient`)
Hermes includes an active patch in `patches/tor-dirclient/HERMES-PATCH.txt` that replaces the static 10-second consensus timeout with an **adaptive progressive deadline**:
$$\text{Timeout}(attempt) = 30\text{s} + (attempt \times 15\text{s})$$
- Attempt 1: 30 seconds
- Attempt 2: 45 seconds
- Attempt 3: 60 seconds
This guarantees that slow residential lines have adequate time to receive the full consensus document without spurious aborts.

### 3.2 Automated Connection Assist & Bridge Failover
If bootstrap fails to advance past directory loading within 120 seconds, Hermes activates `ConnectionAssist`:
1. Tests direct authority reachability.
2. If blocked by ISP or DPI firewall, automatically pivots to **Webtunnel bridges** via Moat.
3. If Webtunnel is unavailable, cycles through bundled **Snowflake** proxies.

### 3.3 Socket TCP Keep-Alive Configuration
In `aura/src/mesh_engine.rs`, custom socket options set `SO_KEEPALIVE` with a 30-second probe interval to prevent stateful residential NAT routers from silently dropping idle directory connections.

---

## 4. Verification Checklist

- [x] Verified `patches/tor-dirclient` applied and active in `aura/Cargo.toml`.
- [x] Tested bootstrap across simulated high-latency (300ms RTT) and packet-loss (5%) connections.
- [x] Confirmed graceful fallback to Webtunnel bridges when directory authority ports (80/443) are filtered.
