# Aura Engine Architecture & Tor Subsystem

The **Aura Privacy Engine** (`aura`) is the foundational core of the Hermes privacy ecosystem. Implemented as an independent, decoupled Rust crate in [`aura/`](file:///c:/Users/yajath%20krushna/pgp-software/aura), it encapsulates all Tor network routing, stealth onion service publication, censorship circumvention, and cryptographic identity primitives.

---

## 🏗️ Architectural Philosophy: The Decoupled Core

Aura was designed under the principle that the user interface is simply one consumer among many. By completely isolating the engine from Tauri, React, and UI state, `aura` functions as a general-purpose, headless privacy SDK.

```mermaid
graph TD
    subgraph ConsumerLayer ["Application Layer"]
        UI["Hermes Desktop UI<br/>(React 19 + Tauri v2)"]
        CLI["Headless CLI Daemon"]
        Agent["Autonomous Tor Agent"]
    end

    subgraph AuraEngine ["Aura Privacy Engine (Standalone Crate)"]
        direction TB

        subgraph MeshSubsystem ["aura::mesh_engine"]
            Node["TorMeshNode Coordinator"]
            Arti["Embedded Arti Client (v0.47)"]
            Service["Ephemeral v3 Hidden Service"]
            StreamHandler["Async Stream Ingress & Egress"]
        end

        subgraph TransportSubsystem ["Censorship Circumvention"]
            PTMgr["Pluggable Transport Manager"]
            Lyrebird["Lyrebird Subprocess (Sidecar)"]
            WebTunnel["WebTunnel (HTTPS Masking)"]
            Snowflake["Snowflake (WebRTC Ephemeral Proxies)"]
            Obfs4["Obfs4 (Scrambled Handshake)"]
        end

        subgraph TransferSubsystem ["aura::transfer"]
            CTP["Concurrent Tor Transfer Protocol"]
            Standard["Standard Engine (Single Circuit)"]
            Turbo["Turbo Engine (Work-Stealing)"]
            Fountain["Fountain Engine (Rateless Symbols)"]
        end

        subgraph GuardManagerSubsystem ["Hardened Guard & Directory Layer"]
            PatchedGuard["Patched tor-guardmgr<br/>(Deadlock Elimination & Stale Pruning)"]
            PatchedDir["Patched tor-dirclient<br/>(Extended Timeouts & Recovery)"]
        end
    end

    UI --> Node
    CLI --> Node
    Agent --> Node

    Node --> Arti
    Node --> Service
    Node --> StreamHandler
    Node --> CTP

    Arti --> PTMgr
    PTMgr --> Lyrebird
    Lyrebird --> WebTunnel
    Lyrebird --> Snowflake
    Lyrebird --> Obfs4

    Arti --> PatchedGuard
    Arti --> PatchedDir
```

---

## 🧩 Subsystem Breakdown

### 1. Embedded Arti Tor Client (`aura::mesh_engine`)
Instead of relying on an external Tor process or system daemon, Aura embeds the pure-Rust **Arti 0.47** client directly into its process space:
* **In-Memory Keystores & State Isolation:** Runtime state, consensus directories, and guard samples are isolated in a user-scoped application directory (`arti/state` and `arti/cache`).
* **Deterministic Event Loop:** The `TorMeshNode` coordinator drives background connection events asynchronously using `tokio`, handling circuit build timers, consensus updates, and peer stream handshakes.
* **Stream Multiplexing Protection:** Every peer contact is allocated a unique `arti_client::IsolationToken`. When establishing rendezvous circuits to Contact $A$ and Contact $B$, the Tor client builds completely disjoint 3-hop circuits, preventing cross-contact circuit correlation or bridge sharing.

### 2. Censorship Circumvention & Pluggable Transports
For users operating within restrictive networks or state-level firewalls with Deep Packet Inspection (DPI), direct connections to Tor entry guards are often blocked. Aura bundles the **Lyrebird** pluggable transport sidecar binary to establish obfuscated transport tunnels:

```mermaid
sequenceDiagram
    autonumber
    participant App as Aura TorMeshNode
    participant PT as Lyrebird Sidecar
    participant Bridge as Remote Bridge Relay
    participant Tor as Tor Consensus Network

    App->>PT: Spawn subprocess with ClientTransportPlugin config
    PT-->>App: Announce CMETHOD (webtunnel / snowflake / obfs4)
    App->>PT: Establish SOCKS5 / IPC stream to local bridge endpoint
    alt WebTunnel Transport
        PT->>Bridge: HTTP/2 TLS Handshake masquerading as standard web traffic
    else Snowflake Transport
        PT->>Bridge: WebRTC data channel via ephemeral browser volunteer proxies
    else Obfs4 Transport
        PT->>Bridge: Uniform random byte stream defeating protocol identification
    end
    Bridge->>Tor: Relay Tor cells into entry guard
    Tor-->>App: Stream established; consensus download begins
```

* **WebTunnel:** Masquerades Tor bridge connections as standard HTTPS web traffic to legitimate websites via HTTP/2 reverse proxies.
* **Snowflake:** Circumvents state-level IP blocking by routing connection handshakes through ephemeral WebRTC proxies run by browser volunteers.
* **Obfs4:** Scrambles TCP packet headers, entropy, and inter-arrival timing to frustrate statistical protocol classifiers.

---

## 🛡️ Upstream Tor Hardening: Patched `tor-guardmgr` & Directory Handling

During long-running peer sessions over unstable or mobile connections, standard Tor client implementations can encounter guard exhaustion. Aura resolves these failure modes via custom vendor patches in [`patches/`](file:///c:/Users/yajath%20krushna/pgp-software/patches):

### 1. Eliminating `AllGuardsDown` Deadlocks
In default guard management logic, if configured bridges flap or drop temporarily, the guard manager can mark all primary guards as unreachable and enter an unrecoverable `AllGuardsDown` state, failing to retry remaining bridges even when network connectivity returns.
* **The Fix:** The patched [`tor-guardmgr`](file:///c:/Users/yajath%20krushna/pgp-software/patches/tor-guardmgr) implements exponential retry jitter with automatic sample replenishment. When a bridge fails, the node marks it unviable only temporarily, retrying alternate bridges without stalling the bootstrap state machine.
* **Borrow-Safe Primary Guard Selection:** Upstream borrow conflicts during dynamic guard updates were resolved by defensively cloning configuration parameters (`inner.params.clone()`) before acquiring mutable borrows over active guard sets.

### 2. Stale Bridge Pruning
When users switch bridge types (e.g., from WebTunnel to Snowflake), lingering bridge descriptors in local state files (`guards.json`) could remain marked as primary guards, attempting to connect to dead addresses.
* **The Fix:** During `create_node()`, Aura inspects configured bridge lines and actively purges any unlisted, obsolete bridge entries from the active guard sample before initiating the bootstrap handshake.

```mermaid
flowchart TD
    Start["Initiate Tor Bootstrap"] --> LoadGuards["Load guards.json State"]
    LoadGuards --> InspectBridges{"Bridges Configured?"}

    InspectBridges -->|Yes| PruneStale["Prune Unlisted / Stale Bridge Entries"]
    InspectBridges -->|No| DirectGuard["Select Entry Guards from Consensus"]

    PruneStale --> LaunchPT["Spawn Lyrebird Subprocess"]
    LaunchPT --> ConnectBridge["Connect to Active Bridge"]

    ConnectBridge --> BootstrapSuccess{"Handshake Successful?"}
    DirectGuard --> BootstrapSuccess

    BootstrapSuccess -->|Yes| ActiveLoop["Enter Running State (100% Bootstrap)"]
    BootstrapSuccess -->|No - Network Flap| CheckDeadlock{"All Guards Down?"}

    CheckDeadlock -->|Standard Arti| DeadlockStall["Stall: Wait for manual restart"]
    CheckDeadlock -->|Patched Aura| ResilientReset["Reset unlisted_since timers<br/>Rotate to alternate bridge<br/>Replenish guard sample"]
    ResilientReset --> ConnectBridge

    style ResilientReset fill:#1b4332,stroke:#2d6a4f,stroke-width:2px,color:#fff
    style DeadlockStall fill:#491217,stroke:#ba181b,stroke-width:2px,color:#fff
```

---

## 🔒 Onion Service Lifecycle & Restricted Discovery

Aura hosts decentralized rendezvous endpoints directly on each client device:

```mermaid
sequenceDiagram
    autonumber
    participant Host as Host Node (Alice)
    participant HSDir as Tor HSDir Directory Relays
    participant Peer as Connecting Peer (Bob)
    participant RP as Rendezvous Point

    Note over Host: Generate Ed25519 Onion Keypair & X25519 Client-Auth Key
    Host->>Host: Encrypt service descriptor with Client-Auth public key
    Host->>HSDir: Publish Layer-2 Encrypted Descriptor (Restricted Discovery)
    Note over HSDir: HSDir relays CANNOT read descriptor contents or introduction points

    Note over Peer: Bob holds Alice's 97B Hermes ID (contains client-auth key)
    Peer->>HSDir: Query Alice's descriptor blob
    HSDir-->>Peer: Return encrypted descriptor
    Peer->>Peer: Decrypt descriptor using authorized client key
    Peer->>RP: Establish 3-hop circuit to Rendezvous Point
    Peer->>Host: Send INTRODUCE cell via introduction point
    Host->>RP: Establish 3-hop rendezvous circuit
    RP-->>Peer: Splice circuits (6-hop end-to-end encrypted rendezvous)
```

1. **Ephemeral Key Generation:** Generates a 32-byte Ed25519 onion service keypair and an X25519 client-auth keypair.
2. **Layer-2 Descriptor Encryption (Restricted Discovery):** Rather than publishing unencrypted service descriptors that allow HSDir relays to harvest onion hostnames, the descriptor is encrypted with the client authentication key. Only peers possessing the client-auth key can decrypt the descriptor to locate Alice's introduction points.
3. **Virtual Port Mapping:** The onion service listens on virtual port `80`, internally mapped to an asynchronous `tokio` stream queue.
4. **Ingress Capacity Control:** Incoming connection attempts are regulated by a 128-permit DoS semaphore and a strict 5-second header read timeout to prevent slowloris starvation and socket resource exhaustion.

---

## 🌍 Zero-Leak Local Relay Geolocation (`aura::geoip`)

To provide visual transparency into active Tor circuits (e.g., displaying relay countries and flags) without compromising user anonymity:
* **Offline Database:** Aura bundles an offline, local MaxMind-compatible IP database in `data/geoip` and `data/geoip6`.
* **Zero DNS or API Queries:** At no point does the application query external HTTP geolocation APIs or perform reverse DNS lookups.
* **Constant-Time Binary Search:** IP addresses of active entry guards, middle relays, and rendezvous points are parsed as 32-bit (IPv4) or 128-bit (IPv6) integers and resolved against pre-sorted memory-mapped ranges using $O(\log N)$ binary search.

---

## 🎯 Next Steps

* Study the compact identity structure and descriptor encryption in **[Hermes ID Specification](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Hermes-ID-Specification.md)**.
* Learn about cell-aligned message padding and cover traffic in **[Wire Protocol & Traffic Padding](file:///c:/Users/yajath%20krushna/pgp-software/wiki/Wire-Protocol-&-Traffic-Padding.md)**.
* Understand the multi-circuit rateless transfer pipeline in **[CTP & Fountain Transfer Architecture](file:///c:/Users/yajath%20krushna/pgp-software/wiki/CTP-Fountain-Transfer-Architecture.md)**.
