# nat-overstep

[![CI](https://github.com/Nciibi/nat-overstep/actions/workflows/ci.yml/badge.svg)](https://github.com/Nciibi/nat-overstep/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/nat-overstep)](https://crates.io/crates/nat-overstep)
[![docs.rs](https://img.shields.io/docsrs/nat-overstep)](https://docs.rs/nat-overstep)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](https://github.com/Nciibi/nat-overstep)

A lightweight, pure-Rust NAT traversal toolkit. Tokio-native, zero heavy
dependencies, and built from components proven in a production peer-to-peer
encrypted messenger.

```
peer A ──┐                          ┌── peer B
         ├─ direct TCP (host)       │
         ├─ IPv6 direct             │
         ├─ TCP simultaneous-open ──┤   ← hole punch (raced accept vs connect)
         ├─ port-mapped (UPnP)      │
         └─ relay fallback ─────────┘   ← TURN-inspired TCP relay
                    all raced in parallel, first wins (Happy Eyeballs)
```

## Features

- **STUN client** ([RFC 8489](https://datatracker.ietf.org/doc/html/rfc8489)) —
  parallel queries to all configured servers, cross-server consistency checks
  (detects DNS poisoning / MITM), transaction-ID validation against off-path
  injection, IPv4 + IPv6 XOR-MAPPED-ADDRESS parsing, heuristic NAT
  classification.
- **ICE-style candidates** — host / server-reflexive / relay candidate types
  with RFC 8445 priority computation.
- **TCP hole punching** — true simultaneous-open: races an inbound `accept`
  on a shadow listener against parallel outbound connects; role negotiation
  (`Initiator`/`Responder`) from whoever wins.
- **Happy Eyeballs connection manager** — direct, IPv6, port-mapped, punch,
  and relay strategies all launched concurrently; first success wins,
  the rest are cancelled.
- **Relay fallback** — minimal length-prefixed TCP relay protocol with
  Slowloris-resistant reads (per-byte timeouts), optional pre-shared-key auth,
  and raw proxy mode after bridging.

## Usage

```toml
[dependencies]
nat-overstep = "0.1"
tokio = { version = "1", features = ["full"] }
```

### Discover your public address

```rust
use nat_overstep::stun::{classify_nat, discover_public_addrs, StunConfig};

let result = discover_public_addrs(&StunConfig::default()).await?;
println!("public address: {:?}", result.consensus_addr);
println!("NAT type: {}", classify_nat(&result));
```

### Race every strategy to reach a peer

```rust
use nat_overstep::hole_punch::{Candidate, ConnectionManager};

let candidates = vec![
    Candidate { address: "203.0.113.7:7777".into(), candidate_type: 1, relay_id: None },
];

let result = ConnectionManager::connect(&candidates, Some("0.0.0.0:0".parse()?), "").await?;
println!("connected via {} in {:?}", result.strategy_name, result.latency);
```

### Relay registration

```rust
use nat_overstep::relay::{register, RelayConfig};

let config = RelayConfig {
    host: "relay.example.com".into(),
    port: 3478,
    auth_token: String::new(),
};
let (_stream, relay_id) = register(&config).await?;
// share relay_id out-of-band; peers call connect_via_relay() with it
```

Run the live example:

```sh
cargo run --example discover
```

## Design notes

- **Why TCP-only?** The upstream project is TCP-only end to end. TCP
  simultaneous-open works across cone NATs; for symmetric NATs the relay
  covers the remainder.
- **Security posture**: transaction-ID validation, cross-server consensus
  checks, per-byte read timeouts (Slowloris resistance), frame size caps.
- **No crypto in the wire path** — the relay never sees plaintext if you run
  E2EE on top of the bridged stream (as the upstream messenger does).

## Testing

```sh
cargo test        # unit + doc tests
cargo run --example discover   # live STUN query against public servers
```

CI runs format check, clippy (`-D warnings`), tests on Linux/Windows/macOS,
and a crates.io publish dry-run on every push.

## License

Licensed under either of [Apache-2.0](LICENSE-APACHE) or
[MIT](LICENSE-MIT) at your option.
