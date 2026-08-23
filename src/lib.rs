//! nat-overstep — a lightweight NAT traversal toolkit for Rust.
//!
//! Pure-Rust, tokio-native NAT traversal built from components proven in a
//! production peer-to-peer encrypted messenger:
//!
//! * [`stun`] — RFC 8489 STUN client with parallel server queries,
//!   cross-server consistency checks (DNS-poisoning detection), and
//!   heuristic NAT classification.
//! * [`local_addr`] — local interface address discovery via UDP connect probes.
//! * [`candidate`] — ICE-style candidate types and gathering/prioritization.
//! * [`hole_punch`] — Happy-Eyeballs connection manager racing direct TCP,
//!   IPv6, port-mapped, TCP simultaneous-open hole punch, and relay strategies;
//!   first success wins.
//! * [`relay`] — TURN-inspired minimal TCP relay client protocol used as the
//!   last-resort fallback when punching fails.
//!
//! # Example
//!
//! ```no_run
//! use nat_overstep::stun::{discover_public_addrs, StunConfig};
//!
//! #[tokio::main]
//! async fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let result = discover_public_addrs(&StunConfig::default()).await?;
//!     println!("public address: {:?}", result.consensus_addr);
//!     println!("consensus across servers: {}", result.consensus);
//!     Ok(())
//! }
//! ```

pub mod candidate;
pub mod hole_punch;
pub mod local_addr;
pub mod relay;
pub mod stun;

pub use candidate::{CandidateType, NetworkCandidate};
pub use hole_punch::{Candidate, ConnectionError, ConnectionManager, Role, StrategyResult};
pub use relay::{connect_via_relay, register, RelayConfig, RelayError};
pub use stun::{classify_nat, discover_public_addrs, NatType, StunConfig, StunMultiResult};
