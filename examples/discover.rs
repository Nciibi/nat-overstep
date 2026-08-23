//! Discover your public address via STUN and classify the local NAT.
use nat_overstep::stun::{classify_nat, discover_public_addrs, StunConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = StunConfig::default();
    println!("querying {} STUN servers…", config.servers.len());

    let result = discover_public_addrs(&config).await?;

    for r in &result.results {
        println!("  {} → {}", r.server, r.public_addr);
    }

    match result.consensus_addr {
        Some(addr) => println!("public address (consensus): {addr}"),
        None => println!("no consensus across servers"),
    }

    let nat = classify_nat(&result);
    println!("NAT type: {nat}");

    Ok(())
}
