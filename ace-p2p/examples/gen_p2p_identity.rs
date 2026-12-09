//! Print a fresh libp2p Ed25519 identity as peer id + protobuf hex.
//!
//! Usage:
//!   cargo run -p ace-p2p --example gen_p2p_identity --quiet
//!
//! Output (two lines):
//!   <peer_id>
//!   <protobuf_private_key_hex>

fn main() {
    let keypair = libp2p::identity::Keypair::generate_ed25519();
    let peer_id = keypair.public().to_peer_id();
    let proto = keypair
        .to_protobuf_encoding()
        .expect("ed25519 keypair encodes to protobuf");
    println!("{peer_id}");
    for b in &proto {
        print!("{b:02x}");
    }
    println!();
}
