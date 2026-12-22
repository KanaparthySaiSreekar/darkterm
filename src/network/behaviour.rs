//! The combined libp2p behaviour.
//!
//! This lives in its own module because `#[derive(NetworkBehaviour)]` expands to code that
//! uses the standard two-parameter `Result`, which the crate's own `Result` alias would shadow.

use libp2p::{
    identify,
    kad::{self, store::MemoryStore},
    mdns, relay, request_response,
    swarm::{behaviour::toggle::Toggle, NetworkBehaviour},
};

use super::protocol::ChatCodec;

/// Network behaviour combining all protocols
#[derive(NetworkBehaviour)]
pub struct ChatBehaviour {
    pub chat: request_response::Behaviour<ChatCodec>,
    pub kad: kad::Behaviour<MemoryStore>,
    pub mdns: Toggle<mdns::tokio::Behaviour>,
    pub relay_client: relay::client::Behaviour,
    pub identify: identify::Behaviour,
}
