pub mod op_stack;
mod router;
mod rpc;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

pub use router::{Config, Event, Outbound, PeerKey, PeerKind, PenaltyReason, PublishError, Router, Validation};
pub use rpc::{
    decode_rpc, IHaveView, MessageId, MessageView, PruneView, RpcBuilder, RpcError, RpcView, SubscriptionView, MAX_CONTROL_ENTRIES_PER_RPC,
    MAX_CONTROL_IDS_PER_RPC, MAX_MESSAGES_PER_RPC, MAX_MESSAGE_ID_BYTES, MAX_SUBSCRIPTIONS_PER_RPC,
};

pub const PROTOCOL_V1_2: &[u8] = b"/meshsub/1.2.0";
pub const PROTOCOL_V1_1: &[u8] = b"/meshsub/1.1.0";
pub const PROTOCOL_V1_0: &[u8] = b"/meshsub/1.0.0";
pub const PROTOCOL_FLOODSUB: &[u8] = b"/floodsub/1.0.0";
