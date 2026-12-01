//! Bounded, portable state for one Tailscale control map stream.

mod filter;
mod model;
mod parser;
mod update;

pub use model::{
    DerpIpv4, DerpIpv6, DerpNode, DerpRegion, DerpRegions, Destination, FilterRule, IpPrefix,
    IpRange, MapError, MapString, MapVec, Node, NodeId, Peers, Protocols, PublicKey, RegionId,
    Rules, StunPort,
};
pub use parser::MapParser;
pub use update::{MAX_MAP_HEAP_BYTES, MapSnapshot, MapSummary, MapUpdate, NamedFilter, PeerPatch};
