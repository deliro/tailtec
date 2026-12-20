use alloc::{boxed::Box, string::String, vec::Vec};
use core::{
    mem::size_of,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MapError {
    Capacity,
    Allocation,
    Invalid,
    MissingInitial,
}

/// Heap storage that grows with the received data up to a fixed limit.
#[derive(Debug, Eq, PartialEq)]
pub struct MapVec<T, const N: usize>(Vec<T>);

impl<T, const N: usize> MapVec<T, N> {
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// # Errors
    /// Returns an error if the item limit or available heap would be exceeded.
    pub fn try_push(&mut self, item: T) -> Result<(), MapError> {
        if self.len() >= N {
            return Err(MapError::Capacity);
        }
        let capacity = self.0.capacity();
        if self.len() == capacity {
            let target = (capacity.saturating_mul(2).max(1)).min(N);
            self.0
                .try_reserve_exact(target.saturating_sub(self.len()))
                .map_err(|_| MapError::Allocation)?;
        }
        self.0.push(item);
        Ok(())
    }

    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    #[must_use]
    pub const fn len(&self) -> usize {
        self.0.len()
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub const fn allocated_bytes(&self) -> usize {
        self.0.capacity().saturating_mul(size_of::<T>())
    }

    pub(super) fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.0.retain(keep);
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T, const N: usize> IntoIterator for MapVec<T, N> {
    type Item = T;
    type IntoIter = alloc::vec::IntoIter<T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

impl<T, const N: usize> Default for MapVec<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct MapString<const N: usize>(MapStringStorage);

const INLINE_TEXT_BYTES: usize = 7;

#[derive(Debug, Eq, PartialEq)]
enum MapStringStorage {
    Inline(heapless::String<INLINE_TEXT_BYTES, u8>),
    Heap(Box<str>),
}

impl Default for MapStringStorage {
    fn default() -> Self {
        Self::Inline(heapless::String::new())
    }
}

impl<const N: usize> MapString<N> {
    /// # Errors
    /// Returns an error if the byte limit or available heap would be exceeded.
    pub fn try_from_str(value: &str) -> Result<Self, MapError> {
        if value.len() > N {
            return Err(MapError::Capacity);
        }
        if let Ok(inline) = heapless::String::try_from(value) {
            return Ok(Self(MapStringStorage::Inline(inline)));
        }
        let mut heap = String::new();
        heap.try_reserve_exact(value.len())
            .map_err(|_| MapError::Allocation)?;
        heap.push_str(value);
        Ok(Self(MapStringStorage::Heap(heap.into_boxed_str())))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        match &self.0 {
            MapStringStorage::Inline(text) => text.as_str(),
            MapStringStorage::Heap(text) => text,
        }
    }

    #[must_use]
    pub const fn allocated_bytes(&self) -> usize {
        match &self.0 {
            MapStringStorage::Inline(_) => 0,
            MapStringStorage::Heap(text) => text.len(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpPrefix {
    address: IpAddr,
    bits: u8,
}

impl IpPrefix {
    #[must_use]
    pub fn new(address: IpAddr, bits: u8) -> Option<Self> {
        let canonical = match address {
            IpAddr::V4(ip) if bits <= 32 => {
                u32::from(ip).trailing_zeros() >= 32u32.saturating_sub(u32::from(bits))
            }
            IpAddr::V6(ip) if bits <= 128 => {
                u128::from(ip).trailing_zeros() >= 128u32.saturating_sub(u32::from(bits))
            }
            _ => false,
        };
        canonical.then_some(Self { address, bits })
    }

    #[must_use]
    pub const fn address(self) -> IpAddr {
        self.address
    }

    #[must_use]
    pub const fn bits(self) -> u8 {
        self.bits
    }
}

pub type NodeId = u64;
pub type RegionId = u64;
pub type PublicKey = [u8; 32];
pub type Peers = MapVec<Node, 32>;

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Node {
    pub id: NodeId,
    pub user: u64,
    /// Capability version reported for this node by the control plane.
    pub capability_version: u32,
    pub key: PublicKey,
    pub disco_key: Option<PublicKey>,
    pub addresses: MapVec<IpPrefix, 4>,
    /// An absent list inherits `addresses` under modern control protocol versions.
    pub allowed_ips: Option<MapVec<IpPrefix, 16>>,
    pub endpoints: MapVec<SocketAddr, 12>,
    pub home_derp: Option<RegionId>,
    pub expired: bool,
    pub key_expiry: Option<u64>,
    pub unsigned_peer_api_only: bool,
    pub online: Option<bool>,
}

impl Node {
    #[must_use]
    pub fn allowed_ips(&self) -> &[IpPrefix] {
        self.allowed_ips
            .as_ref()
            .map_or_else(|| self.addresses.as_slice(), MapVec::as_slice)
    }

    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.addresses
            .allocated_bytes()
            .saturating_add(self.allowed_ips.as_ref().map_or(0, MapVec::allocated_bytes))
            .saturating_add(self.endpoints.allocated_bytes())
    }
}

pub type DerpRegions = MapVec<DerpRegion, 64>;

#[derive(Debug, Default, Eq, PartialEq)]
pub struct DerpRegion {
    pub id: RegionId,
    pub avoid_home: bool,
    pub nodes: MapVec<DerpNode, 8>,
}

impl DerpRegion {
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.nodes
            .as_slice()
            .iter()
            .fold(self.nodes.allocated_bytes(), |sum, node| {
                sum.saturating_add(node.allocated_bytes())
            })
    }
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct DerpNode {
    pub name: MapString<32>,
    pub host_name: MapString<253>,
    pub cert_name: MapString<253>,
    pub ipv4: DerpIpv4,
    pub ipv6: DerpIpv6,
    /// The wire value 0 uses TCP port 443.
    pub derp_port: u16,
    pub stun_port: StunPort,
    pub stun_only: bool,
}

impl DerpNode {
    #[must_use]
    pub const fn allocated_bytes(&self) -> usize {
        self.name
            .allocated_bytes()
            .saturating_add(self.host_name.allocated_bytes())
            .saturating_add(self.cert_name.allocated_bytes())
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DerpIpv4 {
    #[default]
    Dns,
    Disabled,
    Address(Ipv4Addr),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum DerpIpv6 {
    #[default]
    Dns,
    Disabled,
    Address(Ipv6Addr),
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StunPort {
    /// Use UDP port 3478.
    #[default]
    Default,
    Disabled,
    Custom(u16),
}

pub type Rules = MapVec<FilterRule, 32>;

#[derive(Debug, Default, Eq, PartialEq)]
pub struct FilterRule {
    pub sources: MapVec<IpRange, 32>,
    pub destinations: MapVec<Destination, 32>,
    pub protocols: Protocols,
}

impl FilterRule {
    #[must_use]
    pub const fn allocated_bytes(&self) -> usize {
        self.sources
            .allocated_bytes()
            .saturating_add(self.destinations.allocated_bytes())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpRange {
    Any,
    Prefix(IpPrefix),
    Inclusive { first: IpAddr, last: IpAddr },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Destination {
    pub addresses: IpRange,
    pub first_port: u16,
    pub last_port: u16,
}

/// The IP protocol types handled by the packet filter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Protocols(u8);

impl Protocols {
    #[must_use]
    pub const fn empty() -> Self {
        Self(0)
    }

    pub const fn insert(&mut self, protocol: u8) {
        self.0 |= Self::bit(protocol);
    }

    #[must_use]
    pub const fn contains(self, protocol: u8) -> bool {
        self.0 & Self::bit(protocol) != 0
    }

    const fn bit(protocol: u8) -> u8 {
        match protocol {
            1 => 1,
            6 => 2,
            17 => 4,
            58 => 8,
            _ => 0,
        }
    }
}

impl Default for Protocols {
    fn default() -> Self {
        Self(15)
    }
}
