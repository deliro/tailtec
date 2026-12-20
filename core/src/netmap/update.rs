use super::{
    DerpRegion, DerpRegions, FilterRule, IpRange, MapError, MapString, MapVec, Node, NodeId, Peers,
    PublicKey, RegionId, Rules,
};
use core::{net::SocketAddr, num::NonZeroU32};

/// Maximum heap payload for a staged response or a retained snapshot.
pub const MAX_MAP_HEAP_BYTES: usize = 24 * 1024;

#[derive(Debug, Default)]
pub struct MapUpdate {
    pub keep_alive: bool,
    pub node: Option<Node>,
    pub peers: Option<Peers>,
    pub peers_changed: Peers,
    pub peers_removed: MapVec<NodeId, 32>,
    pub peers_changed_patch: MapVec<PeerPatch, 32>,
    pub online_change: MapVec<(NodeId, bool), 32>,
    pub derp_regions: Option<DerpRegions>,
    pub packet_filter: Option<Rules>,
    pub packet_filters: MapVec<NamedFilter, 8>,
    pub control_time: Option<u64>,
}

impl MapUpdate {
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.node
            .as_ref()
            .map_or(0, Node::allocated_bytes)
            .saturating_add(self.peers.as_ref().map_or(0, peers_bytes))
            .saturating_add(peers_bytes(&self.peers_changed))
            .saturating_add(self.peers_removed.allocated_bytes())
            .saturating_add(list_bytes(
                &self.peers_changed_patch,
                PeerPatch::allocated_bytes,
            ))
            .saturating_add(self.online_change.allocated_bytes())
            .saturating_add(self.derp_regions.as_ref().map_or(0, derp_bytes))
            .saturating_add(self.packet_filter.as_ref().map_or(0, rules_bytes))
            .saturating_add(list_bytes(
                &self.packet_filters,
                NamedFilter::allocated_bytes,
            ))
    }
}

#[derive(Debug, Default)]
pub struct PeerPatch {
    pub id: NodeId,
    pub capability_version: Option<NonZeroU32>,
    pub key: Option<PublicKey>,
    // Outer None means unchanged, inner None explicitly clears the value.
    #[allow(clippy::option_option)]
    pub disco_key: Option<Option<PublicKey>>,
    pub endpoints: Option<MapVec<SocketAddr, 12>>,
    pub home_derp: Option<RegionId>,
    pub online: Option<bool>,
    #[allow(clippy::option_option)]
    pub key_expiry: Option<Option<u64>>,
}

impl PeerPatch {
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.endpoints.as_ref().map_or(0, MapVec::allocated_bytes)
    }

    fn apply(self, peer: &mut Node) {
        if let Some(version) = self.capability_version {
            peer.capability_version = version.get();
        }
        if let Some(key) = self.key {
            peer.key = key;
        }
        if let Some(disco_key) = self.disco_key {
            peer.disco_key = disco_key;
        }
        if let Some(endpoints) = self.endpoints {
            peer.endpoints = endpoints;
        }
        if let Some(home_derp) = self.home_derp {
            peer.home_derp = Some(home_derp);
        }
        if let Some(online) = self.online {
            peer.online = Some(online);
        }
        if let Some(key_expiry) = self.key_expiry {
            peer.key_expiry = key_expiry;
        }
    }
}

#[derive(Debug)]
pub struct NamedFilter {
    pub name: MapString<64>,
    pub rules: Option<Rules>,
}

impl NamedFilter {
    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.name
            .allocated_bytes()
            .saturating_add(self.rules.as_ref().map_or(0, rules_bytes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MapSummary {
    pub peers: usize,
    pub derp_regions: usize,
    pub rules: usize,
}

/// Map data is scoped to one connection. Drop it or create a new snapshot on reconnect.
pub struct MapSnapshot {
    invalid: bool,
    node: Option<Node>,
    peers: Peers,
    derp_regions: DerpRegions,
    base_filter: Option<Rules>,
    packet_filters: MapVec<NamedFilter, 8>,
    control_time: Option<u64>,
}

impl Default for MapSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl MapSnapshot {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            invalid: false,
            node: None,
            peers: Peers::new(),
            derp_regions: DerpRegions::new(),
            base_filter: None,
            packet_filters: MapVec::new(),
            control_time: None,
        }
    }

    /// Discard the session state after a parsing, transport, or validation failure.
    pub fn invalidate(&mut self) {
        *self = Self {
            invalid: true,
            ..Self::new()
        };
    }

    /// Publish a complete response as one transition. A failed transition invalidates the stream.
    ///
    /// # Errors
    /// Returns an error for an invalid update, a missing first node, or an allocation failure.
    pub fn apply(&mut self, update: MapUpdate) -> Result<(), MapError> {
        let result = self.apply_inner(update);
        if result.is_err() {
            self.invalidate();
        }
        result
    }

    #[must_use]
    pub const fn node(&self) -> Option<&Node> {
        self.node.as_ref()
    }

    #[must_use]
    pub fn peers(&self) -> &[Node] {
        self.peers.as_slice()
    }

    #[must_use]
    pub fn peer(&self, key: &PublicKey) -> Option<&Node> {
        self.peers().iter().find(|peer| &peer.key == key)
    }

    #[must_use]
    pub fn derp_regions(&self) -> &[DerpRegion] {
        self.derp_regions.as_slice()
    }

    #[must_use]
    pub fn summary(&self) -> Option<MapSummary> {
        self.node.as_ref().map(|_| MapSummary {
            peers: self.peers.len(),
            derp_regions: self.derp_regions.len(),
            rules: self.rules().count(),
        })
    }

    #[must_use]
    pub fn allocated_bytes(&self) -> usize {
        self.node
            .as_ref()
            .map_or(0, Node::allocated_bytes)
            .saturating_add(peers_bytes(&self.peers))
            .saturating_add(derp_bytes(&self.derp_regions))
            .saturating_add(self.base_filter.as_ref().map_or(0, rules_bytes))
            .saturating_add(list_bytes(
                &self.packet_filters,
                NamedFilter::allocated_bytes,
            ))
    }

    #[must_use]
    pub const fn control_time(&self) -> Option<u64> {
        self.control_time
    }

    pub(super) fn rules(&self) -> impl Iterator<Item = &FilterRule> {
        self.base_filter
            .iter()
            .chain(
                self.packet_filters
                    .as_slice()
                    .iter()
                    .filter_map(|filter| filter.rules.as_ref()),
            )
            .flat_map(MapVec::as_slice)
    }

    fn apply_inner(&mut self, update: MapUpdate) -> Result<(), MapError> {
        if self.invalid {
            return Err(MapError::Invalid);
        }
        self.control_time = self.control_time.max(update.control_time);
        if update.keep_alive {
            return Ok(());
        }
        if update.allocated_bytes() > MAX_MAP_HEAP_BYTES {
            return Err(MapError::Capacity);
        }
        if let Some(node) = update.node {
            if self
                .node()
                .is_some_and(|own| own.id != node.id || own.key != node.key)
            {
                return Err(MapError::Invalid);
            }
            self.node = Some(node);
        }
        let own = self.node.as_ref().ok_or(MapError::MissingInitial)?;
        if !valid_node(own)
            || own.addresses.is_empty()
            || !own.addresses.as_slice().iter().all(is_host)
        {
            return Err(MapError::Invalid);
        }

        if let Some(peers) = update.peers.filter(|peers| !peers.is_empty()) {
            self.peers = peers;
        } else {
            self.apply_peers(
                update.peers_removed.as_slice(),
                update.peers_changed,
                update.online_change,
                update.peers_changed_patch,
            )?;
        }
        if let Some(regions) = update.derp_regions {
            if !valid_derp(regions.as_slice()) {
                return Err(MapError::Invalid);
            }
            self.derp_regions = regions;
        }
        self.apply_filters(update.packet_filter, update.packet_filters)?;
        if self.allocated_bytes() > MAX_MAP_HEAP_BYTES {
            return Err(MapError::Capacity);
        }
        if !valid_peers(
            self.node.as_ref().ok_or(MapError::MissingInitial)?,
            self.peers(),
        ) || !self.rules().all(valid_rule)
        {
            return Err(MapError::Invalid);
        }
        Ok(())
    }

    fn apply_peers(
        &mut self,
        removed: &[NodeId],
        changed: Peers,
        online: MapVec<(NodeId, bool), 32>,
        patches: MapVec<PeerPatch, 32>,
    ) -> Result<(), MapError> {
        if !unique_by(changed.as_slice(), |left, right| left.id == right.id)
            || !unique_by(patches.as_slice(), |left, right| left.id == right.id)
        {
            return Err(MapError::Invalid);
        }
        self.peers.retain(|peer| !removed.contains(&peer.id));
        for peer in changed {
            if let Some(current) = self
                .peers
                .as_mut_slice()
                .iter_mut()
                .find(|current| current.id == peer.id)
            {
                *current = peer;
            } else {
                self.peers.try_push(peer)?;
            }
        }
        for (id, online) in online {
            if let Some(peer) = self
                .peers
                .as_mut_slice()
                .iter_mut()
                .find(|peer| peer.id == id)
            {
                peer.online = Some(online);
            }
        }
        for patch in patches {
            if let Some(peer) = self
                .peers
                .as_mut_slice()
                .iter_mut()
                .find(|peer| peer.id == patch.id)
            {
                patch.apply(peer);
            }
        }
        Ok(())
    }

    fn apply_filters(
        &mut self,
        base: Option<Rules>,
        filters: MapVec<NamedFilter, 8>,
    ) -> Result<(), MapError> {
        if !unique_by(filters.as_slice(), |left, right| left.name == right.name) {
            return Err(MapError::Invalid);
        }
        if base.is_some() {
            self.base_filter = base;
        }
        if let Some(clear) = filters
            .as_slice()
            .iter()
            .find(|filter| filter.name.as_str() == "*")
        {
            if clear.rules.is_some() {
                return Err(MapError::Invalid);
            }
            self.base_filter = None;
            self.packet_filters = MapVec::new();
        }
        // Apply deletions first so that replacements fit even when the old map was full.
        self.packet_filters.retain(|current| {
            !filters
                .as_slice()
                .iter()
                .any(|update| update.name == current.name && update.rules.is_none())
        });
        for filter in filters {
            match filter.name.as_str() {
                "base" => self.base_filter = filter.rules,
                "*" => (),
                _ if filter.rules.is_none() => (),
                _ => {
                    if let Some(current) = self
                        .packet_filters
                        .as_mut_slice()
                        .iter_mut()
                        .find(|current| current.name == filter.name)
                    {
                        *current = filter;
                    } else {
                        self.packet_filters.try_push(filter)?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn list_bytes<T, const N: usize>(list: &MapVec<T, N>, allocated: impl Fn(&T) -> usize) -> usize {
    list.as_slice()
        .iter()
        .fold(list.allocated_bytes(), |sum, item| {
            sum.saturating_add(allocated(item))
        })
}

fn peers_bytes(peers: &Peers) -> usize {
    list_bytes(peers, Node::allocated_bytes)
}

fn derp_bytes(regions: &DerpRegions) -> usize {
    list_bytes(regions, DerpRegion::allocated_bytes)
}

fn rules_bytes(rules: &Rules) -> usize {
    list_bytes(rules, FilterRule::allocated_bytes)
}

fn valid_region_id(id: RegionId) -> bool {
    (1..=(1u64 << 53).saturating_sub(1)).contains(&id)
}

fn valid_node(node: &Node) -> bool {
    node.id != 0 && node.key != [0; 32] && node.home_derp.is_none_or(valid_region_id)
}

const fn is_host(prefix: &super::IpPrefix) -> bool {
    prefix.bits() == if prefix.address().is_ipv4() { 32 } else { 128 }
}

fn valid_peers(own: &Node, peers: &[Node]) -> bool {
    fn conflicts(left: &Node, right: &Node) -> bool {
        left.id == right.id
            || left.key == right.key
            || left
                .addresses
                .as_slice()
                .iter()
                .any(|address| right.addresses.as_slice().contains(address))
    }

    unique_by(peers, conflicts)
        && peers.iter().all(|peer| {
            valid_node(peer)
                && !conflicts(own, peer)
                && peer.addresses.as_slice().iter().all(is_host)
        })
}

fn valid_derp(regions: &[DerpRegion]) -> bool {
    unique_by(regions, |left, right| left.id == right.id)
        && regions.iter().all(|region| {
            valid_region_id(region.id)
                && region
                    .nodes
                    .as_slice()
                    .iter()
                    .all(|node| !node.host_name.as_str().is_empty())
        })
}

fn valid_rule(rule: &FilterRule) -> bool {
    fn valid_range(range: &IpRange) -> bool {
        match range {
            IpRange::Inclusive { first, last } => {
                first.is_ipv4() == last.is_ipv4() && first <= last
            }
            _ => true,
        }
    }

    rule.sources.as_slice().iter().all(valid_range)
        && rule.destinations.as_slice().iter().all(|destination| {
            valid_range(&destination.addresses) && destination.first_port <= destination.last_port
        })
}

fn unique_by<T>(items: &[T], same: impl Fn(&T, &T) -> bool) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(index, item)| !items.iter().take(index).any(|prior| same(prior, item)))
}
