mod json;
mod values;

use core::num::NonZeroU32;
use heapless::Vec;

use self::json::{Lexer, Token, is_space};
use self::values::{Expiry, bits, derp, expiry, ip_range, key, number, prefix, region, text};
use super::{
    DerpIpv4, DerpIpv6, DerpNode, DerpRegion, Destination, FilterRule, IpRange, MAX_MAP_HEAP_BYTES,
    MapError, MapString, MapUpdate, MapVec, NamedFilter, Node, NodeId, PeerPatch, Protocols,
    RegionId, StunPort,
};

const MAX_DEPTH: usize = 24;

/// Incrementally decodes one uncompressed Tailscale `MapResponse` into staging storage.
///
/// Use a fresh parser and an empty update for each length-framed message. The update is
/// incomplete until `finish` succeeds and must be discarded if either method fails.
pub struct MapParser {
    lexer: Lexer,
    layout: Layout,
}

impl MapParser {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            lexer: Lexer::new(),
            layout: Layout::new(),
        }
    }

    /// Consume a fragment of the same `MapResponse`.
    ///
    /// # Errors
    /// Returns an error for invalid JSON, unsupported policy, or a capacity limit.
    pub fn feed(&mut self, update: &mut MapUpdate, bytes: &[u8]) -> Result<(), MapError> {
        let result = self.feed_inner(update, bytes);
        if result.is_err() {
            self.layout.failed = true;
        }
        result
    }

    fn feed_inner(&mut self, update: &mut MapUpdate, bytes: &[u8]) -> Result<(), MapError> {
        if self.layout.failed {
            return Err(MapError::Invalid);
        }
        for &byte in bytes {
            if self.layout.complete {
                if is_space(byte) {
                    continue;
                }
                return Err(MapError::Invalid);
            }
            loop {
                let (token, consumed) = self.lexer.byte(byte)?;
                if let Some(token) = token {
                    self.layout.token(update, token, self.lexer.text())?;
                }
                if consumed {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Confirm that the complete message was consumed.
    ///
    /// # Errors
    /// Returns an error if a value is incomplete or the parser has failed.
    pub const fn finish(&mut self, _update: &mut MapUpdate) -> Result<(), MapError> {
        if self.layout.failed || !self.layout.complete || !self.lexer.between_tokens() {
            self.layout.failed = true;
            return Err(MapError::Invalid);
        }
        Ok(())
    }
}

impl Default for MapParser {
    fn default() -> Self {
        Self::new()
    }
}

struct Layout {
    frames: Vec<Frame, MAX_DEPTH>,
    data: Data,
    complete: bool,
    failed: bool,
}

#[derive(Clone, Copy)]
struct Frame {
    scope: Scope,
    phase: Phase,
    seen: u64,
}

#[derive(Clone, Copy)]
enum Phase {
    ObjectFirst,
    ObjectKey,
    ObjectColon(Field),
    ObjectValue(Field),
    ObjectNext,
    ArrayFirst,
    ArrayItem,
    ArrayNext,
}

#[derive(Clone, Copy)]
enum Kind {
    Object,
    Array,
}

#[derive(Clone, Copy)]
enum Place {
    Field(Field),
    Element(Scope),
}

#[derive(Clone, Copy)]
enum Scope {
    Ignore,
    Root,
    Node,
    Peers,
    PeersChanged,
    Peer,
    ChangedPeer,
    Removed,
    Patches,
    Patch,
    OnlineChanges,
    Addresses,
    AllowedIps,
    Endpoints,
    PatchEndpoints,
    DerpMap,
    Regions,
    Region,
    DerpNodes,
    DerpNode,
    Filters,
    NamedFilters,
    NamedRules,
    Filter,
    Sources,
    Destinations,
    Destination,
    Ports,
    Protocols,
    LegacyBits,
    Tka,
}

#[derive(Clone, Copy)]
enum Field {
    Ignore,
    KeepAlive,
    ControlTime,
    Node,
    Peers,
    PeersChanged,
    PeersRemoved,
    PeersChangedPatch,
    OnlineChange,
    OnlineEntry,
    DerpMap,
    PacketFilter,
    PacketFilters,
    TkaInfo,
    TkaDisabled,
    Id,
    User,
    CapabilityVersion,
    Key,
    DiscoKey,
    Addresses,
    AllowedIps,
    Endpoints,
    PatchEndpoints,
    HomeDerp,
    LegacyDerp,
    Expired,
    KeyExpiry,
    Online,
    UnsignedPeerApiOnly,
    NodeId,
    DerpRegion,
    Regions,
    RegionEntry,
    RegionId,
    AvoidHome,
    Avoid,
    DerpNodes,
    Name,
    HostName,
    CertName,
    Ipv4,
    Ipv6,
    DerpPort,
    StunPort,
    StunOnly,
    SrcIps,
    SrcBits,
    DstPorts,
    IpProto,
    Ip,
    Bits,
    Ports,
    First,
    Last,
    NamedEntry,
}

impl Layout {
    const fn new() -> Self {
        Self {
            frames: Vec::new(),
            data: Data::new(),
            complete: false,
            failed: false,
        }
    }

    fn token(
        &mut self,
        update: &mut MapUpdate,
        token: Token,
        raw: Option<&str>,
    ) -> Result<(), MapError> {
        use Phase::{
            ArrayFirst, ArrayItem, ArrayNext, ObjectColon, ObjectFirst, ObjectKey, ObjectNext,
            ObjectValue,
        };

        let Some(frame) = self.frames.last_mut() else {
            return if matches!(token, Token::OpenObject) {
                self.push(Scope::Root, Kind::Object)
            } else {
                Err(MapError::Invalid)
            };
        };
        match (frame.phase, token) {
            (ObjectFirst | ObjectNext, Token::CloseObject)
            | (ArrayFirst | ArrayNext, Token::CloseArray) => self.close(update),
            (ObjectNext, Token::Comma) => {
                frame.phase = ObjectKey;
                Ok(())
            }
            (ArrayNext, Token::Comma) => {
                frame.phase = ArrayItem;
                Ok(())
            }
            (ObjectFirst | ObjectKey, Token::String) => {
                let field = self.data.field(frame.scope, raw)?;
                if !matches!(
                    field,
                    Field::Ignore | Field::NamedEntry | Field::RegionEntry | Field::OnlineEntry
                ) {
                    let bit = 1 << field as u8;
                    if frame.seen & bit != 0 {
                        return Err(MapError::Invalid);
                    }
                    frame.seen |= bit;
                }
                frame.phase = ObjectColon(field);
                if matches!(field, Field::NamedEntry) {
                    self.data.check_budget(update)?;
                }
                Ok(())
            }
            (ObjectColon(field), Token::Colon) => {
                frame.phase = ObjectValue(field);
                Ok(())
            }
            (ObjectValue(field), _) => {
                frame.phase = ObjectNext;
                self.value(update, Place::Field(field), token, raw)
            }
            (ArrayFirst | ArrayItem, _) => {
                let place = Place::Element(frame.scope);
                frame.phase = ArrayNext;
                self.value(update, place, token, raw)
            }
            _ => Err(MapError::Invalid),
        }
    }

    fn value(
        &mut self,
        update: &mut MapUpdate,
        place: Place,
        token: Token,
        raw: Option<&str>,
    ) -> Result<(), MapError> {
        let kind = match token {
            Token::OpenObject => Kind::Object,
            Token::OpenArray => Kind::Array,
            Token::String | Token::Number | Token::Bool(_) | Token::Null => {
                self.data.scalar(update, place, token, raw)?;
                return if matches!(
                    place,
                    Place::Field(Field::Ignore) | Place::Element(Scope::Ignore)
                ) {
                    Ok(())
                } else {
                    self.data.check_budget(update)
                };
            }
            _ => return Err(MapError::Invalid),
        };
        let scope = place.open(kind)?;
        self.data.open(update, scope)?;
        self.push(scope, kind)
    }

    fn push(&mut self, scope: Scope, kind: Kind) -> Result<(), MapError> {
        let phase = match kind {
            Kind::Object => Phase::ObjectFirst,
            Kind::Array => Phase::ArrayFirst,
        };
        self.frames
            .push(Frame {
                scope,
                phase,
                seen: 0,
            })
            .map_err(|_| MapError::Capacity)
    }

    fn close(&mut self, update: &mut MapUpdate) -> Result<(), MapError> {
        let scope = self.frames.pop().ok_or(MapError::Invalid)?.scope;
        self.complete = self.frames.is_empty();
        let parent = self.frames.last().map(|frame| frame.scope);
        self.data.close(update, scope, parent)?;
        if !matches!(scope, Scope::Ignore) {
            self.data.check_budget(update)?;
        }
        Ok(())
    }
}

impl Place {
    const fn open(self, kind: Kind) -> Result<Scope, MapError> {
        use Kind::{Array, Object};

        Ok(match (self, kind) {
            (Self::Field(Field::Ignore) | Self::Element(Scope::Ignore), _) => Scope::Ignore,
            (Self::Field(Field::Node), Object) => Scope::Node,
            (Self::Field(Field::Peers), Array) => Scope::Peers,
            (Self::Field(Field::PeersChanged), Array) => Scope::PeersChanged,
            (Self::Field(Field::PeersRemoved), Array) => Scope::Removed,
            (Self::Field(Field::PeersChangedPatch), Array) => Scope::Patches,
            (Self::Field(Field::OnlineChange), Object) => Scope::OnlineChanges,
            (Self::Field(Field::Addresses), Array) => Scope::Addresses,
            (Self::Field(Field::AllowedIps), Array) => Scope::AllowedIps,
            (Self::Field(Field::Endpoints), Array) => Scope::Endpoints,
            (Self::Field(Field::PatchEndpoints), Array) => Scope::PatchEndpoints,
            (Self::Field(Field::DerpMap), Object) => Scope::DerpMap,
            (Self::Field(Field::Regions), Object) => Scope::Regions,
            (Self::Field(Field::RegionEntry), Object) => Scope::Region,
            (Self::Field(Field::DerpNodes), Array) => Scope::DerpNodes,
            (Self::Field(Field::PacketFilter), Array) => Scope::Filters,
            (Self::Field(Field::PacketFilters), Object) => Scope::NamedFilters,
            (Self::Field(Field::NamedEntry), Array) => Scope::NamedRules,
            (Self::Field(Field::SrcIps), Array) => Scope::Sources,
            (Self::Field(Field::DstPorts), Array) => Scope::Destinations,
            (Self::Field(Field::IpProto), Array) => Scope::Protocols,
            (Self::Field(Field::SrcBits), Array) => Scope::LegacyBits,
            (Self::Field(Field::Ports), Object) => Scope::Ports,
            (Self::Field(Field::TkaInfo), Object) => Scope::Tka,
            (Self::Element(Scope::Peers), Object) => Scope::Peer,
            (Self::Element(Scope::PeersChanged), Object) => Scope::ChangedPeer,
            (Self::Element(Scope::Patches), Object) => Scope::Patch,
            (Self::Element(Scope::DerpNodes), Object) => Scope::DerpNode,
            (Self::Element(Scope::Filters | Scope::NamedRules), Object) => Scope::Filter,
            (Self::Element(Scope::Destinations), Object) => Scope::Destination,
            _ => return Err(MapError::Invalid),
        })
    }
}

struct Data {
    node: Option<Node>,
    patch: Option<PeerPatch>,
    legacy_derp: Option<RegionId>,
    region_id: RegionId,
    online_id: NodeId,
    region: Option<DerpRegion>,
    derp_node: Option<DerpNode>,
    filter: Option<FilterRule>,
    named: Option<NamedFilter>,
    destination: Option<DestinationBuilder>,
    explicit_proto: bool,
    tka_disabled: bool,
}

struct DestinationBuilder {
    addresses: Option<IpRange>,
    first_port: u16,
    last_port: u16,
}

impl Data {
    const fn new() -> Self {
        Self {
            node: None,
            patch: None,
            legacy_derp: None,
            region_id: 0,
            online_id: 0,
            region: None,
            derp_node: None,
            filter: None,
            named: None,
            destination: None,
            explicit_proto: false,
            tka_disabled: false,
        }
    }

    fn field(&mut self, scope: Scope, raw: Option<&str>) -> Result<Field, MapError> {
        let known: &[(&str, Field)] = match scope {
            Scope::Root => &[
                ("KeepAlive", Field::KeepAlive),
                ("ControlTime", Field::ControlTime),
                ("Node", Field::Node),
                ("Peers", Field::Peers),
                ("PeersChanged", Field::PeersChanged),
                ("PeersRemoved", Field::PeersRemoved),
                ("PeersChangedPatch", Field::PeersChangedPatch),
                ("OnlineChange", Field::OnlineChange),
                ("DERPMap", Field::DerpMap),
                ("PacketFilter", Field::PacketFilter),
                ("PacketFilters", Field::PacketFilters),
                ("TKAInfo", Field::TkaInfo),
            ],
            Scope::Node | Scope::Peer | Scope::ChangedPeer => &[
                ("ID", Field::Id),
                ("User", Field::User),
                ("Cap", Field::CapabilityVersion),
                ("Key", Field::Key),
                ("DiscoKey", Field::DiscoKey),
                ("Addresses", Field::Addresses),
                ("AllowedIPs", Field::AllowedIps),
                ("Endpoints", Field::Endpoints),
                ("HomeDERP", Field::HomeDerp),
                ("DERP", Field::LegacyDerp),
                ("Expired", Field::Expired),
                ("KeyExpiry", Field::KeyExpiry),
                ("Online", Field::Online),
                ("UnsignedPeerAPIOnly", Field::UnsignedPeerApiOnly),
            ],
            Scope::Patch => &[
                ("NodeID", Field::NodeId),
                ("Cap", Field::CapabilityVersion),
                ("Key", Field::Key),
                ("DiscoKey", Field::DiscoKey),
                ("Endpoints", Field::PatchEndpoints),
                ("DERPRegion", Field::DerpRegion),
                ("KeyExpiry", Field::KeyExpiry),
                ("Online", Field::Online),
            ],
            Scope::OnlineChanges => {
                self.online_id = raw
                    .ok_or(MapError::Capacity)?
                    .parse()
                    .map_err(|_| MapError::Invalid)?;
                return Ok(Field::OnlineEntry);
            }
            Scope::DerpMap => &[("Regions", Field::Regions)],
            Scope::Regions => {
                self.region_id = region(raw.ok_or(MapError::Capacity)?)?;
                return Ok(Field::RegionEntry);
            }
            Scope::Region => &[
                ("RegionID", Field::RegionId),
                ("Avoid", Field::Avoid),
                ("NoMeasureNoHome", Field::AvoidHome),
                ("Nodes", Field::DerpNodes),
            ],
            Scope::DerpNode => &[
                ("Name", Field::Name),
                ("HostName", Field::HostName),
                ("CertName", Field::CertName),
                ("IPv4", Field::Ipv4),
                ("IPv6", Field::Ipv6),
                ("DERPPort", Field::DerpPort),
                ("STUNPort", Field::StunPort),
                ("STUNOnly", Field::StunOnly),
                ("RegionID", Field::RegionId),
            ],
            Scope::NamedFilters => {
                self.named = Some(NamedFilter {
                    name: MapString::try_from_str(raw.ok_or(MapError::Capacity)?)?,
                    rules: None,
                });
                return Ok(Field::NamedEntry);
            }
            Scope::Filter => &[
                ("SrcIPs", Field::SrcIps),
                ("SrcBits", Field::SrcBits),
                ("DstPorts", Field::DstPorts),
                ("IPProto", Field::IpProto),
            ],
            Scope::Destination => &[
                ("IP", Field::Ip),
                ("Bits", Field::Bits),
                ("Ports", Field::Ports),
            ],
            Scope::Ports => &[("First", Field::First), ("Last", Field::Last)],
            Scope::Tka => &[("Disabled", Field::TkaDisabled)],
            _ => &[],
        };
        Ok(raw
            .and_then(|name| {
                known
                    .iter()
                    .find(|(expected, _)| expected.eq_ignore_ascii_case(name))
            })
            .map_or(Field::Ignore, |(_, field)| *field))
    }

    fn open(&mut self, update: &mut MapUpdate, scope: Scope) -> Result<(), MapError> {
        match scope {
            Scope::Node | Scope::Peer | Scope::ChangedPeer => {
                self.node = Some(Node::default());
                self.legacy_derp = None;
            }
            Scope::Peers => update.peers = Some(MapVec::new()),
            Scope::Patch => self.patch = Some(PeerPatch::default()),
            Scope::AllowedIps => self.node()?.allowed_ips = Some(MapVec::new()),
            Scope::PatchEndpoints => self.patch()?.endpoints = Some(MapVec::new()),
            Scope::Regions => update.derp_regions = Some(MapVec::new()),
            Scope::Region => {
                self.region = Some(DerpRegion {
                    id: self.region_id,
                    ..DerpRegion::default()
                });
            }
            Scope::DerpNode => self.derp_node = Some(DerpNode::default()),
            Scope::Filters => update.packet_filter = Some(MapVec::new()),
            Scope::NamedRules => self.named()?.rules = Some(MapVec::new()),
            Scope::Filter => {
                self.filter = Some(FilterRule::default());
                self.explicit_proto = false;
            }
            Scope::Destination => {
                self.destination = Some(DestinationBuilder {
                    addresses: None,
                    first_port: 0,
                    last_port: 0,
                });
            }
            Scope::Tka => self.tka_disabled = false,
            _ => {}
        }
        Ok(())
    }

    fn close(
        &mut self,
        update: &mut MapUpdate,
        scope: Scope,
        parent: Option<Scope>,
    ) -> Result<(), MapError> {
        match scope {
            Scope::Node | Scope::Peer | Scope::ChangedPeer => {
                let mut node = self.node.take().ok_or(MapError::Invalid)?;
                let legacy_derp = self.legacy_derp.take();
                node.home_derp = node.home_derp.or(legacy_derp);
                match scope {
                    Scope::Node => update.node = Some(node),
                    Scope::Peer => update
                        .peers
                        .as_mut()
                        .ok_or(MapError::Invalid)?
                        .try_push(node)?,
                    _ => update.peers_changed.try_push(node)?,
                }
            }
            Scope::Patch => {
                update
                    .peers_changed_patch
                    .try_push(self.patch.take().ok_or(MapError::Invalid)?)?;
            }
            Scope::DerpNode => {
                let node = self.derp_node.take().ok_or(MapError::Invalid)?;
                self.region
                    .as_mut()
                    .ok_or(MapError::Invalid)?
                    .nodes
                    .try_push(node)?;
            }
            Scope::Region => {
                update
                    .derp_regions
                    .as_mut()
                    .ok_or(MapError::Invalid)?
                    .try_push(self.region.take().ok_or(MapError::Invalid)?)?;
            }
            Scope::NamedRules => self.commit_named(update)?,
            Scope::Filter => {
                let rule = self.filter.take().ok_or(MapError::Invalid)?;
                // Capability-only rules do not grant network access. A rule with
                // no understood source selector does not grant it either.
                if !rule.destinations.is_empty() && !rule.sources.is_empty() {
                    let list = match parent {
                        Some(Scope::Filters) => update.packet_filter.as_mut(),
                        Some(Scope::NamedRules) => self.named()?.rules.as_mut(),
                        _ => None,
                    };
                    list.ok_or(MapError::Invalid)?.try_push(rule)?;
                }
            }
            Scope::Destination => {
                let destination = self.destination.take().ok_or(MapError::Invalid)?;
                let addresses = destination.addresses.ok_or(MapError::Invalid)?;
                if destination.first_port > destination.last_port {
                    return Err(MapError::Invalid);
                }
                self.filter()?.destinations.try_push(Destination {
                    addresses,
                    first_port: destination.first_port,
                    last_port: destination.last_port,
                })?;
            }
            Scope::Tka if !self.tka_disabled => return Err(MapError::Invalid),
            _ => {}
        }
        Ok(())
    }

    fn check_budget(&self, update: &MapUpdate) -> Result<(), MapError> {
        let bytes = update
            .allocated_bytes()
            .saturating_add(self.node.as_ref().map_or(0, Node::allocated_bytes))
            .saturating_add(self.patch.as_ref().map_or(0, PeerPatch::allocated_bytes))
            .saturating_add(self.region.as_ref().map_or(0, DerpRegion::allocated_bytes))
            .saturating_add(self.derp_node.as_ref().map_or(0, DerpNode::allocated_bytes))
            .saturating_add(self.filter.as_ref().map_or(0, FilterRule::allocated_bytes))
            .saturating_add(self.named.as_ref().map_or(0, NamedFilter::allocated_bytes));
        if bytes > MAX_MAP_HEAP_BYTES {
            return Err(MapError::Capacity);
        }
        Ok(())
    }

    fn commit_named(&mut self, update: &mut MapUpdate) -> Result<(), MapError> {
        update
            .packet_filters
            .try_push(self.named.take().ok_or(MapError::Invalid)?)
    }

    fn node(&mut self) -> Result<&mut Node, MapError> {
        self.node.as_mut().ok_or(MapError::Invalid)
    }

    fn patch(&mut self) -> Result<&mut PeerPatch, MapError> {
        self.patch.as_mut().ok_or(MapError::Invalid)
    }

    fn derp_node(&mut self) -> Result<&mut DerpNode, MapError> {
        self.derp_node.as_mut().ok_or(MapError::Invalid)
    }

    fn filter(&mut self) -> Result<&mut FilterRule, MapError> {
        self.filter.as_mut().ok_or(MapError::Invalid)
    }

    fn named(&mut self) -> Result<&mut NamedFilter, MapError> {
        self.named.as_mut().ok_or(MapError::Invalid)
    }

    fn destination(&mut self) -> Result<&mut DestinationBuilder, MapError> {
        self.destination.as_mut().ok_or(MapError::Invalid)
    }

    fn scalar(
        &mut self,
        update: &mut MapUpdate,
        place: Place,
        token: Token,
        raw: Option<&str>,
    ) -> Result<(), MapError> {
        match place {
            Place::Field(Field::Ignore) | Place::Element(Scope::Ignore) => Ok(()),
            Place::Field(field) if matches!(token, Token::Null) => match field {
                Field::NamedEntry => self.commit_named(update),
                Field::Node
                | Field::Peers
                | Field::PeersChanged
                | Field::PeersRemoved
                | Field::PeersChangedPatch
                | Field::OnlineChange
                | Field::DerpMap
                | Field::Regions
                | Field::RegionEntry
                | Field::DerpNodes
                | Field::PacketFilter
                | Field::PacketFilters
                | Field::Addresses
                | Field::AllowedIps
                | Field::DiscoKey
                | Field::Endpoints
                | Field::PatchEndpoints
                | Field::Online
                | Field::KeyExpiry
                | Field::ControlTime
                | Field::SrcIps
                | Field::SrcBits
                | Field::DstPorts
                | Field::IpProto
                | Field::Bits
                | Field::TkaInfo => Ok(()),
                Field::Key if self.patch.is_some() => Ok(()),
                _ => Err(MapError::Invalid),
            },
            Place::Field(field) => self.scalar_field(update, field, token, raw),
            Place::Element(scope) => self.item(update, scope, token, raw),
        }
    }

    fn scalar_field(
        &mut self,
        update: &mut MapUpdate,
        field: Field,
        token: Token,
        raw: Option<&str>,
    ) -> Result<(), MapError> {
        match field {
            Field::KeepAlive => update.keep_alive = boolean(token)?,
            Field::OnlineEntry => update
                .online_change
                .try_push((self.online_id, boolean(token)?))?,
            Field::ControlTime => update.control_time = expiry(text(token, raw)?, Expiry::Clock)?,
            Field::TkaDisabled => self.tka_disabled = boolean(token)?,
            Field::Id => self.node()?.id = number(token, raw)?,
            Field::User => self.node()?.user = number(token, raw)?,
            Field::NodeId => self.patch()?.id = number(token, raw)?,
            Field::CapabilityVersion => {
                let version = number(token, raw)?;
                if let Some(patch) = &mut self.patch {
                    patch.capability_version = NonZeroU32::new(version);
                } else {
                    self.node()?.capability_version = version;
                }
            }
            Field::Key => {
                let key = key(text(token, raw)?, "nodekey:")?;
                if key == [0; 32] {
                    return Err(MapError::Invalid);
                }
                if let Some(patch) = &mut self.patch {
                    patch.key = Some(key);
                } else {
                    self.node()?.key = key;
                }
            }
            Field::DiscoKey => {
                let key = key(text(token, raw)?, "discokey:")?;
                let key = (key != [0; 32]).then_some(key);
                if let Some(patch) = &mut self.patch {
                    patch.disco_key = Some(key);
                } else {
                    self.node()?.disco_key = key;
                }
            }
            Field::HomeDerp => self.node()?.home_derp = derp(token, raw)?,
            Field::LegacyDerp => {
                self.legacy_derp = text(token, raw)?
                    .strip_prefix("127.3.3.40:")
                    .and_then(|port| port.parse::<u16>().ok())
                    .filter(|&port| port != 0)
                    .map(u64::from);
            }
            Field::DerpRegion => self.patch()?.home_derp = derp(token, raw)?,
            Field::Expired => self.node()?.expired = boolean(token)?,
            Field::UnsignedPeerApiOnly => self.node()?.unsigned_peer_api_only = boolean(token)?,
            Field::Online => {
                let online = Some(boolean(token)?);
                if let Some(patch) = &mut self.patch {
                    patch.online = online;
                } else {
                    self.node()?.online = online;
                }
            }
            Field::KeyExpiry => {
                let expiry = expiry(text(token, raw)?, Expiry::Key)?;
                if let Some(patch) = &mut self.patch {
                    patch.key_expiry = Some(expiry);
                } else {
                    self.node()?.key_expiry = expiry;
                }
            }
            Field::RegionId
            | Field::AvoidHome
            | Field::Avoid
            | Field::Name
            | Field::HostName
            | Field::CertName
            | Field::Ipv4
            | Field::Ipv6
            | Field::DerpPort
            | Field::StunPort
            | Field::StunOnly => return self.derp_field(field, token, raw),
            Field::Ip => self.destination()?.addresses = ip_range(text(token, raw)?)?,
            Field::First => self.destination()?.first_port = number(token, raw)?,
            Field::Last => self.destination()?.last_port = number(token, raw)?,
            _ => return Err(MapError::Invalid),
        }
        Ok(())
    }

    fn derp_field(
        &mut self,
        field: Field,
        token: Token,
        raw: Option<&str>,
    ) -> Result<(), MapError> {
        match field {
            Field::RegionId => {
                if region(bits(token, raw)?)? != self.region_id {
                    return Err(MapError::Invalid);
                }
            }
            Field::AvoidHome | Field::Avoid => {
                self.region.as_mut().ok_or(MapError::Invalid)?.avoid_home |= boolean(token)?;
            }
            Field::Name => self.derp_node()?.name = MapString::try_from_str(text(token, raw)?)?,
            Field::HostName => {
                self.derp_node()?.host_name = MapString::try_from_str(text(token, raw)?)?;
            }
            Field::CertName => {
                self.derp_node()?.cert_name = MapString::try_from_str(text(token, raw)?)?;
            }
            Field::Ipv4 => {
                self.derp_node()?.ipv4 = match text(token, raw)? {
                    "" => DerpIpv4::Dns,
                    address => address
                        .parse()
                        .map_or(DerpIpv4::Disabled, DerpIpv4::Address),
                };
            }
            Field::Ipv6 => {
                self.derp_node()?.ipv6 = match text(token, raw)? {
                    "" => DerpIpv6::Dns,
                    address => address
                        .parse()
                        .map_or(DerpIpv6::Disabled, DerpIpv6::Address),
                };
            }
            Field::DerpPort => self.derp_node()?.derp_port = number(token, raw)?,
            Field::StunPort => {
                self.derp_node()?.stun_port = match number::<i32>(token, raw)? {
                    -1 => StunPort::Disabled,
                    0 => StunPort::Default,
                    port => StunPort::Custom(u16::try_from(port).map_err(|_| MapError::Invalid)?),
                }
            }
            Field::StunOnly => self.derp_node()?.stun_only = boolean(token)?,
            _ => return Err(MapError::Invalid),
        }
        Ok(())
    }

    fn item(
        &mut self,
        update: &mut MapUpdate,
        scope: Scope,
        token: Token,
        raw: Option<&str>,
    ) -> Result<(), MapError> {
        match scope {
            Scope::Addresses => self.node()?.addresses.try_push(prefix(text(token, raw)?)?),
            Scope::AllowedIps => self
                .node()?
                .allowed_ips
                .as_mut()
                .ok_or(MapError::Invalid)?
                .try_push(prefix(text(token, raw)?)?),
            Scope::Endpoints | Scope::PatchEndpoints => {
                let endpoint = text(token, raw)?.parse().map_err(|_| MapError::Invalid)?;
                let endpoints = if matches!(scope, Scope::Endpoints) {
                    &mut self.node()?.endpoints
                } else {
                    self.patch()?.endpoints.as_mut().ok_or(MapError::Invalid)?
                };
                endpoints.try_push(endpoint)
            }
            Scope::Removed => update.peers_removed.try_push(number(token, raw)?),
            Scope::Sources => {
                if let Some(range) = ip_range(text(token, raw)?)? {
                    self.filter()?.sources.try_push(range)?;
                }
                Ok(())
            }
            Scope::Protocols => {
                let protocol = number::<i64>(token, raw)?;
                if !self.explicit_proto {
                    self.filter()?.protocols = Protocols::empty();
                    self.explicit_proto = true;
                }
                if let Ok(protocol) = u8::try_from(protocol) {
                    self.filter()?.protocols.insert(protocol);
                }
                Ok(())
            }
            _ => Err(MapError::Invalid),
        }
    }
}

const fn boolean(token: Token) -> Result<bool, MapError> {
    match token {
        Token::Bool(value) => Ok(value),
        _ => Err(MapError::Invalid),
    }
}
