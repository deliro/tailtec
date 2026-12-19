use core::fmt;
use managed::ManagedSlice;

use super::socket_meta::Meta;
use crate::socket::{AnySocket, Socket};

/// Opaque struct with space for storing one socket.
///
/// This is public so you can use it to allocate space for storing
/// sockets when creating an Interface.
#[derive(Debug, Default)]
pub struct SocketStorage<'a> {
    inner: Option<Item<'a>>,
}

impl<'a> SocketStorage<'a> {
    pub const EMPTY: Self = Self { inner: None };
}

/// An item of a socket set.
#[derive(Debug)]
pub(crate) struct Item<'a> {
    pub(crate) meta: Meta,
    pub(crate) socket: Socket<'a>,
}

/// A handle, identifying a socket in an Interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SocketHandle(usize);

impl fmt::Display for SocketHandle {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// Candidates for one egress burst. Ingress and application code run outside this
/// burst, so an empty slot or a TCP socket without a peer cannot become eligible.
#[cfg(feature = "tailtec-egress-candidates")]
#[derive(Clone, Copy)]
pub(crate) enum EgressCandidates {
    All,
    Mask([u32; 4]),
}

#[cfg(feature = "tailtec-egress-candidates")]
impl EgressCandidates {
    const WORD_BITS: usize = u32::BITS as usize;

    fn new(slots: usize) -> Self {
        let mut words = [0; 4];
        if slots > words.len() * Self::WORD_BITS {
            return Self::All;
        }
        for (index, word) in words.iter_mut().enumerate() {
            let bits = slots
                .saturating_sub(index * Self::WORD_BITS)
                .min(Self::WORD_BITS);
            *word = if bits == 0 {
                0
            } else {
                u32::MAX >> (Self::WORD_BITS - bits)
            };
        }
        Self::Mask(words)
    }

    fn next(&mut self, cursor: usize) -> Option<usize> {
        let Self::Mask(words) = self else {
            return Some(cursor);
        };
        for (index, word) in words.iter_mut().enumerate().skip(cursor / Self::WORD_BITS) {
            if *word != 0 {
                let slot = index * Self::WORD_BITS + word.trailing_zeros() as usize;
                *word &= *word - 1;
                return Some(slot);
            }
        }
        None
    }

    fn exclude(&mut self, index: usize) {
        if let Self::Mask(words) = self {
            words[index / Self::WORD_BITS] &= !(1 << (index % Self::WORD_BITS));
        }
    }
}

/// An extensible set of sockets.
///
/// The lifetime `'a` is used when storing a `Socket<'a>`.  If you're using
/// owned buffers for your sockets (passed in as `Vec`s) you can use
/// `SocketSet<'static>`.
#[derive(Debug)]
pub struct SocketSet<'a> {
    sockets: ManagedSlice<'a, SocketStorage<'a>>,
}

impl<'a> SocketSet<'a> {
    /// Create a socket set using the provided storage.
    pub fn new<SocketsT>(sockets: SocketsT) -> SocketSet<'a>
    where
        SocketsT: Into<ManagedSlice<'a, SocketStorage<'a>>>,
    {
        let sockets = sockets.into();
        SocketSet { sockets }
    }

    /// Add a socket to the set, and return its handle.
    ///
    /// # Panics
    /// This function panics if the storage is fixed-size (not a `Vec`) and is full.
    pub fn add<T: AnySocket<'a>>(&mut self, socket: T) -> SocketHandle {
        fn put<'a>(index: usize, slot: &mut SocketStorage<'a>, socket: Socket<'a>) -> SocketHandle {
            net_trace!("[{}]: adding", index);
            let handle = SocketHandle(index);
            let mut meta = Meta::default();
            meta.handle = handle;
            *slot = SocketStorage {
                inner: Some(Item { meta, socket }),
            };
            handle
        }

        let socket = socket.upcast();

        for (index, slot) in self.sockets.iter_mut().enumerate() {
            if slot.inner.is_none() {
                return put(index, slot, socket);
            }
        }

        match &mut self.sockets {
            ManagedSlice::Borrowed(_) => panic!("adding a socket to a full SocketSet"),
            #[cfg(feature = "alloc")]
            ManagedSlice::Owned(sockets) => {
                sockets.push(SocketStorage { inner: None });
                let index = sockets.len() - 1;
                put(index, &mut sockets[index], socket)
            }
        }
    }

    /// Get a socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get<T: AnySocket<'a>>(&self, handle: SocketHandle) -> &T {
        match self.sockets[handle.0].inner.as_ref() {
            Some(item) => {
                T::downcast(&item.socket).expect("handle refers to a socket of a wrong type")
            }
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get a mutable socket from the set by its handle, as mutable.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set
    /// or the socket has the wrong type.
    pub fn get_mut<T: AnySocket<'a>>(&mut self, handle: SocketHandle) -> &mut T {
        match self.sockets[handle.0].inner.as_mut() {
            Some(item) => T::downcast_mut(&mut item.socket)
                .expect("handle refers to a socket of a wrong type"),
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Remove a socket from the set, without changing its state.
    ///
    /// # Panics
    /// This function may panic if the handle does not belong to this socket set.
    pub fn remove(&mut self, handle: SocketHandle) -> Socket<'a> {
        net_trace!("[{}]: removing", handle.0);
        match self.sockets[handle.0].inner.take() {
            Some(item) => item.socket,
            None => panic!("handle does not refer to a valid socket"),
        }
    }

    /// Get an iterator to the inner sockets.
    pub fn iter(&self) -> impl Iterator<Item = (SocketHandle, &Socket<'a>)> {
        self.items().map(|i| (i.meta.handle, &i.socket))
    }

    /// Get a mutable iterator to the inner sockets.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (SocketHandle, &mut Socket<'a>)> {
        self.items_mut().map(|i| (i.meta.handle, &mut i.socket))
    }

    #[cfg(feature = "tailtec-egress-candidates")]
    pub(crate) fn egress_candidates(&self) -> EgressCandidates {
        EgressCandidates::new(self.sockets.len())
    }

    #[cfg(feature = "tailtec-egress-candidates")]
    pub(crate) fn egress_items_mut<'s>(
        &'s mut self,
        candidates: &'s mut EgressCandidates,
    ) -> impl Iterator<Item = &'s mut Item<'a>> + 's {
        let mut pending = *candidates;
        let mut tail = &mut self.sockets[..];
        let mut cursor = 0;
        core::iter::from_fn(move || {
            while let Some(index) = pending.next(cursor) {
                let (_, after) = core::mem::take(&mut tail).split_at_mut(index - cursor);
                let (slot, rest) = after.split_first_mut()?;
                tail = rest;
                cursor = index + 1;
                match &mut slot.inner {
                    Some(item) if !matches!(&item.socket, Socket::Tcp(tcp) if !tcp.has_egress_peer()) =>
                    {
                        return Some(item);
                    }
                    _ => candidates.exclude(index),
                }
            }
            None
        })
    }

    /// Iterate every socket in this set.
    pub(crate) fn items(&self) -> impl Iterator<Item = &Item<'a>> + '_ {
        self.sockets.iter().filter_map(|x| x.inner.as_ref())
    }

    /// Iterate every socket in this set.
    pub(crate) fn items_mut(&mut self) -> impl Iterator<Item = &mut Item<'a>> + '_ {
        self.sockets.iter_mut().filter_map(|x| x.inner.as_mut())
    }
}

#[cfg(all(
    test,
    feature = "tailtec-egress-candidates",
    feature = "medium-ip",
    feature = "proto-ipv4",
    feature = "alloc"
))]
mod egress_tests {
    use super::*;
    use crate::{
        iface::{Config, Interface},
        phy::{Loopback, Medium},
        socket::tcp,
        time::Instant,
        wire::{HardwareAddress, IpAddress, IpCidr},
    };
    use alloc::vec::Vec;

    fn tcp_socket() -> tcp::Socket<'static> {
        tcp::Socket::new(
            tcp::SocketBuffer::new(Vec::new()),
            tcp::SocketBuffer::new(Vec::new()),
        )
    }

    fn connect(interface: &mut Interface, sockets: &mut SocketSet<'_>, handle: SocketHandle) {
        sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(
                interface.context(),
                (IpAddress::v4(192, 0, 2, 2), 80),
                (IpAddress::v4(192, 0, 2, 1), 3000 + handle.0 as u16),
            )
            .unwrap();
    }

    fn interface() -> Interface {
        let mut iface = Interface::new(
            Config::new(HardwareAddress::Ip),
            &mut Loopback::new(Medium::Ip),
            Instant::ZERO,
        );
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::v4(192, 0, 2, 1), 24))
                .unwrap();
        });
        iface
    }

    #[test]
    fn egress_burst_retains_later_peers_after_device_exhaustion() {
        let mut slots = [const { SocketStorage::EMPTY }; 70];
        let mut sockets = SocketSet::new(&mut slots[..]);
        let handles: Vec<_> = (0..70).map(|_| sockets.add(tcp_socket())).collect();
        let mut iface = interface();
        let early = handles[2];
        let late = handles[66];
        connect(&mut iface, &mut sockets, early);
        connect(&mut iface, &mut sockets, late);
        let mut candidates = sockets.egress_candidates();

        // The first pass encountered backpressure at the first connected socket.
        assert_eq!(
            sockets
                .egress_items_mut(&mut candidates)
                .next()
                .unwrap()
                .meta
                .handle,
            early
        );
        let ready: Vec<_> = sockets
            .egress_items_mut(&mut candidates)
            .map(|item| item.meta.handle)
            .collect();
        assert_eq!(ready, [early, late]);

        // A fresh stack poll runs after the application has changed a listener.
        let new_peer = handles[34];
        connect(&mut iface, &mut sockets, new_peer);
        let mut candidates = sockets.egress_candidates();
        let ready: Vec<_> = sockets
            .egress_items_mut(&mut candidates)
            .map(|item| item.meta.handle)
            .collect();
        assert_eq!(ready, [early, new_peer, late]);
    }

    #[test]
    fn larger_socket_sets_keep_the_ordered_fallback() {
        let mut slots = [const { SocketStorage::EMPTY }; 130];
        let mut sockets = SocketSet::new(&mut slots[..]);
        let handles: Vec<_> = (0..130).map(|_| sockets.add(tcp_socket())).collect();
        let mut iface = interface();
        let last = handles[129];
        connect(&mut iface, &mut sockets, last);
        let mut candidates = sockets.egress_candidates();
        assert!(matches!(candidates, EgressCandidates::All));
        let ready: Vec<_> = sockets
            .egress_items_mut(&mut candidates)
            .map(|item| item.meta.handle)
            .collect();
        assert_eq!(ready, [last]);
    }
}
