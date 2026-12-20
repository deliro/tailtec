use core::{
    cell::Cell,
    future::{pending, poll_fn},
    pin::pin,
};

use embassy_futures::select::{
    Either, Either3, Either4, Either5, select, select3, select4, select5,
};
use embassy_net::tcp::{Error as TcpError, TcpReader, TcpWriter};
use embassy_sync::{
    blocking_mutex::raw::NoopRawMutex, mutex::Mutex, signal::Signal, zerocopy_channel,
};
use embassy_time::{Duration, Instant, Timer};
use embedded_io_async::{ErrorType, Read, Write};
#[cfg(not(feature = "xiao-route-scratch"))]
use tailtec_core::wireguard::MAX_DATAGRAM_BYTES;
use tailtec_core::{
    derp::{Header, Kind, Received},
    disco::is_discovery,
    virtual_ip::{TransmitPacket, TunnelPort},
    wireguard::{EntropySource, Error, Ingress, PollOutput},
};

#[cfg(feature = "xiao-tcp-stage-diagnostics")]
use crate::tcp_diagnostics::{Stage, record};
use crate::{control::direct::Standby, network_status::Path, traffic};
#[cfg(feature = "xiao-tcp-stage-diagnostics")]
use tailtec_core::wireguard::is_handshake_datagram;

use super::{
    Admission, FRAME_PAYLOAD_BYTES, HardwareEntropy, PROBE_TIMEOUT, RelayProbe, STANDBY_RECONNECT,
    is_service_payload, queued_tx, read_header, read_payload,
    relay_loss::{self, Direct, Recovery, Use},
    tunnel, write_frame,
};

#[derive(Clone, Copy)]
pub(super) struct SplitIo<'a, 's> {
    reader: &'a Mutex<NoopRawMutex, TcpReader<'s>>,
    writer: &'a Mutex<NoopRawMutex, TcpWriter<'s>>,
}

impl<'a, 's> SplitIo<'a, 's> {
    pub(super) const fn new(
        reader: &'a Mutex<NoopRawMutex, TcpReader<'s>>,
        writer: &'a Mutex<NoopRawMutex, TcpWriter<'s>>,
    ) -> Self {
        Self { reader, writer }
    }
}

impl ErrorType for SplitIo<'_, '_> {
    type Error = TcpError;
}

impl Read for SplitIo<'_, '_> {
    async fn read(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        self.reader.lock().await.read(output).await
    }
}

impl Write for SplitIo<'_, '_> {
    async fn write(&mut self, input: &[u8]) -> Result<usize, Self::Error> {
        self.writer.lock().await.write(input).await
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.writer.lock().await.flush().await
    }
}

pub(super) struct Frame {
    header: Option<Header>,
    pub(super) body: [u8; FRAME_PAYLOAD_BYTES],
}

impl Frame {
    pub(super) const fn new() -> Self {
        Self {
            header: None,
            body: [0; FRAME_PAYLOAD_BYTES],
        }
    }
}

const TICK: Duration = Duration::from_millis(100);

type Sender<'a> = zerocopy_channel::Sender<'a, NoopRawMutex, Frame>;
type Receiver<'a> = zerocopy_channel::Receiver<'a, NoopRawMutex, Frame>;

async fn read_frames(mut reader: impl Read, mut frames: Sender<'_>) -> Result<(), &'static str> {
    // The read side is independently polled until this TLS connection closes.
    // Selecting against its read future would consume partial TLS/frame bytes.
    loop {
        let frame = frames.send().await;
        let header = read_header(&mut reader).await?;
        if read_payload(&mut reader, header, &mut frame.body)
            .await?
            .is_some()
        {
            frame.header = Some(header);
            frames.send_done();
        }
    }
}

async fn admitted_frame<'a>(
    frames: &'a mut Receiver<'_>,
    packets: &TunnelPort<'_>,
) -> &'a mut Frame {
    packets.wait_receive_ready().await;
    frames.receive().await
}

struct RelayFault {
    error: Cell<Option<&'static str>>,
    stop: Signal<NoopRawMutex, ()>,
}

impl RelayFault {
    const fn new() -> Self {
        Self {
            error: Cell::new(None),
            stop: Signal::new(),
        }
    }

    async fn yield_if_failed(&self) {
        if self.error.get().is_some() {
            // The outer relay future returns and releases the failed socket.
            pending::<()>().await;
        }
    }

    fn record(&self, reason: &'static str) {
        if self.error.get().is_none() {
            self.error.set(Some(reason));
            self.stop.signal(());
            esp_println::println!("TAILTEC DERP TRANSPORT DOWN {}", reason);
        }
    }
}

async fn drive_relay(
    reader: impl Read,
    writer: impl Write,
    inbound: Sender<'_>,
    outbound: queued_tx::Receiver<'_>,
    live: &crate::control::map::LiveMap,
    time: (u64, Instant),
    fault: &RelayFault,
) -> &'static str {
    let reason = match select3(
        read_frames(reader, inbound),
        queued_tx::serve(writer, outbound, live, time),
        fault.stop.wait(),
    )
    .await
    {
        Either3::First(result) | Either3::Second(result) => {
            result.err().unwrap_or("DERP I/O ended")
        }
        Either3::Third(()) => "DERP I/O halted",
    };
    // The reader and writer futures have both been discarded. A partially
    // written TLS record is never resumed or retried.
    fault.record(reason);
    reason
}

pub enum TcpExit {
    Complete,
    RelayLost,
}

struct RelayGate<'a, 'queue> {
    writer: &'a mut queued_tx::Writer<'queue>,
    direct: Direct,
    fault: &'a RelayFault,
}

impl RelayGate<'_, '_> {
    fn can_queue(&self) -> bool {
        self.fault.error.get().is_none() && !self.writer.is_full()
    }
}

enum Event<'transmit, 'receive> {
    Udp,
    Outgoing(TransmitPacket<'transmit>),
    Finish,
    Relay(&'receive mut Frame),
    Tick,
}

#[derive(Clone, Copy)]
enum Priority {
    Udp,
    Normal,
}

async fn next_event<'transmit, 'receive>(
    packets: &'transmit TunnelPort<'_>,
    frames: &'receive mut Receiver<'_>,
    config: tunnel::Config<'_>,
    udp: Option<&Standby<'_>>,
    priority: Priority,
    gate: RelayGate<'_, '_>,
) -> Event<'transmit, 'receive> {
    let incoming_udp = async {
        if let Some(udp) = udp {
            packets.wait_receive_ready().await;
            udp.wait_receive().await;
        } else {
            pending::<()>().await;
        }
    };
    let relay_ready = gate.can_queue();
    let direct_ready = matches!(gate.direct, Direct::Confirmed);
    let outgoing = async {
        if direct_ready || relay_ready {
            packets.transmit().await
        } else {
            pending().await
        }
    };
    let finish = async {
        if gate.fault.error.get().is_some() || relay_ready {
            config.finish.wait().await;
        } else {
            pending::<()>().await;
        }
    };
    let relay = async {
        if relay_ready {
            admitted_frame(frames, packets).await
        } else {
            pending().await
        }
    };
    let timer = async {
        if gate.fault.error.get().is_none() && !relay_ready {
            let _ = select(gate.writer.wait_slot(), Timer::after(TICK)).await;
        } else {
            Timer::after(TICK).await;
        }
    };
    // Alternate first poll on UDP ingress so busy egress cannot suppress
    // discovery responses, while keeping the normal relay and shutdown priority.
    match priority {
        Priority::Udp => match select5(incoming_udp, outgoing, finish, relay, timer).await {
            Either5::First(()) => Event::Udp,
            Either5::Second(packet) => Event::Outgoing(packet),
            Either5::Third(()) => Event::Finish,
            Either5::Fourth(frame) => Event::Relay(frame),
            Either5::Fifth(()) => Event::Tick,
        },
        Priority::Normal => match select5(outgoing, finish, relay, incoming_udp, timer).await {
            Either5::First(packet) => Event::Outgoing(packet),
            Either5::Second(()) => Event::Finish,
            Either5::Third(frame) => Event::Relay(frame),
            Either5::Fourth(()) => Event::Udp,
            Either5::Fifth(()) => Event::Tick,
        },
    }
}

enum DirectEvent<'a> {
    Incoming,
    Outgoing(TransmitPacket<'a>),
    Finish,
    Tick,
}

async fn direct_event<'a>(
    packets: &'a TunnelPort<'_>,
    udp: &Standby<'_>,
    config: tunnel::Config<'_>,
    next_tick: Instant,
    priority: Priority,
) -> DirectEvent<'a> {
    let incoming = async {
        packets.wait_receive_ready().await;
        udp.wait_receive().await;
    };
    let outgoing = packets.transmit();
    let finish = config.finish.wait();
    let timer = Timer::at(next_tick);
    match priority {
        Priority::Udp => match select4(incoming, outgoing, finish, timer).await {
            Either4::First(()) => DirectEvent::Incoming,
            Either4::Second(packet) => DirectEvent::Outgoing(packet),
            Either4::Third(()) => DirectEvent::Finish,
            Either4::Fourth(()) => DirectEvent::Tick,
        },
        Priority::Normal => match select4(outgoing, finish, incoming, timer).await {
            Either4::First(packet) => DirectEvent::Outgoing(packet),
            Either4::Second(()) => DirectEvent::Finish,
            Either4::Third(()) => DirectEvent::Incoming,
            Either4::Fourth(()) => DirectEvent::Tick,
        },
    }
}

impl RelayProbe<'_> {
    pub(super) async fn serve_tcp(
        &mut self,
        reader: impl Read,
        writer: impl Write,
        frame: &mut Frame,
        config: tunnel::Config<'_>,
        packets: &mut TunnelPort<'_>,
        udp: Option<&mut Standby<'_>>,
    ) -> Result<TcpExit, &'static str> {
        let mut frames = zerocopy_channel::Channel::new(core::slice::from_mut(frame));
        let (sender, receiver) = frames.split();
        let mut tx_record = queued_tx::Frame::new();
        let mut outgoing = zerocopy_channel::Channel::new(core::slice::from_mut(&mut tx_record));
        let (queued, wire) = outgoing.split();
        let mut queue = queued_tx::Writer::new(queued, config.live);
        let fault = RelayFault::new();
        // Keep the forwarding frame off the stack during TLS reads and writes.
        let mut forward =
            pin!(self.forward_tcp(&mut queue, receiver, config, packets, udp, &fault));
        match select(
            drive_relay(
                reader,
                writer,
                sender,
                wire,
                config.live,
                config.time,
                &fault,
            ),
            poll_fn(|cx| super::poll_phase(forward.as_mut(), cx)),
        )
        .await
        {
            Either::First(reason) if config.activity.is_none() => Err(reason),
            Either::First(_) => Ok(TcpExit::RelayLost),
            Either::Second(result) => result.map(|()| TcpExit::Complete),
        }
    }

    async fn forward_tcp(
        &mut self,
        writer: &mut queued_tx::Writer<'_>,
        mut frames: Receiver<'_>,
        config: tunnel::Config<'_>,
        packets: &mut TunnelPort<'_>,
        mut udp: Option<&mut Standby<'_>>,
        fault: &RelayFault,
    ) -> Result<(), &'static str> {
        let began = Instant::now();
        let mut last_tick = began;
        #[cfg(feature = "xiao-route-scratch")]
        let mut wire = tunnel::allocate_scratch()?;
        let (transaction, mut ready) = self.prepare_forward(writer, config).await?;
        #[cfg(not(feature = "xiao-route-scratch"))]
        let mut wire = [0; MAX_DATAGRAM_BYTES];
        let mut priority = Priority::Udp;
        loop {
            config.check(self.peer)?;
            fault.yield_if_failed().await;
            let direct = self.direct_status(config, udp.as_deref());
            if last_tick.elapsed() >= TICK {
                if let Some(udp) = udp.as_deref_mut() {
                    udp.probe(config, self.peer, &self.disco, &self.local_node_key);
                }
                self.tcp_timer(writer, &mut wire, config, udp.as_deref(), fault)
                    .await?;
                if !ready && began.elapsed() >= PROBE_TIMEOUT {
                    return Err("DERP discovery timeout");
                }
                last_tick = Instant::now();
            }
            let frame = match next_event(
                packets,
                &mut frames,
                config,
                udp.as_deref(),
                priority,
                RelayGate {
                    writer,
                    direct,
                    fault,
                },
            )
            .await
            {
                Event::Outgoing(queued) => {
                    priority = Priority::Udp;
                    if ready {
                        self.send_queued(
                            writer,
                            config,
                            udp.as_deref(),
                            queued,
                            (&mut wire, fault),
                        )
                        .await?;
                    }
                    continue;
                }
                // The transmit queue takes precedence over a successful service shutdown.
                Event::Finish => return Ok(()),
                Event::Relay(frame) => {
                    priority = Priority::Udp;
                    Some(frame)
                }
                Event::Udp => None,
                Event::Tick => continue,
            };

            let Some(frame) = frame else {
                priority = Priority::Normal;
                if let Some(udp) = udp.as_deref_mut() {
                    udp.receive(config, self.peer, &self.disco, packets, &mut wire)
                        .await?;
                }
                continue;
            };

            let old_peer = self.peer.peer_ip();
            let verified = self
                .handle_queued_frame(
                    writer,
                    config,
                    packets,
                    frame,
                    transaction,
                    (&mut wire, fault),
                )
                .await;
            if old_peer != self.peer.peer_ip()
                && let Some(udp) = udp.as_deref_mut()
            {
                udp.peer_changed();
            }
            if verified && !ready {
                ready = true;
                esp_println::println!("TAILTEC TCP TUNNEL DERP");
                config.ready.signal(());
            }
            frames.receive_done();
        }
    }

    async fn prepare_forward(
        &mut self,
        writer: &mut queued_tx::Writer<'_>,
        config: tunnel::Config<'_>,
    ) -> Result<([u8; 12], bool), &'static str> {
        let mut transaction = [0; 12];
        HardwareEntropy
            .fill(&mut transaction)
            .map_err(|_| "entropy")?;
        config.check(self.peer)?;
        let ready = config.activity.is_some();
        if ready {
            esp_println::println!("TAILTEC TCP TUNNEL DERP");
            config.ready.signal(());
        } else {
            self.announce(writer, transaction).await?;
        }
        Ok((transaction, ready))
    }

    fn direct_status(&self, config: tunnel::Config<'_>, udp: Option<&Standby<'_>>) -> Direct {
        if udp
            .and_then(|udp| udp.endpoint(config, self.peer, &self.disco))
            .is_some()
        {
            Direct::Confirmed
        } else {
            Direct::Unavailable
        }
    }

    pub async fn continue_direct(
        &mut self,
        config: tunnel::Config<'_>,
        packets: &mut TunnelPort<'_>,
        udp: Option<&mut Standby<'_>>,
    ) -> Result<(), &'static str> {
        let (Some(udp), Some(activity)) = (udp, config.activity) else {
            return Err(STANDBY_RECONNECT);
        };
        #[cfg(not(feature = "xiao-route-scratch"))]
        let mut wire = [0; MAX_DATAGRAM_BYTES];
        #[cfg(feature = "xiao-route-scratch")]
        let mut wire = tunnel::allocate_scratch()?;
        let mut next_tick = Instant::now();
        let mut priority = Priority::Udp;
        loop {
            config.check(self.peer)?;
            let usage = if activity.active_or_negotiating() {
                Use::ActiveOrNegotiating
            } else {
                Use::Idle
            };
            if relay_loss::after_disconnect(self.direct_status(config, Some(udp)), usage)
                == Recovery::ReconnectRelay
            {
                return Err(STANDBY_RECONNECT);
            }
            if Instant::now() >= next_tick {
                udp.probe(config, self.peer, &self.disco, &self.local_node_key);
                let result = self.transport_timer(config, &mut wire)?;
                self.send_direct_timer(config, udp, result).await?;
                next_tick = Instant::now().saturating_add(TICK);
            }
            match direct_event(packets, udp, config, next_tick, priority).await {
                DirectEvent::Outgoing(packet) => {
                    priority = Priority::Udp;
                    let data = packet.packet();
                    let encoded = config
                        .encode(self.peer, data, &mut wire)?
                        .map(|encoded| traffic::datagram(&encoded, data.len()));
                    drop(packet);
                    if let Some(datagram) = encoded
                        && udp
                            .send(config, self.peer, &self.disco, datagram.data)
                            .await
                    {
                        if self.route.switch(Path::Direct) {
                            esp_println::println!("TAILTEC TCP TUNNEL DIRECT REACQUIRED");
                        }
                        #[cfg(not(feature = "headless-xiao"))]
                        datagram.sent();
                    }
                    continue;
                }
                DirectEvent::Incoming => {}
                DirectEvent::Finish => return Ok(()),
                DirectEvent::Tick => continue,
            }
            priority = Priority::Normal;
            udp.receive(config, self.peer, &self.disco, packets, &mut wire)
                .await?;
        }
    }

    async fn send_direct_timer(
        &self,
        config: tunnel::Config<'_>,
        udp: &Standby<'_>,
        result: PollOutput<'_>,
    ) -> Result<(), &'static str> {
        match result {
            PollOutput::Send(data, _) => {
                let _ = udp.send(config, self.peer, &self.disco, data).await;
                Ok(())
            }
            PollOutput::HandshakeExpired | PollOutput::SessionsExpired => Err(STANDBY_RECONNECT),
            PollOutput::Idle => Ok(()),
        }
    }

    async fn handle_queued_frame(
        &mut self,
        writer: &mut queued_tx::Writer<'_>,
        config: tunnel::Config<'_>,
        packets: &mut TunnelPort<'_>,
        frame: &mut Frame,
        transaction: [u8; 12],
        io: (&mut [u8], &RelayFault),
    ) -> bool {
        let (wire, fault) = io;
        match self
            .handle_frame(writer, config, packets, frame, transaction, wire)
            .await
        {
            Ok(verified) => verified,
            Err(error) => {
                writer.discard_unfinished();
                fault.record(error);
                false
            }
        }
    }

    async fn handle_frame(
        &mut self,
        writer: &mut impl Write,
        config: tunnel::Config<'_>,
        packets: &mut TunnelPort<'_>,
        frame: &mut Frame,
        transaction: [u8; 12],
        wire: &mut [u8],
    ) -> Result<bool, &'static str> {
        let header = frame.header.take().ok_or("DERP frame header")?;
        let len = usize::try_from(header.payload_bytes()).map_err(|_| "DERP frame length")?;
        let body = frame.body.get(..len).ok_or("DERP frame length")?;
        let message = self
            .session
            .receive(header, body)
            .map_err(|_| "DERP frame")?;
        match message {
            Received::Ping(ping) => {
                write_frame(writer, Kind::Pong, &ping).await?;
                Ok(false)
            }
            Received::Restarting => Err("DERP restarting"),
            Received::PeerGone(peer) if peer == self.peer.key() && config.activity.is_none() => {
                Err("DERP peer gone")
            }
            Received::Packet { sender, data } => {
                #[cfg(feature = "xiao-tcp-stage-diagnostics")]
                if config.activity.is_some() {
                    let ingress = if is_handshake_datagram(data) {
                        Some(Stage::DerpHandshake)
                    } else {
                        is_service_payload(data).then_some(Stage::DerpTransport)
                    };
                    if let Some(stage) = ingress {
                        record(stage);
                        if sender != self.peer.key() {
                            record(Stage::DerpOtherPeer);
                        }
                    }
                }
                let admission = self.select_tcp_peer(config, sender, data, wire)?;
                match admission {
                    Admission::Selected if is_discovery(data) => {
                        self.handle_discovery(writer, data, wire, transaction).await
                    }
                    Admission::Selected => {
                        self.open_tcp_datagram(writer, config, packets, sender, data, wire)
                            .await
                    }
                    Admission::Pong(pong) => {
                        self.send_to(writer, sender, &pong).await?;
                        Ok(false)
                    }
                    Admission::Ignore => Ok(false),
                }
            }
            _ => Ok(false),
        }
    }

    async fn send_queued(
        &mut self,
        writer: &mut queued_tx::Writer<'_>,
        config: tunnel::Config<'_>,
        udp: Option<&Standby<'_>>,
        queued: TransmitPacket<'_>,
        io: (&mut [u8], &RelayFault),
    ) -> Result<(), &'static str> {
        let (wire, fault) = io;
        let packet = queued.packet();
        let encoded = config
            .encode(self.peer, packet, wire)?
            .map(|encoded| traffic::datagram(&encoded, packet.len()));
        drop(queued);
        if let Some(datagram) = encoded {
            self.send_service(writer, config, udp, datagram, fault)
                .await;
        }
        Ok(())
    }

    async fn send_service(
        &mut self,
        writer: &mut queued_tx::Writer<'_>,
        config: tunnel::Config<'_>,
        udp: Option<&Standby<'_>>,
        datagram: traffic::Datagram<&[u8]>,
        fault: &RelayFault,
    ) {
        let data = datagram.data;
        let direct = if let Some(udp) = udp {
            udp.send(config, self.peer, &self.disco, data).await
        } else {
            false
        };
        if direct {
            if self.route.switch(Path::Direct) {
                esp_println::println!("TAILTEC TCP TUNNEL DIRECT REACQUIRED");
            }
            #[cfg(not(feature = "headless-xiao"))]
            datagram.sent();
            return;
        }
        if fault.error.get().is_some() || writer.is_full() {
            // A direct datagram cannot enqueue. Leave recovery to WireGuard/TCP
            // and preserve UDP ingress while the independent relay writer drains.
            return;
        }
        #[cfg(not(feature = "headless-xiao"))]
        writer.note_traffic(datagram.ip_len);
        if let Err(error) = self.send(writer, data).await {
            writer.discard_unfinished();
            fault.record(error);
            return;
        }
        if self.route.switch(Path::Derp) && udp.is_some() {
            esp_println::println!("TAILTEC TCP TUNNEL DERP FALLBACK");
        }
    }

    async fn open_tcp_datagram(
        &mut self,
        writer: &mut impl Write,
        config: tunnel::Config<'_>,
        packets: &mut TunnelPort<'_>,
        sender: &[u8; 32],
        data: &[u8],
        wire: &mut [u8],
    ) -> Result<bool, &'static str> {
        let opened = self.open_datagram(sender, data, wire)?;
        #[cfg(feature = "xiao-tcp-stage-diagnostics")]
        if config.activity.is_some() {
            let stage = match &opened {
                Ok(Ingress::Reply(_)) => Some(Stage::DerpReply),
                Ok(Ingress::HandshakeComplete | Ingress::Keepalive) => Some(Stage::DerpSession),
                Err(Error::Policy) => Some(Stage::DerpPolicy),
                Err(error) if error.unknown_receiver_index() => Some(Stage::DerpUnknownSession),
                Err(_) => Some(Stage::DerpRejected),
                _ => None,
            };
            if let Some(stage) = stage {
                record(stage);
            }
        }
        match opened {
            Ok(Ingress::Data(plaintext)) => {
                config.receive(self.peer, packets, plaintext)?;
                Ok(true)
            }
            Ok(Ingress::Reply(reply)) => {
                self.send(writer, reply).await?;
                Ok(false)
            }
            Ok(Ingress::HandshakeComplete) => Ok(true),
            Err(Error::PeerUnavailable) => Err("DERP peer"),
            Err(error)
                if error.unknown_receiver_index()
                    && is_service_payload(data)
                    && config
                        .activity
                        .is_some_and(|activity| !activity.has_clients()) =>
            {
                let initiation = match self.with_current(|peer, map, now| {
                    peer.start_handshake(map, now, wire, &mut HardwareEntropy)
                })? {
                    Ok(initiation) => initiation,
                    Err(error) if error.kem_workspace_unavailable() => None,
                    Err(_) => return Err("DERP handshake"),
                };
                if let Some(initiation) = initiation {
                    if let Some(activity) = config.activity {
                        activity.packet();
                    }
                    self.send(writer, initiation).await?;
                }
                Ok(false)
            }
            Ok(Ingress::Keepalive | Ingress::Idle) | Err(_) => Ok(false),
        }
    }

    async fn tcp_timer(
        &mut self,
        writer: &mut queued_tx::Writer<'_>,
        wire: &mut [u8],
        config: tunnel::Config<'_>,
        udp: Option<&Standby<'_>>,
        fault: &RelayFault,
    ) -> Result<(), &'static str> {
        let action = self.transport_timer(config, wire)?;
        match action {
            PollOutput::Send(data, _) => {
                self.send_service(writer, config, udp, traffic::Datagram::new(data, 0), fault)
                    .await;
                Ok(())
            }
            PollOutput::HandshakeExpired | PollOutput::SessionsExpired
                if config
                    .activity
                    .is_some_and(|activity| activity.idle_since().is_some()) =>
            {
                Ok(())
            }
            PollOutput::HandshakeExpired | PollOutput::SessionsExpired => Err("DERP expired"),
            PollOutput::Idle => Ok(()),
        }
    }
    fn transport_timer<'output>(
        &mut self,
        config: tunnel::Config<'_>,
        wire: &'output mut [u8],
    ) -> Result<PollOutput<'output>, &'static str> {
        let now = config.live.clock(config.time, super::clock);
        let result = config
            .live
            .with_snapshot(|map| self.peer.poll(map, now, wire, &mut HardwareEntropy))
            .ok_or("TCP tunnel map")?;
        tunnel::timer_output(result).map_err(|_| "WireGuard timer")
    }
}
