use core::{future::poll_fn, pin::pin, task::Poll};

use embassy_sync::{blocking_mutex::raw::NoopRawMutex, zerocopy_channel};
use embassy_time::{Duration, Instant, with_timeout};
use embedded_io_async::{ErrorKind, ErrorType, Write};
use tailtec_core::{
    derp::{HEADER_BYTES, Kind},
    netmap::PublicKey,
};

use super::{FRAME_PAYLOAD_BYTES, write_http};
use crate::control::{direct::clock, map::LiveMap};

const WRITE_DEADLINE: Duration = Duration::from_secs(5);
const FRAME_BYTES: usize = HEADER_BYTES.saturating_add(FRAME_PAYLOAD_BYTES);

pub struct Frame {
    data: [u8; FRAME_BYTES],
    len: usize,
    map_revision: u32,
    #[cfg(not(feature = "headless-xiao"))]
    ip_len: usize,
}

impl Frame {
    pub const fn new() -> Self {
        Self {
            data: [0; FRAME_BYTES],
            len: 0,
            map_revision: 0,
            #[cfg(not(feature = "headless-xiao"))]
            ip_len: 0,
        }
    }
}

pub type Sender<'a> = zerocopy_channel::Sender<'a, NoopRawMutex, Frame>;
pub type Receiver<'a> = zerocopy_channel::Receiver<'a, NoopRawMutex, Frame>;

pub struct Writer<'a> {
    frames: Sender<'a>,
    live: &'a LiveMap,
}

impl<'a> Writer<'a> {
    pub const fn new(frames: Sender<'a>, live: &'a LiveMap) -> Self {
        Self { frames, live }
    }

    pub fn is_full(&self) -> bool {
        self.frames.is_full()
    }

    pub async fn wait_slot(&mut self) {
        let _ = self.frames.send().await;
    }

    #[cfg(not(feature = "headless-xiao"))]
    pub fn note_traffic(&mut self, size: usize) {
        if let Some(frame) = self.frames.try_send() {
            frame.ip_len = size;
        }
    }

    pub fn discard_unfinished(&mut self) {
        if let Some(frame) = self.frames.try_send() {
            frame.len = 0;
            #[cfg(not(feature = "headless-xiao"))]
            {
                frame.ip_len = 0;
            }
        }
    }
}

impl ErrorType for Writer<'_> {
    type Error = ErrorKind;
}

impl Write for Writer<'_> {
    async fn write(&mut self, input: &[u8]) -> Result<usize, Self::Error> {
        let revision = self.live.revision().ok_or(ErrorKind::NotConnected)?;
        let frame = self.frames.try_send().ok_or(ErrorKind::Other)?;
        let end = frame
            .len
            .checked_add(input.len())
            .ok_or(ErrorKind::InvalidData)?;
        let scratch = frame
            .data
            .get_mut(frame.len..end)
            .ok_or(ErrorKind::InvalidData)?;
        scratch.copy_from_slice(input);
        frame.len = end;
        frame.map_revision = revision;
        Ok(input.len())
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.frames.send_done();
        Ok(())
    }
}

pub async fn serve(
    mut tls: impl Write,
    mut frames: Receiver<'_>,
    live: &LiveMap,
    time: (u64, Instant),
) -> Result<(), &'static str> {
    loop {
        let frame = frames.receive().await;
        let revision = frame.map_revision;
        let data = frame.data.get(..frame.len).ok_or("DERP queued frame")?;
        let recipient = recipient(data)?;
        let authorized = || {
            live.revision() == Some(revision)
                && live.with_snapshot(|map| {
                    let now = live.clock(time, clock).unix_secs;
                    map.local_ipv4(now).is_some()
                        && recipient.is_none_or(|key| map.current_peer(key, now).is_some())
                }) == Some(true)
        };
        if authorized() {
            let mut write = pin!(write_one(&mut tls, data));
            let verify = poll_fn(|cx| {
                if authorized() {
                    write.as_mut().poll(cx)
                } else {
                    // The write may have published part of a frame. Close TLS.
                    Poll::Ready(Err("DERP queued authorization changed"))
                }
            });
            with_timeout(WRITE_DEADLINE, verify)
                .await
                .map_err(|_| "DERP queued write timeout")??;
            #[cfg(not(feature = "headless-xiao"))]
            crate::traffic::COUNTERS.sent(frame.ip_len);
        }
        frame.len = 0;
        #[cfg(not(feature = "headless-xiao"))]
        {
            frame.ip_len = 0;
        }
        frames.receive_done();
    }
}

fn recipient(frame: &[u8]) -> Result<Option<&PublicKey>, &'static str> {
    let [kind, _, _, _, _, body @ ..] = frame else {
        return Err("DERP queued frame");
    };
    let kind = Kind::from_byte(*kind);
    if kind == Kind::SendPacket {
        body.first_chunk().map(Some).ok_or("DERP queued recipient")
    } else if kind == Kind::Pong {
        Ok(None)
    } else {
        Err("DERP queued frame kind")
    }
}

async fn write_one(tls: &mut impl Write, data: &[u8]) -> Result<(), &'static str> {
    write_http(tls, data).await?;
    tls.flush().await.map_err(|_| "DERP flush")
}
