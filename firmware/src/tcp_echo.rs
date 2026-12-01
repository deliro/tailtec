use core::net::Ipv4Addr;

use embassy_futures::{
    join::join,
    select::{Either, select},
};
use embassy_net::{IpAddress, IpListenEndpoint, Stack, dns::DnsQueryType, tcp::TcpSocket};
use embassy_sync::{blocking_mutex::raw::NoopRawMutex, signal::Signal};
use embassy_time::{Duration, Instant, Timer, with_timeout};

use crate::control::{direct::clock, map::LiveMap};

const SOCKET_BYTES: usize = 2048;
const CHUNK_BYTES: usize = 512;
const MAX_TRANSFER_BYTES: usize = 256 * 1024;
const IDLE_TIMEOUT: Duration = Duration::from_secs(20);
const LISTENER_TIMEOUT: Duration = Duration::from_secs(90);
const RESET_BYTES: usize = 8 * 1024;
const RESET_GRACE: Duration = Duration::from_secs(10);
const POLICY_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy)]
enum End<'a> {
    Clean,
    Reset(&'a Signal<NoopRawMutex, ()>),
}

pub struct Echo {
    pub local: Ipv4Addr,
    pub peer: Ipv4Addr,
    pub port: u16,
    pub time: (u64, Instant),
}

impl Echo {
    pub async fn run(
        &self,
        overlay: Stack<'_>,
        outer: Stack<'_>,
        live: &LiveMap,
        recovery: bool,
    ) -> Result<usize, &'static str> {
        if recovery {
            recovery_probe(self, overlay, outer, live).await
        } else {
            self.serve(overlay, live, End::Clean).await
        }
    }

    fn permitted(&self, live: &LiveMap) -> bool {
        let now = clock(self.time.0, self.time.1).unix_secs;
        live.with_snapshot(|map| map.permits_tcp_from(self.peer, self.local, self.port, now))
            .unwrap_or(false)
    }

    async fn serve(
        &self,
        overlay: Stack<'_>,
        live: &LiveMap,
        end: End<'_>,
    ) -> Result<usize, &'static str> {
        if !self.permitted(live) {
            return Err("TCP policy");
        }
        let mut rx = [0; SOCKET_BYTES];
        let mut tx = [0; SOCKET_BYTES];
        let mut socket = TcpSocket::new(overlay, &mut rx, &mut tx);
        socket.set_timeout(Some(IDLE_TIMEOUT));
        socket.set_nagle_enabled(false);

        let revoked = async {
            loop {
                Timer::after(POLICY_INTERVAL).await;
                if !self.permitted(live) {
                    return Err("TCP policy");
                }
            }
        };
        let result = with_timeout(
            LISTENER_TIMEOUT,
            select(revoked, self.exchange(&mut socket, end)),
        )
        .await
        .map_or(Err("TCP timeout"), |either| match either {
            Either::First(result) | Either::Second(result) => result,
        });
        if result.is_err() {
            socket.abort();
            let _ = with_timeout(Duration::from_secs(1), socket.flush()).await;
        }
        result
    }

    async fn exchange(
        &self,
        socket: &mut TcpSocket<'_>,
        end: End<'_>,
    ) -> Result<usize, &'static str> {
        let endpoint = IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(self.local)),
            port: self.port,
        };
        esp_println::println!("TAILTEC TCP LISTEN {} {}", self.local, self.port);
        socket.accept(endpoint).await.map_err(|_| "TCP listen")?;
        if socket.remote_endpoint().map(|remote| remote.addr) != Some(IpAddress::Ipv4(self.peer)) {
            return Err("TCP peer");
        }

        let mut chunk = [0; CHUNK_BYTES];
        let mut total = 0usize;
        let mut reset_before = None;
        loop {
            let count = match socket.read(&mut chunk).await {
                Ok(count) => count,
                Err(_)
                    if total == RESET_BYTES
                        && reset_before.is_some_and(|deadline| Instant::now() < deadline) =>
                {
                    return Ok(total);
                }
                Err(_) => return Err("TCP read"),
            };
            if count == 0 {
                break;
            }
            if total == 0
                && let End::Reset(activity) = end
            {
                activity.signal(());
            }
            total = total
                .checked_add(count)
                .filter(|&total| total <= MAX_TRANSFER_BYTES)
                .ok_or("TCP limit")?;
            let mut reply = chunk.get(..count).ok_or("TCP read")?;
            while !reply.is_empty() {
                let written = socket.write(reply).await.map_err(|_| "TCP write")?;
                if written == 0 {
                    return Err("TCP write");
                }
                reply = reply.get(written..).ok_or("TCP write")?;
            }
            if matches!(end, End::Reset(_)) && total == RESET_BYTES {
                reset_before = Instant::now().checked_add(RESET_GRACE);
            }
        }
        if matches!(end, End::Reset(_)) {
            return Err("TCP reset expected");
        }
        if total == 0 {
            return Err("TCP empty");
        }
        socket.close();
        socket.flush().await.map_err(|_| "TCP close")?;
        Ok(total)
    }
}

async fn recovery_probe(
    echo: &Echo,
    overlay: Stack<'_>,
    outer: Stack<'_>,
    live: &LiveMap,
) -> Result<usize, &'static str> {
    let activity = Signal::<NoopRawMutex, ()>::new();
    let dns = with_timeout(Duration::from_secs(40), async {
        activity.wait().await;
        let addresses = outer
            .dns_query(crate::http::HOST, DnsQueryType::A)
            .await
            .map_err(|_| "TCP STA DNS")?;
        if addresses.is_empty() {
            return Err("TCP STA DNS");
        }
        esp_println::println!("TAILTEC TCP STA DNS OK");
        Ok(())
    });
    let server = async {
        let count = echo.serve(overlay, live, End::Reset(&activity)).await?;
        esp_println::println!("TAILTEC TCP RESET bytes={}", count);
        echo.serve(overlay, live, End::Clean).await
    };
    let (echoed, resolved) = join(server, dns).await;
    let echoed = echoed?;
    resolved.map_err(|_| "TCP STA DNS")??;
    Ok(echoed)
}
