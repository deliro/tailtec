use super::{
    Cell, Duration, Either, SPLICE_ATTACHMENTS, Stack, TARGET_PORT, TcpSocket, Timer,
    connect_client, join, join3, pending, read_exact, select, serve_borrowed, socks5, with_timeout,
    write_all,
};

const CLIENT_HELLO: &[u8] = &[
    0x16, 0x03, 0x01, 0x00, 0x2d, 0x01, 0x00, 0x00, 0x29, 0x03, 0x03, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x02, 0x00, 0x2f,
    0x01, 0x00,
];
const ANSWER: &[u8; 16] = b"origin response!";

#[derive(Clone, Copy)]
enum Arrival {
    WithConnect,
    AfterReply,
}

#[derive(Clone, Copy)]
enum Ending {
    Finished,
    Reset,
}

async fn client(sender: Stack<'_>, arrival: Arrival, ending: Ending) {
    let mut rx = [0; 2048];
    let mut tx = [0; 2048];
    let mut socket = TcpSocket::new(sender, &mut rx, &mut tx);
    socket.set_nagle_enabled(false);
    match arrival {
        Arrival::WithConnect => connect_client(&mut socket, CLIENT_HELLO).await,
        Arrival::AfterReply => {
            connect_client(&mut socket, &[]).await;
            write_all(&mut socket, CLIENT_HELLO).await;
        }
    }
    if matches!(ending, Ending::Reset) {
        assert!(socket.read(&mut [0]).await.is_err());
        return;
    }
    let mut answer = [0; ANSWER.len()];
    read_exact(&mut socket, &mut answer).await;
    assert_eq!(&answer, ANSWER);
    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    socket.close();
    socket.flush().await.unwrap();
}

async fn origin(receiver: Stack<'_>, previous: usize, ending: Ending) {
    let mut rx = [0; 2048];
    let mut tx = [0; 2048];
    let mut socket = TcpSocket::new(receiver, &mut rx, &mut tx);
    socket.accept(TARGET_PORT).await.unwrap();
    let mut hello = [0; CLIENT_HELLO.len()];
    with_timeout(
        Duration::from_millis(250),
        read_exact(&mut socket, &mut hello),
    )
    .await
    .unwrap();
    assert_eq!(hello, CLIENT_HELLO);
    assert_eq!(SPLICE_ATTACHMENTS.get(), previous);

    // An application can send immediately and still use splicing for a
    // later response after its already forwarded request drains.
    with_timeout(Duration::from_secs(1), async {
        while SPLICE_ATTACHMENTS.get() == previous {
            Timer::after_millis(1).await;
        }
    })
    .await
    .unwrap();
    if matches!(ending, Ending::Reset) {
        socket.abort();
        socket.flush().await.unwrap();
        return;
    }
    write_all(&mut socket, ANSWER).await;
    socket.close();
    assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
    socket.flush().await.unwrap();
}

async fn keep_preconnect(sender: Stack<'_>, receiver: Stack<'_>, ready: &Cell<bool>) {
    let mut client_rx = [0; 2048];
    let mut client_tx = [0; 2048];
    let mut origin_rx = [0; 2048];
    let mut origin_tx = [0; 2048];
    let mut idle_client = TcpSocket::new(sender, &mut client_rx, &mut client_tx);
    let mut idle_origin = TcpSocket::new(receiver, &mut origin_rx, &mut origin_tx);
    let ((), accepted) = join(
        connect_client(&mut idle_client, &[]),
        idle_origin.accept(TARGET_PORT),
    )
    .await;
    accepted.unwrap();
    Timer::after_millis(150).await;
    ready.set(true);
    pending::<()>().await;
}

pub async fn verify(config: socks5::Config<'_>, sender: Stack<'_>, receiver: Stack<'_>) {
    let previous = SPLICE_ATTACHMENTS.get();
    let ready = Cell::new(false);
    let idle = join(
        serve_borrowed(config),
        keep_preconnect(sender, receiver, &ready),
    );
    let transfers = async {
        super::wait_for(&ready).await;
        assert_eq!(SPLICE_ATTACHMENTS.get(), previous);
        Box::pin(verify_transfers(config, sender, receiver)).await;
    };
    assert!(matches!(
        Box::pin(select(idle, transfers)).await,
        Either::Second(())
    ));
}

async fn verify_transfers(config: socks5::Config<'_>, sender: Stack<'_>, receiver: Stack<'_>) {
    for (arrival, ending) in [
        (Arrival::WithConnect, Ending::Finished),
        (Arrival::AfterReply, Ending::Finished),
        (Arrival::AfterReply, Ending::Reset),
    ] {
        let previous = SPLICE_ATTACHMENTS.get();
        let (outcome, (), ()) = Box::pin(join3(
            serve_borrowed(config),
            client(sender, arrival, ending),
            origin(receiver, previous, ending),
        ))
        .await;
        assert_eq!(SPLICE_ATTACHMENTS.get(), previous.saturating_add(1));
        match ending {
            Ending::Finished => assert!(matches!(
                outcome.unwrap(),
                socks5::Outcome::Relayed(stats)
                    if stats.uploaded == CLIENT_HELLO.len() as u64
                        && stats.downloaded == ANSWER.len() as u64
            )),
            Ending::Reset => assert_eq!(outcome.unwrap_err(), "SOCKS relay read"),
        }
    }
}
