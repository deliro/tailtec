use super::{
    Duration, Either, Instant, OVERLAY, PIPELINED_BYTES, PROXY_PORT, Stack, TcpSocket, Timer,
    client, join, read_exact, select, socks5, target, with_timeout, write_all,
};

pub async fn verify(config: socks5::Config<'_>, sender: Stack<'_>, receiver: Stack<'_>) {
    let mut arena = vec![0; socks5::SHARED_ARENA_BYTES];
    let proxy = socks5::serve_autonomous(config, &mut arena, true, None);
    let scenario = async {
        let activity = config.activity.unwrap();
        for greeting in [&[5, 1, 0][..], &[5, 1][..], &[][..]] {
            // Eight stalled connections fill the preparation pool on the old path.
            let mut buffers = [([0; 32], [0; 32]); 8];
            let mut idle = buffers
                .each_mut()
                .map(|(rx, tx)| TcpSocket::new(sender, rx, tx));
            for socket in &mut idle {
                socket.set_nagle_enabled(false);
                socket.connect((OVERLAY, PROXY_PORT)).await.unwrap();
                write_all(socket, greeting).await;
                if greeting.len() == 3 {
                    let mut method = [0; 2];
                    read_exact(socket, &mut method).await;
                    assert_eq!(method, [5, 0]);
                }
            }
            Timer::after_millis(100).await;
            let payload = [9; PIPELINED_BYTES];
            let response = [3; 7];
            let progressed = with_timeout(
                Duration::from_millis(500),
                join(
                    client(sender, &payload, &response),
                    target(receiver, &payload, &response),
                ),
            )
            .await;
            assert!(
                progressed.is_ok(),
                "a new CONNECT stalled behind greetings {greeting:?}"
            );
            assert!(idle.iter().all(TcpSocket::may_send));
            for socket in &mut idle {
                socket.abort();
                socket.flush().await.unwrap();
            }
            with_timeout(Duration::from_secs(1), async {
                while activity.has_clients() {
                    Timer::after_millis(1).await;
                }
            })
            .await
            .unwrap();
        }
        verify_shared_deadline(sender).await;
        let payload = [4; PIPELINED_BYTES];
        let response = [6; 7];
        with_timeout(
            Duration::from_millis(500),
            join(
                client(sender, &payload, &response),
                target(receiver, &payload, &response),
            ),
        )
        .await
        .unwrap();
    };
    assert!(matches!(
        Box::pin(select(proxy, scenario)).await,
        Either::Second(())
    ));
}

async fn verify_shared_deadline(sender: Stack<'_>) {
    let mut rx = [0; 32];
    let mut tx = [0; 32];
    let mut socket = TcpSocket::new(sender, &mut rx, &mut tx);
    socket.set_nagle_enabled(false);
    socket.connect((OVERLAY, PROXY_PORT)).await.unwrap();
    let accepted = Instant::now();
    write_all(&mut socket, &[5, 1]).await;
    Timer::after_secs(6).await;
    write_all(&mut socket, &[0]).await;
    let mut method = [0; 2];
    read_exact(&mut socket, &mut method).await;
    assert_eq!(method, [5, 0]);
    let disconnected = with_timeout(Duration::from_secs(7), socket.read(&mut [0])).await;
    assert!(disconnected.is_ok_and(|read| matches!(read, Ok(0) | Err(_))));
    assert!(accepted.elapsed() >= Duration::from_millis(11_900));
}
