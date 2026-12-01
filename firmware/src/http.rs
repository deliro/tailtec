use embassy_net::{IpAddress, Stack, tcp::TcpSocket};
use embassy_time::{Duration, with_timeout};

pub const HOST: &str = "example.com";
const REQUEST: &[u8] = b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
const TCP_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_TIMEOUT: Duration = Duration::from_millis(9750);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(250);

pub enum Error {
    Tcp,
    Http,
}

pub async fn check(stack: Stack<'_>, address: IpAddress) -> Result<(), Error> {
    let mut rx = [0; 1024];
    let mut tx = [0; 256];
    let mut socket = TcpSocket::new(stack, &mut rx, &mut tx);
    with_timeout(TCP_TIMEOUT, socket.connect((address, 80)))
        .await
        .map_err(|_| Error::Tcp)?
        .map_err(|_| Error::Tcp)?;

    let result = if matches!(
        with_timeout(HTTP_TIMEOUT, exchange(&mut socket)).await,
        Ok(Some(()))
    ) {
        socket.close();
        Ok(())
    } else {
        socket.abort();
        Err(Error::Http)
    };
    let _ = with_timeout(CLOSE_TIMEOUT, socket.flush()).await;
    result
}

async fn exchange(socket: &mut TcpSocket<'_>) -> Option<()> {
    let mut request = REQUEST;
    while !request.is_empty() {
        let written = socket.write(request).await.ok()?;
        if written == 0 {
            return None;
        }
        request = request.get(written..)?;
    }

    let mut response = [0; 2048];
    let mut filled = 0_usize;
    loop {
        let remaining = response.get_mut(filled..)?;
        if remaining.is_empty() {
            return None;
        }
        let read = socket.read(remaining).await.ok()?;
        if read == 0 {
            return None;
        }
        let search_start = filled.saturating_sub(3);
        filled = filled.checked_add(read)?;
        if let Some(end) = response
            .get(search_start..filled)?
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
        {
            let end = search_start.checked_add(end)?.checked_add(2)?;
            return valid_head(response.get(..end)?).then_some(());
        }
    }
}

fn valid_head(head: &[u8]) -> bool {
    let mut lines = head.split_inclusive(|&byte| byte == b'\n');
    let Some(status) = lines.next().and_then(|line| line.strip_suffix(b"\r\n")) else {
        return false;
    };
    let Some(status) = status
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| status.strip_prefix(b"HTTP/1.0 "))
    else {
        return false;
    };
    let [b'2', tens, ones, b' ', reason @ ..] = status else {
        return false;
    };

    tens.is_ascii_digit()
        && ones.is_ascii_digit()
        && reason.iter().copied().all(field_value_byte)
        && lines.all(valid_field)
}

fn valid_field(line: &[u8]) -> bool {
    let Some(line) = line.strip_suffix(b"\r\n") else {
        return false;
    };
    let Some(colon) = line.iter().position(|&byte| byte == b':') else {
        return false;
    };
    let Some((name, value)) = line.split_at_checked(colon) else {
        return false;
    };
    !name.is_empty()
        && name
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(byte))
        && value.iter().copied().all(field_value_byte)
}

const fn field_value_byte(byte: u8) -> bool {
    matches!(byte, b'\t' | b' '..=b'~' | 0x80..=0xff)
}
