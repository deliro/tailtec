use core::ops::Range;

use embedded_io_async::{Error as _, ErrorKind, ErrorType, Read, ReadExactError, Write};
use tailtec_core::ts2021::{
    HEADER_LEN, MAX_RECORD_LEN, MAX_RECORD_PLAINTEXT, Transport, record_len,
};

use super::{MAX_HTTP_RESPONSE, write_http};

pub(super) const UPGRADE: &str = "tailscale-control-protocol";

const TX_PLAINTEXT: usize = 1024;
pub(super) const TX_FRAME: usize = TX_PLAINTEXT + MAX_RECORD_LEN - MAX_RECORD_PLAINTEXT;
pub(super) const RX_BYTES: usize = if MAX_HTTP_RESPONSE > MAX_RECORD_LEN {
    MAX_HTTP_RESPONSE
} else {
    MAX_RECORD_LEN
};
const EARLY_HEADER_LEN: usize = 9;
// Tailscale v1.106.1 control/ts2021/conn.go.
const MAX_EARLY_PAYLOAD: u32 = 10 << 20;

pub(super) struct Incoming<'a> {
    bytes: &'a mut [u8],
    pending: Range<usize>,
}

impl<'a> Incoming<'a> {
    pub(super) const fn new(bytes: &'a mut [u8]) -> Self {
        Self {
            bytes,
            pending: 0..0,
        }
    }

    pub(super) async fn read_upgrade(
        &mut self,
        connection: &mut impl Read,
    ) -> Result<(), &'static str> {
        loop {
            let remaining = self
                .bytes
                .get_mut(self.pending.end..MAX_HTTP_RESPONSE)
                .filter(|remaining| !remaining.is_empty())
                .ok_or("HTTP response limit")?;
            let read = connection.read(remaining).await.map_err(|_| "HTTP read")?;
            if read == 0 {
                return Err("HTTP truncated");
            }
            self.pending.end = self
                .pending
                .end
                .checked_add(read)
                .ok_or("HTTP response limit")?;
            let bytes = self
                .bytes
                .get(self.pending.clone())
                .ok_or("HTTP response limit")?;
            if let Some(start) = parse_upgrade(bytes)? {
                self.pending.start = start;
                return Ok(());
            }
        }
    }

    async fn ensure(&mut self, connection: &mut impl Read, size: usize) -> Result<(), ErrorKind> {
        if self.pending.len() >= size {
            return Ok(());
        }
        // Retain the overread from Upgrade or the previous encrypted frame.
        // No decrypted payload remains when the next frame is requested.
        let pending_len = self.pending.len();
        self.bytes.copy_within(self.pending.clone(), 0);
        self.pending = 0..pending_len;
        let remaining = self
            .bytes
            .get_mut(pending_len..size)
            .ok_or(ErrorKind::InvalidData)?;
        connection
            .read_exact(remaining)
            .await
            .map_err(|error| match error {
                ReadExactError::Other(error) => error.kind(),
                ReadExactError::UnexpectedEof => ErrorKind::ConnectionAborted,
            })?;
        self.pending.end = size;
        Ok(())
    }

    pub(super) async fn peek(
        &mut self,
        connection: &mut impl Read,
        size: usize,
    ) -> Result<&[u8], ErrorKind> {
        self.ensure(connection, size).await?;
        self.bytes
            .get(self.range(size)?)
            .ok_or(ErrorKind::InvalidData)
    }

    fn range(&self, size: usize) -> Result<Range<usize>, ErrorKind> {
        let end = self
            .pending
            .start
            .checked_add(size)
            .filter(|end| *end <= self.pending.end)
            .ok_or(ErrorKind::InvalidData)?;
        Ok(self.pending.start..end)
    }

    pub(super) fn consume(&mut self, size: usize) -> Result<(), ErrorKind> {
        self.pending.start = self.range(size)?.end;
        Ok(())
    }
}

pub(super) struct Session<'a, T> {
    connection: &'a mut T,
    transport: Transport,
    incoming: Incoming<'a>,
    outgoing: &'a mut [u8],
    plaintext: Range<usize>,
    early_pending: bool,
    prefix: [u8; EARLY_HEADER_LEN],
    prefix_start: usize,
}

impl<'a, T: Read + Write> Session<'a, T> {
    pub(super) const fn new(
        connection: &'a mut T,
        transport: Transport,
        incoming: Incoming<'a>,
        outgoing: &'a mut [u8],
    ) -> Self {
        Self {
            connection,
            transport,
            incoming,
            outgoing,
            plaintext: 0..0,
            early_pending: true,
            prefix: [0; EARLY_HEADER_LEN],
            prefix_start: EARLY_HEADER_LEN,
        }
    }

    async fn read_plain(&mut self, output: &mut [u8]) -> Result<usize, ErrorKind> {
        while self.plaintext.is_empty() {
            let header = self.incoming.peek(self.connection, HEADER_LEN).await?;
            let header = header.try_into().map_err(|_| ErrorKind::InvalidData)?;
            let frame_len = record_len(header).map_err(|_| ErrorKind::InvalidData)?;
            self.incoming.ensure(self.connection, frame_len).await?;
            let frame_range = self.incoming.range(frame_len)?;
            let frame = self
                .incoming
                .bytes
                .get_mut(frame_range.clone())
                .ok_or(ErrorKind::InvalidData)?;
            let plaintext_len = self
                .transport
                .open_record(frame)
                .map_err(|_| ErrorKind::InvalidData)?
                .len();
            let start = frame_range
                .start
                .checked_add(HEADER_LEN)
                .ok_or(ErrorKind::InvalidData)?;
            let end = start
                .checked_add(plaintext_len)
                .ok_or(ErrorKind::InvalidData)?;
            self.plaintext = start..end;
            self.incoming.consume(frame_len)?;
        }

        let count = output.len().min(self.plaintext.len());
        let end = self
            .plaintext
            .start
            .checked_add(count)
            .ok_or(ErrorKind::InvalidData)?;
        output
            .get_mut(..count)
            .ok_or(ErrorKind::InvalidData)?
            .copy_from_slice(
                self.incoming
                    .bytes
                    .get(self.plaintext.start..end)
                    .ok_or(ErrorKind::InvalidData)?,
            );
        self.plaintext.start = end;
        Ok(count)
    }

    async fn read_early_header(&mut self) -> Result<(), ErrorKind> {
        let mut header = [0; EARLY_HEADER_LEN];
        let mut remaining = header.as_mut_slice();
        while !remaining.is_empty() {
            let count = self.read_plain(remaining).await?;
            remaining = remaining.get_mut(count..).ok_or(ErrorKind::InvalidData)?;
        }

        if let [0xff, 0xff, 0xff, b'T', b'S', size @ ..] = header {
            let len = u32::from_be_bytes(size);
            if len > MAX_EARLY_PAYLOAD {
                return Err(ErrorKind::InvalidData);
            }
            // /machine/register doesn't use the node-key proof challenge.
            // Drain its authenticated payload without allocating its wire length.
            let mut left = usize::try_from(len).map_err(|_| ErrorKind::InvalidData)?;
            let mut discard = [0; 128];
            while left != 0 {
                let count = discard.len().min(left);
                let output = discard.get_mut(..count).ok_or(ErrorKind::InvalidData)?;
                left = left
                    .checked_sub(self.read_plain(output).await?)
                    .ok_or(ErrorKind::InvalidData)?;
            }
        } else {
            self.prefix = header;
            self.prefix_start = 0;
        }

        self.early_pending = false;
        Ok(())
    }
}

impl<T> ErrorType for Session<'_, T> {
    type Error = ErrorKind;
}

impl<T: Read + Write> Read for Session<'_, T> {
    async fn read(&mut self, output: &mut [u8]) -> Result<usize, Self::Error> {
        if output.is_empty() {
            return Ok(0);
        }
        if self.early_pending {
            self.read_early_header().await?;
        }
        let prefix = self
            .prefix
            .get(self.prefix_start..)
            .ok_or(ErrorKind::InvalidData)?;
        if !prefix.is_empty() {
            let count = prefix.len().min(output.len());
            output
                .get_mut(..count)
                .ok_or(ErrorKind::InvalidData)?
                .copy_from_slice(prefix.get(..count).ok_or(ErrorKind::InvalidData)?);
            self.prefix_start = self
                .prefix_start
                .checked_add(count)
                .ok_or(ErrorKind::InvalidData)?;
            return Ok(count);
        }
        self.read_plain(output).await
    }
}

impl<T: Read + Write> Write for Session<'_, T> {
    async fn write(&mut self, plaintext: &[u8]) -> Result<usize, Self::Error> {
        let count = plaintext.len().min(TX_PLAINTEXT);
        if count == 0 {
            return Ok(0);
        }
        let plaintext = plaintext.get(..count).ok_or(ErrorKind::InvalidData)?;
        let size = self
            .transport
            .seal_record(plaintext, self.outgoing)
            .map_err(|_| ErrorKind::InvalidData)?;
        let encrypted = self.outgoing.get(..size).ok_or(ErrorKind::InvalidData)?;
        write_http(self.connection, encrypted)
            .await
            .map_err(|_| ErrorKind::Other)?;
        Ok(count)
    }

    async fn flush(&mut self) -> Result<(), Self::Error> {
        self.connection.flush().await.map_err(|error| error.kind())
    }
}

fn parse_upgrade(bytes: &[u8]) -> Result<Option<usize>, &'static str> {
    let mut headers = [httparse::EMPTY_HEADER; 24];
    let mut response = httparse::Response::new(&mut headers);
    let httparse::Status::Complete(start) = response.parse(bytes).map_err(|_| "HTTP headers")?
    else {
        return Ok(None);
    };
    if response.version != Some(1) || response.code != Some(101) {
        return Err("HTTP status");
    }

    let mut upgrade = false;
    let mut connection_upgrade = false;
    for header in response.headers {
        if header.name.eq_ignore_ascii_case("upgrade") {
            if upgrade || !header.value.eq_ignore_ascii_case(UPGRADE.as_bytes()) {
                return Err("HTTP upgrade");
            }
            upgrade = true;
        } else if header.name.eq_ignore_ascii_case("connection") {
            connection_upgrade |= header
                .value
                .split(|&byte| byte == b',')
                .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"));
        } else if header.name.eq_ignore_ascii_case("content-length")
            || header.name.eq_ignore_ascii_case("transfer-encoding")
        {
            return Err("HTTP headers");
        }
    }
    if !upgrade || !connection_upgrade {
        return Err("HTTP upgrade");
    }
    Ok(Some(start))
}
