//! HTTP/2 registration and map requests over an authenticated TS2021 stream.
//!
//! Frame handling follows [RFC 9113](https://www.rfc-editor.org/rfc/rfc9113),
//! with header compression from [RFC 7541](https://www.rfc-editor.org/rfc/rfc7541).

use embedded_io_async::{Read, Write};

use crate::registration::{MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, REGISTER_PATH};

mod hpack;
mod tables;

const MAP_PATH: &str = "/machine/map";
const STREAM: u32 = 1;
const DEFAULT_WINDOW: usize = 65_535;
const MAX_FRAME_SIZE: usize = 16_384;
const MAX_FRAME_COUNT: usize = 128;
const WINDOW_UPDATE_THRESHOLD: usize = MAX_FRAME_SIZE;

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const PRIORITY: u8 = 2;
const RESET: u8 = 3;
const SETTINGS: u8 = 4;
const PUSH_PROMISE: u8 = 5;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;

const ACK: u8 = 0x01;
const END_STREAM: u8 = 0x01;
const END_HEADERS: u8 = 0x04;
const PADDED: u8 = 0x08;
const PRIORITIZED: u8 = 0x20;

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const CLIENT_SETTINGS: [u8; 18] = [
    0, 1, 0, 0, 0, 0, // SETTINGS_HEADER_TABLE_SIZE = 0
    0, 2, 0, 0, 0, 0, // SETTINGS_ENABLE_PUSH = 0
    0, 6, 0, 0, 16, 0, // SETTINGS_MAX_HEADER_LIST_SIZE = 4096
];

/// Errors from the control HTTP/2 transport. Server-controlled text is never
/// included in these values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error<E> {
    Io(E),
    UnexpectedEof,
    WriteZero,
    Protocol,
    Compression,
    Limit,
    Status(u16),
    Reset(u32),
    GoAway(u32),
}

type Result<T, E> = core::result::Result<T, Error<E>>;

impl<E> From<hpack::Error> for Error<E> {
    fn from(error: hpack::Error) -> Self {
        match error {
            hpack::Error::Invalid => Self::Compression,
            hpack::Error::Limit => Self::Limit,
        }
    }
}

/// POST one JSON registration request and receive its HTTP 200 body.
///
/// Use a new TS2021 stream that handles the optional early Noise payload on
/// reads. The caller owns the destination buffer, the exchange deadline and
/// closing the stream after this exchange. Initialize `request_started` to
/// false for a new attempt. It becomes true before the first request frame
/// is sent, so a later failure may have reached the server.
///
/// # Errors
/// Returns an I/O, HTTP/2 or HPACK error for a failed exchange, a limit error
/// for oversized messages, or the numerical HTTP status for a non-200 reply.
pub async fn register<T: Read + Write>(
    io: &mut T,
    authority: &str,
    lb_hint: &str,
    request: &[u8],
    response: &mut [u8],
    request_started: &mut bool,
) -> Result<usize, T::Error> {
    let connection = post(
        io,
        authority,
        REGISTER_PATH,
        lb_hint,
        request,
        request_started,
    )
    .await?;
    read_registration(connection, response).await
}

/// POST the first `request_len` bytes of `buffer`, then reuse it for the HTTP 200 body.
/// See [`register`] for stream ownership and `request_started` semantics.
/// # Errors
/// Returns the same errors as [`register`], or a limit error if the request
/// length exceeds the supplied buffer.
pub async fn register_in_place<T: Read + Write>(
    io: &mut T,
    authority: &str,
    lb_hint: &str,
    buffer: &mut [u8],
    request_len: usize,
    request_started: &mut bool,
) -> Result<usize, T::Error> {
    let request = buffer.get(..request_len).ok_or(Error::Limit)?;
    let connection = post(
        io,
        authority,
        REGISTER_PATH,
        lb_hint,
        request,
        request_started,
    )
    .await?;
    read_registration(connection, buffer).await
}

async fn read_registration<T: Read + Write>(
    connection: Connection<'_, T>,
    response: &mut [u8],
) -> Result<usize, T::Error> {
    let limit = response.len().min(MAX_RESPONSE_BYTES);
    let mut stream = Response::new(connection, Some(limit));
    let mut received = 0usize;
    loop {
        let remaining = response.get_mut(received..).ok_or(Error::Limit)?;
        // An empty buffer must still drain a possible trailer or END_STREAM.
        let mut extra = [0];
        let output = if remaining.is_empty() {
            &mut extra
        } else {
            remaining
        };
        let count = stream.read(output).await?;
        if count == 0 {
            return Ok(received);
        }
        received = received.checked_add(count).ok_or(Error::Limit)?;
    }
}

/// Start POST /machine/map over a new authenticated TS2021 stream.
///
/// # Errors
/// Returns an I/O, HTTP/2 or HPACK error or a limit error for an oversized request.
pub async fn post_map<'a, T: Read + Write>(
    io: &'a mut T,
    authority: &str,
    lb_hint: &str,
    request: &[u8],
    request_started: &mut bool,
) -> Result<MapStream<'a, T>, T::Error> {
    let connection = post(io, authority, MAP_PATH, lb_hint, request, request_started).await?;
    Ok(MapStream(Response::new(connection, None)))
}

/// Submit a local endpoint update and wait for final HTTP 200 headers.
///
/// # Errors
/// Returns transport, protocol or status errors for a rejected update.
pub async fn update_map<T: Read + Write>(
    io: &mut T,
    authority: &str,
    lb_hint: &str,
    request: &[u8],
    request_started: &mut bool,
) -> Result<(), T::Error> {
    let mut stream = post_map(io, authority, lb_hint, request, request_started).await?;
    while stream.0.final_headers.is_none() {
        stream.0.receive_frame().await?;
    }
    Ok(())
}

/// The HTTP body of one map stream. Map message framing is handled by the caller.
pub struct MapStream<'a, T>(Response<'a, T>);

impl<T: Read + Write> MapStream<'_, T> {
    /// Read the next HTTP body bytes into a nonempty buffer. A zero result
    /// indicates HTTP `END_STREAM`. An empty buffer returns immediately.
    ///
    /// # Errors
    /// Returns an I/O, HTTP/2 or HPACK error or the status of a non-200 reply.
    pub async fn read(&mut self, output: &mut [u8]) -> Result<usize, T::Error> {
        self.0.read(output).await
    }
}

async fn post<'a, T: Read + Write>(
    io: &'a mut T,
    authority: &str,
    path: &str,
    lb_hint: &str,
    request: &[u8],
    request_started: &mut bool,
) -> Result<Connection<'a, T>, T::Error> {
    if request.len() > MAX_REQUEST_BYTES {
        return Err(Error::Limit);
    }
    let headers = hpack::request(authority, path, lb_hint, request.len())?;
    let mut connection = Connection {
        io,
        frame_budget: MAX_FRAME_COUNT,
        peer_settings: Settings {
            initial_window: DEFAULT_WINDOW,
            stream_allowed: true,
        },
    };
    connection.negotiate().await?;
    if !connection.peer_settings.stream_allowed
        || request.len() > connection.peer_settings.initial_window
    {
        return Err(Error::Limit);
    }
    *request_started = true;
    let flags = if request.is_empty() {
        END_HEADERS | END_STREAM
    } else {
        END_HEADERS
    };
    connection
        .send_frame(HEADERS, flags, STREAM, &headers)
        .await?;
    if !request.is_empty() {
        connection
            .send_frame(DATA, END_STREAM, STREAM, request)
            .await?;
    }
    connection.io.flush().await.map_err(Error::Io)?;
    Ok(connection)
}

#[derive(Clone, Copy)]
struct Frame {
    len: usize,
    kind: u8,
    flags: u8,
    stream: u32,
}

impl Frame {
    const fn has(self, flag: u8) -> bool {
        self.flags & flag != 0
    }
}

struct Settings {
    initial_window: usize,
    stream_allowed: bool,
}

struct Connection<'a, T> {
    io: &'a mut T,
    frame_budget: usize,
    peer_settings: Settings,
}

impl<T: Read + Write> Connection<'_, T> {
    async fn negotiate(&mut self) -> Result<(), T::Error> {
        write_all(self.io, PREFACE).await?;
        self.send_frame(SETTINGS, 0, 0, &CLIENT_SETTINGS).await?;
        self.io.flush().await.map_err(Error::Io)?;

        let frame = self.read_frame().await?;
        if frame.kind != SETTINGS || frame.has(ACK) {
            return Err(Error::Protocol);
        }
        self.accept_settings(frame).await?;

        // With no stream open, the peer can ACK before sending a header block.
        // This guarantees that every response uses the advertised zero-size
        // HPACK dynamic table.
        loop {
            let frame = self.read_frame().await?;
            match frame.kind {
                SETTINGS if frame.has(ACK) && frame.len == 0 && frame.stream == 0 => return Ok(()),
                SETTINGS if !frame.has(ACK) => self.accept_settings(frame).await?,
                _ => self.handle_control_frame(frame, false).await?,
            }
        }
    }

    async fn read_frame(&mut self) -> Result<Frame, T::Error> {
        self.frame_budget = self.frame_budget.checked_sub(1).ok_or(Error::Limit)?;
        let mut header = [0; 9];
        read_exact(self.io, &mut header).await?;
        let [
            len_hi,
            len_mid,
            len_lo,
            kind,
            flags,
            id_hi,
            id_mid_hi,
            id_mid_lo,
            id_lo,
        ] = header;
        let len = usize::try_from(u32::from_be_bytes([0, len_hi, len_mid, len_lo]))
            .map_err(|_| Error::Limit)?;
        if len > MAX_FRAME_SIZE {
            return Err(Error::Protocol);
        }
        Ok(Frame {
            len,
            kind,
            flags,
            stream: stream_id([id_hi, id_mid_hi, id_mid_lo, id_lo]),
        })
    }

    async fn send_frame(
        &mut self,
        kind: u8,
        flags: u8,
        stream: u32,
        payload: &[u8],
    ) -> Result<(), T::Error> {
        let [_, len_hi, len_mid, len_lo] = u32::try_from(payload.len())
            .map_err(|_| Error::Limit)?
            .to_be_bytes();
        let [id_hi, id_mid_hi, id_mid_lo, id_lo] = stream.to_be_bytes();
        write_all(
            self.io,
            &[
                len_hi, len_mid, len_lo, kind, flags, id_hi, id_mid_hi, id_mid_lo, id_lo,
            ],
        )
        .await?;
        write_all(self.io, payload).await
    }

    async fn accept_settings(&mut self, frame: Frame) -> Result<(), T::Error> {
        if frame.stream != 0 || !frame.len.is_multiple_of(6) {
            return Err(Error::Protocol);
        }
        for _ in 0..(frame.len / 6) {
            let mut setting = [0; 6];
            read_exact(self.io, &mut setting).await?;
            let [hi, lo, a, b, c, d] = setting;
            let value = u32::from_be_bytes([a, b, c, d]);
            match u16::from_be_bytes([hi, lo]) {
                3 => self.peer_settings.stream_allowed = value != 0,
                4 if value <= 0x7fff_ffff => {
                    self.peer_settings.initial_window =
                        usize::try_from(value).map_err(|_| Error::Limit)?;
                }
                5 if (16_384..=16_777_215).contains(&value) => {}
                // Servers cannot send SETTINGS_ENABLE_PUSH (2).
                2 | 4 | 5 => return Err(Error::Protocol),
                _ => {}
            }
        }
        self.send_frame(SETTINGS, ACK, 0, &[]).await?;
        self.io.flush().await.map_err(Error::Io)
    }

    async fn response_headers(&mut self, frame: Frame) -> Result<hpack::ResponseHeaders, T::Error> {
        let mut block = [0u8; hpack::MAX_HEADER_BLOCK];
        let (mut count, padding) = self.payload_length(frame).await?;
        if frame.has(PRIORITIZED) {
            count = count.checked_sub(5).ok_or(Error::Protocol)?;
            self.read_priority(frame.stream).await?;
        }
        read_exact(self.io, block.get_mut(..count).ok_or(Error::Limit)?).await?;
        self.skip(padding).await?;

        let mut frame = frame;
        while !frame.has(END_HEADERS) {
            frame = self.read_frame().await?;
            if frame.kind != CONTINUATION || frame.stream != STREAM {
                return Err(Error::Protocol);
            }
            let end = count.checked_add(frame.len).ok_or(Error::Limit)?;
            read_exact(self.io, block.get_mut(count..end).ok_or(Error::Limit)?).await?;
            count = end;
        }
        Ok(hpack::response(block.get(..count).ok_or(Error::Limit)?)?)
    }

    async fn handle_control_frame(
        &mut self,
        frame: Frame,
        stream_open: bool,
    ) -> Result<(), T::Error> {
        match frame.kind {
            PING if frame.stream == 0 && frame.len == 8 => {
                let mut payload = [0; 8];
                read_exact(self.io, &mut payload).await?;
                if !frame.has(ACK) {
                    self.send_frame(PING, ACK, 0, &payload).await?;
                    self.io.flush().await.map_err(Error::Io)?;
                }
            }
            PRIORITY if frame.stream != 0 && frame.len == 5 => {
                self.read_priority(frame.stream).await?;
            }
            RESET if stream_open && frame.stream == STREAM && frame.len == 4 => {
                let mut code = [0; 4];
                read_exact(self.io, &mut code).await?;
                return Err(Error::Reset(u32::from_be_bytes(code)));
            }
            GOAWAY if frame.stream == 0 && frame.len >= 8 => {
                let mut payload = [0; 8];
                read_exact(self.io, &mut payload).await?;
                let [
                    id_hi,
                    id_mid_hi,
                    id_mid_lo,
                    id_lo,
                    code_hi,
                    code_mid_hi,
                    code_mid_lo,
                    code_lo,
                ] = payload;
                let code = u32::from_be_bytes([code_hi, code_mid_hi, code_mid_lo, code_lo]);
                if !stream_open
                    || code != 0
                    || stream_id([id_hi, id_mid_hi, id_mid_lo, id_lo]) < STREAM
                {
                    return Err(Error::GoAway(code));
                }
                self.skip(frame.len.saturating_sub(8)).await?;
            }
            WINDOW_UPDATE
                if (frame.stream == 0 || (stream_open && frame.stream == STREAM))
                    && frame.len == 4 =>
            {
                let mut payload = [0; 4];
                read_exact(self.io, &mut payload).await?;
                if stream_id(payload) == 0 {
                    return Err(Error::Protocol);
                }
            }
            DATA | HEADERS | PRIORITY | RESET | SETTINGS | PUSH_PROMISE | PING | GOAWAY
            | WINDOW_UPDATE | CONTINUATION => return Err(Error::Protocol),
            _ => self.skip(frame.len).await?,
        }
        Ok(())
    }

    async fn payload_length(&mut self, frame: Frame) -> Result<(usize, usize), T::Error> {
        if !frame.has(PADDED) {
            return Ok((frame.len, 0));
        }
        let unpadded = frame.len.checked_sub(1).ok_or(Error::Protocol)?;
        let mut padding = [0];
        read_exact(self.io, &mut padding).await?;
        let [padding] = padding;
        let padding = usize::from(padding);
        Ok((
            unpadded.checked_sub(padding).ok_or(Error::Protocol)?,
            padding,
        ))
    }

    async fn read_priority(&mut self, stream: u32) -> Result<(), T::Error> {
        let mut payload = [0; 5];
        read_exact(self.io, &mut payload).await?;
        let [a, b, c, d, _] = payload;
        if stream_id([a, b, c, d]) == stream {
            return Err(Error::Protocol);
        }
        Ok(())
    }

    async fn skip(&mut self, mut len: usize) -> Result<(), T::Error> {
        let mut scratch = [0; 64];
        while len != 0 {
            let part = len.min(scratch.len());
            read_exact(self.io, scratch.get_mut(..part).ok_or(Error::Limit)?).await?;
            len = len.saturating_sub(part);
        }
        Ok(())
    }
}

struct Data {
    remaining: usize,
    padding: usize,
    flow_bytes: usize,
    end_stream: bool,
}

struct Response<'a, T> {
    connection: Connection<'a, T>,
    limit: Option<usize>,
    body_len: usize,
    window: usize,
    pending_credit: usize,
    final_headers: Option<hpack::ResponseHeaders>,
    data: Option<Data>,
    ended: bool,
}

impl<'a, T: Read + Write> Response<'a, T> {
    const fn new(connection: Connection<'a, T>, limit: Option<usize>) -> Self {
        Self {
            connection,
            limit,
            body_len: 0,
            window: DEFAULT_WINDOW,
            pending_credit: 0,
            final_headers: None,
            data: None,
            ended: false,
        }
    }

    async fn read(&mut self, output: &mut [u8]) -> Result<usize, T::Error> {
        if output.is_empty() {
            return Ok(0);
        }
        while !self.ended {
            if let Some(mut data) = self.data.take() {
                let count = output.len().min(data.remaining);
                read_exact(
                    self.connection.io,
                    output.get_mut(..count).ok_or(Error::Limit)?,
                )
                .await?;
                data.remaining = data.remaining.saturating_sub(count);
                if data.remaining == 0 {
                    self.complete_data(data).await?;
                } else {
                    self.data = Some(data);
                }
                if count != 0 {
                    return Ok(count);
                }
                continue;
            }

            self.receive_frame().await?;
        }
        Ok(0)
    }

    async fn receive_frame(&mut self) -> Result<(), T::Error> {
        let frame = self.connection.read_frame().await?;
        match frame.kind {
            HEADERS if frame.stream == STREAM => self.headers(frame).await,
            DATA if frame.stream == STREAM => self.begin_data(frame).await,
            SETTINGS if !frame.has(ACK) => self.connection.accept_settings(frame).await,
            _ => self.connection.handle_control_frame(frame, true).await,
        }
    }

    async fn headers(&mut self, frame: Frame) -> Result<(), T::Error> {
        let headers = self.connection.response_headers(frame).await?;
        if self.final_headers.is_some() {
            if headers.status.is_some()
                || headers.content_length.is_some()
                || !frame.has(END_STREAM)
            {
                return Err(Error::Protocol);
            }
            return self.end();
        }
        let status = headers.status.ok_or(Error::Protocol)?;
        if (100..200).contains(&status) {
            if status == 101 || headers.content_length.is_some() || frame.has(END_STREAM) {
                return Err(Error::Protocol);
            }
            return Ok(());
        }
        if status != 200 {
            return Err(Error::Status(status));
        }
        if self
            .limit
            .zip(headers.content_length)
            .is_some_and(|(limit, len)| len > limit)
        {
            return Err(Error::Limit);
        }
        self.final_headers = Some(headers);
        if frame.has(END_STREAM) {
            self.end()?;
        }
        Ok(())
    }

    async fn begin_data(&mut self, frame: Frame) -> Result<(), T::Error> {
        let expected = self
            .final_headers
            .as_ref()
            .ok_or(Error::Protocol)?
            .content_length;
        self.window = self.window.checked_sub(frame.len).ok_or(Error::Protocol)?;
        let (len, padding) = self.connection.payload_length(frame).await?;
        // Unlimited streams without Content-Length need no running byte total.
        if self.limit.is_some() || expected.is_some() {
            self.body_len = self.body_len.checked_add(len).ok_or(Error::Limit)?;
        }
        if self.limit.is_some_and(|limit| self.body_len > limit) {
            return Err(Error::Limit);
        }
        if expected.is_some_and(|expected| self.body_len > expected) {
            return Err(Error::Protocol);
        }
        if self.limit.is_none() && len != 0 {
            // A healthy stream can carry an unbounded number of map messages.
            self.connection.frame_budget = MAX_FRAME_COUNT;
        }
        self.data = Some(Data {
            remaining: len,
            padding,
            flow_bytes: frame.len,
            end_stream: frame.has(END_STREAM),
        });
        Ok(())
    }

    async fn complete_data(&mut self, data: Data) -> Result<(), T::Error> {
        self.connection.skip(data.padding).await?;
        if data.end_stream {
            return self.end();
        }
        self.pending_credit = self
            .pending_credit
            .checked_add(data.flow_bytes)
            .ok_or(Error::Limit)?;
        if self.pending_credit >= WINDOW_UPDATE_THRESHOLD {
            // The only active stream consumes both windows equally. Restore both
            // windows once the DATA and its padding have been read.
            let credit = u32::try_from(self.pending_credit)
                .map_err(|_| Error::Limit)?
                .to_be_bytes();
            self.connection
                .send_frame(WINDOW_UPDATE, 0, 0, &credit)
                .await?;
            self.connection
                .send_frame(WINDOW_UPDATE, 0, STREAM, &credit)
                .await?;
            self.connection.io.flush().await.map_err(Error::Io)?;
            self.window = self
                .window
                .checked_add(self.pending_credit)
                .ok_or(Error::Limit)?;
            self.pending_credit = 0;
        }
        Ok(())
    }

    fn end(&mut self) -> Result<(), T::Error> {
        if self
            .final_headers
            .as_ref()
            .and_then(|headers| headers.content_length)
            .is_some_and(|expected| self.body_len != expected)
        {
            return Err(Error::Protocol);
        }
        self.ended = true;
        Ok(())
    }
}

const fn stream_id(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes) & 0x7fff_ffff
}

async fn read_exact<T: Read>(io: &mut T, mut bytes: &mut [u8]) -> Result<(), T::Error> {
    while !bytes.is_empty() {
        let count = io.read(bytes).await.map_err(Error::Io)?;
        if count == 0 {
            return Err(Error::UnexpectedEof);
        }
        bytes = bytes.get_mut(count..).ok_or(Error::Protocol)?;
    }
    Ok(())
}

async fn write_all<T: Write>(io: &mut T, mut bytes: &[u8]) -> Result<(), T::Error> {
    while !bytes.is_empty() {
        let count = io.write(bytes).await.map_err(Error::Io)?;
        if count == 0 {
            return Err(Error::WriteZero);
        }
        bytes = bytes.get(count..).ok_or(Error::Protocol)?;
    }
    Ok(())
}
