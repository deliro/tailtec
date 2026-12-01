use core::str;

pub const MAX_HEAD_BYTES: usize = 2048;
pub const MAX_BODY_BYTES: usize = 320;
pub const MAX_REQUEST_BYTES: usize = MAX_HEAD_BYTES + MAX_BODY_BYTES;

const HOST: &[u8] = b"192.168.4.1";
const HOST_WITH_PORT: &[u8] = b"192.168.4.1:80";
const ORIGIN: &[u8] = b"http://192.168.4.1";
const ORIGIN_WITH_PORT: &[u8] = b"http://192.168.4.1:80";
const FORM_TYPE: &[u8] = b"application/x-www-form-urlencoded";

pub enum Request<'a> {
    ShowForm,
    Submit(&'a [u8]),
    Delete(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BadRequest,
    TooLarge,
    NotFound,
    MediaType,
    Forbidden,
}

#[derive(Default)]
struct Headers {
    content_length: Option<usize>,
    content_type: Option<bool>,
    has_host: bool,
    has_origin: bool,
}

impl Headers {
    fn read(&mut self, line: &[u8]) -> Result<(), Error> {
        let colon = line
            .iter()
            .position(|&byte| byte == b':')
            .ok_or(Error::BadRequest)?;
        let (name, value) = line.split_at(colon);
        let value = value.strip_prefix(b":").ok_or(Error::BadRequest)?;
        if name.is_empty()
            || !name
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^`_|~".contains(byte))
            || !value
                .iter()
                .all(|&byte| matches!(byte, b'\t' | b' '..=b'~' | 0x80..=0xff))
        {
            return Err(Error::BadRequest);
        }
        let value = value.trim_ascii();

        if name.eq_ignore_ascii_case(b"content-length") {
            if self.content_length.is_some()
                || value.is_empty()
                || !value.iter().all(u8::is_ascii_digit)
            {
                return Err(Error::BadRequest);
            }
            let length = str::from_utf8(value)
                .map_err(|_| Error::BadRequest)?
                .parse::<usize>()
                .map_err(|_| Error::TooLarge)?;
            if length > MAX_BODY_BYTES {
                return Err(Error::TooLarge);
            }
            self.content_length = Some(length);
        } else if name.eq_ignore_ascii_case(b"content-type") {
            if self.content_type.is_some() {
                return Err(Error::BadRequest);
            }
            let kind = value
                .split(|&byte| byte == b';')
                .next()
                .ok_or(Error::BadRequest)?;
            self.content_type = Some(kind.trim_ascii().eq_ignore_ascii_case(FORM_TYPE));
        } else if name.eq_ignore_ascii_case(b"transfer-encoding")
            || name.eq_ignore_ascii_case(b"expect")
        {
            return Err(Error::BadRequest);
        } else if name.eq_ignore_ascii_case(b"host") {
            if self.has_host || !matches!(value, HOST | HOST_WITH_PORT) {
                return Err(Error::BadRequest);
            }
            self.has_host = true;
        } else if name.eq_ignore_ascii_case(b"origin") {
            if self.has_origin || !matches!(value, ORIGIN | ORIGIN_WITH_PORT) {
                return Err(Error::Forbidden);
            }
            self.has_origin = true;
        }
        Ok(())
    }
}

/// Parse the first complete request from a bounded connection buffer. `None` means more
/// bytes are needed. The caller closes the connection after replying to this request.
///
/// # Errors
///
/// Returns an HTTP error for unsupported framing, invalid headers, or an unknown route.
pub fn request(bytes: &[u8]) -> Result<Option<Request<'_>>, Error> {
    let head_bytes = bytes.get(..MAX_HEAD_BYTES).unwrap_or(bytes);
    let Some(head) = head_bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
    else {
        return if bytes.len() >= MAX_HEAD_BYTES {
            Err(Error::TooLarge)
        } else {
            Ok(None)
        };
    };
    let head_end = head.checked_add(4).ok_or(Error::TooLarge)?;
    let header_lines_end = head.checked_add(2).ok_or(Error::TooLarge)?;
    let lines = bytes.get(..header_lines_end).ok_or(Error::BadRequest)?;
    let mut lines = lines.split_inclusive(|&byte| byte == b'\n');
    let first = lines
        .next()
        .and_then(|line| line.strip_suffix(b"\r\n"))
        .ok_or(Error::BadRequest)?;
    let mut parts = first.split(|&byte| byte == b' ');
    let (Some(method), Some(path), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::BadRequest);
    };
    if !matches!(version, b"HTTP/1.1" | b"HTTP/1.0") {
        return Err(Error::BadRequest);
    }
    let mut headers = Headers::default();
    for line in lines {
        headers.read(line.strip_suffix(b"\r\n").ok_or(Error::BadRequest)?)?;
    }
    if version == b"HTTP/1.1" && !headers.has_host {
        return Err(Error::BadRequest);
    }

    match (method, path) {
        (b"GET", b"/") if headers.content_length.unwrap_or_default() == 0 => {
            Ok(Some(Request::ShowForm))
        }
        (b"GET", b"/") => Err(Error::BadRequest),
        (b"POST", b"/configure" | b"/delete") => {
            if path == b"/delete" && !(headers.has_host && headers.has_origin) {
                return Err(Error::Forbidden);
            }
            let length = headers
                .content_length
                .filter(|&value| value > 0)
                .ok_or(Error::BadRequest)?;
            if headers.content_type != Some(true) {
                return Err(Error::MediaType);
            }
            let end = head_end.checked_add(length).ok_or(Error::TooLarge)?;
            Ok(bytes.get(head_end..end).map(if path == b"/delete" {
                Request::Delete
            } else {
                Request::Submit
            }))
        }
        _ => Err(Error::NotFound),
    }
}

/// Decode the exact saved SSID from the deletion form's hexadecimal value.
///
/// # Errors
///
/// Returns `BadRequest` for an invalid field, encoding, or SSID.
pub fn deletion<'a>(body: &[u8], ssid: &'a mut [u8; 32]) -> Result<&'a str, Error> {
    let value = body.strip_prefix(b"ssid=").ok_or(Error::BadRequest)?;
    let (pairs, trailing) = value.as_chunks::<2>();
    if !trailing.is_empty() || pairs.is_empty() {
        return Err(Error::BadRequest);
    }
    let ssid = ssid.get_mut(..pairs.len()).ok_or(Error::BadRequest)?;
    for (target, &[high, low]) in ssid.iter_mut().zip(pairs) {
        *target = (hex(high).ok_or(Error::BadRequest)? << 4) | hex(low).ok_or(Error::BadRequest)?;
        if *target == 0 {
            return Err(Error::BadRequest);
        }
    }
    str::from_utf8(ssid).map_err(|_| Error::BadRequest)
}

/// Decode the two form fields into caller-owned buffers.
///
/// # Errors
///
/// Returns `BadRequest` for invalid encodings, missing or duplicate fields, or a field
/// that does not fit its buffer.
pub fn form<'a>(
    body: &[u8],
    ssid: &'a mut [u8; 32],
    password: &'a mut [u8; 64],
) -> Result<(&'a str, &'a str), Error> {
    let mut fields = body.split(|&byte| byte == b'&');
    let first = fields.next().and_then(parameter).ok_or(Error::BadRequest)?;
    let second = fields.next().and_then(parameter).ok_or(Error::BadRequest)?;
    if fields.next().is_some() {
        return Err(Error::BadRequest);
    }
    match (first, second) {
        ((b"ssid", s), (b"password", p)) | ((b"password", p), (b"ssid", s)) => {
            Ok((decode(s, ssid)?, decode(p, password)?))
        }
        _ => Err(Error::BadRequest),
    }
}

fn parameter(field: &[u8]) -> Option<(&[u8], &[u8])> {
    let equals = field.iter().position(|&byte| byte == b'=')?;
    let (key, value) = field.split_at(equals);
    Some((key, value.strip_prefix(b"=")?))
}

fn decode<'a>(mut value: &[u8], bytes: &'a mut [u8]) -> Result<&'a str, Error> {
    let mut written: usize = 0;
    while let [first, remaining @ ..] = value {
        let (decoded, rest) = match *first {
            b'+' => (b' ', remaining),
            b'%' => {
                let [high, low, rest @ ..] = remaining else {
                    return Err(Error::BadRequest);
                };
                let high = hex(*high).ok_or(Error::BadRequest)?;
                let low = hex(*low).ok_or(Error::BadRequest)?;
                ((high << 4) | low, rest)
            }
            byte => (byte, remaining),
        };
        *bytes.get_mut(written).ok_or(Error::BadRequest)? = decoded;
        written = written.checked_add(1).ok_or(Error::BadRequest)?;
        value = rest;
    }
    str::from_utf8(bytes.get(..written).ok_or(Error::BadRequest)?).map_err(|_| Error::BadRequest)
}

fn hex(byte: u8) -> Option<u8> {
    let digit = char::from(byte).to_digit(16)?;
    u8::try_from(digit).ok()
}
