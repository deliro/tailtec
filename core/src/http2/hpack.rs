use core::fmt::Write;

use heapless::{String, Vec};

use crate::registration::LOAD_BALANCER_HEADER;

use super::tables::{STATIC_FIELDS, huffman_range};

pub(super) const MAX_HEADER_BLOCK: usize = 2048;
pub(super) const MAX_HEADER_LIST: u32 = 4096;
const MAX_NAME: usize = 128;
const MAX_VALUE: usize = 1024;

#[derive(Clone, Copy)]
pub(super) enum Error {
    Invalid,
    Limit,
}

type Result<T> = core::result::Result<T, Error>;

pub(super) fn request(
    authority: &str,
    path: &str,
    lb_hint: &str,
    body_len: usize,
) -> Result<Vec<u8, 512>> {
    if authority.is_empty()
        || lb_hint.is_empty()
        || !valid_value(authority.as_bytes())
        || !valid_value(lb_hint.as_bytes())
    {
        return Err(Error::Invalid);
    }
    let mut length = String::<10>::new();
    write!(length, "{body_len}").map_err(|_| Error::Limit)?;

    // Static index 3 is POST and 7 is https. Literals are sent without indexing.
    let mut block = Vec::new();
    block
        .extend_from_slice(&[0x83, 0x87])
        .map_err(|_| Error::Limit)?;
    literal(&mut block, 1, b"", authority.as_bytes())?;
    literal(&mut block, 4, b"", path.as_bytes())?;
    literal(&mut block, 31, b"", b"application/json")?;
    literal(&mut block, 28, b"", length.as_bytes())?;
    literal(&mut block, 16, b"", b"identity")?;
    literal(
        &mut block,
        0,
        LOAD_BALANCER_HEADER.as_bytes(),
        lb_hint.as_bytes(),
    )?;
    Ok(block)
}

fn literal(block: &mut Vec<u8, 512>, index: u8, name: &[u8], value: &[u8]) -> Result<()> {
    put_integer(block, usize::from(index), 15)?;
    if index == 0 {
        put_string(block, name)?;
    }
    put_string(block, value)
}

fn put_string(block: &mut Vec<u8, 512>, value: &[u8]) -> Result<()> {
    put_integer(block, value.len(), 127)?;
    block.extend_from_slice(value).map_err(|_| Error::Limit)
}

fn put_integer(block: &mut Vec<u8, 512>, value: usize, mask: u8) -> Result<()> {
    let limit = usize::from(mask);
    if value < limit {
        return block
            .push(u8::try_from(value).map_err(|_| Error::Limit)?)
            .map_err(|_| Error::Limit);
    }
    block.push(mask).map_err(|_| Error::Limit)?;
    let mut rest = value.checked_sub(limit).ok_or(Error::Invalid)?;
    while rest >= 128 {
        let byte = u8::try_from(rest & 127).map_err(|_| Error::Limit)?;
        block.push(byte | 128).map_err(|_| Error::Limit)?;
        rest >>= 7;
    }
    block
        .push(u8::try_from(rest).map_err(|_| Error::Limit)?)
        .map_err(|_| Error::Limit)
}

pub(super) struct ResponseHeaders {
    pub(super) status: Option<u16>,
    pub(super) content_length: Option<usize>,
}

pub(super) fn response(block: &[u8]) -> Result<ResponseHeaders> {
    let mut status = None;
    let mut content_length = None;
    let mut field_list_size = 0usize;
    let mut regular_seen = false;
    let mut fields_seen = false;
    let mut remaining = block;

    while let Some(&head) = remaining.first() {
        if head & 0xe0 == 0x20 {
            // The peer acknowledges a zero-size dynamic table before the response.
            if fields_seen || take_integer(&mut remaining, 31)? != 0 {
                return Err(Error::Invalid);
            }
            continue;
        }
        fields_seen = true;
        let mut name_storage = Vec::<u8, MAX_NAME>::new();
        let mut value_storage = Vec::<u8, MAX_VALUE>::new();
        let (name, value) = if head & 0x80 != 0 {
            static_field(take_integer(&mut remaining, 127)?)?
        } else {
            let mask = if head & 0x40 == 0 { 15 } else { 63 };
            let index = take_integer(&mut remaining, mask)?;
            let name = if index == 0 {
                take_string(&mut remaining, &mut name_storage)?
            } else {
                static_field(index)?.0
            };
            (name, take_string(&mut remaining, &mut value_storage)?)
        };
        field_list_size = field_list_size
            .saturating_add(name.len())
            .saturating_add(value.len())
            .saturating_add(32);
        if field_list_size > MAX_HEADER_LIST as usize {
            return Err(Error::Limit);
        }
        if !valid_value(value) {
            return Err(Error::Invalid);
        }
        if name == b":status" {
            let [a, b, c] = *value else {
                return Err(Error::Invalid);
            };
            if regular_seen
                || status.is_some()
                || !matches!(a, b'1'..=b'5')
                || !b.is_ascii_digit()
                || !c.is_ascii_digit()
            {
                return Err(Error::Invalid);
            }
            status = Some(
                u16::from(a.saturating_sub(b'0'))
                    .saturating_mul(100)
                    .saturating_add(u16::from(b.saturating_sub(b'0')).saturating_mul(10))
                    .saturating_add(u16::from(c.saturating_sub(b'0'))),
            );
        } else {
            regular_seen = true;
            validate_field(name, value, &mut content_length)?;
        }
    }
    Ok(ResponseHeaders {
        status,
        content_length,
    })
}

fn validate_field(name: &[u8], value: &[u8], content_length: &mut Option<usize>) -> Result<()> {
    if name.is_empty()
        || !name.iter().all(|byte| {
            matches!(
                byte,
                b'a'..=b'z' | b'0'..=b'9' | b'!' | b'#'..=b'\'' | b'*' | b'+' | b'-'
                    | b'.' | b'^'..=b'`' | b'|' | b'~'
            )
        })
        || matches!(
            name,
            b"connection"
                | b"proxy-connection"
                | b"keep-alive"
                | b"transfer-encoding"
                | b"upgrade"
                | b"te"
        )
    {
        return Err(Error::Invalid);
    }
    if name == b"content-length" {
        let value = parse_content_length(value)?;
        if content_length.is_some_and(|previous| previous != value) {
            return Err(Error::Invalid);
        }
        *content_length = Some(value);
    }
    Ok(())
}

fn parse_content_length(value: &[u8]) -> Result<usize> {
    if value.is_empty() {
        return Err(Error::Invalid);
    }
    value.iter().try_fold(0usize, |number, byte| {
        if !byte.is_ascii_digit() {
            return Err(Error::Invalid);
        }
        number
            .checked_mul(10)
            .and_then(|number| number.checked_add(usize::from(byte.saturating_sub(b'0'))))
            .ok_or(Error::Limit)
    })
}

fn valid_value(value: &[u8]) -> bool {
    let whitespace = |byte: &u8| matches!(byte, b' ' | b'\t');
    !value.first().is_some_and(whitespace)
        && !value.last().is_some_and(whitespace)
        && value
            .iter()
            .all(|byte| matches!(byte, b'\t' | b' '..=b'~' | 0x80..=0xff))
}

fn static_field(index: usize) -> Result<(&'static [u8], &'static [u8])> {
    index
        .checked_sub(1)
        .and_then(|index| STATIC_FIELDS.get(index))
        .copied()
        .ok_or(Error::Invalid)
}

fn take_integer(input: &mut &[u8], mask: u8) -> Result<usize> {
    let (first, tail) = input.split_first().ok_or(Error::Invalid)?;
    *input = tail;
    let mut value = usize::from(first & mask);
    if value != usize::from(mask) {
        return Ok(value);
    }
    // A 32-bit HPACK length already exceeds every buffer used here. Limiting
    // continuations also rejects overflowing and unbounded overlong encodings.
    for shift in [0u32, 7, 14, 21, 28] {
        let (byte, tail) = input.split_first().ok_or(Error::Invalid)?;
        *input = tail;
        let digit = usize::from(byte & 127);
        let multiplier = 1usize.checked_shl(shift).ok_or(Error::Invalid)?;
        let addition = digit.checked_mul(multiplier).ok_or(Error::Invalid)?;
        value = value.checked_add(addition).ok_or(Error::Invalid)?;
        if byte & 128 == 0 {
            return Ok(value);
        }
    }
    Err(Error::Invalid)
}

fn take_string<'a, 'block: 'a, const N: usize>(
    input: &mut &'block [u8],
    storage: &'a mut Vec<u8, N>,
) -> Result<&'a [u8]> {
    let compressed = input.first().ok_or(Error::Invalid)? & 128 != 0;
    let len = take_integer(input, 127)?;
    let (encoded, tail) = input.split_at_checked(len).ok_or(Error::Invalid)?;
    *input = tail;
    if !compressed {
        return if len <= N {
            Ok(encoded)
        } else {
            Err(Error::Limit)
        };
    }
    decode_huffman(encoded, storage)?;
    Ok(storage)
}

fn decode_huffman<const N: usize>(input: &[u8], output: &mut Vec<u8, N>) -> Result<()> {
    let mut code = 0u32;
    let mut len = 0u8;
    for byte in input {
        for shift in (0..8).rev() {
            len = len.saturating_add(1);
            code = (code << 1) | u32::from((byte >> shift) & 1);
            let (first, symbols) = huffman_range(len);
            let offset = code
                .checked_sub(first)
                .and_then(|n| usize::try_from(n).ok());
            if let Some(symbol) = offset.and_then(|offset| symbols.get(offset)) {
                output.push(*symbol).map_err(|_| Error::Limit)?;
                len = 0;
                code = 0;
            } else if len == 30 {
                // The all-ones EOS symbol is forbidden within a string.
                return Err(Error::Invalid);
            }
        }
    }
    if len > 7 || code != (1u32 << len).saturating_sub(1) {
        return Err(Error::Invalid);
    }
    Ok(())
}
