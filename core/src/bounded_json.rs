const MAX_JSON_DEPTH: u8 = 8;

pub enum JsonError {
    TooDeep,
    InvalidJson,
}

// serde-json-core skips unknown scalar values without checking their grammar
// and visits nested containers recursively. Bound depth and validate tokens
// before that pass. Serde still validates the object and array structure.
pub fn validate_tokens(mut input: &[u8]) -> Result<(), JsonError> {
    let mut depth = 0u8;
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        match byte {
            b'{' | b'[' => {
                depth = depth.saturating_add(1);
                if depth > MAX_JSON_DEPTH {
                    return Err(JsonError::TooDeep);
                }
            }
            b'}' | b']' => depth = depth.checked_sub(1).ok_or(JsonError::InvalidJson)?,
            b'"' => input = check_json_string(input)?,
            b',' | b':' | b' ' | b'\n' | b'\r' | b'\t' => {}
            _ => input = check_json_primitive(byte, input)?,
        }
    }
    if depth != 0 {
        return Err(JsonError::InvalidJson);
    }
    Ok(())
}

fn check_json_string(mut input: &[u8]) -> Result<&[u8], JsonError> {
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        match byte {
            b'"' => return Ok(input),
            b'\\' => {
                let (&escape, rest) = input.split_first().ok_or(JsonError::InvalidJson)?;
                input = match escape {
                    b'u' => {
                        let (code_point, rest) =
                            rest.split_at_checked(4).ok_or(JsonError::InvalidJson)?;
                        if !code_point.iter().all(u8::is_ascii_hexdigit) {
                            return Err(JsonError::InvalidJson);
                        }
                        rest
                    }
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => rest,
                    _ => return Err(JsonError::InvalidJson),
                };
            }
            0..=31 => return Err(JsonError::InvalidJson),
            _ => {}
        }
    }
    Err(JsonError::InvalidJson)
}

fn check_json_primitive(first: u8, mut input: &[u8]) -> Result<&[u8], JsonError> {
    input = match first {
        b't' => input.strip_prefix(b"rue").ok_or(JsonError::InvalidJson)?,
        b'f' => input.strip_prefix(b"alse").ok_or(JsonError::InvalidJson)?,
        b'n' => input.strip_prefix(b"ull").ok_or(JsonError::InvalidJson)?,
        b'-' | b'0'..=b'9' => check_json_number(first, input)?,
        _ => return Err(JsonError::InvalidJson),
    };
    let next = input
        .iter()
        .find(|byte| !matches!(byte, b' ' | b'\n' | b'\r' | b'\t'));
    if !matches!(next, Some(b',' | b']' | b'}')) {
        return Err(JsonError::InvalidJson);
    }
    Ok(input)
}

fn check_json_number(mut first: u8, mut input: &[u8]) -> Result<&[u8], JsonError> {
    if first == b'-' {
        let (&byte, rest) = input.split_first().ok_or(JsonError::InvalidJson)?;
        first = byte;
        input = rest;
    }
    input = match first {
        b'0' => input,
        b'1'..=b'9' => skip_digits(input),
        _ => return Err(JsonError::InvalidJson),
    };
    if let Some(rest) = input.strip_prefix(b".") {
        input = consume_digits(rest)?;
    }
    if let Some((b'e' | b'E', rest)) = input.split_first() {
        let rest = match rest.split_first() {
            Some((b'+' | b'-', digits)) => digits,
            _ => rest,
        };
        input = consume_digits(rest)?;
    }
    Ok(input)
}

fn consume_digits(input: &[u8]) -> Result<&[u8], JsonError> {
    if !input.first().is_some_and(u8::is_ascii_digit) {
        return Err(JsonError::InvalidJson);
    }
    Ok(skip_digits(input))
}

const fn skip_digits(mut input: &[u8]) -> &[u8] {
    while let Some((b'0'..=b'9', rest)) = input.split_first() {
        input = rest;
    }
    input
}
