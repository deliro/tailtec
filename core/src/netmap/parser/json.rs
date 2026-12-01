use heapless::Vec;

use super::super::MapError;

const MAX_TOKEN: usize = 255;

#[derive(Clone, Copy)]
pub(super) enum Token {
    OpenObject,
    CloseObject,
    OpenArray,
    CloseArray,
    Colon,
    Comma,
    String,
    Number,
    Null,
    Bool(bool),
}

pub(super) struct Lexer {
    state: State,
    text: Vec<u8, MAX_TOKEN>,
    overflow: bool,
}

#[derive(Clone, Copy)]
enum State {
    Between,
    String(StringState),
    Number(NumberState),
    Literal { tail: &'static [u8], token: Token },
}

#[derive(Clone, Copy)]
enum StringState {
    Plain,
    Escape,
    Unicode { value: u16, digits: u8, high: u16 },
    LowSlash(u16),
    LowU(u16),
    Utf8 { left: u8, min: u8, max: u8 },
}

#[derive(Clone, Copy)]
enum NumberState {
    Minus,
    Zero,
    Integer,
    Dot,
    Fraction,
    Exponent,
    ExponentSign,
    ExponentDigits,
}

impl Lexer {
    pub(super) const fn new() -> Self {
        Self {
            state: State::Between,
            text: Vec::new(),
            overflow: false,
        }
    }

    pub(super) const fn between_tokens(&self) -> bool {
        matches!(self.state, State::Between)
    }

    pub(super) fn text(&self) -> Option<&str> {
        if self.overflow {
            return None;
        }
        core::str::from_utf8(self.text.as_slice()).ok()
    }

    // The delimiter that ends a number or literal is returned to the caller for reprocessing.
    pub(super) fn byte(&mut self, byte: u8) -> Result<(Option<Token>, bool), MapError> {
        match self.state {
            State::Between => return self.begin(byte).map(|token| (token, true)),
            State::String(state) => {
                let Some(next) = self.string(state, byte)? else {
                    self.state = State::Between;
                    return Ok((Some(Token::String), true));
                };
                self.state = State::String(next);
            }
            State::Number(state) => {
                if let Some(next) = state.advance(byte) {
                    self.push(byte);
                    self.state = State::Number(next);
                } else if state.complete() && is_delimiter(byte) {
                    self.state = State::Between;
                    return Ok((Some(Token::Number), false));
                } else {
                    return Err(MapError::Invalid);
                }
            }
            State::Literal { tail, token } => match tail.split_first() {
                Some((&expected, next)) if expected == byte => {
                    self.state = State::Literal { tail: next, token };
                }
                None if is_delimiter(byte) => {
                    self.state = State::Between;
                    return Ok((Some(token), false));
                }
                _ => return Err(MapError::Invalid),
            },
        }
        Ok((None, true))
    }

    fn begin(&mut self, byte: u8) -> Result<Option<Token>, MapError> {
        let token = match byte {
            b'{' => Token::OpenObject,
            b'}' => Token::CloseObject,
            b'[' => Token::OpenArray,
            b']' => Token::CloseArray,
            b':' => Token::Colon,
            b',' => Token::Comma,
            byte if is_space(byte) => return Ok(None),
            _ => {
                self.text.clear();
                self.overflow = false;
                self.state = match byte {
                    b'"' => State::String(StringState::Plain),
                    b't' => State::Literal {
                        tail: b"rue",
                        token: Token::Bool(true),
                    },
                    b'f' => State::Literal {
                        tail: b"alse",
                        token: Token::Bool(false),
                    },
                    b'n' => State::Literal {
                        tail: b"ull",
                        token: Token::Null,
                    },
                    b'-' | b'0'..=b'9' => {
                        self.push(byte);
                        State::Number(match byte {
                            b'-' => NumberState::Minus,
                            b'0' => NumberState::Zero,
                            _ => NumberState::Integer,
                        })
                    }
                    _ => return Err(MapError::Invalid),
                };
                return Ok(None);
            }
        };
        Ok(Some(token))
    }

    fn push(&mut self, byte: u8) {
        if !self.overflow {
            self.overflow = self.text.push(byte).is_err();
        }
    }

    fn string(&mut self, state: StringState, byte: u8) -> Result<Option<StringState>, MapError> {
        use StringState::{Escape, LowSlash, LowU, Plain, Unicode, Utf8};

        let next = match state {
            Plain => match byte {
                b'"' => return Ok(None),
                b'\\' => Escape,
                b' '..=0x7f => {
                    self.push(byte);
                    Plain
                }
                _ => {
                    // Bounds on the first continuation reject overlong encodings,
                    // Unicode surrogates, and code points past U+10FFFF.
                    let (left, min, max) = match byte {
                        0xc2..=0xdf => (1, 0x80, 0xbf),
                        0xe0 => (2, 0xa0, 0xbf),
                        0xe1..=0xec | 0xee..=0xef => (2, 0x80, 0xbf),
                        0xed => (2, 0x80, 0x9f),
                        0xf0 => (3, 0x90, 0xbf),
                        0xf1..=0xf3 => (3, 0x80, 0xbf),
                        0xf4 => (3, 0x80, 0x8f),
                        _ => return Err(MapError::Invalid),
                    };
                    self.push(byte);
                    Utf8 { left, min, max }
                }
            },
            Utf8 { left, min, max } if (min..=max).contains(&byte) => {
                self.push(byte);
                if left == 1 {
                    Plain
                } else {
                    Utf8 {
                        left: left.saturating_sub(1),
                        min: 0x80,
                        max: 0xbf,
                    }
                }
            }
            Escape => {
                let decoded = match byte {
                    b'"' | b'\\' | b'/' => byte,
                    b'b' => 8,
                    b'f' => 12,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'u' => {
                        return Ok(Some(Unicode {
                            value: 0,
                            digits: 4,
                            high: 0,
                        }));
                    }
                    _ => return Err(MapError::Invalid),
                };
                self.push(decoded);
                Plain
            }
            Unicode {
                value,
                digits,
                high,
            } => {
                let value = (value << 4) | u16::from(hex_digit(byte).ok_or(MapError::Invalid)?);
                if digits == 1 {
                    self.codepoint(value, high)?
                } else {
                    Unicode {
                        value,
                        digits: digits.saturating_sub(1),
                        high,
                    }
                }
            }
            LowSlash(high) if byte == b'\\' => LowU(high),
            LowU(high) if byte == b'u' => Unicode {
                value: 0,
                digits: 4,
                high,
            },
            _ => return Err(MapError::Invalid),
        };
        Ok(Some(next))
    }

    fn codepoint(&mut self, value: u16, high: u16) -> Result<StringState, MapError> {
        let point = match (high, value) {
            (0, 0xd800..=0xdbff) => return Ok(StringState::LowSlash(value)),
            (0, 0xdc00..=0xdfff) => return Err(MapError::Invalid),
            (0, _) => u32::from(value),
            (_, 0xdc00..=0xdfff) => ((u32::from(high & 0x03ff) << 10) | u32::from(value & 0x03ff))
                .saturating_add(0x1_0000),
            _ => return Err(MapError::Invalid),
        };
        let mut encoded = [0; 4];
        let character = char::from_u32(point).ok_or(MapError::Invalid)?;
        for &byte in character.encode_utf8(&mut encoded).as_bytes() {
            self.push(byte);
        }
        Ok(StringState::Plain)
    }
}

impl NumberState {
    const fn advance(self, byte: u8) -> Option<Self> {
        use NumberState::{
            Dot, Exponent, ExponentDigits, ExponentSign, Fraction, Integer, Minus, Zero,
        };

        Some(match (self, byte) {
            (Minus, b'0') => Zero,
            (Minus, b'1'..=b'9') | (Integer, b'0'..=b'9') => Integer,
            (Zero | Integer, b'.') => Dot,
            (Dot | Fraction, b'0'..=b'9') => Fraction,
            (Zero | Integer | Fraction, b'e' | b'E') => Exponent,
            (Exponent, b'+' | b'-') => ExponentSign,
            (Exponent | ExponentSign | ExponentDigits, b'0'..=b'9') => ExponentDigits,
            _ => return None,
        })
    }

    const fn complete(self) -> bool {
        matches!(
            self,
            Self::Zero | Self::Integer | Self::Fraction | Self::ExponentDigits
        )
    }
}

pub(super) const fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

const fn is_delimiter(byte: u8) -> bool {
    is_space(byte) || matches!(byte, b',' | b'}' | b']')
}

pub(super) const fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => byte.checked_sub(b'0'),
        b'A'..=b'F' => byte.checked_sub(b'A' - 10),
        b'a'..=b'f' => byte.checked_sub(b'a' - 10),
        _ => None,
    }
}
