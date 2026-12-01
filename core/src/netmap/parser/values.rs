use core::{net::IpAddr, str::FromStr};

use super::super::{IpPrefix, IpRange, MapError, PublicKey, RegionId};
use super::json::{Token, hex_digit};

pub(super) fn text(token: Token, raw: Option<&str>) -> Result<&str, MapError> {
    if !matches!(token, Token::String) {
        return Err(MapError::Invalid);
    }
    raw.ok_or(MapError::Capacity)
}

pub(super) fn number<T: FromStr>(token: Token, raw: Option<&str>) -> Result<T, MapError> {
    bits(token, raw)?.parse().map_err(|_| MapError::Invalid)
}

pub(super) fn bits(token: Token, raw: Option<&str>) -> Result<&str, MapError> {
    if !matches!(token, Token::Number) {
        return Err(MapError::Invalid);
    }
    raw.ok_or(MapError::Capacity)
}

pub(super) fn region(raw: &str) -> Result<RegionId, MapError> {
    let id = raw.parse().map_err(|_| MapError::Invalid)?;
    if !raw.bytes().all(|byte| byte.is_ascii_digit()) || !(1..=MAX_REGION_ID).contains(&id) {
        return Err(MapError::Invalid);
    }
    Ok(id)
}

const MAX_REGION_ID: u64 = 0x1f_ffff_ffff_ffff;

pub(super) fn derp(token: Token, raw: Option<&str>) -> Result<Option<RegionId>, MapError> {
    let text = bits(token, raw)?;
    if text == "0" {
        Ok(None)
    } else {
        region(text).map(Some)
    }
}

pub(super) fn key(raw: &str, prefix: &str) -> Result<PublicKey, MapError> {
    let hex = raw
        .strip_prefix(prefix)
        .ok_or(MapError::Invalid)?
        .as_bytes();
    if hex.len() != 64 {
        return Err(MapError::Invalid);
    }
    let mut key = [0; 32];
    for (byte, &[high, low]) in key.iter_mut().zip(hex.as_chunks::<2>().0) {
        let high = hex_digit(high).ok_or(MapError::Invalid)?;
        let low = hex_digit(low).ok_or(MapError::Invalid)?;
        *byte = (high << 4) | low;
    }
    Ok(key)
}

pub(super) fn prefix(raw: &str) -> Result<IpPrefix, MapError> {
    let (ip, bits) = raw.split_once('/').ok_or(MapError::Invalid)?;
    let ip = ip.parse().map_err(|_| MapError::Invalid)?;
    let bits = bits.parse().map_err(|_| MapError::Invalid)?;
    IpPrefix::new(ip, bits).ok_or(MapError::Invalid)
}

pub(super) fn ip_range(raw: &str) -> Result<Option<IpRange>, MapError> {
    if raw == "*" {
        return Ok(Some(IpRange::Any));
    }
    if raw
        .strip_prefix("cap:")
        .is_some_and(|name| !name.is_empty())
    {
        return Ok(None);
    }
    if let Some((first, last)) = raw.split_once('-') {
        let first: IpAddr = first.parse().map_err(|_| MapError::Invalid)?;
        let last: IpAddr = last.parse().map_err(|_| MapError::Invalid)?;
        return if first.is_ipv4() == last.is_ipv4() && first <= last {
            Ok(Some(IpRange::Inclusive { first, last }))
        } else {
            Err(MapError::Invalid)
        };
    }
    let network = if raw.contains('/') {
        prefix(raw)?
    } else {
        let ip: IpAddr = raw.parse().map_err(|_| MapError::Invalid)?;
        IpPrefix::new(ip, if ip.is_ipv4() { 32 } else { 128 }).ok_or(MapError::Invalid)?
    };
    Ok(Some(IpRange::Prefix(network)))
}

pub(super) enum Expiry {
    Clock,
    Key,
}

/// Go emits `RFC3339Nano` for `time.Time` and uses year 1 UTC as its zero value.
/// Second granularity is conservative for key expiry comparisons.
pub(super) fn expiry(raw: &str, kind: Expiry) -> Result<Option<u64>, MapError> {
    if raw == "0001-01-01T00:00:00Z" {
        return Ok(None);
    }
    let (local, suffix) = raw
        .as_bytes()
        .split_at_checked(19)
        .ok_or(MapError::Invalid)?;
    let [
        y0,
        y1,
        y2,
        y3,
        b'-',
        m0,
        m1,
        b'-',
        d0,
        d1,
        b'T',
        h0,
        h1,
        b':',
        n0,
        n1,
        b':',
        s0,
        s1,
    ] = local
    else {
        return Err(MapError::Invalid);
    };
    let year = two_digits(*y0, *y1)?
        .saturating_mul(100)
        .saturating_add(two_digits(*y2, *y3)?);
    let month = two_digits(*m0, *m1)?;
    let day = two_digits(*d0, *d1)?;
    let hour = two_digits(*h0, *h1)?;
    let minute = two_digits(*n0, *n1)?;
    let second = two_digits(*s0, *s1)?;
    if year == 0
        || !(1..=month_days(year, month)).contains(&day)
        || hour >= 24
        || minute >= 60
        || second >= 60
    {
        return Err(MapError::Invalid);
    }
    let zone = utc_zone(skip_subseconds(suffix)?)?;
    let days_this_year = (1..month).fold(day.saturating_sub(1), |days, month| {
        days.saturating_add(month_days(year, month))
    });
    let days = days_before_year(year)
        .saturating_sub(days_before_year(1970))
        .saturating_add(days_this_year);
    let local = days
        .saturating_mul(86_400)
        .saturating_add(hour.saturating_mul(3_600))
        .saturating_add(minute.saturating_mul(60))
        .saturating_add(second);
    match (u64::try_from(local.saturating_sub(zone)), kind) {
        (Ok(unix), _) => Ok(Some(unix)),
        (Err(_), Expiry::Key) => Ok(Some(0)),
        (Err(_), Expiry::Clock) => Err(MapError::Invalid),
    }
}

fn skip_subseconds(suffix: &[u8]) -> Result<&[u8], MapError> {
    let Some(digits) = suffix.strip_prefix(b".") else {
        return Ok(suffix);
    };
    let count = digits
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if !(1..=9).contains(&count) {
        return Err(MapError::Invalid);
    }
    digits.get(count..).ok_or(MapError::Invalid)
}

fn utc_zone(suffix: &[u8]) -> Result<i64, MapError> {
    match suffix {
        b"Z" => Ok(0),
        [sign @ (b'+' | b'-'), h0, h1, b':', m0, m1] => {
            let hour = two_digits(*h0, *h1)?;
            let minute = two_digits(*m0, *m1)?;
            if hour >= 24 || minute >= 60 {
                return Err(MapError::Invalid);
            }
            let offset = hour
                .saturating_mul(3_600)
                .saturating_add(minute.saturating_mul(60));
            Ok(if *sign == b'+' {
                offset
            } else {
                offset.saturating_neg()
            })
        }
        _ => Err(MapError::Invalid),
    }
}

fn two_digits(a: u8, b: u8) -> Result<i64, MapError> {
    if !a.is_ascii_digit() || !b.is_ascii_digit() {
        return Err(MapError::Invalid);
    }
    let tens = i64::from(a.saturating_sub(b'0')).saturating_mul(10);
    Ok(tens.saturating_add(i64::from(b.saturating_sub(b'0'))))
}

const fn month_days(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        _ => 0,
    }
}

const fn days_before_year(year: i64) -> i64 {
    let years = year.saturating_sub(1);
    years
        .saturating_mul(365)
        .saturating_add(years / 4)
        .saturating_sub(years / 100)
        .saturating_add(years / 400)
}
