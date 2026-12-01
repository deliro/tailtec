use core::net::Ipv4Addr;

pub const SERVER_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 4, 1);
const CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 168, 4, 2);
const SUBNET_MASK: [u8; 4] = [255, 255, 255, 0];
const LEASE_SECONDS: u32 = 90;
const MIN_REPLY_SIZE: usize = 300;
pub const BUFFER_SIZE: usize = 576;
const COOKIE: [u8; 4] = [99, 130, 83, 99];

const SUBNET_MASK_OPTION: u8 = 1;
const REQUESTED_IP_OPTION: u8 = 50;
const LEASE_OPTION: u8 = 51;
const MESSAGE_TYPE_OPTION: u8 = 53;
const SERVER_ID_OPTION: u8 = 54;
const CLIENT_ID_OPTION: u8 = 61;

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACK: u8 = 5;
const NAK: u8 = 6;
const RELEASE: u8 = 7;

#[derive(Default)]
struct Options<'a> {
    message_type: Option<u8>,
    requested_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
    client_id: Option<&'a [u8]>,
}

impl<'a> Options<'a> {
    fn parse(mut data: &'a [u8]) -> Option<Self> {
        let mut options = Self::default();
        while let Some((&code, rest)) = data.split_first() {
            match code {
                0 => {
                    data = rest;
                    continue;
                }
                255 => return Some(options),
                _ => (),
            }
            let (&length, rest) = rest.split_first()?;
            let (value, rest) = rest.split_at_checked(usize::from(length))?;
            match code {
                MESSAGE_TYPE_OPTION if options.message_type.is_none() => {
                    let [message_type] = *value else {
                        return None;
                    };
                    options.message_type = Some(message_type);
                }
                REQUESTED_IP_OPTION if options.requested_ip.is_none() => {
                    options.requested_ip = Some(address(value)?);
                }
                SERVER_ID_OPTION if options.server_id.is_none() => {
                    options.server_id = Some(address(value)?);
                }
                CLIENT_ID_OPTION if options.client_id.is_none() && value.len() >= 2 => {
                    options.client_id = Some(value);
                }
                MESSAGE_TYPE_OPTION | REQUESTED_IP_OPTION | SERVER_ID_OPTION | CLIENT_ID_OPTION => {
                    return None;
                }
                _ => (),
            }
            data = rest;
        }
        None
    }
}

struct Request<'a> {
    transaction: [u8; 4],
    flags: [u8; 2],
    client_address: Ipv4Addr,
    mac: [u8; 6],
    options: Options<'a>,
}

impl<'a> Request<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        if data.get(..4)? != [1, 1, 6, 0]
            || data.get(24..28)? != [0; 4]
            || data.get(236..240)? != COOKIE
        {
            return None;
        }
        let mac: [u8; 6] = data.get(28..34)?.try_into().ok()?;
        let first_octet = *mac.first()?;
        if mac == [0; 6] || first_octet & 1 != 0 {
            return None;
        }
        Some(Self {
            transaction: data.get(4..8)?.try_into().ok()?,
            flags: data.get(10..12)?.try_into().ok()?,
            client_address: address(data.get(12..16)?)?,
            mac,
            options: Options::parse(data.get(240..)?)?,
        })
    }

    const fn requested_address(&self) -> Option<Ipv4Addr> {
        if self.client_address.is_unspecified() {
            self.options.requested_ip
        } else if self.options.requested_ip.is_none() && self.options.server_id.is_none() {
            Some(self.client_address)
        } else {
            None
        }
    }

    fn encode(&self, message_type: u8, data: &mut [u8; BUFFER_SIZE]) -> Option<(usize, Ipv4Addr)> {
        data.fill(0);
        let client_address = if message_type == ACK {
            self.client_address
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        let destination = if client_address.is_unspecified() {
            // The UDP socket cannot unicast to a client MAC before IPv4 is configured.
            Ipv4Addr::BROADCAST
        } else {
            client_address
        };
        let (header, mut options) = data.split_at_mut_checked(240)?;
        header.get_mut(..3)?.copy_from_slice(&[2, 1, 6]);
        header.get_mut(4..8)?.copy_from_slice(&self.transaction);
        header.get_mut(10..12)?.copy_from_slice(&self.flags);
        header
            .get_mut(12..16)?
            .copy_from_slice(&client_address.octets());
        header.get_mut(28..34)?.copy_from_slice(&self.mac);
        header.get_mut(236..240)?.copy_from_slice(&COOKIE);
        options = write_option(options, MESSAGE_TYPE_OPTION, &[message_type])?;
        options = write_option(options, SERVER_ID_OPTION, &SERVER_ADDRESS.octets())?;
        if message_type != NAK {
            header
                .get_mut(16..20)?
                .copy_from_slice(&CLIENT_ADDRESS.octets());
            options = write_option(options, SUBNET_MASK_OPTION, &SUBNET_MASK)?;
            options = write_option(options, LEASE_OPTION, &LEASE_SECONDS.to_be_bytes())?;
        }
        if let Some(client_id) = self.options.client_id {
            options = write_option(options, CLIENT_ID_OPTION, client_id)?;
        }
        *options.first_mut()? = 255;
        let size = BUFFER_SIZE.saturating_sub(options.len()).saturating_add(1);
        Some((size.max(MIN_REPLY_SIZE), destination))
    }
}

fn address(bytes: &[u8]) -> Option<Ipv4Addr> {
    let octets: [u8; 4] = bytes.try_into().ok()?;
    Some(octets.into())
}

fn write_option<'a>(data: &'a mut [u8], code: u8, value: &[u8]) -> Option<&'a mut [u8]> {
    let (header, rest) = data.split_at_mut_checked(2)?;
    header.copy_from_slice(&[code, u8::try_from(value.len()).ok()?]);
    let (field, rest) = rest.split_at_mut_checked(value.len())?;
    field.copy_from_slice(value);
    Some(rest)
}

struct Lease {
    mac: [u8; 6],
    expires_ms: u64,
}

fn reply(request: &Request<'_>, lease: &mut Option<Lease>, now_ms: u64) -> Option<u8> {
    if request
        .options
        .server_id
        .is_some_and(|server| server != SERVER_ADDRESS)
    {
        return None;
    }
    if lease
        .as_ref()
        .is_some_and(|lease| lease.expires_ms <= now_ms)
    {
        *lease = None;
    }
    let owns_lease = lease.as_ref().is_some_and(|lease| lease.mac == request.mac);
    let available = owns_lease || lease.is_none();
    match request.options.message_type? {
        DISCOVER if available && request.client_address.is_unspecified() => Some(OFFER),
        REQUEST => {
            if request.requested_address()? != CLIENT_ADDRESS || !available {
                return Some(NAK);
            }
            *lease = Some(Lease {
                mac: request.mac,
                expires_ms: now_ms.saturating_add(u64::from(LEASE_SECONDS).saturating_mul(1_000)),
            });
            Some(ACK)
        }
        RELEASE
            if owns_lease
                && request.client_address == CLIENT_ADDRESS
                && request.options.server_id == Some(SERVER_ADDRESS) =>
        {
            *lease = None;
            None
        }
        _ => None,
    }
}

#[derive(Default)]
pub struct Responder {
    lease: Option<Lease>,
}

impl Responder {
    pub fn respond(
        &mut self,
        data: &[u8],
        now_ms: u64,
        response: &mut [u8; BUFFER_SIZE],
    ) -> Option<(usize, Ipv4Addr)> {
        let request = Request::parse(data)?;
        let message_type = reply(&request, &mut self.lease, now_ms)?;
        request.encode(message_type, response)
    }
}
