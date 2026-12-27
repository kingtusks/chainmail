//! UDP packet format shared by the relay and the client.
//!
//! Register: [0x01][key, 32 bytes][time, 8 bytes][MAC, 32 bytes]
//! Data:     [0x02][peer's key, 32 bytes][WireGuard packet]

use blake2::Blake2sMac256;
use blake2::digest::{KeyInit, Mac};

pub const KEY_LEN: usize = 32;
pub type Key = [u8; KEY_LEN];

const REGISTER: u8 = 0x01;
const DATA: u8 = 0x02;

#[derive(Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Register { key: Key, time: u64, mac: [u8; 32] },
    Data { peer: Key, payload: &'a [u8] },
}

impl<'a> Packet<'a> {
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = buf.split_first()?;
        let (&key, payload) = rest.split_first_chunk::<KEY_LEN>()?;
        match kind {
            REGISTER => {
                let (&time, mac) = payload.split_first_chunk::<8>()?;
                Some(Packet::Register {
                    key,
                    time: u64::from_be_bytes(time),
                    mac: mac.try_into().ok()?,
                })
            }
            DATA if !payload.is_empty() => Some(Packet::Data { peer: key, payload }),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Packet::Register { key, time, mac } => {
                out.push(REGISTER);
                out.extend_from_slice(key);
                out.extend_from_slice(&time.to_be_bytes());
                out.extend_from_slice(mac);
            }
            Packet::Data { peer, payload } => {
                out.push(DATA);
                out.extend_from_slice(peer);
                out.extend_from_slice(payload);
            }
        }
        out
    }
}

fn mac_of(secret: &[u8; 32], key: &Key, time: u64) -> Blake2sMac256 {
    let mut mac = <Blake2sMac256 as KeyInit>::new(secret.into());
    mac.update(b"mesh register v1");
    mac.update(key);
    mac.update(&time.to_be_bytes());
    mac
}

/// Builds a Register packet. `secret` is shared by one device and the server.
pub fn register(secret: &[u8; 32], key: Key, time: u64) -> Vec<u8> {
    let mac = mac_of(secret, &key, time).finalize().into_bytes().into();
    Packet::Register { key, time, mac }.encode()
}

/// True if the MAC was made with this secret, key and time.
pub fn verify_register(secret: &[u8; 32], key: &Key, time: u64, mac: &[u8; 32]) -> bool {
    mac_of(secret, key, time).verify_slice(mac).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_needs_the_right_secret() {
        let bytes = register(&[1; 32], [7; KEY_LEN], 42);
        let Some(Packet::Register { key, time, mac }) = Packet::parse(&bytes) else {
            panic!("not a register packet");
        };
        assert!(verify_register(&[1; 32], &key, time, &mac));
        assert!(!verify_register(&[2; 32], &key, time, &mac));
        assert!(!verify_register(&[1; 32], &key, time + 1, &mac));
    }

    #[test]
    fn data_round_trip() {
        let packet = Packet::Data { peer: [9; KEY_LEN], payload: b"hello" };
        assert_eq!(Packet::parse(&packet.encode()), Some(packet));
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(Packet::parse(&[]), None);
        assert_eq!(Packet::parse(&[DATA; 33]), None); //no payload
        assert_eq!(Packet::parse(&[REGISTER; 34]), None); //too short
        assert_eq!(Packet::parse(&[0xff; 40]), None); //unknown type
    }
}
