pub const KEY_LEN: usize = 32;
pub type Key = [u8; KEY_LEN];

const REGISTER: u8 = 0x01;
const DATA: u8 = 0x02;

#[derive(Debug, PartialEq, Eq)]
pub enum Packet<'a> {
    Register { key: Key },
    Data { peer: Key, payload: &'a [u8] },
}

impl<'a> Packet<'a> {
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        let (&kind, rest) = buf.split_first()?;
        let (&key, payload) = rest.split_first_chunk::<KEY_LEN>()?;
        match kind {
            REGISTER if payload.is_empty() => Some(Packet::Register { key }),
            DATA if !payload.is_empty() => Some(Packet::Data { peer: key, payload }),
            _ => None,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let (kind, key, payload): (u8, &Key, &[u8]) = match self {
            Packet::Register { key } => (REGISTER, key, &[]),
            Packet::Data { peer, payload } => (DATA, peer, payload),
        };
        let mut out = Vec::with_capacity(1 + KEY_LEN + payload.len());
        out.push(kind);
        out.extend_from_slice(key);
        out.extend_from_slice(payload);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        for packet in [
            Packet::Register { key: [7; KEY_LEN] },
            Packet::Data { peer: [9; KEY_LEN], payload: b"hello" },
        ] {
            assert_eq!(Packet::parse(&packet.encode()), Some(packet));
        }
    }

    #[test]
    fn rejects_malformed() {
        assert_eq!(Packet::parse(&[]), None);
        assert_eq!(Packet::parse(&[DATA; 10]), None);
        assert_eq!(Packet::parse(&[DATA; 33]), None);
        assert_eq!(Packet::parse(&[REGISTER; 34]), None);
        assert_eq!(Packet::parse(&[0xff; 40]), None);
    }
}
