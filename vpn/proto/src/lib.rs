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
}
