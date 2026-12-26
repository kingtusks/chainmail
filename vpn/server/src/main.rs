use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};

use proto::{Key, Packet};

fn main() -> std::io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:4000")?;
    println!("listening on {}", socket.local_addr()?);
    
    let mut peers: HashMap<Key, SocketAddr> = HashMap::new();
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = socket.recv_from(&mut buf)?;
        match Packet::parse(&buf[..len]) {
            Some(Packet::Register { key }) => {
                peers.insert(key, from);
                println!("{from}: registered ({} known)", peers.len());
            }
            Some(Packet::Data { peer, payload }) => match peers.get(&peer) {
                Some(to) => println!("{from}: {} bytes for {to}", payload.len()),
                None => println!("{from}: unknown destination"),
            },
            None => println!("{from}: ignored {len} bad bytes"),
        }
    }
}
