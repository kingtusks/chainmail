use std::net::UdpSocket;

use proto::{Key, Packet};

fn main() -> std::io::Result<()> {
    let name = std::env::args().nth(1).expect("usage: client <name>");
    let key: Key = format!("{name:0>32}")
        .into_bytes()
        .try_into()
        .expect("name must be at most 32 bytes");

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("127.0.0.1:4000")?;
    socket.send(&Packet::Register { key }.encode())?;
    println!("registered as {name}, waiting");

    let mut buf = [0u8; 2048];
    loop {
        let len = socket.recv(&mut buf)?;
        if let Some(Packet::Data { peer, payload }) = Packet::parse(&buf[..len]) {
            println!(
                "from {}: {}",
                String::from_utf8_lossy(&peer),
                String::from_utf8_lossy(payload)
            );
        }
    }
}
