use std::net::UdpSocket;

use proto::Packet;

fn main() -> std::io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:4000")?;
    println!("listening on {}", socket.local_addr()?);

    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = socket.recv_from(&mut buf)?;
        match Packet::parse(&buf[..len]) {
            Some(Packet::Register { key }) => {
                println!("{from}: register, key starts {:02x?}", &key[..4]);
            }
            Some(Packet::Data { peer, payload }) => {
                println!("{from}: {} bytes for {:02x?}", payload.len(), &peer[..4]);
            }
            None => println!("{from}: ignored {len} bad bytes"),
        }
    }
}
