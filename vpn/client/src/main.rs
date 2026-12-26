use std::io::BufRead;
use std::net::UdpSocket;
use std::thread;

use proto::{Key, Packet};

fn make_key(name: &str) -> Key {
    format!("{name:0>32}")
        .into_bytes()
        .try_into()
        .expect("name must be at most 32 bytes")
}

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let name = args.next().expect("usage: client <name> <peer>");
    let peer_name = args.next().expect("usage: client <name> <peer>");
    let peer = make_key(&peer_name);

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("127.0.0.1:4000")?;
    socket.send(&Packet::Register { key: make_key(&name) }.encode())?;
    println!("registered as {name}, type to message {peer_name}");

    let receiver = socket.try_clone()?;
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let len = receiver.recv(&mut buf).expect("receive failed");
            if let Some(Packet::Data { payload, .. }) = Packet::parse(&buf[..len]) {
                println!("{peer_name}: {}", String::from_utf8_lossy(payload));
            }
        }
    });

    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if !line.is_empty() {
            socket.send(&Packet::Data { peer, payload: line.as_bytes() }.encode())?;
        }
    }
    Ok(())
}
