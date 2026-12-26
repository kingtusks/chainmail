use std::collections::HashMap;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::thread;

use proto::{Key, Packet};

fn main() -> std::io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:4000")?;
    println!("listening on {}", socket.local_addr()?);

    let listener = TcpListener::bind("0.0.0.0:4000")?;
    thread::spawn(move || {
        for stream in listener.incoming() {
            let result = stream.and_then(|mut stream| {
                let list = std::fs::read_to_string("devices.txt")?;
                stream.write_all(list.as_bytes())
            });
            if let Err(e) = result {
                eprintln!("could not send device list: {e}");
            }
        }
    });
    let mut peers: HashMap<Key, SocketAddr> = HashMap::new();
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = socket.recv_from(&mut buf)?;
        match Packet::parse(&buf[..len]) {
            Some(Packet::Register { key }) => {
                peers.insert(key, from);
                println!("{from}: registered ({} known)", peers.len());
            }
            Some(Packet::Data { peer, payload }) => {
                let source = peers
                    .iter()
                    .find(|(_, addr)| **addr == from)
                    .map(|(key, _)| *key);

                match (source, peers.get(&peer)) {
                    (Some(source), Some(&to)) => {
                        let out = Packet::Data { peer: source, payload }.encode();
                        if let Err(e) = socket.send_to(&out, to) {
                            println!("{from}: send to {to} failed: {e}");
                        } else {
                            println!("{from}: forwarded {} bytes to {to}", payload.len());
                        }
                    }
                    (None, _) => println!("{from}: sender not registered"),
                    (_, None) => println!("{from}: unknown destination"),
                }
            }
            None => println!("{from}: ignored {len} bad bytes"),
        }
    }
}
