use std::collections::HashMap;
use std::error::Error;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::Duration;

use proto::{Key, Packet};

fn send_list(mut stream: TcpStream, private: &[u8]) -> Result<(), Box<dyn Error>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut noise = snow::Builder::new("Noise_IK_25519_ChaChaPoly_BLAKE2s".parse()?)
        .prologue(b"mesh list v1")?
        .local_private_key(private)?
        .build_responder()?;

    let mut request = Vec::new();
    (&mut stream).take(1024).read_to_end(&mut request)?;
    let mut buf = vec![0u8; 65535];
    noise.read_message(&request, &mut buf)?;

    let client = hex::encode(noise.get_remote_static().ok_or("no client key")?);
    let list = std::fs::read_to_string("devices.txt")?;
    if !list.lines().any(|line| line.split_whitespace().nth(1) == Some(client.as_str())) {
        return Err(format!("unknown device {client}").into());
    }

    let len = noise.write_message(list.as_bytes(), &mut buf)?;
    stream.write_all(&buf[..len])?;
    Ok(())
}

fn main() -> std::io::Result<()> {
    let socket = UdpSocket::bind("0.0.0.0:4000")?;
    println!("listening on {}", socket.local_addr()?);

    let text = std::fs::read_to_string("server.key")?;
    let private = hex::decode(text.trim()).expect("server.key is not valid hex");
    let listener = TcpListener::bind("0.0.0.0:4000")?;
    thread::spawn(move || {
        for stream in listener.incoming() {
            let result = stream
                .map_err(Box::<dyn Error>::from)
                .and_then(|stream| send_list(stream, &private));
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
