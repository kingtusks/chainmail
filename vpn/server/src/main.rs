use std::collections::HashMap;
use std::error::Error;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use proto::{Key, Packet};
use x25519_dalek::{PublicKey, StaticSecret};

const MAX_CLOCK_SKEW_MS: u64 = 5 * 60 * 1000;

fn create_token() -> std::io::Result<()> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("no randomness available");
    let token = hex::encode(bytes);

    let mut file = OpenOptions::new().create(true).append(true).open("tokens.txt")?;
    writeln!(file, "{token}")?;
    println!("{token}");
    Ok(())
}

fn use_token(token: &str) -> std::io::Result<bool> {
    let tokens = std::fs::read_to_string("tokens.txt").unwrap_or_default();
    if !tokens.lines().any(|line| line == token) {
        return Ok(false);
    }
    let rest: String = tokens
        .lines()
        .filter(|line| *line != token)
        .map(|line| format!("{line}\n"))
        .collect();
    std::fs::write("tokens.txt", rest)?;
    Ok(true)
}

fn add_device(list: &mut String, key: &str) -> Result<(), Box<dyn Error>> {
    let ip = (1..255)
        .map(|n| format!("10.77.0.{n}"))
        .find(|ip| !list.lines().any(|line| line.split_whitespace().next() == Some(ip)))
        .ok_or("no free IPs left")?;

    if !list.is_empty() && !list.ends_with('\n') {
        list.push('\n');
    }
    list.push_str(&format!("{ip} {key}\n"));
    std::fs::write("devices.txt", list)?;
    println!("added a device as {ip}");
    Ok(())
}

fn send_list(mut stream: TcpStream, private: &[u8]) -> Result<(), Box<dyn Error>> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let mut noise = snow::Builder::new("Noise_IK_25519_ChaChaPoly_BLAKE2s".parse()?)
        .prologue(b"mesh list v1")?
        .local_private_key(private)?
        .build_responder()?;

    let mut request = Vec::new();
    (&mut stream).take(1024).read_to_end(&mut request)?;
    let mut buf = vec![0u8; 65535];
    let len = noise.read_message(&request, &mut buf)?;
    let token = String::from_utf8(buf[..len].to_vec())?;
    let client = hex::encode(noise.get_remote_static().ok_or("no client key")?);
    let mut list = std::fs::read_to_string("devices.txt").unwrap_or_default();
    let known = list
        .lines()
        .any(|line| line.split_whitespace().nth(1) == Some(client.as_str()));

    if !known {
        if !use_token(&token)? {
            return Err(format!("unknown device {client}").into());
        }
        add_device(&mut list, &client)?;
    }

    let len = noise.write_message(list.as_bytes(), &mut buf)?;
    stream.write_all(&buf[..len])?;
    Ok(())
}

fn is_listed(key: &Key) -> bool {
    let key = hex::encode(key);
    let list = std::fs::read_to_string("devices.txt").unwrap_or_default();
    list.lines()
        .any(|line| line.split_whitespace().nth(1) == Some(key.as_str()))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is before 1970")
        .as_millis() as u64
}

fn main() -> std::io::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("token") {
        return create_token();
    }

    let socket = UdpSocket::bind("0.0.0.0:4000")?;
    println!("listening on {}", socket.local_addr()?);

    let text = std::fs::read_to_string("server.key")?;
    let private = hex::decode(text.trim()).expect("server.key is not valid hex");
    let bytes: [u8; 32] = private.as_slice().try_into().expect("server.key must be 32 bytes");
    let relay_key = StaticSecret::from(bytes);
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
    let mut last_seen: HashMap<Key, u64> = HashMap::new();
    let mut buf = [0u8; 2048];
    loop {
        let (len, from) = socket.recv_from(&mut buf)?;
        match Packet::parse(&buf[..len]) {
            Some(Packet::Register { key, time, mac }) => {
                if !is_listed(&key) {
                    peers.remove(&key);
                    println!("{from}: rejected, not in devices.txt");
                    continue;
                }
                let secret = relay_key.diffie_hellman(&PublicKey::from(key)).to_bytes();
                let fresh = now_ms().abs_diff(time) <= MAX_CLOCK_SKEW_MS
                    && last_seen.get(&key).is_none_or(|&last| time > last);
                if !fresh || !proto::verify_register(&secret, &key, time, &mac) {
                    println!("{from}: rejected, bad proof or old timestamp");
                    continue;
                }
                last_seen.insert(key, time);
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
