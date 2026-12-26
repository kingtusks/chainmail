use std::net::{Ipv4Addr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use boringtun::noise::{Tunn, TunnResult};
use proto::{Key, Packet};
use tun_rs::DeviceBuilder;

fn make_key(name: &str) -> Key {
    format!("{name:0>32}")
        .into_bytes()
        .try_into()
        .expect("name must be at most 32 bytes")
}

fn relay(socket: &UdpSocket, peer: Key, payload: &[u8]) {
    if let Err(e) = socket.send(&Packet::Data { peer, payload }.encode()) {
        eprintln!("send failed: {e}");
    }
}

struct Peer {
    ip: Ipv4Addr,
    key: Key,
    tunnel: Mutex<Tunn>,
}

fn load_peers(path: &str, private: &StaticSecret) -> std::io::Result<Vec<Peer>> {
    let text = std::fs::read_to_string(path)?;
    let mut peers = Vec::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (ip, key) = line.trim().split_once(' ').expect("expected: <ip> <key>");
        let key = parse_key(key);
        let tunnel = Tunn::new(
            private.clone(),
            PublicKey::from(key),
            None,
            Some(25),
            peers.len() as u32,
            None,
        );
        peers.push(Peer {
            ip: ip.parse().expect("bad peer ip"),
            key,
            tunnel: Mutex::new(tunnel),
        });
    }
    Ok(peers)
}

fn main() -> std::io::Result<()> {
    let usage = "usage: client keygen <file>
       client <server:port> <my-ip> <key-file> <peers-file>";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let (server, ip, key_file, peers_file) = match args[..] {
        ["keygen", path] => return keygen(path),
        [server, ip, key_file, peers_file] => (server, ip, key_file, peers_file),
        _ => panic!("{usage}"),
    };
    let ip: Ipv4Addr = ip.parse().expect(usage);
    let private = StaticSecret::from(parse_key(&std::fs::read_to_string(key_file)?));
    let key = PublicKey::from(&private).to_bytes();
    let peers = Arc::new(load_peers(peers_file, &private)?);

    let device = Arc::new(
        DeviceBuilder::new()
            .ipv4(ip, 24, None)
            .mtu(1280)
            .build_sync()?,
    );

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(server)?;
    socket.send(&Packet::Register { key }.encode())?;
    println!("{} is up as {ip} with {} peers", device.name()?, peers.len());

    let register_socket = socket.try_clone()?;
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(10));
            if let Err(e) = register_socket.send(&Packet::Register { key }.encode()) {
                eprintln!("register failed: {e}");
            }
        }
    });

    let receiver = socket.try_clone()?;
    let tun = device.clone();
    let known = peers.clone();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        loop {
            let len = match receiver.recv(&mut buf) {
                Ok(len) => len,
                Err(e) => {
                    eprintln!("receive failed: {e}");
                    thread::sleep(Duration::from_secs(1));
                    continue;
                }
            };
            let Some(Packet::Data { peer: source, payload }) = Packet::parse(&buf[..len]) else {
                continue;
            };
            let Some(peer) = known.iter().find(|peer| peer.key == source) else {
                continue;
            };

            let mut wg = peer.tunnel.lock().unwrap();
            match wg.decapsulate(None, payload, &mut out) {
                TunnResult::WriteToNetwork(reply) => {
                    relay(&receiver, peer.key, reply);
                    while let TunnResult::WriteToNetwork(queued) =
                        wg.decapsulate(None, &[], &mut out)
                    {
                        relay(&receiver, peer.key, queued);
                    }
                }
                TunnResult::WriteToTunnelV4(packet, from) if from == peer.ip => {
                    if let Err(e) = tun.send(packet) {
                        eprintln!("tun write failed: {e}");
                    }
                }
                TunnResult::Err(e) => eprintln!("wireguard: {e:?}"),
                _ => {}
            }
        }
    });

    let timer_socket = socket.try_clone()?;
    let known = peers.clone();
    thread::spawn(move || {
        let mut out = [0u8; 2048];
        loop {
            thread::sleep(Duration::from_millis(250));
            for peer in known.iter() {
                if let TunnResult::WriteToNetwork(message) =
                    peer.tunnel.lock().unwrap().update_timers(&mut out)
                {
                    relay(&timer_socket, peer.key, message);
                }
            }
        }
    });

    let mut buf = [0u8; 2048];
    let mut out = [0u8; 2048];
    loop {
        let len = device.recv(&mut buf)?;
        let packet = &buf[..len];
        if len >= 20 && packet[0] >> 4 == 4 {
            let to = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            if let Some(peer) = peers.iter().find(|peer| peer.ip == to)
                && let TunnResult::WriteToNetwork(message) =
                    peer.tunnel.lock().unwrap().encapsulate(packet, &mut out)
            {
                relay(&socket, peer.key, message);
            }
        }
    }
}
