use std::error::Error;
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use proto::{Key, Packet};
use tun_rs::DeviceBuilder;

fn keygen(path: &str) -> std::io::Result<()> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("no randomness available");

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)?
        .write_all(hex::encode(bytes).as_bytes())?;

    let public = PublicKey::from(&StaticSecret::from(bytes));
    println!("{}", hex::encode(public.as_bytes()));
    Ok(())
}

fn parse_key(text: &str) -> Key {
    let mut key = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut key).expect("a key is 64 hex characters");
    key
}

fn relay(socket: &UdpSocket, peer: Key, payload: &[u8]) {
    if let Err(e) = socket.send(&Packet::Data { peer, payload }.encode()) {
        eprintln!("send failed: {e}");
    }
}

fn register(socket: &UdpSocket, secret: &[u8; 32], key: Key) {
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is before 1970")
        .as_millis() as u64;
    if let Err(e) = socket.send(&proto::register(secret, key, time)) {
        eprintln!("register failed: {e}");
    }
}

struct Peer {
    ip: Ipv4Addr,
    key: Key,
    tunnel: Mutex<Tunn>,
}

fn fetch_list(
    server: &str,
    private: &StaticSecret,
    server_key: Key,
    token: &str,
) -> Result<String, Box<dyn Error>> {
    let mut noise = snow::Builder::new("Noise_IK_25519_ChaChaPoly_BLAKE2s".parse()?)
        .prologue(b"mesh list v1")?
        .local_private_key(&private.to_bytes())?
        .remote_public_key(&server_key)?
        .build_initiator()?;
    let mut buf = vec![0u8; 65535];

    let mut stream = TcpStream::connect(server)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let len = noise.write_message(token.as_bytes(), &mut buf)?;
    stream.write_all(&buf[..len])?;
    stream.shutdown(Shutdown::Write)?;

    let mut reply = Vec::new();
    stream.read_to_end(&mut reply)?;
    let len = noise.read_message(&reply, &mut buf)?;
    Ok(String::from_utf8(buf[..len].to_vec())?)
}

static NEXT_INDEX: AtomicU32 = AtomicU32::new(0);

type Peers = Arc<RwLock<Vec<Arc<Peer>>>>;

fn load_devices(
    list: &str,
    private: &StaticSecret,
    old: &[Arc<Peer>],
) -> (Ipv4Addr, Vec<Arc<Peer>>) {
    let my_key = PublicKey::from(private).to_bytes();
    let mut my_ip = None;
    let mut peers = Vec::new();
    for line in list.lines().filter(|line| !line.trim().is_empty()) {
        let (ip, key) = line.trim().split_once(' ').expect("expected: <ip> <key>");
        let ip = ip.parse().expect("bad device ip");
        let key = parse_key(key);
        if key == my_key {
            my_ip = Some(ip);
            continue;
        }
        if let Some(peer) = old.iter().find(|peer| peer.key == key && peer.ip == ip) {
            peers.push(peer.clone());
            continue;
        }
        let tunnel = Tunn::new(
            private.clone(),
            PublicKey::from(key),
            None,
            Some(25),
            NEXT_INDEX.fetch_add(1, Ordering::Relaxed),
            None,
        );
        peers.push(Arc::new(Peer {
            ip,
            key,
            tunnel: Mutex::new(tunnel),
        }));
    }
    (
        my_ip.expect("this device is not in the server's list"),
        peers,
    )
}

fn find_peer(peers: &Peers, matches: impl Fn(&Peer) -> bool) -> Option<Arc<Peer>> {
    peers
        .read()
        .unwrap()
        .iter()
        .find(|peer| matches(peer))
        .cloned()
}

fn main() -> std::io::Result<()> {
    let usage = "usage: client keygen <file>
       client <server:port> <key-file> <server-public-key> [join-token]";
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();

    let (server, key_file, server_key, token) = match args[..] {
        ["keygen", path] => return keygen(path),
        [server, key_file, server_key] => (server, key_file, server_key, ""),
        [server, key_file, server_key, token] => (server, key_file, server_key, token),
        _ => panic!("{usage}"),
    };
    let private = StaticSecret::from(parse_key(&std::fs::read_to_string(key_file)?));
    let key = PublicKey::from(&private).to_bytes();
    let list = fetch_list(server, &private, parse_key(server_key), token)
        .expect("could not get the device list (is this device on it?)");
    let (ip, peers) = load_devices(&list, &private, &[]);
    let peers: Peers = Arc::new(RwLock::new(peers));

    let device = Arc::new(
        DeviceBuilder::new()
            .ipv4(ip, 24, None)
            .mtu(1280)
            .build_sync()?,
    );

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(server)?;
    let server_public = PublicKey::from(parse_key(server_key));
    let secret = private.diffie_hellman(&server_public).to_bytes();
    register(&socket, &secret, key);
    println!(
        "{} is up as {ip} with {} peers",
        device.name()?,
        peers.read().unwrap().len()
    );

    let register_socket = socket.try_clone()?;
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(10));
            register(&register_socket, &secret, key);
        }
    });

    let server_address = server.to_string();
    let server_key = parse_key(server_key);
    let my_private = private.clone();
    let shared = peers.clone();
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(30));
            match fetch_list(&server_address, &my_private, server_key, "") {
                Ok(list) => {
                    let old = shared.read().unwrap().clone();
                    let (_, new) = load_devices(&list, &my_private, &old);
                    if new.len() != old.len() {
                        println!("peer list updated: {} peers", new.len());
                    }
                    *shared.write().unwrap() = new;
                }
                Err(e) => eprintln!("could not refresh the peer list: {e}"),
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
            let Some(Packet::Data {
                peer: source,
                payload,
            }) = Packet::parse(&buf[..len])
            else {
                continue;
            };
            let Some(peer) = find_peer(&known, |peer| peer.key == source) else {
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
            let current = known.read().unwrap().clone();
            for peer in current {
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
            if let Some(peer) = find_peer(&peers, |peer| peer.ip == to)
                && let TunnResult::WriteToNetwork(message) =
                    peer.tunnel.lock().unwrap().encapsulate(packet, &mut out)
            {
                relay(&socket, peer.key, message);
            }
        }
    }
}
