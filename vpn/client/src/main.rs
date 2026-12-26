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

//wraps wireguard bytes in our relay format and sends them to the server
fn relay(socket: &UdpSocket, peer: Key, payload: &[u8]) {
    if let Err(e) = socket.send(&Packet::Data { peer, payload }.encode()) {
        eprintln!("send failed: {e}");
    }
}

fn main() -> std::io::Result<()> {
    let usage = "usage: client <server:port> <my-ip>";
    let mut args = std::env::args().skip(1);
    let server = args.next().expect(usage);
    let ip: Ipv4Addr = args.next().expect(usage).parse().expect(usage);

    let device = Arc::new(
        DeviceBuilder::new()
            .ipv4(ip, 24, None)
            .mtu(1280)
            .build_sync()?,
    );

    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.connect(server)?;
    let key = make_key(&ip.to_string());
    socket.send(&Packet::Register { key }.encode())?;
    println!("{} is up as {ip}", device.name()?);

    //register again every 10 seconds
    let register_socket = socket.try_clone()?;
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(10));
            if let Err(e) = register_socket.send(&Packet::Register { key }.encode()) {
                eprintln!("register failed: {e}");
            }
        }
    });

    let tunnel = Arc::new(Mutex::new(Tunn::new(
        private,
        PublicKey::from(peer),
        None,     //preshared key
        Some(25), //keepalive (secs)
        0,        //session index, one tunnel so far
        None,     //rate limiter
    )));

    //server -> decrypt -> tun
    let receiver = socket.try_clone()?;
    let tun = device.clone();
    let wg = tunnel.clone();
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

            if source != peer {
                continue;
            }

            let mut wg = wg.lock().unwrap();
            match wg.decapsulate(None, payload, &mut out) {
                //a handshake reply and anything that was waiting for it
                TunnResult::WriteToNetwork(reply) => {
                    relay(&receiver, peer, reply);
                    while let TunnResult::WriteToNetwork(queued) =
                        wg.decapsulate(None, &[], &mut out)
                    {
                        relay(&receiver, peer, queued);
                    }
                }

                //a decrypted packet
                //peer can only use its own vpn ip.
                TunnResult::WriteToTunnelV4(packet, from) if from == peer_ip => {
                    if let Err(e) = tun.send(packet) {
                        eprintln!("tun write failed: {e}");
                    }
                }
                TunnResult::Err(e) => eprintln!("wireguard: {e:?}"),
                _ => {}
            }
        }
    });

    //handshake retries, rekeying and keepalives
    let timer_socket = socket.try_clone()?;
    let wg = tunnel.clone();
    thread::spawn(move || {
        let mut out = [0u8; 2048];
        loop {
            thread::sleep(Duration::from_millis(250));
            if let TunnResult::WriteToNetwork(message) = wg.lock().unwrap().update_timers(&mut out) {
                relay(&timer_socket, peer, message);
            }
        }
    });

    //tun -> encrypt -> server
    let mut buf = [0u8; 2048];
    let mut out = [0u8; 2048];
    loop {
        let len = device.recv(&mut buf)?;
        let packet = &buf[..len];
        if len >= 20 && packet[0] >> 4 == 4 {
            let to = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            if to == peer_ip
                && let TunnResult::WriteToNetwork(message) =
                    tunnel.lock().unwrap().encapsulate(packet, &mut out)
            {
                relay(&socket, peer, message);
            }
        }
    }
}
