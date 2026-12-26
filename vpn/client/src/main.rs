use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;
use std::thread;

use proto::{Key, Packet};
use tun_rs::DeviceBuilder;

fn make_key(name: &str) -> Key {
    format!("{name:0>32}")
        .into_bytes()
        .try_into()
        .expect("name must be at most 32 bytes")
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

    //server -> tun
    let receiver = socket.try_clone()?;
    let tun = device.clone();
    thread::spawn(move || {
        let mut buf = [0u8; 2048];
        loop {
            let len = receiver.recv(&mut buf).expect("receive failed");
            if let Some(Packet::Data { payload, .. }) = Packet::parse(&buf[..len])
                && let Err(e) = tun.send(payload)
            {
                eprintln!("tun write failed: {e}");
            }
        }
    });

    //tun -> server
    let mut buf = [0u8; 2048];
    loop {
        let len = device.recv(&mut buf)?;
        let packet = &buf[..len];
        if len >= 20 && packet[0] >> 4 == 4 {
            let to = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            let peer = make_key(&to.to_string());
            socket.send(&Packet::Data { peer, payload: packet }.encode())?;
        }
    }
}
