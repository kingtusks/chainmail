use std::net::Ipv4Addr;

use tun_rs::DeviceBuilder;

//no chat for a bit cus
fn main() -> std::io::Result<()> {
    let device = DeviceBuilder::new()
        .ipv4(Ipv4Addr::new(10, 77, 0, 1), 24, None)
        .mtu(1280)
        .build_sync()?;
    println!("created {}", device.name()?);

    let mut buf = [0u8; 2048];
    loop {
        let len = device.recv(&mut buf)?;
        let packet = &buf[..len];
        if len >= 20 && packet[0] >> 4 == 4 {
            let to = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
            println!("{len} bytes to {to}");
        }
    }
}
