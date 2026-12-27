# chainmail

A small self-hosted mesh VPN written in Rust. Each device gets a private IP on `10.77.0.0/24`, and devices reach each other through a server you run. Traffic between devices is encrypted end to end with WireGuard (via `boringtun`).

It is a learning project and has not been security audited.

## How it works

```
app -> TUN -> client (encrypt) -> server (relay) -> client (decrypt) -> TUN -> app
```

- **Device list:** clients download it from the server over a Noise-encrypted TCP connection, and refresh it every 30 seconds.
- **Relay:** the server forwards WireGuard packets over UDP. It cannot decrypt them.
- **Joining:** a new device presents a one-time token and is assigned an IP.
- **Relay access:** each registration carries a MAC proving the device holds its private key.

| Crate | Contents |
|---|---|
| `proto` | UDP packet format shared by both sides |
| `server` | Device list, join tokens and relay |
| `client` | TUN device and WireGuard sessions |

## Requirements

- A recent stable Rust toolchain
- **Server:** Linux, reachable by the clients on port 4000 (both TCP and UDP)
- **Client:** Linux with root access. macOS and Windows are untested. Windows also needs `wintun.dll` and an Administrator terminal.

## Build

```sh
cargo build --release
cargo test
```

## Setup

### 1. Server

Run these in the folder where the server will keep its files.

```sh
/path/to/client keygen server.key    # prints the server's public key
/path/to/server token                # prints a join token
/path/to/server                      # starts listening
```

### 2. Each device

```sh
/path/to/client keygen device.key
sudo /path/to/client SERVER_IP:4000 device.key SERVER_PUBLIC_KEY TOKEN
```

The token is needed only the first time. After that, leave it off. Make a new token for every device.

### 3. Connect

```sh
ping 10.77.0.2
ssh user@10.77.0.2
```

## Server files

| File | Contents |
|---|---|
| `server.key` | Server private key. Keep it secret. |
| `devices.txt` | One `IP PUBLIC_KEY` per line. Delete a line to remove a device. |
| `tokens.txt` | Unused join tokens |

Do not commit any of these, or any `*.key` file.

## Running on boot (Linux)

Run the server and client as systemd services with `Restart=always`.

- Set the server's `WorkingDirectory` to the folder holding its files.
- The client needs root. Join once by hand with a token, then leave the token out of `ExecStart`.

## Limitations

- All traffic goes through the server. There are no direct device-to-device connections yet.
- IPv4 only, up to 254 devices.
- Devices are addressed by IP, with no names.
- Join tokens do not expire until used.
- Registration needs device clocks within 5 minutes of the server's.
- Not post-quantum secure.
