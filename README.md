# Tero Firewall ️

![Rust](https://img.shields.io/badge/built_with-Rust-dca282.svg)
![License](https://img.shields.io/badge/license-Apache-blue.svg)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)

**Tero Firewall** is a modern and lightweight firewall manager for Linux.

It is designed to be a drop-in replacement for tools like UFW, but with a strong focus on **Docker compatibility**, stability, and programmatic control via an internal API.

## Why Tero Firewall?

Standard firewalls often struggle with Docker. When Docker exposes a port, it manipulates `iptables` directly via NAT, often bypassing the `INPUT` chain where traditional firewalls (like UFW) place their rules. This exposes containers to the world even if you thought you blocked them.

## Architecture

Tero operates using two main chains in `iptables`:
1.  **`TERO-IN`**: Handles incoming traffic (hooked from `INPUT` and `DOCKER-USER`).
2.  **`TERO-OUT`**: Handles outgoing traffic (hooked from `OUTPUT`).

It ensures `localhost` (loopback) and established connections are always allowed to prevent accidental lockouts.

## Installation

### Prerequisites
* Linux (Kernel with `iptables` support).
* `iptables` installed on the system (`sudo apt install iptables`).
* Rust toolchain (if building from source).

### Build from Source

```bash
# Clone the repository
git clone [https://github.com/Host-Admin-uy/tero-firewall.git](https://github.com/Host-Admin-uy/tero-firewall.git)
cd tero-firewall

# Build release binaries
cargo build --release

# Install binaries (requires root)
sudo cp target/release/terod /usr/local/bin/
sudo cp target/release/tero /usr/local/bin/
```

### Systemd Setup (Daemon)
To keep the firewall running in the background:

1. Create `/etc/systemd/system/tero.service`:

```Ini
[Unit]
Description=Tero Firewall Daemon
After=network.target docker.service

[Service]
Type=simple
ExecStart=/usr/local/bin/terod
Restart=always
User=root
WorkingDirectory=/var/lib/tero

[Install]
WantedBy=multi-user.target
```

2. Enable and start:

```Bash
sudo mkdir -p /var/lib/tero
sudo systemctl daemon-reload
sudo systemctl enable --now tero
```

### Usage
The CLI `tero` is used to control the daemon. Root privileges are required to modify network rules.

#### Basic Controls
```Bash
# Enable the firewall (applies hooks to iptables)
sudo tero enable

# Disable the firewall (clears hooks, sets default policy to ACCEPT)
sudo tero disable

# Check status and rules
sudo tero status
sudo tero status --numbered
```

### Managing Rules
Allow incoming traffic:

```Bash
# Allow SSH (Port 22 TCP)
sudo tero allow 22

# Allow Web traffic
sudo tero allow 80
sudo tero allow 443
```

## Advanced Rules (Interfaces & IPs):
```Bash

# Allow PostgreSQL only from a specific LAN IP
sudo tero allow 5432 -s 192.168.1.50

# Deny traffic on a specific interface
sudo tero deny 8080 -i eth0
```

Outgoing Traffic: By default, rules apply to IN (Incoming). You can specify OUT:
```Bash
# Block SMTP outgoing traffic
sudo tero deny 25 --direction out
```

Deleting Rules: First, list rules with numbers, then delete by ID:
```Bash
sudo tero status --numbered
sudo tero delete 4
```

## Development
This project workspace contains two binaries:

- `src/bin/daemon.rs`: The server (`terod`). Manages SQLite and iptables.
- `src/bin/cli.rs`: The client (`tero`). Sends JSON commands via Unix Socket.

Run locally for testing:

```Bash

# Terminal 1 (Daemon) - Requires sudo for iptables access
sudo cargo run --bin terod

# Terminal 2 (Client)
sudo cargo run --bin tero -- status
```

## License
Apache License, Version 2.0 (LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0)