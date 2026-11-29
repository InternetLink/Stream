# Stream

[![Rust](https://img.shields.io/badge/Rust-1.70+-orange.svg)](https://www.rust-lang.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

High-performance IPv4 SNI/HTTP transparent proxy written in Rust. Designed to work with SmartDNS for domain-based traffic routing.

## How It Works

```
SmartDNS resolves target domains → Stream's IP
    ↓
Client connects to Stream (:443 / :80)
    ↓
Stream extracts real destination (SNI / Host header)
    ↓
Stream dials upstream directly → splice zero-copy relay
```

Stream is a **transparent proxy** — clients don't know they're being proxied. SmartDNS handles domain routing by resolving configured domains to Stream's IP. Stream then reads the real destination from TLS SNI or HTTP Host header and relays traffic to the actual upstream server.

## Features

- **TLS/SNI Transparent Proxy** — Parses TLS ClientHello to extract SNI hostname, connects upstream on `:443`
- **HTTP Transparent Proxy** — Reads `Host` header for plain HTTP, supports `CONNECT` method for HTTPS tunneling
- **Splice Zero-Copy Relay** — Uses Linux `splice(2)` syscall for kernel-level data transfer with zero user-space copying. Falls back to `tokio::io::copy_bidirectional` on non-Linux platforms
- **Management API** — RESTful API powered by [axum](https://github.com/tokio-rs/axum) with Bearer token authentication
- **CIDR Whitelist** — IP-based access control with runtime add/remove via API
- **Connection Management** — 30s connect timeout, 5min idle timeout, active connection tracking
- **Structured Logging** — [tracing](https://github.com/tokio-rs/tracing) with optional file output and rotation
- **Memory Protection** — Whitelist capped at 10,000 entries, API body limited to 1MB

## Build

```bash
# Development
cargo build

# Release (with LTO + strip, ~3MB binary)
cargo build --release

# Cross-compile for Linux x86_64
cargo build --release --target x86_64-unknown-linux-gnu

# Run tests
cargo test
```

## Usage

```bash
# Default config: stream.json in current directory
./stream

# Custom config path
./stream -c /etc/stream/stream.json

# Show help
./stream --help
```

## Configuration

Create `stream.json`:

```json
{
  "api": {
    "enabled": true,
    "listen": ":8888",
    "secret": ["your-secret-token"]
  },
  "tcp": {
    "http": [":80"],
    "tls": [":443"]
  },
  "whitelist": [
    "0.0.0.0/0"
  ],
  "log": {
    "level": "info",
    "filename": ""
  },
  "timeouts": {
    "connect": 30,
    "idle": 300
  }
}
```

### Configuration Reference

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `api.listen` | string | `:8888` | Management API listen address |
| `api.secret` | string[] | `[]` | Bearer tokens for API authentication |
| `tcp.http` | string[] | `[]` | HTTP proxy listen addresses |
| `tcp.tls` | string[] | `[]` | TLS/SNI proxy listen addresses |
| `whitelist` | string[] | `[]` | Allowed client CIDRs (empty = allow all) |
| `log.level` | string | `info` | Log level: `debug`, `info`, `warn`, `error` |
| `log.filename` | string | `""` | Log file path (empty = stdout) |
| `timeouts.connect` | u64 | `30` | Connection timeout in seconds |
| `timeouts.idle` | u64 | `300` | Idle connection timeout in seconds |

## API

All endpoints require the `Authorization: Bearer <secret>` header.

### Status

```bash
curl -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8888/api/status
```
```json
{
  "version": "v4.0.1",
  "uptime_secs": 3600,
  "active_connections": 42,
  "whitelist_count": 3
}
```

### Hot Reload

```bash
curl -X POST -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8888/api/reload
```

### Whitelist Management

```bash
# List
curl -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8888/api/whitelist

# Add
curl -X POST -H "Authorization: Bearer your-secret-token" \
  -H "Content-Type: application/json" \
  -d '{"cidr":"10.0.0.0/8"}' \
  http://127.0.0.1:8888/api/whitelist

# Remove
curl -X DELETE -H "Authorization: Bearer your-secret-token" \
  http://127.0.0.1:8888/api/whitelist/10.0.0.0%2F8
```

### Active Connections

```bash
curl -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8888/api/connections
```

## Deployment

### systemd

```bash
# Copy binary
sudo cp target/release/stream /usr/local/bin/

# Create config directory
sudo mkdir -p /etc/stream
sudo cp stream.json /etc/stream/

# Install service
sudo cp stream.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now stream

# Check status
sudo systemctl status stream
sudo journalctl -u stream -f
```

### SmartDNS Integration

Configure SmartDNS to resolve target domains to Stream's IP:

```conf
# /etc/smartdns/smartdns.conf
address /example.com/STREAM_SERVER_IP
address /target-domain.com/STREAM_SERVER_IP
```

## Architecture

```
src/
├── main.rs          # CLI + initialization + signal handling
├── config.rs        # Configuration deserialization
├── api.rs           # axum Management API + Bearer auth
├── proxy/
│   ├── mod.rs       # Module declarations
│   ├── tls.rs       # TLS/SNI transparent proxy
│   └── http.rs      # HTTP transparent proxy
├── relay.rs         # Bidirectional relay (splice zero-copy)
├── dialer.rs        # socket2 dialer (Keepalive + NoDelay)
└── whitelist.rs     # CIDR whitelist with CRUD
```

## License

MIT
