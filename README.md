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
- **Splice Zero-Copy Relay** — Uses Linux `splice(2)` syscall for kernel-level data transfer with zero user-space copying. Falls back to a user-space copy loop on non-Linux platforms, or on Linux when the splice pipes cannot be created
- **Management API** — RESTful API powered by [axum](https://github.com/tokio-rs/axum) with Bearer token authentication
- **CIDR Whitelist** — IP-based access control with runtime add/remove via API
- **Target Restrictions** — By default refuses to dial loopback, private, link-local (incl. cloud metadata `169.254.169.254`), CGNAT and other special-purpose ranges, and any address configured on this host itself, checked against the resolved IP. Public IPs that reach this host only through NAT cannot be detected automatically and must be listed in `deny_targets` (see [Target Restrictions](#target-restrictions))
- **Connection Management** — 30s connect timeout, 5min idle timeout (a connection is closed only after no data has moved in either direction for that long), concurrent connection limit, active connection tracking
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
  },
  "limits": {
    "max_connections": 0
  },
  "allow_private_targets": false,
  "deny_targets": []
}
```

### Configuration Reference

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `api.enabled` | bool | `false` | Enable the management API |
| `api.listen` | string | `:8888` | Management API listen address |
| `api.secret` | string[] | `[]` | Bearer tokens for API authentication (empty = **no authentication**, a warning is logged at startup) |
| `tcp.http` | string[] | `[]` | HTTP proxy listen addresses |
| `tcp.tls` | string[] | `[]` | TLS/SNI proxy listen addresses |
| `whitelist` | string[] | `[]` | Allowed client CIDRs or bare IPs (empty = allow all). Any invalid entry is an error, see below |
| `log.level` | string | `info` | Log level: `debug`, `info`, `warn`, `error` |
| `log.filename` | string | `""` | Log file path (empty = stdout) |
| `timeouts.connect` | u64 | `30` | Overall upstream dial deadline in seconds, covering DNS resolution and all connection attempts (at most 2 IPv4 + 2 IPv6 addresses, IPv4 first; each attempt except the last gets at most half the remaining time). Also bounds the first write of buffered client data to the upstream |
| `timeouts.idle` | u64 | `300` | Idle timeout in seconds: a connection is closed after no data has moved in either direction for this long |
| `limits.max_connections` | u64 | `0` | Maximum concurrent proxied connections (TLS + HTTP combined). `0` = auto: `RLIMIT_NOFILE` soft limit / 8 (minimum 64) on Linux, 4096 elsewhere. The effective value is logged at startup. Excess connections wait in the kernel accept backlog |
| `allow_private_targets` | bool | `false` | Allow dialing the special-purpose ranges and this host's own addresses listed under [Target Restrictions](#target-restrictions) |
| `deny_targets` | string[] | `[]` | CIDRs or bare IPs that are always refused, regardless of `allow_private_targets`. Use it for this host's public IPs behind 1:1 NAT. Any invalid entry is a startup error |

### Target Restrictions

The SNI, `Host` header and `CONNECT` target are chosen by the client, so Stream checks every **resolved** IP address (not the hostname) before dialing. With `allow_private_targets: false` (the default) it refuses:

- IPv4: `0.0.0.0/8`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `192.0.0.0/24`, `198.18.0.0/15`, `224.0.0.0/4`, `240.0.0.0/4` (incl. `255.255.255.255`)
- IPv6: `::1`, `::`, `fc00::/7`, `fe80::/10`, `fec0::/10`, `ff00::/8`, `64:ff9b:1::/48`
- IPv6 forms that embed an IPv4 address are judged by the embedded address: IPv4-mapped `::ffff:0:0/96`, IPv4-translated `::ffff:0:0:0/96`, IPv4-compatible `::/96`, NAT64 `64:ff9b::/96`, 6to4 `2002::/16`
- **Any address configured on this host**, including public ones. This prevents the proxy from dialing itself (an SNI or `CONNECT` naming the server's own IP would otherwise loop until all connection slots are used) and from reaching the management API or other local services. Detection normally uses a bind probe (an address that a UDP socket can bind to is local); see the `ip_nonlocal_bind` caveat below for the fallback. Only the addresses that will actually be tried (at most 2 IPv4 + 2 IPv6) are probed.

Caveats:

- **NAT:** a public IP that reaches this host only through 1:1 NAT (common on cloud VMs) is not configured on any interface, so the probe cannot see it. List such addresses in `deny_targets`.
- **Containers:** the same applies when Stream runs in a container with published ports (e.g. Docker `-p 443:443`). A connection to the host's public IP hairpins back into the container through the port mapping, but that IP is not configured inside the container. List the host's public IP(s) in `deny_targets`.
- **`ip_nonlocal_bind` / bind restrictions:** at startup Stream checks, separately for IPv4 and IPv6, that the bind probe answers "not local" for a documentation address (`192.0.2.1`, `2001:db8::1`). If it does not (for example `net.ipv4.ip_nonlocal_bind=1` makes every address bindable, or a sandbox makes `bind` fail with `EPERM`), Stream switches that address family to a connect probe: a UDP socket is `connect`ed to the target (a route lookup only, nothing is sent) and the target is local when the kernel picks it as the source address. A warning names the probe in use and why. Stream refuses to start only if neither probe gives a correct answer. An address family the host does not support at all (e.g. IPv6 disabled in the kernel) is logged and its targets are refused. The connect probe can miss an address that is local only because a whole prefix is routed to `lo` (e.g. `ip addr add 203.0.113.0/24 dev lo`); list such prefixes in `deny_targets`.
- If the probe cannot run (for example the process is out of file descriptors), the target is refused rather than allowed.

`deny_targets` always applies, also when `allow_private_targets` is `true`, and also to IPv6 forms that embed a denied IPv4 address.

SNI and `Host` values are additionally rejected before dialing or logging if they contain anything other than ASCII letters, digits, `.`, `-`, `_` (plus `[`, `]`, `:` for IPv6 literals and ports in HTTP hosts), or if the host name (without the port) is longer than 255 bytes.

DNS lookups for name targets are limited to 256 concurrent lookups overall and 8 per client (per IPv4 address, per IPv6 `/64`). Further lookups from a client that already has 8 in flight wait in that client's own queue, within the `timeouts.connect` deadline. So a browser opening many names at once, or many users behind one NAT address, is delayed briefly rather than refused, and other clients are not affected. A lookup fails only when the deadline passes. IP-literal targets bypass these limits.

Remaining exposure: the per-client cap stops a single address from exhausting the lookup capacity, but not an attacker with many source addresses. 256 global slots ÷ 8 per client = 32 IPv4 addresses, each keeping 8 lookups of a slow or dead domain in flight, are enough to make name resolution time out for everyone. A restrictive `whitelist` is the mitigation.

### Whitelist Validation

Every `whitelist` entry must be a valid CIDR (`10.0.0.0/8`) or a bare IP (`1.2.3.4`, treated as `/32` or `/128`). Invalid entries are never silently dropped:

- **At startup**, an invalid entry is a fatal error: the process logs the offending entry and exits with a non-zero status.
- **On `POST /api/reload`**, an invalid entry rejects the reload (HTTP 500 with the error message) and the currently active whitelist is kept unchanged.

An explicitly empty whitelist still means "allow all clients" (backward compatible). Removing the last entry through the API, or reloading a config whose whitelist is empty, logs a warning.

Startup also fails with a non-zero exit status if any TLS, HTTP or API listen address cannot be bound.

## API

All endpoints (including unknown paths) require the `Authorization: Bearer <secret>` header when `api.secret` is non-empty; authentication is checked before the request body is parsed. If `api.secret` is empty the API is unauthenticated and a warning is logged at startup.

### Status

```bash
curl -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8888/api/status
```
```json
{
  "version": "v4.1.0",
  "uptime_secs": 3600,
  "active_connections": 42,
  "whitelist_count": 3
}
```

### Hot Reload

Re-reads the config file and applies **only the `whitelist`**. All other settings (listen addresses, timeouts, limits, `allow_private_targets`, `deny_targets`, API settings, logging) take effect only after a restart.

```bash
curl -X POST -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8888/api/reload
```

### Whitelist Management

```bash
# List
curl -H "Authorization: Bearer your-secret-token" http://127.0.0.1:8888/api/whitelist

# Add (CIDR or bare IP)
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
├── main.rs          # CLI + initialization + signal handling (SIGINT/SIGTERM)
├── config.rs        # Configuration deserialization
├── api.rs           # axum Management API + Bearer auth
├── proxy/
│   ├── mod.rs       # Shared accept loop, connection limit / active-connection guard, host validation
│   ├── tls.rs       # TLS/SNI transparent proxy
│   └── http.rs      # HTTP transparent proxy
├── relay.rs         # Bidirectional relay (splice zero-copy) + idle timeout
├── dialer.rs        # socket2 dialer (Keepalive + NoDelay), dial deadline, target restrictions
└── whitelist.rs     # CIDR whitelist with CRUD
```

## License

MIT
