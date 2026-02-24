use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use anyhow::Result;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::TcpStream;

/// 拨号器 — 底层 socket 控制
pub struct Dialer {
    timeout: Duration,
}

impl Dialer {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }

    /// 拨号连接目标
    pub async fn dial(&self, target: &str) -> Result<TcpStream> {
        let addr = resolve_target(target).await?;
        let port = parse_port(target)?;

        let domain = if addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;

        // TCP 优化
        socket.set_nonblocking(true)?;
        socket.set_keepalive(true)?;
        socket.set_nodelay(true)?;

        // 非阻塞连接
        let sock_addr = SockAddr::from(SocketAddr::new(addr, port));
        match socket.connect(&sock_addr) {
            Ok(()) => {}
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(ref e) if e.raw_os_error() == Some(libc_einprogress()) => {}
            Err(e) => return Err(e.into()),
        }

        let std_stream: std::net::TcpStream = socket.into();
        let stream = TcpStream::from_std(std_stream)?;

        // 等待连接完成
        tokio::time::timeout(self.timeout, stream.writable()).await??;

        if let Some(err) = stream.take_error()? {
            return Err(err.into());
        }

        Ok(stream)
    }
}

/// 解析目标地址
async fn resolve_target(target: &str) -> Result<IpAddr> {
    let host = extract_host(target);

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(ip);
    }

    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(target).await?.collect();
    addrs
        .first()
        .map(|a| a.ip())
        .ok_or_else(|| anyhow::anyhow!("DNS resolve failed for {}", target))
}

fn extract_host(target: &str) -> String {
    if target.starts_with('[') {
        if let Some(end) = target.find(']') {
            return target[1..end].to_string();
        }
    }
    if let Some(idx) = target.rfind(':') {
        return target[..idx].to_string();
    }
    target.to_string()
}

fn parse_port(target: &str) -> Result<u16> {
    if let Some(idx) = target.rfind(':') {
        let port_str = &target[idx + 1..];
        return Ok(port_str.parse()?);
    }
    Ok(443)
}

fn libc_einprogress() -> i32 {
    #[cfg(target_os = "linux")]
    return 115;
    #[cfg(target_os = "macos")]
    return 36;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    return 115;
}
