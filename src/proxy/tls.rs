use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use crate::dialer::Dialer;
use crate::relay;
use crate::whitelist::Whitelist;

/// TLS/SNI 透明代理
pub struct TlsProxy {
    listen_addrs: Vec<String>,
    dialer: Arc<Dialer>,
    whitelist: Arc<tokio::sync::RwLock<Whitelist>>,
    idle_timeout: Duration,
}

impl TlsProxy {
    pub fn new(
        listen_addrs: Vec<String>,
        dialer: Arc<Dialer>,
        whitelist: Arc<tokio::sync::RwLock<Whitelist>>,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            listen_addrs,
            dialer,
            whitelist,
            idle_timeout,
        }
    }

    /// 启动所有 TLS 监听
    pub async fn start(self: Arc<Self>) -> Result<()> {
        for addr in &self.listen_addrs {
            let normalized = crate::config::normalize_addr(addr);
            let listener = TcpListener::bind(&normalized).await?;
            info!(addr = %normalized, "TLS proxy listening");

            let proxy = Arc::clone(&self);
            tokio::spawn(async move {
                loop {
                    match listener.accept().await {
                        Ok((stream, addr)) => {
                            let p = Arc::clone(&proxy);
                            tokio::spawn(async move {
                                if let Err(e) = p.handle_conn(stream, addr).await {
                                    debug!(error = %e, client = %addr, "TLS connection error");
                                }
                            });
                        }
                        Err(e) => {
                            warn!(error = %e, "TLS accept error");
                            super::accept_backoff(&e).await;
                        }
                    }
                }
            });
        }
        Ok(())
    }

    async fn handle_conn(&self, mut stream: TcpStream, addr: SocketAddr) -> Result<()> {
        // 白名单检查
        {
            let wl = self.whitelist.read().await;
            if wl.is_enabled() && !wl.is_allowed(addr.ip()) {
                debug!(client = %addr, "TLS: client not in whitelist");
                return Ok(());
            }
        }

        // 读取 ClientHello
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::io::AsyncReadExt::read(&mut stream, &mut buf),
        )
        .await??;

        if n == 0 {
            return Ok(());
        }

        let data = &buf[..n];

        // 解析 SNI
        let server_name = match parse_sni(data) {
            Some(name) => name,
            None => return Ok(()),
        };

        // 连接上游
        let target = format!("{}:443", server_name);
        let mut backend = self.dialer.dial(&target).await?;

        info!(client = %addr, sni = %server_name, "TLS relay");

        // 发送 ClientHello 到上游
        backend.write_all(data).await?;

        // 双向 relay
        relay::relay(stream, backend, self.idle_timeout).await?;
        Ok(())
    }
}

/// 解析 TLS ClientHello 中的 SNI
pub fn parse_sni(data: &[u8]) -> Option<String> {
    // TLS record header: type(1) + version(2) + length(2)
    if data.len() < 5 {
        return None;
    }

    // ContentType: Handshake = 22
    if data[0] != 22 {
        return None;
    }

    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if data.len() < 5 + record_len {
        return None;
    }

    let handshake = &data[5..5 + record_len];

    // HandshakeType: ClientHello = 1
    if handshake.is_empty() || handshake[0] != 1 {
        return None;
    }

    // handshake header: type(1) + length(3)
    if handshake.len() < 4 {
        return None;
    }

    let hello_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    if handshake.len() < 4 + hello_len {
        return None;
    }

    let hello = &handshake[4..4 + hello_len];

    // ClientHello: version(2) + random(32) = 34 bytes minimum
    if hello.len() < 34 {
        return None;
    }

    let mut pos = 34;

    // Session ID
    if pos >= hello.len() {
        return None;
    }
    let session_id_len = hello[pos] as usize;
    pos += 1 + session_id_len;

    // Cipher Suites
    if pos + 2 > hello.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2 + cipher_len;

    // Compression Methods
    if pos >= hello.len() {
        return None;
    }
    let comp_len = hello[pos] as usize;
    pos += 1 + comp_len;

    // Extensions
    if pos + 2 > hello.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([hello[pos], hello[pos + 1]]) as usize;
    pos += 2;

    let ext_end = pos + ext_len;
    if ext_end > hello.len() {
        return None;
    }

    // 遍历扩展找 SNI (type = 0)
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([hello[pos], hello[pos + 1]]);
        let ext_data_len = u16::from_be_bytes([hello[pos + 2], hello[pos + 3]]) as usize;
        pos += 4;

        if ext_type == 0 {
            // SNI extension
            return parse_sni_extension(&hello[pos..pos + ext_data_len]);
        }

        pos += ext_data_len;
    }

    None
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 2 {
        return None;
    }

    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() < 2 + list_len {
        return None;
    }

    let mut pos = 2;
    while pos + 3 <= 2 + list_len {
        let name_type = data[pos];
        let name_len = u16::from_be_bytes([data[pos + 1], data[pos + 2]]) as usize;
        pos += 3;

        if name_type == 0 {
            // host_name
            if pos + name_len <= data.len() {
                return std::str::from_utf8(&data[pos..pos + name_len])
                    .ok()
                    .map(|s| s.to_string());
            }
        }

        pos += name_len;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_sni_real() {
        // Real ClientHello for "example.com"
        let mut hello = Vec::new();
        // TLS record header
        hello.push(22); // Handshake
        hello.push(3); hello.push(1); // TLS 1.0

        // Build ClientHello
        let mut ch = Vec::new();
        ch.push(3); ch.push(3); // version TLS 1.2
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session id len
        ch.push(0); ch.push(2); ch.push(0); ch.push(0x2f); // cipher suites
        ch.push(1); ch.push(0); // compression

        // SNI extension
        let domain = b"example.com";
        let sni_data_len = 2 + 1 + 2 + domain.len(); // list_len + type + name_len + name
        let ext_data_len = sni_data_len;

        let mut extensions = Vec::new();
        extensions.push(0); extensions.push(0); // ext type: SNI
        extensions.push((ext_data_len >> 8) as u8);
        extensions.push(ext_data_len as u8);
        // SNI list
        let inner_len = 1 + 2 + domain.len();
        extensions.push((inner_len >> 8) as u8);
        extensions.push(inner_len as u8);
        extensions.push(0); // host_name type
        extensions.push((domain.len() >> 8) as u8);
        extensions.push(domain.len() as u8);
        extensions.extend_from_slice(domain);

        ch.push((extensions.len() >> 8) as u8);
        ch.push(extensions.len() as u8);
        ch.extend_from_slice(&extensions);

        // Handshake header
        let mut hs = Vec::new();
        hs.push(1); // ClientHello
        hs.push(0);
        hs.push((ch.len() >> 8) as u8);
        hs.push(ch.len() as u8);
        hs.extend_from_slice(&ch);

        // TLS record length
        hello.push((hs.len() >> 8) as u8);
        hello.push(hs.len() as u8);
        hello.extend_from_slice(&hs);

        assert_eq!(parse_sni(&hello), Some("example.com".to_string()));
    }

    #[test]
    fn test_parse_sni_invalid() {
        assert_eq!(parse_sni(&[]), None);
        assert_eq!(parse_sni(&[0, 0, 0, 0, 0]), None);
    }
}
