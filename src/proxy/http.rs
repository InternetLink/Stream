use std::io;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::dialer::Dialer;
use crate::relay;
use crate::whitelist::Whitelist;

/// 请求头最大长度
const MAX_HEADER_SIZE: usize = 16 * 1024;

/// 读取完整请求头的总时限
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// HTTP 透明代理（监听与 accept 由 proxy::serve 统一负责）
pub struct HttpProxy {
    dialer: Arc<Dialer>,
    whitelist: Arc<tokio::sync::RwLock<Whitelist>>,
    idle_timeout: Duration,
}

impl HttpProxy {
    pub fn new(
        dialer: Arc<Dialer>,
        whitelist: Arc<tokio::sync::RwLock<Whitelist>>,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            dialer,
            whitelist,
            idle_timeout,
        }
    }

    pub(super) async fn handle_conn(&self, mut stream: TcpStream, addr: SocketAddr) -> Result<()> {
        // 白名单检查
        {
            let wl = self.whitelist.read().await;
            if wl.is_enabled() && !wl.is_allowed(addr.ip()) {
                debug!(client = %addr, "HTTP: client not in whitelist");
                return Ok(());
            }
        }

        // 读取完整请求头（可能跨多个 TCP 段），buf 可能还包含其后的请求体
        let (buf, head_len) = match tokio::time::timeout(HEADER_TIMEOUT, read_http_head(&mut stream)).await?? {
            Some(r) => r,
            None => return Ok(()),
        };

        // 只解析请求头部分
        let (method, host) = match parse_http_request(&buf[..head_len]) {
            Some(r) => r,
            None => return Ok(()),
        };

        // Host / CONNECT 目标由客户端控制：拨号和写日志之前先拒绝非法字符（防日志注入）
        if !super::has_valid_host_chars(&host, true) {
            debug!(client = %addr, "HTTP: invalid host rejected");
            return Ok(());
        }

        // 拆分端口；主机部分超长、端口非法等格式错误在此拒绝
        let is_connect = method == "CONNECT";
        let Some(target) = split_host_port(&host, if is_connect { 443 } else { 80 }) else {
            debug!(client = %addr, "HTTP: malformed host rejected");
            return Ok(());
        };

        if is_connect {
            self.handle_connect(stream, &host, target, &buf[head_len..], addr).await
        } else {
            self.handle_http(stream, &host, target, &buf, addr).await
        }
    }

    /// CONNECT 隧道。early_data 为请求头之后已读到的字节（客户端可能不等 200 就发送），需转发给上游
    async fn handle_connect(
        &self,
        mut stream: TcpStream,
        host: &str,
        (target_host, port): (&str, u16),
        early_data: &[u8],
        addr: SocketAddr,
    ) -> Result<()> {
        let mut backend = self.dialer.dial(addr.ip(), target_host, port).await?;

        stream
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;

        if !early_data.is_empty() {
            tokio::time::timeout(self.dialer.timeout(), backend.write_all(early_data))
                .await
                .context("backend write timeout")??;
        }

        info!(client = %addr, host = %host, "CONNECT tunnel");

        relay::relay(stream, backend, self.idle_timeout).await?;
        Ok(())
    }

    /// 普通 HTTP 转发
    async fn handle_http(
        &self,
        stream: TcpStream,
        host: &str,
        (target_host, port): (&str, u16),
        data: &[u8],
        addr: SocketAddr,
    ) -> Result<()> {
        let mut backend = self.dialer.dial(addr.ip(), target_host, port).await?;

        info!(client = %addr, host = %host, "HTTP relay");

        // 发送原始请求（请求头 + 已读到的请求体）；上游不读时不能无限挂住
        tokio::time::timeout(self.dialer.timeout(), backend.write_all(data))
            .await
            .context("backend write timeout")??;

        relay::relay(stream, backend, self.idle_timeout).await?;
        Ok(())
    }
}

/// 读取直到出现请求头终止符。返回 (已读全部字节, 请求头长度含终止符)。
/// 请求头超过 MAX_HEADER_SIZE 或读完前 EOF 返回 None
async fn read_http_head<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Option<(Vec<u8>, usize)>> {
    let mut buf = vec![0u8; MAX_HEADER_SIZE];
    let mut len = 0;

    while len < buf.len() {
        let n = stream.read(&mut buf[len..]).await?;
        if n == 0 {
            return Ok(None);
        }
        // 终止符可能跨两次读取，从上次末尾往前 3 字节开始找
        let search_from = len.saturating_sub(3);
        len += n;
        if let Some(i) = find_header_end(&buf[search_from..len]) {
            buf.truncate(len);
            return Ok(Some((buf, search_from + i)));
        }
    }

    Ok(None)
}

/// 返回请求头终止符之后的偏移。
/// 除标准的 `\r\n\r\n` 外也接受裸 LF 客户端的 `\n\n` 和混合的 `\n\r\n`
fn find_header_end(data: &[u8]) -> Option<usize> {
    data.iter().enumerate().find_map(|(i, &b)| {
        if b != b'\n' {
            return None;
        }
        match &data[i + 1..] {
            [b'\n', ..] => Some(i + 2),
            [b'\r', b'\n', ..] => Some(i + 3),
            _ => None,
        }
    })
}

/// 拆分 Host 值或 CONNECT 目标为 (主机, 端口)。
/// 支持 `host`、`host:port`、`[IPv6]`、`[IPv6]:port`，无端口（或端口为空）时用 default_port。
/// 不带方括号的 IPv6、非法端口（含超过 5 位）、主机部分超过 MAX_HOST_LEN 返回 None
fn split_host_port(s: &str, default_port: u16) -> Option<(&str, u16)> {
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        v6.parse::<Ipv6Addr>().ok()?;
        let port = match after {
            "" => None,
            p => Some(p.strip_prefix(':')?),
        };
        (v6, port)
    } else {
        match s.rsplit_once(':') {
            Some((h, _)) if h.contains(':') => return None,
            Some((h, p)) => (h, Some(p)),
            None => (s, None),
        }
    };
    if host.is_empty() || host.len() > super::MAX_HOST_LEN {
        return None;
    }
    let port = match port {
        None | Some("") => default_port,
        Some(p) if p.len() <= 5 => p.parse::<u16>().ok().filter(|&p| p != 0)?,
        Some(_) => return None,
    };
    Some((host, port))
}

/// 解析 HTTP 请求头提取 Method 和目标主机。
/// 按字节逐行处理，只对请求行和 Host 值做 UTF-8 解码；遇到空行即停止
fn parse_http_request(head: &[u8]) -> Option<(String, String)> {
    let mut lines = head
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l));

    let request_line = std::str::from_utf8(lines.next()?).ok()?;
    let mut parts = request_line.split(' ');
    let method = parts.next()?;
    let request_target = parts.next()?;
    if method.is_empty() || request_target.is_empty() {
        return None;
    }

    // CONNECT 的目标是请求行中的 authority（host:port），以它为准而不是 Host 头
    if method == "CONNECT" {
        return Some((method.to_string(), request_target.to_string()));
    }

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        // 头名不区分大小写，冒号后空白可选
        if line[..colon].eq_ignore_ascii_case(b"host") {
            let host = std::str::from_utf8(&line[colon + 1..]).ok()?.trim();
            if host.is_empty() {
                return None;
            }
            return Some((method.to_string(), host.to_string()));
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(s: &[u8]) -> Option<(String, String)> {
        parse_http_request(s)
    }

    fn some(m: &str, h: &str) -> Option<(String, String)> {
        Some((m.to_string(), h.to_string()))
    }

    #[test]
    fn test_basic_get() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost: a.com\r\n\r\n"), some("GET", "a.com"));
        assert_eq!(parse(b"GET / HTTP/1.1\r\nhost: a.com:8080\r\n\r\n"), some("GET", "a.com:8080"));
    }

    #[test]
    fn test_host_header_case_and_whitespace() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHOST: a.com\r\n\r\n"), some("GET", "a.com"));
        assert_eq!(parse(b"GET / HTTP/1.1\r\nhOsT:a.com\r\n\r\n"), some("GET", "a.com"));
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost:\t a.com \r\n\r\n"), some("GET", "a.com"));
        // 其他头在前，且含无冒号的畸形行
        assert_eq!(
            parse(b"GET / HTTP/1.1\r\nUser-Agent: x\r\nbogus\r\nX-Host: evil.com\r\nHost: a.com\r\n\r\n"),
            some("GET", "a.com"),
        );
    }

    #[test]
    fn test_missing_or_empty_host() {
        assert_eq!(parse(b"GET / HTTP/1.1\r\nUser-Agent: x\r\n\r\n"), None);
        assert_eq!(parse(b"GET / HTTP/1.1\r\nHost: \r\n\r\n"), None);
        // 空行之后的 Host 不属于请求头
        assert_eq!(parse(b"GET / HTTP/1.1\r\n\r\nHost: a.com\r\n"), None);
        assert_eq!(parse(b"GARBAGE\r\n\r\n"), None);
        assert_eq!(parse(b""), None);
    }

    #[test]
    fn test_binary_body_after_headers() {
        // 二进制请求体与请求头在同一个包内，不能因为非 UTF-8 而丢弃
        let mut req = b"POST /upload HTTP/1.1\r\nHost: a.com\r\nContent-Length: 4\r\n\r\n".to_vec();
        req.extend_from_slice(&[0xff, 0xfe, 0x00, 0x80]);
        let head_len = find_header_end(&req).unwrap();
        assert_eq!(parse(&req[..head_len]), some("POST", "a.com"));
        assert_eq!(parse(&req), some("POST", "a.com"));
    }

    #[test]
    fn test_connect_uses_request_line() {
        assert_eq!(
            parse(b"CONNECT a.com:8443 HTTP/1.1\r\nHost: a.com\r\n\r\n"),
            some("CONNECT", "a.com:8443"),
        );
        assert_eq!(parse(b"CONNECT b.com:443 HTTP/1.1\r\n\r\n"), some("CONNECT", "b.com:443"));
    }

    #[tokio::test]
    async fn test_read_head_across_segments_with_trailing_data() {
        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let writer = tokio::spawn(async move {
            // 终止符 \r\n\r\n 被拆在两段之间
            tx.write_all(b"CONNECT a.com:8443 HTTP/1.1\r\nHost: a.com\r\n\r").await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx.write_all(b"\n\x16\x03\x01early").await.unwrap();
            tx
        });

        let (buf, head_len) = read_http_head(&mut rx).await.unwrap().unwrap();
        let (method, host) = parse_http_request(&buf[..head_len]).unwrap();
        assert_eq!((method.as_str(), host.as_str()), ("CONNECT", "a.com:8443"));
        // CONNECT 之后已读到的数据必须保留下来转发给上游
        assert_eq!(&buf[head_len..], b"\x16\x03\x01early");
        drop(writer.await.unwrap());
    }

    #[test]
    fn test_header_terminators() {
        // 终止符之后紧跟 4 字节的 "body"
        for req in [
            &b"GET / HTTP/1.1\r\nHost: a\r\n\r\nbody"[..],
            b"GET / HTTP/1.0\nHost: a\n\nbody",
            b"GET / HTTP/1.0\nHost: a\n\r\nbody",
        ] {
            assert_eq!(find_header_end(req), Some(req.len() - 4), "{:?}", String::from_utf8_lossy(req));
        }
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\nHost: a\r\n"), None);
        assert_eq!(find_header_end(b"GET / HTTP/1.1\r\nHost: a\r\n\r"), None);
    }

    #[test]
    fn test_bare_lf_request() {
        assert_eq!(parse(b"GET / HTTP/1.0\nHost: a.com\n\n"), some("GET", "a.com"));
        assert_eq!(parse(b"GET / HTTP/1.0\nUser-Agent: x\nhost:b.com\n\r\n"), some("GET", "b.com"));
        assert_eq!(parse(b"GET / HTTP/1.0\n\nHost: a.com\n"), None);
    }

    /// 回归：裸 LF 请求曾因找不到 \r\n\r\n 挂到 30s 超时
    #[tokio::test]
    async fn test_read_head_bare_lf_returns_promptly() {
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        tx.write_all(b"GET / HTTP/1.0\nHost: a.com\n\nrest").await.unwrap();
        let (buf, head_len) = tokio::time::timeout(Duration::from_millis(500), read_http_head(&mut rx))
            .await
            .expect("bare-LF head must not hang")
            .unwrap()
            .unwrap();
        assert_eq!(&buf[head_len..], b"rest");
        assert_eq!(parse_http_request(&buf[..head_len]), some("GET", "a.com"));
        drop(tx);
    }

    #[test]
    fn test_split_host_port() {
        assert_eq!(split_host_port("a.com", 80), Some(("a.com", 80)));
        assert_eq!(split_host_port("a.com:8080", 80), Some(("a.com", 8080)));
        assert_eq!(split_host_port("a.com:", 80), Some(("a.com", 80)));
        assert_eq!(split_host_port("1.2.3.4:81", 80), Some(("1.2.3.4", 81)));
        assert_eq!(split_host_port("[2001:db8::1]", 80), Some(("2001:db8::1", 80)));
        assert_eq!(split_host_port("[2001:db8::1]:8443", 443), Some(("2001:db8::1", 8443)));
        assert_eq!(split_host_port("[::1]", 443), Some(("::1", 443)));
        assert_eq!(split_host_port("[::1]:", 443), Some(("::1", 443))); // 空端口 = 默认端口（RFC 3986）
        for bad in [
            "", ":80", "[2001:db8::1", "[not-v6]", "[::1]x", "[::1]:abc",
            "::1", "2001:db8::1", "a.com:99999", "a.com:0", "a.com:-1", "[]:80",
        ] {
            assert_eq!(split_host_port(bad, 80), None, "{:?}", bad);
        }
    }

    #[test]
    fn test_bracketed_ipv6_host_and_connect() {
        let (_, host) = parse(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]\r\n\r\n").unwrap();
        assert_eq!(split_host_port(&host, 80), Some(("2001:db8::1", 80)));
        let (_, host) = parse(b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n").unwrap();
        assert_eq!(split_host_port(&host, 80), Some(("2001:db8::1", 8080)));
        let (_, target) = parse(b"CONNECT [2001:db8::1]:8443 HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(split_host_port(&target, 443), Some(("2001:db8::1", 8443)));
        let (_, target) = parse(b"CONNECT [2001:db8::1] HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(split_host_port(&target, 443), Some(("2001:db8::1", 443)));
    }

    #[test]
    fn test_control_chars_in_host_rejected() {
        // 解析本身返回原值，handle_conn 在拨号和写日志前用 has_valid_host_chars 拒绝
        let (_, host) = parse(b"GET / HTTP/1.1\r\nHost: a.com\x1b[2J\r\n\r\n").unwrap();
        assert!(!crate::proxy::has_valid_host_chars(&host, true));
        let (_, target) = parse(b"CONNECT a.com:443\x07 HTTP/1.1\r\n\r\n").unwrap();
        assert!(!crate::proxy::has_valid_host_chars(&target, true));
    }

    /// 长度限制只针对主机部分：253 字节的主机名带端口仍然合法
    #[test]
    fn test_host_length_limit_excludes_port() {
        let name253 = format!("{}.com", "a".repeat(249));
        assert_eq!(name253.len(), 253);
        let with_port = format!("{}:8080", name253);
        assert!(crate::proxy::has_valid_host_chars(&with_port, true));
        assert_eq!(split_host_port(&with_port, 80), Some((name253.as_str(), 8080)));

        let name255 = "a".repeat(255);
        assert_eq!(split_host_port(&format!("{}:443", name255), 80), Some((name255.as_str(), 443)));
        let name256 = "a".repeat(256);
        assert_eq!(split_host_port(&name256, 80), None);
        assert_eq!(split_host_port(&format!("{}:443", name256), 80), None);
        // 端口最多 5 位（防止超长的前导零端口）
        assert_eq!(split_host_port("a.com:00080", 80), Some(("a.com", 80)));
        assert_eq!(split_host_port("a.com:000080", 80), None);
    }

    #[tokio::test]
    async fn test_read_head_limits() {
        // 超过 16 KiB 仍无终止符
        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let mut big = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
        big.resize(MAX_HEADER_SIZE + 100, b'a');
        tx.write_all(&big).await.unwrap();
        assert!(read_http_head(&mut rx).await.unwrap().is_none());

        // 请求头未结束即 EOF
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        tx.write_all(b"GET / HTTP/1.1\r\nHost: a.com\r\n").await.unwrap();
        drop(tx);
        assert!(read_http_head(&mut rx).await.unwrap().is_none());
    }
}
