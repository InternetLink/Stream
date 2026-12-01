use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, info};

use crate::dialer::Dialer;
use crate::relay;
use crate::whitelist::Whitelist;

/// TLS 明文记录最大长度 (RFC 8446 §5.1)
const MAX_TLS_RECORD_LEN: usize = 16384;

/// 读取 ClientHello 的总时限
const CLIENT_HELLO_TIMEOUT: Duration = Duration::from_secs(10);

/// TLS/SNI 透明代理（监听与 accept 由 proxy::serve 统一负责）
pub struct TlsProxy {
    dialer: Arc<Dialer>,
    whitelist: Arc<tokio::sync::RwLock<Whitelist>>,
    idle_timeout: Duration,
}

impl TlsProxy {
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
                debug!(client = %addr, "TLS: client not in whitelist");
                return Ok(());
            }
        }

        // 读取完整的 ClientHello 记录（可能跨多个 TCP 段）
        let data = match tokio::time::timeout(CLIENT_HELLO_TIMEOUT, read_client_hello(&mut stream)).await?? {
            Some(data) => data,
            None => return Ok(()),
        };

        // 解析 SNI
        let server_name = match parse_sni(&data) {
            Some(name) => name,
            None => return Ok(()),
        };

        // SNI 由客户端控制：拨号和写日志之前先拒绝非法字符（防日志注入）与超长主机名
        if !super::has_valid_host_chars(&server_name, false) || server_name.len() > super::MAX_HOST_LEN {
            debug!(client = %addr, "TLS: invalid SNI rejected");
            return Ok(());
        }

        // 连接上游
        let mut backend = self.dialer.dial(addr.ip(), &server_name, 443).await?;

        info!(client = %addr, sni = %server_name, "TLS relay");

        // 原样转发已读取的 ClientHello 字节；上游不读时不能无限挂住
        tokio::time::timeout(self.dialer.timeout(), backend.write_all(&data))
            .await
            .context("backend write timeout")??;

        // 双向 relay
        relay::relay(stream, backend, self.idle_timeout).await?;
        Ok(())
    }
}

/// 读取首个 TLS 记录：5 字节记录头 + 完整记录体。
/// 非握手记录、超长记录或开头即 EOF 时返回 None
async fn read_client_hello<R: AsyncRead + Unpin>(stream: &mut R) -> io::Result<Option<Vec<u8>>> {
    let mut header = [0u8; 5];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }

    // ContentType: Handshake = 22
    if header[0] != 22 {
        return Ok(None);
    }
    let record_len = u16::from_be_bytes([header[3], header[4]]) as usize;
    if record_len > MAX_TLS_RECORD_LEN {
        return Ok(None);
    }

    let mut data = vec![0u8; 5 + record_len];
    data[..5].copy_from_slice(&header);
    match stream.read_exact(&mut data[5..]).await {
        Ok(_) => Ok(Some(data)),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Ok(None),
        Err(e) => Err(e),
    }
}

/// 读取 buf[pos..pos+2] 的大端 u16，越界返回 None
fn read_u16(buf: &[u8], pos: usize) -> Option<usize> {
    let b = buf.get(pos..pos.checked_add(2)?)?;
    Some(u16::from_be_bytes([b[0], b[1]]) as usize)
}

/// 取 buf[pos..pos+len]，越界返回 None（不会 panic）
fn slice_at(buf: &[u8], pos: usize, len: usize) -> Option<&[u8]> {
    buf.get(pos..pos.checked_add(len)?)
}

/// 解析 TLS ClientHello 中的 SNI。
/// 输入完全不可信：所有长度字段都经过边界检查，畸形数据返回 None 而不是 panic
pub fn parse_sni(data: &[u8]) -> Option<String> {
    // TLS record header: type(1) + version(2) + length(2)
    // ContentType: Handshake = 22
    if *data.first()? != 22 {
        return None;
    }
    let record_len = read_u16(data, 3)?;
    let handshake = slice_at(data, 5, record_len)?;

    // handshake header: type(1) + length(3)，HandshakeType: ClientHello = 1
    if handshake.len() < 4 || handshake[0] != 1 {
        return None;
    }
    let hello_len = u32::from_be_bytes([0, handshake[1], handshake[2], handshake[3]]) as usize;
    let hello = slice_at(handshake, 4, hello_len)?;

    // ClientHello: version(2) + random(32)
    let mut pos = 34;

    // Session ID
    let session_id_len = *hello.get(pos)? as usize;
    pos = pos.checked_add(1 + session_id_len)?;

    // Cipher Suites
    let cipher_len = read_u16(hello, pos)?;
    pos = pos.checked_add(2 + cipher_len)?;

    // Compression Methods
    let comp_len = *hello.get(pos)? as usize;
    pos = pos.checked_add(1 + comp_len)?;

    // Extensions
    let ext_len = read_u16(hello, pos)?;
    let exts = slice_at(hello, pos + 2, ext_len)?;

    // 遍历扩展找 SNI (type = 0)
    let mut pos = 0;
    while pos + 4 <= exts.len() {
        let ext_type = read_u16(exts, pos)?;
        let ext_data_len = read_u16(exts, pos + 2)?;
        let ext_data = slice_at(exts, pos + 4, ext_data_len)?;

        if ext_type == 0 {
            return parse_sni_extension(ext_data);
        }
        pos += 4 + ext_data_len;
    }

    None
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    let list_len = read_u16(data, 0)?;
    let list = slice_at(data, 2, list_len)?;

    let mut pos = 0;
    while pos + 3 <= list.len() {
        let name_type = list[pos];
        let name_len = read_u16(list, pos + 1)?;
        let name = slice_at(list, pos + 3, name_len)?;

        if name_type == 0 {
            // host_name
            return std::str::from_utf8(name)
                .ok()
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string());
        }
        pos += 3 + name_len;
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 构造 SNI 扩展（type 0）
    fn sni_ext(domain: &[u8]) -> Vec<u8> {
        let inner_len = 1 + 2 + domain.len();
        let ext_data_len = 2 + inner_len;
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0, 0]); // ext type: SNI
        ext.extend_from_slice(&(ext_data_len as u16).to_be_bytes());
        ext.extend_from_slice(&(inner_len as u16).to_be_bytes()); // server_name_list 长度
        ext.push(0); // host_name type
        ext.extend_from_slice(&(domain.len() as u16).to_be_bytes());
        ext.extend_from_slice(domain);
        ext
    }

    /// 用给定的扩展块构造完整 TLS 记录（record header + handshake header + ClientHello）
    fn client_hello(extensions: &[u8]) -> Vec<u8> {
        let mut ch = vec![3, 3]; // version TLS 1.2
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session id len
        ch.extend_from_slice(&[0, 2, 0, 0x2f]); // cipher suites
        ch.extend_from_slice(&[1, 0]); // compression
        ch.extend_from_slice(&(extensions.len() as u16).to_be_bytes());
        ch.extend_from_slice(extensions);

        let mut hs = vec![1, 0]; // ClientHello + 3 字节长度的最高字节
        hs.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ch);

        let mut record = vec![22, 3, 1]; // Handshake, TLS 1.0
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn test_parse_sni_real() {
        let hello = client_hello(&sni_ext(b"example.com"));
        assert_eq!(parse_sni(&hello), Some("example.com".to_string()));
    }

    #[test]
    fn test_parse_sni_after_large_extension() {
        // 模拟带后量子 key share 的大 ClientHello：SNI 前有一个 1700 字节的扩展
        let mut exts = vec![0x00, 0x33]; // key_share
        exts.extend_from_slice(&1700u16.to_be_bytes());
        exts.extend_from_slice(&[0xab; 1700]);
        exts.extend_from_slice(&sni_ext(b"pq.example.com"));
        let hello = client_hello(&exts);
        assert!(hello.len() > 1700);
        assert_eq!(parse_sni(&hello), Some("pq.example.com".to_string()));
    }

    #[test]
    fn test_parse_sni_invalid() {
        assert_eq!(parse_sni(&[]), None);
        assert_eq!(parse_sni(&[0, 0, 0, 0, 0]), None);
    }

    /// 回归：扩展头声明的长度超过实际数据时曾 panic ("range end index out of range")
    #[test]
    fn test_parse_sni_extension_overrun_no_panic() {
        assert_eq!(parse_sni(&client_hello(&[0x00, 0x00, 0xff, 0xff])), None);
        // 非 SNI 扩展同样越界
        assert_eq!(parse_sni(&client_hello(&[0x00, 0x10, 0xff, 0xff])), None);
        // 扩展头不完整
        assert_eq!(parse_sni(&client_hello(&[0x00, 0x00, 0x00])), None);
    }

    #[test]
    fn test_parse_sni_inner_overruns() {
        // server_name_list 长度越界
        let ext = [0x00, 0x00, 0x00, 0x02, 0xff, 0xff];
        assert_eq!(parse_sni(&client_hello(&ext)), None);
        // host_name 长度越界
        let ext = [0x00, 0x00, 0x00, 0x05, 0x00, 0x03, 0x00, 0xff, 0xff];
        assert_eq!(parse_sni(&client_hello(&ext)), None);
        // 空 host_name
        assert_eq!(parse_sni(&client_hello(&sni_ext(b""))), None);
        // 非 UTF-8 host_name
        assert_eq!(parse_sni(&client_hello(&sni_ext(&[0xff, 0xfe]))), None);
    }

    #[test]
    fn test_parse_sni_truncated_never_panics() {
        let hello = client_hello(&sni_ext(b"example.com"));
        for len in 0..hello.len() {
            assert_eq!(parse_sni(&hello[..len]), None, "prefix len {}", len);
        }
    }

    #[test]
    fn test_parse_sni_corrupted_never_panics() {
        // 逐字节改写为极值：结果可以是 None 或某个字符串，但绝不能 panic
        let hello = client_hello(&sni_ext(b"example.com"));
        for i in 0..hello.len() {
            for v in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                let mut m = hello.clone();
                m[i] = v;
                let _ = parse_sni(&m);
            }
        }
        // 伪随机垃圾（固定种子），首字节固定为 22 以进入解析
        let mut x: u32 = 0x1234_5678;
        for _ in 0..2000 {
            let mut buf = vec![22u8];
            let len = (x % 300) as usize;
            for _ in 0..len {
                x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
                buf.push((x >> 16) as u8);
            }
            let _ = parse_sni(&buf);
        }
    }

    #[tokio::test]
    async fn test_read_client_hello_across_segments() {
        let mut exts = vec![0x00, 0x33];
        exts.extend_from_slice(&1700u16.to_be_bytes());
        exts.extend_from_slice(&[0xab; 1700]);
        exts.extend_from_slice(&sni_ext(b"split.example.com"));
        let hello = client_hello(&exts);

        let (mut tx, mut rx) = tokio::io::duplex(64 * 1024);
        let sent = hello.clone();
        let writer = tokio::spawn(async move {
            // 分两段发送，中间停顿，模拟跨 TCP 段的 ClientHello；之后的数据不能被读入
            tx.write_all(&sent[..1000]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            tx.write_all(&sent[1000..]).await.unwrap();
            tx.write_all(b"next-record").await.unwrap();
            tx
        });

        let data = read_client_hello(&mut rx).await.unwrap().unwrap();
        assert_eq!(data, hello, "must forward exactly the record bytes");
        assert_eq!(parse_sni(&data), Some("split.example.com".to_string()));
        drop(writer.await.unwrap());
    }

    #[tokio::test]
    async fn test_read_client_hello_rejects() {
        // 非握手记录
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        tx.write_all(&[23, 3, 3, 0, 1, 0]).await.unwrap();
        assert!(read_client_hello(&mut rx).await.unwrap().is_none());

        // 记录长度超过 16384
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        tx.write_all(&[22, 3, 1, 0x40, 0x01]).await.unwrap();
        assert!(read_client_hello(&mut rx).await.unwrap().is_none());

        // 记录体未读完即 EOF
        let (mut tx, mut rx) = tokio::io::duplex(1024);
        tx.write_all(&[22, 3, 1, 0, 10, 1, 2, 3]).await.unwrap();
        drop(tx);
        assert!(read_client_hello(&mut rx).await.unwrap().is_none());

        // 开头即 EOF
        let (tx, mut rx) = tokio::io::duplex(1024);
        drop(tx);
        assert!(read_client_hello(&mut rx).await.unwrap().is_none());
    }
}
