use std::io;
use std::time::Duration;

use tokio::net::TcpStream;
use tracing::debug;

/// TCP 双向转发 — 使用平台最优策略
///
/// Linux: 尝试 splice 零拷贝，失败则 fallback 到 tokio::io::copy
/// 其他: tokio::io::copy_bidirectional
pub async fn relay(mut client: TcpStream, mut backend: TcpStream, idle_timeout: Duration) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        match splice_relay(&client, &backend, idle_timeout).await {
            Ok(()) => return Ok(()),
            Err(e) => {
                debug!("splice failed, fallback to copy: {}", e);
            }
        }
    }

    let result = tokio::time::timeout(
        idle_timeout,
        tokio::io::copy_bidirectional(&mut client, &mut backend),
    )
    .await;

    match result {
        Ok(Ok((c2b, b2c))) => {
            debug!(client_to_backend = c2b, backend_to_client = b2c, "relay done");
            Ok(())
        }
        Ok(Err(e)) if is_connection_end(&e) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => {
            debug!("relay idle timeout");
            Ok(())
        }
    }
}

fn is_connection_end(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
    )
}

// ============================================================
// Linux splice 零拷贝实现
// ============================================================

/// splice 中转管道。fd 由 OwnedFd 持有，relay 被超时取消时随 drop 关闭，不会泄漏
#[cfg(target_os = "linux")]
struct Pipe {
    r: std::os::fd::OwnedFd,
    w: std::os::fd::OwnedFd,
}

#[cfg(target_os = "linux")]
impl Pipe {
    fn new() -> io::Result<Self> {
        use std::os::fd::FromRawFd;

        let mut fds = [0 as libc::c_int; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe2 成功，两个 fd 均为新建且仅归此处所有
        unsafe {
            Ok(Self {
                r: std::os::fd::OwnedFd::from_raw_fd(fds[0]),
                w: std::os::fd::OwnedFd::from_raw_fd(fds[1]),
            })
        }
    }
}

#[cfg(target_os = "linux")]
async fn splice_relay(
    client: &TcpStream,
    backend: &TcpStream,
    timeout: Duration,
) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    let client_fd = client.as_raw_fd();
    let backend_fd = backend.as_raw_fd();

    // 先建好两条管道再动 socket：fd 不足时直接走 copy fallback，
    // 避免一个方向已 shutdown 后再 fallback 得到半残连接
    let c2b_pipe = Pipe::new()?;
    let b2c_pipe = Pipe::new()?;

    let c2b = async {
        let r = splice_one_way(client, backend, &c2b_pipe).await;
        unsafe { libc::shutdown(backend_fd, libc::SHUT_WR); }
        r
    };
    let b2c = async {
        let r = splice_one_way(backend, client, &b2c_pipe).await;
        unsafe { libc::shutdown(client_fd, libc::SHUT_WR); }
        r
    };

    let result = tokio::time::timeout(timeout, async {
        let (r1, r2) = tokio::join!(c2b, b2c);
        if let Err(e) = r1 {
            if !is_connection_end(&e) { return Err(e); }
        }
        if let Err(e) = r2 {
            if !is_connection_end(&e) { return Err(e); }
        }
        Ok(())
    }).await;

    match result {
        Ok(r) => r,
        Err(_) => {
            debug!("splice relay idle timeout");
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
async fn splice_one_way(src: &TcpStream, dst: &TcpStream, pipe: &Pipe) -> io::Result<u64> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();
    let pipe_r = pipe.r.as_raw_fd();
    let pipe_w = pipe.w.as_raw_fd();

    let flags = (libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK) as libc::c_uint;
    let buf_size: usize = 65536;
    let mut total: u64 = 0;

    loop {
        src.readable().await?;

        let n = match src.try_io(Interest::READABLE, || {
            let ret = unsafe {
                libc::splice(
                    src_fd, std::ptr::null_mut(),
                    pipe_w, std::ptr::null_mut(),
                    buf_size, flags,
                )
            };
            if ret < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(ret as usize)
            }
        }) {
            Ok(0) => break,
            Ok(n) => n,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e),
        };

        let mut remaining = n;
        while remaining > 0 {
            dst.writable().await?;

            match dst.try_io(Interest::WRITABLE, || {
                let ret = unsafe {
                    libc::splice(
                        pipe_r, std::ptr::null_mut(),
                        dst_fd, std::ptr::null_mut(),
                        remaining, flags,
                    )
                };
                if ret < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(ret as usize)
                }
            }) {
                Ok(0) => return Ok(total),
                Ok(w) => {
                    remaining -= w;
                    total += w as u64;
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(total)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn pipe_fd_count() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
            .filter(|p| p.to_string_lossy().starts_with("pipe:"))
            .count()
    }

    async fn tcp_pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let addr = listener.local_addr().unwrap();
        let (a, b) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (a.unwrap(), b.unwrap().0)
    }

    /// relay 超时取消后 splice 管道必须被关闭，否则每个超时连接泄漏 4 个 fd
    #[tokio::test]
    async fn splice_pipes_closed_on_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_client_peer, client) = tcp_pair(&listener).await;
        let (_backend_peer, backend) = tcp_pair(&listener).await;

        let before = pipe_fd_count();
        relay(client, backend, Duration::from_millis(100)).await.unwrap();
        assert_eq!(pipe_fd_count(), before);
    }
}
