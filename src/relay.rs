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

#[cfg(target_os = "linux")]
async fn splice_relay(
    client: &TcpStream,
    backend: &TcpStream,
    timeout: Duration,
) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    let client_fd = client.as_raw_fd();
    let backend_fd = backend.as_raw_fd();

    let c2b = async {
        let r = splice_one_way(client, backend).await;
        unsafe { libc::shutdown(backend_fd, libc::SHUT_WR); }
        r
    };
    let b2c = async {
        let r = splice_one_way(backend, client).await;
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
async fn splice_one_way(src: &TcpStream, dst: &TcpStream) -> io::Result<u64> {
    use std::os::unix::io::AsRawFd;
    use tokio::io::Interest;

    let src_fd = src.as_raw_fd();
    let dst_fd = dst.as_raw_fd();

    let mut pipe_fds = [0i32; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let pipe_r = pipe_fds[0];
    let pipe_w = pipe_fds[1];

    let flags = (libc::SPLICE_F_MOVE | libc::SPLICE_F_NONBLOCK) as libc::c_uint;
    let buf_size: usize = 65536;
    let mut total: u64 = 0;

    let result = async {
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
    }.await;

    unsafe {
        libc::close(pipe_r);
        libc::close(pipe_w);
    }

    result
}
