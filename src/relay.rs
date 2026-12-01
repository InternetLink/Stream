use std::future::Future;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tracing::debug;

/// 用户态复制每个方向的缓冲区大小
const COPY_BUF_SIZE: usize = 16 * 1024;

/// TCP 双向转发 — 使用平台最优策略
///
/// Linux: splice 零拷贝；仅在建管道失败时 fallback 到用户态复制
/// 其他: 用户态双向复制
///
/// idle_timeout 为空闲超时：两个方向连续 idle_timeout 都没有数据流动才关闭，
/// 有数据持续流动的连接不受时长限制
pub async fn relay(mut client: TcpStream, mut backend: TcpStream, idle_timeout: Duration) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        // 只有建管道失败（如 fd 不足）才回退，此时 socket 尚未动过。
        // splice 一旦开始其结果即最终结果：不能在已半关闭、管道内可能残留数据的连接上再 fallback
        match Pipe::new().and_then(|c2b| Ok((c2b, Pipe::new()?))) {
            Ok(pipes) => return splice_relay(&client, &backend, pipes, idle_timeout).await,
            Err(e) => debug!("pipe creation failed, fallback to copy: {}", e),
        }
    }

    copy_relay(&mut client, &mut backend, idle_timeout).await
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
// 空闲超时
// ============================================================

/// 连接最近活动时间，两个方向共享，每次成功读/写（或 splice）都会刷新
struct Activity {
    start: Instant,
    /// 最近一次活动距 start 的毫秒数
    last_ms: AtomicU64,
}

impl Activity {
    fn new() -> Self {
        Self { start: Instant::now(), last_ms: AtomicU64::new(0) }
    }

    fn touch(&self) {
        self.last_ms.store(self.start.elapsed().as_millis() as u64, Ordering::Relaxed);
    }

    /// 连续 idle_timeout 无活动后返回。
    /// 只在截止时间点醒来复查最近活动时间，不随每次读写重置定时器
    async fn idle(&self, idle_timeout: Duration) {
        loop {
            let last = self.start + Duration::from_millis(self.last_ms.load(Ordering::Relaxed));
            let Some(deadline) = last.checked_add(idle_timeout) else {
                // 超时时长大到溢出 = 永不超时
                return std::future::pending().await;
            };
            if Instant::now() >= deadline {
                return;
            }
            tokio::time::sleep_until(deadline).await;
        }
    }
}

/// 运行 fut 直到其结束或空闲超时；空闲超时返回 None（fut 被 drop）
async fn with_idle_timeout<F: Future>(fut: F, activity: &Activity, idle_timeout: Duration) -> Option<F::Output> {
    tokio::select! {
        r = fut => Some(r),
        _ = activity.idle(idle_timeout) => None,
    }
}

// ============================================================
// 用户态双向复制
// ============================================================

async fn copy_relay(client: &mut TcpStream, backend: &mut TcpStream, idle_timeout: Duration) -> io::Result<()> {
    let activity = Activity::new();
    let (mut client_r, mut client_w) = client.split();
    let (mut backend_r, mut backend_w) = backend.split();

    let both = async {
        tokio::try_join!(
            copy_one_way(&mut client_r, &mut backend_w, &activity),
            copy_one_way(&mut backend_r, &mut client_w, &activity),
        )
    };

    match with_idle_timeout(both, &activity, idle_timeout).await {
        Some(Ok((c2b, b2c))) => {
            debug!(client_to_backend = c2b, backend_to_client = b2c, "relay done");
            Ok(())
        }
        Some(Err(e)) if is_connection_end(&e) => Ok(()),
        Some(Err(e)) => Err(e),
        None => {
            debug!("relay idle timeout");
            Ok(())
        }
    }
}

/// 单向复制。src 干净 EOF 后关闭 dst 写端（半关闭），反方向由另一路继续转发；
/// 出错时直接返回错误、不发 FIN，由 try_join 立即结束整条连接（与 splice 路径一致）
async fn copy_one_way<R, W>(src: &mut R, dst: &mut W, activity: &Activity) -> io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; COPY_BUF_SIZE];
    let mut total: u64 = 0;

    loop {
        let n = src.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        activity.touch();

        let mut written = 0;
        while written < n {
            let w = dst.write(&buf[written..n]).await?;
            if w == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            written += w;
            activity.touch();
        }
        total += n as u64;
    }

    // 与 splice 路径一致：shutdown 失败不影响反方向继续转发
    let _ = dst.shutdown().await;
    Ok(total)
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

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    /// 测试用：本线程上 splice_relay 实际运行的次数，确认测试确实走了 splice 路径
    static SPLICE_RUNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// 管道由调用方预先建好并移交进来，随本函数返回（含空闲超时取消）一起关闭。
/// 任一方向出错即整条连接结束；只有干净 EOF 才半关闭对端写方向并让反方向继续
#[cfg(target_os = "linux")]
async fn splice_relay(
    client: &TcpStream,
    backend: &TcpStream,
    (c2b_pipe, b2c_pipe): (Pipe, Pipe),
    idle_timeout: Duration,
) -> io::Result<()> {
    use std::os::unix::io::AsRawFd;

    let client_fd = client.as_raw_fd();
    let backend_fd = backend.as_raw_fd();
    let activity = Activity::new();

    #[cfg(test)]
    SPLICE_RUNS.with(|c| c.set(c.get() + 1));

    // 出错时 `?` 直接返回，不调用 shutdown：对端 RST 不能被转换成发给另一端的 FIN
    let c2b = async {
        let n = splice_one_way(client, backend, &c2b_pipe, &activity).await?;
        unsafe { libc::shutdown(backend_fd, libc::SHUT_WR); }
        Ok::<_, io::Error>(n)
    };
    let b2c = async {
        let n = splice_one_way(backend, client, &b2c_pipe, &activity).await?;
        unsafe { libc::shutdown(client_fd, libc::SHUT_WR); }
        Ok::<_, io::Error>(n)
    };

    // try_join：任一方向出错立即返回，不等另一方向（否则客户端消失、后端静默时要等到空闲超时）
    let both = async { tokio::try_join!(c2b, b2c) };

    match with_idle_timeout(both, &activity, idle_timeout).await {
        Some(Ok((c2b, b2c))) => {
            debug!(client_to_backend = c2b, backend_to_client = b2c, "splice relay done");
            Ok(())
        }
        Some(Err(e)) if is_connection_end(&e) => Ok(()),
        Some(Err(e)) => Err(e),
        None => {
            debug!("splice relay idle timeout");
            Ok(())
        }
    }
}

#[cfg(target_os = "linux")]
async fn splice_one_way(src: &TcpStream, dst: &TcpStream, pipe: &Pipe, activity: &Activity) -> io::Result<u64> {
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
        activity.touch();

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
                    activity.touch();
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// 需要覆盖的 relay 实现：false = 平台默认路径（Linux 上是 splice），true = 用户态复制
    const MODES: &[bool] = if cfg!(target_os = "linux") { &[false, true] } else { &[false] };

    /// 串行化 relay 测试：splice_pipes_closed_on_timeout 统计的是进程级 pipe fd 数，
    /// 并行的 splice relay 会干扰计数
    static RELAY_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    async fn run_relay(copy: bool, mut client: TcpStream, mut backend: TcpStream, idle: Duration) -> io::Result<()> {
        if copy {
            return copy_relay(&mut client, &mut backend, idle).await;
        }
        #[cfg(target_os = "linux")]
        let before = SPLICE_RUNS.with(|c| c.get());
        let r = relay(client, backend, idle).await;
        // Linux 上默认路径必须真的走了 splice，否则“覆盖 splice”的测试名不副实
        #[cfg(target_os = "linux")]
        assert_eq!(SPLICE_RUNS.with(|c| c.get()), before + 1, "splice path did not run");
        r
    }

    async fn tcp_pair(listener: &TcpListener) -> (TcpStream, TcpStream) {
        let addr = listener.local_addr().unwrap();
        let (a, b) = tokio::join!(TcpStream::connect(addr), listener.accept());
        (a.unwrap(), b.unwrap().0)
    }

    /// 返回 (client_peer, client, backend, backend_peer)
    async fn relay_fixture() -> (TcpStream, TcpStream, TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client_peer, client) = tcp_pair(&listener).await;
        let (backend, backend_peer) = tcp_pair(&listener).await;
        (client_peer, client, backend, backend_peer)
    }

    /// 持续有流量的连接，总时长远超 idle_timeout 也不能被断开。
    /// 只有 client→backend 单方向有数据：验证活动标记在两个方向间共享
    #[tokio::test]
    async fn active_connection_outlives_idle_timeout() {
        let _lock = RELAY_TEST_LOCK.lock().await;
        for &copy in MODES {
            let (mut client_peer, client, backend, mut backend_peer) = relay_fixture().await;
            let idle = Duration::from_millis(300);
            let task = tokio::spawn(run_relay(copy, client, backend, idle));

            // 1.2s（4 倍 idle_timeout）内每 50ms 发一次
            let start = Instant::now();
            let mut buf = [0u8; 4];
            let mut i = 0u32;
            while start.elapsed() < Duration::from_millis(1200) {
                client_peer.write_all(&i.to_be_bytes()).await.unwrap();
                backend_peer.read_exact(&mut buf).await.unwrap();
                assert_eq!(buf, i.to_be_bytes());
                i += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert!(!task.is_finished(), "copy={}: relay closed while traffic was flowing", copy);

            // 反方向仍然可用
            backend_peer.write_all(b"pong").await.unwrap();
            client_peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"pong");

            // 停止发送后在空闲超时后关闭
            tokio::time::timeout(Duration::from_secs(3), task)
                .await
                .expect("relay must close after going idle")
                .unwrap()
                .unwrap();
        }
    }

    /// 无流量的连接在 idle_timeout 后关闭，两端都收到 EOF
    #[tokio::test]
    async fn silent_connection_closed_after_idle_timeout() {
        let _lock = RELAY_TEST_LOCK.lock().await;
        for &copy in MODES {
            let (mut client_peer, client, backend, mut backend_peer) = relay_fixture().await;
            let idle = Duration::from_millis(200);

            let start = Instant::now();
            tokio::time::timeout(Duration::from_secs(3), run_relay(copy, client, backend, idle))
                .await
                .expect("silent relay must time out")
                .unwrap();
            let elapsed = start.elapsed();
            assert!(elapsed >= idle, "copy={}: closed too early: {:?}", copy, elapsed);

            let mut buf = [0u8; 1];
            assert_eq!(client_peer.read(&mut buf).await.unwrap(), 0);
            assert_eq!(backend_peer.read(&mut buf).await.unwrap(), 0);
        }
    }

    /// 半关闭：一端 EOF 只关闭对端写方向，反方向继续转发
    #[tokio::test]
    async fn half_close_keeps_reverse_direction() {
        let _lock = RELAY_TEST_LOCK.lock().await;
        for &copy in MODES {
            let (mut client_peer, client, backend, mut backend_peer) = relay_fixture().await;
            let task = tokio::spawn(run_relay(copy, client, backend, Duration::from_secs(5)));

            client_peer.write_all(b"request").await.unwrap();
            client_peer.shutdown().await.unwrap();

            let mut got = Vec::new();
            backend_peer.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"request");

            backend_peer.write_all(b"response").await.unwrap();
            backend_peer.shutdown().await.unwrap();

            let mut got = Vec::new();
            client_peer.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"response");

            tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("relay must finish after both directions closed")
                .unwrap()
                .unwrap();
        }
    }

    /// 一端 RST、另一端静默：relay 必须立即结束，而不是等到空闲超时。两个方向各测一遍
    #[tokio::test]
    async fn peer_reset_ends_relay_promptly() {
        let _lock = RELAY_TEST_LOCK.lock().await;
        for &copy in MODES {
            for reset_client in [true, false] {
                let (client_peer, client, backend, backend_peer) = relay_fixture().await;
                let task = tokio::spawn(run_relay(copy, client, backend, Duration::from_secs(30)));
                tokio::time::sleep(Duration::from_millis(100)).await;

                let (victim, mut other) = if reset_client {
                    (client_peer, backend_peer)
                } else {
                    (backend_peer, client_peer)
                };
                // SO_LINGER=0 后关闭 → 发送 RST
                let sock = socket2::Socket::from(victim.into_std().unwrap());
                sock.set_linger(Some(Duration::ZERO)).unwrap();
                drop(sock);

                let start = Instant::now();
                tokio::time::timeout(Duration::from_secs(2), task)
                    .await
                    .expect("relay must end promptly after peer reset")
                    .unwrap()
                    .unwrap();
                let elapsed = start.elapsed();
                assert!(elapsed < Duration::from_secs(1), "copy={} reset_client={}: {:?}", copy, reset_client, elapsed);

                // 另一端随之看到连接关闭
                let mut buf = [0u8; 1];
                let r = tokio::time::timeout(Duration::from_secs(1), other.read(&mut buf))
                    .await
                    .expect("other side must see the connection close");
                assert!(matches!(r, Ok(0) | Err(_)), "copy={} reset_client={}: {:?}", copy, reset_client, r);
            }
        }
    }

    /// 客户端半关闭后不再读取、后端持续灌数据：写阻塞期间没有活动，必须在空闲超时后结束
    #[tokio::test]
    async fn blocked_write_after_half_close_hits_idle_timeout() {
        let _lock = RELAY_TEST_LOCK.lock().await;
        for &copy in MODES {
            let (mut client_peer, client, backend, mut backend_peer) = relay_fixture().await;
            let task = tokio::spawn(run_relay(copy, client, backend, Duration::from_millis(500)));
            client_peer.shutdown().await.unwrap();
            let flood = tokio::spawn(async move {
                let buf = vec![0u8; 1 << 20];
                while backend_peer.write_all(&buf).await.is_ok() {}
            });
            tokio::time::timeout(Duration::from_secs(10), task)
                .await
                .expect("relay must end by idle timeout")
                .unwrap()
                .unwrap();
            flood.abort();
            drop(client_peer);
        }
    }

    #[cfg(target_os = "linux")]
    fn pipe_fd_count() -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
            .filter(|p| p.to_string_lossy().starts_with("pipe:"))
            .count()
    }

    /// relay 空闲超时结束后 splice 管道必须被关闭，否则每个超时连接泄漏 4 个 fd
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn splice_pipes_closed_on_timeout() {
        let _lock = RELAY_TEST_LOCK.lock().await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_client_peer, client) = tcp_pair(&listener).await;
        let (_backend_peer, backend) = tcp_pair(&listener).await;

        let before = pipe_fd_count();
        let runs = SPLICE_RUNS.with(|c| c.get());
        relay(client, backend, Duration::from_millis(100)).await.unwrap();
        assert_eq!(SPLICE_RUNS.with(|c| c.get()), runs + 1, "splice path did not run");
        assert_eq!(pipe_fd_count(), before);
    }
}
