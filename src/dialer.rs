use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use ipnet::IpNet;
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::net::TcpStream;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tracing::{debug, info, warn};

/// 全局同时进行的 DNS 解析上限。getaddrinfo 在 tokio 阻塞线程池（默认 512 线程）中执行，
/// 留出余量给其他阻塞任务
const DNS_CONCURRENCY: usize = 256;

/// 单个客户端同时进行的 DNS 解析上限。超出的请求在该客户端自己的队列里等待（计入拨号时限），
/// 防止单个客户端用慢域名占满全局名额，同时不丢弃浏览器开页面时的正常突发
const DNS_PER_CLIENT: usize = 8;

/// 每个地址族最多尝试连接的地址数
const MAX_ATTEMPTS_PER_FAMILY: usize = 2;

/// 超时配置大到 Instant 溢出时使用的“无截止”时长
const FAR_FUTURE: Duration = Duration::from_secs(86400 * 365 * 30);

/// 阻塞式域名解析函数（测试中可替换）
type LookupFn = fn(&str, u16) -> io::Result<Vec<SocketAddr>>;

/// 拨号器 — 底层 socket 控制
pub struct Dialer {
    timeout: Duration,
    allow_private_targets: bool,
    deny_targets: Vec<IpNet>,
    probes: LocalProbes,
    dns_limit: Arc<Semaphore>,
    dns_clients: ClientDnsMap,
    lookup: LookupFn,
}

impl Dialer {
    /// 创建拨号器。allow_private_targets 为 false 时在此为每个地址族选定可靠的本机地址探测方式，
    /// 两种探测都不可用时返回错误
    pub fn new(timeout: Duration, allow_private_targets: bool, deny_targets: Vec<IpNet>) -> Result<Self> {
        let probes = if allow_private_targets {
            LocalProbes::BIND // 允许私有目标时不做本机探测，此值不会被使用
        } else {
            LocalProbes::detect()?
        };
        Ok(Self::with_probes(timeout, allow_private_targets, deny_targets, probes))
    }

    fn with_probes(timeout: Duration, allow_private_targets: bool, deny_targets: Vec<IpNet>, probes: LocalProbes) -> Self {
        Self {
            timeout,
            allow_private_targets,
            deny_targets,
            probes,
            dns_limit: Arc::new(Semaphore::new(DNS_CONCURRENCY)),
            dns_clients: Arc::new(Mutex::new(HashMap::new())),
            lookup: system_lookup,
        }
    }

    /// 连接超时，同时是单次拨号（DNS + 全部连接尝试）的总时限
    pub fn timeout(&self) -> Duration {
        self.timeout
    }

    /// 为客户端 client 拨号连接 host:port。
    /// DNS 解析（含排队）与所有连接尝试共用一个总时限。所有解析结果先过 deny_targets 与地址段检查，
    /// 再按 IPv4 优先截取最多 2 个 IPv4 + 2 个 IPv6，只对这些候选做本机地址探测
    pub async fn dial(&self, client: IpAddr, host: &str, port: u16) -> Result<TcpStream> {
        let deadline = deadline_after(self.timeout);
        let addrs = self.resolve(client, host, port, deadline).await?;

        let mut last_err = None;
        let mut allowed = Vec::with_capacity(addrs.len());
        for addr in addrs {
            // 按解析后的 IP 判断，域名指向内网同样拦截
            match self.check_static(host, addr.ip()) {
                Ok(()) => allowed.push(addr),
                Err(e) => {
                    debug!(host = %host, addr = %addr, error = %e, "dial: target refused");
                    last_err = Some(e);
                }
            }
        }

        // 探测为本机的候选直接丢弃，不回头补充候选
        let mut candidates = order_candidates(allowed);
        candidates.retain(|addr| match self.check_local(host, addr.ip()) {
            Ok(()) => true,
            Err(e) => {
                debug!(host = %host, addr = %addr, error = %e, "dial: target refused");
                last_err = Some(e);
                false
            }
        });

        if candidates.is_empty() {
            return Err(last_err.unwrap_or_else(|| anyhow!("DNS resolve failed for {}", host)));
        }
        connect_candidates(candidates, deadline, connect_addr).await
    }

    /// deny_targets 与地址段检查（对全部解析结果执行）。IPv6 中内嵌的 IPv4 一并检查
    fn check_static(&self, host: &str, ip: IpAddr) -> Result<()> {
        // deny_targets 始终生效，不受 allow_private_targets 影响
        for candidate in std::iter::once(ip).chain(embedded_of(ip)) {
            if self.deny_targets.iter().any(|net| net.contains(&candidate)) {
                bail!("{} resolves to blocked address {} (deny_targets)", host, ip);
            }
        }
        if !self.allow_private_targets && is_blocked_ip(ip) {
            bail!("{} resolves to blocked address {} (private or special-purpose range)", host, ip);
        }
        Ok(())
    }

    /// 本机地址检查（只对将要尝试的候选执行）：连上本机自身地址（含公网地址）会回到本代理或本机其他服务
    fn check_local(&self, host: &str, ip: IpAddr) -> Result<()> {
        if self.allow_private_targets {
            return Ok(());
        }
        for candidate in std::iter::once(ip).chain(embedded_of(ip)) {
            match self.probes.is_local(candidate) {
                Ok(false) => {}
                Ok(true) => bail!("{} resolves to blocked address {} (local to this host)", host, ip),
                // 探测失败（如 fd 耗尽无法建 socket）时拒绝，而不是放行
                Err(e) => bail!("{} resolves to {}: local address probe failed: {}", host, ip, e),
            }
        }
        Ok(())
    }

    /// 解析目标地址。IP 字面量直接返回，不经过任何解析限制；
    /// 域名经 getaddrinfo 解析：先在本客户端的队列里等名额，再等全局名额，两段等待都计入 deadline，
    /// 超过 deadline 才以 DNS 超时失败
    async fn resolve(&self, client: IpAddr, host: &str, port: u16, deadline: Instant) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }

        // 登记为该客户端信号量的使用者（等待者或持有者）；登记在锁内完成，不跨 await 持锁
        let mut client_slot = ClientDnsSlot::register(&self.dns_clients, client);

        let lookup = async {
            // 超出单客户端上限的请求只在本客户端自己的信号量上排队，不影响其他客户端
            client_slot.acquire().await?;
            let global_permit = Arc::clone(&self.dns_limit).acquire_owned().await?;
            let name = host.to_string();
            let lookup_fn = self.lookup;
            let addrs = tokio::task::spawn_blocking(move || {
                // 两个名额都随阻塞任务持有，直到 getaddrinfo 真正返回：
                // 超时只是放弃等待，线程仍被占用，所以不能在超时时提前归还
                let _held = (global_permit, client_slot);
                lookup_fn(&name, port)
            })
            .await??;
            Ok::<_, anyhow::Error>(addrs)
        };

        tokio::time::timeout_at(deadline, lookup)
            .await
            .map_err(|_| anyhow!("DNS resolve timeout for {}", host))?
    }

    /// 测试用：某客户端当前的使用者数（持有许可 + 等待中），无表项时为 None
    #[cfg(test)]
    fn dns_client_users(&self, client: IpAddr) -> Option<usize> {
        self.dns_clients.lock().unwrap().get(&dns_client_key(client)).map(|e| e.users)
    }
}

fn system_lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

/// 计算截止时间；时长大到溢出时视为“无截止”（与 relay 空闲超时一致）
fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout).unwrap_or(now + FAR_FUTURE)
}

/// 单客户端限额的键：IPv4（含 IPv4 映射地址）按单个地址；
/// IPv6 按 /64 前缀，单个用户通常拥有整个 /64，按单地址计数可被轻易绕过
fn dns_client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let s = v6.segments();
                IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
        },
    }
}

/// 单个客户端的 DNS 并发信号量，以及当前的使用者数（已拿到该信号量的等待者 + 持有者）
struct ClientDnsEntry {
    sem: Arc<Semaphore>,
    users: usize,
}

type ClientDnsMap = Arc<Mutex<HashMap<IpAddr, ClientDnsEntry>>>;

/// 某客户端的一个 DNS 名额：先登记为该客户端信号量的使用者，再等待许可；drop 时先归还许可再注销。
/// 登记和注销都在锁内完成，users 覆盖所有拿到该信号量的人，只有归零时才删除表项：
/// 因此不会有人在已移出表的信号量上等待或持有许可（那会让新建的信号量与旧的并存，使该客户端超过上限），
/// 表项也不会无限增长
struct ClientDnsSlot {
    map: ClientDnsMap,
    key: IpAddr,
    sem: Arc<Semaphore>,
    permit: Option<OwnedSemaphorePermit>,
}

impl ClientDnsSlot {
    fn register(map: &ClientDnsMap, client: IpAddr) -> Self {
        let key = dns_client_key(client);
        let mut m = map.lock().unwrap_or_else(|e| e.into_inner());
        let entry = m.entry(key).or_insert_with(|| ClientDnsEntry {
            sem: Arc::new(Semaphore::new(DNS_PER_CLIENT)),
            users: 0,
        });
        entry.users += 1;
        Self { map: Arc::clone(map), key, sem: Arc::clone(&entry.sem), permit: None }
    }

    /// 在本客户端的信号量上排队等待名额（FIFO）
    async fn acquire(&mut self) -> Result<(), AcquireError> {
        self.permit = Some(Arc::clone(&self.sem).acquire_owned().await?);
        Ok(())
    }
}

impl Drop for ClientDnsSlot {
    fn drop(&mut self) {
        // 先归还许可再注销登记，保证表项被删除时没有该信号量的许可在外
        drop(self.permit.take());
        let mut m = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = m.get_mut(&self.key) {
            entry.users -= 1;
            if entry.users == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// 候选地址排序：IPv4 在前（同族内保留解析器给出的顺序），每族最多 MAX_ATTEMPTS_PER_FAMILY 个。
/// IPv4 优先是为了在没有 IPv6 路由的主机上不先撞 IPv6
fn order_candidates(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let (v4, v6): (Vec<_>, Vec<_>) = addrs.into_iter().partition(SocketAddr::is_ipv4);
    v4.into_iter()
        .take(MAX_ATTEMPTS_PER_FAMILY)
        .chain(v6.into_iter().take(MAX_ATTEMPTS_PER_FAMILY))
        .collect()
}

/// 依次尝试候选地址，所有尝试共用 deadline。
/// 非最后一个地址最多使用剩余时间的一半，保证前面的地址无响应时后面的地址仍有机会
async fn connect_candidates<T, F, Fut>(candidates: Vec<SocketAddr>, deadline: Instant, mut connect: F) -> Result<T>
where
    F: FnMut(SocketAddr) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let n = candidates.len();
    let mut last_err = None;
    for (i, addr) in candidates.into_iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let budget = if i + 1 == n { remaining } else { remaining / 2 };
        match tokio::time::timeout(budget, connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => {
                debug!(addr = %addr, error = %e, "dial attempt failed");
                last_err = Some(anyhow!("connect {}: {}", addr, e));
            }
            Err(_) => {
                debug!(addr = %addr, "dial attempt timed out");
                last_err = Some(anyhow!("connect {} timed out", addr));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("dial deadline exceeded")))
}

async fn connect_addr(addr: SocketAddr) -> Result<TcpStream> {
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
    let sock_addr = SockAddr::from(addr);
    match socket.connect(&sock_addr) {
        Ok(()) => {}
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
        Err(ref e) if e.raw_os_error() == Some(libc_einprogress()) => {}
        Err(e) => return Err(e.into()),
    }

    let std_stream: std::net::TcpStream = socket.into();
    let stream = TcpStream::from_std(std_stream)?;

    // 等待连接完成（超时由 connect_candidates 控制）
    stream.writable().await?;

    if let Some(err) = stream.take_error()? {
        return Err(err.into());
    }

    Ok(stream)
}

// ============================================================
// 本机地址探测
// ============================================================

/// 判断地址是否属于本机的方式
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalProbe {
    /// UDP bind 到目标地址：成功 = 本机地址，EADDRNOTAVAIL = 非本机
    Bind,
    /// UDP connect 到目标地址（只做路由查找，不发包），源地址等于目标 = 本机地址。
    /// 用于 ip_nonlocal_bind 等使 bind 探测失效的主机
    Connect,
    /// 本机不支持该地址族，该族目标一律拒绝
    Unavailable,
}

/// IPv4 / IPv6 各自使用的探测方式
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalProbes {
    v4: LocalProbe,
    v6: LocalProbe,
}

impl LocalProbes {
    const BIND: Self = Self { v4: LocalProbe::Bind, v6: LocalProbe::Bind };

    /// 启动时为每个地址族选择探测方式：用必然不属于本机的文档地址检验，
    /// 只有给出确定“非本机”回答的探测才可用，bind 优先；两种都不可用时返回错误
    fn detect() -> Result<Self> {
        Ok(Self {
            v4: detect_family(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)))?,
            v6: detect_family(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)))?,
        })
    }

    /// 地址是否属于本机。IPv4 映射地址按内层 IPv4 判断。
    /// 探测出错（如 fd 耗尽无法创建 socket）原样返回，由调用方拒绝拨号
    fn is_local(&self, ip: IpAddr) -> io::Result<bool> {
        #[cfg(test)]
        PROBE_CALLS.with(|c| c.set(c.get() + 1));
        let ip = unmap(ip);
        let probe = if ip.is_ipv4() { self.v4 } else { self.v6 };
        match probe {
            LocalProbe::Bind => bind_probe(ip),
            LocalProbe::Connect => connect_probe(ip),
            LocalProbe::Unavailable => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "address family not available on this host",
            )),
        }
    }
}

#[cfg(test)]
thread_local! {
    /// 测试用：本线程上本机地址探测的调用次数
    static PROBE_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn detect_family(test_ip: IpAddr) -> Result<LocalProbe> {
    let family = if test_ip.is_ipv4() { "IPv4" } else { "IPv6" };
    let domain = if test_ip.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };

    // 无法创建该地址族的 socket：本机不支持该族（如内核禁用 IPv6），该族目标本来也连不上
    if Socket::new(domain, Type::DGRAM, None).is_err() {
        info!(family, "address family not available, its targets will be refused");
        return Ok(LocalProbe::Unavailable);
    }

    let bind = bind_probe(test_ip);
    let connect = connect_probe(test_ip);
    match choose_probe(&bind, &connect) {
        Some(LocalProbe::Connect) => {
            warn!(
                family,
                bind_probe = %describe_probe(&bind),
                "local address detection: bind probe gave no definite answer for non-local test address {} \
                 (ip_nonlocal_bind enabled or bind restricted?), using connect probe instead",
                test_ip
            );
            Ok(LocalProbe::Connect)
        }
        Some(probe) => Ok(probe),
        None => bail!(
            "cannot detect local addresses for {}: for non-local test address {} the bind probe answered {} \
             and the connect probe answered {}; neither gave a definite \"not local\". \
             Refusing to start because every {} target would be refused. \
             Fix the host networking restriction, or set allow_private_targets=true and list this host's addresses in deny_targets",
            family, test_ip, describe_probe(&bind), describe_probe(&connect), family
        ),
    }
}

/// 根据两种探测对非本机测试地址的回答选择探测方式（纯函数，便于测试）。
/// 只接受确定的“非本机”（Ok(false)）；判为本机或返回其他错误（如 EPERM）都说明该探测不可用
fn choose_probe(bind: &io::Result<bool>, connect: &io::Result<bool>) -> Option<LocalProbe> {
    match (bind, connect) {
        (Ok(false), _) => Some(LocalProbe::Bind),
        (_, Ok(false)) => Some(LocalProbe::Connect),
        _ => None,
    }
}

fn describe_probe(r: &io::Result<bool>) -> String {
    match r {
        Ok(true) => "local".to_string(),
        Ok(false) => "not local".to_string(),
        Err(e) => format!("error ({})", e),
    }
}

fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// bind 探测：bind 成功 = 本机地址，EADDRNOTAVAIL = 非本机，其他错误原样返回
fn bind_probe(ip: IpAddr) -> io::Result<bool> {
    match std::net::UdpSocket::bind(SocketAddr::new(ip, 0)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable => Ok(false),
        Err(e) => Err(e),
    }
}

/// connect 探测：UDP connect 只做路由查找、不发包。本机地址走本地路由，内核选出的源地址就是目标本身；
/// 没有路由（网络/主机不可达）说明不是本机地址。不显式 bind，避开 bind 限制
fn connect_probe(ip: IpAddr) -> io::Result<bool> {
    let domain = if ip.is_ipv4() { Domain::IPV4 } else { Domain::IPV6 };
    let socket = Socket::new(domain, Type::DGRAM, None)?;
    match socket.connect(&SockAddr::from(SocketAddr::new(ip, 9))) {
        Ok(()) => {}
        Err(e) if matches!(e.kind(), io::ErrorKind::NetworkUnreachable | io::ErrorKind::HostUnreachable) => {
            return Ok(false);
        }
        Err(e) => return Err(e),
    }
    Ok(socket.local_addr()?.as_socket().map(|a| a.ip()) == Some(ip))
}

// ============================================================
// 地址段规则
// ============================================================

/// 目标 IP 是否属于禁止连接的内部/特殊地址段
pub fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_v4(v4),
        IpAddr::V6(v6) => is_blocked_v6(v6),
    }
}

fn is_blocked_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0                                   // 0.0.0.0/8（含未指定地址 0.0.0.0）
        || ip.is_loopback()                     // 127.0.0.0/8
        || ip.is_private()                      // 10/8, 172.16/12, 192.168/16
        || ip.is_link_local()                   // 169.254.0.0/16（含云元数据 169.254.169.254）
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF 协议分配
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 基准测试
        || ip.is_multicast()                    // 224.0.0.0/4
        || o[0] >= 240                          // 240.0.0.0/4 保留（含广播 255.255.255.255）
}

fn is_blocked_v6(ip: Ipv6Addr) -> bool {
    // 内嵌 IPv4（映射/转换/兼容/NAT64/6to4）按 IPv4 规则判断
    if embedded_ipv4(ip).is_some_and(is_blocked_v4) {
        return true;
    }
    let s = ip.segments();
    ip.is_loopback()                            // ::1
        || ip.is_unspecified()                  // ::
        || (s[0] & 0xfe00) == 0xfc00            // fc00::/7 唯一本地地址
        || (s[0] & 0xffc0) == 0xfe80            // fe80::/10 链路本地
        || (s[0] & 0xffc0) == 0xfec0            // fec0::/10 站点本地（已废弃）
        || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1) // 64:ff9b:1::/48 本地 NAT64
        || ip.is_multicast()                    // ff00::/8
}

fn embedded_of(ip: IpAddr) -> Option<IpAddr> {
    match ip {
        IpAddr::V6(v6) => embedded_ipv4(v6).map(IpAddr::V4),
        IpAddr::V4(_) => None,
    }
}

/// 提取 IPv6 地址中内嵌的 IPv4：
/// 映射 ::ffff:0:0/96、转换 ::ffff:0:0:0/96、兼容 ::/96（不含 :: 与 ::1）、
/// NAT64 64:ff9b::/96、6to4 2002::/16
fn embedded_ipv4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let o = ip.octets();
    let low32 = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
    match ip.segments() {
        [0, 0, 0, 0, 0, 0xffff, _, _] => Some(low32),
        [0, 0, 0, 0, 0xffff, 0, _, _] => Some(low32),
        [0, 0, 0, 0, 0, 0, _, _] if !ip.is_unspecified() && !ip.is_loopback() => Some(low32),
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => Some(low32),
        [0x2002, ..] => Some(Ipv4Addr::new(o[2], o[3], o[4], o[5])),
        _ => None,
    }
}

/// 测试用：本机一个非回环地址。优先取 STREAM_TEST_LOCAL_IP（可指定一个配置在本机上的公网地址），
/// 否则取默认路由的源地址；都没有时返回 None，调用方跳过
#[cfg(test)]
pub(crate) fn test_local_ip() -> Option<IpAddr> {
    if let Ok(s) = std::env::var("STREAM_TEST_LOCAL_IP") {
        return s.parse().ok();
    }
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect("192.0.2.1:9").ok()?; // UDP connect 只做路由查找，不发包
    let ip = sock.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

fn libc_einprogress() -> i32 {
    #[cfg(target_os = "linux")]
    return 115;
    #[cfg(target_os = "macos")]
    return 36;
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    return 115;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

    /// 测试中的客户端地址（IP 字面量目标不经过 DNS 限额）
    const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));

    fn blocked(s: &str) -> bool {
        is_blocked_ip(s.parse().unwrap())
    }

    fn strict() -> Dialer {
        Dialer::new(Duration::from_secs(2), false, vec![]).unwrap()
    }

    fn permissive() -> Dialer {
        Dialer::new(Duration::from_secs(2), true, vec![]).unwrap()
    }

    async fn local_listener(ip: IpAddr) -> Option<(tokio::net::TcpListener, u16)> {
        let l = tokio::net::TcpListener::bind(SocketAddr::new(ip, 0)).await.ok()?;
        let port = l.local_addr().ok()?.port();
        Some((l, port))
    }

    #[test]
    fn test_blocked_ipv4() {
        for ip in [
            "127.0.0.1", "127.255.255.254", "0.0.0.0", "0.1.2.3",
            "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1",
            "169.254.169.254", "169.254.0.1",
            "100.64.0.1", "100.127.255.255", "100.100.100.200",
            "192.0.0.1", "192.0.0.255",
            "198.18.0.1", "198.19.255.255",
            "224.0.0.1", "239.255.255.250",
            "240.0.0.1", "254.1.2.3", "255.255.255.255",
        ] {
            assert!(blocked(ip), "{} should be blocked", ip);
        }
    }

    #[test]
    fn test_allowed_ipv4() {
        for ip in [
            "1.1.1.1", "8.8.8.8", "93.184.216.34",
            "172.15.255.255", "172.32.0.1", "192.167.1.1", "169.253.1.1",
            "100.63.255.255", "100.128.0.1", "223.255.255.255",
            "192.0.1.1", "192.0.2.1", "198.17.255.255", "198.20.0.1",
        ] {
            assert!(!blocked(ip), "{} should be allowed", ip);
        }
    }

    #[test]
    fn test_blocked_ipv6() {
        for ip in [
            "::1", "::", "fc00::1", "fd12:3456::1", "fd00:ec2::254", "fe80::1", "febf::1",
            "fec0::1", "feff::1",
            "ff02::1", "ff05::2",
            // IPv4 映射 / 转换
            "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
            "::ffff:100.64.0.1", "::ffff:0.0.0.0", "::ffff:0:127.0.0.1",
            // IPv4 兼容 ::/96
            "::127.0.0.1", "::10.0.0.1", "::169.254.169.254", "::0.0.0.2",
            // NAT64
            "64:ff9b::127.0.0.1", "64:ff9b::10.0.0.1", "64:ff9b::169.254.169.254",
            "64:ff9b:1::a00:1", "64:ff9b:1::808:808",
            // 6to4
            "2002:7f00:1::1", "2002:7f00:1::", "2002:a9fe:a9fe::1", "2002:0a00:0001::1",
        ] {
            assert!(blocked(ip), "{} should be blocked", ip);
        }
    }

    #[test]
    fn test_allowed_ipv6() {
        for ip in [
            "2001:4860:4860::8888", "2606:4700::1111", "fbff::1",
            "::ffff:8.8.8.8", "::ffff:1.1.1.1", "::8.8.8.8",
            "64:ff9b::8.8.8.8", "64:ff9b:2::1", "2002:808:808::1",
        ] {
            assert!(!blocked(ip), "{} should be allowed", ip);
        }
    }

    #[test]
    fn test_embedded_ipv4() {
        let e = |s: &str| embedded_ipv4(s.parse().unwrap());
        let v4 = |s: &str| Some(s.parse::<Ipv4Addr>().unwrap());
        assert_eq!(e("::ffff:1.2.3.4"), v4("1.2.3.4"));
        assert_eq!(e("::ffff:0:1.2.3.4"), v4("1.2.3.4"));
        assert_eq!(e("::1.2.3.4"), v4("1.2.3.4"));
        assert_eq!(e("64:ff9b::1.2.3.4"), v4("1.2.3.4"));
        assert_eq!(e("2002:102:304::1"), v4("1.2.3.4"));
        assert_eq!(e("::"), None);
        assert_eq!(e("::1"), None);
        assert_eq!(e("2001:db8::1"), None);
        assert_eq!(e("64:ff9b:1::1.2.3.4"), None);
    }

    #[test]
    fn test_order_candidates() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let input = vec![
            a("[2001:db8::1]:443"), a("1.1.1.1:443"), a("[2001:db8::2]:443"),
            a("2.2.2.2:443"), a("3.3.3.3:443"), a("[2001:db8::3]:443"),
        ];
        assert_eq!(
            order_candidates(input),
            vec![a("1.1.1.1:443"), a("2.2.2.2:443"), a("[2001:db8::1]:443"), a("[2001:db8::2]:443")],
        );
        // 只有一个族时同样截取
        let only_v6 = vec![a("[2001:db8::1]:1"), a("[2001:db8::2]:1"), a("[2001:db8::3]:1")];
        assert_eq!(order_candidates(only_v6).len(), 2);
        assert!(order_candidates(vec![]).is_empty());
    }

    /// 所有地址都无响应：总耗时受 deadline 限制，且每个地址都得到尝试机会
    #[tokio::test]
    async fn test_connect_candidates_overall_deadline() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let candidates = vec![a("192.0.2.1:1"), a("192.0.2.2:1"), a("[2001:db8::1]:1"), a("[2001:db8::2]:1")];
        let attempts = Mutex::new(Vec::new());
        let start = Instant::now();
        let deadline = start + Duration::from_millis(400);

        let r: Result<()> = connect_candidates(candidates, deadline, |addr| {
            attempts.lock().unwrap().push((addr, start.elapsed()));
            std::future::pending()
        })
        .await;

        let elapsed = start.elapsed();
        let attempts = attempts.into_inner().unwrap();
        assert!(r.unwrap_err().to_string().contains("timed out"));
        assert_eq!(attempts.len(), 4, "{:?}", attempts);
        assert!(elapsed >= Duration::from_millis(390), "{:?}", elapsed);
        assert!(elapsed < Duration::from_millis(800), "{:?}", elapsed);
        // 第一个地址只用一半时间，第二个地址约在 200ms 时开始
        assert!(attempts[1].1 >= Duration::from_millis(190), "{:?}", attempts);
        assert!(attempts[1].1 < Duration::from_millis(350), "{:?}", attempts);
    }

    /// 第一个地址挂住时，第二个地址在剩余时间内仍能连上
    #[tokio::test]
    async fn test_connect_candidates_second_gets_chance() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        let hang = a("192.0.2.1:1");
        let start = Instant::now();
        let deadline = start + Duration::from_millis(400);
        let r = connect_candidates(vec![hang, a("192.0.2.2:1")], deadline, |addr| async move {
            if addr == hang {
                std::future::pending::<Result<SocketAddr>>().await
            } else {
                Ok(addr)
            }
        })
        .await;
        assert_eq!(r.unwrap(), a("192.0.2.2:1"));
        assert!(start.elapsed() < Duration::from_millis(350));
    }

    /// 回归：超大的 connect 超时不能让 Instant 运算溢出 panic
    #[tokio::test]
    async fn test_huge_timeout_does_not_panic() {
        let huge = Duration::from_secs(u64::MAX);
        let (_l, port) = local_listener("127.0.0.1".parse().unwrap()).await.unwrap();

        let d = Dialer::new(huge, true, vec![]).unwrap();
        d.dial(CLIENT, "127.0.0.1", port).await.expect("dial with huge timeout must work");

        let d = Dialer::new(huge, false, vec![]).unwrap();
        assert!(d.dial(CLIENT, "127.0.0.1", port).await.is_err());
        assert!(deadline_after(huge) > Instant::now() + Duration::from_secs(86400 * 365));
    }

    // ------------------------------------------------------------
    // DNS 限额
    // ------------------------------------------------------------

    /// 测试用解析：slow* 模拟死掉的名字服务器（阻塞 600ms 后失败）；burst* 每次 50ms 并统计同时进行数；
    /// 其他名字立即返回
    fn fake_lookup(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        if host.starts_with("slow") {
            std::thread::sleep(Duration::from_millis(600));
            return Err(io::Error::other("nameserver timeout"));
        }
        if host.starts_with("burst") {
            let now = BURST_IN_FLIGHT.fetch_add(1, AtomicOrdering::SeqCst) + 1;
            BURST_MAX.fetch_max(now, AtomicOrdering::SeqCst);
            std::thread::sleep(Duration::from_millis(50));
            BURST_IN_FLIGHT.fetch_sub(1, AtomicOrdering::SeqCst);
        }
        if host == "many.test" {
            // 6 个 IPv4 + 3 个 IPv6，均为文档地址：不在拦截地址段内、也不属于本机
            let v4 = (1..=6).map(|i| SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)), port));
            let v6 = (1..=3).map(|i| SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i)), port));
            return Ok(v4.chain(v6).collect());
        }
        Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), port)])
    }

    /// burst* 解析的同时进行数与峰值（只有 test_dns_burst_from_one_client_queues 使用 burst* 名字）
    static BURST_IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
    static BURST_MAX: AtomicUsize = AtomicUsize::new(0);

    fn fake_dns_dialer(timeout: Duration) -> Dialer {
        Dialer { lookup: fake_lookup, ..Dialer::with_probes(timeout, true, vec![], LocalProbes::BIND) }
    }

    /// 等所有阻塞解析结束：客户端表清空、全局许可全部归还
    async fn wait_dns_idle(d: &Dialer) {
        for _ in 0..200 {
            if d.dns_clients.lock().unwrap().is_empty() && d.dns_limit.available_permits() == DNS_CONCURRENCY {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("DNS lookups did not drain");
    }

    /// 同一客户端的突发解析排队完成而不是被拒绝，且同时进行的解析从不超过单客户端上限
    #[tokio::test]
    async fn test_dns_burst_from_one_client_queues() {
        let d = Arc::new(fake_dns_dialer(Duration::from_secs(5)));
        let a: IpAddr = "198.51.100.10".parse().unwrap();
        BURST_MAX.store(0, AtomicOrdering::SeqCst);

        // 20 个同时发起的解析全部成功
        let start = Instant::now();
        let tasks: Vec<_> = (0..20)
            .map(|i| {
                let d = Arc::clone(&d);
                tokio::spawn(async move {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    d.resolve(a, &format!("burst{}.test", i), 443, deadline).await
                })
            })
            .collect();
        for t in tasks {
            t.await.unwrap().expect("queued lookup must succeed");
        }
        let elapsed = start.elapsed();
        assert_eq!(BURST_MAX.load(AtomicOrdering::SeqCst), DNS_PER_CLIENT, "in-flight must reach but not exceed the cap");
        // 20 个 / 每批 8 个 = 3 批，每批 50ms：确实排了队
        assert!(elapsed >= Duration::from_millis(140), "{:?}", elapsed);
        wait_dns_idle(&d).await;

        // 混入大量很快超时的等待者，反复创建/删除表项，上限仍然成立，表项不残留
        for round in 0..5 {
            let tasks: Vec<_> = (0..20)
                .map(|i| {
                    let d = Arc::clone(&d);
                    tokio::spawn(async move {
                        let wait = if i % 3 == 0 { Duration::from_millis(1) } else { Duration::from_secs(5) };
                        d.resolve(a, &format!("burst-r{}-{}.test", round, i), 443, Instant::now() + wait).await
                    })
                })
                .collect();
            for (i, t) in tasks.into_iter().enumerate() {
                let r = t.await.unwrap();
                if i % 3 != 0 {
                    r.expect("lookup with a long deadline must succeed");
                }
            }
        }
        assert!(BURST_MAX.load(AtomicOrdering::SeqCst) <= DNS_PER_CLIENT);
        wait_dns_idle(&d).await;
    }

    /// 一个客户端的名额被慢解析占满时：其他客户端照常解析；该客户端超出上限的请求排队，
    /// 等到 deadline 才以超时失败，且不留下表项
    #[tokio::test]
    async fn test_dns_client_cap_isolates_clients() {
        let d = Arc::new(fake_dns_dialer(Duration::from_secs(5)));
        let a: IpAddr = "198.51.100.10".parse().unwrap();
        let b: IpAddr = "198.51.100.20".parse().unwrap();

        // A 的 8 个慢解析占满其名额
        let slow: Vec<_> = (0..DNS_PER_CLIENT)
            .map(|i| {
                let d = Arc::clone(&d);
                tokio::spawn(async move {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    d.resolve(a, &format!("slow{}.test", i), 443, deadline).await
                })
            })
            .collect();
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(d.dns_client_users(a), Some(DNS_PER_CLIENT));

        // B 不受影响，立即解析完成
        let t = Instant::now();
        let addrs = d.resolve(b, "fast.test", 443, Instant::now() + Duration::from_secs(1)).await.unwrap();
        assert_eq!(addrs, vec!["203.0.113.9:443".parse().unwrap()]);
        assert!(t.elapsed() < Duration::from_millis(100), "{:?}", t.elapsed());
        assert_eq!(d.dns_client_users(b), None, "B's entry must be removed after its lookup");

        // A 的第 9 个在自己的队列里等，deadline 到了才以超时失败；它的登记随之注销
        let t = Instant::now();
        let err = d.resolve(a, "fast.test", 443, Instant::now() + Duration::from_millis(150)).await.unwrap_err();
        assert!(err.to_string().contains("DNS resolve timeout"), "{}", err);
        assert!(t.elapsed() >= Duration::from_millis(140), "{:?}", t.elapsed());
        assert_eq!(d.dns_client_users(a), Some(DNS_PER_CLIENT), "timed-out waiter must deregister");

        // IP 字面量不经过解析限额
        let (_l, port) = local_listener("127.0.0.1".parse().unwrap()).await.unwrap();
        d.dial(a, "127.0.0.1", port).await.expect("IP literal must bypass the DNS cap");

        // 慢解析返回后名额归还：A 再次解析可立即完成，最后表项清空、全局许可归还
        for h in slow {
            let err = h.await.unwrap().unwrap_err();
            assert!(err.to_string().contains("nameserver timeout"), "{}", err);
        }
        let t = Instant::now();
        assert!(d.resolve(a, "fast.test", 443, Instant::now() + Duration::from_secs(1)).await.is_ok());
        assert!(t.elapsed() < Duration::from_millis(100), "{:?}", t.elapsed());
        wait_dns_idle(&d).await;
    }

    #[test]
    fn test_dns_client_key() {
        let k = |s: &str| dns_client_key(s.parse().unwrap());
        assert_eq!(k("1.2.3.4"), k("1.2.3.4"));
        assert_ne!(k("1.2.3.4"), k("1.2.3.5"));
        assert_eq!(k("::ffff:1.2.3.4"), k("1.2.3.4"));
        // 同一 /64 共用名额
        assert_eq!(k("2001:db8:1:2::1"), k("2001:db8:1:2:ffff::9"));
        assert_ne!(k("2001:db8:1:2::1"), k("2001:db8:1:3::1"));
    }

    /// DNS 排队等待全局许可的时间计入拨号总时限
    #[tokio::test]
    async fn test_dns_queue_wait_counts_against_deadline() {
        let d = Dialer::new(Duration::from_millis(300), true, vec![]).unwrap();
        let _all = Arc::clone(&d.dns_limit).acquire_many_owned(DNS_CONCURRENCY as u32).await.unwrap();
        let start = Instant::now();
        let err = d.dial(CLIENT, "dns-queue.invalid", 80).await.unwrap_err();
        assert!(err.to_string().contains("DNS resolve timeout"), "{}", err);
        assert!(start.elapsed() >= Duration::from_millis(290));
        assert!(start.elapsed() < Duration::from_secs(2));
        // 只有等待者的客户端在超时后不留下表项
        assert_eq!(d.dns_client_users(CLIENT), None);
    }

    // ------------------------------------------------------------
    // 目标拦截
    // ------------------------------------------------------------

    #[tokio::test]
    async fn test_dial_refuses_private_literal() {
        let (_l, port) = local_listener("127.0.0.1".parse().unwrap()).await.unwrap();

        let err = strict().dial(CLIENT, "127.0.0.1", port).await.expect_err("loopback must be refused");
        assert!(err.to_string().contains("blocked"), "{}", err);

        assert!(permissive().dial(CLIENT, "127.0.0.1", port).await.is_ok());
    }

    #[tokio::test]
    async fn test_dial_refuses_private_after_dns() {
        // localhost 经 DNS 解析为回环地址，必须按解析结果拦截
        let (_l, port) = local_listener("127.0.0.1".parse().unwrap()).await.unwrap();

        let err = strict().dial(CLIENT, "localhost", port).await.expect_err("localhost must be refused");
        assert!(err.to_string().contains("blocked"), "{}", err);

        permissive().dial(CLIENT, "localhost", port).await.expect("permissive dialer must connect");
    }

    #[tokio::test]
    async fn test_deny_targets() {
        let (_l, port) = local_listener("127.0.0.1".parse().unwrap()).await.unwrap();
        let deny: Vec<IpNet> = vec!["127.0.0.1/32".parse().unwrap()];

        // 即使 allow_private_targets=true，deny_targets 也必须生效
        let d = Dialer::new(Duration::from_secs(2), true, deny.clone()).unwrap();
        let err = d.dial(CLIENT, "127.0.0.1", port).await.expect_err("denied target must be refused");
        assert!(err.to_string().contains("deny_targets"), "{}", err);
        // IPv4 映射形式同样拦截
        let err = d.dial(CLIENT, "::ffff:127.0.0.1", port).await.expect_err("mapped form must be refused");
        assert!(err.to_string().contains("deny_targets"), "{}", err);

        let d = Dialer::new(Duration::from_secs(2), false, deny).unwrap();
        let err = d.dial(CLIENT, "127.0.0.1", port).await.unwrap_err();
        assert!(err.to_string().contains("deny_targets"), "{}", err);

        assert!(permissive().dial(CLIENT, "127.0.0.1", port).await.is_ok());
    }

    // ------------------------------------------------------------
    // 本机地址探测
    // ------------------------------------------------------------

    #[test]
    fn test_choose_probe() {
        let eperm = || Err(io::Error::from(io::ErrorKind::PermissionDenied));
        // bind 探测正常时优先用 bind
        assert_eq!(choose_probe(&Ok(false), &Ok(false)), Some(LocalProbe::Bind));
        assert_eq!(choose_probe(&Ok(false), &eperm()), Some(LocalProbe::Bind));
        // ip_nonlocal_bind：bind 把非本机地址判成本机 → 改用 connect
        assert_eq!(choose_probe(&Ok(true), &Ok(false)), Some(LocalProbe::Connect));
        // bind 受限（如 systemd 限制返回 EPERM）→ 改用 connect，不能静默接受
        assert_eq!(choose_probe(&eperm(), &Ok(false)), Some(LocalProbe::Connect));
        // 两种都给不出确定的“非本机” → 无可用探测
        assert_eq!(choose_probe(&Ok(true), &Ok(true)), None);
        assert_eq!(choose_probe(&Ok(true), &eperm()), None);
        assert_eq!(choose_probe(&eperm(), &eperm()), None);
    }

    #[test]
    fn test_probes_detect_and_answer() {
        // 在当前主机上选出的探测必须把回环判为本机、文档地址判为非本机
        let probes = LocalProbes::detect().unwrap();
        assert!(probes.is_local("127.0.0.1".parse().unwrap()).unwrap());
        assert!(probes.is_local("::ffff:127.0.0.1".parse().unwrap()).unwrap());
        assert!(!probes.is_local("192.0.2.1".parse().unwrap()).unwrap());
        assert!(!probes.is_local("8.8.8.8".parse().unwrap()).unwrap());
    }

    #[test]
    fn test_connect_probe() {
        assert!(connect_probe("127.0.0.1".parse().unwrap()).unwrap());
        assert!(!connect_probe("8.8.8.8".parse().unwrap()).unwrap());
        assert!(!connect_probe("192.0.2.1".parse().unwrap()).unwrap());
        match test_local_ip() {
            Some(ip) => assert!(connect_probe(ip).unwrap(), "{} must be detected as local", ip),
            None => eprintln!("skip: no non-loopback local address"),
        }
    }

    #[test]
    fn test_bind_probe() {
        assert!(bind_probe("127.0.0.1".parse().unwrap()).unwrap());
        match test_local_ip() {
            Some(ip) => assert!(bind_probe(ip).unwrap(), "{} must be detected as local", ip),
            None => eprintln!("skip: no non-loopback local address"),
        }
    }

    /// 拨号到本机自身的非回环地址必须被拒绝（防代理拨回自己），两种探测各测一遍。
    /// 注意：只有当该地址不在拦截地址段内时（如 STREAM_TEST_LOCAL_IP 指定的公网地址）
    /// 才真正覆盖本机探测；普通开发机的 192.168.x 等私有地址会先被地址段规则拒绝
    #[tokio::test]
    async fn test_dial_refuses_own_address() {
        let Some(ip) = test_local_ip() else {
            eprintln!("skip: no non-loopback local address");
            return;
        };
        let Some((_l, port)) = local_listener(ip).await else {
            eprintln!("skip: cannot listen on {}", ip);
            return;
        };
        let covers_probe = !is_blocked_ip(ip);
        if !covers_probe {
            eprintln!("note: {} is in a blocked range; this run covers the range rule, not the local probe", ip);
        }

        for probe in [LocalProbe::Bind, LocalProbe::Connect] {
            let probes = LocalProbes { v4: probe, v6: probe };
            let d = Dialer::with_probes(Duration::from_secs(2), false, vec![], probes);
            let err = d.dial(CLIENT, &ip.to_string(), port).await.expect_err("own address must be refused");
            assert!(err.to_string().contains("blocked"), "{:?}: {}", probe, err);
            if covers_probe {
                assert!(err.to_string().contains("local to this host"), "{:?}: {}", probe, err);
            }
        }

        permissive().dial(CLIENT, &ip.to_string(), port).await.expect("address is reachable when allowed");
    }

    /// 只对截取后的候选（2 个 IPv4 + 2 个 IPv6）做本机探测，而不是全部 9 个解析结果
    #[tokio::test]
    async fn test_local_probe_only_on_selected_candidates() {
        let probes = LocalProbes::detect().unwrap();
        let d = Dialer { lookup: fake_lookup, ..Dialer::with_probes(Duration::from_millis(300), false, vec![], probes) };
        let before = PROBE_CALLS.with(|c| c.get());
        // 文档地址连不上，拨号最终失败；这里只关心探测次数
        let _ = d.dial(CLIENT, "many.test", 443).await;
        assert_eq!(PROBE_CALLS.with(|c| c.get()) - before, 2 * MAX_ATTEMPTS_PER_FAMILY);
    }
}
