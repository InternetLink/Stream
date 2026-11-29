pub mod tls;
pub mod http;

use std::io;
use std::time::Duration;

/// accept 失败后退避。EMFILE 等资源错误时待接受的连接仍留在 backlog，
/// 不等待就重试会立即再次失败，导致 CPU 空转并刷屏日志
pub async fn accept_backoff(e: &io::Error) {
    if !matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
    ) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
