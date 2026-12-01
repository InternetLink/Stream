use std::fs;
use std::path::Path;

use anyhow::Result;
use serde::Deserialize;

/// 主配置 — 兼容原版 stream.json 格式
#[derive(Debug, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub api: ApiConfig,

    #[serde(default)]
    pub tcp: TcpConfig,

    #[serde(default)]
    pub whitelist: Vec<String>,

    #[serde(default)]
    pub log: LogConfig,

    #[serde(default)]
    pub timeouts: TimeoutConfig,

    #[serde(default)]
    pub limits: LimitsConfig,

    /// 是否允许连接内网/回环/链路本地等私有目标地址（默认禁止，防 SSRF）
    #[serde(default)]
    pub allow_private_targets: bool,

    /// 始终禁止连接的目标（CIDR 或单个 IP），不受 allow_private_targets 影响。
    /// 用于 1:1 NAT 后的本机公网 IP 等无法通过本机探测识别的地址
    #[serde(default)]
    pub deny_targets: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct ApiConfig {
    #[serde(default)]
    pub enabled: bool,

    #[serde(default = "default_api_listen")]
    pub listen: String,

    #[serde(default)]
    pub secret: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct TcpConfig {
    #[serde(default)]
    pub http: Vec<String>,

    #[serde(default)]
    pub tls: Vec<String>,
}

#[derive(Debug, Deserialize, Default)]
pub struct LogConfig {
    #[serde(default = "default_log_level")]
    pub level: String,

    #[serde(default)]
    pub filename: String,
}

#[derive(Debug, Deserialize)]
pub struct TimeoutConfig {
    #[serde(default = "default_connect_timeout")]
    pub connect: u64,

    #[serde(default = "default_idle_timeout")]
    pub idle: u64,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect: default_connect_timeout(),
            idle: default_idle_timeout(),
        }
    }
}

#[derive(Debug, Deserialize, Default)]
pub struct LimitsConfig {
    /// 最大并发连接数，0 = 自动（Linux 下按 RLIMIT_NOFILE / 8，其他平台 4096）
    #[serde(default)]
    pub max_connections: u64,
}

fn default_api_listen() -> String { ":8888".into() }
fn default_log_level() -> String { "info".into() }
fn default_connect_timeout() -> u64 { 30 }
fn default_idle_timeout() -> u64 { 300 }

/// 将 `:port` 转为 `0.0.0.0:port`
pub fn normalize_addr(addr: &str) -> String {
    if addr.starts_with(':') {
        format!("0.0.0.0{}", addr)
    } else {
        addr.to_string()
    }
}

impl Config {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let data = fs::read_to_string(path)?;
        let config: Config = serde_json::from_str(&data)?;
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deserialize() {
        let json = r#"{
            "api": { "listen": ":8888", "secret": ["test123"] },
            "tcp": { "http": [":80"], "tls": [":443"] },
            "whitelist": ["0.0.0.0/0"],
            "timeouts": { "connect": 15, "idle": 120 }
        }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.api.secret[0], "test123");
        assert_eq!(cfg.tcp.tls[0], ":443");
        assert_eq!(cfg.timeouts.connect, 15);
    }

    #[test]
    fn test_defaults() {
        let json = "{}";
        let cfg: Config = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.timeouts.connect, 30);
        assert_eq!(cfg.timeouts.idle, 300);
        assert_eq!(cfg.limits.max_connections, 0);
        assert!(!cfg.allow_private_targets);
        assert!(cfg.deny_targets.is_empty());
    }

    #[test]
    fn test_new_fields() {
        let json = r#"{ "limits": { "max_connections": 500 }, "allow_private_targets": true,
                        "deny_targets": ["203.0.113.7", "198.51.100.0/24"] }"#;
        let cfg: Config = serde_json::from_str(json).unwrap();
        assert_eq!(cfg.limits.max_connections, 500);
        assert!(cfg.allow_private_targets);
        assert_eq!(cfg.deny_targets, vec!["203.0.113.7", "198.51.100.0/24"]);
    }
}
