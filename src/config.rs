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
    }
}
