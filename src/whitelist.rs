use std::net::IpAddr;

use anyhow::{anyhow, Result};
use ipnet::IpNet;

/// 客户端 IP 白名单
pub struct Whitelist {
    nets: Vec<IpNet>,
}

/// 解析单个条目：CIDR，或单个 IP（视为 /32 或 /128）。白名单与 deny_targets 共用
pub(crate) fn parse_entry(entry: &str) -> Option<IpNet> {
    if entry.contains('/') {
        entry.parse().ok()
    } else {
        entry.parse::<IpAddr>().ok().map(IpNet::from)
    }
}

impl Whitelist {
    /// 从 CIDR 字符串列表创建白名单。
    /// 任一条目无法解析即返回错误（不静默丢弃，避免全部无效时退化为“允许所有”）
    pub fn new(cidrs: &[String]) -> Result<Self> {
        let nets = cidrs
            .iter()
            .map(|cidr| parse_entry(cidr).ok_or_else(|| anyhow!("invalid whitelist entry {:?}", cidr)))
            .collect::<Result<Vec<_>>>()?;

        Ok(Self { nets })
    }

    /// 检查 IP 是否在白名单中
    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        if self.nets.is_empty() {
            return true; // 无白名单 = 全部允许
        }
        self.nets.iter().any(|net| net.contains(&ip))
    }

    /// 白名单是否启用 (有条目)
    pub fn is_enabled(&self) -> bool {
        !self.nets.is_empty()
    }

    /// 条目数量
    pub fn count(&self) -> usize {
        self.nets.len()
    }

    /// 获取所有 CIDR 列表
    pub fn list(&self) -> Vec<String> {
        self.nets.iter().map(|n| n.to_string()).collect()
    }

    /// 添加 CIDR 或单个 IP
    pub fn add(&mut self, cidr: &str) -> bool {
        if let Some(net) = parse_entry(cidr) {
            if !self.nets.contains(&net) {
                self.nets.push(net);
                return true;
            }
        }
        false
    }

    /// 删除 CIDR 或单个 IP
    pub fn remove(&mut self, cidr: &str) -> bool {
        if let Some(net) = parse_entry(cidr) {
            let before = self.nets.len();
            self.nets.retain(|n| n != &net);
            return self.nets.len() < before;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cidr_whitelist() {
        let wl = Whitelist::new(&[
            "1.1.1.0/24".into(),
            "8.8.8.8".into(),
        ]).unwrap();
        assert!(wl.is_allowed("1.1.1.1".parse().unwrap()));
        assert!(wl.is_allowed("1.1.1.254".parse().unwrap()));
        assert!(wl.is_allowed("8.8.8.8".parse().unwrap()));
        assert!(!wl.is_allowed("8.8.8.9".parse().unwrap()));
        assert!(!wl.is_allowed("2.2.2.2".parse().unwrap()));
    }

    #[test]
    fn test_empty_allows_all() {
        let wl = Whitelist::new(&[]).unwrap();
        assert!(wl.is_allowed("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn test_invalid_entry_is_error() {
        // 单个无效条目也必须报错，并指明是哪一条
        let err = match Whitelist::new(&["10.0.0.0/8".into(), "10.0.0.0/33".into()]) {
            Ok(_) => panic!("invalid prefix must be rejected"),
            Err(e) => e,
        };
        assert!(err.to_string().contains("10.0.0.0/33"), "{}", err);

        // 全部无效不能退化为空白名单（= 允许所有）
        assert!(Whitelist::new(&["not-an-ip".into()]).is_err());
        assert!(Whitelist::new(&["".into()]).is_err());
        assert!(Whitelist::new(&["1.2.3.4/".into()]).is_err());
        assert!(Whitelist::new(&["::g".into()]).is_err());
    }

    #[test]
    fn test_ipv6_entries() {
        let wl = Whitelist::new(&["2001:db8::/32".into(), "::1".into()]).unwrap();
        assert!(wl.is_allowed("2001:db8::5".parse().unwrap()));
        assert!(wl.is_allowed("::1".parse().unwrap()));
        assert!(!wl.is_allowed("::2".parse().unwrap()));
        assert_eq!(wl.list(), vec!["2001:db8::/32", "::1/128"]);
    }

    #[test]
    fn test_add_remove() {
        let mut wl = Whitelist::new(&["10.0.0.0/8".into()]).unwrap();
        assert!(wl.is_enabled());
        assert!(wl.is_allowed("10.1.2.3".parse().unwrap()));
        assert!(!wl.is_allowed("192.168.1.1".parse().unwrap()));

        // 添加
        assert!(wl.add("192.168.0.0/16"));
        assert!(wl.is_allowed("192.168.1.1".parse().unwrap()));
        assert!(!wl.add("192.168.0.0/16")); // 重复
        assert!(!wl.add("garbage"));

        // 删除
        assert!(wl.remove("10.0.0.0/8"));
        assert!(!wl.is_allowed("10.1.2.3".parse().unwrap()));

        // 删除最后一个 → 空白名单 → 全部允许
        assert!(wl.remove("192.168.0.0/16"));
        assert!(!wl.is_enabled());
        assert!(wl.is_allowed("10.1.2.3".parse().unwrap())); // 空 = 允许所有
    }

    #[test]
    fn test_add_remove_bare_ip() {
        let mut wl = Whitelist::new(&[]).unwrap();
        // 裸 IP 与配置文件一致，按 /32、/128 处理
        assert!(wl.add("1.2.3.4"));
        assert!(!wl.add("1.2.3.4/32")); // 与裸 IP 等价，视为重复
        assert!(wl.add("2001:db8::1"));
        assert!(wl.is_allowed("1.2.3.4".parse().unwrap()));
        assert!(!wl.is_allowed("1.2.3.5".parse().unwrap()));
        assert!(wl.remove("1.2.3.4"));
        assert!(wl.remove("2001:db8::1/128"));
        assert!(!wl.remove("2001:db8::1"));
        assert_eq!(wl.count(), 0);
    }
}
