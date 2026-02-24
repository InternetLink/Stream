use std::net::IpAddr;

use ipnet::IpNet;

/// 客户端 IP 白名单
pub struct Whitelist {
    nets: Vec<IpNet>,
}

impl Whitelist {
    /// 从 CIDR 字符串列表创建白名单
    pub fn new(cidrs: &[String]) -> Self {
        let nets: Vec<IpNet> = cidrs
            .iter()
            .filter_map(|cidr| {
                if cidr.contains('/') {
                    cidr.parse().ok()
                } else {
                    // 单个 IP → /32 or /128
                    let ip: IpAddr = cidr.parse().ok()?;
                    match ip {
                        IpAddr::V4(_) => format!("{}/32", cidr).parse().ok(),
                        IpAddr::V6(_) => format!("{}/128", cidr).parse().ok(),
                    }
                }
            })
            .collect();

        Self { nets }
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

    /// 添加 CIDR
    pub fn add(&mut self, cidr: &str) -> bool {
        if let Ok(net) = cidr.parse::<IpNet>() {
            if !self.nets.contains(&net) {
                self.nets.push(net);
                return true;
            }
        }
        false
    }

    /// 删除 CIDR
    pub fn remove(&mut self, cidr: &str) -> bool {
        if let Ok(net) = cidr.parse::<IpNet>() {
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
        ]);
        assert!(wl.is_allowed("1.1.1.1".parse().unwrap()));
        assert!(wl.is_allowed("1.1.1.254".parse().unwrap()));
        assert!(wl.is_allowed("8.8.8.8".parse().unwrap()));
        assert!(!wl.is_allowed("8.8.8.9".parse().unwrap()));
        assert!(!wl.is_allowed("2.2.2.2".parse().unwrap()));
    }

    #[test]
    fn test_empty_allows_all() {
        let wl = Whitelist::new(&[]);
        assert!(wl.is_allowed("1.2.3.4".parse().unwrap()));
    }

    #[test]
    fn test_add_remove() {
        let mut wl = Whitelist::new(&["10.0.0.0/8".into()]);
        assert!(wl.is_enabled());
        assert!(wl.is_allowed("10.1.2.3".parse().unwrap()));
        assert!(!wl.is_allowed("192.168.1.1".parse().unwrap()));

        // 添加
        assert!(wl.add("192.168.0.0/16"));
        assert!(wl.is_allowed("192.168.1.1".parse().unwrap()));

        // 删除
        assert!(wl.remove("10.0.0.0/8"));
        assert!(!wl.is_allowed("10.1.2.3".parse().unwrap()));

        // 删除最后一个 → 空白名单 → 全部允许
        assert!(wl.remove("192.168.0.0/16"));
        assert!(!wl.is_enabled());
        assert!(wl.is_allowed("10.1.2.3".parse().unwrap())); // 空 = 允许所有
    }
}
