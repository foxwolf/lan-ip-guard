use std::fmt;
use std::net::Ipv4Addr;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub fn parse(text: &str) -> Option<Self> {
        let parts: Vec<&str> = text.split(|c| c == ':' || c == '-').collect();
        if parts.len() != 6 {
            return None;
        }
        let mut bytes = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            bytes[i] = u8::from_str_radix(part, 16).ok()?;
        }
        Some(MacAddr(bytes))
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0; 6]
    }

    pub fn is_broadcast(self) -> bool {
        self.0 == [0xff; 6]
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl fmt::Debug for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MacAddr({self})")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ipv4Net {
    pub addr: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Net {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        Self {
            addr,
            prefix: prefix.min(32),
        }
    }

    pub fn mask(self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix)
        }
    }

    pub fn contains(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask()) == (u32::from(self.addr) & self.mask())
    }

    pub fn network(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.addr) & self.mask())
    }

    pub fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network()) | !self.mask())
    }

    pub fn is_network_or_broadcast(self, ip: Ipv4Addr) -> bool {
        if self.prefix >= 31 {
            return false;
        }
        ip == self.network() || ip == self.broadcast()
    }
}

impl fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetInterface {
    pub id: String,
    pub display_name: String,
    pub mac: MacAddr,
    pub ipv4: Vec<Ipv4Net>,
    pub is_up: bool,
    pub is_loopback: bool,
    pub index: u32,
}

impl NetInterface {
    pub fn network_for(&self, ip: Ipv4Addr) -> Option<Ipv4Net> {
        self.ipv4.iter().copied().find(|net| net.contains(ip))
    }

    pub fn owns_ip(&self, ip: Ipv4Addr) -> bool {
        self.ipv4.iter().any(|net| net.addr == ip)
    }

    pub fn summary(&self) -> String {
        let addrs = if self.ipv4.is_empty() {
            "无 IPv4".to_string()
        } else {
            self.ipv4
                .iter()
                .map(|n| n.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        };
        format!("{}  [{}]  {}", self.display_name, self.mac, addrs)
    }
}

pub fn find_iface<'a>(list: &'a [NetInterface], id: &str) -> Option<&'a NetInterface> {
    list.iter().find(|iface| iface.id == id)
}

pub fn list_interfaces() -> Result<Vec<NetInterface>, String> {
    crate::platform::list_interfaces()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parse_and_display() {
        let mac = MacAddr::parse("aa-bb-cc-dd-ee-ff").unwrap();
        assert_eq!(mac.to_string(), "AA:BB:CC:DD:EE:FF");
        assert!(MacAddr::parse("zz:bb:cc:dd:ee:ff").is_none());
    }

    #[test]
    fn subnet_contains_and_broadcast() {
        let net = Ipv4Net::new(Ipv4Addr::new(192, 168, 10, 20), 24);
        assert!(net.contains(Ipv4Addr::new(192, 168, 10, 99)));
        assert!(!net.contains(Ipv4Addr::new(192, 168, 11, 20)));
        assert_eq!(net.network(), Ipv4Addr::new(192, 168, 10, 0));
        assert_eq!(net.broadcast(), Ipv4Addr::new(192, 168, 10, 255));
        assert!(net.is_network_or_broadcast(Ipv4Addr::new(192, 168, 10, 0)));
    }
}
