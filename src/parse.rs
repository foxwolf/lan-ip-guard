use std::fmt;
use std::net::Ipv4Addr;

use crate::iface::{Ipv4Net, NetInterface};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    Invalid(String),
    NotUnicast(Ipv4Addr),
    NotOnLink { ip: Ipv4Addr, iface: String },
    NetworkOrBroadcast { ip: Ipv4Addr, net: Ipv4Net },
    Duplicate(Ipv4Addr),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => write!(f, "地址为空"),
            ParseError::Invalid(s) => write!(f, "不是合法的 IPv4 地址：{s}"),
            ParseError::NotUnicast(ip) => {
                write!(f, "{ip} 不是可保留的单播地址（不能是回环、组播、广播或 0.0.0.0）")
            }
            ParseError::NotOnLink { ip, iface } => {
                write!(f, "{ip} 不在网卡 {iface} 的直连网段内")
            }
            ParseError::NetworkOrBroadcast { ip, net } => {
                write!(f, "{ip} 是网段 {net} 的网络地址或广播地址，不能保留")
            }
            ParseError::Duplicate(ip) => write!(f, "地址 {ip} 重复"),
        }
    }
}

impl std::error::Error for ParseError {}

/// 解析单个 IPv4 文本。允许首尾空白。
pub fn parse_ipv4_token(text: &str) -> Result<Ipv4Addr, ParseError> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(ParseError::Empty);
    }
    trimmed
        .parse::<Ipv4Addr>()
        .map_err(|_| ParseError::Invalid(trimmed.to_string()))
}

/// 从一段文本中解析多个 IPv4。分隔符可以是逗号、分号、空白或换行。
pub fn parse_ipv4_list(text: &str) -> Result<Vec<Ipv4Addr>, ParseError> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        if raw.is_empty() {
            continue;
        }
        let ip = parse_ipv4_token(raw)?;
        if out.contains(&ip) {
            return Err(ParseError::Duplicate(ip));
        }
        out.push(ip);
    }
    if out.is_empty() {
        return Err(ParseError::Empty);
    }
    Ok(out)
}

pub fn is_reservable_unicast(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.octets()[0] == 0
        || ip.octets()[0] >= 224)
}

/// 检查地址是否可以在指定网卡上保留。
pub fn validate_reservation_ip(ip: Ipv4Addr, iface: &NetInterface) -> Result<Ipv4Net, ParseError> {
    if !is_reservable_unicast(ip) {
        return Err(ParseError::NotUnicast(ip));
    }
    let Some(net) = iface.network_for(ip) else {
        return Err(ParseError::NotOnLink {
            ip,
            iface: iface.display_name.clone(),
        });
    };
    if net.is_network_or_broadcast(ip) {
        return Err(ParseError::NetworkOrBroadcast { ip, net });
    }
    Ok(net)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iface::MacAddr;

    fn sample_iface() -> NetInterface {
        NetInterface {
            id: "eth-test".into(),
            display_name: "测试网卡".into(),
            mac: MacAddr::parse("aa:bb:cc:dd:ee:ff").unwrap(),
            ipv4: vec![Ipv4Net::new(Ipv4Addr::new(192, 168, 1, 10), 24)],
            is_up: true,
            is_loopback: false,
            index: 1,
        }
    }

    #[test]
    fn parse_single_ok() {
        assert_eq!(
            parse_ipv4_token("  192.168.1.50  ").unwrap(),
            Ipv4Addr::new(192, 168, 1, 50)
        );
    }

    #[test]
    fn parse_rejects_ipv6_and_garbage() {
        assert!(matches!(
            parse_ipv4_token("192.168.1.50/24"),
            Err(ParseError::Invalid(_))
        ));
        assert!(matches!(
            parse_ipv4_token("::1"),
            Err(ParseError::Invalid(_))
        ));
        assert!(matches!(parse_ipv4_token(""), Err(ParseError::Empty)));
        assert!(matches!(
            parse_ipv4_token("192.168.1.256"),
            Err(ParseError::Invalid(_))
        ));
    }

    #[test]
    fn parse_list_splits_and_detects_duplicate() {
        let list = parse_ipv4_list("192.168.1.50, 192.168.1.51\n192.168.1.52").unwrap();
        assert_eq!(
            list,
            vec![
                Ipv4Addr::new(192, 168, 1, 50),
                Ipv4Addr::new(192, 168, 1, 51),
                Ipv4Addr::new(192, 168, 1, 52)
            ]
        );
        assert_eq!(
            parse_ipv4_list("10.0.0.1 10.0.0.1").unwrap_err(),
            ParseError::Duplicate(Ipv4Addr::new(10, 0, 0, 1))
        );
    }

    #[test]
    fn rejects_non_unicast() {
        let iface = sample_iface();
        for ip in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::BROADCAST,
        ] {
            assert!(matches!(
                validate_reservation_ip(ip, &iface),
                Err(ParseError::NotUnicast(_))
            ));
        }
    }

    #[test]
    fn rejects_off_link_and_network_broadcast() {
        let iface = sample_iface();
        assert!(matches!(
            validate_reservation_ip(Ipv4Addr::new(10, 0, 0, 8), &iface),
            Err(ParseError::NotOnLink { .. })
        ));
        assert!(matches!(
            validate_reservation_ip(Ipv4Addr::new(192, 168, 1, 0), &iface),
            Err(ParseError::NetworkOrBroadcast { .. })
        ));
        assert!(matches!(
            validate_reservation_ip(Ipv4Addr::new(192, 168, 1, 255), &iface),
            Err(ParseError::NetworkOrBroadcast { .. })
        ));
        let net = validate_reservation_ip(Ipv4Addr::new(192, 168, 1, 50), &iface).unwrap();
        assert_eq!(net.prefix, 24);
    }
}
