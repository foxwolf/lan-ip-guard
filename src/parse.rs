use std::fmt;
use std::net::Ipv4Addr;

use crate::iface::{Ipv4Net, NetInterface};

/// 一次批量添加允许展开的最大地址数。超过后拒绝整批，避免误加成千上万个地址。
pub const MAX_BATCH_ADDRESSES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    Invalid(String),
    NotUnicast(Ipv4Addr),
    NotOnLink { ip: Ipv4Addr, iface: String },
    NetworkOrBroadcast { ip: Ipv4Addr, net: Ipv4Net },
    Duplicate(Ipv4Addr),
    InvalidRange(String),
    ReversedRange { start: Ipv4Addr, end: Ipv4Addr },
    RangeTooLarge { count: u64, limit: usize },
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
            ParseError::InvalidRange(s) => write!(f, "不是合法的地址段：{s}"),
            ParseError::ReversedRange { start, end } => {
                write!(f, "地址段 {start}-{end} 的结束地址小于起始地址")
            }
            ParseError::RangeTooLarge { count, limit } => write!(
                f,
                "地址段展开后有 {count} 个地址，超过一次最多 {limit} 个的限制。请缩小范围后再添加，避免一次加入过多地址。"
            ),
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
/// 不展开地址段，输入中的重复地址视为错误。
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

/// 解析可批量添加的文本：单个地址、地址段，以及用逗号、分号、空白或换行隔开的多段。
/// 地址段支持 `192.168.1.50-80` 与 `192.168.1.50-192.168.1.80`。
pub fn expand_ipv4_batch(text: &str) -> Result<Vec<Ipv4Addr>, ParseError> {
    expand_ipv4_batch_with_limit(text, MAX_BATCH_ADDRESSES)
}

pub fn expand_ipv4_batch_with_limit(text: &str, limit: usize) -> Result<Vec<Ipv4Addr>, ParseError> {
    let normalized = normalize_batch_text(text);
    let mut out = Vec::new();
    for raw in normalized.split(|c: char| c == ',' || c == ';' || c.is_whitespace()) {
        if raw.is_empty() {
            continue;
        }
        let expanded = expand_token(raw)?;
        let next_count = out.len() as u64 + expanded.len() as u64;
        if next_count > limit as u64 {
            return Err(ParseError::RangeTooLarge {
                count: next_count,
                limit,
            });
        }
        for ip in expanded {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
    }
    if out.is_empty() {
        return Err(ParseError::Empty);
    }
    if out.len() > limit {
        return Err(ParseError::RangeTooLarge {
            count: out.len() as u64,
            limit,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchAddPlan {
    pub accepted: Vec<Ipv4Addr>,
    pub skipped_existing: Vec<Ipv4Addr>,
    pub rejected: Vec<(Ipv4Addr, String)>,
}

/// 展开地址段后，按原有规则校验：必须属于所选网卡直连网段的单播地址，
/// 且不能是网络地址或广播地址。已在列表中的地址跳过。
pub fn plan_batch_add(
    text: &str,
    iface: &NetInterface,
    existing: &[String],
) -> Result<BatchAddPlan, ParseError> {
    let expanded = expand_ipv4_batch(text)?;
    let mut plan = BatchAddPlan {
        accepted: Vec::new(),
        skipped_existing: Vec::new(),
        rejected: Vec::new(),
    };
    for ip in expanded {
        let ip_text = ip.to_string();
        if existing.iter().any(|item| item == &ip_text) {
            plan.skipped_existing.push(ip);
            continue;
        }
        match validate_reservation_ip(ip, iface) {
            Ok(_) => plan.accepted.push(ip),
            Err(err) => plan.rejected.push((ip, err.to_string())),
        }
    }
    Ok(plan)
}

fn normalize_batch_text(text: &str) -> String {
    let mut replaced = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '，' | '、' => replaced.push(','),
            '；' => replaced.push(';'),
            '～' | '~' | '—' | '－' | '–' => replaced.push('-'),
            _ => replaced.push(ch),
        }
    }
    let mut collapsed = String::with_capacity(replaced.len());
    let chars: Vec<char> = replaced.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '-' {
            while collapsed.ends_with(' ') || collapsed.ends_with('\t') {
                collapsed.pop();
            }
            collapsed.push('-');
            i += 1;
            while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                i += 1;
            }
            continue;
        }
        collapsed.push(chars[i]);
        i += 1;
    }
    collapsed
}

fn expand_token(token: &str) -> Result<Vec<Ipv4Addr>, ParseError> {
    if let Some((left, right)) = token.split_once('-') {
        if left.is_empty() || right.is_empty() || right.contains('-') {
            return Err(ParseError::InvalidRange(token.to_string()));
        }
        let start = parse_ipv4_token(left)?;
        let end = parse_range_end(start, right)?;
        return expand_range(start, end);
    }
    Ok(vec![parse_ipv4_token(token)?])
}

fn parse_range_end(start: Ipv4Addr, end_text: &str) -> Result<Ipv4Addr, ParseError> {
    if end_text.contains('.') {
        return parse_ipv4_token(end_text);
    }
    let last: u8 = end_text
        .parse()
        .map_err(|_| ParseError::InvalidRange(format!("{start}-{end_text}")))?;
    let mut octets = start.octets();
    octets[3] = last;
    Ok(Ipv4Addr::from(octets))
}

fn expand_range(start: Ipv4Addr, end: Ipv4Addr) -> Result<Vec<Ipv4Addr>, ParseError> {
    let start_n = u32::from(start);
    let end_n = u32::from(end);
    if end_n < start_n {
        return Err(ParseError::ReversedRange { start, end });
    }
    let count = end_n as u64 - start_n as u64 + 1;
    if count > MAX_BATCH_ADDRESSES as u64 {
        return Err(ParseError::RangeTooLarge {
            count,
            limit: MAX_BATCH_ADDRESSES,
        });
    }
    let mut out = Vec::with_capacity(count as usize);
    for value in start_n..=end_n {
        out.push(Ipv4Addr::from(value));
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

    #[test]
    fn expand_last_octet_range() {
        let list = expand_ipv4_batch("192.168.1.50-52").unwrap();
        assert_eq!(
            list,
            vec![
                Ipv4Addr::new(192, 168, 1, 50),
                Ipv4Addr::new(192, 168, 1, 51),
                Ipv4Addr::new(192, 168, 1, 52)
            ]
        );
    }

    #[test]
    fn expand_full_address_range_and_mixed_paste() {
        let list = expand_ipv4_batch(
            "192.168.1.50-192.168.1.51\n192.168.1.60，192.168.1.70-192.168.1.71",
        )
        .unwrap();
        assert_eq!(
            list,
            vec![
                Ipv4Addr::new(192, 168, 1, 50),
                Ipv4Addr::new(192, 168, 1, 51),
                Ipv4Addr::new(192, 168, 1, 60),
                Ipv4Addr::new(192, 168, 1, 70),
                Ipv4Addr::new(192, 168, 1, 71)
            ]
        );
    }

    #[test]
    fn expand_allows_spaces_around_dash() {
        let list = expand_ipv4_batch("192.168.1.50 - 51").unwrap();
        assert_eq!(
            list,
            vec![Ipv4Addr::new(192, 168, 1, 50), Ipv4Addr::new(192, 168, 1, 51)]
        );
    }

    #[test]
    fn expand_rejects_reversed_and_huge_range() {
        assert!(matches!(
            expand_ipv4_batch("192.168.1.80-50"),
            Err(ParseError::ReversedRange { .. })
        ));
        let err = expand_ipv4_batch("10.0.0.1-10.0.2.1").unwrap_err();
        assert!(matches!(err, ParseError::RangeTooLarge { .. }));
        assert!(err.to_string().contains("超过一次最多"));
    }

    #[test]
    fn plan_batch_skips_existing_and_rejects_invalid() {
        let iface = sample_iface();
        let existing = vec!["192.168.1.50".to_string()];
        let plan = plan_batch_add("192.168.1.50-52, 192.168.1.0, 10.0.0.8", &iface, &existing)
            .unwrap();
        assert_eq!(
            plan.accepted,
            vec![Ipv4Addr::new(192, 168, 1, 51), Ipv4Addr::new(192, 168, 1, 52)]
        );
        assert_eq!(plan.skipped_existing, vec![Ipv4Addr::new(192, 168, 1, 50)]);
        assert_eq!(plan.rejected.len(), 2);
        assert!(plan.rejected.iter().any(|(ip, _)| *ip == Ipv4Addr::new(192, 168, 1, 0)));
        assert!(plan.rejected.iter().any(|(ip, _)| *ip == Ipv4Addr::new(10, 0, 0, 8)));
    }
}
