//! 以太网、ARP 与 ICMP 的二层解析和应答构造。
//!
//! 这里只处理帧字节，不访问网卡，便于单元测试。

use std::net::Ipv4Addr;

use crate::iface::MacAddr;

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ARP_REQUEST: u16 = 1;
pub const ARP_REPLY: u16 = 2;
pub const ICMP_ECHO_REPLY: u8 = 0;
pub const ICMP_ECHO_REQUEST: u8 = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetHeader {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    pub opcode: u16,
    pub sender_mac: MacAddr,
    pub sender_ip: Ipv4Addr,
    pub target_mac: MacAddr,
    pub target_ip: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpEchoRequest {
    pub eth_src: MacAddr,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub identifier: u16,
    pub sequence: u16,
    pub payload: Vec<u8>,
    pub ttl: u8,
}

pub fn parse_ethernet(frame: &[u8]) -> Option<(EthernetHeader, &[u8])> {
    if frame.len() < 14 {
        return None;
    }
    let mut dst = [0u8; 6];
    let mut src = [0u8; 6];
    dst.copy_from_slice(&frame[0..6]);
    src.copy_from_slice(&frame[6..12]);
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    Some((
        EthernetHeader {
            dst: MacAddr(dst),
            src: MacAddr(src),
            ethertype,
        },
        &frame[14..],
    ))
}

pub fn parse_arp(frame: &[u8]) -> Option<(EthernetHeader, ArpPacket)> {
    let (eth, payload) = parse_ethernet(frame)?;
    if eth.ethertype != ETHERTYPE_ARP || payload.len() < 28 {
        return None;
    }
    let htype = u16::from_be_bytes([payload[0], payload[1]]);
    let ptype = u16::from_be_bytes([payload[2], payload[3]]);
    if htype != 1 || ptype != ETHERTYPE_IPV4 || payload[4] != 6 || payload[5] != 4 {
        return None;
    }
    let opcode = u16::from_be_bytes([payload[6], payload[7]]);
    let mut sender_mac = [0u8; 6];
    let mut target_mac = [0u8; 6];
    sender_mac.copy_from_slice(&payload[8..14]);
    target_mac.copy_from_slice(&payload[18..24]);
    Some((
        eth,
        ArpPacket {
            opcode,
            sender_mac: MacAddr(sender_mac),
            sender_ip: ipv4_at(payload, 14),
            target_mac: MacAddr(target_mac),
            target_ip: ipv4_at(payload, 24),
        },
    ))
}

/// 构造针对 ARP 请求的应答帧。
pub fn build_arp_reply(
    virtual_mac: MacAddr,
    reserved_ip: Ipv4Addr,
    requester_mac: MacAddr,
    requester_ip: Ipv4Addr,
) -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[0..6].copy_from_slice(&requester_mac.0);
    frame[6..12].copy_from_slice(&virtual_mac.0);
    frame[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&ARP_REPLY.to_be_bytes());
    frame[22..28].copy_from_slice(&virtual_mac.0);
    frame[28..32].copy_from_slice(&reserved_ip.octets());
    frame[32..38].copy_from_slice(&requester_mac.0);
    frame[38..42].copy_from_slice(&requester_ip.octets());
    frame
}

/// 发送无偿 ARP 通告，让交换机和邻居尽快学到虚拟 MAC。
pub fn build_arp_announcement(virtual_mac: MacAddr, reserved_ip: Ipv4Addr) -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[0..6].copy_from_slice(&[0xff; 6]);
    frame[6..12].copy_from_slice(&virtual_mac.0);
    frame[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&ARP_REPLY.to_be_bytes());
    frame[22..28].copy_from_slice(&virtual_mac.0);
    frame[28..32].copy_from_slice(&reserved_ip.octets());
    frame[38..42].copy_from_slice(&reserved_ip.octets());
    frame
}

pub fn parse_icmp_echo_request(frame: &[u8]) -> Option<IcmpEchoRequest> {
    let (eth, payload) = parse_ethernet(frame)?;
    if eth.ethertype != ETHERTYPE_IPV4 || payload.len() < 20 {
        return None;
    }
    let version = payload[0] >> 4;
    let ihl = (payload[0] & 0x0f) as usize * 4;
    if version != 4 || ihl < 20 || payload.len() < ihl + 8 {
        return None;
    }
    let total_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
    if total_len < ihl + 8 || payload.len() < total_len {
        return None;
    }
    let flags_frag = u16::from_be_bytes([payload[6], payload[7]]);
    if flags_frag & 0x1fff != 0 {
        return None;
    }
    if payload[9] != 1 {
        return None;
    }
    if checksum(&payload[..ihl]) != 0 {
        return None;
    }
    let icmp = &payload[ihl..total_len];
    if icmp.len() < 8 || icmp[0] != ICMP_ECHO_REQUEST || icmp[1] != 0 {
        return None;
    }
    if checksum(icmp) != 0 {
        return None;
    }
    Some(IcmpEchoRequest {
        eth_src: eth.src,
        src_ip: ipv4_at(payload, 12),
        dst_ip: ipv4_at(payload, 16),
        identifier: u16::from_be_bytes([icmp[4], icmp[5]]),
        sequence: u16::from_be_bytes([icmp[6], icmp[7]]),
        payload: icmp[8..].to_vec(),
        ttl: payload[8],
    })
}

/// 按请求构造 ICMP Echo Reply，支持任意载荷长度。
pub fn build_icmp_echo_reply(virtual_mac: MacAddr, request: &IcmpEchoRequest) -> Vec<u8> {
    let icmp_len = 8 + request.payload.len();
    let ip_len = 20 + icmp_len;
    let mut frame = vec![0u8; 14 + ip_len];
    frame[0..6].copy_from_slice(&request.eth_src.0);
    frame[6..12].copy_from_slice(&virtual_mac.0);
    frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    let ip = &mut frame[14..];
    ip[0] = 0x45;
    ip[1] = 0;
    ip[2..4].copy_from_slice(&(ip_len as u16).to_be_bytes());
    ip[4..6].copy_from_slice(&0u16.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    ip[8] = request.ttl.max(64);
    ip[9] = 1;
    ip[12..16].copy_from_slice(&request.dst_ip.octets());
    ip[16..20].copy_from_slice(&request.src_ip.octets());
    let ip_sum = checksum(&ip[..20]);
    ip[10..12].copy_from_slice(&ip_sum.to_be_bytes());

    let icmp = &mut ip[20..];
    icmp[0] = ICMP_ECHO_REPLY;
    icmp[1] = 0;
    icmp[4..6].copy_from_slice(&request.identifier.to_be_bytes());
    icmp[6..8].copy_from_slice(&request.sequence.to_be_bytes());
    icmp[8..].copy_from_slice(&request.payload);
    let icmp_sum = checksum(icmp);
    icmp[2..4].copy_from_slice(&icmp_sum.to_be_bytes());
    frame
}

/// 若帧是针对保留 IP 的外部 ARP 应答或通告，且源 MAC 既不是虚拟 MAC 也不是本机 MAC，返回对方 MAC。
pub fn detect_arp_conflict(
    frame: &[u8],
    reserved_ip: Ipv4Addr,
    virtual_mac: MacAddr,
    local_mac: MacAddr,
) -> Option<MacAddr> {
    let (eth, arp) = parse_arp(frame)?;
    let announces = arp.sender_ip == reserved_ip
        && (arp.opcode == ARP_REPLY
            || (arp.opcode == ARP_REQUEST && arp.target_ip == reserved_ip));
    if !announces {
        return None;
    }
    let source = if !arp.sender_mac.is_zero() {
        arp.sender_mac
    } else {
        eth.src
    };
    if source == virtual_mac || source == local_mac || eth.src == virtual_mac || eth.src == local_mac
    {
        return None;
    }
    Some(source)
}

pub fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += (last as u32) << 8;
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_at(buf: &[u8], offset: usize) -> Ipv4Addr {
    Ipv4Addr::new(buf[offset], buf[offset + 1], buf[offset + 2], buf[offset + 3])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(text: &str) -> MacAddr {
        MacAddr::parse(text).unwrap()
    }

    fn sample_echo_request(payload: &[u8]) -> Vec<u8> {
        let requester = IcmpEchoRequest {
            eth_src: mac("00:11:22:33:44:55"),
            src_ip: Ipv4Addr::new(192, 168, 1, 10),
            dst_ip: Ipv4Addr::new(192, 168, 1, 50),
            identifier: 0x1234,
            sequence: 7,
            payload: payload.to_vec(),
            ttl: 64,
        };
        // 先借用应答构造器生成合法 ICMP，再改回 Request 类型并重算校验和。
        let mut frame = build_icmp_echo_reply(mac("00:11:22:33:44:55"), &requester);
        frame[0..6].copy_from_slice(&mac("02:aa:bb:cc:dd:ee").0);
        frame[6..12].copy_from_slice(&mac("00:11:22:33:44:55").0);
        // 应答里的源/目的 IP 与请求相反，改回请求方向。IP 校验和对调后仍然成立。
        let mut src_ip = [0u8; 4];
        src_ip.copy_from_slice(&frame[26..30]);
        frame.copy_within(30..34, 26);
        frame[30..34].copy_from_slice(&src_ip);
        let icmp_off = 14 + 20;
        frame[icmp_off] = ICMP_ECHO_REQUEST;
        frame[icmp_off + 2] = 0;
        frame[icmp_off + 3] = 0;
        let sum = checksum(&frame[icmp_off..]);
        frame[icmp_off + 2..icmp_off + 4].copy_from_slice(&sum.to_be_bytes());
        frame
    }

    #[test]
    fn arp_reply_layout_and_parse() {
        let reply = build_arp_reply(
            mac("02:aa:bb:cc:dd:ee"),
            Ipv4Addr::new(192, 168, 1, 50),
            mac("00:11:22:33:44:55"),
            Ipv4Addr::new(192, 168, 1, 10),
        );
        let (eth, arp) = parse_arp(&reply).unwrap();
        assert_eq!(eth.ethertype, ETHERTYPE_ARP);
        assert_eq!(eth.src, mac("02:aa:bb:cc:dd:ee"));
        assert_eq!(arp.opcode, ARP_REPLY);
        assert_eq!(arp.sender_ip, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(arp.target_ip, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(arp.sender_mac, mac("02:aa:bb:cc:dd:ee"));
    }

    #[test]
    fn icmp_echo_reply_checksums_and_payload() {
        for payload in [&b""[..], &b"abc"[..], &[0x5au8; 33][..], &[0x11u8; 64][..]] {
            let request_frame = sample_echo_request(payload);
            let request = parse_icmp_echo_request(&request_frame).unwrap();
            assert_eq!(request.payload, payload);
            let reply = build_icmp_echo_reply(mac("02:aa:bb:cc:dd:ee"), &request);
            assert_eq!(&reply[0..6], &mac("00:11:22:33:44:55").0);
            assert_eq!(&reply[6..12], &mac("02:aa:bb:cc:dd:ee").0);
            assert_eq!(checksum(&reply[14..34]), 0);
            assert_eq!(checksum(&reply[34..]), 0);
            assert_eq!(reply[34], ICMP_ECHO_REPLY);
            assert_eq!(&reply[42..], payload);
            assert_eq!(&reply[26..30], &[192, 168, 1, 50]);
            assert_eq!(&reply[30..34], &[192, 168, 1, 10]);
        }
    }

    #[test]
    fn conflict_detects_foreign_arp_reply_and_announcement() {
        let reserved = Ipv4Addr::new(192, 168, 1, 50);
        let virtual_mac = mac("02:aa:bb:cc:dd:ee");
        let local = mac("00:11:22:33:44:01");
        let other = mac("08:00:00:00:00:99");

        let mut reply = build_arp_reply(
            other,
            reserved,
            mac("00:11:22:33:44:55"),
            Ipv4Addr::new(192, 168, 1, 10),
        );
        assert_eq!(
            detect_arp_conflict(&reply, reserved, virtual_mac, local),
            Some(other)
        );

        reply[6..12].copy_from_slice(&virtual_mac.0);
        reply[22..28].copy_from_slice(&virtual_mac.0);
        assert_eq!(detect_arp_conflict(&reply, reserved, virtual_mac, local), None);

        let mut announce = build_arp_announcement(other, reserved);
        assert_eq!(
            detect_arp_conflict(&announce, reserved, virtual_mac, local),
            Some(other)
        );
        announce[6..12].copy_from_slice(&local.0);
        announce[22..28].copy_from_slice(&local.0);
        assert_eq!(
            detect_arp_conflict(&announce, reserved, virtual_mac, local),
            None
        );
    }
}
