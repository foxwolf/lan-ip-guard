use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::conflict::ProbeObservation;
use crate::iface::{Ipv4Net, NetInterface};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as sys;

#[cfg(unix)]
mod linux;
#[cfg(unix)]
use linux as sys;

#[cfg(unix)]
mod l2_linux;
#[cfg(windows)]
mod l2_windows;
pub mod l2_io;

#[cfg(not(any(windows, unix)))]
compile_error!("lan-ip-guard 目前支持 Windows 与 Linux");

pub fn is_elevated() -> bool {
    sys::is_elevated()
}

pub fn privilege_hint() -> &'static str {
    sys::privilege_hint()
}

pub fn list_interfaces() -> Result<Vec<NetInterface>, String> {
    sys::list_interfaces()
}

pub fn stop_requested(stop: Option<&AtomicBool>) -> bool {
    stop.map(|flag| flag.load(Ordering::SeqCst)).unwrap_or(false)
}

/// 可中断等待。返回 true 表示等待期间收到停止请求。
pub fn sleep_interruptible(stop: Option<&AtomicBool>, total: Duration) -> bool {
    let deadline = Instant::now() + total;
    while Instant::now() < deadline {
        if stop_requested(stop) {
            return true;
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        thread::sleep(remain.min(Duration::from_millis(40)));
    }
    stop_requested(stop)
}

pub fn probe(iface: &NetInterface, ip: Ipv4Addr) -> Result<ProbeObservation, String> {
    probe_with_stop(iface, ip, None)
}

pub fn probe_with_stop(
    iface: &NetInterface,
    ip: Ipv4Addr,
    stop: Option<&AtomicBool>,
) -> Result<ProbeObservation, String> {
    if stop_requested(stop) {
        return Err("已停止".into());
    }
    let observation = sys::probe_with_stop(iface, ip, stop)?;
    // 本机已持有该地址时，部分系统对自己地址的 ARP 探测可能无应答，但 ping 会成功。
    // 这时不能把 PingOnly 误判成“被其他设备占用”。若 ARP 明确指向其他 MAC，仍视为冲突。
    if iface.owns_ip(ip) {
        return Ok(match observation {
            ProbeObservation::ArpReply { mac } if mac != iface.mac => {
                ProbeObservation::ArpReply { mac }
            }
            _ => ProbeObservation::ArpReply { mac: iface.mac },
        });
    }
    Ok(observation)
}

pub fn add_secondary_ipv4(iface: &NetInterface, ip: Ipv4Addr, net: Ipv4Net) -> Result<(), String> {
    add_secondary_ipv4_with_stop(iface, ip, net, None)
}

pub fn add_secondary_ipv4_with_stop(
    iface: &NetInterface,
    ip: Ipv4Addr,
    net: Ipv4Net,
    stop: Option<&AtomicBool>,
) -> Result<(), String> {
    if stop_requested(stop) {
        return Err("已停止".into());
    }
    sys::add_secondary_ipv4_with_stop(iface, ip, net, stop)
}

pub fn remove_secondary_ipv4(iface: &NetInterface, ip: Ipv4Addr, net: Ipv4Net) -> Result<(), String> {
    sys::remove_secondary_ipv4(iface, ip, net)
}

pub fn address_present(iface: &NetInterface, ip: Ipv4Addr) -> Result<bool, String> {
    sys::address_present(iface, ip)
}

/// 组装以太网 ARP 请求，供 Linux 探测与单元测试使用。
pub fn build_arp_request(src_mac: [u8; 6], src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> [u8; 42] {
    let mut frame = [0u8; 42];
    frame[0..6].copy_from_slice(&[0xff; 6]);
    frame[6..12].copy_from_slice(&src_mac);
    frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes());
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes());
    frame[18] = 6;
    frame[19] = 4;
    frame[20..22].copy_from_slice(&1u16.to_be_bytes());
    frame[22..28].copy_from_slice(&src_mac);
    frame[28..32].copy_from_slice(&src_ip.octets());
    frame[32..38].copy_from_slice(&[0u8; 6]);
    frame[38..42].copy_from_slice(&target_ip.octets());
    frame
}

/// 从以太网帧中解析针对 `target_ip` 的 ARP 应答，返回应答方 MAC。
pub fn parse_arp_reply(frame: &[u8], target_ip: Ipv4Addr) -> Option<[u8; 6]> {
    if frame.len() < 42 {
        return None;
    }
    if frame[12..14] != 0x0806u16.to_be_bytes() {
        return None;
    }
    let opcode = u16::from_be_bytes([frame[20], frame[21]]);
    if opcode != 2 {
        return None;
    }
    let sender_ip = Ipv4Addr::new(frame[28], frame[29], frame[30], frame[31]);
    if sender_ip != target_ip {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[22..28]);
    Some(mac)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn arp_request_layout() {
        let frame = build_arp_request(
            [0x00, 0x11, 0x22, 0x33, 0x44, 0x55],
            Ipv4Addr::new(192, 168, 1, 10),
            Ipv4Addr::new(192, 168, 1, 50),
        );
        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[12..14], &[0x08, 0x06]);
        assert_eq!(&frame[20..22], &[0x00, 0x01]);
        assert_eq!(&frame[38..42], &[192, 168, 1, 50]);
    }

    #[test]
    fn parse_matching_arp_reply() {
        let mut frame = [0u8; 42];
        frame[12..14].copy_from_slice(&0x0806u16.to_be_bytes());
        frame[20..22].copy_from_slice(&2u16.to_be_bytes());
        frame[22..28].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame[28..32].copy_from_slice(&[192, 168, 1, 50]);
        let mac = parse_arp_reply(&frame, Ipv4Addr::new(192, 168, 1, 50)).unwrap();
        assert_eq!(mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(parse_arp_reply(&frame, Ipv4Addr::new(192, 168, 1, 51)).is_none());
    }
}
