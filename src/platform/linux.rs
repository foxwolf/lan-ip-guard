use std::ffi::CStr;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::process::Command;
use std::ptr;
use std::thread;
use std::time::{Duration, Instant};

use libc::{
    c_void, close, getifaddrs, ifaddrs, ioctl, recv, socket, sockaddr_ll, AF_INET, AF_PACKET,
    ETH_P_ARP, IFF_LOOPBACK, IFF_UP, IFNAMSIZ, SOCK_RAW,
};

use crate::conflict::ProbeObservation;
use crate::iface::{Ipv4Net, MacAddr, NetInterface};
use crate::platform::{build_arp_request, parse_arp_reply};

const SIOCGIFHWADDR: libc::c_ulong = 0x8927;
const SIOCGIFINDEX: libc::c_ulong = 0x8933;

pub fn is_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn privilege_hint() -> &'static str {
    "在 Linux 上添加或删除网卡地址需要 root，或具备 CAP_NET_ADMIN。随机 MAC 模式收发二层帧需要 CAP_NET_RAW。可用 sudo 启动本程序。"
}

pub fn list_interfaces() -> Result<Vec<NetInterface>, String> {
    unsafe { list_interfaces_inner() }.map_err(|e| format!("列举网卡失败：{e}"))
}

unsafe fn list_interfaces_inner() -> io::Result<Vec<NetInterface>> {
    let mut head: *mut ifaddrs = ptr::null_mut();
    if getifaddrs(&mut head) != 0 {
        return Err(io::Error::last_os_error());
    }

    let mut map: Vec<NetInterface> = Vec::new();
    let mut cursor = head;
    while !cursor.is_null() {
        let item = &*cursor;
        cursor = item.ifa_next;
        if item.ifa_name.is_null() {
            continue;
        }
        let name = CStr::from_ptr(item.ifa_name).to_string_lossy().into_owned();
        let flags = item.ifa_flags as i32;
        let is_up = flags & IFF_UP != 0;
        let is_loopback = flags & IFF_LOOPBACK != 0;

        let slot = if let Some(existing) = map.iter_mut().find(|iface| iface.id == name) {
            existing
        } else {
            let mac = read_mac(&name).unwrap_or(MacAddr([0; 6]));
            let index = read_ifindex(&name).unwrap_or(0);
            map.push(NetInterface {
                id: name.clone(),
                display_name: name.clone(),
                mac,
                ipv4: Vec::new(),
                is_up,
                is_loopback,
                index,
            });
            map.last_mut().unwrap()
        };

        if !item.ifa_addr.is_null() && (*item.ifa_addr).sa_family as i32 == AF_INET {
            let addr = ptr::read(item.ifa_addr as *const libc::sockaddr_in);
            let ip = Ipv4Addr::from(u32::from_be(addr.sin_addr.s_addr));
            let prefix = if item.ifa_netmask.is_null() {
                32
            } else {
                let mask = ptr::read(item.ifa_netmask as *const libc::sockaddr_in);
                u32::from_be(mask.sin_addr.s_addr).count_ones() as u8
            };
            let net = Ipv4Net::new(ip, prefix);
            if !slot.ipv4.contains(&net) {
                slot.ipv4.push(net);
            }
        }
    }
    libc::freeifaddrs(head);

    map.retain(|iface| !iface.is_loopback && !iface.mac.is_zero());
    map.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    Ok(map)
}

unsafe fn read_mac(name: &str) -> io::Result<MacAddr> {
    let mut ifr: libc::ifreq = mem::zeroed();
    copy_ifname(&mut ifr, name)?;
    let fd = socket(AF_INET, libc::SOCK_DGRAM, 0);
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = ioctl(fd, SIOCGIFHWADDR as _, &mut ifr);
    close(fd);
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let data = ifr.ifr_ifru.ifru_hwaddr.sa_data;
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = data[i] as u8;
    }
    Ok(MacAddr(mac))
}

unsafe fn read_ifindex(name: &str) -> io::Result<u32> {
    let mut ifr: libc::ifreq = mem::zeroed();
    copy_ifname(&mut ifr, name)?;
    let fd = socket(AF_INET, libc::SOCK_DGRAM, 0);
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let rc = ioctl(fd, SIOCGIFINDEX as _, &mut ifr);
    close(fd);
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ifr.ifr_ifru.ifru_ifindex as u32)
}

unsafe fn copy_ifname(ifr: &mut libc::ifreq, name: &str) -> io::Result<()> {
    if name.len() >= IFNAMSIZ {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "网卡名过长"));
    }
    ptr::write_bytes(ifr.ifr_name.as_mut_ptr(), 0, IFNAMSIZ);
    ptr::copy_nonoverlapping(
        name.as_ptr() as *const libc::c_char,
        ifr.ifr_name.as_mut_ptr(),
        name.len(),
    );
    Ok(())
}

pub fn probe(iface: &NetInterface, ip: Ipv4Addr) -> Result<ProbeObservation, String> {
    match arp_probe(iface, ip) {
        Ok(Some(mac)) => Ok(ProbeObservation::ArpReply { mac }),
        Ok(None) => {
            if ping_once(ip) {
                Ok(ProbeObservation::PingOnly)
            } else {
                Ok(ProbeObservation::Silent)
            }
        }
        Err(err) => {
            if ping_once(ip) {
                Ok(ProbeObservation::PingOnly)
            } else {
                Err(err)
            }
        }
    }
}

fn arp_probe(iface: &NetInterface, ip: Ipv4Addr) -> Result<Option<MacAddr>, String> {
    let src_ip = iface
        .ipv4
        .iter()
        .find(|net| net.contains(ip))
        .map(|net| net.addr)
        .or_else(|| iface.ipv4.first().map(|net| net.addr))
        .ok_or_else(|| "所选网卡没有 IPv4 地址，无法发送 ARP 探测".to_string())?;

    unsafe { arp_probe_raw(iface, src_ip, ip) }.map_err(|e| format!("ARP 探测失败：{e}"))
}

unsafe fn arp_probe_raw(
    iface: &NetInterface,
    src_ip: Ipv4Addr,
    target: Ipv4Addr,
) -> io::Result<Option<MacAddr>> {
    let fd = socket(AF_PACKET, SOCK_RAW, (ETH_P_ARP as u16).to_be() as i32);
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut addr: sockaddr_ll = mem::zeroed();
    addr.sll_family = AF_PACKET as u16;
    addr.sll_protocol = (ETH_P_ARP as u16).to_be();
    addr.sll_ifindex = iface.index as i32;
    addr.sll_halen = 6;
    addr.sll_addr[..6].copy_from_slice(&[0xff; 6]);

    let request = build_arp_request(iface.mac.0, src_ip, target);
    let send_rc = sendto_ll(fd, &request, &addr);
    if send_rc < 0 {
        let err = io::Error::last_os_error();
        close(fd);
        return Err(err);
    }

    let deadline = Instant::now() + Duration::from_millis(600);
    let mut buf = [0u8; 128];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let remain = deadline.saturating_duration_since(now);
        let mut tv = libc::timeval {
            tv_sec: remain.as_secs() as libc::time_t,
            tv_usec: remain.subsec_micros() as libc::suseconds_t,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &mut tv as *mut _ as *mut c_void,
            mem::size_of_val(&tv) as libc::socklen_t,
        );
        let n = recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0);
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::TimedOut {
                break;
            }
            close(fd);
            return Err(err);
        }
        if let Some(mac) = parse_arp_reply(&buf[..n as usize], target) {
            close(fd);
            return Ok(Some(MacAddr(mac)));
        }
    }
    close(fd);
    Ok(None)
}

unsafe fn sendto_ll(fd: i32, buf: &[u8], addr: &sockaddr_ll) -> isize {
    libc::sendto(
        fd,
        buf.as_ptr() as *const c_void,
        buf.len(),
        0,
        addr as *const sockaddr_ll as *const libc::sockaddr,
        mem::size_of::<sockaddr_ll>() as libc::socklen_t,
    )
}

fn ping_once(ip: Ipv4Addr) -> bool {
    let output = Command::new("ping")
        .args(["-c", "1", "-W", "1", &ip.to_string()])
        .output();
    matches!(output, Ok(out) if out.status.success())
}

pub fn add_secondary_ipv4(iface: &NetInterface, ip: Ipv4Addr, net: Ipv4Net) -> Result<(), String> {
    if !is_elevated() {
        return Err(privilege_hint().to_string());
    }
    let cidr = format!("{}/{}", ip, net.prefix);
    let output = Command::new("ip")
        .args(["addr", "add", &cidr, "dev", &iface.id])
        .output()
        .map_err(|e| format!("无法执行 ip 命令：{e}"))?;
    if output.status.success() {
        thread::sleep(Duration::from_millis(200));
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("File exists") {
        return Ok(());
    }
    Err(format!("添加地址失败：{stderr}"))
}

pub fn remove_secondary_ipv4(iface: &NetInterface, ip: Ipv4Addr, net: Ipv4Net) -> Result<(), String> {
    let cidr = format!("{}/{}", ip, net.prefix);
    let output = Command::new("ip")
        .args(["addr", "del", &cidr, "dev", &iface.id])
        .output()
        .map_err(|e| format!("无法执行 ip 命令：{e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if stderr.contains("Cannot assign requested address") {
        return Ok(());
    }
    Err(format!("删除地址失败：{stderr}"))
}

pub fn address_present(iface: &NetInterface, ip: Ipv4Addr) -> Result<bool, String> {
    let list = list_interfaces()?;
    Ok(list
        .iter()
        .find(|item| item.id == iface.id)
        .map(|item| item.owns_ip(ip))
        .unwrap_or(false))
}
