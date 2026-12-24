use std::ffi::c_void;
use std::net::Ipv4Addr;
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_BUFFER_OVERFLOW, ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, ERROR_SUCCESS, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    ConvertInterfaceIndexToLuid, CreateUnicastIpAddressEntry, DeleteUnicastIpAddressEntry,
    GetAdaptersAddresses, GetUnicastIpAddressEntry, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
    InitializeUnicastIpAddressEntry, SendARP, GAA_FLAG_INCLUDE_PREFIX, ICMP_ECHO_REPLY,
    IP_ADAPTER_ADDRESSES_LH, MIB_UNICASTIPADDRESS_ROW,
};
use windows::Win32::NetworkManagement::Ndis::{IfOperStatusUp, NET_LUID_LH};
use windows::Win32::Networking::WinSock::{
    IpDadStateDuplicate, IpDadStatePreferred, AF_INET, SOCKADDR_IN, SOCKADDR_INET,
};
use windows::Win32::UI::Shell::IsUserAnAdmin;

use crate::conflict::ProbeObservation;
use crate::iface::{Ipv4Net, MacAddr, NetInterface};

const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

pub fn is_elevated() -> bool {
    unsafe { IsUserAnAdmin().as_bool() }
}

pub fn privilege_hint() -> &'static str {
    "在 Windows 上向网卡添加或删除 IPv4 地址需要以管理员身份运行。请右键程序选择“以管理员身份运行”。探测占用本身通常不需要管理员权限。本机 MAC 模式不需要 Npcap；随机 MAC 模式需要安装 Npcap。"
}

pub fn list_interfaces() -> Result<Vec<NetInterface>, String> {
    unsafe { list_interfaces_inner() }
}

unsafe fn list_interfaces_inner() -> Result<Vec<NetInterface>, String> {
    let mut size: u32 = 16 * 1024;
    let mut buffer = vec![0u8; size as usize];
    loop {
        let ret = GetAdaptersAddresses(
            AF_INET.0 as u32,
            GAA_FLAG_INCLUDE_PREFIX,
            None,
            Some(buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
            &mut size,
        );
        if ret == ERROR_SUCCESS.0 {
            break;
        }
        if ret == ERROR_BUFFER_OVERFLOW.0 {
            buffer.resize(size as usize, 0);
            continue;
        }
        return Err(format!("GetAdaptersAddresses 失败，错误码 {ret}"));
    }

    let mut out = Vec::new();
    let mut cursor = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cursor.is_null() {
        let adapter = &*cursor;
        cursor = adapter.Next;

        if adapter.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        let mac_len = adapter.PhysicalAddressLength as usize;
        if mac_len < 6 {
            continue;
        }
        let mut mac_bytes = [0u8; 6];
        mac_bytes.copy_from_slice(&adapter.PhysicalAddress[..6]);
        let mac = MacAddr(mac_bytes);
        if mac.is_zero() {
            continue;
        }

        let index = adapter.Anonymous1.Anonymous.IfIndex;
        let friendly = pwstr_to_string(adapter.FriendlyName);
        let description = pwstr_to_string(adapter.Description);
        let display_name = if friendly.is_empty() {
            description
        } else {
            friendly
        };
        let id = adapter_id(adapter, index);
        let is_up = adapter.OperStatus == IfOperStatusUp;

        let mut ipv4 = Vec::new();
        let mut uni = adapter.FirstUnicastAddress;
        while !uni.is_null() {
            let entry = &*uni;
            uni = entry.Next;
            if entry.Address.lpSockaddr.is_null() {
                continue;
            }
            let family = (*entry.Address.lpSockaddr).sa_family;
            if family != AF_INET {
                continue;
            }
            let sin = &*(entry.Address.lpSockaddr as *const SOCKADDR_IN);
            let ip = ipv4_from_in_addr(sin.sin_addr.S_un.S_addr);
            ipv4.push(Ipv4Net::new(ip, entry.OnLinkPrefixLength));
        }

        out.push(NetInterface {
            id,
            display_name,
            mac,
            ipv4,
            is_up,
            is_loopback: false,
            index,
        });
    }
    out.sort_by(|a, b| a.display_name.cmp(&b.display_name));
    Ok(out)
}

unsafe fn adapter_id(adapter: &IP_ADAPTER_ADDRESSES_LH, index: u32) -> String {
    if !adapter.AdapterName.is_null() {
        if let Ok(name) = adapter.AdapterName.to_string() {
            if !name.is_empty() {
                return name;
            }
        }
    }
    format!("ifindex-{index}")
}

unsafe fn pwstr_to_string(p: windows::core::PWSTR) -> String {
    if p.is_null() {
        String::new()
    } else {
        p.to_string().unwrap_or_default()
    }
}

fn ipv4_from_in_addr(addr: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from_be(addr))
}

fn ipv4_to_ipaddr(ip: Ipv4Addr) -> u32 {
    u32::from_ne_bytes(ip.octets())
}

pub fn probe(iface: &NetInterface, ip: Ipv4Addr) -> Result<ProbeObservation, String> {
    match send_arp(iface, ip) {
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

fn send_arp(iface: &NetInterface, ip: Ipv4Addr) -> Result<Option<MacAddr>, String> {
    let src = iface
        .ipv4
        .iter()
        .find(|net| net.contains(ip))
        .map(|net| net.addr)
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    unsafe {
        let mut mac_buf = [0u8; 8];
        let mut mac_len: u32 = mac_buf.len() as u32;
        let ret = SendARP(
            ipv4_to_ipaddr(ip),
            ipv4_to_ipaddr(src),
            mac_buf.as_mut_ptr() as *mut c_void,
            &mut mac_len,
        );
        if ret == NO_ERROR.0 && mac_len >= 6 {
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&mac_buf[..6]);
            return Ok(Some(MacAddr(mac)));
        }
        Ok(None)
    }
}

fn ping_once(ip: Ipv4Addr) -> bool {
    unsafe {
        let handle = match IcmpCreateFile() {
            Ok(h) => h,
            Err(_) => return false,
        };
        if handle.is_invalid() {
            return false;
        }
        let payload = b"lan-ip-guard";
        let reply_size = std::mem::size_of::<ICMP_ECHO_REPLY>() + payload.len() + 16;
        let mut reply = vec![0u8; reply_size];
        let n = IcmpSendEcho(
            handle,
            ipv4_to_ipaddr(ip),
            payload.as_ptr() as *const c_void,
            payload.len() as u16,
            None,
            reply.as_mut_ptr() as *mut c_void,
            reply_size as u32,
            800,
        );
        let _ = IcmpCloseHandle(handle);
        if n == 0 {
            return false;
        }
        let echo = &*(reply.as_ptr() as *const ICMP_ECHO_REPLY);
        echo.Status == 0
    }
}

pub fn add_secondary_ipv4(iface: &NetInterface, ip: Ipv4Addr, net: Ipv4Net) -> Result<(), String> {
    if !is_elevated() {
        return Err(privilege_hint().to_string());
    }
    unsafe { add_secondary_inner(iface, ip, net) }
}

unsafe fn add_secondary_inner(
    iface: &NetInterface,
    ip: Ipv4Addr,
    net: Ipv4Net,
) -> Result<(), String> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    InitializeUnicastIpAddressEntry(&mut row);
    row.InterfaceIndex = iface.index;
    let mut luid = NET_LUID_LH::default();
    if ConvertInterfaceIndexToLuid(iface.index, &mut luid).is_ok() {
        row.InterfaceLuid = luid;
    }
    row.Address = sockaddr_inet_v4(ip);
    row.OnLinkPrefixLength = net.prefix;
    row.SkipAsSource = 1;
    row.PreferredLifetime = u32::MAX;
    row.ValidLifetime = u32::MAX;

    let status = CreateUnicastIpAddressEntry(&row);
    if status.is_err() && status != ERROR_OBJECT_ALREADY_EXISTS {
        return Err(format!(
            "CreateUnicastIpAddressEntry 失败，错误码 {}。{}",
            status.0,
            privilege_hint()
        ));
    }

    wait_for_dad(iface, ip)
}

unsafe fn wait_for_dad(iface: &NetInterface, ip: Ipv4Addr) -> Result<(), String> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(state) = dad_state(iface, ip) {
            if state == IpDadStatePreferred {
                return Ok(());
            }
            if state == IpDadStateDuplicate {
                let _ = remove_secondary_inner(iface, ip);
                return Err(format!("{ip} 在地址冲突检测中被系统判定为重复地址"));
            }
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(200));
    }
    if address_present(iface, ip)? {
        Ok(())
    } else {
        Err(format!("{ip} 已提交添加，但未在网卡上生效"))
    }
}

unsafe fn dad_state(
    iface: &NetInterface,
    ip: Ipv4Addr,
) -> Option<windows::Win32::Networking::WinSock::NL_DAD_STATE> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    InitializeUnicastIpAddressEntry(&mut row);
    row.InterfaceIndex = iface.index;
    row.Address = sockaddr_inet_v4(ip);
    if GetUnicastIpAddressEntry(&mut row).is_ok() {
        Some(row.DadState)
    } else {
        None
    }
}

pub fn remove_secondary_ipv4(
    iface: &NetInterface,
    ip: Ipv4Addr,
    _net: Ipv4Net,
) -> Result<(), String> {
    unsafe { remove_secondary_inner(iface, ip) }
}

unsafe fn remove_secondary_inner(iface: &NetInterface, ip: Ipv4Addr) -> Result<(), String> {
    let mut row = MIB_UNICASTIPADDRESS_ROW::default();
    InitializeUnicastIpAddressEntry(&mut row);
    row.InterfaceIndex = iface.index;
    row.Address = sockaddr_inet_v4(ip);
    let status = DeleteUnicastIpAddressEntry(&row);
    if status.is_ok() || status == ERROR_NOT_FOUND {
        Ok(())
    } else {
        Err(format!(
            "DeleteUnicastIpAddressEntry 失败，错误码 {}",
            status.0
        ))
    }
}

pub fn address_present(iface: &NetInterface, ip: Ipv4Addr) -> Result<bool, String> {
    let list = list_interfaces()?;
    Ok(list
        .iter()
        .find(|item| item.id == iface.id || item.index == iface.index)
        .map(|item| item.owns_ip(ip))
        .unwrap_or(false))
}

fn sockaddr_inet_v4(ip: Ipv4Addr) -> SOCKADDR_INET {
    let mut addr = SOCKADDR_INET::default();
    addr.Ipv4.sin_family = AF_INET;
    addr.Ipv4.sin_addr.S_un.S_addr = ipv4_to_ipaddr(ip);
    addr
}
