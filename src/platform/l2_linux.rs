use std::io;
use std::mem;

use libc::{
    c_int, c_void, close, poll, pollfd, sockaddr_ll, socket, AF_PACKET, ETH_P_ALL, POLLIN, SOCK_RAW,
};

use crate::iface::NetInterface;
use crate::platform::l2_io::L2Io;

const SOL_PACKET: c_int = 263;
const PACKET_ADD_MEMBERSHIP: c_int = 1;
const PACKET_MR_PROMISC: u16 = 1;

#[repr(C)]
struct PacketMreq {
    mr_ifindex: c_int,
    mr_type: u16,
    mr_alen: u16,
    mr_address: [u8; 8],
}

pub struct LinuxL2 {
    fd: i32,
    ifindex: i32,
}

impl LinuxL2 {
    pub fn open(iface: &NetInterface) -> Result<Self, String> {
        unsafe { open_inner(iface) }
    }
}

unsafe fn open_inner(iface: &NetInterface) -> Result<LinuxL2, String> {
    let fd = socket(AF_PACKET, SOCK_RAW, (ETH_P_ALL as u16).to_be() as i32);
    if fd < 0 {
        return Err(format!(
            "无法打开二层套接字：{}。随机 MAC 模式需要 CAP_NET_RAW 或 root。",
            io::Error::last_os_error()
        ));
    }

    let mut addr: sockaddr_ll = mem::zeroed();
    addr.sll_family = AF_PACKET as u16;
    addr.sll_protocol = (ETH_P_ALL as u16).to_be();
    addr.sll_ifindex = iface.index as i32;
    let bind_rc = libc::bind(
        fd,
        &addr as *const sockaddr_ll as *const libc::sockaddr,
        mem::size_of::<sockaddr_ll>() as libc::socklen_t,
    );
    if bind_rc != 0 {
        let err = io::Error::last_os_error();
        close(fd);
        return Err(format!("无法绑定网卡 {}：{err}", iface.id));
    }

    let mreq = PacketMreq {
        mr_ifindex: iface.index as i32,
        mr_type: PACKET_MR_PROMISC,
        mr_alen: 0,
        mr_address: [0; 8],
    };
    let promisc_rc = libc::setsockopt(
        fd,
        SOL_PACKET,
        PACKET_ADD_MEMBERSHIP,
        &mreq as *const PacketMreq as *const c_void,
        mem::size_of::<PacketMreq>() as libc::socklen_t,
    );
    if promisc_rc != 0 {
        let err = io::Error::last_os_error();
        close(fd);
        return Err(format!("无法开启混杂模式：{err}"));
    }

    Ok(LinuxL2 {
        fd,
        ifindex: iface.index as i32,
    })
}

impl L2Io for LinuxL2 {
    fn recv(&mut self, buf: &mut [u8], timeout_ms: i32) -> Result<Option<usize>, String> {
        unsafe {
            let mut pfd = pollfd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            };
            let ready = poll(&mut pfd, 1, timeout_ms);
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    return Ok(None);
                }
                return Err(format!("等待二层帧失败：{err}"));
            }
            if ready == 0 || pfd.revents & POLLIN == 0 {
                return Ok(None);
            }
            let n = libc::recv(self.fd, buf.as_mut_ptr() as *mut c_void, buf.len(), 0);
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted
                {
                    return Ok(None);
                }
                return Err(format!("接收二层帧失败：{err}"));
            }
            Ok(Some(n as usize))
        }
    }

    fn send(&mut self, frame: &[u8]) -> Result<(), String> {
        unsafe {
            let mut addr: sockaddr_ll = mem::zeroed();
            addr.sll_family = AF_PACKET as u16;
            addr.sll_ifindex = self.ifindex;
            addr.sll_halen = 6;
            if frame.len() >= 6 {
                addr.sll_addr[..6].copy_from_slice(&frame[0..6]);
            }
            let n = libc::sendto(
                self.fd,
                frame.as_ptr() as *const c_void,
                frame.len(),
                0,
                &addr as *const sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<sockaddr_ll>() as libc::socklen_t,
            );
            if n < 0 {
                return Err(format!("发送二层帧失败：{}", io::Error::last_os_error()));
            }
            Ok(())
        }
    }
}

impl Drop for LinuxL2 {
    fn drop(&mut self) {
        unsafe {
            close(self.fd);
        }
    }
}
