use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::iface::{MacAddr, NetInterface};
use crate::l2::{
    build_arp_announcement, build_arp_reply, build_icmp_echo_reply, detect_arp_conflict, parse_arp,
    parse_icmp_echo_request, ARP_REQUEST,
};
use crate::platform::l2_io::open_l2;

#[derive(Debug, Clone)]
pub struct L2Conflict {
    pub ip: Ipv4Addr,
    pub mac: MacAddr,
}

pub struct L2Guard {
    stop: Arc<AtomicBool>,
    active: Arc<Mutex<HashMap<Ipv4Addr, MacAddr>>>,
    conflict_rx: Receiver<L2Conflict>,
    join: Option<JoinHandle<()>>,
}

impl L2Guard {
    pub fn start(iface: NetInterface) -> Result<Self, String> {
        let mut io = open_l2(&iface)?;
        let stop = Arc::new(AtomicBool::new(false));
        let active = Arc::new(Mutex::new(HashMap::new()));
        let (conflict_tx, conflict_rx) = mpsc::channel();
        let stop_thread = Arc::clone(&stop);
        let active_thread = Arc::clone(&active);
        let local_mac = iface.mac;
        let join = thread::Builder::new()
            .name("lan-ip-guard-l2".into())
            .spawn(move || {
                let mut buf = vec![0u8; 65535];
                while !stop_thread.load(Ordering::Relaxed) {
                    match io.recv(&mut buf, 50) {
                        Ok(Some(n)) => {
                            handle_frame(
                                &mut *io,
                                &buf[..n],
                                local_mac,
                                &active_thread,
                                &conflict_tx,
                            );
                        }
                        Ok(None) => {}
                        Err(_) => thread::sleep(Duration::from_millis(20)),
                    }
                }
            })
            .map_err(|err| format!("无法启动二层应答线程：{err}"))?;
        Ok(Self {
            stop,
            active,
            conflict_rx,
            join: Some(join),
        })
    }

    pub fn activate(&self, ip: Ipv4Addr, mac: MacAddr) {
        if let Ok(mut active) = self.active.lock() {
            active.insert(ip, mac);
        }
    }

    pub fn announce(&self, iface: &NetInterface, ip: Ipv4Addr, mac: MacAddr) -> Result<(), String> {
        let mut io = open_l2(iface)?;
        let frame = build_arp_announcement(mac, ip);
        io.send(&frame)?;
        io.send(&frame)?;
        Ok(())
    }

    pub fn deactivate(&self, ip: Ipv4Addr) {
        if let Ok(mut active) = self.active.lock() {
            active.remove(&ip);
        }
    }

    pub fn poll_conflicts(&self) -> Vec<L2Conflict> {
        let mut out = Vec::new();
        while let Ok(item) = self.conflict_rx.try_recv() {
            out.push(item);
        }
        out
    }
}

impl Drop for L2Guard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

fn handle_frame(
    io: &mut dyn crate::platform::l2_io::L2Io,
    frame: &[u8],
    local_mac: MacAddr,
    active: &Mutex<HashMap<Ipv4Addr, MacAddr>>,
    conflict_tx: &Sender<L2Conflict>,
) {
    let snapshot = match active.lock() {
        Ok(guard) => guard.clone(),
        Err(_) => return,
    };

    for (ip, virtual_mac) in &snapshot {
        if let Some(peer) = detect_arp_conflict(frame, *ip, *virtual_mac, local_mac) {
            if let Ok(mut guard) = active.lock() {
                guard.remove(ip);
            }
            let _ = conflict_tx.send(L2Conflict { ip: *ip, mac: peer });
        }
    }

    if let Some((_, arp)) = parse_arp(frame) {
        if arp.opcode == ARP_REQUEST {
            if let Some(virtual_mac) = snapshot.get(&arp.target_ip).copied() {
                if active
                    .lock()
                    .map(|guard| guard.contains_key(&arp.target_ip))
                    .unwrap_or(false)
                {
                    let reply = build_arp_reply(
                        virtual_mac,
                        arp.target_ip,
                        arp.sender_mac,
                        arp.sender_ip,
                    );
                    let _ = io.send(&reply);
                }
            }
        }
    }

    if let Some(request) = parse_icmp_echo_request(frame) {
        if let Some(virtual_mac) = snapshot.get(&request.dst_ip).copied() {
            if active
                .lock()
                .map(|guard| guard.contains_key(&request.dst_ip))
                .unwrap_or(false)
            {
                let reply = build_icmp_echo_reply(virtual_mac, &request);
                let _ = io.send(&reply);
            }
        }
    }
}
