use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use crate::conflict::{classify_monitor, decide_claim, ClaimDecision, MonitorVerdict};
use crate::iface::{find_iface, list_interfaces, Ipv4Net, MacAddr, NetInterface};
use crate::parse::{parse_ipv4_token, validate_reservation_ip};
use crate::platform;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressStatus {
    Idle,
    Probing,
    Reserved,
    Conflict,
    Error,
}

impl AddressStatus {
    pub fn label(self) -> &'static str {
        match self {
            AddressStatus::Idle => "空闲",
            AddressStatus::Probing => "探测中",
            AddressStatus::Reserved => "已保留",
            AddressStatus::Conflict => "冲突",
            AddressStatus::Error => "错误",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AddressRuntime {
    pub ip: String,
    pub note: String,
    pub status: AddressStatus,
    pub mac: Option<MacAddr>,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub enum EngineCommand {
    Start {
        interface_id: String,
        addresses: Vec<(String, String)>,
    },
    Stop,
    Shutdown,
}

#[derive(Debug, Clone)]
pub enum EngineEvent {
    Status(AddressRuntime),
    Log(String),
    Running(bool),
}

struct HeldAddress {
    ip: Ipv4Addr,
    net: Ipv4Net,
    added_by_us: bool,
}

pub struct Engine {
    cmd_tx: Sender<EngineCommand>,
    event_rx: Receiver<EngineEvent>,
}

impl Engine {
    pub fn start() -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        thread::Builder::new()
            .name("lan-ip-guard-engine".into())
            .spawn(move || worker_loop(cmd_rx, event_tx))
            .expect("无法启动保留工作线程");
        Self { cmd_tx, event_rx }
    }

    pub fn send(&self, cmd: EngineCommand) {
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn poll(&self) -> Vec<EngineEvent> {
        let mut events = Vec::new();
        while let Ok(event) = self.event_rx.try_recv() {
            events.push(event);
        }
        events
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.cmd_tx.send(EngineCommand::Shutdown);
    }
}

fn worker_loop(cmd_rx: Receiver<EngineCommand>, event_tx: Sender<EngineEvent>) {
    let mut running = false;
    let mut iface: Option<NetInterface> = None;
    let mut held: HashMap<Ipv4Addr, HeldAddress> = HashMap::new();
    let mut notes: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut last_monitor = Instant::now();

    loop {
        let timeout = if running {
            Duration::from_millis(200)
        } else {
            Duration::from_millis(400)
        };
        match cmd_rx.recv_timeout(timeout) {
            Ok(EngineCommand::Start {
                interface_id,
                addresses,
            }) => {
                if running {
                    emit_log(&event_tx, "已经在保留中，请先停止。");
                    continue;
                }
                match begin_reserve(&event_tx, &interface_id, &addresses) {
                    Ok((selected, claimed, note_map)) => {
                        iface = Some(selected);
                        held = claimed;
                        notes = note_map;
                        running = !held.is_empty();
                        let _ = event_tx.send(EngineEvent::Running(running));
                        last_monitor = Instant::now();
                        if running {
                            emit_log(&event_tx, "保留已启动。停止后会释放本程序添加的地址。");
                        } else {
                            emit_log(&event_tx, "没有成功保留任何地址。");
                        }
                    }
                    Err(err) => {
                        emit_log(&event_tx, &err);
                        let _ = event_tx.send(EngineEvent::Running(false));
                    }
                }
            }
            Ok(EngineCommand::Stop) => {
                release_all(&event_tx, iface.as_ref(), &mut held, &notes);
                running = false;
                iface = None;
                let _ = event_tx.send(EngineEvent::Running(false));
                emit_log(&event_tx, "已停止保留并释放地址。");
            }
            Ok(EngineCommand::Shutdown) => {
                release_all(&event_tx, iface.as_ref(), &mut held, &notes);
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                release_all(&event_tx, iface.as_ref(), &mut held, &notes);
                break;
            }
        }

        if running && last_monitor.elapsed() >= Duration::from_secs(3) {
            if let Some(selected) = iface.clone() {
                monitor_once(&event_tx, &selected, &mut held, &notes);
            }
            last_monitor = Instant::now();
            if held.is_empty() {
                running = false;
                let _ = event_tx.send(EngineEvent::Running(false));
                emit_log(&event_tx, "全部地址都已不再保留。");
            }
        }
    }
}

fn begin_reserve(
    event_tx: &Sender<EngineEvent>,
    interface_id: &str,
    addresses: &[(String, String)],
) -> Result<(NetInterface, HashMap<Ipv4Addr, HeldAddress>, HashMap<Ipv4Addr, String>), String> {
    let ifaces = list_interfaces()?;
    let selected = find_iface(&ifaces, interface_id)
        .cloned()
        .ok_or_else(|| "找不到所选网卡，请刷新后重试。".to_string())?;
    if selected.ipv4.is_empty() {
        return Err("所选网卡没有 IPv4 地址，无法判断局域网网段。".into());
    }
    if !platform::is_elevated() {
        emit_log(event_tx, platform::privilege_hint());
    }

    let mut held = HashMap::new();
    let mut notes = HashMap::new();

    for (ip_text, note) in addresses {
        let ip = match parse_ipv4_token(ip_text) {
            Ok(ip) => ip,
            Err(err) => {
                emit_status(
                    event_tx,
                    ip_text,
                    note,
                    AddressStatus::Error,
                    None,
                    &err.to_string(),
                );
                continue;
            }
        };
        notes.insert(ip, note.clone());
        emit_status(
            event_tx,
            &ip.to_string(),
            note,
            AddressStatus::Probing,
            None,
            "正在检查该地址是否已被占用…",
        );

        let net = match validate_reservation_ip(ip, &selected) {
            Ok(net) => net,
            Err(err) => {
                emit_status(
                    event_tx,
                    &ip.to_string(),
                    note,
                    AddressStatus::Error,
                    None,
                    &err.to_string(),
                );
                continue;
            }
        };

        if selected.owns_ip(ip) {
            emit_status(
                event_tx,
                &ip.to_string(),
                note,
                AddressStatus::Reserved,
                Some(selected.mac),
                "该地址已配置在本机所选网卡上，无需重复添加。",
            );
            held.insert(
                ip,
                HeldAddress {
                    ip,
                    net,
                    added_by_us: false,
                },
            );
            continue;
        }

        let observation = match platform::probe(&selected, ip) {
            Ok(obs) => obs,
            Err(err) => {
                emit_status(
                    event_tx,
                    &ip.to_string(),
                    note,
                    AddressStatus::Error,
                    None,
                    &format!("探测失败：{err}"),
                );
                continue;
            }
        };

        match decide_claim(selected.mac, observation) {
            ClaimDecision::RefuseOccupied { mac } => {
                let detail = match mac {
                    Some(mac) => format!("地址已被占用，未声明保留。应答 MAC：{mac}"),
                    None => "地址已被占用（ping 有回应），未声明保留。".to_string(),
                };
                emit_status(
                    event_tx,
                    &ip.to_string(),
                    note,
                    AddressStatus::Conflict,
                    mac,
                    &detail,
                );
            }
            ClaimDecision::AlreadyHeldBySelf => {
                emit_status(
                    event_tx,
                    &ip.to_string(),
                    note,
                    AddressStatus::Reserved,
                    Some(selected.mac),
                    "ARP 显示该地址已由本机应答。",
                );
                held.insert(
                    ip,
                    HeldAddress {
                        ip,
                        net,
                        added_by_us: false,
                    },
                );
            }
            ClaimDecision::Claim => {
                if !platform::is_elevated() {
                    emit_status(
                        event_tx,
                        &ip.to_string(),
                        note,
                        AddressStatus::Error,
                        None,
                        platform::privilege_hint(),
                    );
                    continue;
                }
                match platform::add_secondary_ipv4(&selected, ip, net) {
                    Ok(()) => {
                        thread::sleep(Duration::from_millis(250));
                        match platform::probe(&selected, ip) {
                            Ok(obs) => match classify_monitor(selected.mac, obs) {
                                MonitorVerdict::Conflict { mac } => {
                                    let _ = platform::remove_secondary_ipv4(&selected, ip, net);
                                    let detail = match mac {
                                        Some(mac) => {
                                            format!("添加后发现冲突，已撤回保留。对方 MAC：{mac}")
                                        }
                                        None => "添加后发现冲突，已撤回保留。".to_string(),
                                    };
                                    emit_status(
                                        event_tx,
                                        &ip.to_string(),
                                        note,
                                        AddressStatus::Conflict,
                                        mac,
                                        &detail,
                                    );
                                }
                                _ => {
                                    emit_status(
                                        event_tx,
                                        &ip.to_string(),
                                        note,
                                        AddressStatus::Reserved,
                                        Some(selected.mac),
                                        "已作为本机副地址保留。系统会应答该地址的 ARP 与 ping。",
                                    );
                                    held.insert(
                                        ip,
                                        HeldAddress {
                                            ip,
                                            net,
                                            added_by_us: true,
                                        },
                                    );
                                }
                            },
                            Err(err) => {
                                emit_status(
                                    event_tx,
                                    &ip.to_string(),
                                    note,
                                    AddressStatus::Reserved,
                                    Some(selected.mac),
                                    &format!("地址已添加，但复查探测失败：{err}"),
                                );
                                held.insert(
                                    ip,
                                    HeldAddress {
                                        ip,
                                        net,
                                        added_by_us: true,
                                    },
                                );
                            }
                        }
                    }
                    Err(err) => {
                        emit_status(
                            event_tx,
                            &ip.to_string(),
                            note,
                            AddressStatus::Error,
                            None,
                            &err,
                        );
                    }
                }
            }
        }
    }

    Ok((selected, held, notes))
}

fn monitor_once(
    event_tx: &Sender<EngineEvent>,
    iface: &NetInterface,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    notes: &HashMap<Ipv4Addr, String>,
) {
    let snapshot: Vec<HeldAddress> = held
        .values()
        .map(|item| HeldAddress {
            ip: item.ip,
            net: item.net,
            added_by_us: item.added_by_us,
        })
        .collect();

    for item in snapshot {
        let note = notes.get(&item.ip).cloned().unwrap_or_default();
        if item.added_by_us {
            match platform::address_present(iface, item.ip) {
                Ok(false) => {
                    emit_status(
                        event_tx,
                        &item.ip.to_string(),
                        &note,
                        AddressStatus::Error,
                        None,
                        "本机网卡上已找不到该保留地址。",
                    );
                    held.remove(&item.ip);
                    continue;
                }
                Err(err) => {
                    emit_log(event_tx, &format!("检查 {} 是否仍在网卡上失败：{err}", item.ip));
                }
                Ok(true) => {}
            }
        }

        match platform::probe(iface, item.ip) {
            Ok(obs) => match classify_monitor(iface.mac, obs) {
                MonitorVerdict::StillOurs => {
                    emit_status(
                        event_tx,
                        &item.ip.to_string(),
                        &note,
                        AddressStatus::Reserved,
                        Some(iface.mac),
                        "保留中，ARP 仍由本机应答。",
                    );
                }
                MonitorVerdict::NoReply => {
                    emit_status(
                        event_tx,
                        &item.ip.to_string(),
                        &note,
                        AddressStatus::Reserved,
                        Some(iface.mac),
                        "保留中，本轮探测未收到应答。请检查网卡与链路。",
                    );
                }
                MonitorVerdict::Conflict { mac } => {
                    if item.added_by_us {
                        let _ = platform::remove_secondary_ipv4(iface, item.ip, item.net);
                    }
                    held.remove(&item.ip);
                    let detail = match mac {
                        Some(mac) => format!("检测到冲突，已停止对该地址的保留。对方 MAC：{mac}"),
                        None => "检测到冲突，已停止对该地址的保留。".to_string(),
                    };
                    emit_status(
                        event_tx,
                        &item.ip.to_string(),
                        &note,
                        AddressStatus::Conflict,
                        mac,
                        &detail,
                    );
                    emit_log(event_tx, &format!("{} {detail}", item.ip));
                }
            },
            Err(err) => {
                emit_status(
                    event_tx,
                    &item.ip.to_string(),
                    &note,
                    AddressStatus::Error,
                    None,
                    &format!("冲突监测失败：{err}"),
                );
            }
        }
    }
}

fn release_all(
    event_tx: &Sender<EngineEvent>,
    iface: Option<&NetInterface>,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    notes: &HashMap<Ipv4Addr, String>,
) {
    let Some(iface) = iface else {
        held.clear();
        return;
    };
    let items: Vec<HeldAddress> = held
        .values()
        .map(|item| HeldAddress {
            ip: item.ip,
            net: item.net,
            added_by_us: item.added_by_us,
        })
        .collect();
    for item in items {
        let note = notes.get(&item.ip).cloned().unwrap_or_default();
        if item.added_by_us {
            if let Err(err) = platform::remove_secondary_ipv4(iface, item.ip, item.net) {
                emit_status(
                    event_tx,
                    &item.ip.to_string(),
                    &note,
                    AddressStatus::Error,
                    None,
                    &format!("释放失败：{err}"),
                );
                continue;
            }
        }
        emit_status(
            event_tx,
            &item.ip.to_string(),
            &note,
            AddressStatus::Idle,
            None,
            "已释放。",
        );
    }
    held.clear();
}

fn emit_status(
    event_tx: &Sender<EngineEvent>,
    ip: &str,
    note: &str,
    status: AddressStatus,
    mac: Option<MacAddr>,
    detail: &str,
) {
    let _ = event_tx.send(EngineEvent::Status(AddressRuntime {
        ip: ip.to_string(),
        note: note.to_string(),
        status,
        mac,
        detail: detail.to_string(),
    }));
}

fn emit_log(event_tx: &Sender<EngineEvent>, text: &str) {
    let _ = event_tx.send(EngineEvent::Log(text.to_string()));
}
