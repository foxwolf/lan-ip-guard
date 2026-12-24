use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::config::MacMode;
use crate::conflict::{classify_monitor_allowed, decide_claim, ClaimDecision, MonitorVerdict};
use crate::iface::{find_iface, list_interfaces, Ipv4Net, MacAddr, NetInterface};
use crate::l2_guard::L2Guard;
use crate::parse::{parse_ipv4_token, validate_reservation_ip};
use crate::platform;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressStatus {
    Idle,
    Probing,
    Reserved,
    Conflict,
    Error,
    Disabled,
}

impl AddressStatus {
    pub fn label(self) -> &'static str {
        match self {
            AddressStatus::Idle => "空闲",
            AddressStatus::Probing => "探测中",
            AddressStatus::Reserved => "已保留",
            AddressStatus::Conflict => "冲突",
            AddressStatus::Error => "错误",
            AddressStatus::Disabled => "不允许",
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
pub struct ReserveRequest {
    pub ip: String,
    pub note: String,
    pub mac: Option<String>,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub enum EngineCommand {
    Start {
        interface_id: String,
        addresses: Vec<ReserveRequest>,
        mac_mode: MacMode,
    },
    /// 运行中启用或停用单条地址。停用只释放该条，不影响其他已保留地址。
    SetEnabled {
        request: ReserveRequest,
        enabled: bool,
    },
    /// 删除前释放单条地址。未在保留中时为空操作。
    ReleaseOne {
        ip: String,
    },
    Stop,
    Shutdown,
}

/// 开始保留时实际参与探测的条目。
pub fn enabled_requests(addresses: &[ReserveRequest]) -> Vec<ReserveRequest> {
    addresses
        .iter()
        .filter(|item| item.enabled)
        .cloned()
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeEnabledAction {
    PersistOnly,
    ReleaseOne,
    ClaimOne,
}

/// 运行中切换允许状态时引擎应采取的动作。
pub fn runtime_enabled_action(session_running: bool, enabled: bool) -> RuntimeEnabledAction {
    if !session_running {
        RuntimeEnabledAction::PersistOnly
    } else if enabled {
        RuntimeEnabledAction::ClaimOne
    } else {
        RuntimeEnabledAction::ReleaseOne
    }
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
    reply_mac: MacAddr,
    random_mode: bool,
}

pub struct Engine {
    cmd_tx: Sender<EngineCommand>,
    event_rx: Receiver<EngineEvent>,
    stop_flag: Arc<AtomicBool>,
    busy: Arc<AtomicBool>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Engine {
    pub fn start() -> Self {
        let (cmd_tx, cmd_rx) = mpsc::channel();
        let (event_tx, event_rx) = mpsc::channel();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let busy = Arc::new(AtomicBool::new(false));
        let stop_worker = Arc::clone(&stop_flag);
        let busy_worker = Arc::clone(&busy);
        let join = thread::Builder::new()
            .name("lan-ip-guard-engine".into())
            .spawn(move || worker_loop(cmd_rx, event_tx, stop_worker, busy_worker))
            .expect("无法启动保留工作线程");
        Self {
            cmd_tx,
            event_rx,
            stop_flag,
            busy,
            join: Mutex::new(Some(join)),
        }
    }

    pub fn send(&self, cmd: EngineCommand) {
        if matches!(cmd, EngineCommand::Start { .. }) {
            self.busy.store(true, Ordering::SeqCst);
        }
        if matches!(cmd, EngineCommand::Stop | EngineCommand::Shutdown) {
            self.stop_flag.store(true, Ordering::SeqCst);
        }
        let _ = self.cmd_tx.send(cmd);
    }

    pub fn clear_stop(&self) {
        self.stop_flag.store(false, Ordering::SeqCst);
    }

    pub fn request_stop(&self) {
        self.send(EngineCommand::Stop);
    }

    pub fn wait_until_idle(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if !self.busy.load(Ordering::SeqCst) {
                return true;
            }
            thread::sleep(Duration::from_millis(40));
        }
        !self.busy.load(Ordering::SeqCst)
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
        self.stop_flag.store(true, Ordering::SeqCst);
        let _ = self.cmd_tx.send(EngineCommand::Shutdown);
        if let Ok(mut join) = self.join.lock() {
            if let Some(handle) = join.take() {
                let _ = handle.join();
            }
        }
    }
}

fn stop_now(stop_flag: &AtomicBool) -> bool {
    stop_flag.load(Ordering::SeqCst)
}

fn poll_control(
    cmd_rx: &Receiver<EngineCommand>,
    pending: &mut Vec<EngineCommand>,
    stop_flag: &AtomicBool,
) -> bool {
    loop {
        match cmd_rx.try_recv() {
            Ok(EngineCommand::Stop) => {
                stop_flag.store(true, Ordering::SeqCst);
                pending.push(EngineCommand::Stop);
            }
            Ok(EngineCommand::Shutdown) => {
                stop_flag.store(true, Ordering::SeqCst);
                pending.push(EngineCommand::Shutdown);
            }
            Ok(other) => pending.push(other),
            Err(mpsc::TryRecvError::Empty) => break,
            Err(mpsc::TryRecvError::Disconnected) => {
                stop_flag.store(true, Ordering::SeqCst);
                break;
            }
        }
    }
    stop_now(stop_flag)
}

/// 启动阶段逐条处理。一旦停止，不再处理后续条目，并释放已经占用的条目。
pub fn run_start_claim_loop<C, R>(
    items: &[String],
    stop_flag: &AtomicBool,
    mut claim: C,
    mut release: R,
) -> (Vec<String>, Vec<String>, bool)
where
    C: FnMut(&str) -> bool,
    R: FnMut(&[String]),
{
    let mut processed = Vec::new();
    let mut held = Vec::new();
    for item in items {
        if stop_now(stop_flag) {
            release(&held);
            return (processed, held, true);
        }
        processed.push(item.clone());
        if claim(item) {
            held.push(item.clone());
        }
        if stop_now(stop_flag) {
            release(&held);
            return (processed, held, true);
        }
    }
    (processed, held, false)
}

fn worker_loop(
    cmd_rx: Receiver<EngineCommand>,
    event_tx: Sender<EngineEvent>,
    stop_flag: Arc<AtomicBool>,
    busy: Arc<AtomicBool>,
) {
    let mut running = false;
    let mut iface: Option<NetInterface> = None;
    let mut held: HashMap<Ipv4Addr, HeldAddress> = HashMap::new();
    let mut notes: HashMap<Ipv4Addr, String> = HashMap::new();
    let mut l2: Option<L2Guard> = None;
    let mut mac_mode = MacMode::Local;
    let mut last_monitor = Instant::now();
    // 仅在冲突监测把地址全部清掉时自动结束会话。用户停用最后一条时保持运行，便于再启用。
    let mut stop_when_empty = false;
    let mut pending: Vec<EngineCommand> = Vec::new();

    loop {
        let timeout = if running {
            Duration::from_millis(100)
        } else {
            Duration::from_millis(400)
        };
        let next = if pending.is_empty() {
            cmd_rx.recv_timeout(timeout)
        } else {
            Ok(pending.remove(0))
        };
        match next {
            Ok(EngineCommand::Start {
                interface_id,
                addresses,
                mac_mode: start_mode,
            }) => {
                if running {
                    emit_log(&event_tx, "已经在保留中，请先停止。");
                    continue;
                }
                if stop_now(&stop_flag) {
                    busy.store(false, Ordering::SeqCst);
                    let _ = event_tx.send(EngineEvent::Running(false));
                    emit_log(&event_tx, "启动前已收到停止请求。");
                    continue;
                }
                busy.store(true, Ordering::SeqCst);
                let _ = event_tx.send(EngineEvent::Running(true));
                emit_log(&event_tx, "正在逐个探测并保留地址，可随时停止。");
                match begin_reserve(
                    &event_tx,
                    &interface_id,
                    &addresses,
                    start_mode,
                    &stop_flag,
                    &cmd_rx,
                    &mut pending,
                ) {
                    Ok((selected, claimed, note_map, guard)) => {
                        iface = Some(selected);
                        held = claimed;
                        notes = note_map;
                        l2 = guard;
                        mac_mode = start_mode;
                        if stop_now(&stop_flag) {
                            release_all(&event_tx, iface.as_ref(), &mut held, &notes, &mut l2);
                            running = false;
                            stop_when_empty = false;
                            iface = None;
                            busy.store(false, Ordering::SeqCst);
                            let _ = event_tx.send(EngineEvent::Running(false));
                            emit_log(&event_tx, "已停止保留并释放地址。");
                        } else {
                            running = !held.is_empty();
                            stop_when_empty = running;
                            busy.store(running, Ordering::SeqCst);
                            let _ = event_tx.send(EngineEvent::Running(running));
                            last_monitor = Instant::now();
                            if running {
                                if mac_mode == MacMode::RandomPerIp {
                                    emit_log(
                                        &event_tx,
                                        "保留已启动。随机 MAC 模式由程序直接应答 ARP 与 ping，停止后会关闭二层收发。",
                                    );
                                } else {
                                    emit_log(&event_tx, "保留已启动。停止后会释放本程序添加的地址。");
                                }
                            } else {
                                emit_log(&event_tx, "没有成功保留任何地址。");
                            }
                        }
                    }
                    Err(err) => {
                        emit_log(&event_tx, &err);
                        busy.store(false, Ordering::SeqCst);
                        let _ = event_tx.send(EngineEvent::Running(false));
                    }
                }
            }
            Ok(EngineCommand::SetEnabled { request, enabled }) => {
                if !running {
                    continue;
                }
                apply_enabled_change(
                    &event_tx,
                    iface.as_ref(),
                    mac_mode,
                    &mut held,
                    &mut notes,
                    &mut l2,
                    &request,
                    enabled,
                    &stop_flag,
                    &cmd_rx,
                    &mut pending,
                );
                if enabled {
                    stop_when_empty = true;
                } else if held.is_empty() {
                    stop_when_empty = false;
                }
            }
            Ok(EngineCommand::ReleaseOne { ip }) => {
                if !running {
                    continue;
                }
                release_one(
                    &event_tx,
                    iface.as_ref(),
                    &mut held,
                    &notes,
                    l2.as_ref(),
                    &ip,
                    AddressStatus::Idle,
                    "已释放。",
                );
            }
            Ok(EngineCommand::Stop) => {
                stop_flag.store(true, Ordering::SeqCst);
                release_all(&event_tx, iface.as_ref(), &mut held, &notes, &mut l2);
                running = false;
                stop_when_empty = false;
                iface = None;
                busy.store(false, Ordering::SeqCst);
                let _ = event_tx.send(EngineEvent::Running(false));
                emit_log(&event_tx, "已停止保留并释放地址。");
            }
            Ok(EngineCommand::Shutdown) => {
                stop_flag.store(true, Ordering::SeqCst);
                release_all(&event_tx, iface.as_ref(), &mut held, &notes, &mut l2);
                busy.store(false, Ordering::SeqCst);
                break;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                stop_flag.store(true, Ordering::SeqCst);
                release_all(&event_tx, iface.as_ref(), &mut held, &notes, &mut l2);
                busy.store(false, Ordering::SeqCst);
                break;
            }
        }

        if running && stop_now(&stop_flag) {
            release_all(&event_tx, iface.as_ref(), &mut held, &notes, &mut l2);
            running = false;
            stop_when_empty = false;
            iface = None;
            busy.store(false, Ordering::SeqCst);
            let _ = event_tx.send(EngineEvent::Running(false));
            emit_log(&event_tx, "已停止保留并释放地址。");
            continue;
        }

        if running {
            if let (Some(selected), Some(guard)) = (iface.as_ref(), l2.as_ref()) {
                apply_l2_conflicts(&event_tx, selected, guard, &mut held, &notes);
            }
        }

        if running && last_monitor.elapsed() >= Duration::from_secs(3) {
            if let Some(selected) = iface.clone() {
                monitor_once(
                    &event_tx,
                    &selected,
                    &mut held,
                    &notes,
                    l2.as_ref(),
                    &stop_flag,
                );
            }
            last_monitor = Instant::now();
            if held.is_empty() && stop_when_empty {
                running = false;
                l2 = None;
                let _ = event_tx.send(EngineEvent::Running(false));
                emit_log(&event_tx, "全部地址都已不再保留。");
            }
        }
    }
}

fn begin_reserve(
    event_tx: &Sender<EngineEvent>,
    interface_id: &str,
    addresses: &[ReserveRequest],
    mac_mode: MacMode,
    stop_flag: &AtomicBool,
    cmd_rx: &Receiver<EngineCommand>,
    pending: &mut Vec<EngineCommand>,
) -> Result<
    (
        NetInterface,
        HashMap<Ipv4Addr, HeldAddress>,
        HashMap<Ipv4Addr, String>,
        Option<L2Guard>,
    ),
    String,
> {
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

    if enabled_requests(addresses).is_empty() {
        return Err("请至少允许一条地址。".into());
    }

    if poll_control(cmd_rx, pending, stop_flag) {
        return Ok((selected, HashMap::new(), HashMap::new(), None));
    }

    let mut l2 = None;
    if mac_mode == MacMode::RandomPerIp {
        l2 = Some(L2Guard::start(selected.clone())?);
        emit_log(
            event_tx,
            "已启动随机 MAC 二层应答。该模式仅建议用于有线以太网。",
        );
        if poll_control(cmd_rx, pending, stop_flag) {
            emit_log(event_tx, "收到停止请求，中止后续地址探测。");
            return Ok((selected, HashMap::new(), HashMap::new(), None));
        }
    }

    let mut held = HashMap::new();
    let mut notes = HashMap::new();

    for item in addresses {
        if poll_control(cmd_rx, pending, stop_flag) {
            emit_log(event_tx, "收到停止请求，中止后续地址探测。");
            break;
        }
        if !item.enabled {
            emit_status(
                event_tx,
                &item.ip,
                &item.note,
                AddressStatus::Disabled,
                None,
                "该地址已设为不允许，不会探测或保留。",
            );
            continue;
        }
        claim_one(
            event_tx,
            &selected,
            item,
            mac_mode,
            l2.as_ref(),
            &mut held,
            &mut notes,
            stop_flag,
            cmd_rx,
            pending,
        );
        if poll_control(cmd_rx, pending, stop_flag) {
            emit_log(event_tx, "收到停止请求，中止后续地址探测。");
            break;
        }
    }

    if held.values().all(|item| !item.random_mode) {
        l2 = None;
    }

    Ok((selected, held, notes, l2))
}

fn claim_one(
    event_tx: &Sender<EngineEvent>,
    selected: &NetInterface,
    item: &ReserveRequest,
    mac_mode: MacMode,
    l2: Option<&L2Guard>,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    notes: &mut HashMap<Ipv4Addr, String>,
    stop_flag: &AtomicBool,
    cmd_rx: &Receiver<EngineCommand>,
    pending: &mut Vec<EngineCommand>,
) {
    if poll_control(cmd_rx, pending, stop_flag) {
        return;
    }
    let ip_text = &item.ip;
    let note = &item.note;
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
            return;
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

    let net = match validate_reservation_ip(ip, selected) {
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
            return;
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
                reply_mac: selected.mac,
                random_mode: false,
            },
        );
        return;
    }

    let observation = match platform::probe_with_stop(selected, ip, Some(stop_flag)) {
        Ok(obs) => obs,
        Err(err) => {
            if err == "已停止" || stop_now(stop_flag) {
                return;
            }
            emit_status(
                event_tx,
                &ip.to_string(),
                note,
                AddressStatus::Error,
                None,
                &format!("探测失败：{err}"),
            );
            return;
        }
    };
    if poll_control(cmd_rx, pending, stop_flag) {
        return;
    }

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
                    reply_mac: selected.mac,
                    random_mode: false,
                },
            );
        }
        ClaimDecision::Claim => {
            if mac_mode == MacMode::RandomPerIp {
                claim_random(
                    event_tx,
                    selected,
                    ip,
                    net,
                    note,
                    item.mac.as_deref(),
                    l2,
                    held,
                    stop_flag,
                );
            } else {
                claim_local(event_tx, selected, ip, net, note, held, stop_flag);
            }
        }
    }
}

fn apply_enabled_change(
    event_tx: &Sender<EngineEvent>,
    iface: Option<&NetInterface>,
    mac_mode: MacMode,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    notes: &mut HashMap<Ipv4Addr, String>,
    l2: &mut Option<L2Guard>,
    request: &ReserveRequest,
    enabled: bool,
    stop_flag: &AtomicBool,
    cmd_rx: &Receiver<EngineCommand>,
    pending: &mut Vec<EngineCommand>,
) {
    match runtime_enabled_action(true, enabled) {
        RuntimeEnabledAction::PersistOnly => {}
        RuntimeEnabledAction::ReleaseOne => {
            notes_for_request(notes, request);
            release_one(
                event_tx,
                iface,
                held,
                notes,
                l2.as_ref(),
                &request.ip,
                AddressStatus::Disabled,
                "该地址已设为不允许，已停止保留。",
            );
            emit_log(
                event_tx,
                &format!("{} 已设为不允许，已停止对该地址的保留。", request.ip),
            );
        }
        RuntimeEnabledAction::ClaimOne => {
            let Some(selected) = iface else {
                emit_log(event_tx, "当前没有可用网卡，无法启用该地址。");
                return;
            };
            if let Ok(ip) = parse_ipv4_token(&request.ip) {
                if held.contains_key(&ip) {
                    emit_log(event_tx, &format!("{} 已在保留中。", request.ip));
                    return;
                }
            }
            if mac_mode == MacMode::RandomPerIp && l2.is_none() {
                match L2Guard::start(selected.clone()) {
                    Ok(guard) => {
                        *l2 = Some(guard);
                        emit_log(event_tx, "已重新启动随机 MAC 二层应答。");
                    }
                    Err(err) => {
                        emit_status(
                            event_tx,
                            &request.ip,
                            &request.note,
                            AddressStatus::Error,
                            None,
                            &err,
                        );
                        return;
                    }
                }
            }
            claim_one(
                event_tx,
                selected,
                request,
                mac_mode,
                l2.as_ref(),
                held,
                notes,
                stop_flag,
                cmd_rx,
                pending,
            );
            emit_log(event_tx, &format!("{} 已设为允许，正在探测并加入保留。", request.ip));
        }
    }
}

fn notes_for_request(notes: &mut HashMap<Ipv4Addr, String>, request: &ReserveRequest) {
    if let Ok(ip) = parse_ipv4_token(&request.ip) {
        notes.insert(ip, request.note.clone());
    }
}

fn release_one(
    event_tx: &Sender<EngineEvent>,
    iface: Option<&NetInterface>,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    notes: &HashMap<Ipv4Addr, String>,
    l2: Option<&L2Guard>,
    ip_text: &str,
    status: AddressStatus,
    detail: &str,
) {
    let Ok(ip) = parse_ipv4_token(ip_text) else {
        emit_status(
            event_tx,
            ip_text,
            "",
            AddressStatus::Error,
            None,
            "地址格式无效，无法释放。",
        );
        return;
    };
    let note = notes.get(&ip).cloned().unwrap_or_default();
    let Some(item) = held.get(&ip).map(|held_item| HeldAddress {
        ip: held_item.ip,
        net: held_item.net,
        added_by_us: held_item.added_by_us,
        reply_mac: held_item.reply_mac,
        random_mode: held_item.random_mode,
    }) else {
        emit_status(event_tx, ip_text, &note, status, None, detail);
        return;
    };
    if item.added_by_us {
        let Some(iface) = iface else {
            emit_status(
                event_tx,
                ip_text,
                &note,
                AddressStatus::Error,
                None,
                "当前没有可用网卡，无法释放该地址。",
            );
            return;
        };
        if let Err(err) = platform::remove_secondary_ipv4(iface, item.ip, item.net) {
            emit_status(
                event_tx,
                ip_text,
                &note,
                AddressStatus::Error,
                None,
                &format!("释放失败：{err}"),
            );
            return;
        }
    }
    if item.random_mode {
        if let Some(guard) = l2 {
            guard.deactivate(item.ip);
        }
    }
    held.remove(&ip);
    emit_status(event_tx, ip_text, &note, status, None, detail);
}

fn claim_local(
    event_tx: &Sender<EngineEvent>,
    selected: &NetInterface,
    ip: Ipv4Addr,
    net: Ipv4Net,
    note: &str,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    stop_flag: &AtomicBool,
) {
    if stop_now(stop_flag) {
        return;
    }
    if !platform::is_elevated() {
        emit_status(
            event_tx,
            &ip.to_string(),
            note,
            AddressStatus::Error,
            None,
            platform::privilege_hint(),
        );
        return;
    }
    match platform::add_secondary_ipv4_with_stop(selected, ip, net, Some(stop_flag)) {
        Ok(()) => {
            if stop_now(stop_flag) {
                let _ = platform::remove_secondary_ipv4(selected, ip, net);
                return;
            }
            if platform::sleep_interruptible(Some(stop_flag), Duration::from_millis(250)) {
                let _ = platform::remove_secondary_ipv4(selected, ip, net);
                return;
            }
            match platform::probe_with_stop(selected, ip, Some(stop_flag)) {
                Ok(obs) => match classify_monitor_allowed(&[selected.mac], obs) {
                    MonitorVerdict::Conflict { mac } => {
                        let _ = platform::remove_secondary_ipv4(selected, ip, net);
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
                                reply_mac: selected.mac,
                                random_mode: false,
                            },
                        );
                    }
                },
                Err(err) => {
                    if err == "已停止" || stop_now(stop_flag) {
                        let _ = platform::remove_secondary_ipv4(selected, ip, net);
                        return;
                    }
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
                            reply_mac: selected.mac,
                            random_mode: false,
                        },
                    );
                }
            }
        }
        Err(err) => {
            if err == "已停止" || stop_now(stop_flag) {
                return;
            }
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

fn claim_random(
    event_tx: &Sender<EngineEvent>,
    selected: &NetInterface,
    ip: Ipv4Addr,
    net: Ipv4Net,
    note: &str,
    mac_text: Option<&str>,
    l2: Option<&L2Guard>,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    stop_flag: &AtomicBool,
) {
    if stop_now(stop_flag) {
        return;
    }
    let Some(guard) = l2 else {
        emit_status(
            event_tx,
            &ip.to_string(),
            note,
            AddressStatus::Error,
            None,
            "随机 MAC 模式未能启动二层应答。",
        );
        return;
    };
    let Some(virtual_mac) = mac_text.and_then(MacAddr::parse) else {
        emit_status(
            event_tx,
            &ip.to_string(),
            note,
            AddressStatus::Error,
            None,
            "该地址还没有可用的随机 MAC。",
        );
        return;
    };
    guard.activate(ip, virtual_mac);
    if let Err(err) = guard.announce(selected, ip, virtual_mac) {
        emit_log(event_tx, &format!("{ip} 发送 ARP 通告失败：{err}"));
    }
    if platform::sleep_interruptible(Some(stop_flag), Duration::from_millis(200)) {
        guard.deactivate(ip);
        return;
    }
    match platform::probe_with_stop(selected, ip, Some(stop_flag)) {
        Ok(obs) => match classify_monitor_allowed(&[selected.mac, virtual_mac], obs) {
            MonitorVerdict::Conflict { mac } => {
                guard.deactivate(ip);
                let detail = match mac {
                    Some(mac) => format!("声明后发现冲突，已停止应答。对方 MAC：{mac}"),
                    None => "声明后发现冲突，已停止应答。".to_string(),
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
                    Some(virtual_mac),
                    &format!("已用虚拟 MAC {virtual_mac} 保留。程序会应答该地址的 ARP 与 ping。"),
                );
                held.insert(
                    ip,
                    HeldAddress {
                        ip,
                        net,
                        added_by_us: false,
                        reply_mac: virtual_mac,
                        random_mode: true,
                    },
                );
            }
        },
        Err(err) => {
            if err == "已停止" || stop_now(stop_flag) {
                guard.deactivate(ip);
                return;
            }
            emit_status(
                event_tx,
                &ip.to_string(),
                note,
                AddressStatus::Reserved,
                Some(virtual_mac),
                &format!("已开始用虚拟 MAC 应答，但复查探测失败：{err}"),
            );
            held.insert(
                ip,
                HeldAddress {
                    ip,
                    net,
                    added_by_us: false,
                    reply_mac: virtual_mac,
                    random_mode: true,
                },
            );
        }
    }
}

fn apply_l2_conflicts(
    event_tx: &Sender<EngineEvent>,
    iface: &NetInterface,
    guard: &L2Guard,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    notes: &HashMap<Ipv4Addr, String>,
) {
    for conflict in guard.poll_conflicts() {
        let Some(item) = held.remove(&conflict.ip) else {
            continue;
        };
        let note = notes.get(&conflict.ip).cloned().unwrap_or_default();
        if item.added_by_us {
            let _ = platform::remove_secondary_ipv4(iface, item.ip, item.net);
        }
        let detail = format!(
            "检测到冲突，已停止对该地址的保留。对方 MAC：{}",
            conflict.mac
        );
        emit_status(
            event_tx,
            &conflict.ip.to_string(),
            &note,
            AddressStatus::Conflict,
            Some(conflict.mac),
            &detail,
        );
        emit_log(event_tx, &format!("{} {detail}", conflict.ip));
    }
}

fn monitor_once(
    event_tx: &Sender<EngineEvent>,
    iface: &NetInterface,
    held: &mut HashMap<Ipv4Addr, HeldAddress>,
    notes: &HashMap<Ipv4Addr, String>,
    l2: Option<&L2Guard>,
    stop_flag: &AtomicBool,
) {
    let snapshot: Vec<HeldAddress> = held
        .values()
        .map(|item| HeldAddress {
            ip: item.ip,
            net: item.net,
            added_by_us: item.added_by_us,
            reply_mac: item.reply_mac,
            random_mode: item.random_mode,
        })
        .collect();

    for item in snapshot {
        if stop_now(stop_flag) {
            return;
        }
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

        match platform::probe_with_stop(iface, item.ip, Some(stop_flag)) {
            Ok(obs) => match classify_monitor_allowed(&[iface.mac, item.reply_mac], obs) {
                MonitorVerdict::StillOurs => {
                    let detail = if item.random_mode {
                        format!("保留中，ARP 由虚拟 MAC {} 应答。", item.reply_mac)
                    } else {
                        "保留中，ARP 仍由本机应答。".to_string()
                    };
                    emit_status(
                        event_tx,
                        &item.ip.to_string(),
                        &note,
                        AddressStatus::Reserved,
                        Some(item.reply_mac),
                        &detail,
                    );
                }
                MonitorVerdict::NoReply => {
                    emit_status(
                        event_tx,
                        &item.ip.to_string(),
                        &note,
                        AddressStatus::Reserved,
                        Some(item.reply_mac),
                        "保留中，本轮探测未收到应答。请检查网卡与链路。",
                    );
                }
                MonitorVerdict::Conflict { mac } => {
                    if item.added_by_us {
                        let _ = platform::remove_secondary_ipv4(iface, item.ip, item.net);
                    }
                    if item.random_mode {
                        if let Some(guard) = l2 {
                            guard.deactivate(item.ip);
                        }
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
                if err == "已停止" || stop_now(stop_flag) {
                    return;
                }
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
    l2: &mut Option<L2Guard>,
) {
    *l2 = None;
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
            reply_mac: item.reply_mac,
            random_mode: item.random_mode,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn request(ip: &str, enabled: bool) -> ReserveRequest {
        ReserveRequest {
            ip: ip.into(),
            note: String::new(),
            mac: None,
            enabled,
        }
    }

    #[test]
    fn start_only_keeps_enabled_requests() {
        let addresses = vec![
            request("192.168.1.50", true),
            request("192.168.1.51", false),
            request("192.168.1.52", true),
        ];
        let selected = enabled_requests(&addresses);
        assert_eq!(selected.len(), 2);
        assert_eq!(selected[0].ip, "192.168.1.50");
        assert_eq!(selected[1].ip, "192.168.1.52");
        assert!(selected.iter().all(|item| item.enabled));
    }

    #[test]
    fn only_one_or_few_enabled_entries_are_reserved() {
        let addresses = vec![
            request("192.168.1.2", false),
            request("192.168.1.9", true),
            request("192.168.1.10", false),
            request("192.168.1.20", true),
            request("192.168.1.30", false),
        ];
        let selected = enabled_requests(&addresses);
        assert_eq!(
            selected.iter().map(|item| item.ip.as_str()).collect::<Vec<_>>(),
            vec!["192.168.1.9", "192.168.1.20"]
        );

        let only_one = vec![
            request("192.168.1.2", false),
            request("192.168.1.10", true),
            request("192.168.1.20", false),
        ];
        let selected_one = enabled_requests(&only_one);
        assert_eq!(selected_one.len(), 1);
        assert_eq!(selected_one[0].ip, "192.168.1.10");
    }

    #[test]
    fn bulk_disable_then_enable_one_selects_only_that_entry() {
        let mut addresses = vec![
            request("192.168.1.2", true),
            request("192.168.1.10", true),
            request("192.168.1.20", true),
        ];
        for item in &mut addresses {
            item.enabled = false;
        }
        assert!(enabled_requests(&addresses).is_empty());
        addresses[1].enabled = true;
        let selected = enabled_requests(&addresses);
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].ip, "192.168.1.10");
        assert_eq!(
            runtime_enabled_action(true, false),
            RuntimeEnabledAction::ReleaseOne
        );
        assert_eq!(
            runtime_enabled_action(true, true),
            RuntimeEnabledAction::ClaimOne
        );
    }

    #[test]
    fn all_disabled_requests_are_filtered_out() {
        let addresses = vec![request("192.168.1.50", false), request("192.168.1.51", false)];
        assert!(enabled_requests(&addresses).is_empty());
    }

    #[test]
    fn runtime_toggle_releases_or_claims_without_touching_others() {
        assert_eq!(
            runtime_enabled_action(false, false),
            RuntimeEnabledAction::PersistOnly
        );
        assert_eq!(
            runtime_enabled_action(false, true),
            RuntimeEnabledAction::PersistOnly
        );
        assert_eq!(
            runtime_enabled_action(true, false),
            RuntimeEnabledAction::ReleaseOne
        );
        assert_eq!(
            runtime_enabled_action(true, true),
            RuntimeEnabledAction::ClaimOne
        );
    }

    #[test]
    fn disabled_status_label_is_clear() {
        assert_eq!(AddressStatus::Disabled.label(), "不允许");
    }

    #[test]
    fn start_probe_stops_immediately_and_releases_only_added() {
        let stop = AtomicBool::new(false);
        let items = vec![
            "192.168.1.2".to_string(),
            "192.168.1.9".to_string(),
            "192.168.1.10".to_string(),
        ];
        let mut released = Vec::new();
        let (processed, held, stopped) = run_start_claim_loop(
            &items,
            &stop,
            |ip| {
                if ip == "192.168.1.2" {
                    stop.store(true, Ordering::SeqCst);
                    true
                } else {
                    panic!("停止后不应继续探测 {ip}");
                }
            },
            |claimed| released = claimed.to_vec(),
        );
        assert!(stopped);
        assert_eq!(processed, vec!["192.168.1.2".to_string()]);
        assert_eq!(held, vec!["192.168.1.2".to_string()]);
        assert_eq!(released, vec!["192.168.1.2".to_string()]);
    }

    #[test]
    fn start_probe_without_stop_processes_every_item() {
        let stop = AtomicBool::new(false);
        let items = vec!["192.168.1.2".to_string(), "192.168.1.10".to_string()];
        let mut released = false;
        let (processed, held, stopped) = run_start_claim_loop(
            &items,
            &stop,
            |_| true,
            |_| released = true,
        );
        assert!(!stopped);
        assert!(!released);
        assert_eq!(processed, items);
        assert_eq!(held, items);
    }

    #[test]
    fn interruptible_sleep_returns_quickly_after_stop() {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            stop_thread.store(true, Ordering::SeqCst);
        });
        let started = Instant::now();
        assert!(platform::sleep_interruptible(
            Some(stop.as_ref()),
            Duration::from_secs(3)
        ));
        assert!(started.elapsed() < Duration::from_millis(400));
    }

    #[test]
    fn start_probe_stop_before_first_item_releases_nothing() {
        let stop = AtomicBool::new(true);
        let items = vec!["192.168.1.2".to_string(), "192.168.1.9".to_string()];
        let mut released = Vec::new();
        let (processed, held, stopped) = run_start_claim_loop(
            &items,
            &stop,
            |ip| panic!("停止后不应探测 {ip}"),
            |claimed| released = claimed.to_vec(),
        );
        assert!(stopped);
        assert!(processed.is_empty());
        assert!(held.is_empty());
        assert!(released.is_empty());
    }

    #[test]
    fn engine_stop_during_start_returns_idle_quickly() {
        let engine = Engine::start();
        engine.clear_stop();
        engine.send(EngineCommand::Start {
            interface_id: "missing-iface".into(),
            addresses: vec![request("192.168.1.2", true), request("192.168.1.9", true)],
            mac_mode: MacMode::Local,
        });
        engine.request_stop();
        let started = Instant::now();
        assert!(engine.wait_until_idle(Duration::from_secs(2)));
        assert!(started.elapsed() < Duration::from_secs(2));
        let events = engine.poll();
        assert!(events.iter().any(|event| matches!(event, EngineEvent::Running(false))));
    }
}
