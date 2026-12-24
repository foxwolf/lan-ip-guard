use std::collections::HashMap;
use std::path::PathBuf;

use eframe::egui::{self, Color32, RichText};
use lan_ip_guard::config::{
    assign_missing_macs, config_path, enabled_count, load_config, save_config, set_all_enabled,
    sort_address_entries, AddressEntry, AppConfig, MacMode,
};
use lan_ip_guard::engine::{
    AddressRuntime, AddressStatus, Engine, EngineCommand, EngineEvent, ReserveRequest,
};
use lan_ip_guard::iface::{list_interfaces, NetInterface};
use lan_ip_guard::iface::find_iface;
use lan_ip_guard::parse::{parse_ipv4_token, plan_batch_add, MAX_BATCH_ADDRESSES};
use lan_ip_guard::platform::{is_elevated, privilege_hint};

pub struct GuardApp {
    engine: Engine,
    interfaces: Vec<NetInterface>,
    selected_iface: Option<String>,
    entries: Vec<AddressEntry>,
    mac_mode: MacMode,
    runtime: HashMap<String, AddressRuntime>,
    new_ip: String,
    new_note: String,
    running: bool,
    stopping: bool,
    elevated: bool,
    logs: Vec<String>,
    config_file: PathBuf,
    banner: String,
}

impl GuardApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        setup_fonts(&cc.egui_ctx);
        let config_file = config_path();
        let config = load_config(&config_file).unwrap_or_default();
        let mut app = Self {
            engine: Engine::start(),
            interfaces: Vec::new(),
            selected_iface: config.interface_id.clone(),
            entries: {
                let mut addresses = config.addresses;
                sort_address_entries(&mut addresses);
                addresses
            },
            mac_mode: config.mac_mode,
            runtime: HashMap::new(),
            new_ip: String::new(),
            new_note: String::new(),
            running: false,
            stopping: false,
            elevated: is_elevated(),
            logs: Vec::new(),
            config_file,
            banner: String::new(),
        };
        app.refresh_interfaces();
        if app.mac_mode == MacMode::RandomPerIp && assign_missing_macs(&mut app.entries) {
            app.persist();
        }
        app.push_log(format!("配置文件：{}", app.config_file.display()));
        if !app.elevated {
            app.push_log(privilege_hint().to_string());
        }
        app
    }

    fn refresh_interfaces(&mut self) {
        match list_interfaces() {
            Ok(list) => {
                self.interfaces = list;
                if self
                    .selected_iface
                    .as_ref()
                    .map(|id| self.interfaces.iter().any(|iface| &iface.id == id))
                    != Some(true)
                {
                    self.selected_iface = self
                        .interfaces
                        .iter()
                        .find(|iface| iface.is_up && !iface.ipv4.is_empty())
                        .or_else(|| self.interfaces.first())
                        .map(|iface| iface.id.clone());
                }
                self.banner.clear();
            }
            Err(err) => {
                self.banner = err;
            }
        }
        self.elevated = is_elevated();
    }

    fn persist(&mut self) {
        sort_address_entries(&mut self.entries);
        let config = AppConfig {
            interface_id: self.selected_iface.clone(),
            addresses: self.entries.clone(),
            mac_mode: self.mac_mode,
        };
        if let Err(err) = save_config(&self.config_file, &config) {
            self.push_log(format!("保存配置失败：{err}"));
        }
    }

    fn push_log(&mut self, text: String) {
        self.logs.push(text);
        if self.logs.len() > 200 {
            self.logs.remove(0);
        }
    }

    fn add_addresses(&mut self) {
        let Some(iface_id) = self.selected_iface.clone() else {
            self.push_log("请先选择网卡，再批量添加地址。".into());
            return;
        };
        let Some(iface) = find_iface(&self.interfaces, &iface_id).cloned() else {
            self.push_log("找不到所选网卡，请刷新后重试。".into());
            return;
        };
        let existing: Vec<String> = self.entries.iter().map(|entry| entry.ip.clone()).collect();
        match plan_batch_add(&self.new_ip, &iface, &existing) {
            Ok(plan) => {
                for ip in &plan.skipped_existing {
                    self.push_log(format!("{ip} 已在列表中，已跳过"));
                }
                for (ip, reason) in &plan.rejected {
                    self.push_log(format!("{ip} 未添加：{reason}"));
                }
                let note = self.new_note.trim().to_string();
                let added = plan.accepted.len();
                for ip in plan.accepted {
                    self.entries.push(AddressEntry {
                        ip: ip.to_string(),
                        note: note.clone(),
                        mac: None,
                        enabled: true,
                    });
                }
                if added > 0 {
                    if self.mac_mode == MacMode::RandomPerIp {
                        assign_missing_macs(&mut self.entries);
                    }
                    sort_address_entries(&mut self.entries);
                    self.push_log(format!("已添加 {added} 个地址"));
                    self.new_ip.clear();
                    self.new_note.clear();
                    self.persist();
                } else if plan.skipped_existing.is_empty() && plan.rejected.is_empty() {
                    self.push_log("没有可添加的地址。".into());
                } else {
                    self.push_log("没有新地址被加入列表。".into());
                }
            }
            Err(err) => self.push_log(err.to_string()),
        }
    }

    fn start_reserve(&mut self) {
        let Some(interface_id) = self.selected_iface.clone() else {
            self.push_log("请先选择网卡。".into());
            return;
        };
        if self.entries.is_empty() {
            self.push_log("请先添加要保留的 IPv4 地址。".into());
            return;
        }
        if self.entries.iter().all(|entry| !entry.enabled) {
            self.push_log("请至少允许一条地址。".into());
            return;
        }
        for entry in &self.entries {
            if let Err(err) = parse_ipv4_token(&entry.ip) {
                self.push_log(format!("{}：{err}", entry.ip));
                return;
            }
        }
        if self.mac_mode == MacMode::RandomPerIp {
            assign_missing_macs(&mut self.entries);
        }
        self.persist();
        for entry in &self.entries {
            if !entry.enabled {
                self.runtime.insert(
                    entry.ip.clone(),
                    AddressRuntime {
                        ip: entry.ip.clone(),
                        note: entry.note.clone(),
                        status: AddressStatus::Disabled,
                        mac: None,
                        detail: "该地址已设为不允许，不会探测或保留。".into(),
                    },
                );
            }
        }
        let addresses = self
            .entries
            .iter()
            .map(|entry| ReserveRequest {
                ip: entry.ip.clone(),
                note: entry.note.clone(),
                mac: entry.mac.clone(),
                enabled: entry.enabled,
            })
            .collect();
        self.engine.clear_stop();
        self.running = true;
        self.stopping = false;
        self.engine.send(EngineCommand::Start {
            interface_id,
            addresses,
            mac_mode: self.mac_mode,
        });
        self.push_log("正在逐个探测并保留地址，可随时点击“停止并释放”。".into());
    }

    fn set_entry_enabled(&mut self, idx: usize, enabled: bool) {
        let Some(entry) = self.entries.get_mut(idx) else {
            return;
        };
        if entry.enabled == enabled {
            return;
        }
        entry.enabled = enabled;
        let request = ReserveRequest {
            ip: entry.ip.clone(),
            note: entry.note.clone(),
            mac: entry.mac.clone(),
            enabled,
        };
        let ip = entry.ip.clone();
        let note = entry.note.clone();
        self.persist();
        if !enabled {
            self.runtime.insert(
                ip.clone(),
                AddressRuntime {
                    ip: ip.clone(),
                    note,
                    status: AddressStatus::Disabled,
                    mac: None,
                    detail: if self.running {
                        "该地址已设为不允许，正在停止保留。".into()
                    } else {
                        "该地址已设为不允许，不会探测或保留。".into()
                    },
                },
            );
        } else if !self.running {
            self.runtime.remove(&ip);
        }
        if self.running {
            self.engine.send(EngineCommand::SetEnabled { request, enabled });
        }
        if enabled {
            self.push_log(format!("{ip} 已设为允许"));
        } else {
            self.push_log(format!("{ip} 已设为不允许"));
        }
    }

    fn set_all_entries_enabled(&mut self, enabled: bool) {
        if self.entries.is_empty() {
            self.push_log("当前没有地址可切换。".into());
            return;
        }
        let pending: Vec<ReserveRequest> = self
            .entries
            .iter()
            .filter(|entry| entry.enabled != enabled)
            .map(|entry| ReserveRequest {
                ip: entry.ip.clone(),
                note: entry.note.clone(),
                mac: entry.mac.clone(),
                enabled,
            })
            .collect();
        if pending.is_empty() {
            self.push_log(if enabled {
                "全部地址已经是允许。".into()
            } else {
                "全部地址已经是不允许。".into()
            });
            return;
        }
        set_all_enabled(&mut self.entries, enabled);
        self.persist();
        for request in &pending {
            if enabled {
                if !self.running {
                    self.runtime.remove(&request.ip);
                }
            } else {
                self.runtime.insert(
                    request.ip.clone(),
                    AddressRuntime {
                        ip: request.ip.clone(),
                        note: request.note.clone(),
                        status: AddressStatus::Disabled,
                        mac: None,
                        detail: if self.running {
                            "该地址已设为不允许，正在停止保留。".into()
                        } else {
                            "该地址已设为不允许，不会探测或保留。".into()
                        },
                    },
                );
            }
            if self.running {
                self.engine.send(EngineCommand::SetEnabled {
                    request: request.clone(),
                    enabled,
                });
            }
        }
        if enabled {
            self.push_log(format!("已将 {} 条地址设为允许", pending.len()));
        } else {
            self.push_log(format!("已将 {} 条地址设为不允许", pending.len()));
        }
    }

    fn remove_entry(&mut self, idx: usize) {
        if idx >= self.entries.len() {
            return;
        }
        let removed = self.entries.remove(idx);
        if self.running {
            self.engine.send(EngineCommand::ReleaseOne {
                ip: removed.ip.clone(),
            });
        }
        self.runtime.remove(&removed.ip);
        self.persist();
        self.push_log(format!("已删除 {}", removed.ip));
    }

    fn set_mac_mode(&mut self, mode: MacMode) {
        if self.running || self.mac_mode == mode {
            return;
        }
        self.mac_mode = mode;
        if mode == MacMode::RandomPerIp {
            assign_missing_macs(&mut self.entries);
            self.push_log("已切换到随机 MAC 模式，并为地址分配了虚拟 MAC。".into());
        } else {
            self.push_log("已切换到本机 MAC 模式。".into());
        }
        self.persist();
    }

    fn stop_reserve(&mut self) {
        if self.stopping {
            return;
        }
        self.stopping = true;
        self.engine.request_stop();
        self.push_log("正在停止…".into());
    }

    fn wait_for_release_on_exit(&mut self) {
        self.engine.request_stop();
        let _ = self.engine.wait_until_idle(std::time::Duration::from_secs(20));
        self.drain_events();
    }

    fn drain_events(&mut self) {
        for event in self.engine.poll() {
            match event {
                EngineEvent::Status(runtime) => {
                    self.runtime.insert(runtime.ip.clone(), runtime);
                }
                EngineEvent::Log(text) => self.push_log(text),
                EngineEvent::Running(running) => {
                    self.running = running;
                    if !running {
                        self.stopping = false;
                        for runtime in self.runtime.values_mut() {
                            if runtime.status == AddressStatus::Probing {
                                runtime.status = AddressStatus::Idle;
                                runtime.detail = "已停止。".into();
                            }
                        }
                    }
                }
            }
        }
    }
}

impl eframe::App for GuardApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.drain_events();
        let ctx = ui.ctx().clone();
        if self.running || self.stopping {
            ctx.request_repaint_after(std::time::Duration::from_millis(250));
        }

        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(6.0);
            ui.heading("局域网 IP 防冲突");
            ui.label("在本机保留指定的局域网 IPv4 地址，使这些地址在网络上看起来已被占用，避免其他设备抢用造成冲突。");
            ui.label("开始保留前会先探测；若地址已被其他设备使用，则不会抢占，并显示对方 MAC（如果能读到）。");
            ui.add_space(4.0);
        });

        egui::Panel::bottom("bottom").show(ui, |ui| {
            ui.add_space(4.0);
            ui.label(RichText::new("运行日志").strong());
            egui::ScrollArea::vertical()
                .max_height(120.0)
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    for line in &self.logs {
                        ui.label(line);
                    }
                });
            ui.add_space(4.0);
        });

        egui::CentralPanel::default().show(ui, |ui| {
            if !self.elevated {
                ui.colored_label(
                    Color32::from_rgb(180, 90, 0),
                    format!("当前不是管理员权限。{}", privilege_hint()),
                );
                ui.add_space(6.0);
            } else {
                ui.colored_label(Color32::from_rgb(0, 120, 60), "当前已具备管理员/root 权限，可以添加和释放地址。");
                ui.add_space(6.0);
            }

            if !self.banner.is_empty() {
                ui.colored_label(Color32::RED, &self.banner);
            }

            ui.horizontal(|ui| {
                ui.label("网卡：");
                let selected_text = self
                    .selected_iface
                    .as_ref()
                    .and_then(|id| self.interfaces.iter().find(|iface| &iface.id == id))
                    .map(|iface| iface.summary())
                    .unwrap_or_else(|| "请选择网卡".into());
                let before = self.selected_iface.clone();
                egui::ComboBox::from_id_salt("iface")
                    .width(620.0)
                    .selected_text(selected_text)
                    .show_ui(ui, |ui| {
                        for iface in &self.interfaces {
                            let label = format!(
                                "{}{}",
                                iface.summary(),
                                if iface.is_up { "" } else { "  [未连接]" }
                            );
                            ui.selectable_value(&mut self.selected_iface, Some(iface.id.clone()), label);
                        }
                    });
                if self.selected_iface != before {
                    self.persist();
                }
                if ui.button("刷新网卡").clicked() {
                    self.refresh_interfaces();
                    self.persist();
                }
            });

            ui.horizontal(|ui| {
                if ui.button("保存当前选择").clicked() {
                    self.persist();
                    self.push_log("配置已保存。".into());
                }
                if ui
                    .add_enabled(!self.running && !self.stopping, egui::Button::new("开始保留"))
                    .clicked()
                {
                    self.start_reserve();
                }
                if ui
                    .add_enabled(self.running && !self.stopping, egui::Button::new("停止并释放"))
                    .clicked()
                {
                    self.stop_reserve();
                }
                ui.label(if self.stopping {
                    "正在停止…"
                } else if self.running {
                    "保留进行中。程序会持续监测冲突。"
                } else {
                    "当前未保留。"
                });
                ui.separator();
                ui.label("回应模式：");
                let mut mode = self.mac_mode;
                ui.add_enabled_ui(!self.running, |ui| {
                    egui::ComboBox::from_id_salt("mac_mode")
                        .selected_text(mode.label())
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut mode, MacMode::Local, MacMode::Local.label());
                            ui.selectable_value(
                                &mut mode,
                                MacMode::RandomPerIp,
                                MacMode::RandomPerIp.label(),
                            );
                        });
                });
                if mode != self.mac_mode {
                    self.set_mac_mode(mode);
                }
            });
            if self.mac_mode == MacMode::RandomPerIp {
                ui.label(
                    RichText::new("随机 MAC 模式仅建议用于有线以太网；无线网卡或开启端口安全的交换机可能会丢弃非本机 MAC 帧")
                        .small()
                        .color(Color32::from_rgb(140, 90, 20)),
                );
            }

            ui.separator();
            ui.label(RichText::new("批量添加地址").strong());
            ui.label(format!(
                "可粘贴多行，或用逗号、分号分隔。支持地址段，例如 192.168.1.50-80 或 192.168.1.50-192.168.1.80。一次最多 {} 个地址。",
                MAX_BATCH_ADDRESSES
            ));
            ui.add(
                egui::TextEdit::multiline(&mut self.new_ip)
                    .desired_width(f32::INFINITY)
                    .desired_rows(3)
                    .hint_text("例如：\n192.168.1.50-80\n192.168.1.90, 192.168.1.91"),
            );
            ui.horizontal(|ui| {
                ui.label("备注：");
                ui.add(
                    egui::TextEdit::singleline(&mut self.new_note)
                        .desired_width(220.0)
                        .hint_text("可选，会写到本次加入的每个地址"),
                );
                if ui
                    .add_enabled(!self.running, egui::Button::new("添加"))
                    .clicked()
                {
                    self.add_addresses();
                }
            });

            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("地址列表").strong());
                ui.label(format!(
                    "已允许 {} / 共 {}",
                    enabled_count(&self.entries),
                    self.entries.len()
                ));
                if ui.button("全部允许").clicked() {
                    self.set_all_entries_enabled(true);
                }
                if ui.button("全部不允许").clicked() {
                    self.set_all_entries_enabled(false);
                }
            });
            ui.label("地址很多时，可先全部不允许，再只把需要保留的一台或几台设为允许。");
            let list_height = ui.available_height().max(96.0);
            egui::ScrollArea::vertical()
                .id_salt("addr_list")
                .max_height(list_height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    egui::Grid::new("addr_grid")
                        .striped(true)
                        .num_columns(6)
                        .min_col_width(80.0)
                        .show(ui, |ui| {
                            ui.strong("地址");
                            ui.strong("备注");
                            ui.strong("状态");
                            ui.strong("MAC");
                            ui.strong("说明");
                            ui.strong("操作");
                            ui.end_row();

                            let mut remove_at = None;
                            let mut enable_change = None;
                            let mut notes_changed = false;
                            for (idx, entry) in self.entries.iter_mut().enumerate() {
                                ui.label(&entry.ip);
                                let note_edit = ui.add_enabled(
                                    !self.running,
                                    egui::TextEdit::singleline(&mut entry.note).desired_width(120.0),
                                );
                                if note_edit.changed() {
                                    notes_changed = true;
                                }
                                let runtime = self.runtime.get(&entry.ip);
                                let status = if entry.enabled {
                                    runtime.map(|r| r.status).unwrap_or(AddressStatus::Idle)
                                } else {
                                    AddressStatus::Disabled
                                };
                                let runtime_mac = runtime.and_then(|r| r.mac);
                                let virtual_mac = entry.mac.clone();
                                ui.colored_label(status_color(status), status.label());
                                ui.label(mac_cell(
                                    self.mac_mode,
                                    virtual_mac.as_deref(),
                                    status,
                                    runtime_mac,
                                ));
                                ui.label(if entry.enabled {
                                    runtime
                                        .map(|r| r.detail.as_str())
                                        .unwrap_or("尚未开始保留")
                                } else {
                                    "该地址已设为不允许，不会探测或保留"
                                });
                                ui.horizontal(|ui| {
                                    ui.set_min_width(220.0);
                                    if ui.selectable_label(entry.enabled, "允许").clicked()
                                        && !entry.enabled
                                    {
                                        enable_change = Some((idx, true));
                                    }
                                    if ui.selectable_label(!entry.enabled, "不允许").clicked()
                                        && entry.enabled
                                    {
                                        enable_change = Some((idx, false));
                                    }
                                    if ui.button("删除").clicked() {
                                        remove_at = Some(idx);
                                    }
                                });
                                ui.end_row();
                            }
                            if let Some((idx, enabled)) = enable_change {
                                self.set_entry_enabled(idx, enabled);
                            } else if let Some(idx) = remove_at {
                                self.remove_entry(idx);
                            } else if notes_changed {
                                self.persist();
                            }
                        });
                });
        });

        if ctx.input(|i| i.viewport().close_requested()) {
            self.wait_for_release_on_exit();
            self.persist();
        }
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.wait_for_release_on_exit();
        self.persist();
    }
}

fn mac_cell(
    mode: MacMode,
    virtual_mac: Option<&str>,
    status: AddressStatus,
    runtime_mac: Option<lan_ip_guard::iface::MacAddr>,
) -> String {
    if status == AddressStatus::Conflict {
        return runtime_mac
            .map(|mac| format!("对方 {mac}"))
            .unwrap_or_else(|| "-".into());
    }
    if mode == MacMode::RandomPerIp {
        if let Some(mac) = virtual_mac {
            return format!("虚拟 {mac}");
        }
    }
    runtime_mac
        .map(|mac| mac.to_string())
        .unwrap_or_else(|| "-".into())
}

fn status_color(status: AddressStatus) -> Color32 {
    match status {
        AddressStatus::Idle => Color32::GRAY,
        AddressStatus::Probing => Color32::from_rgb(40, 90, 180),
        AddressStatus::Reserved => Color32::from_rgb(0, 130, 70),
        AddressStatus::Conflict => Color32::from_rgb(190, 80, 0),
        AddressStatus::Error => Color32::from_rgb(180, 30, 30),
        AddressStatus::Disabled => Color32::from_rgb(120, 120, 120),
    }
}

fn setup_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    if let Some((bytes, index)) = load_cjk_font() {
        fonts.font_data.insert(
            "cjk".into(),
            std::sync::Arc::new(egui::FontData::from_blob(
                std::sync::Arc::new(bytes),
                index,
            )),
        );
        if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
            family.insert(0, "cjk".into());
        }
        if let Some(family) = fonts.families.get_mut(&egui::FontFamily::Monospace) {
            family.insert(0, "cjk".into());
        }
        ctx.set_fonts(fonts);
    }
}

fn load_cjk_font() -> Option<(Vec<u8>, u32)> {
    let candidates: &[(&str, u32)] = &[
        ("C:\\Windows\\Fonts\\msyh.ttc", 0),
        ("C:\\Windows\\Fonts\\msyh.ttf", 0),
        ("C:\\Windows\\Fonts\\simhei.ttf", 0),
        ("C:\\Windows\\Fonts\\simsun.ttc", 0),
        ("C:\\Windows\\Fonts\\msyhbd.ttc", 0),
        ("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc", 2),
        ("/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc", 2),
        ("/usr/share/fonts/opentype/noto/NotoSansCJKsc-Regular.otf", 0),
        ("/System/Library/Fonts/STHeiti Light.ttc", 0),
    ];
    for (path, index) in candidates {
        if let Ok(bytes) = std::fs::read(path) {
            return Some((bytes, *index));
        }
    }
    None
}
