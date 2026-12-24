use std::collections::HashMap;
use std::path::PathBuf;

use eframe::egui::{self, Align2, Color32, RichText, Vec2};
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListFilter {
    All,
    Enabled,
    Disabled,
    Conflict,
}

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
    show_add_dialog: bool,
    show_help: bool,
    show_clear_confirm: bool,
    show_delete_disabled_confirm: bool,
    log_expanded: bool,
    search: String,
    list_filter: ListFilter,
    add_feedback: String,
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
            show_add_dialog: false,
            show_help: false,
            show_clear_confirm: false,
            show_delete_disabled_confirm: false,
            log_expanded: false,
            search: String::new(),
            list_filter: ListFilter::All,
            add_feedback: String::new(),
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

    fn open_add_dialog(&mut self) {
        self.show_add_dialog = true;
        self.add_feedback.clear();
    }

    fn add_preview(&self) -> String {
        if self.new_ip.trim().is_empty() {
            return format!(
                "支持单条、逗号/分号/换行，以及 192.168.1.50-80 这类地址段。一次最多 {} 个。",
                MAX_BATCH_ADDRESSES
            );
        }
        let Some(iface_id) = self.selected_iface.as_ref() else {
            return "请先选择网卡，再添加地址。".into();
        };
        let Some(iface) = find_iface(&self.interfaces, iface_id) else {
            return "找不到所选网卡，请刷新后重试。".into();
        };
        let existing: Vec<String> = self.entries.iter().map(|entry| entry.ip.clone()).collect();
        match plan_batch_add(&self.new_ip, iface, &existing) {
            Ok(plan) => format!(
                "可添加 {} 个，已在列表 {} 个，无效 {} 个。",
                plan.accepted.len(),
                plan.skipped_existing.len(),
                plan.rejected.len()
            ),
            Err(err) => err.to_string(),
        }
    }

    fn add_addresses(&mut self) -> bool {
        if self.running || self.stopping {
            self.add_feedback = "保留进行中，请先停止后再添加地址。".into();
            return false;
        }
        let Some(iface_id) = self.selected_iface.clone() else {
            self.add_feedback = "请先选择网卡，再批量添加地址。".into();
            self.push_log(self.add_feedback.clone());
            return false;
        };
        let Some(iface) = find_iface(&self.interfaces, &iface_id).cloned() else {
            self.add_feedback = "找不到所选网卡，请刷新后重试。".into();
            self.push_log(self.add_feedback.clone());
            return false;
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
                    self.add_feedback.clear();
                    self.persist();
                    true
                } else if plan.skipped_existing.is_empty() && plan.rejected.is_empty() {
                    self.add_feedback = "没有可添加的地址。".into();
                    self.push_log(self.add_feedback.clone());
                    false
                } else {
                    self.add_feedback = "没有新地址被加入列表。".into();
                    self.push_log(self.add_feedback.clone());
                    false
                }
            }
            Err(err) => {
                self.add_feedback = err.to_string();
                self.push_log(self.add_feedback.clone());
                false
            }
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

    fn invert_enabled(&mut self) {
        if self.entries.is_empty() {
            self.push_log("当前没有地址可切换。".into());
            return;
        }
        let pending: Vec<(usize, bool)> = self
            .entries
            .iter()
            .enumerate()
            .map(|(idx, entry)| (idx, !entry.enabled))
            .collect();
        for (idx, enabled) in pending {
            self.set_entry_enabled(idx, enabled);
        }
        self.push_log("已反选全部地址的允许状态。".into());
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

    fn delete_disabled_entries(&mut self) {
        let disabled: Vec<String> = self
            .entries
            .iter()
            .filter(|entry| !entry.enabled)
            .map(|entry| entry.ip.clone())
            .collect();
        if disabled.is_empty() {
            self.push_log("当前没有“不允许”的地址。".into());
            return;
        }
        for ip in &disabled {
            if self.running {
                self.engine.send(EngineCommand::ReleaseOne { ip: ip.clone() });
            }
            self.runtime.remove(ip);
        }
        self.entries.retain(|entry| entry.enabled);
        self.persist();
        self.push_log(format!("已删除 {} 条不允许的地址", disabled.len()));
    }

    fn clear_all_entries(&mut self) {
        if self.running || self.stopping {
            self.push_log("保留进行中，请先停止并释放后再清空地址。".into());
            return;
        }
        let count = self.entries.len();
        if count == 0 {
            self.push_log("当前没有地址可清空。".into());
            return;
        }
        self.entries.clear();
        self.runtime.clear();
        self.persist();
        self.push_log(format!("已清空全部 {count} 条地址"));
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

    fn entry_status(&self, entry: &AddressEntry) -> AddressStatus {
        if !entry.enabled {
            AddressStatus::Disabled
        } else {
            self.runtime
                .get(&entry.ip)
                .map(|runtime| runtime.status)
                .unwrap_or(AddressStatus::Idle)
        }
    }

    fn row_visible(&self, entry: &AddressEntry) -> bool {
        let status = self.entry_status(entry);
        let filter_ok = match self.list_filter {
            ListFilter::All => true,
            ListFilter::Enabled => entry.enabled,
            ListFilter::Disabled => !entry.enabled,
            ListFilter::Conflict => status == AddressStatus::Conflict,
        };
        if !filter_ok {
            return false;
        }
        let needle = self.search.trim().to_lowercase();
        if needle.is_empty() {
            return true;
        }
        if entry.ip.to_lowercase().contains(&needle) || entry.note.to_lowercase().contains(&needle) {
            return true;
        }
        if entry
            .mac
            .as_ref()
            .map(|mac| mac.to_lowercase().contains(&needle))
            .unwrap_or(false)
        {
            return true;
        }
        self.runtime
            .get(&entry.ip)
            .and_then(|runtime| runtime.mac)
            .map(|mac| mac.to_string().to_lowercase().contains(&needle))
            .unwrap_or(false)
    }

    fn copy_mac_text(&self, entry: &AddressEntry) -> Option<String> {
        let status = self.entry_status(entry);
        if status == AddressStatus::Conflict {
            return self
                .runtime
                .get(&entry.ip)
                .and_then(|runtime| runtime.mac)
                .map(|mac| mac.to_string());
        }
        if self.mac_mode == MacMode::RandomPerIp {
            if let Some(mac) = &entry.mac {
                return Some(mac.clone());
            }
        }
        self.runtime
            .get(&entry.ip)
            .and_then(|runtime| runtime.mac)
            .map(|mac| mac.to_string())
    }

    fn reserved_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| self.entry_status(entry) == AddressStatus::Reserved)
            .count()
    }

    fn conflict_count(&self) -> usize {
        self.entries
            .iter()
            .filter(|entry| self.entry_status(entry) == AddressStatus::Conflict)
            .count()
    }

    fn show_mac_column(&self) -> bool {
        self.mac_mode == MacMode::RandomPerIp
            || self.runtime.values().any(|runtime| {
                runtime.status == AddressStatus::Conflict && runtime.mac.is_some()
            })
    }

    fn session_label(&self) -> &'static str {
        if self.stopping {
            "正在停止"
        } else if self.running {
            "正在保留"
        } else {
            "未保留"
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

        egui::Panel::top("menu_bar").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("地址", |ui| {
                    if ui.button("添加 / 批量添加地址...").clicked() {
                        self.open_add_dialog();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("全部允许").clicked() {
                        self.set_all_entries_enabled(true);
                        ui.close();
                    }
                    if ui.button("全部不允许").clicked() {
                        self.set_all_entries_enabled(false);
                        ui.close();
                    }
                    if ui.button("反选允许状态").clicked() {
                        self.invert_enabled();
                        ui.close();
                    }
                    ui.separator();
                    if ui.button("删除所有“不允许”条目").clicked() {
                        self.show_delete_disabled_confirm = true;
                        ui.close();
                    }
                    if ui
                        .add_enabled(
                            !self.running && !self.stopping,
                            egui::Button::new("清空全部地址..."),
                        )
                        .clicked()
                    {
                        self.show_clear_confirm = true;
                        ui.close();
                    }
                });
                ui.menu_button("视图", |ui| {
                    let log_label = if self.log_expanded {
                        "收起运行日志"
                    } else {
                        "展开运行日志"
                    };
                    if ui.button(log_label).clicked() {
                        self.log_expanded = !self.log_expanded;
                        ui.close();
                    }
                    if ui.button("刷新网卡列表").clicked() {
                        self.refresh_interfaces();
                        self.persist();
                        ui.close();
                    }
                    if ui.button("保存当前选择").clicked() {
                        self.persist();
                        self.push_log("配置已保存。".into());
                        ui.close();
                    }
                });
                ui.menu_button("帮助", |ui| {
                    if ui.button("使用说明").clicked() {
                        self.show_help = true;
                        ui.close();
                    }
                });
            });
        });

        egui::Panel::top("toolbar").show(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let start = egui::Button::new(RichText::new("开始保留").color(Color32::WHITE).strong())
                    .fill(Color32::from_rgb(0, 122, 72))
                    .min_size(Vec2::new(88.0, 26.0));
                if ui
                    .add_enabled(!self.running && !self.stopping, start)
                    .clicked()
                {
                    self.start_reserve();
                }
                if ui
                    .add_enabled(
                        self.running && !self.stopping,
                        egui::Button::new("停止并释放"),
                    )
                    .clicked()
                {
                    self.stop_reserve();
                }
                ui.separator();
                if ui
                    .add_enabled(!self.running && !self.stopping, egui::Button::new("+ 添加地址"))
                    .clicked()
                {
                    self.open_add_dialog();
                }
                ui.separator();
                ui.label("网卡");
                let selected_text = self
                    .selected_iface
                    .as_ref()
                    .and_then(|id| self.interfaces.iter().find(|iface| &iface.id == id))
                    .map(|iface| iface.summary())
                    .unwrap_or_else(|| "请选择网卡".into());
                let before = self.selected_iface.clone();
                egui::ComboBox::from_id_salt("iface")
                    .width(360.0)
                    .selected_text(selected_text)
                    .show_ui(ui, |ui| {
                        for iface in &self.interfaces {
                            let label = format!(
                                "{}{}",
                                iface.summary(),
                                if iface.is_up { "" } else { "  [未连接]" }
                            );
                            ui.selectable_value(
                                &mut self.selected_iface,
                                Some(iface.id.clone()),
                                label,
                            );
                        }
                    });
                if self.selected_iface != before {
                    self.persist();
                }
                if ui.button("刷新").clicked() {
                    self.refresh_interfaces();
                    self.persist();
                }
                ui.separator();
                ui.label("回应模式");
                let mut mode = self.mac_mode;
                let mode_response = ui.add_enabled_ui(!self.running, |ui| {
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
                mode_response.response.on_hover_text(
                    "随机 MAC 仅建议用于有线以太网；无线网卡或开启端口安全的交换机可能会丢弃非本机 MAC 帧。",
                );
                if mode != self.mac_mode {
                    self.set_mac_mode(mode);
                }
            });
        });

        egui::Panel::bottom("status_log").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(self.session_label()).strong());
                ui.separator();
                let summary = self
                    .logs
                    .last()
                    .cloned()
                    .unwrap_or_else(|| "暂无日志".into());
                ui.add(egui::Label::new(summary).truncate());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let toggle = if self.log_expanded {
                        "收起日志".to_string()
                    } else {
                        format!("展开日志 ({})", self.logs.len())
                    };
                    if ui.button(toggle).clicked() {
                        self.log_expanded = !self.log_expanded;
                    }
                    if self.log_expanded && ui.button("清空").clicked() {
                        self.logs.clear();
                    }
                });
            });
            if self.log_expanded {
                ui.separator();
                egui::ScrollArea::vertical()
                    .max_height(150.0)
                    .stick_to_bottom(true)
                    .show(ui, |ui| {
                        for line in &self.logs {
                            ui.label(line);
                        }
                    });
            }
        });

        egui::CentralPanel::default().show(ui, |ui| {
            if !self.elevated {
                ui.colored_label(
                    Color32::from_rgb(180, 90, 0),
                    format!("当前不是管理员权限。{}", privilege_hint()),
                );
            }
            if !self.banner.is_empty() {
                ui.colored_label(Color32::RED, &self.banner);
            }

            ui.horizontal_wrapped(|ui| {
                ui.label("搜索");
                ui.add(
                    egui::TextEdit::singleline(&mut self.search)
                        .desired_width(180.0)
                        .hint_text("IP / 备注 / MAC"),
                );
                if ui
                    .add_enabled(!self.search.is_empty(), egui::Button::new("清空"))
                    .clicked()
                {
                    self.search.clear();
                }
                ui.separator();
                ui.selectable_value(&mut self.list_filter, ListFilter::All, "全部");
                ui.selectable_value(&mut self.list_filter, ListFilter::Enabled, "允许");
                ui.selectable_value(&mut self.list_filter, ListFilter::Disabled, "不允许");
                ui.selectable_value(&mut self.list_filter, ListFilter::Conflict, "冲突");
                ui.separator();
                let mut stats = format!(
                    "已允许 {} / 共 {}",
                    enabled_count(&self.entries),
                    self.entries.len()
                );
                if self.running {
                    stats.push_str(&format!(
                        "    保留中 {}    冲突 {}",
                        self.reserved_count(),
                        self.conflict_count()
                    ));
                }
                ui.label(stats);
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("全部不允许").clicked() {
                        self.set_all_entries_enabled(false);
                    }
                    if ui.button("全部允许").clicked() {
                        self.set_all_entries_enabled(true);
                    }
                });
            });
            ui.separator();

            let show_mac = self.show_mac_column();
            let widths = column_widths(ui.available_width(), show_mac);
            ui.horizontal(|ui| {
                header_cell(ui, widths.ip, "IP 地址");
                header_cell(ui, widths.note, "备注");
                header_cell(ui, widths.status, "状态");
                if show_mac {
                    header_cell(ui, widths.mac, "MAC");
                }
                header_cell(ui, widths.detail, "说明");
                header_cell(ui, widths.action, "操作");
            });
            ui.separator();

            let visible: Vec<usize> = (0..self.entries.len())
                .filter(|&idx| self.row_visible(&self.entries[idx]))
                .collect();
            if visible.is_empty() {
                ui.label(if self.entries.is_empty() {
                    "还没有地址。点击“+ 添加地址”加入要保留的 IPv4。"
                } else {
                    "没有符合当前搜索或筛选条件的地址。"
                });
            }

            let list_height = ui.available_height();
            let mut enable_change = None;
            let mut remove_at = None;
            let mut notes_changed = false;
            egui::ScrollArea::vertical()
                .id_salt("addr_list")
                .max_height(list_height)
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    for (row, idx) in visible.iter().copied().enumerate() {
                        let ip = self.entries[idx].ip.clone();
                        let enabled = self.entries[idx].enabled;
                        let virtual_mac = self.entries[idx].mac.clone();
                        let status = self.entry_status(&self.entries[idx]);
                        let runtime_mac = self.runtime.get(&ip).and_then(|item| item.mac);
                        let detail = if enabled {
                            self.runtime
                                .get(&ip)
                                .map(|item| item.detail.clone())
                                .unwrap_or_else(|| "尚未开始保留".into())
                        } else {
                            "该地址已设为不允许，不会探测或保留".into()
                        };
                        let mac_text = mac_cell(
                            self.mac_mode,
                            virtual_mac.as_deref(),
                            status,
                            runtime_mac,
                        );
                        let copy_mac = self.copy_mac_text(&self.entries[idx]);
                        let fill = if row % 2 == 0 {
                            Color32::from_rgba_unmultiplied(255, 255, 255, 8)
                        } else {
                            Color32::TRANSPARENT
                        };
                        let row_response = egui::Frame::new()
                            .fill(fill)
                            .inner_margin(egui::Margin::symmetric(2, 1))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    cell(ui, widths.ip, |ui| {
                                        ui.label(&ip);
                                    });
                                    cell(ui, widths.note, |ui| {
                                        let note_edit = ui.add_enabled(
                                            !self.running,
                                            egui::TextEdit::singleline(&mut self.entries[idx].note)
                                                .desired_width(widths.note - 8.0),
                                        );
                                        if note_edit.changed() {
                                            notes_changed = true;
                                        }
                                    });
                                    cell(ui, widths.status, |ui| {
                                        ui.colored_label(status_color(status), status.label());
                                    });
                                    if show_mac {
                                        cell(ui, widths.mac, |ui| {
                                            ui.label(&mac_text);
                                        });
                                    }
                                    cell(ui, widths.detail, |ui| {
                                        ui.add(egui::Label::new(&detail).truncate());
                                    });
                                    cell(ui, widths.action, |ui| {
                                        if ui.selectable_label(enabled, "允许").clicked() && !enabled
                                        {
                                            enable_change = Some((idx, true));
                                        }
                                        if ui.selectable_label(!enabled, "不允许").clicked()
                                            && enabled
                                        {
                                            enable_change = Some((idx, false));
                                        }
                                        if ui.button("删除").clicked() {
                                            remove_at = Some(idx);
                                        }
                                    });
                                });
                            })
                            .response
                            .interact(egui::Sense::click());
                        row_response.context_menu(|ui| {
                            if ui.button("设为允许").clicked() {
                                enable_change = Some((idx, true));
                                ui.close();
                            }
                            if ui.button("设为不允许").clicked() {
                                enable_change = Some((idx, false));
                                ui.close();
                            }
                            if ui.button("复制 IP").clicked() {
                                ui.ctx().copy_text(ip.clone());
                                ui.close();
                            }
                            if let Some(mac) = copy_mac.clone() {
                                if ui.button("复制 MAC").clicked() {
                                    ui.ctx().copy_text(mac);
                                    ui.close();
                                }
                            }
                            ui.separator();
                            if ui.button("删除该条").clicked() {
                                remove_at = Some(idx);
                                ui.close();
                            }
                        });
                    }
                });
            if let Some((idx, enabled)) = enable_change {
                self.set_entry_enabled(idx, enabled);
            } else if let Some(idx) = remove_at {
                self.remove_entry(idx);
            } else if notes_changed {
                self.persist();
            }
        });

        self.show_add_window(&ctx);
        self.show_help_window(&ctx);
        self.show_confirm_windows(&ctx);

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

impl GuardApp {
    fn show_add_window(&mut self, ctx: &egui::Context) {
        if !self.show_add_dialog {
            return;
        }
        let mut open = self.show_add_dialog;
        let mut add_clicked = false;
        let mut cancel_clicked = false;
        egui::Window::new("添加 / 批量添加地址")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(540.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label(format!(
                    "可粘贴多行，或用逗号、分号分隔。支持地址段，例如 192.168.1.50-80 或 192.168.1.50-192.168.1.80。一次最多 {} 个地址。",
                    MAX_BATCH_ADDRESSES
                ));
                ui.add(
                    egui::TextEdit::multiline(&mut self.new_ip)
                        .desired_width(f32::INFINITY)
                        .desired_rows(8)
                        .hint_text("例如：\n192.168.1.50-80\n192.168.1.90, 192.168.1.91"),
                );
                ui.horizontal(|ui| {
                    ui.label("统一备注");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_note)
                            .desired_width(280.0)
                            .hint_text("可选，会写到本次加入的每个地址"),
                    );
                });
                let preview = if self.add_feedback.is_empty() {
                    self.add_preview()
                } else {
                    self.add_feedback.clone()
                };
                ui.colored_label(Color32::from_rgb(80, 80, 80), preview);
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(
                            !self.running && !self.stopping,
                            egui::Button::new("添加到列表"),
                        )
                        .clicked()
                    {
                        add_clicked = true;
                    }
                    if ui.button("取消").clicked() {
                        cancel_clicked = true;
                    }
                });
            });
        if add_clicked && self.add_addresses() {
            open = false;
        }
        if cancel_clicked {
            open = false;
            self.add_feedback.clear();
        }
        self.show_add_dialog = open;
    }

    fn show_help_window(&mut self, ctx: &egui::Context) {
        if !self.show_help {
            return;
        }
        let mut open = self.show_help;
        egui::Window::new("使用说明")
            .open(&mut open)
            .collapsible(false)
            .resizable(true)
            .default_width(520.0)
            .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ctx, |ui| {
                ui.label("在本机保留指定的局域网 IPv4 地址，使这些地址在网络上看起来已被占用，避免其他设备抢用造成冲突。");
                ui.add_space(6.0);
                ui.label("开始保留前会先探测；若地址已被其他设备使用，则不会抢占，并显示对方 MAC（如果能读到）。");
                ui.add_space(6.0);
                ui.label("可通过“地址”菜单或工具栏“+ 添加地址”批量加入地址，支持地址段和多行粘贴。");
                ui.add_space(6.0);
                ui.label("每条地址可单独允许或不允许。不允许的地址不会被探测或保留。");
                ui.add_space(6.0);
                ui.label("随机 MAC 模式仅建议用于有线以太网；无线网卡或开启端口安全的交换机可能会丢弃非本机 MAC 帧。本机 MAC 模式不需要 Npcap。");
                ui.add_space(6.0);
                ui.label("开始保留后可随时点击“停止并释放”。关闭程序时会等待已添加地址释放完成。");
            });
        self.show_help = open;
    }

    fn show_confirm_windows(&mut self, ctx: &egui::Context) {
        if self.show_delete_disabled_confirm {
            let mut open = true;
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("删除所有“不允许”条目")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    let count = self.entries.iter().filter(|entry| !entry.enabled).count();
                    ui.label(format!(
                        "将删除 {count} 条当前为“不允许”的地址。此操作会立即保存。"
                    ));
                    if self.running {
                        ui.label("当前正在保留。删除后会同时释放这些地址。");
                    }
                    ui.horizontal(|ui| {
                        if ui.button("确认删除").clicked() {
                            confirmed = true;
                        }
                        if ui.button("取消").clicked() {
                            cancelled = true;
                        }
                    });
                });
            if confirmed {
                self.delete_disabled_entries();
                open = false;
            }
            if cancelled {
                open = false;
            }
            self.show_delete_disabled_confirm = open;
        }

        if self.show_clear_confirm {
            let mut open = true;
            let mut confirmed = false;
            let mut cancelled = false;
            egui::Window::new("清空全部地址")
                .open(&mut open)
                .collapsible(false)
                .resizable(false)
                .anchor(Align2::CENTER_CENTER, [0.0, 0.0])
                .show(ctx, |ui| {
                    ui.label(format!(
                        "将清空全部 {} 条地址，并立即保存。此操作不可撤销。",
                        self.entries.len()
                    ));
                    ui.horizontal(|ui| {
                        if ui.button("确认清空").clicked() {
                            confirmed = true;
                        }
                        if ui.button("取消").clicked() {
                            cancelled = true;
                        }
                    });
                });
            if confirmed {
                self.clear_all_entries();
                open = false;
            }
            if cancelled {
                open = false;
            }
            self.show_clear_confirm = open;
        }
    }
}

struct ColumnWidths {
    ip: f32,
    note: f32,
    status: f32,
    mac: f32,
    detail: f32,
    action: f32,
}

fn column_widths(total: f32, show_mac: bool) -> ColumnWidths {
    let ip = (total * 0.13).clamp(108.0, 150.0);
    let note = (total * 0.16).clamp(120.0, 220.0);
    let status = 68.0;
    let mac = if show_mac {
        (total * 0.16).clamp(130.0, 190.0)
    } else {
        0.0
    };
    let action = 168.0;
    let used = ip + note + status + mac + action + 16.0;
    let detail = (total - used).max(140.0);
    ColumnWidths {
        ip,
        note,
        status,
        mac,
        detail,
        action,
    }
}

fn header_cell(ui: &mut egui::Ui, width: f32, text: &str) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, 20.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            ui.strong(text);
        },
    );
}

fn cell(ui: &mut egui::Ui, width: f32, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        Vec2::new(width, 24.0),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_width(width);
            ui.set_max_width(width);
            add(ui);
        },
    );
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
        AddressStatus::Probing => Color32::from_rgb(196, 148, 0),
        AddressStatus::Reserved => Color32::from_rgb(0, 140, 70),
        AddressStatus::Conflict => Color32::from_rgb(190, 36, 36),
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
