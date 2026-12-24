#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;

use std::panic::{catch_unwind, AssertUnwindSafe};

use app::GuardApp;

fn main() {
    let result = catch_unwind(AssertUnwindSafe(run_app));
    match result {
        Ok(Ok(())) => {}
        Ok(Err(err)) => {
            report_startup_failure(&err);
            std::process::exit(1);
        }
        Err(panic) => {
            report_startup_failure(&format!("启动过程发生异常：{}", panic_message(panic)));
            std::process::exit(1);
        }
    }
}

fn run_app() -> Result<(), String> {
    #[cfg(windows)]
    {
        match try_run_native(false) {
            Ok(()) => Ok(()),
            Err(first) => match try_run_native(true) {
                Ok(()) => Ok(()),
                Err(second) => Err(format!(
                    "图形界面启动失败。\n首次尝试（优先硬件加速）：{first}\n软件渲染重试：{second}"
                )),
            },
        }
    }
    #[cfg(not(windows))]
    {
        run_native(native_options()).map_err(|err| format!("图形界面启动失败：{err}"))
    }
}

#[cfg(windows)]
fn try_run_native(force_software: bool) -> Result<(), String> {
    match catch_unwind(AssertUnwindSafe(|| run_native(native_options(force_software)))) {
        Ok(Ok(())) => Ok(()),
        Ok(Err(err)) => Err(err.to_string()),
        Err(panic) => Err(format!("初始化异常：{}", panic_message(panic))),
    }
}

fn run_native(native_options: eframe::NativeOptions) -> eframe::Result<()> {
    eframe::run_native(
        "局域网 IP 防冲突",
        native_options,
        Box::new(|cc| Ok(Box::new(GuardApp::new(cc)))),
    )
}

fn viewport() -> eframe::egui::ViewportBuilder {
    eframe::egui::ViewportBuilder::default()
        .with_inner_size([1080.0, 680.0])
        .with_min_inner_size([920.0, 520.0])
        .with_title("局域网 IP 防冲突")
}

#[cfg(not(windows))]
fn native_options() -> eframe::NativeOptions {
    eframe::NativeOptions {
        viewport: viewport(),
        renderer: eframe::Renderer::Glow,
        ..Default::default()
    }
}

#[cfg(windows)]
fn native_options(force_software: bool) -> eframe::NativeOptions {
    let mut wgpu_options = eframe::WgpuConfiguration::default();
    if let eframe::egui_wgpu::WgpuSetup::CreateNew(create_new) = &mut wgpu_options.wgpu_setup {
        create_new.instance_descriptor.backends = eframe::wgpu::Backends::DX12;
        create_new.power_preference = if force_software {
            eframe::wgpu::PowerPreference::LowPower
        } else {
            eframe::wgpu::PowerPreference::HighPerformance
        };
        create_new.native_adapter_selector = Some(std::sync::Arc::new(move |adapters, _surface| {
            select_dx12_adapter(adapters, force_software)
        }));
    }
    eframe::NativeOptions {
        viewport: viewport(),
        renderer: eframe::Renderer::Wgpu,
        wgpu_options,
        ..Default::default()
    }
}

#[cfg(windows)]
fn select_dx12_adapter(
    adapters: &[eframe::wgpu::Adapter],
    force_software: bool,
) -> Result<eframe::wgpu::Adapter, String> {
    let mut hardware = None;
    let mut software = None;
    for adapter in adapters {
        let info = adapter.get_info();
        if info.backend != eframe::wgpu::Backend::Dx12 {
            continue;
        }
        if is_software_adapter(&info) {
            if software.is_none() {
                software = Some(adapter.clone());
            }
        } else if hardware.is_none() {
            hardware = Some(adapter.clone());
        }
    }
    let selected = if force_software {
        software.or(hardware)
    } else {
        hardware.or(software)
    };
    selected.ok_or_else(|| {
        if force_software {
            "没有可用的 DirectX 12 软件渲染适配器（WARP / Microsoft Basic Render Driver）。".into()
        } else {
            "没有可用的 DirectX 12 适配器。".into()
        }
    })
}

#[cfg(windows)]
fn is_software_adapter(info: &eframe::wgpu::AdapterInfo) -> bool {
    if info.device_type == eframe::wgpu::DeviceType::Cpu {
        return true;
    }
    let name = info.name.to_ascii_lowercase();
    name.contains("basic render") || name.contains("warp")
}

fn report_startup_failure(message: &str) {
    let log_path = lan_ip_guard::config::config_dir().join("lan-ip-guard-error.log");
    let log_body = format!("{message}\n");
    let log_note = match std::fs::write(&log_path, log_body) {
        Ok(()) => format!("详细信息已写入：{}", log_path.display()),
        Err(err) => format!("无法写入错误日志 {}：{err}", log_path.display()),
    };
    let full = format!("{message}\n\n{log_note}");
    eprintln!("{full}");
    show_error_dialog(&full);
}

fn panic_message(panic: Box<dyn std::any::Any + Send>) -> String {
    if let Some(text) = panic.downcast_ref::<&str>() {
        (*text).to_string()
    } else if let Some(text) = panic.downcast_ref::<String>() {
        text.clone()
    } else {
        "未知 panic".into()
    }
}

#[cfg(windows)]
fn show_error_dialog(message: &str) {
    use windows::core::HSTRING;
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR, MB_OK};

    let text = HSTRING::from(message);
    let caption = HSTRING::from("局域网 IP 防冲突");
    unsafe {
        let _ = MessageBoxW(None, &text, &caption, MB_OK | MB_ICONERROR);
    }
}

#[cfg(not(windows))]
fn show_error_dialog(_message: &str) {}
