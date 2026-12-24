use std::ffi::{CStr, CString};
use std::ptr;

use windows::core::{s, w, HSTRING, PCSTR, PCWSTR};
use windows::Win32::Foundation::{FreeLibrary, FARPROC, HMODULE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LoadLibraryW, LOAD_LIBRARY_SEARCH_DEFAULT_DIRS,
    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
};

use crate::iface::NetInterface;
use crate::platform::l2_io::L2Io;

const PCAP_ERRBUF_SIZE: usize = 256;

type PcapOpenLive =
    unsafe extern "C" fn(*const i8, i32, i32, i32, *mut i8) -> *mut PcapHandle;
type PcapNextEx =
    unsafe extern "C" fn(*mut PcapHandle, *mut *mut PcapPkthdr, *mut *const u8) -> i32;
type PcapSendPacket = unsafe extern "C" fn(*mut PcapHandle, *const u8, i32) -> i32;
type PcapClose = unsafe extern "C" fn(*mut PcapHandle);
type PcapGetErr = unsafe extern "C" fn(*mut PcapHandle) -> *mut i8;
type PcapFindAllDevs = unsafe extern "C" fn(*mut *mut PcapIf, *mut i8) -> i32;
type PcapFreeAllDevs = unsafe extern "C" fn(*mut PcapIf);

#[repr(C)]
struct PcapHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct PcapPkthdr {
    tv_sec: i32,
    tv_usec: i32,
    caplen: u32,
    len: u32,
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut i8,
    description: *mut i8,
    addresses: *mut u8,
    flags: u32,
}

struct NpcapApi {
    module: HMODULE,
    open_live: PcapOpenLive,
    next_ex: PcapNextEx,
    sendpacket: PcapSendPacket,
    close: PcapClose,
    geterr: PcapGetErr,
    findalldevs: PcapFindAllDevs,
    freealldevs: PcapFreeAllDevs,
}

pub struct WindowsL2 {
    api: NpcapApi,
    handle: *mut PcapHandle,
}

unsafe impl Send for WindowsL2 {}

impl WindowsL2 {
    pub fn open(iface: &NetInterface) -> Result<Self, String> {
        unsafe { open_inner(iface) }
    }
}

unsafe fn open_inner(iface: &NetInterface) -> Result<WindowsL2, String> {
    let api = load_npcap()?;
    let device = resolve_device(&api, iface)?;
    let device_c = CString::new(device.clone()).map_err(|_| "Npcap 设备名无效".to_string())?;
    let mut errbuf = [0i8; PCAP_ERRBUF_SIZE];
    let handle = (api.open_live)(
        device_c.as_ptr(),
        65535,
        1,
        50,
        errbuf.as_mut_ptr(),
    );
    if handle.is_null() {
        return Err(format!(
            "无法打开 Npcap 设备 {device}：{}。随机 MAC 模式需要管理员权限，并确认 Npcap 已安装。",
            cstr_lossy(errbuf.as_ptr())
        ));
    }
    Ok(WindowsL2 { api, handle })
}

unsafe fn load_npcap() -> Result<NpcapApi, String> {
    let module = load_npcap_module()?;

    Ok(NpcapApi {
        module,
        open_live: load_fn(module, s!("pcap_open_live"))?,
        next_ex: load_fn(module, s!("pcap_next_ex"))?,
        sendpacket: load_fn(module, s!("pcap_sendpacket"))?,
        close: load_fn(module, s!("pcap_close"))?,
        geterr: load_fn(module, s!("pcap_geterr"))?,
        findalldevs: load_fn(module, s!("pcap_findalldevs"))?,
        freealldevs: load_fn(module, s!("pcap_freealldevs"))?,
    })
}

unsafe fn load_npcap_module() -> Result<HMODULE, String> {
    let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
    let npcap_path = format!(r"{system_root}\System32\Npcap\wpcap.dll");
    let npcap_wide = HSTRING::from(npcap_path.as_str());
    // 未勾选 WinPcap 兼容模式时，Packet.dll 与 wpcap.dll 同在 System32\Npcap。
    // LoadLibraryExW 加上 DLL_LOAD_DIR 后，Windows 会从该目录解析依赖。
    let flags = LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS;
    match LoadLibraryExW(PCWSTR(npcap_wide.as_ptr()), None, flags) {
        Ok(module) => Ok(module),
        Err(primary) => match LoadLibraryW(w!("wpcap.dll")) {
            Ok(module) => Ok(module),
            Err(fallback) => Err(format!(
                "未检测到 Npcap。随机 MAC 模式需要安装 Npcap（建议同时安装 WinPcap API 兼容组件）。本机 MAC 模式不需要 Npcap。加载 {npcap_path} 失败：{}；回退加载 wpcap.dll 失败：{}。",
                format_win_error(&primary),
                format_win_error(&fallback),
            )),
        },
    }
}

fn format_win_error(err: &windows::core::Error) -> String {
    let message = err.message();
    if message.is_empty() {
        format!("错误码 0x{:08X}", err.code().0 as u32)
    } else {
        format!("错误码 0x{:08X}，{message}", err.code().0 as u32)
    }
}

unsafe fn load_fn<T>(module: HMODULE, name: PCSTR) -> Result<T, String> {
    let proc: FARPROC = GetProcAddress(module, name);
    let Some(func) = proc else {
        return Err("Npcap 中找不到所需函数。请重新安装 Npcap。".into());
    };
    Ok(std::mem::transmute_copy::<
        unsafe extern "system" fn() -> isize,
        T,
    >(&func))
}

unsafe fn resolve_device(api: &NpcapApi, iface: &NetInterface) -> Result<String, String> {
    let preferred = preferred_device_name(&iface.id);
    if !preferred.is_empty() {
        return Ok(preferred);
    }
    find_device_by_guid(api, &iface.id).ok_or_else(|| {
        format!(
            "无法把网卡 {} 匹配到 Npcap 设备。请确认已安装 Npcap。",
            iface.display_name
        )
    })
}

fn preferred_device_name(adapter_id: &str) -> String {
    let id = adapter_id.trim();
    if id.is_empty() {
        return String::new();
    }
    if id.starts_with("\\Device\\NPF_") {
        return id.to_string();
    }
    if id.starts_with('{') && id.ends_with('}') {
        return format!("\\Device\\NPF_{id}");
    }
    if id.len() == 36 && id.chars().filter(|c| *c == '-').count() == 4 {
        return format!("\\Device\\NPF_{{{id}}}");
    }
    String::new()
}

unsafe fn find_device_by_guid(api: &NpcapApi, adapter_id: &str) -> Option<String> {
    let mut alldevs: *mut PcapIf = ptr::null_mut();
    let mut errbuf = [0i8; PCAP_ERRBUF_SIZE];
    if (api.findalldevs)(&mut alldevs, errbuf.as_mut_ptr()) != 0 || alldevs.is_null() {
        return None;
    }
    let needle = adapter_id
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .to_ascii_lowercase();
    let mut cursor = alldevs;
    let mut found = None;
    while !cursor.is_null() {
        let item = &*cursor;
        if !item.name.is_null() {
            let name = CStr::from_ptr(item.name).to_string_lossy();
            if needle.is_empty() || name.to_ascii_lowercase().contains(&needle) {
                found = Some(name.into_owned());
                break;
            }
        }
        cursor = item.next;
    }
    (api.freealldevs)(alldevs);
    found
}

impl L2Io for WindowsL2 {
    fn recv(&mut self, buf: &mut [u8], _timeout_ms: i32) -> Result<Option<usize>, String> {
        unsafe {
            let mut header: *mut PcapPkthdr = ptr::null_mut();
            let mut data: *const u8 = ptr::null();
            let rc = (self.api.next_ex)(self.handle, &mut header, &mut data);
            match rc {
                1 => {
                    if header.is_null() || data.is_null() {
                        return Ok(None);
                    }
                    let caplen = (*header).caplen as usize;
                    let n = caplen.min(buf.len());
                    ptr::copy_nonoverlapping(data, buf.as_mut_ptr(), n);
                    Ok(Some(n))
                }
                0 => Ok(None),
                -2 => Err("Npcap 捕获已结束。".into()),
                _ => Err(format!(
                    "Npcap 读取失败：{}",
                    cstr_lossy((self.api.geterr)(self.handle))
                )),
            }
        }
    }

    fn send(&mut self, frame: &[u8]) -> Result<(), String> {
        unsafe {
            let rc = (self.api.sendpacket)(self.handle, frame.as_ptr(), frame.len() as i32);
            if rc != 0 {
                return Err(format!(
                    "Npcap 发送失败：{}",
                    cstr_lossy((self.api.geterr)(self.handle))
                ));
            }
            Ok(())
        }
    }
}

impl Drop for WindowsL2 {
    fn drop(&mut self) {
        unsafe {
            if !self.handle.is_null() {
                (self.api.close)(self.handle);
                self.handle = ptr::null_mut();
            }
            if !self.api.module.is_invalid() {
                let _ = FreeLibrary(self.api.module);
            }
        }
    }
}

unsafe fn cstr_lossy(ptr: *const i8) -> String {
    if ptr.is_null() {
        String::new()
    } else {
        CStr::from_ptr(ptr).to_string_lossy().into_owned()
    }
}
