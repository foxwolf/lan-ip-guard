use std::collections::HashSet;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::iface::MacAddr;
use crate::parse::parse_ipv4_token;

/// 保留地址对外应答时使用的 MAC 模式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MacMode {
    /// 把地址加到系统网卡上，由操作系统用本机 MAC 应答。
    #[default]
    Local,
    /// 每个保留 IP 使用独立随机 MAC，由程序在二层直接应答。
    RandomPerIp,
}

impl MacMode {
    pub fn label(self) -> &'static str {
        match self {
            MacMode::Local => "本机 MAC",
            MacMode::RandomPerIp => "随机 MAC",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressEntry {
    pub ip: String,
    #[serde(default)]
    pub note: String,
    /// 随机 MAC 模式下该地址使用的虚拟 MAC。旧配置没有该字段。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    /// 是否允许保留该地址。旧配置没有该字段时默认为允许。
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

impl AddressEntry {
    pub fn new(ip: impl Into<String>, note: impl Into<String>) -> Self {
        Self {
            ip: ip.into(),
            note: note.into(),
            mac: None,
            enabled: true,
        }
    }
}

/// 按 IPv4 数值升序排列。无法解析的条目排在末尾，再按字符串排序。
pub fn sort_address_entries(entries: &mut [AddressEntry]) {
    entries.sort_by(|left, right| compare_address_ip(&left.ip, &right.ip));
}

fn compare_address_ip(left: &str, right: &str) -> std::cmp::Ordering {
    match (parse_ipv4_token(left), parse_ipv4_token(right)) {
        (Ok(left_ip), Ok(right_ip)) => u32::from(left_ip).cmp(&u32::from(right_ip)),
        (Ok(_), Err(_)) => std::cmp::Ordering::Less,
        (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
        (Err(_), Err(_)) => left.cmp(right),
    }
}

/// 把全部条目标成允许或不允许。返回实际改动的条目数。
pub fn set_all_enabled(entries: &mut [AddressEntry], enabled: bool) -> usize {
    let mut changed = 0;
    for entry in entries {
        if entry.enabled != enabled {
            entry.enabled = enabled;
            changed += 1;
        }
    }
    changed
}

pub fn enabled_count(entries: &[AddressEntry]) -> usize {
    entries.iter().filter(|entry| entry.enabled).count()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub interface_id: Option<String>,
    #[serde(default)]
    pub addresses: Vec<AddressEntry>,
    #[serde(default)]
    pub mac_mode: MacMode,
}

static MAC_NONCE: AtomicU64 = AtomicU64::new(1);

/// 生成本地管理单播 MAC：首字节 `(b0 & 0xfe) | 0x02`，并避开 `used` 中已有地址。
pub fn generate_random_mac(used: &HashSet<[u8; 6]>) -> MacAddr {
    for _ in 0..1024 {
        let mut bytes = random_mac_bytes();
        bytes[0] = (bytes[0] & 0xfe) | 0x02;
        if bytes == [0; 6] || bytes == [0xff; 6] {
            continue;
        }
        if !used.contains(&bytes) {
            return MacAddr(bytes);
        }
    }
    // 极端情况下退回到可预测但仍唯一的本地管理地址。
    let mut fallback = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    while used.contains(&fallback) {
        let next = u32::from_be_bytes([fallback[2], fallback[3], fallback[4], fallback[5]]).wrapping_add(1);
        fallback[2..6].copy_from_slice(&next.to_be_bytes());
    }
    MacAddr(fallback)
}

/// 给缺少合法 MAC 的条目补随机 MAC，并保证列表内不重复。返回是否改过配置。
pub fn assign_missing_macs(entries: &mut [AddressEntry]) -> bool {
    let mut used = HashSet::new();
    let mut changed = false;
    for entry in entries.iter_mut() {
        if let Some(mac) = entry.mac.as_deref().and_then(MacAddr::parse) {
            if !mac.is_zero() && !mac.is_broadcast() && used.insert(mac.0) {
                let text = mac.to_string();
                if entry.mac.as_deref() != Some(text.as_str()) {
                    entry.mac = Some(text);
                    changed = true;
                }
                continue;
            }
        }
        let mac = generate_random_mac(&used);
        used.insert(mac.0);
        entry.mac = Some(mac.to_string());
        changed = true;
    }
    changed
}

fn random_mac_bytes() -> [u8; 6] {
    let mut bytes = [0u8; 6];
    if fill_os_random(&mut bytes) {
        return bytes;
    }
    let nonce = MAC_NONCE.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(nonce);
    hasher.write_u128(nanos);
    let first = hasher.finish();
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(first);
    hasher.write_u64(nonce.rotate_left(17));
    let second = hasher.finish();
    bytes[..4].copy_from_slice(&first.to_le_bytes()[..4]);
    bytes[4..].copy_from_slice(&second.to_le_bytes()[..2]);
    bytes
}

fn fill_os_random(buf: &mut [u8]) -> bool {
    #[cfg(unix)]
    {
        if let Ok(mut file) = fs::File::open("/dev/urandom") {
            use std::io::Read;
            return file.read_exact(buf).is_ok();
        }
    }
    #[cfg(windows)]
    {
        let _ = buf;
    }
    false
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

/// 配置文件放在当前运行程序所在目录。
/// 优先使用可执行文件父目录，避免 Windows 以管理员身份运行时工作目录变成 System32。
pub fn config_dir() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            if !parent.as_os_str().is_empty() {
                return parent.to_path_buf();
            }
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        if !cwd.as_os_str().is_empty() {
            return cwd;
        }
    }
    PathBuf::from(".")
}

pub fn load_config(path: &Path) -> io::Result<AppConfig> {
    if !path.exists() {
        return Ok(AppConfig::default());
    }
    let text = fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(AppConfig::default());
    }
    let mut config: AppConfig =
        serde_json::from_str(&text).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    sort_address_entries(&mut config.addresses);
    Ok(config)
}

pub fn save_config(path: &Path, config: &AppConfig) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut to_save = config.clone();
    sort_address_entries(&mut to_save.addresses);
    let text = serde_json::to_string_pretty(&to_save)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, text)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_path() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("lan-ip-guard-config-{nanos}.json"))
    }

    #[test]
    fn missing_file_loads_default() {
        let path = temp_path();
        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded, AppConfig::default());
    }

    #[test]
    fn roundtrip_preserves_notes_and_interface() {
        let path = temp_path();
        let config = AppConfig {
            interface_id: Some("eth0".into()),
            addresses: vec![
                AddressEntry {
                    ip: "192.168.1.50".into(),
                    note: "打印机预留".into(),
                    mac: None,
                    enabled: true,
                },
                AddressEntry {
                    ip: "192.168.1.51".into(),
                    note: String::new(),
                    mac: None,
                    enabled: false,
                },
            ],
            mac_mode: MacMode::Local,
        };
        save_config(&path, &config).unwrap();
        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded, config);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn invalid_json_is_error() {
        let path = temp_path();
        fs::write(&path, "{not json").unwrap();
        let err = load_config(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn config_path_is_beside_executable_or_cwd() {
        let path = config_path();
        assert_eq!(path.file_name().unwrap(), "config.json");
        let dir = config_dir();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(parent) = exe.parent() {
                if !parent.as_os_str().is_empty() {
                    assert_eq!(dir, parent);
                    return;
                }
            }
        }
        if let Ok(cwd) = std::env::current_dir() {
            assert_eq!(dir, cwd);
        } else {
            assert_eq!(dir, PathBuf::from("."));
        }
    }

    #[test]
    fn save_config_accepts_relative_filename() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("lan-ip-guard-relative-{nanos}.json");
        let path = PathBuf::from(&name);
        let config = AppConfig {
            interface_id: Some("eth-rel".into()),
            addresses: vec![AddressEntry {
                ip: "192.168.1.60".into(),
                note: "相对路径".into(),
                mac: None,
                enabled: true,
            }],
            mac_mode: MacMode::Local,
        };
        save_config(&path, &config).unwrap();
        assert_eq!(load_config(&path).unwrap(), config);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("json.tmp"));
    }

    #[test]
    fn old_config_without_mac_fields_defaults_to_local() {
        let path = temp_path();
        fs::write(
            &path,
            r#"{
                "interface_id": "eth0",
                "addresses": [{"ip": "192.168.1.50", "note": "旧配置"}]
            }"#,
        )
        .unwrap();
        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded.mac_mode, MacMode::Local);
        assert_eq!(loaded.addresses[0].mac, None);
        assert!(loaded.addresses[0].enabled);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn new_entry_defaults_to_enabled() {
        let entry = AddressEntry::new("192.168.1.80", "新地址");
        assert!(entry.enabled);
        assert_eq!(entry.mac, None);
    }

    #[test]
    fn old_config_without_enabled_defaults_to_allowed() {
        let path = temp_path();
        fs::write(
            &path,
            r#"{
                "interface_id": "eth0",
                "addresses": [
                    {"ip": "192.168.1.50", "note": "旧配置"},
                    {"ip": "192.168.1.51", "note": "也没有 enabled"}
                ]
            }"#,
        )
        .unwrap();
        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded.addresses.len(), 2);
        assert!(loaded.addresses.iter().all(|entry| entry.enabled));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn enabled_flag_roundtrip() {
        let path = temp_path();
        let config = AppConfig {
            interface_id: Some("eth0".into()),
            addresses: vec![
                AddressEntry {
                    ip: "192.168.1.50".into(),
                    note: "允许".into(),
                    mac: None,
                    enabled: true,
                },
                AddressEntry {
                    ip: "192.168.1.51".into(),
                    note: "不允许".into(),
                    mac: None,
                    enabled: false,
                },
            ],
            mac_mode: MacMode::Local,
        };
        save_config(&path, &config).unwrap();
        let loaded = load_config(&path).unwrap();
        assert_eq!(loaded, config);
        assert!(loaded.addresses[0].enabled);
        assert!(!loaded.addresses[1].enabled);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"enabled\": false"));
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn random_mac_is_local_unicast_and_unique() {
        let mut used = HashSet::new();
        for _ in 0..32 {
            let mac = generate_random_mac(&used);
            assert_eq!(mac.0[0] & 0x01, 0, "must be unicast");
            assert_eq!(mac.0[0] & 0x02, 0x02, "must be locally administered");
            assert!(used.insert(mac.0));
        }
        let mut entries = vec![
            AddressEntry {
                ip: "192.168.1.50".into(),
                note: String::new(),
                mac: None,
                enabled: true,
            },
            AddressEntry {
                ip: "192.168.1.51".into(),
                note: String::new(),
                mac: Some("02:00:00:00:00:01".into()),
                enabled: true,
            },
            AddressEntry {
                ip: "192.168.1.52".into(),
                note: String::new(),
                mac: Some("02:00:00:00:00:01".into()),
                enabled: false,
            },
        ];
        assert!(assign_missing_macs(&mut entries));
        let macs: Vec<_> = entries
            .iter()
            .map(|entry| MacAddr::parse(entry.mac.as_deref().unwrap()).unwrap())
            .collect();
        assert_eq!(macs[1].to_string(), "02:00:00:00:00:01");
        assert_ne!(macs[0], macs[1]);
        assert_ne!(macs[2], macs[1]);
        assert_ne!(macs[0], macs[2]);
        assert!(!assign_missing_macs(&mut entries));
    }

    #[test]
    fn ipv4_sort_is_numeric_not_lexicographic() {
        let mut entries = vec![
            AddressEntry::new("192.168.1.10", ""),
            AddressEntry::new("192.168.1.2", ""),
            AddressEntry::new("192.168.1.9", ""),
            AddressEntry::new("10.0.0.1", ""),
        ];
        sort_address_entries(&mut entries);
        let ips: Vec<_> = entries.iter().map(|entry| entry.ip.as_str()).collect();
        assert_eq!(
            ips,
            vec!["10.0.0.1", "192.168.1.2", "192.168.1.9", "192.168.1.10"]
        );
    }

    #[test]
    fn invalid_entries_sort_after_valid_ipv4_by_string() {
        let mut entries = vec![
            AddressEntry::new("not-an-ip", ""),
            AddressEntry::new("192.168.1.10", ""),
            AddressEntry::new("zzz-bad", ""),
            AddressEntry::new("192.168.1.2", ""),
            AddressEntry::new("aaa-bad", ""),
        ];
        sort_address_entries(&mut entries);
        let ips: Vec<_> = entries.iter().map(|entry| entry.ip.as_str()).collect();
        assert_eq!(
            ips,
            vec![
                "192.168.1.2",
                "192.168.1.10",
                "aaa-bad",
                "not-an-ip",
                "zzz-bad"
            ]
        );
    }

    #[test]
    fn load_and_save_keep_numeric_order() {
        let path = temp_path();
        fs::write(
            &path,
            r#"{
                "interface_id": "eth0",
                "addresses": [
                    {"ip": "192.168.1.10", "note": "十"},
                    {"ip": "192.168.1.2", "note": "二"},
                    {"ip": "192.168.1.9", "note": "九"}
                ]
            }"#,
        )
        .unwrap();
        let loaded = load_config(&path).unwrap();
        let ips: Vec<_> = loaded.addresses.iter().map(|entry| entry.ip.as_str()).collect();
        assert_eq!(ips, vec!["192.168.1.2", "192.168.1.9", "192.168.1.10"]);

        let unsorted = AppConfig {
            interface_id: Some("eth0".into()),
            addresses: vec![
                AddressEntry::new("192.168.1.10", "十"),
                AddressEntry::new("192.168.1.2", "二"),
            ],
            mac_mode: MacMode::Local,
        };
        save_config(&path, &unsorted).unwrap();
        let saved = load_config(&path).unwrap();
        assert_eq!(saved.addresses[0].ip, "192.168.1.2");
        assert_eq!(saved.addresses[1].ip, "192.168.1.10");
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn set_all_enabled_toggles_every_entry() {
        let mut entries = vec![
            AddressEntry::new("192.168.1.2", ""),
            AddressEntry {
                ip: "192.168.1.10".into(),
                note: String::new(),
                mac: None,
                enabled: false,
            },
        ];
        assert_eq!(enabled_count(&entries), 1);
        assert_eq!(set_all_enabled(&mut entries, false), 1);
        assert_eq!(enabled_count(&entries), 0);
        assert!(entries.iter().all(|entry| !entry.enabled));
        assert_eq!(set_all_enabled(&mut entries, true), 2);
        assert_eq!(enabled_count(&entries), 2);
        assert_eq!(set_all_enabled(&mut entries, true), 0);
    }

    #[test]
    fn random_mode_roundtrip_keeps_mac() {
        let path = temp_path();
        let config = AppConfig {
            interface_id: Some("eth0".into()),
            addresses: vec![AddressEntry {
                ip: "192.168.1.70".into(),
                note: "虚拟地址".into(),
                mac: Some("02:11:22:33:44:55".into()),
                enabled: true,
            }],
            mac_mode: MacMode::RandomPerIp,
        };
        save_config(&path, &config).unwrap();
        assert_eq!(load_config(&path).unwrap(), config);
        let _ = fs::remove_file(&path);
    }
}
