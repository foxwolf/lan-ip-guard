use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressEntry {
    pub ip: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub interface_id: Option<String>,
    #[serde(default)]
    pub addresses: Vec<AddressEntry>,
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
    serde_json::from_str(&text).map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))
}

pub fn save_config(path: &Path, config: &AppConfig) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let text = serde_json::to_string_pretty(config)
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
                },
                AddressEntry {
                    ip: "192.168.1.51".into(),
                    note: String::new(),
                },
            ],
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
            }],
        };
        save_config(&path, &config).unwrap();
        assert_eq!(load_config(&path).unwrap(), config);
        let _ = fs::remove_file(&path);
        let _ = fs::remove_file(path.with_extension("json.tmp"));
    }
}
