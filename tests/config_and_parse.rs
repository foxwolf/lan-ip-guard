use lan_ip_guard::config::{
    config_path, enabled_count, load_config, save_config, set_all_enabled, sort_address_entries,
    AddressEntry, AppConfig, MacMode,
};
use lan_ip_guard::engine::{enabled_requests, ReserveRequest};
use lan_ip_guard::conflict::{decide_claim, ClaimDecision, ProbeObservation};
use lan_ip_guard::iface::MacAddr;
use lan_ip_guard::iface::{Ipv4Net, NetInterface};
use lan_ip_guard::parse::{expand_ipv4_batch, parse_ipv4_list, plan_batch_add, ParseError};
use std::net::Ipv4Addr;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn parse_and_claim_pipeline_without_lan() {
    let ips = parse_ipv4_list("192.168.8.20; 192.168.8.21").unwrap();
    assert_eq!(ips.len(), 2);

    let local = MacAddr::parse("02:00:00:00:00:01").unwrap();
    let other = MacAddr::parse("02:00:00:00:00:99").unwrap();
    assert_eq!(
        decide_claim(local, ProbeObservation::Silent),
        ClaimDecision::Claim
    );
    assert_eq!(
        decide_claim(local, ProbeObservation::ArpReply { mac: other }),
        ClaimDecision::RefuseOccupied { mac: Some(other) }
    );
}

#[test]
fn config_file_roundtrip_in_temp_dir() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lan-ip-guard-it-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    let config = AppConfig {
        interface_id: Some("{NIC-TEST}".into()),
        addresses: vec![AddressEntry {
            ip: "10.0.0.30".into(),
            note: "测试保留".into(),
            mac: None,
            enabled: true,
        }],
        mac_mode: MacMode::Local,
    };
    save_config(&path, &config).unwrap();
    assert_eq!(load_config(&path).unwrap(), config);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn enabled_defaults_and_roundtrip_in_temp_dir() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lan-ip-guard-enabled-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    fs::write(
        &path,
        r#"{"interface_id":"eth0","addresses":[{"ip":"10.0.0.8","note":"旧"}]}"#,
    )
    .unwrap();
    let old = load_config(&path).unwrap();
    assert!(old.addresses[0].enabled);

    let config = AppConfig {
        interface_id: Some("eth0".into()),
        addresses: vec![
            AddressEntry {
                ip: "10.0.0.8".into(),
                note: "允许".into(),
                mac: None,
                enabled: true,
            },
            AddressEntry {
                ip: "10.0.0.9".into(),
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
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_path_lives_next_to_running_program() {
    let path = config_path();
    assert_eq!(path.file_name().and_then(|name| name.to_str()), Some("config.json"));
    let parent = path.parent().expect("config parent");
    if let Ok(exe) = std::env::current_exe() {
        if let Some(exe_dir) = exe.parent() {
            if !exe_dir.as_os_str().is_empty() {
                assert_eq!(parent, exe_dir);
                return;
            }
        }
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| ".".into());
    assert_eq!(parent, cwd.as_path());
}

#[test]
fn batch_range_expand_and_validate_without_lan() {
    let expanded = expand_ipv4_batch("192.168.8.20-22\n192.168.8.30").unwrap();
    assert_eq!(
        expanded,
        vec![
            Ipv4Addr::new(192, 168, 8, 20),
            Ipv4Addr::new(192, 168, 8, 21),
            Ipv4Addr::new(192, 168, 8, 22),
            Ipv4Addr::new(192, 168, 8, 30)
        ]
    );

    let iface = NetInterface {
        id: "eth-test".into(),
        display_name: "测试网卡".into(),
        mac: MacAddr::parse("02:00:00:00:00:01").unwrap(),
        ipv4: vec![Ipv4Net::new(Ipv4Addr::new(192, 168, 8, 10), 24)],
        is_up: true,
        is_loopback: false,
        index: 1,
    };
    let plan = plan_batch_add(
        "192.168.8.20-21",
        &iface,
        &["192.168.8.20".into()],
    )
    .unwrap();
    assert_eq!(plan.accepted, vec![Ipv4Addr::new(192, 168, 8, 21)]);
    assert_eq!(plan.skipped_existing, vec![Ipv4Addr::new(192, 168, 8, 20)]);

    let err = expand_ipv4_batch("10.1.0.1-10.1.2.1").unwrap_err();
    assert!(matches!(err, ParseError::RangeTooLarge { .. }));
}

#[test]
fn old_and_new_mac_config_formats() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("lan-ip-guard-mac-{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("config.json");
    fs::write(
        &path,
        r#"{"interface_id":"eth0","addresses":[{"ip":"192.168.9.10","note":"旧"}]}"#,
    )
    .unwrap();
    let old = load_config(&path).unwrap();
    assert_eq!(old.mac_mode, MacMode::Local);
    assert_eq!(old.addresses[0].mac, None);
    assert!(old.addresses[0].enabled);

    let config = AppConfig {
        interface_id: Some("eth0".into()),
        addresses: vec![AddressEntry {
            ip: "192.168.9.11".into(),
            note: "新".into(),
            mac: Some("02:00:00:00:00:11".into()),
            enabled: false,
        }],
        mac_mode: MacMode::RandomPerIp,
    };
    save_config(&path, &config).unwrap();
    assert_eq!(load_config(&path).unwrap(), config);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn numeric_sort_and_bulk_enable_selection() {
    let mut entries = vec![
        AddressEntry::new("192.168.1.10", "十"),
        AddressEntry::new("192.168.1.2", "二"),
        AddressEntry::new("192.168.1.9", "九"),
    ];
    sort_address_entries(&mut entries);
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry.ip.as_str())
            .collect::<Vec<_>>(),
        vec!["192.168.1.2", "192.168.1.9", "192.168.1.10"]
    );

    assert_eq!(set_all_enabled(&mut entries, false), 3);
    assert_eq!(enabled_count(&entries), 0);
    entries[1].enabled = true;
    assert_eq!(enabled_count(&entries), 1);

    let requests: Vec<ReserveRequest> = entries
        .iter()
        .map(|entry| ReserveRequest {
            ip: entry.ip.clone(),
            note: entry.note.clone(),
            mac: entry.mac.clone(),
            enabled: entry.enabled,
        })
        .collect();
    let selected = enabled_requests(&requests);
    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].ip, "192.168.1.9");

    set_all_enabled(&mut entries, true);
    assert_eq!(enabled_count(&entries), 3);
}
