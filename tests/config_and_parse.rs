use lan_ip_guard::config::{load_config, save_config, AddressEntry, AppConfig};
use lan_ip_guard::conflict::{decide_claim, ClaimDecision, ProbeObservation};
use lan_ip_guard::iface::MacAddr;
use lan_ip_guard::parse::parse_ipv4_list;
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
        }],
    };
    save_config(&path, &config).unwrap();
    assert_eq!(load_config(&path).unwrap(), config);
    let _ = fs::remove_dir_all(&dir);
}
