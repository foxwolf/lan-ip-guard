//! 隔离网络命名空间中的保留与冲突测试。默认忽略，避免碰到真实局域网。
//!
//! 运行：
//! ```text
//! cargo test --test netns_reserve -- --ignored --nocapture
//! ```
//!
//! 使用两个 netns 加一对 veth，模拟一小段局域网：一侧运行保留逻辑，另一侧模拟其他设备。

use std::env;
use std::net::Ipv4Addr;
use std::process::Command;
use std::thread;
use std::time::Duration;

use lan_ip_guard::conflict::{decide_claim, ClaimDecision, ProbeObservation};
use lan_ip_guard::iface::{list_interfaces, Ipv4Net, MacAddr};
use lan_ip_guard::platform::{add_secondary_ipv4, probe, remove_secondary_ipv4};

const NS_A: &str = "lanipguardA";
const NS_B: &str = "lanipguardB";
const INSIDE_ENV: &str = "LAN_IP_GUARD_NETNS_INSIDE";
const PHASE_ENV: &str = "LAN_IP_GUARD_NETNS_PHASE";
const PEER_MAC_ENV: &str = "LAN_IP_GUARD_PEER_MAC";
const IP_BIN: &str = "/usr/sbin/ip";

fn run(cmd: &str, args: &[&str]) {
    let status = Command::new(cmd)
        .args(args)
        .status()
        .unwrap_or_else(|err| panic!("无法执行 {cmd}: {err}"));
    assert!(status.success(), "{cmd} {args:?} 失败");
}

fn run_ok(cmd: &str, args: &[&str]) -> bool {
    Command::new(cmd)
        .args(args)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn cleanup() {
    let _ = Command::new("sudo")
        .args([IP_BIN, "netns", "del", NS_A])
        .status();
    let _ = Command::new("sudo")
        .args([IP_BIN, "netns", "del", NS_B])
        .status();
    let _ = Command::new("sudo")
        .args([IP_BIN, "link", "del", "vethA"])
        .status();
}

fn reexec_in_a(phase: &str, peer_mac: Option<&str>) {
    let exe = env::current_exe().expect("current_exe");
    let mut cmd = Command::new("sudo");
    cmd.args([IP_BIN, "netns", "exec", NS_A, "env"]);
    cmd.arg(format!("{INSIDE_ENV}=1"));
    cmd.arg(format!("{PHASE_ENV}={phase}"));
    if let Some(mac) = peer_mac {
        cmd.arg(format!("{PEER_MAC_ENV}={mac}"));
    }
    cmd.args([
        exe.to_str().unwrap(),
        "--ignored",
        "--exact",
        "reserve_and_conflict_in_netns",
        "--nocapture",
    ]);
    let status = cmd.status().expect("reexec in netns A");
    assert!(status.success(), "命名空间 A 内阶段 {phase} 失败");
}

fn read_mac(ns: &str, iface: &str) -> String {
    let output = Command::new("sudo")
        .args([
            IP_BIN, "netns", "exec", ns, "cat",
            &format!("/sys/class/net/{iface}/address"),
        ])
        .output()
        .expect("read mac");
    assert!(output.status.success());
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

#[test]
#[ignore]
fn reserve_and_conflict_in_netns() {
    if env::var(INSIDE_ENV).ok().as_deref() == Some("1") {
        match env::var(PHASE_ENV).ok().as_deref() {
            Some("reserve") => phase_reserve(),
            Some("release") => phase_release(),
            Some("conflict") => phase_conflict(),
            other => panic!("未知测试阶段: {other:?}"),
        }
        return;
    }

    if !run_ok("sudo", &["-n", "true"]) {
        panic!("隔离测试需要免密 sudo，以便创建网络命名空间");
    }

    cleanup();
    run("sudo", &[IP_BIN, "netns", "add", NS_A]);
    run("sudo", &[IP_BIN, "netns", "add", NS_B]);
    run(
        "sudo",
        &[
            IP_BIN, "link", "add", "vethA", "type", "veth", "peer", "name", "vethB",
        ],
    );
    run("sudo", &[IP_BIN, "link", "set", "vethA", "netns", NS_A]);
    run("sudo", &[IP_BIN, "link", "set", "vethB", "netns", NS_B]);

    for ns in [NS_A, NS_B] {
        run(
            "sudo",
            &[IP_BIN, "netns", "exec", ns, IP_BIN, "link", "set", "lo", "up"],
        );
    }
    run(
        "sudo",
        &[
            IP_BIN, "netns", "exec", NS_A, IP_BIN, "link", "set", "vethA", "up",
        ],
    );
    run(
        "sudo",
        &[
            IP_BIN, "netns", "exec", NS_B, IP_BIN, "link", "set", "vethB", "up",
        ],
    );
    run(
        "sudo",
        &[
            IP_BIN, "netns", "exec", NS_A, IP_BIN, "addr", "add", "10.66.0.1/24", "dev", "vethA",
        ],
    );
    run(
        "sudo",
        &[
            IP_BIN, "netns", "exec", NS_B, IP_BIN, "addr", "add", "10.66.0.2/24", "dev", "vethB",
        ],
    );

    reexec_in_a("reserve", None);

    let arping = Command::new("sudo")
        .args([
            IP_BIN, "netns", "exec", NS_B, "arping", "-c", "2", "-I", "vethB", "10.66.0.50",
        ])
        .status()
        .expect("arping from B");
    assert!(
        arping.success(),
        "保留后，对端命名空间应能通过 ARP 看到该地址已被占用"
    );

    reexec_in_a("release", None);

    run(
        "sudo",
        &[
            IP_BIN, "netns", "exec", NS_B, IP_BIN, "addr", "add", "10.66.0.50/24", "dev", "vethB",
        ],
    );
    thread::sleep(Duration::from_millis(200));
    let peer_mac = read_mac(NS_B, "vethB");
    reexec_in_a("conflict", Some(&peer_mac));

    cleanup();
}

fn iface_a() -> lan_ip_guard::iface::NetInterface {
    list_interfaces()
        .expect("list_interfaces")
        .into_iter()
        .find(|iface| iface.id == "vethA")
        .expect("找不到 vethA")
}

fn phase_reserve() {
    let iface = iface_a();
    let target = Ipv4Addr::new(10, 66, 0, 50);
    let net = Ipv4Net::new(Ipv4Addr::new(10, 66, 0, 1), 24);

    let before = probe(&iface, target).expect("probe before");
    assert_eq!(before, ProbeObservation::Silent, "保留前地址应为空闲");
    assert_eq!(decide_claim(iface.mac, before), ClaimDecision::Claim);

    add_secondary_ipv4(&iface, target, net).expect("add secondary");
    thread::sleep(Duration::from_millis(400));

    let ping = Command::new("ping")
        .args(["-c", "1", "-W", "1", "10.66.0.50"])
        .status()
        .unwrap();
    assert!(ping.success(), "保留后应能 ping 通该地址");

    let iface = iface_a();
    assert!(iface.owns_ip(target), "副地址应出现在网卡上");
    match probe(&iface, target).expect("probe after") {
        ProbeObservation::ArpReply { mac } => assert_eq!(mac, iface.mac),
        other => panic!("保留后探测结果异常: {other:?}"),
    }
}

fn phase_release() {
    let iface = iface_a();
    let target = Ipv4Addr::new(10, 66, 0, 50);
    let net = Ipv4Net::new(Ipv4Addr::new(10, 66, 0, 1), 24);
    remove_secondary_ipv4(&iface, target, net).expect("remove secondary");
    thread::sleep(Duration::from_millis(200));
    let iface = iface_a();
    assert!(!iface.owns_ip(target), "释放后副地址应消失");
}

fn phase_conflict() {
    let iface = iface_a();
    let target = Ipv4Addr::new(10, 66, 0, 50);
    let peer_mac = MacAddr::parse(&env::var(PEER_MAC_ENV).expect("peer mac")).expect("parse mac");
    let occupied = probe(&iface, target).expect("probe occupied");
    match occupied {
        ProbeObservation::ArpReply { mac } => {
            assert_eq!(mac, peer_mac, "占用方 MAC 应来自对端设备");
            assert_eq!(
                decide_claim(iface.mac, occupied),
                ClaimDecision::RefuseOccupied {
                    mac: Some(peer_mac)
                }
            );
        }
        other => panic!("对端占用后应收到 ARP 应答，实际为 {other:?}"),
    }
}
