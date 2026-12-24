use std::net::Ipv4Addr;

use crate::iface::MacAddr;

/// 一次占用探测看到的结果。不依赖真实网络，便于单元测试。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeObservation {
    /// ARP 与 ping 都没有回应。
    Silent,
    /// 收到 ARP 应答。
    ArpReply { mac: MacAddr },
    /// ARP 无应答，但 ping 有回应。
    PingOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Occupancy {
    Free,
    HeldBySelf,
    HeldByOther { mac: Option<MacAddr> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimDecision {
    Claim,
    AlreadyHeldBySelf,
    RefuseOccupied { mac: Option<MacAddr> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MonitorVerdict {
    StillOurs,
    NoReply,
    Conflict { mac: Option<MacAddr> },
}

pub fn classify_probe(local_mac: MacAddr, observation: ProbeObservation) -> Occupancy {
    match observation {
        ProbeObservation::Silent => Occupancy::Free,
        ProbeObservation::PingOnly => Occupancy::HeldByOther { mac: None },
        ProbeObservation::ArpReply { mac } if mac == local_mac => Occupancy::HeldBySelf,
        ProbeObservation::ArpReply { mac } => Occupancy::HeldByOther { mac: Some(mac) },
    }
}

pub fn decide_claim(local_mac: MacAddr, observation: ProbeObservation) -> ClaimDecision {
    match classify_probe(local_mac, observation) {
        Occupancy::Free => ClaimDecision::Claim,
        Occupancy::HeldBySelf => ClaimDecision::AlreadyHeldBySelf,
        Occupancy::HeldByOther { mac } => ClaimDecision::RefuseOccupied { mac },
    }
}

/// 保留期间的冲突判定。
///
/// - ARP 仍指向本机：正常
/// - ARP 指向其他 MAC，或仅 ping 通但 ARP 不是本机：冲突
/// - 完全无应答：可能是网卡或链路问题，先记为无应答，不立刻当成被抢占
pub fn classify_monitor(local_mac: MacAddr, observation: ProbeObservation) -> MonitorVerdict {
    classify_monitor_allowed(&[local_mac], observation)
}

/// 随机 MAC 模式下，本机 MAC 与该 IP 的虚拟 MAC 都视为“仍由我们应答”。
pub fn classify_monitor_allowed(allowed: &[MacAddr], observation: ProbeObservation) -> MonitorVerdict {
    match observation {
        ProbeObservation::ArpReply { mac } if allowed.iter().any(|item| *item == mac) => {
            MonitorVerdict::StillOurs
        }
        ProbeObservation::ArpReply { mac } => MonitorVerdict::Conflict { mac: Some(mac) },
        ProbeObservation::PingOnly => MonitorVerdict::Conflict { mac: None },
        ProbeObservation::Silent => MonitorVerdict::NoReply,
    }
}

pub fn occupancy_text(ip: Ipv4Addr, occupancy: Occupancy) -> String {
    match occupancy {
        Occupancy::Free => format!("{ip} 当前空闲，可以保留"),
        Occupancy::HeldBySelf => format!("{ip} 已由本机持有"),
        Occupancy::HeldByOther { mac: Some(mac) } => {
            format!("{ip} 已被其他设备占用，MAC {mac}")
        }
        Occupancy::HeldByOther { mac: None } => {
            format!("{ip} 已被占用（ping 有回应，但未读到 MAC）")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(s: &str) -> MacAddr {
        MacAddr::parse(s).unwrap()
    }

    #[test]
    fn silent_means_free_and_claimable() {
        let local = mac("00:11:22:33:44:55");
        assert_eq!(
            classify_probe(local, ProbeObservation::Silent),
            Occupancy::Free
        );
        assert_eq!(
            decide_claim(local, ProbeObservation::Silent),
            ClaimDecision::Claim
        );
    }

    #[test]
    fn other_mac_is_occupied_and_refused() {
        let local = mac("00:11:22:33:44:55");
        let other = mac("aa:bb:cc:dd:ee:ff");
        let obs = ProbeObservation::ArpReply { mac: other };
        assert_eq!(
            classify_probe(local, obs),
            Occupancy::HeldByOther { mac: Some(other) }
        );
        assert_eq!(
            decide_claim(local, obs),
            ClaimDecision::RefuseOccupied { mac: Some(other) }
        );
    }

    #[test]
    fn own_mac_is_already_held() {
        let local = mac("00:11:22:33:44:55");
        let obs = ProbeObservation::ArpReply { mac: local };
        assert_eq!(classify_probe(local, obs), Occupancy::HeldBySelf);
        assert_eq!(
            decide_claim(local, obs),
            ClaimDecision::AlreadyHeldBySelf
        );
    }

    #[test]
    fn ping_only_is_occupied_without_mac() {
        let local = mac("00:11:22:33:44:55");
        assert_eq!(
            decide_claim(local, ProbeObservation::PingOnly),
            ClaimDecision::RefuseOccupied { mac: None }
        );
    }

    #[test]
    fn monitor_detects_conflict_and_silence() {
        let local = mac("00:11:22:33:44:55");
        let other = mac("aa:bb:cc:dd:ee:01");
        assert_eq!(
            classify_monitor(local, ProbeObservation::ArpReply { mac: local }),
            MonitorVerdict::StillOurs
        );
        assert_eq!(
            classify_monitor(local, ProbeObservation::ArpReply { mac: other }),
            MonitorVerdict::Conflict { mac: Some(other) }
        );
        assert_eq!(
            classify_monitor(local, ProbeObservation::PingOnly),
            MonitorVerdict::Conflict { mac: None }
        );
        assert_eq!(
            classify_monitor(local, ProbeObservation::Silent),
            MonitorVerdict::NoReply
        );
    }
}
