//! 局域网 IPv4 防冲突保留工具的核心逻辑。
//!
//! 图形界面在 `main.rs`。本库提供地址解析、配置读写、占用判定和系统侧保留操作，
//! 便于在不依赖真实局域网的情况下做单元测试。

pub mod config;
pub mod conflict;
pub mod engine;
pub mod iface;
pub mod l2;
pub mod l2_guard;
pub mod parse;
pub mod platform;

pub use config::{
    assign_missing_macs, config_path, enabled_count, generate_random_mac, load_config, save_config,
    set_all_enabled, sort_address_entries, AddressEntry, AppConfig, MacMode,
};
pub use conflict::{
    classify_monitor, classify_probe, decide_claim, ClaimDecision, MonitorVerdict, Occupancy,
    ProbeObservation,
};
pub use engine::{Engine, EngineCommand, EngineEvent};
pub use iface::{find_iface, Ipv4Net, MacAddr, NetInterface};
pub use parse::{
    expand_ipv4_batch, parse_ipv4_list, parse_ipv4_token, plan_batch_add, validate_reservation_ip,
    BatchAddPlan, ParseError, MAX_BATCH_ADDRESSES,
};
