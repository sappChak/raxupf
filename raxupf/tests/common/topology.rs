use std::net::Ipv4Addr;

pub const CORE_PREFIX_LEN: u8 = 24;

pub const SMF_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 110);
pub const UPF_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 130);
pub const GNB_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 160);
pub const DN_IP: Ipv4Addr = Ipv4Addr::new(172, 20, 0, 155);
pub const UE_IP: Ipv4Addr = Ipv4Addr::new(10, 60, 0, 17);

pub const fn docker_mac(ip: Ipv4Addr) -> [u8; 6] {
    let o = ip.octets();
    [0x02, 0x42, o[0], o[1], o[2], o[3]]
}

pub const UPF_MAC: [u8; 6] = docker_mac(UPF_IP);
pub const GNB_MAC: [u8; 6] = docker_mac(GNB_IP);
pub const DN_MAC: [u8; 6] = docker_mac(DN_IP);

pub const N3_IFACE: &str = "eth0";

pub const PFCP_PORT: u16 = 8805;
pub const UE_UDP_PORT: u16 = 58331;
pub const DN_UDP_PORT: u16 = 5299;

pub const SMF_NODE_ID: &str = "smf.open5gs.org";
pub const SMF_SEID: u64 = 0x3a5;
pub const DNN: &str = "internet";

pub const UL_TEID: u32 = 0x1234;
pub const DL_TEID: u32 = 0x5678;
pub const CP_TEID: u32 = 0x7777;

pub const IPV4_TTL: u8 = 64;
