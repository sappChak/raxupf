#![allow(unused_variables)]

use std::{process::Command, sync::Arc};

use aya::test_helpers::NetNsGuard;
use raxupf::{
    AyaArray, BpfMaps, StoreRules,
    configuration::config::{Configuration, get_configuration},
    loader::{LoadResult, load_ebpf, load_xdp_progs},
    pfcp::PfcpContext,
};

use crate::topology::{CORE_PREFIX_LEN, DN_IP, DN_MAC, GNB_IP, GNB_MAC, N3_IFACE, UPF_IP, UPF_MAC};

pub struct MockMaps {}

impl StoreRules for MockMaps {
    fn insert_ul_pdrs(
        &self,
        teid: u32,
        pdrs: [raxupf_common::pdr::PdrInfo; raxupf_common::PDR_MAP_SIZE],
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn insert_dl_pdrs_ivp4(
        &self,
        ipv4: u32,
        pdrs: [raxupf_common::pdr::PdrInfo; raxupf_common::PDR_MAP_SIZE],
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn insert_dl_pdr_ivp6(
        &self,
        ipv6: u128,
        pdrs: [raxupf_common::pdr::PdrInfo; raxupf_common::PDR_MAP_SIZE],
    ) -> anyhow::Result<()> {
        Ok(())
    }

    fn insert_far(&self, far_id: u32, far: raxupf_common::far::FarInfo) -> anyhow::Result<()> {
        Ok(())
    }

    fn insert_qer(&self, qer_id: u32, qer: raxupf_common::qer::QerInfo) -> anyhow::Result<()> {
        Ok(())
    }

    fn insert_urr(&self, urr_id: u32, urr: raxupf_common::urr::UrrInfo) -> anyhow::Result<()> {
        Ok(())
    }
}

pub struct TestSetup<'a> {
    pub ctx: Arc<PfcpContext>,
    pub _ebpf: Option<aya::Ebpf>,
    pub xdp: Option<LoadResult<'a>>,
    /// Index of the N3 interface inside the test netns.
    pub n3_ifindex: u32,
    _netns: NetNsGuard,
}

impl<'a> TestSetup<'a> {
    pub fn ctx(&self) -> &PfcpContext {
        &self.ctx
    }
}

fn ip(args: &[&str]) {
    let st = Command::new("ip").args(args).status().unwrap();
    assert!(st.success(), "ip with {:?} failed", args);
}

fn fmt_mac(mac: [u8; 6]) -> String {
    mac.map(|b| format!("{b:02x}")).join(":")
}

fn prepare_netns() -> (NetNsGuard, u32) {
    let ns = NetNsGuard::new().unwrap();

    let upf_mac = fmt_mac(UPF_MAC);
    let upf_cidr = format!("{UPF_IP}/{CORE_PREFIX_LEN}");
    ip(&["link", "add", N3_IFACE, "type", "dummy"]);
    ip(&["link", "set", N3_IFACE, "address", upf_mac.as_str()]);
    ip(&["addr", "add", upf_cidr.as_str(), "dev", N3_IFACE]);
    ip(&["link", "set", N3_IFACE, "up"]);

    for (addr, mac) in [(DN_IP, DN_MAC), (GNB_IP, GNB_MAC)] {
        let (addr, mac) = (addr.to_string(), fmt_mac(mac));
        ip(&[
            "neigh",
            "add",
            addr.as_str(),
            "lladdr",
            mac.as_str(),
            "dev",
            N3_IFACE,
            "nud",
            "permanent",
        ]);
    }

    let ifindex = nix::net::if_::if_nametoindex(N3_IFACE).unwrap();
    (ns, ifindex)
}

fn load_test_configuration() -> Configuration {
    let configuration =
        get_configuration().expect("failed to load configuration (is APP_ENV=test set?)");

    let upf_ip = UPF_IP.to_string();
    assert_eq!(configuration.pfcp.node_id, upf_ip);
    assert_eq!(configuration.pfcp.local_addr, upf_ip);
    assert_eq!(configuration.gtpu.ipv4_addr, upf_ip);
    assert_eq!(configuration.gtpu.iface, N3_IFACE);
    assert_eq!(configuration.gtpu.mode, "generic");

    configuration
}

pub async fn spawn_cp_test_setup<'a>() -> anyhow::Result<TestSetup<'a>> {
    let configuration = load_test_configuration();
    let (netns, n3_ifindex) = prepare_netns();

    let ebpf = load_ebpf().await?;
    let maps = Arc::new(MockMaps {});

    let ctx = PfcpContext::new(maps, &configuration).await?;
    Ok(TestSetup {
        ctx,
        _ebpf: Some(ebpf),
        xdp: None,
        n3_ifindex,
        _netns: netns,
    })
}

pub async fn spawn_dataplane_test_setup<'a>(
    ebpf: &'a mut aya::Ebpf,
) -> anyhow::Result<TestSetup<'a>> {
    let configuration = load_test_configuration();
    let (netns, n3_ifindex) = prepare_netns();

    let mut array = AyaArray::try_from(ebpf.take_map("INT_IPS_V4").unwrap())?;
    array.set(0, UPF_IP.to_bits(), 0)?;
    array.set(1, UPF_IP.to_bits(), 0)?;

    let maps = Arc::new(BpfMaps::new(ebpf)?);
    let load_result = load_xdp_progs(ebpf)?;

    let ctx = PfcpContext::new(maps, &configuration).await?;
    Ok(TestSetup {
        ctx,
        _ebpf: None,
        xdp: Some(load_result),
        n3_ifindex,
        _netns: netns,
    })
}
