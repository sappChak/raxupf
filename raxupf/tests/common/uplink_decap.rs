use std::{mem, net::Ipv6Addr, process::Command, sync::Arc};

use aya::{TestRun, TestRunOptions, test_helpers::NetNsGuard};
use aya_ebpf::bindings::xdp_action;
use etherparse::PacketBuilder;
use raxupf::{StoreRules, loader::load_ebpf_with_logger};
use raxupf_common::{
    PDR_MAP_SIZE, PodBool,
    far::{DestinationInterfacePod, FarAction, FarInfo},
    fteid::{FteidPod, Teid},
    gtpu::{GTPU_PORT, GtpuHdr, GtpuOptFields, GtpuULPduExtensionHdr, OUTER_HDRS_LEN_SUM},
    pdi::{PdiMask, PdiPod, SourceInterfacePod},
    pdr::{OhrPod, PdrInfo},
};

use crate::common::spawn_dataplane_test_setup;

const GNB_MAC: [u8; 6] = [0x02, 0x42, 0xac, 0x14, 0x00, 0xa0];
const UPF_MAC: [u8; 6] = [0x02, 0x42, 0xac, 0x14, 0x00, 0x14];

const GNB_IP: [u8; 4] = [172, 20, 0, 160];
const UPF_IP: [u8; 4] = [127, 0, 0, 1];

const UE_IP: [u8; 4] = [10, 60, 0, 17];
const DNN_IP: [u8; 4] = [172, 20, 0, 155];
const UE_UDP_PORT: u16 = 58331;
const DNN_UDP_PORT: u16 = 5299;

const UPF_TEID: u32 = 0x2bfd;
const TTL: u8 = 64;

fn bytes_of<T: Sized>(val: &T) -> &[u8] {
    let size = size_of::<T>();
    unsafe { core::slice::from_raw_parts(core::ptr::from_ref::<T>(val).cast::<u8>(), size) }
}

fn ip(args: &[&str]) {
    let st = Command::new("ip").args(args).status().unwrap();
    assert!(st.success(), "ip with {:?} failed", args);
}

fn prepare_netns() -> (NetNsGuard, u32) {
    let ns = NetNsGuard::new().unwrap();
    ip(&["link", "add", "eth0", "type", "dummy"]);
    ip(&["addr", "add", "172.20.0.130/16", "dev", "eth0"]);
    ip(&["link", "set", "eth0", "up"]);
    let n3 = nix::net::if_::if_nametoindex("eth0").unwrap();

    ip(&[
        "neigh",
        "add",
        "172.20.0.155",
        "lladdr",
        "aa:bb:cc:dd:ee:ff",
        "dev",
        "eth0",
        "nud",
        "permanent",
    ]);

    // ip(&["a"]);
    // ip(&["route", "get", "172.20.0.155"]);
    (ns, n3)
}

async fn prepare_ul_ctx(maps: Arc<dyn StoreRules + Send + Sync>) -> anyhow::Result<()> {
    let mut pdrs = [PdrInfo::default(); PDR_MAP_SIZE];
    let far_id = 2;

    let expected_pdi = PdiPod {
        pdi_mask: PdiMask::F_TEID,
        source_interface: SourceInterfacePod::ACCESS,
        fteid: FteidPod::new(
            Teid::new(UPF_TEID),
            UPF_IP,
            Ipv6Addr::UNSPECIFIED.octets(),
            true,
            false,
        ),
        ..Default::default()
    };
    let expected_pdr = PdrInfo {
        pdr_id: 2,
        precedence: 65535,
        outer_header_removal: OhrPod::GTPU_UDP_IP,
        pdi: expected_pdi,
        allocated: PodBool::TRUE,
        far_id,
        ..Default::default()
    };

    pdrs[0] = expected_pdr;
    maps.insert_ul_pdrs(UPF_TEID, pdrs)?;

    let far = FarInfo {
        destination_interface: DestinationInterfacePod::CORE,
        action: FarAction::FORW,
        allocated: PodBool::TRUE,
        ..Default::default()
    };
    maps.insert_far(far_id, far)?;
    Ok(())
}

fn inner_ipv4_upd(payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ipv4(UE_IP, DNN_IP, TTL).udp(UE_UDP_PORT, DNN_UDP_PORT);
    let mut out = Vec::<u8>::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

fn outer_ipv4_udp_gtpu(inner_ipv4: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(GNB_MAC, UPF_MAC)
        .ipv4(GNB_IP, UPF_IP, TTL)
        .udp(GTPU_PORT, GTPU_PORT);

    let mut payload = Vec::<u8>::with_capacity(OUTER_HDRS_LEN_SUM + inner_ipv4.len());
    let gtpu_hdr = GtpuHdr::new(UPF_TEID, inner_ipv4.len() as u16).unwrap();
    // SAFETY: GtpuHdr consists of u8s
    let gtpuh = unsafe {
        core::slice::from_raw_parts(
            &gtpu_hdr as *const GtpuHdr as *const u8,
            mem::size_of::<GtpuHdr>(),
        )
    };
    payload.extend_from_slice(gtpuh);

    let opth = GtpuOptFields::new();
    // SAFETY: GtpuOptFields consists of u8s
    let gtpu_opt = unsafe {
        core::slice::from_raw_parts(
            &opth as *const GtpuOptFields as *const u8,
            mem::size_of::<GtpuOptFields>(),
        )
    };
    payload.extend_from_slice(gtpu_opt);

    let pduh = GtpuULPduExtensionHdr::new(1).unwrap();
    // SAFETY: GtpuULPduExtensionHdr consists of u8s
    let gtpuh_pdu = unsafe {
        core::slice::from_raw_parts(
            &pduh as *const GtpuULPduExtensionHdr as *const u8,
            mem::size_of::<GtpuULPduExtensionHdr>(),
        )
    };
    payload.extend_from_slice(gtpuh_pdu);
    payload.extend_from_slice(inner_ipv4);

    let mut out = Vec::<u8>::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, &payload).unwrap();

    out
}

#[tokio::test]
async fn returns_tx_for_valid_session_packet() -> anyhow::Result<()> {
    let (_ns, ifindex) = prepare_netns();

    env_logger::builder().is_test(true).try_init()?;
    let (mut ebpf, mut logger) = load_ebpf_with_logger().await?;
    let test_setup = spawn_dataplane_test_setup(&mut ebpf).await?;
    let ctx = test_setup.ctx();
    let maps = ctx.maps();

    prepare_ul_ctx(maps).await?;

    let packet = outer_ipv4_udp_gtpu(&inner_ipv4_upd(b"hello world"));

    let mut binding = test_setup.xdp.unwrap();
    let xdp_prog = binding.xdp_prog();

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct XdpMd {
        data: u32,
        data_end: u32,
        data_meta: u32,
        ingress_ifindex: u32,
        rx_queue_index: u32,
        egress_ifindex: u32,
    }

    let ctx = XdpMd {
        data: 0,
        data_end: packet.len() as u32,
        data_meta: 0,
        ingress_ifindex: ifindex,
        // RX queue cannot be specified without specifying an ingress
        rx_queue_index: 0,
        // egress cannot be specified
        egress_ifindex: 0,
    };

    let size = size_of::<XdpMd>();
    let ctx_bytes = bytes_of(&ctx);
    let mut ctx_out = vec![0u8; size];
    let mut packet_out = [0u8; 1392];

    let opts = TestRunOptions {
        data_in: Some(&packet),
        data_out: Some(&mut packet_out),
        ctx_in: Some(ctx_bytes),
        ctx_out: Some(&mut ctx_out),
        repeat: 1,
        ..TestRunOptions::default()
    };

    let result = xdp_prog.test_run(opts).unwrap();
    println!(
        "Program returned: {}, took {} ns",
        result.return_value,
        result.duration.as_nanos()
    );
    logger.flush();

    assert_eq!(result.return_value, xdp_action::XDP_TX);

    Ok(())
}
