use std::{mem, net::Ipv6Addr, sync::Arc};

use aya::{TestRun, TestRunOptions};
use aya_ebpf::bindings::xdp_action;
use etherparse::{Ethernet2Header, PacketBuilder};
use raxupf::{StoreRules, loader::load_ebpf_with_logger};
use raxupf_common::{
    PDR_MAP_SIZE, PodBool,
    far::{DestinationInterfacePod, FarAction, FarInfo},
    fteid::{FteidPod, Teid},
    gtpu::{GTPU_PORT, GtpuHdr, GtpuOptFields, GtpuULPduExtensionHdr, OUTER_HDRS_LEN_SUM},
    pdi::{PdiMask, PdiPod, SourceInterfacePod},
    pdr::{OhrPod, PdrInfo},
};

use crate::{
    common::spawn_dataplane_test_setup,
    helpers::ul_pdr_params,
    topology::{
        DN_IP, DN_MAC, DN_UDP_PORT, GNB_IP, GNB_MAC, IPV4_TTL, UE_IP, UE_UDP_PORT, UL_TEID, UPF_IP,
        UPF_MAC,
    },
};

fn bytes_of<T: Sized>(val: &T) -> &[u8] {
    let size = mem::size_of::<T>();
    unsafe { core::slice::from_raw_parts(core::ptr::from_ref::<T>(val).cast::<u8>(), size) }
}

fn fold_csum(mut sum: u32) -> u16 {
    sum = (sum & 0xffff).wrapping_add(sum >> 16);
    sum = (sum & 0xffff).wrapping_add(sum >> 16);
    (!sum) as u16
}

fn calculate_checksum(bytes: &[u8]) -> u16 {
    let (pairs, remainder) = bytes.as_chunks::<2>();
    let mut sum = pairs
        .iter()
        .map(|p| u16::from_be_bytes(*p) as u32)
        .sum::<u32>();
    if let [rest] = remainder {
        sum += u16::from_be_bytes([*rest, 0]) as u32;
    };
    fold_csum(sum)
}

async fn prepare_ul_ctx(maps: Arc<dyn StoreRules + Send + Sync>) -> anyhow::Result<()> {
    let params = ul_pdr_params();
    let mut pdrs = [PdrInfo::default(); PDR_MAP_SIZE];
    let far_id = 2;

    let expected_pdi = PdiPod {
        pdi_mask: PdiMask::F_TEID,
        source_interface: SourceInterfacePod::ACCESS,
        fteid: FteidPod::new(
            Teid::new(UL_TEID),
            UPF_IP.octets(),
            Ipv6Addr::UNSPECIFIED.octets(),
            true,
            false,
        ),
        ..Default::default()
    };
    let expected_pdr = PdrInfo {
        pdr_id: params.pdr_id,
        precedence: params.precedence,
        outer_header_removal: OhrPod::GTPU_UDP_IP,
        pdi: expected_pdi,
        allocated: PodBool::TRUE,
        far_id,
        ..Default::default()
    };

    pdrs[0] = expected_pdr;
    maps.insert_ul_pdrs(UL_TEID, pdrs)?;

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
    let builder =
        PacketBuilder::ipv4(UE_IP.octets(), DN_IP.octets(), IPV4_TTL).udp(UE_UDP_PORT, DN_UDP_PORT);
    let mut out = Vec::<u8>::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

fn outer_ipv4_udp_gtpu(inner_ipv4: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(GNB_MAC, UPF_MAC)
        .ipv4(GNB_IP.octets(), UPF_IP.octets(), IPV4_TTL)
        .udp(GTPU_PORT, GTPU_PORT);

    let mut payload = Vec::<u8>::with_capacity(OUTER_HDRS_LEN_SUM + inner_ipv4.len());
    let gtpu_hdr = GtpuHdr::new(UL_TEID, inner_ipv4.len() as u16).unwrap();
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
    let _ = env_logger::builder().is_test(true).try_init();
    let (mut ebpf, mut logger) = load_ebpf_with_logger().await?;
    let test_setup = spawn_dataplane_test_setup(&mut ebpf).await?;
    let ifindex = test_setup.n3_ifindex;
    let ctx = test_setup.ctx();
    let maps = ctx.maps();

    prepare_ul_ctx(maps).await?;

    let packet_in = outer_ipv4_udp_gtpu(&inner_ipv4_upd(b"hello world"));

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
        data_end: packet_in.len() as u32,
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
        data_in: Some(&packet_in),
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

    let ethh = etherparse::Ethernet2HeaderSlice::from_slice(&packet_out)?;
    assert_eq!(ethh.source(), UPF_MAC);
    assert_eq!(ethh.destination(), DN_MAC);

    let iph = etherparse::Ipv4HeaderSlice::from_slice(&packet_out[Ethernet2Header::LEN..])?;
    assert_eq!(iph.source_addr(), UE_IP);
    assert_eq!(iph.destination_addr(), DN_IP);
    assert!(calculate_checksum(iph.slice()) == 0);

    let udph = etherparse::UdpHeaderSlice::from_slice(
        &packet_out[Ethernet2Header::LEN + iph.slice().len()..],
    )?;
    assert_eq!(udph.source_port(), UE_UDP_PORT);
    assert_eq!(udph.destination_port(), DN_UDP_PORT);

    Ok(())
}
