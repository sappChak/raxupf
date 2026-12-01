use std::{net::Ipv6Addr, sync::Arc};

use aya::{TestRun, TestRunOptions};
use aya_ebpf::bindings::xdp_action;
use etherparse::PacketBuilder;
use raxupf::{StoreRules, loader::load_ebpf_with_logger};
use raxupf_common::{
    PDR_MAP_SIZE, PodBool, QER_MAP_SIZE,
    far::{DestinationInterfacePod, FarAction, FarInfo, OhcFlags},
    fteid::Teid,
    helpers::bytes_of,
    pdi::{PdiMask, PdiPod, SourceInterfacePod},
    pdr::{OhrPod, PdrInfo},
    qer::{GateStatus, QerInfo},
    ue_ip::UeIpPod,
};

use crate::{
    common::spawn_dataplane_test_setup,
    helpers::dl_pdr_params,
    topology::{
        DL_TEID, DN_IP, DN_MAC, DN_UDP_PORT, GNB_IP, IPV4_TTL, UE_IP, UE_UDP_PORT, UPF_MAC,
    },
};

async fn prepare_dl_ctx(maps: Arc<dyn StoreRules + Send + Sync>) -> anyhow::Result<()> {
    let params = dl_pdr_params();
    let mut pdrs = [PdrInfo::default(); PDR_MAP_SIZE];
    let far_id = 1;
    let mut qer_ids = [0; QER_MAP_SIZE];
    qer_ids[0] = 1;
    let qfi = 1;

    let downlink_pdi = PdiPod {
        pdi_mask: PdiMask::UE_IP,
        source_interface: SourceInterfacePod::CORE,
        ue_ip_address: UeIpPod::new(
            UE_IP.to_bits(),
            Ipv6Addr::UNSPECIFIED.to_bits(),
            true,
            false,
        ),
        ..Default::default()
    };
    let downlink_pdr = PdrInfo {
        pdr_id: params.pdr_id,
        precedence: params.precedence,
        outer_header_removal: OhrPod::none(),
        qer_ids,
        far_id,
        pdi: downlink_pdi,
        allocated: PodBool::TRUE,
        ..Default::default()
    };

    pdrs[0] = downlink_pdr;
    maps.insert_dl_pdrs_ivp4(UE_IP.to_bits(), pdrs)?;

    let downlink_far = FarInfo {
        destination_interface: DestinationInterfacePod::ACCESS,
        ohc: OhcFlags::GTPU_UDP_IPV4,
        teid: Teid::new(DL_TEID),
        remote_ipv4: GNB_IP.octets(),
        action: FarAction::FORW,
        allocated: PodBool::TRUE,
        ..Default::default()
    };

    let qer = QerInfo {
        dl_gate_status: GateStatus::OPEN,
        ul_gate_status: GateStatus::OPEN,
        qfi,
        has_qfi: PodBool::TRUE,
        allocated: PodBool::TRUE,
        ..Default::default()
    };
    maps.insert_qer(qer_ids[0], qer)?;
    maps.insert_far(far_id, downlink_far)?;
    Ok(())
}

fn ipv4_udp(payload: &[u8]) -> Vec<u8> {
    let builder = PacketBuilder::ethernet2(DN_MAC, UPF_MAC)
        .ipv4(DN_IP.octets(), UE_IP.octets(), IPV4_TTL)
        .udp(DN_UDP_PORT, UE_UDP_PORT);
    let mut out = Vec::<u8>::with_capacity(builder.size(payload.len()));
    builder.write(&mut out, payload).unwrap();
    out
}

#[tokio::test]
async fn returns_tx_for_valid_n6_packet() -> anyhow::Result<()> {
    let _ = env_logger::builder().is_test(true).try_init();
    let (mut ebpf, mut logger) = load_ebpf_with_logger().await?;
    let test_setup = spawn_dataplane_test_setup(&mut ebpf).await?;
    let ifindex = test_setup.n3_ifindex;
    let ctx = test_setup.ctx();
    let maps = ctx.maps();

    prepare_dl_ctx(maps).await?;

    let packet_in = ipv4_udp(b"world");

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
    logger.flush();

    assert_eq!(result.return_value, xdp_action::XDP_TX);

    Ok(())
}
