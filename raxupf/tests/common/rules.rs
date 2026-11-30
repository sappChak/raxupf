use std::{net::Ipv6Addr, str::FromStr};

use raxupf::{helpers::prefix_to_ipv6_mask, rules::pdr::create_pdr_rule, session::PfcpSession};
use raxupf_common::{
    PodBool, SDF_MAP_SIZE,
    fteid::{FteidPod, Teid},
    pdi::{PdiMask, PdiPod, SourceInterfacePod},
    pdr::{OhrPod, PdrInfo},
    sdf::{IpPod, SdfFilterPod},
    ue_ip::UeIpPod,
};
use rs_pfcp::ie::source_interface::SourceInterfaceValue;

use crate::{
    common::spawn_cp_test_setup,
    helpers::{
        CreatePdrParams, create_downlink_pdr, create_uplink_pdr, dl_pdr_params, ul_pdr_params,
    },
    topology::{SMF_NODE_ID, SMF_SEID, UE_IP, UL_TEID, UPF_IP},
};

#[tokio::test]
async fn session_contains_correct_ul_pdr() -> anyhow::Result<()> {
    // Arrange
    let test_setup = spawn_cp_test_setup().await?;
    let ctx = test_setup.ctx();

    let mut session = PfcpSession::new(SMF_NODE_ID.to_string(), SMF_SEID);
    let params = ul_pdr_params();
    let received_pdr = create_uplink_pdr(&params)?;

    // Act
    let _ = create_pdr_rule(&received_pdr, ctx, &mut session).await?;

    // Assert
    let expected_fteid = FteidPod::new(
        Teid::new(UL_TEID),
        UPF_IP.octets(),
        Ipv6Addr::UNSPECIFIED.octets(),
        true,
        false,
    );
    let expected_pdi = PdiPod {
        pdi_mask: PdiMask::F_TEID,
        source_interface: SourceInterfacePod::ACCESS,
        fteid: expected_fteid,
        ..Default::default()
    };
    let expected_pdr = PdrInfo {
        pdr_id: params.pdr_id,
        precedence: params.precedence,
        outer_header_removal: OhrPod::GTPU_UDP_IP,
        pdi: expected_pdi,
        allocated: PodBool::TRUE,
        ..Default::default()
    };

    assert_eq!(*session.get_ul_pdr(params.pdr_id).unwrap(), expected_pdr);

    let params = CreatePdrParams {
        pdr_id: 4,
        source_interface: SourceInterfaceValue::CpFunction,
        flow_description: Some("permit out 58 from ff02::2/128 to assigned".to_string()),
        precedence: 255,
        ..ul_pdr_params()
    };
    let icmpv6_pdr = create_uplink_pdr(&params)?;

    let _ = create_pdr_rule(&icmpv6_pdr, ctx, &mut session).await?;

    let expected_sdf = SdfFilterPod {
        protocol: 58,
        src_ip: IpPod::new(
            6,
            Ipv6Addr::from_str("ff02::2")?.to_bits(),
            prefix_to_ipv6_mask(128)?,
        ),
        allocated: PodBool::TRUE,
        ..Default::default()
    };
    let mut expected_sdfs = [SdfFilterPod::default(); SDF_MAP_SIZE];
    expected_sdfs[0] = expected_sdf;
    let expected_pdi = PdiPod {
        pdi_mask: PdiMask::F_TEID | PdiMask::SDF_FILTER,
        source_interface: SourceInterfacePod::CP_FUNCTION,
        fteid: expected_fteid,
        sdfs: expected_sdfs,
        ..Default::default()
    };
    let expected_pdr = PdrInfo {
        pdr_id: params.pdr_id,
        precedence: params.precedence,
        outer_header_removal: OhrPod::GTPU_UDP_IP,
        pdi: expected_pdi,
        allocated: PodBool::TRUE,
        ..Default::default()
    };

    assert_eq!(*session.get_ul_pdr(params.pdr_id).unwrap(), expected_pdr);

    Ok(())
}

#[tokio::test]
async fn session_contains_correct_dl_pdr() -> anyhow::Result<()> {
    // Arrange
    let test_setup = spawn_cp_test_setup().await?;
    let ctx = test_setup.ctx();

    let mut session = PfcpSession::new(SMF_NODE_ID.to_string(), SMF_SEID);
    let params = dl_pdr_params();
    let received_pdr = create_downlink_pdr(&params)?;

    // Act
    let _ = create_pdr_rule(&received_pdr, ctx, &mut session).await?;

    // Assert
    let expected_pdi = PdiPod {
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
    let expected_pdr = PdrInfo {
        pdr_id: params.pdr_id,
        precedence: params.precedence,
        outer_header_removal: OhrPod::none(),
        pdi: expected_pdi,
        allocated: PodBool::TRUE,
        ..Default::default()
    };

    assert_eq!(*session.get_dl_pdr(params.pdr_id).unwrap(), expected_pdr);

    Ok(())
}
