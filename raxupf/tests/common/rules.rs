use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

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
    helpers::{CreatePdrParams, create_downlink_pdr, create_uplink_pdr},
};

#[tokio::test]
async fn session_contains_correct_ul_pdr() -> anyhow::Result<()> {
    // Arrange
    let test_setup = spawn_cp_test_setup().await?;
    let ctx = test_setup.ctx();
    let smf_ipv4 = Ipv4Addr::from_str("172.20.0.110").unwrap();
    let dnn = "internet";
    let smf_ip = IpAddr::V4(smf_ipv4);

    let mut session = PfcpSession::new("smf.open5gs.org".to_string(), 12345);
    let params = CreatePdrParams {
        pdr_id: 2,
        teid: Some(0x500a),
        smf_ip,
        ue_ip: None,
        source_interface: SourceInterfaceValue::Access,
        dnn: dnn.to_string(),
        description: Some(6), // GTPU_UDP_IP
        flow_description: None,
        precedence: 65535,
        far_id: 0,
        qer_id: 0,
        urr_id: 0,
    };
    let received_pdr = create_uplink_pdr(&params)?;

    // Act
    let _ = create_pdr_rule(&received_pdr, ctx, &mut session).await?;

    // Assert
    let expected_pdi = PdiPod {
        pdi_mask: PdiMask::F_TEID,
        source_interface: SourceInterfacePod::ACCESS,
        fteid: FteidPod::new(
            Teid::new(0x500a),
            smf_ipv4.octets(),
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
        ..Default::default()
    };

    assert_eq!(*session.get_ul_pdr(2).unwrap(), expected_pdr);

    let params = CreatePdrParams {
        pdr_id: 4,
        teid: Some(0x500a),
        smf_ip,
        ue_ip: None,
        source_interface: SourceInterfaceValue::CpFunction,
        dnn: dnn.to_string(),
        description: Some(6), // GTPU_UDP_IP
        flow_description: Some("permit out 58 from ff02::2/128 to assigned".to_string()),
        precedence: 255,
        far_id: 0,
        qer_id: 0,
        urr_id: 0,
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
        fteid: FteidPod::new(
            Teid::new(0x500a),
            smf_ipv4.octets(),
            Ipv6Addr::UNSPECIFIED.octets(),
            true,
            false,
        ),
        sdfs: expected_sdfs,
        ..Default::default()
    };
    let expected_pdr = PdrInfo {
        pdr_id: 4,
        precedence: 255,
        outer_header_removal: OhrPod::GTPU_UDP_IP,
        pdi: expected_pdi,
        allocated: PodBool::TRUE,
        ..Default::default()
    };

    assert_eq!(*session.get_ul_pdr(4).unwrap(), expected_pdr);

    Ok(())
}

#[tokio::test]
async fn session_contains_correct_dl_pdr() -> anyhow::Result<()> {
    // Arrange
    let test_setup = spawn_cp_test_setup().await?;
    let ctx = test_setup.ctx();
    let smf_ipv4 = Ipv4Addr::from_str("172.20.0.110").unwrap();
    let dnn = "internet";
    let smf_ip = IpAddr::V4(smf_ipv4);
    let ue_ipv4 = Ipv4Addr::from_str("10.60.0.2").unwrap();
    let ue_ip = IpAddr::V4(ue_ipv4);

    let mut session = PfcpSession::new("smf.open5gs.org".to_string(), 12345);

    let params = CreatePdrParams {
        pdr_id: 1,
        teid: None,
        smf_ip,
        ue_ip: Some(ue_ip),
        source_interface: SourceInterfaceValue::Core,
        dnn: dnn.to_string(),
        description: None,
        flow_description: None,
        precedence: 65535,
        far_id: 0,
        qer_id: 0,
        urr_id: 0,
    };
    let received_pdr = create_downlink_pdr(&params)?;

    // Act
    let _ = create_pdr_rule(&received_pdr, ctx, &mut session).await?;

    // Assert
    let expected_pdi = PdiPod {
        pdi_mask: PdiMask::UE_IP,
        source_interface: SourceInterfacePod::CORE,
        ue_ip_address: UeIpPod::new(
            ue_ipv4.to_bits(),
            Ipv6Addr::UNSPECIFIED.to_bits(),
            true,
            false,
        ),
        ..Default::default()
    };
    let expected_pdr = PdrInfo {
        pdr_id: 1,
        precedence: 65535,
        outer_header_removal: OhrPod::none(),
        pdi: expected_pdi,
        allocated: PodBool::TRUE,
        ..Default::default()
    };

    assert_eq!(*session.get_dl_pdr(1).unwrap(), expected_pdr);

    Ok(())
}
