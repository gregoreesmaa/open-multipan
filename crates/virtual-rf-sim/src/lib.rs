// SPDX-License-Identifier: MIT OR Apache-2.0
//! Pure-Rust deterministic microsecond-accurate 2.4 GHz IEEE 802.15.4 virtual RF simulator
//! and end-to-end stress-test harness for Open-MultiPAN.
//!
//! Wires together:
//! - [`zigbee_host::ZigbeeHost`] (`IID 1`) + [`devices::SimThreadHost`] (`IID 0`)
//! - [`esp32s3_bridge::DualCdcBridge`] (HDLC-Lite over dual virtual USB CDC-ACM)
//! - [`multipan_rcp::MultipanRcp`] backed by [`medium::SimRadioHal`]
//! - [`medium::VirtualRfMedium`] (half-duplex TX-blinds-RX, RF collision detection, CCA, 192 us ACK timing)
//! - 35 simulated COTS devices (20 IKEA Zigbee bulbs, 10 Thread KAJPLATS nodes, 5 Sleepy End Devices)
//! - [`pcap::PcapWriter`] (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`)
//! - [`scenarios`]: End-to-end MultiPAN simulation harness ([`scenarios::SimHarness`]) and stress-test scenarios
//! - [`bench`](mod@bench): Self-contained release-mode micro-benchmark suite for Open-MultiPAN hot paths (`--bench`)

pub mod bench;
pub mod devices;
pub mod medium;
pub mod pcap;
pub mod scenarios;

pub use devices::{
    build_encrypted_thread_frame, build_encrypted_thread_frame_with_cipher,
    decrypt_parsed_thread_frame, decrypt_thread_frame, SimSleepyDevice, SimThreadHost,
    SimThreadNode, SimZigbeeBulb, ThreadHostEvent, MAC_CMD_DATA_REQUEST,
};
pub use medium::{
    frame_airtime_us, verify_ack_timing, AckTimingError, AsyncHalStats, AsyncSimRadioHal, NodeId,
    OnAirFrame, PsduBuf, RailBugConfig, SimRadioHal, VirtualRfMedium, ACK_TURNAROUND_TOLERANCE_US,
    ACK_TURNAROUND_US, BYTE_AIRTIME_US, MAX_COLLIDING_SENDERS, PHY_OVERHEAD_BYTES, PHY_OVERHEAD_US,
};
pub use pcap::{
    PcapWriter, LINKTYPE_IEEE802_15_4_WITHFCS, PCAP_MAGIC_USEC, PCAP_VERSION_MAJOR,
    PCAP_VERSION_MINOR,
};
pub use scenarios::{
    export_oracle_pcap, run_matter_200_light_burst_with_config, scenario_adversarial_kitchen_sink,
    scenario_apartment_door_26_bulb_burst_and_verification_sweep,
    scenario_asymmetric_rf_and_cross_protocol_hidden_node,
    scenario_coordinator_reboot_nv_frame_counter_persistence,
    scenario_csl_window_protection_and_pcap_export,
    scenario_dirigera_closed_door_stubborn_desk_lamp,
    scenario_matter_200_light_burst_mrp_coexistence, scenario_megascale_200_zigbee_200_thread,
    scenario_multihop_router_relay_and_hidden_node, scenario_sed_poll_storm_and_192us_enh_ack,
    scenario_siri_20_bulb_plus_10_thread_burst, scenario_zigbee_crash_hot_restart_zero_thread_loss,
    verify_pcap_bytes, MatterBurstReport, ScenarioMetrics, SimHarness, THREAD_KEY,
    THREAD_KEY_INDEX, ZIGBEE_NWK_KEY,
};
