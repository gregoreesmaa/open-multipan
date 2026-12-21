// SPDX-License-Identifier: MIT OR Apache-2.0
//! Runnable CLI runner for the Open-MultiPAN Virtual RF Stress-Test Suite.
//!
//! Executes all 12 end-to-end stress scenarios, prints a summary metrics table,
//! and exports `target/sim_capture.pcap` (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`).
//!
//! Supported CLI flags:
//! - `--bench`: run hot-path microbenchmarks
//! - `--export-oracle-pcap <path>`: export deterministic Wireshark `tshark` oracle `.pcap`

use std::path::PathBuf;
use std::process::ExitCode;

use virtual_rf_sim::{
    export_oracle_pcap, scenario_adversarial_kitchen_sink,
    scenario_apartment_door_26_bulb_burst_and_verification_sweep,
    scenario_asymmetric_rf_and_cross_protocol_hidden_node,
    scenario_coordinator_reboot_nv_frame_counter_persistence,
    scenario_csl_window_protection_and_pcap_export,
    scenario_dirigera_closed_door_stubborn_desk_lamp,
    scenario_matter_200_light_burst_mrp_coexistence, scenario_megascale_200_zigbee_200_thread,
    scenario_multihop_router_relay_and_hidden_node, scenario_sed_poll_storm_and_192us_enh_ack,
    scenario_siri_20_bulb_plus_10_thread_burst, scenario_zigbee_crash_hot_restart_zero_thread_loss,
    THREAD_KEY, THREAD_KEY_INDEX, ZIGBEE_NWK_KEY,
};

fn format_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();

    if args.iter().any(|arg| arg == "--bench") {
        virtual_rf_sim::bench::run_all_benchmarks();
        return ExitCode::SUCCESS;
    }

    if let Some(pos) = args.iter().position(|arg| arg == "--export-oracle-pcap") {
        let Some(path_str) = args.get(pos + 1) else {
            eprintln!("error: --export-oracle-pcap requires a <path> argument");
            return ExitCode::FAILURE;
        };
        let path = PathBuf::from(path_str);
        match export_oracle_pcap(&path) {
            Ok(count) => {
                println!("ORACLE_PCAP_PATH={}", path.display());
                println!("ORACLE_PCAP_PACKETS={count}");
                println!("ZIGBEE_NWK_KEY_HEX={}", format_hex(&ZIGBEE_NWK_KEY));
                println!(
                    "ZIGBEE_ALLIANCE_09_KEY_HEX={}",
                    format_hex(&zigbee_host::ZIGBEE_ALLIANCE_09_KEY)
                );
                println!("THREAD_KEY_HEX={}", format_hex(&THREAD_KEY));
                println!("THREAD_KEY_INDEX={THREAD_KEY_INDEX}");
                return ExitCode::SUCCESS;
            }
            Err(err) => {
                eprintln!("error exporting oracle pcap to {}: {err}", path.display());
                return ExitCode::FAILURE;
            }
        }
    }

    let pcap_path = PathBuf::from("target/sim_capture.pcap");

    let results = vec![
        scenario_siri_20_bulb_plus_10_thread_burst(),
        scenario_zigbee_crash_hot_restart_zero_thread_loss(),
        scenario_sed_poll_storm_and_192us_enh_ack(),
        scenario_csl_window_protection_and_pcap_export(&pcap_path),
        scenario_multihop_router_relay_and_hidden_node(),
        scenario_apartment_door_26_bulb_burst_and_verification_sweep(),
        scenario_coordinator_reboot_nv_frame_counter_persistence(),
        scenario_asymmetric_rf_and_cross_protocol_hidden_node(),
        scenario_dirigera_closed_door_stubborn_desk_lamp(),
        scenario_megascale_200_zigbee_200_thread(),
        scenario_adversarial_kitchen_sink(),
        scenario_matter_200_light_burst_mrp_coexistence(),
    ];

    println!("========================================================================================================================");
    println!("  Open-MultiPAN Virtual RF Simulator — Coexistence & Chaos Stress-Test Results (Ch 15, 250 kbps, 192 us ACK)");
    println!("========================================================================================================================");
    println!(
        "{:<34} | {:<4} | {:>6} | {:>5} | {:>7} | {:>6} | {:>4} | {:>5} | Details",
        "Scenario", "Stat", "Frames", "Colls", "EnhAck", "ImmAck", "CSL", "Reset"
    );
    println!("------------------------------------------------------------------------------------------------------------------------");

    for r in &results {
        println!(
            "{:<34} | {:<4} | {:>6} | {:>5} | {:>7} | {:>6} | {:>4} | {:>5} | {}",
            r.name,
            if r.passed { "PASS" } else { "FAIL" },
            r.total_air_frames,
            r.rf_collisions,
            r.thread_enh_acks,
            r.imm_acks,
            r.csl_deferrals,
            r.soft_resets,
            r.detail
        );
    }

    println!("========================================================================================================================");
    println!(
        "Exported Wireshark-compatible IEEE 802.15.4 capture (DLT 195): {}",
        pcap_path.display()
    );

    if results.iter().all(|r| r.passed) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
