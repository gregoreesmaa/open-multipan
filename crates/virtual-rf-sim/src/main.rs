//! Runnable CLI runner for the Open-MultiPAN Virtual RF Stress-Test Suite.
//!
//! Executes all 5 end-to-end stress scenarios, prints a summary metrics table,
//! and exports `target/sim_capture.pcap` (`LINKTYPE_IEEE802_15_4_WITHFCS = 195`).

use std::path::PathBuf;
use std::process::ExitCode;

use virtual_rf_sim::{
    scenario_csl_window_protection_and_pcap_export, scenario_multihop_router_relay_and_hidden_node,
    scenario_sed_poll_storm_and_192us_enh_ack, scenario_siri_20_bulb_plus_10_thread_burst,
    scenario_zigbee_crash_hot_restart_zero_thread_loss,
};

fn main() -> ExitCode {
    if std::env::args().any(|arg| arg == "--bench") {
        virtual_rf_sim::bench::run_all_benchmarks();
        return ExitCode::SUCCESS;
    }

    let pcap_path = PathBuf::from("target/sim_capture.pcap");

    let results = vec![
        scenario_siri_20_bulb_plus_10_thread_burst(),
        scenario_zigbee_crash_hot_restart_zero_thread_loss(),
        scenario_sed_poll_storm_and_192us_enh_ack(),
        scenario_csl_window_protection_and_pcap_export(&pcap_path),
        scenario_multihop_router_relay_and_hidden_node(),
    ];

    println!("========================================================================================================================");
    println!("  Open-MultiPAN Virtual RF Simulator — 35-Device Coexistence Stress-Test Results (Ch 15, 250 kbps, 192 us ACK)");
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
