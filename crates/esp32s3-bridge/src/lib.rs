// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hardware-abstracted ESP32-S3 USB bridge firmware core for ZBT-2.
//!
//! Replaces host-side `cpcd` by presenting two independent virtual USB CDC-ACM
//! endpoints (`HostPort::Thread` = Spinel IID 0, `HostPort::Zigbee` = Spinel IID 1)
//! multiplexed onto a single internal HDLC-Lite radio link to the EFR32MG24 RCP.
//!
//! This crate is `#![no_std]` with zero external dependencies and zero heap allocation.

#![cfg_attr(not(any(test, feature = "std")), no_std)]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod hdlc;
pub mod mux;
pub mod ring;

pub use hdlc::{
    fcs16_good, fcs16_update, HdlcDecodeError, HdlcDecoder, HdlcEncodeError, HdlcEncoder,
    HDLC_ESCAPE, HDLC_ESCAPE_XOR, HDLC_FCS_GOOD, HDLC_FCS_INIT, HDLC_FLAG,
};
pub use mux::{
    BridgeTelemetry, DualCdcBridge, HostPort, PortTelemetry, RadioCoreHalf, RadioCoreTelemetry,
    RadioPortTelemetry, SchedulerConfig, UsbCoreHalf, UsbCoreTelemetry, UsbPortTelemetry,
    SPINEL_CMD_RESET, SPINEL_HEADER_FLAG, SPINEL_RESET_STACK,
};
pub use ring::{BackpressureState, RingError, SpscConsumer, SpscProducer, SpscRing};
