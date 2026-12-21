// SPDX-License-Identifier: MIT OR Apache-2.0
//! `#![no_std]` ESP32-S3 Dual USB CDC-ACM + UART GDMA Bridge Scaffold for ZBT-2.
//!
//! Wraps [`esp32s3_bridge::DualCdcBridge`] split cleanly across both Xtensa LX7
//! cores with zero mutexes and zero heap allocation:
//! - **Core 0 (PRO_CPU — `embassy-usb`)**: owns [`UsbCoreHalf`], serving two
//!   independent USB Full-Speed CDC-ACM interfaces:
//!   - CDC 0 (`HostPort::Thread`, Spinel IID 0) for `otbr-agent`
//!   - CDC 1 (`HostPort::Zigbee`, Spinel IID 1) for `zigbee-herdsman` / ZHA
//! - **Core 1 (APP_CPU — UART GDMA)**: owns [`RadioCoreHalf`], driving the
//!   high-speed internal HDLC-Lite UART link to the EFR32MG24 RCP.
//!
//! Key USB CDC-ACM invariants enforced in this scaffold:
//! 1. **DTR falling-edge -> `on_host_disconnect`:** Closing or crashing a host
//!    daemon deasserts DTR, triggering `UsbCoreHalf::on_control_line_state` ->
//!    `on_host_disconnect(port)` to flush ONLY that port and atomically signal
//!    Core 1 to inject Spinel `SoftResetIid` without disturbing the sibling port.
//! 2. **Per-endpoint USB OUT backpressure (`!should_nak_usb_out`):** Core 0 only
//!    pulls packets from a CDC OUT endpoint while `!usb.should_nak_usb_out(port)`.
//!    When one port's ring hits `HighWater`/`Full`, the USB-OTG hardware NAKs
//!    ONLY that endpoint while the sibling protocol keeps flowing uninterrupted.
//! 3. **64-byte Full-Speed ZLP termination:** Every IN transfer whose encoded
//!    HDLC length is a non-zero multiple of `USB_FS_MAX_PACKET_SIZE` (64 bytes)
//!    is followed by an explicit 0-byte ZLP (`write_packet(&[])`) so the host OS
//!    CDC-ACM driver delivers the frame immediately instead of stalling.

#![no_std]
#![no_main]
#![deny(unsafe_op_in_unsafe_fn)]

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;

use embassy_executor::Spawner;
use embassy_futures::select::{select, Either};
use embassy_time::{Duration, Timer};
use embassy_usb::class::cdc_acm::{CdcAcmClass, State as CdcState};
use embassy_usb::driver::EndpointError;
use embassy_usb::{Builder as UsbBuilder, Config as UsbConfig};
use esp_hal::clock::CpuClock;
use esp_hal::cpu_control::{CpuControl, Stack};
use esp_hal::otg_fs::asynch::Driver as EspUsbDriver;
use esp_hal::otg_fs::Usb;
use esp_hal::uart::{Config as UartConfig, Uart};
use esp_hal::Async;
use esp32s3_bridge::{DualCdcBridge, HostPort, RadioCoreHalf, UsbCoreHalf};
use static_cell::StaticCell;

/// USB Full-Speed bulk endpoint max packet size (bytes).
const USB_FS_MAX_PACKET_SIZE: usize = 64;

/// Per-port SPSC ring capacity (bytes) and max Spinel payload size.
const HOST_TX_CAP: usize = 2048;
const HOST_RX_CAP: usize = 2048;
const MAX_FRAME: usize = 512;

/// Worst-case HDLC-encoded frame size (`2 * (MAX_FRAME + 2) + 2`).
const MAX_HDLC_BUF: usize = (MAX_FRAME + 2) * 2 + 2;

/// Internal EFR32MG24 RCP UART baud rate (hardware RTS/CTS flow control).
const RCP_UART_BAUD: u32 = 921_600;

/// Static storage for `DualCdcBridge` initialized via `DualCdcBridge::init_in_place`
/// so the ~11 KB struct is never materialized by value on the boot stack.
struct BridgeStorage(UnsafeCell<MaybeUninit<DualCdcBridge<HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>>>);

// SAFETY: `BridgeStorage` is initialized exactly once on Core 0 before Core 1
// starts, then immediately `.split()` into `Send` non-aliasing `UsbCoreHalf`
// (Core 0) and `RadioCoreHalf` (Core 1) handles.
unsafe impl Sync for BridgeStorage {}

static BRIDGE: BridgeStorage = BridgeStorage(UnsafeCell::new(MaybeUninit::uninit()));
static APP_CORE_STACK: StaticCell<Stack<8192>> = StaticCell::new();

#[esp_hal_embassy::main]
async fn main(spawner: Spawner) {
    let peripherals = esp_hal::init(esp_hal::Config::default().with_cpu_clock(CpuClock::max()));

    // 1. Initialize `DualCdcBridge` in place in static RAM and split into
    //    lock-free Core 0 (`UsbCoreHalf`) and Core 1 (`RadioCoreHalf`) handles.
    let (usb_half, radio_half) = {
        let ptr = BRIDGE.0.get().cast::<DualCdcBridge<HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>>();
        // SAFETY: Single-threaded boot before Core 1 starts; `BRIDGE` is static and aligned.
        unsafe {
            DualCdcBridge::init_in_place(ptr);
            (*ptr).split()
        }
    };

    // 2. Configure internal high-speed UART (with GDMA/FIFO + RTS/CTS) to the EFR32MG24 RCP.
    //    Replace GPIO pins below with the exact ZBT-2 board netlist pins.
    let uart_cfg = UartConfig::default().with_baudrate(RCP_UART_BAUD);
    let rcp_uart = Uart::new(peripherals.UART1, uart_cfg)
        .expect("UART1 init")
        .with_tx(peripherals.GPIO17)
        .with_rx(peripherals.GPIO18)
        .with_rts(peripherals.GPIO15)
        .with_cts(peripherals.GPIO16)
        .into_async();

    // 3. Launch Core 1 (APP_CPU) to exclusively own `RadioCoreHalf` + RCP UART.
    let mut cpu_control = CpuControl::new(peripherals.CPU_CTRL);
    let app_stack = APP_CORE_STACK.init(Stack::new());
    let _app_core_guard = cpu_control
        .start_app_core(app_stack, move || {
            let executor = esp_hal_embassy::Executor::new();
            let executor = Box::leak_static_executor(executor);
            executor.run(|core1_spawner| {
                core1_spawner
                    .spawn(radio_uart_task(radio_half, rcp_uart))
                    .expect("spawn radio_uart_task");
            });
        })
        .expect("start ESP32-S3 Core 1");

    // 4. Configure ESP32-S3 USB-OTG Full-Speed peripheral with two CDC-ACM interfaces.
    static EP_OUT_BUF: StaticCell<[u8; 1024]> = StaticCell::new();
    static CONFIG_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static BOS_DESC: StaticCell<[u8; 256]> = StaticCell::new();
    static CONTROL_BUF: StaticCell<[u8; 128]> = StaticCell::new();
    static THREAD_CDC_STATE: StaticCell<CdcState> = StaticCell::new();
    static ZIGBEE_CDC_STATE: StaticCell<CdcState> = StaticCell::new();

    let usb = Usb::new(peripherals.USB0, peripherals.GPIO20, peripherals.GPIO19);
    let driver = EspUsbDriver::new(
        usb,
        EP_OUT_BUF.init([0u8; 1024]),
        esp_hal::otg_fs::asynch::Config::default(),
    );

    let mut usb_cfg = UsbConfig::new(0x303A, 0x8001);
    usb_cfg.manufacturer = Some("open-multipan");
    usb_cfg.product = Some("ZBT-2 Dual-CDC Spinel Bridge (Thread + Zigbee)");
    usb_cfg.serial_number = Some("OMP-ZBT2-0001");
    usb_cfg.max_power = 250;
    usb_cfg.max_packet_size_0 = USB_FS_MAX_PACKET_SIZE as u8;
    // Composite IAD device class so Linux/macOS/Windows bind two ttyACM ports.
    usb_cfg.device_class = 0xEF;
    usb_cfg.device_sub_class = 0x02;
    usb_cfg.device_protocol = 0x01;
    usb_cfg.composite_with_iads = true;

    let mut builder = UsbBuilder::new(
        driver,
        usb_cfg,
        CONFIG_DESC.init([0u8; 256]),
        BOS_DESC.init([0u8; 256]),
        &mut [],
        CONTROL_BUF.init([0u8; 128]),
    );

    // CDC 0 -> HostPort::Thread (Spinel IID 0, /dev/ttyACM0)
    let cdc_thread = CdcAcmClass::new(
        &mut builder,
        THREAD_CDC_STATE.init(CdcState::new()),
        USB_FS_MAX_PACKET_SIZE as u16,
    );
    // CDC 1 -> HostPort::Zigbee (Spinel IID 1, /dev/ttyACM1)
    let cdc_zigbee = CdcAcmClass::new(
        &mut builder,
        ZIGBEE_CDC_STATE.init(CdcState::new()),
        USB_FS_MAX_PACKET_SIZE as u16,
    );

    let mut usb_device = builder.build();
    spawner
        .spawn(usb_bridge_task(usb_half, cdc_thread, cdc_zigbee))
        .expect("spawn usb_bridge_task");

    // Drive the USB device state machine forever on Core 0.
    usb_device.run().await;
}

/// Core 0 task: pumps both USB CDC-ACM interfaces into/out of [`UsbCoreHalf`].
///
/// Enforces:
/// - DTR falling-edge -> `on_control_line_state` -> `on_host_disconnect(port)`
/// - Backpressure gating via `!usb_half.should_nak_usb_out(port)`
/// - 64-byte USB Full-Speed ZLP termination on IN transfers
#[embassy_executor::task]
async fn usb_bridge_task(
    mut usb_half: UsbCoreHalf<'static, HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>,
    mut cdc_thread: CdcAcmClass<'static, EspUsbDriver<'static>>,
    mut cdc_zigbee: CdcAcmClass<'static, EspUsbDriver<'static>>,
) {
    let mut rx_pkt = [0u8; USB_FS_MAX_PACKET_SIZE];
    let mut hdlc_tx_buf = [0u8; MAX_HDLC_BUF];

    loop {
        // 1. Sample DTR/RTS control-line state on both CDC interfaces.
        //    A DTR falling edge invokes `on_host_disconnect(port)` for ONLY that
        //    interface, flushing its rings and signaling Core 1 to send `SoftResetIid`.
        usb_half.on_control_line_state(HostPort::Thread, cdc_thread.dtr(), cdc_thread.rts());
        usb_half.on_control_line_state(HostPort::Zigbee, cdc_zigbee.dtr(), cdc_zigbee.rts());

        // 2. Host -> Radio (USB OUT): gate reads with `!should_nak_usb_out(port)`
        //    so a full ring causes USB hardware to NAK ONLY the congested endpoint.
        if cdc_thread.dtr() && !usb_half.should_nak_usb_out(HostPort::Thread) {
            if let Ok(n) = try_read_usb_packet(&mut cdc_thread, &mut rx_pkt).await {
                if n > 0 {
                    let _ = usb_half.feed_host_bytes(HostPort::Thread, &rx_pkt[..n]);
                }
            }
        }
        if cdc_zigbee.dtr() && !usb_half.should_nak_usb_out(HostPort::Zigbee) {
            if let Ok(n) = try_read_usb_packet(&mut cdc_zigbee, &mut rx_pkt).await {
                if n > 0 {
                    let _ = usb_half.feed_host_bytes(HostPort::Zigbee, &rx_pkt[..n]);
                }
            }
        }

        // 3. Radio -> Host (USB IN): drain HDLC frames with 64-byte ZLP handling.
        //    Always service Thread first to preserve low latency.
        for (port, cdc) in [
            (HostPort::Thread, &mut cdc_thread),
            (HostPort::Zigbee, &mut cdc_zigbee),
        ] {
            if !cdc.dtr() {
                continue;
            }
            while let Ok(Some(encoded_len)) = usb_half.poll_host_rx_hdlc(port, &mut hdlc_tx_buf) {
                if write_usb_in_with_zlp(cdc, &hdlc_tx_buf[..encoded_len])
                    .await
                    .is_err()
                {
                    // Host disconnected mid-transfer: isolate & soft-reset this port only.
                    usb_half.on_host_disconnect(port);
                    break;
                }
            }
        }

        Timer::after(Duration::from_micros(250)).await;
    }
}

/// Core 1 task: pumps the internal EFR32MG24 UART link into/out of [`RadioCoreHalf`].
///
/// Runs completely lock-free alongside Core 0 via the split SPSC rings.
#[embassy_executor::task]
async fn radio_uart_task(
    mut radio_half: RadioCoreHalf<'static, HOST_TX_CAP, HOST_RX_CAP, MAX_FRAME>,
    mut uart: Uart<'static, Async>,
) {
    let mut uart_rx_buf = [0u8; 256];
    let mut uart_tx_buf = [0u8; MAX_HDLC_BUF];

    loop {
        // 1. Drain prioritized host->radio frames (Thread strict priority, 4:1
        //    anti-starvation yield to Zigbee, and atomic `SoftResetIid` injection).
        while let Ok(Some((_port, encoded_len))) = radio_half.poll_radio_tx_hdlc(&mut uart_tx_buf) {
            let _ = embedded_io_async::Write::write_all(&mut uart, &uart_tx_buf[..encoded_len]).await;
        }

        // 2. Receive HDLC-Lite bytes from EFR32MG24 RCP (bounded poll so new TX
        //    frames from Core 0 are never starved behind an idle UART read).
        match select(
            embedded_io_async::Read::read(&mut uart, &mut uart_rx_buf),
            Timer::after(Duration::from_micros(250)),
        )
        .await
        {
            Either::First(Ok(n)) if n > 0 => {
                let _ = radio_half.feed_radio_bytes(&uart_rx_buf[..n]);
            }
            _ => {}
        }
    }
}

/// Writes `data` to a Full-Speed USB CDC-ACM IN endpoint in 64-byte chunks and
/// appends an explicit Zero-Length Packet (ZLP) whenever `data.len()` is a
/// non-zero multiple of `USB_FS_MAX_PACKET_SIZE` (64 bytes).
async fn write_usb_in_with_zlp(
    cdc: &mut CdcAcmClass<'static, EspUsbDriver<'static>>,
    data: &[u8],
) -> Result<(), EndpointError> {
    if data.is_empty() {
        return Ok(());
    }
    for chunk in data.chunks(USB_FS_MAX_PACKET_SIZE) {
        cdc.write_packet(chunk).await?;
    }
    if data.len() % USB_FS_MAX_PACKET_SIZE == 0 {
        cdc.write_packet(&[]).await?;
    }
    Ok(())
}

/// Bounded non-blocking USB OUT packet read (yields quickly if no OUT packet is
/// pending so the sibling CDC interface and IN path are never starved).
async fn try_read_usb_packet(
    cdc: &mut CdcAcmClass<'static, EspUsbDriver<'static>>,
    buf: &mut [u8],
) -> Result<usize, EndpointError> {
    match select(cdc.read_packet(buf), Timer::after(Duration::from_micros(50))).await {
        Either::First(res) => res,
        Either::Second(()) => Ok(0),
    }
}

/// Helper stub illustrating static lifetime pinning for Core 1's Embassy executor.
/// Replace with `static_cell::StaticCell<esp_hal_embassy::Executor>` in your board crate.
struct Box;
impl Box {
    fn leak_static_executor(
        executor: esp_hal_embassy::Executor,
    ) -> &'static mut esp_hal_embassy::Executor {
        static CORE1_EXECUTOR: StaticCell<esp_hal_embassy::Executor> = StaticCell::new();
        CORE1_EXECUTOR.init(executor)
    }
}
