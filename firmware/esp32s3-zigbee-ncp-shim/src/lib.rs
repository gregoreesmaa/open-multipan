//! `#![no_std]` ESP32-S3 ESP-IDF staticlib shim for `zigbee-ncp`.
//!
//! Produces `libzigbee_ncp.a` for linking into the ZBT-2 ESP32-S3 bridge
//! firmware (`CONFIG_MULTIPAN_ONBOARD_ZIGBEE_NCP=y`), forwarding Rust global
//! allocations to ESP-IDF's libc `malloc`/`free`/`realloc` and aborts to
//! ESP-IDF `abort()`.

#![no_std]
#![deny(unsafe_op_in_unsafe_fn)]

use core::alloc::{GlobalAlloc, Layout};

extern "C" {
    fn malloc(size: usize) -> *mut u8;
    fn memalign(align: usize, size: usize) -> *mut u8;
    fn free(ptr: *mut u8);
    fn realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn abort() -> !;
}

/// Global allocator forwarding to ESP-IDF's thread-safe heap (`malloc`/`memalign`/`free`/`realloc`).
pub struct EspIdfAllocator;

// SAFETY: ESP-IDF's libc `malloc`, `memalign`, `free`, and `realloc` are thread-safe
// (backed by FreeRTOS heap_caps) and satisfy `GlobalAlloc` for all power-of-two
// Rust alignments on 32-bit Xtensa ESP32-S3.
unsafe impl GlobalAlloc for EspIdfAllocator {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= 4 {
            // SAFETY: Forwarding non-zero allocation size to ESP-IDF `malloc` (4-byte aligned).
            unsafe { malloc(layout.size()) }
        } else {
            // SAFETY: `layout.align()` is a power of two; ESP-IDF `memalign` honors alignments > 4.
            unsafe { memalign(layout.align(), layout.size()) }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: `ptr` was allocated by `EspIdfAllocator::alloc` or `realloc`.
        unsafe { free(ptr) }
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= 4 {
            // SAFETY: `ptr` was allocated by `EspIdfAllocator` and `new_size` is valid.
            unsafe { realloc(ptr, new_size) }
        } else {
            // SAFETY: `layout.align()` is a power of two; allocate an over-aligned replacement.
            let new_ptr = unsafe { memalign(layout.align(), new_size) };
            if !new_ptr.is_null() {
                let copy_len = layout.size().min(new_size);
                // SAFETY: `ptr` is valid for `layout.size()` bytes, `new_ptr` is valid for
                // `new_size` bytes, and the two heap allocations do not overlap.
                unsafe {
                    core::ptr::copy_nonoverlapping(ptr, new_ptr, copy_len);
                    free(ptr);
                }
            }
            new_ptr
        }
    }
}

#[cfg(not(test))]
#[global_allocator]
static ALLOCATOR: EspIdfAllocator = EspIdfAllocator;

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: `abort()` never returns and triggers an ESP-IDF panic/reboot.
    unsafe { abort() }
}

pub use zigbee_ncp::ffi::*;
