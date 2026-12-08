// Copyright 2021 Arm Limited (or its affiliates). All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! ARM PrimeCell UART(PL011)
//!
//! This module implements an ARM PrimeCell UART(PL011). UARTCR loopback
//! (`LBE`) is emulated while modem control lines (DTR, RTS, CTS, DSR,
//! DCD and RI) are not implemented.

use std::collections::VecDeque;
use std::sync::{Arc, Barrier};
use std::time::Instant;
use std::{io, result};

use log::{debug, error, warn};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vm_device::BusDevice;
use vm_device::interrupt::InterruptSourceGroup;
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use vmm_sys_util::errno;
use vmm_sys_util::eventfd::EventFd;

use crate::{read_le_u32, write_le_u32};

const PL011_FIFO_SIZE: usize = 16;

/* Registers */
const UARTDR: u64 = 0;
const UARTRSR_UARTECR: u64 = 1;
const UARTFR: u64 = 6;
const UARTILPR: u64 = 8;
const UARTIBRD: u64 = 9;
const UARTFBRD: u64 = 10;
const UARTLCR_H: u64 = 11;
const UARTCR: u64 = 12;
const UARTIFLS: u64 = 13;
const UARTIMSC: u64 = 14;
const UARTRIS: u64 = 15;
const UARTMIS: u64 = 16;
const UARTICR: u64 = 17;
const UARTDMACR: u64 = 18;
const UARTDEBUG: u64 = 0x3c0;

const UARTIBRD_MASK: u32 = 0xffff;
const UARTFBRD_MASK: u32 = 0x3f;

const PL011_INT_TX: u32 = 0x20;
const PL011_INT_RX: u32 = 0x10;

const PL011_LCR_FEN: u32 = 0x10;
const PL011_CR_LBE: u32 = 1 << 7;

const PL011_FLAG_RXFF: u32 = 0x40;
const PL011_FLAG_RXFE: u32 = 0x10;

const PL011_ID: [u8; 8] = [0x11, 0x10, 0x14, 0x00, 0x0d, 0xf0, 0x05, 0xb1];
// We are only interested in the margins.
const AMBA_ID_LOW: u64 = 0x3f8;
const AMBA_ID_HIGH: u64 = 0x401;

#[derive(Debug, Error)]
pub(super) enum Error {
    #[error("PL011 write: Bad write offset: {0}")]
    BadWriteOffset(u64),
    #[error("PL011: DMA not implemented")]
    DmaNotImplemented,
    #[error("Failed to trigger interrupt")]
    InterruptFailure(#[source] io::Error),
    #[error("Failed to write")]
    WriteAllFailure(#[source] io::Error),
    #[error("Failed to flush")]
    FlushFailure(#[source] io::Error),
}

type Result<T> = result::Result<T, Error>;

/// A PL011 device following the PL011 specification.
pub struct Pl011 {
    id: String,
    flags: u32,
    lcr: u32,
    rsr: u32,
    cr: u32,
    dmacr: u32,
    debug: u32,
    int_enabled: u32,
    int_level: u32,
    read_fifo: VecDeque<u8>,
    ilpr: u32,
    ibrd: u32,
    fbrd: u32,
    ifl: u32,
    read_count: u32,
    read_trigger: u32,
    irq: Arc<dyn InterruptSourceGroup>,
    out: Option<Box<dyn io::Write + Send>>,
    timestamp: Instant,
    in_buffer_empty_evt: Option<EventFd>,
}

#[derive(Serialize, Deserialize)]
pub struct Pl011State {
    flags: u32,
    lcr: u32,
    rsr: u32,
    cr: u32,
    dmacr: u32,
    debug: u32,
    int_enabled: u32,
    int_level: u32,
    read_fifo: Vec<u8>,
    ilpr: u32,
    ibrd: u32,
    fbrd: u32,
    ifl: u32,
    read_count: u32,
    read_trigger: u32,
}

impl Pl011 {
    /// Constructs an AMBA PL011 UART device.
    pub fn new(
        id: String,
        irq: Arc<dyn InterruptSourceGroup>,
        out: Option<Box<dyn io::Write + Send>>,
        timestamp: Instant,
        state: Option<Pl011State>,
    ) -> Self {
        let (
            flags,
            lcr,
            rsr,
            cr,
            dmacr,
            debug,
            int_enabled,
            int_level,
            read_fifo,
            ilpr,
            ibrd,
            fbrd,
            ifl,
            read_count,
            read_trigger,
        ) = if let Some(state) = state {
            (
                state.flags,
                state.lcr,
                state.rsr,
                state.cr,
                state.dmacr,
                state.debug,
                state.int_enabled,
                state.int_level,
                state.read_fifo.into(),
                state.ilpr,
                state.ibrd & UARTIBRD_MASK,
                state.fbrd & UARTFBRD_MASK,
                state.ifl,
                state.read_count,
                state.read_trigger,
            )
        } else {
            (
                0x90,
                0,
                0,
                0x300,
                0,
                0,
                0,
                0,
                VecDeque::new(),
                0,
                0,
                0,
                0x12,
                0,
                1,
            )
        };

        Self {
            id,
            flags,
            lcr,
            rsr,
            cr,
            dmacr,
            debug,
            int_enabled,
            int_level,
            read_fifo,
            ilpr,
            ibrd,
            fbrd,
            ifl,
            read_count,
            read_trigger,
            irq,
            out,
            timestamp,
            in_buffer_empty_evt: None,
        }
    }

    pub fn set_out(&mut self, out: Option<Box<dyn io::Write + Send>>) {
        self.out = out;
    }

    fn state(&self) -> Pl011State {
        Pl011State {
            flags: self.flags,
            lcr: self.lcr,
            rsr: self.rsr,
            cr: self.cr,
            dmacr: self.dmacr,
            debug: self.debug,
            int_enabled: self.int_enabled,
            int_level: self.int_level,
            read_fifo: self.read_fifo.clone().into(),
            ilpr: self.ilpr,
            ibrd: self.ibrd,
            fbrd: self.fbrd,
            ifl: self.ifl,
            read_count: self.read_count,
            read_trigger: self.read_trigger,
        }
    }

    pub fn set_in_buffer_empty_evt(&mut self, evt: EventFd) {
        self.in_buffer_empty_evt = Some(evt);
    }

    fn rx_capacity(&self) -> usize {
        if (self.lcr & PL011_LCR_FEN) != 0 {
            PL011_FIFO_SIZE
        } else {
            1
        }
    }

    pub fn fifo_free_space(&self) -> usize {
        self.rx_capacity().saturating_sub(self.read_fifo.len())
    }

    fn is_loopback(&self) -> bool {
        (self.cr & PL011_CR_LBE) != 0
    }

    fn enqueue_rx_bytes(&mut self, c: &[u8]) -> bool {
        let c = &c[..c.len().min(self.fifo_free_space())];
        if c.is_empty() {
            return false;
        }
        self.read_fifo.extend(c);
        self.read_count += c.len() as u32;
        self.flags &= !PL011_FLAG_RXFE;

        if self.read_fifo.len() >= self.rx_capacity() {
            self.flags |= PL011_FLAG_RXFF;
        }

        if self.read_count >= self.read_trigger {
            self.int_level |= PL011_INT_RX;
            return true;
        }

        false
    }

    /// Queues raw bytes for the guest to read and signals the interrupt. Bytes beyond
    /// `fifo_free_space()` are dropped.
    pub fn queue_input_bytes(&mut self, c: &[u8]) -> errno::Result<()> {
        if !self.is_loopback() && self.enqueue_rx_bytes(c) {
            self.trigger_interrupt()?;
        }

        Ok(())
    }

    pub fn flush_output(&mut self) -> io::Result<()> {
        if let Some(out) = self.out.as_mut() {
            out.flush()?;
        }
        Ok(())
    }

    fn pl011_get_baudrate(&self) -> u32 {
        if self.ibrd == 0 {
            return 0;
        }

        let clk: u64 = 24_000_000; // We set the APB_PLCK to 24M in device tree
        let div = (u64::from(self.ibrd) << 6) + u64::from(self.fbrd);
        ((clk / div) << 2) as u32
    }

    fn pl011_trace_baudrate_change(&self) {
        debug!(
            "=== New baudrate: {:#?} (clk: {:#?}Hz, ibrd: {:#?}, fbrd: {:#?}) ===",
            self.pl011_get_baudrate(),
            24_000_000, // We set the APB_PLCK to 24M in device tree
            self.ibrd,
            self.fbrd
        );
    }

    fn pl011_set_read_trigger(&mut self) {
        self.read_trigger = 1;
    }

    fn handle_write(&mut self, offset: u64, val: u32) -> Result<()> {
        match offset >> 2 {
            UARTDR => {
                self.int_level |= PL011_INT_TX;
                let byte = val.to_le_bytes()[0];
                if self.is_loopback() {
                    self.enqueue_rx_bytes(&[byte]);
                } else if let Some(out) = self.out.as_mut() {
                    match out.write_all(&[byte]) {
                        Ok(()) => {
                            if let Err(e) = out.flush()
                                && e.kind() != io::ErrorKind::WouldBlock
                            {
                                return Err(Error::FlushFailure(e));
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(Error::WriteAllFailure(e)),
                    }
                }
                self.trigger_interrupt().map_err(Error::InterruptFailure)?;
            }
            UARTRSR_UARTECR => {
                self.rsr = 0;
            }
            UARTFR => { /* Writes to Flag register are ignored.*/ }
            UARTILPR => {
                self.ilpr = val;
            }
            UARTIBRD => {
                self.ibrd = val & UARTIBRD_MASK;
                self.pl011_trace_baudrate_change();
            }
            UARTFBRD => {
                self.fbrd = val & UARTFBRD_MASK;
                self.pl011_trace_baudrate_change();
            }
            UARTLCR_H => {
                /* Reset the FIFO state on FIFO enable or disable */
                if ((self.lcr ^ val) & PL011_LCR_FEN) != 0 {
                    self.read_count = 0;
                    self.read_fifo.clear();
                    self.flags &= !PL011_FLAG_RXFF;
                    self.flags |= PL011_FLAG_RXFE;
                    self.int_level &= !PL011_INT_RX;
                    if let Some(evt) = self.in_buffer_empty_evt.as_ref()
                        && let Err(e) = evt.write(1)
                    {
                        error!("Failed to signal PL011 input buffer empty: {e}");
                    }
                }
                self.lcr = val;
                self.pl011_set_read_trigger();
            }
            UARTCR => {
                self.cr = val;
            }
            UARTIFLS => {
                self.ifl = val;
                self.pl011_set_read_trigger();
            }
            UARTIMSC => {
                self.int_enabled = val;
                self.trigger_interrupt().map_err(Error::InterruptFailure)?;
            }
            UARTICR => {
                self.int_level &= !val;
                self.trigger_interrupt().map_err(Error::InterruptFailure)?;
            }
            UARTDMACR => {
                self.dmacr = val;
                if (val & 3) != 0 {
                    return Err(Error::DmaNotImplemented);
                }
            }
            UARTDEBUG => {
                self.debug = val;
                self.handle_debug();
            }
            off => {
                return Err(Error::BadWriteOffset(off));
            }
        }
        Ok(())
    }

    fn handle_debug(&self) {
        let elapsed = self.timestamp.elapsed();

        match self.debug {
            0x00..=0x1f => warn!(
                "[Debug I/O port: Firmware code: 0x{:x}] {}.{:>06} seconds",
                self.debug,
                elapsed.as_secs(),
                elapsed.as_micros()
            ),
            0x20..=0x3f => warn!(
                "[Debug I/O port: Bootloader code: 0x{:x}] {}.{:>06} seconds",
                self.debug,
                elapsed.as_secs(),
                elapsed.as_micros()
            ),
            0x40..=0x5f => warn!(
                "[Debug I/O port: Kernel code: 0x{:x}] {}.{:>06} seconds",
                self.debug,
                elapsed.as_secs(),
                elapsed.as_micros()
            ),
            0x60..=0x7f => warn!(
                "[Debug I/O port: Userspace code: 0x{:x}] {}.{:>06} seconds",
                self.debug,
                elapsed.as_secs(),
                elapsed.as_micros()
            ),
            _ => {}
        }
    }

    fn trigger_interrupt(&mut self) -> io::Result<()> {
        if (self.int_level & self.int_enabled) != 0 {
            self.irq.trigger(0)?;
        }
        Ok(())
    }
}

impl BusDevice for Pl011 {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        let mut read_ok = true;
        let v = if (AMBA_ID_LOW..AMBA_ID_HIGH).contains(&(offset >> 2)) {
            let index = ((offset - 0xfe0) >> 2) as usize;
            u32::from(PL011_ID[index])
        } else {
            match offset >> 2 {
                UARTDR => {
                    let popped = self.read_fifo.pop_front();
                    if self.read_fifo.len() < self.rx_capacity() {
                        self.flags &= !PL011_FLAG_RXFF;
                    }
                    if popped.is_some()
                        && self.read_fifo.is_empty()
                        && let Some(evt) = self.in_buffer_empty_evt.as_ref()
                        && let Err(e) = evt.write(1)
                    {
                        error!("Failed to signal PL011 input buffer empty: {e}");
                    }
                    let c: u32 = popped.unwrap_or_default().into();
                    if self.read_count > 0 {
                        self.read_count -= 1;
                    }
                    if self.read_count == 0 {
                        self.flags |= PL011_FLAG_RXFE;
                    }
                    if self.read_count < self.read_trigger {
                        self.int_level &= !PL011_INT_RX;
                    }
                    self.rsr = c >> 8;
                    c
                }
                UARTRSR_UARTECR => self.rsr,
                UARTFR => self.flags,
                UARTILPR => self.ilpr,
                UARTIBRD => self.ibrd,
                UARTFBRD => self.fbrd,
                UARTLCR_H => self.lcr,
                UARTCR => self.cr,
                UARTIFLS => self.ifl,
                UARTIMSC => self.int_enabled,
                UARTRIS => self.int_level,
                UARTMIS => self.int_level & self.int_enabled,
                UARTDMACR => self.dmacr,
                UARTDEBUG => self.debug,
                _ => {
                    read_ok = false;
                    0
                }
            }
        };

        if read_ok && data.len() <= 4 {
            write_le_u32(data, v);
        } else {
            debug!(
                "Invalid PL011 read: offset {}, data length {}",
                offset,
                data.len()
            );
        }
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        if data.len() <= 4 {
            let v = read_le_u32(data);
            if let Err(e) = self.handle_write(offset, v) {
                match e {
                    Error::BadWriteOffset(_) | Error::DmaNotImplemented => {
                        debug!("Failed to write to PL011 device: {e}");
                    }
                    _ => warn!("Failed to write to PL011 device: {e}"),
                }
            }
        } else {
            debug!(
                "Invalid PL011 write: offset {offset}, data length {}",
                data.len()
            );
        }

        None
    }
}

impl Snapshottable for Pl011 {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&self.state())
    }
}

impl Pausable for Pl011 {}
impl Transportable for Pl011 {}
impl Migratable for Pl011 {}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use vm_device::interrupt::{InterruptIndex, InterruptSourceConfig};
    use vmm_sys_util::eventfd::{EFD_NONBLOCK, EventFd};

    use super::*;

    const SERIAL_NAME: &str = "serial";

    struct TestInterrupt {
        event_fd: EventFd,
    }

    impl InterruptSourceGroup for TestInterrupt {
        fn trigger(&self, _index: InterruptIndex) -> io::Result<()> {
            self.event_fd.write(1)
        }
        fn update(
            &self,
            _index: InterruptIndex,
            _config: InterruptSourceConfig,
            _masked: bool,
            _set_gsi: bool,
        ) -> io::Result<()> {
            Ok(())
        }
        fn set_gsi(&self) -> io::Result<()> {
            Ok(())
        }
        fn notifier(&self, _index: InterruptIndex) -> io::Result<Option<EventFd>> {
            self.event_fd.try_clone().map(Some)
        }
    }

    impl TestInterrupt {
        fn new(event_fd: EventFd) -> Self {
            TestInterrupt { event_fd }
        }
    }

    #[derive(Clone)]
    struct SharedBuffer {
        buf: Arc<Mutex<Vec<u8>>>,
    }

    impl SharedBuffer {
        fn new() -> SharedBuffer {
            SharedBuffer {
                buf: Arc::new(Mutex::new(Vec::new())),
            }
        }
    }

    impl io::Write for SharedBuffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.buf.lock().unwrap().write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            self.buf.lock().unwrap().flush()
        }
    }

    #[test]
    fn pl011_output() {
        let intr_evt = EventFd::new(0).unwrap();
        let pl011_out = SharedBuffer::new();
        let mut pl011 = Pl011::new(
            String::from(SERIAL_NAME),
            Arc::new(TestInterrupt::new(intr_evt.try_clone().unwrap())),
            Some(Box::new(pl011_out.clone())),
            Instant::now(),
            None,
        );

        pl011.write(0, UARTDR, b"xy");
        pl011.write(0, UARTDR, b"a");
        pl011.write(0, UARTDR, b"b");
        pl011.write(0, UARTDR, b"c");
        assert_eq!(pl011_out.buf.lock().unwrap().as_slice(), b"xabc");
    }

    #[test]
    fn pl011_input() {
        let intr_evt = EventFd::new(0).unwrap();
        let pl011_out = SharedBuffer::new();
        let mut pl011 = Pl011::new(
            String::from(SERIAL_NAME),
            Arc::new(TestInterrupt::new(intr_evt.try_clone().unwrap())),
            Some(Box::new(pl011_out)),
            Instant::now(),
            None,
        );

        // write 1 to the interrupt event fd, so that read doesn't block in case the event fd
        // counter doesn't change (for 0 it blocks)
        intr_evt.write(1).unwrap();
        pl011.write(0, UARTLCR_H << 2, &PL011_LCR_FEN.to_le_bytes());
        pl011.write(0, UARTIMSC << 2, &PL011_INT_RX.to_le_bytes());
        pl011.queue_input_bytes(b"abc").unwrap();

        assert_eq!(intr_evt.read().unwrap(), 2);

        let mut data = [0u8];
        pl011.read(0, UARTDR, &mut data);
        assert_eq!(data[0], b'a');
        pl011.read(0, UARTDR, &mut data);
        assert_eq!(data[0], b'b');
        pl011.read(0, UARTDR, &mut data);
        assert_eq!(data[0], b'c');
    }

    #[test]
    fn pl011_fifo_toggle_clears_input() {
        let intr_evt = EventFd::new(0).unwrap();
        let empty_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let mut pl011 = Pl011::new(
            String::from(SERIAL_NAME),
            Arc::new(TestInterrupt::new(intr_evt.try_clone().unwrap())),
            None,
            Instant::now(),
            None,
        );
        pl011.set_in_buffer_empty_evt(empty_evt.try_clone().unwrap());

        pl011.write(0, UARTLCR_H << 2, &PL011_LCR_FEN.to_le_bytes());
        assert_eq!(empty_evt.read().unwrap(), 1);
        pl011.queue_input_bytes(&[b'a'; PL011_FIFO_SIZE]).unwrap();
        assert_eq!(pl011.fifo_free_space(), 0);
        pl011.write(0, UARTLCR_H << 2, &0u32.to_le_bytes());

        assert_eq!(pl011.fifo_free_space(), 1);
        assert_eq!(empty_evt.read().unwrap(), 1);
        let mut data = [0u8; 4];
        pl011.read(0, UARTFR << 2, &mut data);
        assert_ne!(u32::from_le_bytes(data) & PL011_FLAG_RXFE, 0);
        assert_eq!(u32::from_le_bytes(data) & PL011_FLAG_RXFF, 0);
    }

    #[test]
    fn pl011_non_fifo_capacity_and_flags() {
        let intr_evt = EventFd::new(0).unwrap();
        let mut pl011 = Pl011::new(
            String::from(SERIAL_NAME),
            Arc::new(TestInterrupt::new(intr_evt)),
            None,
            Instant::now(),
            None,
        );

        assert_eq!(pl011.fifo_free_space(), 1);
        pl011.queue_input_bytes(&[]).unwrap();
        let mut flags = [0u8; 4];
        pl011.read(0, UARTFR << 2, &mut flags);
        assert_ne!(u32::from_le_bytes(flags) & PL011_FLAG_RXFE, 0);
        assert_eq!(u32::from_le_bytes(flags) & PL011_FLAG_RXFF, 0);

        pl011.queue_input_bytes(b"ab").unwrap();
        assert_eq!(pl011.fifo_free_space(), 0);
        pl011.read(0, UARTFR << 2, &mut flags);
        assert_eq!(u32::from_le_bytes(flags) & PL011_FLAG_RXFE, 0);
        assert_ne!(u32::from_le_bytes(flags) & PL011_FLAG_RXFF, 0);

        let mut data = [0u8];
        pl011.read(0, UARTDR, &mut data);
        assert_eq!(data[0], b'a');
        assert_eq!(pl011.fifo_free_space(), 1);
        pl011.read(0, UARTFR << 2, &mut flags);
        assert_ne!(u32::from_le_bytes(flags) & PL011_FLAG_RXFE, 0);
        assert_eq!(u32::from_le_bytes(flags) & PL011_FLAG_RXFF, 0);
    }

    #[test]
    fn pl011_baudrate_masks_divisors() {
        let intr_evt = EventFd::new(0).unwrap();
        let mut pl011 = Pl011::new(
            String::from(SERIAL_NAME),
            Arc::new(TestInterrupt::new(intr_evt)),
            None,
            Instant::now(),
            None,
        );

        pl011.write(0, UARTIBRD << 2, &0x03ff_ffffu32.to_le_bytes());
        pl011.write(0, UARTFBRD << 2, &0x40u32.to_le_bytes());

        assert_eq!(pl011.ibrd, UARTIBRD_MASK);
        assert_eq!(pl011.fbrd, 0);
        assert!(pl011.pl011_get_baudrate() > 0);

        pl011.write(0, UARTIBRD << 2, &0u32.to_le_bytes());
        assert_eq!(pl011.pl011_get_baudrate(), 0);
    }

    #[test]
    fn pl011_interrupt_masking_and_tx() {
        let intr_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let mut pl011 = Pl011::new(
            String::from(SERIAL_NAME),
            Arc::new(TestInterrupt::new(intr_evt.try_clone().unwrap())),
            None,
            Instant::now(),
            None,
        );

        pl011.queue_input_bytes(b"a").unwrap();
        assert_eq!(
            intr_evt.read().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        pl011.write(0, UARTIMSC << 2, &PL011_INT_RX.to_le_bytes());
        assert_eq!(intr_evt.read().unwrap(), 1);

        pl011.write(0, UARTICR << 2, &PL011_INT_RX.to_le_bytes());
        assert_eq!(
            intr_evt.read().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        pl011.write(0, UARTIMSC << 2, &PL011_INT_TX.to_le_bytes());
        assert_eq!(
            intr_evt.read().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        pl011.write(0, UARTDR, b"x");
        assert_eq!(intr_evt.read().unwrap(), 1);
    }

    #[test]
    fn pl011_loopback() {
        let intr_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let pl011_out = SharedBuffer::new();
        let mut pl011 = Pl011::new(
            String::from(SERIAL_NAME),
            Arc::new(TestInterrupt::new(intr_evt)),
            Some(Box::new(pl011_out.clone())),
            Instant::now(),
            None,
        );

        pl011.write(0, UARTCR << 2, &(0x300 | PL011_CR_LBE).to_le_bytes());
        pl011.queue_input_bytes(b"h").unwrap();
        assert_eq!(pl011.fifo_free_space(), 1);

        pl011.write(0, UARTDR, b"z");
        assert!(pl011_out.buf.lock().unwrap().is_empty());

        let mut data = [0u8];
        pl011.read(0, UARTDR, &mut data);
        assert_eq!(data[0], b'z');
    }
}
