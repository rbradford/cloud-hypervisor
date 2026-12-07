// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::any::Any;
use std::collections::HashMap;
use std::ops::DerefMut;
use std::sync::{Arc, Barrier, Mutex};
use std::{array, result};

use log::{info, warn};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vm_device::{BusDevice, BusDeviceSync};
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};

use crate::PciBdf;
use crate::configuration::{
    NUM_PCI_BARS, PciBridgeSubclass, PciClassCode, PciConfiguration, PciHeaderType,
};
use crate::device::{
    BarReprogrammingParams, DeviceRelocation, MoveBarStatus, PciDevice, UNASSIGNED_BAR_ADDRESS,
};

/// Denotes the PCI device ID of a bus' root bridge device.
pub const PCI_ROOT_DEVICE_ID: u8 = 0;
/// Denotes the maximum number of PCI devices allowed on a bus. 32 per PCI spec.
pub const NUM_DEVICE_IDS: u8 = 32;

const VENDOR_ID_INTEL: u16 = 0x8086;
const DEVICE_ID_INTEL_VIRT_PCIE_HOST: u16 = 0x0d57;

/// Errors for device manager.
#[derive(Error, Debug)]
pub enum PciRootError {
    /// Could not find an available device slot on the PCI bus.
    #[error("Could not find an available device slot on the PCI bus")]
    NoPciDeviceSlotAvailable,
    /// Invalid PCI device identifier provided.
    #[error("Invalid PCI device identifier provided: {0}")]
    InvalidPciDeviceSlot(usize),
    /// Valid PCI device identifier but already used.
    #[error("Valid PCI device identifier but already used: {0}")]
    AlreadyInUsePciDeviceSlot(usize),
}
pub(crate) type Result<T> = result::Result<T, PciRootError>;

/// Emulates the PCI Root bridge device.
pub struct PciRoot {
    /// Configuration space.
    config: PciConfiguration,
}

impl PciRoot {
    /// Create an empty PCI root bridge.
    pub fn new(config: Option<PciConfiguration>) -> Self {
        if let Some(config) = config {
            PciRoot { config }
        } else {
            PciRoot {
                config: PciConfiguration::new(
                    VENDOR_ID_INTEL,
                    DEVICE_ID_INTEL_VIRT_PCIE_HOST,
                    0,
                    PciClassCode::BridgeDevice,
                    &PciBridgeSubclass::HostBridge,
                    None,
                    PciHeaderType::Device,
                    0,
                    0,
                    None,
                    None,
                ),
            }
        }
    }
}

impl PciDevice for PciRoot {
    fn write_config_register(
        &mut self,
        reg_idx: usize,
        offset: u64,
        data: &[u8],
    ) -> (Vec<BarReprogrammingParams>, Option<Arc<Barrier>>) {
        (
            self.config.write_config_register(reg_idx, offset, data),
            None,
        )
    }

    fn read_config_register(&mut self, reg_idx: usize) -> u32 {
        self.config.read_reg(reg_idx)
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn id(&self) -> Option<String> {
        None
    }

    fn bdf(&self) -> PciBdf {
        PciBdf::new(0, 0, PCI_ROOT_DEVICE_ID, 0)
    }
}

/// Forwards accesses on the I/O and MMIO buses to one BAR of a PCI device.
struct PciBarBusDevice {
    device: Arc<Mutex<dyn PciDevice>>,
    bar_idx: usize,
}

impl BusDeviceSync for PciBarBusDevice {
    fn read(&self, _base: u64, offset: u64, data: &mut [u8]) {
        self.device
            .lock()
            .unwrap()
            .read_bar(self.bar_idx, offset, data);
    }

    fn write(&self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        self.device
            .lock()
            .unwrap()
            .write_bar(self.bar_idx, offset, data)
    }
}

struct PciBusDevice {
    device: Arc<Mutex<dyn PciDevice>>,
    bar_bus_devices: [Arc<dyn BusDeviceSync>; NUM_PCI_BARS],
}

impl PciBusDevice {
    fn new(device: Arc<Mutex<dyn PciDevice>>) -> Self {
        let bar_bus_devices = array::from_fn(|bar_idx| {
            Arc::new(PciBarBusDevice {
                device: Arc::clone(&device),
                bar_idx,
            }) as Arc<dyn BusDeviceSync>
        });
        Self {
            device,
            bar_bus_devices,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeviceIdState {
    Free,
    Reserved,
    Allocated,
}

pub struct PciBus {
    /// Devices attached to this bus.
    devices: HashMap<u8, PciBusDevice>,
    device_reloc: Arc<dyn DeviceRelocation>,
    device_ids: [DeviceIdState; NUM_DEVICE_IDS as usize],
}

impl PciBus {
    pub fn new(pci_root: Option<PciRoot>, device_reloc: Arc<dyn DeviceRelocation>) -> Self {
        let mut devices = HashMap::new();
        let mut device_ids = [DeviceIdState::Free; NUM_DEVICE_IDS as usize];

        if let Some(pci_root) = pci_root {
            let device: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(pci_root));
            devices.insert(PCI_ROOT_DEVICE_ID, PciBusDevice::new(device));
            device_ids[PCI_ROOT_DEVICE_ID as usize] = DeviceIdState::Allocated;
        }

        PciBus {
            devices,
            device_reloc,
            device_ids,
        }
    }

    /// Adds a device to the bus and returns the bus devices through which its
    /// BARs are accessed.
    pub fn add_device(
        &mut self,
        device_id: u8,
        device: Arc<Mutex<dyn PciDevice>>,
    ) -> Result<[Arc<dyn BusDeviceSync>; NUM_PCI_BARS]> {
        let pci_bus_device = PciBusDevice::new(device);
        let bar_bus_devices = pci_bus_device.bar_bus_devices.clone();
        self.devices.insert(device_id, pci_bus_device);
        Ok(bar_bus_devices)
    }

    /// Returns whether the device occupying this slot supports removal.
    ///
    /// Returns `None` if the slot has no device.
    pub fn is_device_removable(&self, device_id: u8) -> Option<bool> {
        self.devices
            .get(&device_id)
            .map(|pci_bus_device| pci_bus_device.device.lock().unwrap().is_removable())
    }

    /// Removes a device from the bus and returns the bus devices through which
    /// its BARs were accessed.
    pub fn remove_by_device(
        &mut self,
        device: &Arc<Mutex<dyn PciDevice>>,
    ) -> Result<Option<[Arc<dyn BusDeviceSync>; NUM_PCI_BARS]>> {
        let device_id = self.devices.iter().find_map(|(id, pci_bus_device)| {
            Arc::ptr_eq(&pci_bus_device.device, device).then_some(*id)
        });
        Ok(device_id
            .and_then(|id| self.devices.remove(&id))
            .map(|pci_bus_device| pci_bus_device.bar_bus_devices))
    }

    /// Reserves a PCI device ID on the bus, marking it as in-use so
    /// that automatic allocation will not use it.
    ///
    /// - `id`: Preferred ID to reserve on the bus.
    ///
    /// ## Errors
    ///
    /// * Returns [`PciRootError::AlreadyInUsePciDeviceSlot`] if the
    ///   slot is already reserved or allocated.
    /// * Returns [`PciRootError::InvalidPciDeviceSlot`] if the slot
    ///   exceeds [`NUM_DEVICE_IDS`].
    pub fn reserve_device_id(&mut self, id: u8) -> Result<u8> {
        let idx = id as usize;
        if idx < NUM_DEVICE_IDS as usize {
            if self.device_ids[idx] == DeviceIdState::Free {
                self.device_ids[idx] = DeviceIdState::Reserved;
                Ok(id)
            } else {
                Err(PciRootError::AlreadyInUsePciDeviceSlot(idx))
            }
        } else {
            Err(PciRootError::InvalidPciDeviceSlot(idx))
        }
    }

    /// Allocates a PCI device ID on the bus.
    ///
    /// - `id`: ID to allocate on the bus. If [`None`], the next free
    ///   device ID on the bus is allocated, else the ID given is
    ///   allocated
    ///
    /// ## Errors
    ///
    /// * Returns [`PciRootError::AlreadyInUsePciDeviceSlot`] in case
    ///   the ID requested is already allocated.
    /// * Returns [`PciRootError::InvalidPciDeviceSlot`] in case the
    ///   requested ID exceeds the maximum number of devices allowed per
    ///   bus (see [`NUM_DEVICE_IDS`]).
    /// * If `id` is [`None`]: Returns
    ///   [`PciRootError::NoPciDeviceSlotAvailable`] if no free device
    ///   slot is available on the bus.
    pub fn allocate_device_id(&mut self, id: Option<u8>) -> Result<u8> {
        if let Some(idx) = id.map(|i| i as usize) {
            if idx < NUM_DEVICE_IDS as usize {
                if self.device_ids[idx] == DeviceIdState::Allocated {
                    Err(PciRootError::AlreadyInUsePciDeviceSlot(idx))
                } else {
                    self.device_ids[idx] = DeviceIdState::Allocated;
                    Ok(idx as u8)
                }
            } else {
                Err(PciRootError::InvalidPciDeviceSlot(idx))
            }
        } else {
            for (idx, device_id) in self.device_ids.iter_mut().enumerate() {
                if *device_id == DeviceIdState::Free {
                    *device_id = DeviceIdState::Allocated;
                    return Ok(idx as u8);
                }
            }
            Err(PciRootError::NoPciDeviceSlotAvailable)
        }
    }

    /// Frees a PCI device ID on the bus.
    ///
    /// - `id`: ID to free on the bus.
    ///
    /// ## Errors
    /// * Returns [`PciRootError::InvalidPciDeviceSlot`] if the slot
    ///   exceeds [`NUM_DEVICE_IDS`].
    pub fn free_device_id(&mut self, id: u8) -> Result<()> {
        if id < NUM_DEVICE_IDS {
            self.device_ids[id as usize] = DeviceIdState::Free;
            Ok(())
        } else {
            Err(PciRootError::InvalidPciDeviceSlot(id as usize))
        }
    }

    fn write_config_register(
        &self,
        device_id: u8,
        register: usize,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        let d = self.devices.get(&device_id)?;
        let (freed, ret) = {
            let mut device = d.device.lock().unwrap();
            let (bar_reprogram, ret) = device.write_config_register(register, offset, data);
            let freed = self.apply_bar_reprogramming(
                device.deref_mut(),
                &d.bar_bus_devices,
                &bar_reprogram,
            );
            (freed, ret)
        };

        if freed {
            self.retry_pending_bars();
        }

        ret
    }

    fn apply_bar_reprogramming(
        &self,
        device: &mut dyn PciDevice,
        bar_bus_devices: &[Arc<dyn BusDeviceSync>; NUM_PCI_BARS],
        bars: &[BarReprogrammingParams],
    ) -> bool {
        let mut freed = false;
        for bar in bars {
            let bar_idx = bar
                .bar_idx
                .expect("bar_idx is set on detection and on restore");
            match self
                .device_reloc
                .move_bar(bar, device, &bar_bus_devices[bar_idx])
            {
                Ok(MoveBarStatus::Moved) => {
                    freed |= bar.old_base != UNASSIGNED_BAR_ADDRESS;
                }
                Ok(MoveBarStatus::Pending) => {
                    info!(
                        "Leaving BAR {bar_idx} move to {:#x} (len {:#x}) pending due to overlap",
                        bar.new_base, bar.len
                    );
                    device.enqueue_bar_reprogramming(BarReprogrammingParams {
                        old_base: UNASSIGNED_BAR_ADDRESS,
                        ..*bar
                    });
                    freed |= bar.old_base != UNASSIGNED_BAR_ADDRESS;
                }
                Err(e) => {
                    // Rollback the changes from detect_bar_reprogramming().
                    warn!(
                        "Failed moving device BAR: {e}: 0x{:x}->0x{:x}(0x{:x}), keeping old BAR",
                        bar.old_base, bar.new_base, bar.len
                    );
                    device.restore_bar_addr(bar);
                }
            }
        }
        freed
    }

    /// Retry pending BAR moves on devices attached to this bus after a range
    /// has been freed.
    pub fn retry_pending_bars(&self) {
        for d in self.devices.values() {
            let mut device = d.device.lock().unwrap();
            let pending = device.drain_pending_bar_reprogram();
            if !pending.is_empty() {
                self.apply_bar_reprogramming(device.deref_mut(), &d.bar_bus_devices, &pending);
            }
        }
    }
}

pub const PCI_CONFIG_IO_SNAPSHOT_ID: &str = "__pci_config_io";

#[derive(Default, Serialize, Deserialize)]
pub struct PciConfigIoState {
    config_address: u32,
}

pub struct PciConfigIo {
    /// Config space register.
    config_address: u32,
    pci_bus: Arc<Mutex<PciBus>>,
}

impl PciConfigIo {
    pub fn new(pci_bus: Arc<Mutex<PciBus>>, state: Option<PciConfigIoState>) -> Self {
        PciConfigIo {
            config_address: state.unwrap_or_default().config_address,
            pci_bus,
        }
    }

    pub fn config_space_read(&self) -> u32 {
        let enabled = (self.config_address & 0x8000_0000) != 0;
        if !enabled {
            return 0xffff_ffff;
        }

        let (bus, device, function, register) =
            parse_io_config_address(self.config_address & !0x8000_0000);

        // Only support one bus.
        if bus != 0 {
            return 0xffff_ffff;
        }

        // Don't support multi-function devices.
        if function > 0 {
            return 0xffff_ffff;
        }

        self.pci_bus
            .lock()
            .unwrap()
            .devices
            .get(&(device as u8))
            .map_or(0xffff_ffff, |d| {
                d.device.lock().unwrap().read_config_register(register)
            })
    }

    pub fn config_space_write(&mut self, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        if offset as usize + data.len() > 4 {
            return None;
        }

        let enabled = (self.config_address & 0x8000_0000) != 0;
        if !enabled {
            return None;
        }

        let (bus, device, function, register) =
            parse_io_config_address(self.config_address & !0x8000_0000);

        // Only support bus 0 and single-function devices.
        if bus != 0 || function > 0 {
            return None;
        }

        self.pci_bus
            .lock()
            .unwrap()
            .write_config_register(device as u8, register, offset, data)
    }

    fn set_config_address(&mut self, offset: u64, data: &[u8]) {
        if offset as usize + data.len() > 4 {
            return;
        }
        let (mask, value): (u32, u32) = match data.len() {
            1 => (
                0x0000_00ff << (offset * 8),
                u32::from(data[0]) << (offset * 8),
            ),
            2 => (
                0x0000_ffff << (offset * 8),
                ((u32::from(data[1]) << 8) | u32::from(data[0])) << (offset * 8),
            ),
            4 => (
                0xffff_ffff,
                u32::from_le_bytes(*data.as_array().expect("data should be 4 bytes")),
            ),
            _ => return,
        };
        self.config_address = (self.config_address & !mask) | value;
    }
}

impl BusDevice for PciConfigIo {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        // `offset` is relative to 0xcf8
        let value = match offset {
            0..=3 => self.config_address,
            4..=7 => self.config_space_read(),
            _ => 0xffff_ffff,
        };

        // Only allow reads to the register boundary.
        let start = offset as usize % 4;
        let end = start + data.len();
        if end <= 4 {
            for i in start..end {
                data[i - start] = (value >> (i * 8)) as u8;
            }
        } else {
            for d in data {
                *d = 0xff;
            }
        }
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        // `offset` is relative to 0xcf8
        match offset {
            o @ 0..=3 => {
                self.set_config_address(o, data);
                None
            }
            o @ 4..=7 => self.config_space_write(o - 4, data),
            _ => None,
        }
    }
}

impl Snapshottable for PciConfigIo {
    fn id(&self) -> String {
        PCI_CONFIG_IO_SNAPSHOT_ID.to_string()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&PciConfigIoState {
            config_address: self.config_address,
        })
    }
}

impl Pausable for PciConfigIo {}
impl Transportable for PciConfigIo {}
impl Migratable for PciConfigIo {}

/// Emulates PCI memory-mapped configuration access mechanism.
pub struct PciConfigMmio {
    pci_bus: Arc<Mutex<PciBus>>,
}

impl PciConfigMmio {
    pub fn new(pci_bus: Arc<Mutex<PciBus>>) -> Self {
        PciConfigMmio { pci_bus }
    }

    fn config_space_read(&self, config_address: u32) -> u32 {
        let (bus, device, _function, register) = parse_mmio_config_address(config_address);

        // Only support one bus.
        if bus != 0 {
            return 0xffff_ffff;
        }

        self.pci_bus
            .lock()
            .unwrap()
            .devices
            .get(&(device as u8))
            .map_or(0xffff_ffff, |d| {
                d.device.lock().unwrap().read_config_register(register)
            })
    }

    fn config_space_write(
        &mut self,
        config_address: u32,
        offset: u64,
        data: &[u8],
    ) -> Option<Arc<Barrier>> {
        if offset as usize + data.len() > 4 {
            return None;
        }

        let (bus, device, _function, register) = parse_mmio_config_address(config_address);

        // Only support one bus.
        if bus != 0 {
            return None;
        }

        self.pci_bus
            .lock()
            .unwrap()
            .write_config_register(device as u8, register, offset, data)
    }
}

impl BusDevice for PciConfigMmio {
    fn read(&mut self, _base: u64, offset: u64, data: &mut [u8]) {
        // Only allow reads to the register boundary.
        let start = offset as usize % 4;
        let end = start + data.len();
        if end > 4 || offset > u64::from(u32::MAX) {
            for d in data {
                *d = 0xff;
            }
            return;
        }

        let value = self.config_space_read(offset as u32);
        for i in start..end {
            data[i - start] = (value >> (i * 8)) as u8;
        }
    }

    fn write(&mut self, _base: u64, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        if offset > u64::from(u32::MAX) {
            return None;
        }
        self.config_space_write(offset as u32, offset % 4, data)
    }
}

fn shift_and_mask(value: u32, offset: usize, mask: u32) -> usize {
    ((value >> offset) & mask) as usize
}

// Parse the MMIO address offset to a (bus, device, function, register) tuple.
// See section 7.2.2 PCI Express Enhanced Configuration Access Mechanism (ECAM)
// from the Pci Express Base Specification Revision 5.0 Version 1.0.
fn parse_mmio_config_address(config_address: u32) -> (usize, usize, usize, usize) {
    const BUS_NUMBER_OFFSET: usize = 20;
    const BUS_NUMBER_MASK: u32 = 0x00ff;
    const DEVICE_NUMBER_OFFSET: usize = 15;
    const DEVICE_NUMBER_MASK: u32 = 0x1f;
    const FUNCTION_NUMBER_OFFSET: usize = 12;
    const FUNCTION_NUMBER_MASK: u32 = 0x07;
    const REGISTER_NUMBER_OFFSET: usize = 2;
    const REGISTER_NUMBER_MASK: u32 = 0x3ff;

    (
        shift_and_mask(config_address, BUS_NUMBER_OFFSET, BUS_NUMBER_MASK),
        shift_and_mask(config_address, DEVICE_NUMBER_OFFSET, DEVICE_NUMBER_MASK),
        shift_and_mask(config_address, FUNCTION_NUMBER_OFFSET, FUNCTION_NUMBER_MASK),
        shift_and_mask(config_address, REGISTER_NUMBER_OFFSET, REGISTER_NUMBER_MASK),
    )
}

// Parse the CONFIG_ADDRESS register to a (bus, device, function, register) tuple.
fn parse_io_config_address(config_address: u32) -> (usize, usize, usize, usize) {
    const BUS_NUMBER_OFFSET: usize = 16;
    const BUS_NUMBER_MASK: u32 = 0x00ff;
    const DEVICE_NUMBER_OFFSET: usize = 11;
    const DEVICE_NUMBER_MASK: u32 = 0x1f;
    const FUNCTION_NUMBER_OFFSET: usize = 8;
    const FUNCTION_NUMBER_MASK: u32 = 0x07;
    const REGISTER_NUMBER_OFFSET: usize = 2;
    const REGISTER_NUMBER_MASK: u32 = 0x3f;

    (
        shift_and_mask(config_address, BUS_NUMBER_OFFSET, BUS_NUMBER_MASK),
        shift_and_mask(config_address, DEVICE_NUMBER_OFFSET, DEVICE_NUMBER_MASK),
        shift_and_mask(config_address, FUNCTION_NUMBER_OFFSET, FUNCTION_NUMBER_MASK),
        shift_and_mask(config_address, REGISTER_NUMBER_OFFSET, REGISTER_NUMBER_MASK),
    )
}

#[cfg(test)]
mod tests {
    use std::error::Error;
    use std::result::Result;
    use std::{assert_matches, io};

    use super::*;
    use crate::configuration::{
        PciBarConfiguration, PciBarPrefetchable, PciBarRegionType, PciMassStorageSubclass,
    };

    #[derive(Debug)]
    /// Helper struct that mocks the implementation of DeviceRelocation
    struct MockDeviceRelocation;

    impl DeviceRelocation for MockDeviceRelocation {
        fn move_bar(
            &self,
            _params: &BarReprogrammingParams,
            _pci_dev: &mut dyn PciDevice,
            _bar_bus_device: &Arc<dyn BusDeviceSync>,
        ) -> Result<MoveBarStatus, io::Error> {
            Ok(MoveBarStatus::Moved)
        }
    }

    fn setup_bus() -> PciBus {
        let pci_root = PciRoot::new(None);
        let mock_device_reloc = Arc::new(MockDeviceRelocation {});
        PciBus::new(Some(pci_root), mock_device_reloc)
    }

    fn setup_bus_without_host_bridge() -> PciBus {
        PciBus::new(None, Arc::new(MockDeviceRelocation {}))
    }

    #[test]
    fn set_config_address() {
        let test_cases: &[(u64, &[u8], u32)] = &[
            (0, &[0xaa], 0x1122_33aa),
            (1, &[0xaa], 0x1122_aa44),
            (2, &[0xaa], 0x11aa_3344),
            (3, &[0xaa], 0xaa22_3344),
            (0, &[0xaa, 0x55], 0x1122_55aa),
            (1, &[0xaa, 0x55], 0x1155_aa44),
            (2, &[0xaa, 0x55], 0x55aa_3344),
            (0, &[0xaa, 0x55, 0xcc, 0x77], 0x77cc_55aa),
        ];

        for (offset, data, expected) in test_cases {
            let pci_bus = Arc::new(Mutex::new(setup_bus()));
            let mut config_io = PciConfigIo::new(pci_bus, None);
            config_io.config_address = 0x1122_3344;

            config_io.write(0, *offset, data);

            assert_eq!(config_io.config_address, *expected);
        }
    }

    #[test]
    // Test that requesting specific ID work
    fn allocate_device_id_request_id() -> Result<(), Box<dyn Error>> {
        // The first address is occupied by the root
        let mut bus = setup_bus();
        let max_id = NUM_DEVICE_IDS - 1;
        assert_eq!(0x01_u8, bus.allocate_device_id(Some(0x01))?);
        assert_eq!(0x10_u8, bus.allocate_device_id(Some(0x10))?);
        assert_eq!(max_id, bus.allocate_device_id(Some(max_id))?);
        Ok(())
    }

    #[test]
    fn allocate_device_id_zero_is_taken_by_the_host_bridge() {
        let mut bus = setup_bus();
        assert_matches!(
            bus.allocate_device_id(Some(PCI_ROOT_DEVICE_ID)),
            Err(PciRootError::AlreadyInUsePciDeviceSlot(0))
        );
    }

    #[test]
    fn allocate_device_id_zero_without_host_bridge() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus_without_host_bridge();
        assert!(bus.devices.is_empty());

        assert_eq!(
            PCI_ROOT_DEVICE_ID,
            bus.allocate_device_id(Some(PCI_ROOT_DEVICE_ID))?
        );
        assert_matches!(
            bus.allocate_device_id(Some(PCI_ROOT_DEVICE_ID)),
            Err(PciRootError::AlreadyInUsePciDeviceSlot(0))
        );
        Ok(())
    }

    #[test]
    fn allocate_device_id_next_free_without_host_bridge() {
        let mut bus = setup_bus_without_host_bridge();
        for expected_id in 0..NUM_DEVICE_IDS {
            assert_eq!(expected_id, bus.allocate_device_id(None).unwrap());
        }
    }

    #[test]
    // Test that reserved IDs are skipped by automatic allocation
    fn allocate_device_id_fills_gaps() -> Result<(), Box<dyn Error>> {
        // The first address is occupied by the root
        let mut bus = setup_bus();
        bus.reserve_device_id(0x01)?;
        bus.reserve_device_id(0x03)?;
        bus.reserve_device_id(0x06)?;
        assert_eq!(0x02_u8, bus.allocate_device_id(None)?);
        assert_eq!(0x04_u8, bus.allocate_device_id(None)?);
        assert_eq!(0x05_u8, bus.allocate_device_id(None)?);
        assert_eq!(0x07_u8, bus.allocate_device_id(None)?);
        Ok(())
    }

    #[test]
    // Test that reserving the same ID twice fails
    fn reserve_device_id_twice_fails() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus();
        let max_id = NUM_DEVICE_IDS - 1;
        bus.reserve_device_id(max_id)?;
        let result = bus.reserve_device_id(max_id);
        assert_matches!(
            result,
            Err(PciRootError::AlreadyInUsePciDeviceSlot(x)) if x == usize::from(max_id)
        );
        Ok(())
    }

    #[test]
    // Test that allocating a previously reserved ID succeeds (idempotent)
    fn allocate_device_id_after_reserve() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus();
        bus.reserve_device_id(0x10)?;
        assert_eq!(0x10_u8, bus.allocate_device_id(Some(0x10))?);
        Ok(())
    }

    #[test]
    // Test to request an invalid ID
    fn allocate_device_id_request_invalid_id_fails() -> Result<(), Box<dyn Error>> {
        let mut bus = setup_bus();
        let max_id = NUM_DEVICE_IDS + 1;
        let result = bus.allocate_device_id(Some(max_id));
        assert_matches!(
            result,
            Err(PciRootError::InvalidPciDeviceSlot(x)) if x == usize::from(max_id)
        );
        Ok(())
    }

    #[test]
    // Test to acquire an ID when all IDs were already acquired
    fn allocate_device_id_none_left() {
        // The first address is occupied by the root
        let mut bus = setup_bus();
        for expected_id in 1..NUM_DEVICE_IDS {
            assert_eq!(expected_id, bus.allocate_device_id(None).unwrap());
        }
        let result = bus.allocate_device_id(None);
        assert_matches!(result, Err(PciRootError::NoPciDeviceSlotAvailable));
    }

    struct TestBarDevice {
        bdf: PciBdf,
        configuration: PciConfiguration,
        tag: u8,
    }

    impl TestBarDevice {
        fn new(device_id: u8, region_type: PciBarRegionType, addr: u64, size: u64) -> Self {
            let mut configuration = PciConfiguration::new(
                0x1af4,
                0x1042,
                0,
                PciClassCode::MassStorage,
                &PciMassStorageSubclass::MassStorage,
                None,
                PciHeaderType::Device,
                0,
                0,
                None,
                None,
            );
            let bar = PciBarConfiguration::default()
                .set_index(0)
                .set_address(addr)
                .set_size(size)
                .set_region_type(region_type)
                .set_prefetchable(PciBarPrefetchable::NotPrefetchable);
            configuration.add_pci_bar(&bar).unwrap();
            // Enable memory space decoding, matching firmware handoff.
            configuration.write_word(4, 0x0002);

            Self {
                bdf: PciBdf::new(0, 0, device_id, 0),
                configuration,
                tag: device_id,
            }
        }
    }

    impl PciDevice for TestBarDevice {
        fn write_config_register(
            &mut self,
            reg_idx: usize,
            offset: u64,
            data: &[u8],
        ) -> (Vec<BarReprogrammingParams>, Option<Arc<Barrier>>) {
            (
                self.configuration
                    .write_config_register(reg_idx, offset, data),
                None,
            )
        }

        fn read_config_register(&mut self, reg_idx: usize) -> u32 {
            self.configuration.read_config_register(reg_idx)
        }

        fn read_bar(&mut self, _bar_idx: usize, _offset: u64, data: &mut [u8]) {
            data.fill(self.tag);
        }

        fn restore_bar_addr(&mut self, params: &BarReprogrammingParams) {
            self.configuration.restore_bar_addr(params);
        }

        fn enqueue_bar_reprogramming(&mut self, params: BarReprogrammingParams) {
            self.configuration.enqueue_bar_reprogramming(params);
        }

        fn drain_pending_bar_reprogram(&mut self) -> Vec<BarReprogrammingParams> {
            self.configuration.drain_pending_bar_reprogram()
        }

        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }

        fn id(&self) -> Option<String> {
            None
        }

        fn bdf(&self) -> PciBdf {
            self.bdf
        }
    }

    struct BusDeviceRelocation {
        mmio_bus: Arc<vm_device::Bus>,
    }

    impl DeviceRelocation for BusDeviceRelocation {
        fn move_bar(
            &self,
            params: &BarReprogrammingParams,
            _pci_dev: &mut dyn PciDevice,
            bar_bus_device: &Arc<dyn BusDeviceSync>,
        ) -> Result<MoveBarStatus, io::Error> {
            let res = match (params.old_base, params.new_base) {
                (UNASSIGNED_BAR_ADDRESS, UNASSIGNED_BAR_ADDRESS) => Ok(()),
                (UNASSIGNED_BAR_ADDRESS, new) => {
                    self.mmio_bus
                        .insert(Arc::clone(bar_bus_device), new, params.len)
                }
                (old, UNASSIGNED_BAR_ADDRESS) => self.mmio_bus.remove(old, params.len),
                (old, new) => self.mmio_bus.update_range(old, params.len, new, params.len),
            };
            match res {
                Ok(()) => Ok(MoveBarStatus::Moved),
                Err(vm_device::BusError::Overlap { .. }) => {
                    if params.old_base != UNASSIGNED_BAR_ADDRESS {
                        self.mmio_bus.remove(params.old_base, params.len)?;
                    }
                    Ok(MoveBarStatus::Pending)
                }
                Err(e) => Err(e.into()),
            }
        }
    }

    #[test]
    fn overlapping_bar_swap_resolves_when_occupant_moves() {
        let mmio_bus = Arc::new(vm_device::Bus::new());
        let reloc = Arc::new(BusDeviceRelocation {
            mmio_bus: Arc::clone(&mmio_bus),
        });
        let mut bus = PciBus::new(None, reloc);

        let dev1: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(TestBarDevice::new(
            1,
            PciBarRegionType::Memory32BitRegion,
            0x1008_0000,
            0x8_0000,
        )));
        let dev2: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(TestBarDevice::new(
            2,
            PciBarRegionType::Memory32BitRegion,
            0x1000_0000,
            0x8_0000,
        )));
        let bars1 = bus.add_device(1, Arc::clone(&dev1)).unwrap();
        let bars2 = bus.add_device(2, Arc::clone(&dev2)).unwrap();
        mmio_bus
            .insert(Arc::clone(&bars1[0]), 0x1008_0000, 0x8_0000)
            .unwrap();
        mmio_bus
            .insert(Arc::clone(&bars2[0]), 0x1000_0000, 0x8_0000)
            .unwrap();

        let read_tag = |addr| {
            let mut buf = [0u8; 1];
            mmio_bus.read(addr, &mut buf).ok().map(|()| buf[0])
        };

        // Move dev1 onto dev2's range: dev1 unmaps 0x1008_0000 and stays pending.
        bus.write_config_register(1, 4, 0, &0x1000_0000u32.to_le_bytes());
        assert_eq!(dev1.lock().unwrap().read_config_register(4), 0x1000_0000);
        assert_eq!(read_tag(0x1008_0000), None);
        assert_eq!(read_tag(0x1000_0000), Some(2));

        // Move dev2 into 0x1008_0000: frees 0x1000_0000 and maps pending dev1.
        bus.write_config_register(2, 4, 0, &0x1008_0000u32.to_le_bytes());
        assert_eq!(dev2.lock().unwrap().read_config_register(4), 0x1008_0000);
        assert_eq!(read_tag(0x1000_0000), Some(1));
        assert_eq!(read_tag(0x1008_0000), Some(2));
    }

    #[test]
    fn overlapping_64bit_bar_cycle_and_pending_retarget() {
        let mmio_bus = Arc::new(vm_device::Bus::new());
        let reloc = Arc::new(BusDeviceRelocation {
            mmio_bus: Arc::clone(&mmio_bus),
        });
        let mut bus = PciBus::new(None, reloc);

        let addrs = [0x4_e000_0000u64, 0x4_e008_0000, 0x4_e010_0000];
        let mut devs = Vec::new();
        for (i, &addr) in addrs.iter().enumerate() {
            let id = (i + 1) as u8;
            let dev: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(TestBarDevice::new(
                id,
                PciBarRegionType::Memory64BitRegion,
                addr,
                0x8_0000,
            )));
            let bars = bus.add_device(id, Arc::clone(&dev)).unwrap();
            mmio_bus
                .insert(Arc::clone(&bars[0]), addr, 0x8_0000)
                .unwrap();
            devs.push(dev);
        }

        let write_bar64 = |id: u8, addr: u64| {
            // Linux disables memory decoding around a 64-bit BAR update.
            bus.write_config_register(id, 1, 0, &0x0000u16.to_le_bytes());
            bus.write_config_register(id, 4, 0, &(addr as u32).to_le_bytes());
            bus.write_config_register(id, 5, 0, &((addr >> 32) as u32).to_le_bytes());
            bus.write_config_register(id, 1, 0, &0x0002u16.to_le_bytes());
        };
        let read_tag = |addr| {
            let mut buf = [0u8; 1];
            mmio_bus.read(addr, &mut buf).ok().map(|()| buf[0])
        };

        // 3-way rotation: dev1 -> dev2's, dev2 -> dev3's, dev3 -> dev1's.
        write_bar64(1, addrs[1]);
        assert_eq!(read_tag(addrs[0]), None);
        assert_eq!(read_tag(addrs[1]), Some(2));

        write_bar64(2, addrs[2]);
        // Freeing addrs[1] immediately maps pending dev1.
        assert_eq!(read_tag(addrs[1]), Some(1));
        assert_eq!(read_tag(addrs[2]), Some(3));

        write_bar64(3, addrs[0]);
        assert_eq!(read_tag(addrs[0]), Some(3));
        assert_eq!(read_tag(addrs[1]), Some(1));
        assert_eq!(read_tag(addrs[2]), Some(2));

        // Retarget a pending BAR before the occupant moves: occupant stays intact.
        write_bar64(1, addrs[2]);
        assert_eq!(read_tag(addrs[1]), None);
        assert_eq!(read_tag(addrs[2]), Some(2));
        write_bar64(1, 0x4_e020_0000);
        assert_eq!(read_tag(addrs[2]), Some(2));
        assert_eq!(read_tag(0x4_e020_0000), Some(1));

        // Removing a blocking device frees its range for a pending BAR.
        write_bar64(1, addrs[2]);
        assert_eq!(read_tag(addrs[2]), Some(2));
        mmio_bus.remove(addrs[2], 0x8_0000).unwrap();
        bus.remove_by_device(&devs[1]).unwrap();
        bus.retry_pending_bars();
        assert_eq!(read_tag(addrs[2]), Some(1));
    }

    #[test]
    fn disabled_decoding_frees_range_for_reassigned_and_pending_bars() {
        let mmio_bus = Arc::new(vm_device::Bus::new());
        let reloc = Arc::new(BusDeviceRelocation {
            mmio_bus: Arc::clone(&mmio_bus),
        });
        let mut bus = PciBus::new(None, reloc);

        let dev1: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(TestBarDevice::new(
            1,
            PciBarRegionType::Memory32BitRegion,
            0x1008_0000,
            0x8_0000,
        )));
        let dev2: Arc<Mutex<dyn PciDevice>> = Arc::new(Mutex::new(TestBarDevice::new(
            2,
            PciBarRegionType::Memory32BitRegion,
            0x1000_0000,
            0x8_0000,
        )));
        let bars1 = bus.add_device(1, Arc::clone(&dev1)).unwrap();
        let bars2 = bus.add_device(2, Arc::clone(&dev2)).unwrap();
        mmio_bus
            .insert(Arc::clone(&bars1[0]), 0x1008_0000, 0x8_0000)
            .unwrap();
        mmio_bus
            .insert(Arc::clone(&bars2[0]), 0x1000_0000, 0x8_0000)
            .unwrap();

        let read_tag = |addr| {
            let mut buf = [0u8; 1];
            mmio_bus.read(addr, &mut buf).ok().map(|()| buf[0])
        };

        // Firmware disables memory decoding on both unbound devices.
        bus.write_config_register(1, 1, 0, &0x0000u16.to_le_bytes());
        bus.write_config_register(2, 1, 0, &0x0000u16.to_le_bytes());
        assert_eq!(read_tag(0x1008_0000), None);
        assert_eq!(read_tag(0x1000_0000), None);

        // Guest reassigns both BARs while decoding is disabled, then probes
        // dev1 before dev2: dev1 must claim 0x1000_0000 immediately.
        bus.write_config_register(1, 4, 0, &0x1000_0000u32.to_le_bytes());
        bus.write_config_register(2, 4, 0, &0x1008_0000u32.to_le_bytes());
        bus.write_config_register(1, 1, 0, &0x0002u16.to_le_bytes());
        assert_eq!(read_tag(0x1000_0000), Some(1));
        assert_eq!(read_tag(0x1008_0000), None);

        // Enabling dev2 maps it at 0x1008_0000.
        bus.write_config_register(2, 1, 0, &0x0002u16.to_le_bytes());
        assert_eq!(read_tag(0x1008_0000), Some(2));

        // Leaving dev2 disabled with its BAR untouched still lets dev1 claim
        // that range.
        bus.write_config_register(2, 1, 0, &0x0000u16.to_le_bytes());
        assert_eq!(read_tag(0x1008_0000), None);
        bus.write_config_register(1, 4, 0, &0x1008_0000u32.to_le_bytes());
        assert_eq!(read_tag(0x1008_0000), Some(1));

        // Enabling dev2 onto dev1's active range leaves dev2 pending. Disabling
        // dev1 frees the range and immediately maps dev2.
        bus.write_config_register(2, 1, 0, &0x0002u16.to_le_bytes());
        assert_eq!(read_tag(0x1008_0000), Some(1));
        bus.write_config_register(1, 1, 0, &0x0000u16.to_le_bytes());
        assert_eq!(read_tag(0x1008_0000), Some(2));

        // Re-enabling dev1 leaves it pending on dev2's range. Clearing decoding
        // on the already pending dev1 is a clean no-op.
        bus.write_config_register(1, 1, 0, &0x0002u16.to_le_bytes());
        assert_eq!(read_tag(0x1008_0000), Some(2));
        bus.write_config_register(1, 1, 0, &0x0000u16.to_le_bytes());
        assert_eq!(read_tag(0x1008_0000), Some(2));
    }
}
