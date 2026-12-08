// Copyright 2018 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2019 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::collections::BTreeMap;
use std::result;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use log::{debug, error};
use serde::{Deserialize, Serialize};
use virtio_queue::{Queue, QueueT};
use vm_migration::{MigratableError, Pausable, Snapshot, Snapshottable};
use vm_virtio::AccessType;

use super::pci_device::VIRTQ_MSI_NO_VECTOR;
use crate::{DEVICE_FEATURES_OK, VIRTIO_F_ACCESS_PLATFORM, VIRTIO_F_VERSION_1, VirtioDevice};

pub const VIRTIO_PCI_COMMON_CONFIG_ID: &str = "virtio_pci_common_config";

#[derive(Clone, Serialize, Deserialize)]
pub struct VirtioPciCommonConfigState {
    pub driver_status: u8,
    pub config_generation: u8,
    #[serde(default)]
    pub config_changed: bool,
    pub device_feature_select: u32,
    pub driver_feature_select: u32,
    #[serde(default)]
    pub driver_features: u64,
    pub queue_select: u16,
    pub msix_config: u16,
    pub msix_queues: Vec<u16>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub guest_queue_addrs: BTreeMap<u16, [u64; 3]>,
}

/* The standard layout for the ring is a continuous chunk of memory which looks
 * like this.  We assume num is a power of 2.
 *
 * struct vring
 * {
 *	// The actual descriptors (16 bytes each)
 *	struct vring_desc desc[num];
 *
 *	// A ring of available descriptor heads with free-running index.
 *	__virtio16 avail_flags;
 *	__virtio16 avail_idx;
 *	__virtio16 available[num];
 *	__virtio16 used_event_idx;
 *
 *	// Padding to the next align boundary.
 *	char pad[];
 *
 *	// A ring of used descriptor heads with free-running index.
 *	__virtio16 used_flags;
 *	__virtio16 used_idx;
 *	struct vring_used_elem used[num];
 *	__virtio16 avail_event_idx;
 * };
 * struct vring_desc {
 *	__virtio64 addr;
 *	__virtio32 len;
 *	__virtio16 flags;
 *	__virtio16 next;
 * };
 *
 * struct vring_avail {
 *	__virtio16 flags;
 *	__virtio16 idx;
 *	__virtio16 ring[];
 * };
 *
 * // u32 is used here for ids for padding reasons.
 * struct vring_used_elem {
 *	// Index of start of used descriptor chain.
 *	__virtio32 id;
 *	// Total length of the descriptor chain which was used (written to)
 *	__virtio32 len;
 * };
 *
 * Kernel header used for this reference: include/uapi/linux/virtio_ring.h
 * Virtio Spec: https://docs.oasis-open.org/virtio/virtio/v1.2/csd01/virtio-v1.2-csd01.html
 *
 */
const VRING_DESC_ELEMENT_SIZE: usize = 16;
const VRING_AVAIL_ELEMENT_SIZE: usize = 2;
const VRING_USED_ELEMENT_SIZE: usize = 8;

#[derive(Copy, Clone)]
pub(super) enum VringType {
    Desc,
    Avail,
    Used,
}

pub(super) fn get_vring_size(t: VringType, queue_size: u16) -> u64 {
    let (length_except_ring, element_size) = match t {
        VringType::Desc => (0, VRING_DESC_ELEMENT_SIZE),
        VringType::Avail => (6, VRING_AVAIL_ELEMENT_SIZE),
        VringType::Used => (6, VRING_USED_ELEMENT_SIZE),
    };
    (length_except_ring + element_size * queue_size as usize) as u64
}

/// Contains the data for reading and writing the common configuration structure of a virtio PCI
/// device.
///
/// * Registers:
///
/// ** About the whole device.
///    le32 device_feature_select;     // 0x00 // read-write
///    le32 device_feature;            // 0x04 // read-only for driver
///    le32 driver_feature_select;     // 0x08 // read-write
///    le32 driver_feature;            // 0x0C // read-write
///    le16 msix_config;               // 0x10 // read-write
///    le16 num_queues;                // 0x12 // read-only for driver
///    u8 device_status;               // 0x14 // read-write (driver_status)
///    u8 config_generation;           // 0x15 // read-only for driver
///
/// ** About a specific virtqueue.
///    le16 queue_select;              // 0x16 // read-write
///    le16 queue_size;                // 0x18 // read-write, power of 2, or 0.
///    le16 queue_msix_vector;         // 0x1A // read-write
///    le16 queue_enable;              // 0x1C // read-write (Ready)
///    le16 queue_notify_off;          // 0x1E // read-only for driver
///    le64 queue_desc;                // 0x20 // read-write
///    le64 queue_avail;               // 0x28 // read-write
///    le64 queue_used;                // 0x30 // read-write
pub struct VirtioPciCommonConfig {
    pub device: Arc<Mutex<dyn VirtioDevice>>,
    pub driver_status: Arc<AtomicU8>,
    pub config_generation: Arc<AtomicU8>,
    /// Set when a Config interrupt fires. Cleared on the next read of
    /// the device specific configuration region, which also bumps
    /// config_generation.
    pub config_changed: Arc<AtomicBool>,
    pub device_feature_select: u32,
    pub driver_feature_select: u32,
    /// Last written driver features. A write replaces only the selected
    /// 32-bit half.
    pub driver_features: u64,
    driver_features_invalid: bool,
    pub queue_select: u16,
    pub msix_config: Arc<AtomicU16>,
    pub msix_queues: Arc<Mutex<Vec<u16>>>,
    guest_queue_addrs: BTreeMap<u16, [u64; 3]>,
}

impl VirtioPciCommonConfig {
    pub fn new(state: VirtioPciCommonConfigState, device: Arc<Mutex<dyn VirtioDevice>>) -> Self {
        VirtioPciCommonConfig {
            device,
            driver_status: Arc::new(AtomicU8::new(state.driver_status)),
            config_generation: Arc::new(AtomicU8::new(state.config_generation)),
            config_changed: Arc::new(AtomicBool::new(state.config_changed)),
            device_feature_select: state.device_feature_select,
            driver_feature_select: state.driver_feature_select,
            driver_features: state.driver_features,
            driver_features_invalid: false,
            queue_select: state.queue_select,
            msix_config: Arc::new(AtomicU16::new(state.msix_config)),
            msix_queues: Arc::new(Mutex::new(state.msix_queues)),
            guest_queue_addrs: state.guest_queue_addrs,
        }
    }

    /// If a Config interrupt has fired since the last device specific
    /// configuration read, increment config_generation and clear the
    /// pending flag.
    pub fn consume_config_change(&self) {
        if self.config_changed.swap(false, Ordering::AcqRel) {
            // Wrap at u8 max is intentional per the virtio spec.
            self.config_generation.fetch_add(1, Ordering::Release);
        }
    }

    fn state(&self) -> VirtioPciCommonConfigState {
        VirtioPciCommonConfigState {
            driver_status: self.driver_status.load(Ordering::Acquire),
            config_generation: self.config_generation.load(Ordering::Acquire),
            config_changed: self.config_changed.load(Ordering::Acquire),
            device_feature_select: self.device_feature_select,
            driver_feature_select: self.driver_feature_select,
            driver_features: self.driver_features,
            queue_select: self.queue_select,
            msix_config: self.msix_config.load(Ordering::Acquire),
            msix_queues: self.msix_queues.lock().unwrap().clone(),
            guest_queue_addrs: self.guest_queue_addrs.clone(),
        }
    }

    /// Returns the common configuration to its power-on state. Per the virtio
    /// spec a device reset must restore the values that a fresh driver would
    /// observe.
    pub fn reset(&mut self) {
        self.driver_status.store(0, Ordering::Release);
        self.config_changed.store(false, Ordering::Release);
        self.device_feature_select = 0;
        self.driver_feature_select = 0;
        self.driver_features = 0;
        self.driver_features_invalid = false;
        self.device.lock().unwrap().ack_features(0);
        self.queue_select = 0;
        self.msix_config
            .store(VIRTQ_MSI_NO_VECTOR, Ordering::Release);
        self.msix_queues.lock().unwrap().fill(VIRTQ_MSI_NO_VECTOR);
        self.guest_queue_addrs.clear();
    }

    pub fn read(&mut self, offset: u64, data: &mut [u8], queues: &[Queue]) {
        assert!(data.len() <= 8);

        match data.len() {
            1 => {
                let v = self.read_common_config_byte(offset);
                data[0] = v;
            }
            2 => {
                let v = self.read_common_config_word(offset, queues);
                data.copy_from_slice(&v.to_le_bytes());
            }
            4 => {
                let v = self.read_common_config_dword(offset, queues);
                data.copy_from_slice(&v.to_le_bytes());
            }
            8 => {
                let v = self.read_common_config_qword(offset, queues);
                data.copy_from_slice(&v.to_le_bytes());
            }
            _ => debug!("invalid data length for virtio read: len {}", data.len()),
        }
    }

    pub fn write(&mut self, offset: u64, data: &[u8], queues: &mut [Queue]) {
        assert!(data.len() <= 8);

        match data.len() {
            1 => self.write_common_config_byte(offset, data[0]),
            2 => self.write_common_config_word(
                offset,
                u16::from_le_bytes(*data.as_array().expect("data should be 2 bytes")),
                queues,
            ),
            4 => {
                self.write_common_config_dword(
                    offset,
                    u32::from_le_bytes(*data.as_array().expect("data should be 4 bytes")),
                    queues,
                );
            }
            8 => self.write_common_config_qword(
                offset,
                u64::from_le_bytes(*data.as_array().expect("data should be 8 bytes")),
                queues,
            ),
            _ => debug!("invalid data length for virtio write: len {}", data.len()),
        }
    }

    fn read_common_config_byte(&self, offset: u64) -> u8 {
        debug!("read_common_config_byte: offset 0x{offset:x}");
        // The driver is only allowed to do aligned, properly sized access.
        match offset {
            0x14 => self.driver_status.load(Ordering::Acquire),
            0x15 => self.config_generation.load(Ordering::Acquire),
            _ => {
                debug!("invalid virtio config byte read: 0x{offset:x}");
                0
            }
        }
    }

    fn write_common_config_byte(&mut self, offset: u64, value: u8) {
        debug!("write_common_config_byte: offset 0x{offset:x}");
        match offset {
            0x14 => self.write_device_status(value),
            _ => {
                debug!("invalid virtio config byte write: 0x{offset:x}");
            }
        }
    }

    fn write_device_status(&mut self, mut value: u8) {
        let features_ok = DEVICE_FEATURES_OK as u8;
        let old = self.driver_status.load(Ordering::Acquire);
        if value & features_ok != 0 && old & features_ok == 0 && !self.features_valid() {
            debug!(
                "Rejecting FEATURES_OK for driver features {:#x}",
                self.driver_features
            );
            value &= !features_ok;
        }
        self.driver_status.store(value, Ordering::Release);
    }

    fn features_valid(&self) -> bool {
        if self.driver_features_invalid {
            return false;
        }
        let offered = self.device.lock().unwrap().features();
        let version_1 = 1u64 << VIRTIO_F_VERSION_1;
        let access_platform = 1u64 << VIRTIO_F_ACCESS_PLATFORM;

        self.driver_features & !offered == 0
            && self.driver_features & version_1 != 0
            && (offered & access_platform == 0 || self.driver_features & access_platform != 0)
    }

    fn read_common_config_word(&self, offset: u64, queues: &[Queue]) -> u16 {
        debug!("read_common_config_word: offset 0x{offset:x}");
        match offset {
            0x10 => self.msix_config.load(Ordering::Acquire),
            0x12 => queues.len() as u16, // num_queues
            0x16 => self.queue_select,
            0x18 => self.with_queue(queues, |q| q.size()).unwrap_or(0),
            0x1a => self
                .msix_queues
                .lock()
                .unwrap()
                .get(usize::from(self.queue_select))
                .copied()
                .unwrap_or(VIRTQ_MSI_NO_VECTOR),
            0x1c => u16::from(self.with_queue(queues, |q| q.ready()).unwrap_or(false)),
            0x1e => self.queue_select, // notify_off
            _ => {
                debug!("invalid virtio register word read: 0x{offset:x}");
                0
            }
        }
    }

    fn write_common_config_word(&mut self, offset: u64, value: u16, queues: &mut [Queue]) {
        debug!("write_common_config_word: offset 0x{offset:x}");
        // The MSI-X table holds one config vector plus one per queue.
        let value = if matches!(offset, 0x10 | 0x1a) && usize::from(value) > queues.len() {
            VIRTQ_MSI_NO_VECTOR
        } else {
            value
        };
        let mut saved_addrs = None;
        match offset {
            0x10 => self.msix_config.store(value, Ordering::Release),
            0x16 => self.queue_select = value,
            0x18 => self.with_queue_mut(queues, |q| q.set_size(value)),
            0x1a => {
                if let Some(entry) = self
                    .msix_queues
                    .lock()
                    .unwrap()
                    .get_mut(usize::from(self.queue_select))
                {
                    *entry = value;
                }
            }
            0x1c => self.with_queue_mut(queues, |q| {
                let ready = value == 1;
                // Virtio 1.4, 3.1.1: negotiate features before setting up queues.
                if ready
                    && self.driver_status.load(Ordering::Acquire) & DEVICE_FEATURES_OK as u8 == 0
                {
                    debug!("Cannot enable virtqueue before feature negotiation");
                    return;
                }
                let access_platform = if ready {
                    self.device.lock().unwrap().access_platform()
                } else {
                    None
                };
                if let Some(access_platform) = access_platform {
                    let guest_addrs = [q.desc_table(), q.avail_ring(), q.used_ring()];
                    let desc_table = match access_platform.translate_gva(
                        q.desc_table(),
                        get_vring_size(VringType::Desc, q.size()),
                        AccessType::Read,
                    ) {
                        Ok(addr) => addr,
                        Err(e) => {
                            error!("Failed to translate desc_table GVA: {e}");
                            return;
                        }
                    };
                    let avail_ring = match access_platform.translate_gva(
                        q.avail_ring(),
                        get_vring_size(VringType::Avail, q.size()),
                        AccessType::Read,
                    ) {
                        Ok(addr) => addr,
                        Err(e) => {
                            error!("Failed to translate avail_ring GVA: {e}");
                            return;
                        }
                    };
                    let used_ring = match access_platform.translate_gva(
                        q.used_ring(),
                        get_vring_size(VringType::Used, q.size()),
                        AccessType::Write,
                    ) {
                        Ok(addr) => addr,
                        Err(e) => {
                            error!("Failed to translate used_ring GVA: {e}");
                            return;
                        }
                    };
                    q.set_desc_table_address(
                        Some((desc_table & 0xffff_ffff) as u32),
                        Some((desc_table >> 32) as u32),
                    );
                    q.set_avail_ring_address(
                        Some((avail_ring & 0xffff_ffff) as u32),
                        Some((avail_ring >> 32) as u32),
                    );
                    q.set_used_ring_address(
                        Some((used_ring & 0xffff_ffff) as u32),
                        Some((used_ring >> 32) as u32),
                    );
                    saved_addrs = Some(guest_addrs);
                }
                q.set_ready(ready);
            }),
            _ => {
                debug!("invalid virtio register word write: 0x{offset:x}");
            }
        }
        if let Some(addrs) = saved_addrs {
            self.guest_queue_addrs.insert(self.queue_select, addrs);
        }
    }

    fn queue_addr(&self, queues: &[Queue], idx: usize) -> u64 {
        if let Some(addrs) = self.guest_queue_addrs.get(&self.queue_select) {
            return addrs[idx];
        }
        self.with_queue(queues, |q| match idx {
            0 => q.desc_table(),
            1 => q.avail_ring(),
            2 => q.used_ring(),
            _ => unreachable!(),
        })
        .unwrap_or(0)
    }

    fn read_common_config_dword(&self, offset: u64, queues: &[Queue]) -> u32 {
        debug!("read_common_config_dword: offset 0x{offset:x}");
        match offset {
            0x00 => self.device_feature_select,
            0x04 => {
                let locked_device = self.device.lock().unwrap();
                if self.device_feature_select < 2 {
                    (locked_device.features() >> (self.device_feature_select * 32)) as u32
                } else {
                    0
                }
            }
            0x08 => self.driver_feature_select,
            0x0c => {
                if self.driver_feature_select < 2 {
                    (self.driver_features >> (self.driver_feature_select * 32)) as u32
                } else {
                    0
                }
            }
            0x20 => self.queue_addr(queues, 0) as u32,
            0x24 => (self.queue_addr(queues, 0) >> 32) as u32,
            0x28 => self.queue_addr(queues, 1) as u32,
            0x2c => (self.queue_addr(queues, 1) >> 32) as u32,
            0x30 => self.queue_addr(queues, 2) as u32,
            0x34 => (self.queue_addr(queues, 2) >> 32) as u32,
            _ => {
                debug!("invalid virtio register dword read: 0x{offset:x}");
                0
            }
        }
    }

    fn write_common_config_dword(&mut self, offset: u64, value: u32, queues: &mut [Queue]) {
        debug!("write_common_config_dword: offset 0x{offset:x}");

        match offset {
            0x00 => self.device_feature_select = value,
            0x08 => self.driver_feature_select = value,
            0x0c => {
                // Virtio 1.4, 3.1.1: features are fixed once FEATURES_OK is
                // set. Enabled queues were set up for the features accepted
                // at that point and stay enabled until reset, even if the
                // driver clears FEATURES_OK again.
                if self.driver_status.load(Ordering::Acquire) & DEVICE_FEATURES_OK as u8 != 0
                    || queues.iter().any(|q| q.ready())
                {
                    debug!("Cannot change driver features after feature negotiation");
                    return;
                }
                if self.driver_feature_select < 2 {
                    let shift = self.driver_feature_select * 32;
                    let remaining_half = self.driver_features & !(0xffff_ffff << shift);
                    self.driver_features = remaining_half | (u64::from(value) << shift);
                    self.device
                        .lock()
                        .unwrap()
                        .ack_features(self.driver_features);
                } else if value != 0 {
                    self.driver_features_invalid = true;
                    debug!(
                        "Ignoring driver features above bit 63: select {}, value 0x{value:x}",
                        self.driver_feature_select
                    );
                }
            }
            0x20 => self.with_queue_mut(queues, |q| q.set_desc_table_address(Some(value), None)),
            0x24 => self.with_queue_mut(queues, |q| q.set_desc_table_address(None, Some(value))),
            0x28 => self.with_queue_mut(queues, |q| q.set_avail_ring_address(Some(value), None)),
            0x2c => self.with_queue_mut(queues, |q| q.set_avail_ring_address(None, Some(value))),
            0x30 => self.with_queue_mut(queues, |q| q.set_used_ring_address(Some(value), None)),
            0x34 => self.with_queue_mut(queues, |q| q.set_used_ring_address(None, Some(value))),
            _ => {
                debug!("invalid virtio register dword write: 0x{offset:x}");
            }
        }
    }

    fn read_common_config_qword(&self, offset: u64, queues: &[Queue]) -> u64 {
        debug!("read_common_config_qword: offset 0x{offset:x}");
        match offset {
            0x20 => self.queue_addr(queues, 0),
            0x28 => self.queue_addr(queues, 1),
            0x30 => self.queue_addr(queues, 2),
            _ => {
                debug!("invalid virtio register qword read: 0x{offset:x}");
                0
            }
        }
    }

    fn write_common_config_qword(&mut self, offset: u64, value: u64, queues: &mut [Queue]) {
        debug!("write_common_config_qword: offset 0x{offset:x}");

        let low = Some((value & 0xffff_ffff) as u32);
        let high = Some((value >> 32) as u32);

        match offset {
            0x20 => self.with_queue_mut(queues, |q| q.set_desc_table_address(low, high)),
            0x28 => self.with_queue_mut(queues, |q| q.set_avail_ring_address(low, high)),
            0x30 => self.with_queue_mut(queues, |q| q.set_used_ring_address(low, high)),
            _ => {
                debug!("invalid virtio register qword write: 0x{offset:x}");
            }
        }
    }

    fn with_queue<U, F>(&self, queues: &[Queue], f: F) -> Option<U>
    where
        F: FnOnce(&Queue) -> U,
    {
        queues.get(self.queue_select as usize).map(f)
    }

    fn with_queue_mut<F: FnOnce(&mut Queue)>(&self, queues: &mut [Queue], f: F) {
        if let Some(queue) = queues.get_mut(self.queue_select as usize) {
            // PCI queues cannot be disabled or reconfigured without a reset
            // (virtio 1.4, 4.1.4.3.2).
            if queue.ready() {
                debug!("Cannot change enabled virtqueue {}", self.queue_select);
                return;
            }
            f(queue);
        }
    }
}

impl Pausable for VirtioPciCommonConfig {}

impl Snapshottable for VirtioPciCommonConfig {
    fn id(&self) -> String {
        String::from(VIRTIO_PCI_COMMON_CONFIG_ID)
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        Snapshot::new_from_state(&self.state())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ActivateResult, ActivationContext, DEVICE_ACKNOWLEDGE, DEVICE_DRIVER};

    struct DummyDevice(u32);
    const QUEUE_SIZE: u16 = 256;
    const QUEUE_SIZES: &[u16] = &[QUEUE_SIZE];
    const DUMMY_FEATURES: u64 = 0x5555_aaaa;
    impl VirtioDevice for DummyDevice {
        fn device_type(&self) -> u32 {
            self.0
        }
        fn queue_max_sizes(&self) -> &[u16] {
            QUEUE_SIZES
        }
        fn activate(&mut self, _context: ActivationContext) -> ActivateResult {
            Ok(())
        }

        fn features(&self) -> u64 {
            DUMMY_FEATURES
        }

        fn ack_features(&mut self, _value: u64) {}

        fn read_config(&self, _offset: u64, _data: &mut [u8]) {}

        fn write_config(&mut self, _offset: u64, _data: &[u8]) {}
    }

    #[test]
    fn write_base_regs() {
        let dev: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(DummyDevice(0)));
        let mut regs = VirtioPciCommonConfig {
            device: Arc::clone(&dev),
            driver_status: Arc::new(AtomicU8::new(0xaa)),
            config_generation: Arc::new(AtomicU8::new(0x55)),
            config_changed: Arc::new(AtomicBool::new(false)),
            device_feature_select: 0x0,
            driver_feature_select: 0x0,
            driver_features: 0,
            driver_features_invalid: false,
            queue_select: 0xff,
            msix_config: Arc::new(AtomicU16::new(0)),
            msix_queues: Arc::new(Mutex::new(vec![0; 3])),
            guest_queue_addrs: BTreeMap::new(),
        };

        let mut queues = Vec::new();

        // Can set all bits of driver_status.
        regs.write(0x14, &[0x55], &mut queues);
        let mut read_back = vec![0x00];
        regs.read(0x14, &mut read_back, &queues);
        assert_eq!(read_back[0], 0x55);

        // The config generation register is read only.
        regs.write(0x15, &[0xaa], &mut queues);
        let mut read_back = vec![0x00];
        regs.read(0x15, &mut read_back, &queues);
        assert_eq!(read_back[0], 0x55);

        // Device features is read-only and passed through from the device.
        regs.write(0x04, &[0, 0, 0, 0], &mut queues);
        let mut read_back = [0; 4];
        regs.read(0x04, &mut read_back, &queues);
        assert_eq!(u32::from_le_bytes(read_back), DUMMY_FEATURES as u32);

        // Feature select registers are read/write.
        regs.write(0x00, &[1, 2, 3, 4], &mut queues);
        let mut read_back = [0; 4];
        regs.read(0x00, &mut read_back, &queues);
        assert_eq!(u32::from_le_bytes(read_back), 0x0403_0201);
        regs.write(0x08, &[1, 2, 3, 4], &mut queues);
        let mut read_back = [0; 4];
        regs.read(0x08, &mut read_back, &queues);
        assert_eq!(u32::from_le_bytes(read_back), 0x0403_0201);

        // 'queue_select' can be read and written.
        regs.write(0x16, &[0xaa, 0x55], &mut queues);
        let mut read_back = vec![0x00, 0x00];
        regs.read(0x16, &mut read_back, &queues);
        assert_eq!(read_back[0], 0xaa);
        assert_eq!(read_back[1], 0x55);
    }

    #[test]
    fn oob_queue_select_does_not_panic() {
        let dev: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(DummyDevice(0)));
        let mut regs = VirtioPciCommonConfig {
            device: Arc::clone(&dev),
            driver_status: Arc::new(AtomicU8::new(0)),
            config_generation: Arc::new(AtomicU8::new(0)),
            config_changed: Arc::new(AtomicBool::new(false)),
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_features: 0,
            driver_features_invalid: false,
            queue_select: 0,
            msix_config: Arc::new(AtomicU16::new(0)),
            msix_queues: Arc::new(Mutex::new(vec![0; 1])),
            guest_queue_addrs: BTreeMap::new(),
        };

        let mut queues = vec![Queue::new(256).unwrap()];

        // Set queue_select to an out-of-bounds value.
        regs.write(0x16, &[0xFF, 0xFF], &mut queues);

        // Read queue_msix_vector — must not panic, should return VIRTQ_MSI_NO_VECTOR.
        let mut read_back = [0x00, 0x00];
        regs.read(0x1a, &mut read_back, &queues);
        assert_eq!(u16::from_le_bytes(read_back), VIRTQ_MSI_NO_VECTOR);

        // Write queue_msix_vector — must not panic.
        regs.write(0x1a, &[0xAB, 0xCD], &mut queues);
    }

    #[test]
    fn reset_returns_initial_state() {
        let dev: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(DummyDevice(0)));
        let mut regs = VirtioPciCommonConfig {
            device: dev,
            driver_status: Arc::new(AtomicU8::new(0x55)),
            config_generation: Arc::new(AtomicU8::new(0xab)),
            config_changed: Arc::new(AtomicBool::new(true)),
            device_feature_select: 1,
            driver_feature_select: 1,
            driver_features: 0,
            driver_features_invalid: false,
            queue_select: 7,
            msix_config: Arc::new(AtomicU16::new(3)),
            msix_queues: Arc::new(Mutex::new(vec![1, 2, 3])),
            guest_queue_addrs: BTreeMap::new(),
        };

        regs.reset();

        assert_eq!(regs.driver_status.load(Ordering::Acquire), 0);
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0xab); // unchanged across reset
        assert!(!regs.config_changed.load(Ordering::Acquire));
        assert_eq!(regs.device_feature_select, 0);
        assert_eq!(regs.driver_feature_select, 0);
        assert_eq!(regs.queue_select, 0);
        assert_eq!(
            regs.msix_config.load(Ordering::Acquire),
            VIRTQ_MSI_NO_VECTOR
        );
        assert!(
            regs.msix_queues
                .lock()
                .unwrap()
                .iter()
                .all(|v| *v == VIRTQ_MSI_NO_VECTOR)
        );
    }

    fn make_regs(config_generation: u8) -> VirtioPciCommonConfig {
        let dev: Arc<Mutex<dyn VirtioDevice>> = Arc::new(Mutex::new(DummyDevice(0)));
        VirtioPciCommonConfig {
            device: dev,
            driver_status: Arc::new(AtomicU8::new(0)),
            config_generation: Arc::new(AtomicU8::new(config_generation)),
            config_changed: Arc::new(AtomicBool::new(false)),
            device_feature_select: 0,
            driver_feature_select: 0,
            driver_features: 0,
            driver_features_invalid: false,
            queue_select: 0,
            msix_config: Arc::new(AtomicU16::new(0)),
            msix_queues: Arc::new(Mutex::new(vec![0; 1])),
            guest_queue_addrs: BTreeMap::new(),
        }
    }

    #[test]
    fn msix_vector_assignment_rejects_out_of_range() {
        let mut regs = make_regs(0);
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];
        for offset in [0x10, 0x1a] {
            for (value, expected) in [
                (0u16, 0u16),
                (1, 1),
                (2, 0xffff),
                (0xfffe, 0xffff),
                (0xffff, 0xffff),
            ] {
                regs.write(offset, &value.to_le_bytes(), &mut queues);
                let mut read_back = [0; 2];
                regs.read(offset, &mut read_back, &queues);
                assert_eq!(
                    u16::from_le_bytes(read_back),
                    expected,
                    "register {offset:#x}, vector {value:#x}"
                );
            }
        }
    }

    #[test]
    fn invalid_queue_selection_preserves_msix_vector() {
        let mut regs = make_regs(0);
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];
        regs.write(0x1a, &1u16.to_le_bytes(), &mut queues);
        for selection in [1u16, 0xffff] {
            regs.write(0x16, &selection.to_le_bytes(), &mut queues);
            regs.write(0x1a, &0u16.to_le_bytes(), &mut queues);
            let mut read_back = [0; 2];
            regs.read(0x1a, &mut read_back, &queues);
            assert_eq!(u16::from_le_bytes(read_back), VIRTQ_MSI_NO_VECTOR);
            regs.write(0x16, &0u16.to_le_bytes(), &mut queues);
            regs.read(0x1a, &mut read_back, &queues);
            assert_eq!(u16::from_le_bytes(read_back), 1);
        }
    }

    #[test]
    fn restore_preserves_pending_config_change() {
        let mut regs = make_regs(0x10);
        regs.config_changed.store(true, Ordering::Release);
        let state = regs.snapshot().unwrap().to_state().unwrap();
        let restored = VirtioPciCommonConfig::new(state, Arc::clone(&regs.device));

        restored.consume_config_change();
        assert_eq!(restored.config_generation.load(Ordering::Acquire), 0x11);
        restored.consume_config_change();
        assert_eq!(restored.config_generation.load(Ordering::Acquire), 0x11);
    }

    #[test]
    fn consume_config_change_bumps_when_flag_set() {
        let regs = make_regs(0x10);
        regs.config_changed.store(true, Ordering::Release);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x11);
        assert!(!regs.config_changed.load(Ordering::Acquire));
    }

    #[test]
    fn consume_config_change_is_noop_when_flag_clear() {
        let regs = make_regs(0x10);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x10);
        assert!(!regs.config_changed.load(Ordering::Acquire));
    }

    #[test]
    fn consume_config_change_coalesces_multiple_sets() {
        let regs = make_regs(0x10);
        regs.config_changed.store(true, Ordering::Release);
        regs.config_changed.store(true, Ordering::Release);
        regs.config_changed.store(true, Ordering::Release);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x11);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x11);
    }

    #[test]
    fn consume_config_change_wraps_at_u8_max() {
        let regs = make_regs(0xff);
        regs.config_changed.store(true, Ordering::Release);
        regs.consume_config_change();
        assert_eq!(regs.config_generation.load(Ordering::Acquire), 0x00);
    }

    #[test]
    fn queue_enable_requires_features_ok() {
        let mut regs = make_regs(0);
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];

        regs.write(0x1c, &1u16.to_le_bytes(), &mut queues);
        assert!(!queues[0].ready());

        regs.driver_status
            .store(DEVICE_FEATURES_OK as u8, Ordering::Release);
        for value in [0u16, 2, u16::MAX] {
            regs.write(0x1c, &value.to_le_bytes(), &mut queues);
            assert!(!queues[0].ready());
        }
        regs.write(0x1c, &1u16.to_le_bytes(), &mut queues);
        assert!(queues[0].ready());
    }

    #[test]
    fn enabled_queue_configuration_is_immutable() {
        let mut regs = make_regs(0);
        regs.driver_status
            .store(DEVICE_FEATURES_OK as u8, Ordering::Release);
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];
        let addresses = [0x1000u64, 0x2000, 0x3000];

        regs.write(0x18, &8u16.to_le_bytes(), &mut queues);
        for (offset, address) in [0x20, 0x28, 0x30].into_iter().zip(addresses) {
            regs.write(offset, &address.to_le_bytes(), &mut queues);
        }
        regs.write(0x1c, &1u16.to_le_bytes(), &mut queues);
        assert!(queues[0].ready());

        regs.write(0x18, &16u16.to_le_bytes(), &mut queues);
        for offset in [0x20, 0x28, 0x30] {
            regs.write(offset, &u64::MAX.to_le_bytes(), &mut queues);
        }
        regs.write(0x1c, &0u16.to_le_bytes(), &mut queues);

        assert!(queues[0].ready());
        assert_eq!(queues[0].size(), 8);
        assert_eq!(
            [
                queues[0].desc_table(),
                queues[0].avail_ring(),
                queues[0].used_ring()
            ],
            addresses
        );
    }

    struct FeatureDevice {
        offered: u64,
        acked: u64,
    }

    impl VirtioDevice for FeatureDevice {
        fn device_type(&self) -> u32 {
            0
        }
        fn queue_max_sizes(&self) -> &[u16] {
            QUEUE_SIZES
        }
        fn activate(&mut self, _context: ActivationContext) -> ActivateResult {
            Ok(())
        }
        fn features(&self) -> u64 {
            self.offered
        }
        fn ack_features(&mut self, value: u64) {
            self.acked = value;
        }
    }

    #[test]
    fn driver_feature_writes_replace_earlier_values() {
        let device = Arc::new(Mutex::new(FeatureDevice {
            offered: u64::MAX,
            acked: 0,
        }));
        let mut regs = make_regs(0);
        regs.device = Arc::clone(&device) as Arc<Mutex<dyn VirtioDevice>>;
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];

        // A driver may write its features again with fewer bits before
        // FEATURES_OK, as FreeBSD's vtnet does with hw.vtnet.lro_disable=0.
        // Only the last write counts.
        regs.write(0x0c, &0b11u32.to_le_bytes(), &mut queues);
        regs.write(0x08, &1u32.to_le_bytes(), &mut queues);
        regs.write(0x0c, &1u32.to_le_bytes(), &mut queues);
        regs.write(0x08, &0u32.to_le_bytes(), &mut queues);
        regs.write(0x0c, &0b10u32.to_le_bytes(), &mut queues);
        assert_eq!(device.lock().unwrap().acked, (1 << 32) | 0b10);

        // After a reset, the next negotiation starts from no features, as
        // OpenBSD's vio needs when it negotiates again without TSO.
        regs.reset();
        assert_eq!(device.lock().unwrap().acked, 0);
        regs.write(0x0c, &0b100u32.to_le_bytes(), &mut queues);
        assert_eq!(device.lock().unwrap().acked, 0b100);
    }

    #[test]
    fn driver_features_are_fixed_after_negotiation() {
        let version_1 = 1u64 << VIRTIO_F_VERSION_1;
        let device = Arc::new(Mutex::new(FeatureDevice {
            offered: version_1 | 0b11,
            acked: 0,
        }));
        let mut regs = make_regs(0);
        regs.device = Arc::clone(&device) as Arc<Mutex<dyn VirtioDevice>>;
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];
        let status = (DEVICE_ACKNOWLEDGE | DEVICE_DRIVER) as u8;

        regs.write(0x14, &[status], &mut queues);
        regs.write(0x0c, &1u32.to_le_bytes(), &mut queues);
        regs.write(0x08, &1u32.to_le_bytes(), &mut queues);
        regs.write(0x0c, &1u32.to_le_bytes(), &mut queues);
        regs.write(0x08, &0u32.to_le_bytes(), &mut queues);
        regs.write(0x14, &[status | DEVICE_FEATURES_OK as u8], &mut queues);
        regs.write(0x0c, &2u32.to_le_bytes(), &mut queues);
        assert_eq!(device.lock().unwrap().acked, version_1 | 1);

        regs.write(0x1c, &1u16.to_le_bytes(), &mut queues);
        regs.write(0x14, &[status], &mut queues);
        regs.write(0x0c, &2u32.to_le_bytes(), &mut queues);
        assert_eq!(device.lock().unwrap().acked, version_1 | 1);
    }

    #[test]
    fn features_ok_validates_negotiated_features() {
        let version_1 = 1u64 << VIRTIO_F_VERSION_1;
        let access_platform = 1u64 << VIRTIO_F_ACCESS_PLATFORM;
        let status = (DEVICE_ACKNOWLEDGE | DEVICE_DRIVER) as u8;
        let fok = DEVICE_FEATURES_OK as u8;

        for (offered, driver, high_word, accepted) in [
            (version_1, 0, 0u32, false),
            (version_1, version_1 | 1, 0, false),
            (version_1, version_1, 1, false),
            (version_1 | access_platform, version_1, 0, false),
            (version_1, version_1, 0, true),
            (
                version_1 | access_platform,
                version_1 | access_platform,
                0,
                true,
            ),
        ] {
            let device = Arc::new(Mutex::new(FeatureDevice { offered, acked: 0 }));
            let mut regs = make_regs(0);
            regs.device = device;
            let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];

            regs.write(0x08, &0u32.to_le_bytes(), &mut queues);
            regs.write(0x0c, &(driver as u32).to_le_bytes(), &mut queues);
            regs.write(0x08, &1u32.to_le_bytes(), &mut queues);
            regs.write(0x0c, &((driver >> 32) as u32).to_le_bytes(), &mut queues);
            if high_word != 0 {
                regs.write(0x08, &2u32.to_le_bytes(), &mut queues);
                regs.write(0x0c, &high_word.to_le_bytes(), &mut queues);
            }
            regs.write(0x14, &[status | fok], &mut queues);

            let mut read_back = [0];
            regs.read(0x14, &mut read_back, &queues);
            assert_eq!(read_back[0] & fok != 0, accepted);
        }
    }

    #[test]
    fn driver_feature_readback_returns_selected_word() {
        let version_1 = 1u64 << VIRTIO_F_VERSION_1;
        let device = Arc::new(Mutex::new(FeatureDevice {
            offered: version_1 | 0x1234_5678,
            acked: 0,
        }));
        let mut regs = make_regs(0);
        regs.device = device;
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];

        regs.write(0x08, &0u32.to_le_bytes(), &mut queues);
        regs.write(0x0c, &0x1234_5678u32.to_le_bytes(), &mut queues);
        regs.write(0x08, &1u32.to_le_bytes(), &mut queues);
        regs.write(0x0c, &1u32.to_le_bytes(), &mut queues);

        let read_word = |regs: &mut VirtioPciCommonConfig, queues: &mut [Queue], select: u32| {
            regs.write(0x08, &select.to_le_bytes(), queues);
            let mut buf = [0u8; 4];
            regs.read(0x0c, &mut buf, queues);
            u32::from_le_bytes(buf)
        };

        assert_eq!(read_word(&mut regs, &mut queues, 0), 0x1234_5678);
        assert_eq!(read_word(&mut regs, &mut queues, 1), 1);
        assert_eq!(read_word(&mut regs, &mut queues, 2), 0);

        let status = (DEVICE_ACKNOWLEDGE | DEVICE_DRIVER | DEVICE_FEATURES_OK) as u8;
        regs.write(0x14, &[status], &mut queues);
        assert_eq!(read_word(&mut regs, &mut queues, 0), 0x1234_5678);
        assert_eq!(read_word(&mut regs, &mut queues, 1), 1);

        regs.reset();
        assert_eq!(read_word(&mut regs, &mut queues, 0), 0);
        assert_eq!(read_word(&mut regs, &mut queues, 1), 0);
    }

    #[test]
    fn queue_address_reads_preserve_guest_addresses() {
        use std::io;

        use vm_virtio::AccessPlatform;

        #[derive(Debug)]
        struct ShiftPlatform(u64);
        impl AccessPlatform for ShiftPlatform {
            fn translate_gva(&self, base: u64, _size: u64, _access: AccessType) -> io::Result<u64> {
                Ok(base - self.0)
            }
            fn translate_gpa(&self, base: u64, _size: u64) -> io::Result<u64> {
                Ok(base + self.0)
            }
        }

        struct PlatformDevice(Arc<dyn AccessPlatform>);
        impl VirtioDevice for PlatformDevice {
            fn device_type(&self) -> u32 {
                0
            }
            fn queue_max_sizes(&self) -> &[u16] {
                QUEUE_SIZES
            }
            fn activate(&mut self, _context: ActivationContext) -> ActivateResult {
                Ok(())
            }
            fn access_platform(&self) -> Option<Arc<dyn AccessPlatform>> {
                Some(Arc::clone(&self.0))
            }
        }

        let shift = 0x1_0000_0000u64;
        let device: Arc<Mutex<dyn VirtioDevice>> =
            Arc::new(Mutex::new(PlatformDevice(Arc::new(ShiftPlatform(shift)))));
        let mut regs = make_regs(0);
        regs.device = Arc::clone(&device);
        regs.driver_status
            .store(DEVICE_FEATURES_OK as u8, Ordering::Release);
        let mut queues = vec![Queue::new(QUEUE_SIZE).unwrap()];
        let addrs = [0x1_0000_1000u64, 0x1_0000_2000, 0x1_0000_3000];

        regs.write(0x18, &8u16.to_le_bytes(), &mut queues);
        for (offset, addr) in [0x20, 0x28, 0x30].into_iter().zip(addrs) {
            regs.write(offset, &addr.to_le_bytes(), &mut queues);
        }
        regs.write(0x1c, &1u16.to_le_bytes(), &mut queues);
        assert!(queues[0].ready());
        assert_eq!(queues[0].desc_table(), 0x1000);

        let check_addrs = |r: &mut VirtioPciCommonConfig, q: &[Queue]| {
            for (offset, expected) in [0x20u64, 0x28, 0x30].into_iter().zip(addrs) {
                let mut qword = [0u8; 8];
                r.read(offset, &mut qword, q);
                assert_eq!(u64::from_le_bytes(qword), expected);

                let mut lo = [0u8; 4];
                let mut hi = [0u8; 4];
                r.read(offset, &mut lo, q);
                r.read(offset + 4, &mut hi, q);
                assert_eq!(u32::from_le_bytes(lo), expected as u32);
                assert_eq!(u32::from_le_bytes(hi), (expected >> 32) as u32);
            }
        };

        check_addrs(&mut regs, &queues);

        let state = regs.snapshot().unwrap().to_state().unwrap();
        let mut restored = VirtioPciCommonConfig::new(state, device);
        check_addrs(&mut restored, &queues);

        restored.write(0x16, &5u16.to_le_bytes(), &mut queues);
        let mut qword = [0xffu8; 8];
        restored.read(0x20, &mut qword, &queues);
        assert_eq!(u64::from_le_bytes(qword), 0);
    }
}
