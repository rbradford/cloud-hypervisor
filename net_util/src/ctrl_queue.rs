// Copyright (c) 2021 Intel Corporation. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::result;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering};

use log::{debug, error, info, warn};
use smallvec::SmallVec;
use thiserror::Error;
use virtio_bindings::virtio_net::{
    VIRTIO_NET_CTRL_ANNOUNCE, VIRTIO_NET_CTRL_ANNOUNCE_ACK, VIRTIO_NET_CTRL_GUEST_OFFLOADS,
    VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET, VIRTIO_NET_CTRL_MQ, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX,
    VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET, VIRTIO_NET_CTRL_RX,
    VIRTIO_NET_CTRL_RX_ALLMULTI, VIRTIO_NET_CTRL_RX_ALLUNI, VIRTIO_NET_CTRL_RX_NOBCAST,
    VIRTIO_NET_CTRL_RX_NOMULTI, VIRTIO_NET_CTRL_RX_NOUNI, VIRTIO_NET_CTRL_RX_PROMISC,
    VIRTIO_NET_CTRL_VLAN, VIRTIO_NET_CTRL_VLAN_ADD, VIRTIO_NET_CTRL_VLAN_DEL, VIRTIO_NET_ERR,
    VIRTIO_NET_F_CTRL_GUEST_OFFLOADS, VIRTIO_NET_F_GUEST_CSUM, VIRTIO_NET_F_GUEST_ECN,
    VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_GUEST_TSO6, VIRTIO_NET_F_GUEST_UFO, VIRTIO_NET_F_MQ,
    VIRTIO_NET_OK,
};
use virtio_queue::{Queue, QueueT};
use vm_memory::{Address, Bytes, GuestAddress, GuestMemoryBackend};
use vm_virtio::AccessPlatform;
use vm_virtio::checked_descriptor::DescriptorChainExt;
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes};

use super::virtio_features_to_tap_offload;
use crate::{Tap, associate_taps};

const GUEST_OFFLOAD_FEATURES: u64 = (1 << VIRTIO_NET_F_GUEST_CSUM)
    | (1 << VIRTIO_NET_F_GUEST_TSO4)
    | (1 << VIRTIO_NET_F_GUEST_TSO6)
    | (1 << VIRTIO_NET_F_GUEST_ECN)
    | (1 << VIRTIO_NET_F_GUEST_UFO);

#[derive(Error, Debug)]
pub enum Error {
    /// Failed adding used index
    #[error("Failed adding used index")]
    QueueAddUsed(#[source] virtio_queue::Error),
    /// Failed enabling notification for the queue
    #[error("Failed enabling notification for the queue")]
    QueueEnableNotification(#[source] virtio_queue::Error),
}

type Result<T> = result::Result<T, Error>;

struct ReadableSegments<'a, M> {
    mem: &'a M,
    segments: &'a [(GuestAddress, usize)],
    seg_idx: usize,
    seg_off: usize,
}

impl<'a, M: GuestMemoryBackend> ReadableSegments<'a, M> {
    fn new(mem: &'a M, segments: &'a [(GuestAddress, usize)]) -> Self {
        Self {
            mem,
            segments,
            seg_idx: 0,
            seg_off: 0,
        }
    }

    fn read_exact(&mut self, mut dst: &mut [u8]) -> Option<()> {
        while !dst.is_empty() {
            let &(addr, len) = self.segments.get(self.seg_idx)?;
            let n = dst.len().min(len - self.seg_off);
            let src_addr = addr.checked_add(self.seg_off as u64)?;
            self.mem.read_slice(&mut dst[..n], src_addr).ok()?;
            dst = &mut dst[n..];
            self.seg_off += n;
            if self.seg_off == len {
                self.seg_idx += 1;
                self.seg_off = 0;
            }
        }
        Some(())
    }
}

#[repr(C, packed)]
#[derive(Debug, Clone, Copy, Default, FromBytes, Immutable, IntoBytes)]
struct ControlHeader {
    pub class: u8,
    pub cmd: u8,
}

fn is_tolerated_ctrl_command(ctrl_hdr: ControlHeader) -> bool {
    match u32::from(ctrl_hdr.class) {
        VIRTIO_NET_CTRL_RX => matches!(
            u32::from(ctrl_hdr.cmd),
            VIRTIO_NET_CTRL_RX_PROMISC
                | VIRTIO_NET_CTRL_RX_ALLMULTI
                | VIRTIO_NET_CTRL_RX_ALLUNI
                | VIRTIO_NET_CTRL_RX_NOMULTI
                | VIRTIO_NET_CTRL_RX_NOUNI
                | VIRTIO_NET_CTRL_RX_NOBCAST
        ),
        VIRTIO_NET_CTRL_VLAN => matches!(
            u32::from(ctrl_hdr.cmd),
            VIRTIO_NET_CTRL_VLAN_ADD | VIRTIO_NET_CTRL_VLAN_DEL
        ),
        _ => false,
    }
}

type SetQueuePairsCb = Box<dyn FnMut(u16) -> bool + Send>;

pub struct CtrlQueue {
    pub taps: Vec<Tap>,
    pub announce_pending: Arc<AtomicBool>,
    pub max_virtqueue_pairs: u16,
    pub curr_queue_pairs: Arc<AtomicU16>,
    pub acked_features: u64,
    set_queue_pairs: Option<SetQueuePairsCb>,
}

impl CtrlQueue {
    pub fn new(
        taps: Vec<Tap>,
        announce_pending: Arc<AtomicBool>,
        max_virtqueue_pairs: u16,
        curr_queue_pairs: Arc<AtomicU16>,
        acked_features: u64,
    ) -> Self {
        CtrlQueue {
            taps,
            announce_pending,
            max_virtqueue_pairs,
            curr_queue_pairs,
            acked_features,
            set_queue_pairs: None,
        }
    }

    #[must_use]
    pub fn with_set_queue_pairs(mut self, f: impl FnMut(u16) -> bool + Send + 'static) -> Self {
        self.set_queue_pairs = Some(Box::new(f));
        self
    }

    fn execute_command<M: GuestMemoryBackend>(
        &mut self,
        reader: &mut ReadableSegments<'_, M>,
    ) -> bool {
        let mut ctrl_hdr = ControlHeader::new_zeroed();
        if reader.read_exact(ctrl_hdr.as_mut_bytes()).is_none() {
            warn!("Control queue chain too short for header");
            return false;
        }

        match u32::from(ctrl_hdr.class) {
            VIRTIO_NET_CTRL_MQ => {
                let mut buf = [0u8; size_of::<u16>()];
                if reader.read_exact(&mut buf).is_none() {
                    warn!("Control queue MQ command missing payload");
                    return false;
                }
                let queue_pairs = u16::from_le_bytes(buf);
                if (self.acked_features & (1 << VIRTIO_NET_F_MQ)) == 0 {
                    debug!("Rejecting MQ VQ pairs set: VIRTIO_NET_F_MQ not negotiated");
                    false
                } else if u32::from(ctrl_hdr.cmd) != VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET {
                    warn!("Unsupported command: {}", ctrl_hdr.cmd);
                    false
                } else if (queue_pairs < VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MIN as u16)
                    || (queue_pairs > VIRTIO_NET_CTRL_MQ_VQ_PAIRS_MAX as u16)
                    || queue_pairs > self.max_virtqueue_pairs
                {
                    warn!("Number of MQ pairs out of range: {queue_pairs}");
                    false
                } else {
                    info!("Number of MQ pairs requested: {queue_pairs}");
                    let ok = if let Some(cb) = self.set_queue_pairs.as_mut() {
                        cb(queue_pairs)
                    } else {
                        associate_taps(&self.taps, queue_pairs.into())
                            .inspect_err(|e| {
                                error!("Error setting the number of tap queues: {e}");
                            })
                            .is_ok()
                    };
                    if ok {
                        self.curr_queue_pairs.store(queue_pairs, Ordering::Release);
                    }
                    ok
                }
            }
            VIRTIO_NET_CTRL_GUEST_OFFLOADS => {
                let mut buf = [0u8; size_of::<u64>()];
                if reader.read_exact(&mut buf).is_none() {
                    warn!("Control queue guest offloads command missing payload");
                    return false;
                }
                let features = u64::from_le_bytes(buf);
                let guest_offloads = features & GUEST_OFFLOAD_FEATURES;
                let acked_guest_offloads = guest_offloads & self.acked_features;
                let unacked_guest_offloads = guest_offloads & !self.acked_features;
                let non_offload_bits = features & !GUEST_OFFLOAD_FEATURES;
                if (self.acked_features & (1 << VIRTIO_NET_F_CTRL_GUEST_OFFLOADS)) == 0 {
                    debug!(
                        "Rejecting guest offloads set: VIRTIO_NET_F_CTRL_GUEST_OFFLOADS not negotiated"
                    );
                    false
                } else if u32::from(ctrl_hdr.cmd) != VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET {
                    // Only GUEST_OFFLOADS_SET carries a guest-offload feature bitmask.
                    warn!("Unsupported command: {}", ctrl_hdr.cmd);
                    false
                } else if non_offload_bits != 0 {
                    // Reject malformed payloads containing non-offload feature bits.
                    debug!(
                        "Rejecting guest offloads set: requested {features:#x}, \
                         non-offload bits {non_offload_bits:#x}",
                    );
                    false
                } else if unacked_guest_offloads != 0 {
                    // Guests can only enable offloads negotiated with the host on feature setup.
                    debug!(
                        "Rejecting guest offloads set: requested {features:#x}, \
                         unacked {unacked_guest_offloads:#x}, acked {acked_guest_offloads:#x}",
                    );
                    false
                } else {
                    // Try reprogramming each TAP with the requested offloads negotiated at feature setup.
                    let mut ok = true;
                    for tap in self.taps.iter_mut() {
                        info!("Reprogramming tap offload with features: {features}");
                        tap.set_offload(virtio_features_to_tap_offload(features))
                            .map_err(|e| {
                                error!("Error programming tap offload: {e}");
                                ok = false;
                            })
                            .ok();
                    }
                    ok
                }
            }
            VIRTIO_NET_CTRL_ANNOUNCE => {
                if u32::from(ctrl_hdr.cmd) == VIRTIO_NET_CTRL_ANNOUNCE_ACK {
                    self.announce_pending.store(false, Ordering::Release);
                    true
                } else {
                    warn!("Unsupported command: {}", ctrl_hdr.cmd);
                    false
                }
            }
            _ => {
                if is_tolerated_ctrl_command(ctrl_hdr) {
                    debug!("Ignoring unsupported but tolerated control command {ctrl_hdr:?}");
                    true
                } else {
                    warn!("Unsupported command {ctrl_hdr:?}");
                    false
                }
            }
        }
    }

    pub fn process<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        queue: &mut Queue,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<()> {
        while let Some(mut desc_chain) = queue.pop_descriptor_chain(mem) {
            let head_index = desc_chain.head_index();
            let mut readable = SmallVec::<[(GuestAddress, usize); 4]>::new();
            let mut status_addr = None;
            let mut seen_writable = false;
            let mut chain_valid = true;

            for desc in desc_chain.checked_iter(access_platform) {
                let Ok(desc) = desc else {
                    warn!("Control queue descriptor failed validation");
                    chain_valid = false;
                    break;
                };
                if desc.is_write_only() {
                    seen_writable = true;
                    if status_addr.is_none() && !desc.is_empty() {
                        status_addr = Some(desc.addr());
                    }
                } else {
                    if seen_writable {
                        warn!("Control queue device-readable descriptor after device-writable");
                        chain_valid = false;
                        break;
                    }
                    if !desc.is_empty() {
                        readable.push((desc.addr(), desc.len() as usize));
                    }
                }
            }

            let used_len = match status_addr {
                Some(addr) if chain_valid => {
                    let mut reader = ReadableSegments::new(mem, &readable);
                    let ack = if self.execute_command(&mut reader) {
                        VIRTIO_NET_OK
                    } else {
                        VIRTIO_NET_ERR
                    } as u8;
                    if let Err(e) = mem.write_slice(ack.as_bytes(), addr) {
                        warn!("Failed writing control queue status byte: {e}");
                        0
                    } else {
                        1
                    }
                }
                Some(addr) => {
                    if let Err(e) = mem.write_slice((VIRTIO_NET_ERR as u8).as_bytes(), addr) {
                        warn!("Failed writing control queue error status byte: {e}");
                        0
                    } else {
                        1
                    }
                }
                None => {
                    if chain_valid {
                        warn!("Control queue chain missing writable status descriptor");
                    }
                    0
                }
            };

            queue
                .add_used(mem, head_index, used_len)
                .map_err(Error::QueueAddUsed)?;

            if !queue
                .enable_notification(mem)
                .map_err(Error::QueueEnableNotification)?
            {
                break;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::mem::size_of;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use virtio_bindings::virtio_net::VIRTIO_NET_F_MAC;
    use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use vm_memory::{Bytes, GuestAddress};
    use vm_virtio::queue::testing::VirtQueue as GuestQ;

    use super::*;
    use crate::GuestMemoryMmap;

    #[test]
    fn test_process_announce_ack_without_data_descriptor() {
        // Build a minimal control virtqueue with one available request.
        //
        // The descriptor chain models the Linux ANNOUNCE_ACK layout:
        // 1. readable control header descriptor
        // 2. writable status descriptor
        //
        // There is intentionally no command-specific data descriptor between
        // them. The parser must still accept the request, clear the pending
        // flag, and write VIRTIO_NET_OK to the status byte.
        const MEM_SIZE: usize = 0x20_0000;
        const QSIZE: u16 = 2;
        const QUEUE_ADDR: u64 = 0x0010_0000;
        const HEADER_ADDR: u64 = 0x0011_0000;
        const STATUS_ADDR: u64 = 0x0011_1000;

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
        let guest_q = GuestQ::new(GuestAddress(QUEUE_ADDR), &mem, QSIZE);
        let mut queue = guest_q.create_queue();

        // Descriptor 0 points at the control header and continues to the
        // trailing status descriptor.
        guest_q.dtable[0].set(
            HEADER_ADDR,
            size_of::<ControlHeader>() as u32,
            VRING_DESC_F_NEXT.try_into().unwrap(),
            1,
        );
        // Descriptor 1 is the writable ack/status byte produced by the device.
        guest_q.dtable[1].set(STATUS_ADDR, 1, VRING_DESC_F_WRITE.try_into().unwrap(), 0);
        // Publish the descriptor chain by placing head descriptor 0 into the
        // avail ring and advancing idx to one entry.
        guest_q.avail.ring[0].set(0);
        guest_q.avail.idx.set(1);

        // Seed guest memory with the ANNOUNCE_ACK control header and a sentinel
        // status byte so the test can verify the device overwrites it.
        mem.write_slice(
            (ControlHeader {
                class: VIRTIO_NET_CTRL_ANNOUNCE as u8,
                cmd: VIRTIO_NET_CTRL_ANNOUNCE_ACK as u8,
            })
            .as_bytes(),
            GuestAddress(HEADER_ADDR),
        )
        .unwrap();
        mem.write_slice(0xff_u8.as_bytes(), GuestAddress(STATUS_ADDR))
            .unwrap();

        let announce_pending = Arc::new(AtomicBool::new(true));
        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::clone(&announce_pending),
            1,
            Arc::new(AtomicU16::new(1)),
            0,
        );

        ctrl_q.process(&mem, &mut queue, None).unwrap();

        assert!(!announce_pending.load(Ordering::Acquire));
        assert_eq!(
            mem.read_obj::<u8>(GuestAddress(STATUS_ADDR)).unwrap(),
            VIRTIO_NET_OK as u8
        );
    }

    /// Build a three-descriptor VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET request
    /// (readable header, readable le16 payload, writable status) and return the
    /// status byte the device wrote.
    fn run_mq_vq_pairs_set(
        requested: u16,
        max_virtqueue_pairs: u16,
        acked_features: u64,
    ) -> (u8, u16) {
        const MEM_SIZE: usize = 0x20_0000;
        const QSIZE: u16 = 4;
        const QUEUE_ADDR: u64 = 0x0014_0000;
        const HEADER_ADDR: u64 = 0x0015_0000;
        const DATA_ADDR: u64 = 0x0015_1000;
        const STATUS_ADDR: u64 = 0x0015_2000;

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
        let guest_q = GuestQ::new(GuestAddress(QUEUE_ADDR), &mem, QSIZE);
        let mut queue = guest_q.create_queue();

        guest_q.dtable[0].set(
            HEADER_ADDR,
            size_of::<ControlHeader>() as u32,
            VRING_DESC_F_NEXT.try_into().unwrap(),
            1,
        );
        guest_q.dtable[1].set(
            DATA_ADDR,
            size_of::<u16>() as u32,
            VRING_DESC_F_NEXT.try_into().unwrap(),
            2,
        );
        guest_q.dtable[2].set(STATUS_ADDR, 1, VRING_DESC_F_WRITE.try_into().unwrap(), 0);
        guest_q.avail.ring[0].set(0);
        guest_q.avail.idx.set(1);

        mem.write_slice(
            (ControlHeader {
                class: VIRTIO_NET_CTRL_MQ as u8,
                cmd: VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET as u8,
            })
            .as_bytes(),
            GuestAddress(HEADER_ADDR),
        )
        .unwrap();
        mem.write_slice(requested.as_bytes(), GuestAddress(DATA_ADDR))
            .unwrap();
        mem.write_slice(0xff_u8.as_bytes(), GuestAddress(STATUS_ADDR))
            .unwrap();

        let curr_queue_pairs = Arc::new(AtomicU16::new(1));
        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            max_virtqueue_pairs,
            Arc::clone(&curr_queue_pairs),
            acked_features,
        );
        ctrl_q.process(&mem, &mut queue, None).unwrap();

        (
            mem.read_obj::<u8>(GuestAddress(STATUS_ADDR)).unwrap(),
            curr_queue_pairs.load(Ordering::Acquire),
        )
    }

    #[test]
    fn test_process_mq_vq_pairs_set_within_max_is_accepted() {
        let mq = 1 << VIRTIO_NET_F_MQ;
        // The spec permits any value up to max_virtqueue_pairs, so a request
        // for exactly that many pairs must be acknowledged.
        assert_eq!(run_mq_vq_pairs_set(4, 4, mq), (VIRTIO_NET_OK as u8, 4));
        assert_eq!(run_mq_vq_pairs_set(1, 4, mq), (VIRTIO_NET_OK as u8, 1));
    }

    #[test]
    fn test_process_mq_vq_pairs_set_above_max_is_rejected() {
        let mq = 1 << VIRTIO_NET_F_MQ;
        // "The driver MUST NOT request a virtqueue_pairs of 0 or greater than
        // max_virtqueue_pairs in the device configuration space."
        // Such a request must not be acknowledged as successful.
        assert_eq!(run_mq_vq_pairs_set(5, 4, mq), (VIRTIO_NET_ERR as u8, 1));
        assert_eq!(run_mq_vq_pairs_set(0, 4, mq), (VIRTIO_NET_ERR as u8, 1));
        assert_eq!(run_mq_vq_pairs_set(2, 4, 0), (VIRTIO_NET_ERR as u8, 1));
    }

    #[test]
    fn test_process_guest_offloads_without_data_descriptor_completes_nonfatally() {
        const MEM_SIZE: usize = 0x20_0000;
        const QSIZE: u16 = 1;
        const QUEUE_ADDR: u64 = 0x0012_0000;
        const HEADER_ADDR: u64 = 0x0013_0000;

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
        let guest_q = GuestQ::new(GuestAddress(QUEUE_ADDR), &mem, QSIZE);
        let mut queue = guest_q.create_queue();

        guest_q.dtable[0].set(HEADER_ADDR, size_of::<ControlHeader>() as u32, 0, 0);
        guest_q.avail.ring[0].set(0);
        guest_q.avail.idx.set(1);

        mem.write_slice(
            (ControlHeader {
                class: VIRTIO_NET_CTRL_GUEST_OFFLOADS as u8,
                cmd: VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET as u8,
            })
            .as_bytes(),
            GuestAddress(HEADER_ADDR),
        )
        .unwrap();

        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            1,
            Arc::new(AtomicU16::new(1)),
            0,
        );

        ctrl_q.process(&mem, &mut queue, None).unwrap();
        assert_eq!(guest_q.used.idx.get(), 1);
    }

    /// Build a control chain whose data and status descriptors have the given
    /// lengths and flags, process it, and return the result and status byte.
    fn run_ctrl_chain<T: FromBytes + IntoBytes + Immutable + Copy + Send + Sync>(
        ctrl_hdr: ControlHeader,
        data: T,
        acked_features: u64,
        data_len: u32,
        data_flags: u16,
        status_len: u32,
        status_flags: u16,
    ) -> (Result<()>, u8) {
        const MEM_SIZE: usize = 0x20_0000;
        const QSIZE: u16 = 4;
        const QUEUE_ADDR: u64 = 0x0016_0000;
        const HEADER_ADDR: u64 = 0x0017_0000;
        const DATA_ADDR: u64 = 0x0017_1000;
        const STATUS_ADDR: u64 = 0x0017_2000;

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
        let guest_q = GuestQ::new(GuestAddress(QUEUE_ADDR), &mem, QSIZE);
        let mut queue = guest_q.create_queue();

        guest_q.dtable[0].set(
            HEADER_ADDR,
            size_of::<ControlHeader>() as u32,
            VRING_DESC_F_NEXT.try_into().unwrap(),
            1,
        );
        guest_q.dtable[1].set(
            DATA_ADDR,
            data_len,
            data_flags | u16::try_from(VRING_DESC_F_NEXT).unwrap(),
            2,
        );
        guest_q.dtable[2].set(STATUS_ADDR, status_len, status_flags, 0);
        guest_q.avail.ring[0].set(0);
        guest_q.avail.idx.set(1);

        mem.write_slice(ctrl_hdr.as_bytes(), GuestAddress(HEADER_ADDR))
            .unwrap();
        mem.write_slice(data.as_bytes(), GuestAddress(DATA_ADDR))
            .unwrap();
        mem.write_slice(0xff_u8.as_bytes(), GuestAddress(STATUS_ADDR))
            .unwrap();

        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            1,
            Arc::new(AtomicU16::new(1)),
            acked_features,
        );
        let result = ctrl_q.process(&mem, &mut queue, None);

        (
            result,
            mem.read_obj::<u8>(GuestAddress(STATUS_ADDR)).unwrap(),
        )
    }

    fn run_mq_chain(
        data_len: u32,
        data_flags: u16,
        status_len: u32,
        status_flags: u16,
    ) -> (Result<()>, u8) {
        run_ctrl_chain(
            ControlHeader {
                class: VIRTIO_NET_CTRL_MQ as u8,
                cmd: VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET as u8,
            },
            1u16,
            0,
            data_len,
            data_flags,
            status_len,
            status_flags,
        )
    }

    #[test]
    fn test_process_guest_offloads_feature_validation() {
        let ctrl_offloads = 1 << VIRTIO_NET_F_CTRL_GUEST_OFFLOADS;
        let guest_csum = 1 << VIRTIO_NET_F_GUEST_CSUM;
        let guest_tso4 = 1 << VIRTIO_NET_F_GUEST_TSO4;
        let mac = 1 << VIRTIO_NET_F_MAC;
        let acked_features = ctrl_offloads | guest_csum | mac;
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();

        for (acked, features, expected_status) in [
            (guest_csum, 0, VIRTIO_NET_ERR),
            (guest_csum, guest_csum, VIRTIO_NET_ERR),
            (acked_features, mac, VIRTIO_NET_ERR),
            (acked_features, guest_tso4, VIRTIO_NET_ERR),
            (acked_features, guest_csum, VIRTIO_NET_OK),
            (acked_features, guest_csum | mac, VIRTIO_NET_ERR),
            (acked_features, guest_csum | guest_tso4, VIRTIO_NET_ERR),
        ] {
            let (result, status) = run_ctrl_chain(
                ControlHeader {
                    class: VIRTIO_NET_CTRL_GUEST_OFFLOADS as u8,
                    cmd: VIRTIO_NET_CTRL_GUEST_OFFLOADS_SET as u8,
                },
                features,
                acked,
                size_of::<u64>() as u32,
                0,
                1,
                write,
            );
            result.unwrap();
            assert_eq!(status, expected_status as u8);
        }
    }

    #[test]
    fn test_process_rejects_status_descriptor_the_device_cannot_write() {
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();
        for (status_len, status_flags) in [(1, 0), (0, write)] {
            let (result, status) =
                run_mq_chain(size_of::<u16>() as u32, 0, status_len, status_flags);
            result.unwrap();
            assert_eq!(status, 0xff);
        }
    }

    #[test]
    fn test_process_rejects_data_descriptor_shorter_than_the_payload() {
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();
        let (result, status) = run_mq_chain(1, 0, 1, write);
        result.unwrap();
        assert_eq!(status, VIRTIO_NET_ERR as u8);

        let (result, status) = run_mq_chain(size_of::<u16>() as u32, write, 1, write);
        result.unwrap();
        assert_eq!(status, 0xff);
    }

    #[test]
    fn test_process_arbitrary_layouts_and_malformed_chain_recovery() {
        const MEM_SIZE: usize = 0x20_0000;
        const QSIZE: u16 = 8;
        const QUEUE_ADDR: u64 = 0x0018_0000;
        const BUF_ADDR: u64 = 0x0019_0000;
        const STATUS_ADDR: u64 = 0x0019_1000;
        let next = u16::try_from(VRING_DESC_F_NEXT).unwrap();
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();

        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), MEM_SIZE)]).unwrap();
        let guest_q = GuestQ::new(GuestAddress(QUEUE_ADDR), &mem, QSIZE);
        let mut queue = guest_q.create_queue();

        // Packed layout: ControlHeader + u16 queue_pairs in one readable descriptor.
        let mut packed = [0u8; 4];
        packed[0..2].copy_from_slice(
            ControlHeader {
                class: VIRTIO_NET_CTRL_MQ as u8,
                cmd: VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET as u8,
            }
            .as_bytes(),
        );
        packed[2..4].copy_from_slice(&2u16.to_le_bytes());
        mem.write_slice(&packed, GuestAddress(BUF_ADDR)).unwrap();
        mem.write_slice(&[0xff], GuestAddress(STATUS_ADDR)).unwrap();

        guest_q.dtable[0].set(BUF_ADDR, 4, next, 1);
        guest_q.dtable[1].set(STATUS_ADDR, 1, write, 0);
        guest_q.avail.ring[0].set(0);
        guest_q.avail.idx.set(1);

        let announce_pending = Arc::new(AtomicBool::new(true));
        let curr_queue_pairs = Arc::new(AtomicU16::new(1));
        let mut ctrl_q = CtrlQueue::new(
            Vec::new(),
            Arc::clone(&announce_pending),
            4,
            Arc::clone(&curr_queue_pairs),
            1 << VIRTIO_NET_F_MQ,
        );

        ctrl_q.process(&mem, &mut queue, None).unwrap();
        assert_eq!(
            mem.read_obj::<u8>(GuestAddress(STATUS_ADDR)).unwrap(),
            VIRTIO_NET_OK as u8
        );
        assert_eq!(curr_queue_pairs.load(Ordering::Acquire), 2);

        // Split layout: 1 byte per descriptor across header and payload, with a
        // zero length writable descriptor before the status byte.
        packed[2..4].copy_from_slice(&3u16.to_le_bytes());
        mem.write_slice(&packed, GuestAddress(BUF_ADDR)).unwrap();
        mem.write_slice(&[0xff], GuestAddress(STATUS_ADDR)).unwrap();
        for i in 0..4u16 {
            guest_q.dtable[i as usize].set(BUF_ADDR + u64::from(i), 1, next, i + 1);
        }
        guest_q.dtable[4].set(STATUS_ADDR, 0, next | write, 5);
        guest_q.dtable[5].set(STATUS_ADDR, 1, write, 0);
        guest_q.avail.ring[1].set(0);
        guest_q.avail.idx.set(2);

        ctrl_q.process(&mem, &mut queue, None).unwrap();
        assert_eq!(
            mem.read_obj::<u8>(GuestAddress(STATUS_ADDR)).unwrap(),
            VIRTIO_NET_OK as u8
        );
        assert_eq!(curr_queue_pairs.load(Ordering::Acquire), 3);

        // Readable after writable must fail with VIRTIO_NET_ERR without killing
        // subsequent valid chains in the same queue.
        let announce = ControlHeader {
            class: VIRTIO_NET_CTRL_ANNOUNCE as u8,
            cmd: VIRTIO_NET_CTRL_ANNOUNCE_ACK as u8,
        };
        mem.write_slice(announce.as_bytes(), GuestAddress(BUF_ADDR))
            .unwrap();
        mem.write_slice(&[0xff, 0xff], GuestAddress(STATUS_ADDR))
            .unwrap();
        guest_q.dtable[0].set(BUF_ADDR, 1, next, 1);
        guest_q.dtable[1].set(STATUS_ADDR, 1, next | write, 2);
        guest_q.dtable[2].set(BUF_ADDR + 1, 1, 0, 0);
        guest_q.dtable[3].set(BUF_ADDR, 2, next, 4);
        guest_q.dtable[4].set(STATUS_ADDR + 1, 1, write, 0);
        guest_q.avail.ring[2].set(0);
        guest_q.avail.ring[3].set(3);
        guest_q.avail.idx.set(4);

        ctrl_q.process(&mem, &mut queue, None).unwrap();
        assert_eq!(
            mem.read_obj::<u8>(GuestAddress(STATUS_ADDR)).unwrap(),
            VIRTIO_NET_ERR as u8
        );
        assert_eq!(
            mem.read_obj::<u8>(GuestAddress(STATUS_ADDR + 1)).unwrap(),
            VIRTIO_NET_OK as u8
        );
        assert!(!announce_pending.load(Ordering::Acquire));
    }
}
