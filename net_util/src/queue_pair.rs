// Copyright (c) 2020 Intel Corporation. All rights reserved.
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::mem::offset_of;
use std::num::Wrapping;
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::{io, ptr};

use log::{debug, error, info};
use rate_limiter::{RateLimiter, TokenType};
use smallvec::SmallVec;
use thiserror::Error;
use virtio_bindings::virtio_net::{
    VIRTIO_NET_F_CSUM, VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_GUEST_TSO6, VIRTIO_NET_F_GUEST_UFO,
    VIRTIO_NET_F_HOST_ECN, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_HOST_TSO6, VIRTIO_NET_F_HOST_UFO,
    VIRTIO_NET_F_HOST_USO, VIRTIO_NET_F_MRG_RXBUF, VIRTIO_NET_HDR_F_NEEDS_CSUM,
    VIRTIO_NET_HDR_GSO_ECN, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP, VIRTIO_NET_HDR_GSO_UDP_L4, virtio_net_hdr_v1,
};
use virtio_queue::{DescriptorChain, Queue, QueueOwnedT, QueueT};
use vm_memory::bitmap::{BitmapSlice, MS};
use vm_memory::{GuestMemoryBackend, VolatileSlice};
use vm_virtio::checked_descriptor::{CheckedDescriptorError, DescriptorChainExt, QueueExt};
use vm_virtio::{AccessPlatform, AccessType, clone_queue};

use super::{Tap, register_listener, unregister_listener, vnet_hdr_len};

/// Linux sets MAX_SKB_FRAGS + 2 descriptors per RX chain when guest offloads
/// are on and mergeable RX buffers are off [0, 1, 2], and at most
/// MAX_SKB_FRAGS + 2 per TX chain [3]. With mergeable RX buffers, 17 x 4 KiB
/// buffers cover a maximum GSO frame and also fit inline.
///
/// [0]: https://elixir.bootlin.com/linux/v7.2/source/include/linux/skbuff.h#L354
/// [1]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L6695
/// [2]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L2647
/// [3]: https://elixir.bootlin.com/linux/v7.2/source/drivers/net/virtio_net.c#L3316
const CHAIN_INLINE_DESCS: usize = 19;

/// Maximum buffer capacity collated per readv() when VIRTIO_NET_F_MRG_RXBUF
/// is negotiated with guest GSO, matching QEMU's NET_BUFSIZE.
const MAX_RX_PACKET_LEN: usize = 65536 + 4096;

/// Ethernet header (14 bytes) plus up to two VLAN tags (8 bytes).
const ETH_AND_VLAN_HDR_LEN: usize = 14 + 8;
const DEFAULT_MTU: usize = 1500;

/// Maximum guest iovecs collated per readv(), reserving one slot below
/// UIO_MAXIOV for the trailing truncation sentinel.
const MAX_RX_IOVECS: usize = libc::UIO_MAXIOV as usize - 1;

type Iovecs = SmallVec<[libc::iovec; CHAIN_INLINE_DESCS + 1]>;

fn mark_slices_dirty<B: BitmapSlice>(slices: &[VolatileSlice<'_, B>], mut remaining: usize) {
    for slice in slices {
        let len = slice.len();
        if len == 0 {
            continue;
        }
        if remaining == 0 {
            break;
        }
        let n = remaining.min(len);
        slice.bitmap().mark_dirty(0, n);
        remaining -= n;
    }
}

fn write_slices<B: BitmapSlice>(
    slices: &[VolatileSlice<'_, B>],
    mut offset: usize,
    mut data: &[u8],
) -> Result<(), vm_memory::GuestMemoryError> {
    for slice in slices {
        let range_len = slice.len();
        if offset >= range_len {
            offset -= range_len;
            continue;
        }
        let n = data.len().min(range_len - offset);
        slice.subslice(offset, n)?.copy_from(&data[..n]);
        data = &data[n..];
        if data.is_empty() {
            break;
        }
        offset = 0;
    }

    Ok(())
}

#[derive(Clone)]
pub struct TxVirtio {
    pub counter_bytes: Wrapping<u64>,
    pub counter_frames: Wrapping<u64>,
    acked_features: u64,
}

impl TxVirtio {
    /// Create a TX queue that only accepts the offloads in `acked_features`.
    pub fn new(acked_features: u64) -> Self {
        TxVirtio {
            counter_bytes: Wrapping(0),
            counter_frames: Wrapping(0),
            acked_features,
        }
    }

    pub fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
    }

    fn tx_is_header_valid(
        header: &[u8; size_of::<virtio_net_hdr_v1>()],
        header_len: usize,
        acked_features: u64,
    ) -> bool {
        let acked = |feature: u32| acked_features & (1 << feature) != 0;
        let flags = u32::from(header[0]);
        let gso_type = u32::from(header[1]);

        // The tap does not know which offloads were negotiated and accepts
        // any segmentation type, so only allow the negotiated ones.
        let gso_acked = match gso_type & !VIRTIO_NET_HDR_GSO_ECN {
            VIRTIO_NET_HDR_GSO_NONE => true,
            VIRTIO_NET_HDR_GSO_TCPV4 => acked(VIRTIO_NET_F_HOST_TSO4),
            VIRTIO_NET_HDR_GSO_TCPV6 => acked(VIRTIO_NET_F_HOST_TSO6),
            VIRTIO_NET_HDR_GSO_UDP => acked(VIRTIO_NET_F_HOST_UFO),
            VIRTIO_NET_HDR_GSO_UDP_L4 => acked(VIRTIO_NET_F_HOST_USO),
            _ => false,
        };
        let ecn_acked = gso_type & VIRTIO_NET_HDR_GSO_ECN == 0 || acked(VIRTIO_NET_F_HOST_ECN);

        // Segmentation offloads also require checksum offload support.
        header_len == header.len()
            && gso_acked
            && ecn_acked
            && (acked(VIRTIO_NET_F_CSUM)
                || (flags & VIRTIO_NET_HDR_F_NEEDS_CSUM == 0
                    && gso_type == VIRTIO_NET_HDR_GSO_NONE))
    }

    pub fn process_desc_chain<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        tap: &Tap,
        queue: &mut Queue,
        rate_limiter: &mut Option<RateLimiter>,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<bool, NetQueuePairError> {
        let mut retry_write = false;
        let mut rate_limit_reached = false;
        queue
            .disable_notification(mem)
            .map_err(NetQueuePairError::QueueDisableNotification)?;

        loop {
            let mut iter = queue
                .iter(mem)
                .map_err(NetQueuePairError::QueueIteratorFailed)?;
            let Some(mut desc_chain) = iter.next() else {
                if queue
                    .enable_notification(mem)
                    .map_err(NetQueuePairError::QueueEnableNotification)?
                {
                    queue
                        .disable_notification(mem)
                        .map_err(NetQueuePairError::QueueDisableNotification)?;
                    continue;
                }
                break;
            };
            if rate_limit_reached {
                queue.go_to_previous_position();
                break;
            }

            let mut header = [0u8; size_of::<virtio_net_hdr_v1>()];
            let mut header_len = 0;
            // Parse the descriptor chain into iovecs. On error, the offending
            // head descriptor is still added to the used ring with len 0
            // below, so the guest does not see a descriptor leak.
            let parse_result: Result<Iovecs, NetQueuePairError> = (|| {
                let mut iovecs = Iovecs::new();
                // Reserve slot 0 for the validated private copy of the header.
                iovecs.push(libc::iovec {
                    iov_base: ptr::null_mut(),
                    iov_len: 0,
                });
                for desc in desc_chain.checked_iter(access_platform, AccessType::Read) {
                    let desc = desc.map_err(NetQueuePairError::InvalidDescriptor)?;
                    let len = desc.len() as usize;
                    let slice = mem
                        .get_slice(desc.addr(), len)
                        .map_err(NetQueuePairError::GuestMemory)?;
                    assert!(slice.len() >= len);
                    let mut offset = 0;
                    // Copy the header out of the guest ranges because the guest
                    // can modify its buffers between validation and the TAP write.
                    if header_len < header.len() {
                        let copied = slice.copy_to(&mut header[header_len..]);
                        header_len += copied;
                        offset = copied;
                    }
                    if offset < len {
                        let remaining = slice
                            .subslice(offset, len - offset)
                            .map_err(vm_memory::GuestMemoryError::from)
                            .map_err(NetQueuePairError::GuestMemory)?;
                        iovecs.push(libc::iovec {
                            iov_base: remaining.ptr_guard_mut().as_ptr().cast(),
                            iov_len: len - offset,
                        });
                    }
                }
                Ok(iovecs)
            })();

            let mut iovecs = match parse_result {
                Ok(iovecs) => iovecs,
                Err(e) => {
                    // Surface the bad descriptor to the guest with len 0 so the
                    // used ring stays consistent before bailing.
                    queue
                        .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                        .map_err(NetQueuePairError::QueueAddUsed)?;
                    let _ = queue.enable_notification(mem);
                    return Err(e);
                }
            };

            if Self::tx_is_header_valid(&header, header_len, self.acked_features) {
                iovecs[0] = libc::iovec {
                    iov_base: header.as_mut_ptr().cast(),
                    iov_len: header.len(),
                };
            } else {
                // Do not send invalid guest packets to TAP.
                debug!("Dropping TX packets due to invalid header");
                iovecs.clear();
            }

            let bytes_sent = if iovecs.is_empty() {
                0
            } else {
                // SAFETY: The iovecs refer to checked guest memory ranges and
                // the private header. All remain valid for the duration of the write.
                let result = unsafe {
                    libc::writev(
                        tap.as_raw_fd() as libc::c_int,
                        iovecs.as_ptr(),
                        iovecs.len() as libc::c_int,
                    )
                };

                if result < 0 {
                    let e = io::Error::last_os_error();

                    /* EAGAIN */
                    if e.kind() == io::ErrorKind::WouldBlock {
                        queue.go_to_previous_position();
                        retry_write = true;
                        break;
                    }

                    // Like QEMU, drop the frame on any other error
                    error!("net: tx: dropping frame, failed writing to tap: {e}");
                    0
                } else if (result as usize) < vnet_hdr_len() {
                    error!("net: tx: short tap write ({result} < {})", vnet_hdr_len());
                    0
                } else {
                    self.counter_bytes += Wrapping(result as u64 - vnet_hdr_len() as u64);
                    self.counter_frames += Wrapping(1);

                    result as u64
                }
            };

            // For the sake of simplicity (similar to the RX rate limiting), we always
            // let the 'last' descriptor chain go-through even if it was over the rate
            // limit, and simply stop processing oncoming `avail_desc` if any.
            if let Some(rate_limiter) = rate_limiter {
                rate_limit_reached = !rate_limiter.consume(1, TokenType::Ops)
                    || !rate_limiter.consume(bytes_sent, TokenType::Bytes);
            }

            // TX descriptors are device-readable only; the device wrote
            // nothing back to guest memory, so per the virtio spec the used
            // length is 0.
            queue
                .add_used(desc_chain.memory(), desc_chain.head_index(), 0)
                .map_err(NetQueuePairError::QueueAddUsed)?;
        }

        Ok(retry_write)
    }
}

struct RxChain {
    head_index: u16,
    len: usize,
    slice_count: usize,
}

/// Collated RX descriptor chains staged ahead of `readv()`.
///
/// Advances a local `cursor` clone of the virtqueue while leaving the caller's
/// `Queue::next_avail()` at the last committed chain, so unused chains stay
/// ready for the next frame without rolling back.
struct RxBuffers<'a, M: GuestMemoryBackend> {
    cursor: Queue,
    chains: SmallVec<[RxChain; CHAIN_INLINE_DESCS]>,
    slices: SmallVec<[VolatileSlice<'a, MS<'a, M>>; CHAIN_INLINE_DESCS]>,
    iovecs: Iovecs,
    total_len: usize,
    /// True when available buffers ran out below half the descriptor table, so
    /// waiting for a guest refill cannot deadlock on full multi-descriptor
    /// rings or on drivers that refill once more than half the queue is free.
    can_wait_for_refill: bool,
}

enum CollateRxError {
    Queue(NetQueuePairError),
    BadChain(u16, NetQueuePairError),
}

enum TapRead {
    WouldBlock,
    DropZero,
    Oversized,
    Frame(usize),
}

/// Reads one frame from `tap` into `iovecs`. Appends a 1 byte stack sentinel
/// so truncation spills into the sentinel and returns `TapRead::Oversized`
/// despite Linux TAP clamping `readv()`.
fn read_tap(tap: &Tap, iovecs: &mut Iovecs, capacity: usize) -> Result<TapRead, NetQueuePairError> {
    let mut overflow = [0u8; 1];
    iovecs.push(libc::iovec {
        iov_base: overflow.as_mut_ptr().cast(),
        iov_len: overflow.len(),
    });
    // SAFETY: `iovecs` refer to checked guest memory ranges within the active
    // borrow plus the stack local sentinel above.
    let result = unsafe {
        libc::readv(
            tap.as_raw_fd() as libc::c_int,
            iovecs.as_ptr(),
            iovecs.len() as libc::c_int,
        )
    };
    iovecs.pop();
    if result < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            Ok(TapRead::WouldBlock)
        } else if e.raw_os_error() == Some(libc::EINVAL) {
            error!("net: rx: dropping undersized buffer: {e}");
            Ok(TapRead::DropZero)
        } else {
            error!("net: rx: failed reading from tap: {e}");
            Err(NetQueuePairError::ReadTap(e))
        }
    } else {
        let n = result as usize;
        if n < vnet_hdr_len() {
            error!(
                "net: rx: buffer too short for virtio_net_hdr ({n} < {})",
                vnet_hdr_len()
            );
            Ok(TapRead::DropZero)
        } else if n > capacity {
            Ok(TapRead::Oversized)
        } else {
            Ok(TapRead::Frame(n))
        }
    }
}

fn parse_rx_chain<'a, M: GuestMemoryBackend>(
    desc_chain: &mut DescriptorChain<&'a M>,
    mem: &'a M,
    access_platform: Option<&dyn AccessPlatform>,
    slices: &mut SmallVec<[VolatileSlice<'a, MS<'a, M>>; CHAIN_INLINE_DESCS]>,
    iovecs: &mut Iovecs,
) -> Result<usize, NetQueuePairError> {
    let slice_start = slices.len();
    let mut chain_len = 0usize;
    for desc in desc_chain.checked_iter(access_platform, AccessType::Write) {
        let desc = match desc {
            Ok(desc) => desc,
            Err(e) => {
                slices.truncate(slice_start);
                iovecs.truncate(slice_start);
                return Err(NetQueuePairError::InvalidDescriptor(e));
            }
        };
        if iovecs.len() >= MAX_RX_IOVECS {
            slices.truncate(slice_start);
            iovecs.truncate(slice_start);
            return Err(NetQueuePairError::DescriptorChainTooLong);
        }
        let len = desc.len() as usize;
        let slice = match mem.get_slice(desc.addr(), len) {
            Ok(slice) => slice,
            Err(e) => {
                slices.truncate(slice_start);
                iovecs.truncate(slice_start);
                return Err(NetQueuePairError::GuestMemory(e));
            }
        };
        assert!(slice.len() >= len);
        iovecs.push(libc::iovec {
            iov_base: slice.ptr_guard_mut().as_ptr().cast(),
            iov_len: len,
        });
        slices.push(slice);
        chain_len = chain_len.saturating_add(len);
    }
    if slices.len() == slice_start {
        return Err(NetQueuePairError::DescriptorChainTooShort);
    }
    if chain_len < vnet_hdr_len() {
        slices.truncate(slice_start);
        iovecs.truncate(slice_start);
        return Err(NetQueuePairError::DescriptorInvalidHeader);
    }
    Ok(chain_len)
}

impl<'a, M: GuestMemoryBackend> RxBuffers<'a, M> {
    fn new(queue: &Queue) -> Self {
        RxBuffers {
            cursor: clone_queue(queue),
            chains: SmallVec::new(),
            slices: SmallVec::new(),
            iovecs: Iovecs::new(),
            total_len: 0,
            can_wait_for_refill: false,
        }
    }

    fn collate(
        &mut self,
        mem: &'a M,
        access_platform: Option<&dyn AccessPlatform>,
        max_packet_len: Option<usize>,
    ) -> Result<bool, CollateRxError> {
        let target_len = max_packet_len.unwrap_or(1);
        self.can_wait_for_refill = false;
        if self.total_len >= target_len {
            return Ok(true);
        }

        let queue_size = self.cursor.size();
        if !self.chains.is_empty() {
            let committed_next_avail = self
                .cursor
                .next_avail()
                .wrapping_sub(self.chains.len() as u16);
            let avail_idx = self
                .cursor
                .avail_idx(mem, Ordering::Acquire)
                .map_err(|e| CollateRxError::Queue(NetQueuePairError::QueueIteratorFailed(e)))?;
            if avail_idx.0.wrapping_sub(committed_next_avail) > queue_size {
                return Err(CollateRxError::Queue(
                    NetQueuePairError::QueueIteratorFailed(
                        virtio_queue::Error::InvalidAvailRingIndex,
                    ),
                ));
            }
        }

        let mut iter = self
            .cursor
            .iter(mem)
            .map_err(|e| CollateRxError::Queue(NetQueuePairError::QueueIteratorFailed(e)))?;

        if self.chains.is_empty() {
            let Some(mut first_chain) = iter.next() else {
                return Ok(false);
            };
            let head_index = first_chain.head_index();
            let len = parse_rx_chain(
                &mut first_chain,
                mem,
                access_platform,
                &mut self.slices,
                &mut self.iovecs,
            )
            .map_err(|e| CollateRxError::BadChain(head_index, e))?;
            self.chains.push(RxChain {
                head_index,
                len,
                slice_count: self.slices.len(),
            });
            self.total_len = len;
        }

        while self.total_len < target_len && self.iovecs.len() < MAX_RX_IOVECS {
            let Some(mut desc_chain) = iter.next() else {
                self.can_wait_for_refill = self.slices.len() < usize::from(queue_size) / 2;
                break;
            };
            if self.chains.len() >= usize::from(queue_size) {
                return Err(CollateRxError::Queue(
                    NetQueuePairError::QueueIteratorFailed(
                        virtio_queue::Error::InvalidAvailRingIndex,
                    ),
                ));
            }
            let slice_start = self.slices.len();
            let Ok(len) = parse_rx_chain(
                &mut desc_chain,
                mem,
                access_platform,
                &mut self.slices,
                &mut self.iovecs,
            ) else {
                iter.go_to_previous_position();
                break;
            };
            self.chains.push(RxChain {
                head_index: desc_chain.head_index(),
                len,
                slice_count: self.slices.len() - slice_start,
            });
            self.total_len = self.total_len.saturating_add(len);
        }

        Ok(true)
    }

    fn consume(&mut self, used_chains: usize) {
        let drop_slices: usize = self.chains[..used_chains]
            .iter()
            .map(|c| c.slice_count)
            .sum();
        let drop_bytes: usize = self.chains[..used_chains].iter().map(|c| c.len).sum();
        self.chains.drain(..used_chains);
        self.slices.drain(..drop_slices);
        self.iovecs.drain(..drop_slices);
        self.total_len -= drop_bytes;
    }

    fn has_more(&self, mem: &M) -> Result<bool, NetQueuePairError> {
        if !self.chains.is_empty() {
            return Ok(true);
        }
        Ok(clone_queue(&self.cursor)
            .iter(mem)
            .map_err(NetQueuePairError::QueueIteratorFailed)?
            .next()
            .is_some())
    }
}

#[derive(Clone)]
pub struct RxVirtio {
    pub counter_bytes: Wrapping<u64>,
    pub counter_frames: Wrapping<u64>,
    acked_features: u64,
    mtu: Option<u16>,
    pending_frame: Vec<u8>,
}

impl RxVirtio {
    pub fn new(acked_features: u64, mtu: Option<u16>) -> Self {
        RxVirtio {
            counter_bytes: Wrapping(0),
            counter_frames: Wrapping(0),
            acked_features,
            mtu,
            pending_frame: Vec::new(),
        }
    }

    pub fn has_pending_frame(&self) -> bool {
        !self.pending_frame.is_empty()
    }

    pub fn clear_pending_frame(&mut self) {
        self.pending_frame.clear();
    }

    pub fn set_acked_features(&mut self, acked_features: u64) {
        self.acked_features = acked_features;
        self.pending_frame.clear();
    }

    fn read_tap_into_pending(
        &mut self,
        tap: &Tap,
        max_len: usize,
    ) -> Result<TapRead, NetQueuePairError> {
        self.pending_frame.resize(max_len, 0);
        let mut iov = Iovecs::new();
        iov.push(libc::iovec {
            iov_base: self.pending_frame.as_mut_ptr().cast(),
            iov_len: max_len,
        });
        let res = read_tap(tap, &mut iov, max_len);
        match res {
            Ok(TapRead::Frame(n)) => self.pending_frame.truncate(n),
            _ => self.pending_frame.clear(),
        }
        res
    }

    fn max_rx_packet_len(&self) -> Option<usize> {
        const GUEST_GSO_FEATURES: u64 = (1 << VIRTIO_NET_F_GUEST_TSO4)
            | (1 << VIRTIO_NET_F_GUEST_TSO6)
            | (1 << VIRTIO_NET_F_GUEST_UFO);

        if self.acked_features & (1 << VIRTIO_NET_F_MRG_RXBUF) == 0 {
            return None;
        }
        if self.acked_features & GUEST_GSO_FEATURES != 0 {
            Some(MAX_RX_PACKET_LEN)
        } else {
            let mtu = self.mtu.map_or(DEFAULT_MTU, usize::from);
            Some((vnet_hdr_len() + ETH_AND_VLAN_HDR_LEN + mtu).min(MAX_RX_PACKET_LEN))
        }
    }

    pub fn process_desc_chain<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        tap: &Tap,
        queue: &mut Queue,
        rate_limiter: &mut Option<RateLimiter>,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<bool, NetQueuePairError> {
        let mut exhausted_descs = true;
        let mut rate_limit_reached = false;
        let max_packet_len = self.max_rx_packet_len();
        let batch_budget = usize::from(queue.size() / 2).max(1);
        let mut used_in_call = 0usize;
        let mut buffers = RxBuffers::new(queue);
        queue
            .disable_notification(mem)
            .map_err(NetQueuePairError::QueueDisableNotification)?;

        loop {
            if rate_limit_reached || used_in_call >= batch_budget {
                if buffers.has_more(mem)?
                    || queue
                        .enable_notification(mem)
                        .map_err(NetQueuePairError::QueueEnableNotification)?
                {
                    exhausted_descs = false;
                }
                break;
            }

            // Collate available descriptor chains into `buffers` before reading
            // from TAP. On first chain error, publish that head descriptor with
            // len 0 so the guest does not see a descriptor leak.
            match buffers.collate(mem, access_platform, max_packet_len) {
                Ok(true) => {}
                Ok(false) => {
                    if queue
                        .enable_notification(mem)
                        .map_err(NetQueuePairError::QueueEnableNotification)?
                    {
                        queue
                            .disable_notification(mem)
                            .map_err(NetQueuePairError::QueueDisableNotification)?;
                        continue;
                    }
                    break;
                }
                Err(CollateRxError::Queue(e)) => return Err(e),
                Err(CollateRxError::BadChain(head_index, e)) => {
                    queue.set_next_avail(queue.next_avail().wrapping_add(1));
                    queue
                        .add_used_batch(mem, &[(head_index, 0)])
                        .map_err(NetQueuePairError::QueueAddUsed)?;
                    let _ = queue.enable_notification(mem);
                    return Err(e);
                }
            }

            let bytes_read = if let Some(max_len) = max_packet_len
                && (!self.pending_frame.is_empty()
                    || (buffers.total_len < max_len && buffers.can_wait_for_refill))
            {
                if self.pending_frame.is_empty() {
                    match self.read_tap_into_pending(tap, max_len)? {
                        TapRead::WouldBlock => {
                            exhausted_descs = false;
                            break;
                        }
                        TapRead::Oversized => {
                            error!(
                                "net: rx: dropping truncated frame (exceeds {max_len} byte buffer)"
                            );
                            exhausted_descs = false;
                            break;
                        }
                        TapRead::DropZero | TapRead::Frame(_) => {}
                    }
                }
                if self.pending_frame.len() > buffers.total_len {
                    if buffers.can_wait_for_refill {
                        if queue
                            .enable_notification_at(mem, buffers.cursor.next_avail())
                            .map_err(NetQueuePairError::QueueEnableNotification)?
                        {
                            queue
                                .disable_notification(mem)
                                .map_err(NetQueuePairError::QueueDisableNotification)?;
                            continue;
                        }
                        break;
                    }
                    error!(
                        "net: rx: dropping truncated frame (exceeds {} byte buffer)",
                        buffers.total_len
                    );
                    self.pending_frame.clear();
                    exhausted_descs = false;
                    break;
                }
                let len = self.pending_frame.len();
                if len > 0 {
                    write_slices(&buffers.slices, 0, &self.pending_frame)
                        .map_err(NetQueuePairError::GuestMemory)?;
                    self.pending_frame.clear();
                }
                len
            } else {
                match read_tap(tap, &mut buffers.iovecs, buffers.total_len)? {
                    TapRead::WouldBlock => {
                        exhausted_descs = false;
                        break;
                    }
                    TapRead::DropZero => 0,
                    TapRead::Oversized => {
                        mark_slices_dirty(&buffers.slices, buffers.total_len);
                        error!(
                            "net: rx: dropping truncated frame (exceeds {} byte buffer)",
                            buffers.total_len
                        );
                        exhausted_descs = false;
                        break;
                    }
                    TapRead::Frame(bytes_read) => {
                        // readv() bypasses dirty bitmap. Update the touched pages manually
                        mark_slices_dirty(&buffers.slices, bytes_read);
                        bytes_read
                    }
                }
            };

            let mut used_entries: SmallVec<[(u16, u32); CHAIN_INLINE_DESCS]> = SmallVec::new();
            let num_buffers = if bytes_read == 0 {
                used_entries.push((buffers.chains[0].head_index, 0));
                0u16
            } else {
                let mut remaining = bytes_read;
                for chain in &buffers.chains {
                    if remaining == 0 {
                        break;
                    }
                    let n = remaining.min(chain.len);
                    used_entries.push((chain.head_index, n as u32));
                    remaining -= n;
                }
                debug_assert_eq!(remaining, 0);
                used_entries.len() as u16
            };

            // num_buffers can straddle descriptors when the header is split.
            if let Err(e) = write_slices(
                &buffers.slices,
                offset_of!(virtio_net_hdr_v1, num_buffers),
                &num_buffers.to_le_bytes(),
            ) {
                queue.set_next_avail(queue.next_avail().wrapping_add(1));
                queue
                    .add_used_batch(mem, &[(buffers.chains[0].head_index, 0)])
                    .map_err(NetQueuePairError::QueueAddUsed)?;
                let _ = queue.enable_notification(mem);
                return Err(NetQueuePairError::GuestMemory(e));
            }

            let used_chains = used_entries.len();
            buffers.consume(used_chains);
            queue.set_next_avail(queue.next_avail().wrapping_add(used_chains as u16));

            if bytes_read != 0 {
                self.counter_bytes += Wrapping((bytes_read - vnet_hdr_len()) as u64);
                self.counter_frames += Wrapping(1);
            }

            // For the sake of simplicity (keeping the handling of RX_QUEUE_EVENT and
            // RX_TAP_EVENT totally asynchronous), we always let the 'last' descriptor
            // chain go-through even if it was over the rate limit, and simply stop
            // processing oncoming `avail_desc` if any.
            if let Some(rate_limiter) = rate_limiter {
                rate_limit_reached = !rate_limiter.consume(1, TokenType::Ops)
                    || !rate_limiter.consume(bytes_read as u64, TokenType::Bytes);
            }

            queue
                .add_used_batch(mem, &used_entries)
                .map_err(NetQueuePairError::QueueAddUsed)?;

            used_in_call += used_chains;
        }

        Ok(exhausted_descs)
    }
}

#[derive(Default, Clone)]
pub struct NetCounters {
    pub tx_bytes: Arc<AtomicU64>,
    pub tx_frames: Arc<AtomicU64>,
    pub rx_bytes: Arc<AtomicU64>,
    pub rx_frames: Arc<AtomicU64>,
}

#[derive(Error, Debug)]
pub enum NetQueuePairError {
    #[error("Error registering listener")]
    RegisterListener(#[source] io::Error),
    #[error("Error unregistering listener")]
    UnregisterListener(#[source] io::Error),
    #[error("Error reading from the TAP device")]
    ReadTap(#[source] io::Error),
    #[error("Error related to guest memory")]
    GuestMemory(#[source] vm_memory::GuestMemoryError),
    #[error("Returned an error while iterating through the queue")]
    QueueIteratorFailed(#[source] virtio_queue::Error),
    #[error("Descriptor chain is too short")]
    DescriptorChainTooShort,
    #[error("Descriptor chain exceeds maximum iovec limit")]
    DescriptorChainTooLong,
    #[error("Invalid descriptor")]
    InvalidDescriptor(#[source] CheckedDescriptorError),
    #[error("Failed to determine if queue needed notification")]
    QueueNeedsNotification(#[source] virtio_queue::Error),
    #[error("Failed to disable notification on the queue")]
    QueueDisableNotification(#[source] virtio_queue::Error),
    #[error("Failed to enable notification on the queue")]
    QueueEnableNotification(#[source] virtio_queue::Error),
    #[error("Failed to add used index to the queue")]
    QueueAddUsed(#[source] virtio_queue::Error),
    #[error("Descriptor with invalid virtio-net header")]
    DescriptorInvalidHeader,
}

pub struct NetQueuePair {
    pub tap: Tap,
    // With epoll each FD must be unique. So in order to filter the
    // events we need to get a second FD responding to the original
    // device so that we can send EPOLLOUT and EPOLLIN to separate
    // events.
    pub tap_for_write_epoll: Tap,
    pub rx: RxVirtio,
    pub tx: TxVirtio,
    pub epoll_fd: Option<RawFd>,
    pub rx_tap_listening: bool,
    pub tx_tap_listening: bool,
    pub counters: NetCounters,
    pub tap_rx_event_id: u16,
    pub tap_tx_event_id: u16,
    pub rx_desc_avail: bool,
    pub rx_rate_limiter: Option<RateLimiter>,
    pub tx_rate_limiter: Option<RateLimiter>,
    pub access_platform: Option<Arc<dyn AccessPlatform>>,
}

impl NetQueuePair {
    pub fn process_tx<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        queue: &mut Queue,
    ) -> Result<bool, NetQueuePairError> {
        let tx_tap_retry = self.tx.process_desc_chain(
            mem,
            &self.tap,
            queue,
            &mut self.tx_rate_limiter,
            self.access_platform.as_deref(),
        )?;

        // We got told to try again when writing to the tap. Wait for the TAP to be writable
        if tx_tap_retry && !self.tx_tap_listening {
            register_listener(
                self.epoll_fd.unwrap(),
                self.tap_for_write_epoll.as_raw_fd(),
                epoll::Events::EPOLLOUT,
                u64::from(self.tap_tx_event_id),
            )
            .map_err(NetQueuePairError::RegisterListener)?;
            self.tx_tap_listening = true;
            info!("Writing to TAP returned EAGAIN. Listening for TAP to become writable.");
        } else if !tx_tap_retry && self.tx_tap_listening {
            unregister_listener(
                self.epoll_fd.unwrap(),
                self.tap_for_write_epoll.as_raw_fd(),
                epoll::Events::EPOLLOUT,
                u64::from(self.tap_tx_event_id),
            )
            .map_err(NetQueuePairError::UnregisterListener)?;
            self.tx_tap_listening = false;
            info!("Writing to TAP succeeded. No longer listening for TAP to become writable.");
        }

        self.counters
            .tx_bytes
            .fetch_add(self.tx.counter_bytes.0, Ordering::AcqRel);
        self.counters
            .tx_frames
            .fetch_add(self.tx.counter_frames.0, Ordering::AcqRel);
        self.tx.counter_bytes = Wrapping(0);
        self.tx.counter_frames = Wrapping(0);

        queue
            .needs_notification(mem)
            .map_err(NetQueuePairError::QueueNeedsNotification)
    }

    pub fn process_rx<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        queue: &mut Queue,
    ) -> Result<bool, NetQueuePairError> {
        let old_used = queue.next_used();
        self.rx_desc_avail = !self.rx.process_desc_chain(
            mem,
            &self.tap,
            queue,
            &mut self.rx_rate_limiter,
            self.access_platform.as_deref(),
        )?;
        let rate_limit_reached = self
            .rx_rate_limiter
            .as_ref()
            .is_some_and(|r| r.is_blocked());

        // Stop listening on the `RX_TAP_EVENT` when:
        // 1) there is no available describes, or
        // 2) the RX rate limit is reached.
        if self.rx_tap_listening && (!self.rx_desc_avail || rate_limit_reached) {
            unregister_listener(
                self.epoll_fd.unwrap(),
                self.tap.as_raw_fd(),
                epoll::Events::EPOLLIN,
                u64::from(self.tap_rx_event_id),
            )
            .map_err(NetQueuePairError::UnregisterListener)?;
            self.rx_tap_listening = false;
        }

        self.counters
            .rx_bytes
            .fetch_add(self.rx.counter_bytes.0, Ordering::AcqRel);
        self.counters
            .rx_frames
            .fetch_add(self.rx.counter_frames.0, Ordering::AcqRel);
        self.rx.counter_bytes = Wrapping(0);
        self.rx.counter_frames = Wrapping(0);

        queue
            .needs_notification_since(mem, old_used)
            .map_err(NetQueuePairError::QueueNeedsNotification)
    }
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::fs::File;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;

    use virtio_bindings::virtio_net::VIRTIO_NET_HDR_F_DATA_VALID;
    use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use virtio_queue::desc::RawDescriptor;
    use virtio_queue::desc::split::Descriptor;
    use virtio_queue::mock::MockSplitQueue;
    use vm_allocator::page_size::get_page_size;
    use vm_memory::bitmap::{AtomicBitmap, Bitmap};
    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap, GuestMemoryRegion};

    use super::*;

    const CSUM: u64 = 1 << VIRTIO_NET_F_CSUM;
    const TEST_MEM_SIZE: usize = 0x10_0000;

    fn test_mem(size: usize) -> GuestMemoryMmap<AtomicBitmap> {
        GuestMemoryMmap::<AtomicBitmap>::from_ranges(&[(GuestAddress(0), size)]).unwrap()
    }

    fn test_tap() -> (Tap, UnixDatagram) {
        let (peer, tap_end) = UnixDatagram::pair().unwrap();
        tap_end.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        (
            Tap::new_for_fuzzing(File::from(OwnedFd::from(tap_end)), "test"),
            peer,
        )
    }

    fn setup_chain_queue(mem: &GuestMemoryMmap<AtomicBitmap>, descs: &[(u64, u32, u16)]) -> Queue {
        let vq = MockSplitQueue::new(mem, 16);
        let last = descs.len() - 1;
        let next = VRING_DESC_F_NEXT as u16;
        let raw: Vec<_> = descs
            .iter()
            .enumerate()
            .map(|(i, &(addr, len, flags))| {
                let (flags, next_idx) = if i < last {
                    (flags | next, (i + 1) as u16)
                } else {
                    (flags, 0)
                };
                RawDescriptor::from(Descriptor::new(addr, len, flags, next_idx))
            })
            .collect();
        vq.add_desc_chains(&raw, 0).unwrap();
        vq.create_queue().unwrap()
    }

    #[test]
    fn tx_header_must_be_complete() {
        let header = [0; size_of::<virtio_net_hdr_v1>()];
        let len = header.len();
        assert!(!TxVirtio::tx_is_header_valid(&header, len - 1, CSUM));
        assert!(!TxVirtio::tx_is_header_valid(&header, len - 1, 0));
        assert!(TxVirtio::tx_is_header_valid(&header, len, 0));
    }

    #[test]
    fn tx_header_respects_checksum_offload() {
        let mut header = [0; size_of::<virtio_net_hdr_v1>()];
        let len = header.len();
        header[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM as u8;
        assert!(!TxVirtio::tx_is_header_valid(&header, len, 0));
        assert!(TxVirtio::tx_is_header_valid(&header, len, CSUM));

        header[0] = VIRTIO_NET_HDR_F_DATA_VALID as u8;
        assert!(TxVirtio::tx_is_header_valid(&header, len, 0));

        header[1] = VIRTIO_NET_HDR_GSO_TCPV4 as u8;
        let tso4 = 1 << VIRTIO_NET_F_HOST_TSO4;
        assert!(!TxVirtio::tx_is_header_valid(&header, len, tso4));
        assert!(TxVirtio::tx_is_header_valid(&header, len, CSUM | tso4));
    }

    #[test]
    fn tx_header_respects_segmentation_offload() {
        let mut header = [0; size_of::<virtio_net_hdr_v1>()];
        let len = header.len();
        header[0] = VIRTIO_NET_HDR_F_NEEDS_CSUM as u8;

        for (gso_type, feature) in [
            (VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_F_HOST_TSO4),
            (VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_F_HOST_TSO6),
            (VIRTIO_NET_HDR_GSO_UDP, VIRTIO_NET_F_HOST_UFO),
            (VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_F_HOST_USO),
        ] {
            header[1] = gso_type as u8;
            assert!(!TxVirtio::tx_is_header_valid(&header, len, CSUM));
            assert!(TxVirtio::tx_is_header_valid(
                &header,
                len,
                CSUM | (1 << feature)
            ));
        }

        header[1] = (VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_ECN) as u8;
        let tso4 = CSUM | (1 << VIRTIO_NET_F_HOST_TSO4);
        assert!(!TxVirtio::tx_is_header_valid(&header, len, tso4));
        assert!(TxVirtio::tx_is_header_valid(
            &header,
            len,
            tso4 | (1 << VIRTIO_NET_F_HOST_ECN)
        ));
    }

    #[test]
    fn tx_drops_frame_the_tap_refuses() {
        const HDR0: u64 = 0x10000;
        const DATA0: u64 = 0x20000;
        const HDR1: u64 = 0x30000;
        const DATA1: u64 = 0x40000;
        const SMALL_FRAME: usize = 64;

        let mem = test_mem(TEST_MEM_SIZE);
        // Two TX chains: a frame larger than the socket send buffer, then a
        // small one
        let vq = MockSplitQueue::new(&mem, 16);
        vq.add_desc_chains(
            &[
                RawDescriptor::from(Descriptor::new(
                    HDR0,
                    vnet_hdr_len() as u32,
                    VRING_DESC_F_NEXT as u16,
                    1,
                )),
                RawDescriptor::from(Descriptor::new(DATA0, 0x8000, 0, 0)),
                RawDescriptor::from(Descriptor::new(
                    HDR1,
                    vnet_hdr_len() as u32,
                    VRING_DESC_F_NEXT as u16,
                    3,
                )),
                RawDescriptor::from(Descriptor::new(DATA1, SMALL_FRAME as u32, 0, 0)),
            ],
            0,
        )
        .unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();
        let (tap_end, peer) = UnixDatagram::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        let sndbuf: libc::c_int = 4096;
        // SAFETY: valid socket fd and a pointer to a c_int of the given size
        let ret = unsafe {
            libc::setsockopt(
                tap_end.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const sndbuf).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(ret, 0);
        let tap = Tap::new_for_fuzzing(File::from(OwnedFd::from(tap_end)), "test");

        // writev() of the first frame fails with EMSGSIZE, like a tap fails
        // with ENOBUFS for a frame it cannot allocate. The device must drop
        // that frame and still send the next one.
        TxVirtio::new(0)
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .expect("an undeliverable frame should be dropped");

        assert_eq!(u16::from_le(vq.used().idx().load()), 2);
        for (i, head) in [(0, 0), (1, 2)] {
            let used = vq.used().ring().ref_at(i).unwrap().load();
            assert_eq!((used.id(), used.len()), (head, 0));
        }
        let mut buf = [0u8; 0x10000];
        assert_eq!(peer.recv(&mut buf).unwrap(), vnet_hdr_len() + SMALL_FRAME);
        assert_eq!(
            peer.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn rx_marks_all_written_pages_dirty() {
        const SPILL: usize = 1904;
        const FILL: u8 = 0xab;

        let page_size = get_page_size();
        let buf0 = 16 * page_size;
        let buf1 = 32 * page_size;
        let mem = test_mem(256 * page_size as usize);
        let write = VRING_DESC_F_WRITE as u16;
        // One RX chain: one page at buf0, two pages at buf1
        let mut queue = setup_chain_queue(
            &mem,
            &[
                (buf0, page_size as u32, write),
                (buf1, 2 * page_size as u32, write),
            ],
        );
        // A frame that spills from the first buffer into the second one
        let (tap, peer) = test_tap();
        peer.send(&vec![FILL; page_size as usize + SPILL]).unwrap();

        // readv() writes into guest memory through raw pointers, which the
        // vm-memory dirty bitmap cannot see. The device must mark those bytes
        // itself, or a live migration never resends them.
        RxVirtio::new(0, None)
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();

        // readv() fills buf0 and spills the remaining SPILL bytes into buf1
        assert_eq!(mem.read_obj::<u8>(GuestAddress(buf1 + 100)).unwrap(), FILL);
        let bitmap = mem.find_region(GuestAddress(0)).unwrap().bitmap();
        assert!(bitmap.dirty_at(buf0 as usize));
        assert!(bitmap.dirty_at(buf1 as usize));
        // Only SPILL bytes, less than a page, were written to the second buffer
        assert!(!bitmap.dirty_at((buf1 + page_size) as usize));
    }

    #[test]
    fn rx_receives_split_header_across_wrapped_chain() {
        const BUFS: [u64; 3] = [0x10000, 0x20000, 0x30000];
        const SLOTS: [u16; 3] = [15, 0, 1];
        const CANARY: u8 = 0xcd;

        for (first, second) in [(5, 9), (11, 1), (1, 1)] {
            for packet_len in [100, 5] {
                let mem = test_mem(TEST_MEM_SIZE);
                let vq = MockSplitQueue::new(&mem, 16);
                let lens = [first, second, 100 - first - second];
                for i in 0..3 {
                    mem.write_slice(&[CANARY; 101], GuestAddress(BUFS[i]))
                        .unwrap();
                    vq.desc_table()
                        .store(
                            SLOTS[i],
                            RawDescriptor::from(Descriptor::new(
                                BUFS[i],
                                lens[i],
                                (VRING_DESC_F_WRITE | if i < 2 { VRING_DESC_F_NEXT } else { 0 })
                                    as u16,
                                if i < 2 { SLOTS[i + 1] } else { 0 },
                            )),
                        )
                        .unwrap();
                }
                vq.avail().ring().ref_at(15).unwrap().store(15);
                vq.avail().idx().store(16);
                let mut queue: Queue = vq.create_queue().unwrap();
                queue.set_next_avail(15);
                queue.set_next_used(15);
                vq.used().idx().store(15);
                let (tap, peer) = test_tap();
                peer.send(&vec![0xab; packet_len]).unwrap();
                let mut rx = RxVirtio::new(0, None);
                rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
                    .unwrap();

                let mut expected = [CANARY; 100];
                expected[..packet_len].fill(0xab);
                let valid = packet_len >= vnet_hdr_len();
                expected[10..12].copy_from_slice(&u16::from(valid).to_le_bytes());
                let mut received = Vec::new();
                for (addr, len) in BUFS.iter().zip(lens) {
                    let mut buf = vec![0; len as usize];
                    mem.read_slice(&mut buf, GuestAddress(*addr)).unwrap();
                    received.extend_from_slice(&buf);
                    assert_eq!(
                        mem.read_obj::<u8>(GuestAddress(*addr + u64::from(len)))
                            .unwrap(),
                        CANARY
                    );
                }
                assert_eq!(received, expected);
                assert_eq!(u16::from_le(vq.used().idx().load()), 16);
                let used = vq.used().ring().ref_at(15).unwrap().load();
                assert_eq!(
                    (used.id(), used.len()),
                    (15, if valid { packet_len as u32 } else { 0 })
                );
                assert_eq!(rx.counter_frames.0, u64::from(valid));
                assert_eq!(
                    rx.counter_bytes.0,
                    if valid {
                        (packet_len - vnet_hdr_len()) as u64
                    } else {
                        0
                    }
                );
            }
        }
    }

    #[test]
    fn rx_rejects_chain_shorter_than_header() {
        const BUF0: u64 = 0x10000;
        const BUF1: u64 = 0x20000;
        const CANARY: u8 = 0xcd;

        let mem = test_mem(TEST_MEM_SIZE);
        mem.write_slice(&[CANARY; 16], GuestAddress(BUF0)).unwrap();
        let write = VRING_DESC_F_WRITE as u16;
        // One RX chain with only eleven bytes in total.
        let mut queue = setup_chain_queue(&mem, &[(BUF0, 1, write), (BUF1, 10, write)]);
        let (tap, peer) = test_tap();
        peer.send(&[0xab; 100]).unwrap();

        let result =
            RxVirtio::new(0, None).process_desc_chain(&mem, &tap, &mut queue, &mut None, None);

        assert_matches!(result, Err(NetQueuePairError::DescriptorInvalidHeader));
        // The device must not write num_buffers past the one byte it was given
        let mut buf = [0u8; 16];
        mem.read_slice(&mut buf, GuestAddress(BUF0)).unwrap();
        assert_eq!(buf, [CANARY; 16]);
    }

    #[derive(Debug)]
    struct RejectEmptyTranslation;

    impl AccessPlatform for RejectEmptyTranslation {
        fn translate_gva(&self, base: u64, size: u64, _access_type: AccessType) -> io::Result<u64> {
            assert!(size > 0, "translate_gva called with zero size at {base:#x}");
            Ok(base)
        }

        fn translate_gpa(&self, base: u64, _size: u64) -> io::Result<u64> {
            Ok(base)
        }
    }

    #[test]
    fn tx_and_rx_skip_zero_length_translation() {
        let mem = test_mem(TEST_MEM_SIZE);
        let (tap, _peer) = test_tap();
        let platform = RejectEmptyTranslation;
        let write = VRING_DESC_F_WRITE as u16;

        let mut queue = setup_chain_queue(&mem, &[(0, 0, 0)]);
        let res =
            TxVirtio::new(0).process_desc_chain(&mem, &tap, &mut queue, &mut None, Some(&platform));
        assert_matches!(
            res,
            Err(NetQueuePairError::InvalidDescriptor(
                CheckedDescriptorError::ZeroLength(_)
            ))
        );

        let mut queue = setup_chain_queue(
            &mem,
            &[(0x10000, vnet_hdr_len() as u32, write), (0, 0, write)],
        );
        let res = RxVirtio::new(0, None).process_desc_chain(
            &mem,
            &tap,
            &mut queue,
            &mut None,
            Some(&platform),
        );
        assert_matches!(
            res,
            Err(NetQueuePairError::InvalidDescriptor(
                CheckedDescriptorError::ZeroLength(_)
            ))
        );
    }

    #[test]
    fn tx_and_rx_reject_out_of_range_descriptors() {
        const OOB_ADDR: u64 = TEST_MEM_SIZE as u64;

        let mem = test_mem(TEST_MEM_SIZE);
        let (tap, _peer) = test_tap();

        let mut queue = setup_chain_queue(&mem, &[(OOB_ADDR, vnet_hdr_len() as u32, 0)]);
        let res = TxVirtio::new(0).process_desc_chain(&mem, &tap, &mut queue, &mut None, None);
        assert_matches!(
            res,
            Err(NetQueuePairError::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(GuestAddress(OOB_ADDR))
            ))
        );

        let mut queue = setup_chain_queue(&mem, &[(OOB_ADDR, 4, VRING_DESC_F_WRITE as u16)]);
        let res =
            RxVirtio::new(0, None).process_desc_chain(&mem, &tap, &mut queue, &mut None, None);
        assert_matches!(
            res,
            Err(NetQueuePairError::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(GuestAddress(OOB_ADDR))
            ))
        );
    }

    #[test]
    fn rx_drops_truncated_frame_without_consuming_buffer() {
        const BUF: u64 = 0x10000;
        const BUF_LEN: u32 = 32;

        let mem = test_mem(TEST_MEM_SIZE);
        let mut queue = setup_chain_queue(&mem, &[(BUF, BUF_LEN, VRING_DESC_F_WRITE as u16)]);
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(0, None);

        // A 76 byte frame overflows the 32 byte buffer into the sentinel and
        // must be dropped without consuming the buffer.
        peer.send(&[0xab; 76]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();

        assert!(!exhausted);
        assert_eq!(queue.next_avail(), 0);
        assert_eq!(queue.next_used(), 0);
        assert_eq!(rx.counter_frames.0, 0);
        assert_eq!(rx.counter_bytes.0, 0);
        let bitmap = mem.find_region(GuestAddress(0)).unwrap().bitmap();
        assert!(bitmap.dirty_at(BUF as usize));

        // An exact fit 32 byte frame then reuses the unconsumed buffer cleanly.
        peer.send(&[0xcd; BUF_LEN as usize]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert_eq!(queue.next_avail(), 1);
        assert_eq!(queue.next_used(), 1);
        assert_eq!(rx.counter_frames.0, 1);
    }

    #[test]
    fn rx_yields_after_half_queue_batch_while_buffers_remain() {
        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        for i in 0..12u16 {
            guest_vq.dtable[usize::from(i)].set(0x10000 + u64::from(i) * 0x1000, 64, write, 0);
            guest_vq.avail.ring[usize::from(i)].set(u16::to_le(i));
        }
        guest_vq.avail.idx.set(u16::to_le(12));
        let mut queue = guest_vq.create_queue();
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(0, None);

        for _ in 0..12 {
            peer.send(&[0xaa; 32]).unwrap();
        }

        // First call yields after half the ring (8 of 16) with TAP still armed.
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(!exhausted);
        assert_eq!(queue.next_used(), 8);

        // Second call drains the remaining 4 buffers and exhausts the ring.
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert_eq!(queue.next_used(), 12);
    }

    #[test]
    fn rx_rejects_single_chain_exceeding_max_iovecs() {
        let mem = test_mem(TEST_MEM_SIZE);
        let qsize = (MAX_RX_IOVECS + 1) as u16;
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, qsize);
        let write = VRING_DESC_F_WRITE as u16;
        let next = VRING_DESC_F_NEXT as u16;
        for i in 0..qsize {
            let flags = if i + 1 < qsize { write | next } else { write };
            let next_idx = if i + 1 < qsize { i + 1 } else { 0 };
            guest_vq.dtable[usize::from(i)].set(0x20000, 16, flags, next_idx);
        }
        guest_vq.avail.ring[0].set(u16::to_le(0));
        guest_vq.avail.idx.set(u16::to_le(1));
        let mut queue = guest_vq.create_queue();
        let (tap, _peer) = test_tap();
        let mut rx = RxVirtio::new(0, None);

        let res = rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None);
        assert_matches!(res, Err(NetQueuePairError::DescriptorChainTooLong));
        assert_eq!(queue.next_used(), 1);
    }

    #[test]
    fn rx_merges_packet_across_chains_and_keeps_unused() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        let page_size = get_page_size();
        let bufs = [
            16 * page_size,
            17 * page_size,
            18 * page_size,
            19 * page_size,
        ];
        let mem = test_mem(64 * page_size as usize);
        let vq = MockSplitQueue::new(&mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        let raw: Vec<_> = bufs
            .iter()
            .map(|&addr| RawDescriptor::from(Descriptor::new(addr, 32, write, 0)))
            .collect();
        vq.add_desc_chains(&raw, 0).unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();

        let (tap, peer) = test_tap();
        let mut pkt1: Vec<u8> = (0u8..76).collect();
        let mut pkt2: Vec<u8> = (100u8..120).collect();
        peer.send(&pkt1).unwrap();
        peer.send(&pkt2).unwrap();

        let mut rx = RxVirtio::new(MRG_RXBUF, None);
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert_eq!(u16::from_le(vq.used().idx().load()), 4);
        for (i, expected) in [(0, (0, 32)), (1, (1, 32)), (2, (2, 12)), (3, (3, 20))] {
            let used = vq.used().ring().ref_at(i).unwrap().load();
            assert_eq!((used.id(), used.len()), expected);
        }

        pkt1[10..12].copy_from_slice(&3u16.to_le_bytes());
        let mut got1 = vec![0u8; 76];
        mem.read_slice(&mut got1[0..32], GuestAddress(bufs[0]))
            .unwrap();
        mem.read_slice(&mut got1[32..64], GuestAddress(bufs[1]))
            .unwrap();
        mem.read_slice(&mut got1[64..76], GuestAddress(bufs[2]))
            .unwrap();
        assert_eq!(got1, pkt1);

        pkt2[10..12].copy_from_slice(&1u16.to_le_bytes());
        let mut got2 = vec![0u8; 20];
        mem.read_slice(&mut got2, GuestAddress(bufs[3])).unwrap();
        assert_eq!(got2, pkt2);

        let bitmap = mem.find_region(GuestAddress(0)).unwrap().bitmap();
        for addr in bufs {
            assert!(bitmap.dirty_at(addr as usize));
        }
        assert_eq!(rx.counter_frames.0, 2);
        assert_eq!(
            rx.counter_bytes.0,
            ((pkt1.len() - vnet_hdr_len()) + (pkt2.len() - vnet_hdr_len())) as u64
        );
    }

    #[test]
    fn rx_mergeable_defers_invalid_later_chain_and_splits_header() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        const OOB_ADDR: u64 = TEST_MEM_SIZE as u64;

        let mem = test_mem(TEST_MEM_SIZE);
        let vq = MockSplitQueue::new(&mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        let next = VRING_DESC_F_NEXT as u16;
        // Chain 0 splits the 12 byte header across descriptors 0 (11 B) and 1 (21 B).
        // Chain 1 is descriptor 2 (32 B). Chain 2 is descriptor 3 (out of range).
        vq.add_desc_chains(
            &[
                RawDescriptor::from(Descriptor::new(0x10000, 11, write | next, 1)),
                RawDescriptor::from(Descriptor::new(0x20000, 21, write, 0)),
                RawDescriptor::from(Descriptor::new(0x30000, 32, write, 0)),
                RawDescriptor::from(Descriptor::new(OOB_ADDR, 32, write, 0)),
            ],
            0,
        )
        .unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();
        let (tap, peer) = test_tap();
        let mut pkt: Vec<u8> = (0u8..50).collect();
        peer.send(&pkt).unwrap();

        let mut rx = RxVirtio::new(MRG_RXBUF, None);
        let res = rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None);
        assert_matches!(
            res,
            Err(NetQueuePairError::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(GuestAddress(OOB_ADDR))
            ))
        );

        assert_eq!(u16::from_le(vq.used().idx().load()), 3);
        for (i, expected) in [(0, (0, 32)), (1, (2, 18)), (2, (3, 0))] {
            let used = vq.used().ring().ref_at(i).unwrap().load();
            assert_eq!((used.id(), used.len()), expected);
        }

        pkt[10..12].copy_from_slice(&2u16.to_le_bytes());
        let mut got = vec![0u8; 50];
        mem.read_slice(&mut got[0..11], GuestAddress(0x10000))
            .unwrap();
        mem.read_slice(&mut got[11..32], GuestAddress(0x20000))
            .unwrap();
        mem.read_slice(&mut got[32..50], GuestAddress(0x30000))
            .unwrap();
        assert_eq!(got, pkt);
    }

    #[test]
    fn rx_without_mrg_rxbuf_uses_only_one_chain() {
        let mem = test_mem(TEST_MEM_SIZE);
        let vq = MockSplitQueue::new(&mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        vq.add_desc_chains(
            &[
                RawDescriptor::from(Descriptor::new(0x10000, 32, write, 0)),
                RawDescriptor::from(Descriptor::new(0x20000, 32, write, 0)),
            ],
            0,
        )
        .unwrap();
        let mut queue: Queue = vq.create_queue().unwrap();
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(0, None);

        // Two 32 byte chains can hold 64 bytes, but without MRG_RXBUF only the
        // first chain is offered so a 40 byte frame overflows and is dropped.
        peer.send(&[0xab; 40]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(!exhausted);
        assert_eq!(queue.next_avail(), 0);
        assert_eq!(queue.next_used(), 0);
    }

    #[test]
    fn rx_process_rx_signals_event_idx_inside_merged_batch() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        for i in 0..6u16 {
            guest_vq.dtable[usize::from(i)].set(0x10000 + u64::from(i) * 0x1000, 32, write, 0);
            guest_vq.avail.ring[usize::from(i)].set(u16::to_le(i));
        }
        guest_vq.avail.idx.set(u16::to_le(6));
        let mut queue = guest_vq.create_queue();
        queue.set_event_idx(true);

        let (tap, peer) = test_tap();
        let mut qp = NetQueuePair {
            tap_for_write_epoll: tap.clone(),
            tap,
            rx: RxVirtio::new(MRG_RXBUF, None),
            tx: TxVirtio::new(0),
            epoll_fd: None,
            rx_tap_listening: false,
            tx_tap_listening: false,
            counters: NetCounters::default(),
            tap_rx_event_id: 0,
            tap_tx_event_id: 0,
            rx_desc_avail: true,
            rx_rate_limiter: None,
            tx_rate_limiter: None,
            access_platform: None,
        };

        // 76 bytes uses 3 buffers (used_idx 0 -> 3), so used_event=1 falls
        // inside the batch and must trigger a notification.
        guest_vq.avail.event.set(u16::to_le(1));
        peer.send(&[0xab; 76]).unwrap();
        assert!(qp.process_rx(&mem, &mut queue).unwrap());
        assert_eq!(queue.next_used(), 3);

        // Next 3 buffer batch (used_idx 3 -> 6) stops before used_event=6.
        guest_vq.avail.event.set(u16::to_le(6));
        peer.send(&[0xcd; 76]).unwrap();
        assert!(!qp.process_rx(&mem, &mut queue).unwrap());
        assert_eq!(queue.next_used(), 6);
    }

    #[test]
    fn rx_mergeable_bounds_length_by_gso_and_mtu() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        const GUEST_TSO4: u64 = 1 << VIRTIO_NET_F_GUEST_TSO4;

        assert_eq!(RxVirtio::new(0, Some(1500)).max_rx_packet_len(), None);
        assert_eq!(
            RxVirtio::new(MRG_RXBUF, None).max_rx_packet_len(),
            Some(vnet_hdr_len() + ETH_AND_VLAN_HDR_LEN + DEFAULT_MTU)
        );
        assert_eq!(
            RxVirtio::new(MRG_RXBUF, Some(9000)).max_rx_packet_len(),
            Some(vnet_hdr_len() + ETH_AND_VLAN_HDR_LEN + 9000)
        );
        assert_eq!(
            RxVirtio::new(MRG_RXBUF | GUEST_TSO4, Some(1500)).max_rx_packet_len(),
            Some(MAX_RX_PACKET_LEN)
        );
    }

    #[test]
    fn rx_mergeable_handles_chains_reaching_max_iovecs() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        const GUEST_TSO4: u64 = 1 << VIRTIO_NET_F_GUEST_TSO4;

        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 2048);
        let write = VRING_DESC_F_WRITE as u16;
        let chain_count = (MAX_RX_IOVECS + 1) as u16;
        for i in 0..chain_count {
            guest_vq.dtable[usize::from(i)].set(0x40000 + u64::from(i) * 68, 68, write, 0);
            guest_vq.avail.ring[usize::from(i)].set(u16::to_le(i));
        }
        guest_vq.avail.idx.set(u16::to_le(chain_count));
        let mut queue = guest_vq.create_queue();
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(MRG_RXBUF | GUEST_TSO4, Some(1500));

        // 1024 valid 68 byte chains exceed MAX_RX_IOVECS before reaching
        // MAX_RX_PACKET_LEN. Collation must cap at MAX_RX_IOVECS and still
        // receive frames instead of failing with DescriptorChainTooLong.
        peer.send(&[0x5a; 64]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(!exhausted);
        assert_eq!(queue.next_used(), 1);
        assert_eq!(rx.counter_frames.0, 1);
    }

    #[test]
    fn rx_buffers_reject_avail_idx_past_queue_size() {
        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 4);
        let write = VRING_DESC_F_WRITE as u16;
        for i in 0..4u16 {
            guest_vq.dtable[usize::from(i)].set(0x10000 + u64::from(i) * 0x1000, 32, write, 0);
            guest_vq.avail.ring[usize::from(i)].set(u16::to_le(i));
        }
        guest_vq.avail.idx.set(u16::to_le(4));
        let queue = guest_vq.create_queue();

        let mut buffers = RxBuffers::new(&queue);
        assert!(matches!(buffers.collate(&mem, None, Some(1024)), Ok(true)));
        assert_eq!(buffers.chains.len(), 4);

        // Consume one chain (committed next_avail = 1) and advance avail.idx to
        // 6, which exceeds queue.size() (4) ahead of committed next_avail.
        buffers.consume(1);
        guest_vq.avail.idx.set(u16::to_le(6));
        assert!(matches!(
            buffers.collate(&mem, None, Some(1024)),
            Err(CollateRxError::Queue(
                NetQueuePairError::QueueIteratorFailed(virtio_queue::Error::InvalidAvailRingIndex)
            ))
        ));
    }

    #[test]
    fn rx_mergeable_holds_overflowing_frame_until_refill() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        let page_size = get_page_size();
        let bufs = [16 * page_size, 17 * page_size, 18 * page_size];
        let mem = test_mem(64 * page_size as usize);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        for (i, &addr) in bufs[..2].iter().enumerate() {
            guest_vq.dtable[i].set(addr, 32, write, 0);
            guest_vq.avail.ring[i].set(u16::to_le(i as u16));
        }
        guest_vq.avail.idx.set(u16::to_le(2));
        let mut queue = guest_vq.create_queue();
        queue.set_event_idx(true);
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(MRG_RXBUF, None);

        // 76 bytes overflows the 64 byte combined capacity across two chains, so
        // RxVirtio holds it and arms avail_event at avail.idx (2) until refill.
        let mut pkt: Vec<u8> = (0u8..76).collect();
        peer.send(&pkt).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert!(!rx.pending_frame.is_empty());
        assert_eq!(queue.next_avail(), 0);
        assert_eq!(queue.next_used(), 0);
        assert_eq!(u16::from_le(guest_vq.used.event.get()), 2);

        // Posting a third 32 byte buffer lets the held frame complete intact.
        guest_vq.dtable[2].set(bufs[2], 32, write, 0);
        guest_vq.avail.ring[2].set(u16::to_le(2));
        guest_vq.avail.idx.set(u16::to_le(3));
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert!(rx.pending_frame.is_empty());
        assert_eq!(queue.next_avail(), 3);
        assert_eq!(queue.next_used(), 3);

        pkt[10..12].copy_from_slice(&3u16.to_le_bytes());
        let mut got = vec![0u8; 76];
        mem.read_slice(&mut got[0..32], GuestAddress(bufs[0]))
            .unwrap();
        mem.read_slice(&mut got[32..64], GuestAddress(bufs[1]))
            .unwrap();
        mem.read_slice(&mut got[64..76], GuestAddress(bufs[2]))
            .unwrap();
        assert_eq!(got, pkt);
        let bitmap = mem.find_region(GuestAddress(0)).unwrap().bitmap();
        for addr in bufs {
            assert!(bitmap.dirty_at(addr as usize));
        }
    }

    #[test]
    fn rx_mergeable_drops_overflow_before_invalid_chain_without_spinning() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        const OOB_ADDR: u64 = TEST_MEM_SIZE as u64 + 0x1000;
        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        guest_vq.dtable[0].set(0x10000, 32, write, 0);
        guest_vq.dtable[1].set(0x20000, 32, write, 0);
        guest_vq.dtable[2].set(OOB_ADDR, 32, write, 0);
        for i in 0..3u16 {
            guest_vq.avail.ring[usize::from(i)].set(u16::to_le(i));
        }
        guest_vq.avail.idx.set(u16::to_le(3));
        let mut queue = guest_vq.create_queue();
        queue.set_event_idx(true);
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(MRG_RXBUF, None);

        // Two 32 byte chains followed by an out of range chain cannot grow
        // further, so an overflowing 76 byte frame must be dropped without
        // spinning on enable_notification_at().
        peer.send(&[0xab; 76]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(!exhausted);
        assert!(rx.pending_frame.is_empty());
        assert_eq!(queue.next_avail(), 0);
        assert_eq!(queue.next_used(), 0);

        // A 50 byte frame still completes across the two valid chains and then
        // reports the invalid third chain in ring order.
        peer.send(&[0xcd; 50]).unwrap();
        let res = rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None);
        assert_matches!(
            res,
            Err(NetQueuePairError::InvalidDescriptor(
                CheckedDescriptorError::InvalidAddress(GuestAddress(OOB_ADDR))
            ))
        );
        assert_eq!(queue.next_used(), 3);
    }

    #[test]
    fn rx_mergeable_drops_overflow_when_ring_is_full() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 4);
        let write = VRING_DESC_F_WRITE as u16;
        for i in 0..4u16 {
            guest_vq.dtable[usize::from(i)].set(0x10000 + u64::from(i) * 0x1000, 32, write, 0);
            guest_vq.avail.ring[usize::from(i)].set(u16::to_le(i));
        }
        guest_vq.avail.idx.set(u16::to_le(4));
        let mut queue = guest_vq.create_queue();
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(MRG_RXBUF, None);

        // All 4 ring slots (128 bytes) are already posted, so a 200 byte frame
        // can never fit without deadlocking and must be dropped.
        peer.send(&[0xab; 200]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(!exhausted);
        assert!(rx.pending_frame.is_empty());
        assert_eq!(queue.next_used(), 0);

        // A 100 byte frame then uses 4 chains cleanly.
        peer.send(&[0xcd; 100]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert_eq!(queue.next_used(), 4);
    }

    #[test]
    fn rx_mergeable_drops_overflow_when_multi_desc_chains_fill_ring() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 4);
        let write = VRING_DESC_F_WRITE as u16;
        let next = VRING_DESC_F_NEXT as u16;
        // Two 2 descriptor chains occupy all 4 slots in the descriptor table.
        guest_vq.dtable[0].set(0x10000, 32, write | next, 1);
        guest_vq.dtable[1].set(0x11000, 32, write, 0);
        guest_vq.dtable[2].set(0x12000, 32, write | next, 3);
        guest_vq.dtable[3].set(0x13000, 32, write, 0);
        guest_vq.avail.ring[0].set(u16::to_le(0));
        guest_vq.avail.ring[1].set(u16::to_le(2));
        guest_vq.avail.idx.set(u16::to_le(2));
        let mut queue = guest_vq.create_queue();
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(MRG_RXBUF, None);

        // Even though only 2 chains are posted, all 4 descriptors are in use so
        // the guest cannot refill and the 200 byte frame must be dropped.
        peer.send(&[0xab; 200]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(!exhausted);
        assert!(rx.pending_frame.is_empty());
        assert_eq!(queue.next_used(), 0);

        // A 100 byte frame then uses both 2 descriptor chains cleanly.
        peer.send(&[0xcd; 100]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert_eq!(queue.next_used(), 2);
    }

    #[test]
    fn rx_mergeable_drops_overflow_at_half_full_queue() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        for i in 0..2u16 {
            guest_vq.dtable[usize::from(i)].set(0x10000 + u64::from(i) * 0x1000, 32, write, 0);
            guest_vq.avail.ring[usize::from(i)].set(u16::to_le(i));
        }
        guest_vq.avail.idx.set(u16::to_le(2));
        let mut queue = guest_vq.create_queue();
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(MRG_RXBUF, None);

        // With 2 of 16 descriptors posted (< queue_size / 2), a 300 byte frame
        // is held waiting for a guest refill.
        peer.send(&[0xab; 300]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert_eq!(rx.pending_frame.len(), 300);

        // Refilling to 8 of 16 descriptors (256 bytes, queue_size / 2) still
        // does not fit the held frame and reaches the point where drivers may
        // not refill further, so the held frame is dropped and TAP stays armed.
        for i in 2..8u16 {
            guest_vq.dtable[usize::from(i)].set(0x10000 + u64::from(i) * 0x1000, 32, write, 0);
            guest_vq.avail.ring[usize::from(i)].set(u16::to_le(i));
        }
        guest_vq.avail.idx.set(u16::to_le(8));
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(!exhausted);
        assert!(rx.pending_frame.is_empty());
        assert_eq!(queue.next_used(), 0);

        // A 64 byte frame then completes cleanly on 2 of the 8 posted buffers.
        peer.send(&[0xcd; 64]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(!exhausted);
        assert_eq!(queue.next_used(), 2);
        assert_eq!(rx.counter_frames.0, 1);
    }

    #[test]
    fn rx_reset_clears_pending_frame() {
        const MRG_RXBUF: u64 = 1 << VIRTIO_NET_F_MRG_RXBUF;
        let mem = test_mem(TEST_MEM_SIZE);
        let guest_vq = vm_virtio::queue::testing::VirtQueue::new(GuestAddress(0), &mem, 16);
        let write = VRING_DESC_F_WRITE as u16;
        guest_vq.dtable[0].set(0x10000, 32, write, 0);
        guest_vq.avail.ring[0].set(u16::to_le(0));
        guest_vq.avail.idx.set(u16::to_le(1));
        let mut queue = guest_vq.create_queue();
        let (tap, peer) = test_tap();
        let mut rx = RxVirtio::new(MRG_RXBUF, None);

        peer.send(&[0xab; 76]).unwrap();
        assert!(
            rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
                .unwrap()
        );
        assert!(rx.has_pending_frame());

        rx.clear_pending_frame();
        assert!(!rx.has_pending_frame());

        peer.send(&[0xab; 76]).unwrap();
        assert!(
            rx.process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
                .unwrap()
        );
        assert!(rx.has_pending_frame());

        rx.set_acked_features(0);
        assert!(!rx.has_pending_frame());

        peer.send(&[0xcd; 24]).unwrap();
        let exhausted = rx
            .process_desc_chain(&mem, &tap, &mut queue, &mut None, None)
            .unwrap();
        assert!(exhausted);
        assert_eq!(queue.next_used(), 1);
    }
}
