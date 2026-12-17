// Copyright © 2026 Cloud Hypervisor Authors
//
// SPDX-License-Identifier: Apache-2.0

//! Centralized descriptor validation for virtio devices.

use std::io;
use std::num::Wrapping;
use std::ops::Deref;
use std::sync::atomic::{Ordering, fence};

use thiserror::Error;
use virtio_queue::desc::split::Descriptor;
use virtio_queue::{DescriptorChain, Queue, QueueT};
use vm_memory::{Address, Bytes, GuestAddress, GuestMemoryBackend};

use crate::{AccessPlatform, AccessType};

const VIRTQ_USED_RING_HEADER_SIZE: u64 = 4;
const VIRTQ_USED_ELEMENT_SIZE: u64 = 8;
const VIRTQ_AVAIL_RING_HEADER_SIZE: u64 = 4;
const VIRTQ_AVAIL_ELEMENT_SIZE: u64 = 2;

#[derive(Debug, Error)]
pub enum CheckedDescriptorError {
    #[error("Descriptor at {:#x} has unexpected direction", .0.0)]
    WrongDirection(GuestAddress),
    #[error("Descriptor at {:#x} has zero length", .0.0)]
    ZeroLength(GuestAddress),
    #[error("Failed to translate descriptor address {:#x}", .0.0)]
    Translation(GuestAddress, #[source] io::Error),
    #[error("Descriptor at {:#x} has invalid address", .0.0)]
    InvalidAddress(GuestAddress),
}

/// A descriptor whose buffer range has been validated against guest memory.
#[derive(Debug)]
pub struct CheckedDescriptor {
    inner: Descriptor,
    /// The translated guest physical address.
    addr: GuestAddress,
}

impl CheckedDescriptor {
    /// Checks direction (writability) and length (non-zero) before translating.
    pub fn new<M: GuestMemoryBackend + ?Sized>(
        desc: Descriptor,
        memory: &M,
        access_platform: Option<&dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Result<Self, CheckedDescriptorError> {
        let desc_addr = desc.addr();
        let expects_write = access_type == AccessType::Write;
        if desc.is_write_only() != expects_write {
            return Err(CheckedDescriptorError::WrongDirection(desc_addr));
        }

        if desc.len() == 0 {
            return Err(CheckedDescriptorError::ZeroLength(desc_addr));
        }

        let desc_len = desc.len() as usize;
        let addr = match access_platform {
            Some(access_platform) => GuestAddress(
                access_platform
                    .translate_gva(desc_addr.0, u64::from(desc.len()), access_type)
                    .map_err(|e| CheckedDescriptorError::Translation(desc_addr, e))?,
            ),
            None => desc_addr,
        };

        if memory.get_slice(addr, desc_len).is_err() && !memory.check_range(addr, desc_len) {
            return Err(CheckedDescriptorError::InvalidAddress(desc_addr));
        }

        Ok(Self { inner: desc, addr })
    }

    pub fn addr(&self) -> GuestAddress {
        self.addr
    }

    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> u32 {
        self.inner.len()
    }

    pub fn has_next(&self) -> bool {
        self.inner.has_next()
    }
}

/// Iterator adapter that validates descriptors via [`CheckedDescriptor::new`].
pub struct CheckedDescriptorIter<'a, M> {
    chain: &'a mut DescriptorChain<M>,
    access_platform: Option<&'a dyn AccessPlatform>,
    access_type: AccessType,
    done: bool,
}

impl<'a, M> CheckedDescriptorIter<'a, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    pub fn new(
        chain: &'a mut DescriptorChain<M>,
        access_platform: Option<&'a dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Self {
        Self {
            chain,
            access_platform,
            access_type,
            done: false,
        }
    }
}

impl<M> Iterator for CheckedDescriptorIter<'_, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    type Item = Result<CheckedDescriptor, CheckedDescriptorError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        let result = self
            .chain
            .next_checked(self.access_platform, self.access_type)
            .transpose()?;
        self.done = result.is_err();
        Some(result)
    }
}

/// Extension trait on [`DescriptorChain`] providing validated iteration.
pub trait DescriptorChainExt<M> {
    fn checked_iter<'a>(
        &'a mut self,
        access_platform: Option<&'a dyn AccessPlatform>,
        access_type: AccessType,
    ) -> CheckedDescriptorIter<'a, M>;

    fn next_checked(
        &mut self,
        access_platform: Option<&dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Result<Option<CheckedDescriptor>, CheckedDescriptorError>;
}

impl<M> DescriptorChainExt<M> for DescriptorChain<M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    fn checked_iter<'a>(
        &'a mut self,
        access_platform: Option<&'a dyn AccessPlatform>,
        access_type: AccessType,
    ) -> CheckedDescriptorIter<'a, M> {
        CheckedDescriptorIter::new(self, access_platform, access_type)
    }

    fn next_checked(
        &mut self,
        access_platform: Option<&dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Result<Option<CheckedDescriptor>, CheckedDescriptorError> {
        self.next()
            .map(|desc| CheckedDescriptor::new(desc, self.memory(), access_platform, access_type))
            .transpose()
    }
}

/// A popped descriptor chain that yields an error once and stops if
/// validation rejects a descriptor.
pub struct CheckedDescriptorChain<'a, M> {
    chain: DescriptorChain<M>,
    access_platform: Option<&'a dyn AccessPlatform>,
    access_type: AccessType,
    done: bool,
}

impl<M> CheckedDescriptorChain<'_, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    pub fn head_index(&self) -> u16 {
        self.chain.head_index()
    }

    pub fn memory(&self) -> &M::Target {
        self.chain.memory()
    }
}

impl<M> Iterator for CheckedDescriptorChain<'_, M>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    type Item = Result<CheckedDescriptor, CheckedDescriptorError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }

        let desc = self.chain.next()?;
        let result = CheckedDescriptor::new(
            desc,
            self.chain.memory(),
            self.access_platform,
            self.access_type,
        );
        self.done = result.is_err();
        Some(result)
    }
}

fn write_used_ring<B, A>(
    ring: &B,
    addr: impl Fn(u64) -> A,
    queue_size: u16,
    next_used: u16,
    entries: &[(u16, u32)],
) -> Result<u16, virtio_queue::Error>
where
    B: Bytes<A> + ?Sized,
    B::E: Into<vm_memory::GuestMemoryError>,
{
    if let &[(head_index, len)] = entries {
        let slot = u64::from(next_used % queue_size);
        let offset = VIRTQ_USED_RING_HEADER_SIZE + slot * VIRTQ_USED_ELEMENT_SIZE;
        let mut elem = [0u8; 8];
        elem[..4].copy_from_slice(&u32::from(head_index).to_le_bytes());
        elem[4..].copy_from_slice(&len.to_le_bytes());
        ring.write_slice(&elem, addr(offset))
            .map_err(|e| virtio_queue::Error::GuestMemory(e.into()))?;
    } else {
        let start_slot = usize::from(next_used % queue_size);
        let first_len = entries.len().min(usize::from(queue_size) - start_slot);
        let mut buf = [0u8; 64 * 8];
        for (slot_base, slice) in [
            (start_slot, &entries[..first_len]),
            (0, &entries[first_len..]),
        ] {
            let mut slot = slot_base;
            for chunk in slice.chunks(64) {
                for (i, &(head_index, len)) in chunk.iter().enumerate() {
                    buf[i * 8..i * 8 + 4].copy_from_slice(&u32::from(head_index).to_le_bytes());
                    buf[i * 8 + 4..i * 8 + 8].copy_from_slice(&len.to_le_bytes());
                }
                let offset = VIRTQ_USED_RING_HEADER_SIZE + slot as u64 * VIRTQ_USED_ELEMENT_SIZE;
                ring.write_slice(&buf[..chunk.len() * 8], addr(offset))
                    .map_err(|e| virtio_queue::Error::GuestMemory(e.into()))?;
                slot += chunk.len();
            }
        }
    }

    let updated = Wrapping(next_used) + Wrapping(entries.len() as u16);
    ring.store(u16::to_le(updated.0), addr(2), Ordering::Release)
        .map_err(|e| virtio_queue::Error::GuestMemory(e.into()))?;
    Ok(updated.0)
}

/// Checked descriptor chain access and batch used ring operations for a virtio queue.
pub trait QueueExt: QueueT {
    /// Pop one chain and validate its descriptors as they are consumed.
    fn pop_checked_chain<'a, M>(
        &mut self,
        memory: M,
        access_platform: Option<&'a dyn AccessPlatform>,
        access_type: AccessType,
    ) -> Option<CheckedDescriptorChain<'a, M>>
    where
        M: Clone + Deref,
        M::Target: GuestMemoryBackend,
    {
        Some(CheckedDescriptorChain {
            chain: self.pop_descriptor_chain(memory)?,
            access_platform,
            access_type,
            done: false,
        })
    }

    /// Write all `(head_index, len)` entries to the used ring and advance
    /// `used.idx` once with release ordering so a polling driver observes all
    /// buffers of a multi buffer packet together.
    ///
    /// This updates `next_used` via `QueueT::set_next_used()` without
    /// incrementing `Queue`'s private `num_added` counter, so callers must
    /// pair it with [`QueueExt::needs_notification_since()`] rather than
    /// `QueueT::needs_notification()`.
    fn add_used_batch<M: GuestMemoryBackend>(
        &mut self,
        mem: &M,
        entries: &[(u16, u32)],
    ) -> Result<(), virtio_queue::Error> {
        if entries.is_empty() {
            return Ok(());
        }

        let queue_size = self.size();
        if queue_size == 0 || entries.len() > usize::from(queue_size) {
            return Err(virtio_queue::Error::InvalidSize);
        }
        for &(head_index, _) in entries {
            if head_index >= queue_size {
                return Err(virtio_queue::Error::InvalidDescriptorIndex);
            }
        }

        let used_ring = GuestAddress(self.used_ring());
        let ring_size =
            VIRTQ_USED_RING_HEADER_SIZE + u64::from(queue_size) * VIRTQ_USED_ELEMENT_SIZE;
        used_ring
            .checked_add(ring_size)
            .ok_or(virtio_queue::Error::AddressOverflow)?;

        let next_used = if let Ok(used_slice) = mem.get_slice(used_ring, ring_size as usize) {
            write_used_ring(
                &used_slice,
                |offset| offset as usize,
                queue_size,
                self.next_used(),
                entries,
            )?
        } else {
            write_used_ring(
                mem,
                |offset| used_ring.unchecked_add(offset),
                queue_size,
                self.next_used(),
                entries,
            )?
        };

        self.set_next_used(next_used);
        Ok(())
    }

    /// Check whether the driver needs a used buffer notification for entries
    /// added since `old_used`. Pair with [`QueueExt::add_used_batch()`] rather
    /// than `QueueT::needs_notification()`.
    fn needs_notification_since<M: GuestMemoryBackend>(
        &self,
        mem: &M,
        old_used: u16,
    ) -> Result<bool, virtio_queue::Error> {
        let used_idx = Wrapping(self.next_used());
        let old_used = Wrapping(old_used);
        if used_idx == old_used {
            return Ok(false);
        }

        fence(Ordering::SeqCst);

        if self.event_idx_enabled() {
            let used_event_offset =
                VIRTQ_AVAIL_RING_HEADER_SIZE + u64::from(self.size()) * VIRTQ_AVAIL_ELEMENT_SIZE;
            let used_event_addr = GuestAddress(self.avail_ring())
                .checked_add(used_event_offset)
                .ok_or(virtio_queue::Error::AddressOverflow)?;
            let used_event = mem
                .load(used_event_addr, Ordering::Relaxed)
                .map(u16::from_le)
                .map(Wrapping)
                .map_err(virtio_queue::Error::GuestMemory)?;

            return Ok(used_idx - used_event - Wrapping(1) < used_idx - old_used);
        }

        Ok(true)
    }

    /// Enable available buffer notifications for descriptors added past
    /// `seen_avail_idx` (rather than `next_avail`), returning `true` if the
    /// driver already advanced `avail.idx` concurrently.
    fn enable_notification_at<M: GuestMemoryBackend>(
        &self,
        mem: &M,
        seen_avail_idx: u16,
    ) -> Result<bool, virtio_queue::Error> {
        let used_ring = GuestAddress(self.used_ring());
        if self.event_idx_enabled() {
            let avail_event_offset =
                VIRTQ_USED_RING_HEADER_SIZE + u64::from(self.size()) * VIRTQ_USED_ELEMENT_SIZE;
            let avail_event_addr = used_ring
                .checked_add(avail_event_offset)
                .ok_or(virtio_queue::Error::AddressOverflow)?;
            mem.store(
                u16::to_le(seen_avail_idx),
                avail_event_addr,
                Ordering::Relaxed,
            )
            .map_err(virtio_queue::Error::GuestMemory)?;
        } else {
            mem.store(0u16, used_ring, Ordering::Relaxed)
                .map_err(virtio_queue::Error::GuestMemory)?;
        }
        fence(Ordering::SeqCst);
        Ok(self.avail_idx(mem, Ordering::Relaxed)?.0 != seen_avail_idx)
    }
}

impl QueueExt for Queue {}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use virtio_queue::{Queue, QueueT};
    use vm_memory::bitmap::AtomicBitmap;
    use vm_memory::{GuestAddress, GuestAddressSpace, GuestMemoryAtomic, GuestMemoryMmap};

    use super::*;
    use crate::queue::testing::VirtQueue as GuestQ;

    type TestMmap = GuestMemoryMmap<AtomicBitmap>;

    /// Set up a single descriptor in a virtqueue backed by `mem_size` bytes
    /// of guest RAM. Returns the guest memory, an atomic wrapper around it,
    /// and the ready queue.
    fn setup_vq(
        mem_size: usize,
        desc_addr: u64,
        desc_len: u32,
        desc_flags: u16,
    ) -> (TestMmap, GuestMemoryAtomic<TestMmap>, Queue) {
        const QSIZE: u16 = 2;

        let mem = TestMmap::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap();
        let guest_vq = GuestQ::new(GuestAddress(0x1_0000), &mem, QSIZE);
        let queue = guest_vq.create_queue();

        guest_vq.dtable[0].set(desc_addr, desc_len, desc_flags, 0);
        guest_vq.avail.ring[0].set(0);
        guest_vq.avail.idx.set(1);

        let mem_atomic = GuestMemoryAtomic::new(mem.clone());
        (mem, mem_atomic, queue)
    }

    /// Set up a chain of descriptors linked via VRING_DESC_F_NEXT in a
    /// virtqueue backed by `mem_size` bytes of guest RAM. Each entry is
    /// `(addr, len, flags)`; the helper adds the NEXT flag on every
    /// descriptor except the last.
    fn setup_vq_chain(
        mem_size: usize,
        descs: &[(u64, u32, u16)],
    ) -> (TestMmap, GuestMemoryAtomic<TestMmap>, Queue) {
        let qsize = descs.len() as u16;
        assert!(qsize >= 1);

        let mem = TestMmap::from_ranges(&[(GuestAddress(0), mem_size)]).unwrap();
        let guest_vq = GuestQ::new(GuestAddress(0x1_0000), &mem, qsize);
        let queue = guest_vq.create_queue();

        let last = descs.len() - 1;
        for (i, &(addr, len, flags)) in descs.iter().enumerate() {
            let (flags, next) = if i < last {
                (
                    flags | u16::try_from(VRING_DESC_F_NEXT).unwrap(),
                    (i + 1) as u16,
                )
            } else {
                (flags, 0)
            };
            guest_vq.dtable[i].set(addr, len, flags, next);
        }
        guest_vq.avail.ring[0].set(0);
        guest_vq.avail.idx.set(1);

        let mem_atomic = GuestMemoryAtomic::new(mem.clone());
        (mem, mem_atomic, queue)
    }

    #[test]
    fn yields_valid_single_descriptor() {
        let (_mem, mem_atomic, mut queue) =
            setup_vq(128 * 1024, 0x4000, 256, VRING_DESC_F_WRITE as u16);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Write);
        let desc = it
            .next()
            .unwrap()
            .expect("valid descriptor must be yielded");
        assert_eq!(desc.addr().0, 0x4000);
        assert_eq!(desc.len(), 256);
        assert!(it.next().is_none());
    }

    #[test]
    fn rejects_out_of_range_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 1 << 30, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let result = it.next().expect("iterator must yield an item");
        assert_matches!(
            result,
            Err(CheckedDescriptorError::InvalidAddress(GuestAddress(0x4000)))
        );
    }

    #[test]
    fn rejects_zero_length_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 0, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let result = it.next().expect("iterator must yield an item");
        assert_matches!(
            result,
            Err(CheckedDescriptorError::ZeroLength(GuestAddress(0x4000)))
        );
    }

    #[test]
    fn yields_valid_prefix_then_err_on_invalid() {
        let (_mem, mem_atomic, mut queue) =
            setup_vq_chain(128 * 1024, &[(0x4000, 256, 0), (0x8000, 1 << 30, 0)]);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let first = it.next().unwrap().expect("first descriptor must be Ok");
        assert_eq!(first.addr().0, 0x4000);
        assert_eq!(first.len(), 256);
        let second = it.next().expect("second must yield an item");
        second.unwrap_err();
        assert!(it.next().is_none());
    }

    #[test]
    fn next_checked_returns_valid_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 256, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let desc = chain
            .next_checked(None, AccessType::Read)
            .expect("validation must succeed")
            .expect("descriptor must be present");
        assert_eq!(desc.addr().0, 0x4000);
        assert_eq!(desc.len(), 256);
    }

    #[test]
    fn next_checked_returns_none_when_exhausted() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 256, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        // Consume the single descriptor.
        let _ = chain.next_checked(None, AccessType::Read).unwrap().unwrap();
        // The chain is now exhausted; expect Ok(None).
        let res = chain.next_checked(None, AccessType::Read);
        assert_matches!(res, Ok(None));
    }

    #[test]
    fn next_checked_returns_err_on_invalid_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq(128 * 1024, 0x4000, 1 << 30, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let err = chain
            .next_checked(None, AccessType::Read)
            .expect_err("validation must reject the descriptor");
        assert_matches!(
            err,
            CheckedDescriptorError::InvalidAddress(GuestAddress(0x4000))
        );
    }

    #[test]
    fn accepts_descriptor_at_memory_end() {
        // 128 KiB of guest RAM ends at 0x20000. A descriptor whose buffer
        // ends exactly at that boundary must be accepted.
        const MEM_SIZE: usize = 128 * 1024;
        const LEN: u32 = 256;
        let addr = (MEM_SIZE as u64) - LEN as u64;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, addr, LEN, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let desc = it.next().unwrap().expect("boundary descriptor must be Ok");
        assert_eq!(desc.addr().0, addr);
        assert_eq!(desc.len(), LEN);
    }

    #[test]
    fn rejects_descriptor_one_past_memory_end() {
        // A descriptor whose buffer extends one byte past the end of guest
        // RAM must be rejected.
        const MEM_SIZE: usize = 128 * 1024;
        const LEN: u32 = 256;
        let addr = (MEM_SIZE as u64) - LEN as u64 + 1;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, addr, LEN, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let result = it.next().expect("must yield an item");
        assert_matches!(
            result,
            Err(CheckedDescriptorError::InvalidAddress(GuestAddress(address))) if address == addr
        );
    }

    #[test]
    fn rejects_descriptor_with_address_overflow() {
        // A descriptor whose addr plus len would wrap around the u64 address
        // space must be rejected without panicking.
        const MEM_SIZE: usize = 128 * 1024;
        let addr = u64::MAX - 100;
        let len: u32 = 1024;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, addr, len, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Read);
        let result = it.next().expect("must yield an item");
        assert_matches!(
            result,
            Err(CheckedDescriptorError::InvalidAddress(GuestAddress(address))) if address == addr
        );
    }

    /// AccessPlatform stub that applies a fixed offset between GVA and GPA.
    #[derive(Debug)]
    struct OffsetTranslator {
        gva_base: u64,
        gpa_base: u64,
    }

    impl AccessPlatform for OffsetTranslator {
        fn translate_gva(
            &self,
            base: u64,
            _size: u64,
            _access_type: AccessType,
        ) -> io::Result<u64> {
            Ok(base - self.gva_base + self.gpa_base)
        }
        fn translate_gpa(&self, base: u64, _size: u64) -> io::Result<u64> {
            Ok(base - self.gpa_base + self.gva_base)
        }
    }

    #[test]
    fn translates_descriptor_via_access_platform() {
        const MEM_SIZE: usize = 128 * 1024;
        const LEN: u32 = 256;
        let gva = 0x1_0000_0000u64;
        let gpa = 0x4000u64;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, gva, LEN, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let ap = OffsetTranslator {
            gva_base: gva,
            gpa_base: gpa,
        };
        let mut it = chain.checked_iter(Some(&ap), AccessType::Read);
        let desc = it
            .next()
            .unwrap()
            .expect("translated descriptor must be Ok");
        assert_eq!(desc.addr().0, gpa);
        assert_eq!(desc.len(), LEN);
    }

    #[test]
    fn popped_chain_stops_at_first_validation_error() {
        const GVA: u64 = 0x1_0000_0000;
        let (_mem, mem_atomic, mut queue) = setup_vq_chain(
            128 * 1024,
            &[
                (GVA, 8, 0),
                (GVA + 0x2_0000, 8, 0),
                (GVA, 8, 0),
                (GVA, 8, 0),
            ],
        );
        let ap = OffsetTranslator {
            gva_base: GVA,
            gpa_base: 0x4000,
        };
        let mut chain = queue
            .pop_checked_chain(mem_atomic.memory(), Some(&ap), AccessType::Read)
            .unwrap();
        assert_eq!(chain.next().unwrap().unwrap().addr(), GuestAddress(0x4000));
        assert_matches!(
            chain.next().unwrap(),
            Err(CheckedDescriptorError::InvalidAddress(GuestAddress(address)))
                if address == GVA + 0x2_0000
        );
        assert!(chain.next().is_none());

        queue
            .add_used(chain.memory(), chain.head_index(), 0)
            .unwrap();
        assert!(
            queue
                .pop_checked_chain(mem_atomic.memory(), None, AccessType::Read)
                .is_none()
        );
    }

    /// AccessPlatform stub that always fails translation.
    #[derive(Debug)]
    struct FailingTranslator;

    impl AccessPlatform for FailingTranslator {
        fn translate_gva(
            &self,
            _base: u64,
            _size: u64,
            _access_type: AccessType,
        ) -> io::Result<u64> {
            Err(io::Error::other("translation failed"))
        }
        fn translate_gpa(&self, _base: u64, _size: u64) -> io::Result<u64> {
            Err(io::Error::other("translation failed"))
        }
    }

    #[test]
    fn rejects_descriptor_when_translation_fails() {
        use std::error::Error as _;

        const MEM_SIZE: usize = 128 * 1024;
        let gva = 0x4000u64;
        let (_mem, mem_atomic, mut queue) = setup_vq(MEM_SIZE, gva, 256, 0);
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let ap = FailingTranslator;
        let mut it = chain.checked_iter(Some(&ap), AccessType::Read);
        let error = it.next().expect("must yield an item").unwrap_err();
        assert_matches!(
            error,
            CheckedDescriptorError::Translation(GuestAddress(address), _) if address == gva
        );
        assert_eq!(error.source().unwrap().to_string(), "translation failed");
    }

    #[test]
    fn accessors_reflect_underlying_descriptor() {
        let (_mem, mem_atomic, mut queue) = setup_vq_chain(
            128 * 1024,
            &[
                (0x4000, 256, VRING_DESC_F_WRITE as u16),
                (0x5000, 128, VRING_DESC_F_WRITE as u16),
            ],
        );
        let mem_guard = mem_atomic.memory();
        let mut chain = queue.pop_descriptor_chain(mem_guard).unwrap();
        let mut it = chain.checked_iter(None, AccessType::Write);

        let head = it.next().unwrap().expect("head must be Ok");
        assert_eq!(head.addr().0, 0x4000);
        assert_eq!(head.len(), 256);
        assert!(head.has_next());

        let tail = it.next().unwrap().expect("tail must be Ok");
        assert_eq!(tail.addr().0, 0x5000);
        assert_eq!(tail.len(), 128);
        assert!(!tail.has_next());

        assert!(it.next().is_none());
    }

    #[derive(Debug)]
    struct PanickingTranslator;

    impl AccessPlatform for PanickingTranslator {
        fn translate_gva(&self, base: u64, size: u64, access_type: AccessType) -> io::Result<u64> {
            panic!(
                "translate_gva should not be called: base={base:#x} size={size} {access_type:?}"
            );
        }
        fn translate_gpa(&self, base: u64, _size: u64) -> io::Result<u64> {
            Ok(base)
        }
    }

    #[test]
    fn new_rejects_invalid_descriptors_before_translation() {
        let mem = TestMmap::from_ranges(&[(GuestAddress(0), 128 * 1024)]).unwrap();
        let ap = PanickingTranslator;

        let write_desc = Descriptor::new(0x4000, 256, VRING_DESC_F_WRITE as u16, 0);
        assert_matches!(
            CheckedDescriptor::new(write_desc, &mem, Some(&ap), AccessType::Read),
            Err(CheckedDescriptorError::WrongDirection(GuestAddress(0x4000)))
        );

        let read_desc = Descriptor::new(0x5000, 256, 0, 0);
        assert_matches!(
            CheckedDescriptor::new(read_desc, &mem, Some(&ap), AccessType::Write),
            Err(CheckedDescriptorError::WrongDirection(GuestAddress(0x5000)))
        );

        let empty_desc = Descriptor::new(0x6000, 0, 0, 0);
        assert_matches!(
            CheckedDescriptor::new(empty_desc, &mem, Some(&ap), AccessType::Read),
            Err(CheckedDescriptorError::ZeroLength(GuestAddress(0x6000)))
        );
    }

    #[test]
    fn add_used_batch_writes_entries_across_ring_wrap() {
        let mem = TestMmap::from_ranges(&[(GuestAddress(0), 128 * 1024)]).unwrap();
        let guest_vq = GuestQ::new(GuestAddress(0x1_0000), &mem, 4);
        let mut queue = guest_vq.create_queue();
        queue.set_next_used(3);
        guest_vq.used.idx.set(u16::to_le(3));

        // Reject batches larger than the ring or with an out of bounds head
        // index without modifying the ring.
        assert_matches!(
            queue.add_used_batch(&mem, &[(0, 1), (1, 1), (2, 1), (3, 1), (0, 1)]),
            Err(virtio_queue::Error::InvalidSize)
        );
        assert_matches!(
            queue.add_used_batch(&mem, &[(3, 32), (4, 16)]),
            Err(virtio_queue::Error::InvalidDescriptorIndex)
        );
        assert_eq!(queue.next_used(), 3);
        assert_eq!(u16::from_le(guest_vq.used.idx.get()), 3);
        assert_eq!(guest_vq.used.ring[3].get().len(), 0);

        queue
            .add_used_batch(&mem, &[(3, 32), (0, 32), (1, 12)])
            .unwrap();
        assert_eq!(queue.next_used(), 6);
        assert_eq!(u16::from_le(guest_vq.used.idx.get()), 6);
        for (slot, id, len) in [(3, 3, 32), (0, 0, 32), (1, 1, 12)] {
            let elem = guest_vq.used.ring[slot].get();
            assert_eq!((elem.id(), elem.len()), (id, len));
        }
    }

    #[test]
    fn needs_notification_since_handles_batch_and_wrap() {
        let mem = TestMmap::from_ranges(&[(GuestAddress(0), 128 * 1024)]).unwrap();
        let guest_vq = GuestQ::new(GuestAddress(0x1_0000), &mem, 4);
        let mut queue = guest_vq.create_queue();

        assert!(!queue.needs_notification_since(&mem, 0).unwrap());
        queue.add_used_batch(&mem, &[(0, 16)]).unwrap();
        assert!(queue.needs_notification_since(&mem, 0).unwrap());

        queue.set_event_idx(true);
        assert!(!queue.needs_notification_since(&mem, 1).unwrap());

        queue.set_next_used(u16::MAX);
        let old_used = queue.next_used();
        queue
            .add_used_batch(&mem, &[(0, 32), (1, 32), (2, 12)])
            .unwrap();

        for (used_event, expected) in [
            (u16::MAX - 1, false),
            (u16::MAX, true),
            (0, true),
            (1, true),
            (2, false),
        ] {
            guest_vq.avail.event.set(u16::to_le(used_event));
            assert_eq!(
                queue.needs_notification_since(&mem, old_used).unwrap(),
                expected,
                "used_event={used_event}"
            );
        }
    }

    #[test]
    fn enable_notification_at_arms_avail_event_and_checks_progress() {
        let mem = TestMmap::from_ranges(&[(GuestAddress(0), 128 * 1024)]).unwrap();
        let guest_vq = GuestQ::new(GuestAddress(0x1_0000), &mem, 4);
        let mut queue = guest_vq.create_queue();

        guest_vq.avail.idx.set(u16::to_le(2));
        guest_vq.used.flags.set(u16::to_le(1));
        assert!(!queue.enable_notification_at(&mem, 2).unwrap());
        assert_eq!(u16::from_le(guest_vq.used.flags.get()), 0);
        assert!(queue.enable_notification_at(&mem, 1).unwrap());

        queue.set_event_idx(true);
        assert!(!queue.enable_notification_at(&mem, 2).unwrap());
        assert_eq!(u16::from_le(guest_vq.used.event.get()), 2);

        guest_vq.avail.idx.set(u16::to_le(3));
        assert!(queue.enable_notification_at(&mem, 2).unwrap());
        assert_eq!(u16::from_le(guest_vq.used.event.get()), 2);
    }
}
