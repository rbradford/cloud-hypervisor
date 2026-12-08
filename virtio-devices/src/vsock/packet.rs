// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
//

//! `VsockPacket` provides a thin wrapper over the buffers exchanged via virtio queues.
//! There are two components to a vsock packet, each described by a virtio descriptor chain:
//! - the packet header; and
//! - the packet data/buffer.
//!
//! There is a 1:1 relation between descriptor chains and packets: the first (chain head) holds
//! the header, and the remaining descriptors (if any) hold the data. The data descriptors are
//! only present for data packets (VSOCK_OP_RW).
//!
//! `VsockPacket` copies the header locally. Contiguous packet data stays in guest memory as a
//! checked range, so it can be moved with volatile I/O without exposing raw host pointers.
//! Split headers and multi-descriptor buffers use a local bounce buffer.

use std::cmp;
use std::io::{self, ErrorKind, Read, Write};
use std::ops::Deref;

use virtio_queue::DescriptorChain;
use vm_memory::{
    Address, Bytes, GuestAddress, GuestAddressSpace, GuestMemoryBackend, ReadVolatile,
    VolatileMemoryError, WriteVolatile,
};
use vm_virtio::AccessPlatform;
use vm_virtio::checked_descriptor::{CheckedDescriptor, DescriptorChainExt};

use super::{Result, VsockError, defs};
use crate::GuestMemory;

// The vsock packet header is defined by the C struct:
//
// ```C
// struct virtio_vsock_hdr {
//     le64 src_cid;
//     le64 dst_cid;
//     le32 src_port;
//     le32 dst_port;
//     le32 len;
//     le16 type;
//     le16 op;
//     le32 flags;
//     le32 buf_alloc;
//     le32 fwd_cnt;
// };
// ```
//
// This struct will occupy the buffer pointed to by the head descriptor. We'll be accessing it
// as a byte slice. To that end, we define below the offsets for each field struct, as well as the
// packed struct size, as a bunch of `usize` consts.
// Note that these offsets are only used privately by the `VsockPacket` struct, the public interface
// consisting of getter and setter methods, for each struct field, that will also handle the correct
// endianness.

/// The vsock packet header struct size (when packed).
pub(super) const VSOCK_PKT_HDR_SIZE: usize = 44;

// Source CID.
const HDROFF_SRC_CID: usize = 0;

// Destination CID.
const HDROFF_DST_CID: usize = 8;

// Source port.
const HDROFF_SRC_PORT: usize = 16;

// Destination port.
const HDROFF_DST_PORT: usize = 20;

// Data length (in bytes) - may be 0, if there is no data buffer.
const HDROFF_LEN: usize = 24;

// Socket type. Currently, only connection-oriented streams are defined by the vsock protocol.
const HDROFF_TYPE: usize = 28;

// Operation ID - one of the VSOCK_OP_* values; e.g.
// - VSOCK_OP_RW: a data packet;
// - VSOCK_OP_REQUEST: connection request;
// - VSOCK_OP_RST: forceful connection termination;
// etc (see `super::defs::uapi` for the full list).
const HDROFF_OP: usize = 30;

// Additional options (flags) associated with the current operation (`op`).
// Currently, only used with shutdown requests (VSOCK_OP_SHUTDOWN).
const HDROFF_FLAGS: usize = 32;

// Size (in bytes) of the packet sender receive buffer (for the connection to which this packet
// belongs).
const HDROFF_BUF_ALLOC: usize = 36;

// Number of bytes the sender has received and consumed (for the connection to which this packet
// belongs). For instance, for our Unix backend, this counter would be the total number of bytes
// we have successfully written to a backing Unix socket.
const HDROFF_FWD_CNT: usize = 40;

/// Returns the `N` bytes of the header field at `offset`.
fn hdr_field<const N: usize>(hdr: &[u8], offset: usize) -> [u8; N] {
    let mut field = [0; N];
    field.copy_from_slice(&hdr[offset..offset + N]);
    field
}

/// Overwrites the header field at `offset` with `field`.
fn set_hdr_field<const N: usize>(hdr: &mut [u8], offset: usize, field: [u8; N]) {
    hdr[offset..offset + N].copy_from_slice(&field);
}

/// The packet data buffer, which may be either:
/// - a contiguous range of guest memory, if the packet data is stored in one contiguous buffer
///   described by a single virtq descriptor;
/// - an owned, linear buffer, if the packet data is stored in multiple buffers described by
///   multiple virtq descriptors.
enum PacketBuffer {
    Guest {
        mem: GuestMemory,
        addr: GuestAddress,
        len: usize,
    },
    Owned(Box<[u8]>),
}

impl PacketBuffer {
    fn guest(mem: GuestMemory, addr: GuestAddress, len: usize) -> Result<Self> {
        // Validate the range before storing it.
        mem.memory()
            .get_slice(addr, len)
            .map_err(|_| VsockError::GuestMemory)?;

        Ok(Self::Guest { mem, addr, len })
    }

    fn len(&self) -> usize {
        match self {
            Self::Guest { len, .. } => *len,
            Self::Owned(buf) => buf.len(),
        }
    }

    fn check_range(&self, offset: usize, len: usize) -> Result<()> {
        let end = offset.checked_add(len).ok_or(VsockError::GuestMemory)?;
        if offset > self.len() || len > self.len() - offset {
            return Err(VsockError::InvalidPktLen(
                u32::try_from(end).unwrap_or(u32::MAX),
            ));
        }

        Ok(())
    }

    fn guest_addr(addr: GuestAddress, offset: usize) -> Result<GuestAddress> {
        addr.checked_add(u64::try_from(offset).map_err(|_| VsockError::GuestMemory)?)
            .ok_or(VsockError::GuestMemory)
    }

    fn copy_to_slice(&self, offset: usize, dst: &mut [u8]) -> Result<()> {
        self.check_range(offset, dst.len())?;
        if dst.is_empty() {
            return Ok(());
        }

        match self {
            Self::Guest { mem, addr, .. } => {
                let mem = mem.memory();
                let addr = Self::guest_addr(*addr, offset)?;
                let slice = mem
                    .get_slice(addr, dst.len())
                    .map_err(|_| VsockError::GuestMemory)?;
                if slice.copy_to(dst) != dst.len() {
                    return Err(VsockError::GuestMemory);
                }
            }
            Self::Owned(buf) => {
                dst.copy_from_slice(&buf[offset..offset + dst.len()]);
            }
        }

        Ok(())
    }

    fn copy_from_slice(&mut self, offset: usize, src: &[u8]) -> Result<()> {
        self.check_range(offset, src.len())?;
        if src.is_empty() {
            return Ok(());
        }

        match self {
            Self::Guest { mem, addr, .. } => {
                let mem = mem.memory();
                let addr = Self::guest_addr(*addr, offset)?;
                let slice = mem
                    .get_slice(addr, src.len())
                    .map_err(|_| VsockError::GuestMemory)?;
                slice.copy_from(src);
            }
            Self::Owned(buf) => {
                buf[offset..offset + src.len()].copy_from_slice(src);
            }
        }

        Ok(())
    }

    fn read_volatile_from<R>(&mut self, reader: &mut R, len: usize) -> io::Result<usize>
    where
        R: Read + ReadVolatile,
    {
        self.check_range(0, len)
            .map_err(|e| vsock_error_to_io(&e))?;

        match self {
            Self::Guest { mem, addr, .. } => {
                let mem = mem.memory();
                let mut slice = mem.get_slice(*addr, len).map_err(|_| {
                    io::Error::new(ErrorKind::InvalidInput, "invalid guest memory range")
                })?;
                reader
                    .read_volatile(&mut slice)
                    .map_err(volatile_error_to_io)
            }
            Self::Owned(buf) => reader.read(&mut buf[..len]),
        }
    }

    fn write_volatile_to<W>(&self, writer: &mut W, offset: usize, len: usize) -> io::Result<usize>
    where
        W: Write + WriteVolatile,
    {
        self.check_range(offset, len)
            .map_err(|e| vsock_error_to_io(&e))?;

        match self {
            Self::Guest { mem, addr, .. } => {
                let mem = mem.memory();
                let addr = Self::guest_addr(*addr, offset).map_err(|e| vsock_error_to_io(&e))?;
                let slice = mem.get_slice(addr, len).map_err(|_| {
                    io::Error::new(ErrorKind::InvalidInput, "invalid guest memory range")
                })?;
                writer.write_volatile(&slice).map_err(volatile_error_to_io)
            }
            Self::Owned(buf) => writer.write(&buf[offset..offset + len]),
        }
    }
}

fn volatile_error_to_io(err: VolatileMemoryError) -> io::Error {
    match err {
        VolatileMemoryError::IOError(err) => err,
        other => io::Error::other(other),
    }
}

fn vsock_error_to_io(err: &VsockError) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, err.to_string())
}

fn next_checked_desc<M>(
    desc_chain: &mut DescriptorChain<M>,
    prev: &CheckedDescriptor,
    access_platform: Option<&dyn AccessPlatform>,
    writable: bool,
) -> Result<Option<CheckedDescriptor>>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    if !prev.has_next() {
        return Ok(None);
    }
    let desc = desc_chain
        .next_checked(access_platform)
        .map_err(|_| VsockError::GuestMemory)?
        .ok_or(VsockError::BufDescMissing)?;
    if desc.is_write_only() != writable {
        return Err(if writable {
            VsockError::UnwritableDescriptor
        } else {
            VsockError::UnreadableDescriptor
        });
    }
    Ok(Some(desc))
}

fn read_tx_payload<M>(
    desc_chain: &mut DescriptorChain<M>,
    mut cur_desc: Option<CheckedDescriptor>,
    mut desc_off: usize,
    total_len: usize,
    access_platform: Option<&dyn AccessPlatform>,
) -> Result<PacketBuffer>
where
    M: Deref,
    M::Target: GuestMemoryBackend,
{
    let mut owned = vec![0u8; total_len];
    let mut offset = 0usize;

    while let Some(desc) = cur_desc {
        let desc_len = desc.len() as usize;
        if desc_off < desc_len && offset < total_len {
            let to_copy = cmp::min(desc_len - desc_off, total_len - offset);
            let addr = desc
                .addr()
                .checked_add(desc_off as u64)
                .ok_or(VsockError::GuestMemory)?;
            desc_chain
                .memory()
                .read_slice(&mut owned[offset..offset + to_copy], addr)
                .map_err(VsockError::GuestMemoryAccess)?;
            offset += to_copy;
        }
        desc_off = 0;
        cur_desc = next_checked_desc(desc_chain, &desc, access_platform, false)?;
    }

    if offset < total_len {
        return Err(VsockError::BufDescTooSmall);
    }
    Ok(PacketBuffer::Owned(owned.into_boxed_slice()))
}

enum RxDst {
    ContiguousHdr(GuestAddress),
    Scatter(Vec<(GuestAddress, usize)>),
}

/// The vsock packet, implemented as a wrapper over a virtq descriptor chain.
pub struct VsockPacket {
    rx_dst: RxDst,
    hdr: [u8; VSOCK_PKT_HDR_SIZE],
    buf: Option<PacketBuffer>,
}

impl VsockPacket {
    /// Create the packet wrapper from a TX virtq chain head.
    pub fn from_tx_virtq_head<M>(
        desc_chain: &mut DescriptorChain<M>,
        mem: &GuestMemory,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<Self>
    where
        M: Deref,
        M::Target: GuestMemoryBackend,
    {
        let head = desc_chain
            .next_checked(access_platform)
            .map_err(|_| VsockError::GuestMemory)?
            .ok_or(VsockError::HdrDescMissing)?;

        // All buffers in the TX queue must be readable.
        if head.is_write_only() {
            return Err(VsockError::UnreadableDescriptor);
        }

        // Fast path for a single descriptor or a 44-byte header descriptor
        // followed by a single data descriptor.
        if head.len() >= VSOCK_PKT_HDR_SIZE as u32
            && (!head.has_next() || head.len() == VSOCK_PKT_HDR_SIZE as u32)
        {
            let guest_hdr_addr = head.addr();
            let mut hdr = [0u8; VSOCK_PKT_HDR_SIZE];
            desc_chain
                .memory()
                .read_slice(hdr.as_mut_slice(), guest_hdr_addr)
                .map_err(VsockError::GuestMemoryAccess)?;

            let mut pkt = Self {
                rx_dst: RxDst::ContiguousHdr(guest_hdr_addr),
                hdr,
                buf: None,
            };

            if pkt.is_empty() {
                return Ok(pkt);
            }

            if pkt.len() > defs::MAX_PKT_BUF_SIZE as u32 {
                return Err(VsockError::InvalidPktLen(pkt.len()));
            }

            let total_len = pkt.len() as usize;

            if !head.has_next() {
                let buf_size_in_head = head.len() as usize - VSOCK_PKT_HDR_SIZE;
                if buf_size_in_head < total_len {
                    return Err(VsockError::BufDescTooSmall);
                }

                let buf_addr = head
                    .addr()
                    .checked_add(VSOCK_PKT_HDR_SIZE as u64)
                    .ok_or(VsockError::GuestMemory)?;
                pkt.buf = Some(PacketBuffer::guest(mem.clone(), buf_addr, total_len)?);
                return Ok(pkt);
            }

            let buf_desc = next_checked_desc(desc_chain, &head, access_platform, false)?
                .ok_or(VsockError::BufDescMissing)?;

            if buf_desc.has_next() {
                pkt.buf = Some(read_tx_payload(
                    desc_chain,
                    Some(buf_desc),
                    0,
                    total_len,
                    access_platform,
                )?);
            } else {
                if (buf_desc.len() as usize) < total_len {
                    return Err(VsockError::BufDescTooSmall);
                }
                pkt.buf = Some(PacketBuffer::guest(
                    mem.clone(),
                    buf_desc.addr(),
                    total_len,
                )?);
            }

            return Ok(pkt);
        }

        // General path supporting headers and payloads split across arbitrary
        // readable descriptors.
        let mut hdr = [0u8; VSOCK_PKT_HDR_SIZE];
        let mut hdr_off = 0usize;
        let mut cur_desc = Some(head);
        let mut desc_off = 0usize;

        while hdr_off < VSOCK_PKT_HDR_SIZE {
            let Some(desc) = cur_desc.as_ref() else {
                return Err(VsockError::HdrDescTooSmall(hdr_off as u32));
            };
            let desc_len = desc.len() as usize;
            if desc_off < desc_len {
                let to_copy = cmp::min(desc_len - desc_off, VSOCK_PKT_HDR_SIZE - hdr_off);
                let addr = desc
                    .addr()
                    .checked_add(desc_off as u64)
                    .ok_or(VsockError::GuestMemory)?;
                desc_chain
                    .memory()
                    .read_slice(&mut hdr[hdr_off..hdr_off + to_copy], addr)
                    .map_err(VsockError::GuestMemoryAccess)?;
                hdr_off += to_copy;
                desc_off += to_copy;
            }
            if desc_off == desc_len {
                let prev = cur_desc.take().unwrap();
                cur_desc = next_checked_desc(desc_chain, &prev, access_platform, false)?;
                desc_off = 0;
            }
        }

        let mut pkt = Self {
            rx_dst: RxDst::ContiguousHdr(GuestAddress(0)),
            hdr,
            buf: None,
        };

        if pkt.is_empty() {
            while let Some(desc) = cur_desc {
                cur_desc = next_checked_desc(desc_chain, &desc, access_platform, false)?;
            }
            return Ok(pkt);
        }

        if pkt.len() > defs::MAX_PKT_BUF_SIZE as u32 {
            return Err(VsockError::InvalidPktLen(pkt.len()));
        }

        let total_len = pkt.len() as usize;
        pkt.buf = Some(read_tx_payload(
            desc_chain,
            cur_desc,
            desc_off,
            total_len,
            access_platform,
        )?);

        Ok(pkt)
    }

    /// Create the packet wrapper from an RX virtq chain head.
    pub fn from_rx_virtq_head<M>(
        desc_chain: &mut DescriptorChain<M>,
        mem: &GuestMemory,
        access_platform: Option<&dyn AccessPlatform>,
    ) -> Result<Self>
    where
        M: Deref,
        M::Target: GuestMemoryBackend,
    {
        let head = desc_chain
            .next_checked(access_platform)
            .map_err(|_| VsockError::GuestMemory)?
            .ok_or(VsockError::HdrDescMissing)?;

        // All RX buffers must be writable.
        if !head.is_write_only() {
            return Err(VsockError::UnwritableDescriptor);
        }

        // Fast path for a single descriptor holding header plus optional payload.
        if !head.has_next() && head.len() >= VSOCK_PKT_HDR_SIZE as u32 {
            let guest_hdr_addr = head.addr();
            let mut hdr = [0u8; VSOCK_PKT_HDR_SIZE];
            desc_chain
                .memory()
                .read_slice(hdr.as_mut_slice(), guest_hdr_addr)
                .map_err(VsockError::GuestMemoryAccess)?;

            let buf_size = head.len() as usize - VSOCK_PKT_HDR_SIZE;
            let buf = if buf_size == 0 {
                None
            } else {
                let addr = head
                    .addr()
                    .checked_add(VSOCK_PKT_HDR_SIZE as u64)
                    .ok_or(VsockError::GuestMemory)?;
                Some(PacketBuffer::guest(mem.clone(), addr, buf_size)?)
            };

            return Ok(Self {
                rx_dst: RxDst::ContiguousHdr(guest_hdr_addr),
                hdr,
                buf,
            });
        }

        let mut segments = Vec::new();
        let mut total_len = 0usize;
        let mut cur_desc = if head.has_next() && head.len() == VSOCK_PKT_HDR_SIZE as u32 {
            let buf_desc = next_checked_desc(desc_chain, &head, access_platform, true)?
                .ok_or(VsockError::BufDescMissing)?;

            // Fast path for a 44-byte header descriptor and one data descriptor.
            if !buf_desc.has_next() {
                let guest_hdr_addr = head.addr();
                let mut hdr = [0u8; VSOCK_PKT_HDR_SIZE];
                desc_chain
                    .memory()
                    .read_slice(hdr.as_mut_slice(), guest_hdr_addr)
                    .map_err(VsockError::GuestMemoryAccess)?;

                let buf_size = buf_desc.len() as usize;
                let buf = if buf_size == 0 {
                    None
                } else {
                    Some(PacketBuffer::guest(mem.clone(), buf_desc.addr(), buf_size)?)
                };

                return Ok(Self {
                    rx_dst: RxDst::ContiguousHdr(guest_hdr_addr),
                    hdr,
                    buf,
                });
            }

            segments.push((head.addr(), VSOCK_PKT_HDR_SIZE));
            total_len = VSOCK_PKT_HDR_SIZE;
            Some(buf_desc)
        } else {
            Some(head)
        };

        // General path supporting split headers and multi-descriptor RX payloads.
        while let Some(desc) = cur_desc {
            let len = desc.len() as usize;
            if len > 0 {
                segments.push((desc.addr(), len));
                total_len = total_len.saturating_add(len);
            }
            cur_desc = next_checked_desc(desc_chain, &desc, access_platform, true)?;
        }

        if total_len < VSOCK_PKT_HDR_SIZE {
            return Err(VsockError::HdrDescTooSmall(total_len as u32));
        }

        let payload_cap = (total_len - VSOCK_PKT_HDR_SIZE).min(defs::MAX_PKT_BUF_SIZE);
        let buf = if payload_cap == 0 {
            None
        } else {
            Some(PacketBuffer::Owned(
                vec![0u8; payload_cap].into_boxed_slice(),
            ))
        };

        Ok(Self {
            rx_dst: RxDst::Scatter(segments),
            hdr: [0u8; VSOCK_PKT_HDR_SIZE],
            buf,
        })
    }

    /// Provides in-place, byte-slice, access to the vsock packet header.
    pub fn hdr(&self) -> &[u8] {
        self.hdr.as_slice()
    }

    /// Provides in-place, byte-slice, mutable access to the vsock packet header.
    pub fn hdr_mut(&mut self) -> &mut [u8] {
        self.hdr.as_mut_slice()
    }

    /// Writes the local copy of the packet header, and any bounce-buffered RX
    /// payload, to guest memory.
    pub fn commit_hdr<M: GuestMemoryBackend>(&mut self, guest_mem: &M) -> Result<()> {
        self.validate_len()?;
        let pkt_len = self.len() as usize;

        match &self.rx_dst {
            RxDst::ContiguousHdr(addr) => {
                guest_mem
                    .write_slice(self.hdr.as_slice(), *addr)
                    .map_err(VsockError::GuestMemoryAccess)?;
            }
            RxDst::Scatter(segments) => {
                let payload = if pkt_len > 0 {
                    match &self.buf {
                        Some(PacketBuffer::Owned(buf)) => &buf[..pkt_len],
                        _ => return Err(VsockError::PktBufMissing),
                    }
                } else {
                    &[]
                };
                let mut seg_idx = 0;
                let mut seg_off = 0;
                for mut src in [self.hdr.as_slice(), payload] {
                    while !src.is_empty() {
                        let (addr, len) = segments
                            .get(seg_idx)
                            .copied()
                            .ok_or(VsockError::BufDescTooSmall)?;
                        let to_copy = cmp::min(src.len(), len - seg_off);
                        let dst_addr = addr
                            .checked_add(seg_off as u64)
                            .ok_or(VsockError::GuestMemory)?;
                        guest_mem
                            .write_slice(&src[..to_copy], dst_addr)
                            .map_err(VsockError::GuestMemoryAccess)?;
                        src = &src[to_copy..];
                        seg_off += to_copy;
                        if seg_off == len {
                            seg_idx += 1;
                            seg_off = 0;
                        }
                    }
                }
            }
        }

        Ok(())
    }

    fn validate_len(&self) -> Result<()> {
        let len = self.len() as usize;
        if len > defs::MAX_PKT_BUF_SIZE {
            return Err(VsockError::InvalidPktLen(self.len()));
        }

        match &self.buf {
            Some(buf) if len > buf.len() => Err(VsockError::InvalidPktLen(self.len())),
            None if len > 0 => Err(VsockError::PktBufMissing),
            _ => Ok(()),
        }
    }

    pub fn has_buf(&self) -> bool {
        self.buf.is_some()
    }

    /// Return the data buffer capacity, which may be larger than `len()`.
    pub fn buf_capacity(&self) -> Option<usize> {
        self.buf.as_ref().map(PacketBuffer::len)
    }

    /// Copy data from the packet buffer into `dst`.
    pub fn copy_buf_to_slice(&self, offset: usize, dst: &mut [u8]) -> Result<()> {
        self.buf
            .as_ref()
            .ok_or(VsockError::PktBufMissing)?
            .copy_to_slice(offset, dst)
    }

    pub fn copy_buf_from_slice(&mut self, offset: usize, src: &[u8]) -> Result<()> {
        self.buf
            .as_mut()
            .ok_or(VsockError::PktBufMissing)?
            .copy_from_slice(offset, src)
    }

    /// Read bytes directly into the packet buffer.
    pub fn read_volatile_from<R>(&mut self, reader: &mut R, len: usize) -> io::Result<usize>
    where
        R: Read + ReadVolatile,
    {
        self.buf
            .as_mut()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing packet buffer"))?
            .read_volatile_from(reader, len)
    }

    /// Write bytes directly from the packet buffer.
    pub fn write_volatile_to<W>(
        &self,
        writer: &mut W,
        offset: usize,
        len: usize,
    ) -> io::Result<usize>
    where
        W: Write + WriteVolatile,
    {
        self.buf
            .as_ref()
            .ok_or_else(|| io::Error::new(ErrorKind::InvalidInput, "missing packet buffer"))?
            .write_volatile_to(writer, offset, len)
    }

    pub fn src_cid(&self) -> u64 {
        u64::from_le_bytes(hdr_field(self.hdr(), HDROFF_SRC_CID))
    }

    pub fn set_src_cid(&mut self, cid: u64) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_SRC_CID, cid.to_le_bytes());
        self
    }

    pub fn dst_cid(&self) -> u64 {
        u64::from_le_bytes(hdr_field(self.hdr(), HDROFF_DST_CID))
    }

    pub fn set_dst_cid(&mut self, cid: u64) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_DST_CID, cid.to_le_bytes());
        self
    }

    pub fn src_port(&self) -> u32 {
        u32::from_le_bytes(hdr_field(self.hdr(), HDROFF_SRC_PORT))
    }

    pub fn set_src_port(&mut self, port: u32) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_SRC_PORT, port.to_le_bytes());
        self
    }

    pub fn dst_port(&self) -> u32 {
        u32::from_le_bytes(hdr_field(self.hdr(), HDROFF_DST_PORT))
    }

    pub fn set_dst_port(&mut self, port: u32) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_DST_PORT, port.to_le_bytes());
        self
    }

    pub fn len(&self) -> u32 {
        u32::from_le_bytes(hdr_field(self.hdr(), HDROFF_LEN))
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn set_len(&mut self, len: u32) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_LEN, len.to_le_bytes());
        self
    }

    pub fn type_(&self) -> u16 {
        u16::from_le_bytes(hdr_field(self.hdr(), HDROFF_TYPE))
    }

    pub fn set_type(&mut self, type_: u16) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_TYPE, type_.to_le_bytes());
        self
    }

    pub fn op(&self) -> u16 {
        u16::from_le_bytes(hdr_field(self.hdr(), HDROFF_OP))
    }

    pub fn set_op(&mut self, op: u16) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_OP, op.to_le_bytes());
        self
    }

    pub fn flags(&self) -> u32 {
        u32::from_le_bytes(hdr_field(self.hdr(), HDROFF_FLAGS))
    }

    pub fn set_flags(&mut self, flags: u32) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_FLAGS, flags.to_le_bytes());
        self
    }

    pub fn set_flag(&mut self, flag: u32) -> &mut Self {
        self.set_flags(self.flags() | flag);
        self
    }

    pub fn buf_alloc(&self) -> u32 {
        u32::from_le_bytes(hdr_field(self.hdr(), HDROFF_BUF_ALLOC))
    }

    pub fn set_buf_alloc(&mut self, buf_alloc: u32) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_BUF_ALLOC, buf_alloc.to_le_bytes());
        self
    }

    pub fn fwd_cnt(&self) -> u32 {
        u32::from_le_bytes(hdr_field(self.hdr(), HDROFF_FWD_CNT))
    }

    pub fn set_fwd_cnt(&mut self, fwd_cnt: u32) -> &mut Self {
        set_hdr_field(self.hdr_mut(), HDROFF_FWD_CNT, fwd_cnt.to_le_bytes());
        self
    }
}

#[cfg(test)]
mod tests {
    use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
    use virtio_queue::{QueueOwnedT, QueueT};
    use vm_memory::GuestAddress;
    use vm_virtio::queue::testing::{VirtQueue as GuestQ, VirtqDesc as GuestQDesc};

    use super::super::tests::TestContext;
    use super::*;
    use crate::vsock::defs::MAX_PKT_BUF_SIZE;

    macro_rules! create_context {
        ($test_ctx:ident, $handler_ctx:ident) => {
            let $test_ctx = TestContext::new();
            let mut $handler_ctx = $test_ctx.create_epoll_handler_context();
            // For TX packets, hdr.len should be set to a valid value.
            set_pkt_len(1024, &$handler_ctx.guest_txvq.dtable[0], &*$test_ctx.map);
        };
    }

    macro_rules! expect_asm_error {
        (tx, $test_ctx:expr, $handler_ctx:expr, $err:pat) => {
            expect_asm_error!($test_ctx, $handler_ctx, $err, from_tx_virtq_head, 1);
        };
        (rx, $test_ctx:expr, $handler_ctx:expr, $err:pat) => {
            expect_asm_error!($test_ctx, $handler_ctx, $err, from_rx_virtq_head, 0);
        };
        ($test_ctx:expr, $handler_ctx:expr, $err:pat, $ctor:ident, $vq:expr) => {
            match VsockPacket::$ctor(
                &mut $handler_ctx.handler.queues[$vq]
                    .iter(&*$test_ctx.map)
                    .unwrap()
                    .next()
                    .unwrap(),
                &$handler_ctx.handler.mem,
                None,
            ) {
                Err($err) => (),
                Ok(_) => panic!("Packet assembly should've failed!"),
                Err(other) => panic!("Packet assembly failed with: {:?}", other),
            }
        };
    }

    fn set_pkt_len<M: GuestMemoryBackend>(len: u32, guest_desc: &GuestQDesc<'_, M>, mem: &M) {
        let hdr_gpa = guest_desc.addr.get();
        mem.write_slice(
            &len.to_le_bytes(),
            GuestAddress(hdr_gpa + HDROFF_LEN as u64),
        )
        .expect("test packet header len field should be in guest memory");
    }

    #[test]
    fn test_tx_packet_assembly() {
        // Test case: successful TX packet assembly.
        {
            create_context!(test_ctx, handler_ctx);

            let pkt = VsockPacket::from_tx_virtq_head(
                &mut handler_ctx.handler.queues[1]
                    .iter(&*test_ctx.map)
                    .unwrap()
                    .next()
                    .unwrap(),
                &handler_ctx.handler.mem,
                None,
            )
            .unwrap();
            assert_eq!(pkt.hdr().len(), VSOCK_PKT_HDR_SIZE);
            assert_eq!(pkt.buf_capacity().unwrap(), pkt.len() as usize);
        }

        // Test case: error on write-only hdr descriptor.
        {
            create_context!(test_ctx, handler_ctx);
            handler_ctx.guest_txvq.dtable[0]
                .flags
                .set(VRING_DESC_F_WRITE.try_into().unwrap());
            expect_asm_error!(tx, test_ctx, handler_ctx, VsockError::UnreadableDescriptor);
        }

        // Test case: descriptor chain has insufficient space to hold the packet header.
        {
            create_context!(test_ctx, handler_ctx);
            handler_ctx.guest_txvq.dtable[0]
                .len
                .set(VSOCK_PKT_HDR_SIZE as u32 - 1);
            handler_ctx.guest_txvq.dtable[0].flags.set(0);
            expect_asm_error!(tx, test_ctx, handler_ctx, VsockError::HdrDescTooSmall(_));
        }

        // Test case: zero-length TX packet.
        {
            create_context!(test_ctx, handler_ctx);
            set_pkt_len(0, &handler_ctx.guest_txvq.dtable[0], &*test_ctx.map);
            let pkt = VsockPacket::from_tx_virtq_head(
                &mut handler_ctx.handler.queues[1]
                    .iter(&*test_ctx.map)
                    .unwrap()
                    .next()
                    .unwrap(),
                &handler_ctx.handler.mem,
                None,
            )
            .unwrap();
            assert!(!pkt.has_buf());
            assert!(pkt.buf_capacity().is_none());
        }

        // Test case: TX packet has more data than we can handle.
        {
            create_context!(test_ctx, handler_ctx);
            set_pkt_len(
                MAX_PKT_BUF_SIZE as u32 + 1,
                &handler_ctx.guest_txvq.dtable[0],
                &*test_ctx.map,
            );
            expect_asm_error!(tx, test_ctx, handler_ctx, VsockError::InvalidPktLen(_));
        }

        // Test case: error on write-only buf descriptor.
        {
            create_context!(test_ctx, handler_ctx);
            handler_ctx.guest_txvq.dtable[1]
                .flags
                .set(VRING_DESC_F_WRITE.try_into().unwrap());
            expect_asm_error!(tx, test_ctx, handler_ctx, VsockError::UnreadableDescriptor);
        }

        // Test case: the buffer descriptor cannot fit all the data advertised by the
        // packet header `len` field.
        {
            create_context!(test_ctx, handler_ctx);
            set_pkt_len(8 * 1024, &handler_ctx.guest_txvq.dtable[0], &*test_ctx.map);
            handler_ctx.guest_txvq.dtable[1].len.set(4 * 1024);
            expect_asm_error!(tx, test_ctx, handler_ctx, VsockError::BufDescTooSmall);
        }
    }

    #[test]
    fn test_tx_packet_assembly_multi_desc() {
        const QSIZE: u16 = 4;
        let test_ctx = TestContext::new();
        let guest_txvq = GuestQ::new(GuestAddress(0x0060_0000), &*test_ctx.map, QSIZE);
        let mut queue = guest_txvq.create_queue();

        guest_txvq.dtable[0].set(
            0x0061_0000,
            VSOCK_PKT_HDR_SIZE as u32,
            VRING_DESC_F_NEXT.try_into().unwrap(),
            1,
        );
        guest_txvq.dtable[1].set(
            0x0061_1000,
            4 * 1024,
            VRING_DESC_F_NEXT.try_into().unwrap(),
            2,
        );
        guest_txvq.dtable[2].set(0x0061_2000, 4 * 1024, 0, 0);
        guest_txvq.avail.ring[0].set(0);
        guest_txvq.avail.idx.set(1);

        set_pkt_len(8 * 1024, &guest_txvq.dtable[0], &*test_ctx.map);
        test_ctx
            .map
            .write_slice(&[0xaa_u8; 4 * 1024], GuestAddress(0x0061_1000))
            .unwrap();
        test_ctx
            .map
            .write_slice(&[0xbb_u8; 4 * 1024], GuestAddress(0x0061_2000))
            .unwrap();

        let pkt = VsockPacket::from_tx_virtq_head(
            &mut queue.iter(&*test_ctx.map).unwrap().next().unwrap(),
            &test_ctx.mem,
            None,
        )
        .unwrap();

        assert_eq!(pkt.len(), 8 * 1024);
        assert_eq!(pkt.buf_capacity().unwrap(), 8 * 1024);

        test_ctx
            .map
            .write_slice(&[0xff_u8; 4 * 1024], GuestAddress(0x0061_1000))
            .unwrap();
        test_ctx
            .map
            .write_slice(&[0xff_u8; 4 * 1024], GuestAddress(0x0061_2000))
            .unwrap();

        let mut data = vec![0u8; 8 * 1024];
        pkt.copy_buf_to_slice(0, &mut data).unwrap();
        assert_eq!(&data[..4 * 1024], &[0xaa_u8; 4 * 1024]);
        assert_eq!(&data[4 * 1024..], &[0xbb_u8; 4 * 1024]);
    }

    #[test]
    fn test_rx_packet_assembly() {
        // Test case: successful RX packet assembly.
        {
            create_context!(test_ctx, handler_ctx);
            let pkt = VsockPacket::from_rx_virtq_head(
                &mut handler_ctx.handler.queues[0]
                    .iter(&*test_ctx.map)
                    .unwrap()
                    .next()
                    .unwrap(),
                &handler_ctx.handler.mem,
                None,
            )
            .unwrap();
            assert_eq!(pkt.hdr().len(), VSOCK_PKT_HDR_SIZE);
            assert_eq!(
                pkt.buf_capacity().unwrap(),
                handler_ctx.guest_rxvq.dtable[1].len.get() as usize
            );
        }

        // Test case: read-only RX packet header.
        {
            create_context!(test_ctx, handler_ctx);
            handler_ctx.guest_rxvq.dtable[0].flags.set(0);
            expect_asm_error!(rx, test_ctx, handler_ctx, VsockError::UnwritableDescriptor);
        }

        // Test case: read-only RX packet buffer.
        {
            create_context!(test_ctx, handler_ctx);
            handler_ctx.guest_rxvq.dtable[1].flags.set(0);
            expect_asm_error!(rx, test_ctx, handler_ctx, VsockError::UnwritableDescriptor);
        }

        // Test case: RX descriptor chain cannot fit the entire packet header.
        {
            create_context!(test_ctx, handler_ctx);
            handler_ctx.guest_rxvq.dtable[0]
                .len
                .set(VSOCK_PKT_HDR_SIZE as u32 - 1);
            handler_ctx.guest_rxvq.dtable[0]
                .flags
                .set(VRING_DESC_F_WRITE.try_into().unwrap());
            expect_asm_error!(rx, test_ctx, handler_ctx, VsockError::HdrDescTooSmall(_));
        }
    }

    #[test]
    fn test_arbitrary_tx_and_rx_descriptor_layouts() {
        const QSIZE: u16 = 8;
        let next = u16::try_from(VRING_DESC_F_NEXT).unwrap();
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();
        let test_ctx = TestContext::new();
        let guest_vq = GuestQ::new(GuestAddress(0x0060_0000), &*test_ctx.map, QSIZE);
        let mut queue = guest_vq.create_queue();

        // Split TX header (20 + 24 bytes) plus payload in a third descriptor.
        let mut hdr = [0u8; VSOCK_PKT_HDR_SIZE];
        hdr[HDROFF_LEN..HDROFF_LEN + 4].copy_from_slice(&12u32.to_le_bytes());
        hdr[HDROFF_SRC_PORT..HDROFF_SRC_PORT + 4].copy_from_slice(&42u32.to_le_bytes());
        test_ctx
            .map
            .write_slice(&hdr[..20], GuestAddress(0x0061_0000))
            .unwrap();
        test_ctx
            .map
            .write_slice(&hdr[20..], GuestAddress(0x0061_1000))
            .unwrap();
        test_ctx
            .map
            .write_slice(b"hello world!", GuestAddress(0x0061_2000))
            .unwrap();
        guest_vq.dtable[0].set(0x0061_0000, 20, next, 1);
        guest_vq.dtable[1].set(0x0061_1000, 24, next, 2);
        guest_vq.dtable[2].set(0x0061_2000, 12, 0, 0);
        guest_vq.avail.ring[0].set(0);
        guest_vq.avail.idx.set(1);

        let pkt = VsockPacket::from_tx_virtq_head(
            &mut queue.pop_descriptor_chain(&*test_ctx.map).unwrap(),
            &test_ctx.mem,
            None,
        )
        .unwrap();
        assert_eq!(pkt.src_port(), 42);
        assert_eq!(pkt.len(), 12);
        let mut out = [0u8; 12];
        pkt.copy_buf_to_slice(0, &mut out).unwrap();
        assert_eq!(&out, b"hello world!");

        // TX header plus partial payload in head descriptor, remaining payload in next.
        let mut head_bytes = hdr.to_vec();
        head_bytes.extend_from_slice(b"hello ");
        test_ctx
            .map
            .write_slice(&head_bytes, GuestAddress(0x0061_3000))
            .unwrap();
        test_ctx
            .map
            .write_slice(b"world!", GuestAddress(0x0061_4000))
            .unwrap();
        guest_vq.dtable[0].set(0x0061_3000, head_bytes.len() as u32, next, 1);
        guest_vq.dtable[1].set(0x0061_4000, 6, 0, 0);
        guest_vq.avail.ring[1].set(0);
        guest_vq.avail.idx.set(2);

        let pkt = VsockPacket::from_tx_virtq_head(
            &mut queue.pop_descriptor_chain(&*test_ctx.map).unwrap(),
            &test_ctx.mem,
            None,
        )
        .unwrap();
        pkt.copy_buf_to_slice(0, &mut out).unwrap();
        assert_eq!(&out, b"hello world!");

        // Split RX header (16 + 28 bytes) and payload scattered over two more descriptors.
        guest_vq.dtable[0].set(0x0062_0000, 16, write | next, 1);
        guest_vq.dtable[1].set(0x0062_1000, 28 + 5, write | next, 2);
        guest_vq.dtable[2].set(0x0062_2000, 7, write, 0);
        guest_vq.avail.ring[2].set(0);
        guest_vq.avail.idx.set(3);

        let mut pkt = VsockPacket::from_rx_virtq_head(
            &mut queue.pop_descriptor_chain(&*test_ctx.map).unwrap(),
            &test_ctx.mem,
            None,
        )
        .unwrap();
        assert_eq!(pkt.buf_capacity(), Some(12));
        pkt.set_src_port(77).set_len(12);
        pkt.copy_buf_from_slice(0, b"scatter-rx!!").unwrap();
        pkt.commit_hdr(&*test_ctx.map).unwrap();

        let mut got_hdr = [0u8; VSOCK_PKT_HDR_SIZE];
        test_ctx
            .map
            .read_slice(&mut got_hdr[..16], GuestAddress(0x0062_0000))
            .unwrap();
        test_ctx
            .map
            .read_slice(&mut got_hdr[16..], GuestAddress(0x0062_1000))
            .unwrap();
        assert_eq!(got_hdr, pkt.hdr());

        let mut got_payload = [0u8; 12];
        test_ctx
            .map
            .read_slice(&mut got_payload[..5], GuestAddress(0x0062_1000 + 28))
            .unwrap();
        test_ctx
            .map
            .read_slice(&mut got_payload[5..], GuestAddress(0x0062_2000))
            .unwrap();
        assert_eq!(&got_payload, b"scatter-rx!!");

        // 3-descriptor RX chain (44-byte header + 2 payload descriptors).
        guest_vq.dtable[0].set(0x0062_3000, VSOCK_PKT_HDR_SIZE as u32, write | next, 1);
        guest_vq.dtable[1].set(0x0062_4000, 4, write | next, 2);
        guest_vq.dtable[2].set(0x0062_5000, 4, write, 0);
        guest_vq.avail.ring[3].set(0);
        guest_vq.avail.idx.set(4);
        let mut pkt = VsockPacket::from_rx_virtq_head(
            &mut queue.pop_descriptor_chain(&*test_ctx.map).unwrap(),
            &test_ctx.mem,
            None,
        )
        .unwrap();
        pkt.set_len(8);
        pkt.copy_buf_from_slice(0, b"abcdefgh").unwrap();
        pkt.commit_hdr(&*test_ctx.map).unwrap();
        let mut part = [0u8; 4];
        test_ctx
            .map
            .read_slice(&mut part, GuestAddress(0x0062_4000))
            .unwrap();
        assert_eq!(&part, b"abcd");
        test_ctx
            .map
            .read_slice(&mut part, GuestAddress(0x0062_5000))
            .unwrap();
        assert_eq!(&part, b"efgh");

        // 3-descriptor RX chain rejects a read-only trailing descriptor.
        guest_vq.dtable[2].set(0x0062_5000, 4, 0, 0);
        guest_vq.avail.ring[4].set(0);
        guest_vq.avail.idx.set(5);
        assert!(matches!(
            VsockPacket::from_rx_virtq_head(
                &mut queue.pop_descriptor_chain(&*test_ctx.map).unwrap(),
                &test_ctx.mem,
                None,
            ),
            Err(VsockError::UnwritableDescriptor)
        ));
    }

    #[test]
    fn test_packet_hdr_accessors() {
        const SRC_CID: u64 = 1;
        const DST_CID: u64 = 2;
        const SRC_PORT: u32 = 3;
        const DST_PORT: u32 = 4;
        const LEN: u32 = 5;
        const TYPE: u16 = 6;
        const OP: u16 = 7;
        const FLAGS: u32 = 8;
        const BUF_ALLOC: u32 = 9;
        const FWD_CNT: u32 = 10;

        create_context!(test_ctx, handler_ctx);
        let mut pkt = VsockPacket::from_rx_virtq_head(
            &mut handler_ctx.handler.queues[0]
                .iter(&*test_ctx.map)
                .unwrap()
                .next()
                .unwrap(),
            &handler_ctx.handler.mem,
            None,
        )
        .unwrap();

        // Test field accessors.
        pkt.set_src_cid(SRC_CID)
            .set_dst_cid(DST_CID)
            .set_src_port(SRC_PORT)
            .set_dst_port(DST_PORT)
            .set_len(LEN)
            .set_type(TYPE)
            .set_op(OP)
            .set_flags(FLAGS)
            .set_buf_alloc(BUF_ALLOC)
            .set_fwd_cnt(FWD_CNT);

        assert_eq!(pkt.src_cid(), SRC_CID);
        assert_eq!(pkt.dst_cid(), DST_CID);
        assert_eq!(pkt.src_port(), SRC_PORT);
        assert_eq!(pkt.dst_port(), DST_PORT);
        assert_eq!(pkt.len(), LEN);
        assert_eq!(pkt.type_(), TYPE);
        assert_eq!(pkt.op(), OP);
        assert_eq!(pkt.flags(), FLAGS);
        assert_eq!(pkt.buf_alloc(), BUF_ALLOC);
        assert_eq!(pkt.fwd_cnt(), FWD_CNT);

        // Test individual flag setting.
        let flags = pkt.flags() | 0b1000;
        pkt.set_flag(0b1000);
        assert_eq!(pkt.flags(), flags);

        // Test packet header as-slice access.
        //

        assert_eq!(pkt.hdr().len(), VSOCK_PKT_HDR_SIZE);

        assert_eq!(
            SRC_CID,
            u64::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_SRC_CID))
        );
        assert_eq!(
            DST_CID,
            u64::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_DST_CID))
        );
        assert_eq!(
            SRC_PORT,
            u32::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_SRC_PORT))
        );
        assert_eq!(
            DST_PORT,
            u32::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_DST_PORT))
        );
        assert_eq!(LEN, u32::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_LEN)));
        assert_eq!(TYPE, u16::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_TYPE)));
        assert_eq!(OP, u16::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_OP)));
        assert_eq!(
            FLAGS,
            u32::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_FLAGS))
        );
        assert_eq!(
            BUF_ALLOC,
            u32::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_BUF_ALLOC))
        );
        assert_eq!(
            FWD_CNT,
            u32::from_le_bytes(hdr_field(pkt.hdr(), HDROFF_FWD_CNT))
        );

        assert_eq!(pkt.hdr_mut().len(), VSOCK_PKT_HDR_SIZE);
        for b in pkt.hdr_mut() {
            *b = 0;
        }
        assert_eq!(pkt.src_cid(), 0);
        assert_eq!(pkt.dst_cid(), 0);
        assert_eq!(pkt.src_port(), 0);
        assert_eq!(pkt.dst_port(), 0);
        assert_eq!(pkt.len(), 0);
        assert_eq!(pkt.type_(), 0);
        assert_eq!(pkt.op(), 0);
        assert_eq!(pkt.flags(), 0);
        assert_eq!(pkt.buf_alloc(), 0);
        assert_eq!(pkt.fwd_cnt(), 0);
    }

    #[test]
    fn test_packet_buf() {
        create_context!(test_ctx, handler_ctx);
        let mut pkt = VsockPacket::from_rx_virtq_head(
            &mut handler_ctx.handler.queues[0]
                .iter(&*test_ctx.map)
                .unwrap()
                .next()
                .unwrap(),
            &handler_ctx.handler.mem,
            None,
        )
        .unwrap();

        assert_eq!(
            pkt.buf_capacity().unwrap(),
            handler_ctx.guest_rxvq.dtable[1].len.get() as usize
        );

        let mut payload = vec![0u8; pkt.buf_capacity().unwrap()];
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte = (i % 0x100) as u8;
        }
        pkt.copy_buf_from_slice(0, &payload).unwrap();

        let mut actual = vec![0u8; payload.len()];
        pkt.copy_buf_to_slice(0, &mut actual).unwrap();
        assert_eq!(actual, payload);
    }

    #[test]
    fn test_tx_packet_data_uses_guest_memory() {
        create_context!(test_ctx, handler_ctx);
        set_pkt_len(8, &handler_ctx.guest_txvq.dtable[0], &*test_ctx.map);

        let data_gpa = handler_ctx.guest_txvq.dtable[1].addr.get();
        let original = [0x11_u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        test_ctx
            .map
            .write_slice(&original, GuestAddress(data_gpa))
            .unwrap();

        let pkt = VsockPacket::from_tx_virtq_head(
            &mut handler_ctx.handler.queues[1]
                .iter(&*test_ctx.map)
                .unwrap()
                .next()
                .unwrap(),
            &handler_ctx.handler.mem,
            None,
        )
        .unwrap();

        test_ctx
            .map
            .write_slice(&[0xff_u8; 8], GuestAddress(data_gpa))
            .unwrap();

        let mut data = [0u8; 8];
        pkt.copy_buf_to_slice(0, &mut data).unwrap();
        assert_eq!(data, [0xff_u8; 8]);
    }

    #[test]
    fn test_rx_packet_read_volatile_writes_to_guest() {
        create_context!(test_ctx, handler_ctx);
        let mut pkt = VsockPacket::from_rx_virtq_head(
            &mut handler_ctx.handler.queues[0]
                .iter(&*test_ctx.map)
                .unwrap()
                .next()
                .unwrap(),
            &handler_ctx.handler.mem,
            None,
        )
        .unwrap();

        let data_gpa = handler_ctx.guest_rxvq.dtable[1].addr.get();
        let mut before = [0u8; 6];
        test_ctx
            .map
            .read_slice(&mut before, GuestAddress(data_gpa))
            .unwrap();
        assert_eq!(&before, &[0u8; 6]);

        let payload = [0xab_u8, 0xcd, 0xef, 0x01, 0x23, 0x45];
        let mut reader = payload.as_slice();
        let read = pkt.read_volatile_from(&mut reader, payload.len()).unwrap();
        pkt.set_len(read as u32);

        let mut after = [0u8; 6];
        test_ctx
            .map
            .read_slice(&mut after, GuestAddress(data_gpa))
            .unwrap();
        assert_eq!(&after, &payload);
    }

    #[test]
    fn test_commit_hdr_allows_zero_length_packet() {
        create_context!(test_ctx, handler_ctx);
        let mut pkt = VsockPacket::from_rx_virtq_head(
            &mut handler_ctx.handler.queues[0]
                .iter(&*test_ctx.map)
                .unwrap()
                .next()
                .unwrap(),
            &handler_ctx.handler.mem,
            None,
        )
        .unwrap();

        assert_eq!(pkt.len(), 0);
        pkt.commit_hdr(&*test_ctx.map).unwrap();
    }

    #[test]
    fn test_commit_hdr_rejects_len_above_buf_capacity() {
        create_context!(test_ctx, handler_ctx);
        let mut pkt = VsockPacket::from_rx_virtq_head(
            &mut handler_ctx.handler.queues[0]
                .iter(&*test_ctx.map)
                .unwrap()
                .next()
                .unwrap(),
            &handler_ctx.handler.mem,
            None,
        )
        .unwrap();

        let cap = pkt.buf_capacity().unwrap() as u32;
        pkt.set_len(cap + 1);

        match pkt.commit_hdr(&*test_ctx.map) {
            Err(VsockError::InvalidPktLen(n)) => assert_eq!(n, cap + 1),
            other => panic!("expected InvalidPktLen, got {other:?}"),
        }
    }
}
