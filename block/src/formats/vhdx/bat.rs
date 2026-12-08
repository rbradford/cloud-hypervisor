// Copyright © 2021 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0

use std::os::unix::fs::FileExt;
use std::{io, result};

use thiserror::Error;

use super::header::RegionTableEntry;
use super::metadata::DiskSpec;
use crate::aligned_file::AlignedFile;

// Payload BAT Entry States
pub(super) const PAYLOAD_BLOCK_NOT_PRESENT: u64 = 0;
pub(super) const PAYLOAD_BLOCK_UNDEFINED: u64 = 1;
pub(super) const PAYLOAD_BLOCK_ZERO: u64 = 2;
pub(super) const PAYLOAD_BLOCK_UNMAPPED: u64 = 3;
pub(super) const PAYLOAD_BLOCK_FULLY_PRESENT: u64 = 6;
pub(super) const PAYLOAD_BLOCK_PARTIALLY_PRESENT: u64 = 7;

// Mask for the BAT state
pub(super) const BAT_STATE_BIT_MASK: u64 = 0x07;
// Mask for the offset within the file in units of 1 MB
pub(super) const BAT_FILE_OFF_MASK: u64 = 0xFFFFFFFFFFF00000;

#[derive(Error, Debug)]
pub enum VhdxBatError {
    #[error("Invalid BAT entry count")]
    InvalidEntryCount,
    #[error("BAT entry payload block extends past end of file")]
    PayloadPastEnd,
    #[error("Failed to read BAT entry")]
    ReadBat(#[source] io::Error),
    #[error("Failed to write BAT entry")]
    WriteBat(#[source] io::Error),
}

pub(super) type Result<T> = result::Result<T, VhdxBatError>;

#[derive(Default, Clone, Debug)]
pub(super) struct BatEntry(pub u64);

impl BatEntry {
    // Read all BAT entries presented on the disk and insert them to a vector
    pub(super) fn collect_bat_entries(
        f: &AlignedFile,
        disk_spec: &DiskSpec,
        bat_entry: &RegionTableEntry,
    ) -> Result<Vec<BatEntry>> {
        let entry_count = BatEntry::calculate_entries(
            disk_spec.block_size,
            disk_spec.virtual_disk_size,
            disk_spec.chunk_ratio,
        );
        let bat_bytes = entry_count
            .checked_mul(size_of::<BatEntry>() as u64)
            .ok_or(VhdxBatError::InvalidEntryCount)?;
        let bat_end = bat_entry
            .file_offset
            .checked_add(bat_bytes)
            .ok_or(VhdxBatError::InvalidEntryCount)?;
        if bat_bytes > u64::from(bat_entry.length) || bat_end > disk_spec.image_size {
            return Err(VhdxBatError::InvalidEntryCount);
        }

        let mut bat: Vec<BatEntry> = Vec::with_capacity(entry_count as usize);
        let offset = bat_entry.file_offset;
        for i in 0..entry_count {
            let mut entry = [0u8; size_of::<u64>()];
            f.read_exact_at(&mut entry, offset + i * size_of::<u64>() as u64)
                .map_err(VhdxBatError::ReadBat)?;
            let raw_entry = u64::from_le_bytes(entry);
            if raw_entry & BAT_STATE_BIT_MASK == PAYLOAD_BLOCK_FULLY_PRESENT
                && (raw_entry & BAT_FILE_OFF_MASK).saturating_add(disk_spec.block_size as u64)
                    > disk_spec.image_size
            {
                return Err(VhdxBatError::PayloadPastEnd);
            }
            bat.insert(i as usize, BatEntry(raw_entry));
        }

        Ok(bat)
    }

    // Calculate the number of entries in the BAT
    fn calculate_entries(block_size: u32, virtual_disk_size: u64, chunk_ratio: u64) -> u64 {
        let data_blocks_count = virtual_disk_size.div_ceil(block_size as u64);
        data_blocks_count + (data_blocks_count - 1) / chunk_ratio
    }

    // Routine for writing BAT entries to the disk
    pub(super) fn write_bat_entries(
        f: &AlignedFile,
        bat_offset: u64,
        bat_entries: &[BatEntry],
    ) -> Result<()> {
        for (i, bat_entry) in bat_entries.iter().enumerate() {
            let buf = bat_entry.0.to_le_bytes();
            f.write_all_at(&buf, bat_offset + (i * size_of::<u64>()) as u64)
                .map_err(VhdxBatError::WriteBat)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use vmm_sys_util::tempfile::TempFile;
    use zerocopy::FromBytes;

    use super::*;

    #[test]
    fn collect_bat_rejects_entries_beyond_image_size() {
        let file = TempFile::new().unwrap().into_file();
        file.set_len(4096).unwrap();
        let aligned = AlignedFile::new(file, false);
        let spec = DiskSpec {
            image_size: 4096,
            block_size: 1 << 20,
            virtual_disk_size: 64 << 40,
            chunk_ratio: 1 << 23,
            ..Default::default()
        };
        let mut raw = [0u8; size_of::<RegionTableEntry>()];
        raw[16..24].copy_from_slice(&(1u64 << 20).to_le_bytes());
        raw[24..28].copy_from_slice(&u32::MAX.to_le_bytes());
        let bat_region = RegionTableEntry::read_from_bytes(&raw).unwrap();

        assert!(matches!(
            BatEntry::collect_bat_entries(&aligned, &spec, &bat_region),
            Err(VhdxBatError::InvalidEntryCount)
        ));
    }
}
