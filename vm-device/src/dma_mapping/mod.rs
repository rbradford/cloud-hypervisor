// Copyright © 2021 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 OR BSD-3-Clause

use std::error::Error as StdError;

use thiserror::Error;

bitflags::bitflags! {
    /// Device permissions for a DMA mapping.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct DmaMapFlags: u32 {
        /// Allow the device to read from the mapping.
        const READ = 1 << 0;
        /// Allow the device to write to the mapping.
        const WRITE = 1 << 1;
    }
}

/// A DMA mapping failure with its address context and original error source.
#[derive(Debug, Error)]
pub enum ExternalDmaMappingError {
    /// No guest memory region contains the address.
    #[error("Guest memory region not found: gpa={gpa:#x}")]
    RegionNotFound { gpa: u64 },
    /// The guest range cannot be accessed through a host mapping.
    #[error("Invalid guest range: gpa={gpa:#x}, size={size:#x}")]
    InvalidGuestRange { gpa: u64, size: u64 },
    /// The guest memory region has no backing file.
    #[error("Missing backing file: gpa={gpa:#x}")]
    MissingBackingFile { gpa: u64 },
    /// The offset within the backing file overflows.
    #[error("File offset overflow: file_offset={file_offset:#x}, region_offset={region_offset:#x}")]
    FileOffsetOverflow {
        file_offset: u64,
        region_offset: u64,
    },
    /// A memory range could not be mapped.
    #[error("Failed to map DMA range: iova={iova:#x}, gpa={gpa:#x}, size={size:#x}")]
    Map {
        iova: u64,
        gpa: u64,
        size: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
    /// The backend cannot restrict the device to the requested permissions.
    #[error(
        "Unsupported DMA map flags: iova={iova:#x}, gpa={gpa:#x}, size={size:#x}, flags={flags:?}"
    )]
    UnsupportedFlags {
        iova: u64,
        gpa: u64,
        size: u64,
        flags: DmaMapFlags,
    },
    /// A memory range could not be unmapped.
    #[error("Failed to unmap DMA range: iova={iova:#x}, size={size:#x}")]
    Unmap {
        iova: u64,
        size: u64,
        #[source]
        source: Box<dyn StdError + Send + Sync>,
    },
}

/// Trait to trigger DMA mapping updates for devices managed by virtio-iommu
///
/// Trait meant for triggering the DMA mapping update related to an external
/// device not managed fully through virtio. It is dedicated to virtio-iommu
/// in order to trigger the map update anytime the mapping is updated from the
/// guest.
pub trait ExternalDmaMapping: Send + Sync {
    /// Map a memory range for device reads and writes
    fn map(&self, iova: u64, gpa: u64, size: u64) -> Result<(), ExternalDmaMappingError>;

    /// Map a memory range with explicit device permissions.
    ///
    /// Empty flags are invalid. The default implementation delegates
    /// read/write mappings to [`Self::map`] and rejects restricted mappings.
    fn map_with_flags(
        &self,
        iova: u64,
        gpa: u64,
        size: u64,
        flags: DmaMapFlags,
    ) -> Result<(), ExternalDmaMappingError> {
        if flags != DmaMapFlags::READ | DmaMapFlags::WRITE {
            return Err(ExternalDmaMappingError::UnsupportedFlags {
                iova,
                gpa,
                size,
                flags,
            });
        }
        self.map(iova, gpa, size)
    }

    /// Unmap a memory range
    fn unmap(&self, iova: u64, size: u64) -> Result<(), ExternalDmaMappingError>;
}

#[cfg(test)]
mod tests {
    use std::assert_matches;
    use std::sync::Mutex;

    use super::*;

    struct ReadWriteOnly(Mutex<Vec<(u64, u64, u64)>>);

    impl ExternalDmaMapping for ReadWriteOnly {
        fn map(&self, iova: u64, gpa: u64, size: u64) -> Result<(), ExternalDmaMappingError> {
            self.0.lock().unwrap().push((iova, gpa, size));
            Ok(())
        }

        fn unmap(&self, _iova: u64, _size: u64) -> Result<(), ExternalDmaMappingError> {
            Ok(())
        }
    }

    #[test]
    fn default_map_with_flags_only_maps_read_write() {
        let backend = ReadWriteOnly(Mutex::new(Vec::new()));
        for flags in [DmaMapFlags::empty(), DmaMapFlags::READ, DmaMapFlags::WRITE] {
            assert_matches!(
                backend.map_with_flags(0x1000, 0x2000, 0x1000, flags),
                Err(ExternalDmaMappingError::UnsupportedFlags { .. })
            );
        }
        backend
            .map_with_flags(0x1000, 0x2000, 0x1000, DmaMapFlags::all())
            .unwrap();
        assert_eq!(*backend.0.lock().unwrap(), vec![(0x1000, 0x2000, 0x1000)]);
    }
}
