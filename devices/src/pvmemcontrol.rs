// Copyright © 2024 Google LLC
//
// SPDX-License-Identifier: Apache-2.0
//

use std::any::Any;
use std::collections::{BTreeSet, HashMap};
use std::ffi::CString;
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Barrier};
use std::{fmt, io, mem, ptr, result};

use anyhow::anyhow;
use log::{debug, warn};
use pci::{
    BarReprogrammingParams, PCI_CONFIGURATION_ID, PciBarConfiguration, PciBarPrefetchable,
    PciBarRegionType, PciBdf, PciClassCode, PciConfiguration, PciDevice, PciDeviceError,
    PciHeaderType, PciSubclass, UNASSIGNED_BAR_ADDRESS,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use vm_allocator::GuestMemory;
use vm_allocator::page_size::get_page_size;
use vm_device::Resource;
use vm_memory::bitmap::Bitmap;
use vm_memory::{
    Bytes, GuestAddress, GuestAddressSpace, GuestMemoryBackend, GuestMemoryError,
    GuestMemoryRegion, VolatileMemory,
};
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use zerocopy::little_endian::{U32 as Le32, U64 as Le64};
use zerocopy::{FromBytes, FromZeros, Immutable, IntoBytes};

const PVMEMCONTROL_VENDOR_ID: u16 = 0x1ae0;
const PVMEMCONTROL_DEVICE_ID: u16 = 0x0087;

const PVMEMCONTROL_SUBSYSTEM_VENDOR_ID: u16 = 0x1ae0;
const PVMEMCONTROL_SUBSYSTEM_ID: u16 = 0x011F;

const MAJOR_VERSION: u64 = 1;
const MINOR_VERSION: u64 = 0;
const MAX_CONNECTIONS: usize = 4096;
const MAX_MODIFIED_VMAS: usize = 1024;

#[derive(Error, Debug)]
pub enum Error {
    // device errors
    #[error("Guest gave us bad memory addresses")]
    GuestMemory(#[source] GuestMemoryError),
    #[error("Guest sent us invalid request")]
    InvalidRequest,
    #[error("Guest sent us invalid connection: {0}")]
    InvalidConnection(u32),

    // pvmemcontrol errors
    #[error("Unknown function code: {0}")]
    UnknownFunctionCode(u64),
    #[error("Libc call fail")]
    LibcFail(#[source] io::Error),
    #[error("Failed to retrieve PciConfigurationState")]
    RetrievePciConfigurationState(#[source] MigratableError),
    #[error("Failed to restore PvmemcontrolDevice state")]
    RestoreState(#[source] MigratableError),
}

#[derive(Copy, Clone)]
enum PvmemcontrolSubclass {
    Other = 0x80,
}

impl PciSubclass for PvmemcontrolSubclass {
    fn get_register_value(&self) -> u8 {
        *self as u8
    }
}

/// commands have 0 as the most significant byte
#[repr(u32)]
#[derive(PartialEq, Eq, Copy, Clone, Immutable, IntoBytes)]
enum PvmemcontrolTransportCommand {
    Reset = 0x060f_e6d2,
    Register = 0x0e35_9539,
    Ready = 0x0ca8_d227,
    Disconnect = 0x030f_5da0,
    Ack = 0x03cf_5196,
    Error = 0x01fb_a249,
}

impl TryFrom<u32> for PvmemcontrolTransportCommand {
    type Error = ();

    // `Self::Error` would be ambiguous with the `Error` variant.
    fn try_from(value: u32) -> Result<Self, ()> {
        Ok(match value {
            0x060f_e6d2 => Self::Reset,
            0x0e35_9539 => Self::Register,
            0x0ca8_d227 => Self::Ready,
            0x030f_5da0 => Self::Disconnect,
            0x03cf_5196 => Self::Ack,
            0x01fb_a249 => Self::Error,
            _ => return Err(()),
        })
    }
}

#[repr(C, align(8))]
#[derive(Copy, Clone)]
struct PvmemcontrolTransportRegister {
    buf_phys_addr: Le64,
}

#[repr(transparent)]
#[derive(Default, Copy, Clone, FromBytes, Immutable, IntoBytes)]
struct PvmemcontrolTransportPayload {
    value: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Immutable, IntoBytes)]
struct PvmemcontrolTransport {
    payload: PvmemcontrolTransportPayload,
    command: PvmemcontrolTransportCommand,
    _padding: u32,
}

const PVMEMCONTROL_DEVICE_MMIO_SIZE: u64 = size_of::<PvmemcontrolTransport>() as u64;

impl PvmemcontrolTransport {
    fn ack() -> Self {
        PvmemcontrolTransport {
            payload: PvmemcontrolTransportPayload::default(),
            command: PvmemcontrolTransportCommand::Ack,
            _padding: 0,
        }
    }

    fn error() -> Self {
        PvmemcontrolTransport {
            payload: PvmemcontrolTransportPayload::default(),
            command: PvmemcontrolTransportCommand::Error,
            _padding: 0,
        }
    }

    fn register_response(command: u32) -> Self {
        PvmemcontrolTransport {
            payload: PvmemcontrolTransportPayload {
                value: u64::from(command).to_le(),
            },
            command: PvmemcontrolTransportCommand::Ack,
            _padding: 0,
        }
    }

    fn as_register(self) -> PvmemcontrolTransportRegister {
        PvmemcontrolTransportRegister {
            buf_phys_addr: u64::from_le(self.payload.value).into(),
        }
    }
}

#[repr(u64)]
#[derive(Copy, Clone, Debug)]
enum FunctionCode {
    Info = 0,
    Dontneed = 1,
    Remove = 2,
    Free = 3,
    Pageout = 4,
    Dontdump = 5,
    SetVMAAnonName = 6,
    Mlock = 7,
    Munlock = 8,
    MprotectNone = 9,
    MprotectR = 10,
    MprotectW = 11,
    MprotectRW = 12,
    Mergeable = 13,
    Unmergeable = 14,
    Hugepage = 15,
    NoHugepage = 16,
    DontneedLockedBatch = 17,
    DontneedLocked = 18,
}

impl TryFrom<u64> for FunctionCode {
    type Error = ();

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => Self::Info,
            1 => Self::Dontneed,
            2 => Self::Remove,
            3 => Self::Free,
            4 => Self::Pageout,
            5 => Self::Dontdump,
            6 => Self::SetVMAAnonName,
            7 => Self::Mlock,
            8 => Self::Munlock,
            9 => Self::MprotectNone,
            10 => Self::MprotectR,
            11 => Self::MprotectW,
            12 => Self::MprotectRW,
            13 => Self::Mergeable,
            14 => Self::Unmergeable,
            15 => Self::Hugepage,
            16 => Self::NoHugepage,
            17 => Self::DontneedLockedBatch,
            18 => Self::DontneedLocked,
            _ => return Err(()),
        })
    }
}

#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
struct PvmemcontrolIovec {
    iov_base: Le64,
    iov_len: Le64,
}

#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default, FromBytes, Immutable, IntoBytes)]
struct PvmemcontrolReq {
    func_code: Le64,
    addr: Le64,
    length: Le64,
    arg: Le64,
}

#[repr(C, align(8))]
#[derive(Copy, Clone, Default, FromBytes, Immutable, IntoBytes)]
struct PvmemcontrolResp {
    ret_errno: Le32,
    ret_code: Le32,
    ret_value: Le64,
    arg0: Le64,
    arg1: Le64,
}

impl fmt::Debug for PvmemcontrolResp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let PvmemcontrolResp {
            ret_errno,
            ret_code,
            ..
        } = self;
        write!(
            f,
            "PvmemcontrolResp {{ ret_errno: {}, ret_code: {}, .. }}",
            ret_errno.get(),
            ret_code.get()
        )
    }
}

/// The guest connections start at 0x8000_0000, which has a leading 1 in
/// the most significant byte, this ensures it does not conflict with
/// any of the transport commands
#[derive(Hash, Clone, Copy, PartialEq, Eq, Debug)]
pub struct GuestConnection {
    command: u32,
}

impl Default for GuestConnection {
    fn default() -> Self {
        GuestConnection::new(0x8000_0000)
    }
}

impl GuestConnection {
    fn new(command: u32) -> Self {
        Self { command }
    }

    fn next(&self) -> Self {
        let GuestConnection { command } = *self;

        if command == u32::MAX {
            GuestConnection::default()
        } else {
            GuestConnection::new(command + 1)
        }
    }
}

impl TryFrom<u32> for GuestConnection {
    type Error = Error;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        if (value & 0x8000_0000) != 0 {
            Ok(GuestConnection::new(value))
        } else {
            Err(Error::InvalidConnection(value))
        }
    }
}

struct PercpuInitState {
    port_buf_map: HashMap<GuestConnection, GuestAddress>,
    next_conn: GuestConnection,
}

impl PercpuInitState {
    fn new() -> Self {
        PercpuInitState {
            port_buf_map: HashMap::new(),
            next_conn: GuestConnection::default(),
        }
    }
}

enum PvmemcontrolState {
    PercpuInit(PercpuInitState),
    Ready(HashMap<GuestConnection, GuestAddress>),
    Broken,
}

#[derive(Serialize, Deserialize)]
struct PvmemcontrolDeviceState {
    payload: u64,
    command: u32,
    state: PvmemcontrolDeviceMode,
}

#[derive(Serialize, Deserialize)]
enum PvmemcontrolDeviceMode {
    PercpuInit {
        port_buf_map: Vec<(u32, u64)>,
        next_conn: u32,
    },
    Ready {
        port_buf_map: Vec<(u32, u64)>,
    },
    Broken,
}

pub struct PvmemcontrolDevice {
    id: String,
    bdf: PciBdf,
    configuration: PciConfiguration,
    mem: GuestMemory,
    transport: PvmemcontrolTransport,
    state: PvmemcontrolState,
    modified_vmas: BTreeSet<(u64, u64)>,
}

impl PvmemcontrolDevice {
    pub fn new(
        id: String,
        bdf: PciBdf,
        mem: GuestMemory,
        snapshot: Option<&Snapshot>,
    ) -> Result<Self, Error> {
        let pci_configuration_state = vm_migration::state_from_id(snapshot, PCI_CONFIGURATION_ID)
            .map_err(Error::RetrievePciConfigurationState)?;

        let configuration = PciConfiguration::new(
            PVMEMCONTROL_VENDOR_ID,
            PVMEMCONTROL_DEVICE_ID,
            0x1,
            PciClassCode::BaseSystemPeripheral,
            &PvmemcontrolSubclass::Other,
            None,
            PciHeaderType::Device,
            PVMEMCONTROL_SUBSYSTEM_VENDOR_ID,
            PVMEMCONTROL_SUBSYSTEM_ID,
            None,
            pci_configuration_state,
        );

        let saved_state: Option<PvmemcontrolDeviceState> = snapshot
            .map(|s| s.to_state::<Option<PvmemcontrolDeviceState>>())
            .transpose()
            .map_err(Error::RestoreState)?
            .flatten();

        let (transport, state) = if let Some(saved) = saved_state {
            Self::restore_state(&mem, saved)?
        } else {
            Self::error_state()
        };

        Ok(PvmemcontrolDevice {
            id,
            bdf,
            configuration,
            mem,
            transport,
            state,
            modified_vmas: BTreeSet::new(),
        })
    }

    fn serialize_port_buf_map(map: &HashMap<GuestConnection, GuestAddress>) -> Vec<(u32, u64)> {
        let mut entries: Vec<(u32, u64)> = map
            .iter()
            .map(|(conn, addr)| (conn.command, addr.0))
            .collect();
        entries.sort_unstable_by_key(|&(conn, _)| conn);
        entries
    }

    fn restore_port_buf_map(
        mem: &GuestMemory,
        entries: Vec<(u32, u64)>,
    ) -> Result<HashMap<GuestConnection, GuestAddress>, Error> {
        if entries.len() > MAX_CONNECTIONS {
            return Err(Error::RestoreState(MigratableError::Restore(anyhow!(
                "Too many pvmemcontrol connections: {}",
                entries.len()
            ))));
        }
        let min_buf_len = size_of::<PvmemcontrolResp>().max(size_of::<PvmemcontrolReq>());
        let memory = mem.memory();
        let mut map = HashMap::with_capacity(entries.len());
        for (raw_conn, raw_addr) in entries {
            let conn = GuestConnection::try_from(raw_conn)
                .map_err(|e| Error::RestoreState(MigratableError::Restore(anyhow!("{e}"))))?;
            let addr = GuestAddress(raw_addr);
            if !memory.check_range(addr, min_buf_len) {
                return Err(Error::RestoreState(MigratableError::Restore(anyhow!(
                    "Invalid pvmemcontrol buffer address: {:#x}",
                    addr.0
                ))));
            }
            map.insert(conn, addr);
        }
        Ok(map)
    }

    fn state(&self) -> PvmemcontrolDeviceState {
        let state = match &self.state {
            PvmemcontrolState::PercpuInit(init) => PvmemcontrolDeviceMode::PercpuInit {
                port_buf_map: Self::serialize_port_buf_map(&init.port_buf_map),
                next_conn: init.next_conn.command,
            },
            PvmemcontrolState::Ready(map) => PvmemcontrolDeviceMode::Ready {
                port_buf_map: Self::serialize_port_buf_map(map),
            },
            PvmemcontrolState::Broken => PvmemcontrolDeviceMode::Broken,
        };
        PvmemcontrolDeviceState {
            payload: self.transport.payload.value,
            command: self.transport.command as u32,
            state,
        }
    }

    fn restore_state(
        mem: &GuestMemory,
        saved: PvmemcontrolDeviceState,
    ) -> Result<(PvmemcontrolTransport, PvmemcontrolState), Error> {
        let command = PvmemcontrolTransportCommand::try_from(saved.command).map_err(|()| {
            Error::RestoreState(MigratableError::Restore(anyhow!(
                "Invalid pvmemcontrol transport command: {:#x}",
                saved.command
            )))
        })?;
        let transport = PvmemcontrolTransport {
            payload: PvmemcontrolTransportPayload {
                value: saved.payload,
            },
            command,
            _padding: 0,
        };
        let state = match saved.state {
            PvmemcontrolDeviceMode::PercpuInit {
                port_buf_map,
                next_conn,
            } => {
                let port_buf_map = Self::restore_port_buf_map(mem, port_buf_map)?;
                let next_conn = GuestConnection::try_from(next_conn)
                    .map_err(|e| Error::RestoreState(MigratableError::Restore(anyhow!("{e}"))))?;
                PvmemcontrolState::PercpuInit(PercpuInitState {
                    port_buf_map,
                    next_conn,
                })
            }
            PvmemcontrolDeviceMode::Ready { port_buf_map } => {
                PvmemcontrolState::Ready(Self::restore_port_buf_map(mem, port_buf_map)?)
            }
            PvmemcontrolDeviceMode::Broken => PvmemcontrolState::Broken,
        };
        Ok((transport, state))
    }

    fn register_percpu_buf(
        guest_memory: &GuestMemory,
        mut state: PercpuInitState,
        PvmemcontrolTransportRegister { buf_phys_addr }: PvmemcontrolTransportRegister,
    ) -> (PvmemcontrolTransport, PvmemcontrolState) {
        // access to this address is checked
        let buf_phys_addr = GuestAddress(buf_phys_addr.into());
        if !guest_memory.memory().check_range(
            buf_phys_addr,
            size_of::<PvmemcontrolResp>().max(size_of::<PvmemcontrolReq>()),
        ) {
            warn!("guest sent invalid phys addr {:#x}", buf_phys_addr.0);
            return Self::error_state();
        }

        if state.port_buf_map.len() >= MAX_CONNECTIONS {
            warn!("pvmemcontrol connection limit ({MAX_CONNECTIONS}) reached");
            return Self::error_state();
        }

        let conn = {
            // find an available port+byte combination, and fail if full
            let mut next_conn = state.next_conn;
            while state.port_buf_map.contains_key(&next_conn) {
                next_conn = next_conn.next();
                if next_conn == state.next_conn {
                    warn!("connections exhausted");
                    return Self::error_state();
                }
            }
            next_conn
        };
        state.next_conn = conn.next();
        state.port_buf_map.insert(conn, buf_phys_addr);

        // inform guest of the connection
        let response = PvmemcontrolTransport::register_response(conn.command);

        (response, PvmemcontrolState::PercpuInit(state))
    }

    fn reset_state() -> (PvmemcontrolTransport, PvmemcontrolState) {
        (
            PvmemcontrolTransport::ack(),
            PvmemcontrolState::PercpuInit(PercpuInitState::new()),
        )
    }

    fn error_state() -> (PvmemcontrolTransport, PvmemcontrolState) {
        (PvmemcontrolTransport::error(), PvmemcontrolState::Broken)
    }

    fn ready_state(
        PercpuInitState { port_buf_map, .. }: PercpuInitState,
    ) -> (PvmemcontrolTransport, PvmemcontrolState) {
        (
            PvmemcontrolTransport::ack(),
            PvmemcontrolState::Ready(port_buf_map),
        )
    }

    fn run_command(&mut self, command: PvmemcontrolTransportCommand) {
        let state = mem::replace(&mut self.state, PvmemcontrolState::Broken);

        (self.transport, self.state) = match command {
            PvmemcontrolTransportCommand::Reset => Self::reset_state(),
            PvmemcontrolTransportCommand::Register => {
                if let PvmemcontrolState::PercpuInit(state) = state {
                    Self::register_percpu_buf(&self.mem, state, self.transport.as_register())
                } else {
                    debug!("received register without reset");
                    Self::error_state()
                }
            }
            PvmemcontrolTransportCommand::Ready => {
                if let PvmemcontrolState::PercpuInit(state) = state {
                    Self::ready_state(state)
                } else {
                    debug!("received ready without reset");
                    Self::error_state()
                }
            }
            PvmemcontrolTransportCommand::Disconnect => Self::error_state(),
            PvmemcontrolTransportCommand::Ack => {
                debug!("received ack as command");
                Self::error_state()
            }
            PvmemcontrolTransportCommand::Error => {
                debug!("received error as command");
                Self::error_state()
            }
        }
    }

    /// read from the transport
    fn read_transport(&self, offset: u64, data: &mut [u8]) {
        self.transport
            .as_bytes()
            .iter()
            .skip(offset as usize)
            .zip(data.iter_mut())
            .for_each(|(src, dest)| *dest = *src);
    }

    /// can only write to transport payload
    /// command is a special register that needs separate dispatching
    fn write_transport(&mut self, offset: u64, data: &[u8]) {
        self.transport
            .payload
            .as_mut_bytes()
            .iter_mut()
            .skip(offset as usize)
            .zip(data.iter())
            .for_each(|(dest, src)| *dest = *src);
    }

    fn find_connection(&self, conn: GuestConnection) -> Option<GuestAddress> {
        match &self.state {
            PvmemcontrolState::Ready(map) => map.get(&conn).copied(),
            _ => None,
        }
    }

    /// f is called with the host address of `range_base` and only when
    /// [`range_base`, `range_base` + `range_len`) is present in the guest
    fn operate_on_memory_range<F>(
        &self,
        addr: u64,
        length: u64,
        mark_dirty: bool,
        f: F,
    ) -> result::Result<(), Error>
    where
        F: FnOnce(*mut libc::c_void, usize) -> libc::c_int,
    {
        let memory = self.mem.memory();
        let range_base = GuestAddress(addr);
        let range_len = usize::try_from(length).map_err(|_| Error::InvalidRequest)?;

        // assume guest memory is not interleaved with vmm memory on the host.
        let Ok(slice) = memory.get_slice(range_base, range_len) else {
            return Err(Error::GuestMemory(GuestMemoryError::InvalidGuestAddress(
                range_base,
            )));
        };
        assert!(slice.len() >= range_len);
        let res = f(slice.ptr_guard_mut().as_ptr().cast(), slice.len());
        if res != 0 {
            return Err(Error::LibcFail(io::Error::last_os_error()));
        }
        if mark_dirty {
            slice.bitmap().mark_dirty(0, slice.len());
        }
        Ok(())
    }

    fn madvise(&self, addr: u64, length: u64, advice: libc::c_int) -> result::Result<(), Error> {
        if length == 0 {
            return Ok(());
        }

        // If discarding and backed by a file (shared=on / memfd), punch hole via fallocate
        if advice == libc::MADV_DONTNEED || advice == libc::MADV_DONTNEED_LOCKED {
            let memory = self.mem.memory();
            let range_base = GuestAddress(addr);
            let range_len = usize::try_from(length).map_err(|_| Error::InvalidRequest)?;

            let region = memory.find_region(range_base).ok_or(Error::GuestMemory(
                GuestMemoryError::InvalidGuestAddress(range_base),
            ))?;
            // `find_region` guarantees range_base lies in the region.
            let offset = range_base.0 - region.start_addr().0;
            // Keep the hole inside this region's part of the backing file.
            if length > region.len() - offset {
                return Err(Error::GuestMemory(GuestMemoryError::InvalidGuestAddress(
                    range_base,
                )));
            }
            if let Some(f_off) = region.file_offset() {
                // SAFETY: FFI call with valid arguments
                let res = unsafe {
                    libc::fallocate64(
                        f_off.file().as_raw_fd(),
                        libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                        (offset + f_off.start()) as libc::off64_t,
                        range_len as libc::off64_t,
                    )
                };
                if res != 0 {
                    return Err(Error::LibcFail(io::Error::last_os_error()));
                }
                region.bitmap().mark_dirty(offset as usize, range_len);
            }
        }

        let mark_dirty = matches!(
            advice,
            libc::MADV_DONTNEED | libc::MADV_DONTNEED_LOCKED | libc::MADV_REMOVE
        );

        // SAFETY: [`base`, `base` + `len`) is guest memory
        self.operate_on_memory_range(addr, length, mark_dirty, |base, len| unsafe {
            libc::madvise(base, len, advice)
        })
    }

    // Issues `MADV_DONTNEED_LOCKED` on each memory range in the
    // `PvmemcontrolIovec` array at GPA `addr` with `length` entries.
    fn madvise_dontneed_locked_batch(&self, addr: u64, length: u64) -> result::Result<(), Error> {
        if length == 0 {
            return Ok(());
        }

        let memory = self.mem.memory();
        let range_base = GuestAddress(addr);
        let region = memory.find_region(range_base).ok_or(Error::GuestMemory(
            GuestMemoryError::InvalidGuestAddress(range_base),
        ))?;
        let offset = (range_base.0 - region.start_addr().0) as usize;
        let array_ref = region
            .get_array_ref::<[u64; 2]>(offset, length as usize)
            .map_err(|e| Error::GuestMemory(e.into()))?;

        for i in 0..array_ref.len() {
            let bytes = array_ref.load(i);
            let entry = PvmemcontrolIovec::read_from_bytes(bytes.as_bytes()).unwrap();
            self.madvise(
                entry.iov_base.get(),
                entry.iov_len.get(),
                libc::MADV_DONTNEED_LOCKED,
            )?;
        }
        Ok(())
    }

    fn mlock(&self, addr: u64, length: u64, on_fault: bool) -> result::Result<(), Error> {
        // SAFETY: [`base`, `base` + `len`) is guest memory
        self.operate_on_memory_range(addr, length, false, |base, len| unsafe {
            libc::mlock2(base, len, if on_fault { libc::MLOCK_ONFAULT } else { 0 })
        })
    }

    fn munlock(&self, addr: u64, length: u64) -> result::Result<(), Error> {
        // SAFETY: [`base`, `base` + `len`) is guest memory
        self.operate_on_memory_range(addr, length, false, |base, len| unsafe {
            libc::munlock(base, len)
        })
    }

    fn mprotect(
        &self,
        addr: u64,
        length: u64,
        protection: libc::c_int,
    ) -> result::Result<(), Error> {
        // SAFETY: [`base`, `base` + `len`) is guest memory
        self.operate_on_memory_range(addr, length, false, |base, len| unsafe {
            libc::mprotect(base, len, protection)
        })
    }

    fn set_vma_anon_name(&self, addr: u64, length: u64, name: u64) -> result::Result<(), Error> {
        let name = (name != 0).then(|| CString::new(format!("pvmemcontrol-{name}")).unwrap());
        let name_ptr = if let Some(name) = &name {
            name.as_ptr()
        } else {
            ptr::null()
        };
        debug!("addr {addr:X} length {length} name {name:?}");

        // SAFETY: [`base`, `base` + `len`) is guest memory
        self.operate_on_memory_range(addr, length, false, |base, len| unsafe {
            libc::prctl(
                libc::PR_SET_VMA,
                libc::PR_SET_VMA_ANON_NAME,
                base,
                len,
                name_ptr,
            )
        })
    }

    fn vma_range(addr: u64, length: u64) -> Option<(u64, u64)> {
        if length == 0 {
            return None;
        }
        let page_size = get_page_size() as u64;
        let start = addr & !(page_size - 1);
        let end = addr
            .checked_add(length)?
            .checked_next_multiple_of(page_size)?;
        Some((start, end))
    }

    fn operate_vma<F>(
        &mut self,
        addr: u64,
        length: u64,
        revert: bool,
        op: F,
    ) -> result::Result<(), Error>
    where
        F: FnOnce(&Self) -> result::Result<(), Error>,
    {
        let Some(range) = Self::vma_range(addr, length) else {
            return op(self);
        };

        let has_covered = revert
            && self
                .modified_vmas
                .iter()
                .any(|&(s, e)| s >= range.0 && e <= range.1);
        let tracked = self.modified_vmas.contains(&range);
        if !has_covered && !tracked && self.modified_vmas.len() >= MAX_MODIFIED_VMAS {
            return Err(Error::LibcFail(io::Error::from_raw_os_error(libc::ENOMEM)));
        }

        op(self)?;

        if has_covered {
            self.modified_vmas
                .retain(|&(s, e)| s < range.0 || e > range.1);
        } else if !tracked {
            self.modified_vmas.insert(range);
        }

        Ok(())
    }

    fn process_request(
        &mut self,
        func_code: FunctionCode,
        addr: u64,
        length: u64,
        arg: u64,
    ) -> Result<PvmemcontrolResp, Error> {
        let result = match func_code {
            FunctionCode::Info => {
                return Ok(PvmemcontrolResp {
                    ret_errno: 0.into(),
                    ret_code: 0.into(),
                    ret_value: get_page_size().into(),
                    arg0: MAJOR_VERSION.into(),
                    arg1: MINOR_VERSION.into(),
                });
            }
            FunctionCode::Dontneed => self.madvise(addr, length, libc::MADV_DONTNEED),
            FunctionCode::Remove => self.madvise(addr, length, libc::MADV_REMOVE),
            FunctionCode::Free => self.madvise(addr, length, libc::MADV_FREE),
            FunctionCode::Pageout => self.madvise(addr, length, libc::MADV_PAGEOUT),
            FunctionCode::Dontdump => self.operate_vma(addr, length, false, |s| {
                s.madvise(addr, length, libc::MADV_DONTDUMP)
            }),
            FunctionCode::SetVMAAnonName => self.operate_vma(addr, length, arg == 0, |s| {
                s.set_vma_anon_name(addr, length, arg)
            }),
            FunctionCode::Mlock => {
                let onfault = (arg as libc::c_uint) & libc::MLOCK_ONFAULT != 0;
                self.operate_vma(addr, length, false, |s| s.mlock(addr, length, onfault))
            }
            FunctionCode::Munlock => {
                self.operate_vma(addr, length, true, |s| s.munlock(addr, length))
            }
            FunctionCode::MprotectNone | FunctionCode::MprotectR | FunctionCode::MprotectW => {
                Err(Error::UnknownFunctionCode(func_code as u64))
            }
            FunctionCode::MprotectRW => self.operate_vma(addr, length, true, |s| {
                s.mprotect(addr, length, libc::PROT_READ | libc::PROT_WRITE)
            }),
            FunctionCode::Mergeable => self.operate_vma(addr, length, false, |s| {
                s.madvise(addr, length, libc::MADV_MERGEABLE)
            }),
            FunctionCode::Unmergeable => self.operate_vma(addr, length, true, |s| {
                s.madvise(addr, length, libc::MADV_UNMERGEABLE)
            }),
            FunctionCode::Hugepage => self.operate_vma(addr, length, false, |s| {
                s.madvise(addr, length, libc::MADV_HUGEPAGE)
            }),
            FunctionCode::NoHugepage => self.operate_vma(addr, length, true, |s| {
                s.madvise(addr, length, libc::MADV_NOHUGEPAGE)
            }),
            FunctionCode::DontneedLockedBatch => self.madvise_dontneed_locked_batch(addr, length),
            FunctionCode::DontneedLocked => self.madvise(addr, length, libc::MADV_DONTNEED_LOCKED),
        };
        result.map(|_| PvmemcontrolResp::default())
    }

    fn handle_request(
        &mut self,
        PvmemcontrolReq {
            func_code,
            addr,
            length,
            arg,
        }: PvmemcontrolReq,
    ) -> Result<PvmemcontrolResp, Error> {
        let (func_code, addr, length, arg) = (func_code.get(), addr.get(), length.get(), arg.get());

        let resp_or_err = FunctionCode::try_from(func_code)
            .map_err(|_| Error::UnknownFunctionCode(func_code))
            .and_then(|func_code| self.process_request(func_code, addr, length, arg));

        let resp = match resp_or_err {
            Ok(resp) => resp,
            Err(e) => match e {
                Error::LibcFail(err) => PvmemcontrolResp {
                    ret_errno: (err.raw_os_error().unwrap_or(libc::EFAULT) as u32).into(),
                    ret_code: 0u32.into(),
                    ..Default::default()
                },
                Error::UnknownFunctionCode(func_code) => PvmemcontrolResp {
                    ret_errno: (libc::EOPNOTSUPP as u32).into(),
                    ret_code: (func_code as u32).into(),
                    ..Default::default()
                },
                Error::GuestMemory(err) => {
                    warn!("{err}");
                    PvmemcontrolResp {
                        ret_errno: (libc::EINVAL as u32).into(),
                        ret_code: (func_code as u32).into(),
                        ..Default::default()
                    }
                }
                // device error, stop responding
                other => return Err(other),
            },
        };
        Ok(resp)
    }

    fn handle_pvmemcontrol_request(&mut self, guest_addr: GuestAddress) {
        let mut request = PvmemcontrolReq::new_zeroed();
        if self
            .mem
            .memory()
            .read_slice(request.as_mut_bytes(), guest_addr)
            .is_err()
        {
            debug!("cannot read from guest address {:#x}", guest_addr.0);
            return;
        }

        let response: PvmemcontrolResp = match self.handle_request(request) {
            Ok(x) => x,
            Err(e) => {
                warn!("cannot process request {request:?} with error {e}");
                return;
            }
        };

        if self
            .mem
            .memory()
            .write_slice(response.as_bytes(), guest_addr)
            .is_err()
        {
            debug!("cannot write to guest address {:#x}", guest_addr.0);
        }
    }

    fn handle_guest_write(&mut self, offset: u64, data: &[u8]) {
        if offset as usize != mem::offset_of!(PvmemcontrolTransport, command) {
            if data.len() != 4 && data.len() != 8 {
                debug!("guest write is not 4 or 8 bytes long");
                return;
            }
            self.write_transport(offset, data);
            return;
        }
        let data = if data.len() == 4 {
            let mut d = [0u8; 4];
            d.iter_mut()
                .zip(data.iter())
                .for_each(|(d, data)| *d = *data);
            d
        } else {
            debug!("guest write with non u32 at command register");
            return;
        };
        let data_cmd = u32::from_le_bytes(data);
        let command = PvmemcontrolTransportCommand::try_from(data_cmd);

        match command {
            Ok(command) => self.run_command(command),
            Err(_) => {
                GuestConnection::try_from(data_cmd)
                    .and_then(|conn| {
                        self.find_connection(conn)
                            .ok_or(Error::InvalidConnection(conn.command))
                    })
                    .map_or_else(
                        |err| warn!("{err}"),
                        |gpa| self.handle_pvmemcontrol_request(gpa),
                    );
            }
        }
    }

    fn handle_guest_read(&self, offset: u64, data: &mut [u8]) {
        self.read_transport(offset, data);
    }
}

impl PciDevice for PvmemcontrolDevice {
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

    fn restore_bar_addr(&mut self, params: &BarReprogrammingParams) {
        self.configuration.restore_bar_addr(params);
    }

    fn read_bar(&mut self, _bar_idx: usize, offset: u64, data: &mut [u8]) {
        self.handle_guest_read(offset, data);
    }

    fn write_bar(&mut self, _bar_idx: usize, offset: u64, data: &[u8]) -> Option<Arc<Barrier>> {
        self.handle_guest_write(offset, data);
        None
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    fn id(&self) -> Option<String> {
        Some(self.id.clone())
    }

    fn bdf(&self) -> PciBdf {
        self.bdf
    }

    fn configure_bars(
        &mut self,
        resources: Option<Vec<Resource>>,
    ) -> Result<Vec<PciBarConfiguration>, PciDeviceError> {
        let mut bars = Vec::new();
        let region_type = PciBarRegionType::Memory32BitRegion;
        let bar_id = 0;
        let region_size = PVMEMCONTROL_DEVICE_MMIO_SIZE;
        let restoring = resources.is_some();

        let mut bar_address = None;
        if let Some(resources) = resources {
            for resource in resources {
                if let Resource::PciBar { index, base, .. } = resource
                    && index == bar_id
                {
                    bar_address = Some(base);
                    break;
                }
            }
            if bar_address.is_none() {
                return Err(PciDeviceError::MissingResource(bar_id));
            }
        }

        let bar_address = bar_address.unwrap_or(UNASSIGNED_BAR_ADDRESS);
        let bar = PciBarConfiguration::default()
            .set_index(bar_id)
            .set_address(bar_address)
            .set_size(region_size)
            .set_region_type(region_type)
            .set_prefetchable(PciBarPrefetchable::NotPrefetchable);

        if !restoring {
            self.configuration
                .add_pci_bar(&bar)
                .map_err(|e| PciDeviceError::IoRegistrationFailed(bar_address, e))?;
        }

        bars.push(bar);
        Ok(bars)
    }
}

impl Pausable for PvmemcontrolDevice {
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }

    fn resume(&mut self) -> result::Result<(), MigratableError> {
        Ok(())
    }
}

impl Snapshottable for PvmemcontrolDevice {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        let mut snapshot = Snapshot::new_from_state(&self.state())?;

        // Snapshot PciConfiguration
        snapshot.add_snapshot(self.configuration.id(), self.configuration.snapshot()?);

        Ok(snapshot)
    }
}

impl Transportable for PvmemcontrolDevice {}
impl Migratable for PvmemcontrolDevice {}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt;

    use vm_allocator::GuestMemory;
    use vm_memory::FileOffset;
    use vmm_sys_util::tempfile::TempFile;

    use super::*;

    #[test]
    fn command_and_function_code_from_raw() {
        use PvmemcontrolTransportCommand as Cmd;
        for command in [
            Cmd::Reset,
            Cmd::Register,
            Cmd::Ready,
            Cmd::Disconnect,
            Cmd::Ack,
            Cmd::Error,
        ] {
            let raw = command as u32;
            assert_eq!(Cmd::try_from(raw).map(|c| c as u32), Ok(raw));
        }
        assert_eq!(Cmd::try_from(0).map(|c| c as u32), Err(()));

        let last = FunctionCode::DontneedLocked as u64;
        for code in 0..=last {
            assert_eq!(FunctionCode::try_from(code).map(|f| f as u64), Ok(code));
        }
        assert_eq!(FunctionCode::try_from(last + 1).map(|f| f as u64), Err(()));
    }

    #[test]
    fn dontneed_does_not_punch_past_region() {
        const REGION_SIZE: usize = 1 << 20;

        // The backing file is larger than the guest RAM region mapping it, the
        // tail holds data that is not guest memory.
        let file = TempFile::new().unwrap().into_file();
        file.set_len(2 * REGION_SIZE as u64).unwrap();
        file.write_all_at(&vec![0xaa; REGION_SIZE], REGION_SIZE as u64)
            .unwrap();

        let mem = GuestMemory::from_ranges_with_files([(
            GuestAddress(0),
            REGION_SIZE,
            Some(FileOffset::new(file.try_clone().unwrap(), 0)),
        )])
        .unwrap();
        let mut dev = PvmemcontrolDevice::new("test".to_string(), 0.into(), mem, None).unwrap();

        // A range starting in guest RAM but running past the region end.
        dev.process_request(FunctionCode::Dontneed, 0, 2 * REGION_SIZE as u64, 0)
            .unwrap_err();

        let mut buf = vec![0_u8; REGION_SIZE];
        file.read_exact_at(&mut buf, REGION_SIZE as u64).unwrap();
        assert!(buf.iter().all(|&b| b == 0xaa));
    }

    // The guest can read every byte of the transport, so a transport that
    // carries no payload must read back as zeros around the command word.
    #[test]
    fn empty_transport_reads_back_zeroed() {
        let mem = GuestMemory::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        let mut reset_dev =
            PvmemcontrolDevice::new("test".to_string(), 0.into(), mem.clone(), None).unwrap();
        reset_dev.run_command(PvmemcontrolTransportCommand::Reset);
        let error_dev = PvmemcontrolDevice::new("test".to_string(), 0.into(), mem, None).unwrap();

        for dev in [reset_dev, error_dev] {
            let mut data = [0xffu8; PVMEMCONTROL_DEVICE_MMIO_SIZE as usize];
            dev.read_transport(0, &mut data);

            assert_eq!(
                u32::from_ne_bytes(*data[8..12].as_array().unwrap()),
                dev.transport.command as u32
            );
            assert!(data[..8].iter().all(|&b| b == 0), "payload: {data:02x?}");
            assert!(data[12..].iter().all(|&b| b == 0), "padding: {data:02x?}");
        }
    }

    #[test]
    fn mprotect_restrictive_codes_return_eopnotsupp() {
        let page_size = get_page_size() as usize;
        let mem = GuestMemory::from_ranges(&[(GuestAddress(0), page_size)]).unwrap();
        let mut dev =
            PvmemcontrolDevice::new("test".to_string(), 0.into(), mem.clone(), None).unwrap();

        for code in [
            FunctionCode::MprotectNone,
            FunctionCode::MprotectR,
            FunctionCode::MprotectW,
        ] {
            let resp = dev
                .handle_request(PvmemcontrolReq {
                    func_code: (code as u64).into(),
                    addr: 0u64.into(),
                    length: (page_size as u64).into(),
                    arg: 0u64.into(),
                })
                .unwrap();
            assert_eq!(resp.ret_errno.get(), libc::EOPNOTSUPP as u32);
            assert_eq!(resp.ret_code.get(), code as u32);
        }

        // Guest page remains readable and writable.
        mem.memory().write_slice(&[0x5a], GuestAddress(0)).unwrap();
        let mut buf = [0u8; 1];
        mem.memory().read_slice(&mut buf, GuestAddress(0)).unwrap();
        assert_eq!(buf[0], 0x5a);
    }

    #[test]
    fn register_percpu_buf_enforces_connection_cap() {
        let mem = GuestMemory::from_ranges(&[(GuestAddress(0), 0x1000)]).unwrap();
        let mut dev = PvmemcontrolDevice::new("test".to_string(), 0.into(), mem, None).unwrap();
        dev.run_command(PvmemcontrolTransportCommand::Reset);

        for _ in 0..MAX_CONNECTIONS {
            dev.write_transport(0, &0u64.to_le_bytes());
            dev.run_command(PvmemcontrolTransportCommand::Register);
            assert!(matches!(
                dev.transport.command,
                PvmemcontrolTransportCommand::Ack
            ));
        }

        dev.write_transport(0, &0u64.to_le_bytes());
        dev.run_command(PvmemcontrolTransportCommand::Register);
        assert!(matches!(
            dev.transport.command,
            PvmemcontrolTransportCommand::Error
        ));
        assert!(matches!(dev.state, PvmemcontrolState::Broken));
    }

    #[test]
    fn discard_madvise_marks_bitmap_dirty() {
        let page_size = get_page_size() as usize;
        let region_size = 4 * page_size;

        let file = TempFile::new().unwrap().into_file();
        file.set_len(region_size as u64).unwrap();
        let mem = GuestMemory::from_ranges_with_files([(
            GuestAddress(0),
            region_size,
            Some(FileOffset::new(file, 0)),
        )])
        .unwrap();
        let mut dev =
            PvmemcontrolDevice::new("test".to_string(), 0.into(), mem.clone(), None).unwrap();

        for (page, code) in [
            (0usize, FunctionCode::Dontneed),
            (1usize, FunctionCode::DontneedLocked),
            (2usize, FunctionCode::Remove),
        ] {
            let addr = (page * page_size) as u64;
            dev.process_request(code, addr, page_size as u64, 0)
                .unwrap();
            let guard = mem.memory();
            let region = guard.find_region(GuestAddress(addr)).unwrap();
            assert!(region.bitmap().dirty_at(page * page_size));
        }

        // Page 3 was untouched and stays clean.
        let guard = mem.memory();
        let region = guard.find_region(GuestAddress(0)).unwrap();
        assert!(!region.bitmap().dirty_at(3 * page_size));
    }

    #[test]
    fn vma_splitting_ops_respect_cap_and_credit_reverts() {
        let page_size = get_page_size() as usize;
        let region_size = (MAX_MODIFIED_VMAS + 2) * 2 * page_size;
        let mem = GuestMemory::from_ranges(&[(GuestAddress(0), region_size)]).unwrap();
        let mut dev = PvmemcontrolDevice::new("test".to_string(), 0.into(), mem, None).unwrap();

        for i in 0..MAX_MODIFIED_VMAS {
            let addr = (i * 2 * page_size) as u64;
            dev.process_request(FunctionCode::Dontdump, addr, page_size as u64, 0)
                .unwrap();
        }
        assert_eq!(dev.modified_vmas.len(), MAX_MODIFIED_VMAS);

        // Next distinct range hits the cap and returns ENOMEM.
        let extra = (MAX_MODIFIED_VMAS * 2 * page_size) as u64;
        let resp = dev
            .handle_request(PvmemcontrolReq {
                func_code: (FunctionCode::Dontdump as u64).into(),
                addr: extra.into(),
                length: (page_size as u64).into(),
                arg: 0u64.into(),
            })
            .unwrap();
        assert_eq!(resp.ret_errno.get(), libc::ENOMEM as u32);

        // Operating on an already tracked range still succeeds.
        dev.process_request(FunctionCode::Dontdump, 0, page_size as u64, 0)
            .unwrap();

        // Reverting a tracked range frees a slot for a new distinct range.
        dev.process_request(FunctionCode::Munlock, 0, page_size as u64, 0)
            .unwrap();
        assert_eq!(dev.modified_vmas.len(), MAX_MODIFIED_VMAS - 1);
        dev.process_request(FunctionCode::Dontdump, extra, page_size as u64, 0)
            .unwrap();
        assert_eq!(dev.modified_vmas.len(), MAX_MODIFIED_VMAS);
    }

    #[test]
    fn snapshot_and_restore_ready_state_and_pci_config() {
        let mem = GuestMemory::from_ranges(&[(GuestAddress(0), 0x2000)]).unwrap();
        let mut dev =
            PvmemcontrolDevice::new("test".to_string(), 0.into(), mem.clone(), None).unwrap();

        let bar_addr = 0x1000_0000u64;
        dev.configure_bars(None).unwrap();
        dev.write_config_register(4, 0, &(bar_addr as u32).to_le_bytes());
        dev.write_config_register(1, 0, &0x0002u16.to_le_bytes());

        dev.run_command(PvmemcontrolTransportCommand::Reset);
        dev.write_transport(0, &0x100u64.to_le_bytes());
        dev.run_command(PvmemcontrolTransportCommand::Register);
        let conn = u64::from_le(dev.transport.payload.value) as u32;
        dev.run_command(PvmemcontrolTransportCommand::Ready);

        let snap = dev.snapshot().unwrap();
        let mut restored =
            PvmemcontrolDevice::new("test".to_string(), 0.into(), mem.clone(), Some(&snap))
                .unwrap();
        restored
            .configure_bars(Some(vec![Resource::PciBar {
                index: 0,
                base: bar_addr,
                size: PVMEMCONTROL_DEVICE_MMIO_SIZE,
                type_: vm_device::PciBarType::Mmio32,
                prefetchable: false,
            }]))
            .unwrap();

        assert_eq!(restored.read_config_register(4), bar_addr as u32);
        assert_eq!(restored.read_config_register(1) & 0x0002, 0x0002);

        let req = PvmemcontrolReq {
            func_code: (FunctionCode::Info as u64).into(),
            ..Default::default()
        };
        mem.memory()
            .write_slice(req.as_bytes(), GuestAddress(0x100))
            .unwrap();
        restored.write_bar(0, 8, &conn.to_le_bytes());

        let mut resp = PvmemcontrolResp::new_zeroed();
        mem.memory()
            .read_slice(resp.as_mut_bytes(), GuestAddress(0x100))
            .unwrap();
        assert_eq!(resp.ret_errno.get(), 0);
        assert_eq!(resp.ret_value.get(), get_page_size());
    }

    #[test]
    fn snapshot_and_restore_percpu_init_and_legacy_null() {
        let mem = GuestMemory::from_ranges(&[(GuestAddress(0), 0x2000)]).unwrap();
        let mut dev =
            PvmemcontrolDevice::new("test".to_string(), 0.into(), mem.clone(), None).unwrap();
        dev.configure_bars(None).unwrap();
        dev.write_config_register(4, 0, &0x2000_0000u32.to_le_bytes());

        dev.run_command(PvmemcontrolTransportCommand::Reset);
        dev.write_transport(0, &0x100u64.to_le_bytes());
        dev.run_command(PvmemcontrolTransportCommand::Register);
        let conn0 = u64::from_le(dev.transport.payload.value) as u32;

        // Restore PercpuInit state and register a second buffer before Ready.
        let snap = dev.snapshot().unwrap();
        let mut restored =
            PvmemcontrolDevice::new("test".to_string(), 0.into(), mem.clone(), Some(&snap))
                .unwrap();
        restored.write_transport(0, &0x200u64.to_le_bytes());
        restored.run_command(PvmemcontrolTransportCommand::Register);
        let conn1 = u64::from_le(restored.transport.payload.value) as u32;
        assert_ne!(conn0, conn1);
        restored.run_command(PvmemcontrolTransportCommand::Ready);
        assert_eq!(
            restored.find_connection(GuestConnection::new(conn0)),
            Some(GuestAddress(0x100))
        );
        assert_eq!(
            restored.find_connection(GuestConnection::new(conn1)),
            Some(GuestAddress(0x200))
        );

        // Legacy snapshot with null device state still restores PCI config.
        let mut legacy = Snapshot::new_from_state(&()).unwrap();
        legacy.add_snapshot(
            dev.configuration.id(),
            dev.configuration.snapshot().unwrap(),
        );
        let mut from_legacy =
            PvmemcontrolDevice::new("test".to_string(), 0.into(), mem, Some(&legacy)).unwrap();
        assert_eq!(from_legacy.read_config_register(4), 0x2000_0000);
        assert!(matches!(from_legacy.state, PvmemcontrolState::Broken));
    }
}
