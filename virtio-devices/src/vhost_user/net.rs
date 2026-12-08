// Copyright 2019 Intel Corporation. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0

use std::result;
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};

use log::{error, info};
use net_util::{CtrlQueue, MacAddr, VirtioNetConfig};
use seccompiler::SeccompAction;
use serde::{Deserialize, Serialize};
use vhost::vhost_user::message::{VhostUserConfigFlags, VhostUserProtocolFeatures};
use vhost::vhost_user::{FrontendReqHandler, VhostUserFrontend, VhostUserFrontendReqHandler};
use virtio_bindings::virtio_net::{
    VIRTIO_NET_F_CSUM, VIRTIO_NET_F_CTRL_VQ, VIRTIO_NET_F_GUEST_ANNOUNCE, VIRTIO_NET_F_GUEST_CSUM,
    VIRTIO_NET_F_GUEST_ECN, VIRTIO_NET_F_GUEST_TSO4, VIRTIO_NET_F_GUEST_TSO6,
    VIRTIO_NET_F_GUEST_UFO, VIRTIO_NET_F_HOST_ECN, VIRTIO_NET_F_HOST_TSO4, VIRTIO_NET_F_HOST_TSO6,
    VIRTIO_NET_F_HOST_UFO, VIRTIO_NET_F_MAC, VIRTIO_NET_F_MQ, VIRTIO_NET_F_MRG_RXBUF,
    VIRTIO_NET_F_MTU, VIRTIO_NET_F_STATUS, VIRTIO_NET_S_ANNOUNCE, VIRTIO_NET_S_LINK_UP,
};
use virtio_bindings::virtio_ring::VIRTIO_RING_F_EVENT_IDX;
use virtio_queue::QueueT;
use vm_migration::protocol::MemoryRangeTable;
use vm_migration::{Migratable, MigratableError, Pausable, Snapshot, Snapshottable, Transportable};
use vmm_sys_util::eventfd::EventFd;
use vmm_sys_util::timerfd::TimerFd;
use zerocopy::{FromBytes, IntoBytes};

use crate::device::ActivationContext;
use crate::net::{AnnounceOps, AnnouncementState, Announcer, VirtioNetGuestAnnounceOps};
use crate::seccomp_filters::Thread;
use crate::vhost_user::vu_common_ctrl::{VhostUserConfig, VhostUserHandle};
use crate::vhost_user::{
    DEFAULT_VIRTIO_FEATURES, Error, PostcopyHandler, Result, VhostUserCommon, VhostUserState,
};
use crate::{
    ActivateError, ActivateResult, NetCtrlEpollHandler, VIRTIO_F_ACCESS_PLATFORM, VirtioCommon,
    VirtioDevice, VirtioDeviceType,
};

const DEFAULT_QUEUE_NUMBER: u16 = 2;

#[derive(Default, Serialize, Deserialize)]
pub struct State {
    #[serde(flatten)]
    pub common: VhostUserState<VirtioNetConfig>,
    #[serde(default)]
    pub curr_queue_pairs: Option<u16>,
}

struct BackendReqHandler {}
impl VhostUserFrontendReqHandler for BackendReqHandler {}

pub struct Net {
    vu_common: VhostUserCommon,
    id: String,
    config: VirtioNetConfig,
    curr_queue_pairs: Arc<AtomicU16>,
    seccomp_action: SeccompAction,
    exit_evt: EventFd,
    announce: AnnouncementState,
}

impl Net {
    /// Derive the guest-visible feature set from the backend-negotiated
    /// features plus frontend only bits.
    fn guest_avail_features(backend_acked_features: u64, advertise_mtu: bool) -> u64 {
        let mut guest_avail_features = backend_acked_features | (1 << VIRTIO_NET_F_MAC);

        // Guest announce is implemented by the frontend through config
        // changes and the locally handled control queue.
        if guest_avail_features & (1 << VIRTIO_NET_F_CTRL_VQ) != 0 {
            guest_avail_features |= 1 << VIRTIO_NET_F_STATUS;
            guest_avail_features |= 1 << VIRTIO_NET_F_GUEST_ANNOUNCE;
        }

        if advertise_mtu {
            guest_avail_features |= 1 << VIRTIO_NET_F_MTU;
        }

        guest_avail_features
    }

    /// Create a new vhost-user-net device
    #[expect(clippy::too_many_arguments)]
    pub fn new(
        id: String,
        mac_addr: &mut Option<MacAddr>,
        mtu: Option<u16>,
        vu_cfg: VhostUserConfig,
        server: bool,
        seccomp_action: SeccompAction,
        exit_evt: EventFd,
        access_platform_enabled: bool,
        state: Option<State>,
        postcopy_handler: Option<Arc<dyn PostcopyHandler>>,
        offload_tso: bool,
        offload_ufo: bool,
        offload_csum: bool,
    ) -> Result<Net> {
        let mut num_queues = vu_cfg.num_queues;

        let mut vu =
            VhostUserHandle::connect(server, &vu_cfg.socket, num_queues, false, &exit_evt, |_| {
                Ok(())
            })?;

        let (
            avail_features,
            acked_features,
            acked_protocol_features,
            vu_num_queues,
            config,
            curr_queue_pairs,
            paused,
            vring_bases,
            announce_pending,
        ) = if let Some(state) = state {
            info!("Restoring vhost-user-net {id}");

            let curr_queue_pairs = state
                .curr_queue_pairs
                .unwrap_or((state.common.vu_num_queues / 2).max(1));

            vu.set_protocol_features(
                state.common.acked_protocol_features,
                postcopy_handler.is_some(),
            )?;

            vu.restore_state(&state.common)?;

            // If the control queue feature has been negotiated, let's
            // increase the number of queues.
            if state.common.acked_features & (1 << VIRTIO_NET_F_CTRL_VQ) != 0 {
                num_queues = num_queues.checked_add(1).ok_or(Error::BadQueueNum)?;
            }

            // Always set the announcement pending if the device was restored and
            // VIRTIO_NET_F_GUEST_ANNOUNCE was negotiated, to make sure the device announces itself.
            let announce_pending =
                (state.common.acked_features & (1u64 << VIRTIO_NET_F_GUEST_ANNOUNCE)) != 0;

            (
                state.common.avail_features,
                state.common.acked_features,
                state.common.acked_protocol_features,
                state.common.vu_num_queues,
                state.common.config,
                curr_queue_pairs,
                true,
                state.common.vring_bases,
                announce_pending,
            )
        } else {
            // Filling device and vring features VMM supports.
            let mut backend_avail_features = (1 << VIRTIO_NET_F_MRG_RXBUF)
                | (1 << VIRTIO_NET_F_CTRL_VQ)
                | (1 << VIRTIO_NET_F_GUEST_ANNOUNCE)
                | (1 << VIRTIO_NET_F_MAC)
                | (1 << VIRTIO_NET_F_MTU)
                | (1 << VIRTIO_NET_F_MQ)
                | DEFAULT_VIRTIO_FEATURES;

            // Configure TSO/UFO features when hardware checksum offload is enabled.
            if offload_csum {
                backend_avail_features |= (1 << VIRTIO_NET_F_CSUM) | (1 << VIRTIO_NET_F_GUEST_CSUM);

                if offload_tso {
                    backend_avail_features |= (1 << VIRTIO_NET_F_HOST_ECN)
                        | (1 << VIRTIO_NET_F_HOST_TSO4)
                        | (1 << VIRTIO_NET_F_HOST_TSO6)
                        | (1 << VIRTIO_NET_F_GUEST_ECN)
                        | (1 << VIRTIO_NET_F_GUEST_TSO4)
                        | (1 << VIRTIO_NET_F_GUEST_TSO6);
                }

                if offload_ufo {
                    backend_avail_features |=
                        (1 << VIRTIO_NET_F_HOST_UFO) | (1 << VIRTIO_NET_F_GUEST_UFO);
                }
            }

            let avail_protocol_features = VhostUserProtocolFeatures::MQ
                | VhostUserProtocolFeatures::CONFIGURE_MEM_SLOTS
                | VhostUserProtocolFeatures::REPLY_ACK
                | VhostUserProtocolFeatures::INFLIGHT_SHMFD
                | VhostUserProtocolFeatures::LOG_SHMFD
                | VhostUserProtocolFeatures::DEVICE_STATE
                | VhostUserProtocolFeatures::CONFIG;

            let (backend_acked_features, acked_protocol_features) = vu.negotiate_features(
                backend_avail_features,
                avail_protocol_features,
                postcopy_handler.is_some(),
            )?;

            let backend_num_queues =
                if acked_protocol_features & VhostUserProtocolFeatures::MQ.bits() != 0 {
                    vu.socket_handle()
                        .get_queue_num()
                        .map_err(Error::VhostUserGetQueueMaxNum)?
                } else {
                    DEFAULT_QUEUE_NUMBER as u64
                };

            if num_queues as u64 > backend_num_queues {
                error!(
                    "vhost-user-net requested too many queues ({num_queues}) since the backend only supports {backend_num_queues}\n"
                );
                return Err(Error::BadQueueNum);
            }

            let backend_config =
                if acked_protocol_features & VhostUserProtocolFeatures::CONFIG.bits() != 0 {
                    let config_len = size_of::<VirtioNetConfig>();
                    let config_space: Vec<u8> = vec![0u8; config_len];

                    let (_, config_space) = vu
                        .socket_handle()
                        .get_config(
                            0,
                            config_len as u32,
                            VhostUserConfigFlags::WRITABLE,
                            config_space.as_slice(),
                        )
                        .map_err(Error::VhostUserGetConfig)?;
                    VirtioNetConfig::ref_from_bytes(config_space.as_slice())
                        .ok()
                        .copied()
                } else {
                    None
                };

            let backend_provides_mac = backend_acked_features & (1 << VIRTIO_NET_F_MAC) != 0
                && backend_config.is_some()
                && mac_addr.is_none();

            let guest_mac = if backend_provides_mac {
                None
            } else {
                Some(*mac_addr.get_or_insert_with(MacAddr::local_random))
            };

            let backend_provides_mtu = backend_acked_features & (1 << VIRTIO_NET_F_MTU) != 0
                && backend_config.is_some()
                && mtu.is_none();

            let mut config = backend_config.unwrap_or_default();
            config.populate(guest_mac, num_queues, mtu);

            // If the control queue feature has been negotiated, let's increase
            // the number of queues.
            let vu_num_queues = num_queues;
            if backend_acked_features & (1 << VIRTIO_NET_F_CTRL_VQ) != 0 {
                num_queues = num_queues.checked_add(1).ok_or(Error::BadQueueNum)?;
            }

            // Build the feature set that gets exposed to the guest. Some frontend available
            // features are dependent on the features the backend supports.
            let mut guest_avail_features = Self::guest_avail_features(
                backend_acked_features,
                backend_provides_mtu || mtu.is_some(),
            );
            if access_platform_enabled {
                guest_avail_features |= 1u64 << VIRTIO_F_ACCESS_PLATFORM;
            }

            (
                guest_avail_features,
                0,
                acked_protocol_features,
                vu_num_queues,
                config,
                1,
                false,
                None,
                false,
            )
        };

        if let Some(postcopy_handler) = postcopy_handler {
            vu.start_postcopy(id.clone(), postcopy_handler)?;
        }

        let virtio_common = VirtioCommon {
            device_type: VirtioDeviceType::Net as u32,
            queue_sizes: vec![vu_cfg.queue_size; num_queues as usize],
            avail_features,
            acked_features,
            min_queues: DEFAULT_QUEUE_NUMBER,
            ..VirtioCommon::new(paused).map_err(Error::CreateEventFd)?
        };

        Ok(Net {
            id,
            vu_common: VhostUserCommon {
                vu: Some(Arc::new(Mutex::new(vu))),
                acked_protocol_features,
                socket_path: vu_cfg.socket,
                vu_num_queues,
                server,
                vring_bases,
                ..VhostUserCommon::new(virtio_common)
            },
            config,
            curr_queue_pairs: Arc::new(AtomicU16::new(curr_queue_pairs)),
            seccomp_action,
            exit_evt,
            announce: AnnouncementState::new(announce_pending).map_err(Error::CreateEventFd)?,
        })
    }

    fn state(&self) -> result::Result<State, MigratableError> {
        Ok(State {
            common: self.vu_common.state(self.config)?,
            curr_queue_pairs: Some(self.curr_queue_pairs.load(Ordering::Acquire)),
        })
    }

    /// Compute the guest-visible virtio-net status field.
    fn guest_visible_status(&self) -> u16 {
        let mut status = 0;

        if self
            .vu_common
            .virtio_common
            .feature_acked(VIRTIO_NET_F_STATUS.into())
        {
            status |= VIRTIO_NET_S_LINK_UP as u16;

            if self
                .vu_common
                .virtio_common
                .feature_acked(VIRTIO_NET_F_GUEST_ANNOUNCE.into())
                && self.announce.pending.load(Ordering::Acquire)
            {
                status |= VIRTIO_NET_S_ANNOUNCE as u16;
            }
        }

        status
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        self.vu_common.shutdown();
    }
}

impl VirtioDevice for Net {
    fn device_type(&self) -> u32 {
        self.vu_common.virtio_common.device_type
    }

    fn queue_max_sizes(&self) -> &[u16] {
        &self.vu_common.virtio_common.queue_sizes
    }

    fn features(&self) -> u64 {
        self.vu_common.virtio_common.avail_features
    }

    fn ack_features(&mut self, value: u64) {
        self.vu_common.virtio_common.ack_features(value);
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let mut config = self.config;
        config.status = self.guest_visible_status();
        self.read_config_from_slice(config.as_bytes(), offset, data);
    }

    fn activate(&mut self, context: ActivationContext) -> ActivateResult {
        let ActivationContext {
            mem,
            interrupt_cb,
            mut queues,
            device_status,
            restoring,
        } = context;
        self.vu_common
            .virtio_common
            .activate(&queues, Arc::clone(&interrupt_cb))?;

        let event_idx = self
            .vu_common
            .virtio_common
            .feature_acked(VIRTIO_RING_F_EVENT_IDX.into());
        let mq_acked = self
            .vu_common
            .virtio_common
            .feature_acked(VIRTIO_NET_F_MQ.into());
        let ctrl_queue_index = if mq_acked {
            self.vu_common.vu_num_queues
        } else {
            DEFAULT_QUEUE_NUMBER
        };
        let ctrl_queue = if self
            .vu_common
            .virtio_common
            .feature_acked(VIRTIO_NET_F_CTRL_VQ.into())
            && let Some(position) = queues
                .iter()
                .position(|(index, _, _)| *index == ctrl_queue_index)
        {
            Some(queues.remove(position))
        } else {
            None
        };

        let max_active_pairs = if mq_acked {
            self.config
                .max_virtqueue_pairs
                .min((queues.len() / 2) as u16)
        } else {
            1
        };
        let curr_queue_pairs = self
            .curr_queue_pairs
            .load(Ordering::Acquire)
            .clamp(1, max_active_pairs.max(1));
        self.curr_queue_pairs
            .store(curr_queue_pairs, Ordering::Release);
        if let Some(vu) = &self.vu_common.vu {
            vu.lock()
                .unwrap()
                .set_enabled_vrings_limit(Some(curr_queue_pairs * 2));
        }

        let backend_req_handler: Option<FrontendReqHandler<BackendReqHandler>> = None;

        // Run a dedicated thread for handling potential reconnections with
        // the backend.
        let (kill_evt, pause_evt) = self.vu_common.virtio_common.dup_eventfds()?;

        let mut handler = self.vu_common.activate(
            mem.clone(),
            &queues,
            Arc::clone(&interrupt_cb),
            self.vu_common.virtio_common.acked_features,
            backend_req_handler,
            kill_evt,
            pause_evt,
            restoring,
        )?;

        self.vu_common.spawn_worker(
            &self.id,
            &self.seccomp_action,
            Thread::VirtioVhostNet,
            &self.exit_evt,
            Arc::clone(&device_status),
            Arc::clone(&interrupt_cb),
            move |pause_common| handler.run(pause_common),
        )?;

        if let Some((ctrl_queue_index, mut ctrl_queue, ctrl_queue_evt)) = ctrl_queue {
            ctrl_queue.set_event_idx(event_idx);

            let (kill_evt, pause_evt) = self.vu_common.virtio_common.dup_eventfds()?;

            let announce_ops = VirtioNetGuestAnnounceOps::new(
                Arc::clone(&interrupt_cb),
                self.vu_common
                    .virtio_common
                    .feature_acked(VIRTIO_NET_F_GUEST_ANNOUNCE.into()),
                &self.announce,
            );

            let announcer = Announcer::new(
                &self.announce,
                vec![Box::new(announce_ops) as Box<dyn AnnounceOps>].into_boxed_slice(),
            );

            let vu = self.vu_common.vu.as_ref().map(Arc::clone);
            let disconnected = Arc::clone(&self.vu_common.disconnected);
            let socket_path = self.vu_common.socket_path.clone();
            let ctrl_q = CtrlQueue::new(
                Vec::new(),
                Arc::clone(&self.announce.pending),
                max_active_pairs,
                Arc::clone(&self.curr_queue_pairs),
                self.vu_common.virtio_common.acked_features,
            )
            .with_set_queue_pairs(move |queue_pairs| {
                let Some(vu) = &vu else {
                    return false;
                };
                let mut vu = vu.lock().unwrap();
                if disconnected.load(Ordering::Relaxed) {
                    return false;
                }
                match vu.apply_enabled_vrings_limit(queue_pairs * 2) {
                    Ok(()) => true,
                    Err(e) => {
                        if e.is_transport_lost() {
                            disconnected.store(true, Ordering::Relaxed);
                        }
                        error!(
                            "Failed updating vhost-user-net vring enable state for socket {socket_path}: {e}"
                        );
                        false
                    }
                }
            });

            let mut ctrl_handler = NetCtrlEpollHandler {
                mem,
                kill_evt,
                pause_evt,
                ctrl_q,
                queue: ctrl_queue,
                queue_evt: ctrl_queue_evt,
                access_platform: None,
                interrupt_cb: Arc::clone(&interrupt_cb),
                queue_index: ctrl_queue_index,
                announce_evt: self
                    .announce
                    .evt
                    .try_clone()
                    .map_err(ActivateError::CloneEventFd)?,
                announce_retry_timer: TimerFd::new().map_err(ActivateError::CreateTimerFd)?,
                announcer,
            };

            self.vu_common.spawn_worker(
                &format!("{}_ctrl", self.id),
                &self.seccomp_action,
                Thread::VirtioVhostNetCtl,
                &self.exit_evt,
                Arc::clone(&device_status),
                Arc::clone(&interrupt_cb),
                move |pause_common| ctrl_handler.run_ctrl(pause_common),
            )?;
        }

        self.announce.notify(
            self.vu_common
                .virtio_common
                .feature_acked(VIRTIO_NET_F_GUEST_ANNOUNCE.into()),
        );

        Ok(())
    }

    fn reset(&mut self) {
        self.vu_common.reset(&self.id);
        self.curr_queue_pairs.store(1, Ordering::Release);
        self.announce.reset();
    }

    fn shutdown(&mut self) {
        self.vu_common.shutdown();
    }

    fn is_removable(&self) -> bool {
        true
    }
}

impl Pausable for Net {
    fn pause(&mut self) -> result::Result<(), MigratableError> {
        self.announce.invalidate();
        self.vu_common.pause()
    }

    fn resume(&mut self) -> result::Result<(), MigratableError> {
        self.vu_common.virtio_common.resume()?;
        self.vu_common.resume()?;
        self.announce.notify(
            self.vu_common
                .virtio_common
                .feature_acked(VIRTIO_NET_F_GUEST_ANNOUNCE.into()),
        );
        Ok(())
    }
}

impl Snapshottable for Net {
    fn id(&self) -> String {
        self.id.clone()
    }

    fn snapshot(&mut self) -> result::Result<Snapshot, MigratableError> {
        self.vu_common.snapshot(&self.state()?)
    }
}
impl Transportable for Net {}

impl Migratable for Net {
    fn start_dirty_log(&mut self) -> result::Result<(), MigratableError> {
        self.vu_common.start_dirty_log()
    }

    fn stop_dirty_log(&mut self) -> result::Result<(), MigratableError> {
        self.vu_common.stop_dirty_log()
    }

    fn dirty_log(&mut self) -> result::Result<MemoryRangeTable, MigratableError> {
        self.vu_common.dirty_log()
    }

    fn notify_started_migration(&mut self) -> result::Result<(), MigratableError> {
        self.announce.invalidate();
        self.vu_common.notify_started_migration()
    }

    fn notify_failed_migration(&mut self) -> result::Result<(), MigratableError> {
        self.vu_common.notify_failed_migration()
    }

    fn notify_completed_migration(&mut self) -> result::Result<(), MigratableError> {
        self.vu_common.notify_completed_migration()
    }
}

#[cfg(test)]
mod tests {
    use std::mem::{offset_of, size_of};

    use seccompiler::SeccompAction;
    use virtio_bindings::virtio_net::{VIRTIO_NET_F_STATUS, VIRTIO_NET_S_LINK_UP};
    use vmm_sys_util::eventfd::EventFd;

    use super::*;
    use crate::VirtioInterrupt;

    fn test_net(
        acked_features: u64,
        interrupt_cb: Option<Arc<dyn VirtioInterrupt>>,
    ) -> Result<Net> {
        let virtio_common = VirtioCommon {
            acked_features,
            interrupt_cb,
            ..VirtioCommon::new(false).unwrap()
        };

        Ok(Net {
            vu_common: VhostUserCommon::new(virtio_common),
            id: "test-vu-net".to_string(),
            config: VirtioNetConfig::default(),
            curr_queue_pairs: Arc::new(AtomicU16::new(1)),
            seccomp_action: SeccompAction::Allow,
            exit_evt: EventFd::new(libc::EFD_NONBLOCK).unwrap(),
            announce: AnnouncementState::new(false).map_err(Error::CreateEventFd)?,
        })
    }

    const STATUS_OFFSET: usize = offset_of!(VirtioNetConfig, status);
    fn read_status(device: &Net) -> u16 {
        let mut data = vec![0; size_of::<VirtioNetConfig>()];
        device.read_config(0, &mut data);

        u16::from_le_bytes(
            *data[STATUS_OFFSET..STATUS_OFFSET + size_of::<u16>()]
                .as_array()
                .unwrap(),
        )
    }

    #[test]
    fn test_status_feature_reports_link_up() {
        // The current implementation should always report "link up" if
        // VIRTIO_NET_F_STATUS has been negotiated.
        let net = test_net(1 << VIRTIO_NET_F_STATUS, None).unwrap();

        assert_eq!(read_status(&net), VIRTIO_NET_S_LINK_UP as u16);
    }

    #[test]
    fn test_ctrl_queue_index_depends_on_mq_negotiation() {
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::atomic::AtomicU8;
        use std::thread;

        use vhost::vhost_user::message::{
            FrontendReq, VhostUserHeaderFlag, VhostUserVirtioFeatures,
        };
        use virtio_queue::Queue;
        use vm_memory::{FileOffset, GuestAddress};
        use vmm_sys_util::tempdir::TempDir;
        use vmm_sys_util::tempfile::TempFile;

        use crate::GuestMemory;
        use crate::vsock::tests::NoopVirtioInterrupt;

        fn read_req(stream: &mut UnixStream) -> Option<(u32, Vec<u8>)> {
            let mut hdr = [0u8; 12];
            if stream.read_exact(&mut hdr).is_err() {
                return None;
            }
            let req = u32::from_ne_bytes(*hdr[0..4].as_array().unwrap());
            let size = u32::from_ne_bytes(*hdr[8..12].as_array().unwrap()) as usize;
            let mut payload = vec![0u8; size];
            stream.read_exact(&mut payload).unwrap();
            Some((req, payload))
        }

        fn write_reply(stream: &mut UnixStream, req: FrontendReq, value: u64) {
            let mut reply = Vec::with_capacity(20);
            reply.extend_from_slice(&u32::from(req).to_ne_bytes());
            reply.extend_from_slice(&(VhostUserHeaderFlag::REPLY.bits() | 1).to_ne_bytes());
            reply.extend_from_slice(&8u32.to_ne_bytes());
            reply.extend_from_slice(&value.to_ne_bytes());
            stream.write_all(&reply).unwrap();
        }

        for mq_negotiated in [false, true] {
            let expected_data_queues: Vec<u32> = if mq_negotiated {
                vec![0, 1, 2, 3]
            } else {
                vec![0, 1]
            };
            let ctrl_idx = expected_data_queues.len() as u16;

            let dir = TempDir::new_with_prefix("/tmp/vhost-user-net-ctrl-").unwrap();
            let socket_path = dir.as_path().join("backend.sock");
            let listener = UnixListener::bind(&socket_path).unwrap();
            let features = (1u64 << VIRTIO_NET_F_CTRL_VQ)
                | (1u64 << VIRTIO_NET_F_MQ)
                | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
            let proto = VhostUserProtocolFeatures::MQ.bits();

            let backend = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut seen_vring_num = Vec::new();
                while let Some((req, payload)) = read_req(&mut stream) {
                    match req {
                        x if x == u32::from(FrontendReq::GET_FEATURES) => {
                            write_reply(&mut stream, FrontendReq::GET_FEATURES, features);
                        }
                        x if x == u32::from(FrontendReq::GET_PROTOCOL_FEATURES) => {
                            write_reply(&mut stream, FrontendReq::GET_PROTOCOL_FEATURES, proto);
                        }
                        x if x == u32::from(FrontendReq::GET_QUEUE_NUM) => {
                            write_reply(&mut stream, FrontendReq::GET_QUEUE_NUM, 4);
                        }
                        x if x == u32::from(FrontendReq::SET_VRING_NUM) => {
                            seen_vring_num
                                .push(u32::from_ne_bytes(*payload[0..4].as_array().unwrap()));
                        }
                        x if x == u32::from(FrontendReq::GET_VRING_BASE) => {
                            let idx = u32::from_ne_bytes(*payload[0..4].as_array().unwrap());
                            write_reply(&mut stream, FrontendReq::GET_VRING_BASE, u64::from(idx));
                        }
                        _ => {}
                    }
                }
                seen_vring_num
            });

            let mut mac = None;
            let mut net = Net::new(
                "net0".to_string(),
                &mut mac,
                None,
                VhostUserConfig {
                    socket: socket_path.to_str().unwrap().to_string(),
                    num_queues: 4,
                    queue_size: 16,
                },
                false,
                SeccompAction::Allow,
                EventFd::new(libc::EFD_NONBLOCK).unwrap(),
                false,
                None,
                None,
                false,
                false,
                false,
            )
            .unwrap();

            let mut acked = 1u64 << VIRTIO_NET_F_CTRL_VQ;
            if mq_negotiated {
                acked |= 1u64 << VIRTIO_NET_F_MQ;
            }
            net.ack_features(acked);

            let backing = TempFile::new().unwrap();
            let file = backing.as_file().try_clone().unwrap();
            file.set_len(0x4000).unwrap();
            let mem = GuestMemory::from_ranges_with_files(&[(
                GuestAddress(0),
                0x4000,
                Some(FileOffset::new(file, 0)),
            )])
            .unwrap();

            let mut queues = Vec::new();
            for idx in 0..=ctrl_idx {
                let mut q = Queue::new(16).unwrap();
                q.set_size(16);
                q.set_desc_table_address(Some(0x0), Some(0));
                q.set_avail_ring_address(Some(0x100), Some(0));
                q.set_used_ring_address(Some(0x200), Some(0));
                q.set_ready(true);
                queues.push((idx, q, EventFd::new(libc::EFD_NONBLOCK).unwrap()));
            }

            net.activate(ActivationContext {
                mem,
                interrupt_cb: Arc::new(NoopVirtioInterrupt {}),
                queues,
                device_status: Arc::new(AtomicU8::new(0)),
                restoring: false,
            })
            .unwrap();

            assert!(net.vu_common.virtio_common.workers.is_some());

            net.reset();
            drop(net);
            assert_eq!(backend.join().unwrap(), expected_data_queues);
        }
    }

    #[test]
    fn test_vq_pairs_set_and_pause_resume_vring_enable() {
        use std::io::{Read, Write};
        use std::os::unix::net::{UnixListener, UnixStream};
        use std::sync::atomic::AtomicU8;
        use std::time::Duration;
        use std::{mem, thread};

        use vhost::vhost_user::message::{
            FrontendReq, VhostUserHeaderFlag, VhostUserVirtioFeatures,
        };
        use virtio_bindings::virtio_net::{
            VIRTIO_NET_CTRL_MQ, VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET, VIRTIO_NET_OK,
        };
        use virtio_bindings::virtio_ring::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};
        use virtio_queue::Queue;
        use vm_memory::{Bytes, FileOffset, GuestAddress, GuestAddressSpace};
        use vm_virtio::queue::testing::VirtQueue as GuestQ;
        use vmm_sys_util::tempdir::TempDir;
        use vmm_sys_util::tempfile::TempFile;

        use crate::GuestMemory;
        use crate::vsock::tests::NoopVirtioInterrupt;

        // Legacy snapshots without curr_queue_pairs must still deserialize.
        let legacy_snap =
            Snapshot::new_from_state(&VhostUserState::<VirtioNetConfig>::default()).unwrap();
        let decoded: State = legacy_snap.to_state().unwrap();
        assert_eq!(decoded.curr_queue_pairs, None);

        fn read_req(stream: &mut UnixStream) -> Option<(u32, Vec<u8>)> {
            let mut hdr = [0u8; 12];
            if stream.read_exact(&mut hdr).is_err() {
                return None;
            }
            let req = u32::from_ne_bytes(*hdr[0..4].as_array().unwrap());
            let size = u32::from_ne_bytes(*hdr[8..12].as_array().unwrap()) as usize;
            let mut payload = vec![0u8; size];
            stream.read_exact(&mut payload).unwrap();
            Some((req, payload))
        }

        fn write_reply(stream: &mut UnixStream, req: FrontendReq, value: u64) {
            let mut reply = Vec::with_capacity(20);
            reply.extend_from_slice(&u32::from(req).to_ne_bytes());
            reply.extend_from_slice(&(VhostUserHeaderFlag::REPLY.bits() | 1).to_ne_bytes());
            reply.extend_from_slice(&8u32.to_ne_bytes());
            reply.extend_from_slice(&value.to_ne_bytes());
            stream.write_all(&reply).unwrap();
        }

        let dir = TempDir::new_with_prefix("/tmp/vhost-user-net-mq-").unwrap();
        let socket_path = dir.as_path().join("backend.sock");
        let listener = UnixListener::bind(&socket_path).unwrap();
        let features = (1u64 << VIRTIO_NET_F_CTRL_VQ)
            | (1u64 << VIRTIO_NET_F_MQ)
            | VhostUserVirtioFeatures::PROTOCOL_FEATURES.bits();
        let proto = VhostUserProtocolFeatures::MQ.bits();
        let enables: Arc<Mutex<Vec<(u32, u32)>>> = Arc::new(Mutex::new(Vec::new()));
        let enables_backend = Arc::clone(&enables);

        let backend = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            while let Some((req, payload)) = read_req(&mut stream) {
                match req {
                    x if x == u32::from(FrontendReq::GET_FEATURES) => {
                        write_reply(&mut stream, FrontendReq::GET_FEATURES, features);
                    }
                    x if x == u32::from(FrontendReq::GET_PROTOCOL_FEATURES) => {
                        write_reply(&mut stream, FrontendReq::GET_PROTOCOL_FEATURES, proto);
                    }
                    x if x == u32::from(FrontendReq::GET_QUEUE_NUM) => {
                        write_reply(&mut stream, FrontendReq::GET_QUEUE_NUM, 4);
                    }
                    x if x == u32::from(FrontendReq::SET_VRING_ENABLE) => {
                        let idx = u32::from_ne_bytes(*payload[0..4].as_array().unwrap());
                        let num = u32::from_ne_bytes(*payload[4..8].as_array().unwrap());
                        enables_backend.lock().unwrap().push((idx, num));
                    }
                    x if x == u32::from(FrontendReq::GET_VRING_BASE) => {
                        let idx = u32::from_ne_bytes(*payload[0..4].as_array().unwrap());
                        write_reply(&mut stream, FrontendReq::GET_VRING_BASE, u64::from(idx));
                    }
                    _ => {}
                }
            }
        });

        let mut mac = None;
        let mut net = Net::new(
            "net0".to_string(),
            &mut mac,
            None,
            VhostUserConfig {
                socket: socket_path.to_str().unwrap().to_string(),
                num_queues: 4,
                queue_size: 16,
            },
            false,
            SeccompAction::Allow,
            EventFd::new(libc::EFD_NONBLOCK).unwrap(),
            false,
            None,
            None,
            false,
            false,
            false,
        )
        .unwrap();
        net.ack_features((1u64 << VIRTIO_NET_F_CTRL_VQ) | (1u64 << VIRTIO_NET_F_MQ));

        let backing = TempFile::new().unwrap();
        let file = backing.as_file().try_clone().unwrap();
        file.set_len(0x10000).unwrap();
        let mem = GuestMemory::from_ranges_with_files(&[(
            GuestAddress(0),
            0x10000,
            Some(FileOffset::new(file, 0)),
        )])
        .unwrap();

        let mut queues = Vec::new();
        for idx in 0..4u16 {
            let mut q = Queue::new(16).unwrap();
            q.set_size(16);
            q.set_desc_table_address(Some(0x0), Some(0));
            q.set_avail_ring_address(Some(0x100), Some(0));
            q.set_used_ring_address(Some(0x200), Some(0));
            q.set_ready(true);
            queues.push((idx, q, EventFd::new(libc::EFD_NONBLOCK).unwrap()));
        }

        let ctrl_mem = mem.memory();
        let guest_ctrl = GuestQ::new(GuestAddress(0x2000), &*ctrl_mem, 8);
        let ctrl_q = guest_ctrl.create_queue();
        let ctrl_evt = EventFd::new(libc::EFD_NONBLOCK).unwrap();
        queues.push((4, ctrl_q, ctrl_evt.try_clone().unwrap()));

        net.activate(ActivationContext {
            mem: mem.clone(),
            interrupt_cb: Arc::new(NoopVirtioInterrupt {}),
            queues,
            device_status: Arc::new(AtomicU8::new(0)),
            restoring: false,
        })
        .unwrap();

        // Wait for initial SET_VRING_ENABLE calls: only pair 0 enabled.
        for _ in 0..100 {
            if enables.lock().unwrap().len() >= 4 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            mem::take(&mut *enables.lock().unwrap()),
            vec![(0, 1), (1, 1), (2, 0), (3, 0)]
        );

        // Send VQ_PAIRS_SET = 2, then back to 1.
        let next = u16::try_from(VRING_DESC_F_NEXT).unwrap();
        let write = u16::try_from(VRING_DESC_F_WRITE).unwrap();
        for (slot, (pairs, expected)) in [
            (2u16, vec![(0, 1), (1, 1), (2, 1), (3, 1)]),
            (1u16, vec![(0, 1), (1, 1), (2, 0), (3, 0)]),
        ]
        .into_iter()
        .enumerate()
        {
            let hdr = [
                VIRTIO_NET_CTRL_MQ as u8,
                VIRTIO_NET_CTRL_MQ_VQ_PAIRS_SET as u8,
            ];
            ctrl_mem.write_slice(&hdr, GuestAddress(0x5000)).unwrap();
            ctrl_mem
                .write_slice(&pairs.to_le_bytes(), GuestAddress(0x5100))
                .unwrap();
            ctrl_mem
                .write_slice(&[0xffu8], GuestAddress(0x5200))
                .unwrap();
            guest_ctrl.dtable[0].set(0x5000, 2, next, 1);
            guest_ctrl.dtable[1].set(0x5100, 2, next, 2);
            guest_ctrl.dtable[2].set(0x5200, 1, write, 0);
            guest_ctrl.avail.ring[slot].set(0);
            guest_ctrl.avail.idx.set((slot + 1) as u16);
            ctrl_evt.write(1).unwrap();

            for _ in 0..100 {
                if guest_ctrl.used.idx.get() == (slot + 1) as u16
                    && enables.lock().unwrap().len() >= 4
                {
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(
                ctrl_mem.read_obj::<u8>(GuestAddress(0x5200)).unwrap(),
                VIRTIO_NET_OK as u8
            );
            assert_eq!(mem::take(&mut *enables.lock().unwrap()), expected);
            assert_eq!(net.curr_queue_pairs.load(Ordering::Acquire), pairs);
        }

        // Pause disables all vrings and resume must re-enable only pair 0.
        net.pause().unwrap();
        for _ in 0..100 {
            if enables.lock().unwrap().len() >= 4 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            mem::take(&mut *enables.lock().unwrap()),
            vec![(0, 0), (1, 0), (2, 0), (3, 0)]
        );

        net.resume().unwrap();
        for _ in 0..100 {
            if enables.lock().unwrap().len() >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            mem::take(&mut *enables.lock().unwrap()),
            vec![(0, 1), (1, 1)]
        );

        drop(ctrl_mem);
        net.reset();
        drop(net);
        backend.join().unwrap();
    }
}
