// Copyright 2018 Amazon.com, Inc. or its affiliates. All Rights Reserved.
//
// Portions Copyright 2017 The Chromium OS Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE-BSD-3-Clause file.
//
// Copyright © 2020 Intel Corporation
//
// SPDX-License-Identifier: Apache-2.0 AND BSD-3-Clause

use std::error::Error as StdError;
use std::fs::File;
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::time::Duration;
use std::{io, result};

use log::debug;
use thiserror::Error;
use vmm_sys_util::eventfd::EventFd;

use crate::thread_helper::PauseCommon;

pub struct EpollHelper {
    epoll_file: File,
}

#[derive(Error, Debug)]
pub enum EpollHelperError {
    #[error("Failed to create Fd")]
    CreateFd(#[source] io::Error),
    #[error("Failed to epoll_ctl")]
    Ctl(#[source] io::Error),
    #[error("IO error")]
    IoError(#[source] io::Error),
    #[error("Failed to epoll_wait")]
    Wait(#[source] io::Error),
    #[error("Failed to get virtio-queue index")]
    QueueRingIndex(#[source] virtio_queue::Error),
    #[error("Failed to handle virtio device events")]
    HandleEvent(#[source] Box<dyn StdError + Send + Sync>),
    #[error("Failed to process queue")]
    ProcessQueue(#[source] Box<dyn StdError + Send + Sync>),
    #[error("Failed to handle timeout")]
    HandleTimeout(#[source] Box<dyn StdError + Send + Sync>),
    #[error("Unexpected event {0}")]
    UnexpectedEvent(u16),
}

pub const EPOLL_HELPER_EVENT_PAUSE: u16 = 0;
pub const EPOLL_HELPER_EVENT_KILL: u16 = 1;
pub const EPOLL_HELPER_EVENT_LAST: u16 = 15;

pub trait EpollHelperHandler {
    // Handle one event at a time. The EpollHelper iterates over a list of
    // events that have been returned by epoll_wait(). For each event, the
    // current method is invoked to let the implementation decide how to process
    // the incoming event.
    fn handle_event(
        &mut self,
        helper: &mut EpollHelper,
        event: &epoll::Event,
    ) -> Result<(), EpollHelperError>;

    // Invoked when `epoll_wait()` times out without any events, or before dispatching a device
    // event when `next_timeout()` reports `Some(Duration::ZERO)`. By default, it provides a no-op
    // implementation.
    fn handle_timeout(&mut self, _helper: &mut EpollHelper) -> Result<(), EpollHelperError> {
        Ok(())
    }

    /// Return a dynamic `epoll_wait` timeout, overriding the static timeout passed to
    /// `run_with_timeout` when `Some`. Returning `Some(Duration::ZERO)` runs `handle_timeout`
    /// immediately before dispatching device events or when no events are ready.
    fn next_timeout(&self) -> Option<Duration> {
        None
    }

    // In some situations, it might be useful to know the full list of events
    // triggered while waiting on epoll_wait(). And having this list provided
    // prior to the iterations over each event might help make some informed
    // decisions. This function should not replace handle_event(), otherwise it
    // would completely defeat the purpose of having the loop being factorized
    // through the EpollHelper structure.
    fn event_list(
        &mut self,
        _helper: &mut EpollHelper,
        _events: &[epoll::Event],
    ) -> Result<(), EpollHelperError> {
        Ok(())
    }
}

impl EpollHelper {
    pub fn new(kill_evt: &EventFd, pause_evt: &EventFd) -> result::Result<Self, EpollHelperError> {
        // Create the epoll file descriptor
        let epoll_fd = epoll::create(true).map_err(EpollHelperError::CreateFd)?;
        // Use 'File' to enforce closing on 'epoll_fd'
        // SAFETY: epoll_fd is a valid fd
        let epoll_file = unsafe { File::from_raw_fd(epoll_fd) };

        let mut helper = Self { epoll_file };

        helper.add_event(kill_evt.as_raw_fd(), EPOLL_HELPER_EVENT_KILL)?;
        helper.add_event(pause_evt.as_raw_fd(), EPOLL_HELPER_EVENT_PAUSE)?;
        Ok(helper)
    }

    pub fn add_event(&mut self, fd: RawFd, id: u16) -> result::Result<(), EpollHelperError> {
        self.add_event_custom(fd, id, epoll::Events::EPOLLIN)
    }

    pub fn add_event_custom(
        &mut self,
        fd: RawFd,
        id: u16,
        evts: epoll::Events,
    ) -> result::Result<(), EpollHelperError> {
        epoll::ctl(
            self.epoll_file.as_raw_fd(),
            epoll::ControlOptions::EPOLL_CTL_ADD,
            fd,
            epoll::Event::new(evts, id.into()),
        )
        .map_err(EpollHelperError::Ctl)
    }

    pub fn mod_event_custom(
        &mut self,
        fd: RawFd,
        id: u16,
        evts: epoll::Events,
    ) -> result::Result<(), EpollHelperError> {
        epoll::ctl(
            self.epoll_file.as_raw_fd(),
            epoll::ControlOptions::EPOLL_CTL_MOD,
            fd,
            epoll::Event::new(evts, id.into()),
        )
        .map_err(EpollHelperError::Ctl)
    }

    pub fn del_event_custom(
        &mut self,
        fd: RawFd,
        id: u16,
        evts: epoll::Events,
    ) -> result::Result<(), EpollHelperError> {
        epoll::ctl(
            self.epoll_file.as_raw_fd(),
            epoll::ControlOptions::EPOLL_CTL_DEL,
            fd,
            epoll::Event::new(evts, id.into()),
        )
        .map_err(EpollHelperError::Ctl)
    }

    pub fn run(
        &mut self,
        pause_common: &PauseCommon,
        handler: &mut dyn EpollHelperHandler,
    ) -> result::Result<(), EpollHelperError> {
        self.run_with_timeout(pause_common, handler, -1, false)
    }

    #[cfg(not(fuzzing))]
    pub fn run_with_timeout(
        &mut self,
        pause_common: &PauseCommon,
        handler: &mut dyn EpollHelperHandler,
        timeout: i32,
        enable_event_list: bool,
    ) -> result::Result<(), EpollHelperError> {
        const EPOLL_EVENTS_LEN: usize = 100;
        let mut events = vec![epoll::Event::new(epoll::Events::empty(), 0); EPOLL_EVENTS_LEN];

        pause_common.wait_if_paused();

        loop {
            let wait_timeout = handler
                .next_timeout()
                .map_or(timeout, duration_to_epoll_timeout_ms);

            let num_events =
                match epoll::wait(self.epoll_file.as_raw_fd(), wait_timeout, &mut events[..]) {
                    Ok(res) => res,
                    Err(e) => {
                        if e.kind() == io::ErrorKind::Interrupted {
                            // It's well defined from the epoll_wait() syscall
                            // documentation that the epoll loop can be interrupted
                            // before any of the requested events occurred or the
                            // timeout expired. In both those cases, epoll_wait()
                            // returns an error of type EINTR, but this should not
                            // be considered as a regular error. Instead it is more
                            // appropriate to retry, by calling into epoll_wait().
                            continue;
                        }
                        return Err(EpollHelperError::Wait(e));
                    }
                };

            if num_events == 0 {
                // This case happens when the timeout is reached before any of
                // the registered events is triggered.
                handler.handle_timeout(self)?;
                continue;
            }

            if enable_event_list {
                handler.event_list(self, &events[..num_events])?;
            }

            for event in events.iter().take(num_events) {
                let ev_type = event.data as u16;

                match ev_type {
                    EPOLL_HELPER_EVENT_KILL => {
                        debug!("KILL_EVENT received, stopping epoll loop");
                        return Ok(());
                    }
                    EPOLL_HELPER_EVENT_PAUSE => {
                        debug!("PAUSE_EVENT received, pausing epoll loop");

                        pause_common.wait_if_paused();
                    }
                    _ => {
                        if handler.next_timeout() == Some(Duration::ZERO) {
                            handler.handle_timeout(self)?;
                        }
                        handler.handle_event(self, event)?;
                    }
                }
            }
        }
    }

    #[cfg(fuzzing)]
    // Require to have a 'queue_evt' being kicked before calling
    // and return when no epoll events are active
    pub fn run_with_timeout(
        &mut self,
        pause_common: &PauseCommon,
        handler: &mut dyn EpollHelperHandler,
        _timeout: i32,
        _enable_event_list: bool,
    ) -> result::Result<(), EpollHelperError> {
        const EPOLL_EVENTS_LEN: usize = 100;
        let mut events = vec![epoll::Event::new(epoll::Events::empty(), 0); EPOLL_EVENTS_LEN];

        loop {
            let num_events = match epoll::wait(self.epoll_file.as_raw_fd(), 0, &mut events[..]) {
                Ok(res) => res,
                Err(e) => {
                    if e.kind() == io::ErrorKind::Interrupted {
                        // It's well defined from the epoll_wait() syscall
                        // documentation that the epoll loop can be interrupted
                        // before any of the requested events occurred or the
                        // timeout expired. In both those cases, epoll_wait()
                        // returns an error of type EINTR, but this should not
                        // be considered as a regular error. Instead it is more
                        // appropriate to retry, by calling into epoll_wait().
                        continue;
                    }
                    return Err(EpollHelperError::Wait(e));
                }
            };

            // Return when no epoll events are active
            if num_events == 0 {
                return Ok(());
            }

            // Unlike the regular loop, do not return as soon as the kill
            // event is seen: the fuzz targets drop the device (and thus
            // write the kill event) right after kicking the queue, so the
            // kill event is typically ready in the very same batch as the
            // queue event. Returning immediately would race the queue event
            // away and leave the device handler unexercised. Drain the whole
            // batch first, then stop.
            let mut killed = false;

            for event in events.iter().take(num_events) {
                let ev_type = event.data as u16;

                match ev_type {
                    EPOLL_HELPER_EVENT_KILL => {
                        debug!("KILL_EVENT received, stopping epoll loop");
                        killed = true;
                    }
                    EPOLL_HELPER_EVENT_PAUSE => {
                        debug!("PAUSE_EVENT received, pausing epoll loop");

                        pause_common.wait_if_paused();
                    }
                    _ => {
                        handler.handle_event(self, event)?;
                    }
                }
            }

            if killed {
                return Ok(());
            }
        }
    }
}

impl AsRawFd for EpollHelper {
    fn as_raw_fd(&self) -> RawFd {
        self.epoll_file.as_raw_fd()
    }
}

#[cfg(not(fuzzing))]
fn duration_to_epoll_timeout_ms(duration: Duration) -> i32 {
    // Round up sub-millisecond remainders so epoll_wait does not spin before the deadline.
    let ms = duration.as_nanos().div_ceil(1_000_000);
    i32::try_from(ms).unwrap_or(i32::MAX)
}

#[cfg(all(test, not(fuzzing)))]
mod tests {
    use libc::EFD_NONBLOCK;

    use super::*;

    const DEVICE_EVENT: u16 = EPOLL_HELPER_EVENT_LAST + 1;

    struct DynamicTimeoutHandler {
        timeout: Option<Duration>,
        log: Vec<&'static str>,
        kill_on_timeout: bool,
        kill_evt: EventFd,
        device_evt: Option<EventFd>,
    }

    impl EpollHelperHandler for DynamicTimeoutHandler {
        fn handle_event(
            &mut self,
            _helper: &mut EpollHelper,
            _event: &epoll::Event,
        ) -> Result<(), EpollHelperError> {
            if let Some(evt) = &self.device_evt {
                let _ = evt.read();
            }
            self.log.push("event");
            self.kill_evt.write(1).unwrap();
            Ok(())
        }

        fn next_timeout(&self) -> Option<Duration> {
            self.timeout
        }

        fn handle_timeout(&mut self, _helper: &mut EpollHelper) -> Result<(), EpollHelperError> {
            self.log.push("timeout");
            self.timeout = None;
            if self.kill_on_timeout {
                self.kill_evt.write(1).unwrap();
            }
            Ok(())
        }
    }

    #[test]
    fn test_duration_to_epoll_timeout_ms() {
        assert_eq!(duration_to_epoll_timeout_ms(Duration::ZERO), 0);
        assert_eq!(duration_to_epoll_timeout_ms(Duration::from_nanos(1)), 1);
        assert_eq!(duration_to_epoll_timeout_ms(Duration::from_millis(1)), 1);
        assert_eq!(
            duration_to_epoll_timeout_ms(Duration::from_millis(1) + Duration::from_nanos(1)),
            2
        );
        assert_eq!(duration_to_epoll_timeout_ms(Duration::MAX), i32::MAX);
    }

    #[test]
    fn test_dynamic_timeout_wakes_loop() {
        let kill_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let pause_common = PauseCommon::new(false).unwrap();
        let mut helper = EpollHelper::new(&kill_evt, pause_common.pause_evt()).unwrap();
        let mut handler = DynamicTimeoutHandler {
            timeout: Some(Duration::from_millis(5)),
            log: Vec::new(),
            kill_on_timeout: true,
            kill_evt: kill_evt.try_clone().unwrap(),
            device_evt: None,
        };

        helper.run(&pause_common, &mut handler).unwrap();
        assert_eq!(handler.log, ["timeout"]);
    }

    #[test]
    fn test_overdue_timeout_runs_before_device_event() {
        let kill_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let device_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let pause_common = PauseCommon::new(false).unwrap();
        let mut helper = EpollHelper::new(&kill_evt, pause_common.pause_evt()).unwrap();
        helper
            .add_event(device_evt.as_raw_fd(), DEVICE_EVENT)
            .unwrap();
        device_evt.write(1).unwrap();
        let mut handler = DynamicTimeoutHandler {
            timeout: Some(Duration::ZERO),
            log: Vec::new(),
            kill_on_timeout: false,
            kill_evt: kill_evt.try_clone().unwrap(),
            device_evt: Some(device_evt),
        };

        helper.run(&pause_common, &mut handler).unwrap();
        assert_eq!(handler.log, ["timeout", "event"]);
    }

    #[test]
    fn test_kill_preempts_overdue_timeout() {
        let kill_evt = EventFd::new(EFD_NONBLOCK).unwrap();
        let pause_common = PauseCommon::new(false).unwrap();
        let mut helper = EpollHelper::new(&kill_evt, pause_common.pause_evt()).unwrap();
        kill_evt.write(1).unwrap();
        let mut handler = DynamicTimeoutHandler {
            timeout: Some(Duration::ZERO),
            log: Vec::new(),
            kill_on_timeout: true,
            kill_evt: kill_evt.try_clone().unwrap(),
            device_evt: None,
        };

        helper.run(&pause_common, &mut handler).unwrap();
        assert!(handler.log.is_empty());
    }
}
