// Copyright © 2022, Microsoft Corporation
//
// SPDX-License-Identifier: Apache-2.0
//

use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::result;
use std::time::{Duration, Instant};

use log::debug;
use thiserror::Error;
use vmm_sys_util::errno::Error as ErrnoError;
use vmm_sys_util::sock_ctrl_msg::ScmSocket;

#[derive(Error, Debug)]
pub enum Error {
    #[error("Cannot connect to TPM socket")]
    ConnectToSocket(#[source] io::Error),
    #[error("TPM socket stream is not initialised")]
    NotInitialised,
    #[error("TPM socket is not connected")]
    NotConnected,
    #[error("Buffer too small for socket read: have {have} bytes, need {need}")]
    BufferTooSmall { have: usize, need: usize },
    #[error("Unexpected EOF reading from TPM socket: got {got} bytes, expected {expected}")]
    UnexpectedEof { got: usize, expected: usize },
    #[error("Failed to read from TPM socket")]
    ReadFromSocket(#[source] io::Error),
    #[error("Failed to write to TPM socket")]
    WriteToSocket(#[source] ErrnoError),
    #[error("TPM socket operation timed out")]
    Timeout,
}
type Result<T> = result::Result<T, Error>;

fn remaining_timeout(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .map(|d| d.max(Duration::from_micros(1)))
        .ok_or(Error::Timeout)
}

#[derive(PartialEq)]
enum SocketDevState {
    Disconnected,
    Connecting,
    Connected,
}

pub struct SocketDev {
    state: SocketDevState,
    stream: Option<UnixStream>,
    // Fd sent to swtpm process for Data Channel
    write_msgfd: Option<OwnedFd>,
    // Data Channel used by Cloud-Hypervisor
    data_fd: RawFd,
    // Control Channel used by Cloud-Hypervisor
    control_fd: RawFd,
}

impl Default for SocketDev {
    fn default() -> Self {
        Self::new()
    }
}

impl SocketDev {
    pub fn new() -> Self {
        Self {
            state: SocketDevState::Disconnected,
            stream: None,
            write_msgfd: None,
            control_fd: -1,
            data_fd: -1,
        }
    }

    pub fn init(&mut self, path: impl AsRef<Path>) -> Result<()> {
        self.connect(path)?;
        Ok(())
    }

    pub fn connect(&mut self, socket_path: impl AsRef<Path>) -> Result<()> {
        let socket_path = socket_path.as_ref();
        self.state = SocketDevState::Connecting;

        let socket_path_s = socket_path.to_str().unwrap();
        let s = UnixStream::connect(socket_path).map_err(Error::ConnectToSocket)?;
        self.control_fd = s.as_raw_fd();
        self.stream = Some(s);
        self.state = SocketDevState::Connected;
        debug!("Connected to tpm socket path : {socket_path_s:?}");
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn from_stream(stream: UnixStream) -> Self {
        let control_fd = stream.as_raw_fd();
        Self {
            state: SocketDevState::Connected,
            stream: Some(stream),
            write_msgfd: None,
            control_fd,
            data_fd: -1,
        }
    }

    pub fn disconnect(&mut self) {
        self.stream = None;
        self.write_msgfd = None;
        self.control_fd = -1;
        self.state = SocketDevState::Disconnected;
    }

    pub fn set_datafd(&mut self, fd: RawFd) {
        self.data_fd = fd;
    }

    pub fn set_msgfd(&mut self, fd: OwnedFd) {
        self.write_msgfd = Some(fd);
    }

    pub fn write(&mut self, buf: &[u8], deadline: Instant) -> Result<usize> {
        let Some(mut stream) = self.stream.as_ref() else {
            return Err(Error::NotInitialised);
        };
        if !matches!(self.state, SocketDevState::Connected) {
            return Err(Error::NotConnected);
        }

        let mut written = 0usize;
        if let Some(fd) = &self.write_msgfd {
            let sent = loop {
                let rem = remaining_timeout(deadline)?;
                stream
                    .set_write_timeout(Some(rem))
                    .map_err(|e| Error::WriteToSocket(e.into()))?;
                match stream.send_with_fd(buf, fd.as_raw_fd()) {
                    Ok(n) => break n,
                    Err(e) => match io::Error::from_raw_os_error(e.errno()).kind() {
                        ErrorKind::Interrupted => continue,
                        ErrorKind::WouldBlock | ErrorKind::TimedOut => return Err(Error::Timeout),
                        _ => return Err(Error::WriteToSocket(e)),
                    },
                }
            };
            if sent == 0 {
                return Ok(0);
            }
            written = sent;
            self.write_msgfd = None;
        }

        while written < buf.len() {
            let rem = remaining_timeout(deadline)?;
            stream
                .set_write_timeout(Some(rem))
                .map_err(|e| Error::WriteToSocket(e.into()))?;
            match stream.write(&buf[written..]) {
                Ok(0) => break,
                Ok(n) => written += n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Err(Error::Timeout);
                }
                Err(e) => return Err(Error::WriteToSocket(e.into())),
            }
        }

        Ok(written)
    }

    /// Read exactly `expected` bytes from the socket into `buf[0..expected]` before `deadline`.
    pub fn read_exact(
        &mut self,
        buf: &mut [u8],
        expected: usize,
        deadline: Instant,
    ) -> Result<usize> {
        let Some(mut socket) = self.stream.as_ref() else {
            return Err(Error::NotInitialised);
        };
        if expected > buf.len() {
            return Err(Error::BufferTooSmall {
                have: buf.len(),
                need: expected,
            });
        }
        let mut total = 0usize;
        while total < expected {
            let rem = remaining_timeout(deadline)?;
            socket
                .set_read_timeout(Some(rem))
                .map_err(Error::ReadFromSocket)?;
            match socket.read(&mut buf[total..expected]) {
                Ok(0) => {
                    return Err(Error::UnexpectedEof {
                        got: total,
                        expected,
                    });
                }
                Ok(n) => total += n,
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Err(Error::Timeout);
                }
                Err(e) => return Err(Error::ReadFromSocket(e)),
            }
        }
        Ok(total)
    }
}
