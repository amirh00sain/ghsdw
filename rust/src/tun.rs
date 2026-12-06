//! A raw-IP `smoltcp::phy::Device` backed by Android's VpnService TUN fd.

use std::collections::VecDeque;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::Arc;

use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

use crate::config::MTU;

pub struct TunDevice {
    fd: Arc<OwnedFd>,
    /// Packets read from the fd that have not been handed to smoltcp yet.
    pending: VecDeque<Vec<u8>>,
}

impl TunDevice {
    /// Takes ownership of `fd`; the caller must not close it afterwards.
    pub fn new(fd: RawFd) -> anyhow::Result<Self> {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
        if flags < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: the fd came from Android's VpnService.establish() and is
        // transferred to this process; this function takes sole ownership.
        let fd = unsafe { Arc::new(OwnedFd::from_raw_fd(fd)) };
        Ok(Self {
            fd,
            pending: VecDeque::with_capacity(128),
        })
    }

    pub fn fd(&self) -> Arc<OwnedFd> {
        Arc::clone(&self.fd)
    }

    pub fn pending(&self) -> &VecDeque<Vec<u8>> {
        &self.pending
    }

    /// Drain as many packets as are currently available from the TUN fd.
    pub fn read_ready(&mut self) -> anyhow::Result<usize> {
        let mut count = 0;
        let mut buf = vec![0u8; MTU + 64];
        loop {
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n > 0 {
                self.pending.push_back(buf[..n as usize].to_vec());
                count += 1;
                if count >= 128 {
                    break;
                }
            } else if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                break;
            } else if n == 0 {
                break;
            } else {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        Ok(count)
    }
}

pub struct TunRx {
    data: Vec<u8>,
}

impl RxToken for TunRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.data)
    }
}

pub struct TunTx {
    fd: Arc<OwnedFd>,
}

impl TxToken for TunTx {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);

        let mut written = 0usize;
        while written < buf.len() {
            let n = unsafe {
                libc::write(
                    self.fd.as_raw_fd(),
                    buf[written..].as_ptr() as *const libc::c_void,
                    buf.len() - written,
                )
            };
            if n > 0 {
                written += n as usize;
            } else if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock {
                break;
            } else {
                break;
            }
        }
        result
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRx where Self: 'a;
    type TxToken<'a> = TunTx where Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let data = self.pending.pop_front()?;
        Some((TunRx { data }, TunTx { fd: Arc::clone(&self.fd) }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunTx { fd: Arc::clone(&self.fd) })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = MTU;
        caps.max_burst_size = Some(64);
        caps.checksum = ChecksumCapabilities::default();
        caps
    }
}
