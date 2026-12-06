//! Fixed addresses used by the VPN interface.
//!
//! Android's VpnService is configured with the exact same values on the
//! Kotlin side (see `TorVpnService.kt`).

pub const TUN_ADDR: [u8; 4] = [10, 111, 0, 2];
pub const TUN_PREFIX: u8 = 24;
// The fake DNS server lives on the VPN's own address so replies use the
// same source address the apps sent their queries to.
pub const DNS_SERVER: [u8; 4] = TUN_ADDR;
pub const MTU: usize = 1500;

pub const DNS_PORT: u16 = 53;
