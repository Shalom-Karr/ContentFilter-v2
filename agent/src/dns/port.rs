//! Any user can take our port while the agent restarts. Without it no name opens on this PC, so we take it back.

use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tracing::{error, info};
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, TCP_TABLE_OWNER_PID_LISTENER, UDP_TABLE_OWNER_PID,
};
use windows::Win32::System::Threading::{OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};

use crate::process::{identity, monitor};

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const GONE_WITHIN_MS: u32 = 2000;

/// One of Windows' lists of open ports. Numbers are in units of 4 bytes, and the process is last in each row.
struct Table {
    tcp: bool,
    family: u32,
    row: usize,
    address: usize,
    port: usize,
}

const TABLES: [Table; 4] = [
    Table { tcp: false, family: AF_INET, row: 3, address: 0, port: 1 },
    Table { tcp: false, family: AF_INET6, row: 7, address: 0, port: 5 },
    Table { tcp: true, family: AF_INET, row: 6, address: 1, port: 2 },
    Table { tcp: true, family: AF_INET6, row: 14, address: 0, port: 5 },
];

impl Table {
    fn read(&self) -> Vec<u32> {
        let mut size = 0;
        // The list can grow between two calls.
        for _ in 0..5 {
            let mut data = vec![0u32; (size as usize).div_ceil(4)];
            let to = (!data.is_empty()).then(|| data.as_mut_ptr().cast::<c_void>());
            let result = unsafe {
                if self.tcp {
                    GetExtendedTcpTable(to, &mut size, false, self.family, TCP_TABLE_OWNER_PID_LISTENER, 0)
                } else {
                    GetExtendedUdpTable(to, &mut size, false, self.family, UDP_TABLE_OWNER_PID, 0)
                }
            };
            if result == 0 && !data.is_empty() {
                return data;
            }
        }
        Vec::new()
    }

    /// Address and process of each program on this port.
    fn users(&self, port: u16) -> Vec<(IpAddr, u32)> {
        let data = self.read();
        let Some((count, rows)) = data.split_first() else { return Vec::new() };
        let rows = rows.chunks_exact(self.row).take(*count as usize);
        let here = rows.filter(|row| u16::from_be(row[self.port] as u16) == port);
        here.map(|row| {
            let part = |n: usize| row[self.address + n].to_ne_bytes();
            let ip = if self.family == AF_INET {
                Ipv4Addr::from(part(0)).into()
            } else {
                let bytes: Vec<u8> = (0..4).flat_map(part).collect();
                Ipv6Addr::from(<[u8; 16]>::try_from(bytes).unwrap()).into()
            };
            (ip, row[self.row - 1])
        })
        .collect()
    }
}

/// Programs that keep others from using this address: those on it, or else those on every address of this PC.
fn owners(address: SocketAddr) -> Vec<u32> {
    let users: Vec<_> = TABLES.iter().flat_map(|table| table.users(address.port())).collect();
    let on = |is_it: &dyn Fn(IpAddr) -> bool| {
        let mut found: Vec<u32> = users.iter().filter(|(ip, _)| is_it(*ip)).map(|(_, pid)| *pid).collect();
        found.sort();
        found.dedup();
        found
    };
    let exact = on(&|ip| ip == address.ip());
    if exact.is_empty() { on(&|ip| ip.is_unspecified()) } else { exact }
}

/// Ends the programs a person opened that use our address, and returns their names. A service there was put in
/// place by an administrator, so it stays.
pub fn take_back(address: SocketAddr) -> Vec<String> {
    let taken = owners(address).into_iter().filter(|pid| *pid != std::process::id() && identity::is_opened_by_a_person(*pid));
    taken.filter_map(end).collect()
}

fn end(pid: u32) -> Option<String> {
    let path = monitor::get_process_path(pid)?;
    let name = path.file_name()?.to_string_lossy().into_owned();
    let result = unsafe {
        OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid).and_then(|process| {
            let result = TerminateProcess(process, 1);
            // The port is free only once the program is gone.
            WaitForSingleObject(process, GONE_WITHIN_MS);
            let _ = CloseHandle(process);
            result
        })
    };
    if let Err(e) = result {
        error!(%e, "Could not end {name} (PID {pid}), which uses the filter's DNS port");
        return None;
    }
    info!("Ended {name} (PID {pid}), which used the filter's DNS port");
    Some(name)
}
