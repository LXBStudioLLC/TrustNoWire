// OS connection table query via GetExtendedTcpTable / GetExtendedUdpTable
// Core data source — works without admin, without Npcap

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

pub struct RawConnection {
    pub protocol: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    pub pid: u32,
    pub state: String,
}

fn ip_from_u32(raw: u32) -> String {
    // Windows stores IPs in network byte order; on LE systems the first octet is the LSB
    Ipv4Addr::from(u32::from_be(raw)).to_string()
}

// IPv6 addresses come out of the tables as 16 raw bytes. Format via
// std::net::Ipv6Addr so the string is canonically compressed — this MUST
// match npcap.rs's formatting, since traffic-counter keys join on it.
fn ip_from_bytes16(raw: [u8; 16]) -> String {
    Ipv6Addr::from(raw).to_string()
}

fn port_from_raw(raw: u32) -> u16 {
    // Port stored in network byte order in low 16 bits
    (raw as u16).swap_bytes()
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

pub fn get_os_connections() -> Vec<RawConnection> {
    let mut result = Vec::new();

    unsafe {
        get_tcp_connections(&mut result);
        get_tcp6_connections(&mut result);
    }

    result
}

// Local UDP endpoint → owning PID, for IPv4 and IPv6 sockets. UDP is
// connectionless so the OS table only knows the local side; remote
// endpoints come from packet capture (see refresh_connections). This map
// is also what gives DNS log entries their process attribution.
pub fn get_udp_port_pids() -> HashMap<u16, u32> {
    let mut map = HashMap::new();

    unsafe {
        get_udp_table(&mut map);
        get_udp6_table(&mut map);
    }

    map
}

unsafe fn get_tcp_connections(result: &mut Vec<RawConnection>) {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 0;
    let _ = GetExtendedTcpTable(
        None,
        &mut size,
        false,
        AF_INET.0 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    );

    if size == 0 {
        return;
    }

    let mut buffer = vec![0u8; size as usize];
    let ret = GetExtendedTcpTable(
        Some(buffer.as_mut_ptr() as *mut _),
        &mut size,
        false,
        AF_INET.0 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    );

    if ret != 0 {
        log::error!("GetExtendedTcpTable failed with error {}", ret);
        return;
    }

    let table = &*(buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
    let num_entries = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();

    for i in 0..num_entries {
        let row = &*(rows_ptr as *const MIB_TCPROW_OWNER_PID).add(i);
        let state = row.dwState;

        // Skip LISTEN, CLOSED, TIME_WAIT, DELETE_TCB — we want active connections
        if state == 1 || state == 2 || state == 11 || state == 12 {
            continue;
        }

        let remote_ip = ip_from_u32(row.dwRemoteAddr);
        let remote_port = port_from_raw(row.dwRemotePort);

        // Skip loopback
        if remote_ip == "0.0.0.0" || remote_ip == "127.0.0.1" {
            continue;
        }

        result.push(RawConnection {
            protocol: "TCP".to_string(),
            local_ip: ip_from_u32(row.dwLocalAddr),
            local_port: port_from_raw(row.dwLocalPort),
            remote_ip,
            remote_port,
            pid: row.dwOwningPid,
            state: tcp_state_name(state).to_string(),
        });
    }
}

unsafe fn get_tcp6_connections(result: &mut Vec<RawConnection>) {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    };
    use windows::Win32::Networking::WinSock::AF_INET6;

    let mut size: u32 = 0;
    let _ = GetExtendedTcpTable(
        None,
        &mut size,
        false,
        AF_INET6.0 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    );

    if size == 0 {
        return;
    }

    let mut buffer = vec![0u8; size as usize];
    let ret = GetExtendedTcpTable(
        Some(buffer.as_mut_ptr() as *mut _),
        &mut size,
        false,
        AF_INET6.0 as u32,
        TCP_TABLE_OWNER_PID_ALL,
        0,
    );

    if ret != 0 {
        log::error!("GetExtendedTcpTable (v6) failed with error {}", ret);
        return;
    }

    let table = &*(buffer.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
    let num_entries = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();

    for i in 0..num_entries {
        let row = &*(rows_ptr as *const MIB_TCP6ROW_OWNER_PID).add(i);
        let state = row.dwState;

        if state == 1 || state == 2 || state == 11 || state == 12 {
            continue;
        }

        let remote_ip = ip_from_bytes16(row.ucRemoteAddr);
        let remote_port = port_from_raw(row.dwRemotePort);

        // Skip unspecified and loopback
        if remote_ip == "::" || remote_ip == "::1" {
            continue;
        }

        result.push(RawConnection {
            protocol: "TCP".to_string(),
            local_ip: ip_from_bytes16(row.ucLocalAddr),
            local_port: port_from_raw(row.dwLocalPort),
            remote_ip,
            remote_port,
            pid: row.dwOwningPid,
            state: tcp_state_name(state).to_string(),
        });
    }
}

unsafe fn get_udp_table(map: &mut HashMap<u16, u32>) {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::AF_INET;

    let mut size: u32 = 0;
    let _ = GetExtendedUdpTable(
        None,
        &mut size,
        false,
        AF_INET.0 as u32,
        UDP_TABLE_OWNER_PID,
        0,
    );

    if size == 0 {
        return;
    }

    let mut buffer = vec![0u8; size as usize];
    let ret = GetExtendedUdpTable(
        Some(buffer.as_mut_ptr() as *mut _),
        &mut size,
        false,
        AF_INET.0 as u32,
        UDP_TABLE_OWNER_PID,
        0,
    );

    if ret != 0 {
        log::error!("GetExtendedUdpTable failed with error {}", ret);
        return;
    }

    let table = &*(buffer.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
    let num_entries = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();

    for i in 0..num_entries {
        let row = &*(rows_ptr as *const MIB_UDPROW_OWNER_PID).add(i);
        map.insert(port_from_raw(row.dwLocalPort), row.dwOwningPid);
    }
}

unsafe fn get_udp6_table(map: &mut HashMap<u16, u32>) {
    use windows::Win32::NetworkManagement::IpHelper::{
        GetExtendedUdpTable, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
        UDP_TABLE_OWNER_PID,
    };
    use windows::Win32::Networking::WinSock::AF_INET6;

    let mut size: u32 = 0;
    let _ = GetExtendedUdpTable(
        None,
        &mut size,
        false,
        AF_INET6.0 as u32,
        UDP_TABLE_OWNER_PID,
        0,
    );

    if size == 0 {
        return;
    }

    let mut buffer = vec![0u8; size as usize];
    let ret = GetExtendedUdpTable(
        Some(buffer.as_mut_ptr() as *mut _),
        &mut size,
        false,
        AF_INET6.0 as u32,
        UDP_TABLE_OWNER_PID,
        0,
    );

    if ret != 0 {
        log::error!("GetExtendedUdpTable (v6) failed with error {}", ret);
        return;
    }

    let table = &*(buffer.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
    let num_entries = table.dwNumEntries as usize;
    let rows_ptr = table.table.as_ptr();

    for i in 0..num_entries {
        let row = &*(rows_ptr as *const MIB_UDP6ROW_OWNER_PID).add(i);
        // A dual-stack socket bound to :: shows up in both tables with the
        // same port — insert() keeping the last write is fine, the PID is
        // identical either way.
        map.insert(port_from_raw(row.dwLocalPort), row.dwOwningPid);
    }
}
