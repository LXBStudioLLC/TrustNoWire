// OS connection table query via GetExtendedTcpTable / GetExtendedUdpTable
// Core data source — works without admin, without Npcap

use std::net::Ipv4Addr;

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

    // TCP connections
    unsafe {
        get_tcp_connections(&mut result);
    }

    result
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
