use crate::analysis::dns;
use crate::state::AppState;
use serde::Serialize;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;
use tauri::Manager;

#[derive(Debug, Clone, Serialize)]
pub struct AdapterInfo {
    pub name: String,
    pub description: String,
}

#[cfg(feature = "capture")]
pub fn list_adapters() -> Vec<AdapterInfo> {
    match pcap::Device::list() {
        Ok(devices) => devices
            .into_iter()
            .map(|d| AdapterInfo {
                description: d.desc.unwrap_or_else(|| "No description".to_string()),
                name: d.name,
            })
            .collect(),
        Err(e) => {
            log::error!("Failed to list adapters: {}", e);
            vec![]
        }
    }
}

#[cfg(not(feature = "capture"))]
pub fn list_adapters() -> Vec<AdapterInfo> {
    vec![AdapterInfo {
        name: "unavailable".to_string(),
        description: "Npcap not available — build with --features capture".to_string(),
    }]
}

#[cfg(feature = "capture")]
pub fn start_capture_loop(adapter: String, handle: tauri::AppHandle) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let state = handle.state::<AppState>();
        let stop_flag = state.stop_flag.clone();

        // Populate local addresses from the adapter so we can classify in vs out correctly
        if let Ok(devices) = pcap::Device::list() {
            if let Some(dev) = devices.iter().find(|d| d.name == adapter) {
                let addrs: Vec<String> = dev
                    .addresses
                    .iter()
                    .map(|a| a.addr.to_string())
                    .collect();
                log::info!("Local addresses on {}: {:?}", adapter, addrs);
                *state.local_addrs.lock().unwrap() = addrs;
            }
        }

        let cap = pcap::Capture::from_device(adapter.as_str())
            .and_then(|c| c.promisc(true).snaplen(65535).timeout(500).open());

        let mut cap = match cap {
            Ok(c) => c,
            Err(e) => {
                log::error!("Failed to open capture on {}: {}", adapter, e);
                *state.is_capturing.lock().unwrap() = false;
                return;
            }
        };

        log::info!("Capture started on {}", adapter);

        // Clone local addrs into the hot loop to avoid mutex lock per packet
        let local_addrs: Vec<String> = state.local_addrs.lock().unwrap().clone();

        while !stop_flag.load(Ordering::Relaxed) {
            match cap.next_packet() {
                Ok(packet) => {
                    process_packet(packet.data, &state, &local_addrs);
                }
                Err(pcap::Error::TimeoutExpired) => continue,
                Err(e) => {
                    log::error!("Capture error: {}", e);
                    break;
                }
            }
        }

        log::info!("Capture stopped");
        *state.is_capturing.lock().unwrap() = false;
    })
}

#[cfg(not(feature = "capture"))]
pub fn start_capture_loop(_adapter: String, _handle: tauri::AppHandle) -> JoinHandle<()> {
    std::thread::spawn(|| {
        log::warn!("Capture not available — Npcap feature not enabled");
    })
}

// Parsed IP packet info
struct PacketInfo {
    src_ip: String,
    dst_ip: String,
    src_port: u16,
    dst_port: u16,
    protocol: u8,
    payload_size: u64,
    total_len: u64,
    transport: Vec<u8>,
}

fn parse_ipv4(ip_header: &[u8]) -> Option<PacketInfo> {
    let ihl = (ip_header[0] & 0x0F) as usize * 4;
    if ip_header.len() < ihl {
        return None;
    }

    let protocol = ip_header[9];
    let src_ip = format!(
        "{}.{}.{}.{}",
        ip_header[12], ip_header[13], ip_header[14], ip_header[15]
    );
    let dst_ip = format!(
        "{}.{}.{}.{}",
        ip_header[16], ip_header[17], ip_header[18], ip_header[19]
    );

    let total_ip_len = u16::from_be_bytes([ip_header[2], ip_header[3]]) as u64;

    let transport = &ip_header[ihl..];
    if transport.len() < 4 {
        return None;
    }

    let src_port = u16::from_be_bytes([transport[0], transport[1]]);
    let dst_port = u16::from_be_bytes([transport[2], transport[3]]);

    let header_size = if protocol == 6 {
        let tcp_data_offset = if transport.len() >= 13 {
            ((transport[12] >> 4) as usize) * 4
        } else {
            20
        };
        ihl + tcp_data_offset
    } else if protocol == 17 {
        ihl + 8
    } else {
        return None;
    };
    let payload_size = (total_ip_len as usize).saturating_sub(header_size) as u64;

    Some(PacketInfo {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        payload_size,
        total_len: total_ip_len,
        transport: transport.to_vec(),
    })
}

fn parse_ipv6(ip6_header: &[u8]) -> Option<PacketInfo> {
    // IPv6 fixed header is 40 bytes
    if ip6_header.len() < 40 {
        return None;
    }

    let payload_len = u16::from_be_bytes([ip6_header[4], ip6_header[5]]) as u64;
    let next_header = ip6_header[6]; // protocol (6=TCP, 17=UDP)

    // Format IPv6 src/dst from bytes 8-23 and 24-39
    let src_ip = format_ipv6(&ip6_header[8..24]);
    let dst_ip = format_ipv6(&ip6_header[24..40]);

    let transport = &ip6_header[40..];
    if transport.len() < 4 {
        return None;
    }

    // Only handle TCP (6) and UDP (17) — skip extension headers for now
    if next_header != 6 && next_header != 17 {
        return None;
    }

    let src_port = u16::from_be_bytes([transport[0], transport[1]]);
    let dst_port = u16::from_be_bytes([transport[2], transport[3]]);

    let header_size = if next_header == 6 {
        let tcp_data_offset = if transport.len() >= 13 {
            ((transport[12] >> 4) as usize) * 4
        } else {
            20
        };
        tcp_data_offset
    } else {
        8 // UDP
    };
    let payload_size = (payload_len as usize).saturating_sub(header_size) as u64;

    Some(PacketInfo {
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol: next_header,
        payload_size,
        total_len: payload_len + 40,
        transport: transport.to_vec(),
    })
}

fn format_ipv6(bytes: &[u8]) -> String {
    let mut groups = Vec::with_capacity(8);
    for i in (0..16).step_by(2) {
        groups.push(format!("{:x}", u16::from_be_bytes([bytes[i], bytes[i + 1]])));
    }
    groups.join(":")
}

fn process_packet(data: &[u8], state: &AppState, local_addrs: &[String]) {
    if data.len() < 34 {
        return;
    }

    let ethertype = u16::from_be_bytes([data[12], data[13]]);

    let pkt = match ethertype {
        0x0800 => parse_ipv4(&data[14..]),
        0x86DD => parse_ipv6(&data[14..]),
        _ => return,
    };

    let pkt = match pkt {
        Some(p) => p,
        None => return,
    };

    // Classify direction using the adapter's actual IP addresses
    let dst_is_local = local_addrs.iter().any(|a| *a == pkt.dst_ip);
    let src_is_local = local_addrs.iter().any(|a| *a == pkt.src_ip);

    if dst_is_local {
        state.captured_bytes_in.fetch_add(pkt.total_len, Ordering::Relaxed);
    } else if src_is_local {
        state.captured_bytes_out.fetch_add(pkt.total_len, Ordering::Relaxed);
    } else {
        // Neither side matches our IPs — count as inbound (broadcast/multicast/other)
        state.captured_bytes_in.fetch_add(pkt.total_len, Ordering::Relaxed);
    }

    // DNS parsing (UDP port 53)
    if pkt.protocol == 17 && (pkt.src_port == 53 || pkt.dst_port == 53) && pkt.transport.len() > 8 {
        let dns_payload = &pkt.transport[8..];
        // Snapshot connections briefly so dns.rs can attempt process
        // attribution against any UDP/53 entry (today the OS table is
        // TCP-only, so this is plumbing for v1.1 — see dns.rs comment).
        let conns_snapshot = state.connections.lock().unwrap().clone();
        let mut dns_map = state.dns_map.lock().unwrap();
        if let Some(entry) = dns::parse_dns_packet(dns_payload, &mut dns_map, &conns_snapshot) {
            let mut dns_log = state.dns_log.lock().unwrap();
            if dns_log.len() >= 500 {
                dns_log.remove(0);
            }
            dns_log.push(entry);
        }
    }

    // Update per-connection traffic counters in state.traffic_counters,
    // keyed identically to Connection.id. The lock is held only for the
    // single hashmap operation, so refresh-thread Vec rebuilds cannot
    // race with the capture thread's per-packet accounting.
    if pkt.protocol == 6 || pkt.protocol == 17 {
        let proto_str = if pkt.protocol == 6 { "TCP" } else { "UDP" };
        let mut counters = state.traffic_counters.lock().unwrap();
        if dst_is_local {
            // Inbound: local=dst, remote=src
            let key = format!(
                "{}:{}->{}:{}/{}",
                pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, proto_str
            );
            counters.entry(key).or_insert((0, 0)).0 += pkt.payload_size;
        } else if src_is_local {
            // Outbound: local=src, remote=dst
            let key = format!(
                "{}:{}->{}:{}/{}",
                pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, proto_str
            );
            counters.entry(key).or_insert((0, 0)).1 += pkt.payload_size;
        }
        // Neither side local (broadcast/multicast/promiscuous) — bandwidth
        // already accounted, no per-connection attribution.
    }
}
