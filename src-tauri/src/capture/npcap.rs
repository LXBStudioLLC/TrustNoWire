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
pub fn start_capture_loop(adapter: String, promisc: bool, handle: tauri::AppHandle) -> JoinHandle<()> {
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

        // Promiscuous mode is opt-in (Settings → Capture Engine). Off, the
        // NIC still delivers all traffic to/from this host — promiscuous
        // additionally captures other devices' traffic on shared segments.
        //
        // immediate_mode is load-bearing: without it Npcap batches packet
        // delivery for up to the read timeout (500 ms), by which point the
        // ephemeral resolver socket a DNS query came from has closed and
        // the on-demand UDP-table lookup in process_packet finds nothing.
        let cap = pcap::Capture::from_device(adapter.as_str())
            .and_then(|c| c.promisc(promisc).snaplen(65535).timeout(500).immediate_mode(true).open());

        let mut cap = match cap {
            Ok(c) => c,
            Err(e) => {
                log::error!("Failed to open capture on {}: {}", adapter, e);
                *state.is_capturing.lock().unwrap() = false;
                return;
            }
        };

        log::info!("Capture started on {} (promiscuous: {})", adapter, promisc);

        // Clone local addrs into the hot loop to avoid mutex lock per packet.
        // Re-snapshotted periodically so a DHCP renew or added address
        // doesn't break in/out classification until a stop+start cycle.
        let mut local_addrs: Vec<String> = state.local_addrs.lock().unwrap().clone();
        let mut packets_since_refresh: u32 = 0;

        while !stop_flag.load(Ordering::Relaxed) {
            match cap.next_packet() {
                Ok(packet) => {
                    process_packet(packet.data, &state, &local_addrs);
                    packets_since_refresh += 1;
                    if packets_since_refresh >= 4096 {
                        packets_since_refresh = 0;
                        local_addrs = state.local_addrs.lock().unwrap().clone();
                    }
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
pub fn start_capture_loop(_adapter: String, _promisc: bool, _handle: tauri::AppHandle) -> JoinHandle<()> {
    std::thread::spawn(|| {
        log::warn!("Capture not available — Npcap feature not enabled");
    })
}

// Parsed IP packet. Bandwidth accounting uses src/dst/total_len for EVERY
// IP packet (including ICMP, IGMP, ESP, …); per-connection attribution and
// DNS parsing only apply when there's a TCP/UDP flow.
struct PacketInfo {
    src_ip: String,
    dst_ip: String,
    total_len: u64,
    flow: Option<FlowInfo>,
}

struct FlowInfo {
    src_port: u16,
    dst_port: u16,
    protocol: u8, // 6 = TCP, 17 = UDP
    payload_size: u64,
    transport: Vec<u8>,
}

fn parse_ipv4(ip_header: &[u8]) -> Option<PacketInfo> {
    if ip_header.len() < 20 {
        return None;
    }

    let ihl = (ip_header[0] & 0x0F) as usize * 4;
    // IHL below 20 is illegal (minimum IPv4 header) — reject instead of
    // misreading the header as transport payload.
    if ihl < 20 || ip_header.len() < ihl {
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

    let flow = parse_transport(&ip_header[ihl..], protocol, total_ip_len, ihl);

    Some(PacketInfo {
        src_ip,
        dst_ip,
        total_len: total_ip_len,
        flow,
    })
}

// IPv6 extension headers that carry a "next header" byte and a length we
// can walk past (RFC 8200 §4): Hop-by-Hop (0), Routing (43), Fragment (44),
// Destination Options (60), AH (51).
fn parse_ipv6(ip6_header: &[u8]) -> Option<PacketInfo> {
    // IPv6 fixed header is 40 bytes
    if ip6_header.len() < 40 {
        return None;
    }

    let payload_len = u16::from_be_bytes([ip6_header[4], ip6_header[5]]) as u64;
    let total_len = payload_len + 40;

    let src_ip = format_ipv6(&ip6_header[8..24]);
    let dst_ip = format_ipv6(&ip6_header[24..40]);

    // Walk the extension-header chain to find the transport layer.
    let mut next_header = ip6_header[6];
    let mut offset: usize = 40;
    let mut hops = 0;
    loop {
        match next_header {
            6 | 17 => break, // TCP / UDP
            0 | 43 | 60 => {
                // Hdr Ext Len is in 8-byte units, not counting the first 8
                if ip6_header.len() < offset + 8 {
                    return non_flow(src_ip, dst_ip, total_len);
                }
                let ext_len = (ip6_header[offset + 1] as usize + 1) * 8;
                next_header = ip6_header[offset];
                offset += ext_len;
            }
            44 => {
                // Fragment header: fixed 8 bytes. Non-first fragments have
                // no transport header — treat as bandwidth-only.
                if ip6_header.len() < offset + 8 {
                    return non_flow(src_ip, dst_ip, total_len);
                }
                let frag_offset =
                    u16::from_be_bytes([ip6_header[offset + 2], ip6_header[offset + 3]]) >> 3;
                next_header = ip6_header[offset];
                offset += 8;
                if frag_offset != 0 {
                    return non_flow(src_ip, dst_ip, total_len);
                }
            }
            51 => {
                // Authentication Header: Payload Len is in 4-byte units, +2
                if ip6_header.len() < offset + 8 {
                    return non_flow(src_ip, dst_ip, total_len);
                }
                let ah_len = (ip6_header[offset + 1] as usize + 2) * 4;
                next_header = ip6_header[offset];
                offset += ah_len;
            }
            // ICMPv6 (58), ESP (50), No Next Header (59), anything else:
            // count the bytes, no flow attribution.
            _ => return non_flow(src_ip, dst_ip, total_len),
        }
        hops += 1;
        if hops > 8 || offset >= ip6_header.len() {
            return non_flow(src_ip, dst_ip, total_len);
        }
    }

    let flow = parse_transport(&ip6_header[offset..], next_header, total_len, offset);

    Some(PacketInfo {
        src_ip,
        dst_ip,
        total_len,
        flow,
    })
}

fn non_flow(src_ip: String, dst_ip: String, total_len: u64) -> Option<PacketInfo> {
    Some(PacketInfo {
        src_ip,
        dst_ip,
        total_len,
        flow: None,
    })
}

// Shared TCP/UDP header parse. `header_offset` is the byte offset of the
// transport header from the start of the IP packet (IHL for v4, fixed
// header + extension chain for v6) so payload size can be derived from the
// IP-level total length.
fn parse_transport(
    transport: &[u8],
    protocol: u8,
    ip_total_len: u64,
    header_offset: usize,
) -> Option<FlowInfo> {
    if protocol != 6 && protocol != 17 {
        return None;
    }
    if transport.len() < 4 {
        return None;
    }

    let src_port = u16::from_be_bytes([transport[0], transport[1]]);
    let dst_port = u16::from_be_bytes([transport[2], transport[3]]);

    let transport_header = if protocol == 6 {
        if transport.len() >= 13 {
            ((transport[12] >> 4) as usize) * 4
        } else {
            20
        }
    } else {
        8 // UDP
    };
    let payload_size = (ip_total_len as usize).saturating_sub(header_offset + transport_header) as u64;

    Some(FlowInfo {
        src_port,
        dst_port,
        protocol,
        payload_size,
        transport: transport.to_vec(),
    })
}

// Canonically-compressed IPv6 formatting via std — matches how diff.rs
// formats OS-table addresses and how pcap device addresses stringify, so
// traffic-counter keys and local-addr comparisons line up.
fn format_ipv6(bytes: &[u8]) -> String {
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&bytes[..16]);
    std::net::Ipv6Addr::from(octets).to_string()
}

fn process_packet(data: &[u8], state: &AppState, local_addrs: &[String]) {
    if data.len() < 34 {
        return;
    }

    // Ethertype at offset 12; unwrap up to two VLAN tags (802.1Q 0x8100,
    // 802.1ad QinQ 0x88A8) — each tag inserts 4 bytes before the ethertype.
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut ip_start = 14;
    let mut vlan_tags = 0;
    while (ethertype == 0x8100 || ethertype == 0x88A8) && vlan_tags < 2 {
        if data.len() < ip_start + 4 + 20 {
            return;
        }
        ethertype = u16::from_be_bytes([data[ip_start + 2], data[ip_start + 3]]);
        ip_start += 4;
        vlan_tags += 1;
    }

    let pkt = match ethertype {
        0x0800 => parse_ipv4(&data[ip_start..]),
        0x86DD => parse_ipv6(&data[ip_start..]),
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

    let flow = match pkt.flow {
        Some(f) => f,
        None => return, // bandwidth counted; nothing further to attribute
    };

    // DNS parsing (UDP port 53)
    if flow.protocol == 17
        && (flow.src_port == 53 || flow.dst_port == 53)
        && flow.transport.len() > 8
    {
        let dns_payload = &flow.transport[8..];

        // Attribute the query to a process via the local ephemeral port:
        // outbound query → src port is ours; inbound response → dst port.
        // Only attribute when the packet actually involves this host —
        // promiscuous mode can surface other devices' DNS traffic.
        let local_port = if dst_is_local {
            Some(flow.dst_port)
        } else if src_is_local {
            Some(flow.src_port)
        } else {
            None
        };
        let attribution = local_port.and_then(|port| {
            let cached_pid = state.udp_port_map.lock().unwrap().get(&port).copied();
            let pid = match cached_pid {
                Some(p) => p,
                None => {
                    // Resolver sockets are ephemeral on Windows — dnscache
                    // and CLI tools alike open a socket per query and close
                    // it as soon as the response lands, so the periodic 2 s
                    // snapshot almost never has them. Take a fresh UDP-table
                    // snapshot now, while the socket is still open awaiting
                    // its response. The read costs well under a millisecond;
                    // the 15 ms cooldown only exists to bound a pathological
                    // DNS flood (~66 reads/s worst case) while staying well
                    // inside a single lookup's query→response window.
                    {
                        let mut last = state.udp_map_refreshed.lock().unwrap();
                        if last.elapsed() < std::time::Duration::from_millis(15) {
                            return None;
                        }
                        *last = std::time::Instant::now();
                    }
                    let fresh = crate::capture::diff::get_udp_port_pids();
                    let pid = fresh.get(&port).copied();
                    *state.udp_port_map.lock().unwrap() = fresh;
                    pid?
                }
            };
            if pid == 0 {
                return None;
            }
            let cached_name = state
                .process_cache
                .lock()
                .unwrap()
                .get(&pid)
                .map(|p| p.name.clone());
            let name = match cached_name {
                Some(n) => n,
                None => {
                    // Not seen by a refresh cycle yet (short-lived socket) —
                    // resolve directly. DNS-rate only, bounded by the same
                    // cooldown that gated the table refresh above.
                    if let Some(info) = crate::analysis::process::get_process_info(pid) {
                        let n = info.name.clone();
                        state.process_cache.lock().unwrap().insert(pid, info);
                        state
                            .process_cache_inserted
                            .lock()
                            .unwrap()
                            .insert(pid, std::time::Instant::now());
                        n
                    } else {
                        format!("PID {}", pid)
                    }
                }
            };
            Some((name, pid))
        });

        let mut dns_map = state.dns_map.lock().unwrap();
        if let Some(entry) = dns::parse_dns_packet(dns_payload, &mut dns_map, attribution) {
            drop(dns_map);
            let mut dns_log = state.dns_log.lock().unwrap();
            if dns_log.len() >= crate::state::DNS_LOG_CAP {
                dns_log.pop_front();
            }
            dns_log.push_back(entry);
        }
    }

    // Update per-connection traffic counters in state.traffic_counters,
    // keyed identically to Connection.id. The lock is held only for the
    // single hashmap operation, so refresh-thread Vec rebuilds cannot
    // race with the capture thread's per-packet accounting.
    let proto_str = if flow.protocol == 6 { "TCP" } else { "UDP" };
    let mut counters = state.traffic_counters.lock().unwrap();
    if dst_is_local {
        // Inbound: local=dst, remote=src
        let key = format!(
            "{}:{}->{}:{}/{}",
            pkt.dst_ip, flow.dst_port, pkt.src_ip, flow.src_port, proto_str
        );
        counters.entry(key).or_insert((0, 0)).0 += flow.payload_size;
    } else if src_is_local {
        // Outbound: local=src, remote=dst
        let key = format!(
            "{}:{}->{}:{}/{}",
            pkt.src_ip, flow.src_port, pkt.dst_ip, flow.dst_port, proto_str
        );
        counters.entry(key).or_insert((0, 0)).1 += flow.payload_size;
    }
    // Neither side local (broadcast/multicast/promiscuous) — bandwidth
    // already accounted, no per-connection attribution.
}

#[cfg(test)]
mod tests {
    use super::*;

    // 20-byte IPv4 header + 8-byte UDP header + 4-byte payload,
    // 10.0.0.2:12345 -> 10.0.0.1:8080
    fn ipv4_udp_packet() -> Vec<u8> {
        let mut p = vec![
            0x45, 0x00, 0x00, 0x20, // ver/ihl, tos, total_len = 32
            0x00, 0x00, 0x00, 0x00, // id, flags/frag
            0x40, 17, 0x00, 0x00, // ttl, proto=UDP, checksum
            10, 0, 0, 2, // src
            10, 0, 0, 1, // dst
        ];
        p.extend_from_slice(&[0x30, 0x39, 0x1F, 0x90]); // ports 12345 -> 8080
        p.extend_from_slice(&[0x00, 0x0C, 0x00, 0x00]); // udp len 12, checksum
        p.extend_from_slice(&[1, 2, 3, 4]); // payload
        p
    }

    #[test]
    fn ipv4_illegal_ihl_rejected() {
        let mut p = ipv4_udp_packet();
        p[0] = 0x44; // IHL nibble 4 → claims a 16-byte header, below legal minimum
        assert!(parse_ipv4(&p).is_none());
    }

    #[test]
    fn ipv4_udp_flow_parses() {
        let pkt = parse_ipv4(&ipv4_udp_packet()).expect("should parse");
        assert_eq!(pkt.src_ip, "10.0.0.2");
        assert_eq!(pkt.dst_ip, "10.0.0.1");
        assert_eq!(pkt.total_len, 32);
        let flow = pkt.flow.expect("UDP flow expected");
        assert_eq!(flow.src_port, 12345);
        assert_eq!(flow.dst_port, 8080);
        assert_eq!(flow.payload_size, 4); // 32 - 20 (IP) - 8 (UDP)
    }

    #[test]
    fn ipv6_hop_by_hop_extension_header_walked() {
        let mut p = vec![
            0x60, 0x00, 0x00, 0x00, // ver/tc/flow
            0x00, 0x10, // payload_len = 16 (8 hbh + 8 udp)
            0x00, // next header = Hop-by-Hop
            0x40, // hop limit
        ];
        p.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // src
        p.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]); // dst
        p.extend_from_slice(&[17, 0, 0, 0, 0, 0, 0, 0]); // HbH: next=UDP, len=0 (8 bytes)
        p.extend_from_slice(&[0x30, 0x39, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00]); // UDP 12345 -> 53
        let pkt = parse_ipv6(&p).expect("should parse");
        assert_eq!(pkt.src_ip, "fe80::1");
        assert_eq!(pkt.dst_ip, "2001:db8::2");
        let flow = pkt.flow.expect("UDP flow behind ext header expected");
        assert_eq!(flow.protocol, 17);
        assert_eq!(flow.dst_port, 53);
    }

    #[test]
    fn ipv6_icmpv6_counts_bandwidth_without_flow() {
        let mut p = vec![
            0x60, 0x00, 0x00, 0x00, 0x00, 0x08, // payload_len = 8
            58,   // next header = ICMPv6
            0x40,
        ];
        p.extend_from_slice(&[0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(&[0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // NA
        let pkt = parse_ipv6(&p).expect("should parse for bandwidth");
        assert_eq!(pkt.total_len, 48); // 40 fixed + 8 payload
        assert!(pkt.flow.is_none(), "ICMPv6 must not produce a flow");
    }

    #[test]
    fn vlan_tagged_frame_unwrapped_and_counted() {
        let state = crate::state::AppState::new();
        let mut frame = vec![0u8; 12]; // dst + src MAC
        frame.extend_from_slice(&[0x81, 0x00, 0x00, 0x0A]); // 802.1Q tag, VLAN 10
        frame.extend_from_slice(&[0x08, 0x00]); // inner ethertype IPv4
        frame.extend_from_slice(&ipv4_udp_packet());

        let local = vec!["10.0.0.1".to_string()];
        process_packet(&frame, &state, &local);

        assert_eq!(
            state.captured_bytes_in.load(Ordering::Relaxed),
            32,
            "VLAN-tagged inbound packet must count toward bandwidth"
        );
        let counters = state.traffic_counters.lock().unwrap();
        let (bytes_in, _) = counters
            .get("10.0.0.1:8080->10.0.0.2:12345/UDP")
            .expect("per-connection counter should exist");
        assert_eq!(*bytes_in, 4);
    }
}

