use crate::models::connection::Connection;
use crate::models::dns_entry::DnsEntry;
use std::collections::HashMap;

pub fn parse_dns_packet(
    udp_payload: &[u8],
    dns_map: &mut HashMap<String, String>,
    connections: &[Connection],
) -> Option<DnsEntry> {
    let packet = dns_parser::Packet::parse(udp_payload).ok()?;

    let question = packet.questions.first()?;
    let domain = question.qname.to_string();
    if domain.is_empty() {
        return None;
    }

    let record_type = format!("{:?}", question.qtype);

    let mut response_ips = Vec::new();
    for answer in &packet.answers {
        match &answer.data {
            dns_parser::RData::A(a) => {
                let ip = a.0.to_string();
                dns_map.insert(ip.clone(), domain.clone());
                response_ips.push(ip);
            }
            dns_parser::RData::AAAA(aaaa) => {
                let ip = aaaa.0.to_string();
                dns_map.insert(ip.clone(), domain.clone());
                response_ips.push(ip);
            }
            _ => {}
        }
    }

    let primary_ip = response_ips.first().cloned().unwrap_or_default();
    let ttl = packet.answers.first().map(|a| a.ttl);

    // Process attribution: search the OS connection table for any UDP/53
    // connection. Until GetExtendedUdpTable support lands (deferred to
    // v1.1), state.connections has no UDP entries and this will always
    // fall through to "—" / 0 — current display behavior is unchanged.
    // The plumbing is in place so attribution begins working
    // automatically once UDP table queries are added.
    let (proc_name, pid) = connections
        .iter()
        .find(|c| c.protocol == "UDP" && (c.remote_port == 53 || c.local_port == 53))
        .map(|c| (c.process_name.clone(), c.pid))
        .unwrap_or_else(|| ("\u{2014}".to_string(), 0));

    Some(DnsEntry {
        id: format!("dns-{}-{}", chrono::Utc::now().timestamp_millis(), &domain),
        timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
        query_domain: domain,
        record_type,
        response_ips,
        primary_ip,
        ttl,
        process_name: proc_name,
        pid,
        is_suspicious: false,
    })
}
