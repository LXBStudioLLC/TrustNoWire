use crate::models::dns_entry::DnsEntry;
use std::collections::HashMap;

pub fn parse_dns_packet(
    udp_payload: &[u8],
    dns_map: &mut HashMap<String, String>,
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

    Some(DnsEntry {
        id: format!("dns-{}-{}", chrono::Utc::now().timestamp_millis(), &domain),
        timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
        query_domain: domain,
        record_type,
        response_ips,
        primary_ip,
        ttl,
        process_name: "\u{2014}".to_string(),
        pid: 0,
        is_suspicious: false,
    })
}
