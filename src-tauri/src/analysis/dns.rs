use crate::models::dns_entry::DnsEntry;
use lru::LruCache;
use std::sync::atomic::{AtomicU64, Ordering};

// Monotonic tiebreaker: two responses for the same domain in the same
// millisecond (A + AAAA arriving back-to-back) would otherwise collide on
// id and trigger React key warnings.
static DNS_SEQ: AtomicU64 = AtomicU64::new(0);

pub fn parse_dns_packet(
    udp_payload: &[u8],
    dns_map: &mut LruCache<String, String>,
    attribution: Option<(String, u32)>,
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
                dns_map.put(ip.clone(), domain.clone());
                response_ips.push(ip);
            }
            dns_parser::RData::AAAA(aaaa) => {
                let ip = aaaa.0.to_string();
                dns_map.put(ip.clone(), domain.clone());
                response_ips.push(ip);
            }
            _ => {}
        }
    }

    let primary_ip = response_ips.first().cloned().unwrap_or_default();
    let ttl = packet.answers.first().map(|a| a.ttl);

    // Process attribution is resolved by the caller (npcap.rs) from the
    // packet's local ephemeral port via the GetExtendedUdpTable port→PID
    // map — per-query accuracy, not a table-wide guess.
    let (proc_name, pid) = attribution.unwrap_or_else(|| ("\u{2014}".to_string(), 0));

    let seq = DNS_SEQ.fetch_add(1, Ordering::Relaxed);

    Some(DnsEntry {
        id: format!(
            "dns-{}-{}-{}",
            chrono::Utc::now().timestamp_millis(),
            seq,
            &domain
        ),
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
