use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DnsEntry {
    pub id: String,
    pub timestamp: String,
    #[serde(rename = "domain")]
    pub query_domain: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub response_ips: Vec<String>,
    #[serde(rename = "ip")]
    pub primary_ip: String,
    pub ttl: Option<u32>,
    #[serde(rename = "process")]
    pub process_name: String,
    pub pid: u32,
    #[serde(rename = "suspicious")]
    pub is_suspicious: bool,
}
