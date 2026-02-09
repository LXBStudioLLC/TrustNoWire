use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub id: String,
    #[serde(rename = "proto")]
    pub protocol: String,
    pub local_ip: String,
    pub local_port: u16,
    #[serde(rename = "ip")]
    pub remote_ip: String,
    #[serde(rename = "port")]
    pub remote_port: u16,
    pub hostname: String,
    #[serde(rename = "process")]
    pub process_name: String,
    pub pid: u32,
    pub icon: String,
    pub country: String,
    pub org: String,
    pub asn: String,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub domain_age: String,
    pub infra: String,
    #[serde(rename = "flags")]
    pub threat_flags: Vec<String>,
    pub threat_score: u8,
    pub signer: String,
    pub source: String,
    pub first_seen: String,
    pub last_seen: String,
    pub state: String,
    // VirusTotal scan results
    pub vt_status: String,
    pub vt_detections: u32,
    pub vt_total: u32,
}

impl Connection {
    pub fn connection_key(&self) -> String {
        format!(
            "{}:{}->{}:{}/{}",
            self.local_ip, self.local_port, self.remote_ip, self.remote_port, self.protocol
        )
    }
}
