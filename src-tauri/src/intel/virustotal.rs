use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VtResult {
    pub hash: String,
    pub detections: u32,
    pub total: u32,
    pub status: String, // "clean", "malicious", "suspicious", "not-found", "error", "pending"
}

impl VtResult {
    pub fn pending() -> Self {
        Self {
            hash: String::new(),
            detections: 0,
            total: 0,
            status: "pending".to_string(),
        }
    }
}

// Compute SHA256 hash of a file
pub fn hash_file(path: &str) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    let mut hasher = Sha256::new();
    hasher.update(&data);
    let result = hasher.finalize();
    Some(format!("{:x}", result))
}

#[derive(Deserialize)]
struct VtResponse {
    data: Option<VtData>,
}

#[derive(Deserialize)]
struct VtData {
    attributes: Option<VtAttributes>,
}

#[derive(Deserialize)]
struct VtAttributes {
    last_analysis_stats: Option<VtStats>,
}

#[derive(Deserialize)]
struct VtStats {
    malicious: u32,
    suspicious: u32,
    undetected: u32,
    harmless: u32,
}

// Query VirusTotal API v3 for a SHA256 hash
// Returns VtResult with detection counts
pub fn lookup_hash(api_key: &str, sha256: &str) -> VtResult {
    let url = format!("https://www.virustotal.com/api/v3/files/{}", sha256);

    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build();

    let client = match client {
        Ok(c) => c,
        Err(e) => {
            log::warn!("VT: failed to create HTTP client: {}", e);
            return VtResult {
                hash: sha256.to_string(),
                detections: 0,
                total: 0,
                status: "error".to_string(),
            };
        }
    };

    match client
        .get(&url)
        .header("x-apikey", api_key)
        .header("accept", "application/json")
        .send()
    {
        Ok(resp) => {
            let status_code = resp.status().as_u16();
            if status_code == 404 {
                return VtResult {
                    hash: sha256.to_string(),
                    detections: 0,
                    total: 0,
                    status: "not-found".to_string(),
                };
            }
            if status_code == 429 {
                log::warn!("VT: rate limited");
                return VtResult {
                    hash: sha256.to_string(),
                    detections: 0,
                    total: 0,
                    status: "pending".to_string(),
                };
            }
            if status_code != 200 {
                log::warn!("VT: unexpected status {}", status_code);
                return VtResult {
                    hash: sha256.to_string(),
                    detections: 0,
                    total: 0,
                    status: "error".to_string(),
                };
            }

            match resp.json::<VtResponse>() {
                Ok(vt) => {
                    if let Some(stats) = vt
                        .data
                        .and_then(|d| d.attributes)
                        .and_then(|a| a.last_analysis_stats)
                    {
                        let detections = stats.malicious + stats.suspicious;
                        let total =
                            stats.malicious + stats.suspicious + stats.undetected + stats.harmless;
                        let status = if detections == 0 {
                            "clean"
                        } else if stats.malicious > 0 {
                            "malicious"
                        } else {
                            "suspicious"
                        };
                        VtResult {
                            hash: sha256.to_string(),
                            detections,
                            total,
                            status: status.to_string(),
                        }
                    } else {
                        VtResult {
                            hash: sha256.to_string(),
                            detections: 0,
                            total: 0,
                            status: "not-found".to_string(),
                        }
                    }
                }
                Err(e) => {
                    log::warn!("VT: failed to parse response: {}", e);
                    VtResult {
                        hash: sha256.to_string(),
                        detections: 0,
                        total: 0,
                        status: "error".to_string(),
                    }
                }
            }
        }
        Err(e) => {
            log::warn!("VT: request failed: {}", e);
            VtResult {
                hash: sha256.to_string(),
                detections: 0,
                total: 0,
                status: "error".to_string(),
            }
        }
    }
}

// Rate limiter — tracks when last VT API call was made
pub struct VtRateLimiter {
    last_call: Option<Instant>,
    min_interval: std::time::Duration,
}

impl VtRateLimiter {
    pub fn new() -> Self {
        // 4 req/min = 1 every 15s, use 16s for safety margin
        Self {
            last_call: None,
            min_interval: std::time::Duration::from_secs(16),
        }
    }

    pub fn can_call(&self) -> bool {
        match self.last_call {
            None => true,
            Some(last) => last.elapsed() >= self.min_interval,
        }
    }

    pub fn record_call(&mut self) {
        self.last_call = Some(Instant::now());
    }
}
