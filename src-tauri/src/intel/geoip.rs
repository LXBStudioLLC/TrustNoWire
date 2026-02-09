// IP geolocation via ip-api.com batch API (free, no key required)
// Returns country code, org, ASN, and ISP for up to 100 IPs per request
// Rate limit: 15 requests/minute for batch endpoint

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GeoInfo {
    pub country_code: String, // "US", "DE", etc.
    pub org: String,          // "Google LLC"
    pub asn: String,          // "AS15169"
    pub isp: String,          // "Google LLC"
}

#[derive(Deserialize)]
struct IpApiResponse {
    status: String,
    query: String,
    #[serde(rename = "countryCode", default)]
    country_code: String,
    #[serde(default)]
    org: String,
    #[serde(rename = "as", default)]
    as_field: String, // "AS15169 Google LLC"
    #[serde(default)]
    isp: String,
}

// Lookup geo info for a batch of IPs (max 100 per call)
// Returns a map of IP -> GeoInfo for successful lookups
pub fn batch_lookup(ips: &[String]) -> HashMap<String, GeoInfo> {
    let mut result = HashMap::new();
    if ips.is_empty() {
        return result;
    }

    // ip-api.com batch endpoint accepts JSON array of IP strings
    // Use only the fields we need to minimize response size
    let client = match reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            log::warn!("Failed to build HTTP client for geo lookup: {}", e);
            return result;
        }
    };

    // Process in chunks of 100 (API limit)
    for chunk in ips.chunks(100) {
        let body: Vec<serde_json::Value> = chunk
            .iter()
            .map(|ip| {
                serde_json::json!({
                    "query": ip,
                    "fields": "status,query,countryCode,org,as,isp"
                })
            })
            .collect();

        match client
            .post("http://ip-api.com/batch")
            .json(&body)
            .send()
        {
            Ok(resp) => {
                if let Ok(entries) = resp.json::<Vec<IpApiResponse>>() {
                    for entry in entries {
                        if entry.status == "success" {
                            // Extract ASN number from "AS15169 Google LLC" format
                            let asn = entry
                                .as_field
                                .split_whitespace()
                                .next()
                                .unwrap_or("")
                                .to_string();

                            result.insert(
                                entry.query,
                                GeoInfo {
                                    country_code: entry.country_code,
                                    org: if entry.org.is_empty() {
                                        entry.isp.clone()
                                    } else {
                                        entry.org
                                    },
                                    asn,
                                    isp: entry.isp,
                                },
                            );
                        }
                    }
                }
            }
            Err(e) => {
                log::warn!("Geo batch lookup failed: {}", e);
            }
        }
    }

    result
}
