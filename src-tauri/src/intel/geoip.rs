// IP geolocation via ipinfo.io HTTPS (free tier, no key required for the
// per-IP /{ip}/json endpoint, 50k req/month).
//
// Geo lookup is OPT-IN — controlled by state.geo_enabled. The refresh thread
// only calls into here when the user has explicitly enabled enrichment.

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct GeoInfo {
    pub country_code: String, // "US", "DE", etc.
    pub org: String,          // "Google LLC"
    pub asn: String,          // "AS15169"
    pub isp: String,          // alias of org for ipinfo.io (no separate isp field)
}

#[derive(Deserialize)]
struct IpinfoResponse {
    #[serde(default)]
    country: String,
    // ipinfo's `org` is shaped "AS15169 Google LLC"
    #[serde(default)]
    org: String,
}

// Rolling-30-day rate limiter for the ipinfo.io free tier.
// Caps total successful calls at 49,000 in any 30-day window; pauses for
// 1 hour when the cap is hit. State is in-memory only (resets on app restart).
pub struct GeoRateLimiter {
    calls: VecDeque<Instant>,
    paused_until: Option<Instant>,
}

impl GeoRateLimiter {
    pub fn new() -> Self {
        Self {
            calls: VecDeque::new(),
            paused_until: None,
        }
    }

    pub fn can_call(&mut self) -> bool {
        // Drop entries older than 30 days (use duration_since to avoid Instant
        // underflow at process start).
        let now = Instant::now();
        let thirty_days = Duration::from_secs(30 * 24 * 3600);
        while let Some(&front) = self.calls.front() {
            if now.duration_since(front) > thirty_days {
                self.calls.pop_front();
            } else {
                break;
            }
        }

        if let Some(until) = self.paused_until {
            if now < until {
                return false;
            }
            self.paused_until = None;
        }

        if self.calls.len() >= 49_000 {
            self.paused_until = Some(now + Duration::from_secs(3600));
            log::warn!(
                "Geo lookup rate limit reached (49000 calls in 30 days); pausing for 1 hour"
            );
            return false;
        }
        true
    }

    pub fn record_call(&mut self) {
        self.calls.push_back(Instant::now());
    }
}

// Lookup geo info for a list of IPs. Sequential per-IP HTTPS calls to
// ipinfo.io (free tier has no public batch endpoint without a token).
// Capped at 10 lookups per call to bound refresh-cycle latency.
//
// `limiter` is used to enforce the 30-day quota — calls are skipped (and
// the IP is NOT inserted into the result) when the quota is exhausted.
pub fn batch_lookup(
    ips: &[String],
    limiter: &mut GeoRateLimiter,
) -> HashMap<String, GeoInfo> {
    const PER_CYCLE_CAP: usize = 10;

    let mut result = HashMap::new();
    if ips.is_empty() {
        return result;
    }

    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(5))
        .user_agent("TrustNoWire/1.0")
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            log::warn!("Failed to build HTTP client for geo lookup: {}", e);
            return result;
        }
    };

    for ip in ips.iter().take(PER_CYCLE_CAP) {
        if !limiter.can_call() {
            break;
        }

        let url = format!("https://ipinfo.io/{}/json", ip);
        match client.get(&url).header("accept", "application/json").send() {
            Ok(resp) => {
                let status = resp.status();
                if !status.is_success() {
                    log::warn!("ipinfo.io returned status {} for {}", status, ip);
                    continue;
                }
                limiter.record_call();
                if let Ok(entry) = resp.json::<IpinfoResponse>() {
                    // Split "AS15169 Google LLC" into asn + org name.
                    let (asn, org_name) = match entry.org.split_once(' ') {
                        Some((a, name)) if a.starts_with("AS") => {
                            (a.to_string(), name.to_string())
                        }
                        _ => (String::new(), entry.org.clone()),
                    };
                    result.insert(
                        ip.clone(),
                        GeoInfo {
                            country_code: entry.country,
                            org: org_name.clone(),
                            asn,
                            isp: org_name,
                        },
                    );
                }
            }
            Err(e) => {
                log::warn!("Geo lookup failed for {}: {}", ip, e);
            }
        }
    }

    result
}
