use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use crate::models::connection::Connection;
use crate::models::dns_entry::DnsEntry;
use crate::models::process_info::ProcessInfo;
use crate::intel::geoip::{GeoInfo, GeoRateLimiter};
use crate::intel::virustotal::{VtResult, VtRateLimiter};

pub struct AppState {
    pub connections: Mutex<Vec<Connection>>,
    pub dns_log: Mutex<Vec<DnsEntry>>,
    pub is_capturing: Mutex<bool>,
    pub selected_adapter: Mutex<Option<String>>,
    pub stop_flag: Arc<AtomicBool>,
    // IP -> hostname cache built from DNS captures
    pub dns_map: Mutex<HashMap<String, String>>,
    // PID -> ProcessInfo cache
    pub process_cache: Mutex<HashMap<u32, ProcessInfo>>,
    // Global bandwidth counters — incremented for EVERY captured packet (not just matched ones)
    pub captured_bytes_in: Arc<AtomicU64>,
    pub captured_bytes_out: Arc<AtomicU64>,
    // Local IP addresses on the capture adapter — used to classify in vs out
    pub local_addrs: Mutex<Vec<String>>,
    // IP -> GeoInfo cache (country, org, ASN) from ip-api.com
    pub geo_cache: Mutex<HashMap<String, GeoInfo>>,
    // SHA256 hash -> VirusTotal scan result cache
    pub vt_cache: Mutex<HashMap<String, VtResult>>,
    // Binary path -> SHA256 hash cache (avoid re-hashing same file)
    pub vt_hash_cache: Mutex<HashMap<String, String>>,
    // VirusTotal API key (set from frontend Settings)
    pub vt_api_key: Mutex<Option<String>>,
    // Rate limiter for VT API calls
    pub vt_rate_limiter: Mutex<VtRateLimiter>,
    // Geo lookup is OPT-IN. Default false; frontend syncs from localStorage.
    pub geo_enabled: Mutex<bool>,
    // Rolling-30-day rate limiter for the ipinfo.io free tier (50k/month).
    pub geo_rate_limiter: Mutex<GeoRateLimiter>,
    // Per-connection byte counters keyed by the same id as Connection.id
    // (local_ip:local_port->remote_ip:remote_port/PROTO). The capture thread
    // writes here directly; refresh snapshots and merges into Connection
    // structs. Decoupled from `connections` so Vec rebuilds don't drop bytes.
    pub traffic_counters: Mutex<HashMap<String, (u64, u64)>>,
}

impl AppState {
    pub fn new() -> Self {
        Self {
            connections: Mutex::new(Vec::new()),
            dns_log: Mutex::new(Vec::new()),
            is_capturing: Mutex::new(false),
            selected_adapter: Mutex::new(None),
            stop_flag: Arc::new(AtomicBool::new(false)),
            dns_map: Mutex::new(HashMap::new()),
            process_cache: Mutex::new(HashMap::new()),
            captured_bytes_in: Arc::new(AtomicU64::new(0)),
            captured_bytes_out: Arc::new(AtomicU64::new(0)),
            local_addrs: Mutex::new(Vec::new()),
            geo_cache: Mutex::new(HashMap::new()),
            vt_cache: Mutex::new(HashMap::new()),
            vt_hash_cache: Mutex::new(HashMap::new()),
            vt_api_key: Mutex::new(None),
            vt_rate_limiter: Mutex::new(VtRateLimiter::new()),
            geo_enabled: Mutex::new(false),
            geo_rate_limiter: Mutex::new(GeoRateLimiter::new()),
            traffic_counters: Mutex::new(HashMap::new()),
        }
    }
}
