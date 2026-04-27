use std::collections::HashMap;
use std::time::{Duration, Instant};
use tauri::{AppHandle, State};
use tauri_plugin_store::StoreExt;

use crate::analysis;
use crate::capture;
use crate::intel;
use crate::models::connection::Connection;
use crate::models::dns_entry::DnsEntry;
use crate::models::process_info::ProcessInfo;
use crate::state::AppState;

#[tauri::command]
pub fn get_connections(state: State<AppState>) -> Vec<Connection> {
    state.connections.lock().unwrap().clone()
}

#[tauri::command]
pub fn get_dns_log(state: State<AppState>) -> Vec<DnsEntry> {
    state.dns_log.lock().unwrap().clone()
}

#[tauri::command]
pub fn get_adapters() -> Vec<capture::npcap::AdapterInfo> {
    capture::npcap::list_adapters()
}

#[tauri::command]
pub fn start_capture(
    adapter: String,
    state: State<AppState>,
    handle: AppHandle,
) -> Result<String, String> {
    let mut capturing = state.is_capturing.lock().unwrap();
    if *capturing {
        return Err("Capture already running".to_string());
    }

    // Reset stop flag
    state
        .stop_flag
        .store(false, std::sync::atomic::Ordering::Relaxed);

    *capturing = true;
    drop(capturing);

    // Spawn capture thread
    let _handle = capture::npcap::start_capture_loop(adapter.clone(), handle);

    Ok(format!("Capture started on {}", adapter))
}

#[tauri::command]
pub fn stop_capture(state: State<AppState>) -> Result<String, String> {
    let mut capturing = state.is_capturing.lock().unwrap();
    if !*capturing {
        return Err("No capture running".to_string());
    }

    // Signal capture thread to stop
    state
        .stop_flag
        .store(true, std::sync::atomic::Ordering::Relaxed);
    *capturing = false;

    Ok("Capture stopped".to_string())
}

#[tauri::command]
pub fn get_app_status(state: State<AppState>) -> serde_json::Value {
    let capturing = *state.is_capturing.lock().unwrap();
    let conn_count = state.connections.lock().unwrap().len();
    let dns_count = state.dns_log.lock().unwrap().len();

    serde_json::json!({
        "capturing": capturing,
        "connectionCount": conn_count,
        "dnsLogCount": dns_count,
    })
}

#[tauri::command]
pub fn set_geo_enabled(enabled: bool, state: State<AppState>) -> bool {
    *state.geo_enabled.lock().unwrap() = enabled;
    enabled
}

#[tauri::command]
pub fn set_vt_api_key(
    key: String,
    app: AppHandle,
    state: State<AppState>,
) -> Result<String, String> {
    let trimmed = key.trim().to_string();
    let store = app.store(crate::SECRETS_STORE).map_err(|e| e.to_string())?;
    if trimmed.is_empty() {
        *state.vt_api_key.lock().unwrap() = None;
        store.delete(crate::VT_KEY_FIELD);
        store.save().map_err(|e| e.to_string())?;
        Ok("API key cleared".to_string())
    } else {
        *state.vt_api_key.lock().unwrap() = Some(trimmed.clone());
        store.set(crate::VT_KEY_FIELD, serde_json::Value::String(trimmed));
        store.save().map_err(|e| e.to_string())?;
        Ok("API key set".to_string())
    }
}

// Returns whether a key is currently stored — never returns the key itself.
#[tauri::command]
pub fn get_vt_api_key(state: State<AppState>) -> serde_json::Value {
    let present = state.vt_api_key.lock().unwrap().is_some();
    serde_json::json!({ "keyPresent": present })
}

#[tauri::command]
pub fn scan_vt(pid: u32, state: State<AppState>) -> Result<serde_json::Value, String> {
    let api_key = state.vt_api_key.lock().unwrap().clone();
    let key = api_key.ok_or("No VirusTotal API key set. Add one in Settings.")?;

    // Look up binary path from process cache
    let proc_cache = state.process_cache.lock().unwrap();
    let proc_info = proc_cache.get(&pid).cloned();
    drop(proc_cache);

    let info = proc_info.ok_or("Process not found in cache")?;
    let binary_path = info
        .binary_path
        .as_ref()
        .ok_or("No binary path available for this process")?;

    // Hash the file (check cache first). LruCache::get takes &mut self
    // because it promotes the entry in LRU order — that's the desired
    // behaviour here, so we bind the guard mutably.
    let hash = {
        let mut hash_cache = state.vt_hash_cache.lock().unwrap();
        hash_cache.get(binary_path).cloned()
    };

    let hash = match hash {
        Some(h) => h,
        None => {
            let h = intel::virustotal::hash_file(binary_path)
                .ok_or("Failed to read binary file for hashing")?;
            state
                .vt_hash_cache
                .lock()
                .unwrap()
                .put(binary_path.clone(), h.clone());
            h
        }
    };

    // Check VT cache first
    {
        let mut vt_cache = state.vt_cache.lock().unwrap();
        if let Some(cached) = vt_cache.get(&hash) {
            return Ok(serde_json::json!({
                "status": cached.status,
                "detections": cached.detections,
                "total": cached.total,
                "hash": cached.hash,
                "cached": true,
            }));
        }
    }

    // Query VT API (manual scan bypasses the auto-scan rate limiter)
    let result = intel::virustotal::lookup_hash(&key, &hash);
    let response = serde_json::json!({
        "status": result.status,
        "detections": result.detections,
        "total": result.total,
        "hash": result.hash,
        "cached": false,
    });

    // Cache the result if definitive
    if result.status != "pending" {
        state
            .vt_cache
            .lock()
            .unwrap()
            .put(hash, result);
    }

    Ok(response)
}

#[tauri::command]
pub fn get_bandwidth(state: State<AppState>) -> serde_json::Value {
    let bytes_in = state
        .captured_bytes_in
        .load(std::sync::atomic::Ordering::Relaxed);
    let bytes_out = state
        .captured_bytes_out
        .load(std::sync::atomic::Ordering::Relaxed);

    serde_json::json!({
        "bytesIn": bytes_in,
        "bytesOut": bytes_out,
    })
}

// Called by the background refresh thread — not a Tauri command
pub fn refresh_connections(state: &AppState) {
    let raw_conns = capture::diff::get_os_connections();

    // Snapshot DNS map into a plain HashMap so downstream reads don't
    // perturb LRU order on the shared cache.
    let dns_map: HashMap<String, String> = state
        .dns_map
        .lock()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    // Reverse DNS lookups for IPs not yet in the dns_map (max 5 per cycle to avoid blocking)
    let ips_needing_lookup: Vec<String> = raw_conns
        .iter()
        .map(|r| r.remote_ip.clone())
        .filter(|ip| !dns_map.contains_key(ip))
        .collect::<std::collections::HashSet<_>>()
        .into_iter()
        .take(5)
        .collect();

    for ip_str in &ips_needing_lookup {
        if let Ok(ip) = ip_str.parse::<std::net::IpAddr>() {
            match dns_lookup::lookup_addr(&ip) {
                Ok(hostname) if hostname != *ip_str => {
                    state
                        .dns_map
                        .lock()
                        .unwrap()
                        .put(ip_str.clone(), hostname);
                }
                _ => {
                    // Mark as attempted with empty string so we don't retry
                    state
                        .dns_map
                        .lock()
                        .unwrap()
                        .put(ip_str.clone(), String::new());
                }
            }
        }
    }

    // Re-snapshot after reverse DNS lookups
    let dns_map: HashMap<String, String> = state
        .dns_map
        .lock()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    // Process cache eviction: drop entries older than 5 min, and drop
    // entries whose PID is no longer in the OS connection table (the
    // cheap "alive-or-not" check the spec asks for). Catches process
    // exit; does not catch PID reuse with name change within the TTL —
    // a stronger guarantee would need a per-cycle sysinfo refresh of
    // all cached PIDs and a name-stability comparison, deferred.
    let now_t = Instant::now();
    let live_pids: std::collections::HashSet<u32> =
        raw_conns.iter().map(|r| r.pid).collect();
    {
        let mut proc_cache = state.process_cache.lock().unwrap();
        let mut times = state.process_cache_inserted.lock().unwrap();
        let stale: Vec<u32> = times
            .iter()
            .filter(|(pid, when)| {
                now_t.duration_since(**when) >= Duration::from_secs(300)
                    || !live_pids.contains(pid)
            })
            .map(|(pid, _)| *pid)
            .collect();
        for pid in stale {
            proc_cache.remove(&pid);
            times.remove(&pid);
        }
    }

    // Resolve process info for all PIDs, updating cache
    let mut proc_cache = state.process_cache.lock().unwrap();
    for raw in &raw_conns {
        if !proc_cache.contains_key(&raw.pid) {
            if let Some(info) = analysis::process::get_process_info(raw.pid) {
                proc_cache.insert(raw.pid, info);
                state
                    .process_cache_inserted
                    .lock()
                    .unwrap()
                    .insert(raw.pid, Instant::now());
            }
        }
    }
    // Collect processes that need signature verification
    let unchecked_sigs: Vec<(u32, String)> = proc_cache
        .values()
        .filter(|info| {
            !info.signature_checked
                && info.binary_path.is_some()
                && !analysis::process::is_known_process(&info.name)
        })
        .map(|info| (info.pid, info.binary_path.clone().unwrap()))
        .collect();

    if !unchecked_sigs.is_empty() {
        let results = analysis::process::batch_verify_signatures(&unchecked_sigs);
        for (pid, is_signed, signer) in results {
            if let Some(info) = proc_cache.get_mut(&pid) {
                info.is_signed = is_signed;
                info.signer = if signer.is_empty() {
                    None
                } else {
                    Some(signer)
                };
                info.signature_checked = true;
            }
        }
        // Mark any that weren't in results as checked (PowerShell couldn't read them)
        for (pid, _) in &unchecked_sigs {
            if let Some(info) = proc_cache.get_mut(pid) {
                info.signature_checked = true;
            }
        }
    }

    let proc_snapshot: HashMap<u32, ProcessInfo> = proc_cache.clone();
    drop(proc_cache);

    // Geo lookup — OPT-IN. When disabled (the default), we still snapshot the
    // existing cache so previously-enriched IPs keep their data, but we skip
    // any new HTTPS calls.
    let geo_enabled = *state.geo_enabled.lock().unwrap();
    let geo_snapshot: HashMap<String, intel::geoip::GeoInfo> = {
        let geo_cache = state.geo_cache.lock().unwrap();
        if !geo_enabled {
            geo_cache.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        } else {
            let uncached: Vec<String> = raw_conns
                .iter()
                .map(|r| r.remote_ip.clone())
                .filter(|ip| !geo_cache.contains(ip))
                .collect::<std::collections::HashSet<_>>()
                .into_iter()
                .collect();

            if !uncached.is_empty() {
                drop(geo_cache); // release lock before HTTPS call
                let mut limiter = state.geo_rate_limiter.lock().unwrap();
                let results = intel::geoip::batch_lookup(&uncached, &mut limiter);
                drop(limiter);
                let mut geo_cache = state.geo_cache.lock().unwrap();
                for (ip, info) in results {
                    geo_cache.put(ip, info);
                }
                geo_cache.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            } else {
                geo_cache.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
            }
        }
    };

    // Snapshot existing connections for first_seen preservation only — bytes
    // now come from state.traffic_counters (decoupled from this Vec so the
    // wholesale replace below can't drop in-flight increments from the
    // capture thread).
    let existing: Vec<Connection> = state.connections.lock().unwrap().clone();
    let existing_map: HashMap<String, &Connection> = existing
        .iter()
        .map(|c| (c.id.clone(), c))
        .collect();

    // Snapshot per-connection traffic counters under a brief lock.
    let traffic_snapshot: HashMap<String, (u64, u64)> =
        state.traffic_counters.lock().unwrap().clone();

    let now = chrono::Local::now().format("%H:%M:%S").to_string();

    let mut new_conns: Vec<Connection> = Vec::with_capacity(raw_conns.len());

    for raw in &raw_conns {
        let proc_info = proc_snapshot.get(&raw.pid);
        let proc_name = proc_info
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("PID {}", raw.pid));

        let icon = analysis::process::get_process_icon(&proc_name).to_string();

        // Use DNS hostname if available, otherwise show the raw IP
        let hostname = dns_map
            .get(&raw.remote_ip)
            .filter(|h| !h.is_empty())
            .cloned()
            .unwrap_or_else(|| raw.remote_ip.clone());

        let proto_display = match raw.remote_port {
            443 | 8443 => "HTTPS",
            80 | 8080 => "HTTP",
            _ if raw.protocol == "UDP" => "UDP",
            _ => "TCP",
        };

        let conn_key = format!(
            "{}:{}->{}:{}/{}",
            raw.local_ip, raw.local_port, raw.remote_ip, raw.remote_port, raw.protocol
        );

        // Bytes from the dedicated traffic-counter map (capture-thread-owned).
        // Source is "npcap" iff we have any counter entry for this conn —
        // i.e., we've actually seen its packets on the wire.
        let (bytes_in, bytes_out) = traffic_snapshot
            .get(&conn_key)
            .copied()
            .unwrap_or((0, 0));
        let prev_source = if traffic_snapshot.contains_key(&conn_key) {
            "npcap".to_string()
        } else {
            "os-table".to_string()
        };
        let first_seen = existing_map
            .get(&conn_key)
            .map(|c| c.first_seen.clone())
            .unwrap_or_else(|| now.clone());

        let mut conn = Connection {
            id: conn_key,
            protocol: proto_display.to_string(),
            local_ip: raw.local_ip.clone(),
            local_port: raw.local_port,
            remote_ip: raw.remote_ip.clone(),
            remote_port: raw.remote_port,
            hostname,
            process_name: proc_name,
            pid: raw.pid,
            icon,
            country: geo_snapshot
                .get(&raw.remote_ip)
                .map(|g| g.country_code.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "\u{2014}".to_string()),
            org: geo_snapshot
                .get(&raw.remote_ip)
                .map(|g| g.org.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "\u{2014}".to_string()),
            asn: geo_snapshot
                .get(&raw.remote_ip)
                .map(|g| g.asn.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "\u{2014}".to_string()),
            bytes_in,
            bytes_out,
            domain_age: "\u{2014}".to_string(),
            infra: geo_snapshot
                .get(&raw.remote_ip)
                .map(|g| g.isp.clone())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "\u{2014}".to_string()),
            threat_flags: Vec::new(),
            threat_score: 0,
            signer: proc_info
                .and_then(|p| p.signer.clone())
                .unwrap_or_else(|| "\u{2014}".to_string()),
            source: prev_source,
            first_seen,
            last_seen: now.clone(),
            state: raw.state.clone(),
            vt_status: "\u{2014}".to_string(),
            vt_detections: 0,
            vt_total: 0,
        };

        conn.threat_flags = analysis::threat::compute_threat_flags(&conn);
        conn.threat_score = analysis::threat::compute_threat_score(&conn);

        new_conns.push(conn);
    }

    // VirusTotal auto-scan for threat-flagged processes.
    // Snapshot LRU caches into plain HashMaps for read access (so the
    // local snapshot's LRU order can't be perturbed by gets here, and
    // we can do conditional .insert into the local clone). New entries
    // are written back to the central LRU caches via .put() at the end.
    let api_key = state.vt_api_key.lock().unwrap().clone();
    if let Some(ref key) = api_key {
        let vt_cache: HashMap<String, intel::virustotal::VtResult> = state
            .vt_cache
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut hash_cache: HashMap<String, String> = state
            .vt_hash_cache
            .lock()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let mut did_api_call = false;

        for conn in &mut new_conns {
            // Only scan connections with threat_score >= 30
            if conn.threat_score < 30 {
                continue;
            }

            let proc_info = proc_snapshot.get(&conn.pid);
            let binary_path = proc_info.and_then(|p| p.binary_path.as_ref());

            if let Some(path) = binary_path {
                // Get or compute hash
                let hash = if let Some(h) = hash_cache.get(path) {
                    Some(h.clone())
                } else if let Some(h) = intel::virustotal::hash_file(path) {
                    hash_cache.insert(path.clone(), h.clone());
                    Some(h)
                } else {
                    None
                };

                if let Some(ref hash) = hash {
                    if let Some(cached) = vt_cache.get(hash) {
                        // Use cached result
                        conn.vt_status = cached.status.clone();
                        conn.vt_detections = cached.detections;
                        conn.vt_total = cached.total;
                    } else if !did_api_call {
                        // Check rate limit before making API call
                        let mut limiter = state.vt_rate_limiter.lock().unwrap();
                        if limiter.can_call() {
                            limiter.record_call();
                            drop(limiter);

                            let result = intel::virustotal::lookup_hash(key, hash);
                            conn.vt_status = result.status.clone();
                            conn.vt_detections = result.detections;
                            conn.vt_total = result.total;

                            // Cache if we got a definitive result (not rate-limited)
                            if result.status != "pending" {
                                state
                                    .vt_cache
                                    .lock()
                                    .unwrap()
                                    .put(hash.clone(), result);
                            }
                            did_api_call = true;
                        } else {
                            conn.vt_status = "pending".to_string();
                        }
                    } else {
                        conn.vt_status = "pending".to_string();
                    }
                }
            }
        }

        // Persist hash cache updates back into the central LRU cache.
        // .put() respects the cap and updates LRU order on each entry.
        let mut central = state.vt_hash_cache.lock().unwrap();
        for (k, v) in hash_cache {
            central.put(k, v);
        }
    }

    // Recompute threat score for any connection VT flagged as malicious.
    // The first compute_threat_score pass (above) ran before VT results
    // were available, so without this pass a malicious VT verdict
    // wouldn't lift the score above the 30 threshold or reorder the
    // threats list.
    for conn in &mut new_conns {
        if conn.vt_status == "malicious"
            && !conn.threat_flags.iter().any(|f| f == "vt-malicious")
        {
            conn.threat_flags.push("vt-malicious".to_string());
            conn.threat_score = analysis::threat::compute_threat_score(conn);
        }
    }

    // Evict traffic-counter entries for connections no longer in the OS
    // table. Keeping them around would leak memory across long sessions
    // and let the capture thread accumulate bytes for connections the
    // user has already moved on from.
    {
        let live_keys: std::collections::HashSet<&str> =
            new_conns.iter().map(|c| c.id.as_str()).collect();
        let mut counters = state.traffic_counters.lock().unwrap();
        counters.retain(|k, _| live_keys.contains(k.as_str()));
    }

    *state.connections.lock().unwrap() = new_conns;
}
