use std::collections::HashMap;
use std::time::{Duration, Instant};
use tauri::{AppHandle, Manager, State};
use tauri_plugin_store::StoreExt;

use crate::analysis;
use crate::capture;
use crate::capture::diff::RawConnection;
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
    state.dns_log.lock().unwrap().iter().cloned().collect()
}

#[tauri::command]
pub fn get_adapters() -> Vec<capture::npcap::AdapterInfo> {
    capture::npcap::list_adapters()
}

#[tauri::command]
pub fn start_capture(
    adapter: String,
    promisc: Option<bool>,
    state: State<AppState>,
    handle: AppHandle,
) -> Result<String, String> {
    // Only accept adapter names the OS actually reports — anything else is
    // a stale localStorage value or a malformed request.
    if !capture::npcap::list_adapters().iter().any(|a| a.name == adapter) {
        return Err(format!("Unknown adapter: {}", adapter));
    }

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

    // Spawn capture thread. Promiscuous mode is opt-in (default off).
    let promisc = promisc.unwrap_or(false);
    let _handle = capture::npcap::start_capture_loop(adapter.clone(), promisc, handle);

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
pub fn set_notifications_enabled(enabled: bool, state: State<AppState>) -> bool {
    *state.notifications_enabled.lock().unwrap() = enabled;
    enabled
}

// Mirror of the frontend's trusted-process list (localStorage) so backend
// toast notifications suppress the same processes the Threats tab does.
#[tauri::command]
pub fn set_trusted_processes(processes: Vec<String>, state: State<AppState>) {
    *state.trusted_processes.lock().unwrap() =
        processes.into_iter().map(|p| p.to_lowercase()).collect();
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

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

// Export the current connection table (+ DNS log) to the user's Downloads
// folder. Returns a human-readable status message with the file name(s).
#[tauri::command]
pub fn export_data(
    format: String,
    app: AppHandle,
    state: State<AppState>,
) -> Result<String, String> {
    let conns = state.connections.lock().unwrap().clone();
    let dns: Vec<DnsEntry> = state.dns_log.lock().unwrap().iter().cloned().collect();
    let dir = app
        .path()
        .download_dir()
        .map_err(|e| format!("Cannot resolve Downloads folder: {}", e))?;
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S");

    match format.as_str() {
        "json" => {
            let payload = serde_json::json!({
                "exportedAt": chrono::Local::now().to_rfc3339(),
                "connections": conns,
                "dnsLog": dns,
            });
            let name = format!("TrustNoWire_export_{}.json", stamp);
            let path = dir.join(&name);
            std::fs::write(&path, serde_json::to_string_pretty(&payload).unwrap())
                .map_err(|e| e.to_string())?;
            Ok(format!("Exported to Downloads\\{}", name))
        }
        "csv" => {
            let mut out = String::from(
                "protocol,process,pid,local_ip,local_port,remote_ip,remote_port,hostname,country,org,asn,bytes_in,bytes_out,threat_score,flags,signer,state,first_seen,last_seen,vt_status\n",
            );
            for c in &conns {
                out.push_str(&format!(
                    "{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                    csv_escape(&c.protocol),
                    csv_escape(&c.process_name),
                    c.pid,
                    csv_escape(&c.local_ip),
                    c.local_port,
                    csv_escape(&c.remote_ip),
                    c.remote_port,
                    csv_escape(&c.hostname),
                    csv_escape(&c.country),
                    csv_escape(&c.org),
                    csv_escape(&c.asn),
                    c.bytes_in,
                    c.bytes_out,
                    c.threat_score,
                    csv_escape(&c.threat_flags.join("|")),
                    csv_escape(&c.signer),
                    csv_escape(&c.state),
                    csv_escape(&c.first_seen),
                    csv_escape(&c.last_seen),
                    csv_escape(&c.vt_status),
                ));
            }
            let conn_name = format!("TrustNoWire_connections_{}.csv", stamp);
            std::fs::write(dir.join(&conn_name), out).map_err(|e| e.to_string())?;

            let mut dns_out =
                String::from("timestamp,domain,type,ips,ttl,process,pid\n");
            for d in &dns {
                dns_out.push_str(&format!(
                    "{},{},{},{},{},{},{}\n",
                    csv_escape(&d.timestamp),
                    csv_escape(&d.query_domain),
                    csv_escape(&d.record_type),
                    csv_escape(&d.response_ips.join("|")),
                    d.ttl.map(|t| t.to_string()).unwrap_or_default(),
                    csv_escape(&d.process_name),
                    d.pid,
                ));
            }
            let dns_name = format!("TrustNoWire_dns_{}.csv", stamp);
            std::fs::write(dir.join(&dns_name), dns_out).map_err(|e| e.to_string())?;

            Ok(format!(
                "Exported to Downloads\\{} + {}",
                conn_name, dns_name
            ))
        }
        other => Err(format!("Unknown export format: {}", other)),
    }
}

// Called by the background refresh thread — not a Tauri command
pub fn refresh_connections(state: &AppState) {
    let mut raw_conns = capture::diff::get_os_connections();

    // UDP: the OS table only knows local endpoints (connectionless), so
    // refresh the port→PID map for DNS attribution, then synthesize
    // connection rows for UDP flows the capture thread has actually seen
    // on the wire — but only while the owning socket is still open.
    let udp_ports = capture::diff::get_udp_port_pids();
    *state.udp_port_map.lock().unwrap() = udp_ports.clone();

    // Snapshot per-connection traffic counters under a brief lock. Used
    // both for UDP row synthesis (below) and byte merging (further down).
    let traffic_snapshot: HashMap<String, (u64, u64)> =
        state.traffic_counters.lock().unwrap().clone();

    for key in traffic_snapshot.keys() {
        let Some(rest) = key.strip_suffix("/UDP") else {
            continue;
        };
        let Some((local, remote)) = rest.split_once("->") else {
            continue;
        };
        // rsplit on the last ':' so IPv6 addresses parse correctly
        let (Some((local_ip, local_port)), Some((remote_ip, remote_port))) =
            (local.rsplit_once(':'), remote.rsplit_once(':'))
        else {
            continue;
        };
        let (Ok(local_port), Ok(remote_port)) =
            (local_port.parse::<u16>(), remote_port.parse::<u16>())
        else {
            continue;
        };
        if remote_ip == "127.0.0.1" || remote_ip == "::1" {
            continue;
        }
        // Socket gone → flow is dead; the counter gets evicted below
        // because no row claims its key this cycle.
        let Some(&pid) = udp_ports.get(&local_port) else {
            continue;
        };

        raw_conns.push(RawConnection {
            protocol: "UDP".to_string(),
            local_ip: local_ip.to_string(),
            local_port,
            remote_ip: remote_ip.to_string(),
            remote_port,
            pid,
            state: "ACTIVE".to_string(),
        });
    }

    // Snapshot DNS map into a plain HashMap so downstream reads don't
    // perturb LRU order on the shared cache.
    let dns_map: HashMap<String, String> = state
        .dns_map
        .lock()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();

    // Reverse DNS: enqueue unresolved IPs to the dedicated worker thread
    // (lib.rs) instead of resolving inline — lookup_addr can block for the
    // full system DNS timeout, which used to stall this whole refresh.
    // Results land in dns_map on later cycles; in_flight dedupes enqueues.
    {
        let ips: Vec<String> = raw_conns
            .iter()
            .map(|r| r.remote_ip.clone())
            .filter(|ip| !dns_map.contains_key(ip))
            .collect::<std::collections::HashSet<_>>()
            .into_iter()
            .take(16)
            .collect();
        if !ips.is_empty() {
            let mut in_flight = state.rdns_in_flight.lock().unwrap();
            let tx_guard = state.rdns_tx.lock().unwrap();
            if let Some(tx) = tx_guard.as_ref() {
                for ip in ips {
                    if in_flight.insert(ip.clone()) {
                        let _ = tx.send(ip);
                    }
                }
            }
        }
    }

    // Process cache eviction: drop entries older than 5 min, and drop
    // entries whose PID is no longer in the OS connection table (the
    // cheap "alive-or-not" check the spec asks for). Catches process
    // exit; does not catch PID reuse with name change within the TTL —
    // a stronger guarantee would need a per-cycle sysinfo refresh of
    // all cached PIDs and a name-stability comparison, deferred.
    let now_t = Instant::now();
    let live_pids: std::collections::HashSet<u32> =
        raw_conns.iter().map(|r| r.pid).chain(udp_ports.values().copied()).collect();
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
        if raw.pid != 0 && !proc_cache.contains_key(&raw.pid) {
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
    // Release the lock BEFORE the PowerShell signature check (200 ms - 2 s,
    // longer cold) — holding it here used to block every other consumer of
    // process_cache, including the capture thread's DNS attribution and the
    // scan_vt command, for the whole spawn.
    drop(proc_cache);

    if !unchecked_sigs.is_empty() {
        let results = analysis::process::batch_verify_signatures(&unchecked_sigs);
        let mut proc_cache = state.process_cache.lock().unwrap();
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

    let proc_snapshot: HashMap<u32, ProcessInfo> =
        state.process_cache.lock().unwrap().clone();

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
                .filter(|ip| !geo_cache.contains(ip) && !is_non_routable(ip))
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

        let proto_display = if raw.protocol == "UDP" {
            match raw.remote_port {
                53 => "DNS",
                443 => "QUIC",
                _ => "UDP",
            }
        } else {
            match raw.remote_port {
                443 | 8443 => "HTTPS",
                80 | 8080 => "HTTP",
                _ => "TCP",
            }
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

// Multicast / broadcast / link-local / unspecified addresses that no geo
// service can place — skip them so UDP flows to mDNS/SSDP/DHCP don't burn
// rate-limited ipinfo.io lookups.
fn is_non_routable(ip: &str) -> bool {
    if let Ok(addr) = ip.parse::<std::net::IpAddr>() {
        match addr {
            std::net::IpAddr::V4(v4) => {
                v4.is_multicast()
                    || v4.is_broadcast()
                    || v4.is_link_local()
                    || v4.is_unspecified()
                    || v4.is_loopback()
            }
            std::net::IpAddr::V6(v6) => {
                v6.is_multicast()
                    || v6.is_unspecified()
                    || v6.is_loopback()
                    || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local
            }
        }
    } else {
        false
    }
}
