use crate::analysis::process;
use crate::models::connection::Connection;

const STANDARD_PORTS: &[u16] = &[
    80, 443, 8080, 8443, 53, 22, 21, 25, 110, 143, 587, 993, 995, 3389, 5353, 5228, 5229, 5230,
    // Common UDP service ports — now that UDP flows appear as connection
    // rows, everyday Windows chatter (DHCP, NTP, NetBIOS, SSDP, LLMNR,
    // IKE/IPsec) shouldn't trip the odd-port flag.
    67, 68, 123, 137, 138, 500, 1900, 3478, 4500, 5355,
];

// Known process → expected org/ISP patterns
// When a recognized process connects to its expected infrastructure,
// traffic-based flags (high-outbound, suspicious-ratio) are suppressed
// because those patterns are normal for that service.
const SAFE_PAIRINGS: &[(&[&str], &[&str])] = &[
    // Microsoft apps → Microsoft infra
    (&["onedrive.exe", "outlook.exe", "winword.exe", "excel.exe", "teams.exe",
      "searchhost.exe", "explorer.exe", "svchost.exe", "runtimebroker.exe",
      "sihost.exe", "taskhostw.exe", "dwm.exe", "ctfmon.exe",
      "securityhealthservice.exe", "msedge.exe", "msedgewebview2.exe"],
     &["microsoft", "azure", "msn", "office", "skype", "linkedin", "github", "akamai"]),
    // Google apps → Google infra
    (&["chrome.exe", "googledrivesync.exe", "googleupdate.exe"],
     &["google", "alphabet", "youtube", "googleapis"]),
    // Cloud storage / sync
    (&["dropbox.exe"], &["dropbox"]),
    (&["icloud.exe"], &["apple", "icloud"]),
    // Browsers connecting to major CDNs/clouds are expected to have varied traffic
    (&["firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe"],
     &["cloudflare", "fastly", "akamai", "amazon", "google", "microsoft", "mozilla"]),
    // Gaming / entertainment
    (&["steam.exe", "steamwebhelper.exe"], &["valve", "steam", "akamai"]),
    (&["epicgameslauncher.exe"], &["epic", "amazon", "akamai"]),
    (&["spotify.exe"], &["spotify", "fastly", "akamai", "google"]),
    (&["discord.exe", "discordptb.exe", "discordcanary.exe"], &["discord", "cloudflare"]),
    // Dev tools
    (&["code.exe"], &["microsoft", "github", "azure"]),
    (&["slack.exe"], &["slack", "amazon", "cloudflare"]),
    (&["zoom.exe"], &["zoom"]),
    // NVIDIA
    (&["nvidia share.exe", "nvcontainer.exe", "nvcplui.exe"], &["nvidia", "akamai", "amazon"]),
];

// Check if this connection is a known safe process talking to its expected infrastructure
fn is_safe_pairing(process_name: &str, org: &str, isp: &str) -> bool {
    let proc_lower = process_name.to_lowercase();
    let org_lower = org.to_lowercase();
    let isp_lower = isp.to_lowercase();

    for (procs, orgs) in SAFE_PAIRINGS {
        if procs.iter().any(|p| *p == proc_lower) {
            if orgs.iter().any(|o| org_lower.contains(o) || isp_lower.contains(o)) {
                return true;
            }
        }
    }
    false
}

// Check if the binary signer matches the destination org/ISP
// e.g., signer "Comodo Group Inc" connecting to org "COMODO CA" → match
fn signer_matches_org(signer: &str, org: &str, isp: &str) -> bool {
    let signer_lower = signer.to_lowercase();
    let org_lower = org.to_lowercase();
    let isp_lower = isp.to_lowercase();

    // Extract meaningful words from signer (skip common suffixes)
    let skip = ["inc", "inc.", "llc", "ltd", "corp", "corporation", "co.", "company", "group"];
    let signer_words: Vec<&str> = signer_lower
        .split_whitespace()
        .filter(|w| w.len() > 2 && !skip.contains(w))
        .collect();

    // If any significant signer word appears in org or ISP, it's a match
    signer_words
        .iter()
        .any(|w| org_lower.contains(w) || isp_lower.contains(w))
}

pub fn compute_threat_flags(conn: &Connection) -> Vec<String> {
    let mut flags = Vec::new();

    // Only flag as unknown if NOT in known list AND NOT signed by a trusted publisher
    let has_valid_signature = conn.signer != "\u{2014}" && !conn.signer.is_empty();
    if !process::is_known_process(&conn.process_name) && !has_valid_signature {
        flags.push("unknown-process".to_string());
    }

    if conn.remote_port > 0 && !STANDARD_PORTS.contains(&conn.remote_port) {
        flags.push("non-standard-port".to_string());
    }

    // Traffic-based flags — suppressed for verified safe pairings
    // Also safe if the binary is signed AND connects to the signer's infra
    let verified_safe = is_safe_pairing(&conn.process_name, &conn.org, &conn.infra)
        || (has_valid_signature && signer_matches_org(&conn.signer, &conn.org, &conn.infra));

    // Mutually exclusive by design: above 10× the flag escalates from
    // high-outbound to suspicious-ratio (worth more in the score map) —
    // one pill in the UI, monotonic score in the underlying ratio.
    if !verified_safe && conn.bytes_out > 0 {
        if conn.bytes_out > conn.bytes_in.saturating_mul(10) {
            flags.push("suspicious-ratio".to_string());
        } else if conn.bytes_out > conn.bytes_in.saturating_mul(5) {
            flags.push("high-outbound".to_string());
        }
    }

    let org_lower = conn.org.to_lowercase();
    if !verified_safe
        && (org_lower.contains("vps")
            || org_lower.contains("vdsina")
            || org_lower.contains("digitalocean")
            || org_lower.contains("linode")
            || org_lower.contains("vultr")
            || org_lower.contains("hetzner")
            || org_lower.contains("ovh")
            || org_lower.contains("m247"))
    {
        flags.push("vps-host".to_string());
    }

    flags
}

pub fn compute_threat_score(conn: &Connection) -> u8 {
    let mut score: u32 = 0;

    for flag in &conn.threat_flags {
        match flag.as_str() {
            "vt-malicious" => score += 30,
            "unknown-process" => score += 25,
            "young-domain" => score += 20,
            "data-exfil-pattern" => score += 20,
            // suspicious-ratio replaces high-outbound above 10× (the two
            // never co-fire), so it must outweigh it to keep the score
            // monotonic in the outbound ratio.
            "suspicious-ratio" => score += 15,
            "high-outbound" => score += 10,
            "non-standard-port" => score += 10,
            "vps-host" => score += 10,
            "new-cert" => score += 10,
            _ => {}
        }
    }

    score.min(100) as u8
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_conn(
        process: &str,
        org: &str,
        infra: &str,
        signer: &str,
        remote_port: u16,
        bytes_in: u64,
        bytes_out: u64,
    ) -> Connection {
        Connection {
            id: "test".to_string(),
            protocol: "TCP".to_string(),
            local_ip: "10.0.0.1".to_string(),
            local_port: 12345,
            remote_ip: "1.2.3.4".to_string(),
            remote_port,
            hostname: "example.com".to_string(),
            process_name: process.to_string(),
            pid: 1000,
            icon: String::new(),
            country: "US".to_string(),
            org: org.to_string(),
            asn: String::new(),
            bytes_in,
            bytes_out,
            domain_age: "\u{2014}".to_string(),
            infra: infra.to_string(),
            threat_flags: Vec::new(),
            threat_score: 0,
            signer: signer.to_string(),
            source: "os-table".to_string(),
            first_seen: "12:00:00".to_string(),
            last_seen: "12:00:00".to_string(),
            state: "ESTABLISHED".to_string(),
            vt_status: "\u{2014}".to_string(),
            vt_detections: 0,
            vt_total: 0,
        }
    }

    #[test]
    fn clean_known_process_with_safe_pairing_scores_low() {
        // chrome.exe is in KNOWN_SAFE and SAFE_PAIRINGS matches "google" in
        // org/infra, so all flags are suppressed.
        let mut c = make_conn("chrome.exe", "Google LLC", "Google LLC", "\u{2014}", 443, 1000, 500);
        c.threat_flags = compute_threat_flags(&c);
        let s = compute_threat_score(&c);
        assert!(s <= 10, "expected score 0-10, got {} (flags: {:?})", s, c.threat_flags);
    }

    #[test]
    fn high_outbound_only_scores_ten() {
        // chrome.exe is known (no unknown-process flag) but talking to an org
        // that isn't in its SAFE_PAIRINGS, so traffic flags can fire. A 6x
        // outbound ratio trips high-outbound (>5x) but NOT suspicious-ratio
        // (>10x). Post-fix this is 10 — pre-fix this would have been 25
        // because the +15 double-count fired on >10x ratio (only — but the
        // author intended this to demonstrate that the +15 path is gone).
        let mut c = make_conn("chrome.exe", "RandomCo", "RandomCo", "\u{2014}", 443, 10, 60);
        c.threat_flags = compute_threat_flags(&c);
        let s = compute_threat_score(&c);
        assert_eq!(s, 10, "expected 10 (high-outbound only), got {} (flags: {:?})", s, c.threat_flags);
    }

    #[test]
    fn unknown_process_on_vps_with_odd_port_scores_above_thirty() {
        // unknown-process (+25) + non-standard-port (+10) + vps-host (+10) = 45.
        let mut c = make_conn("malware.exe", "DigitalOcean Inc", "DigitalOcean Inc", "\u{2014}", 4444, 1000, 500);
        c.threat_flags = compute_threat_flags(&c);
        let s = compute_threat_score(&c);
        assert!(s >= 30, "expected >=30, got {} (flags: {:?})", s, c.threat_flags);
        assert!(c.threat_flags.iter().any(|f| f == "unknown-process"));
        assert!(c.threat_flags.iter().any(|f| f == "non-standard-port"));
        assert!(c.threat_flags.iter().any(|f| f == "vps-host"));
    }

    #[test]
    fn extreme_outbound_ratio_fires_one_flag_worth_fifteen() {
        // Above 10x, suspicious-ratio (+15) fires INSTEAD of high-outbound
        // (+10) — the two are mutually exclusive so the UI shows one pill,
        // and the net score from traffic alone stays 15 (same as the old
        // co-firing 10+5, minus the redundant labelling).
        let mut c = make_conn("chrome.exe", "RandomCo", "RandomCo", "\u{2014}", 443, 10, 1000);
        c.threat_flags = compute_threat_flags(&c);
        let s = compute_threat_score(&c);
        assert_eq!(s, 15, "expected 15, got {} (flags: {:?})", s, c.threat_flags);
        assert!(c.threat_flags.iter().any(|f| f == "suspicious-ratio"));
        assert!(
            !c.threat_flags.iter().any(|f| f == "high-outbound"),
            "high-outbound must not co-fire above 10x (flags: {:?})",
            c.threat_flags
        );
    }
}
