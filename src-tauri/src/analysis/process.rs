use crate::models::process_info::ProcessInfo;
use sysinfo::{Pid, ProcessRefreshKind, System, UpdateKind};
use std::os::windows::process::CommandExt;

const KNOWN_SYSTEM: &[&str] = &[
    "svchost.exe", "services.exe", "lsass.exe", "csrss.exe", "wininit.exe",
    "system", "smss.exe", "winlogon.exe", "dwm.exe", "explorer.exe",
    "searchhost.exe", "runtimebroker.exe", "taskhostw.exe", "sihost.exe",
    "fontdrvhost.exe", "conhost.exe", "ctfmon.exe", "dllhost.exe",
    "spoolsv.exe", "audiodg.exe", "msdtc.exe", "wudfhost.exe",
    "dashost.exe", "securityhealthservice.exe", "sgrmbroker.exe",
];

const KNOWN_SAFE: &[&str] = &[
    "chrome.exe", "firefox.exe", "msedge.exe", "brave.exe", "opera.exe",
    "spotify.exe", "teams.exe", "slack.exe", "zoom.exe",
    "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe",
    "discord.exe", "discordptb.exe", "discordcanary.exe",
    "code.exe", "devenv.exe", "rider64.exe",
    "node.exe", "python.exe", "python3.exe", "java.exe", "dotnet.exe",
    "onedrive.exe", "outlook.exe", "winword.exe", "excel.exe",
    "nvidia share.exe", "nvcontainer.exe", "nvcplui.exe",
    "powershell.exe", "cmd.exe", "windowsterminal.exe",
    "thunderbird.exe", "filezilla.exe", "putty.exe", "winscp.exe",
    "dropbox.exe", "googledrivesync.exe", "icloud.exe",
    "vlc.exe", "obs64.exe", "sharex.exe",
    "rustup.exe", "cargo.exe", "rustc.exe",
    "git.exe", "gh.exe",
];

pub fn get_process_info(pid: u32) -> Option<ProcessInfo> {
    let mut sys = System::new();
    let sysinfo_pid = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::Some(&[sysinfo_pid]),
        ProcessRefreshKind::new()
            .with_exe(UpdateKind::Always)
            .with_cmd(UpdateKind::Always),
    );

    sys.process(sysinfo_pid).map(|p| {
        let name = p.name().to_string_lossy().to_string();
        let mut binary_path = p.exe().map(|e| e.to_string_lossy().to_string());
        let command_line = if p.cmd().is_empty() {
            None
        } else {
            Some(
                p.cmd()
                    .iter()
                    .map(|s| s.to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join(" "),
            )
        };

        // WMI fallback: if sysinfo couldn't get the binary path (e.g. SYSTEM services),
        // query Win32_Service by PID to find the service executable path
        if binary_path.is_none() {
            binary_path = get_service_binary_path(pid);
        }

        let is_system = is_known_system(&name);

        ProcessInfo {
            pid,
            name,
            binary_path,
            command_line,
            is_signed: false,
            signer: None,
            is_system_process: is_system,
            signature_checked: false,
        }
    })
}

// Query Win32_Service via PowerShell to get the binary path for a service process.
// This works for SYSTEM-owned services where sysinfo cannot read the exe path.
fn get_service_binary_path(pid: u32) -> Option<String> {
    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            &format!(
                "(Get-CimInstance Win32_Service -Filter 'ProcessId={}').PathName",
                pid
            ),
        ])
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .output()
        .ok()?;

    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if raw.is_empty() {
        return None;
    }

    // PathName may contain arguments (e.g. "C:\Program Files\CCleaner\CCUpdate.exe" /service)
    // Extract just the executable path
    let path = if raw.starts_with('"') {
        // Quoted path — extract between first pair of quotes
        raw.split('"')
            .nth(1)
            .map(|s| s.to_string())
            .unwrap_or(raw)
    } else {
        // Unquoted — take everything up to first space that precedes a / or - flag
        raw.split_once(" /")
            .or_else(|| raw.split_once(" -"))
            .map(|(p, _)| p.to_string())
            .unwrap_or(raw)
    };

    if std::path::Path::new(&path).exists() {
        Some(path)
    } else {
        None
    }
}

pub fn get_process_icon(name: &str) -> &'static str {
    match name.to_lowercase().as_str() {
        "chrome.exe" | "firefox.exe" | "msedge.exe" | "brave.exe" | "opera.exe"
        | "vivaldi.exe" => "\u{1F310}",
        "svchost.exe" | "services.exe" | "lsass.exe" | "csrss.exe" | "wininit.exe" => {
            "\u{2699}\u{FE0F}"
        }
        "spotify.exe" => "\u{1F3B5}",
        "teams.exe" | "slack.exe" | "zoom.exe" => "\u{1F465}",
        "steam.exe" | "steamwebhelper.exe" | "epicgameslauncher.exe" => "\u{1F3AE}",
        "discord.exe" | "discordptb.exe" | "discordcanary.exe" => "\u{1F4AC}",
        "code.exe" | "devenv.exe" | "rider64.exe" => "\u{1F4DD}",
        "node.exe" | "python.exe" | "java.exe" | "dotnet.exe" | "cargo.exe" | "rustc.exe" => {
            "\u{2B21}"
        }
        "searchhost.exe" | "searchui.exe" => "\u{1F50D}",
        "explorer.exe" | "taskmgr.exe" => "\u{1F4C1}",
        "nvidia share.exe" | "nvcontainer.exe" => "\u{1F5A5}\u{FE0F}",
        "onedrive.exe" | "dropbox.exe" | "googledrivesync.exe" => "\u{2601}\u{FE0F}",
        "outlook.exe" | "thunderbird.exe" => "\u{1F4E7}",
        "powershell.exe" | "cmd.exe" | "windowsterminal.exe" => "\u{1F4BB}",
        "runtimebroker.exe" => "\u{1F504}",
        "dwm.exe" => "\u{1F5BC}\u{FE0F}",
        _ => "\u{1F4E1}",
    }
}

pub fn is_known_system(name: &str) -> bool {
    let lower = name.to_lowercase();
    KNOWN_SYSTEM.iter().any(|s| *s == lower)
}

pub fn is_known_process(name: &str) -> bool {
    let lower = name.to_lowercase();
    KNOWN_SYSTEM.iter().any(|s| *s == lower) || KNOWN_SAFE.iter().any(|s| *s == lower)
}

#[derive(serde::Deserialize)]
struct SigResult {
    #[serde(rename = "Pid")]
    pid: u32,
    #[serde(rename = "Valid")]
    valid: bool,
    #[serde(rename = "Signer")]
    signer: String,
}

// Batch-verify Authenticode signatures using PowerShell
// Only called for processes not yet checked. Results are cached.
pub fn batch_verify_signatures(processes: &[(u32, String)]) -> Vec<(u32, bool, String)> {
    if processes.is_empty() {
        return Vec::new();
    }

    let temp_dir = std::env::temp_dir();
    let script_path = temp_dir.join("tnw_sigcheck.ps1");

    // Build PowerShell script
    let mut script = String::from("$r = @()\n");
    for (pid, path) in processes {
        // Escape single quotes in path
        let escaped = path.replace('\'', "''");
        script.push_str(&format!(
            "$sig = Get-AuthenticodeSignature '{}'\n\
             $signer = ''\n\
             if ($sig.SignerCertificate) {{\n\
               $subj = $sig.SignerCertificate.Subject\n\
               if ($subj -match 'O=([^,]+)') {{ $signer = $Matches[1].Trim() }}\n\
               elseif ($subj -match 'CN=([^,]+)') {{ $signer = $Matches[1].Trim() }}\n\
             }}\n\
             $r += [PSCustomObject]@{{Pid={};Valid=($sig.Status.ToString() -eq 'Valid');Signer=$signer}}\n",
            escaped, pid
        ));
    }
    script.push_str("@($r) | ConvertTo-Json -Compress\n");

    if std::fs::write(&script_path, &script).is_err() {
        log::warn!("Failed to write signature check script");
        return Vec::new();
    }

    let output = std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script_path)
        .creation_flags(0x08000000) // CREATE_NO_WINDOW
        .output();

    let _ = std::fs::remove_file(&script_path);

    match output {
        Ok(out) => {
            let stdout = String::from_utf8_lossy(&out.stdout);
            // Parse JSON — could be array or single object
            if let Ok(results) = serde_json::from_str::<Vec<SigResult>>(&stdout) {
                results
                    .into_iter()
                    .map(|r| (r.pid, r.valid, r.signer))
                    .collect()
            } else if let Ok(single) = serde_json::from_str::<SigResult>(&stdout) {
                vec![(single.pid, single.valid, single.signer)]
            } else {
                log::warn!("Failed to parse signature results: {}", stdout);
                Vec::new()
            }
        }
        Err(e) => {
            log::warn!("PowerShell signature check failed: {}", e);
            Vec::new()
        }
    }
}
