pub mod capture;
pub mod analysis;
pub mod intel;
pub mod models;
pub mod commands;
pub mod state;

use std::time::Duration;
use tauri::{Emitter, Manager};
use tauri::tray::{TrayIconBuilder, TrayIconEvent, MouseButton, MouseButtonState};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri_plugin_notification::NotificationExt;
use tauri_plugin_store::StoreExt;

// Path under %APPDATA%/<bundle-id>/ for persisted secrets.
pub const SECRETS_STORE: &str = "secrets.json";
pub const VT_KEY_FIELD: &str = "vt_api_key";

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        // Must be registered first: a second launch surfaces the existing
        // window instead of fighting over the capture handle and the
        // signature-check temp script.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }))
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_store::Builder::default().build())
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            // Initialize app state
            app.manage(state::AppState::new());

            // Load persisted VT API key from %APPDATA%/<bundle-id>/secrets.json
            // into state.vt_api_key. Failures here are non-fatal — the user
            // can re-enter the key in Settings.
            if let Ok(store) = app.store(SECRETS_STORE) {
                if let Some(serde_json::Value::String(key)) = store.get(VT_KEY_FIELD) {
                    if !key.is_empty() {
                        let app_state = app.state::<state::AppState>();
                        *app_state.vt_api_key.lock().unwrap() = Some(key);
                    }
                }
            }

            // System tray with tooltip and right-click menu
            let show_item = MenuItem::with_id(app, "show", "Show TrustNoWire", true, None::<&str>)?;
            let separator = PredefinedMenuItem::separator(app)?;
            let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &separator, &quit_item])?;

            let _tray = TrayIconBuilder::new()
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("TrustNoWire \u{2014} Network Monitor\nAll systems monitored")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| {
                    match event.id.as_ref() {
                        "show" => {
                            if let Some(window) = app.get_webview_window("main") {
                                let _ = window.show();
                                let _ = window.set_focus();
                            }
                        }
                        "quit" => {
                            app.exit(0);
                        }
                        _ => {}
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(window) = app.get_webview_window("main") {
                            let _ = window.show();
                            let _ = window.set_focus();
                        }
                    }
                })
                .build(app)?;

            // Reverse-DNS worker: refresh_connections enqueues IPs here so
            // lookup_addr (which can block for the full system DNS timeout,
            // 5-30 s) never runs on the refresh thread. Failed lookups are
            // recorded as empty strings so they aren't retried every cycle.
            let (rdns_tx, rdns_rx) = std::sync::mpsc::channel::<String>();
            *app.state::<state::AppState>().rdns_tx.lock().unwrap() = Some(rdns_tx);
            let rdns_handle = app.handle().clone();
            std::thread::spawn(move || {
                for ip_str in rdns_rx {
                    let resolved = ip_str
                        .parse::<std::net::IpAddr>()
                        .ok()
                        .and_then(|ip| dns_lookup::lookup_addr(&ip).ok())
                        .filter(|h| *h != ip_str)
                        .unwrap_or_default();
                    let state = rdns_handle.state::<state::AppState>();
                    state.dns_map.lock().unwrap().put(ip_str.clone(), resolved);
                    state.rdns_in_flight.lock().unwrap().remove(&ip_str);
                }
            });

            // Background connection refresh thread — runs every 2 seconds.
            // After each refresh it pushes the new tables to the frontend
            // (event-driven UI, no polling) and fires toast notifications
            // for newly-seen high-severity threats.
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                // Brief delay to let Tauri finish initialization
                std::thread::sleep(Duration::from_secs(1));
                loop {
                    {
                        let state = handle.state::<state::AppState>();
                        commands::refresh_connections(&state);

                        let conns = state.connections.lock().unwrap().clone();
                        let dns: Vec<models::dns_entry::DnsEntry> =
                            state.dns_log.lock().unwrap().iter().cloned().collect();
                        let _ = handle.emit("connections-updated", &conns);
                        let _ = handle.emit("dns-updated", &dns);

                        if *state.notifications_enabled.lock().unwrap() {
                            let trusted = state.trusted_processes.lock().unwrap().clone();
                            let mut notified = state.notified_threats.lock().unwrap();
                            for c in conns.iter().filter(|c| {
                                c.threat_score >= 60
                                    && !trusted.contains(&c.process_name.to_lowercase())
                            }) {
                                let key = format!("{}|{}", c.process_name, c.remote_ip);
                                if notified.get(&key).is_none() {
                                    notified.put(key, ());
                                    let _ = handle
                                        .notification()
                                        .builder()
                                        .title("TrustNoWire \u{2014} High-severity threat")
                                        .body(format!(
                                            "{} \u{2192} {}:{} (score {})",
                                            c.process_name,
                                            c.hostname,
                                            c.remote_port,
                                            c.threat_score
                                        ))
                                        .show();
                                }
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
            });

            // Bandwidth emitter — 1 s cadence (two atomic loads, negligible
            // cost) so the header sparkline stays smooth without polling.
            let bw_handle = app.handle().clone();
            std::thread::spawn(move || loop {
                {
                    let state = bw_handle.state::<state::AppState>();
                    let bytes_in = state
                        .captured_bytes_in
                        .load(std::sync::atomic::Ordering::Relaxed);
                    let bytes_out = state
                        .captured_bytes_out
                        .load(std::sync::atomic::Ordering::Relaxed);
                    let _ = bw_handle.emit(
                        "bandwidth-updated",
                        serde_json::json!({ "bytesIn": bytes_in, "bytesOut": bytes_out }),
                    );
                }
                std::thread::sleep(Duration::from_secs(1));
            });

            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_connections,
            commands::get_dns_log,
            commands::get_adapters,
            commands::start_capture,
            commands::stop_capture,
            commands::get_app_status,
            commands::get_bandwidth,
            commands::set_vt_api_key,
            commands::get_vt_api_key,
            commands::scan_vt,
            commands::set_geo_enabled,
            commands::set_notifications_enabled,
            commands::set_trusted_processes,
            commands::export_data,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
