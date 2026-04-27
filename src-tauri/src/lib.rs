pub mod capture;
pub mod analysis;
pub mod intel;
pub mod models;
pub mod commands;
pub mod state;

use std::time::Duration;
use tauri::Manager;
use tauri::tray::{TrayIconBuilder, TrayIconEvent, MouseButton, MouseButtonState};
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri_plugin_store::StoreExt;

// Path under %APPDATA%/<bundle-id>/ for persisted secrets.
pub const SECRETS_STORE: &str = "secrets.json";
pub const VT_KEY_FIELD: &str = "vt_api_key";

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_store::Builder::default().build())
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

            // Background connection refresh thread — runs every 2 seconds
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                // Brief delay to let Tauri finish initialization
                std::thread::sleep(Duration::from_secs(1));
                loop {
                    {
                        let state = handle.state::<state::AppState>();
                        commands::refresh_connections(&state);
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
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
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
