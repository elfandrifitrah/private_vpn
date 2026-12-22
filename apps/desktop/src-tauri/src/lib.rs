pub mod commands;
pub mod daemon_client;
pub mod keychain;
pub mod tray;

use std::sync::Arc;

use tauri::{Emitter, Manager};

use crate::commands::{AppState, PVPN_STATE_EVENT};

/// Runs the Tauri v2 desktop application with menu bar tray and daemon event forwarding.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let app_state = Arc::new(AppState::new_default());
    let setup_state = Arc::clone(&app_state);

    tauri::Builder::default()
        .manage(app_state)
        .setup(move |app| {
            let handle = app.handle().clone();

            tray::setup_tray(&handle, Arc::clone(&setup_state))?;

            let event_state = Arc::clone(&setup_state);
            let event_handle = handle.clone();
            let daemon_client = setup_state.daemon.clone();

            tauri::async_runtime::spawn(async move {
                let _forwarder = daemon_client.spawn_event_forwarder(move |event| {
                    let st = Arc::clone(&event_state);
                    let app_clone = event_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        let snap = st.apply_daemon_event(event).await;
                        let _ = app_clone.emit(PVPN_STATE_EVENT, &snap);
                    });
                });
            });

            // Keep the app alive in the menu bar when the main window is closed on macOS.
            if let Some(window) = app.get_webview_window("main") {
                let win_clone = window.clone();
                window.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                        api.prevent_close();
                        let _ = win_clone.hide();
                    }
                });
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_status,
            commands::list_regions,
            commands::refresh_relays,
            commands::connect_private_us,
            commands::connect_region_fastest,
            commands::connect_relay,
            commands::disconnect,
            commands::set_kill_switch,
            commands::save_oracle_us_config,
            commands::run_diagnostics,
        ])
        .run(tauri::generate_context!())
        .expect("error while running Private VPN desktop application");
}
