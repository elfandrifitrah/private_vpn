use std::sync::Arc;

use pvpn_core::Region;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::commands::{AppState, PVPN_STATE_EVENT};

const MENU_STATUS_ID: &str = "status";
const MENU_QUICK_CONNECT_US_ID: &str = "quick_connect_us";
const MENU_KILL_SWITCH_ID: &str = "kill_switch";
const MENU_DISCONNECT_ID: &str = "disconnect";
const MENU_OPEN_WINDOW_ID: &str = "open_window";
const MENU_QUIT_ID: &str = "quit";
const MENU_REGION_PREFIX: &str = "fastest_region:";

fn region_menu_id(region: Region) -> String {
    format!("{MENU_REGION_PREFIX}{region:?}")
}

fn parse_region_menu_id(id: &str) -> Option<Region> {
    let suffix = id.strip_prefix(MENU_REGION_PREFIX)?;
    Region::all()
        .iter()
        .copied()
        .find(|r| format!("{r:?}") == suffix)
}

/// Builds and registers the macOS menu bar tray icon and menu:
/// - Status label
/// - Quick Connect (Private US)
/// - 8-region submenu ("Fastest in <Region>")
/// - Kill Switch toggle
/// - Disconnect
/// - Open Window
/// - Quit
pub fn setup_tray<R: Runtime>(app: &AppHandle<R>, state: Arc<AppState>) -> tauri::Result<()> {
    let status_item = MenuItem::with_id(app, MENU_STATUS_ID, "Status: Disconnected", false, None::<&str>)?;
    let quick_connect_us = MenuItem::with_id(
        app,
        MENU_QUICK_CONNECT_US_ID,
        "Quick Connect (Private US)",
        true,
        None::<&str>,
    )?;

    let mut region_items = Vec::with_capacity(Region::all().len());
    for &region in Region::all() {
        let item = MenuItem::with_id(
            app,
            region_menu_id(region),
            format!("Fastest in {}", region.display_name()),
            true,
            None::<&str>,
        )?;
        region_items.push(item);
    }

    let region_refs: Vec<&dyn tauri::menu::IsMenuItem<R>> = region_items
        .iter()
        .map(|i| i as &dyn tauri::menu::IsMenuItem<R>)
        .collect();
    let region_submenu = Submenu::with_items(app, "Fastest in Region", true, &region_refs)?;

    let kill_switch_item =
        CheckMenuItem::with_id(app, MENU_KILL_SWITCH_ID, "Kill Switch", true, false, None::<&str>)?;
    let disconnect_item =
        MenuItem::with_id(app, MENU_DISCONNECT_ID, "Disconnect", true, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let open_window_item =
        MenuItem::with_id(app, MENU_OPEN_WINDOW_ID, "Open Window", true, None::<&str>)?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT_ID, "Quit", true, None::<&str>)?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &sep1,
            &quick_connect_us,
            &region_submenu,
            &kill_switch_item,
            &disconnect_item,
            &sep2,
            &open_window_item,
            &quit_item,
        ],
    )?;

    let kill_switch_toggle = kill_switch_item.clone();

    let mut builder = TrayIconBuilder::with_id("private-vpn-tray")
        .menu(&menu)
        .tooltip("Private VPN")
        .on_menu_event(move |app_handle, event| {
            let id = event.id.as_ref();
            match id {
                MENU_QUICK_CONNECT_US_ID => {
                    let st = Arc::clone(&state);
                    let app_clone = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        let ks = st.last_snapshot.lock().await.kill_switch_enabled;
                        if let Ok(snap) = st.connect_private_us_inner(ks).await {
                            let _ = app_clone.emit(PVPN_STATE_EVENT, &snap);
                        }
                    });
                }
                MENU_KILL_SWITCH_ID => {
                    let next_enabled = kill_switch_toggle.is_checked().unwrap_or(false);
                    let st = Arc::clone(&state);
                    let app_clone = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Ok(snap) = st.set_kill_switch_inner(next_enabled).await {
                            let _ = app_clone.emit(PVPN_STATE_EVENT, &snap);
                        }
                    });
                }
                MENU_DISCONNECT_ID => {
                    let st = Arc::clone(&state);
                    let app_clone = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        if let Ok(snap) = st.disconnect_inner().await {
                            let _ = app_clone.emit(PVPN_STATE_EVENT, &snap);
                        }
                    });
                }
                MENU_OPEN_WINDOW_ID => {
                    if let Some(window) = app_handle.get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.unminimize();
                        let _ = window.set_focus();
                    }
                }
                MENU_QUIT_ID => {
                    app_handle.exit(0);
                }
                other => {
                    if let Some(region) = parse_region_menu_id(other) {
                        let st = Arc::clone(&state);
                        let app_clone = app_handle.clone();
                        tauri::async_runtime::spawn(async move {
                            let ks = st.last_snapshot.lock().await.kill_switch_enabled;
                            if let Ok(snap) = st.connect_region_fastest_inner(region, ks).await {
                                let _ = app_clone.emit(PVPN_STATE_EVENT, &snap);
                            }
                        });
                    }
                }
            }
        });

    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }

    builder.build(app)?;
    Ok(())
}
