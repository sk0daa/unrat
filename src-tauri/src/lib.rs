//! UNRAT desktop backend.

pub mod archive;
pub mod commands;
pub mod dialogs;
pub mod models;
pub mod quarantine;
pub mod reports;
pub mod sidecar;
pub mod storage;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tauri::Manager;

/// Set once the window and the backend are ready.
static STARTED: AtomicBool = AtomicBool::new(false);

pub fn run() {
    // Two copies would share one database and one browser profile.
    let Some(_instance) = dialogs::first_instance() else {
        return;
    };
    // Tauri panics when the window cannot be created, which would otherwise look like nothing happened.
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default(info);
        if !STARTED.load(Ordering::Relaxed) {
            let reason = info.payload_as_str().unwrap_or("unknown error");
            dialogs::fatal(&format!("UNRAT could not start: {reason}"));
        }
    }));
    let app = tauri::Builder::default()
        .register_uri_scheme_protocol("unrat-report", |context, _| {
            let page = context
                .app_handle()
                .state::<Arc<commands::App>>()
                .report_page
                .lock()
                .unwrap()
                .clone();
            tauri::http::Response::builder()
                .header("Content-Type", "text/html; charset=utf-8")
                .header(
                    "Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'",
                )
                .body(page)
                .expect("static response")
        })
        .setup(|app| {
            app.manage(Arc::new(commands::App::new(app.handle())?));
            STARTED.store(true, Ordering::Relaxed);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::app_info,
            commands::begin_request,
            commands::cancel_request,
            commands::get_settings,
            commands::set_settings,
            commands::open_archive,
            commands::reopen,
            commands::close_investigation,
            commands::engine_query,
            commands::compare,
            commands::get_source,
            commands::recover_all_sources,
            commands::search_source,
            commands::get_annotations,
            commands::set_review,
            commands::toggle_bookmark,
            commands::set_note,
            commands::history,
            commands::forget_history,
            commands::pick_path,
            commands::hash_path,
            commands::default_mods_folder,
            commands::scan_folder,
            commands::export_sources,
            commands::match_project,
            commands::project_source,
            commands::storage_usage,
            commands::clear_cache,
            commands::recovery_state,
            commands::quarantine_file,
            commands::restore_file,
            commands::replace_file,
            commands::rollback_replacement,
            commands::save_report,
        ])
        .build(tauri::generate_context!());
    match app {
        Ok(app) => app.run(|_, _| {}),
        Err(e) => {
            dialogs::fatal(&format!("UNRAT could not start: {e}"));
            std::process::exit(1);
        }
    }
}
