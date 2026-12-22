//! Saving reports as HTML, JSON or PDF.

use std::sync::mpsc;
use std::time::Duration;

use tauri::webview::PageLoadEvent;
use tauri::{AppHandle, WebviewUrl, WebviewWindowBuilder};

use super::{blocking, AppState};
use crate::dialogs::{pick, Kind};
use crate::models::{Error, Result};
use crate::reports::{build, html, Input, Options};

/// Asks for a location and writes the report there. Returns null when the user cancels.
#[tauri::command]
pub async fn save_report(
    handle: AppHandle,
    state: AppState<'_>,
    session: String,
    format: String,
    options: Options,
) -> Result<Option<String>> {
    if !["html", "json", "pdf"].contains(&format.as_str()) {
        return Err(Error::new("request", "Unknown report format"));
    }
    blocking(&state, move |app| {
        let summary = app.summary(&session)?;
        let operations: Vec<_> = app
            .vault()
            .operations()?
            .into_iter()
            .filter(|o| o.sha256 == session)
            .collect();
        let project = app
            .projects
            .lock()
            .unwrap()
            .get(&session)
            .map(serde_json::to_value)
            .transpose()?;
        let comparison = app.comparisons.lock().unwrap().get(&session).cloned();
        let report = build(
            &Input {
                summary: &summary,
                reviews: &app.store.reviews(&session)?,
                notes: &app.store.notes(&session)?,
                operations: &operations,
                comparison: comparison.as_deref(),
                project: project.as_ref(),
            },
            &options,
        );
        let stem = crate::archive::safe_relative(summary["fileName"].as_str().unwrap_or("archive"))
            .to_string_lossy()
            .replace('\\', "_");
        let name = format!("{stem}-unrat-report.{format}");
        let kind = Kind::Save {
            name: &name,
            extension: &format,
        };
        let Some(target) = pick(&handle, "Save report", kind)? else {
            return Ok(None);
        };
        match format.as_str() {
            "json" => std::fs::write(&target, serde_json::to_vec_pretty(&report)?)?,
            "html" => std::fs::write(&target, html(&report))?,
            _ => {
                *app.report_page.lock().unwrap() = html(&report).into_bytes();
                let printed = print(&handle, &target);
                app.report_page.lock().unwrap().clear();
                printed?;
            }
        }
        Ok(Some(target.to_string_lossy().into_owned()))
    })
    .await
}

/// Renders the prepared page in a hidden window and prints it with WebView2.
pub fn print(handle: &AppHandle, target: &std::path::Path) -> Result<()> {
    use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2_7;
    use webview2_com::PrintToPdfCompletedHandler;
    use windows_core::{Interface, HSTRING};

    let failed = |e: String| Error::new("pdf", format!("The PDF could not be created: {e}"));
    let (loaded, wait_loaded) = mpsc::channel();
    let url = "http://unrat-report.localhost/"
        .parse()
        .map_err(|_| failed("invalid address".into()))?;
    let window = WebviewWindowBuilder::new(handle, "report", WebviewUrl::CustomProtocol(url))
        .visible(false)
        .skip_taskbar(true)
        .on_page_load(move |_, p| {
            if p.event() == PageLoadEvent::Finished {
                let _ = loaded.send(());
            }
        })
        .build()
        .map_err(|e| failed(e.to_string()))?;
    let result = (|| {
        wait_loaded
            .recv_timeout(Duration::from_secs(20))
            .map_err(|_| failed("the page did not load".into()))?;
        let (done, wait_done) = mpsc::channel();
        let path = HSTRING::from(target.as_os_str());
        window
            .with_webview(move |view| {
                let sender = done.clone();
                let started = unsafe {
                    view.controller()
                        .CoreWebView2()
                        .and_then(|core| core.cast::<ICoreWebView2_7>())
                        .and_then(|core| {
                            let handler =
                                PrintToPdfCompletedHandler::create(Box::new(move |status, ok| {
                                    let _ = sender.send(status.is_ok() && ok);
                                    Ok(())
                                }));
                            core.PrintToPdf(&path, None, &handler)
                        })
                };
                if started.is_err() {
                    let _ = done.send(false);
                }
            })
            .map_err(|e| failed(e.to_string()))?;
        match wait_done.recv_timeout(Duration::from_secs(60)) {
            Ok(true) => Ok(()),
            _ => Err(failed("printing failed".into())),
        }
    })();
    let _ = window.destroy();
    result
}
