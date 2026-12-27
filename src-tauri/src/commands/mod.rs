//! Everything the interface may ask for. Commands validate input and delegate to the other modules.

mod files;
mod investigate;
mod project;
mod recovery;
mod report;

pub use files::*;
pub use investigate::*;
pub use project::*;
pub use recovery::*;
pub use report::*;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::models::{Error, Result};
use crate::quarantine::Vault;
use crate::sidecar::{bundled, Config, Engine};
use crate::storage::Store;

/// Must match the engine; cached source from other versions is ignored.
pub const ENGINE_VERSION: &str = "0.1.0";

pub struct App {
    pub engine: Arc<Engine>,
    pub store: Arc<Store>,
    pub samples: PathBuf,
    pub vault: PathBuf,
    /// Latest summary per open session, used for reports.
    pub summaries: Mutex<HashMap<String, Arc<Value>>>,
    pub comparisons: Mutex<HashMap<String, Arc<Value>>>,
    pub projects: Mutex<HashMap<String, ProjectMatch>>,
    /// Folder scans that were asked to stop.
    pub scans: Mutex<HashMap<u64, Arc<AtomicBool>>>,
    /// Cleaned source arriving from the worker, by request.
    pub cleaned: Arc<Mutex<HashMap<u64, Vec<Value>>>>,
    pub report_page: Arc<Mutex<Vec<u8>>>,
}

pub type AppState<'a> = State<'a, Arc<App>>;

/// Settings with defaults applied. Unknown keys written by the interface are preserved in storage.
pub struct Limits {
    pub archive: u64,
    pub quota: u64,
    pub timeout: Duration,
    pub engine: Value,
    pub heap_mb: u64,
}

impl App {
    pub fn new(handle: &AppHandle) -> Result<Self> {
        let path = |r: tauri::Result<PathBuf>| r.map_err(|e| Error::new("storage", e.to_string()));
        // A custom location also makes portable use possible.
        let data = match std::env::var_os("UNRAT_DATA_DIR") {
            Some(d) => PathBuf::from(d),
            None => path(handle.path().app_local_data_dir())?,
        };
        std::fs::create_dir_all(&data)?;
        let resources = path(handle.path().resource_dir())?;
        let store = Arc::new(Store::open(&data.join("unrat.db"))?);
        let samples = data.join("samples");
        let emitter = handle.clone();
        let cache = store.clone();
        let cleaned = Arc::<Mutex<HashMap<u64, Vec<Value>>>>::default();
        let collect = cleaned.clone();
        let engine = Engine::new(
            Config {
                runtime: bundled(&resources, "runtime"),
                engine: bundled(&resources, "engine"),
                samples: samples.clone(),
            },
            Arc::new(move |event, request, data| match event {
                "progress" => {
                    let _ = emitter.emit("progress", data);
                }
                "source" => {
                    let (Some(session), Some(class)) =
                        (data["session"].as_str(), data["class"].as_str())
                    else {
                        return;
                    };
                    if let Err(e) =
                        cache.put_source(session, ENGINE_VERSION, class, &data["source"])
                    {
                        let _ =
                            emitter.emit("log", json!({"level": "error", "message": e.message}));
                    }
                }
                "cleaned" => {
                    if let Some(units) = collect.lock().unwrap().get_mut(&request) {
                        units.push(data);
                    }
                }
                "log" => {
                    let _ = emitter.emit("log", json!({"level": data["level"], "message": data["message"], "request": request}));
                }
                _ => {}
            }),
        );
        let app = Self {
            engine: Arc::new(engine),
            store,
            samples,
            vault: data.join("quarantine"),
            summaries: Mutex::default(),
            comparisons: Mutex::default(),
            projects: Mutex::default(),
            scans: Mutex::default(),
            report_page: Arc::default(),
            cleaned,
        };
        app.engine.set_heap(app.limits()?.heap_mb);
        Ok(app)
    }

    pub fn vault(&self) -> Vault<'_> {
        Vault {
            folder: &self.vault,
            store: &self.store,
        }
    }

    pub fn limits(&self) -> Result<Limits> {
        let s = self.store.setting("settings")?.unwrap_or_default();
        let n = |key: &str, default: u64, min: u64, max: u64| {
            s["limits"][key].as_u64().unwrap_or(default).clamp(min, max)
        };
        let archive = n("archiveMb", 4096, 1, 8192) << 20;
        Ok(Limits {
            archive,
            quota: n("quotaMb", 2048, 100, 51_200) << 20,
            timeout: Duration::from_secs(n("analysisSeconds", 600, 10, 3600)),
            heap_mb: n("heapMb", 2048, 512, 8192),
            engine: json!({
                "maxArchiveSize": archive,
                "maxEntrySize": n("entryMb", 512, 1, 1024) << 20,
                "maxExpandedSize": n("expandedMb", 4096, 10, 16_384) << 20,
                "maxNesting": n("nesting", 4, 0, 8),
                "decompileTimeoutSeconds": n("decompileSeconds", 45, 5, 300),
            }),
        })
    }

    pub fn summary(&self, session: &str) -> Result<Arc<Value>> {
        self.summaries
            .lock()
            .unwrap()
            .get(session)
            .cloned()
            .ok_or_else(|| Error::new("closed", "This investigation is no longer open"))
    }

    /// Applies the storage quota: a quarter for recovered source, the rest for samples.
    pub fn trim(&self) -> Result<()> {
        let quota = self.limits()?.quota;
        self.store.trim_sources(quota / 4)?;
        crate::archive::trim_samples(&self.samples, quota / 4 * 3, |sha| self.engine.is_open(sha))?;
        Ok(())
    }
}

/// Uses one spelling for each path, so that records of the same file match.
pub fn tidy(path: &std::path::Path) -> PathBuf {
    path.components().collect()
}

/// Runs blocking work off the interface thread.
pub async fn blocking<T: Send + 'static>(
    state: &AppState<'_>,
    f: impl FnOnce(&App) -> Result<T> + Send + 'static,
) -> Result<T> {
    let app = state.inner().clone();
    tauri::async_runtime::spawn_blocking(move || f(&app))
        .await
        .map_err(|_| Error::new("internal", "The operation failed unexpectedly"))?
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppInfo {
    version: &'static str,
    engine: &'static str,
    /// Measured by the worker itself; null when the worker could not start.
    isolation: Option<Value>,
    problem: Option<String>,
}

#[tauri::command]
pub async fn app_info(state: AppState<'_>) -> Result<AppInfo> {
    blocking(&state, |app| {
        let (isolation, problem) = match app.engine.isolation() {
            Ok(v) => (Some(v), None),
            Err(e) => (None, Some(e.message)),
        };
        Ok(AppInfo {
            version: env!("CARGO_PKG_VERSION"),
            engine: ENGINE_VERSION,
            isolation,
            problem,
        })
    })
    .await
}

#[tauri::command]
pub fn begin_request(state: AppState<'_>) -> u64 {
    state.engine.reserve_id()
}

#[tauri::command]
pub async fn cancel_request(state: AppState<'_>, id: u64) -> Result<()> {
    blocking(&state, move |app| {
        if let Some(flag) = app.scans.lock().unwrap().get(&id) {
            flag.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        app.engine.cancel(id);
        Ok(())
    })
    .await
}

#[tauri::command]
pub async fn get_settings(state: AppState<'_>) -> Result<Value> {
    blocking(&state, |app| {
        Ok(app.store.setting("settings")?.unwrap_or(json!({})))
    })
    .await
}

#[tauri::command]
pub async fn set_settings(state: AppState<'_>, settings: Value) -> Result<()> {
    if !settings.is_object() {
        return Err(Error::new("request", "Settings must be an object"));
    }
    blocking(&state, move |app| {
        app.store.set_setting("settings", &settings)?;
        app.engine.set_heap(app.limits()?.heap_mb);
        Ok(())
    })
    .await
}
