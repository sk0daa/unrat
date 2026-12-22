//! Owns the analysis worker: starting it, talking to it, and replacing it when it misbehaves.

mod sandbox;

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};

use crate::models::{Error, Result};

type Reply = Result<Value>;
pub type EventHandler = Arc<dyn Fn(&str, u64, Value) + Send + Sync>;

struct Worker {
    process: sandbox::Sandboxed,
    input: Mutex<File>,
    pending: Mutex<Option<HashMap<u64, mpsc::Sender<Reply>>>>,
    /// Sessions this worker process has loaded.
    sessions: Mutex<Vec<String>>,
}

impl Worker {
    fn alive(&self) -> bool {
        self.pending.lock().unwrap().is_some()
    }
}

pub struct Config {
    pub runtime: PathBuf,
    pub engine: PathBuf,
    pub samples: PathBuf,
}

/// Where an opened archive lives, so a replaced worker can load it again.
#[derive(Clone)]
pub struct Sample {
    pub path: PathBuf,
    pub name: String,
    pub limits: Value,
}

pub struct Engine {
    config: Config,
    worker: Mutex<Option<Arc<Worker>>>,
    samples: Mutex<HashMap<String, Sample>>,
    next: AtomicU64,
    on_event: EventHandler,
    heap_mb: AtomicU64,
}

fn stopped() -> Error {
    Error::new(
        "worker",
        "The analysis worker stopped. It will restart on the next action.",
    )
}

impl Engine {
    pub fn new(config: Config, on_event: EventHandler) -> Self {
        Self {
            config,
            worker: Mutex::new(None),
            samples: Mutex::new(HashMap::new()),
            next: AtomicU64::new(1),
            on_event,
            heap_mb: AtomicU64::new(2048),
        }
    }

    /// Takes effect when the next worker starts.
    pub fn set_heap(&self, megabytes: u64) {
        self.heap_mb
            .store(megabytes.clamp(512, 8192), Ordering::Relaxed);
    }

    pub fn reserve_id(&self) -> u64 {
        self.next.fetch_add(1, Ordering::Relaxed)
    }

    fn worker(&self) -> Result<Arc<Worker>> {
        let mut slot = self.worker.lock().unwrap();
        if let Some(w) = slot.as_ref().filter(|w| w.alive()) {
            return Ok(w.clone());
        }
        let w = self.start()?;
        *slot = Some(w.clone());
        Ok(w)
    }

    fn start(&self) -> Result<Arc<Worker>> {
        let heap = self.heap_mb.load(Ordering::Relaxed);
        let args = [
            format!("-Xmx{heap}m"),
            "-Xss2m".into(),
            "-XX:+UseSerialGC".into(),
            "-XX:TieredStopAtLevel=4".into(),
            "-XX:-UsePerfData".into(),
            "-XX:+ExitOnOutOfMemoryError".into(),
            "-Xshare:auto".into(),
            "-Dfile.encoding=UTF-8".into(),
            "-cp".into(),
            format!("{}\\*", self.config.engine.display()),
            "dev.unrat.engine.Main".into(),
        ];
        std::fs::create_dir_all(&self.config.samples)?;
        let mut process = sandbox::spawn(&sandbox::Launch {
            program: &self.config.runtime.join("bin").join("java.exe"),
            args: &args,
            directory: &self.config.engine,
            readable: &[
                &self.config.runtime,
                &self.config.engine,
                &self.config.samples,
            ],
            memory: (heap + 1024) << 20,
        })?;
        let null =
            || File::open("NUL").and_then(|_| File::options().read(true).write(true).open("NUL"));
        let input = std::mem::replace(&mut process.stdin, null()?);
        let output = std::mem::replace(&mut process.stdout, null()?);
        let errors = std::mem::replace(&mut process.stderr, null()?);
        let diagnostics = std::thread::spawn(move || last_text(errors));
        let worker = Arc::new(Worker {
            process,
            input: Mutex::new(input),
            pending: Mutex::new(Some(HashMap::new())),
            sessions: Mutex::new(Vec::new()),
        });
        let (ready, started) = mpsc::channel();
        let on_event = self.on_event.clone();
        let reading = worker.clone();
        std::thread::spawn(move || {
            for line in BufReader::with_capacity(1 << 20, output).lines() {
                let Ok(mut message) = line
                    .map_err(|_| ())
                    .and_then(|l| serde_json::from_str::<Value>(&l).map_err(|_| ()))
                else {
                    break;
                };
                if let Some(event) = message
                    .get("event")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                {
                    let request = message["request"].as_u64().unwrap_or(0);
                    if event == "ready" {
                        let _ = ready.send(());
                    }
                    on_event(&event, request, message["data"].take());
                    continue;
                }
                let id = message["id"].as_u64().unwrap_or(0);
                let waiting = reading
                    .pending
                    .lock()
                    .unwrap()
                    .as_mut()
                    .and_then(|p| p.remove(&id));
                if let Some(tx) = waiting {
                    let reply = match message.get("error") {
                        Some(e) => Err(Error::new(
                            e["code"].as_str().unwrap_or("internal"),
                            e["message"].as_str().unwrap_or("The analysis failed"),
                        )),
                        None => Ok(message["result"].take()),
                    };
                    let _ = tx.send(reply);
                }
            }
            // Dropping the senders wakes every waiting caller with an error.
            reading.pending.lock().unwrap().take();
            reading.process.kill();
        });
        if started.recv_timeout(Duration::from_secs(30)).is_err() {
            worker.process.kill();
            let detail = diagnostics.join().unwrap_or_default();
            return Err(Error::new(
                "worker",
                format!("The analysis worker did not start. {detail}").trim_end(),
            ));
        }
        // What Java said last explains why it stopped.
        let on_event = self.on_event.clone();
        let ended = worker.clone();
        std::thread::spawn(move || {
            let last = diagnostics.join().unwrap_or_default();
            std::thread::sleep(Duration::from_millis(200));
            let code = ended.process.exit_code();
            // 1 is how this side ends it.
            if !last.is_empty() || code.is_some_and(|c| c > 1) {
                let code = code.map_or("unknown".into(), |c| c.to_string());
                let message = format!("The analysis worker ended with code {code}. {last}");
                on_event("log", 0, json!({"level": "warning", "message": message}));
            }
        });
        Ok(worker)
    }

    fn send(
        &self,
        worker: &Worker,
        id: u64,
        method: &str,
        params: &Value,
        timeout: Duration,
    ) -> Reply {
        let (tx, rx) = mpsc::channel();
        match worker.pending.lock().unwrap().as_mut() {
            Some(p) => p.insert(id, tx),
            None => return Err(stopped()),
        };
        let mut line = serde_json::to_vec(&json!({"id": id, "method": method, "params": params}))?;
        line.push(b'\n');
        if worker.input.lock().unwrap().write_all(&line).is_err() {
            return Err(stopped());
        }
        match rx.recv_timeout(timeout) {
            Ok(reply) => reply,
            Err(mpsc::RecvTimeoutError::Disconnected) => Err(stopped()),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                worker.process.kill();
                Err(Error::new(
                    "timeout",
                    "The analysis took longer than the configured limit and was stopped",
                ))
            }
        }
    }

    /// Loads an archive under `session` and returns its summary.
    pub fn open(&self, id: u64, session: &str, sample: Sample, timeout: Duration) -> Reply {
        let worker = self.worker()?;
        let result = self.load(&worker, id, session, &sample, timeout)?;
        self.samples
            .lock()
            .unwrap()
            .insert(session.to_owned(), sample);
        Ok(result)
    }

    fn load(
        &self,
        worker: &Worker,
        id: u64,
        session: &str,
        sample: &Sample,
        timeout: Duration,
    ) -> Reply {
        let params = json!({"session": session, "path": sample.path, "name": sample.name, "limits": sample.limits});
        let result = self.send(worker, id, "analyze", &params, timeout)?;
        worker.sessions.lock().unwrap().push(session.to_owned());
        Ok(result)
    }

    /// Analyses an archive without keeping it open.
    pub fn inspect(&self, id: u64, sample: &Sample, timeout: Duration) -> Reply {
        let params = json!({"session": "inspect", "path": sample.path, "name": sample.name, "limits": sample.limits});
        self.send(&*self.worker()?, id, "inspect", &params, timeout)
    }

    /// Runs long work that reports results as it goes. When the worker stops halfway, a new one
    /// continues with one class at a time. `params` is asked again, so that it can leave out what is done.
    pub fn persist(
        &self,
        id: u64,
        method: &str,
        timeout: Duration,
        params: impl Fn() -> Result<Value>,
    ) -> Reply {
        let first = self.query(id, method, &params()?, timeout);
        if !first.as_ref().is_err_and(|e| e.code == "worker") {
            return first;
        }
        let message = "The analysis worker stopped. Continuing with one class at a time.";
        (self.on_event)("log", id, json!({"level": "warning", "message": message}));
        let mut again = params()?;
        again["careful"] = true.into();
        self.query(id, method, &again, timeout)
    }

    /// Runs a query, first reloading sessions a replaced worker no longer has.
    pub fn query(&self, id: u64, method: &str, params: &Value, timeout: Duration) -> Reply {
        let worker = self.worker()?;
        for key in ["session", "reference"] {
            let Some(session) = params[key].as_str() else {
                continue;
            };
            if worker.sessions.lock().unwrap().iter().any(|s| s == session) {
                continue;
            }
            let sample = self.samples.lock().unwrap().get(session).cloned();
            let sample = sample
                .ok_or_else(|| Error::new("closed", "This investigation is no longer open"))?;
            self.load(
                &worker,
                self.reserve_id(),
                session,
                &sample,
                Duration::from_secs(600),
            )?;
        }
        let result = self.send(&worker, id, method, params, timeout)?;
        if result["stuck"].as_u64().unwrap_or(0) >= 3 {
            // Hung decompiler threads cannot be stopped from inside the JVM.
            worker.process.kill();
        }
        Ok(result)
    }

    pub fn close(&self, session: &str) {
        self.samples.lock().unwrap().remove(session);
        let worker = self.worker.lock().unwrap().clone();
        if let Some(w) = worker.filter(|w| w.alive()) {
            w.sessions.lock().unwrap().retain(|s| s != session);
            let _ = self.send(
                &w,
                self.reserve_id(),
                "close",
                &json!({"session": session}),
                Duration::from_secs(10),
            );
        }
    }

    pub fn is_open(&self, session: &str) -> bool {
        self.samples.lock().unwrap().contains_key(session)
    }

    pub fn sample_path(&self, session: &str) -> Option<PathBuf> {
        self.samples
            .lock()
            .unwrap()
            .get(session)
            .map(|s| s.path.clone())
    }

    /// Asks politely, then replaces the worker if the request is still running after a grace period.
    pub fn cancel(self: &Arc<Self>, target: u64) {
        let Some(worker) = self.worker.lock().unwrap().clone().filter(|w| w.alive()) else {
            return;
        };
        let _ = self.send(
            &worker,
            self.reserve_id(),
            "cancel",
            &json!({"target": target}),
            Duration::from_secs(5),
        );
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(8));
            let running = worker
                .pending
                .lock()
                .unwrap()
                .as_ref()
                .is_some_and(|p| p.contains_key(&target));
            if running {
                worker.process.kill();
            }
        });
    }

    /// Asks the worker to reach a local listener and a file it must not see, and reports the outcome.
    pub fn isolation(&self) -> Reply {
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        // Each check needs its own file: a missing file would look the same as a blocked one.
        let probe = self
            .config
            .samples
            .with_file_name(format!("isolation-probe-{}.txt", uuid::Uuid::new_v4()));
        std::fs::write(
            &probe,
            "The analysis worker must not be able to read this file.",
        )?;
        let params = json!({"port": listener.local_addr()?.port(), "path": probe});
        let result = self.query(
            self.reserve_id(),
            "selftest",
            &params,
            Duration::from_secs(10),
        );
        let readable_here = std::fs::read(&probe).is_ok();
        let _ = std::fs::remove_file(&probe);
        if !readable_here {
            return Err(Error::new("worker", "The isolation check could not run."));
        }
        result
    }

    #[cfg(test)]
    fn crash(&self) {
        self.worker.lock().unwrap().as_ref().unwrap().process.kill();
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(w) = self.worker.lock().unwrap().take() {
            w.process.kill();
        }
    }
}

/// Drains a stream and keeps the end of it, so that a worker can never block on its own errors.
fn last_text(mut stream: File) -> String {
    let mut kept = Vec::new();
    let mut buffer = [0u8; 4096];
    while let Ok(n @ 1..) = stream.read(&mut buffer) {
        kept.extend_from_slice(&buffer[..n]);
        let extra = kept.len().saturating_sub(2000);
        kept.drain(..extra);
    }
    String::from_utf8_lossy(&kept).trim().to_owned()
}

/// Java does not accept the extended `\\?\` form that Windows uses for some program folders.
fn plain(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|p| p.strip_prefix(r"\\?\")) {
        Some(p) if p.as_bytes().get(1) == Some(&b':') => PathBuf::from(p),
        _ => path,
    }
}

/// Finds a bundled resource folder next to the executable, or in the source tree during development.
pub fn bundled(resource_dir: &Path, name: &str) -> PathBuf {
    // Development only: AppContainers cannot see source trees below a virtualised AppData folder.
    #[cfg(debug_assertions)]
    if let Some(folder) = std::env::var_os("UNRAT_RESOURCES") {
        return Path::new(&folder).join(name);
    }
    let installed = plain(resource_dir.join("resources").join(name));
    #[cfg(debug_assertions)]
    if !installed.exists() {
        return Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("resources")
            .join(name);
    }
    installed
}

#[cfg(test)]
pub fn fixtures() -> PathBuf {
    std::env::var_os("UNRAT_FIXTURES").map_or_else(
        || {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("fixtures")
        },
        PathBuf::from,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LONG: Duration = Duration::from_secs(60);

    #[test]
    fn simplifies_only_drive_paths() {
        let p = |s: &str| plain(PathBuf::from(s));
        assert_eq!(p(r"\\?\C:\a b\x"), PathBuf::from(r"C:\a b\x"));
        assert_eq!(p(r"\\?\UNC\s\x"), PathBuf::from(r"\\?\UNC\s\x"));
        assert_eq!(p(r"D:\x"), PathBuf::from(r"D:\x"));
    }

    fn engine(dir: &Path) -> Arc<Engine> {
        let config = Config {
            runtime: bundled(dir, "runtime"),
            engine: bundled(dir, "engine"),
            samples: dir.join("samples"),
        };
        std::fs::create_dir_all(&config.samples).unwrap();
        Arc::new(Engine::new(
            config,
            Arc::new(|e, _, v| {
                if e == "log" {
                    eprintln!("{v}")
                }
            }),
        ))
    }

    fn sample(path: PathBuf) -> Sample {
        Sample {
            path,
            name: "mod.jar".into(),
            limits: Value::Null,
        }
    }

    fn fixture() -> PathBuf {
        crate::sidecar::fixtures().join("synthetic-suspicious-mod.jar")
    }

    #[test]
    fn analyses_inside_the_sandbox_and_recovers_from_a_crash() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine(dir.path());
        let copy = dir.path().join("samples").join("a.sample");
        std::fs::copy(fixture(), &copy).unwrap();
        let summary = e.open(e.reserve_id(), "s", sample(copy), LONG).unwrap();
        assert_eq!(summary["priority"], "urgent");
        let ask = |class: &str| {
            e.query(
                e.reserve_id(),
                "source",
                &json!({"session": "s", "class": class}),
                LONG,
            )
        };
        assert!(ask("example/fixture/Config.class").unwrap()["text"]
            .as_str()
            .unwrap()
            .contains("class Config"));
        e.crash();
        std::thread::sleep(Duration::from_millis(300));
        assert!(ask("example/fixture/Config.class").unwrap()["text"].is_string());
        e.close("s");
        assert_eq!(
            ask("example/fixture/Config.class").unwrap_err().code,
            "closed"
        );
    }

    #[test]
    fn long_work_goes_on_after_losing_the_worker() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            runtime: bundled(dir.path(), "runtime"),
            engine: bundled(dir.path(), "engine"),
            samples: dir.path().join("samples"),
        };
        std::fs::create_dir_all(&config.samples).unwrap();
        let copy = config.samples.join("a.sample");
        std::fs::copy(fixture(), &copy).unwrap();
        // The worker is lost as soon as it reports the first class.
        let itself: Arc<std::sync::OnceLock<std::sync::Weak<Engine>>> = Arc::default();
        let seen = Arc::new(AtomicU64::new(0));
        let (engine, count) = (itself.clone(), seen.clone());
        let e = Arc::new(Engine::new(
            config,
            Arc::new(move |event, _, _| {
                if event == "source" && count.fetch_add(1, Ordering::SeqCst) == 0 {
                    engine.get().unwrap().upgrade().unwrap().crash();
                }
            }),
        ));
        itself.set(Arc::downgrade(&e)).unwrap();
        e.open(e.reserve_id(), "s", sample(copy), LONG).unwrap();
        let tries = std::cell::Cell::new(0);
        let all = e.persist(e.reserve_id(), "decompileAll", LONG, || {
            tries.set(tries.get() + 1);
            Ok(json!({"session": "s"}))
        });
        let all = all.unwrap();
        assert_eq!(tries.get(), 2);
        assert_eq!(all["done"], all["total"]);
        assert!(seen.load(Ordering::SeqCst) > all["total"].as_u64().unwrap());
    }

    #[test]
    fn sandbox_denies_files_outside_the_granted_folders() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine(dir.path());
        let outside = dir.path().join("outside.jar");
        std::fs::copy(fixture(), &outside).unwrap();
        assert_eq!(
            e.open(e.reserve_id(), "s", sample(outside), LONG)
                .unwrap_err()
                .code,
            "io"
        );
        assert_eq!(
            e.isolation().unwrap(),
            json!({"networkBlocked": true, "filesBlocked": true})
        );
    }
}
