//! SQLite persistence: history, reviews, notes, bookmarks, recovered source and settings.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::models::{now, Error, Result};

pub struct Store(Mutex<Connection>);

#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Investigation {
    pub sha256: String,
    pub file_name: String,
    pub path: String,
    pub size: i64,
    pub first_opened: String,
    pub last_opened: String,
    pub priority: String,
    pub complete: bool,
    /// Mod name, loader, version and severity totals as shown in the history list.
    pub overview: Value,
    pub reviewed: i64,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Review {
    pub finding: String,
    pub state: String,
    pub note: String,
    pub updated: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Bookmark {
    pub id: i64,
    pub target: String,
    pub member: Option<String>,
    pub label: String,
    pub created: String,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct Note {
    /// "" for the investigation itself, otherwise a class or resource id.
    pub target: String,
    pub body: String,
    pub updated: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SourceMatch {
    pub class_id: String,
    pub line: usize,
    pub column: usize,
    pub text: String,
}

pub const REVIEW_STATES: [&str; 5] = [
    "unreviewed",
    "investigating",
    "explained",
    "confirmed",
    "false_positive",
];

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS investigations(
  sha256 TEXT PRIMARY KEY, file_name TEXT NOT NULL, path TEXT NOT NULL, size INTEGER NOT NULL,
  first_opened TEXT NOT NULL, last_opened TEXT NOT NULL, priority TEXT NOT NULL, complete INTEGER NOT NULL, overview TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS reviews(
  sha256 TEXT NOT NULL, finding TEXT NOT NULL, state TEXT NOT NULL, note TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY(sha256, finding));
CREATE TABLE IF NOT EXISTS bookmarks(
  id INTEGER PRIMARY KEY, sha256 TEXT NOT NULL, target TEXT NOT NULL, member TEXT, label TEXT NOT NULL, created TEXT NOT NULL,
  UNIQUE(sha256, target, member));
CREATE TABLE IF NOT EXISTS notes(
  sha256 TEXT NOT NULL, target TEXT NOT NULL, body TEXT NOT NULL, updated TEXT NOT NULL, PRIMARY KEY(sha256, target));
CREATE TABLE IF NOT EXISTS sources(
  sha256 TEXT NOT NULL, engine TEXT NOT NULL, class_id TEXT NOT NULL, text TEXT, payload TEXT NOT NULL, used INTEGER NOT NULL,
  PRIMARY KEY(sha256, engine, class_id));
CREATE TABLE IF NOT EXISTS quarantine(
  id TEXT PRIMARY KEY, sha256 TEXT NOT NULL, original_path TEXT NOT NULL, stored_name TEXT NOT NULL, size INTEGER NOT NULL,
  created TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS operations(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, sha256 TEXT NOT NULL, created TEXT NOT NULL, status TEXT NOT NULL, details TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS sources_used ON sources(used);
";

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let db = Connection::open(path)?;
        db.pragma_update(None, "journal_mode", "WAL")?;
        db.pragma_update(None, "synchronous", "NORMAL")?;
        Self::prepare(db)
    }

    #[cfg(test)]
    pub fn memory() -> Self {
        Self::prepare(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn prepare(db: Connection) -> Result<Self> {
        db.execute_batch(SCHEMA)?;
        db.pragma_update(None, "user_version", 1)?;
        Ok(Self(Mutex::new(db)))
    }

    pub(crate) fn with<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> rusqlite::Result<T>,
    ) -> Result<T> {
        Ok(f(&mut self.0.lock().unwrap())?)
    }

    pub fn record(&self, i: &Investigation) -> Result<()> {
        self.with(|db| {
            db.execute(
                "INSERT INTO investigations VALUES(?1,?2,?3,?4,?5,?5,?6,?7,?8) ON CONFLICT(sha256) DO UPDATE SET
                 file_name=?2, path=?3, last_opened=?5, priority=?6, complete=?7, overview=?8",
                params![i.sha256, i.file_name, i.path, i.size, i.last_opened, i.priority, i.complete, i.overview.to_string()],
            )
        })?;
        Ok(())
    }

    pub fn history(&self) -> Result<Vec<Investigation>> {
        self.with(|db| {
            db.prepare(
                "SELECT i.*, (SELECT COUNT(*) FROM reviews r WHERE r.sha256=i.sha256 AND r.state NOT IN ('unreviewed','investigating'))
                 FROM investigations i ORDER BY last_opened DESC LIMIT 500",
            )?
            .query_map([], |r| {
                Ok(Investigation {
                    sha256: r.get(0)?,
                    file_name: r.get(1)?,
                    path: r.get(2)?,
                    size: r.get(3)?,
                    first_opened: r.get(4)?,
                    last_opened: r.get(5)?,
                    priority: r.get(6)?,
                    complete: r.get(7)?,
                    overview: serde_json::from_str(&r.get::<_, String>(8)?).unwrap_or_default(),
                    reviewed: r.get(9)?,
                })
            })?
            .collect()
        })
    }

    /// Removes history with its reviews, notes, bookmarks and cached source. Quarantine is untouched.
    pub fn forget(&self, sha256: Option<&str>) -> Result<()> {
        self.with(|db| {
            let tx = db.transaction()?;
            for table in ["investigations", "reviews", "bookmarks", "notes", "sources"] {
                tx.execute(
                    &format!("DELETE FROM {table} WHERE ?1 IS NULL OR sha256=?1"),
                    [sha256],
                )?;
            }
            tx.commit()
        })
    }

    pub fn reviews(&self, sha256: &str) -> Result<Vec<Review>> {
        self.with(|db| {
            db.prepare("SELECT finding, state, note, updated FROM reviews WHERE sha256=?1")?
                .query_map([sha256], |r| {
                    Ok(Review {
                        finding: r.get(0)?,
                        state: r.get(1)?,
                        note: r.get(2)?,
                        updated: r.get(3)?,
                    })
                })?
                .collect()
        })
    }

    pub fn set_review(&self, sha256: &str, finding: &str, state: &str, note: &str) -> Result<()> {
        if !REVIEW_STATES.contains(&state) {
            return Err(Error::new("request", "Unknown review state"));
        }
        self.with(|db| {
            db.execute(
                "INSERT OR REPLACE INTO reviews VALUES(?1,?2,?3,?4,?5)",
                params![sha256, finding, state, note, now()],
            )
        })?;
        Ok(())
    }

    pub fn bookmarks(&self, sha256: &str) -> Result<Vec<Bookmark>> {
        self.with(|db| {
            db.prepare("SELECT id, target, member, label, created FROM bookmarks WHERE sha256=?1 ORDER BY id")?
                .query_map([sha256], |r| {
                    Ok(Bookmark { id: r.get(0)?, target: r.get(1)?, member: r.get(2)?, label: r.get(3)?, created: r.get(4)? })
                })?
                .collect()
        })
    }

    /// Adds the bookmark, or removes it when it already exists.
    pub fn toggle_bookmark(
        &self,
        sha256: &str,
        target: &str,
        member: Option<&str>,
        label: &str,
    ) -> Result<()> {
        self.with(|db| {
            let removed = db.execute("DELETE FROM bookmarks WHERE sha256=?1 AND target=?2 AND member IS ?3", params![sha256, target, member])?;
            if removed == 0 {
                db.execute("INSERT INTO bookmarks(sha256,target,member,label,created) VALUES(?1,?2,?3,?4,?5)", params![sha256, target, member, label, now()])?;
            }
            Ok(())
        })
    }

    pub fn notes(&self, sha256: &str) -> Result<Vec<Note>> {
        self.with(|db| {
            db.prepare("SELECT target, body, updated FROM notes WHERE sha256=?1 ORDER BY target")?
                .query_map([sha256], |r| {
                    Ok(Note {
                        target: r.get(0)?,
                        body: r.get(1)?,
                        updated: r.get(2)?,
                    })
                })?
                .collect()
        })
    }

    pub fn set_note(&self, sha256: &str, target: &str, body: &str) -> Result<()> {
        self.with(|db| {
            if body.trim().is_empty() {
                db.execute(
                    "DELETE FROM notes WHERE sha256=?1 AND target=?2",
                    params![sha256, target],
                )
            } else {
                db.execute(
                    "INSERT OR REPLACE INTO notes VALUES(?1,?2,?3,?4)",
                    params![sha256, target, body, now()],
                )
            }
        })?;
        Ok(())
    }

    pub fn source(&self, sha256: &str, engine: &str, class_id: &str) -> Result<Option<Value>> {
        let found: Option<String> = self.with(|db| {
            db.execute(
                "UPDATE sources SET used=unixepoch() WHERE sha256=?1 AND engine=?2 AND class_id=?3",
                params![sha256, engine, class_id],
            )?;
            db.query_row(
                "SELECT payload FROM sources WHERE sha256=?1 AND engine=?2 AND class_id=?3",
                params![sha256, engine, class_id],
                |r| r.get(0),
            )
            .optional()
        })?;
        Ok(found.map(|s| serde_json::from_str(&s)).transpose()?)
    }

    pub fn put_source(
        &self,
        sha256: &str,
        engine: &str,
        class_id: &str,
        payload: &Value,
    ) -> Result<()> {
        // Failures are not cached, so a later attempt with other limits can succeed.
        let Some(text) = payload["text"].as_str() else {
            return Ok(());
        };
        self.with(|db| {
            db.execute(
                "INSERT OR REPLACE INTO sources VALUES(?1,?2,?3,?4,?5,unixepoch())",
                params![sha256, engine, class_id, text, payload.to_string()],
            )
        })?;
        Ok(())
    }

    /// Class ids with cached source.
    pub fn cached_sources(&self, sha256: &str, engine: &str) -> Result<Vec<String>> {
        self.with(|db| {
            db.prepare("SELECT class_id FROM sources WHERE sha256=?1 AND engine=?2")?
                .query_map([sha256, engine], |r| r.get(0))?
                .collect()
        })
    }

    pub fn search_sources(
        &self,
        sha256: &str,
        engine: &str,
        query: &str,
        match_case: bool,
        limit: usize,
    ) -> Result<Vec<SourceMatch>> {
        let fold = |s: &str| {
            if match_case {
                s.to_owned()
            } else {
                s.to_ascii_lowercase()
            }
        };
        let needle = fold(query);
        if needle.is_empty() {
            return Ok(Vec::new());
        }
        self.with(|db| {
            let mut out = Vec::new();
            let mut statement = db.prepare("SELECT class_id, text FROM sources WHERE sha256=?1 AND engine=?2 AND class_id NOT LIKE '%$%' ORDER BY class_id")?;
            let mut rows = statement.query([sha256, engine])?;
            while let Some(row) = rows.next()? {
                let id: String = row.get(0)?;
                let text: String = row.get(1)?;
                for (n, line) in text.lines().enumerate() {
                    let Some(at) = fold(line).find(&needle) else { continue };
                    let column = line[..at].encode_utf16().count() + 1;
                    out.push(SourceMatch { class_id: id.clone(), line: n + 1, column, text: line.trim().chars().take(240).collect() });
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
            }
            Ok(out)
        })
    }

    /// Drops the least recently used cached source until the rest fits into `quota` bytes.
    pub fn trim_sources(&self, quota: u64) -> Result<()> {
        self.with(|db| {
            db.execute(
                "DELETE FROM sources WHERE rowid IN (SELECT rowid FROM (
                   SELECT rowid, SUM(LENGTH(payload) + LENGTH(text)) OVER (ORDER BY used DESC, rowid DESC) AS total FROM sources) WHERE total > ?1)",
                [quota as i64],
            )
        })?;
        Ok(())
    }

    pub fn source_bytes(&self) -> Result<i64> {
        self.with(|db| {
            db.query_row(
                "SELECT COALESCE(SUM(LENGTH(payload) + LENGTH(text)), 0) FROM sources",
                [],
                |r| r.get(0),
            )
        })
    }

    pub fn clear_sources(&self) -> Result<()> {
        self.with(|db| db.execute_batch("DELETE FROM sources; VACUUM;"))
    }

    pub fn setting(&self, key: &str) -> Result<Option<Value>> {
        let text: Option<String> = self.with(|db| {
            db.query_row("SELECT value FROM settings WHERE key=?1", [key], |r| {
                r.get(0)
            })
            .optional()
        })?;
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
    }

    pub fn set_setting(&self, key: &str, value: &Value) -> Result<()> {
        self.with(|db| {
            db.execute(
                "INSERT OR REPLACE INTO settings VALUES(?1,?2)",
                params![key, value.to_string()],
            )
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn keeps_first_opened_and_counts_reviews() {
        let s = Store::memory();
        let mut i = Investigation {
            sha256: "a".into(),
            file_name: "x.jar".into(),
            path: "p".into(),
            size: 1,
            first_opened: String::new(),
            last_opened: "2026-01-01".into(),
            priority: "low".into(),
            complete: true,
            overview: json!({}),
            reviewed: 0,
        };
        s.record(&i).unwrap();
        i.last_opened = "2026-02-01".into();
        s.record(&i).unwrap();
        s.set_review("a", "F-1", "explained", "fine").unwrap();
        s.set_review("a", "F-2", "investigating", "").unwrap();
        assert!(s.set_review("a", "F-3", "safe", "").is_err());
        let h = s.history().unwrap();
        assert_eq!(
            (
                h[0].first_opened.as_str(),
                h[0].last_opened.as_str(),
                h[0].reviewed
            ),
            ("2026-01-01", "2026-02-01", 1)
        );
        s.forget(Some("a")).unwrap();
        assert!(s.history().unwrap().is_empty() && s.reviews("a").unwrap().is_empty());
    }

    #[test]
    fn searches_and_trims_sources() {
        let s = Store::memory();
        for n in 0..4 {
            s.put_source(
                "a",
                "1",
                &format!("C{n}.class"),
                &json!({"text": format!("class C{n} {{\n  int Value{n};\n}}")}),
            )
            .unwrap();
        }
        let m = s.search_sources("a", "1", "value2", false, 10).unwrap();
        assert_eq!(
            (m[0].class_id.as_str(), m[0].line, m[0].column),
            ("C2.class", 2, 7)
        );
        assert!(s
            .search_sources("a", "1", "value2", true, 10)
            .unwrap()
            .is_empty());
        assert!(
            s.source("a", "2", "C1.class").unwrap().is_none(),
            "another engine version must not reuse the cache"
        );
        let one = s.source_bytes().unwrap() as u64 / 4;
        s.trim_sources(one * 2).unwrap();
        assert_eq!(s.cached_sources("a", "1").unwrap().len(), 2);
    }

    #[test]
    fn toggles_bookmarks_and_notes() {
        let s = Store::memory();
        s.toggle_bookmark("a", "C", None, "C").unwrap();
        assert_eq!(s.bookmarks("a").unwrap().len(), 1);
        s.toggle_bookmark("a", "C", None, "C").unwrap();
        assert!(s.bookmarks("a").unwrap().is_empty());
        s.set_note("a", "", "hello").unwrap();
        s.set_note("a", "", "  ").unwrap();
        assert!(s.notes("a").unwrap().is_empty());
    }
}
