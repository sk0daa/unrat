//! Moves suspicious files out of use and puts trusted ones in place, with rollback.
//!
//! Quarantined files are stored scrambled behind a header, so neither a double click nor `java -jar`
//! can start them. Nothing is deleted before its copy has been read back and verified.

use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use rusqlite::params;
use serde::Serialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::archive::{copy_hashed, hash_file, hex};
use crate::models::{now, Error, Result};
use crate::storage::Store;

const MAGIC: &[u8; 8] = b"UNRATQ01";

#[derive(Debug, Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct Item {
    pub id: String,
    pub sha256: String,
    pub original_path: String,
    pub stored_name: String,
    pub size: i64,
    pub created: String,
    /// "held" or "restored".
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Serialize, Clone)]
pub struct Operation {
    pub id: String,
    pub kind: String,
    pub sha256: String,
    pub created: String,
    pub status: String,
    pub details: Value,
}

pub struct Vault<'a> {
    pub folder: &'a Path,
    pub store: &'a Store,
}

/// Reversible byte scrambling. This is inertness, not secrecy.
struct Scramble<T> {
    inner: T,
    at: u64,
}

fn mask(at: u64) -> u8 {
    0xA7 ^ (at.wrapping_mul(31) >> 3) as u8
}

impl<W: Write> Write for Scramble<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let out: Vec<u8> = buf
            .iter()
            .enumerate()
            .map(|(i, b)| b ^ mask(self.at + i as u64))
            .collect();
        self.inner.write_all(&out)?;
        self.at += buf.len() as u64;
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

impl Vault<'_> {
    fn file(&self, item: &Item) -> PathBuf {
        self.folder.join(&item.stored_name)
    }

    pub fn items(&self) -> Result<Vec<Item>> {
        self.store.with(|db| {
            db.prepare("SELECT * FROM quarantine ORDER BY created DESC, rowid DESC")?
                .query_map([], |r| {
                    Ok(Item {
                        id: r.get(0)?,
                        sha256: r.get(1)?,
                        original_path: r.get(2)?,
                        stored_name: r.get(3)?,
                        size: r.get(4)?,
                        created: r.get(5)?,
                        status: r.get(6)?,
                        reason: r.get(7)?,
                    })
                })?
                .collect()
        })
    }

    fn item(&self, id: &str) -> Result<Item> {
        self.items()?
            .into_iter()
            .find(|i| i.id == id)
            .ok_or_else(|| Error::new("request", "This quarantine record no longer exists"))
    }

    pub fn operations(&self) -> Result<Vec<Operation>> {
        self.store.with(|db| {
            db.prepare("SELECT * FROM operations ORDER BY created DESC, rowid DESC")?
                .query_map([], |r| {
                    let details: String = r.get(5)?;
                    Ok(Operation {
                        id: r.get(0)?,
                        kind: r.get(1)?,
                        sha256: r.get(2)?,
                        created: r.get(3)?,
                        status: r.get(4)?,
                        details: serde_json::from_str(&details).unwrap_or_default(),
                    })
                })?
                .collect()
        })
    }

    fn log(&self, kind: &str, sha256: &str, status: &str, details: Value) -> Result<String> {
        let id = Uuid::new_v4().to_string();
        self.store.with(|db| {
            db.execute(
                "INSERT INTO operations VALUES(?1,?2,?3,?4,?5,?6)",
                params![id, kind, sha256, now(), status, details.to_string()],
            )
        })?;
        Ok(id)
    }

    fn set_status(&self, table: &str, id: &str, status: &str) -> Result<()> {
        debug_assert!(["quarantine", "operations"].contains(&table));
        self.store.with(|db| {
            db.execute(
                &format!("UPDATE {table} SET status=?2 WHERE id=?1"),
                params![id, status],
            )
        })?;
        Ok(())
    }

    /// Quarantines a file. `expected` guards against the file having changed since it was reviewed.
    pub fn hold(&self, path: &Path, expected: Option<&str>, reason: &str) -> Result<Item> {
        let item = self.take(path, expected, reason)?;
        self.log(
            "quarantine",
            &item.sha256,
            "done",
            json!({"path": item.original_path, "quarantine": item.id, "reason": reason}),
        )?;
        Ok(item)
    }

    fn take(&self, path: &Path, expected: Option<&str>, reason: &str) -> Result<Item> {
        if !fs::symlink_metadata(path)?.is_file() {
            return Err(Error::new(
                "request",
                "Only regular files can be quarantined.",
            ));
        }
        let path = std::path::absolute(path)?;
        fs::create_dir_all(self.folder)?;
        let id = Uuid::new_v4().to_string();
        let stored_name = format!("{id}.quarantined");
        let stored = self.folder.join(&stored_name);
        let created = now();
        let written = (|| {
            let mut out = File::create_new(&stored)?;
            let header = json!({"originalPath": path.to_string_lossy(), "created": created, "reason": reason}).to_string();
            out.write_all(MAGIC)?;
            out.write_all(&(header.len() as u32).to_le_bytes())?;
            out.write_all(header.as_bytes())?;
            let mut body = Scramble {
                inner: std::io::BufWriter::new(out),
                at: 0,
            };
            let result = copy_hashed(&path, &mut body)?;
            body.inner
                .into_inner()
                .map_err(|e| Error::from(e.into_error()))?
                .sync_all()?;
            Ok::<_, Error>(result)
        })();
        let abandon = |e: Error| {
            // The original is still in place, so an unfinished copy has no value.
            let _ = fs::remove_file(&stored);
            Err(e)
        };
        let (sha256, size) = match written {
            Ok(v) => v,
            Err(e) => return abandon(e),
        };
        if expected.is_some_and(|x| x != sha256) {
            return abandon(Error::new(
                "changed",
                "The file changed since it was analysed. Analyse it again before moving it.",
            ));
        }
        match self.unpack(&stored, &mut std::io::sink()) {
            Ok(h) if h == sha256 => {}
            Ok(_) => {
                return abandon(Error::new(
                    "verify",
                    "The quarantine copy could not be verified. The original was left in place.",
                ))
            }
            Err(e) => return abandon(e),
        }
        let item = Item {
            id,
            sha256,
            original_path: path.to_string_lossy().into_owned(),
            stored_name,
            size: size as i64,
            created,
            status: "held".into(),
            reason: reason.into(),
        };
        // Record first: if removal fails the row is withdrawn, but a file never vanishes unrecorded.
        self.store.with(|db| {
            db.execute(
                "INSERT INTO quarantine VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                params![
                    item.id,
                    item.sha256,
                    item.original_path,
                    item.stored_name,
                    item.size,
                    item.created,
                    item.status,
                    item.reason
                ],
            )
        })?;
        if let Err(e) = fs::remove_file(&path) {
            self.store
                .with(|db| db.execute("DELETE FROM quarantine WHERE id=?1", [&item.id]))?;
            return abandon(e.into());
        }
        Ok(item)
    }

    fn unpack(&self, stored: &Path, out: &mut dyn Write) -> Result<String> {
        let mut input = BufReader::with_capacity(1 << 20, File::open(stored)?);
        let mut head = [0u8; 12];
        input.read_exact(&mut head)?;
        let length = u32::from_le_bytes(head[8..12].try_into().unwrap()) as u64;
        if &head[..8] != MAGIC || length > 1 << 20 {
            return Err(Error::new("verify", "The quarantine file is damaged"));
        }
        std::io::copy(&mut input.by_ref().take(length), &mut std::io::sink())?;
        let mut digest = Sha256::new();
        let mut buffer = vec![0u8; 1 << 20];
        let mut at = 0u64;
        loop {
            let n = input.read(&mut buffer)?;
            if n == 0 {
                return Ok(hex(&digest.finalize()));
            }
            for (i, b) in buffer[..n].iter_mut().enumerate() {
                *b ^= mask(at + i as u64);
            }
            at += n as u64;
            digest.update(&buffer[..n]);
            out.write_all(&buffer[..n])?;
        }
    }

    /// Puts a held file back where it came from. Never overwrites an existing file.
    pub fn restore(&self, id: &str) -> Result<Item> {
        let item = self.release(id)?;
        self.log(
            "restore",
            &item.sha256,
            "done",
            json!({"path": item.original_path, "quarantine": item.id}),
        )?;
        Ok(item)
    }

    fn release(&self, id: &str) -> Result<Item> {
        let mut item = self.item(id)?;
        if item.status != "held" {
            return Err(Error::new("request", "This file was already restored."));
        }
        let target = PathBuf::from(&item.original_path);
        if target.exists() {
            return Err(Error::new(
                "exists",
                "Another file already uses the original location. Move it first.",
            ));
        }
        let folder = target
            .parent()
            .filter(|p| p.is_dir())
            .ok_or_else(|| Error::new("io", "The original folder no longer exists."))?;
        let partial = folder.join(format!(".unrat-{}.partial", Uuid::new_v4()));
        let result = (|| {
            let mut out = File::create_new(&partial)?;
            let sha = self.unpack(&self.file(&item), &mut out)?;
            out.sync_all()?;
            drop(out);
            if sha != item.sha256 {
                return Err(Error::new(
                    "verify",
                    "The quarantined copy is damaged and was not restored.",
                ));
            }
            // A hard link fails if the target appeared meanwhile, whereas a rename would replace it.
            fs::hard_link(&partial, &target).or_else(|_| {
                if target.exists() {
                    Err(std::io::ErrorKind::AlreadyExists.into())
                } else {
                    fs::rename(&partial, &target)
                }
            })?;
            Ok(())
        })();
        if partial.exists() {
            let _ = fs::remove_file(&partial);
        }
        result?;
        self.set_status("quarantine", id, "restored")?;
        // The original is back and verified, so the scrambled copy is redundant.
        let _ = fs::remove_file(self.file(&item));
        item.status = "restored".into();
        Ok(item)
    }

    /// Replaces `target` with `trusted`, keeping the old file in quarantine.
    pub fn replace(
        &self,
        target: &Path,
        target_sha: &str,
        trusted: &Path,
        trusted_sha: &str,
        basis: &str,
        published: Option<&str>,
    ) -> Result<String> {
        let (actual, _) = hash_file(trusted)?;
        if actual != trusted_sha {
            return Err(Error::new(
                "changed",
                "The trusted file changed since it was selected.",
            ));
        }
        let published = published
            .map(|p| p.trim().to_ascii_lowercase())
            .filter(|p| !p.is_empty());
        if published.as_ref().is_some_and(|p| *p != actual) {
            return Err(Error::new(
                "hash",
                "The trusted file does not match the publisher's SHA-256. Nothing was changed.",
            ));
        }
        if basis.trim().is_empty() {
            return Err(Error::new(
                "request",
                "State why the reference file is trusted.",
            ));
        }
        if target_sha == trusted_sha {
            return Err(Error::new(
                "request",
                "Both files are identical, so there is nothing to replace.",
            ));
        }
        let held = self.take(target, Some(target_sha), "Replaced with a trusted release")?;
        let target = PathBuf::from(&held.original_path);
        let installed = (|| {
            let mut out = File::create_new(&target)?;
            copy_hashed(trusted, &mut out)?;
            out.sync_all()?;
            drop(out);
            let (sha, _) = hash_file(&target)?;
            if sha == trusted_sha {
                Ok(())
            } else {
                Err(Error::new(
                    "verify",
                    "The installed copy did not match the trusted file.",
                ))
            }
        })();
        if let Err(e) = installed {
            let _ = fs::remove_file(&target);
            self.release(&held.id)?;
            return Err(Error::new(
                &e.code,
                format!("{} The original file was put back.", e.message),
            ));
        }
        self.log("replace", target_sha, "done", json!({
            "path": held.original_path, "quarantine": held.id, "replacement": trusted_sha, "source": trusted.to_string_lossy(),
            "basis": basis, "publisherHashVerified": published.is_some(),
        }))
    }

    /// Undoes a replacement: removes the installed copy and restores the original.
    pub fn rollback(&self, operation: &str) -> Result<()> {
        let op = self
            .operations()?
            .into_iter()
            .find(|o| o.id == operation && o.kind == "replace" && o.status == "done")
            .ok_or_else(|| Error::new("request", "This replacement cannot be rolled back."))?;
        let target = PathBuf::from(op.details["path"].as_str().unwrap_or_default());
        let replacement = op.details["replacement"].as_str().unwrap_or_default();
        let aside = target.with_file_name(format!(".unrat-{}.partial", Uuid::new_v4()));
        if target.exists() {
            if hash_file(&target)?.0 != replacement {
                return Err(Error::new(
                    "changed",
                    "The installed file changed after the replacement, so it was left alone.",
                ));
            }
            fs::rename(&target, &aside)?;
        }
        if let Err(e) = self.release(op.details["quarantine"].as_str().unwrap_or_default()) {
            if aside.exists() {
                fs::rename(&aside, &target)?;
            }
            return Err(e);
        }
        if aside.exists() {
            fs::remove_file(&aside)?;
        }
        self.set_status("operations", operation, "rolled back")?;
        self.log(
            "rollback",
            &op.sha256,
            "done",
            json!({"path": op.details["path"], "operation": operation}),
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Setup {
        dir: tempfile::TempDir,
        store: Store,
        vault: PathBuf,
    }

    impl Setup {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            fs::create_dir(dir.path().join("mods")).unwrap();
            fs::write(dir.path().join("mods/bad.jar"), b"PK suspicious").unwrap();
            fs::write(dir.path().join("good.jar"), b"PK trusted").unwrap();
            let vault = dir.path().join("vault");
            Self {
                dir,
                store: Store::memory(),
                vault,
            }
        }
        fn vault(&self) -> Vault<'_> {
            Vault {
                folder: &self.vault,
                store: &self.store,
            }
        }
        fn bad(&self) -> PathBuf {
            self.dir.path().join("mods/bad.jar")
        }
        fn good(&self) -> PathBuf {
            self.dir.path().join("good.jar")
        }
        fn sha(p: &Path) -> String {
            hash_file(p).unwrap().0
        }
        fn mods(&self) -> usize {
            fs::read_dir(self.dir.path().join("mods")).unwrap().count()
        }
    }

    #[test]
    fn quarantines_and_restores_exact_bytes() {
        let s = Setup::new();
        let sha = Setup::sha(&s.bad());
        let item = s.vault().hold(&s.bad(), Some(&sha), "test").unwrap();
        assert!(!s.bad().exists());
        let raw = fs::read(s.vault.join(&item.stored_name)).unwrap();
        assert!(
            !raw.windows(13).any(|w| w == b"PK suspicious"),
            "content must not be stored in a runnable form"
        );
        s.vault().restore(&item.id).unwrap();
        assert_eq!(fs::read(s.bad()).unwrap(), b"PK suspicious");
        assert_eq!(s.mods(), 1);
        assert!(s.vault().restore(&item.id).is_err());
        let kinds: Vec<_> = s
            .vault()
            .operations()
            .unwrap()
            .into_iter()
            .map(|o| o.kind)
            .collect();
        assert_eq!(kinds, ["restore", "quarantine"]);
    }

    #[test]
    fn refuses_changed_files_and_never_overwrites() {
        let s = Setup::new();
        assert_eq!(
            s.vault().hold(&s.bad(), Some("00"), "x").unwrap_err().code,
            "changed"
        );
        assert!(s.bad().exists() && s.vault().items().unwrap().is_empty());
        let item = s.vault().hold(&s.bad(), None, "x").unwrap();
        fs::write(s.bad(), b"new").unwrap();
        assert_eq!(s.vault().restore(&item.id).unwrap_err().code, "exists");
        assert_eq!(fs::read(s.bad()).unwrap(), b"new");
    }

    #[test]
    fn detects_damaged_quarantine_files() {
        let s = Setup::new();
        let item = s.vault().hold(&s.bad(), None, "x").unwrap();
        let p = s.vault.join(&item.stored_name);
        let mut raw = fs::read(&p).unwrap();
        *raw.last_mut().unwrap() ^= 1;
        fs::write(&p, raw).unwrap();
        assert_eq!(s.vault().restore(&item.id).unwrap_err().code, "verify");
        assert_eq!(s.mods(), 0);
    }

    #[test]
    fn locked_files_stay_in_place() {
        use std::os::windows::fs::OpenOptionsExt;
        let s = Setup::new();
        // Share reading but not deletion, as a running JVM does.
        let _open = fs::OpenOptions::new()
            .read(true)
            .share_mode(1)
            .open(s.bad())
            .unwrap();
        let e = s.vault().hold(&s.bad(), None, "x").unwrap_err();
        assert!(e.message.contains("in use"), "{e}");
        assert!(s.bad().exists() && s.vault().items().unwrap().is_empty());
        assert_eq!(fs::read_dir(&s.vault).unwrap().count(), 0);
    }

    #[test]
    fn replaces_and_rolls_back() {
        let s = Setup::new();
        let (bad, good) = (Setup::sha(&s.bad()), Setup::sha(&s.good()));
        let v = s.vault();
        assert_eq!(
            v.replace(&s.bad(), &bad, &s.good(), &good, "site", Some("ff"))
                .unwrap_err()
                .code,
            "hash"
        );
        assert_eq!(
            v.replace(&s.bad(), &bad, &s.good(), &good, " ", None)
                .unwrap_err()
                .code,
            "request"
        );
        assert_eq!(Setup::sha(&s.bad()), bad);
        let op = v
            .replace(
                &s.bad(),
                &bad,
                &s.good(),
                &good,
                "Publisher download",
                Some(&good.to_uppercase()),
            )
            .unwrap();
        assert_eq!(Setup::sha(&s.bad()), good);
        assert_eq!(
            v.operations().unwrap()[0].details["publisherHashVerified"],
            true
        );
        v.rollback(&op).unwrap();
        assert_eq!(Setup::sha(&s.bad()), bad);
        assert_eq!(s.mods(), 1);
        assert!(v.rollback(&op).is_err());
    }

    #[test]
    fn rollback_leaves_user_changes_alone() {
        let s = Setup::new();
        let (bad, good) = (Setup::sha(&s.bad()), Setup::sha(&s.good()));
        let op = s
            .vault()
            .replace(&s.bad(), &bad, &s.good(), &good, "site", None)
            .unwrap();
        fs::write(s.bad(), b"updated by user").unwrap();
        assert_eq!(s.vault().rollback(&op).unwrap_err().code, "changed");
        assert_eq!(fs::read(s.bad()).unwrap(), b"updated by user");
    }
}
