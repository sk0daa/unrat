//! Private read-only copies of imported files. Analysis only ever touches these copies.

use std::fs::{self, File};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::models::{Error, Result};

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn hash_file(path: &Path) -> Result<(String, u64)> {
    copy_hashed(path, &mut std::io::sink())
}

/// Streams `path` into `out` and returns the SHA-256 and size of exactly the bytes written.
pub fn copy_hashed(path: &Path, out: &mut dyn Write) -> Result<(String, u64)> {
    let mut input = BufReader::with_capacity(1 << 20, File::open(path)?);
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut size = 0u64;
    loop {
        let n = input.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
        out.write_all(&buffer[..n])?;
        size += n as u64;
    }
    Ok((hex(&digest.finalize()), size))
}

pub struct Imported {
    pub sha256: String,
    pub size: u64,
    pub sample: PathBuf,
    pub name: String,
}

/// Copies a file into the sample folder under its hash. The original is opened for reading only.
pub fn import(path: &Path, samples: &Path, max_size: u64) -> Result<Imported> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(Error::new("request", "Choose a file, not a folder."));
    }
    if meta.len() > max_size {
        return Err(Error::new(
            "limit",
            format!(
                "This file is larger than the {} MB limit set in Settings.",
                max_size >> 20
            ),
        ));
    }
    fs::create_dir_all(samples)?;
    let partial = samples.join(format!("{}.partial", uuid::Uuid::new_v4()));
    let copied = File::create(&partial)
        .map_err(Error::from)
        .and_then(|mut f| copy_hashed(path, &mut f));
    let (sha256, size) = match copied {
        Ok(v) => v,
        Err(e) => {
            let _ = fs::remove_file(&partial);
            return Err(e);
        }
    };
    let sample = samples.join(format!("{sha256}.sample"));
    if sample.exists() {
        fs::remove_file(&partial)?;
    } else {
        fs::rename(&partial, &sample)?;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "archive.jar".into());
    Ok(Imported {
        sha256,
        size,
        sample,
        name,
    })
}

/// Deletes the oldest samples beyond `quota` bytes, skipping those `keep` names.
pub fn trim_samples(samples: &Path, quota: u64, keep: impl Fn(&str) -> bool) -> Result<u64> {
    let mut files: Vec<_> = match fs::read_dir(samples) {
        Ok(entries) => entries
            .flatten()
            .filter_map(|e| Some((e.path(), e.metadata().ok()?)))
            .collect(),
        Err(_) => return Ok(0),
    };
    files.sort_by_key(|(_, m)| std::cmp::Reverse(m.modified().ok()));
    let mut total = 0;
    for (path, meta) in files {
        let sha = path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        if total + meta.len() > quota && !keep(&sha) && fs::remove_file(&path).is_ok() {
            continue;
        }
        total += meta.len();
    }
    Ok(total)
}

/// Turns an entry path from an archive into a relative path that is safe to create on Windows.
pub fn safe_relative(entry: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in entry.split(['/', '\\', '!']) {
        let mut clean: String = part
            .chars()
            .map(|c| {
                if c.is_control()
                    || "<>:\"|?*".contains(c)
                    || ('\u{200b}'..='\u{202e}').contains(&c)
                {
                    '_'
                } else {
                    c
                }
            })
            .take(120)
            .collect();
        clean.truncate(clean.trim_end_matches(['.', ' ']).len());
        if clean.is_empty() {
            continue;
        }
        let stem = clean.split('.').next().unwrap_or("").to_ascii_lowercase();
        let reserved = matches!(stem.as_str(), "con" | "prn" | "aux" | "nul")
            || (stem.len() == 4
                && (stem.starts_with("com") || stem.starts_with("lpt"))
                && stem.as_bytes()[3].is_ascii_digit());
        out.push(if reserved { format!("_{clean}") } else { clean });
    }
    if out.as_os_str().is_empty() {
        "unnamed".into()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_without_changing_the_original() {
        let d = tempfile::tempdir().unwrap();
        let original = d.path().join("mod.jar");
        fs::write(&original, b"abc").unwrap();
        let before = fs::metadata(&original).unwrap().modified().unwrap();
        let i = import(&original, &d.path().join("s"), 100).unwrap();
        assert_eq!(
            i.sha256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(fs::metadata(&original).unwrap().modified().unwrap(), before);
        assert!(import(&original, &d.path().join("s"), 2).is_err());
        assert_eq!(fs::read_dir(d.path().join("s")).unwrap().count(), 1);
        assert_eq!(
            trim_samples(&d.path().join("s"), 0, |s| s == i.sha256).unwrap(),
            3
        );
        assert_eq!(trim_samples(&d.path().join("s"), 0, |_| false).unwrap(), 0);
    }

    #[test]
    fn export_paths_stay_inside_the_target() {
        assert_eq!(safe_relative("../../a/B"), PathBuf::from("a").join("B"));
        assert_eq!(
            safe_relative("C:\\x\\y"),
            PathBuf::from("C_").join("x").join("y")
        );
        assert_eq!(
            safe_relative("p/con.txt"),
            PathBuf::from("p").join("_con.txt")
        );
        assert_eq!(safe_relative("///"), PathBuf::from("unnamed"));
        assert!(safe_relative("/abs/../x").is_relative());
    }
}
