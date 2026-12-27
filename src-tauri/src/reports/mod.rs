//! Builds shareable reports. Every untrusted string is escaped and private data is removed first.

mod html;

use std::sync::LazyLock;

use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::models::now;
use crate::quarantine::Operation;
use crate::storage::{Note, Review};

#[derive(Debug, Deserialize, Clone)]
#[serde(rename_all = "camelCase", default)]
pub struct Options {
    /// Keep file locations. User names inside them are removed either way.
    pub include_paths: bool,
    pub include_notes: bool,
    pub include_informational: bool,
    pub include_comparison: bool,
    pub include_recovery: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            include_paths: false,
            include_notes: true,
            include_informational: true,
            include_comparison: true,
            include_recovery: true,
        }
    }
}

pub struct Input<'a> {
    pub summary: &'a Value,
    pub reviews: &'a [Review],
    pub notes: &'a [Note],
    pub operations: &'a [Operation],
    pub comparison: Option<&'a Value>,
    /// Result of matching the archive against a source project.
    pub project: Option<&'a Value>,
}

const LIMITATIONS: [&str; 6] = [
    "This is static analysis. The file was never run, so behaviour that only appears at runtime is not covered.",
    "Findings describe what the code refers to. They do not prove that the code ran or what it was meant to do.",
    "Code that is encrypted or downloaded later cannot be inspected, and code compiled to machine code only in part.",
    "Recovered source is a reconstruction. Names, comments and structure can differ from the original.",
    "Names, versions and other details are written by the file's author and are not proof of origin.",
    "A report without elevated findings does not mean that a file is safe.",
];

static SCRUB: LazyLock<Vec<(Regex, &str)>> = LazyLock::new(|| {
    [
        (
            r"(?i)([\\/]+(?:users|home|documents and settings)[\\/]+)[^\\/\s:\x22'<>|]+",
            "${1}[user]",
        ),
        (
            r"(?i)(discord(?:app)?\.com/api/(?:v\d+/)?webhooks/)[^\s\x22']+",
            "${1}[redacted]",
        ),
        (
            r"(?i)(api\.telegram\.org/bot)[^\s\x22'/]+",
            "${1}[redacted]",
        ),
        (r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]*", "[redacted token]"),
        (
            r"\b[MNO][\w-]{23,27}\.[\w-]{6}\.[\w-]{27,}",
            "[redacted token]",
        ),
        (
            r"(?i)((?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*)\S{4,}",
            "${1}[redacted]",
        ),
        (
            r"(?i)\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}\b",
            "[email]",
        ),
    ]
    .into_iter()
    .map(|(p, r)| (Regex::new(p).expect("valid pattern"), r))
    .collect()
});

/// Removes user names, secrets and addresses from free text.
pub fn scrub(text: &str) -> String {
    let mut out = text.to_owned();
    for (pattern, replacement) in SCRUB.iter() {
        out = pattern.replace_all(&out, *replacement).into_owned();
    }
    // The account name can also appear outside a path.
    if let Some(user) = std::env::var("USERNAME").ok().filter(|u| u.len() >= 4) {
        if let Ok(p) = Regex::new(&format!(r"(?i)\b{}\b", regex::escape(&user))) {
            out = p.replace_all(&out, "[user]").into_owned();
        }
    }
    out
}

fn scrub_value(v: &mut Value) {
    match v {
        Value::String(s) => *s = scrub(s),
        Value::Array(a) => a.iter_mut().for_each(scrub_value),
        Value::Object(o) => o.values_mut().for_each(scrub_value),
        _ => {}
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// The format-independent report. JSON exports are exactly this document.
pub fn build(input: &Input, options: &Options) -> Value {
    let s = input.summary;
    let findings: Vec<Value> = s["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| options.include_informational || f["severity"] != "INFO")
        .map(|f| {
            let mut f = f.clone();
            let review = input.reviews.iter().find(|r| f["id"] == r.finding.as_str());
            f["review"] = json!({
                "state": review.map_or("unreviewed", |r| r.state.as_str()),
                "note": review.filter(|r| options.include_notes && !r.note.is_empty()).map(|r| &r.note),
            });
            f
        })
        .collect();
    let recovery: Vec<Value> = input
        .operations
        .iter()
        .filter(|_| options.include_recovery)
        .map(|o| {
            let path = o.details["path"].as_str().unwrap_or_default();
            json!({
                "kind": o.kind, "status": o.status, "date": o.created,
                "file": if options.include_paths { path } else { file_name(path) },
                "replacementSha256": o.details["replacement"], "trustBasis": o.details["basis"],
                "publisherHashVerified": o.details["publisherHashVerified"],
            })
        })
        .collect();
    let comparison = input.comparison.filter(|_| options.include_comparison).map(|c| {
        let changed: Vec<&Value> = c["classes"].as_array().into_iter().flatten().take(500).collect();
        json!({
            "referenceSha256": c["referenceSha"], "identicalFiles": c["identicalFiles"], "classCounts": c["classCounts"],
            "resourceCounts": c["resourceCounts"], "changedClasses": changed, "metadata": c["metadata"], "notes": c["notes"],
            "trustBasis": c["trustBasis"],
        })
    });
    let project = input.project.filter(|_| options.include_comparison).map(|p| {
        let missing: Vec<&Value> = p["missing"].as_array().into_iter().flatten().take(500).map(|m| &m["name"]).collect();
        json!({
            "folder": if options.include_paths { p["folder"].clone() } else { Value::Null },
            "sourceFiles": p["files"], "truncated": p["truncated"], "matched": p["matched"].as_array().map_or(0, Vec::len),
            "missingCount": p["missing"].as_array().map_or(0, Vec::len), "missing": missing,
        })
    });
    let mut report = json!({
        "format": "unrat-report/1",
        "generated": now(),
        "application": {"name": "UNRAT", "version": env!("CARGO_PKG_VERSION"), "engine": s["engine"]},
        "file": {"name": s["fileName"], "sha256": s["sha256"], "size": s["size"]},
        "reviewPriority": s["priority"],
        "coverage": {"complete": s["complete"], "cancelled": s["cancelled"], "counts": s["counts"], "failures": s["failures"]},
        "severities": s["severities"],
        "metadata": s["metadata"],
        "observed": s["observed"],
        "nestedArchives": s["nested"],
        "apps": s["apps"],
        "game": s["game"],
        "programs": s["programs"],
        "findings": findings,
        "comparison": comparison,
        "sourceProject": project,
        "recovery": recovery,
        "notes": input.notes.iter().filter(|_| options.include_notes).collect::<Vec<_>>(),
        "limitations": LIMITATIONS,
    });
    scrub_value(&mut report);
    report
}

pub use html::render as html;

#[cfg(test)]
mod tests {
    use super::*;

    fn summary() -> Value {
        json!({
            "fileName": "<img src=x onerror=alert(1)>.jar", "sha256": "abc", "size": 2048, "engine": "0.1.0", "priority": "high",
            "complete": false, "cancelled": false, "severities": {"HIGH": 1, "INFO": 1}, "failures": [{"id": "a.class", "reason": "bad"}],
            "counts": {"classes": 3, "parsed": 2, "failed": 1, "partial": 0, "methods": 5, "resources": 1, "nested": 0},
            "metadata": {"loaders": ["fabric"], "mods": [{"name": "<script>x</script>", "id": "m", "version": "1", "authors": []}]},
            "findings": [
                {"id": "A", "title": "T", "severity": "HIGH", "confidence": "HIGH", "category": "C", "className": "a/B", "method": "m",
                 "evidence": [{"text": "\"C:\\Users\\alice\\x\"", "kind": "string", "offset": 4}], "explanation": "e", "legitimate": "l", "action": "a", "context": []},
                {"id": "B", "title": "I", "severity": "INFO", "confidence": "HIGH", "category": "C", "evidence": [], "context": []}]
        })
    }

    #[test]
    fn escapes_and_redacts() {
        let s = summary();
        let reviews = [Review {
            finding: "A".into(),
            state: "confirmed".into(),
            note: "mail bob@example.com".into(),
            updated: String::new(),
        }];
        let notes = [Note {
            target: String::new(),
            body: "</section><script>1</script> token=abcdef".into(),
            updated: String::new(),
        }];
        let ops = [Operation {
            id: "1".into(),
            kind: "quarantine".into(),
            sha256: "abc".into(),
            created: "now".into(),
            status: "done".into(),
            details: json!({"path": "C:\\Users\\alice\\mods\\bad.jar"}),
        }];
        let input = Input {
            summary: &s,
            reviews: &reviews,
            notes: &notes,
            operations: &ops,
            comparison: None,
            project: Some(
                &json!({"folder": "C:\\Users\\alice\\src", "files": 3, "truncated": false, "matched": [1, 2], "missing": [{"name": "a/<b>X</b>"}]}),
            ),
        };
        let report = build(&input, &Options::default());
        let text = report.to_string();
        assert!(
            !text.contains("alice") && !text.contains("bob@") && !text.contains("abcdef"),
            "{text}"
        );
        assert_eq!(report["recovery"][0]["file"], "bad.jar");
        assert_eq!(report["sourceProject"]["matched"], 2);
        let page = html(&report);
        assert!(page.contains("a.&lt;b&gt;X"));
        assert!(
            !page.contains("<script") && !page.contains("<img"),
            "untrusted markup must be escaped"
        );
        assert!(page.contains("&lt;script&gt;x"));
        assert!(page.contains("Confirmed concern"));
        assert!(!page.to_lowercase().contains("100% safe"));
        let brief = build(
            &input,
            &Options {
                include_informational: false,
                include_notes: false,
                ..Options::default()
            },
        );
        assert_eq!(brief["findings"].as_array().unwrap().len(), 1);
        assert!(brief["notes"].as_array().unwrap().is_empty());
    }
}
