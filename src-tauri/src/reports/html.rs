//! Static HTML rendering. The page has no scripts and a policy that forbids them.

use std::fmt::Write;

use serde_json::Value;

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c if c.is_control() && c != '\n' && c != '\t' => out.push('\u{fffd}'),
            // Text-direction overrides could make a file name read backwards.
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

fn t(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => esc(s),
        Value::Bool(b) => (if *b { "Yes" } else { "No" }).into(),
        Value::Array(a) => a.iter().map(t).collect::<Vec<_>>().join(", "),
        other => esc(&other.to_string()),
    }
}

fn list(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], Vec::as_slice)
}

fn class_name(v: &Value) -> String {
    esc(&v.as_str().unwrap_or_default().replace('/', "."))
}

fn severity(v: &Value) -> &'static str {
    match v.as_str().unwrap_or_default() {
        "CRITICAL" => "Critical",
        "HIGH" => "High",
        "MEDIUM" => "Medium",
        "LOW" => "Low",
        "INFO" => "Informational",
        _ => "Unknown",
    }
}

fn review(v: &Value) -> &'static str {
    match v.as_str().unwrap_or_default() {
        "investigating" => "Investigating",
        "explained" => "Explained",
        "confirmed" => "Confirmed concern",
        "false_positive" => "False positive",
        _ => "Unreviewed",
    }
}

fn row(out: &mut String, label: &str, value: String) {
    if !value.is_empty() {
        let _ = write!(out, "<tr><th>{label}</th><td>{value}</td></tr>");
    }
}

const STYLE: &str = "
:root{color-scheme:light}*{box-sizing:border-box}
body{margin:0;background:#fff;color:#1c1c21;font:14px/1.55 Inter,'Segoe UI',system-ui,sans-serif}
main{max-width:880px;margin:0 auto;padding:48px 32px 64px}
header{border-bottom:2px solid #1c1c21;padding-bottom:20px;margin-bottom:28px}
.brand{font-weight:650;letter-spacing:.14em;font-size:12px;color:#5c5c66}
h1{font-size:24px;line-height:1.25;margin:10px 0 6px;overflow-wrap:anywhere}
h2{font-size:16px;margin:36px 0 10px}h3{font-size:14px;margin:0}
code,.mono{font-family:'JetBrains Mono',Consolas,monospace;font-size:12px;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%}th,td{text-align:left;vertical-align:top;padding:6px 12px 6px 0;border-bottom:1px solid #e4e4e8;overflow-wrap:anywhere}
th{font-weight:550;color:#5c5c66;width:190px}thead th{width:auto}
.priority{display:inline-block;border:1px solid #1c1c21;border-radius:5px;padding:3px 10px;font-weight:600}
.finding{border:1px solid #dcdce2;border-left:4px solid #8a8a94;border-radius:6px;padding:14px 16px;margin:12px 0;break-inside:avoid}
.CRITICAL{border-left-color:#c03a42}.HIGH{border-left-color:#c9702f}.MEDIUM{border-left-color:#b98a2c}.LOW{border-left-color:#5b7fb8}
.meta{color:#5c5c66;font-size:12.5px;margin:2px 0 8px}.finding p{margin:6px 0}.finding ul{margin:6px 0;padding-left:18px}
.warn{background:#fdf6e8;border:1px solid #ecd9ae;border-radius:6px;padding:10px 14px}pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;margin:4px 0}
footer{margin-top:40px;color:#5c5c66;font-size:12px}@media print{main{padding:0;max-width:none}h2{break-after:avoid}}";

fn signature(o: &mut String, s: &Value) {
    if !s.is_object() {
        return;
    }
    let state = match s["state"].as_str().unwrap_or_default() {
        "valid" => "Unchanged since it was signed",
        "broken" => "Does not match the content",
        "missing" => "Not signed",
        _ => "Not checked",
    };
    let key = if s["debug"] == true {
        ", with a public test key"
    } else {
        ""
    };
    row(o, "Signature", format!("{state}{key}"));
    row(o, "Signed by", t(&s["signer"]));
    row(o, "Certificate", t(&s["fingerprint"]));
}

/// Android apps, games and programs, as far as the file holds any.
fn contents(o: &mut String, r: &Value) {
    let game = &r["game"];
    if game.is_object() {
        o.push_str("<h2>Game</h2><table>");
        row(
            o,
            "Engine",
            format!("{} {}", t(&game["engine"]), t(&game["version"]))
                .trim()
                .to_owned(),
        );
        row(o, "VR", t(&game["headset"]));
        row(o, "Game code", t(&game["backend"]));
        row(o, "Mod loaders", t(&game["loaders"]));
        row(o, "Limits", t(&game["notes"]));
        o.push_str("</table>");
    }
    for a in list(&r["apps"]) {
        let _ = write!(o, "<h2>Android app: {}</h2><table>", t(&a["label"]));
        row(o, "Package", t(&a["packageName"]));
        row(o, "Version", t(&a["version"]));
        signature(o, &a["signature"]);
        for (level, title) in [
            ("sensitive", "Sensitive permissions"),
            ("notable", "Notable permissions"),
        ] {
            let asked: Vec<String> = list(&a["permissions"])
                .iter()
                .filter(|p| p["level"] == level)
                .map(|p| format!("{} <code>{}</code>", t(&p["title"]), t(&p["name"])))
                .collect();
            row(o, title, asked.join("<br>"));
        }
        let starts: Vec<String> = list(&a["components"])
            .iter()
            .filter(|c| c["starts"].is_string())
            .map(|c| format!("{}: <code>{}</code>", t(&c["starts"]), t(&c["name"])))
            .collect();
        row(o, "Starts by itself when", starts.join("<br>"));
        o.push_str("</table>");
    }
    let programs = list(&r["programs"]);
    if let [p] = programs {
        o.push_str("<h2>Program</h2><table>");
        row(o, "Type", t(&p["type"]));
        row(o, "Made for", t(&p["architecture"]));
        row(o, "Built with", t(&p["built"]));
        row(o, "Packed with", t(&p["packed"]));
        signature(o, &p["signature"]);
        o.push_str("</table>");
    } else if !programs.is_empty() {
        o.push_str("<h2>Programs and compiled libraries</h2><table><thead><tr><th>File</th><th>Type</th><th>Signed by</th></tr></thead>");
        for p in programs.iter().take(100) {
            let _ = write!(
                o,
                "<tr><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                t(&p["id"]),
                t(&p["type"]),
                t(&p["signature"]["signer"])
            );
        }
        o.push_str("</table>");
        if programs.len() > 100 {
            let _ = write!(
                o,
                "<p>{} more in the JSON report.</p>",
                programs.len() - 100
            );
        }
    }
}

pub fn render(r: &Value) -> String {
    let mut o = String::with_capacity(64 << 10);
    let file = &r["file"];
    let _ = write!(
        o,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
         <meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
         <title>UNRAT report: {name}</title><style>{STYLE}</style></head><body><main>\
         <header><div class=\"brand\">UNRAT / FORENSIC REPORT</div><h1>{name}</h1><code>SHA-256 {sha}</code></header>",
        name = t(&file["name"]),
        sha = t(&file["sha256"]),
    );
    let priority = match r["reviewPriority"].as_str().unwrap_or_default() {
        "urgent" => "Urgent review",
        "high" => "High review priority",
        "moderate" => "Moderate review priority",
        "unchecked" => "Not checked: no compiled code",
        _ => "No elevated findings",
    };
    let _ = write!(o, "<p><span class=\"priority\">{priority}</span></p>");
    if r["coverage"]["complete"] != true {
        o.push_str("<p class=\"warn\">The analysis is incomplete. Parts of the file could not be inspected, so nothing can be said about them.</p>");
    }

    let c = &r["coverage"]["counts"];
    o.push_str("<h2>Summary</h2><table>");
    row(&mut o, "Size", format!("{} bytes", t(&file["size"])));
    row(
        &mut o,
        "Classes",
        format!(
            "{} found, {} read, {} partly read, {} unreadable",
            t(&c["classes"]),
            t(&c["parsed"]),
            t(&c["partial"]),
            t(&c["failed"])
        ),
    );
    row(&mut o, "Methods", t(&c["methods"]));
    row(&mut o, "Resources", t(&c["resources"]));
    row(&mut o, "Nested files", t(&c["nested"]));
    row(&mut o, "Report created", t(&r["generated"]));
    row(
        &mut o,
        "Software",
        format!(
            "UNRAT {}, analysis engine {}",
            t(&r["application"]["version"]),
            t(&r["application"]["engine"])
        ),
    );
    o.push_str("</table>");

    let m = &r["metadata"];
    if !list(&m["mods"]).is_empty() || !list(&m["entrypoints"]).is_empty() {
        o.push_str("<h2>Declared metadata</h2><p>Written by the file's author and not verified.</p><table>");
        row(&mut o, "Kind", t(&m["loaders"]));
        for x in list(&m["mods"]) {
            row(
                &mut o,
                match x["loader"].as_str() {
                    Some("android") => "App",
                    Some("windows") => "Program",
                    _ => "Mod",
                },
                format!(
                    "{} <code>{}</code> {}",
                    t(&x["name"]),
                    t(&x["id"]),
                    t(&x["version"])
                ),
            );
            row(&mut o, "Authors", t(&x["authors"]));
            row(&mut o, "Minecraft", t(&x["minecraft"]));
        }
        let entries: Vec<String> = list(&m["entrypoints"])
            .iter()
            .take(40)
            .map(|e| format!("{}: <code>{}</code>", t(&e["key"]), t(&e["className"])))
            .collect();
        row(&mut o, "Entrypoints", entries.join("<br>"));
        o.push_str("</table>");
    }

    contents(&mut o, r);

    let findings = list(&r["findings"]);
    let _ = write!(o, "<h2>Findings ({})</h2>", findings.len());
    if findings.is_empty() {
        o.push_str("<p>No detection rule matched. This does not mean that the file is safe.</p>");
    }
    for f in findings {
        let _ = write!(
            o,
            "<div class=\"finding {}\"><h3>{}</h3><div class=\"meta\">{} severity, {} confidence, {}. Review: {}. <code>{}</code></div>",
            t(&f["severity"]), t(&f["title"]), severity(&f["severity"]), t(&f["confidence"]).to_lowercase(), t(&f["category"]),
            review(&f["review"]["state"]), t(&f["id"])
        );
        if f["className"].is_string() {
            let _ = write!(
                o,
                "<p><code>{}.{}</code></p>",
                class_name(&f["className"]),
                t(&f["method"])
            );
        }
        let _ = write!(o, "<p>{}</p><p><b>Possible legitimate reason:</b> {}</p><p><b>Recommended action:</b> {}</p>", t(&f["explanation"]), t(&f["legitimate"]), t(&f["action"]));
        let evidence = list(&f["evidence"]);
        if !evidence.is_empty() {
            o.push_str("<ul>");
            for e in evidence.iter().take(12) {
                let place = match (e["method"].as_str(), e["offset"].as_u64()) {
                    (Some(m), Some(at)) => format!(
                        " in {}.{} at offset {at}",
                        class_name(&e["className"]),
                        esc(m)
                    ),
                    (Some(m), None) => format!(" in {}.{}", class_name(&e["className"]), esc(m)),
                    _ => String::new(),
                };
                let _ = write!(o, "<li><code>{}</code>{place}</li>", t(&e["text"]));
            }
            if evidence.len() > 12 {
                let _ = write!(
                    o,
                    "<li>{} more in the JSON report</li>",
                    evidence.len() - 12
                );
            }
            o.push_str("</ul>");
        }
        if let Some(note) = f["review"]["note"].as_str() {
            let _ = write!(o, "<p><b>Reviewer note:</b></p><pre>{}</pre>", esc(note));
        }
        o.push_str("</div>");
    }

    let cmp = &r["comparison"];
    if cmp.is_object() {
        let n = &cmp["classCounts"];
        o.push_str("<h2>Comparison with a reference file</h2><table>");
        row(
            &mut o,
            "Reference SHA-256",
            format!("<code>{}</code>", t(&cmp["referenceSha256"])),
        );
        row(&mut o, "Why it is trusted", t(&cmp["trustBasis"]));
        row(
            &mut o,
            "Classes",
            format!(
                "{} added, {} removed, {} modified, {} rebuilt, {} identical",
                t(&n["added"]),
                t(&n["removed"]),
                t(&n["modified"]),
                t(&n["rebuilt"]),
                t(&n["identical"])
            ),
        );
        row(
            &mut o,
            "Notes",
            list(&cmp["notes"])
                .iter()
                .map(t)
                .collect::<Vec<_>>()
                .join("<br>"),
        );
        o.push_str("</table>");
        let changed: Vec<&Value> = list(&cmp["changedClasses"])
            .iter()
            .filter(|c| c["status"] != "rebuilt")
            .take(200)
            .collect();
        if !changed.is_empty() {
            o.push_str("<table><thead><tr><th>Changed class</th><th>Change</th></tr></thead>");
            for c in changed {
                let _ = write!(
                    o,
                    "<tr><td><code>{}</code></td><td>{}</td></tr>",
                    t(&c["name"]).replace('/', "."),
                    t(&c["status"])
                );
            }
            o.push_str("</table>");
        }
    }
    let project = &r["sourceProject"];
    if project.is_object() {
        o.push_str("<h2>Comparison with a source project</h2><table>");
        row(&mut o, "Source files", t(&project["sourceFiles"]));
        row(&mut o, "Classes with a source file", t(&project["matched"]));
        row(&mut o, "Classes without one", t(&project["missingCount"]));
        o.push_str("</table>");
        let missing = list(&project["missing"]);
        if !missing.is_empty() {
            o.push_str("<p>These classes are in the archive but have no source file in the project. Generated code and classes declared inside another file also appear here.</p><ul>");
            for name in missing.iter().take(200) {
                let _ = write!(
                    o,
                    "<li><code>{}</code></li>",
                    esc(&name.as_str().unwrap_or_default().replace('/', "."))
                );
            }
            o.push_str("</ul>");
        }
    }
    let recovery = list(&r["recovery"]);
    if !recovery.is_empty() {
        o.push_str("<h2>Recovery actions</h2><table><thead><tr><th>Date</th><th>Action</th><th>File</th><th>Status</th></tr></thead>");
        for a in recovery {
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td>{}</td></tr>",
                t(&a["date"]),
                t(&a["kind"]),
                t(&a["file"]),
                t(&a["status"])
            );
        }
        o.push_str("</table><p>Removing a file does not undo an account or system compromise that already happened.</p>");
    }
    let notes = list(&r["notes"]);
    if !notes.is_empty() {
        o.push_str("<h2>Investigation notes</h2>");
        for n in notes {
            let target = t(&n["target"]);
            let _ = write!(
                o,
                "<p>{}</p><pre>{}</pre>",
                if target.is_empty() {
                    "General".into()
                } else {
                    format!("<code>{target}</code>")
                },
                t(&n["body"])
            );
        }
    }
    let failures = list(&r["coverage"]["failures"]);
    if !failures.is_empty() {
        o.push_str("<h2>Content that could not be read</h2><ul>");
        for f in failures.iter().take(50) {
            let _ = write!(
                o,
                "<li><code>{}</code>: {}</li>",
                t(&f["id"]),
                t(&f["reason"])
            );
        }
        o.push_str("</ul>");
    }
    o.push_str("<h2>Limitations</h2><ul>");
    for l in list(&r["limitations"]) {
        let _ = write!(o, "<li>{}</li>", t(l));
    }
    o.push_str("</ul><footer>Created locally with UNRAT. The analysed file was not executed or uploaded.</footer></main></body></html>");
    o
}
