//! gitleaks-rust — original clean-room secret scanner.
//! Written from scratch (no upstream code copied). Rust std only, zero dependencies.
//! Scans files/directories/stdin for leaked secrets, never prints a full secret.

use std::collections::HashSet;
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const VERSION: &str = "0.1.0";
const DEFAULT_MAX_SIZE: u64 = 5 * 1024 * 1024;

#[derive(Clone, Debug)]
struct Finding {
    rule: &'static str,
    score: u32,
    path: String,
    line: usize,
    column: usize,
    redacted: String,
    fingerprint: String,
}

#[derive(Clone)]
struct Config {
    format_json: bool,
    arabic: bool,
    max_size: u64,
    disabled: HashSet<String>,
    allow_paths: Vec<String>,
    allow_fps: HashSet<String>,
    allow_rules: HashSet<String>,
    baseline_fps: HashSet<String>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            format_json: false,
            arabic: false,
            max_size: DEFAULT_MAX_SIZE,
            disabled: HashSet::new(),
            allow_paths: Vec::new(),
            allow_fps: HashSet::new(),
            allow_rules: HashSet::new(),
            baseline_fps: HashSet::new(),
        }
    }
}

fn severity(score: u32, arabic: bool) -> &'static str {
    match (score, arabic) {
        (90..=100, false) => "critical",
        (75..=89, false) => "high",
        (50..=74, false) => "medium",
        (_, false) => "low",
        (90..=100, true) => "حرجة",
        (75..=89, true) => "عالية",
        (50..=74, true) => "متوسطة",
        (_, true) => "منخفضة",
    }
}

fn reason(rule: &str, arabic: bool) -> &'static str {
    match (rule, arabic) {
        ("private-key", false) => "private key material grants full impersonation of its owner",
        ("private-key", true) => "المفتاح الخاص يتيح انتحال صاحبه بالكامل",
        ("aws-access-key", false) => "AWS access key id; pair it with its secret and cloud resources are exposed",
        ("aws-access-key", true) => "معرّف مفتاح AWS؛ مع سرّه تنكشف موارد السحابة",
        ("github-token", false) => "GitHub token can read/write repositories as its owner",
        ("github-token", true) => "رمز GitHub قد يقرأ المستودعات ويكتب فيها باسم صاحبه",
        ("gitlab-token", false) => "GitLab token can access projects and CI as its owner",
        ("gitlab-token", true) => "رمز GitLab قد يصل إلى المشاريع وCI باسم صاحبه",
        ("slack-token", false) => "Slack token can read/post messages in a workspace",
        ("slack-token", true) => "رمز Slack قد يقرأ رسائل مساحة العمل وينشر فيها",
        ("google-api-key", false) => "Google API key can consume quota and reach enabled APIs",
        ("google-api-key", true) => "مفتاح Google API قد يستهلك الحصة ويصل إلى الواجهات المفعّلة",
        ("stripe-key", false) => "live Stripe key can move real money",
        ("stripe-key", true) => "مفتاح Stripe الحي قد يحرّك مالًا حقيقيًا",
        ("npm-token", false) => "npm token can publish packages as its owner",
        ("npm-token", true) => "رمز npm قد ينشر حزمًا باسم صاحبه",
        ("pypi-token", false) => "PyPI token can publish packages as its owner",
        ("pypi-token", true) => "رمز PyPI قد ينشر حزمًا باسم صاحبه",
        ("jwt", false) => "JSON Web Token may be a live session credential",
        ("jwt", true) => "رمز JWT قد يكون اعتماد جلسة حيًّا",
        ("url-credentials", false) => "password embedded in a URL leaks to logs and history",
        ("url-credentials", true) => "كلمة سر مضمّنة في رابط تتسرب إلى السجلات والمحفوظات",
        ("generic-secret", false) => "secret-like assignment; verify it is not a real credential",
        ("generic-secret", true) => "إسناد يشبه سرًّا؛ تحقق أنه ليس اعتمادًا حقيقيًا",
        (_, false) => "possible leaked secret",
        (_, true) => "سر محتمل التسرب",
    }
}

// ---------- SHA-256 (implemented from the FIPS 180-4 spec) ----------
fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64) * 8;
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4 * i], chunk[4 * i + 1], chunk[4 * i + 2], chunk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    h.iter().map(|x| format!("{:08x}", x)).collect()
}

fn fingerprint(rule: &str, path: &str, secret: &str) -> String {
    // Stable across line moves; hash only, the secret itself is never stored.
    sha256_hex(format!("{}\0{}\0{}", rule, path, secret).as_bytes())
}

fn redact(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "********".to_string();
    }
    format!("{}…{} ({} chars)", chars[0], chars[chars.len() - 1], chars.len())
}

// ---------- detection ----------
fn is_token_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

struct Hit {
    rule: &'static str,
    score: u32,
    start: usize,
    end: usize, // exclusive, byte offsets in line
}

fn boundary_before(b: &[u8], i: usize) -> bool {
    i == 0 || !is_token_char(b[i - 1])
}

/// Find `prefix` followed by at least `min_tail` token chars.
fn prefix_hits(line: &str, prefix: &str, min_tail: usize, rule: &'static str, score: u32, hits: &mut Vec<Hit>) {
    let b = line.as_bytes();
    let mut from = 0;
    while let Some(rel) = line[from..].find(prefix) {
        let start = from + rel;
        if boundary_before(b, start) {
            let mut end = start + prefix.len();
            while end < b.len() && is_token_char(b[end]) {
                end += 1;
            }
            if end - (start + prefix.len()) >= min_tail {
                hits.push(Hit { rule, score, start, end });
            }
        }
        from = start + prefix.len();
    }
}

fn placeholder(value: &str) -> bool {
    let v = value.to_ascii_lowercase();
    const MARKS: &[&str] = &[
        "example", "fake", "dummy", "placeholder", "changeme", "change-me", "change_me",
        "your_", "your-", "your ", "xxxx", "redacted", "sample", "insert", "todo",
        "${", "{{", "process.env", "os.environ", "getenv", "environ[", "<", ">",
        "null", "none", "undefined", "not-a-real", "not_a_real", "replace",
    ];
    if matches!(v.as_str(), "pass" | "password" | "passwd" | "secret" | "token" | "user" | "username") {
        return true;
    }
    if MARKS.iter().any(|m| v.contains(m)) {
        return true;
    }
    // all same character, or a plain dictionary-ish word with no digit/symbol
    let bytes = v.as_bytes();
    if bytes.iter().all(|&c| c == bytes[0]) {
        return true;
    }
    false
}

fn scan_line(line: &str) -> Vec<Hit> {
    let mut hits: Vec<Hit> = Vec::new();
    let b = line.as_bytes();

    // private keys
    if let Some(i) = line.find("-----BEGIN ") {
        if line[i..].contains("PRIVATE KEY-----") {
            let end = line[i..].find("-----").map(|e| i + e + 5).unwrap_or(line.len());
            let end = line[i + 11..].find("-----").map(|e| i + 11 + e + 5).unwrap_or(end);
            hits.push(Hit { rule: "private-key", score: 98, start: i, end });
        }
    }
    // AWS access key id: AKIA/ASIA + 16 of [0-9A-Z]
    for prefix in ["AKIA", "ASIA"] {
        let mut from = 0;
        while let Some(rel) = line[from..].find(prefix) {
            let s = from + rel;
            let e = s + 20;
            if boundary_before(b, s)
                && e <= b.len()
                && b[s + 4..e].iter().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
                && (e == b.len() || !is_token_char(b[e]))
            {
                hits.push(Hit { rule: "aws-access-key", score: 90, start: s, end: e });
            }
            from = s + 4;
        }
    }
    for p in ["ghp_", "gho_", "ghu_", "ghs_", "ghr_"] {
        prefix_hits(line, p, 36, "github-token", 92, &mut hits);
    }
    prefix_hits(line, "github_pat_", 40, "github-token", 92, &mut hits);
    prefix_hits(line, "glpat-", 20, "gitlab-token", 90, &mut hits);
    prefix_hits(line, "sk_live_", 16, "stripe-key", 95, &mut hits);
    prefix_hits(line, "rk_live_", 16, "stripe-key", 95, &mut hits);
    prefix_hits(line, "npm_", 36, "npm-token", 88, &mut hits);
    prefix_hits(line, "pypi-", 30, "pypi-token", 88, &mut hits);
    // Google API key: AIza + 35
    {
        let mut from = 0;
        while let Some(rel) = line[from..].find("AIza") {
            let s = from + rel;
            let e = s + 39;
            if boundary_before(b, s)
                && e <= b.len()
                && b[s + 4..e].iter().all(|&c| is_token_char(c))
            {
                hits.push(Hit { rule: "google-api-key", score: 85, start: s, end: e });
            }
            from = s + 4;
        }
    }
    // Slack: xox[baprs]-...
    {
        let mut from = 0;
        while let Some(rel) = line[from..].find("xox") {
            let s = from + rel;
            if boundary_before(b, s)
                && s + 5 <= b.len()
                && matches!(b[s + 3], b'b' | b'a' | b'p' | b'r' | b's')
                && b[s + 4] == b'-'
            {
                let mut e = s + 5;
                while e < b.len() && (is_token_char(b[e])) {
                    e += 1;
                }
                if e - s >= 15 {
                    hits.push(Hit { rule: "slack-token", score: 88, start: s, end: e });
                }
            }
            from = s + 3;
        }
    }
    // JWT: eyJ.... .... ....
    {
        let mut from = 0;
        while let Some(rel) = line[from..].find("eyJ") {
            let s = from + rel;
            if boundary_before(b, s) {
                let mut e = s;
                let mut dots = 0;
                while e < b.len() && (is_token_char(b[e]) || b[e] == b'.') {
                    if b[e] == b'.' {
                        dots += 1;
                    }
                    e += 1;
                }
                let tok = &line[s..e];
                let parts: Vec<&str> = tok.split('.').collect();
                if dots == 2 && parts.len() == 3 && parts.iter().all(|p| p.len() >= 8) {
                    hits.push(Hit { rule: "jwt", score: 75, start: s, end: e });
                }
            }
            from = s + 3;
        }
    }
    // URL credentials: scheme://user:pass@
    {
        let mut from = 0;
        while let Some(rel) = line[from..].find("://") {
            let auth_start = from + rel + 3;
            let rest = &line[auth_start..];
            let auth_end = rest
                .find(|c: char| c == '/' || c.is_whitespace() || c == '"' || c == '\'')
                .unwrap_or(rest.len());
            let auth = &rest[..auth_end];
            if let Some(at) = auth.rfind('@') {
                if let Some(colon) = auth[..at].find(':') {
                    let pass = &auth[colon + 1..at];
                    if pass.len() >= 4 && !placeholder(pass) {
                        hits.push(Hit {
                            rule: "url-credentials",
                            score: 85,
                            start: auth_start + colon + 1,
                            end: auth_start + at,
                        });
                    }
                }
            }
            from = auth_start;
        }
    }
    // Generic assignment: keyword [: =] value
    {
        let lower = line.to_ascii_lowercase();
        const KEYS: &[&str] = &[
            "password", "passwd", "pwd", "secret", "api_key", "apikey", "api-key",
            "access_token", "auth_token", "private_key", "client_secret", "token",
        ];
        for key in KEYS {
            let mut from = 0;
            while let Some(rel) = lower[from..].find(key) {
                let ks = from + rel;
                let after = ks + key.len();
                // key must not be part of a longer identifier on the left
                let left_ok = ks == 0 || !(b[ks - 1].is_ascii_alphanumeric() || b[ks - 1] == b'_');
                if left_ok {
                    let mut i = after;
                    // allow closing quote of a JSON key, spaces, then : or =
                    while i < b.len() && matches!(b[i], b'"' | b'\'' | b' ' | b'\t') {
                        i += 1;
                    }
                    if i < b.len() && (b[i] == b':' || b[i] == b'=') {
                        i += 1;
                        while i < b.len() && matches!(b[i], b' ' | b'\t') {
                            i += 1;
                        }
                        if i < b.len() && (b[i] == b'"' || b[i] == b'\'') {
                            i += 1;
                        }
                        let vs = i;
                        while i < b.len()
                            && !matches!(b[i], b'"' | b'\'' | b' ' | b'\t' | b'\r' | b',' | b';' | b')' | b']' | b'}')
                        {
                            i += 1;
                        }
                        let value = &line[vs..i];
                        if generic_value_ok(value) {
                            hits.push(Hit { rule: "generic-secret", score: 60, start: vs, end: i });
                        }
                    }
                }
                from = after;
            }
        }
    }

    // De-duplicate: drop a hit fully inside a higher/equal-score hit, and exact dupes.
    hits.sort_by(|x, y| x.start.cmp(&y.start).then(y.score.cmp(&x.score)).then(y.end.cmp(&x.end)));
    let mut out: Vec<Hit> = Vec::new();
    for h in hits {
        let covered = out.iter().any(|o: &Hit| h.start >= o.start && h.end <= o.end);
        if !covered {
            out.push(h);
        }
    }
    out
}

fn generic_value_ok(value: &str) -> bool {
    // Code expressions (references, calls, indexing) are not literal secrets.
    if value.starts_with(['&', '*', '.', '(', '[', '!'])
        || value.contains(['(', '[', '{'])
    {
        return false;
    }
    if value.len() < 8 || placeholder(value) {
        return false;
    }
    let has_digit = value.bytes().any(|c| c.is_ascii_digit());
    let has_alpha = value.bytes().any(|c| c.is_ascii_alphabetic());
    let has_symbol = value.bytes().any(|c| !c.is_ascii_alphanumeric());
    let classes = has_digit as u32 + has_alpha as u32 + has_symbol as u32;
    // A bare long word is usually prose/config, not a secret.
    classes >= 2 || value.len() >= 24
}

fn scan_text(path: &str, text: &str, cfg: &Config, findings: &mut Vec<Finding>, suppressed: &mut usize) {
    for (idx, line) in text.lines().enumerate() {
        for hit in scan_line(line) {
            if cfg.disabled.contains(hit.rule) {
                continue;
            }
            let secret = &line[hit.start..hit.end];
            let fp = fingerprint(hit.rule, path, secret);
            if cfg.allow_fps.contains(&fp)
                || cfg.baseline_fps.contains(&fp)
                || cfg.allow_rules.contains(hit.rule)
                || cfg.allow_paths.iter().any(|p| path.contains(p.as_str()))
            {
                *suppressed += 1;
                continue;
            }
            findings.push(Finding {
                rule: hit.rule,
                score: hit.score,
                path: path.to_string(),
                line: idx + 1,
                column: hit.start + 1,
                redacted: redact(secret),
                fingerprint: fp,
            });
        }
    }
}

// ---------- config / allowlist / baseline ----------
fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit())
}

fn load_allowlist(text: &str, cfg: &mut Config) {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(v) = line.strip_prefix("fp:") {
            cfg.allow_fps.insert(v.trim().to_ascii_lowercase());
        } else if let Some(v) = line.strip_prefix("path:") {
            cfg.allow_paths.push(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("rule:") {
            cfg.allow_rules.insert(v.trim().to_string());
        } else if is_hex64(line) {
            cfg.allow_fps.insert(line.to_ascii_lowercase());
        }
    }
}

fn load_baseline(text: &str, cfg: &mut Config) {
    // Accepts our JSON report or plain fingerprint lines.
    for raw in text.lines() {
        let line = raw.trim().trim_matches(',');
        if is_hex64(line) {
            cfg.baseline_fps.insert(line.to_ascii_lowercase());
        }
    }
    let mut rest = text;
    while let Some(i) = rest.find("\"fingerprint\"") {
        rest = &rest[i + 13..];
        if let Some(q1) = rest.find('"') {
            let after = &rest[q1 + 1..];
            if let Some(q2) = after.find('"') {
                let v = &after[..q2];
                if is_hex64(v) {
                    cfg.baseline_fps.insert(v.to_ascii_lowercase());
                }
                rest = &after[q2..];
                continue;
            }
        }
        break;
    }
}

fn load_config(text: &str, cfg: &mut Config) -> Result<(), String> {
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| format!("config line {}: expected key=value", n + 1))?;
        let (key, value) = (key.trim(), value.trim());
        match key {
            "max_size" => {
                cfg.max_size = value
                    .parse::<u64>()
                    .map_err(|_| format!("config line {}: max_size must be a number", n + 1))?
            }
            "format" => match value {
                "json" => cfg.format_json = true,
                "text" => cfg.format_json = false,
                _ => return Err(format!("config line {}: format must be text|json", n + 1)),
            },
            "lang" => match value {
                "ar" => cfg.arabic = true,
                "en" => cfg.arabic = false,
                _ => return Err(format!("config line {}: lang must be en|ar", n + 1)),
            },
            "disable" => {
                for r in value.split(',') {
                    cfg.disabled.insert(r.trim().to_string());
                }
            }
            "allow_path" => cfg.allow_paths.push(value.to_string()),
            _ => return Err(format!("config line {}: unknown key '{}'", n + 1, key)),
        }
    }
    Ok(())
}

// ---------- walking ----------
struct Stats {
    scanned: usize,
    skipped: usize,
    suppressed: usize,
    errors: Vec<String>,
}

fn scan_bytes(path: &str, bytes: &[u8], cfg: &Config, findings: &mut Vec<Finding>, stats: &mut Stats) {
    if bytes.len() as u64 > cfg.max_size {
        stats.skipped += 1;
        return;
    }
    if bytes.iter().take(8192).any(|&c| c == 0) {
        stats.skipped += 1; // binary
        return;
    }
    let text = String::from_utf8_lossy(bytes);
    stats.scanned += 1;
    scan_text(path, &text, cfg, findings, &mut stats.suppressed);
}

fn scan_file(path: &Path, cfg: &Config, findings: &mut Vec<Finding>, stats: &mut Stats) {
    match fs::read(path) {
        Ok(bytes) => scan_bytes(&path.display().to_string(), &bytes, cfg, findings, stats),
        Err(e) => stats.errors.push(format!("{}: {}", path.display(), e)),
    }
}

fn walk(root: &Path, cfg: &Config, findings: &mut Vec<Finding>, stats: &mut Stats) {
    // Iterative DFS, sorted for deterministic output, symlinks never followed.
    let mut stack: Vec<PathBuf> = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(e) => {
                stats.errors.push(format!("{}: {}", dir.display(), e));
                continue;
            }
        };
        let mut items: Vec<PathBuf> = Vec::new();
        for entry in entries {
            match entry {
                Ok(en) => items.push(en.path()),
                Err(e) => stats.errors.push(format!("{}: {}", dir.display(), e)),
            }
        }
        items.sort();
        // push dirs in reverse so traversal order is sorted
        let mut dirs: Vec<PathBuf> = Vec::new();
        for p in items {
            let md = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) => {
                    stats.errors.push(format!("{}: {}", p.display(), e));
                    continue;
                }
            };
            let ft = md.file_type();
            if ft.is_symlink() {
                stats.skipped += 1;
            } else if ft.is_dir() {
                if p.file_name().map(|n| n == ".git").unwrap_or(false) {
                    stats.skipped += 1;
                } else {
                    dirs.push(p);
                }
            } else if ft.is_file() {
                if md.len() > cfg.max_size {
                    stats.skipped += 1;
                } else {
                    scan_file(&p, cfg, findings, stats);
                }
            } else {
                stats.skipped += 1;
            }
        }
        for d in dirs.into_iter().rev() {
            stack.push(d);
        }
    }
}

// ---------- reporting ----------
fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn report_json(findings: &[Finding], stats: &Stats, arabic: bool) -> String {
    let mut s = String::new();
    s.push_str("{\n  \"tool\": \"gitleaks-rust\",\n");
    s.push_str(&format!("  \"version\": \"{}\",\n  \"findings\": [", VERSION));
    for (i, f) in findings.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push_str(&format!(
            "\n    {{\"rule\": \"{}\", \"severity\": \"{}\", \"score\": {}, \"reason\": \"{}\", \"path\": \"{}\", \"line\": {}, \"column\": {}, \"redacted\": \"{}\", \"fingerprint\": \"{}\"}}",
            f.rule,
            severity(f.score, arabic),
            f.score,
            json_escape(reason(f.rule, arabic)),
            json_escape(&f.path),
            f.line,
            f.column,
            json_escape(&f.redacted),
            f.fingerprint
        ));
    }
    if !findings.is_empty() {
        s.push_str("\n  ");
    }
    s.push_str(&format!(
        "],\n  \"summary\": {{\"files_scanned\": {}, \"files_skipped\": {}, \"findings\": {}, \"suppressed\": {}, \"errors\": {}}}\n}}\n",
        stats.scanned,
        stats.skipped,
        findings.len(),
        stats.suppressed,
        stats.errors.len()
    ));
    s
}

fn report_text(findings: &[Finding], stats: &Stats, arabic: bool) -> String {
    let mut s = String::new();
    for f in findings {
        if arabic {
            s.push_str(&format!(
                "{}:{}:{} [{} {} {}/100] {} — {} (بصمة {})\n",
                f.path, f.line, f.column, f.rule, severity(f.score, true), f.score,
                f.redacted, reason(f.rule, true), &f.fingerprint[..12]
            ));
        } else {
            s.push_str(&format!(
                "{}:{}:{} [{} {} {}/100] {} — {} (fingerprint {})\n",
                f.path, f.line, f.column, f.rule, severity(f.score, false), f.score,
                f.redacted, reason(f.rule, false), &f.fingerprint[..12]
            ));
        }
    }
    if arabic {
        s.push_str(&format!(
            "فُحص {} ملفًا، تُخطّي {}، وُجد {} سرًّا محتملًا، كُتم {} بقائمة السماح/الأساس.\n",
            stats.scanned, stats.skipped, findings.len(), stats.suppressed
        ));
    } else {
        s.push_str(&format!(
            "Scanned {} file(s), skipped {}, {} finding(s), {} suppressed by allowlist/baseline.\n",
            stats.scanned, stats.skipped, findings.len(), stats.suppressed
        ));
    }
    s
}

const HELP: &str = "\
gitleaks-rust 0.1.0 — original clean-room secret scanner (Rust, std only)
فاحص أسرار أصلي مكتوب من الصفر

USAGE / الاستعمال:
    gitleaks-rust [OPTIONS] [PATH...]
    With no PATH, scans the current directory. Symlinks are never followed,
    .git is skipped, binary files and files over --max-size are skipped.
    بلا مسار يفحص المجلد الحالي. لا يتبع الروابط الرمزية أبدًا.

OPTIONS:
    --format text|json     Report format (default text)
    --lang en|ar           Report language (default en)
    --config FILE          key=value config (max_size, format, lang, disable, allow_path)
    --allowlist FILE       Lines: fp:<sha256> | path:<substring> | rule:<id> | <sha256>
    --baseline FILE        Previous JSON report (or fingerprint lines) to suppress
    --write-baseline FILE  Write current findings as a JSON baseline; exits 0
    --max-size BYTES       Skip files larger than this (default 5242880)
    --stdin                Also scan standard input as <stdin>
    --version              Print version
    -h, --help             This help

EXIT CODES / أكواد الخروج:
    0  no findings        لا نتائج
    1  findings present   توجد نتائج
    2  usage / IO / config error (partial scan included)

Secrets are never printed in full: only a redacted preview and a SHA-256
fingerprint. لا يُطبع السر كاملًا أبدًا.
";

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut cfg = Config::default();
    let mut paths: Vec<String> = Vec::new();
    let mut use_stdin = false;
    let mut write_baseline: Option<String> = None;
    let mut config_file: Option<String> = None;
    let mut allowlist_file: Option<String> = None;
    let mut baseline_file: Option<String> = None;
    // CLI values must win over config file: remember explicit ones.
    let mut cli_format: Option<bool> = None;
    let mut cli_arabic: Option<bool> = None;
    let mut cli_max: Option<u64> = None;

    let mut i = 0;
    let mut only_paths = false;
    while i < args.len() {
        let a = &args[i];
        if only_paths || !a.starts_with('-') || a == "-" {
            paths.push(a.clone());
            i += 1;
            continue;
        }
        let (flag, inline_val) = match a.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (a.clone(), None),
        };
        let take_value = |i: &mut usize| -> Result<String, String> {
            if let Some(v) = &inline_val {
                return Ok(v.clone());
            }
            *i += 1;
            args.get(*i).cloned().ok_or_else(|| format!("{} needs a value", flag))
        };
        let result: Result<(), String> = (|| {
            match flag.as_str() {
                "-h" | "--help" => {
                    print!("{}", HELP);
                    std::process::exit(0);
                }
                "--version" => {
                    println!("gitleaks-rust {}", VERSION);
                    std::process::exit(0);
                }
                "--" => only_paths = true,
                "--stdin" => use_stdin = true,
                "--format" => match take_value(&mut i)?.as_str() {
                    "json" => cli_format = Some(true),
                    "text" => cli_format = Some(false),
                    other => return Err(format!("--format must be text|json, got '{}'", other)),
                },
                "--lang" => match take_value(&mut i)?.as_str() {
                    "ar" => cli_arabic = Some(true),
                    "en" => cli_arabic = Some(false),
                    other => return Err(format!("--lang must be en|ar, got '{}'", other)),
                },
                "--max-size" => {
                    let v = take_value(&mut i)?;
                    cli_max = Some(
                        v.parse::<u64>()
                            .map_err(|_| format!("--max-size must be a number, got '{}'", v))?,
                    );
                }
                "--config" => config_file = Some(take_value(&mut i)?),
                "--allowlist" => allowlist_file = Some(take_value(&mut i)?),
                "--baseline" => baseline_file = Some(take_value(&mut i)?),
                "--write-baseline" => write_baseline = Some(take_value(&mut i)?),
                other => return Err(format!("unknown option '{}' (try --help)", other)),
            }
            Ok(())
        })();
        if let Err(e) = result {
            eprintln!("error: {}", e);
            return ExitCode::from(2);
        }
        i += 1;
    }

    if let Some(f) = &config_file {
        match fs::read_to_string(f) {
            Ok(text) => {
                if let Err(e) = load_config(&text, &mut cfg) {
                    eprintln!("error: {}: {}", f, e);
                    return ExitCode::from(2);
                }
            }
            Err(e) => {
                eprintln!("error: cannot read config {}: {}", f, e);
                return ExitCode::from(2);
            }
        }
    }
    if let Some(v) = cli_format {
        cfg.format_json = v;
    }
    if let Some(v) = cli_arabic {
        cfg.arabic = v;
    }
    if let Some(v) = cli_max {
        cfg.max_size = v;
    }
    if let Some(f) = &allowlist_file {
        match fs::read_to_string(f) {
            Ok(text) => load_allowlist(&text, &mut cfg),
            Err(e) => {
                eprintln!("error: cannot read allowlist {}: {}", f, e);
                return ExitCode::from(2);
            }
        }
    }
    if let Some(f) = &baseline_file {
        match fs::read_to_string(f) {
            Ok(text) => load_baseline(&text, &mut cfg),
            Err(e) => {
                eprintln!("error: cannot read baseline {}: {}", f, e);
                return ExitCode::from(2);
            }
        }
    }

    let mut findings: Vec<Finding> = Vec::new();
    let mut stats = Stats { scanned: 0, skipped: 0, suppressed: 0, errors: Vec::new() };

    if paths.is_empty() && !use_stdin {
        paths.push(".".to_string());
    }
    for p in &paths {
        let path = Path::new(p);
        match fs::symlink_metadata(path) {
            Ok(md) => {
                let ft = md.file_type();
                if ft.is_symlink() {
                    stats.errors.push(format!("{}: symlink not followed", p));
                } else if ft.is_dir() {
                    walk(path, &cfg, &mut findings, &mut stats);
                } else if ft.is_file() {
                    if md.len() > cfg.max_size {
                        stats.skipped += 1;
                    } else {
                        scan_file(path, &cfg, &mut findings, &mut stats);
                    }
                } else {
                    stats.skipped += 1;
                }
            }
            Err(e) => stats.errors.push(format!("{}: {}", p, e)),
        }
    }
    if use_stdin {
        let mut buf = Vec::new();
        match io::stdin().take(cfg.max_size + 1).read_to_end(&mut buf) {
            Ok(_) => {
                if buf.len() as u64 > cfg.max_size {
                    stats.errors.push("<stdin>: exceeds --max-size".to_string());
                } else {
                    scan_bytes("<stdin>", &buf, &cfg, &mut findings, &mut stats);
                }
            }
            Err(e) => stats.errors.push(format!("<stdin>: {}", e)),
        }
    }

    findings.sort_by(|a, b| {
        a.path.cmp(&b.path).then(a.line.cmp(&b.line)).then(a.column.cmp(&b.column))
    });

    if let Some(f) = &write_baseline {
        let json = report_json(&findings, &stats, cfg.arabic);
        if let Err(e) = fs::write(f, json) {
            eprintln!("error: cannot write baseline {}: {}", f, e);
            return ExitCode::from(2);
        }
    }

    if cfg.format_json {
        print!("{}", report_json(&findings, &stats, cfg.arabic));
    } else {
        print!("{}", report_text(&findings, &stats, cfg.arabic));
    }
    for e in &stats.errors {
        eprintln!("error: {}", e);
    }
    if !stats.errors.is_empty() {
        return ExitCode::from(2);
    }
    if write_baseline.is_some() {
        return ExitCode::from(0);
    }
    if findings.is_empty() {
        ExitCode::from(0)
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(line: &str) -> Vec<&'static str> {
        scan_line(line).iter().map(|h| h.rule).collect()
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn detects_each_rule_with_fake_values() {
        // Values are constructed so no literal secret-shaped string lives in the repo.
        let gh = format!("ghp_{}", "A1".repeat(18));
        assert!(rules(&format!("token = \"{}\"", gh)).contains(&"github-token"));
        let aws = format!("AKIA{}", "Z9".repeat(8));
        assert!(rules(&format!("key={}", aws)).contains(&"aws-access-key"));
        let pk = format!("{} {} PRIVATE KEY{}", "-----BEGIN", "OPENSSH", "-----");
        assert!(rules(&pk).contains(&"private-key"));
        let jwt = format!("eyJ{}.{}.{}", "a".repeat(10), "b".repeat(10), "c".repeat(10));
        assert!(rules(&format!("auth: {}", jwt)).contains(&"jwt"));
        let stripe = format!("sk_live_{}", "Q7".repeat(12));
        assert!(rules(&stripe).contains(&"stripe-key"));
        let url = format!("postgres://user:{}@db.internal/app", "Sup3rPassw0rd");
        assert!(rules(&url).contains(&"url-credentials"));
        let assign = format!("password = \"{}\"", "Tr0ub4dor&3xtra");
        assert!(rules(&assign).contains(&"generic-secret"));
    }

    #[test]
    fn placeholders_and_prose_are_clean() {
        assert!(rules("password = \"changeme\"").is_empty());
        assert!(rules("api_key = \"your_api_key_here\"").is_empty());
        assert!(rules("password = process.env.DB_PASS").is_empty());
        assert!(rules("the secret ingredient is patience and time").is_empty());
        assert!(rules("token = \"short\"").is_empty());
    }

    #[test]
    fn redaction_never_reveals() {
        let s = "supersecretvalue123";
        let r = redact(s);
        assert!(!r.contains("supersecret"));
        assert!(r.contains("19 chars"));
    }

    #[test]
    fn fingerprint_stable_and_path_sensitive() {
        assert_eq!(fingerprint("jwt", "a.txt", "x"), fingerprint("jwt", "a.txt", "x"));
        assert_ne!(fingerprint("jwt", "a.txt", "x"), fingerprint("jwt", "b.txt", "x"));
    }
}
