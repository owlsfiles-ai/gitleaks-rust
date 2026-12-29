use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_gitleaks-rust")
}

fn tmpdir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("gitleaks-rust-test-{}-{}", name, std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str], stdin: Option<&str>) -> (i32, String, String) {
    let mut cmd = Command::new(bin());
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        cmd.stdin(Stdio::piped());
    }
    let mut child = cmd.spawn().unwrap();
    if let Some(s) = stdin {
        child.stdin.as_mut().unwrap().write_all(s.as_bytes()).unwrap();
    }
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

// Obviously-fake secret-shaped values, built at runtime so the repo itself
// contains no literal secret-shaped strings.
fn fake_github() -> String {
    format!("ghp_{}", "F4ke".repeat(9))
}
fn fake_aws() -> String {
    format!("AKIA{}", "FAKE".repeat(4))
}

#[test]
fn clean_tree_exits_0() {
    let d = tmpdir("clean");
    fs::write(d.join("a.txt"), "hello world\npassword = \"changeme\"\n").unwrap();
    let (code, out, _) = run(&[d.to_str().unwrap()], None);
    assert_eq!(code, 0, "{}", out);
    assert!(out.contains("0 finding"));
}

#[test]
fn dirty_tree_exits_1_and_never_prints_secret() {
    let d = tmpdir("dirty");
    fs::create_dir_all(d.join("sub")).unwrap();
    let secret = fake_github();
    fs::write(d.join("sub/config.txt"), format!("token = \"{}\"\n", secret)).unwrap();
    fs::write(d.join("aws.txt"), format!("{}\n", fake_aws())).unwrap();
    let (code, out, _) = run(&["--format", "json", d.to_str().unwrap()], None);
    assert_eq!(code, 1);
    assert!(!out.contains(&secret), "full secret leaked into report");
    assert!(!out.contains(&fake_aws()));
    assert!(out.contains("\"github-token\""));
    assert!(out.contains("\"aws-access-key\""));
    assert!(out.contains("\"fingerprint\""));
}

#[test]
fn baseline_roundtrip_suppresses() {
    let d = tmpdir("baseline");
    fs::write(d.join("a.txt"), format!("{}\n", fake_github())).unwrap();
    let baseline = d.join("baseline.json");
    let (code, _, _) = run(
        &["--write-baseline", baseline.to_str().unwrap(), d.to_str().unwrap()],
        None,
    );
    assert_eq!(code, 0);
    // baseline file itself lives in the scanned tree but holds only hashes
    let (code, out, _) = run(
        &["--baseline", baseline.to_str().unwrap(), d.to_str().unwrap()],
        None,
    );
    assert_eq!(code, 0, "{}", out);
    assert!(out.contains("1 suppressed") || out.contains("suppressed"));
}

#[test]
fn allowlist_path_and_rule() {
    let d = tmpdir("allow");
    fs::write(d.join("a.txt"), format!("{}\n", fake_github())).unwrap();
    let allow = d.join("allow.txt");
    fs::write(&allow, "# comment\nrule:github-token\n").unwrap();
    let (code, _, _) = run(
        &["--allowlist", allow.to_str().unwrap(), d.join("a.txt").to_str().unwrap()],
        None,
    );
    assert_eq!(code, 0);
}

#[test]
fn stdin_scan_and_arabic_report() {
    let input = format!("key {}\n", fake_aws());
    let (code, out, _) = run(&["--stdin", "--lang", "ar"], Some(&input));
    assert_eq!(code, 1);
    assert!(out.contains("aws-access-key"));
    assert!(!out.contains(&fake_aws()));
}

#[test]
fn binary_and_oversize_skipped_symlink_not_followed() {
    let d = tmpdir("skip");
    let mut bin_bytes = vec![0u8, 1, 2];
    bin_bytes.extend_from_slice(fake_github().as_bytes());
    fs::write(d.join("blob.bin"), bin_bytes).unwrap();
    fs::write(d.join("big.txt"), format!("{} {}", fake_github(), "x".repeat(5000))).unwrap();
    #[cfg(unix)]
    {
        let outside = tmpdir("outside");
        fs::write(outside.join("secret.txt"), format!("{}\n", fake_github())).unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), d.join("link.txt")).unwrap();
    }
    let (code, out, _) = run(&["--max-size", "1000", d.to_str().unwrap()], None);
    assert_eq!(code, 0, "{}", out);
}

#[test]
fn usage_and_io_errors_exit_2() {
    let (code, _, _) = run(&["--nonsense"], None);
    assert_eq!(code, 2);
    let (code, _, _) = run(&["/definitely/not/here-xyz"], None);
    assert_eq!(code, 2);
    let (code, out, _) = run(&["--help"], None);
    assert_eq!(code, 0);
    assert!(out.contains("EXIT CODES"));
}
