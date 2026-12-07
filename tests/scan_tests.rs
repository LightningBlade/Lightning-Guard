use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use lightning_guard::quarantine;
use lightning_guard::rules::parse_rules;
use lightning_guard::scanner::{ScanReport, Scanner};
use lightning_guard::sha256::sha256_hex;

const DEFAULT_RULES: &str = include_str!("../rules/default.rules");
const MARKER: &[u8] = b"LIGHTNING-GUARD-TEST-MARKER-7f3a";

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!(
            "lguard-test-{}-{}-{}-{}",
            tag,
            std::process::id(),
            nanos,
            n
        ));
        fs::create_dir_all(&path).unwrap();
        TempDir(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scanner_with_default_rules() -> Scanner {
    let mut s = Scanner::new();
    s.rules = parse_rules(DEFAULT_RULES).expect("default rules must parse");
    s
}

fn scan(scanner: &Scanner, path: &Path) -> ScanReport {
    let mut report = ScanReport::default();
    scanner.scan_path(path, &mut report);
    report
}

#[test]
fn default_rules_parse_and_do_not_flag_themselves() {
    let rules = parse_rules(DEFAULT_RULES).unwrap();
    assert!(!rules.is_empty());
    assert!(!rules.iter().any(|r| r.matches(DEFAULT_RULES.as_bytes())));
}

#[test]
fn detects_marker_by_rule() {
    let dir = TempDir::new("rule");
    fs::write(dir.path().join("bad.bin"), [b"junk ", MARKER, b" junk"].concat()).unwrap();
    fs::write(dir.path().join("good.txt"), b"hello world").unwrap();
    let report = scan(&scanner_with_default_rules(), dir.path());
    assert_eq!(report.files_scanned, 2);
    assert_eq!(report.detections.len(), 1);
    assert!(report.detections[0].path.ends_with("bad.bin"));
    assert!(report.detections[0].reasons[0].starts_with("rule:"));
    assert!(report.errors.is_empty());
}

#[test]
fn clean_files_are_not_flagged() {
    let dir = TempDir::new("clean");
    fs::write(dir.path().join("a.txt"), b"nothing to see").unwrap();
    let report = scan(&scanner_with_default_rules(), dir.path());
    assert!(report.detections.is_empty());
}

#[test]
fn detects_by_hash() {
    let dir = TempDir::new("hash");
    let content = b"unique bytes for the hash test";
    fs::write(dir.path().join("x.bin"), content).unwrap();
    let mut scanner = Scanner::new();
    scanner
        .hashes
        .insert(sha256_hex(content), "Test.Hash".to_string());
    let report = scan(&scanner, dir.path());
    assert_eq!(report.detections.len(), 1);
    assert_eq!(report.detections[0].reasons[0], "hash:Test.Hash");
}

#[test]
fn recurses_into_subfolders() {
    let dir = TempDir::new("recurse");
    let deep = dir.path().join("a").join("b").join("c");
    fs::create_dir_all(&deep).unwrap();
    fs::write(deep.join("deep.bin"), MARKER).unwrap();
    let report = scan(&scanner_with_default_rules(), dir.path());
    assert_eq!(report.detections.len(), 1);
}

#[test]
fn rule_matching_skipped_for_oversized_files() {
    let dir = TempDir::new("big");
    fs::write(dir.path().join("big.bin"), [MARKER, &[0u8; 100][..]].concat()).unwrap();
    let mut scanner = scanner_with_default_rules();
    scanner.max_rule_bytes = 10;
    let report = scan(&scanner, dir.path());
    assert_eq!(report.files_scanned, 1);
    assert!(report.detections.is_empty());
}

#[cfg(unix)]
#[test]
fn symlinks_are_not_followed() {
    let outside = TempDir::new("outside");
    let inside = TempDir::new("inside");
    let target = outside.path().join("bad.bin");
    fs::write(&target, MARKER).unwrap();
    std::os::unix::fs::symlink(&target, inside.path().join("link")).unwrap();
    let report = scan(&scanner_with_default_rules(), inside.path());
    assert!(report.detections.is_empty());
    assert_eq!(report.skipped, 1);
}

#[test]
fn quarantine_and_restore_round_trip() {
    let work = TempDir::new("qwork");
    let qdir = TempDir::new("qstore");
    let file = work.path().join("bad.bin");
    fs::write(&file, MARKER).unwrap();

    let id = quarantine::quarantine_file(&file, qdir.path(), &sha256_hex(MARKER)).unwrap();
    assert!(!file.exists());
    let entries = quarantine::list(qdir.path()).unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].id, id);

    let restored = quarantine::restore(&id, qdir.path()).unwrap();
    assert_eq!(fs::read(&restored).unwrap(), MARKER);
    assert!(quarantine::list(qdir.path()).unwrap().is_empty());
}

#[test]
fn restore_never_overwrites() {
    let work = TempDir::new("qover");
    let qdir = TempDir::new("qoverstore");
    let file = work.path().join("bad.bin");
    fs::write(&file, MARKER).unwrap();
    let id = quarantine::quarantine_file(&file, qdir.path(), &sha256_hex(MARKER)).unwrap();
    fs::write(&file, b"someone put a new file here").unwrap();
    assert!(quarantine::restore(&id, qdir.path()).is_err());
    assert_eq!(fs::read(&file).unwrap(), b"someone put a new file here");
}

#[test]
fn restore_rejects_path_tricks() {
    let qdir = TempDir::new("qtrick");
    assert!(quarantine::restore("../etc/passwd", qdir.path()).is_err());
    assert!(quarantine::restore("", qdir.path()).is_err());
    assert!(quarantine::restore("a/b", qdir.path()).is_err());
}
