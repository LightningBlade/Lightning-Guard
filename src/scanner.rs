//! File scanning: walk folders, hash files, match the hash blocklist and rules.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::rules::Rule;
use crate::sha256::{hash_reader, to_hex, Sha256};

/// Files bigger than this are hashed but not rule-matched (default 64 MiB).
pub const DEFAULT_MAX_RULE_BYTES: u64 = 64 * 1024 * 1024;

/// One file that matched the blocklist and/or one or more rules.
#[derive(Debug, Clone)]
pub struct Detection {
    pub path: PathBuf,
    pub sha256: String,
    /// Each reason looks like `hash:<name>` or `rule:<name>`.
    pub reasons: Vec<String>,
}

/// Result of a scan.
#[derive(Debug, Default)]
pub struct ScanReport {
    pub files_scanned: u64,
    /// Symbolic links and special files (devices, pipes) are never opened.
    pub skipped: u64,
    pub detections: Vec<Detection>,
    pub errors: Vec<(PathBuf, String)>,
}

pub struct Scanner {
    /// SHA-256 (lowercase hex) -> name
    pub hashes: HashMap<String, String>,
    pub rules: Vec<Rule>,
    pub max_rule_bytes: u64,
}

impl Default for Scanner {
    fn default() -> Self {
        Self::new()
    }
}

impl Scanner {
    pub fn new() -> Self {
        Scanner {
            hashes: HashMap::new(),
            rules: Vec::new(),
            max_rule_bytes: DEFAULT_MAX_RULE_BYTES,
        }
    }

    /// Scan one regular file.
    pub fn scan_file(&self, path: &Path) -> io::Result<Option<Detection>> {
        let mut file = File::open(path)?;
        let size = file.metadata()?.len();

        let (sha256, mut reasons) = if !self.rules.is_empty() && size <= self.max_rule_bytes {
            let mut data = Vec::with_capacity(size as usize);
            file.read_to_end(&mut data)?;
            let mut hasher = Sha256::new();
            hasher.update(&data);
            let reasons: Vec<String> = self
                .rules
                .iter()
                .filter(|r| r.matches(&data))
                .map(|r| format!("rule:{}", r.name))
                .collect();
            (to_hex(&hasher.finalize()), reasons)
        } else {
            (hash_reader(&mut file)?, Vec::new())
        };

        if let Some(name) = self.hashes.get(&sha256) {
            reasons.insert(0, format!("hash:{}", name));
        }
        if reasons.is_empty() {
            Ok(None)
        } else {
            Ok(Some(Detection {
                path: path.to_path_buf(),
                sha256,
                reasons,
            }))
        }
    }

    /// Scan a file or a whole folder tree. Never follows symbolic links.
    pub fn scan_path(&self, root: &Path, report: &mut ScanReport) {
        let mut stack = vec![root.to_path_buf()];
        while let Some(path) = stack.pop() {
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(e) => {
                    report.errors.push((path, e.to_string()));
                    continue;
                }
            };
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                report.skipped += 1;
                continue;
            }
            if file_type.is_dir() {
                match fs::read_dir(&path) {
                    Ok(entries) => {
                        for entry in entries {
                            match entry {
                                Ok(e) => stack.push(e.path()),
                                Err(e) => report.errors.push((path.clone(), e.to_string())),
                            }
                        }
                    }
                    Err(e) => report.errors.push((path, e.to_string())),
                }
                continue;
            }
            if file_type.is_file() {
                match self.scan_file(&path) {
                    Ok(Some(d)) => {
                        report.files_scanned += 1;
                        report.detections.push(d);
                    }
                    Ok(None) => report.files_scanned += 1,
                    Err(e) => report.errors.push((path, e.to_string())),
                }
            } else {
                report.skipped += 1;
            }
        }
        report.detections.sort_by(|a, b| a.path.cmp(&b.path));
    }
}

/// Parse a hash blocklist: one SHA-256 per line, optionally followed by a name.
pub fn parse_hash_list(text: &str) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hash, name) = match line.split_once(char::is_whitespace) {
            Some((h, n)) => (h, n.trim()),
            None => (line, ""),
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("line {}: not a SHA-256 hash", idx + 1));
        }
        let name = if name.is_empty() { "known-malware" } else { name };
        map.insert(hash.to_ascii_lowercase(), name.to_string());
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_list_parsing() {
        let h = "a".repeat(64);
        let text = format!("# c\n{}  Bad.Thing\n{}\n", h, "B".repeat(64));
        let map = parse_hash_list(&text).unwrap();
        assert_eq!(map.get(&h).unwrap(), "Bad.Thing");
        assert_eq!(map.get(&"b".repeat(64)).unwrap(), "known-malware");
        assert!(parse_hash_list("nothex\n").is_err());
    }
}
