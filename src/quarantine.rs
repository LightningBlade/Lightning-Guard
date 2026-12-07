//! Quarantine: move a detected file into a folder and restore it later.
//!
//! Each quarantined file is stored as `<id>.quarantine` with a sidecar
//! `<id>.meta` that holds its original absolute path.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// A quarantined item.
#[derive(Debug, Clone)]
pub struct Entry {
    pub id: String,
    pub original: String,
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

/// Ids are limited to letters, digits and '-', which blocks path tricks like "../x".
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 80 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn move_file(src: &Path, dst: &Path) -> io::Result<()> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Different drive or filesystem: copy, then delete the original.
    fs::copy(src, dst)?;
    if let Err(e) = fs::remove_file(src) {
        let _ = fs::remove_file(dst);
        return Err(e);
    }
    Ok(())
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) {}

/// Move `path` into `qdir`. Returns the quarantine id.
/// `sha256` must be the file's lowercase hex hash (used to build the id).
pub fn quarantine_file(path: &Path, qdir: &Path, sha256: &str) -> io::Result<String> {
    if sha256.len() < 16 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("bad hash"));
    }
    fs::create_dir_all(qdir)?;
    let original = fs::canonicalize(path)?;
    let original_text = original
        .to_str()
        .ok_or_else(|| invalid("path is not valid UTF-8"))?
        .to_string();

    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut id = format!("{}-{}", &sha256[..16], secs);
    let mut n = 1;
    while qdir.join(format!("{}.meta", id)).exists() || qdir.join(format!("{}.quarantine", id)).exists() {
        id = format!("{}-{}-{}", &sha256[..16], secs, n);
        n += 1;
    }

    let data_path = qdir.join(format!("{}.quarantine", id));
    let meta_path = qdir.join(format!("{}.meta", id));
    fs::write(&meta_path, original_text.as_bytes())?;
    if let Err(e) = move_file(&original, &data_path) {
        let _ = fs::remove_file(&meta_path);
        return Err(e);
    }
    set_mode(&data_path, 0o400); // read-only, never executable
    Ok(id)
}

/// List everything in the quarantine folder.
pub fn list(qdir: &Path) -> io::Result<Vec<Entry>> {
    let mut out = Vec::new();
    if !qdir.exists() {
        return Ok(out);
    }
    for entry in fs::read_dir(qdir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("meta") {
            if let Some(id) = path.file_stem().and_then(|s| s.to_str()) {
                let original = fs::read_to_string(&path).unwrap_or_default();
                out.push(Entry {
                    id: id.to_string(),
                    original,
                });
            }
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(out)
}

/// Put a quarantined file back where it came from. Never overwrites an existing file.
pub fn restore(id: &str, qdir: &Path) -> io::Result<PathBuf> {
    if !valid_id(id) {
        return Err(invalid("invalid quarantine id"));
    }
    let data_path = qdir.join(format!("{}.quarantine", id));
    let meta_path = qdir.join(format!("{}.meta", id));
    let original = PathBuf::from(fs::read_to_string(&meta_path)?);
    if original.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} already exists; not overwriting", original.display()),
        ));
    }
    if let Some(parent) = original.parent() {
        fs::create_dir_all(parent)?;
    }
    move_file(&data_path, &original)?;
    set_mode(&original, 0o644);
    fs::remove_file(&meta_path)?;
    Ok(original)
}
