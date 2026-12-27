// Copyright (c) 2026 Tymofii Kosovskyi
// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Content-addressed reverse-xref index under `.n0x/xref-index/<key>.bin` — the
//! store that turns `xref to` from a full code-section re-scan into a map lookup.
//! Same storage-only split as [`ir_cache`](crate::ir_cache): raw bytes in, raw
//! bytes out, the caller (`n0xis-pipeline`) owns the key (a hash of the actual
//! code bytes + analyzer generation) and what the bytes are. Kept in its own
//! directory so the CFG cache's generation sweep can never delete it.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result};

use crate::resolve;
use crate::store::{is_temporary, write_replacing};

const EXTENSION: &str = "bin";

/// The extension of an index before it was binary: 0.3.10 and earlier. None is read.
const BEFORE: &str = "json";

/// A temporary file older than this was left by a command that was killed: writing one takes
/// a second.
const ABANDONED: Duration = Duration::from_secs(60 * 60);

fn path_for(key: &str) -> Result<PathBuf> {
    // Keys are hex-hash-derived by the caller, never raw user input — still
    // validated defensively since this is a public API.
    if key.is_empty() || key.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|', '.']) {
        anyhow::bail!("invalid xref-index key '{key}'");
    }
    Ok(resolve()?.xref_index_dir().join(format!("{key}.{EXTENSION}")))
}

/// Fetch a stored index's raw bytes, if present. Leaves no directory behind: `disasm` only
/// asks whether there is one.
pub fn get(key: &str) -> Result<Option<Vec<u8>>> {
    let path = path_for(key)?;
    if !path.exists() {
        return Ok(None);
    }
    Ok(Some(fs::read(&path).with_context(|| format!("read {}", path.display()))?))
}

/// Store an index's raw bytes under `key`, in place of any previous entry: whole, or not at
/// all where the command is killed or another writes the same one.
pub fn put(key: &str, bytes: &[u8]) -> Result<()> {
    let path = path_for(key)?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).with_context(|| format!("create {}", dir.display()))?;
    }
    write_replacing(&path, bytes)
}

/// Drop every entry whose key does **not** start with `prefix` (the analyzer
/// generation), returning how many were removed — the same one-generation policy
/// as [`ir_cache::retain_prefix`](crate::ir_cache::retain_prefix). An index of the form
/// before this one goes whatever its key, and so does what a killed command left half
/// written: tens of megabytes nothing would read again.
pub fn retain_prefix(prefix: &str) -> Result<usize> {
    let stale = files_where(|path, name| match path.extension().and_then(|e| e.to_str()) {
        Some(EXTENSION) => !name.starts_with(prefix),
        Some(BEFORE) => true,
        _ => is_temporary(name) && age(path).is_some_and(|age| age > ABANDONED),
    })?;
    Ok(stale.iter().filter(|path| fs::remove_file(path).is_ok()).count())
}

/// Remove every stored index. Storage-only twin of the CLI `analyze --clear` /
/// GUI cache panel that will call it.
pub fn clear() -> Result<usize> {
    let all = files_where(|path, name| matches!(path.extension().and_then(|e| e.to_str()), Some(EXTENSION | BEFORE)) || is_temporary(name))?;
    for path in &all {
        fs::remove_file(path)?;
    }
    Ok(all.len())
}

/// The files of the store `is` says it of, by path and name.
fn files_where(is: impl Fn(&Path, &str) -> bool) -> Result<Vec<PathBuf>> {
    let dir = resolve()?.xref_index_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut found = Vec::new();
    for entry in fs::read_dir(&dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.file_name().and_then(|n| n.to_str()).is_some_and(|name| is(&path, name)) {
            found.push(path);
        }
    }
    Ok(found)
}

/// How long ago the file was last written. `None` where the system does not say, or says a
/// time to come.
fn age(path: &Path) -> Option<Duration> {
    fs::metadata(path).ok()?.modified().ok()?.elapsed().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CWD_TEST_LOCK;

    fn in_temp_project<T>(f: impl FnOnce() -> T) -> T {
        let _guard = CWD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let tmp = std::env::temp_dir().join(format!(
            "n0xis-xrefidx-test-{}",
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        fs::create_dir_all(tmp.join(".n0x")).unwrap();
        let prev = std::env::current_dir().unwrap();
        std::env::set_current_dir(&tmp).unwrap();
        let result = f();
        std::env::set_current_dir(prev).unwrap();
        fs::remove_dir_all(&tmp).ok();
        result
    }

    /// The names in the store, in order.
    fn names() -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(".n0x/xref-index").unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    #[test]
    fn get_put_clear_roundtrip() {
        in_temp_project(|| {
            assert_eq!(get("xref-aaaa-1").unwrap(), None);
            // No text: every byte there is, a line's end among them.
            let bytes: Vec<u8> = (0..=255).collect();
            put("xref-aaaa-1", &bytes).unwrap();
            assert_eq!(get("xref-aaaa-1").unwrap(), Some(bytes));
            put("xref-aaaa-1", b"shorter").unwrap();
            assert_eq!(get("xref-aaaa-1").unwrap(), Some(b"shorter".to_vec()), "in place of the one before");
            assert_eq!(names(), ["xref-aaaa-1.bin"], "nothing is left beside it");
            assert_eq!(clear().unwrap(), 1);
            assert_eq!(get("xref-aaaa-1").unwrap(), None);
        });
    }

    /// A command that has the file open reads the whole of the index it opened, though another
    /// writes one in its place.
    #[cfg(unix)]
    #[test]
    fn an_index_being_read_is_not_written_over() {
        use std::io::Read;
        in_temp_project(|| {
            put("xref-aaaa-1", &[1; 9000]).unwrap();
            let mut open = fs::File::open(".n0x/xref-index/xref-aaaa-1.bin").unwrap();
            put("xref-aaaa-1", &[2; 10]).unwrap();
            let mut read = Vec::new();
            open.read_to_end(&mut read).unwrap();
            assert!(read == [1; 9000], "{} bytes of the index opened are left", read.len());
            assert_eq!(get("xref-aaaa-1").unwrap(), Some(vec![2; 10]));
        });
    }

    #[test]
    fn retain_prefix_keeps_only_the_current_generation() {
        in_temp_project(|| {
            put("xref-aaaa-1", b"{}").unwrap();
            put("xref-bbbb-1", b"{}").unwrap();
            assert_eq!(retain_prefix("xref-aaaa-").unwrap(), 1);
            assert!(get("xref-aaaa-1").unwrap().is_some());
            assert!(get("xref-bbbb-1").unwrap().is_none());
        });
    }

    /// An index of the form before goes, even under a key of this generation; what a killed
    /// command left goes, and what another command may be writing now stays; so does a file
    /// that is not the store's.
    #[test]
    fn retain_prefix_leaves_nothing_no_command_would_read() {
        in_temp_project(|| {
            put("xref-aaaa-1", b"kept").unwrap();
            let dir = Path::new(".n0x/xref-index");
            for name in ["xref-aaaa-1.json", "xref-bbbb-1.json", ".xref-aaaa-2.bin.tmp-10-0", ".xref-aaaa-2.bin.tmp-11-0", "notes.txt"] {
                fs::write(dir.join(name), b"x").unwrap();
            }
            let killed = fs::File::options().write(true).open(dir.join(".xref-aaaa-2.bin.tmp-10-0")).unwrap();
            killed.set_modified(std::time::SystemTime::now() - 2 * ABANDONED).unwrap();
            drop(killed);
            assert_eq!(retain_prefix("xref-aaaa-").unwrap(), 3);
            assert_eq!(names(), [".xref-aaaa-2.bin.tmp-11-0", "notes.txt", "xref-aaaa-1.bin"]);
            fs::write(dir.join("xref-aaaa-1.json"), b"x").unwrap();
            assert_eq!(clear().unwrap(), 3, "the index, the one of the form before, the half written");
            assert_eq!(names(), ["notes.txt"]);
        });
    }

    #[test]
    fn rejects_unsafe_keys() {
        in_temp_project(|| {
            assert!(get("../escape").is_err());
            assert!(put("a/b", b"{}").is_err());
        });
    }
}
