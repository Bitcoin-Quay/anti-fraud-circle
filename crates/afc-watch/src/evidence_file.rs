//! The evidence log on disk. An existing log is continued or set aside, and
//! never overwritten with a shorter one.

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use afc_core::{EvidenceEvent, EvidenceLog};
use serde_json::Value;

pub struct EvidenceFile {
    path: PathBuf,
    log: EvidenceLog,
    unsaved: bool,
    /// Held as long as this exists. A second watcher on the same file would
    /// otherwise replace the events of the first with its own.
    _lock: File,
}

/// What was at the path before.
#[derive(Debug, PartialEq)]
pub enum Found {
    Nothing,
    /// A valid log with this many events, which is continued.
    Log(usize),
    /// Something else, which was renamed to this path.
    Unusable(PathBuf),
}

impl EvidenceFile {
    pub fn open(path: &Path) -> io::Result<(Self, Found)> {
        let lock = File::create(with_suffix(path, ".lock"))?;
        lock.try_lock().map_err(|error| {
            let reason = format!("{} is in use: {error}", path.display());
            io::Error::other(reason)
        })?;

        let (events, found) = match fs::read(path) {
            Ok(bytes) => match read_events(&bytes) {
                Some(events) => {
                    let count = events.len();
                    (events, Found::Log(count))
                }
                None => (Vec::new(), Found::Unusable(set_aside(path)?)),
            },
            Err(error) if error.kind() == ErrorKind::NotFound => (Vec::new(), Found::Nothing),
            Err(error) => return Err(error),
        };
        let mut file = Self {
            path: path.to_path_buf(),
            log: EvidenceLog::from_events(events),
            unsaved: true,
            _lock: lock,
        };
        // Finds out now if the path can not be written.
        file.save()?;
        Ok((file, found))
    }

    pub fn events(&self) -> &[EvidenceEvent] {
        self.log.events()
    }

    /// Adds an event. It reaches the disk with the next [`Self::save`].
    pub fn append(&mut self, kind: &str, detail: Value) {
        let unix_time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        self.log
            .append(&unix_time.to_string(), "watch", kind, detail);
        self.unsaved = true;
    }

    /// Writes the log if it has changed. The file on disk is replaced only once
    /// the new one is complete.
    pub fn save(&mut self) -> io::Result<()> {
        if !self.unsaved {
            return Ok(());
        }
        let text = serde_json::to_string_pretty(self.log.events())?;
        let new = with_suffix(&self.path, ".new");
        let mut file = File::create(&new)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&new, &self.path)?;
        self.unsaved = false;
        Ok(())
    }
}

/// The events of a log whose hash chain is intact.
fn read_events(bytes: &[u8]) -> Option<Vec<EvidenceEvent>> {
    let log = EvidenceLog::from_events(serde_json::from_slice(bytes).ok()?);
    log.verify_chain().then(|| log.events().to_vec())
}

/// Renames a file to the first free name.
fn set_aside(path: &Path) -> io::Result<PathBuf> {
    let mut number = 1;
    loop {
        let target = with_suffix(path, &format!(".unusable-{number}"));
        if !fs::exists(&target)? {
            fs::rename(path, &target)?;
            return Ok(target);
        }
        number += 1;
    }
}

fn with_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(suffix);
    name.into()
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::test_dir::TestDir;

    fn kinds(file: &EvidenceFile) -> Vec<&str> {
        file.events().iter().map(|e| e.kind.as_str()).collect()
    }

    #[test]
    fn valid_log_is_continued() {
        let dir = TestDir::new();
        let path = dir.path("evidence.json");
        let (mut file, found) = EvidenceFile::open(&path).expect("opens");
        assert_eq!(found, Found::Nothing);
        file.append("one", json!({ "n": 1 }));
        file.save().expect("saves");
        drop(file);

        let (mut file, found) = EvidenceFile::open(&path).expect("opens again");
        assert_eq!(found, Found::Log(1));
        file.append("two", json!({}));
        file.save().expect("saves");
        drop(file);

        let (file, found) = EvidenceFile::open(&path).expect("opens a third time");
        assert_eq!(found, Found::Log(2));
        assert_eq!(kinds(&file), ["one", "two"]);
        assert!(EvidenceLog::from_events(file.events().to_vec()).verify_chain());
    }

    #[test]
    fn anything_else_is_kept_under_another_name() {
        let dir = TestDir::new();
        let path = dir.path("evidence.json");
        let (mut file, _) = EvidenceFile::open(&path).expect("opens");
        file.append("one", json!({}));
        file.save().expect("saves");
        drop(file);
        let edited = fs::read_to_string(&path)
            .expect("reads")
            .replace("one", "two");

        for (number, content) in ["", "{", &edited].into_iter().enumerate() {
            fs::write(&path, content).expect("writes");
            let (file, found) = EvidenceFile::open(&path).expect("opens");
            let kept = dir.path(&format!("evidence.json.unusable-{}", number + 1));
            assert_eq!(found, Found::Unusable(kept.clone()));
            assert_eq!(fs::read_to_string(kept).expect("kept"), content);
            assert!(file.events().is_empty());
        }
    }

    #[test]
    fn second_watcher_on_the_same_log_refused() {
        let dir = TestDir::new();
        let path = dir.path("evidence.json");
        let first = EvidenceFile::open(&path).expect("opens");
        assert!(EvidenceFile::open(&path).is_err());
        drop(first);
        assert!(EvidenceFile::open(&path).is_ok());
    }

    #[test]
    fn path_that_can_not_be_written_refused() {
        let dir = TestDir::new();
        assert!(EvidenceFile::open(&dir.path("missing/evidence.json")).is_err());
    }
}
