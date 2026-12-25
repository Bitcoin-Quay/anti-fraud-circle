//! Files that let whoever reads them act for the member.

use std::fs::OpenOptions;
use std::io::{self, Write};
use std::path::Path;

/// Writes a new file that only its owner can read (on Unix, mode 0600). A path
/// that exists is an error, so that no key or ladder is lost to a second run.
pub fn create_secret_file(path: &Path, text: &str) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
        .open(path)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))
}
