use std::fs;
use std::process::Command;

#[test]
fn key_file_is_private_and_never_overwritten() {
    let out = std::env::temp_dir().join(format!("afc-cli-test-{}.key", std::process::id()));
    let _ = fs::remove_file(&out);
    let keygen = || {
        Command::new(env!("CARGO_BIN_EXE_afc-cli"))
            .arg("keygen")
            .arg("--out")
            .arg(&out)
            .output()
            .expect("runs")
            .status
            .success()
    };

    assert!(keygen());
    let first = fs::read_to_string(&out).expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out).expect("exists").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let again = keygen();
    let second = fs::read_to_string(&out).expect("still there");
    fs::remove_file(&out).expect("removes");
    assert!(!again);
    assert!(first == second, "the key was replaced");
}
