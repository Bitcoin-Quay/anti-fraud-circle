use std::fs;
use std::process::Command;

use afc_core::test_support::signed_record;

#[test]
fn ladder_file_is_private_and_never_overwritten() {
    let dir = std::env::temp_dir().join(format!("mock-custody-test-{}", std::process::id()));
    fs::create_dir(&dir).expect("creates");
    let key_file = dir.join("coin.key");
    let out = dir.join("ladder.json");
    // The publicly known test key.
    fs::write(&key_file, "03".repeat(32)).expect("writes");
    let build = |fee: &str| {
        Command::new(env!("CARGO_BIN_EXE_mock-custody"))
            .args(["--utxo", &format!("{}:0:100000", "cc".repeat(32))])
            .args([
                "--recovery-address",
                &signed_record("rec-1").recovery_address,
            ])
            .args(["--fee-sats", fee])
            .arg("--key-file")
            .arg(&key_file)
            .arg("--out")
            .arg(&out)
            .output()
            .expect("runs")
            .status
            .success()
    };

    assert!(build("1000"));
    let first = fs::read_to_string(&out).expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&out).expect("exists").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let again = build("2000");
    let second = fs::read_to_string(&out).expect("still there");
    fs::remove_dir_all(&dir).expect("removes");
    assert!(!again);
    assert_eq!(first, second);
}
