#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
#[test]
fn unsupported_vm_check_creates_no_case_or_receipt() {
    let root = tempfile::tempdir().unwrap();
    let candidate = root.path().join("missing-candidate.json");
    let output = root.path().join("qualification.json");
    let command = std::process::Command::new(env!("CARGO_BIN_EXE_acpflow"))
        .args(["vm-check", "--agent-vm-profiles"])
        .arg(&candidate)
        .args(["--runtime", "public-runtime", "--out"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(!command.status.success());
    assert!(command.stdout.is_empty());
    assert_eq!(
        String::from_utf8(command.stderr).unwrap().trim(),
        acpflow::Error::Configuration.to_string()
    );
    assert!(!output.exists());
    assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
}

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
#[test]
fn unsupported_profile_flag_rejects_run_and_resume_before_input_or_database_io() {
    let root = tempfile::tempdir().unwrap();
    for create in [true, false] {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_acpflow"));
        if create {
            command
                .arg("run")
                .arg(root.path().join("missing-flow.yaml"));
            command
                .arg("--input")
                .arg(root.path().join("missing-input.json"));
            command
                .arg("--workspace")
                .arg(root.path().join("workspace"));
            command.args(["--id", "public-id"]);
        } else {
            command.arg("resume");
        }
        let result = command
            .arg("--db")
            .arg(root.path().join("missing.sqlite3"))
            .arg("--agent-vm-profiles")
            .arg(root.path().join("missing-profiles.json"))
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(result.stdout.is_empty());
        assert_eq!(
            String::from_utf8(result.stderr).unwrap().trim(),
            acpflow::Error::Configuration.to_string()
        );
        assert_eq!(std::fs::read_dir(root.path()).unwrap().count(), 0);
    }
}
