use serde_json::Value;
use std::process::Command;

#[test]
fn catalog_is_available_without_a_provider() {
    let output = Command::new(env!("CARGO_BIN_EXE_pqtandem"))
        .arg("catalog")
        .output()
        .unwrap();
    assert!(output.status.success());
    let catalog: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(catalog["fips_profiles"].as_array().unwrap().len(), 18);
    assert_eq!(catalog["draft_profiles"].as_array().unwrap().len(), 6);
}

#[test]
fn unavailable_optional_runtimes_report_setup_errors() {
    let dir = tempfile::tempdir().unwrap();
    for (command, first, second) in [
        ("probe-stateful", "--jdk", "--bc-jar"),
        ("probe-oqs", "--python", "--library"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_pqtandem"))
            .args([command, first])
            .arg(dir.path().join("missing"))
            .arg(second)
            .arg(dir.path().join("missing-provider"))
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let report: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(report["status"], "error");
        assert_eq!(report["stage"], "adapter_setup");
    }
}

fn run(args: &[&str]) -> (Option<i32>, Vec<u8>, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pqtandem"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn every_test_report_names_the_tool_version_and_start_time() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing");
    let missing = missing.to_str().unwrap();
    for args in [
        &["compare", "--left-jdk", missing, "--right-jdk", missing][..],
        &["probe-openssl", "--left", missing, "--right", missing],
        &["probe-jdk-openssl", "--jdk", missing, "--openssl", missing],
        &["verify-case", "--jdk", missing, "--in", missing],
        &["probe-stateful", "--jdk", missing, "--bc-jar", missing],
    ] {
        // The option is accepted before or after the command's own options.
        let mut timed = vec![args[0], "--timeout", "30"];
        timed.extend_from_slice(&args[1..]);
        for arguments in [args.to_vec(), timed] {
            let (code, stdout, stderr) = run(&arguments);
            assert_eq!(code, Some(2), "{arguments:?}: {stderr}");
            let report: Value = serde_json::from_slice(&stdout).unwrap();
            assert_eq!(report["pqtandem_version"], env!("CARGO_PKG_VERSION"));
            let started = report["started_at"].as_str().unwrap();
            assert!(started.len() == 20 && started.ends_with('Z'), "{started}");
        }
    }
}

#[test]
fn an_invalid_timeout_is_a_usage_error_without_a_report() {
    for value in ["0", "never"] {
        let (code, stdout, stderr) = run(&[
            "compare",
            "--left-jdk",
            "a",
            "--right-jdk",
            "b",
            "--timeout",
            value,
        ]);
        assert_eq!(code, Some(2));
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("--timeout needs a whole number"),
            "{stderr}"
        );
    }
}

#[test]
fn the_same_file_on_both_sides_is_reported_as_a_self_test() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("not-openssl");
    std::fs::write(&file, b"placeholder").unwrap();
    let file = file.to_str().unwrap();
    let (code, stdout, stderr) = run(&[
        "probe-openssl",
        "--left",
        file,
        "--right",
        file,
        "--algorithm",
        "ML-KEM-768",
    ]);
    assert_eq!(code, Some(2));
    let report: Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(report["same_executable"], true);
    assert_eq!(
        report["left_executable_sha256"],
        report["right_executable_sha256"]
    );
    assert!(stderr.contains("self-test"), "{stderr}");
}
