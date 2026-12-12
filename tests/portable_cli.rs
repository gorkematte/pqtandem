use serde_json::Value;
use std::{env, fs, path::Path, path::PathBuf, process::Command};

const PROFILE: &str = "mldsa-public-signature-v2";
const MESSAGE: &str = "PQTandem interoperability test v2";
const LEGACY_FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/legacy-public-case.json"
);

fn jdk(variable: &str) -> PathBuf {
    env::var_os(variable)
        .unwrap_or_else(|| panic!("set {variable} to a full JDK installation"))
        .into()
}

fn run(command: &str, home: &Path, flag: &str, file: &Path, expected_exit: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_pqtandem"))
        .args([command, "--jdk"])
        .arg(home)
        .arg(flag)
        .arg(file)
        .output()
        .expect("launch CLI");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        panic!(
            "expected JSON report: {err}; stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    assert_eq!(output.status.code(), Some(expected_exit), "{report}");
    report
}

#[test]
fn malformed_json_is_an_input_error() {
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("case.json");
    fs::write(&file, b"{").unwrap();
    let report = run(
        "verify-case",
        &tmp.path().join("absent-jdk"),
        "--in",
        &file,
        2,
    );
    assert_eq!(report["status"], "error");
    assert_ne!(report["observation"]["stage"], "launch");
}

#[test]
fn crossed_profiles_and_messages_are_rejected_before_launching_java() {
    let original: Value = serde_json::from_slice(&fs::read(LEGACY_FIXTURE).unwrap()).unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("case.json");
    for (field, value) in [("profile", PROFILE), ("message", MESSAGE)] {
        let mut crossed = original.clone();
        crossed[field] = value.into();
        fs::write(&file, serde_json::to_vec(&crossed).unwrap()).unwrap();
        let report = run(
            "verify-case",
            &tmp.path().join("absent-jdk"),
            "--in",
            &file,
            2,
        );
        assert_eq!(report["observation"]["stage"], "validate_case");
    }
}

#[test]
#[ignore = "requires the ML-DSA-capable JDK named by PQC_JDK_NEW"]
fn legacy_signature_replays_only_under_its_original_profile() {
    let home = jdk("PQC_JDK_NEW");
    let verified = run("verify-case", &home, "--in", Path::new(LEGACY_FIXTURE), 0);
    assert_eq!(verified["status"], "pass");
    assert_eq!(
        verified["case_sha256"],
        "36b7bedc9a82ecc8a64305364face0cfa7642972ecaed05e666008a6797ba106"
    );

    let mut relabeled: Value = serde_json::from_slice(&fs::read(LEGACY_FIXTURE).unwrap()).unwrap();
    relabeled["profile"] = PROFILE.into();
    relabeled["message"] = MESSAGE.into();
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("relabeled.json");
    fs::write(&file, serde_json::to_vec(&relabeled).unwrap()).unwrap();
    let rejected = run("verify-case", &home, "--in", &file, 1);
    assert_eq!(rejected["status"], "incompatible");
    assert_eq!(rejected["observation"]["stage"], "verify_signature");
}

#[test]
#[ignore = "requires the ML-DSA-capable JDK named by PQC_JDK_OLD"]
fn documented_public_fixture_replays_with_the_recorded_id() {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/public-case");
    let result = run(
        "verify-case",
        &jdk("PQC_JDK_OLD"),
        "--in",
        &example.join("case.json"),
        0,
    );
    let digest = result["case_sha256"].as_str().unwrap();
    assert_eq!(digest.len(), 64);
    for name in ["windows-export.json", "ubuntu-verify.json"] {
        let receipt: Value =
            serde_json::from_slice(&fs::read(example.join(name)).unwrap()).unwrap();
        assert_eq!(receipt["status"], "pass");
        assert_eq!(receipt["case_sha256"], digest);
    }
}

#[test]
#[ignore = "requires ML-DSA-capable PQC_JDK_OLD and PQC_JDK_NEW installations"]
fn export_and_verify_across_jdks_then_reject_modified_cases() {
    let tmp = tempfile::tempdir().unwrap();
    let old = jdk("PQC_JDK_OLD");
    let new = jdk("PQC_JDK_NEW");
    let file = tmp.path().join("transfer case.json");
    let exported = run("export-case", &old, "--out", &file, 0);
    let original = fs::read(&file).unwrap();
    let case: Value = serde_json::from_slice(&original).unwrap();
    let expected_fields = [
        "algorithm",
        "declared_producer",
        "message",
        "profile",
        "public_key_spki_base64",
        "schema_version",
        "signature_base64",
    ];
    let mut fields: Vec<_> = case
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    fields.sort_unstable();
    assert_eq!(fields, expected_fields);
    assert_eq!(case["algorithm"], "ML-DSA-65");
    assert_eq!(case["schema_version"], 1);
    assert_eq!(case["profile"], PROFILE);
    assert_eq!(case["message"], MESSAGE);
    let verified = run("verify-case", &new, "--in", &file, 0);
    assert_eq!(verified["status"], "pass");
    assert_eq!(verified["observation"]["stage"], "complete");
    assert_eq!(exported["case_sha256"].as_str().unwrap().len(), 64);
    assert_eq!(exported["case_sha256"], verified["case_sha256"]);

    run("export-case", &old, "--out", &file, 2);
    assert_eq!(
        fs::read(&file).unwrap(),
        original,
        "export overwrote an existing file"
    );

    let mut changed = case.clone();
    let mut signature = changed["signature_base64"].as_str().unwrap().to_string();
    let first = if signature.starts_with('A') { "B" } else { "A" };
    signature.replace_range(0..1, first);
    changed["signature_base64"] = signature.into();
    fs::write(&file, serde_json::to_vec(&changed).unwrap()).unwrap();
    let rejected = run("verify-case", &new, "--in", &file, 1);
    assert_eq!(rejected["status"], "incompatible");
    assert_eq!(rejected["observation"]["stage"], "verify_signature");
    assert_ne!(exported["case_sha256"], rejected["case_sha256"]);

    let mut unsupported = case;
    unsupported["schema_version"] = 99.into();
    fs::write(&file, serde_json::to_vec(&unsupported).unwrap()).unwrap();
    assert_eq!(
        run("verify-case", &new, "--in", &file, 2)["status"],
        "error"
    );
}

#[test]
#[ignore = "requires the ML-DSA-capable JDK named by PQC_JDK_NEW"]
fn java_public_export_writes_only_spki_and_signature() {
    let tmp = tempfile::tempdir().unwrap();
    let java = jdk("PQC_JDK_NEW")
        .join("bin")
        .join(format!("java{}", env::consts::EXE_SUFFIX));
    let adapter = concat!(env!("CARGO_MANIFEST_DIR"), "/adapters/jdk/PqcCase.java");
    let result = Command::new(java)
        .args([adapter, "export-public"])
        .arg(tmp.path())
        .output()
        .expect("launch JVM");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let observation: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(observation["status"], "pass");
    let mut files: Vec<_> = fs::read_dir(tmp.path())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    files.sort_unstable();
    assert_eq!(files, ["public.spki", "signature.bin"]);
}
