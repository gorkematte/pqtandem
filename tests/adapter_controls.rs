use pqtandem::{Observation, Status};
use std::{env, fs, path::Path, path::PathBuf, process::Command};

const ADAPTER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/adapters/jdk/PqcCase.java");

fn assert_step(java: &Path, mode: &str, dir: &Path, status: Status, stage: &str) {
    let output = Command::new(java)
        .args([ADAPTER, mode])
        .arg(dir)
        .output()
        .expect("launch the specified JDK");
    assert!(
        output.status.success(),
        "source-file launcher failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Observation = serde_json::from_slice(&output.stdout).expect("adapter observation");
    assert_eq!((result.status, result.stage.as_str()), (status, stage));
    assert_eq!(result.provider.as_deref(), Some("SUN"));
}

#[test]
#[ignore = "set PQC_JDK_NEW to a JDK with native SUN ML-DSA-65 support"]
fn consumer_checks_signature_private_key_pairing_and_missing_input() {
    let home = env::var_os("PQC_JDK_NEW").expect("set PQC_JDK_NEW to the test JDK home");
    let java = PathBuf::from(home)
        .join("bin")
        .join(format!("java{}", env::consts::EXE_SUFFIX));
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    assert_step(&java, "produce", first.path(), Status::Pass, "complete");
    assert_step(&java, "produce", second.path(), Status::Pass, "complete");
    assert_step(&java, "consume", first.path(), Status::Pass, "complete");

    let signature_path = first.path().join("signature.bin");
    let original = fs::read(&signature_path).unwrap();
    let mut corrupted = original.clone();
    corrupted[0] ^= 1;
    fs::write(&signature_path, corrupted).unwrap();
    assert_step(
        &java,
        "consume",
        first.path(),
        Status::Incompatible,
        "verify_signature",
    );

    fs::write(&signature_path, original).unwrap();
    fs::copy(
        second.path().join("private.pk8"),
        first.path().join("private.pk8"),
    )
    .unwrap();
    assert_step(
        &java,
        "consume",
        first.path(),
        Status::Incompatible,
        "sign_verify",
    );

    fs::remove_file(first.path().join("private.pk8")).unwrap();
    assert_step(
        &java,
        "consume",
        first.path(),
        Status::Error,
        "import_private",
    );
}
