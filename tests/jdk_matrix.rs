use pqtandem::{Status, compare_jdks};
use serde_json::Value;
use std::{env, path::PathBuf, process::Command};

fn jdk(variable: &str) -> PathBuf {
    env::var_os(variable)
        .unwrap_or_else(|| {
            panic!("set {variable} to the pinned Temurin JDK home listed in README.md")
        })
        .into()
}

fn run_pinned_pair(encoding: Option<&str>) -> (Option<i32>, Value) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pqtandem"));
    for variable in ["JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS"] {
        command.env_remove(variable);
    }
    if let Some(value) = encoding {
        command.env(
            "JAVA_TOOL_OPTIONS",
            format!("-Djdk.mldsa.pkcs8.encoding={value}"),
        );
    }
    let result = command
        .args(["compare", "--left-jdk"])
        .arg(jdk("PQC_JDK_OLD"))
        .arg("--right-jdk")
        .arg(jdk("PQC_JDK_NEW"))
        .output()
        .expect("launch the CLI");
    let report: Value = serde_json::from_slice(&result.stdout).expect("CLI JSON report");
    (result.status.code(), report)
}

#[test]
#[ignore = "requires stock Temurin 25.0.3+9 and 25.0.4+7"]
fn cli_catches_a_one_way_pkcs8_regression() {
    let (exit, report) = run_pinned_pair(None);
    assert_eq!(exit, Some(1), "{report}");
    assert_eq!(report["status"], "incompatible");
    let directions = report["directions"].as_array().unwrap();
    assert_eq!(directions.len(), 2);
    let forward = &directions[0];
    let reverse = &directions[1];
    for (observation, build) in [
        (&forward["producer"], "25.0.3+9"),
        (&forward["consumer"], "25.0.4+7"),
        (&reverse["producer"], "25.0.4+7"),
        (&reverse["consumer"], "25.0.3+9"),
    ] {
        let runtime = observation["java_version"].as_str().unwrap();
        assert_eq!(
            runtime.split('-').next(),
            Some(build),
            "unexpected JDK build"
        );
        assert_eq!(observation["provider"], "SUN");
    }
    assert_eq!(forward["from"], "left");
    assert_eq!(forward["producer"]["status"], "pass");
    assert_eq!(forward["consumer"]["status"], "pass");
    assert_eq!(reverse["from"], "right");
    assert_eq!(reverse["producer"]["status"], "pass");
    assert_eq!(reverse["consumer"]["status"], "incompatible");
    assert_eq!(reverse["consumer"]["stage"], "import_private");
    // Each side reports the encoding of the key file it handled. The older consumer
    // names the encoding it was offered even though it could not import the key.
    for (observation, encoding) in [
        (&forward["producer"], "expandedKey"),
        (&forward["consumer"], "expandedKey"),
        (&reverse["producer"], "seed"),
        (&reverse["consumer"], "seed"),
    ] {
        assert_eq!(observation["pkcs8_encoding_observed"], encoding);
        assert!(observation["pkcs8_encoding_setting"].is_null());
    }
    assert_eq!(report["pqtandem_version"], env!("CARGO_PKG_VERSION"));
}

#[test]
#[ignore = "requires stock Temurin 25.0.3+9 and 25.0.4+7"]
fn a_setting_the_older_jdk_ignores_is_told_apart_from_the_key_it_wrote() {
    let (exit, report) = run_pinned_pair(Some("seed"));
    assert_eq!(exit, Some(1), "{report}");
    let old_producer = &report["directions"][0]["producer"];
    assert_eq!(old_producer["pkcs8_encoding_setting"], "seed");
    assert_eq!(old_producer["pkcs8_encoding_observed"], "expandedKey");
    let new_producer = &report["directions"][1]["producer"];
    assert_eq!(new_producer["pkcs8_encoding_observed"], "seed");
}

#[test]
#[ignore = "requires stock Temurin 25.0.3+9 and 25.0.4+7"]
fn selecting_expanded_key_restores_bidirectional_compatibility() {
    let (exit, report) = run_pinned_pair(Some("expandedKey"));
    assert_eq!(exit, Some(0), "{report}");
    assert_eq!(report["status"], "pass");
    for direction in report["directions"].as_array().unwrap() {
        for side in ["producer", "consumer"] {
            assert_eq!(direction[side]["pkcs8_encoding_setting"], "expandedKey");
            assert_eq!(direction[side]["pkcs8_encoding_observed"], "expandedKey");
        }
    }
}

#[test]
#[ignore = "requires the ML-DSA-capable JDK named by PQC_JDK_NEW"]
fn library_accepts_both_directions_on_a_single_jdk() {
    let home = jdk("PQC_JDK_NEW");
    let report = compare_jdks(&home, &home);
    assert_eq!(report.status(), Status::Pass, "{report:?}");
    assert_eq!(report.exit_code(), 0);
}
