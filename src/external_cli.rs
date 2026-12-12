use pqtandem::process::{self, RunError};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Output};

/// Show the operator what the adapter itself reported. These lines can name local
/// paths, so they go to standard error and never into the JSON report.
fn relay(stderr: &[u8]) {
    let text = String::from_utf8_lossy(stderr);
    let mut out = io::stderr().lock();
    for line in text.lines().filter(|line| !line.trim().is_empty()).take(20) {
        let shown: String = line.chars().take(400).collect();
        let _ = writeln!(out, "adapter: {shown}");
    }
}

pub(super) fn finish(operation: &str, result: Result<Output, RunError>) -> ExitCode {
    let detail = match result {
        Ok(output) => {
            if let Ok(report) = serde_json::from_slice::<Value>(&output.stdout) {
                let code = match report["status"].as_str() {
                    Some("pass") => Some(0),
                    Some("fail" | "incompatible") => Some(1),
                    Some("error") => Some(2),
                    _ => None,
                };
                if let Some(code) = code
                    && output.status.code() == Some(code)
                    && report["operation"] == operation
                    && report["schema_version"] == 1
                {
                    if code == 2 {
                        relay(&output.stderr);
                    }
                    return super::finish(&report, code);
                }
            }
            relay(&output.stderr);
            // A JVM compilation/launch error commonly returns 1 without a report.
            // Only an explicit adapter verdict can establish incompatibility.
            "No valid adapter report. Check the runtime, arguments and provider dependencies. \
             Any message from the adapter is on standard error."
                .into()
        }
        Err(RunError::Launch(err)) => format!("Could not start the adapter: {}", err.kind()),
        Err(RunError::TimedOut) => "The adapter exceeded the time limit.".into(),
    };
    let report = json!({
        "schema_version": 1, "operation": operation, "status": "error",
        "stage": "adapter_setup", "detail": detail
    });
    super::finish(&report, 2)
}

pub(super) fn oqs(python: &Path, args: &[OsString]) -> Result<Output, RunError> {
    let dir = tempfile::tempdir().map_err(RunError::Launch)?;
    let script = dir.path().join("probe.py");
    fs::write(&script, include_bytes!("../adapters/oqs/probe.py")).map_err(RunError::Launch)?;
    fs::write(
        dir.path().join("probe.c"),
        include_bytes!("../adapters/oqs/probe.c"),
    )
    .map_err(RunError::Launch)?;
    // The adapter limits its own compiler, header check and each profile worker, so
    // the length of the whole run follows from the number of enabled profiles.
    Command::new(python)
        .arg(script)
        .args(args)
        .output()
        .map_err(RunError::Launch)
}

pub(super) fn stateful(jdk: &Path, jar: &Path) -> Result<Output, RunError> {
    let dir = tempfile::tempdir().map_err(RunError::Launch)?;
    let script = dir.path().join("StatefulCases.java");
    fs::write(&script, include_bytes!("../adapters/bc/StatefulCases.java"))
        .map_err(RunError::Launch)?;
    let java = jdk
        .join("bin")
        .join(if cfg!(windows) { "java.exe" } else { "java" });
    process::output(Command::new(java).arg("--class-path").arg(jar).arg(script))
}
