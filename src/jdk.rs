use std::fs;
use std::io;
use std::path::Path;
use std::process::Command;

use crate::process::{self, RunError};
use crate::{Direction, Observation, Report, Status};

const JAVA_SOURCE: &str = include_str!("../adapters/jdk/PqcCase.java");

pub(crate) fn error(stage: &str, detail: String) -> Observation {
    Observation {
        status: Status::Error,
        stage: stage.into(),
        java_version: None,
        provider: None,
        pkcs8_encoding_setting: None,
        pkcs8_encoding_observed: None,
        detail: Some(detail),
    }
}

pub(crate) fn run_adapter(
    home: &Path,
    source: &Path,
    operation: &str,
    case_dir: &Path,
) -> Observation {
    let java = home
        .join("bin")
        .join(if cfg!(windows) { "java.exe" } else { "java" });
    let output = process::output(Command::new(java).arg(source).arg(operation).arg(case_dir));
    let output = match output {
        Ok(output) => output,
        Err(RunError::Launch(err)) => {
            return error("launch", format!("Could not start the JDK launcher: {err}"));
        }
        Err(RunError::TimedOut) => {
            return error(
                "adapter_timeout",
                "The JDK adapter exceeded the time limit.".into(),
            );
        }
    };
    if !output.status.success() {
        return error(
            "adapter_exit",
            format!(
                "Java source-file adapter terminated with {}. Check that this is a full JDK with source-file launch support.",
                output.status
            ),
        );
    }
    serde_json::from_slice(&output.stdout).unwrap_or_else(|err| {
        // Java's raw output can contain local paths. Report only the parser location.
        error(
            "adapter_output",
            format!(
                "Expected one JSON observation from the adapter (line {}, column {}).",
                err.line(),
                err.column()
            ),
        )
    })
}

fn direction(
    from: &str,
    to: &str,
    producer_jdk: &Path,
    consumer_jdk: &Path,
    source: &Path,
    case_dir: &Path,
) -> Direction {
    let producer = match fs::create_dir(case_dir) {
        Ok(()) => run_adapter(producer_jdk, source, "produce", case_dir),
        Err(err) => error(
            "setup",
            format!("Could not create temporary case directory: {err}"),
        ),
    };
    let consumer = if producer.status == Status::Pass {
        Some(run_adapter(consumer_jdk, source, "consume", case_dir))
    } else {
        None
    };
    Direction {
        from: from.into(),
        to: to.into(),
        producer,
        consumer,
    }
}

pub(crate) fn adapter_workspace() -> io::Result<tempfile::TempDir> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("pqtandem-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let temp = builder.tempdir()?;
    fs::write(temp.path().join("PqcCase.java"), JAVA_SOURCE)?;
    Ok(temp)
}

fn try_compare(left: &Path, right: &Path) -> io::Result<Report> {
    let temp = adapter_workspace()?;
    let source = temp.path().join("PqcCase.java");
    let directions = vec![
        direction(
            "left",
            "right",
            left,
            right,
            &source,
            &temp.path().join("left"),
        ),
        direction(
            "right",
            "left",
            right,
            left,
            &source,
            &temp.path().join("right"),
        ),
    ];
    temp.close()?;
    Ok(Report::new(directions))
}

/// Run the ML-DSA-65 compatibility case in both directions through each JDK's own
/// Java launcher. Each argument is a JDK installation directory, not the executable.
///
/// Synthetic keys are created in a temporary workspace and removed after both runs.
/// Results identify the installations as `left` and `right`; use [`Report::exit_code`]
/// to distinguish incompatibility from an incomplete test.
pub fn compare_jdks(left_jdk: &Path, right_jdk: &Path) -> Report {
    try_compare(left_jdk, right_jdk).unwrap_or_else(|err| {
        let failure = error(
            "workspace",
            format!(
                "Could not prepare or clean up the temporary test workspace: {}",
                err.kind()
            ),
        );
        Report::new(
            [("left", "right"), ("right", "left")]
                .map(|(from, to)| Direction {
                    from: from.into(),
                    to: to.into(),
                    producer: failure.clone(),
                    consumer: None,
                })
                .into(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_launchers_produce_two_inconclusive_directions() {
        let empty_home = tempfile::tempdir().unwrap();
        let report = compare_jdks(empty_home.path(), empty_home.path());
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.directions().len(), 2);
        for direction in report.directions() {
            assert_eq!(direction.producer.status, Status::Error);
            assert_eq!(direction.producer.stage, "launch");
            assert!(direction.consumer.is_none());
        }
    }
}
