//! PQTandem catalogs post-quantum algorithms and tests signature and KEM
//! interoperability with the implementations installed on a user's machine.
//! [`catalog::catalog`] returns the offline inventory. [`openssl_probe::probe_openssl`]
//! exchanges artifacts between two OpenSSL executables for selected FIPS profiles.
//! [`jdk_openssl::probe_jdk_openssl`] compares two independent implementations of
//! ML-DSA and ML-KEM. The CLI also includes optional liboqs and Bouncy Castle probes.
//!
//! A runtime upgrade can change the encoding of a private key even though both
//! runtimes support the same algorithm. [`compare_jdks`] checks both upgrade and
//! rollback by exchanging fresh test keys and signatures between two local JDKs.
//!
//! ```no_run
//! use std::path::Path;
//! use pqtandem::compare_jdks;
//!
//! let report = compare_jdks(Path::new("/opt/jdk-25.0.3"), Path::new("/opt/jdk-25.0.4"));
//! println!("Overall result: {:?}", report.status());
//! for direction in report.directions() {
//!     if let Some(consumer) = &direction.consumer {
//!         println!("{} -> {}: {:?} at {}", direction.from, direction.to, consumer.status, consumer.stage);
//!     }
//! }
//! ```
//!
//! To test signature verification on another host, use [`export_case`] to write
//! a fixture with a freshly generated public key and signature. Transfer that
//! file and run [`verify_case`] on the receiving host. The private test key
//! stays on the producer's host.
//!
//! Every JDK, OpenSSL and Bouncy Castle process these functions start runs under
//! a wall-clock limit, 120 seconds unless [`set_process_timeout`] changes it. A
//! process that exceeds the limit is stopped and its test is reported as an error.
//!
//! The command-line tool, its reports and the measured coverage are described in the
//! [README](https://github.com/gorkematte/pqtandem#readme). The modules, the result
//! classification and the report schema are described in the
//! [architecture document](https://github.com/gorkematte/pqtandem/blob/main/docs/ARCHITECTURE.md).

pub mod catalog;
mod jdk;
pub mod jdk_openssl;
pub mod openssl_probe;
mod portable;
#[doc(hidden)]
pub mod process;
pub use jdk::compare_jdks;
pub use portable::{CaseReport, DeclaredProducer, export_case, verify_case};
pub use process::set_process_timeout;

use serde::{Deserialize, Serialize};

/// The result of an adapter phase or an entire comparison, in severity order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// The required operations completed successfully.
    Pass,
    /// A consumer rejected an artifact from a successful producer.
    Incompatible,
    /// The test could not establish a result.
    Error,
}

/// Final observation emitted by one adapter invocation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Observation {
    pub status: Status,
    /// `complete` on success, or the operation at which the invocation stopped.
    pub stage: String,
    /// The actual runtime version reported by the JVM.
    pub java_version: Option<String>,
    /// Name of the active JCA provider.
    pub provider: Option<String>,
    /// Configured ML-DSA PKCS#8 encoding, when reported by the adapter. A runtime
    /// that does not know the setting ignores it.
    #[serde(default)]
    pub pkcs8_encoding_setting: Option<String>,
    /// Encoding found in the private-key file this invocation wrote or read:
    /// `seed`, `expandedKey`, `both` or `unrecognized`. Absent when the invocation
    /// handled no private key.
    #[serde(default)]
    pub pkcs8_encoding_observed: Option<String>,
    /// An optional diagnostic suitable for the report.
    pub detail: Option<String>,
}

impl Observation {
    fn checked_status(&self) -> Status {
        let has_runtime = self
            .java_version
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        let has_provider = self
            .provider
            .as_deref()
            .is_some_and(|p| !p.trim().is_empty());

        if !has_runtime || !has_provider {
            return Status::Error;
        }
        match self.status {
            Status::Pass if self.stage == "complete" => Status::Pass,
            Status::Incompatible if !self.stage.trim().is_empty() && self.stage != "complete" => {
                Status::Incompatible
            }
            _ => Status::Error,
        }
    }
}

/// Observations for one transfer between the `left` and `right` test runtimes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Direction {
    pub from: String,
    pub to: String,
    pub producer: Observation,
    /// Absent when the producer could not make an artifact.
    pub consumer: Option<Observation>,
}

impl Direction {
    fn status(&self) -> Status {
        if self.producer.checked_status() != Status::Pass {
            return Status::Error;
        }
        self.consumer
            .as_ref()
            .map_or(Status::Error, Observation::checked_status)
    }
}

/// A versioned, serializable summary that retains both directions' observations.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    schema_version: u32,
    case: &'static str,
    algorithm: &'static str,
    status: Status,
    directions: Vec<Direction>,
}

impl Report {
    /// Evaluate exactly one `left` → `right` and one `right` → `left` transfer.
    /// Missing, duplicate, or mislabeled directions produce an error report.
    pub fn new(mut directions: Vec<Direction>) -> Self {
        directions.sort_by(|a, b| (&a.from, &a.to).cmp(&(&b.from, &b.to)));
        let status = match directions.as_slice() {
            [forward, reverse]
                if forward.from == "left"
                    && forward.to == "right"
                    && reverse.from == "right"
                    && reverse.to == "left" =>
            {
                forward.status().max(reverse.status())
            }
            _ => Status::Error,
        };
        Self {
            schema_version: 1,
            case: "jdk-pkcs8-roundtrip",
            algorithm: "ML-DSA-65",
            status,
            directions,
        }
    }

    /// Overall result. An execution error takes precedence over incompatibility.
    pub fn status(&self) -> Status {
        self.status
    }

    /// Observations in stable source/destination order, including any failed phase.
    pub fn directions(&self) -> &[Direction] {
        &self.directions
    }

    /// Process exit code: 0 for success, 1 for incompatibility, 2 for an inconclusive run.
    pub fn exit_code(&self) -> i32 {
        match self.status {
            Status::Pass => 0,
            Status::Incompatible => 1,
            Status::Error => 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass() -> Observation {
        Observation {
            status: Status::Pass,
            stage: "complete".into(),
            java_version: Some("25.0.4".into()),
            provider: Some("SUN".into()),
            pkcs8_encoding_setting: None,
            pkcs8_encoding_observed: None,
            detail: None,
        }
    }

    fn transfer(from: &str, to: &str) -> Direction {
        Direction {
            from: from.into(),
            to: to.into(),
            producer: pass(),
            consumer: Some(pass()),
        }
    }

    #[test]
    fn complete_report_is_versioned_and_ordered() {
        let report = Report::new(vec![transfer("right", "left"), transfer("left", "right")]);
        assert_eq!(report.exit_code(), 0);
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["case"], "jdk-pkcs8-roundtrip");
        assert_eq!(json["algorithm"], "ML-DSA-65");
        assert_eq!(json["status"], "pass");
        assert_eq!(json["directions"][0]["from"], "left");
    }

    #[test]
    fn consumer_incompatibility_is_distinct_from_an_inconclusive_run() {
        let mut forward = transfer("left", "right");
        let mut reverse = transfer("right", "left");
        reverse.consumer = Some(Observation {
            status: Status::Incompatible,
            stage: "import_private".into(),
            ..pass()
        });
        let report = Report::new(vec![forward.clone(), reverse.clone()]);
        assert_eq!(report.status(), Status::Incompatible);
        assert_eq!(report.exit_code(), 1);

        forward.producer.status = Status::Error;
        forward.consumer = None;
        assert_eq!(Report::new(vec![forward, reverse]).exit_code(), 2);
    }

    #[test]
    fn requires_both_distinct_opposite_directions() {
        let forward = transfer("left", "right");
        for wrong in [
            vec![],
            vec![forward.clone()],
            vec![forward.clone(), forward.clone()],
            vec![forward.clone(), transfer("right", "right")],
            vec![forward.clone(), transfer("right", "left"), forward],
        ] {
            assert_eq!(Report::new(wrong).status(), Status::Error);
        }
    }

    #[test]
    fn rejects_unattributed_incompatibility() {
        for (runtime, provider) in [(None, Some("SUN")), (Some("25.0.3"), Some(" "))] {
            let mut forward = transfer("left", "right");
            forward.consumer = Some(Observation {
                status: Status::Incompatible,
                stage: "import_private".into(),
                java_version: runtime.map(String::from),
                provider: provider.map(String::from),
                ..pass()
            });
            assert_eq!(
                Report::new(vec![forward, transfer("right", "left")]).exit_code(),
                2
            );
        }
    }

    #[test]
    fn reads_observations_with_or_without_encoding_setting() {
        let mut value = serde_json::json!({"status":"pass", "stage":"complete", "java_version":"25.0.4", "provider":"SUN"});
        let legacy: Observation = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(legacy.pkcs8_encoding_setting, None);
        assert_eq!(legacy.pkcs8_encoding_observed, None);
        value["pkcs8_encoding_setting"] = "expandedKey".into();
        value["pkcs8_encoding_observed"] = "seed".into();
        let configured: Observation = serde_json::from_value(value).unwrap();
        assert_eq!(
            configured.pkcs8_encoding_setting.as_deref(),
            Some("expandedKey")
        );
        // The setting is a request. The observed value describes the key file itself.
        assert_eq!(configured.pkcs8_encoding_observed.as_deref(), Some("seed"));
    }

    #[test]
    fn incomplete_or_unattributed_pass_is_inconclusive() {
        let mut forward = transfer("left", "right");
        for result in [
            None,
            Some(Observation {
                stage: "import_private".into(),
                ..pass()
            }),
            Some(Observation {
                java_version: None,
                ..pass()
            }),
            Some(Observation {
                provider: Some("  ".into()),
                ..pass()
            }),
        ] {
            forward.consumer = result;
            assert_eq!(
                Report::new(vec![forward.clone(), transfer("right", "left")]).status(),
                Status::Error
            );
        }
    }
}
