//! Interoperate between a JDK's JCA/JCE providers and a configured OpenSSL CLI.
use crate::catalog::{Profile, fips_profiles};
use crate::openssl_probe::{Backend, Endpoint, Failure, ProbeReport, Result, Verdict, probe_pair};
use crate::process::{self, RunError};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const SOURCE: &str = include_str!("../adapters/jdk/PqcExchange.java");
/// Exit code the adapter reserves for a peer artifact that its provider refused.
const REFUSED: i32 = 3;
const REFUSAL_PREFIX: &str = "PQTandem refused: ";
const INCOMPLETE: &str = "The JDK could not complete this operation.";

/// How an adapter process ended, when it ended on its own terms.
enum Ran {
    Done(Output),
    /// The provider refused the peer's artifact with this exception class.
    Refused(String),
}

#[derive(Debug, Serialize)]
pub struct CrossReport {
    #[serde(flatten)]
    pub report: ProbeReport,
    /// Selected JDK provider for each algorithm advertised by the adapter.
    pub jdk_providers: BTreeMap<String, String>,
}

impl CrossReport {
    pub fn exit_code(&self) -> i32 {
        self.report.exit_code()
    }
}

struct Java {
    java: PathBuf,
    version: Option<String>,
    executable_sha256: Option<String>,
    classes: std::result::Result<tempfile::TempDir, &'static str>,
    providers: BTreeMap<String, String>,
}

fn tool(home: &Path, name: &str) -> PathBuf {
    home.join("bin")
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

fn stage_of(err: RunError, launch: &'static str) -> &'static str {
    match err {
        RunError::Launch(_) => launch,
        RunError::TimedOut => "process_timeout",
    }
}

/// The exception class the adapter named when its provider refused a peer artifact.
fn refusal(stderr: &[u8]) -> String {
    String::from_utf8_lossy(stderr)
        .lines()
        .find_map(|line| line.trim().strip_prefix(REFUSAL_PREFIX))
        .filter(|name| {
            (1..=64).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric())
        })
        .map_or_else(
            || "The JDK provider refused the peer's artifact.".into(),
            str::to_owned,
        )
}

impl Java {
    fn inspect(home: &Path, profiles: &[Profile]) -> Self {
        let home = std::path::absolute(home).unwrap_or_else(|_| home.to_owned());
        let java = tool(&home, "java");
        let mut providers = BTreeMap::new();
        let mut version = None;
        let classes = (|| {
            let classes = tempfile::Builder::new()
                .prefix("pqtandem-javac-")
                .tempdir()
                .map_err(|_| "workspace")?;
            let source = classes.path().join("PqcExchange.java");
            fs::write(&source, SOURCE).map_err(|_| "write_adapter")?;
            let compiled = process::output(
                Command::new(tool(&home, "javac"))
                    .arg("-d")
                    .arg(classes.path())
                    .arg(&source),
            )
            .map_err(|err| stage_of(err, "launch_javac"))?;
            if !compiled.status.success() {
                return Err("compile_adapter");
            }
            let inventory = process::output(
                Command::new(&java)
                    .arg("-cp")
                    .arg(classes.path())
                    .args(["PqcExchange", "inventory"])
                    .args(profiles.iter().map(|p| &p.name)),
            )
            .map_err(|err| stage_of(err, "launch_java"))?;
            if !inventory.status.success() {
                return Err("list_algorithms");
            }
            let listing = std::str::from_utf8(&inventory.stdout).map_err(|_| "list_algorithms")?;
            let mut lines = listing.lines();
            let runtime = lines
                .next()
                .filter(|v| !v.is_empty() && v.len() <= 256)
                .ok_or("java_version")?;
            for line in lines {
                let (name, provider) = line.split_once('\t').ok_or("list_algorithms")?;
                if !profiles.iter().any(|p| p.name == name) || provider.trim().is_empty() {
                    return Err("list_algorithms");
                }
                providers.insert(name.to_owned(), provider.to_owned());
            }
            version = Some(runtime.to_owned());
            Ok(classes)
        })();
        if classes.is_err() {
            providers.clear();
            // A pre-KEM installation can report its runtime even if compilation failed.
            if let Ok(output) = process::output(Command::new(&java).arg("-version")) {
                version = String::from_utf8_lossy(&output.stderr)
                    .lines()
                    .find_map(|line| {
                        let quoted = line
                            .strip_prefix("openjdk version \"")
                            .or_else(|| line.strip_prefix("java version \""))?;
                        let (version, _) = quoted.split_once('"')?;
                        Some(version.to_owned())
                    });
            }
        }
        Self {
            executable_sha256: process::file_sha256(&java).ok(),
            java,
            version,
            classes,
            providers,
        }
    }

    fn run(
        &self,
        profile: &Profile,
        dir: &Path,
        stage: &'static str,
        args: &[&str],
    ) -> Result<Ran> {
        let classes = self
            .classes
            .as_ref()
            .map_err(|stage| Failure::error(stage, "jdk"))?;
        let output = process::output(
            Command::new(&self.java)
                .arg("-cp")
                .arg(classes.path())
                .args(["PqcExchange", stage, &profile.name])
                .args(args)
                .current_dir(dir),
        )
        .map_err(|err| match err {
            RunError::Launch(_) => Failure::error(stage, "Could not launch the JDK adapter."),
            RunError::TimedOut => Failure::error(stage, "The JDK adapter exceeded the time limit."),
        })?;
        match output.status.code() {
            Some(0) => Ok(Ran::Done(output)),
            Some(REFUSED) => Ok(Ran::Refused(refusal(&output.stderr))),
            _ => Err(Failure::error(stage, INCOMPLETE)),
        }
    }

    /// An operation on this side's own key. A failure says nothing about the peer.
    fn own(&self, profile: &Profile, dir: &Path, stage: &'static str) -> Result<()> {
        match self.run(profile, dir, stage, &[])? {
            Ran::Done(_) => Ok(()),
            Ran::Refused(_) => Err(Failure::error(stage, INCOMPLETE)),
        }
    }

    /// An operation on the peer's public key or ciphertext.
    fn consume(&self, profile: &Profile, dir: &Path, stage: &'static str) -> Result<()> {
        match self.run(profile, dir, stage, &[])? {
            Ran::Done(_) => Ok(()),
            Ran::Refused(class) => Err(Failure::incompatible(stage, class)),
        }
    }
}

impl Backend for Java {
    fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    fn executable_sha256(&self) -> Option<&str> {
        self.executable_sha256.as_deref()
    }

    fn providers(&self, profiles: &[Profile]) -> BTreeSet<String> {
        profiles
            .iter()
            .filter_map(|profile| self.providers.get(&profile.name))
            .cloned()
            .collect()
    }

    fn listed(&self, profile: &Profile, side: &'static str) -> Result<bool> {
        self.classes
            .as_ref()
            .map_err(|stage| Failure::error(stage, side))?;
        Ok(self.providers.contains_key(&profile.name))
    }

    fn generate(&self, profile: &Profile, dir: &Path) -> Result<()> {
        self.own(profile, dir, "generate")
    }

    fn sign(&self, profile: &Profile, dir: &Path) -> Result<()> {
        self.own(profile, dir, "sign")
    }

    fn verify(&self, profile: &Profile, dir: &Path, message: &str) -> Result<Verdict> {
        let output = match self.run(profile, dir, "verify", &[message])? {
            Ran::Done(output) => output,
            Ran::Refused(class) => return Ok(Verdict::Unusable(Some(class))),
        };
        match output.stdout.trim_ascii() {
            b"valid" => Ok(Verdict::Accepted),
            b"invalid" => Ok(Verdict::Rejected),
            _ => Err(Failure::error(
                "verify_signature",
                "No signature verdict from the JDK.",
            )),
        }
    }

    fn encapsulate(&self, profile: &Profile, dir: &Path) -> Result<()> {
        self.consume(profile, dir, "encapsulate")
    }

    fn decapsulate(&self, profile: &Profile, dir: &Path) -> Result<()> {
        self.consume(profile, dir, "decapsulate")
    }
}

/// Exchange all three ML-DSA and all three ML-KEM parameter sets in both directions.
/// Supply a full JDK home and the path to an OpenSSL executable. The temporary
/// Java adapter uses JCA and the Java 21+ KEM API. Support is determined at runtime.
///
/// Public keys, signatures and ciphertexts cross between the two implementations.
/// Each private key is used only by the implementation that generated it, so this
/// function does not show whether one side can import the other's private keys.
pub fn probe_jdk_openssl(jdk: &Path, openssl: &Path) -> CrossReport {
    let profiles: Vec<_> = fips_profiles()
        .into_iter()
        .filter(|p| p.name.starts_with("ML-DSA-") || p.name.starts_with("ML-KEM-"))
        .collect();
    let java = Java::inspect(jdk, &profiles);
    let openssl = Endpoint::inspect(openssl);
    let report = probe_pair(
        &java,
        &openssl,
        ["jdk", "openssl"],
        &profiles,
        "probe-jdk-openssl",
    );
    CrossReport {
        report,
        jdk_providers: java.providers,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_tools_make_all_six_cross_profiles_inconclusive() {
        let dir = tempfile::tempdir().unwrap();
        let report = probe_jdk_openssl(dir.path(), &dir.path().join("missing"));
        assert_eq!(report.report.summary.error, 12);
        assert_eq!(report.exit_code(), 2);
        assert!(report.jdk_providers.is_empty());
        assert!(report.report.left_executable_sha256.is_none());
    }

    #[test]
    fn a_refusal_names_only_a_plain_exception_class() {
        let named =
            b"Picked up JAVA_TOOL_OPTIONS: -Dx=y\nPQTandem refused: InvalidKeySpecException\n";
        assert_eq!(refusal(named), "InvalidKeySpecException");
        for other in [
            &b""[..],
            b"PQTandem refused: \n",
            b"PQTandem refused: /home/user/key file\n",
        ] {
            assert_eq!(
                refusal(other),
                "The JDK provider refused the peer's artifact."
            );
        }
    }
}
