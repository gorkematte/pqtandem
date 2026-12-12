//! Bidirectional signature and KEM tests between two locally installed OpenSSL CLIs.
//!
//! A row is `incompatible` when the side that consumed the peer's public key,
//! signature or ciphertext refused it or reached a different result. A failure on
//! the side that owns the key, a crash, or a process stopped at the time limit is
//! an `error`: it says nothing about the peer.
use crate::catalog::{Profile, ProfileKind};
use crate::process::{self, RunError};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    Pass,
    Incompatible,
    Unsupported,
    Error,
}

#[derive(Debug, Serialize)]
pub struct ProbeRow {
    pub algorithm: String,
    pub from: &'static str,
    pub to: &'static str,
    pub status: ProbeStatus,
    pub stage: &'static str,
    pub detail: Option<String>,
}

#[derive(Default, Debug, Serialize)]
pub struct ProbeSummary {
    pub pass: usize,
    pub incompatible: usize,
    pub unsupported: usize,
    pub error: usize,
}

#[derive(Debug, Serialize)]
pub struct ProbeReport {
    pub schema_version: u32,
    pub operation: &'static str,
    pub left_version: Option<String>,
    pub right_version: Option<String>,
    /// SHA-256 of the executable file launched on each side, when a path to it was
    /// supplied. It identifies that file only, not the libraries or providers it loads.
    pub left_executable_sha256: Option<String>,
    pub right_executable_sha256: Option<String>,
    /// Providers on each side that advertise at least one requested profile.
    pub left_providers: Vec<String>,
    pub right_providers: Vec<String>,
    /// Both sides name one executable, or two files with identical contents. Such a
    /// run is a self-test, not an exchange between two installations.
    pub same_executable: bool,
    pub summary: ProbeSummary,
    pub rows: Vec<ProbeRow>,
}

impl ProbeReport {
    /// Zero requires every requested direction to pass. Incomplete evidence takes
    /// priority over incompatibility; individual results remain available in `rows`.
    pub fn exit_code(&self) -> i32 {
        if self.rows.is_empty() || self.summary.error + self.summary.unsupported > 0 {
            2
        } else if self.summary.incompatible > 0 {
            1
        } else {
            0
        }
    }
}

#[derive(Debug)]
pub(crate) struct Failure(ProbeStatus, &'static str, String);
pub(crate) type Result<T> = std::result::Result<T, Failure>;

impl Failure {
    pub(crate) fn error(stage: &'static str, detail: impl Into<String>) -> Self {
        Self(ProbeStatus::Error, stage, detail.into())
    }

    pub(crate) fn incompatible(stage: &'static str, detail: impl Into<String>) -> Self {
        Self(ProbeStatus::Incompatible, stage, detail.into())
    }
}

/// What a consumer concluded about a signature it was given.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accepted,
    Rejected,
    /// The consumer stopped with a failing exit before it reached a verdict.
    Unusable(Option<String>),
}

fn launch(bin: &Path, dir: Option<&Path>, args: &[&str], stage: &'static str) -> Result<Output> {
    let mut command = Command::new(bin);
    command.args(args);
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    process::output(&mut command).map_err(|err| match err {
        RunError::Launch(_) => Failure::error(stage, "Could not launch OpenSSL."),
        RunError::TimedOut => Failure::error(stage, "OpenSSL exceeded the time limit."),
    })
}

fn text_output(executable: &Path, args: &[&str]) -> Option<String> {
    let output = launch(executable, None, args, "inspect").ok()?;
    if !output.status.success() || output.stdout.len() > 1024 * 1024 {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

/// Advertised algorithm names, each with the providers that offer it.
type Inventory = BTreeMap<String, BTreeSet<String>>;

fn inventory_providers(inventory: &str) -> Inventory {
    let mut names = Inventory::new();
    for line in inventory.lines() {
        // OpenSSL labels each listed implementation with its configured provider.
        let Some((aliases, provider)) = line.split_once('@') else {
            continue;
        };
        let provider = provider.trim();
        for alias in aliases.split(['{', '}', ',']).map(str::trim) {
            if !alias.is_empty() {
                let providers = names.entry(alias.to_ascii_uppercase()).or_default();
                if !provider.is_empty() && provider.len() <= 64 && provider.is_ascii() {
                    providers.insert(provider.to_owned());
                }
            }
        }
    }
    names
}

pub(crate) struct Endpoint {
    bin: PathBuf,
    version: Option<String>,
    executable_sha256: Option<String>,
    signatures: Option<Inventory>,
    kems: Option<Inventory>,
}

impl Endpoint {
    pub(crate) fn inspect(executable: &Path) -> Self {
        // Resolve relative executable paths before changing a child process's cwd.
        // A bare command name is left for the operating system to find, so the file
        // it selects is unknown here and has no recorded digest.
        let has_path = executable.components().count() > 1;
        let bin = if has_path {
            std::path::absolute(executable).unwrap_or_else(|_| executable.to_owned())
        } else {
            executable.to_owned()
        };
        let executable_sha256 = has_path.then(|| process::file_sha256(&bin).ok()).flatten();
        let version = text_output(&bin, &["version"])
            .and_then(|s| s.lines().next().map(str::trim).map(str::to_owned))
            .filter(|s| s.starts_with("OpenSSL ") && s.len() <= 512);
        let inventory = |option| {
            version.as_ref()?;
            text_output(&bin, &["list", option]).map(|s| inventory_providers(&s))
        };
        let signatures = inventory("-signature-algorithms");
        let kems = inventory("-kem-algorithms");
        Self {
            bin,
            version,
            executable_sha256,
            signatures,
            kems,
        }
    }

    fn inventory(&self, profile: &Profile) -> &Option<Inventory> {
        match profile.kind {
            ProfileKind::Signature => &self.signatures,
            ProfileKind::Kem => &self.kems,
        }
    }
}

pub(crate) trait Backend {
    fn version(&self) -> Option<&str>;
    fn executable_sha256(&self) -> Option<&str>;
    fn providers(&self, profiles: &[Profile]) -> BTreeSet<String>;
    fn listed(&self, profile: &Profile, side: &'static str) -> Result<bool>;
    fn generate(&self, profile: &Profile, dir: &Path) -> Result<()>;
    fn sign(&self, profile: &Profile, dir: &Path) -> Result<()>;
    fn verify(&self, profile: &Profile, dir: &Path, message: &str) -> Result<Verdict>;
    fn encapsulate(&self, profile: &Profile, dir: &Path) -> Result<()>;
    fn decapsulate(&self, profile: &Profile, dir: &Path) -> Result<()>;
}

impl Backend for Endpoint {
    fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    fn executable_sha256(&self) -> Option<&str> {
        self.executable_sha256.as_deref()
    }

    fn providers(&self, profiles: &[Profile]) -> BTreeSet<String> {
        profiles
            .iter()
            .filter_map(|profile| {
                self.inventory(profile)
                    .as_ref()?
                    .get(&profile.name.to_ascii_uppercase())
            })
            .flatten()
            .cloned()
            .collect()
    }

    fn listed(&self, profile: &Profile, side: &'static str) -> Result<bool> {
        if self.version.is_none() {
            return Err(Failure::error("version", side));
        }
        Ok(self
            .inventory(profile)
            .as_ref()
            .ok_or(Failure::error("list_algorithms", side))?
            .contains_key(&profile.name.to_ascii_uppercase()))
    }

    fn generate(&self, profile: &Profile, dir: &Path) -> Result<()> {
        run(
            &self.bin,
            dir,
            &[
                "genpkey",
                "-algorithm",
                &profile.name,
                "-out",
                "private.pem",
            ],
            "generate_key",
        )?;
        check_artifact(&dir.join("private.pem"), "generate_key")?;
        run(
            &self.bin,
            dir,
            &[
                "pkey",
                "-in",
                "private.pem",
                "-pubout",
                "-outform",
                "DER",
                "-out",
                "public.der",
            ],
            "export_public",
        )
    }

    fn sign(&self, _: &Profile, dir: &Path) -> Result<()> {
        run(
            &self.bin,
            dir,
            &[
                "pkeyutl",
                "-sign",
                "-rawin",
                "-inkey",
                "private.pem",
                "-in",
                "message.bin",
                "-out",
                "signature.bin",
            ],
            "sign",
        )
    }

    fn verify(&self, _: &Profile, dir: &Path, message: &str) -> Result<Verdict> {
        let args = [
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            "public.der",
            "-sigfile",
            "signature.bin",
            "-in",
            message,
        ];
        let output = launch(&self.bin, Some(dir), &args, "verify_signature")?;
        let code = output.status.code();
        Ok(match verdict(code, &output.stdout) {
            Some(true) => Verdict::Accepted,
            Some(false) => Verdict::Rejected,
            None if refused(code) => Verdict::Unusable(process::diagnostic(&output.stderr)),
            None => {
                return Err(Failure::error(
                    "verify_signature",
                    "No signature verdict from OpenSSL.",
                ));
            }
        })
    }

    fn encapsulate(&self, _: &Profile, dir: &Path) -> Result<()> {
        consume(
            &self.bin,
            dir,
            &[
                "pkeyutl",
                "-encap",
                "-pubin",
                "-keyform",
                "DER",
                "-inkey",
                "public.der",
                "-out",
                "ciphertext.bin",
                "-secret",
                "sender.secret",
            ],
            "encapsulate",
        )
    }

    fn decapsulate(&self, _: &Profile, dir: &Path) -> Result<()> {
        // The private key is this side's own. Once it loads, a failure in the next
        // step is about the peer's ciphertext.
        run(
            &self.bin,
            dir,
            &["pkey", "-in", "private.pem", "-noout"],
            "load_private",
        )?;
        consume(
            &self.bin,
            dir,
            &[
                "pkeyutl",
                "-decap",
                "-inkey",
                "private.pem",
                "-in",
                "ciphertext.bin",
                "-secret",
                "recipient.secret",
            ],
            "decapsulate",
        )
    }
}

/// An ordinary failing exit, as opposed to success, a crash or a stop by signal.
fn refused(code: Option<i32>) -> bool {
    matches!(code, Some(1..=255))
}

/// Run an operation on material this endpoint created itself. A failure here says
/// nothing about the peer, so the test is inconclusive.
fn run(bin: &Path, dir: &Path, args: &[&str], stage: &'static str) -> Result<()> {
    let output = launch(bin, Some(dir), args, stage)?;
    if !output.status.success() {
        return Err(Failure::error(
            stage,
            "OpenSSL could not complete this operation.",
        ));
    }
    Ok(())
}

/// Run an operation on an artifact made by the other endpoint. An ordinary failing
/// exit means this installation could not use that artifact.
fn consume(bin: &Path, dir: &Path, args: &[&str], stage: &'static str) -> Result<()> {
    let output = launch(bin, Some(dir), args, stage)?;
    let code = output.status.code();
    if code == Some(0) {
        Ok(())
    } else if refused(code) {
        Err(Failure::incompatible(
            stage,
            process::diagnostic(&output.stderr)
                .unwrap_or_else(|| "OpenSSL could not use the peer's artifact.".into()),
        ))
    } else {
        Err(Failure::error(
            stage,
            "OpenSSL stopped before it completed this operation.",
        ))
    }
}

// The largest signature in the supported FIPS profiles is below 50 KiB. Check
// every generated artifact before it becomes another process's input.
fn check_artifact(path: &Path, stage: &'static str) -> Result<()> {
    let metadata = fs::metadata(path).map_err(|_| Failure::error(stage, "Missing output."))?;
    if !metadata.is_file() || !(1..=65_536).contains(&metadata.len()) {
        return Err(Failure::error(stage, "Unexpected output size."));
    }
    Ok(())
}

fn verdict(status: Option<i32>, stdout: &[u8]) -> Option<bool> {
    let message = std::str::from_utf8(stdout).ok()?.trim();
    match (status, message) {
        (Some(0), "Signature Verified Successfully") => Some(true),
        (Some(1), "Signature Verification Failure") => Some(false),
        _ => None,
    }
}

fn signature(owner: &dyn Backend, peer: &dyn Backend, dir: &Path, profile: &Profile) -> Result<()> {
    fs::write(dir.join("message.bin"), b"PQTandem signature test")
        .and_then(|_| fs::write(dir.join("changed.bin"), b"PQTandem Signature test"))
        .map_err(|_| Failure::error("write_message", "Could not write test messages."))?;
    owner.sign(profile, dir)?;
    check_artifact(&dir.join("signature.bin"), "sign")?;
    match peer.verify(profile, dir, "message.bin")? {
        Verdict::Accepted => {}
        Verdict::Rejected => {
            return Err(Failure::incompatible(
                "verify_signature",
                "The peer rejected the signature.",
            ));
        }
        Verdict::Unusable(detail) => {
            return Err(Failure::incompatible(
                "verify_signature",
                detail.unwrap_or_else(|| {
                    "The peer could not use the public key or signature.".into()
                }),
            ));
        }
    }
    // The control passes only on an explicit rejection of the changed message.
    match peer.verify(profile, dir, "changed.bin")? {
        Verdict::Rejected => Ok(()),
        Verdict::Accepted => Err(Failure::incompatible(
            "reject_changed_message",
            "The peer accepted a changed message.",
        )),
        Verdict::Unusable(_) => Err(Failure::error(
            "reject_changed_message",
            "No signature verdict for the changed message.",
        )),
    }
}

fn read_secret(path: &Path, stage: &'static str) -> Result<[u8; 32]> {
    let read = || -> io::Result<Option<[u8; 32]>> {
        let mut bytes = [0; 32];
        let mut file = fs::File::open(path)?;
        file.read_exact(&mut bytes)?;
        Ok((file.read(&mut [0])? == 0).then_some(bytes))
    };
    read()
        .ok()
        .flatten()
        .ok_or(Failure::error(stage, "Expected a 32-byte ML-KEM secret."))
}

fn exchange(owner: &dyn Backend, peer: &dyn Backend, dir: &Path, profile: &Profile) -> Result<()> {
    owner.generate(profile, dir)?;
    check_artifact(&dir.join("public.der"), "export_public")?;
    if profile.kind == ProfileKind::Signature {
        return signature(owner, peer, dir, profile);
    }
    peer.encapsulate(profile, dir)?;
    check_artifact(&dir.join("ciphertext.bin"), "encapsulate")?;
    let sender = read_secret(&dir.join("sender.secret"), "encapsulate")?;
    owner.decapsulate(profile, dir)?;
    let recipient = read_secret(&dir.join("recipient.secret"), "decapsulate")?;
    if sender != recipient {
        return Err(Failure::incompatible(
            "compare_secrets",
            "The shared secrets differ.",
        ));
    }
    Ok(())
}

fn direction(
    owner: &dyn Backend,
    peer: &dyn Backend,
    from: &'static str,
    to: &'static str,
    profile: &Profile,
) -> Result<()> {
    let owner_listed = owner.listed(profile, from)?;
    let peer_listed = peer.listed(profile, to)?;
    if !owner_listed || !peer_listed {
        let side = match (owner_listed, peer_listed) {
            (false, false) => "both",
            (false, true) => from,
            _ => to,
        };
        return Err(Failure(ProbeStatus::Unsupported, "not_listed", side.into()));
    }
    let mut builder = tempfile::Builder::new();
    builder.prefix("pqtandem-openssl-");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    let dir = builder
        .tempdir()
        .map_err(|_| Failure::error("workspace", "Could not create temporary directory."))?;
    let result = exchange(owner, peer, dir.path(), profile);
    let removed = dir.close();
    // A failed exchange is the result to report. A process stopped at the time limit
    // can leave a descendant that still holds the directory.
    result?;
    removed.map_err(|_| Failure::error("cleanup", "Could not remove temporary test files."))
}

/// Exercise every selected profile in both directions. `from` is the creator
/// of the fresh key pair. For KEMs the peer encapsulates to its public key.
/// Paths name trusted OpenSSL executables. The CLIs use their configured providers.
///
/// Only public keys, signatures and ciphertexts cross between the two sides. A
/// private key stays with the installation that generated it.
pub fn probe_openssl(left: &Path, right: &Path, profiles: &[Profile]) -> ProbeReport {
    let left = Endpoint::inspect(left);
    let right = Endpoint::inspect(right);
    let mut report = probe_pair(&left, &right, ["left", "right"], profiles, "probe-openssl");
    // One command name on both sides selects one file, even though its digest is unknown.
    report.same_executable |= left.bin == right.bin;
    report
}

pub(crate) fn probe_pair(
    left: &dyn Backend,
    right: &dyn Backend,
    labels: [&'static str; 2],
    profiles: &[Profile],
    operation: &'static str,
) -> ProbeReport {
    let mut rows = Vec::new();
    let mut summary = ProbeSummary::default();
    for profile in profiles {
        for (owner, peer, from, to) in [
            (left, right, labels[0], labels[1]),
            (right, left, labels[1], labels[0]),
        ] {
            let (status, stage, detail) = match direction(owner, peer, from, to, profile) {
                Ok(()) => (ProbeStatus::Pass, "complete", None),
                Err(Failure(status, stage, detail)) => (status, stage, Some(detail)),
            };
            match status {
                ProbeStatus::Pass => summary.pass += 1,
                ProbeStatus::Incompatible => summary.incompatible += 1,
                ProbeStatus::Unsupported => summary.unsupported += 1,
                ProbeStatus::Error => summary.error += 1,
            }
            rows.push(ProbeRow {
                algorithm: profile.name.clone(),
                from,
                to,
                status,
                stage,
                detail,
            });
        }
    }
    let (left_digest, right_digest) = (left.executable_sha256(), right.executable_sha256());
    ProbeReport {
        schema_version: 1,
        operation,
        left_version: left.version().map(str::to_owned),
        right_version: right.version().map(str::to_owned),
        left_executable_sha256: left_digest.map(str::to_owned),
        right_executable_sha256: right_digest.map(str::to_owned),
        left_providers: left.providers(profiles).into_iter().collect(),
        right_providers: right.providers(profiles).into_iter().collect(),
        same_executable: left_digest.is_some() && left_digest == right_digest,
        summary,
        rows,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inventory_recognizes_exact_advertised_aliases() {
        let names = inventory_providers(
            "  { 1.2.3, ML-DSA-65, id-ml-dsa-65 } @ default\n  ED25519 @ custom\n  ML-DSA-65 @ other\n",
        );
        assert!(names.contains_key("ML-DSA-65"));
        assert!(names.contains_key("ED25519"));
        assert!(!names.contains_key("ML-DSA"));
        assert!(!names.contains_key("DEFAULT"));
        let providers: Vec<_> = names["ML-DSA-65"].iter().map(String::as_str).collect();
        assert_eq!(providers, ["default", "other"]);
        assert_eq!(names["ID-ML-DSA-65"].len(), 1);
    }

    #[test]
    fn secret_validation_checks_size_before_comparison() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secret");
        for size in [0, 31, 32, 33, 65537] {
            fs::write(&file, vec![0xab; size]).unwrap();
            assert_eq!(read_secret(&file, "decapsulate").is_ok(), size == 32);
        }
    }

    #[test]
    fn negative_control_requires_an_actual_signature_verdict() {
        assert_eq!(verdict(Some(1), b""), None);
        assert_eq!(verdict(Some(1), b"unknown option"), None);
        assert_eq!(verdict(Some(0), b"Signature Verification Failure"), None);
        assert_eq!(
            verdict(Some(1), b"Signature Verification Failure\n"),
            Some(false)
        );
        assert_eq!(
            verdict(Some(0), b"Signature Verified Successfully\r\n"),
            Some(true)
        );
    }

    #[test]
    fn missing_executable_is_inconclusive_in_both_directions() {
        let dir = tempfile::tempdir().unwrap();
        let (bin, other) = (dir.path().join("missing"), dir.path().join("absent"));
        let profiles = crate::catalog::fips_profiles();
        let report = probe_openssl(&bin, &other, &profiles[..1]);
        assert_eq!(report.exit_code(), 2);
        assert_eq!(report.summary.error, 2);
        assert!(report.rows.iter().all(|r| r.stage == "version"));
        assert!(report.left_version.is_none());
        assert!(report.left_executable_sha256.is_none());
        assert!(report.left_providers.is_empty());
        assert!(!report.same_executable);
    }

    #[test]
    fn one_file_on_both_sides_is_marked_as_a_self_test() {
        let dir = tempfile::tempdir().unwrap();
        let (one, two) = (dir.path().join("one"), dir.path().join("two"));
        fs::write(&one, b"same bytes").unwrap();
        fs::write(&two, b"other bytes").unwrap();
        let profiles = crate::catalog::fips_profiles();
        let same = probe_openssl(&one, &one, &profiles[..1]);
        assert!(same.same_executable);
        assert_eq!(same.left_executable_sha256, same.right_executable_sha256);
        let different = probe_openssl(&one, &two, &profiles[..1]);
        assert!(!different.same_executable);
        assert_eq!(
            different.left_executable_sha256.as_deref().map(str::len),
            Some(64)
        );
        // Two copies of one file are the same executable. So is one command name
        // given twice, although a bare name has no recorded digest.
        fs::copy(&one, &two).unwrap();
        assert!(probe_openssl(&one, &two, &profiles[..1]).same_executable);
        let bare = Path::new("pqtandem-absent-openssl");
        let named = probe_openssl(bare, bare, &profiles[..1]);
        assert!(named.same_executable && named.left_executable_sha256.is_none());
    }

    // The test harness itself stands in for a provider CLI: it exits with a failure
    // and one line on standard error when it is given an option it does not know.
    #[test]
    fn a_failing_consumer_is_incompatible_and_a_failing_owner_is_inconclusive() {
        let bin = std::env::current_exe().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let unknown = ["--no-such-option"];
        let Failure(status, stage, detail) =
            consume(&bin, dir.path(), &unknown, "encapsulate").unwrap_err();
        assert_eq!((status, stage), (ProbeStatus::Incompatible, "encapsulate"));
        assert!(detail.contains("no-such-option"), "{detail}");
        let Failure(status, stage, _) = run(&bin, dir.path(), &unknown, "sign").unwrap_err();
        assert_eq!((status, stage), (ProbeStatus::Error, "sign"));
        assert!(consume(&bin, dir.path(), &["--list"], "encapsulate").is_ok());
    }

    #[test]
    fn only_an_ordinary_failing_exit_counts_as_a_refusal() {
        assert!(refused(Some(1)) && refused(Some(255)));
        // Success, a stop by signal and a Windows crash status are not refusals.
        assert!(!refused(Some(0)) && !refused(None) && !refused(Some(-1_073_741_819)));
    }
}
