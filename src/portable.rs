use crate::jdk::{adapter_workspace, error, run_adapter};
use crate::{Observation, Status};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::Path;

const PROFILE: &str = "mldsa-public-signature-v2";
const LEGACY_PROFILE: &str = "mldsa-public-signature-v1";
const ALGORITHM: &str = "ML-DSA-65";
const MESSAGE: &str = "PQTandem interoperability test v2";
const LEGACY_MESSAGE: &str = "post-quantum-lib interoperability test v1";
const MAX_PACKAGE_BYTES: usize = 32 * 1024;
const RAW_KEY_BYTES: usize = 1952;
const SIGNATURE_BYTES: usize = 3309;
// RFC 9881: DER SEQUENCE of id-ml-dsa-65 (absent parameters) and a BIT STRING
// containing 1952 raw public-key octets, with zero unused bits.
const SPKI_HEADER: &[u8] = &[
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03,
    0x12, 0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// Self-reported provenance from the creator of the package.
/// Signature verification checks the test message, not these labels.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredProducer {
    pub java_version: String,
    pub provider: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicCase {
    schema_version: u32,
    profile: String,
    algorithm: String,
    message: String,
    declared_producer: DeclaredProducer,
    public_key_spki_base64: String,
    signature_base64: String,
}

/// Result of exporting or verifying a public signature fixture.
#[derive(Debug, Serialize)]
pub struct CaseReport {
    pub schema_version: u32,
    pub operation: &'static str,
    pub status: Status,
    /// SHA-256 of the exact JSON file bytes; changes to formatting change the ID.
    pub case_sha256: Option<String>,
    /// Labels declared in the package. The verifier identity is in `observation`.
    pub declared_producer: Option<DeclaredProducer>,
    pub observation: Observation,
}

impl CaseReport {
    /// 0 on success, 1 for a rejected signature/key, 2 for an inconclusive test.
    pub fn exit_code(&self) -> i32 {
        match self.status {
            Status::Pass => 0,
            Status::Incompatible => 1,
            Status::Error => 2,
        }
    }
}

#[derive(Default)]
struct Evidence {
    digest: Option<String>,
    producer: Option<DeclaredProducer>,
}

impl Evidence {
    fn report(self, operation: &'static str, result: Result<Observation, Failure>) -> CaseReport {
        let observation = result.unwrap_or_else(|f| error(f.stage, f.detail));
        CaseReport {
            schema_version: 1,
            operation,
            status: observation.checked_status(),
            case_sha256: self.digest,
            declared_producer: self.producer,
            observation,
        }
    }
}

struct Failure {
    stage: &'static str,
    detail: String,
}

impl Failure {
    fn invalid(detail: &str) -> Self {
        Self {
            stage: "validate_case",
            detail: detail.into(),
        }
    }

    fn io(stage: &'static str, err: io::Error) -> Self {
        Self {
            stage,
            detail: format!("I/O error: {}", err.kind()),
        }
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn read_limited(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let info = fs::metadata(path)?;
    if !info.is_file() || info.len() > limit as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Expected a bounded regular file.",
        ));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "File exceeded the limit.",
        ));
    }
    Ok(bytes)
}

fn validate_key_and_signature(key: &[u8], signature: &[u8]) -> Result<(), Failure> {
    if key.len() != SPKI_HEADER.len() + RAW_KEY_BYTES || !key.starts_with(SPKI_HEADER) {
        return Err(Failure::invalid(
            "Expected an RFC 9881 ML-DSA-65 DER SubjectPublicKeyInfo.",
        ));
    }
    if signature.len() != SIGNATURE_BYTES {
        return Err(Failure::invalid(
            "Expected a 3309-byte ML-DSA-65 signature.",
        ));
    }
    Ok(())
}

fn validate_producer(producer: &DeclaredProducer) -> Result<(), Failure> {
    for label in [&producer.java_version, &producer.provider] {
        if label.trim().is_empty() || label.len() > 128 || label.chars().any(char::is_control) {
            return Err(Failure::invalid(
                "Producer labels must be nonempty text of at most 128 bytes.",
            ));
        }
    }
    Ok(())
}

struct ParsedCase {
    producer: DeclaredProducer,
    key: Vec<u8>,
    signature: Vec<u8>,
    verification_operation: &'static str,
}

fn parse_case(bytes: &[u8]) -> Result<ParsedCase, Failure> {
    let case: PublicCase = serde_json::from_slice(bytes)
        .map_err(|_| Failure::invalid("Invalid public case JSON or unexpected fields."))?;
    if case.schema_version != 1 || case.algorithm != ALGORITHM {
        return Err(Failure::invalid(
            "Unsupported case schema version or algorithm.",
        ));
    }
    let verification_operation = match (case.profile.as_str(), case.message.as_str()) {
        (PROFILE, MESSAGE) => "verify-public",
        (LEGACY_PROFILE, LEGACY_MESSAGE) => "verify-public-v1",
        _ => {
            return Err(Failure::invalid(
                "Unsupported profile and test message pair.",
            ));
        }
    };
    validate_producer(&case.declared_producer)?;
    let key = STANDARD
        .decode(case.public_key_spki_base64)
        .map_err(|_| Failure::invalid("Invalid public-key base64."))?;
    let signature = STANDARD
        .decode(case.signature_base64)
        .map_err(|_| Failure::invalid("Invalid signature base64."))?;
    validate_key_and_signature(&key, &signature)?;
    Ok(ParsedCase {
        producer: case.declared_producer,
        key,
        signature,
        verification_operation,
    })
}

fn write_new(output: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    file.write_all(bytes)?;
    file.persist_noclobber(output)?;
    Ok(())
}

fn produce(jdk: &Path, output: &Path, evidence: &mut Evidence) -> Result<Observation, Failure> {
    let dir = adapter_workspace().map_err(|e| Failure::io("workspace", e))?;
    let path = dir.path();
    let observation = run_adapter(jdk, &path.join("PqcCase.java"), "export-public", path);
    if observation.checked_status() != Status::Pass {
        return Ok(observation);
    }
    let producer = DeclaredProducer {
        java_version: observation.java_version.clone().unwrap_or_default(),
        provider: observation.provider.clone().unwrap_or_default(),
    };
    validate_producer(&producer)?;
    let key = read_limited(&path.join("public.spki"), SPKI_HEADER.len() + RAW_KEY_BYTES)
        .map_err(|e| Failure::io("export_case", e))?;
    let signature = read_limited(&path.join("signature.bin"), SIGNATURE_BYTES)
        .map_err(|e| Failure::io("export_case", e))?;
    validate_key_and_signature(&key, &signature)?;
    let case = PublicCase {
        schema_version: 1,
        profile: PROFILE.into(),
        algorithm: ALGORITHM.into(),
        message: MESSAGE.into(),
        declared_producer: producer.clone(),
        public_key_spki_base64: STANDARD.encode(key),
        signature_base64: STANDARD.encode(signature),
    };
    let mut bytes = serde_json::to_vec_pretty(&case)
        .map_err(|_| Failure::invalid("Could not encode public case."))?;
    bytes.push(b'\n');
    write_new(output, &bytes).map_err(|e| Failure::io("write_case", e))?;
    evidence.digest = Some(digest(&bytes));
    evidence.producer = Some(producer);
    Ok(observation)
}

/// Create a fresh public fixture with a trusted JDK and write it to a new path.
/// The package includes the fixed message, signature, public key and producer labels.
pub fn export_case(jdk: &Path, output: &Path) -> CaseReport {
    let mut evidence = Evidence::default();
    let result = produce(jdk, output, &mut evidence);
    evidence.report("export-case", result)
}

fn verify(jdk: &Path, input: &Path, evidence: &mut Evidence) -> Result<Observation, Failure> {
    let bytes = read_limited(input, MAX_PACKAGE_BYTES).map_err(|e| Failure::io("read_case", e))?;
    evidence.digest = Some(digest(&bytes));
    let case = parse_case(&bytes)?;
    evidence.producer = Some(case.producer);
    let dir = adapter_workspace().map_err(|e| Failure::io("workspace", e))?;
    let path = dir.path();
    fs::write(path.join("public.spki"), case.key).map_err(|e| Failure::io("workspace", e))?;
    fs::write(path.join("signature.bin"), case.signature)
        .map_err(|e| Failure::io("workspace", e))?;
    Ok(run_adapter(
        jdk,
        &path.join("PqcCase.java"),
        case.verification_operation,
        path,
    ))
}

/// Validate a public fixture's schema, then verify its signature using the given JDK.
/// The local adapter executes only the built-in case and uses no private key.
pub fn verify_case(jdk: &Path, input: &Path) -> CaseReport {
    let mut evidence = Evidence::default();
    let result = verify(jdk, input, &mut evidence);
    evidence.report("verify-case", result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn fixture_json() -> Value {
        let mut key = SPKI_HEADER.to_vec();
        key.resize(SPKI_HEADER.len() + RAW_KEY_BYTES, 0);
        json!({
            "schema_version": 1, "profile": PROFILE, "algorithm": ALGORITHM, "message": MESSAGE,
            "declared_producer": {"java_version":"test-jdk","provider":"test-provider"},
            "public_key_spki_base64": STANDARD.encode(key),
            "signature_base64": STANDARD.encode(vec![0; SIGNATURE_BYTES]),
        })
    }

    #[test]
    fn rejects_fields_and_formats_outside_the_public_profile() {
        for (key, invalid) in [
            ("schema_version", json!(2)),
            ("profile", json!("unknown")),
            ("algorithm", json!("ML-DSA-44")),
            ("message", json!("another message")),
            ("private_key", json!("unexpected")),
            (
                "declared_producer",
                json!({"java_version":"25", "provider":"SUN", "secret":"x"}),
            ),
            (
                "declared_producer",
                json!({"java_version":"", "provider":"SUN"}),
            ),
            ("signature_base64", json!("AQ==")),
            ("public_key_spki_base64", json!("/!")),
        ] {
            let mut fixture = fixture_json();
            fixture[key] = invalid;
            let bytes = serde_json::to_vec(&fixture).unwrap();
            assert!(parse_case(&bytes).is_err(), "accepted invalid {key}");
        }
    }

    #[test]
    fn distinguishes_invalid_spki_from_a_signature_that_needs_verification() {
        let fixture = fixture_json();
        let bytes = serde_json::to_vec(&fixture).unwrap();
        let mut case = parse_case(&bytes).ok().unwrap();
        assert_eq!(case.producer.provider, "test-provider");
        assert_eq!(case.signature.len(), SIGNATURE_BYTES);
        // Change the ML-DSA OID without changing the DER's total length.
        case.key[16] ^= 1;
        assert!(validate_key_and_signature(&case.key, &case.signature).is_err());
    }

    #[test]
    fn file_digest_tracks_exact_bytes_and_input_limit_is_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("case.json");
        fs::write(&path, b"abc").unwrap();
        let malformed = verify_case(dir.path(), &path);
        assert_eq!(malformed.observation.stage, "validate_case");
        assert_eq!(malformed.exit_code(), 2);
        assert_eq!(
            malformed.case_sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        fs::write(&path, vec![0; MAX_PACKAGE_BYTES + 1]).unwrap();
        let oversized = verify_case(dir.path(), &path);
        assert_eq!(oversized.observation.stage, "read_case");
        assert!(oversized.case_sha256.is_none());
    }

    #[test]
    fn publishing_a_second_file_preserves_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("case.json");
        write_new(&target, b"first").unwrap();
        assert_eq!(
            write_new(&target, b"second").unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(target).unwrap(), b"first");
    }
}
