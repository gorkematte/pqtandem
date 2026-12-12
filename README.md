# PQTandem

PQTandem is an offline Rust library and CLI for answering two questions. Which post-quantum schemes exist, and which operations actually work with the implementations a team runs? It catalogs public-key encryption and key establishment schemes, digital signatures and stateful signatures. The probes run the installed cryptographic implementations and return JSON evidence.

## Choose the evidence you need

| Command | Question answered | Requirements |
| --- | --- | --- |
| `catalog` | Which schemes, standards, submissions and parameter sets are recorded? | PQTandem alone. Each family has a status and sources. |
| `probe-openssl` | Can two OpenSSL installations exchange signatures or encapsulate and recover the same 32-byte secret? | Two OpenSSL CLI paths. Runs all 18 final FIPS 203/204/205 parameter sets in both directions, or one selected profile. |
| `probe-jdk-openssl` | Can Java and OpenSSL verify each other's ML-DSA signatures and reach the same ML-KEM secret from each other's public keys and ciphertexts? | A full modern JDK and an OpenSSL CLI with the algorithms available. Three ML-DSA and three ML-KEM parameter sets, in both directions. Private keys do not cross. |
| `probe-oqs` | Which KEM and stateless signature identifiers actually work in this liboqs build? Can it verify known stateful signatures? | Python 3.9+, a C compiler, a trusted liboqs shared library and its matching development headers. If the build enables stateful signatures, pass one or more `--stateful-vectors` directories for public verification, or `--skip-stateful` to leave them out. |
| `probe-stateful` | Can this Bouncy Castle build sign and verify with representative LMS, HSS, XMSS and XMSS^MT configurations? | Full JDK and a trusted bcprov JAR. Each test generates a fresh key, signs one message, verifies it and tries a changed message. |
| `compare`, `export-case`, `verify-case` | Can one JDK use the other JDK's ML-DSA-65 keys, or can a peer verify a public test file offline? | Two full JDKs for the local comparison or one per host for the public file. |

Install the command-line tool with `cargo install pqtandem --locked`. From a checkout, build with `cargo build --locked --release` and use the resulting binary under `target/release` (`pqtandem.exe` on Windows). The examples below assume the binary is on your PATH. Replace each provider path with your installation.

```sh
pqtandem catalog > catalog.json
pqtandem probe-openssl --left /opt/openssl-3.5/bin/openssl --right /opt/openssl-4.1/bin/openssl
pqtandem probe-openssl --left /usr/bin/openssl --right /opt/openssl-4.1/bin/openssl --algorithm ML-KEM-768
pqtandem probe-jdk-openssl --jdk /opt/jdk-25 --openssl /opt/openssl-3.5/bin/openssl
pqtandem probe-oqs --python python3 --library /opt/oqs/lib/liboqs.so --include /opt/oqs/include --jobs 4
pqtandem probe-stateful --jdk /opt/jdk-25 --bc-jar /opt/bc/bcprov-jdk18on-1.87.jar
```

### What the catalog covers

The 12 December 2026 snapshot includes the 69 original NIST first-round submissions, the 40 additional signature submissions, selected, merged and withdrawn names, final FIPS families, stateful hash-based families, and selected ISO/IEC and Korean KpqC schemes. The original submission and its final standardized successor have separate records when their names or specifications differ. Each family record includes its sources. The finite snapshot can be extended independently of the adapters. [NIST PQC process](https://csrc.nist.gov/projects/post-quantum-cryptography/post-quantum-cryptography-standardization) · [NIST additional signatures](https://csrc.nist.gov/projects/pqc-dig-sig/round-3-additional-signatures)

The final parameter sets comprise ML-KEM-512/768/1024, ML-DSA-44/65/87 and 12 SLH-DSA combinations of SHA2 or SHAKE, 128/192/256 and the small/fast variants. Six limited-use SLH draft profiles are listed separately. The bidirectional signature probe checks a valid signature and rejection of a changed message. The KEM probe generates a fresh key pair, asks the peer to encapsulate to its public key, then decapsulates with the owner and compares the two secrets. Only public keys, signatures and ciphertexts cross between the two sides. Each private key is used by the installation that generated it, so these two probes do not show whether one side can import the other's private keys. Reports omit secret material. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)

### Reading a result

Every test report names the PQTandem version that wrote it and the UTC time the run started. OpenSSL reports identify both executable versions and record each algorithm and direction.

| Row status | Meaning |
| --- | --- |
| `pass` | Every step completed, including rejection of a changed message. |
| `incompatible` | The side that received the peer's public key, signature or ciphertext refused it or reached a different result. `stage` names the step. `detail` gives the reason: a fixed sentence, the first line of that tool's error output when the line names no absolute path, or the Java exception class. |
| `unsupported` | The profile is absent from a readable algorithm inventory. |
| `error` | The test is incomplete: a missing executable, a failure on the side that owns the key, a crash, or a process stopped at the time limit. It says nothing about the peer. |

Each provider process may run for 120 seconds. Change the limit with `--timeout <SECONDS>`. `probe-oqs` applies its own limit of 180 seconds to each profile. Only the process PQTandem started is stopped at the limit. If that process is a wrapper script, its own children can outlive it.

A version string does not tell two builds apart, so reports also identify the files. `probe-openssl` and `probe-jdk-openssl` record the SHA-256 of each executable given by path and the providers that advertise the requested profiles. A bare command name has no recorded digest. For a JDK the file is its `java` launcher. The digest covers the launched file only, not the libraries or providers it loads. `same_executable` is true when both sides are one file, and the command says so on standard error: such a run is a self-test. `probe-stateful` records the digest of the Bouncy Castle JAR and `probe-oqs` the digest of the liboqs library.

A legacy endpoint or a device behind a proprietary API needs evidence from that endpoint before its compatibility can be reported. The liboqs adapter provides single-build evidence for its own implementation identifiers, including experimental schemes and provider-specific variants. A row count in that report is a count of identifiers. An enabled stateful identifier without a vector is reported as `not_tested` and the run returns 2. Pass `--skip-stateful` to leave all of them out of a run that supplies no vectors. When an adapter cannot start, its own messages appear on standard error. They can name local paths, so they stay out of the JSON report. [Open Quantum Safe liboqs](https://openquantumsafe.org/liboqs/)

Across two reference liboqs 0.17.0 builds, 41 KEM identifiers passed encapsulation and decapsulation, 293 stateless signature identifiers passed signing and verification, and 70 stateful signature identifiers passed public verification. The seven two-level HSS fixtures with height-15 and height-20 W8 parents carry Bouncy Castle 1.87 signatures. Both providers rejected a changed message and a damaged signature on the child key. [Recorded results](examples/reports/README.md) · [Reproduce the seven HSS tests](examples/oqs-vectors/HSS.md)

## Why test both directions?

A service upgrades its JDK and writes a signing key. If the team rolls the service back, can the old JDK load that key and sign again? Both versions can support ML-DSA-65 and still disagree on how a private key is encoded. A successful public signature check answers only half that question.

The following results were observed with the stock Eclipse Temurin builds on Windows x64 and Ubuntu 24.04 x64 under WSL2. Every direction starts with a fresh test key pair.

| Producer → consumer | Requested private-key encoding | Observed result |
| --- | --- | --- |
| 25.0.3+9 → 25.0.4+7 | Provider default | The consumer verified the signature, imported the private key and signed again. |
| 25.0.4+7 → 25.0.3+9 | Provider default | The signature verified. Private-key import failed with `InvalidKeySpecException`. |
| 25.0.4+7 ↔ 25.0.4+7 | Provider default | Both directions passed. |
| 25.0.3+9 ↔ 25.0.4+7 | `expandedKey` | Both directions passed. |

JDK 25.0.4 changed the default inner encoding of an ML-DSA PKCS#8 private key from `expandedKey` to `seed`. The report records what each producer wrote: `expandedKey` from 25.0.3+9 and `seed` from 25.0.4+7. The recorded result applies to these builds, provider, algorithm and settings. [JDK release notes](https://www.oracle.com/java/technologies/javase/25-0-4-relnotes.html) · [Recorded comparison](examples/reports/temurin-25.0.3-25.0.4.json)

## Run from a checkout

Install Rust 1.93 or newer with Cargo. The package declares 1.93 as its minimum, and CI builds with 1.93.1. For the reference comparison, download both full Temurin JDKs and point the environment variables below to their extracted homes. After building the binary, the probes run locally and work offline. [Reference JDK 25.0.3+9](https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.3%2B9) · [Reference JDK 25.0.4+7](https://github.com/adoptium/temurin25-binaries/releases/tag/jdk-25.0.4%2B7)

```bash
export PQC_JDK_OLD=/path/to/jdk-25.0.3+9
export PQC_JDK_NEW=/path/to/jdk-25.0.4+7
cargo build --locked
cargo run --locked --quiet -- compare --left-jdk "$PQC_JDK_OLD" --right-jdk "$PQC_JDK_NEW"
```

In PowerShell, use the same JDKs and commands with PowerShell environment variables.

```powershell
$env:PQC_JDK_OLD = 'C:\jdks\jdk-25.0.3+9'
$env:PQC_JDK_NEW = 'C:\jdks\jdk-25.0.4+7'
cargo build --locked
cargo run --locked --quiet -- compare --left-jdk "$env:PQC_JDK_OLD" --right-jdk "$env:PQC_JDK_NEW"
```

`compare` launches each JDK in turn as producer and consumer. The producer signs a fixed message and writes a PKCS#8 private key and a SubjectPublicKeyInfo public key. The consumer verifies the signature, imports the private key, signs a different message and verifies it with the producer's public key. Each direction uses synthetic keys in a temporary directory. The command prints a JSON report. With the reference pair and default settings, expect exit code `1`.

## Verify across machines

For a software supplier and a customer running different environments, only one full JDK is needed on each side. The supplier exports a public case to a new file and transfers it byte-for-byte. The customer runs the second command using its own JDK.

```bash
# Producer
cargo run --locked --quiet -- export-case --jdk "$PQC_JDK_NEW" --out case.json

# Consumer, after receiving case.json
cargo run --locked --quiet -- verify-case --jdk "$PQC_JDK_OLD" --in case.json
```

Compare `case_sha256` in the two JSON receipts to confirm that both runs used identical bytes. The receiver observes whether its JDK can load the public key and verify the signature. The producer declares its own Java version and provider in the file. Exchange only the public case. Private-key import is tested locally by `compare`.

To try the exchange with one JDK, replay the bundled [public case](examples/public-case/case.json) and compare your receipt with the [Windows export receipt](examples/public-case/windows-export.json) and the [Ubuntu verification receipt](examples/public-case/ubuntu-verify.json). An earlier build wrote those two receipts, so they lack the version and start-time fields.

```bash
cargo run --locked --quiet -- verify-case --jdk "$PQC_JDK_OLD" --in examples/public-case/case.json
```

The portable case is UTF-8 JSON with `schema_version` 1. The current export profile is `mldsa-public-signature-v2`. The signature covers exactly the ASCII bytes of `PQTandem interoperability test v2`, without a trailing newline. The verifier also accepts the original `mldsa-public-signature-v1` profile and its original message. `public_key_spki_base64` contains DER SubjectPublicKeyInfo and `signature_base64` contains the signature, both in standard Base64. The file is limited to 32 KiB. Reformatting the JSON changes its file digest. [ML-DSA public key format](https://www.rfc-editor.org/rfc/rfc9881.html)

## Use in CI or a Rust application

| Exit code | Meaning for `compare` |
| --- | --- |
| `0` | Both directions passed all steps. |
| `1` | A consumer could not use the successful producer's output. Inspect `directions[].consumer.stage` for the first failing step. |
| `2` | The evidence is incomplete, for example because a JDK was missing or a process exceeded the time limit. An error takes precedence if another direction was incompatible. Invalid CLI arguments also return 2. |

The JSON report includes the observed runtime versions, provider and requested `pkcs8_encoding_setting` for each direction. A null setting means no explicit override was observed. `pkcs8_encoding_observed` is read from the private-key file that side wrote or received, and is `seed`, `expandedKey` or `both`. A runtime that does not know the setting ignores it, so the two fields can differ: Temurin 25.0.3+9 wrote `expandedKey` when `seed` or `both` was requested. The actual cryptographic operations establish compatibility.

```rust
use pqtandem::{compare_jdks, Report};
use std::path::Path;

fn check_upgrade(old_jdk: &Path, new_jdk: &Path) -> Report {
    compare_jdks(old_jdk, new_jdk)
}
```

Run `cargo test --locked` for the tests that can run without a JDK. With the two reference JDK environment variables set, `cargo test --locked -- --include-ignored` also exercises the default rollback failure, the `expandedKey` override, same-version controls, altered signatures, mismatched private keys and public case exchange. Other tests cover missing executables, incomplete reports, malformed or oversized case files, unknown profiles and refusing to overwrite an existing case. Cross-OS receipts are included above. [Windows and Linux CI workflow](.github/workflows/interop.yml)

## Documentation

| Document | Contents |
| --- | --- |
| [Overview](docs/OVERVIEW.md) | The problem, what PQTandem does about it, its features, the measured coverage and the limits |
| [Architecture](docs/ARCHITECTURE.md) | Modules and adapters, the two-way exchange, result classification, the report schema, security decisions and the release pipeline |
| [Measured coverage](examples/reports/README.md) | The recorded reports and how to replay them |
| [Release notes](CHANGELOG.md) | The changes in each version |
| [API reference](https://docs.rs/pqtandem) | The Rust library on docs.rs |

## Distribution and contributions

PQTandem is published on [GitHub](https://github.com/gorkematte/pqtandem) for source, issues and versioned releases, on [crates.io](https://crates.io/crates/pqtandem) as the `pqtandem` library and CLI, and on [docs.rs](https://docs.rs/pqtandem) for the Rust API reference. Each GitHub release carries the crate, the source archive, the commit id and `SHA256SUMS`.

Build the release files with `bash .github/scripts/package-release.sh <NEW_DIRECTORY>` from a fresh checkout with no uncommitted changes. The script writes the crate, the source archive, the commit id and `SHA256SUMS`, and stops if the crate does not record that commit. Text files are checked out with LF line endings on every platform. Built from one commit with Cargo 1.93.1, the four files were byte-for-byte identical on Windows and on Linux. Another Cargo or Git release may compress the archives differently. The CI workflow runs the script on Linux and keeps its output as an artifact.

To contribute a scheme, add its name, primitive, status and primary publication to the catalog, and describe how a parameter set can be identified unambiguously. To contribute a measurement, include the producer and consumer implementations and versions, profile, operation, OS, expected result and observed stage. Use fresh test material. For a missing stateful vector, share the public key, message, signature, parameter identifiers and provenance. Teams with a closed device can run their part of an exchange on site and report the device model and firmware. [CONTRIBUTING](CONTRIBUTING.md) lists the checks to run before a pull request, and [SECURITY](SECURITY.md) says how to report a vulnerability.

Licensed under [Apache-2.0](LICENSE).
