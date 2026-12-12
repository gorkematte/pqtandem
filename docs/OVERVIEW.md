# PQTandem overview

PQTandem lets a team that is moving to post-quantum cryptography measure, on its own machines, whether two installations can really use each other's keys and signatures. It lists which algorithms exist, with sources, and runs the installed providers to produce JSON evidence. It is an open-source Rust library and command-line tool that works offline and needs no account or server.

| Topic | Value |
| --- | --- |
| Providers it tests | OpenSSL, JDK, liboqs, Bouncy Castle |
| Algorithms it covers | ML-KEM (FIPS 203), ML-DSA (FIPS 204), SLH-DSA (FIPS 205); the stateful signatures LMS, HSS, XMSS and XMSS^MT; the other identifiers enabled in a liboqs build |
| Output | A JSON report with one result row per algorithm and direction, and an exit code |
| License | Apache-2.0 |

## The problem

Two systems that support the same algorithm cannot necessarily use each other's keys and signatures. Post-quantum algorithms are new in the libraries, and two implementations of one algorithm can differ in the details.

- **A version number is not enough.** In the measured example both JDK versions support ML-DSA-65, but by default they encode the private key differently.
- **A one-way test misleads.** The upgrade direction can work while the rollback direction does not, and the problem only shows when a rollback is needed.
- **Support depends on the installation.** The measured OpenSSL 3.0.13 installation lists none of the 18 tested parameter sets.
- **The source of a failure is unclear.** In a manual trial it is often impossible to tell whether the producing side, the consuming side or the test setup failed.
- **Testing across organisations is hard.** Two organisations need a shared file format to test together without exchanging real keys.

## What PQTandem does about it

PQTandem turns this uncertainty into a measurement. It runs two installed providers against each other and produces one result row for each algorithm and direction.

| Problem | PQTandem's answer |
| --- | --- |
| A claim of support is not evidence | It runs the real operation: key generation, signing, verification, encapsulation and decapsulation |
| A one-way test misses the rollback | It tries every profile in both directions |
| The source of a failure is unclear | It sorts each result into one of four statuses and records the step where it stopped and the reason |
| An incomplete test is mistaken for a pass | Anything not listed, timed out or untested makes the exit code 2 |
| Which algorithm is standardised is scattered knowledge | It provides a sourced, offline catalog |
| Testing across organisations needs real keys | It writes a case file that holds public data only, and both sides compare the file digest |
| It is forgotten which installation a result belongs to | Every report records the tool version, the start time and the provider versions, and the probes add the SHA-256 of the file they tested |

## How it works

PQTandem does no cryptography itself. It starts each installation's own tool, hands what one side produced to the other, and records what happened.

```mermaid
sequenceDiagram
    participant A as Installation A
    participant T as PQTandem
    participant B as Installation B
    T->>A: run key generation and signing
    A-->>T: public key and signature
    T->>B: run verification
    B-->>T: verdict on the original and on a changed message
    Note over A,B: The roles swap and the same steps run in the other direction
    T->>T: write the JSON report and set the exit code
```

1. One side generates a fresh key pair and signs a message. For a KEM the peer encapsulates to that public key.
2. The other side verifies the signature, and it is checked separately that a changed message is refused. For a KEM the secrets the two sides reached are compared.
3. The roles swap and the same steps run in the other direction.

The private key stays with the installation that generated it. `compare` adds one step: it tests whether the other JDK can import and use the private key. `probe-oqs` and `probe-stateful` test a single provider.

## Features

### What it tests

| Feature | What it provides |
| --- | --- |
| A sourced algorithm catalog | 123 family records: the 69 original NIST first-round submissions, the 40 additional signature submissions, the final FIPS families, stateful signatures, and selected ISO/IEC and Korean KpqC schemes. Every record has a status and sources. |
| Exchange between two OpenSSL installations | All 18 parameter sets of FIPS 203, 204 and 205, in both directions |
| Cross exchange between a JDK and OpenSSL | Two independent implementations: three ML-DSA and three ML-KEM parameter sets, in both directions |
| Upgrade and rollback test between JDK versions | Measures whether the other version can import and use an ML-DSA-65 private key |
| A public case across machines | A signature produced on one machine is verified on another. The file holds only a public key and a signature. |
| A full sweep of a liboqs build | Finds and exercises every KEM and signature identifier enabled in the build |
| Stateful signature tests | LMS, HSS, XMSS and XMSS^MT with Bouncy Castle, and verification from public vectors with liboqs |

### What makes a result trustworthy

| Feature | What it provides |
| --- | --- |
| Two-way testing | In every profile first one side owns the key, then the other |
| Negative controls | It is checked separately that a changed message is refused. For a KEM the two sides' secrets are compared. |
| Four result statuses | `pass`, `incompatible`, `unsupported`, `error`. Every row names the step where it stopped and the reason. |
| Incomplete evidence kept apart | An incompatibility and a test that could not finish get different exit codes |
| Provenance | Every report holds the tool version, the UTC start time and the provider versions. The probes add the SHA-256 of the executable, library or JAR they tested. |
| Self-test warning | The report marks a run in which both sides are the same file |
| Time limit | Provider processes run under a time limit: 120 seconds by default, and 180 seconds per profile in the liboqs sweep. A provider that does not answer cannot hold the test open. |
| Private keys stay put | In the exchange probes a private key stays with the installation that generated it. Reports hold no secret data. |

### How it is used

| Feature | What it provides |
| --- | --- |
| Offline operation | No network, account or server. The adapters are inside the binary. |
| Machine-readable reports | Every test command writes one JSON report to standard output |
| Exit codes for CI | 0 pass, 1 incompatible, 2 invalid input or incomplete evidence |
| Rust library API | The catalog, the OpenSSL and JDK probes and the case operations can be called from code |
| Windows and Linux | The measurements were taken on Windows x64 and Ubuntu 24.04 x64 |
| Open source | Apache-2.0 |

## Commands

Each of the eight commands answers one question.

| Command | Question answered | Requirements |
| --- | --- | --- |
| `catalog` | Which schemes, standards, submissions and parameter sets are recorded? | PQTandem alone |
| `probe-openssl` | Can two OpenSSL installations verify each other's signatures and reach the same 32-byte secret? | Two OpenSSL executables |
| `probe-jdk-openssl` | Can Java and OpenSSL verify each other's ML-DSA signatures and reach the same secret with ML-KEM? | A full JDK and an OpenSSL executable |
| `probe-oqs` | Which KEM and signature identifiers actually work in this liboqs build? | Python 3.9 or newer, a C compiler, the liboqs library and its headers |
| `probe-stateful` | Can this Bouncy Castle build sign and verify with LMS, HSS, XMSS and XMSS^MT? | A full JDK and a `bcprov` JAR |
| `compare` | Can one JDK use the other JDK's ML-DSA-65 key? | Two full JDKs |
| `export-case` | How is a public test file written that another machine can verify? | A full JDK |
| `verify-case` | Does this JDK verify the signature in the file the other side sent? | A full JDK |

Two typical calls follow. Replace the paths with your own installations.

```sh
pqtandem probe-openssl --left /opt/openssl-3.5/bin/openssl --right /opt/openssl-4.1/bin/openssl
pqtandem compare --left-jdk /opt/jdk-25.0.3 --right-jdk /opt/jdk-25.0.4
```

## Example finding: a JDK rollback

In the measured example the older JDK verified the newer JDK's signature but could not import a private key written in the newer format. A service that rolls back from the upgrade keeps verifying existing signatures but cannot sign with that key.

| Producer → consumer | Requested private-key encoding | Observed result |
| --- | --- | --- |
| Temurin 25.0.3+9 → 25.0.4+7 | Provider default | The signature verified, the private key was imported and the consumer signed again |
| Temurin 25.0.4+7 → 25.0.3+9 | Provider default | The signature verified. Private-key import failed with `InvalidKeySpecException`. |
| Temurin 25.0.4+7 ↔ 25.0.4+7 | Provider default | Both directions passed |
| Temurin 25.0.3+9 ↔ 25.0.4+7 | `expandedKey` | Both directions passed |

Both versions support ML-DSA-65. The difference is in how the private key is encoded inside PKCS#8. The report records what each producer wrote: `expandedKey` from 25.0.3+9 and `seed` from 25.0.4+7. A one-way test would not show the difference, because public signature verification passes in both directions.

The result was observed with the stock Eclipse Temurin builds on Windows x64 and Ubuntu 24.04 x64. It is specific to these versions, this provider and these settings. [Recorded comparison](../examples/reports/temurin-25.0.3-25.0.4.json)

## Measured coverage

Of the nine recorded reports in the repository, seven pass, one documents an unsupported installation and one documents the JDK rollback incompatibility.

| Measured environment | Operation | Result |
| --- | --- | --- |
| OpenSSL 3.5.10 ↔ 4.1.1 | 18 FIPS parameter sets, both directions | 36 of 36 passed |
| Temurin 25.0.4+7 ↔ OpenSSL 3.5.10 | Three ML-DSA and three ML-KEM sets, both directions | 12 of 12 passed |
| OpenSSL 3.0.13 ↔ 3.5.10 | The same 18 sets, both directions | 36 directions `unsupported`: the older installation does not list these algorithms |
| Bouncy Castle 1.87 on Temurin 25.0.4+7 | Signing and verification with LMS, HSS, XMSS and XMSS^MT | 4 of 4 passed |
| Bouncy Castle 1.87 on OpenJDK 17.0.20.1 | The same four cases | 4 of 4 passed |
| liboqs 0.17.0, default build | 31 KEM and 293 stateless signature identifiers | All passed |
| liboqs 0.17.0, supplemental build | 10 Classic McEliece KEM and 70 stateful signature identifiers | All passed |
| HSS verification with Bouncy Castle 1.87 | Seven two-level HSS profiles | 7 of 7 passed, and the file digests match the liboqs results |
| Temurin 25.0.3+9 ↔ 25.0.4+7 | ML-DSA-65 upgrade and rollback | `incompatible`: the signature verified, but the older JDK could not import the newer default private key |

Across the two liboqs builds 404 distinct identifiers passed: 41 KEM, 293 stateless signature and 70 stateful signature identifiers. These are provider identifiers, and several can be variants of one family.

The measurements were taken on 12 December 2026 with synthetic test inputs, on Ubuntu 24.04 x64 under WSL2 and on Windows x64. Each report is kept as a JSON file under [`examples/reports`](../examples/reports/README.md), and a measurement can be repeated by running the same command against the same installations.

## Out of scope and limits

PQTandem produces evidence at the level of a cryptographic primitive. It does not show that a system as a whole is secure or ready to migrate.

- **Protocols and applications are not tested.** TLS negotiation, certificate validation, database encryption, hardware key policy and the rollback of an application as a whole are out of scope.
- **Results are specific to the measured installation.** A report holds for that version, provider, algorithm and setting. Another build can behave differently.
- **It is not a security assessment.** A passing row shows that two installations can use each other's output. It does not show that an implementation is secure.
- **The catalog is not a recommendation.** A scheme's presence in the catalog means neither that its use is recommended nor that an implementation of it was tested.
- **Private-key compatibility is measured in one place.** Only `compare` tests the transfer of an ML-DSA-65 private key, between JDKs. In the exchange probes private keys do not cross.
- **liboqs stateful signatures are verified only.** The test uses public vectors. Stateful key generation and signing with liboqs are not exercised.
- **Closed devices must be measured in place.** For a hardware module or a closed product the evidence comes from a test run at that endpoint.
- **Version and provider names are statements.** The report takes them from the tool's own output, and the file digest covers the launched file only.

## Who it is for

PQTandem is for teams that run post-quantum algorithms in more than one installation and need to prove that those installations work together.

| Situation | Who | Command |
| --- | --- | --- |
| Planning a rollback before a JDK or OpenSSL upgrade | Platform and infrastructure teams | `compare`, `probe-openssl` |
| Building an inventory for a post-quantum migration | Security and cryptography teams | `catalog`, `probe-openssl`, `probe-oqs` |
| Using Java and OpenSSL together in one system | Application teams | `probe-jdk-openssl` |
| A supplier and a customer running different environments | Integration teams on both sides | `export-case`, `verify-case` |
| Evaluating stateful signatures | Teams that use LMS, HSS, XMSS or XMSS^MT | `probe-stateful`, `probe-oqs` |
| Checking compatibility on every build | CI and release teams | The exit code of the test commands |

In the supplier and customer scenario one JDK on each side is enough. The supplier writes the public case to a new file and transfers it byte for byte, and the customer verifies it with its own JDK. The file holds no private key.

## Status and distribution

| Topic | Status |
| --- | --- |
| Version | 0.2.0 |
| License | Apache-2.0 |
| Install | `cargo install pqtandem --locked`, or `cargo build --locked --release` from a checkout. Rust 1.93 or newer. |
| Channels | GitHub for source, issues and releases. crates.io for the library and CLI. docs.rs for the Rust API reference. |
| Release files | Built from one commit. With Cargo 1.93.1 the output was byte-for-byte identical on Windows and on Linux. |
| Measured platforms | Windows x64 and Ubuntu 24.04 x64 (WSL2) |

The providers each command needs are listed under [Commands](#commands). PQTandem does not install them. It runs what is installed on the machine.

There are two ways to contribute. A new scheme is added to the catalog with its name, primitive, status and primary publication. A new measurement is reported with the versions of the producer and consumer implementations, the profile, the operation, the operating system, the expected result and the observed stage. See [CONTRIBUTING](../CONTRIBUTING.md).

The design is described in the [architecture document](ARCHITECTURE.md).
