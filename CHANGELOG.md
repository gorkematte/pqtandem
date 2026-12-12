# PQTandem release notes

## 0.2.0 (2026-12-12)

First public release. Version 0.1.0 was a development preview and was not published.

Commands and library:

- `catalog` lists sourced PQC algorithm families, historical submissions, standards and parameter sets offline.
- `probe-openssl` exchanges public keys, signatures and KEM ciphertexts in both directions between two installed OpenSSL executables for the 18 parameter sets in FIPS 203, 204 and 205.
- `probe-jdk-openssl` exchanges public keys, signatures and ciphertexts between independent JDK and OpenSSL implementations of the six ML-DSA and ML-KEM profiles.
- `probe-oqs` discovers and exercises enabled KEM and stateless signature identifiers in a supplied liboqs build. With public vectors it also tests stateful signature verification. The two liboqs 0.17.0 reference builds passed all 404 measured provider identifiers, including 70 stateful profiles.
- `probe-stateful` exercises representative LMS, HSS, XMSS and XMSS^MT configurations with a supplied Bouncy Castle provider and ephemeral keys.
- `compare` checks public signature verification, private-key import and signing with the imported key in both directions between two JDKs. The reference case captures the default PKCS#8 encoding change between Temurin 25.0.3+9 and 25.0.4+7.
- `export-case` writes a portable public signature case. `verify-case` runs the recipient's JDK and returns a JSON receipt with the SHA-256 of the file. Exports use the `mldsa-public-signature-v2` profile, and the verifier also accepts `mldsa-public-signature-v1` cases.
- The Rust library exposes the catalog, the OpenSSL probe, the JDK and OpenSSL probe, the JDK comparison and the two case operations.

Results and reports:

- `probe-openssl` and `probe-jdk-openssl` exchange public keys, signatures and ciphertexts only. Private keys stay with the installation that generated them.
- These two probes report `incompatible` when the side that received the peer's public key, signature or ciphertext refuses it. A failure on the side that owns the key, a crash and a timeout are errors. `detail` gives the reason.
- Every JDK, OpenSSL and Bouncy Castle process runs under a time limit of 120 seconds, set with `--timeout <SECONDS>` or `pqtandem::set_process_timeout`. A process that exceeds it is stopped and its test is reported as an error.
- In a `probe-oqs` run an enabled stateful identifier without a vector is reported as `not_tested`, and the run returns 2. `--skip-stateful` leaves the stateful identifiers out on purpose.
- Every test report carries `pqtandem_version` and `started_at`. The OpenSSL probes add the SHA-256 of each executable, the providers behind the requested profiles and `same_executable`, which marks a run of one file against itself. `probe-stateful` adds `provider_jar_sha256`.
- `compare` reports `pkcs8_encoding_setting`, the requested value, and `pkcs8_encoding_observed`, the encoding found in the private-key file each side wrote or received. A runtime that does not know the setting ignores it.
- The top-level `checks.stateful_signature` list in a `probe-oqs` report names `reject_changed_parent_signature` when a multi-level HSS row performed it.
- When an adapter cannot start, its own messages are shown on standard error. They can name local paths, so they stay out of the JSON report.

Fixtures and measurements:

- Seven public two-level HSS fixtures signed with Bouncy Castle 1.87 cover the height-15 and height-20 W8 parent profiles. Both Bouncy Castle and liboqs verified the signatures and rejected changed messages and damaged parent signatures. [Measurements and replay](examples/reports/README.md)
- The repository includes a [public case](examples/public-case/case.json) and the matching [verification receipt](examples/public-case/ubuntu-verify.json) for an offline first run.
- The reports under `examples/reports` were produced with this version, except the Bouncy Castle HSS verification receipt, which comes from a standalone script.

Packaging and documentation:

- The package declares Rust 1.93 as its minimum version. Text files use LF line endings in every checkout, and `.github/scripts/package-release.sh` builds the crate and source archive from one clean commit and records their digests. It refuses a crate that does not record that commit.
- The [overview](docs/OVERVIEW.md) and the [architecture document](docs/ARCHITECTURE.md) describe what the tool measures and how it is built. [CONTRIBUTING](CONTRIBUTING.md) lists the checks to run before a pull request and [SECURITY](SECURITY.md) says how to report a vulnerability.

See the [README](README.md) for prerequisites, commands and exit codes. Released under [Apache-2.0](LICENSE).
