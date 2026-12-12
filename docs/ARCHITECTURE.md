# PQTandem architecture

This document describes how PQTandem 0.2.0 is built: its commands, modules and embedded adapters, how a result is classified, and what a report records. For what the tool is for and what it has measured, start with the [overview](OVERVIEW.md) and the [README](../README.md).

## Summary

PQTandem is a Rust library and command-line tool that catalogs post-quantum algorithms and measures signature and KEM interoperability between installed providers. The Rust core performs no post-quantum cryptography. It has every operation carried out by the tested provider's own tool in a child process and turns what it observes into a JSON report.

| Topic | Value |
| --- | --- |
| Language and toolchain | Rust 2024 edition. The minimum is Rust 1.93 and CI uses 1.93.1. |
| Rust dependencies | `base64`, `serde`, `serde_json`, `sha2`, `tempfile` |
| Commands | `catalog`, `probe-openssl`, `probe-jdk-openssl`, `probe-oqs`, `probe-stateful`, `compare`, `export-case`, `verify-case` |
| Tested providers | OpenSSL CLI, JDK (JCA/JCE providers), liboqs, Bouncy Castle |
| Operation | Offline. Adapter sources and catalog data are embedded in the binary. |
| License | Apache-2.0 |

## Design principles

The architecture rests on seven decisions that serve one goal: a report must be evidence of an operation that was actually run.

| Principle | In the code |
| --- | --- |
| Evidence is the operation that ran | The catalog records publications. Whether a provider can run a profile is measured separately. The cryptographic operation decides the result, never a version string or a setting. |
| The provider's own tool does the cryptography | The core starts the OpenSSL CLI, the JDK's `java` and `javac`, and Python with liboqs as child processes. The Rust side only computes SHA-256 digests and Base64. |
| Every exchange runs in both directions | The exchange engine runs each profile once with one side owning the key and once with the other. |
| The failing side names the result | A failure on the side that owns the key is an `error`. A side that refuses its peer's output produces `incompatible`. |
| Incomplete evidence is never a pass | A profile that is not listed, a process stopped at the time limit and an untested stateful signature all make the exit code 2. |
| Private keys do not cross | In the exchange probes only public keys, signatures and ciphertexts go to the peer. Private-key import is tested only by `compare`, on one machine, with synthetic keys. |
| The tool is offline and a single file | Adapter sources and catalog data are embedded at build time. The probes run locally and do not use the network. |

## Components

Each command hands the cryptography to a provider's own runtime. The first two columns run inside the `pqtandem` process. The last two run as child processes.

| Command | Rust module | Embedded adapter | Provider runtime |
| --- | --- | --- | --- |
| `catalog` | `catalog.rs` | None | None. The data is embedded in the binary. |
| `probe-openssl` | `openssl_probe.rs`, the exchange engine | None | Two OpenSSL CLI executables (`genpkey`, `pkey`, `pkeyutl`) |
| `probe-jdk-openssl` | `jdk_openssl.rs`, the JDK side of the engine | `PqcExchange.java`, compiled with `javac` | A JDK and an OpenSSL CLI |
| `compare`, `export-case`, `verify-case` | `jdk.rs`, `portable.rs` | `PqcCase.java`, run in source-file mode | A JDK with the SUN provider |
| `probe-oqs` | `external_cli.rs`, CLI only | `probe.py` and `probe.c` | Python 3 with a liboqs shared library |
| `probe-stateful` | `external_cli.rs`, CLI only | `StatefulCases.java`, run in source-file mode | A JDK with a Bouncy Castle `bcprov` JAR |

`process.rs` gives every OpenSSL, JDK and Bouncy Castle process a time limit and captures its output. The liboqs adapter applies its own limits instead. In `probe-jdk-openssl` the adapter drives only the JDK side. The OpenSSL side is called directly, as in `probe-openssl`.

Every test command writes one JSON report to standard output and returns 0 for a pass, 1 for an incompatibility and 2 for invalid input or incomplete evidence.

## Modules and responsibilities

The code consists of nine Rust source files and five adapter files embedded in the binary. `external_cli.rs` is a module of the binary, not of the library, so `probe-oqs` and `probe-stateful` are available from the command line only.

### Rust modules

| File | Responsibility | Public surface |
| --- | --- | --- |
| `src/main.rs` | Parses arguments, takes out `--timeout`, runs the command, stamps the report and writes it to standard output | Eight commands and the exit codes |
| `src/lib.rs` | The `Status`, `Observation`, `Direction` and `Report` types, and the evaluation of a `compare` result | `compare_jdks`, `export_case`, `verify_case`, `set_process_timeout` |
| `src/catalog.rs` | Loads the embedded family and source data, and builds the 18 FIPS profiles and the 6 draft profiles | `catalog::catalog`, `catalog::fips_profiles` |
| `src/openssl_probe.rs` | The `Backend` interface, the OpenSSL endpoint and the two-way exchange engine `probe_pair` | `openssl_probe::probe_openssl`, `ProbeReport` |
| `src/jdk_openssl.rs` | The JDK implementation of `Backend`. Compiles and runs `PqcExchange.java`. | `jdk_openssl::probe_jdk_openssl`, `CrossReport` |
| `src/jdk.rs` | The ML-DSA-65 PKCS#8 round trip between two JDKs | `compare_jdks` |
| `src/portable.rs` | Writes the public case file, validates its schema and has it verified | `export_case`, `verify_case`, `CaseReport` |
| `src/process.rs` | Child processes with a time limit, output capture, the diagnostic line that may enter a report, file digests | `set_process_timeout` |
| `src/external_cli.rs` | Writes the liboqs and Bouncy Castle adapters to a temporary directory, runs them and checks their reports | CLI only |

### Embedded adapters

| Adapter | Run by | Task |
| --- | --- | --- |
| `adapters/jdk/PqcCase.java` | `jdk.rs`, `portable.rs` | The `produce`, `consume`, `export-public`, `verify-public` and `verify-public-v1` operations for ML-DSA-65 |
| `adapters/jdk/PqcExchange.java` | `jdk_openssl.rs` | `inventory`, `generate`, `sign`, `verify`, `encapsulate`, `decapsulate` |
| `adapters/oqs/probe.py` | `external_cli.rs` | The liboqs inventory, KEM and signature round trips, and stateful signature vector verification |
| `adapters/oqs/probe.c` | Compiled by `probe.py` | Reads the version and the descriptor lengths from the installed headers |
| `adapters/bc/StatefulCases.java` | `external_cli.rs` | Signing and verification with a fresh key for LMS, HSS, XMSS and XMSS^MT |

`GenerateHssVectors.java`, `VerifyHssVectors.java` and `ExportLmsVectors.java` under `adapters/bc` are not embedded. They are standalone scripts that produce and verify the public vectors under `examples/oqs-vectors`.

## The two-way exchange

Only public keys, signatures and ciphertexts cross between the two sides. The private key and both secrets stay where they were produced. PQTandem starts every step and carries the files. The diagram shows which installation performs each operation and which file crosses.

```mermaid
sequenceDiagram
    participant O as Key owner (from)
    participant P as Peer (to)
    participant T as PQTandem
    Note over O,P: Signature profile
    O->>O: generate_key, export_public, sign
    O->>P: public.der, signature.bin
    P->>P: verify_signature, must accept
    P->>P: reject_changed_message, must refuse
    Note over O,P: KEM profile
    O->>O: generate_key, export_public
    O->>P: public.der
    P->>P: encapsulate, writes sender.secret
    P->>O: ciphertext.bin
    O->>O: load_private, decapsulate, writes recipient.secret
    O-->>T: recipient.secret
    P-->>T: sender.secret
    T->>T: compare_secrets, 32 bytes, must be equal
```

For a signature profile:

1. The key owner generates a key pair, exports the public key and signs a test message: `generate_key`, `export_public`, `sign`.
2. The peer receives `public.der` and `signature.bin` and must accept the signature: `verify_signature`.
3. The peer must refuse the same signature over a changed message: `reject_changed_message`.

For a KEM profile:

1. The key owner generates a key pair and exports the public key: `generate_key`, `export_public`.
2. The peer encapsulates to `public.der`, which gives `ciphertext.bin` and its own copy of the secret: `encapsulate`.
3. The key owner loads its private key and decapsulates `ciphertext.bin`: `load_private`, `decapsulate`.
4. PQTandem reads both secrets as exactly 32 bytes and they must be equal: `compare_secrets`.

`probe_pair` runs this flow twice for each profile with the roles swapped and writes each direction to its own report row. Each direction starts with a fresh key pair. The names above are the stage names that the OpenSSL side reports in a row's `stage` field.

Before the flow starts, both sides must list the profile. If either does not, the row is `unsupported` and no exchange step runs.

## Result classification and exit codes

In the exchange probes every row has one of four statuses, and the side that failed decides which.

| Status | When | Exit code |
| --- | --- | --- |
| `pass` | Every step completed. For a signature this includes the refusal of a changed message, and for a KEM the equality of the two secrets. | 0 when every row passes |
| `incompatible` | The side that received the peer's public key, signature or ciphertext refused it or reached a different result. | 1 |
| `unsupported` | The profile is absent from a readable algorithm inventory. `stage` is `not_listed` and `detail` names the side that lacks it. | 2 |
| `error` | The test is incomplete: a missing executable, a failure on the side that owns the key, a crash, or a process stopped at the time limit. | 2 |

Incomplete evidence takes precedence over an incompatibility: a single `error` or `unsupported` row makes the code 2. A run that produced no rows also returns 2. An invalid command line returns 2 and writes no report.

### How a refusal is told apart

- On the OpenSSL side, operations on the installation's own key go through `run` and operations on the peer's output go through `consume`.
- For `consume`, an ordinary exit code from 1 to 255 is a refusal and produces `incompatible`. Termination by a signal or a crash code is an `error`.
- A signature verdict is accepted only on an exact match: exit code 0 with `Signature Verified Successfully`, or exit code 1 with `Signature Verification Failure`.
- The changed-message control passes only on an explicit refusal. If the message is accepted the row is `incompatible`. If no verdict can be read it is an `error`.
- The JDK adapter reports a provider exception that refuses the peer's output with a line that starts with `PQTandem refused:` and exit code 3. Any failure with its own key stays an `error`.

### Other commands

`compare`, `export-case` and `verify-case` use three statuses: `pass`, `incompatible` and `error`. An observation counts as a pass only when its `stage` is `complete` and both the Java version and the provider name are present. A `compare` report needs exactly one left-to-right and one right-to-left direction, and the overall result is the more severe of the two.

`probe-oqs` rows are `pass`, `fail`, `error` or `not_tested`. Any `error` or `not_tested` row makes the code 2. Otherwise any `fail` row makes it 1. `probe-stateful` cases are `pass`, `incompatible` or `error`, and the most severe case sets the code.

The core accepts the report of these two adapters only when three conditions hold together: the `status` in the JSON agrees with the process exit code, `operation` is the expected name and `schema_version` is 1. Otherwise it writes an `error` report with the stage `adapter_setup`.

## Process execution and the time limit

Every JDK, OpenSSL and Bouncy Castle process that PQTandem starts runs under one wall-clock limit, 120 seconds by default. A process that exceeds it is stopped and its test is reported as an `error`, never as `pass` or `incompatible`.

- **Input is closed.** The process starts with an empty standard input, so a provider that waits for input cannot hold a test open.
- **Output is read on separate threads.** At most 4 MiB of each of standard output and standard error is kept in memory. The rest is read and discarded, so a process that writes a lot does not block on a full pipe.
- **Waiting is done by polling.** The core polls for the end of the process at intervals that grow from 1 ms to 20 ms and stops the process when the time is up.
- **The limit is adjustable.** `--timeout <SECONDS>` takes a whole number from 1 to 86400 and applies to the six commands whose provider processes the core starts itself. In the library, `set_process_timeout` makes the same setting for the whole process.

`probe-oqs` works differently. The Rust core starts the Python adapter without a limit and passes `--timeout` on to it. The adapter limits its own steps: 180 seconds per profile by default, 90 seconds for the C compiler and 30 seconds for the header check. Each profile runs in its own worker process and `--jobs` profiles run at a time, so a crash in one profile turns only its own row into an `error`.

Each direction works in its own temporary directory, which is removed afterwards. Every file is checked before it becomes input to another process: its size must be from 1 to 65,536 bytes. ML-KEM secrets are read as exactly 32 bytes.

Known limit: only the process PQTandem started is stopped. If that process is a wrapper script, its children can outlive the limit.

## JDK comparison and the public case file

`compare` measures whether one JDK can import and use an ML-DSA-65 private key written by another JDK. This is the question the exchange probes leave out on purpose.

### The `compare` flow

In each direction the producer and the consumer JDK run `PqcCase.java` with their own `java` launcher in source-file mode and use the SUN provider.

1. The producer generates a key pair and signs a fixed test message.
2. The producer writes `private.pk8` (PKCS#8), `public.spki` (SubjectPublicKeyInfo) and `signature.bin` to the temporary directory.
3. The consumer imports the public key and verifies the signature: `import_public`, `verify_signature`.
4. The consumer imports the private key: `import_private`.
5. The consumer signs a different message with the imported key and verifies it with the producer's public key: `sign_verify`.

On the consumer side `InvalidKeySpecException`, `InvalidKeyException` and `SignatureException` give `incompatible`, and `detail` is the name of the exception class. On the producer side the same exceptions are an `error`.

Each observation has two encoding fields. `pkcs8_encoding_setting` is the value requested with the `jdk.mldsa.pkcs8.encoding` property. `pkcs8_encoding_observed` is read from the key file itself: the first tag inside the PKCS#8 private key shows the `seed`, `expandedKey` or `both` choice. A runtime that does not know the setting ignores it, so the two fields can differ.

### The public case file

`export-case` and `verify-case` split the public half of the same test across two machines.

- `export-case` has the JDK run `export-public`, which writes no private key. The core checks the form of the public key and the signature, writes the JSON file and returns the file's SHA-256 in its receipt.
- The public key must be an RFC 9881 SubjectPublicKeyInfo that holds a raw key of 1,952 bytes. The signature is 3,309 bytes.
- The file is UTF-8 JSON with the fields `schema_version`, `profile`, `algorithm`, `message`, `declared_producer`, `public_key_spki_base64` and `signature_base64`. An unknown field is refused and the file is limited to 32 KiB.
- `verify-case` reads the file, computes its digest and validates the schema before it starts Java. It then writes the key and the signature to a temporary directory and has the JDK run `verify-public`.
- The current profile is `mldsa-public-signature-v2`. The verifier also accepts the earlier `mldsa-public-signature-v1` profile with its original message.
- The two sides compare `case_sha256` to confirm that they tested the same bytes. `export-case` does not overwrite an existing file.

`declared_producer` is the producer's own statement. The signature covers the test message, not these labels.

## The liboqs and Bouncy Castle adapters

`probe-oqs` and `probe-stateful` measure what a single provider can run on its own. They do not exchange anything between two installations.

### liboqs: `probe.py` and `probe.c`

The adapter loads the supplied shared library with `ctypes` and asks the library itself which algorithms are enabled. To read key, signature and ciphertext lengths it compiles `probe.c` against the installed headers. If the header version does not match the library version, the test does not start.

| Kind | Checks |
| --- | --- |
| KEM | `keygen`, `encapsulate`, `decapsulate`, `compare_shared_secrets` |
| Stateless signature | `keygen`, `sign`, `verify`, `reject_changed_message` |
| Stateful signature | `verify_vector`, `reject_changed_message`, and for multi-level HSS also `reject_changed_parent_signature` |

For stateful signatures the adapter performs public verification only. It generates no stateful key and writes no stateful signature. Verification uses public vectors in `.rsp` format, and the parameter identifiers in a vector are compared with the profile name. `--stateful-vectors` can be given more than once, and the first directory that holds the file is used.

When an enabled stateful identifier has no vector, its row is `not_tested` and the run returns 2. `--skip-stateful` leaves these identifiers out on purpose.

### Bouncy Castle: `StatefulCases.java`

The adapter runs on a full JDK with the operator's `bcprov` JAR on the class path. It has four cases. Each generates a fresh key, signs one message, verifies the signature and checks that a changed message is refused.

| Family | Parameters | Additional check |
| --- | --- | --- |
| LMS | LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W4 | The bare LMS signature is verified as well |
| HSS | Two levels with the same LMS parameters on each | The signature must carry exactly one signed subordinate public key |
| XMSS | XMSS-SHA2_10_256 | The key height must be 10 |
| XMSS^MT | XMSSMT-SHA2_20/4_256 | The height must be 20 with 4 layers |

### Public vectors

`examples/oqs-vectors/lms` holds 16 `.rsp` files. Twelve were produced with Bouncy Castle. Four are single-level vectors of height 25 taken from OpenSSL's verification corpus. Seven of the Bouncy Castle vectors are two-level HSS profiles whose parent key has height 15 or 20. See [the HSS notes](../examples/oqs-vectors/HSS.md).

## Catalog

The catalog is an inventory of publications dated 12 December 2026 and embedded in the binary. It is not evidence that any provider runs an algorithm. `src/catalog/families.json` holds 123 family records and `src/catalog/sources.json` holds 21 source addresses.

| Field | Meaning |
| --- | --- |
| `name` | The name of the submission, specification or family |
| `primitive` | `kem`, `signature`, `stateful_signature` or `pke_or_key_establishment` |
| `origin` | The list through which the record entered the inventory, for example `nist_original_round1` |
| `status` | Its state in the publication or selection process, one of ten values |
| `sources` | Keys into `sources.json`, at least one |
| `note` | An optional remark |

The values of `status` are `final_fips`, `iso_standard`, `nist_recommendation`, `selected_for_standardization`, `additional_round3`, `kpqc_selected`, `standard_predecessor`, `historical_submission`, `merged` and `withdrawn`. Of the records, 69 are original NIST first-round submissions and 40 are first-round submissions to the additional signature call.

Parameter sets are generated in code, not stored in JSON. `fips_profiles()` returns the 18 sets of FIPS 203, 204 and 205: three ML-KEM, three ML-DSA and twelve SLH-DSA. Each profile carries its name, kind, family, standard and security category. The six SLH-DSA profiles from the initial public draft of SP 800-230 are kept in a separate list and do not enter the probes.

The probes take their profile list from the catalog. `probe-openssl` uses all 18 FIPS profiles or the one selected with `--algorithm`, and `probe-jdk-openssl` uses the six that are ML-DSA or ML-KEM. Unit tests check that every family's sources resolve and that no name is repeated.

## Report schema and provenance

Every test command writes one JSON report to standard output, and the report also records what produced the result and when. In every report `schema_version` is 1. `operation` names the test, for example `probe-openssl` or `stateful-signatures`. A `compare` report carries `case` and `algorithm` instead.

The main binary adds two fields to every test report: `pqtandem_version` and `started_at`, the UTC start of the run. The output of `catalog` is not a test report and does not get this stamp.

| Command | Provenance fields |
| --- | --- |
| `probe-openssl` | `left_version`, `right_version`, `left_executable_sha256`, `right_executable_sha256`, `left_providers`, `right_providers`, `same_executable` |
| `probe-jdk-openssl` | The same fields and `jdk_providers`. The sides are named `jdk` and `openssl`. |
| `compare` | `java_version`, `provider`, `pkcs8_encoding_setting` and `pkcs8_encoding_observed` in each observation |
| `export-case`, `verify-case` | `case_sha256`, `declared_producer` and the JDK's observation |
| `probe-oqs` | `provider_version`, `library_sha256`, `platform`, and for stateful rows the vector file and its digest |
| `probe-stateful` | `java_version`, `provider`, `provider_version`, `provider_jar_sha256` |

A row of an exchange probe looks like this:

```json
{
  "algorithm": "ML-KEM-768",
  "from": "left",
  "to": "right",
  "status": "pass",
  "stage": "complete",
  "detail": null
}
```

The digest fields follow these rules:

- The SHA-256 of an executable is recorded only when the file was given by path. A bare command name has no digest.
- For a JDK the digested file is its `java` launcher.
- The digest covers the launched file only, not the libraries and providers it loads.
- `same_executable` is `true` when both sides are one file or two files with the same content. Such a run is a self-test, and `probe-openssl` says so on standard error.

`detail` comes from one of three sources: a fixed sentence, the first suitable line of the tool's error output, or the name of a Java exception class. Lines that contain an absolute path and OpenSSL error-queue entries are skipped. The remaining line is reduced to printable ASCII and limited to 160 characters.

## Security and privacy decisions

The tool works with synthetic test data only and puts neither secret data nor local paths into its shareable reports.

| Decision | Implementation |
| --- | --- |
| Private keys do not cross | In the exchange probes only public keys, signatures and ciphertexts go to the peer. `export-case` uses the `export-public` operation, which writes no private key. |
| The temporary workspace is protected | The temporary directory is created with mode 0700 on Unix. `compare` writes the private-key file readable by its owner only on POSIX file systems. Directories are removed afterwards. |
| Secret bytes are not left in memory | The `compare` adapter zeroes the PKCS#8 bytes after use. The Python adapter zeroes its key and secret buffers. |
| Reports carry no local paths | Lines that contain an absolute path are skipped when the diagnostic line is chosen. An adapter's own messages go to standard error and stay out of the JSON. |
| Inputs are bounded | A case file is limited to 32 KiB, each exchanged file to 65,536 bytes, a vector file to 2 MiB and captured process output to 4 MiB per stream. |
| The schema is strict | In a case file an unknown field, a profile that does not match its message and an unexpected key or signature length are refused. |
| Existing files are kept | `export-case` does not write when the target file exists. |
| Provider paths are trusted input | The OpenSSL, JDK, liboqs and `bcprov` paths must be installations the operator trusts, because the tool runs those files. |

The version and provider names in a report are the installation's own statements. The file digest ties that statement to the launched file but does not verify the libraries that file loads.

## Tests, CI and the release pipeline

The code is tested in three layers: tests that need no provider, integration tests with real JDKs, and a manually triggered provider matrix.

| Layer | Contents | Needs |
| --- | --- | --- |
| Unit and CLI tests | Report evaluation, argument parsing, the time limit, the diagnostic line, catalog integrity, the case schema, behaviour with a missing tool | Rust only |
| JDK integration tests | The default rollback failure, the `expandedKey` setting, the same-version control, an altered signature, a mismatched private key, the public case exchange | Two Temurin JDKs named by `PQC_JDK_OLD` and `PQC_JDK_NEW`. The tests are marked `#[ignore]`. |
| Python adapter tests | Negative controls such as a KEM that produces no secret and a signature that accepts both messages, the vector search order, HSS vector framing, the wording of setup errors | Python. The two tests that need liboqs are skipped without it. |

### Workflows

| Workflow | Trigger | What it does |
| --- | --- | --- |
| `interop.yml` | Push, pull request, manual | Formatting, lints, the Python adapter tests and all Rust tests including the ignored ones, on Ubuntu 24.04 and Windows 2025. On Linux it builds and keeps the release files. Each operating system exports a public case, and the other verifies it on the older JDK and compares the SHA-256 receipts. |
| `pqc-matrix.yml` | Manual only | Builds OpenSSL 3.5.10 and 4.1.1 from checksum-pinned archives. Expects 36 OpenSSL passes, 12 JDK and OpenSSL passes and four stateful signature cases. |
| `pages.yml` | Push to `main` that changes `site/` or the workflow file, manual | Publishes the `site/` directory, the project website, with GitHub Pages. It runs no tests. |

The two test workflows use Rust 1.93.1. `interop.yml` pins Temurin 25.0.3+9 and 25.0.4+7, and `pqc-matrix.yml` pins Temurin 25.0.4+7 and a checksum-verified Bouncy Castle 1.87 JAR. The GitHub Actions in all three workflows are pinned by commit hash.

### Release files

`.github/scripts/package-release.sh` builds the release files from one clean commit: the crate, the source archive, the commit id and `SHA256SUMS`. The script stops in three cases: the working tree is not clean, files on disk have other line endings than the commit, or the crate does not record that commit.

`.gitattributes` checks text files out with LF on every platform. Built from one commit with Cargo 1.93.1, the four files were byte-for-byte identical on Windows and on Linux.

## Extension points and known limits

A new provider joins the two-way exchange by implementing the `Backend` interface. The exchange engine, the result classification and the report format stay as they are.

| To add | Where | What to do |
| --- | --- | --- |
| A provider for the two-way exchange | `openssl_probe::Backend` | Implement its nine methods and call it through `probe_pair`. The interface is private to the crate, so the addition is made inside the repository. |
| A family or submission | `src/catalog/families.json` | Add the name, primitive, origin, status and at least one source key |
| A source | `src/catalog/sources.json` | Add the key and its address |
| A single-provider probe | An embedded adapter and `external_cli.rs` | Write JSON with `schema_version`, `operation` and a `status` that agrees with the exit code |
| A stateful signature vector | The `lms` or `xmss` folder of a vector directory | Add an `.rsp` file with the `pk`, `msg` and `sm` fields |

### Known limits

- Testing is at the primitive level. TLS negotiation, certificate validation, database encryption, hardware key policy and application rollback as a whole are out of scope.
- Results are specific to the measured installations, versions and settings.
- `compare` and the public case file cover only ML-DSA-65 with the JDK's SUN provider.
- `probe-jdk-openssl` covers six profiles. SLH-DSA is not part of this probe.
- The exchange probes do not show whether one side can import the other's private key.
- With liboqs, stateful signatures are tested by public verification only.
- The OpenSSL endpoint relies on the two fixed texts the CLI prints for a signature verdict.
- `probe-oqs` and `probe-stateful` are not in the library API.
- Toolchains older than Rust 1.93 are untested.
