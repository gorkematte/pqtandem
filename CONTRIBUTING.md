# Contributing to PQTandem

Issues and pull requests are welcome on GitHub.

## Before a pull request

Run the same checks as CI:

```sh
cargo fmt --all --check
cargo clippy --locked --all-targets -- -D warnings
python -B -m unittest discover -s adapters/oqs
cargo test --locked
```

`cargo test --locked` runs the tests that need no provider. With the two reference JDKs installed, set `PQC_JDK_OLD` and `PQC_JDK_NEW` to their homes and run `cargo test --locked -- --include-ignored` to add the real-JDK tests. The [README](README.md#run-from-a-checkout) names the reference JDKs.

Text files use LF line endings on every platform. Keep a change small, and say in the pull request what it measures or fixes and how you checked it.

## Contributing a scheme

Add its name, primitive, status and primary publication to `src/catalog/families.json`, with the source address in `src/catalog/sources.json`. Describe how a parameter set can be identified unambiguously.

## Contributing a measurement

Include the producer and consumer implementations and their versions, the profile, the operation, the operating system, the expected result and the observed stage. Use fresh test material. Never include a real private key.

For a missing stateful signature vector, share the public key, the message, the signature, the parameter identifiers and where the vector comes from. Teams with a closed device can run their part of an exchange on site and report the device model and firmware.

## Design

The [architecture document](docs/ARCHITECTURE.md) explains the modules, the result classification and the extension points.

## License

Contributions are accepted under the project's [Apache-2.0](LICENSE) license.
