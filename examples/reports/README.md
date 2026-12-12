# Measured coverage

The reports here were produced with synthetic test inputs on 12 December 2026. Catalog entries describe publications. These files record operations performed by specific software installations. A successful primitive exchange does not exercise TLS negotiation, certificate validation, database encryption, hardware key policy or application rollback as a whole.

Each report written by the CLI names the PQTandem version and the UTC start of its run. The executable digests in the OpenSSL reports belong to binaries built on the test machine and to the Ubuntu system package, so another machine will show other values. The Bouncy Castle digest is that of the published `bcprov-jdk18on-1.87.jar`.

| Measured environment | Operation and result |
| --- | --- |
| [OpenSSL 3.5.10 and 4.1.1](openssl-3.5.10-4.1.1.json) | Ubuntu 24.04 x64 under WSL2. All 18 final FIPS parameter sets passed in both directions. Each signature test also rejected a changed message. Each ML-KEM test compared both 32-byte secrets. |
| [Temurin 25.0.4+7 and OpenSSL 3.5.10](temurin-25-openssl-3.5.10.json) | Ubuntu 24.04 x64 under WSL2. SUN ML-DSA and SunJCE ML-KEM exchanged public keys, signatures and ciphertexts with OpenSSL, with 12 passes across six parameter sets and two directions. Private keys did not cross. |
| [OpenSSL 3.0.13 and 3.5.10](openssl-3.0.13-3.5.10.json) | The older installation did not list the requested PQ algorithms. All 36 directions were recorded as unsupported. This observation applies to that installation and its configured providers. |
| [Bouncy Castle 1.87 on Temurin 25.0.4+7](bouncycastle-1.87-stateful.json) | Windows x64. One configuration each for LMS, two-level HSS, XMSS and XMSS^MT. All four signed and verified a message and rejected a changed message. Generated private keys were used for one application signature each. |
| [Bouncy Castle 1.87 on OpenJDK 17.0.20.1](openjdk17-bouncycastle-1.87.json) | Ubuntu 24.04 x64 under WSL2. The same four stateful cases passed with this external provider on the older Java runtime. |
| [liboqs 0.17.0 default algorithm selection](liboqs-0.17.0.json) | Ubuntu 24.04 x64 under WSL2. All 31 enabled KEM and all 293 enabled stateless signature identifiers passed. Includes prehash and external-µ interfaces. These are provider identifiers and may refer to variants of the same family. |
| [liboqs 0.17.0 supplemental build](liboqs-0.17.0-supplement.json) | All ten additional Classic McEliece KEM identifiers and all 70 enabled stateful signature identifiers passed. Each stateful verifier accepted the public vector and rejected a changed message. All 13 two-level HSS entries also rejected a one-bit change in the parent signature. |
| [Bouncy Castle 1.87 HSS verification](bouncycastle-1.87-hss-high.json) | All seven SHA-256 W8 profiles with a height-15 or height-20 parent passed on Temurin 25.0.4+7. The file digests match the liboqs results. Each verifier checked the original, a changed message and a changed parent signature. |
| [Temurin 25.0.3+9 and 25.0.4+7](temurin-25.0.3-25.0.4.json) | Ubuntu 24.04 x64 under WSL2. Separate JDK-only ML-DSA-65 rollback test. Signature verification passed but the older JDK failed to import the newer default private-key encoding. The report shows `expandedKey` written by 25.0.3+9 and `seed` written by 25.0.4+7. |

Two installations of OpenSSL test version interoperability. The Java/OpenSSL exchange and the Bouncy Castle-to-liboqs HSS fixtures exercise different implementations. Across the two liboqs builds, the recorded operations passed for 404 distinct provider identifiers (41 KEM, 293 stateless signatures and 70 stateful signatures). The stateful liboqs operation is public verification. The optional manual GitHub workflow builds the OpenSSL releases from checksum-pinned upstream archives and tests the pinned Temurin and Bouncy Castle combinations. [Commands](../../README.md) · [Manual workflow](../../.github/workflows/pqc-matrix.yml)

## Replay the liboqs measurements

The two Linux shared libraries came from commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83` (0.17.0). Build with CMake Release and `BUILD_SHARED_LIBS=ON`, `OQS_BUILD_ONLY_LIB=ON`, `OQS_DIST_BUILD=OFF`, `OQS_USE_OPENSSL=OFF`. For the supplemental build also select `OQS_ENABLE_SIG_STFL_LMS=ON`, `OQS_ENABLE_SIG_STFL_XMSS=ON`, `OQS_ENABLE_KEM_CLASSIC_MCELIECE=ON` and `OQS_MINIMAL_BUILD=SIG_STFL_lms;SIG_STFL_xmss;KEM_classic_mceliece`. Each JSON report gives the SHA-256 of the library used for that run. [Pinned liboqs source](https://github.com/open-quantum-safe/liboqs/tree/53cad902c0e2b9104de2497c0cf2c86d1f6a2b83)

For the supplemental build, pass the project's vector directory first, then the pinned liboqs checkout. Each stateful result identifies the relative file and its digest. The project supplies 12 Bouncy Castle fixtures and four single-level height-25 fixtures from OpenSSL's verification corpus. The pinned upstream collection supplies the other 54 vectors. [Seven high HSS fixtures](../oqs-vectors/HSS.md) · [Five earlier Bouncy Castle fixtures](../../adapters/bc/ExportLmsVectors.java) · [OpenSSL extraction script](../oqs-vectors/extract_openssl_h25.py)

```sh
pqtandem probe-oqs --library /opt/oqs-extra/lib/liboqs.so --include /opt/oqs-extra/include \
  --stateful-vectors examples/oqs-vectors \
  --stateful-vectors /path/to/liboqs-0.17.0/tests/KATs/sig_stfl --jobs 4
```

To replay just the seven high HSS profiles on Bouncy Castle, run the following command with a local bcprov 1.87 JAR. It prints a JSON receipt and returns zero when all three checks pass for each public fixture.

```sh
java --class-path /path/to/bcprov-jdk18on-1.87.jar adapters/bc/VerifyHssVectors.java examples/oqs-vectors
```
