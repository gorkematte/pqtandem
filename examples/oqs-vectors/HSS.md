# Two-level HSS verification fixtures

Seven public fixtures exercise RFC 8554 HSS with SHA-256, 32-byte hashes and Winternitz width 8 at both levels. In each signature the parent LMS key certifies the child's public key, and the child signs the test message. Each `.rsp` contains the public key (`pk`), message (`msg`) and detached HSS signature (`sm`) in hexadecimal. [Public fixtures](lms/)

| Parent LMS height | Child LMS heights | Profiles |
| --- | --- | --- |
| 15 | 5, 10, 15 | 3 |
| 20 | 5, 10, 15, 20 | 4 |

Bouncy Castle 1.87 signed all seven fixtures. Both Bouncy Castle 1.87 and liboqs 0.17.0 accepted all seven originals, rejected a changed message and rejected a one-bit change in the parent's signature over the child key. Each report records the SHA-256 fingerprint of the fixture it checked. [Bouncy Castle report](../reports/bouncycastle-1.87-hss-high.json) · [liboqs report](../reports/liboqs-0.17.0-supplement.json)

## Verify the checked-in fixtures

Run the Java verifier from the repository root using a full JDK and the Bouncy Castle provider JAR. The default selection covers the seven profiles above. An optional list of profile names after the vector root narrows the run. [Java verifier](../../adapters/bc/VerifyHssVectors.java)

```sh
java --class-path /path/to/bcprov-jdk18on-1.87.jar adapters/bc/VerifyHssVectors.java examples/oqs-vectors
```

For a liboqs installation with LMS enabled, point PQTandem at the shared library and its matching headers. The second vector directory supplies the upstream fixtures for the rest of the stateful profiles in the supplemental build. [Reference build configuration](../reports/README.md)

```sh
pqtandem probe-oqs --library /opt/oqs-extra/lib/liboqs.so --include /opt/oqs-extra/include \
  --stateful-vectors examples/oqs-vectors \
  --stateful-vectors /path/to/liboqs-0.17.0/tests/KATs/sig_stfl --jobs 4
```

## Generate fresh fixtures

The generator creates one fresh parent key at each parent height and a fresh child key for every profile. Each child consumes a distinct one-time leaf of its parent and signs the test message once. The generator computes the complete trees and verifies each HSS signature before writing the seven public files. Fresh randomness produces different bytes on every run. [Java generator](../../adapters/bc/GenerateHssVectors.java)

Choose a new output directory named `lms` so the verifier can read its parent as a vector root. The default generator uses Bouncy Castle on the CPU. A height-20 tree contains 1,048,576 leaves, each with 34 LM-OTS chains. Allow time to compute two trees of this height.

```sh
java --class-path /path/to/bcprov-jdk18on-1.87.jar adapters/bc/GenerateHssVectors.java fresh-vectors/lms
java --class-path /path/to/bcprov-jdk18on-1.87.jar adapters/bc/VerifyHssVectors.java fresh-vectors
```

On Windows x64 with an NVIDIA GPU, Python and the CUDA Toolkit, the generator can delegate tree precomputation to the included helper. Set `CUDA_PATH` to the toolkit installation. The helper uses Python's standard library, the toolkit's NVRTC compiler and the installed driver. The helper was exercised with CUDA 12.1 on a GeForce RTX 3060. [Python driver](cuda/build_tree.py) · [CUDA kernel](cuda/chains.cu)

```powershell
java --class-path C:/path/to/bcprov-jdk18on-1.87.jar adapters/bc/GenerateHssVectors.java fresh-gpu-vectors/lms python.exe examples/oqs-vectors/cuda/build_tree.py
java --class-path C:/path/to/bcprov-jdk18on-1.87.jar adapters/bc/VerifyHssVectors.java fresh-gpu-vectors
```

The GPU computes all 255 SHA-256 steps of every LM-OTS chain. Python forms each LMS leaf and hashes every pair of child nodes up to the root. For heights 5 and 10 the generator compares the entire accelerated tree with Bouncy Castle's CPU calculation. For every height it recomputes each signing leaf and follows its authentication path to the root with Bouncy Castle. Bouncy Castle creates both signatures in each hierarchy. The Java process deletes the helper's temporary seed and node files on exit from each tree computation. [RFC 8554, including Appendix A](https://www.rfc-editor.org/rfc/rfc8554) · [SHA-256 specification](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)
