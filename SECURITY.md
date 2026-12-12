# Security policy

## Supported versions

Security fixes are made on the latest released version.

## Reporting a vulnerability

Report a suspected vulnerability privately through GitHub. Open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue for it.

Include the PQTandem version, the command you ran, the provider versions from the JSON report and the steps that reproduce the problem. Use synthetic test material only. Never send a real private key, and remove anything from a report that you do not want to share.

## What is in scope

PQTandem runs provider tools that the operator supplies and trusts, with synthetic keys, on the operator's own machine. These reports are in scope:

- A false pass: a `pass` row for an exchange that did not succeed, or exit code 0 when the evidence is incomplete.
- Secret test material or a local path that ends up in a JSON report.
- A crafted case file, vector file or provider output that makes PQTandem write outside its temporary directory, run something other than the supplied tools, or exhaust memory.

A weakness in OpenSSL, a JDK, liboqs or Bouncy Castle itself belongs with that project. A provider path that points at a malicious executable is outside this model, because the tool runs the files it is given.
