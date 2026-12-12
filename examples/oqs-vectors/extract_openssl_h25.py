"""Extract the four height-25 SHA-256 LMS verification cases from OpenSSL's public ACVP corpus."""
import argparse
import hashlib
from pathlib import Path

SOURCE = (
    "https://raw.githubusercontent.com/openssl/openssl/e6c8110483490de9fcc2ad20411a1a6e224685b6/"
    "test/recipes/30-test_evp_data/evppkey_lms_sigver.txt"
)
DIGEST = "866b2c569002c21b72528582f42752f5c0f13cd4f5730faf058a87dc1043d6de"


def extract(source, destination):
    data = source.read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGEST:
        raise ValueError("Source differs from the pinned upstream corpus")
    contents = data.decode("ascii")
    header, *sections = contents.split("Title = ")
    (destination / "lms").mkdir(parents=True, exist_ok=True)
    for width in (1, 2, 4, 8):
        title = f"LMS_SHA256_M32_H25 LMOTS_SHA256_N32_W{width}"
        section, = [s for s in sections if s.splitlines()[0] == title]
        pk, = [line.split(":")[-1] for line in section.splitlines() if line.startswith("PublicKeyRaw = ")]
        valid, = [block for block in section.split("\n\n") if block.startswith("# no modification\n")]
        message, = [line.removeprefix("Input = ") for line in valid.splitlines() if line.startswith("Input = ")]
        signature, = [line.removeprefix("Output = ") for line in valid.splitlines() if line.startswith("Output = ")]
        name = f"LMS_SHA256_H25_W{width}"
        notes = (
            f"# PQTandem extracts the unchanged positive test for {title}.\n"
            f"# Upstream corpus: {SOURCE}\n# SHA-256: {DIGEST}\n"
            "# Converted from OpenSSL EVP text to public RSP fields; pk and sm use bare LMS encoding.\n"
        )
        output = f"{header.rstrip()}\n\n{notes}\npk = {pk}\nmsg = {message}\nsm = {signature}\n".encode("ascii")
        target = destination / "lms" / (name + ".rsp")
        if target.exists():
            if target.read_bytes() != output:
                raise ValueError(f"File already exists with different content: {target}")
        else:
            target.write_bytes(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help=f"Local copy of {SOURCE}")
    parser.add_argument("output", type=Path, help="Root directory for RSP vectors")
    args = parser.parse_args()
    extract(args.corpus, args.output)
