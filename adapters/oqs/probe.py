"""Run every KEM and stateless signature enabled by one explicit liboqs build."""

import argparse
import ctypes as c
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager


PREFIXES = {"kem": "OQS_KEM", "signature": "OQS_SIG", "stateful_signature": "OQS_SIG_STFL"}
MESSAGE = b"PQTandem liboqs signature exercise v1"
H5_W1_QUOTED_VECTOR = "64ec1043fbcace02425cfc5b3592ce67dcf9f8884ae73472b121eac11b9de31d"
EXTERNAL_MU = {"ML-DSA-44-extmu", "ML-DSA-65-extmu", "ML-DSA-87-extmu"}
VOID, TEXT, SIZE = c.c_void_p, c.c_char_p, c.c_size_t


def function(library, name, result, *arguments):
    entry = getattr(library, name)
    entry.argtypes, entry.restype = arguments, result
    return entry


def inventory(library, kind):
    prefix = PREFIXES[kind]
    count = function(library, prefix + "_alg_count", c.c_int)()
    identifier = function(library, prefix + "_alg_identifier", TEXT, SIZE)
    enabled = function(library, prefix + "_alg_is_enabled", c.c_int, TEXT)
    available, disabled = [], []
    for index in range(count):
        name = identifier(index)
        if not name:
            raise ValueError("Missing identifier in " + kind)
        (available if enabled(name) else disabled).append(name.decode("utf-8"))
    return available, disabled


@contextmanager
def initialized(path):
    library = c.CDLL(str(Path(path).resolve(strict=True)))
    function(library, "OQS_init", None)()
    try:
        yield library
    finally:
        function(library, "OQS_destroy", None)()


def library_version(library):
    return function(library, "OQS_version", TEXT)().decode("utf-8")


def compile_reader(include, cc, directory):
    # This shim only reads descriptors. ctypes loads the exact user-selected binary.
    source = Path(__file__).resolve().with_name("probe.c")
    ext = ".dll" if os.name == "nt" else ".so"
    target = directory / ("reader" + ext)
    if Path(cc).name.lower() in {"cl", "cl.exe"}:
        command = [cc, "/nologo", "/LD", "/I" + str(include), str(source),
                   "/link", "/OUT:" + str(target)]
    else:
        mode = "-dynamiclib" if sys.platform == "darwin" else "-shared"
        command = [cc, mode, "-I", str(include), str(source), "-o", str(target)]
        if os.name != "nt":
            command.append("-fPIC")
    # The compiler's own messages stay on standard error for the operator. The report
    # gets fixed wording, because exception text would carry the local command line.
    try:
        subprocess.run(command, cwd=directory, check=True, stdout=subprocess.DEVNULL, timeout=90)
    except FileNotFoundError:
        raise ValueError("The C compiler was not found") from None
    except OSError as err:
        print(f"probe-oqs: {err}", file=sys.stderr)
        raise ValueError("The C compiler could not be started") from None
    except subprocess.CalledProcessError as err:
        raise ValueError(f"The C compiler could not build the header reader (exit status {err.returncode})") from None
    except subprocess.TimeoutExpired:
        raise ValueError("The C compiler exceeded its time limit") from None
    return target


class CheckFailure(Exception):
    """A provider operation failed after the profile was constructed."""


def check(condition, stage):
    if not condition:
        raise CheckFailure(stage)


@contextmanager
def buffers(lengths):
    if any(not 0 < n <= 128 * 1024 * 1024 for n in lengths):
        raise ValueError("Invalid or unsupported descriptor length")
    allocated = []
    try:
        for length in lengths:
            allocated.append(c.create_string_buffer(length))
        yield allocated
    finally:
        for buf in allocated:
            c.memset(buf, 0, len(buf))


def exercise_kem(library, obj, lengths):
    encaps = function(library, "OQS_KEM_encaps", c.c_int, VOID, VOID, VOID, VOID)
    decaps = function(library, "OQS_KEM_decaps", c.c_int, VOID, VOID, VOID, VOID)
    keypair = function(library, "OQS_KEM_keypair", c.c_int, VOID, VOID, VOID)
    with buffers([*lengths, lengths[3]]) as (pk, sk, ciphertext, sent, received):
        # Unwritten or partial outputs must not compare equal just because both buffers began zeroed.
        c.memset(sent, 0xa5, len(sent))
        c.memset(received, 0x5a, len(received))
        check(keypair(obj, pk, sk) == 0, "keygen")
        check(encaps(obj, ciphertext, sent, pk) == 0, "encapsulate")
        check(decaps(obj, received, ciphertext, sk) == 0, "decapsulate")
        check(hmac.compare_digest(sent, received), "compare_shared_secrets")


def exercise_signature(library, obj, lengths, name=""):
    keypair = function(library, "OQS_SIG_keypair", c.c_int, VOID, VOID, VOID)
    sign = function(library, "OQS_SIG_sign", c.c_int, VOID, VOID, c.POINTER(SIZE), VOID, SIZE, VOID)
    verify = function(library, "OQS_SIG_verify", c.c_int, VOID, VOID, SIZE, VOID, SIZE, VOID)
    with buffers(lengths) as (pk, sk, signature):
        check(keypair(obj, pk, sk) == 0, "keygen")
        message = MESSAGE
        changed = MESSAGE[:-1] + bytes([MESSAGE[-1] ^ 1])
        if name in EXTERNAL_MU:
            # RFC 9881, ExternalMu-ML-DSA.Prehash with an empty context.
            prefix = hashlib.shake_256(pk).digest(64) + bytes([0, 0])
            message = hashlib.shake_256(prefix + message).digest(64)
            changed = hashlib.shake_256(prefix + changed).digest(64)
        n = SIZE(0)
        check(sign(obj, signature, c.byref(n), message, len(message), sk) == 0, "sign")
        check(0 < n.value <= len(signature), "signature_length")
        check(verify(obj, message, len(message), signature, n.value, pk) == 0, "verify")
        check(verify(obj, changed, len(changed), signature, n.value, pk) == -1, "reject_changed_message")


def check_reader(reader, library):
    version = function(reader, "pqtandem_header_version", TEXT)().decode("utf-8")
    if version != library_version(library):
        raise ValueError("Installed header version differs from liboqs binary")


def public_vector(roots, name):
    folder = "lms" if name.startswith("LMS") else "xmss"
    filename = name.replace("/", "-") + ".rsp"
    if Path(filename).name != filename:
        raise ValueError("Invalid stateful profile filename")
    relative = Path(folder, filename)
    for index, root in enumerate(roots):
        try:
            with (Path(root) / relative).open("rb") as stream:
                contents = stream.read(2 * 1024 * 1024 + 1)
        except FileNotFoundError:
            continue
        break
    else:
        raise FileNotFoundError(relative)
    if len(contents) > 2 * 1024 * 1024:
        raise ValueError("Vector exceeds input limit")
    fields = {}
    for line in contents.splitlines():
        key, separator, value = line.partition(b" = ")
        if separator and key in (b"pk", b"sm", b"msg") and key not in fields:
            # The released LMS_SHA256_H5_W1.rsp has a stray leading quote on its sm line.
            if (name == "LMS_SHA256_H5_W1" and key == b"sm"
                    and hashlib.sha256(contents).hexdigest() == H5_W1_QUOTED_VECTOR):
                value = value.removeprefix(b'"')
            fields[key] = bytes.fromhex(value.decode("ascii"))
    if len(fields) != 3:
        raise ValueError("Vector is missing public fields")
    return fields, relative.as_posix(), hashlib.sha256(contents).hexdigest(), index


def check_wire_profile(name, key, signature):
    """Bind the vector's encoded parameter IDs to the specific provider entry under test."""
    if name.startswith("XMSS"):
        family, dimensions = name.split("-", 1)
        hash_id, height, width = dimensions.split("_")
        if family == "XMSS":
            # RFC 8391 and SP 800-208 XMSS parameter-set numbers.
            base = {("SHA2", "256"): 1, ("SHA2", "512"): 4, ("SHAKE", "256"): 7,
                    ("SHAKE", "512"): 10, ("SHA2", "192"): 13, ("SHAKE256", "256"): 16,
                    ("SHAKE256", "192"): 19}[(hash_id, width)]
            number = base + ["10", "16", "20"].index(height)
        else:
            base = {("SHA2", "256"): 1, ("SHAKE", "256"): 17}[(hash_id, width)]
            number = base + ["20/2", "20/4", "40/2", "40/4", "40/8", "60/3", "60/6", "60/12"].index(height)
        if key[:4] != number.to_bytes(4, "big"):
            raise ValueError("XMSS public key has a different parameter identifier")
        return
    if not re.fullmatch(r"LMS_SHA256(?:_H(?:5|10|15|20|25)_W[1248])+", name):
        raise ValueError("Unknown stateful public-key profile")
    # RFC 8554 sections 4.5, 5.3 and 6.2. Check the parameters at every HSS level.
    levels = re.findall(r"_H(\d+)_W(\d+)", name)
    if int.from_bytes(key[:4], "big") != len(levels) or int.from_bytes(signature[:4], "big") + 1 != len(levels):
        raise ValueError("HSS level count differs from the selected profile")
    offset, public_types = 4, key[4:12]
    for i, (height, width) in enumerate(levels):
        h, w = int(height), int(width)
        tree_type = (4 + h // 5).to_bytes(4, "big")
        ots_type = {1: 1, 2: 2, 4: 3, 8: 4}[w].to_bytes(4, "big")
        chains = {1: 265, 2: 133, 4: 67, 8: 34}[w]
        tree_offset = offset + 8 + 32 * (1 + chains)
        if (public_types != tree_type + ots_type or signature[offset + 4:offset + 8] != ots_type
                or signature[tree_offset:tree_offset + 4] != tree_type):
            raise ValueError("LMS public key or signature has a different parameter identifier")
        offset = tree_offset + 4 + h * 32
        if i + 1 < len(levels):
            public_types = signature[offset:offset + 8]
            offset += 56
    if offset != len(signature):
        raise ValueError("HSS signature framing differs from the selected profile")


def verify_stateful(library, obj, lengths, fields, name):
    key, signature, message = fields[b"pk"], fields[b"sm"], fields[b"msg"]
    if (name.startswith("LMS_") and len(name.split("_")) == 4
            and len(key) + 4 == lengths[0] and len(signature) + 4 == lengths[1]):
        # RFC 8554 section 6.2: wrap a bare LMS public key/signature in one-level HSS.
        key = (1).to_bytes(4, "big") + key
        signature = bytes(4) + signature
    if len(key) != lengths[0] or len(signature) != lengths[1]:
        raise ValueError("Vector public-key or signature length differs from provider descriptor")
    check_wire_profile(name, key, signature)
    verify = function(library, "OQS_SIG_STFL_verify", c.c_int, VOID, VOID, SIZE, VOID, SIZE, VOID)
    check(verify(obj, message, len(message), signature, len(signature), key) == 0, "verify_vector")
    changed = message + b"\x01"
    check(verify(obj, changed, len(changed), signature, len(signature), key) == -1, "reject_changed_message")
    checks = ["verify_vector", "reject_changed_message"]
    if name.startswith("LMS_") and int.from_bytes(key[:4], "big") > 1:
        # RFC 8554 sections 4.5 and 6.2: after Nspk, q and the LM-OTS
        # typecode, C belongs to the top signature on its child public key.
        bad_link = signature[:12] + bytes([signature[12] ^ 1]) + signature[13:]
        check(verify(obj, message, len(message), bad_link, len(bad_link), key) == -1,
              "reject_changed_parent_signature")
        checks.append("reject_changed_parent_signature")
    return checks


def run_profile(path, shim, kind, name, *vectors):
    reader = c.CDLL(shim)
    prefix = PREFIXES[kind]
    row = {"kind": kind, "profile": name}
    with initialized(path) as library:
        check_reader(reader, library)
        obj = function(library, prefix + "_new", VOID, TEXT)(name.encode("utf-8"))
        if not obj:
            raise ValueError("Provider could not instantiate enabled profile")
        try:
            info = function(reader, "pqtandem_" + kind + "_info", TEXT, VOID, c.POINTER(SIZE))
            lengths = (SIZE * {"kem": 4, "signature": 3, "stateful_signature": 2}[kind])()
            revision = info(obj, lengths)
            row["algorithm_revision"] = revision.decode("utf-8") if revision else None
            if kind == "kem":
                exercise_kem(library, obj, list(lengths))
            elif kind == "signature":
                row["input_mode"] = "external_mu" if name in EXTERNAL_MU else "message"
                exercise_signature(library, obj, list(lengths), name)
            else:
                row["scope"] = "public_vector_verification"
                fields, row["vector_file"], row["vector_file_sha256"], row["vector_source_index"] = public_vector(vectors, name)
                row["checks"] = verify_stateful(library, obj, list(lengths), fields, name)
            row.update(status="pass", stage="complete")
        except CheckFailure as err:
            row.update(status="fail", stage=str(err))
        except FileNotFoundError:
            row.update(status="not_tested", stage="vector_unavailable")
        except OSError:
            row.update(status="error", stage="input", detail="Could not read the supplied vector file")
        except (KeyError, ValueError) as err:
            row.update(status="error", stage="input", detail=str(err))
        finally:
            function(library, prefix + "_free", None, VOID)(obj)
    return row


def plan_stateful(enabled, vectors_supplied, skip):
    """Decide what the enabled stateful identifiers get: a summary status, its reason and an action."""
    if vectors_supplied:
        return ("public_vectors_requested" if enabled else "no_enabled_profiles",
                "Runs verification only using the supplied liboqs-format vectors", "verify")
    if enabled and skip:
        return "skipped_by_request", "Enabled profiles were left out with --skip-stateful", "omit"
    if enabled:
        # An enabled algorithm that nothing exercised must not end in a passing report.
        return ("vectors_not_supplied",
                "Enabled profiles need --stateful-vectors, or --skip-stateful to leave them out", "not_tested")
    return "unexercised", "Requires key-state tracking and persistence", "omit"


def setup_detail(err):
    """Word a setup failure for the report without the local paths in operating-system errors."""
    if isinstance(err, ValueError) and not isinstance(err, UnicodeError):
        return str(err)  # worded by this adapter
    if isinstance(err, AttributeError):
        return "The library does not export the expected liboqs functions"
    if isinstance(err, subprocess.SubprocessError):
        return "A helper process failed or exceeded its time limit"
    return "Could not load the liboqs library or use the temporary workspace"


def report_for(args):
    try:
        binary = args.library.resolve(strict=True)
        headers = args.include.resolve(strict=True)
    except OSError as err:
        print(f"probe-oqs: {err}", file=sys.stderr)
        raise ValueError("The liboqs library or the header directory does not exist") from None
    if any(not directory.is_dir() for directory in args.stateful_vectors):
        raise ValueError("The supplied stateful-vector directory does not exist")
    report = {
        "schema_version": 1, "operation": "probe-oqs", "scope": "same_provider_roundtrip",
        "provider": "liboqs",
        "platform": {"os": platform.system(), "architecture": platform.machine()},
        "checks": {
            "kem": ["keygen", "encapsulate", "decapsulate", "compare_shared_secrets"],
            "signature": ["keygen", "sign", "verify", "reject_changed_message"],
        },
    }
    with tempfile.TemporaryDirectory(prefix="pqtandem-oqs-") as tmp:
        shim = compile_reader(headers, args.cc, Path(tmp))
        # A short-lived process releases the reader DLL before temporary-file cleanup on Windows.
        check_headers = subprocess.run(
            [sys.executable, str(Path(__file__).resolve()), "_headers", str(binary), str(shim)],
            capture_output=True, timeout=30,
        )
        if check_headers.returncode:
            sys.stderr.write(check_headers.stderr.decode("utf-8", "replace"))
            raise ValueError("Cannot load the reader or match the installed headers to the liboqs binary")
        with initialized(binary) as library:
            report["provider_version"] = library_version(library)
            with binary.open("rb") as stream:
                digest = hashlib.sha256()
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
                report["library_sha256"] = digest.hexdigest()
            profiles, disabled = [], {}
            for kind in ("kem", "signature"):
                available, disabled[kind] = inventory(library, kind)
                profiles.extend((kind, name) for name in available)
            report["disabled"] = disabled
            stateful = {"status": "unexercised", "reason": "Requires key-state tracking and persistence"}
            untested = []
            if hasattr(library, "OQS_SIG_STFL_alg_is_enabled"):
                stateful["enabled"], stateful["disabled"] = inventory(library, "stateful_signature")
                stateful["status"], stateful["reason"], action = plan_stateful(
                    stateful["enabled"], bool(args.stateful_vectors), args.skip_stateful)
                if action == "verify":
                    stateful["signing"] = "unexercised"
                    profiles.extend(("stateful_signature", name) for name in stateful["enabled"])
                    report["checks"]["stateful_signature"] = ["verify_vector", "reject_changed_message"]
                    if stateful["enabled"]:
                        report["scope"] = "provider_roundtrips_and_public_verification"
                elif action == "not_tested":
                    untested = stateful["enabled"]
            else:
                stateful["inventory"] = "unavailable"
            report["stateful_signatures"] = stateful

        def run_one(item):
            kind, name = item
            failed = {"kind": kind, "profile": name, "status": "error"}
            command = [sys.executable, str(Path(__file__).resolve()), "_worker",
                       str(binary), str(shim), kind, name]
            if kind == "stateful_signature":
                command.extend(str(directory.resolve()) for directory in args.stateful_vectors)
            try:
                run = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                     timeout=args.timeout, check=True)
                return json.loads(run.stdout)
            except subprocess.TimeoutExpired:
                return {**failed, "stage": "worker_timeout", "timeout_seconds": args.timeout}
            except subprocess.CalledProcessError as err:
                return {**failed, "stage": "worker_error", "return_code": err.returncode}
            except ValueError:
                return {**failed, "stage": "worker_report"}

        with ThreadPoolExecutor(max_workers=args.jobs) as pool:
            results = list(pool.map(run_one, profiles))
    results.extend({"kind": "stateful_signature", "profile": name, "status": "not_tested",
                    "stage": "vectors_not_supplied"} for name in untested)
    if any("reject_changed_parent_signature" in row.get("checks", ()) for row in results):
        # Only HSS vectors with more than one level get this check. Each row lists the checks it passed.
        report["checks"]["stateful_signature"].append("reject_changed_parent_signature")
    report["results"] = results
    counts = {s: sum(row["status"] == s for row in results)
              for s in ("pass", "fail", "error", "not_tested")}
    report["counts"] = counts
    code = 2 if not results or counts["error"] or counts["not_tested"] else int(bool(counts["fail"]))
    report["status"] = {0: "pass", 1: "fail", 2: "error"}[code]
    return report, code


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def main():
    if sys.argv[1:2] == ["_headers"]:
        with initialized(sys.argv[2]) as library:
            check_reader(c.CDLL(sys.argv[3]), library)
        return 0
    if sys.argv[1:2] == ["_worker"]:
        print(json.dumps(run_profile(*sys.argv[2:])))
        return 0
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True, help="trusted liboqs shared library file")
    parser.add_argument("--include", type=Path, required=True, help="matching installed headers, containing oqs/oqs.h")
    parser.add_argument("--cc", default="cl" if os.name == "nt" else "cc", help="C compiler for this platform")
    parser.add_argument("--jobs", type=positive, default=1, help="maximum concurrent profiles")
    parser.add_argument("--timeout", type=positive, default=180, help="seconds per profile")
    parser.add_argument("--stateful-vectors", type=Path, action="append", default=[],
                        help="verify public .rsp vectors from this root; repeat in search order, first file wins")
    parser.add_argument("--skip-stateful", action="store_true",
                        help="leave enabled stateful signatures out instead of reporting them as not tested")
    args = parser.parse_args()
    if args.skip_stateful and args.stateful_vectors:
        parser.error("--skip-stateful cannot be combined with --stateful-vectors")
    try:
        report, code = report_for(args)
    except (OSError, AttributeError, ValueError, subprocess.SubprocessError) as err:
        # The full cause, which can name local paths, is for the operator only.
        print(f"probe-oqs setup failed: {type(err).__name__}: {err}", file=sys.stderr)
        report = {"schema_version": 1, "operation": "probe-oqs", "status": "error",
                  "stage": "setup", "detail": setup_detail(err)}
        code = 2
    print(json.dumps(report, ensure_ascii=True, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
