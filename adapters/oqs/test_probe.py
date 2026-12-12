"""Unit controls; supply PQTANDEM_LIBOQS and PQTANDEM_OQS_INCLUDE to replay two native profiles."""

import ctypes as c
import os
from pathlib import Path
import subprocess
import sys
import json
import tempfile
import unittest
from unittest.mock import patch

import probe


class Controls(unittest.TestCase):
    def test_stateful_vectors_follow_source_order(self):
        with tempfile.TemporaryDirectory() as directory:
            roots = [Path(directory) / name for name in ("first", "second")]
            for index, root in enumerate(roots):
                (root / "lms").mkdir(parents=True)
                (root / "lms" / "LMS_SHA256_H5_W1.rsp").write_text(
                    f"pk = {index:02x}\nmsg = 01\nsm = 02\n", encoding="ascii")
            data, name, _, index = probe.public_vector(roots, "LMS_SHA256_H5_W1")
            self.assertEqual((data[b"pk"], name, index), (b"\x00", "lms/LMS_SHA256_H5_W1.rsp", 0))
            with self.assertRaises(FileNotFoundError):
                probe.public_vector(roots, "LMS_SHA256_H5_W2")

    def test_stateful_profile_labels_are_bound_to_public_key_parameters(self):
        key = (7).to_bytes(4, "big")
        probe.check_wire_profile("XMSS-SHAKE_10_256", key, b"")
        with self.assertRaisesRegex(ValueError, "identifier"):
            probe.check_wire_profile("XMSS-SHA2_10_256", key, b"")

    def test_success_codes_without_a_shared_secret_do_not_pass(self):
        with patch.object(probe, "function", return_value=lambda *args: 0):
            with self.assertRaisesRegex(probe.CheckFailure, "compare_shared_secrets"):
                probe.exercise_kem(None, None, [32, 32, 32, 32])

    def test_signature_accepting_both_messages_does_not_pass(self):
        def entry(library, name, *abi):
            if name == "OQS_SIG_sign":
                def sign(obj, signature, length, msg, msg_len, secret):
                    c.cast(length, c.POINTER(probe.SIZE))[0] = 32
                    return 0
                return sign
            return lambda *args: 0
        with patch.object(probe, "function", side_effect=entry):
            with self.assertRaisesRegex(probe.CheckFailure, "reject_changed_message"):
                probe.exercise_signature(None, None, [32, 32, 32])

    def test_missing_library_returns_setup_error_json(self):
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, probe.__file__, "--library", str(Path(d) / "absent-library"),
                                  "--include", d], capture_output=True)
        self.assertEqual(out.returncode, 2)
        report = json.loads(out.stdout)
        self.assertEqual(report["stage"], "setup")
        # The shareable report omits the local path. The operator still sees it on standard error.
        self.assertNotIn("absent-library", report["detail"])
        self.assertIn(b"absent-library", out.stderr)

    def test_setup_details_use_fixed_wording_for_operating_system_errors(self):
        private = "/home/someone/private/liboqs.so"
        for err in (OSError(private + ": cannot open shared object file"),
                    AttributeError(private + ": undefined symbol: OQS_init"),
                    subprocess.CalledProcessError(1, ["cc", "-I", private]),
                    UnicodeDecodeError("utf-8", private.encode(), 0, 1, private)):
            self.assertNotIn("someone", probe.setup_detail(err))
        self.assertEqual(probe.setup_detail(ValueError("The C compiler was not found")),
                         "The C compiler was not found")

    def test_missing_compiler_is_reported_without_the_command_line(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, "^The C compiler was not found$"):
                probe.compile_reader(Path(d), str(Path(d) / "absent-compiler"), Path(d))

    def test_enabled_stateful_profiles_are_never_left_out_silently(self):
        enabled = ["LMS_SHA256_H5_W1"]
        self.assertEqual(probe.plan_stateful(enabled, False, False)[::2], ("vectors_not_supplied", "not_tested"))
        self.assertEqual(probe.plan_stateful(enabled, False, True)[::2], ("skipped_by_request", "omit"))
        self.assertEqual(probe.plan_stateful(enabled, True, False)[::2], ("public_vectors_requested", "verify"))
        # A build without enabled stateful profiles has nothing to leave out.
        self.assertEqual(probe.plan_stateful([], False, False)[::2], ("unexercised", "omit"))
        self.assertEqual(probe.plan_stateful([], True, False)[::2], ("no_enabled_profiles", "verify"))

    def test_skipping_and_supplying_stateful_vectors_are_exclusive(self):
        with tempfile.TemporaryDirectory() as d:
            out = subprocess.run([sys.executable, probe.__file__, "--library", d, "--include", d,
                                  "--skip-stateful", "--stateful-vectors", d], capture_output=True)
        self.assertEqual(out.returncode, 2)
        self.assertEqual(out.stdout, b"")
        self.assertIn(b"--skip-stateful cannot be combined", out.stderr)

    @unittest.skipUnless(os.getenv("PQTANDEM_LIBOQS") and os.getenv("PQTANDEM_OQS_INCLUDE"),
                         "requires a liboqs build with ML-KEM and ML-DSA enabled")
    def test_real_kem_and_signature(self):
        binary = os.environ["PQTANDEM_LIBOQS"]
        include = Path(os.environ["PQTANDEM_OQS_INCLUDE"])
        with tempfile.TemporaryDirectory() as d:
            shim = probe.compile_reader(include, os.getenv("CC", "cl" if os.name == "nt" else "cc"), Path(d))
            for kind, name in [("kem", "ML-KEM-768"), ("signature", "ML-DSA-65")]:
                out = subprocess.run([sys.executable, probe.__file__, "_worker", binary,
                                      str(shim), kind, name], capture_output=True, check=True)
                self.assertEqual(json.loads(out.stdout)["status"], "pass")


if __name__ == "__main__":
    unittest.main()
