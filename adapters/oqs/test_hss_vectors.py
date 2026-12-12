"""Check the public HSS fixtures, optionally with a stateful-enabled liboqs build."""

import ctypes
import hashlib
import json
import os
from pathlib import Path
import unittest
from unittest.mock import patch

import probe


VECTORS = Path(__file__).resolve().parents[2] / "examples" / "oqs-vectors"
HEIGHTS = [(top, bottom) for top in (15, 20) for bottom in (5, 10, 15, 20) if bottom <= top]


def fixture(top, bottom):
    name = f"LMS_SHA256_H{top}_W8_H{bottom}_W8"
    fields, _, _, _ = probe.public_vector([VECTORS], name)
    return name, fields[b"pk"], fields[b"msg"], fields[b"sm"]


def uint32(data):
    return int.from_bytes(data[:4], "big")


class HssFixtures(unittest.TestCase):
    def test_probe_detects_a_verifier_that_ignores_the_parent_signature(self):
        name, key, message, signature = fixture(10, 5)
        fields = {b"pk": key, b"msg": message, b"sm": signature}

        def only_checks_message(obj, payload, size, sig, sig_size, pk):
            return 0 if payload == message else -1

        with patch.object(probe, "function", return_value=only_checks_message):
            with self.assertRaisesRegex(probe.CheckFailure, "reject_changed_parent_signature"):
                probe.verify_stateful(None, None, [len(key), len(signature)], fields, name)

    def test_parameters_framing_and_one_time_leaf_use(self):
        # RFC 8554 sections 5.3, 5.4 and 6.2. Each SHA256/N32/W8 LM-OTS
        # signature consists of a typecode, a 32-byte randomizer and 34 chains.
        used = {}
        for top, bottom in HEIGHTS:
            name, key, message, signature = fixture(top, bottom)
            with self.subTest(profile=name):
                self.assertEqual((len(key), uint32(key), uint32(signature)), (60, 2, 1))
                probe.check_wire_profile(name, key, signature)
                upper_end = 4 + 4 + (4 + 32 + 34 * 32) + 4 + top * 32
                child = signature[upper_end:upper_end + 56]
                levels = [(key[4:], signature[4:upper_end], child, top),
                          (child, signature[upper_end + 56:], message, bottom)]
                for public_key, sig, signed, height in levels:
                    q = uint32(sig)
                    self.assertLess(q, 2 ** height)
                    statement = (signed, sig)
                    self.assertEqual(used.setdefault((public_key, q), statement), statement,
                                     "One LM-OTS leaf appears in two different signatures")

    def test_both_verification_reports_record_the_public_fixture_bytes(self):
        reports = VECTORS.parent / "reports"
        bc = json.loads((reports / "bouncycastle-1.87-hss-high.json").read_bytes())
        oqs = json.loads((reports / "liboqs-0.17.0-supplement.json").read_bytes())
        bc_rows = {r["profile"]: r for r in bc["results"]}
        oqs_rows = {r["profile"]: r for r in oqs["results"] if r["kind"] == "stateful_signature"}
        names = {f"LMS_SHA256_H{top}_W8_H{bottom}_W8" for top, bottom in HEIGHTS}
        self.assertEqual(set(bc_rows), names)
        checks = ["verify_vector", "reject_changed_message", "reject_changed_parent_signature"]
        self.assertEqual(bc["checks"], checks)
        # The report's own list of stateful checks names the parent-signature control too.
        self.assertEqual(oqs["checks"]["stateful_signature"], checks)
        for name in sorted(names):
            with self.subTest(profile=name):
                digest = hashlib.sha256((VECTORS / "lms" / f"{name}.rsp").read_bytes()).hexdigest()
                self.assertEqual(oqs_rows[name]["checks"], checks)
                for row in (bc_rows[name], oqs_rows[name]):
                    self.assertEqual((row["status"], row["vector_file_sha256"]), ("pass", digest))

    @unittest.skipUnless(os.getenv("PQTANDEM_STFL_LIBOQS"), "set PQTANDEM_STFL_LIBOQS to a stateful-enabled shared library")
    def test_liboqs_verifies_both_levels_and_rejects_tampering(self):
        with probe.initialized(os.environ["PQTANDEM_STFL_LIBOQS"]) as lib:
            new = probe.function(lib, "OQS_SIG_STFL_new", probe.VOID, probe.TEXT)
            verify = probe.function(lib, "OQS_SIG_STFL_verify", ctypes.c_int, probe.VOID, probe.VOID,
                                    probe.SIZE, probe.VOID, probe.SIZE, probe.VOID)
            release = probe.function(lib, "OQS_SIG_STFL_free", None, probe.VOID)
            for top, bottom in HEIGHTS:
                name, key, message, signature = fixture(top, bottom)
                with self.subTest(profile=name):
                    obj = new(name.encode("ascii"))
                    self.assertTrue(obj, "This liboqs build must enable the requested HSS profile")
                    try:
                        self.assertEqual(verify(obj, message, len(message), signature, len(signature), key), 0)
                        changed = message + b"\x01"
                        self.assertEqual(verify(obj, changed, len(changed), signature, len(signature), key), -1)
                        # Alter only C in the upper LM-OTS signature on the child
                        # public key. Every parameter, length and leaf signature is intact.
                        bad_link = signature[:12] + bytes([signature[12] ^ 1]) + signature[13:]
                        self.assertEqual(verify(obj, message, len(message), bad_link, len(bad_link), key), -1)
                    finally:
                        release(obj)


if __name__ == "__main__":
    unittest.main()
