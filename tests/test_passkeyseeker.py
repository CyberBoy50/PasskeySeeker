import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import passkeyseeker as ps  # noqa: E402

EXAMPLES = os.path.join(os.path.dirname(__file__), "..", "examples")


def load(name):
    with open(os.path.join(EXAMPLES, name), encoding="utf-8") as fh:
        return json.load(fh)


class TestPasskeySeeker(unittest.TestCase):
    def test_registration_decodes_attested_data(self):
        result = ps.audit(load("registration.json"), "example.com", "https://example.com")
        auth = result["authenticator_data"]
        self.assertEqual(result["ceremony"], "webauthn.create")
        self.assertEqual(auth["attested"]["cose_key"]["algorithm_id"], -7)
        self.assertEqual(auth["attested"]["cose_key"]["curve"], "P-256")
        self.assertEqual(auth["attested"]["credential_id_length"], 32)
        self.assertTrue(auth["flags"]["user_verified"])
        self.assertNotEqual(result["verdict"], "FAIL")

    def test_assertion_passes(self):
        result = ps.audit(load("assertion.json"), "example.com", "https://example.com")
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["authenticator_data"]["sign_count"], 5)

    def test_suspicious_origin_fails(self):
        result = ps.audit(load("suspicious.json"), "example.com", "https://example.com")
        self.assertEqual(result["verdict"], "FAIL")

    def test_wrong_rp_id_fails(self):
        result = ps.audit(load("assertion.json"), "other-site.com")
        self.assertEqual(result["verdict"], "FAIL")

    def test_roman_urdu_messages(self):
        result = ps.audit(load("assertion.json"), "example.com", lang="ur")
        self.assertTrue(any("mojood" in c["message"] for c in result["checks"]))

    def test_cli_exit_codes(self):
        self.assertEqual(ps.main([os.path.join(EXAMPLES, "assertion.json"),
                                  "--rp-id", "example.com"]), 0)
        self.assertEqual(ps.main([os.path.join(EXAMPLES, "suspicious.json"),
                                  "--origin", "https://example.com"]), 1)

    def test_cbor_roundtrip_values(self):
        value, _ = ps.cbor_decode(bytes.fromhex("a201020326"))
        self.assertEqual(value, {1: 2, 3: -7})


if __name__ == "__main__":
    unittest.main()
