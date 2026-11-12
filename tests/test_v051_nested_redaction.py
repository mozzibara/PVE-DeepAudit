"""v0.5.1 redaction regression for repeated encoding and malformed embedded JSON."""
import base64
import json
import unittest

from pve_deepaudit.evidence import redact


class DeepEncodingTests(unittest.TestCase):
    def test_double_base64_of_json_key_masked(self):
        raw = json.dumps({"credential_id": "sensitive-credential-value"}).encode()
        encoded = base64.b64encode(base64.b64encode(raw)).decode()
        cleaned = redact(json.dumps({"opaque": encoded}))
        self.assertNotIn(encoded, cleaned)
        self.assertNotIn("sensitive-credential-value", cleaned)

    def test_credential_id_and_auth_secret_are_sensitive_keys(self):
        source = {"credential_id": "registration-secret",
                  "authorization_method": "do-not-write",
                  "private_key": "abc"}
        output = redact(json.dumps(source))
        for token in ("registration-secret", "do-not-write", "abc"):
            self.assertNotIn(token, output)

    def test_malformed_nested_json_is_denied(self):
        raw = json.dumps({"json_payload": '{"unknown": "part", "unclosed": '})
        result = json.loads(redact(raw))
        self.assertIn("REDACTED", result["json_payload"])

if __name__ == "__main__":
    unittest.main()
