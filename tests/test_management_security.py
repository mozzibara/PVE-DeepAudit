"""Fixed fixtures for read-only management security checks."""
import json
from datetime import datetime, timezone
import unittest
from pve_deepaudit.management_security import management_security_checks
from pve_deepaudit.command import _safe_auth_response, allowed, _safe_proxy_excerpt

NOW = datetime(2026, 11, 12, tzinfo=timezone.utc)
CERT = """Certificate:
        Validity
            Not After : Nov 20 00:00:00 2026 GMT
            Public Key Algorithm: rsaEncryption
                Public-Key: (1024 bit)
"""

def r(eid, body, status="ok"):
    return {"id": eid, "_stdout": body, "status": status, "truncated": False}

class ManagementTests(unittest.TestCase):
    def fixtures(self):
        return {"pve-custom-cert": r("01", CERT),
                "pve-custom-cert-key-present": r("02", ""),
                "pve-default-cert": r("03", CERT, "error"),
                "pveproxy-defaults": r("04", ""),
                "time-sync": r("05", "NTP=yes\nNTPSynchronized=no\n"),
                "pve-users": r("06", json.dumps([{"userid": "root@pam"}])),
                "token-metadata-abc": r("07", json.dumps(
                    {"count": 1, "unrestricted": 1, "no_expiry": 1})),
                "pve-tfa-metadata": r("08", json.dumps(
                    {"visible_users": 1, "entries_total": 0, "methods": {}})),
                **{f"pve-service-{x}": r("09", "active\n") for x in
                   ("pveproxy", "pvedaemon", "pve-cluster", "pvestatd")}}
    def test_sensitive_tfa_and_token_response_sanitized_before_persistence(self):
        original_tfa = [{"userid": "root@pam", "entries": [
            {"type": "totp", "secret": "TEST-SECRET-TFA", "data": "privateOTP"},
            {"type": "webauthn", "credential_id": "secret-credential-id"}]}]
        cleaned = _safe_auth_response("pve-tfa-metadata", json.dumps(original_tfa))
        self.assertIsNotNone(cleaned)
        self.assertEqual(json.loads(cleaned)["methods"], {"totp": 1, "webauthn": 1})
        self.assertNotIn("TEST-SECRET", cleaned)
        self.assertNotIn("secret-credential-id", cleaned)
        original_tokens = [{"tokenid": "hidden-tokenid", "comment": "password=TEST-SECRET",
                            "privsep": 0, "expire": 0}]
        token_result = _safe_auth_response("token-metadata-abc", json.dumps(original_tokens))
        self.assertEqual(json.loads(token_result)["unrestricted"], 1)
        self.assertNotIn("hidden-tokenid", token_result)
        self.assertNotIn("TEST-SECRET", token_result)

    def test_malformed_auth_is_unknown_and_mutation_denied(self):
        self.assertIsNone(_safe_auth_response("pve-tfa-metadata", '{"token":"secret"}'))
        self.assertIsNone(_safe_auth_response("token-metadata-abc", 'not-json'))
        self.assertTrue(allowed(("pvesh", "get", "/access/tfa", "--output-format", "json")))
        self.assertTrue(allowed(("pvesh", "get", "/access/users/root@pam/token", "--output-format", "json")))
        self.assertFalse(allowed(("pvesh", "post", "/access/users/root@pam/token", "--output-format", "json")))
        self.assertFalse(allowed(("systemctl", "restart", "pveproxy")))

    def test_tls_key_override_path_is_not_persisted(self):
        raw = 'ALLOW_FROM="192.168.0.0/16"\nTLS_KEY_FILE="/root/EXAMPLE_SECRET_KEY"\n'
        safe = _safe_proxy_excerpt(raw)
        self.assertIn("PVE_DEEPAUDIT_TLS_KEY_OVERRIDE=1", safe)
        self.assertNotIn("/root/EXAMPLE_SECRET_KEY", safe)

    def test_cert_time_token_findings(self):
        codes = {x["rule_id"] for x in management_security_checks(self.fixtures(), now=NOW)}
        self.assertTrue({"PVE_CERT_EXPIRING", "PVE_CERT_WEAK_KEY",
                         "PVE_CERT_SAN_UNKNOWN", "PVE_TIME_SYNC_UNVERIFIED",
                         "PVE_TOKEN_PRIVSEP_OFF", "PVE_TFA_ZERO_VISIBLE"} <= codes)
    def test_tls_override_prevents_wrong_assumption(self):
        records = self.fixtures()
        records["pveproxy-defaults"]["_stdout"] = "PVE_DEEPAUDIT_TLS_KEY_OVERRIDE=1"
        codes = {x["rule_id"] for x in management_security_checks(records, now=NOW)}
        self.assertIn("PVE_CERT_UNVERIFIED", codes)
        self.assertNotIn("PVE_CERT_EXPIRING", codes)
    def test_unknown_does_not_mean_healthy_or_expired(self):
        codes = {x["rule_id"] for x in management_security_checks({}, now=NOW)}
        self.assertIn("PVE_CERT_UNVERIFIED", codes)
        self.assertIn("PVE_TIME_SYNC_UNKNOWN", codes)
        self.assertIn("PVE_TFA_COVERAGE_UNKNOWN", codes)
        self.assertNotIn("PVE_CERT_EXPIRED", codes)

if __name__ == "__main__":
    unittest.main()
