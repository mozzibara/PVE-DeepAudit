"""PVE certificate API projection and local TLS/nonmutating policy regression."""
import json
import unittest
from unittest.mock import patch

from pve_deepaudit.command import (
    _safe_certificate_response, _safe_nft_tables, _safe_nft_ruleset, _safe_auth_response, allowed
)
from pve_deepaudit.management_security import management_security_checks


def rec(k, obj):
    return {"id": k, "status": "ok", "truncated": False,
            "_stdout": json.dumps(obj)}


class CertificateSafetyTests(unittest.TestCase):
    def fixture(self):
        return [{"filename": "pveproxy-ssl.pem", "fingerprint": "AB:" * 31 + "AB",
                 "notbefore": 1760000000, "notafter": 1800000000,
                 "san": ["pve.example.invalid", "192.168.90.1"],
                 "public-key-type": "rsaEncryption", "public-key-bits": 2048,
                 "subject": "CN=private.hostname",
                 "issuer": "CN=private CA",
                 "pem": "-----BEGIN CERTIFICATE-----SECRET-PEM-DATA-----END CERTIFICATE-----"}]

    def test_pem_subject_san_values_removed_at_capture_boundary(self):
        safe = _safe_certificate_response(json.dumps(self.fixture()), "pve.example.invalid")
        self.assertIsNotNone(safe)
        for secret in ("SECRET-PEM-DATA", "private.hostname", "pve.example.invalid", "192.168.90.1"):
            self.assertNotIn(secret, safe)
        value = json.loads(safe)[0]
        self.assertTrue(value["san_matches_requested_host"])
        self.assertEqual(value["san_entries"], 2)
        self.assertEqual(value["sha256"], "ab" * 32)
        mismatch = json.loads(_safe_certificate_response(
            json.dumps(self.fixture()), "management.invalid"))[0]
        self.assertFalse(mismatch["san_matches_requested_host"])

    def test_api_optional_metadata_preserves_partial_result(self):
        source = [{"filename": "pve-ssl.pem", "fingerprint": "3c" * 32}]
        value = json.loads(_safe_certificate_response(json.dumps(source)))[0]
        self.assertIsNone(value["notafter"])
        self.assertIsNone(value["key_bits"])

    def test_local_matching_cert_has_no_remote_trust_claim(self):
        candidate = json.loads(_safe_certificate_response(
            json.dumps(self.fixture()), "management.invalid"))
        records = {"pve-certificates-info": rec("c", candidate),
                   "pve-live-tls": rec("l", {"sha256": "ab" * 32})}
        ids = {x["rule_id"] for x in management_security_checks(records)}
        self.assertIn("PVE_CERT_SAN_HOST_MISMATCH", ids)
        self.assertNotIn("PVE_TLS_CERT_MISMATCH", ids)

    def test_nft_tables_projection_ignores_comments_and_IPs(self):
        raw = {"nftables": [{"metainfo": {"version": "1.0"}},
                            {"table": {"family": "inet", "name": "proxmox-host",
                                       "comment": "password=EXAMPLE-SECRET"}}]}
        safe = _safe_nft_tables(json.dumps(raw))
        self.assertIsNotNone(safe)
        self.assertEqual(json.loads(safe)["proxmox_tables"], 1)
        self.assertNotIn("EXAMPLE-SECRET", safe)

    def test_nft_ruleset_projection_strips_ip_and_comments(self):
        raw = {"nftables": [
            {"table": {"family": "inet", "name": "proxmox-firewall"}},
            {"chain": {"family": "inet", "table": "proxmox-firewall",
                       "name": "input", "hook": "input", "policy": "drop"}},
            {"rule": {"family": "inet", "table": "proxmox-firewall",
                      "expr": [{"match": {"right": "TOKEN-SECRET-EXAMPLE"}}]}}]}
        clean = _safe_nft_ruleset(json.dumps(raw))
        self.assertEqual(json.loads(clean)["hook_chains"], 1)
        self.assertEqual(json.loads(clean)["rule_count"], 1)
        self.assertNotIn("TOKEN-SECRET-EXAMPLE", clean)

    def test_no_external_address_or_mutation_allowlist(self):
        self.assertTrue(allowed(("tls-local", "127.0.0.1:8006")))
        self.assertFalse(allowed(("tls-local", "example.org:8006")))
        self.assertTrue(allowed(("nft", "-j", "list", "tables")))
        self.assertTrue(allowed(("nft", "-j", "list", "ruleset")))
        self.assertFalse(allowed(("nft", "flush", "ruleset")))
        self.assertFalse(allowed(("pvesh", "post", "/nodes/pve/certificates/info",
                                  "--output-format", "json")))


if __name__ == "__main__":
    unittest.main()
