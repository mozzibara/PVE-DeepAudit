import json
import tempfile
import unittest
from pathlib import Path
from pve_deepaudit.adapters import import_trivy_report
from pve_deepaudit.evidence import EvidenceStore


class TrivyTests(unittest.TestCase):
    def test_vuln_and_misconfig_but_not_secrets(self):
        data = {"SchemaVersion": 2, "Results": [{
            "Target": "nginx:latest",
            "Vulnerabilities": [{
                "VulnerabilityID": "CVE-2026-0123", "PkgName": "nginx",
                "InstalledVersion": "1.2.3", "Severity": "HIGH", "Title": "Example"
            }],
            "Misconfigurations": [{
                "ID": "DS-001", "Severity": "CRITICAL",
                "Title": "Network policy", "Message": "Policy allows too much"
            }],
            "Secrets": [{
                "RuleID": "secret", "Match": "password=never-store-this"
            }]
        }]}
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "trivy.json"
            path.write_text(json.dumps(data))
            store = EvidenceStore(Path(d))
            findings, meta = import_trivy_report(f"guest={path.resolve()}", store)
            self.assertEqual(len(findings), 2)
            self.assertEqual({x["severity"] for x in findings}, {"warning", "critical"})
            self.assertNotIn("never-store-this", json.dumps(findings))
            self.assertEqual(meta["excluded_from_import"], "Secrets results")

    def test_invalid_trivy_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "result.json"
            p.write_text('{"Other":[]}')
            with self.assertRaises(ValueError):
                import_trivy_report(f"guest={p.resolve()}", EvidenceStore(Path(d)))


if __name__ == "__main__":
    unittest.main()
