"""OSV-Scanner / Grype / OpenSCAP data-only schema and no-secret regressions."""
from pathlib import Path
import json
import tempfile
import unittest

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.external_security_adapters import import_security_scan


class SecurityAdapterTests(unittest.TestCase):
    def use(self, kind, body):
        with tempfile.TemporaryDirectory() as base:
            p = Path(base) / "source"
            p.write_bytes(body if isinstance(body, bytes) else json.dumps(body).encode())
            store = EvidenceStore(Path(base) / "out")
            result, metadata = import_security_scan(kind, "safe=" + str(p), store)
            text = " ".join((store.path / v["path"]).read_text()
                            for v in store.manifest())
            return result, metadata, text

    def test_osv_real_v2_json_shape_no_package_name_or_source_path(self):
        findings, meta, saved = self.use("osv", {
            "results": [{"source": {"path": "/root/private/lockfile"},
                         "packages": [{"package": {"name": "secret-pkg", "ecosystem": "Go",
                                                   "version": "1.2.3"},
                                       "vulnerabilities": [{"id": "GHSA-1111-2222-3333"}]}]}]})
        self.assertEqual(meta["imported"], 1)
        self.assertEqual(findings[0]["rule_id"], "OSV_EXTERNAL_GHSA-1111-2222-3333")
        self.assertNotIn("secret-pkg", saved + json.dumps(findings))
        self.assertNotIn("/root/private", saved + json.dumps(findings))
        self.assertEqual(findings[-1]["severity"], "unknown")

    def test_grype_shape_severity_not_health_certification(self):
        items, meta, saved = self.use("grype", {
            "matches": [{"vulnerability": {"id": "CVE-2026-12345", "severity": "High"},
                         "artifact": {"name": "hidden-pkg", "version": "1.0"}}]})
        self.assertEqual(items[0]["severity"], "warning")
        self.assertEqual(items[0]["rule_id"], "GRYPE_EXTERNAL_CVE-2026-12345")
        self.assertNotIn("hidden-pkg", saved + json.dumps(items))

    def test_scap_namespaced_rule_results_only(self):
        xml = b'''<Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2">
          <TestResult><rule-result idref="secret-rule-name">
          <result>fail</result></rule-result>
          <rule-result idref="another"><result>pass</result></rule-result>
          </TestResult></Benchmark>'''
        items, meta, saved = self.use("scap", xml)
        self.assertEqual(meta["imported"], 1)
        self.assertEqual(items[0]["severity"], "warning")
        self.assertNotIn("secret-rule-name", saved + json.dumps(items))

    def test_safe_xml_declaration_supported(self):
        xml = b'<?xml version="1.0"?><Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2"><TestResult><rule-result idref="secret-private-rule"><result>fail</result></rule-result></TestResult></Benchmark>'
        findings, meta, saved = self.use("scap", xml)
        self.assertEqual(meta["imported"], 1)
        self.assertTrue(findings[0]["rule_id"].startswith("SCAP_EXTERNAL_RULE_"))
        self.assertNotIn("secret-private-rule", saved + json.dumps(findings))

    def test_xml_dtd_and_unknown_json_are_rejected_before_evidence(self):
        with tempfile.TemporaryDirectory() as base:
            p = Path(base) / "bad"
            store = EvidenceStore(Path(base) / "out")
            p.write_text('<!DOCTYPE a [<!ENTITY x "secret">]><a>&x;</a>')
            with self.assertRaises(ValueError):
                import_security_scan("scap", "safe=" + str(p), store)
            p.write_text('{"results":[{"packages":"wrong"}]}')
            with self.assertRaises(ValueError):
                import_security_scan("osv", "safe=" + str(p), store)
            self.assertEqual(store.manifest(), [])

if __name__ == "__main__":
    unittest.main()
