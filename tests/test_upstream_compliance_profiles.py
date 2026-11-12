"""ComplianceAsCode XCCDF profile import: source structure only, never compliance."""
from pathlib import Path
import tempfile
import json
import unittest
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.compliance_profiles import import_compliance_benchmark


class ProfilesTests(unittest.TestCase):
    def test_namespaced_profile_metadata_and_no_sensitive_ids(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "xccdf.xml"
            p.write_text('''<?xml version="1.0"?>
              <Benchmark xmlns="http://checklists.nist.gov/xccdf/1.2" id="private-benchmark">
              <Profile id="private-standard"><title>secret-profile</title>
              <select idref="rule-private-one" selected="true"/>
              <select idref="rule-private-two" selected="false"/></Profile></Benchmark>''')
            store = EvidenceStore(Path(d) / "out")
            f, m, projected = import_compliance_benchmark("policy=" + str(p), store)
            self.assertEqual(projected["profile_count"], 1)
            self.assertEqual(projected["profiles"][0]["explicit_selected_rules"], 1)
            self.assertEqual(projected["result"], "not-evaluated")
            self.assertEqual(projected["platform_compatibility"], "unknown")
            combined = json.dumps(projected) + json.dumps(f)
            combined += (store.path / store.manifest()[0]["path"]).read_text()
            for secret in ("private-standard", "secret-profile", "rule-private"):
                self.assertNotIn(secret, combined)

    def test_entity_payload_and_missing_profile_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "malicious.xml"
            store = EvidenceStore(Path(d) / "out")
            p.write_text('<!DOCTYPE x [<!ENTITY foo SYSTEM "file:///etc/shadow">]><Benchmark/>')
            with self.assertRaises(ValueError):
                import_compliance_benchmark("policy=" + str(p), store)
            p.write_text('<Benchmark><Rule id="only-rule"/></Benchmark>')
            with self.assertRaises(ValueError):
                import_compliance_benchmark("policy=" + str(p), store)
            self.assertEqual(store.manifest(), [])

if __name__ == "__main__":
    unittest.main()
