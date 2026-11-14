"""RED/GREEN v0.5.34: reject ambiguous numeric and Boolean sensitive identifiers.

An untrusted float/Boolean cannot be silently persisted as a VM identity.
A valid integer guest ID remains per-run HMAC, while diagnostic counters keep
their original integer/Boolean/None types.
"""
import unittest

from pve_deepaudit.direct_evidence import ProjectionFailure
from pve_deepaudit.portable_persistence import project_report

KEY = b"R" * 32


class SensitiveIdentifierTypeBoundaryTests(unittest.TestCase):
    def test_float_guest_identifier_is_rejected_before_persistence(self):
        report = {"summary": {"guests": [{"vmid": 101.5}]}}
        with self.assertRaises(ProjectionFailure):
            project_report(report, KEY)

    def test_boolean_guest_identifier_is_rejected_before_persistence(self):
        report = {"summary": {"guests": [{"vmid": True}]}}
        with self.assertRaises(ProjectionFailure):
            project_report(report, KEY)

    def test_int_guest_identifier_is_per_run_hmac_and_not_a_number(self):
        report = {"summary": {"guests": [{"vmid": 101}]}}
        projected = project_report(report, KEY)
        self.assertRegex(projected["summary"]["guests"][0]["vmid"],
                         r"^id-hmac:[a-f0-9]{32}$")

    def test_zero_false_none_are_distinct_diagnostic_values(self):
        report = {"coverage": {"synthetic": {
            "attempted": 0, "reconciled": False, "successful": None}}}
        saved = project_report(report, KEY)["coverage"]
        row = next(iter(saved.values()))
        self.assertIs(type(row["attempted"]), int)
        self.assertEqual(row["attempted"], 0)
        self.assertIs(row["reconciled"], False)
        self.assertIsNone(row["successful"])


    def test_source_defined_observed_node_only_is_not_lost_as_unknown(self):
        source = {"coverage": {"official-storage-plugin-scope": {
            "status": "observed-node-only", "successful": 0,
        }}}
        projected = project_report(source, KEY)["coverage"]
        row = next(iter(projected.values()))
        self.assertEqual(row["status"], "observed-node-only")
        self.assertIs(type(row["successful"]), int)
        self.assertEqual(row["successful"], 0)

    def test_manifest_bound_guest_evidence_links_remain_verifiable(self):
        report = {
            "summary": {"guests": [{
                "vmid": 101, "snapshot_evidence": "0001",
                "inventory_source": "0002", "config_evidence": "0003",
            }]},
            "evidence_manifest": [
                {"id": "0001"}, {"id": "0002"}, {"id": "0003"},
            ],
        }
        saved = project_report(report, KEY)
        guest = saved["summary"]["guests"][0]
        for name, value in (("snapshot_evidence", "0001"),
                            ("inventory_source", "0002"),
                            ("config_evidence", "0003")):
            self.assertEqual(guest[name], value)
        self.assertNotEqual(guest["vmid"], 101)

    def test_unbound_guest_evidence_link_is_rejected(self):
        report = {"summary": {"guests": [{"snapshot_evidence": "0004"}]},
                  "evidence_manifest": [{"id": "0001"}]}
        with self.assertRaises(ProjectionFailure):
            project_report(report, KEY)

    def test_report_source_only_allows_guest_evidence_reference_under_summary(self):
        report = {
            "metrics": {"docker": {"snapshot_evidence": "0001"}},
            "evidence_manifest": [{"id": "0001"}],
        }
        saved = project_report(report, KEY)["metrics"]["docker"]
        # Existing v0.5.33 structural names may be global, but the new
        # guest-reference value exemption must NOT leak into metrics.
        self.assertIn("snapshot_evidence", saved)
        self.assertRegex(saved["snapshot_evidence"],
                         r"^value-hmac:[a-f0-9]{32}$")


if __name__ == "__main__":
    unittest.main()
