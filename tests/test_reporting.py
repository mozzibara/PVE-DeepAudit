import json
import tempfile
import unittest
from pathlib import Path

from pve_deepaudit.adapters import import_findings
from pve_deepaudit.checks import findings_for
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.reports import render_html, render_markdown, write_reports


class ReportingTests(unittest.TestCase):
    def test_html_escapes_untrusted_content(self):
        report = {
            "created_at": "2026-01-01", "summary": {"node": "<script>", "guests": []},
            "findings": [{"severity": "warning", "title": "<img onerror=alert(1)>",
                          "detail": "bad", "evidence_ids": ["0001"]}],
            "coverage": {"logs": {"status": "complete", "successful": 1, "attempted": 1}}
        }
        html = render_html(report)
        self.assertNotIn("<script>", html)
        self.assertNotIn("<img onerror", html)
        self.assertIn("&lt;script&gt;", html)
        self.assertIn("Coverage", html)
        self.assertIn("Findings", render_markdown(report))
        with tempfile.TemporaryDirectory() as d:
            write_reports(Path(d), report)
            self.assertTrue((Path(d) / "report.json").exists())

    def test_portable_reports_redact_untrusted_findings_and_guest_labels(self):
        secret = "password=do-not-leak-report-123"
        report = {
            "created_at": "2026-11-12",
            "summary": {"node": "pve", "guests": [
                {"type": "qemu", "vmid": 101, "status": "stopped",
                 "name": secret}]},
            "findings": [{"severity": "warning", "title": "Imported finding",
                          "detail": secret, "evidence_ids": []}],
            "metrics": {"disks": []}, "topology": {}, "coverage": {},
            "adapters": [], "evidence_manifest": [],
        }
        with tempfile.TemporaryDirectory() as temp:
            write_reports(Path(temp), report)
            for name in ("report.json", "report.md", "report.html"):
                self.assertNotIn("do-not-leak-report-123",
                                 (Path(temp) / name).read_text())

    def test_adapter_import_has_provenance_and_no_execution(self):
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d))
            source = Path(d) / "external.json"
            source.write_text(json.dumps(
                {"findings": [{"severity": "critical", "title": "Remote finding",
                               "detail": "unverified"}]}))
            findings, provenance = import_findings(f"cv4pve={source.resolve()}", store)
            self.assertEqual(findings[0]["source"], "external:cv4pve:unverified")
            self.assertEqual(provenance["trust"], "unverified-third-party")
            self.assertEqual(len(store.records), 1)

    def test_no_false_positive_when_metrics_missing(self):
        class C:
            guests = []
            collected = {}
        result = findings_for(C())
        self.assertEqual(result["coverage"]["storage"]["status"], "not-collected")
        self.assertFalse(any(x["title"].startswith("Filesystem") for x in result["findings"]))

    def test_full_disk_rule_links_evidence(self):
        class C:
            guests = []
            collected = {"df": {
                "id": "0042", "status": "ok", "truncated": False,
                "_stdout": "Filesystem 1024-blocks Used Available Capacity Mounted on\n"
                           "/dev/sda 100 96 4 96% /var\n"
            }}
        result = findings_for(C())
        self.assertTrue(any(x["severity"] == "critical" and
                            "0042" in x["evidence_ids"] for x in result["findings"]))



class SmartExitTests(unittest.TestCase):
    def test_smartctl_nonzero_failure_bit_is_critical(self):
        class Collector:
            guests = []
            collected = {"smart-sda": {
                "id": "0008", "status": "error", "returncode": 8,
                "truncated": False, "_stdout": "",
            }}
        result = findings_for(Collector())
        self.assertTrue(any(
            f["severity"] == "critical" and f["evidence_ids"] == ["0008"]
            for f in result["findings"]))

    def test_smartctl_open_error_is_not_false_disk_failure(self):
        class Collector:
            guests = []
            collected = {"smart-sda": {
                "id": "0002", "status": "error", "returncode": 2,
                "truncated": False, "_stdout": "Unable to open device",
            }}
        self.assertFalse(any(
            f["title"].startswith("Disk SMART") for f in findings_for(Collector())["findings"]))

    def test_smartctl_prefail_bit_warning(self):
        class Collector:
            guests = []
            collected = {"smart-sda": {
                "id": "0016", "status": "error", "returncode": 16,
                "truncated": False, "_stdout": "threshold reached",
            }}
        self.assertTrue(any(
            f["severity"] == "warning" and "SMART prefail" in f["title"]
            for f in findings_for(Collector())["findings"]))

if __name__ == "__main__":
    unittest.main()
