"""v0.5.2 new summary rendering and semantic counter coverage."""
import unittest
from pve_deepaudit.reports import render_markdown, render_html
from pve_deepaudit.system_counters import counter_snapshot


class ReportV052Tests(unittest.TestCase):
    def test_visible_scope_in_html_and_markdown_without_sensitive_fields(self):
        report = {
            "summary": {"node": "pve", "guests": []},
            "created_at": "2026-11-12T12:00:00Z",
            "findings": [], "coverage": {},
            "metrics": {"disks": [], "storages": [], "docker": {},
                "pbs_readonly": {"status": "partial", "jobs": {"verify": {}}},
                "backup_history_quality": {"status": "partial",
                                           "visible_vzdump_tasks": 10,
                                           "reasons": ["sys-audit-unconfirmed"]}},
            "topology": {"nodes": [], "edges": [], "arrays": [], "status": "observed"},
            "network_topology": {"interfaces": [{"name": "eno1"}],
                "guest_links": [{"nic": "net0"}], "edges": [], "status": "observed"},
        }
        html, md = render_html(report), render_markdown(report)
        self.assertIn("Network topology", html)
        self.assertIn("Network adjacency", md)
        self.assertIn("sys-audit-unconfirmed", md.replace("\\", ""))
        self.assertIn("PBS job observation", html)
        self.assertIn("not restore proofs", html)

    def test_empty_good_command_outputs_do_not_prove_counter_observation(self):
        input_records = {
            "host-netdev": {"id": "1", "status": "ok", "_stdout": ""},
            "host-diskstats": {"id": "2", "status": "ok", "_stdout": ""},
        }
        self.assertEqual(counter_snapshot(input_records, [])["status"], "unavailable")


if __name__ == "__main__":
    unittest.main()
