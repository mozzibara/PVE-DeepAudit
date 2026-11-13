"""Trove-inspired, data-only Docker host/LXC observation regression suite."""
import json
import unittest

from pve_deepaudit.docker_inventory import (
    docker_inventory, docker_inventory_checks, docker_changes,
)
from pve_deepaudit.history import diff_reports
from pve_deepaudit.reports import render_html, render_markdown
from pve_deepaudit.health import runtime_checks


def rec(eid, entries, status="ok", truncated=False):
    lines = "\n".join(json.dumps(x) for x in entries)
    return {"id": eid, "status": status, "truncated": truncated,
            "_stdout": lines, "_stderr": ""}


def container(name, state="running", status="Up 2 hours", cid="0123456789",
              image="ghcr.io/example/web:stable"):
    return {"ID": cid, "Names": name, "State": state,
            "Status": status, "Image": image}


def report(inv):
    return {"schema_version": "1", "created_at": "2026-11-12T00:00:00Z",
            "summary": {"node": "pve", "guests": []},
            "coverage": {}, "findings": [], "topology": {},
            "metrics": {"docker": inv, "disks": [], "storages": []}}


class DockerInventoryTests(unittest.TestCase):
    def test_host_and_opted_in_lxc_are_distinct(self):
        records = {
            "host-docker": rec("0001", [container("nginx", cid="aaa")]),
            "lxc-102-docker": rec("0002", [container("redis", cid="bbb")]),
        }
        value = docker_inventory(records)
        self.assertEqual(value["status"], "observed")
        self.assertEqual(len(value["containers"]), 2)
        self.assertEqual({x["source"] for x in value["containers"]},
                         {"host-docker", "lxc-102-docker"})
        self.assertEqual({x["evidence_id"] for x in value["containers"]},
                         {"0001", "0002"})
        self.assertNotIn("aaa", json.dumps(value))
        self.assertNotIn("bbb", json.dumps(value))

    def test_running_without_healthcheck_is_unknown(self):
        inv = docker_inventory({"host-docker": rec("0001", [
            container("nginx", state="running", status="Up 3 hours")])})
        self.assertEqual(inv["containers"][0]["health"], "unknown")
        self.assertEqual(docker_inventory_checks(inv), [])

    def test_healthy_and_unhealthy_verdict_from_docker_ps(self):
        inv = docker_inventory({"host-docker": rec("0001", [
            container("a", status="Up 3 hours (healthy)"),
            container("b", status="Up 3 hours (unhealthy)", cid="qwe")])})
        self.assertEqual([c["health"] for c in inv["containers"]],
                         ["healthy", "unhealthy"])
        self.assertEqual({x["rule_id"] for x in runtime_checks({
            "host-docker": rec("0001", [
                container("a", status="Up 3 hours (healthy)"),
                container("b", status="Up 3 hours (unhealthy)", cid="qwe")])
        })}, {"DOCKER_UNHEALTHY"})

    def test_exited_nonzero_is_information_not_automatic_failure(self):
        inv = docker_inventory({"host-docker": rec("0001", [
            container("batch", "exited", "Exited (137) 10 minutes ago", "abc")])})
        self.assertEqual(inv["containers"][0]["exit_code"], 137)
        items = docker_inventory_checks(inv)
        self.assertEqual([x["severity"] for x in items], ["info"])
        self.assertEqual([x["rule_id"] for x in items], ["DOCKER_EXIT_NONZERO"])
        self.assertEqual(items[0]["evidence_ids"], ["0001"])

    def test_exited_zero_is_not_alerted(self):
        inv = docker_inventory({"host-docker": rec("0001", [
            container("batch", "exited", "Exited (0) 4 seconds ago")])})
        self.assertEqual(docker_inventory_checks(inv), [])

    def test_missing_host_docker_is_not_healthy(self):
        self.assertEqual(docker_inventory({})["status"], "not-collected")
        inv = docker_inventory({"host-docker": rec("0001", [], "error")})
        self.assertEqual(inv["status"], "unavailable")
        self.assertEqual(inv["sources"][0]["status"], "unavailable")

    def test_malformed_line_partial_does_not_suggest_missing_containers(self):
        r = rec("0001", [container("valid")])
        r["_stdout"] += "\n{garbage"
        inv = docker_inventory({"host-docker": r})
        self.assertEqual(inv["status"], "partial")
        self.assertEqual(inv["sources"][0]["malformed"], 1)
        self.assertEqual(len(inv["containers"]), 1)

    def test_truncated_source_never_trusted(self):
        inv = docker_inventory({"host-docker": rec("0001", [
            container("cut")], truncated=True)})
        self.assertEqual(inv["status"], "unavailable")
        self.assertEqual(inv["containers"], [])

    def test_disallow_unknown_source_names(self):
        inv = docker_inventory({"vm-101-docker": rec("0001", [
            container("not-allowed")])})
        self.assertEqual(inv["containers"], [])
        self.assertEqual(inv["status"], "not-collected")

    def test_name_and_image_are_html_and_markdown_escaped(self):
        inv = docker_inventory({"host-docker": rec("0001", [
            container("<iframe>bad</iframe>", image="evil|image")])})
        r = report(inv)
        self.assertNotIn("<iframe>", render_html(r))
        self.assertIn("&lt;iframe&gt;", render_html(r))
        self.assertIn("evil\\|image", render_markdown(r))
        self.assertIn("Docker service inventory", render_html(r))
        self.assertIn("Docker service inventory", render_markdown(r))


class DockerChangeTests(unittest.TestCase):
    def inventory(self, names):
        return docker_inventory({"host-docker": rec("0001", names)})

    def test_same_container_state_transition_is_observation(self):
        older = self.inventory([container("web", "running", cid="aaa")])
        newer = self.inventory([container("web", "exited",
                                          "Exited (1) 3 seconds ago", cid="aaa")])
        ch = docker_changes(older, newer)
        self.assertEqual(len(ch["state_changes"]), 1)
        self.assertEqual(ch["state_changes"][0]["after"], "exited")
        self.assertEqual(ch["state_changes"][0]["classification"],
                         "state-transition-not-failure-proof")

    def test_reused_name_new_id_is_not_same_container(self):
        older = self.inventory([container("web", "running", cid="aaa")])
        newer = self.inventory([container("web", "exited", "Exited (1)", cid="bbb")])
        ch = docker_changes(older, newer)
        self.assertEqual(ch["state_changes"], [])
        self.assertIn("container-identity-changed",
                      ch["no_longer_observed"][0]["classification"])

    def test_absent_container_is_not_proven_failed(self):
        older = self.inventory([container("task", cid="aaa")])
        newer = self.inventory([])
        result = docker_changes(older, newer)
        self.assertEqual(result["state_changes"], [])
        self.assertEqual(result["no_longer_observed"][0]["classification"],
                         "not-observed-not-proven-failed")

    def test_failed_new_scan_blocks_deltas(self):
        older = self.inventory([container("task", cid="aaa")])
        newer = docker_inventory({"host-docker": rec("0002", [], status="error")})
        self.assertEqual(docker_changes(older, newer)["no_longer_observed"], [])

    def test_diff_reports_surfaces_docker_changes(self):
        older = self.inventory([container("task", cid="aaa")])
        newer = self.inventory([container("task", "exited", "Exited (2)", cid="aaa")])
        result = diff_reports(report(older), report(newer))
        self.assertEqual(len(result["docker_changes"]["state_changes"]), 1)
        self.assertEqual(result["docker_changes"]["state_changes"][0]["before"],
                         "running")

    def test_legacy_reports_without_docker_stay_comparable(self):
        inv = self.inventory([container("task", cid="aaa")])
        older, newer = report(inv), report(inv)
        older["metrics"].pop("docker")
        result = diff_reports(older, newer)
        self.assertEqual(result["docker_changes"]["state_changes"], [])
        self.assertEqual(result["docker_changes"]["no_longer_observed"], [])


if __name__ == "__main__":
    unittest.main()
