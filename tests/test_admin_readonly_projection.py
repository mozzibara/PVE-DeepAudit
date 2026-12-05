"""Synthetic RO evidence contracts; no production identifiers or privileged commands."""
import unittest
from pve_deepaudit.admin_readonly_projection import (
    project_freebsd_packages, project_process_labels, project_pbs_versions,
    project_ha_component, decode_qga_completion, plan_admin_routes,
)

class AdminReadonlyProjectionTests(unittest.TestCase):
    def test_freebsd_epoch_and_revision(self):
        result = project_freebsd_packages("example\t1.2_3,4\nother\t2.0\n")
        self.assertEqual(result["status"], "observed")
        self.assertEqual(result["epoch_grammar_recovered"], 1)
        self.assertEqual(result["packages"][0], {"name": "example", "version": "1.2_3,4"})
        bad = project_freebsd_packages("example\t1.2,3,4\nexample2\t1.1\n")
        self.assertEqual(bad["status"], "partial")
        self.assertEqual(bad["rejected"], 1)

    def test_duplicate_packages_partial(self):
        r = project_freebsd_packages("example\t1\nexample\t2\n")
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["rejected"], 1)

    def test_process_labels_no_raw_or_path(self):
        r = project_process_labels("daemon\n[kernel-worker]\n/path/private\ncommand --secret=example\n", secret=b"a"*32)
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["count"], 2)
        self.assertEqual(r["rejected"], 2)
        self.assertNotIn("daemon", str(r))
        self.assertNotIn("private", str(r))
        self.assertNotIn("secret=", str(r))

    def test_pbs_distinct_version_sources(self):
        r = project_pbs_versions("1.2.3-1", "  Installed: 1.2.3-1\n  Candidate: 1.3.0-2\n", "1.3.0-2", "1.2.3")
        self.assertEqual(r["installed"], "1.2.3-1")
        self.assertEqual(r["candidate"], "1.3.0-2")
        self.assertEqual(r["cli_package_matches_candidate"], True)
        self.assertIsNone(r["independent_running_binary"])
        self.assertFalse(r["restore_verified"])
        self.assertFalse(r["remote_tls_acl_verified"])
        self.assertEqual(project_pbs_versions("1.2.3-1", "Installed: 1.9\nCandidate: 2.0\n", "2.0", "1.2.3")["status"], "partial")
        self.assertEqual(project_pbs_versions("1.2.3-1", "Installed: 1.2.3-1\nCandidate: (none)\n", "1.2.3-1", "1.2.3")["status"], "partial")

    def test_qga_completion_uncertainty(self):
        raw = '{"exited":1,"exitcode":0,"out-truncated":0,"out-data":"example\n"}'
        # Literal newline in a JSON string is invalid.
        self.assertTrue(decode_qga_completion(raw.replace("\\n", "\n"))["execution_uncertain"])
        import json
        good = json.dumps({"exited":1,"exitcode":0,"out-truncated":0,"out-data":"example\n"})
        self.assertEqual(decode_qga_completion(good)["output"], "example\n")
        for value in [
            '{"exited":0,"pid":12}', '{"exited":1,"exitcode":0,"out-data":"example"}',
            '{"exited":1,"exited":0,"exitcode":0,"out-truncated":0}',
            '{"exited":1,"exitcode":0,"out-truncated":1,"out-data":"example"}',
        ]:
            self.assertTrue(decode_qga_completion(value)["execution_uncertain"])
            self.assertIsNone(decode_qga_completion(value)["output"])

    def test_ha_component_no_secrets(self):
        r = project_ha_component("supervisor", {"version":"1.2.3","version_latest":"1.2.4","healthy":True,"supported":True,"update_available":True,"token":"private"})
        self.assertEqual(r["status"], "observed")
        self.assertEqual(r["reported_latest"], "1.2.4")
        self.assertNotIn("token", str(r))
        self.assertNotIn("private", str(r))
        self.assertEqual(project_ha_component("supervisor", {"version":"1.2.3","healthy":"true"})["status"], "partial")

    def test_route_plan_state_and_duplicates(self):
        rows = [{"type":"lxc","vmid":"123","status":"running"},
                {"type":"qemu","vmid":"124","status":"stopped"},
                {"type":"qemu","vmid":"125","status":"running"}]
        plan = plan_admin_routes(rows)
        self.assertEqual([r["route"] for r in plan], ["pct","none","qga-probe"])
        self.assertEqual(plan_admin_routes([]), [])
        with self.assertRaises(ValueError):
            plan_admin_routes(rows + [{"type":"qemu","vmid":"123","status":"running"}])
        with self.assertRaises(ValueError):
            plan_admin_routes([{"type":"lxc","vmid":"123;ls","status":"running"}])
        self.assertEqual(plan_admin_routes([{"type":"lxc","vmid":"123","status":"running","lock":"backup"}])[0]["route"], "none")

class SharedLinuxProjectionTests(unittest.TestCase):
    def test_reuse_nonroot_package_projection(self):
        from pve_deepaudit.guest_readonly_collector import project_os_packages
        r = project_os_packages("deb", "example\t1.2-1\tamd64\tii \tbase (>= 1)\n", "observed")
        self.assertEqual(r["status"], "observed")
        self.assertEqual(r["packages"][0]["dependencies"], ["base"])
        self.assertEqual(r["packages"][0]["direct_install"], "unknown")
        self.assertEqual(project_os_packages("deb", "private", "truncated")["packages"], [])
        with self.assertRaises(ValueError):
            project_os_packages("other", "", "observed")

    def test_reuse_systemd_projection(self):
        from pve_deepaudit.guest_readonly_collector import project_systemd_services
        r = project_systemd_services({
            "service": (("example.service enabled\n", "observed"),
                        ("example.service loaded failed failed private description\n", "observed")),
            "timer": ((None, "timeout"), (None, "unavailable")),
        })
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["failed"], ["example.service"])
        self.assertNotIn("private description", str(r))
        self.assertEqual(r["timer_files_status"], "timeout")


class AdditionalAdminProjectionTests(unittest.TestCase):
    def test_docker_guard_and_shared_metadata(self):
        from pve_deepaudit.admin_readonly_projection import project_admin_docker
        src = {
            "images": ([{"Id":"sha256:"+"a"*64,"RepoTags":["example:1"],"secret":"raw"}], "observed"),
            "containers": ([{"Id":"b"*64,"ImageID":"sha256:"+"a"*64,"State":"running",
                            "Mounts":[],"NetworkSettings":{"Networks":{}},"Labels":{"com.docker.compose.project":"demo","com.docker.compose.service":"web","other":"private"},
                            "Command":"private command"}], "observed"),
            "networks": ([], "observed"), "volumes": ({"Volumes":[]}, "observed"),
        }
        self.assertEqual(project_admin_docker(src, daemon_active=True, socket_activation_excluded=False)["status"], "unknown")
        r = project_admin_docker(src, daemon_active=True, socket_activation_excluded=True)
        self.assertEqual(r["status"], "observed")
        self.assertEqual(r["inventory"]["containers"][0]["compose"], {"project":"demo","service":"web"})
        self.assertNotIn("private", str(r))
        self.assertNotIn("secret", str(r))
        missing = project_admin_docker({**src, "volumes": ({}, "observed")}, daemon_active=True, socket_activation_excluded=True)
        self.assertEqual(missing["sources"]["volumes"], "unknown")
        self.assertEqual(missing["status"], "partial")

    def test_pf_counts_no_rule_data(self):
        from pve_deepaudit.admin_readonly_projection import project_pf_info
        r = project_pf_info("Status: Enabled for 0 days\nState Table\n  current entries 0\n private text\n")
        self.assertEqual(r, {"status":"observed","enabled":True,"state_entries":0})
        self.assertIsNone(project_pf_info("Status: Enabled\nStatus: Disabled\n")["enabled"])

    def test_ha_addon_minimization(self):
        from pve_deepaudit.admin_readonly_projection import project_ha_addons
        r = project_ha_addons([{"slug":"example","version":"1.0","version_latest":"1.0",
                                "state":"started","update_available":False,"config":"secret"}], secret=b"x"*32)
        self.assertEqual(r["status"], "observed")
        self.assertNotIn("example", str(r))
        self.assertNotIn("secret", str(r))
        self.assertEqual(project_ha_addons(None, secret=b"x"*32)["status"], "unknown")

    def test_pbs_local_zero_not_global_proof(self):
        from pve_deepaudit.admin_readonly_projection import project_local_pbs_job_config
        r = project_local_pbs_job_config("verify", [])
        self.assertEqual(r["status"], "partial")
        self.assertEqual(r["job_config"]["visible_jobs"], 0)
        self.assertFalse(r["remote_tls_acl_verified"])
        self.assertFalse(r["restore_verified"])
        self.assertFalse(r["manual_history_complete"])

    def test_crosscheck_instances_not_rules(self):
        from pve_deepaudit.admin_readonly_projection import plan_finding_crosschecks
        rows = [{"instance":"F01","rule":"EXAMPLE","evidence_ids":["0002"]},
                {"instance":"F02","rule":"EXAMPLE","evidence_ids":["0002"]},
                {"instance":"F03","rule":"OTHER","evidence_ids":[]}]
        r = plan_finding_crosschecks(rows)
        self.assertEqual(len(r["instances"]), 3)
        self.assertEqual(r["shared_evidence_groups"][0]["instances"], ["F01","F02"])
        self.assertEqual({x["verdict"] for x in r["instances"]}, {"UNKNOWN_RETAINED"})
        self.assertFalse(r["final_crosscheck_completed"])
        with self.assertRaises(ValueError):
            plan_finding_crosschecks(rows + [rows[0]])
