"""RED/GREEN v0.5.37 — closed adaptive audit loop and dynamic target trust."""
from __future__ import annotations
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit.autonomous_runtime import (
    ACTIONS, MAX_ACTIONS, MAX_GUESTS, MAX_DISKS, MAX_STORAGES,
    validate_decision, choose_next, dynamic_targets, run_autonomous_audit,
    load_operator_pbs_config,
)
from pve_deepaudit.verify import verify_run
from pve_deepaudit.ai_audit_tools import invoke_read_tool


class DynamicTrustTests(unittest.TestCase):
    def test_model_decision_is_only_fixed_json_enumeration(self):
        accepted = validate_decision('{"next_action":"guests"}', {"guests", "docker"})
        self.assertEqual(accepted, "guests")
        for value in (
            '{"next_action":"rm -rf /"}',
            '{"next_action":"guests","argv":["bash"]}',
            '{"next_action":"guests","next_action":"docker"}',
            '{"next_action":"guests","path":"/etc/pve"}',
            '{"next_action":"pbs"}',
            '{"next_action":"guests","reason":"secret"}',
            '{"next_action":null}', "guests", "{}", "[" * 3000,
        ):
            with self.subTest(value=value[:60]):
                with self.assertRaises(ValueError):
                    validate_decision(value, {"guests", "docker"})

    def test_dynamic_ids_must_come_from_live_inventory_not_ai_input(self):
        rows = [
            {"type":"qemu","vmid":101,"node":"node-one","status":"running"},
            {"type":"lxc","vmid":102,"node":"node-one","status":"running"},
            {"type":"qemu","vmid":103,"node":"other-node","status":"running"},
            {"type":"qemu","vmid":999,"node":"node-one","status":"stopped"},
            {"type":"qemu","vmid":"101;rm","node":"node-one"},
            {"type":"lxc","vmid":-1,"node":"node-one"},
        ]
        guest = dynamic_targets("guests", rows, node="node-one")
        self.assertEqual(guest["targets"], [("qemu", "101"), ("lxc", "102"), ("qemu", "999")])
        self.assertFalse(guest["truncated"])
        with self.assertRaises(ValueError):
            dynamic_targets("guests", rows, node="bad/../node")

    def test_inventory_budgets_and_unsafe_device_paths(self):
        blockdevices = [{"name": f"sd{chr(97+i)}","type":"disk"} for i in range(19)]
        blockdevices += [{"name":"/dev/sdb;touch /etc/pve","type":"disk"}]
        disks = dynamic_targets("disks", blockdevices)
        self.assertEqual(len(disks["targets"]), MAX_DISKS)
        self.assertTrue(disks["truncated"])
        self.assertTrue(all(not d.startswith("/") for d in disks["targets"]))
        storages = dynamic_targets("storages",
            [{"storage":"local","active":1,"content":"images,rootdir"},
             {"storage":"a/../secret","active":1}, {"storage":"offline","active":0}])
        self.assertEqual([s["storage"] for s in storages["targets"]], ["local"])
        # Independent fixed family oracle: NATIVE_AI_PROTOCOL.md.
        self.assertEqual(ACTIONS, ("inventory", "guests", "smart-raid", "docker",
                                   "storage", "backup", "network", "pbs"))

    def test_private_operator_PBS_profile_cannot_be_set_by_model(self):
        with tempfile.TemporaryDirectory() as tmp:
            token = Path(tmp) / "token"
            token.write_text("PBSAPIToken=auditor@pam!audit:abcdefghijklmnopqrstu")
            token.chmod(0o600)
            cfg = Path(tmp) / "config.json"
            valid = {"url": "https://pbs.example.invalid:8007",
                     "token_file": str(token)}
            cfg.write_text(json.dumps(valid))
            cfg.chmod(0o600)
            actual = load_operator_pbs_config(cfg)
            self.assertEqual(actual["url"], valid["url"])
            self.assertNotIn("PBSAPIToken", json.dumps(actual))
            cfg.write_text('{"url":"https://pbs.example.invalid","url":"http://wrong",'
                           '"token_file":' + json.dumps(str(token)) + '}')
            with self.assertRaises(ValueError):
                load_operator_pbs_config(cfg)
            cfg.write_text(json.dumps({**valid, "unexpected": "shell"}))
            with self.assertRaises(ValueError):
                load_operator_pbs_config(cfg)
            cfg.write_text(json.dumps(valid))
            cfg.chmod(0o644)
            with self.assertRaises(ValueError):
                load_operator_pbs_config(cfg)

    def test_policy_choice_is_adaptive_and_bounded(self):
        state = {"completed": [], "pending": list(ACTIONS),
                 "observed": {}, "status": {}}
        self.assertEqual(choose_next(state), "inventory")
        state["completed"] = ["inventory"]
        state["pending"].remove("inventory")
        state["observed"] = {"guests": 2, "disks": 1, "storages": 1, "lxc": 1}
        self.assertEqual(choose_next(state), "guests")
        state["completed"].append("guests")
        state["pending"].remove("guests")
        self.assertIn(choose_next(state), {"smart-raid", "storage", "docker"})
        state["pending"] = ["inventory", "guests"]
        state["completed"] = ["inventory"]
        self.assertEqual(choose_next(state), "guests")



class AdaptiveAuditTests(unittest.TestCase):
    def test_synthetic_dynamic_QEMU_LXC_SMART_DOCKER_and_ledger(self):
        import pve_deepaudit.command as command
        def fake_capture(argv, timeout, cap):
            if argv[0].endswith("hostname"):
                body = "node-one"
            elif len(argv) > 2 and argv[1:3] == ["get","/nodes"]:
                body = '[{"node":"node-one","status":"online"}]'
            elif len(argv) > 2 and argv[1:3] == ["get","/cluster/resources"]:
                body = json.dumps([
                    {"type":"qemu","vmid":101,"node":"node-one","status":"running"},
                    {"type":"lxc","vmid":102,"node":"node-one","status":"running"}])
            elif argv[0].endswith("lsblk"):
                body = json.dumps({"blockdevices":[
                    {"name":"sda","type":"disk","tran":"usb"},
                    {"name":"nvme0n1","type":"disk","tran":"nvme"}]})
            elif len(argv)>3 and argv[:3]==["pvesh", "get", "/nodes/node-one/storage"]:
                body = '[{"storage":"local","active":1,"content":"images,rootdir"}]'
            elif argv[0].endswith("cat") and "/proc/mdstat" in argv:
                body = "md0 : active raid1 sda1[0] sdb1[1]"
            elif argv[0].endswith("smartctl"):
                body = '{"smart_status":{"passed":true},"power_on_time":{"hours":100}}'
            elif argv[0].endswith("docker"):
                body = '{"ID":"abc","Names":"private-service","Image":"image-name","State":"running"}'
            elif argv[0].endswith("pvesh"):
                body = '{"status":"running"}'
            else:
                body = ""
            return body, "", 0, False, False
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)/"pve-deepaudit"/"audits"
            base.mkdir(parents=True, mode=0o700)
            model_calls = []
            def model(context):
                model_calls.append(context)
                preferred = ["inventory","guests","smart-raid","docker","storage","pbs"]
                remaining = set(context["pending"])
                action = next(x for x in preferred if x in remaining)
                return json.dumps({"next_action": action})
            with (patch.object(command.shutil, "which",
                           side_effect=lambda name, **kw: "/usr/bin/" + name),
                  patch.object(command, "bounded_capture", side_effect=fake_capture)):
                result = run_autonomous_audit(base, decide=model, max_rounds=6)
            self.assertEqual(result["rounds"], 6)
            self.assertTrue(result["read_only_policy"])
            self.assertGreaterEqual(result["calls"], 10)
            self.assertEqual(result["model_decisions"], 6)
            self.assertEqual(len(model_calls), 6)
            self.assertNotIn("node-one", json.dumps(model_calls))
            self.assertNotIn("private-service", json.dumps(result))
            self.assertNotIn("sda", json.dumps(result))
            run = Path(result["report_dir"])
            self.assertTrue(verify_run(run)["ok"])
            report = json.loads((run / "report.json").read_text())
            self.assertIn("autonomous-readonly", report["coverage"])
            self.assertIn("docker", report["metrics"])
            self.assertIn("disks", report["metrics"])
            self.assertIn("smart_model_assurance", report["metrics"])
            self.assertIn("mdraid", report["metrics"])
            self.assertFalse(result["complete_full_host_audit"])
            self.assertTrue(any(entry["category"]=="host" for entry in report["evidence_manifest"]))
            for path in (run/"evidence").iterdir():
                source = path.read_text()
                self.assertNotIn("private-service", source)
                self.assertNotIn("node-one", source)
            self.assertTrue(invoke_read_tool("get_coverage", run_dir=run))

    def test_invalid_model_output_produces_unknown_without_executing_next_action(self):
        import pve_deepaudit.command as command
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)/"pve-deepaudit"/"audits"
            base.mkdir(parents=True, mode=0o700)
            with patch.object(command, "bounded_capture",
                              side_effect=AssertionError("Must not execute")):
                result = run_autonomous_audit(base, decide=lambda _: '{"next_action":"rm"}',
                                              max_rounds=2)
            self.assertEqual(result["rounds"], 0)
            self.assertTrue(result["stopped_due_to_invalid_model_decision"])
            self.assertTrue(verify_run(Path(result["report_dir"]))["ok"])

    def test_unbounded_round_limit_is_rejected_before_host_access(self):
        with tempfile.TemporaryDirectory() as root:
            base = Path(root) / "pve-deepaudit" / "audits"
            base.mkdir(parents=True, mode=0o700)
            for turns in (0, -1, 9, True, 2000):
                with self.subTest(turns=turns):
                    with self.assertRaises(ValueError):
                        run_autonomous_audit(base, max_rounds=turns)
            self.assertEqual(list(base.iterdir()), [])

    def test_missing_private_root_prevents_even_first_probe(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(ValueError):
                run_autonomous_audit(Path(root), max_rounds=1)

    def test_unavailable_pbs_is_not_false_healthy(self):
        import pve_deepaudit.command as command
        with tempfile.TemporaryDirectory() as root:
            base = Path(root)/"pve-deepaudit"/"audits"
            base.mkdir(parents=True, mode=0o700)
            with patch.object(command, "bounded_capture",
                              side_effect=AssertionError("PBS not configured")):
                result = run_autonomous_audit(
                    base, decide=lambda _: '{"next_action":"pbs"}',
                    max_rounds=1)
            self.assertTrue(result["unknown_domains"])
            self.assertEqual(result["rounds"], 1)
            self.assertTrue(verify_run(Path(result["report_dir"]))["ok"])


if __name__ == "__main__":
    unittest.main()
