"""Independent literal fixtures for Local Safe cross-document semantics."""
import copy
import unittest

from pve_deepaudit import local_audit as a


class LocalSafeConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.row = {"guest_ref": "a" * 32, "type": "lxc", "state": "PARTIAL",
                    "platform_observed": True, "packages_observed": 0,
                    "services_observed": 0, "bounded_stage_complete": True,
                    "probe_states": dict.fromkeys(("kernel", "os", "packages", "service-files",
                                                   "service-units", "timer-files", "timer-units"), "OBSERVED")}
        self.guest = {"schema": "pve-deepaudit-local-guest-safe-v1", "run_ref": "b" * 32,
                      "raw_included": False, "full_inventory_verified": False,
                      "fresh_inventory_matched": True, "bounded_stage_complete": True,
                      "guests": [self.row]}
        self.host = {"schema": "pve-deepaudit-local-safe-coverage-v1", "run_ref": "c" * 32,
                     "scope": "coverage-and-minimized-guest-inventory", "raw_included": False,
                     "planned_commands_succeeded": True, "full_inventory_verified": False,
                     "operations": [{"operation": "pve-guests", "state": "SUCCESS"}],
                     "guest_inventory": {"state": "OBSERVED", "rows": [
                         {"guest_ref": "a" * 32, "type": "lxc", "state": "running"}]}}
        self.index = {"schema": a.COMBINED_SAFE_SCHEMA, "raw_included": False,
                      "full_inventory_verified": False, "guest_refs_scope": "same-export-only",
                      "documents": ["host-safe.json", "guest-safe.json"]}

    def unobserved(self, state):
        doc = copy.deepcopy(self.guest)
        doc["bounded_stage_complete"] = False
        doc["guests"][0].update(state=state, platform_observed=False, packages_observed=None,
                                 services_observed=None, bounded_stage_complete=False, probe_states={})
        return doc

    def test_probe_only_state_is_not_guest_summary_state(self):
        for state in ("OBSERVED", "TIMEOUT", "NOT_APPLICABLE", "OUTPUT_TRUNCATED", "TOOL_MISSING"):
            with self.subTest(state=state), self.assertRaises(a.LocalAuditError):
                a._validate_guest_safe(self.unobserved(state))

    def test_unmatched_inventory_has_no_probe_observations(self):
        doc = self.unobserved("UNKNOWN")
        doc["fresh_inventory_matched"] = False
        a._validate_guest_safe(doc)
        doc["guests"][0]["probe_states"] = dict(self.row["probe_states"])
        with self.assertRaises(a.LocalAuditError):
            a._validate_guest_safe(doc)

    def test_combined_inventory_state_cross_check(self):
        a._combined_safe_validate(self.index, self.host, self.guest)
        for state in ("stopped", "paused", "suspended", "unknown"):
            with self.subTest(state=state):
                host = copy.deepcopy(self.host)
                host["guest_inventory"]["rows"][0]["state"] = state
                with self.assertRaises(a.LocalAuditError):
                    a._combined_safe_validate(self.index, host, self.guest)
        stopped = self.unobserved("GUEST_STOPPED")
        stopped["bounded_stage_complete"] = stopped["guests"][0]["bounded_stage_complete"] = True
        with self.assertRaises(a.LocalAuditError):
            a._combined_safe_validate(self.index, self.host, stopped)
        host = copy.deepcopy(self.host)
        host["guest_inventory"]["rows"][0]["state"] = "stopped"
        a._combined_safe_validate(self.index, host, stopped)
        unknown = self.unobserved("UNKNOWN")
        unknown["fresh_inventory_matched"] = False
        a._combined_safe_validate(self.index, host, unknown)
