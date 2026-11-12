"""Firewall backend feature flags remain observations, not exposure claims."""
import unittest
from pve_deepaudit.management_security import management_security_checks

def rec(out):
    return {"id": "0012", "status": "ok", "truncated": False, "_stdout": out}

class FirewallUnitTests(unittest.TestCase):
    def rules(self, old, new):
        records = {"legacy-firewall-unit": rec(old), "nft-firewall-unit": rec(new)}
        return {x["rule_id"] for x in management_security_checks(records)}

    def test_both_disabled_not_claim_unauthenticated_exposure(self):
        rules = self.rules("disabled\n", "disabled\n")
        self.assertIn("PVE_FIREWALL_UNITS_DISABLED", rules)
        self.assertNotIn("PVE_FIREWALL_EXPOSED", rules)

    def test_both_enabled_as_transition_info(self):
        self.assertIn("PVE_FIREWALL_DUAL_BACKEND",
                      self.rules("enabled\n", "enabled\n"))

    def test_missing_status_unknown(self):
        self.assertIn("PVE_FIREWALL_BACKEND_UNKNOWN",
                      {x["rule_id"] for x in management_security_checks({})})

if __name__ == "__main__":
    unittest.main()
