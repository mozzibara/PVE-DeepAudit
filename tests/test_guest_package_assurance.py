"""Offline guest package coverage and privacy regression (no host commands)."""
from __future__ import annotations

import copy
import unittest
from pve_deepaudit.guest_package_assurance import (
    assess_guest_packages, safe_guest_package_summary,
)


def fixture():
    return {
        "schema": "pve-deepaudit-guest-packages-v1",
        "inventory_complete": True,
        "packages": [
            {"ecosystem": "deb", "environment": "os", "name": "web-app",
             "version": "1.0-1+deb13u1", "direct": True,
             "dependencies": ["libalpha", "libmissing"]},
            {"ecosystem": "deb", "environment": "os", "name": "libalpha",
             "version": "2:4.0~rc1-1", "direct": False, "dependencies": []},
            {"ecosystem": "pypi", "environment": "python1", "name": "requests",
             "version": "2.32.1", "direct": True, "dependencies": []},
        ],
        "services": [
            {"service": "web.service", "ecosystem": "deb", "environment": "os",
             "package": "web-app", "state": "running", "basis": "verified-file-owner"},
            {"service": "python.service", "ecosystem": "pypi", "environment": "python1",
             "package": "requests", "state": "running", "basis": "declared-dependency"},
        ],
        "advisories": [
            {"id": "CVE-2026-12345", "ecosystem": "deb", "environment": "os",
             "package": "web-app", "version": "1.0-1+deb13u1",
             "status": "affected", "source": "debian-security",
             "database_as_of": "2026-11-17"},
            {"id": "CVE-2026-54321", "ecosystem": "pypi", "environment": "python1",
             "package": "requests", "version": "9.9",
             "status": "affected", "source": "osv",
             "database_as_of": "2026-11-17"},
        ],
    }


class GuestPackageAssessmentTests(unittest.TestCase):
    def test_01_correlations_are_bounded_and_private(self):
        report = assess_guest_packages(fixture())
        self.assertEqual(report["packages_count"], 3)
        self.assertEqual(report["dependency_edges_observed"], 1)
        self.assertEqual(len(report["missing_dependencies"]), 1)
        self.assertEqual(report["unmatched_advisory_records"], 1)
        summary = safe_guest_package_summary(report)
        self.assertEqual(summary["reported_runtime_use"], 1)
        self.assertEqual(summary["external_affected_claims"], 1)
        self.assertFalse(summary["guest_internal_coverage_complete"])
        self.assertNotIn("web-app", str(summary))
        self.assertNotIn("1.0-1+deb13u1", str(summary))
        self.assertNotIn("web.service", str(summary))
        self.assertEqual(report["packages"][0]["installed_version"], "1.0-1+deb13u1"
                         if report["packages"][0]["name"] == "web-app" else
                         report["packages"][0]["installed_version"])

    def test_02_no_observed_use_is_not_unused(self):
        report = assess_guest_packages(fixture())
        self.assertEqual(sorted(row["usage"] for row in report["packages"]),
                         ["reported-runtime-use", "service-linked-unverified", "unknown"])

    def test_03_missing_dependency_in_partial_inventory_is_unknown(self):
        sample = fixture()
        sample["inventory_complete"] = False
        report = assess_guest_packages(sample)
        self.assertEqual(report["missing_dependencies"][0]["state"],
                         "unknown-partial-inventory")

    def test_04_pkg_identity_and_service_data_validation(self):
        for field, bad in (("name", "../../etc/shadow"), ("version", "$(echo evil)"),
                           ("direct", "true"), ("dependencies", ["../x"]),
                           ("ecosystem", ["deb"])):
            with self.subTest(field=field):
                sample = fixture()
                sample["packages"][0][field] = bad
                with self.assertRaises(ValueError):
                    assess_guest_packages(sample)
        sample = fixture()
        sample["packages"].append(copy.deepcopy(sample["packages"][0]))
        with self.assertRaises(ValueError):
            assess_guest_packages(sample)
        sample = fixture()
        sample["services"][0]["basis"] = ["verified-file-owner"]
        with self.assertRaises(ValueError):
            assess_guest_packages(sample)

    def test_05_external_advisory_not_promoted_to_confirmed(self):
        sample = fixture()
        sample["advisories"][0]["status"] = "fixed"
        report = assess_guest_packages(sample)
        states = [a["state"] for p in report["packages"] for a in p["advisories"]]
        self.assertEqual(states, ["reported-fixed-unverified"])
        self.assertEqual(safe_guest_package_summary(report)["vulnerability_verification"],
                         "external-unverified")

    def test_06_advisory_wrong_environment_or_version_rejected(self):
        sample = fixture()
        sample["advisories"][0]["environment"] = "other"
        result = assess_guest_packages(sample)
        self.assertEqual(result["unmatched_advisory_records"], 2)
        self.assertFalse(any(p["advisories"] for p in result["packages"]))

    def test_07_invalid_and_unbounded_data_rejected(self):
        for field, bad in (("inventory_complete", 1), ("packages", "bad"),
                           ("advisories", [None]), ("services", [None])):
            with self.subTest(field=field):
                sample = fixture()
                sample[field] = bad
                with self.assertRaises(ValueError):
                    assess_guest_packages(sample)
        sample = fixture()
        sample["advisories"][0]["database_as_of"] = "2026-99-99"
        with self.assertRaises(ValueError):
            assess_guest_packages(sample)
        with self.assertRaises(ValueError):
            assess_guest_packages({"schema": "different"})

    def test_08_transitive_cycle_is_bounded(self):
        sample = fixture()
        sample["packages"][1]["dependencies"] = ["libbeta"]
        sample["packages"].append({"ecosystem": "deb", "environment": "os",
                                    "name": "libbeta", "version": "1.0",
                                    "direct": False, "dependencies": ["libalpha"]})
        result = assess_guest_packages(sample)
        self.assertEqual(result["dependency_edges_observed"], 3)
        self.assertTrue(all(p["transitively_reachable"] for p in result["packages"]))


if __name__ == "__main__":
    unittest.main()
