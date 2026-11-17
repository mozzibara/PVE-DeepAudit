"""P0-3 RED: explicit dependency uncertainty, source-scoped advisory and usage evidence."""
from __future__ import annotations

import copy
from datetime import date
import json
import unittest

from pve_deepaudit.guest_package_assurance import (
    assess_guest_packages, safe_guest_package_summary, seal_distro_advisory,
    build_guest_package_input,
)
from test_guest_package_assurance import fixture
from test_guest_evidence_import_p0_1 import fixture as guest_fixture, NOW as GUEST_NOW

NOW = date(2026, 11, 17)
KEY = b"fixture-only-not-a-production-advisory-key-00000000"
DEBIAN = {"id": "debian", "release": "13", "arch": "amd64"}
UBUNTU = {"id": "ubuntu", "release": "24.04", "arch": "amd64"}


def vendor_record(*, name="web-app", version="1.0-1+deb13u1",
                  status="fixed", basis="vendor-backport"):
    return {"id": "CVE-2026-12345", "ecosystem": "deb", "package": name,
            "version": version, "status": status, "basis": basis}


def sealed(*, records=None, distro=None, as_of="2026-11-17",
           issuer="debian-security", key=KEY):
    return seal_distro_advisory(
        distro=distro or DEBIAN, issuer=issuer, as_of=as_of,
        records=[vendor_record()] if records is None else records, key=key)


def verify(data, blob, **kwargs):
    return assess_guest_packages(
        data, advisory_bundle=blob, trusted_advisory_key=KEY,
        expected_distro=DEBIAN, expected_issuer="debian-security",
        now=NOW, **kwargs)


class P03GuestAssuranceTests(unittest.TestCase):
    def test_01_required_alternatives_are_not_definite_dependency_edges(self):
        item = fixture()
        item["packages"][0]["dependency_groups"] = [
            {"alternatives": ["libalpha", "other-lib"], "condition": "required"},
            {"alternatives": ["extra-only"], "condition": "extra-unselected"},
            {"alternatives": ["platform-lib"], "condition": "platform-unknown"},
        ]
        got = assess_guest_packages(item)
        self.assertEqual(got["dependency_edges_observed"], 1)
        self.assertEqual(len(got["dependency_uncertainties"]), 3)
        self.assertEqual(
            [v["state"] for v in got["dependency_uncertainties"]],
            ["alternative-unresolved", "extra-not-observed",
             "platform-marker-unknown"])
        self.assertEqual(
            safe_guest_package_summary(got)["ambiguous_dependency_groups"], 3)
        self.assertNotIn("other-lib", str(safe_guest_package_summary(got)))

    def test_02_single_explicit_required_group_has_normal_graph_edge(self):
        item = fixture()
        item["packages"][0]["dependency_groups"] = [
            {"alternatives": ["libalpha"], "condition": "required"}]
        got = assess_guest_packages(item)
        self.assertEqual(got["dependency_edges_observed"], 1)
        self.assertEqual(got["dependency_uncertainties"], [])
        dependency = next(p for p in got["packages"] if p["name"] == "libalpha")
        self.assertEqual(dependency["reverse_dependency_count"], 1)

    def test_03_invalid_optional_dependency_metadata_fails_closed(self):
        for bad in (
            [{"alternatives": ["../../secret"], "condition": "required"}],
            [{"alternatives": [], "condition": "required"}],
            [{"alternatives": ["libalpha"], "condition": "untrusted"}],
            [{"alternatives": ["libalpha"], "condition": "required",
              "install_script": "SECRET"}],
            [{"alternatives": ["libalpha"]*257, "condition": "required"}],
        ):
            sample = fixture()
            sample["packages"][0]["dependency_groups"] = bad
            with self.subTest(bad=str(bad)[:45]), self.assertRaises(ValueError):
                assess_guest_packages(sample)

    def test_04_verified_mac_and_exact_distro_backport_is_source_claim_only(self):
        got = verify(fixture(), sealed())
        report = next(p for p in got["packages"] if p["name"] == "web-app")
        self.assertEqual(len(report["distro_advisories"]), 1)
        entry = report["distro_advisories"][0]
        self.assertEqual(entry["state"], "authenticated-vendor-claim-fixed")
        self.assertEqual(entry["basis"], "vendor-backport")
        self.assertEqual(entry["version_relation"], "exact-installed-version")
        self.assertEqual(got["advisory_trust"], "authenticated-source-not-live-verified")
        safe = safe_guest_package_summary(got)
        self.assertEqual(safe["authenticated_distro_claims"], 1)
        self.assertEqual(safe["vulnerability_verification"],
                         "authenticated-source-not-live-verified")
        for private in ("web-app", "1.0-1+deb13u1", "debian-security"):
            self.assertNotIn(private, str(safe))

    def test_05_upstream_older_version_never_automatically_vulnerable(self):
        item = fixture()
        item["packages"][0]["version"] = "1.0-1+deb13u2"
        got = verify(item, sealed())
        self.assertEqual(got["unmatched_distro_advisory_records"], 1)
        self.assertEqual(got["packages"][0]["distro_advisories"], [])
        self.assertEqual(got["vulnerability_status"], "unknown-not-live-verified")

    def test_06_mismatched_os_arch_and_issuer_rejected_not_recast(self):
        for blob in (sealed(distro=UBUNTU),
                     sealed(distro={"id": "debian", "release": "13",
                                    "arch": "arm64"}),
                     sealed(issuer="unknown-source")):
            with self.subTest(digest=blob[-10:]), self.assertRaises(ValueError):
                verify(fixture(), blob)

    def test_07_expired_future_and_signature_tamper_rejected(self):
        for blob in (sealed(as_of="2026-09-01"),
                     sealed(as_of="2026-11-18"),
                     sealed(key=b"x"*32),
                     sealed().replace(b"CVE-2026-12345", b"CVE-2026-22222")):
            with self.subTest(raw=blob[:50]), self.assertRaises(ValueError):
                verify(fixture(), blob)

    def test_08_duplicate_key_extra_secret_and_oversized_bundle_rejected(self):
        valid = sealed()
        duplicate = valid.replace(b'"issuer":"debian-security"',
                                  b'"issuer":"debian-security","issuer":"fake"')
        for blob in (duplicate, b"{" + b"X"*1_000_000 + b"}",
                     json.dumps({"secret": "PASSWORD"}).encode()):
            with self.subTest(length=len(blob)), self.assertRaises(ValueError):
                verify(fixture(), blob)

    def test_09_vendor_claim_never_overwrites_external_scanner_claim(self):
        sample = fixture()
        sample["advisories"][0]["status"] = "affected"
        report = verify(sample, sealed())
        web = next(row for row in report["packages"] if row["name"] == "web-app")
        self.assertEqual(web["advisories"][0]["state"],
                         "reported-affected-unverified")
        self.assertEqual(web["distro_advisories"][0]["state"],
                         "authenticated-vendor-claim-fixed")
        self.assertEqual(report["vulnerability_status"],
                         "unknown-not-live-verified")

    def test_10_no_advisory_and_no_service_evidence_not_secure_or_unused(self):
        item = fixture()
        item["advisories"] = []
        item["services"] = []
        result = assess_guest_packages(item)
        self.assertEqual(result["vulnerability_status"], "unknown-not-live-verified")
        self.assertTrue(all(x["usage"] == "unknown" for x in result["packages"]))
        self.assertEqual(result["advisory_trust"], "external-unverified")

    def test_11_service_socket_evidence_is_not_verified_internet_exposure(self):
        item = fixture()
        item["services"][0]["listener"] = {
            "scope": "non-loopback", "protocol": "tcp", "port": 443}
        item["services"][1]["listener"] = {
            "scope": "loopback", "protocol": "tcp", "port": 8000}
        result = assess_guest_packages(item)
        first = next(x for x in result["packages"] if x["name"] == "web-app")
        self.assertEqual(first["services"][0]["exposure"],
                         "reported-non-loopback-listener")
        self.assertEqual(first["services"][0]["trust"], "external-unverified")
        self.assertNotIn("internet-exposed", str(first))
        self.assertEqual(safe_guest_package_summary(result)["reported_nonloopback_listeners"], 1)

    def test_12_hostile_listener_escaped_and_invalid_port_are_denied(self):
        for listener in ({"scope": "non-loopback", "protocol": "tcp", "port": 0},
                         {"scope": "non-loopback", "protocol": "tcp", "port": 65536},
                         {"scope": "0.0.0.0", "protocol": "tcp", "port": 123},
                         {"scope": "loopback", "protocol": "tcp", "port": 123,
                          "password": "SECRET"},
                         {"scope": "non-loopback", "protocol": "tcp", "port": True}):
            sample = fixture()
            sample["services"][0]["listener"] = listener
            with self.subTest(listener=listener), self.assertRaises(ValueError):
                assess_guest_packages(sample)

    def test_13_cross_environment_same_package_name_not_enough_to_match(self):
        item = fixture()
        item["packages"].append({"ecosystem": "deb", "environment": "container1",
                                 "name": "web-app", "version": "1.0-1+deb13u1",
                                 "direct": False, "dependencies": []})
        result = verify(item, sealed())
        records = [p for p in result["packages"] if p["name"] == "web-app"]
        self.assertEqual([len(p["distro_advisories"]) for p in records], [0, 1])
        self.assertEqual(sum(len(p["distro_advisories"]) for p in records), 1)

    def test_14_unverified_advisory_sender_cannot_claim_signed_assurance(self):
        sample = fixture()
        with self.assertRaises(ValueError):
            assess_guest_packages(
                sample, advisory_bundle=sealed(), expected_distro=DEBIAN,
                expected_issuer="debian-security", now=NOW)
        with self.assertRaises(ValueError):
            assess_guest_packages(
                sample, advisory_bundle=sealed(),
                trusted_advisory_key=KEY, expected_distro=DEBIAN, now=NOW)


    def test_15_non_string_security_enums_raise_value_error_not_unhandled_type_error(self):
        for record in (dict(vendor_record(), status=["fixed"]),
                       dict(vendor_record(), basis={"value": "vendor-backport"}),
                       dict(vendor_record(), ecosystem=["deb"])):
            with self.subTest(record=record), self.assertRaises(ValueError):
                verify(fixture(), sealed(records=[record]))
        sample = fixture()
        sample["packages"][0]["dependency_groups"] = [
            {"alternatives": ["libalpha"], "condition": ["required"]}]
        with self.assertRaises(ValueError):
            assess_guest_packages(sample)
        sample = fixture()
        sample["services"][0]["listener"] = {
            "scope": ["non-loopback"], "protocol": "tcp", "port": 80}
        with self.assertRaises(ValueError):
            assess_guest_packages(sample)

    def test_16_vendor_ambiguity_and_assertion_scope_denied(self):
        items = [vendor_record(), vendor_record()]
        with self.assertRaises(ValueError):
            verify(fixture(), sealed(records=items))
        bad = vendor_record()
        bad["ecosystem"] = "rpm"
        with self.assertRaises(ValueError):
            verify(fixture(), sealed(records=[bad]))

    def test_17_p02_to_p03_adapter_does_not_infer_direct_install_or_usage(self):
        guest = guest_fixture()
        result = build_guest_package_input(guest, now=GUEST_NOW)
        self.assertEqual(result["inventory_complete"], False)
        self.assertEqual(len(result["packages"]), 2)
        self.assertTrue(all(p["direct"] == "unknown" for p in result["packages"]))
        self.assertEqual(result["services"], [])
        self.assertEqual(result["advisories"], [])
        assessed = assess_guest_packages(result)
        self.assertTrue(all(p["direct_declared"] == "unknown" for p in assessed["packages"]))
        self.assertTrue(all(p["usage"] == "unknown" for p in assessed["packages"]))
        self.assertFalse(any(p["transitively_reachable"] for p in assessed["packages"]))

    def test_18_conda_local_packages_remain_separate_without_scanner_assertions(self):
        guest = guest_fixture()
        guest["python"]["environments"].append({
            "environment": "conda-01", "status": "observed",
            "malformed": 0, "packages": [
                {"ecosystem": "conda", "environment": "conda-01",
                 "name": "openssl", "version": "3.0", "dependencies": [],
                 "direct_install": "unknown"}]})
        result = build_guest_package_input(guest, now=GUEST_NOW)
        assessed = assess_guest_packages(result)
        self.assertEqual(assessed["packages_count"], 3)
        self.assertEqual([p["ecosystem"] for p in assessed["packages"]],
                         ["conda", "deb", "pypi"])
        self.assertEqual(safe_guest_package_summary(assessed)["authenticated_distro_claims"], 0)

    def test_19_guest_raw_service_secret_rejected_before_private_adapter(self):
        guest = guest_fixture()
        guest["os"]["packages"][0]["command_output"] = "PASSWORD-SECRET"
        with self.assertRaises(ValueError):
            build_guest_package_input(guest, now=GUEST_NOW)

    def test_20_guest_partial_python_never_promotes_package_inventory_complete(self):
        guest = guest_fixture()
        guest["python"]["environments"] = []
        result = build_guest_package_input(guest, now=GUEST_NOW)
        self.assertFalse(result["inventory_complete"])
        self.assertEqual(len(result["packages"]), 1)

if __name__ == "__main__":
    unittest.main()
