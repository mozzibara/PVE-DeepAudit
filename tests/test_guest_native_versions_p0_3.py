"""P0-3 RED: native distro version comparator plus externally pinned advisory range contract.

Official independent source algorithm anchors: Debian Policy §5.6.12,
rpm.org rpm-version(7), Alpine apk-tools apk-package(5). No host commands.
"""
from __future__ import annotations

from datetime import date
import hashlib
import unittest

from pve_deepaudit.guest_package_assurance import (
    compare_distribution_versions, assess_guest_packages,
    safe_guest_package_summary, seal_distro_advisory,
)
from test_guest_package_assurance import fixture


KEY = b"synthetic-only-p0-3-key-do-not-deploy-0000000000"
DISTRO = {"id": "debian", "release": "13", "arch": "amd64"}
DAY = date(2026, 11, 17)


def threshold(*, version="1.0-1+deb13u2", name="web-app", ecosystem="deb"):
    return {"id": "CVE-2026-12345", "ecosystem": ecosystem, "package": name,
            "fixed_version": version, "status": "fixed",
            "basis": "vendor-package-release"}


def bundle(*, records=None, distro=None):
    return seal_distro_advisory(
        distro=DISTRO if distro is None else distro, issuer="debian-security",
        as_of="2026-11-17",
        records=[threshold()] if records is None else records, key=KEY)


def assess_with_pin(sample, raw, *, digest=None, **kwargs):
    return assess_guest_packages(
        sample, advisory_bundle=raw, trusted_advisory_key=KEY,
        expected_distro=DISTRO, expected_issuer="debian-security",
        pinned_advisory_sha256=(hashlib.sha256(raw).hexdigest() if digest is None else digest),
        now=DAY, **kwargs)


class NativePackageVersions(unittest.TestCase):
    def test_01_debian_policy_epoch_tilde_revision_digit_and_native_equivalence(self):
        pairs = [
            ("1.0~rc1-1", "1.0-1", -1),
            ("1:1.0-1", "2.0-1", 1),
            ("1.0-1+deb13u2", "1.0-1+deb13u1", 1),
            ("1.0", "1.0-0", 0),
            ("1.00-1", "1.0-1", 0),
            ("1.0~~", "1.0~", -1),
            ("1.0+deb13u1", "1.0", 1),
            ("1.0-2", "1.0-10", -1),
            ("0:1.0-1", "1.0-1", 0),
            ("1.0-1", "1.0~beta-1", 1),
        ]
        for left, right, expected in pairs:
            with self.subTest(a=left, b=right):
                self.assertEqual(compare_distribution_versions("deb", left, right), expected)
                self.assertEqual(compare_distribution_versions("deb", right, left), -expected)

    def test_02_rpm_official_segment_epoch_tilde_caret_release_order(self):
        pairs = [
            ("1.05-1", "1.5-1", 0),
            ("2:1.0-1", "1:9.9-9", 1),
            ("1.0-2", "1.0-1", 1),
            ("1.0~rc1-1", "1.0-1", -1),
            ("1.0^git1-1", "1.0-1", 1),
            ("1.0^git1-1", "1.0.1-1", -1),
            ("1.0-1.el9", "1.0-1.el8", 1),
            ("1.0+1-1", "1.0.1-1", 0),
            ("1.0-1", "1.0-2", -1),
            ("1.0~rc1-1", "1.0~beta1-1", 1),
        ]
        for left, right, expected in pairs:
            with self.subTest(a=left, b=right):
                self.assertEqual(compare_distribution_versions("rpm", left, right), expected)
                self.assertEqual(compare_distribution_versions("rpm", right, left), -expected)

    def test_03_apk_spec_revision_numeric_letter_and_suffix_order(self):
        pairs = [
            ("1.0_rc1-r0", "1.0-r0", -1),
            ("1.0_p1-r0", "1.0-r0", 1),
            ("1.0-r2", "1.0-r1", 1),
            ("1.0_alpha1-r0", "1.0_beta1-r0", -1),
            ("1.0_pre1-r0", "1.0_rc1-r0", -1),
            ("1.0_git1-r0", "1.0-r0", 1),
            ("1.0-r0", "1.0.0-r0", -1),
            ("1.0a-r0", "1.0-r0", 1),
            ("1.2-r0", "1.10-r0", -1),
            ("1.0-r0", "1.0-r0", 0),
        ]
        for left, right, expected in pairs:
            with self.subTest(a=left, b=right):
                self.assertEqual(compare_distribution_versions("apk", left, right), expected)
                self.assertEqual(compare_distribution_versions("apk", right, left), -expected)

    def test_15_debian_native_dpkg_differential_ci_only(self):
        """Oracle comparison runs ONLY inside isolated GitHub/Linux CI runners.

        Never part of the guest collector, PVE broker, or deployed audit.
        The test is optional on non-Debian test environments.
        """
        import shutil
        import subprocess
        dpkg = shutil.which("dpkg")
        if dpkg is None:
            self.skipTest("CI dpkg oracle unavailable")
        pairs = [
            ("1.0~rc1-1", "1.0-1"),
            ("1:1.0-1", "2.0-1"),
            ("1.0-1+deb13u2", "1.0-1+deb13u1"),
            ("1.0", "1.0-0"),
            ("1.00-1", "1.0-1"),
            ("1.0~~", "1.0~"),
            ("1.0+deb13u1", "1.0"),
            ("1.0-2", "1.0-10"),
            ("0:1.0-1", "1.0-1"),
            ("1.0-1", "1.0~beta-1"),
            ("1.0a", "1.0+"),
            ("1.0~beta1", "1.0~beta2"),
        ]
        for left, right in pairs:
            with self.subTest(left=left, right=right):
                expected = compare_distribution_versions("deb", left, right)
                self.assertIsNotNone(expected)
                for relation, accepted in (
                    ("lt", expected < 0), ("eq", expected == 0),
                    ("gt", expected > 0)):
                    check = subprocess.run(
                        [dpkg, "--compare-versions", left, relation, right],
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE, timeout=3, check=False)
                    self.assertIn(check.returncode, (0, 1))
                    self.assertEqual(check.returncode == 0, accepted,
                                     f"dpkg differs for {left!r} {relation} {right!r}")

    def test_04_unsupported_or_hostile_version_returns_unknown_not_wrong_order(self):
        for eco, left, right in [
            ("npm", "1.0", "2.0"),
            ("conda", "1.0", "2.0"),
            ("deb", "../../password", "1.0"),
            ("deb", "1.0", "deadbeef"),
            ("rpm", "1.0-1", "1.0-invalid/path"),
            ("rpm", "1.0-1", "1.0@bad-2"),
            ("apk", "1.0-r0", "1.0~deadbeef-r0"),
            ("apk", "1.02-r0", "1.2-r0"),
            ("apk", "1.0-r0", "1.0_bad-r0"),
            ("deb", "0"*300, "1.0"),
        ]:
            with self.subTest(eco=eco, a=left, b=right):
                self.assertIsNone(compare_distribution_versions(eco, left, right))


class PinnedVendorRangeContract(unittest.TestCase):
    def test_05_pinned_authenticated_fixed_threshold_below_and_above_are_claim_only(self):
        raw = bundle()
        sample = fixture()
        report = assess_with_pin(sample, raw)
        web = next(x for x in report["packages"] if x["name"] == "web-app")
        self.assertEqual(web["distro_advisories"][0]["state"],
                         "authenticated-vendor-claim-below-fixed-threshold")
        self.assertEqual(web["distro_advisories"][0]["version_relation"], "lt-fixed-version")
        self.assertEqual(report["vulnerability_status"], "unknown-not-live-verified")
        self.assertEqual(report["advisory_trust"],
                         "pinned-source-claim-not-live-verified")

        sample["packages"][0]["version"] = "1.0-1+deb13u3"
        later = assess_with_pin(sample, raw)
        self.assertEqual(next(x for x in later["packages"] if x["name"] == "web-app")["distro_advisories"][0]["state"],
                         "authenticated-vendor-claim-at-or-above-fixed-threshold")
        self.assertEqual(later["vulnerability_status"], "unknown-not-live-verified")
        safe = safe_guest_package_summary(later)
        self.assertEqual(safe["authenticated_distro_claims"], 1)
        self.assertEqual(safe["vulnerability_verification"],
                         "pinned-source-claim-not-live-verified")
        for private in ("CVE-2026-12345", "web-app", "1.0-1+deb13u3", "debian-security"):
            self.assertNotIn(private, str(safe))

    def test_06_range_without_independent_pin_is_denied_even_with_matching_hmac(self):
        raw = bundle()
        with self.assertRaises(ValueError):
            assess_guest_packages(
                fixture(), advisory_bundle=raw, trusted_advisory_key=KEY,
                expected_distro=DISTRO, expected_issuer="debian-security",
                now=DAY)

    def test_07_pin_mismatch_denied_before_any_version_inference(self):
        with self.assertRaises(ValueError):
            assess_with_pin(fixture(), bundle(), digest="a"*64)

    def test_08_wrong_release_and_alternate_os_package_never_match_threshold(self):
        raw = bundle()
        sample = fixture()
        sample["packages"].append({
            "ecosystem": "pypi", "environment": "venv-01", "name": "web-app",
            "version": "1.0-1+deb13u1", "direct": "unknown", "dependencies": []})
        got = assess_with_pin(sample, raw)
        self.assertEqual(sum(len(row["distro_advisories"]) for row in got["packages"]), 1)
        with self.assertRaises(ValueError):
            assess_with_pin(sample, bundle(distro={
                "id": "ubuntu", "release": "24.04", "arch": "amd64"}))

    def test_09_invalid_range_basis_or_ambiguous_mixed_versions_denied(self):
        cases = [
            dict(threshold(), status="affected"),
            dict(threshold(), version="1.0-1+deb13u1"),
            dict(threshold(), basis="arbitrary-scanner-version"),
            dict(threshold(), fixed_version="../secret"),
        ]
        for item in cases:
            with self.subTest(item=item), self.assertRaises(ValueError):
                assess_with_pin(fixture(), bundle(records=[item]))

    def test_10_unsupported_version_comparison_keeps_authenticated_claim_unknown(self):
        raw = bundle(records=[threshold(version="1.0-invalid/path")])
        with self.assertRaises(ValueError):
            assess_with_pin(fixture(), raw)
        raw = bundle(records=[threshold(version="1.0-1+deb13u2")])
        sample = fixture()
        sample["packages"][0]["version"] = "1.0-1+deb13u3"
        got = assess_with_pin(sample, raw)
        self.assertEqual(got["vulnerability_status"], "unknown-not-live-verified")

    def test_11_rpm_and_apk_threshold_do_not_use_debian_order(self):
        for distro, eco, installed, fixed, expected_state in [
            ({"id": "rhel", "release": "9", "arch": "x86_64"}, "rpm",
             "1.0~rc1-1", "1.0-1", "authenticated-vendor-claim-below-fixed-threshold"),
            ({"id": "alpine", "release": "3.22", "arch": "x86_64"}, "apk",
             "1.0_rc1-r1", "1.0-r0",
             "authenticated-vendor-claim-below-fixed-threshold"),
        ]:
            with self.subTest(distro=distro):
                row = {"id": "CVE-2026-12345", "ecosystem": eco,
                       "package": "web-app", "fixed_version": fixed,
                       "status": "fixed", "basis": "vendor-package-release"}
                blob = seal_distro_advisory(
                    distro=distro, issuer="distribution-security",
                    as_of="2026-11-17", records=[row], key=KEY)
                sample = fixture()
                sample["packages"][0].update({
                    "ecosystem": eco, "version": installed})
                got = assess_guest_packages(
                    sample, advisory_bundle=blob,
                    trusted_advisory_key=KEY,
                    expected_distro=distro,
                    expected_issuer="distribution-security",
                    pinned_advisory_sha256=hashlib.sha256(blob).hexdigest(),
                    now=DAY)
                web = next(x for x in got["packages"] if x["name"] == "web-app")
                self.assertEqual(web["distro_advisories"][0]["state"], expected_state)

    def test_13_range_malformed_enum_and_digest_are_fail_closed(self):
        for record in (
            dict(threshold(), status={"fixed": True}),
            dict(threshold(), basis=["vendor-package-release"]),
            dict(threshold(), status="affected"),
        ):
            with self.subTest(item=record), self.assertRaises(ValueError):
                assess_with_pin(fixture(), bundle(records=[record]))
        for invalid in ("invalid-digest", "A"*64, 123, []):
            with self.subTest(digest=invalid), self.assertRaises(ValueError):
                assess_with_pin(fixture(), bundle(), digest=invalid)

    def test_14_pep440_python_epoch_survives_offline_guest_adapter(self):
        from pve_deepaudit.guest_package_assurance import build_guest_package_input
        from test_guest_evidence_import_p0_1 import fixture as guest_payload, NOW
        guest = guest_payload()
        guest["python"]["environments"][0]["packages"][0]["version"] = "1!2.3"
        private = build_guest_package_input(guest, now=NOW)
        result = assess_guest_packages(private)
        self.assertEqual(result["packages_count"], 2)
        self.assertTrue(any(p["installed_version"] == "1!2.3"
                            for p in result["packages"]))
        self.assertEqual(result["vulnerability_status"], "unknown-not-live-verified")

    def test_16_valid_unmodeled_apk_hash_is_explicit_unknown_not_fixed(self):
        distro = {"id": "alpine", "release": "3.22", "arch": "x86_64"}
        record = {"id": "CVE-2026-12345", "ecosystem": "apk",
                  "package": "web-app", "fixed_version": "1.0~deadbeef-r0",
                  "status": "fixed", "basis": "vendor-package-release"}
        raw = seal_distro_advisory(
            distro=distro, issuer="alpine-security",
            as_of="2026-11-17", records=[record], key=KEY)
        sample = fixture()
        sample["packages"][0].update({"ecosystem": "apk", "version": "1.0-r0"})
        result = assess_guest_packages(
            sample, advisory_bundle=raw, trusted_advisory_key=KEY,
            expected_distro=distro, expected_issuer="alpine-security",
            pinned_advisory_sha256=hashlib.sha256(raw).hexdigest(),
            now=DAY)
        web = next(p for p in result["packages"] if p["name"] == "web-app")
        claim = web["distro_advisories"][0]
        self.assertEqual(claim["state"], "authenticated-vendor-claim-unknown-version-order")
        self.assertEqual(claim["version_relation"], "unknown")
        self.assertEqual(result["vulnerability_status"], "unknown-not-live-verified")

    def test_12_no_pin_or_ambiguous_claim_never_emits_verified_fixed(self):
        exact = seal_distro_advisory(
            distro=DISTRO, issuer="debian-security",
            as_of="2026-11-17",
            records=[{"id": "CVE-2026-12345", "ecosystem": "deb",
                      "package": "web-app", "version": "1.0-1+deb13u1",
                      "status": "fixed", "basis": "vendor-backport"}], key=KEY)
        got = assess_guest_packages(
            fixture(), advisory_bundle=exact, trusted_advisory_key=KEY,
            expected_distro=DISTRO, expected_issuer="debian-security", now=DAY)
        self.assertEqual(got["vulnerability_status"], "unknown-not-live-verified")
        self.assertEqual(got["advisory_trust"], "authenticated-source-not-live-verified")
