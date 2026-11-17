"""P0-1 predeploy contract: trusted guest inventory binding and private evidence."""
from __future__ import annotations

import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.guest_evidence_import import correlate_guest_evidence, seal_guest_inventory
from pve_deepaudit.guest_readonly_collector import SCHEMA as GUEST_SCHEMA

NOW = datetime(2026, 11, 17, 6, 0, tzinfo=timezone.utc)
KEY_A = b"A" * 32
KEY_B = b"B" * 32
N_A, N_B = "a" * 32, "b" * 32


def fixture(*, when=NOW):
    return {
        "schema": GUEST_SCHEMA,
        "collection_scope": "one-guest-nonroot-local",
        "collection_time_utc": when.isoformat(),
        "identity": {"kind": "guest-unspecified", "external_binding_required": True},
        "os": {"status": "observed", "packages": [
            {"ecosystem": "deb", "environment": "os", "name": "app", "version": "1"}]},
        "python": {"status": "partial:unbounded-interpreter-discovery",
                   "environments": [{"environment": "interpreter-current",
                                     "status": "observed", "packages": [
                                         {"ecosystem": "pypi", "environment": "interpreter-current",
                                          "name": "agent", "version": "1.0"}]}]},
        "systemd": {"status": "observed", "installed": [{"unit": "app.service"}],
                    "runtime": [{"unit": "app.service", "active": "active"}]},
        "docker": {"status": "not-enabled", "images": []},
        "limitations": ["guest local only"],
    }


class P01GuestEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = EvidenceStore(Path(self.tmp.name))
        record = self.store.record("host", "resources", ["pvesh", "get", "/cluster/resources"],
                                   "ok", "[]", "", 0, 0.01, 100)
        self.eid = record["id"]
        self.scan = {"node": "synthetic", "guests": [
            {"type": "qemu", "vmid": "101", "status": "running", "inventory_source": self.eid},
            {"type": "lxc", "vmid": "102", "status": "running", "inventory_source": self.eid},
            {"type": "qemu", "vmid": "103", "status": "stopped", "inventory_source": self.eid},
        ]}
        self.keys = {("qemu", "101"): KEY_A, ("lxc", "102"): KEY_B}
        self.challenges = {("qemu", "101"): N_A, ("lxc", "102"): N_B}

    def signed(self, kind="qemu", vmid="101", nonce=N_A, key=KEY_A, payload=None):
        return seal_guest_inventory(fixture() if payload is None else payload,
                                    kind=kind, vmid=vmid, nonce=nonce, key=key)

    def go(self, *envelopes, keys=None, challenges=None, scan=None):
        return correlate_guest_evidence(
            self.scan if scan is None else scan, list(envelopes),
            self.keys if keys is None else keys,
            self.challenges if challenges is None else challenges,
            self.store, now=NOW)

    def row(self, result, kind="qemu", state="running"):
        return next(r for r in result["items"]
                    if r["type"] == kind and r["state"] == state)

    def test_01_two_guests_and_stopped_guest_have_distinct_coverage(self):
        result = self.go(self.signed(), self.signed("lxc", "102", N_B, KEY_B))
        self.assertCountEqual([r["status"] for r in result["items"]],
                              ["partial", "partial", "not-evaluated"])
        self.assertCountEqual([r["source_status"] for r in result["items"]],
                              ["verified", "verified", "unverified"])
        self.assertTrue(all("id-hmac:" in r["vmid"] for r in result["items"]))
        self.assertEqual(self.row(result)["package_count"], 2)
        self.assertEqual(self.row(result)["source_checks"][3]["status"], "not-collected")
        self.assertEqual(self.row(result, state="stopped")["state"], "stopped")

    def test_02_original_guest_inventory_never_persists_or_reaches_ai(self):
        payload = fixture()
        payload["os"]["packages"][0]["name"] = "PRIVATE-PACKAGE-NAME"
        payload["systemd"]["installed"][0]["unit"] = "PRIVATE-SERVICE-NAME"
        result = self.go(self.signed(payload=payload))
        stored = (self.store.path / "metadata" / "guest-import.json").read_text()
        exposed = json.dumps(result)
        for forbidden in ("PRIVATE-PACKAGE-NAME", "PRIVATE-SERVICE-NAME",
                          "guest local only", "synthetic"):
            self.assertNotIn(forbidden, stored + exposed)
        for item in result["items"]:
            # A random HMAC digest can contain "101" by chance. Check typed
            # pseudonymization instead of matching arbitrary digest substrings.
            self.assertRegex(item["vmid"], r"^id-hmac:[a-f0-9]{32}$")
            self.assertNotIn(item["vmid"], ("101", "102", "103"))
        self.assertEqual(json.loads(stored), result)

    def test_03_wrong_guest_identity_is_not_reassigned_to_existing_guest(self):
        bad = self.signed(vmid="102", key=KEY_A)
        result = self.go(bad)
        self.assertEqual(self.row(result)["status"], "unverified")
        self.assertEqual(self.row(result, kind="lxc")["status"], "not-collected")

    def test_04_wrong_hmac_rejects_data(self):
        result = self.go(self.signed(key=KEY_B))
        self.assertEqual(self.row(result)["status"], "unverified")
        self.assertEqual(self.row(result)["package_count"], 0)

    def test_05_changed_source_bytes_fail_authentication(self):
        envelope = json.loads(self.signed())
        envelope["payload"]["os"]["packages"][0]["version"] = "9.9"
        result = self.go(json.dumps(envelope).encode())
        self.assertEqual(self.row(result)["status"], "unverified")

    def test_06_nonce_replay_between_runs_is_rejected(self):
        old = self.signed()
        result = self.go(old, challenges={("qemu", "101"): "c" * 32, ("lxc", "102"): N_B})
        self.assertEqual(self.row(result)["status"], "unverified")

    def test_07_duplicate_submission_never_overwrites_verified_record(self):
        result = self.go(self.signed(), self.signed())
        self.assertEqual(self.row(result)["status"], "unverified")

    def test_08_expired_or_future_clock_is_not_trusted(self):
        for delta in (timedelta(hours=-2), timedelta(minutes=6)):
            with self.subTest(delta=str(delta)):
                store = EvidenceStore(Path(self.tmp.name))
                record = store.record("host", "resources",
                                      ["pvesh", "get", "/cluster/resources"],
                                      "ok", "[]", "", 0, 0.01, 100)
                scan = {"guests": [{**g, "inventory_source": record["id"]}
                                   for g in self.scan["guests"]]}
                bad = seal_guest_inventory(fixture(when=NOW + delta),
                                           kind="qemu", vmid="101", nonce=N_A, key=KEY_A)
                result = correlate_guest_evidence(scan, [bad], self.keys,
                                                  self.challenges, store, now=NOW)
                self.assertEqual(self.row(result)["status"], "unverified")

    def test_09_revoked_or_unavailable_source_is_not_assessed(self):
        result = self.go(self.signed(), keys={("lxc", "102"): KEY_B})
        self.assertEqual(self.row(result)["status"], "unverified")
        self.assertEqual(self.row(result, kind="lxc")["status"], "not-collected")

    def test_10_missing_envelope_is_not_empty_guest(self):
        result = self.go()
        self.assertEqual(self.row(result)["status"], "not-collected")
        self.assertEqual(self.row(result)["package_count"], 0)

    def test_11_duplicate_package_rows_rejected_even_with_valid_mac(self):
        data = fixture()
        data["os"]["packages"].append(dict(data["os"]["packages"][0]))
        result = self.go(self.signed(payload=data))
        self.assertEqual(self.row(result)["status"], "unverified")

    def test_12_secret_bearing_extra_fields_are_fail_closed(self):
        data = fixture()
        data["api_token"] = "EXFILTRATION-SECRET-STRING"
        result = self.go(self.signed(payload=data))
        self.assertEqual(self.row(result)["status"], "unverified")
        self.assertNotIn("EXFILTRATION-SECRET-STRING",
                         (self.store.path / "metadata" / "guest-import.json").read_text())

    def test_13_malformed_duplicate_json_and_oversized_envelopes_rejected(self):
        for bad in (b"{", b'{"schema":1,"schema":2}', b"x" * 8_000_100):
            with self.subTest(length=len(bad)):
                store = EvidenceStore(Path(self.tmp.name))
                result = correlate_guest_evidence(self.scan, [bad], self.keys,
                                                  self.challenges, store, now=NOW)
                self.assertEqual(self.row(result)["status"], "unverified")

    def test_14_missing_host_inventory_provenance_not_trusted(self):
        scan = {"guests": [{"type": "qemu", "vmid": "101",
                            "status": "running", "inventory_source": "9999"}]}
        result = self.go(self.signed(), scan=scan)
        self.assertEqual(self.row(result)["status"], "unverified")

    def test_15_status_unknown_remains_unknown_not_healthy(self):
        scan = {"guests": [{"type": "qemu", "vmid": "101",
                            "status": "unknown", "inventory_source": self.eid}]}
        result = self.go(self.signed(), scan=scan)
        self.assertNotEqual(result["items"][0]["status"], "ok")
        self.assertEqual(result["items"][0]["status"], "not-evaluated")

    def test_16_duplicate_inventory_identity_is_rejected(self):
        scan = {"guests": [self.scan["guests"][0], dict(self.scan["guests"][0])]}
        with self.assertRaises(ValueError):
            self.go(self.signed(), scan=scan)

    def test_17_unrecognized_package_section_shape_rejected(self):
        data = fixture()
        data["python"]["environments"] = {"home": "/home/private"}
        self.assertEqual(self.row(self.go(self.signed(payload=data)))["status"], "unverified")


    def test_18_tampered_host_inventory_evidence_rejected(self):
        path = self.store.path / "evidence" / (self.eid + ".json")
        path.write_text('{"changed": true}', encoding="utf-8")
        self.assertEqual(self.row(self.go(self.signed()))["status"], "unverified")

    def test_19_nested_service_secret_and_image_data_rejected(self):
        data = fixture()
        data["systemd"]["installed"][0]["api_token"] = "SECRET-NEVER-SAVED"
        self.assertEqual(self.row(self.go(self.signed(payload=data)))["status"], "unverified")
        self.assertNotIn("SECRET-NEVER-SAVED",
                         (self.store.path / "metadata" / "guest-import.json").read_text())

    def test_21_existing_collector_inventory_binding_integration(self):
        from types import SimpleNamespace
        from pve_deepaudit.collect import Collector

        collector = Collector.__new__(Collector)
        collector.guests = self.scan["guests"]
        collector.runner = SimpleNamespace(store=self.store)
        result = collector.import_guest_local_evidence(
            [self.signed(), self.signed("lxc", "102", N_B, KEY_B)],
            self.keys, self.challenges, now=NOW)
        self.assertCountEqual([r["status"] for r in result["items"]],
                              ["partial", "partial", "not-evaluated"])
        self.assertTrue((self.store.path / "metadata" / "guest-import.json").exists())

    def test_20_signed_incompatible_collector_version_rejected(self):
        envelope = json.loads(self.signed())
        envelope["collector_version"] = "0.0.1"
        self.assertEqual(self.row(self.go(json.dumps(envelope).encode()))["status"], "unverified")

if __name__ == "__main__":
    unittest.main()
