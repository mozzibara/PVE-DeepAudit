"""UVE-01/02: regression contracts, entirely synthetic inputs."""
from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import unittest

from pve_deepaudit.collect import Collector
from pve_deepaudit.command import SafeRunner
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.guest_evidence_import import seal_guest_inventory
from pve_deepaudit.predeploy_integration import assemble_signed_reports
from pve_deepaudit.technical_reports import write_technical_bundle
from test_guest_evidence_import_p0_1 import fixture as payload_fixture
from test_predeploy_p0_5_6 import host_document
from test_native_enrollment_gap06_08 import fixture as observation_fixture


class UniversalP0Tests(unittest.TestCase):
    def report(self, name, *, python=False):
        now = datetime.now(timezone.utc)
        payload = payload_fixture(when=now)
        target = payload["python"]["environments"][0]["packages"][0] if python else payload["os"]["packages"][0]
        target["name"] = name
        with tempfile.TemporaryDirectory() as temp:
            store = EvidenceStore(Path(temp) / "evidence")
            host = host_document(store)
            collector = Collector(SafeRunner(store))
            collector.guests = host["summary"]["guests"]
            raw = seal_guest_inventory(payload, kind="qemu", vmid="101", nonce="a"*64, key=b"Q"*32)
            bundle, receipt = assemble_signed_reports(collector, host, [raw], {("qemu","101"):b"Q"*32},
                                                       {("qemu","101"):"a"*64}, now=now)
            self.assertTrue(any(r["source_status"] == "verified" for r in receipt["items"]))
            private = Path(temp) / "technical"
            private.mkdir(mode=0o700)
            write_technical_bundle(private, bundle)
            self.assertIn(name, (private/"guests/qemu-101.json").read_text())
            self.assertNotIn(name, json.dumps(bundle["external_summary"]))
            self.assertNotIn(name, json.dumps(receipt))

    def test_valid_package_names_in_signed_private_report(self):
        for name, python in (("openssl",False),("libsecret-1-0",False),
                             ("python3-tokenizers",False),("tokenizers",True)):
            with self.subTest(name=name):
                self.report(name, python=python)

    def test_credential_delimiter_not_accepted_as_package_name(self):
        with self.assertRaises(ValueError):
            self.report("token:PRIVATE")

    def missing(self, *, guests):
        ob = observation_fixture()
        ob["guests"] = guests
        ob["preflight"]["checks"]["guest_inventory_counts"] = {
            kind:sum(r["type"]==kind for r in guests) for kind in ("qemu","lxc")}
        ob["preflight"]["checks"]["pbs_storage_count"] = 0
        ob["guest_transport"] = {"status":"MISSING","profile_sha256":None,
                                 "local_binding_sha256":None,"bindings":[]}
        ob["pbs"] = {"status":"MISSING","profile_sha256":None,
                     "local_binding_sha256":None,"scope_count":0,"namespace_children":False}
        return ob

    def test_no_applicable_guest_or_pbs_targets(self):
        import native_enrollment as en
        for guests in ([], [{"type":"lxc","vmid":"101","state":"stopped"}]):
            with self.subTest(guests=guests):
                ob = self.missing(guests=guests)
                plan = en.make_plan(ob)
                self.assertFalse(plan["allow_limited"])
                self.assertFalse(plan["guest_tls"])
                self.assertFalse(plan["pbs_enabled"])
                en.plan_digest(plan)
                self.assertFalse(en.safe_observation(ob)["live_pbs_verified"])

    def test_no_pbs_with_registered_running_guest(self):
        import native_enrollment as en
        ob = self.missing(guests=[{"type":"qemu","vmid":"101","state":"running"}])
        ob["guest_transport"] = observation_fixture()["guest_transport"]
        plan = en.make_plan(ob)
        self.assertTrue(plan["guest_tls"])
        self.assertFalse(plan["pbs_enabled"])

    def test_missing_or_unknown_is_not_absence(self):
        import native_enrollment as en
        for count in (None, 1):
            ob = self.missing(guests=[])
            ob["preflight"]["checks"]["pbs_storage_count"] = count
            with self.assertRaises(ValueError):
                en.make_plan(ob)
            en.plan_digest(en.make_plan(ob, allow_limited=True))
        for state in ("running","unknown"):
            ob = self.missing(guests=[{"type":"lxc","vmid":"101","state":state}])
            with self.assertRaises(ValueError):
                en.make_plan(ob)
        for invalid in (-1,True,4097,"0"):
            ob = self.missing(guests=[])
            ob["preflight"]["checks"]["pbs_storage_count"] = invalid
            with self.assertRaises(ValueError):
                en.make_plan(ob,allow_limited=True)

    def test_pbs_absence_bound_to_fresh_scope(self):
        import native_enrollment as en
        ob = self.missing(guests=[])
        plan = en.make_plan(ob)
        changed = self.missing(guests=[])
        changed["preflight"]["checks"]["pbs_storage_count"] = 1
        with self.assertRaises(ValueError):
            en.check_scope(plan,changed)

    def test_pbs_count_requires_complete_valid_storage_list(self):
        import native_preflight as p
        for raw, count in (
            (b"[]",0),
            (b'[{"storage":"local","type":"dir"}]',0),
            (b'[{"storage":"backup","type":"pbs","disable":1}]',1),
            (None,None),(b"{}",None),(b'[{"storage":"x"}]',None),
            (b'[{"storage":"x","type":"pbs","type":"dir"}]',None),
            (b'[{"storage":"x","type":"dir"},{"storage":"x","type":"pbs"}]',None)):
            with self.subTest(raw=raw):
                self.assertEqual(p.pbs_storage_count(raw),count)
