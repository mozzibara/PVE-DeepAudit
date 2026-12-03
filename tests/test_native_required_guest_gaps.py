"""Required predeployment guest report/discovery regressions (inert fixtures only)."""
from datetime import datetime,timezone
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from pve_deepaudit import guest_readonly_collector as c
from pve_deepaudit.guest_evidence_import import seal_guest_inventory
from pve_deepaudit.predeploy_integration import assemble_signed_reports
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.collect import Collector
from pve_deepaudit.command import SafeRunner
from test_guest_evidence_import_p0_1 import fixture
from test_predeploy_p0_5_6 import host_document


class RequiredNativeGuestGaps(unittest.TestCase):
    def assemble(self,payload,now,store):
        host=host_document(store)
        collector=Collector(SafeRunner(store))
        collector.guests=host["summary"]["guests"]
        ident=("qemu","101")
        raw=seal_guest_inventory(payload,kind=ident[0],vmid=ident[1],nonce="a"*64,key=b"Q"*32)
        return assemble_signed_reports(collector,host,[raw],{ident:b"Q"*32},
                                       {ident:"a"*64},now=now)

    def test_compose_replicas_preserve_distinct_states_and_authenticated_reference(self):
        now=datetime.now(timezone.utc)
        p=fixture(when=now)
        p["docker"]={"status":"observed","images":[],
            "containers":[{"id":"a"*64,"image_id":"sha256:"+"1"*64,"state":"running",
                           "volumes":["data"],"networks":["net"],"compose":{"project":"demo","service":"web"}},
                          {"id":"b"*64,"image_id":"sha256:"+"2"*64,"state":"exited",
                           "volumes":["backup"],"networks":["net"],"compose":{"project":"demo","service":"web"}}],
            "volumes":[],"networks":[],"sources":{r:"observed" for r in ("images","containers","volumes","networks")}}
        with tempfile.TemporaryDirectory() as tmp:
            detailed,receipt=self.assemble(p,now,EvidenceStore(Path(tmp)))
            svc=detailed["services"]["qemu:101/docker:demo/web"]
            self.assertEqual(svc["reported_state"],"mixed")
            self.assertEqual([i["state"] for i in svc["instances"]],["running","exited"])
            self.assertEqual(svc["volumes"],["backup","data"])
            self.assertIsNone(svc["image_id"])
            verified=next(r for r in receipt["items"] if r["source_status"]=="verified")
            self.assertEqual(svc["guest_source"]["source_sha256"],verified["source_sha256"])

    def test_directory_bound_precedes_materialization(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            calls=[]
            def paths():
                for i in range(1200):
                    calls.append(i)
                    yield root/str(i)
            class Scanner:
                def __enter__(self):
                    return (SimpleNamespace(path=str(p)) for p in paths())
                def __exit__(self,*args):
                    return False
            with patch.object(c,"_approved_root",return_value=True),patch.object(
                    c,"_package_dists",return_value={"environment":"interpreter-current",
                    "status":"observed","packages":[],"malformed":0}),patch.object(
                    c,"_venv_sites",return_value=[]),patch.object(Path,"iterdir",side_effect=paths),patch.object(
                    c.os,"scandir",return_value=Scanner()):
                result=c.python_environments([root])
            self.assertLessEqual(len(calls),101)
            self.assertEqual(result["status"],"partial:venv-directory-cap")

    def test_platform_and_multiarch_are_private_exact_rows_not_false_graph_identity(self):
        now=datetime.now(timezone.utc)
        payload=fixture(when=now)
        payload["os"]["platform"]={"status":"observed","distribution_id":"debian",
            "distribution_version":"12","architecture":"x86_64","kernel_release":"6.1.0"}
        payload["os"]["packages"]=[
            {"ecosystem":"deb","environment":"os","name":"libexample",
             "version":"1:2.0-1","architecture":arch}
            for arch in ("amd64","i386")]
        with tempfile.TemporaryDirectory() as tmp:
            detailed,receipt=self.assemble(payload,now,EvidenceStore(Path(tmp)))
            doc=detailed["guests"]["qemu:101"]
            self.assertEqual(doc["os_platform"]["distribution_id"],"debian")
            self.assertEqual({row["architecture"] for row in doc["os_package_inventory"]},{"amd64","i386"})
            self.assertEqual(doc["package_assurance"]["unresolved_variant_count"],2)
            self.assertFalse(doc["inventory_complete"])
            self.assertEqual(next(r for r in receipt["items"] if r["source_status"]=="verified")["package_count"],3)

    def test_rpm_fixed_query_requests_epoch_without_new_command_authority(self):
        with patch.object(c.Path,"is_file",lambda p:str(p)=="/usr/bin/rpm"),patch.object(
                c,"_binary",return_value="/usr/bin/rpm"),patch.object(c,"_fixed_run",
                return_value=("openssl-libs\t2:3.0.2-12.el9\tx86_64\n","observed")) as run:
            got=c.os_packages()
        self.assertIn("%{EPOCHNUM}:",run.call_args.args[0][-1])
        self.assertEqual(got["packages"][0]["version"],"2:3.0.2-12.el9")
