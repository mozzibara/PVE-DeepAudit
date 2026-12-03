"""Synthetic response-contract and bounded capture regressions; no PVE access."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pve_deepaudit.command import SafeRunner, OUTPUT_LIMIT, bounded_capture
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.official_backup_inclusion import project_included_volumes
from pve_deepaudit.p1_api_assurance import project_rrd, project_lxc_interfaces

RRD = ("pvesh", "get", "/nodes/testnode/rrddata", "--timeframe", "day", "--cf", "AVERAGE", "--output-format", "json")
BRIDGE = ("bridge", "-j", "vlan", "show")
NFT = ("nft", "-j", "list", "ruleset")
LXC = ("pvesh", "get", "/nodes/testnode/lxc/100/interfaces", "--output-format", "json")
QGA = ("pvesh", "get", "/nodes/testnode/qemu/101/agent/get-fsinfo", "--output-format", "json")

class LiveCollectionV0546(unittest.TestCase):
    def run_probe(self, name, args, raw, expected_cap, *, broker=False, limited=False, expired=False):
        with tempfile.TemporaryDirectory() as d:
            store = EvidenceStore(Path(d))
            runner = SafeRunner(store)
            def capture(argv, timeout, cap):
                self.assertEqual(cap, expected_cap)
                return raw, "PRIVATE_DIAGNOSTIC", -9 if limited or expired else 0, limited, expired
            if broker:
                runner.privileged_capture = lambda a,n,t,c: capture(a,t,c)
            with patch("pve_deepaudit.command.shutil.which", return_value="/usr/bin/" + args[0]), patch("pve_deepaudit.command.bounded_capture", side_effect=capture):
                row = runner.run("host", name, args)
            body = (store.path / row["path"]).read_text()
            self.assertNotIn("PRIVATE_DIAGNOSTIC", body)
            self.assertNotIn("PRIVATE_PAYLOAD", body)
            return row, json.loads(body)

    def test_fixed_local_budgets_and_large_projected_responses(self):
        rrd = json.dumps([{"cpu": .4, "mem": 10, "private": "PRIVATE_PAYLOAD" * 100}] * 200)
        bridge = json.dumps([{"ifname":"eth0","vlans":[{"vlan":1}],"private":"PRIVATE_PAYLOAD" * 10000}])
        nft = json.dumps({"nftables":[{"table":{"family":"inet","name":"pve-test"}},{"chain":{"family":"inet","table":"pve-test","hook":"input","policy":"drop"}},{"rule":{"family":"inet","table":"pve-test","expr":["PRIVATE_PAYLOAD" * 10000]}}]})
        for name,args,raw,cap in (("node-rrd-day",RRD,rrd,480000),("bridge-vlan-runtime",BRIDGE,bridge,480000),("nft-ruleset",NFT,nft,960000)):
            with self.subTest(name=name):
                self.assertGreater(len(raw), OUTPUT_LIMIT)
                row, body = self.run_probe(name,args,raw,cap)
                self.assertEqual(row["status"],"ok")
                self.assertFalse(body["truncated"])
                self.assertLess(len(body["stdout"]), OUTPUT_LIMIT)
        self.assertEqual(json.loads(project_rrd(rrd))["rows"],200)

    def test_budget_remains_bounded_for_other_and_broker_probes(self):
        self.run_probe("node-rrd-day",RRD,"[]",OUTPUT_LIMIT,broker=True)
        self.run_probe("hostname",("hostname",),"PRIVATE_PAYLOAD",OUTPUT_LIMIT)
        self.run_probe("bridge-vlan-runtime",BRIDGE,"[]",OUTPUT_LIMIT,broker=True)

    def test_capture_limit_never_becomes_success(self):
        for name,args,cap,raw in (("node-rrd-day",RRD,480000,'[{"cpu":0.3}]'),("bridge-vlan-runtime",BRIDGE,480000,"[]"),("nft-ruleset",NFT,960000,'{"nftables":[]}')):
            for limited,expired,kind in ((True,False,"capture-limit"),(False,True,"timeout")):
                with self.subTest(name=name,kind=kind):
                    row,body = self.run_probe(name,args,raw,cap,limited=limited,expired=expired)
                    self.assertNotEqual(row["status"],"ok")
                    self.assertEqual(row["failure_kind"],kind)
                    self.assertEqual(body["stdout"],"")

    @unittest.skipUnless(os.name == "posix", "bounded pipe capture requires POSIX")
    def test_actual_capture_clamps_only_fixed_stdout(self):
        real_popen = subprocess.Popen
        for argv, cap, pipe, size, expect_limit in (
            (BRIDGE,480000,"stdout",150000,False),
            (BRIDGE,480000,"stdout",490000,True),
            (BRIDGE,480000,"stderr",150000,True),
            (("hostname",),480000,"stdout",150000,True),
        ):
            with self.subTest(argv=argv,pipe=pipe,size=size):
                def child(unused, **kwargs):
                    return real_popen([sys.executable,"-c",f"import sys; sys.{pipe}.write('x'*{size})"],**kwargs)
                with patch("pve_deepaudit.command.subprocess.Popen",side_effect=child):
                    out,err,rc,limited,expired = bounded_capture(list(argv),5,cap)
                self.assertEqual(limited,expect_limit)
                self.assertFalse(expired)
                if not expect_limit:
                    self.assertEqual(len(out),size)
                    self.assertEqual(rc,0)

    def test_perl_numeric_backup_booleans(self):
        tree = {"children":[{"id":100,"type":"lxc","children":[{"id":"100:rootfs","included":1,"reason":"PRIVATE_PAYLOAD"},{"id":"100:mp0","included":0},{"id":"100:mp1","included":None}]}]}
        out = project_included_volumes(json.dumps(tree), b"K"*32)
        self.assertIsNotNone(out)
        self.assertNotIn("PRIVATE_PAYLOAD",out)
        data = json.loads(out)
        self.assertEqual([data["volumes_included"],data["volumes_excluded"],data["volumes_unknown"]],[1,1,1])
        self.assertIs(data["guests"][0]["volumes"][0]["included"],True)
        self.assertIs(data["guests"][0]["volumes"][1]["included"],False)
        for bad in (2,-1,1.0,"1",[],{}):
            tree["children"][0]["children"][0]["included"] = bad
            self.assertIsNone(project_included_volumes(json.dumps(tree),b"K"*32))

    def test_null_is_unavailable_not_empty_inventory(self):
        for name,args,raw in (("lxc-100-runtime-interfaces",LXC,"null"),("lxc-100-runtime-interfaces",LXC,'{"data":null}'),("qemu-101-agent-filesystems",QGA,'{"result":null}'),("qemu-101-agent-filesystems",QGA,'{"data":{"result":null}}')):
            with self.subTest(name=name,raw=raw):
                row,body = self.run_probe(name,args,raw,OUTPUT_LIMIT)
                self.assertEqual(row["status"],"unavailable")
                self.assertEqual(row["failure_kind"],"unavailable")
                self.assertEqual(body["stdout"],"")
                self.assertEqual(row["returncode"],0)
        self.assertIsNone(project_lxc_interfaces("null"))

    def test_malformed_still_rejected_and_valid_arrays_projected(self):
        for name,args in (("lxc-100-runtime-interfaces",LXC),("qemu-101-agent-filesystems",QGA)):
            for raw in ('{"unexpected":"PRIVATE_PAYLOAD"}', '{"result":null,"error":"PRIVATE_PAYLOAD"}', 'not-json PRIVATE_PAYLOAD'):
                row,_ = self.run_probe(name,args,raw,OUTPUT_LIMIT)
                self.assertEqual(row["failure_kind"],"postprocess-rejected")
        for name,args,raw in (("lxc-100-runtime-interfaces",LXC,'[{"name":"PRIVATE_PAYLOAD","ip-addresses":[{"ip-address-type":"inet","ip-address":"PRIVATE_PAYLOAD"}]}]'),("qemu-101-agent-filesystems",QGA,'{"result":[{"mountpoint":"PRIVATE_PAYLOAD"}]}')):
            row,_ = self.run_probe(name,args,raw,OUTPUT_LIMIT)
            self.assertEqual(row["status"],"ok")

if __name__ == "__main__":
    unittest.main()
