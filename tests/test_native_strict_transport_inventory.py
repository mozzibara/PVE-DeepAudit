"""RED: fixed SSH transport and bounded authoritative-list reconciliation."""
import base64
import copy
import hashlib
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"ops/native"))
from test_native_universal_lifecycle import profile,state,binding,inventory,guest,intent,action

class StrictTransportInventoryTests(unittest.TestCase):
    def test_ed25519_exact_independent_fingerprint(self):
        import native_remote_transfer as t
        blob=b"\0\0\0\x0bssh-ed25519\0\0\0 "+b"x"*32
        raw=b"ssh-ed25519 "+base64.b64encode(blob)+b"\n"
        pin="SHA256:"+base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
        self.assertEqual(t.host_key(raw,pin),raw.strip())
        for invalid in (raw+b"ssh-ed25519 AAAA\n", b"ssh-rsa "+raw.split()[1],b"@cert-authority "+raw):
            with self.assertRaises(ValueError):t.host_key(invalid,pin)
        with self.assertRaises(ValueError):t.host_key(raw,"SHA256:"+"A"*43)

    def test_remote_path_injection_denied(self):
        import native_remote_transfer as t
        self.assertEqual(t.remote_path("/incoming/native.zip"),"/incoming/native.zip")
        for bad in ("-x","/incoming/../native.zip","/a/*","/a/x\nput key","/a/x;id","/a/ space.zip","/a//b"):
            with self.assertRaises(ValueError):t.remote_path(bad)

    def test_inventory_rejects_ambiguous_list(self):
        import native_preflight as p
        good=b'[{"type":"qemu","vmid":101,"node":"fixture","status":"running","id":"qemu/101"}]'
        self.assertEqual(p.guest_inventory(good),[{"type":"qemu","vmid":"101","state":"running"}])
        for raw in (None,b'[] trailing',b'[{"type":"qemu","type":"lxc","vmid":101}]',
                    b'[{"type":"qemu","vmid":101},{"type":"lxc","vmid":101}]',
                    b'[{"type":"lxc","vmid":true}]',b'[{"type":"lxc","vmid":101,"id":"qemu/101"}]',
                    b'[{"type":"lxc","vmid":101,"node":"a"},{"type":"lxc","vmid":102,"node":"b"}]'):
            with self.assertRaises(ValueError):p.guest_inventory(raw)
        self.assertEqual(p.guest_inventory(b'[]'),[])
        self.assertEqual(p.guest_inventory(b'[{"type":"lxc","vmid":101}]')[0]["state"],"unknown")

    def test_current_inventory_drift_and_unknown_not_zero(self):
        import native_universal as u
        import native_preflight as p
        b=binding()
        plan=u.make_plan(profile(Path("/tmp/review")),state([b]),inventory(guest(b)),intent(),issued=1000,expires=1300)
        rows=[{"type":"lxc","vmid":"101","state":"running"}]
        with patch.object(p,"read_inventory",return_value=(rows,0)):
            result=u.revalidate_current_inventory(plan)
            self.assertFalse(result["incarnation_verified"])
        for result in (([],0),(rows,None),([{**rows[0],"state":"stopped"}],0)):
            with patch.object(p,"read_inventory",return_value=result),self.assertRaises(ValueError):
                u.revalidate_current_inventory(plan)

    def test_two_fixed_snapshots_and_node_drift(self):
        import native_preflight as p
        def rows(node,status="running"):
            return ('[{"type":"qemu","vmid":101,"node":"'+node+'","status":"'+status+'"}]').encode()
        storage=b'[{"storage":"fixture","type":"pbs"}]'
        with patch.object(p,"bounded_fixed",side_effect=[rows("a"),storage,rows("a"),storage]) as read:
            self.assertEqual(p.read_inventory(),([{"type":"qemu","vmid":"101","state":"running"}],1))
            self.assertEqual(read.call_count,4)
        for other in (rows("b"),rows("a","stopped"),b"[]"):
            with patch.object(p,"bounded_fixed",side_effect=[rows("a"),storage,other,storage]),self.assertRaises(ValueError):
                p.read_inventory()
        with patch.object(p,"bounded_fixed",side_effect=[rows("a"),storage,rows("a"),storage.replace(b"fixture",b"other")]),self.assertRaises(ValueError):
            p.read_inventory()
        with patch.object(p,"bounded_fixed",side_effect=[b"[]",None,b"[]",None]):
            self.assertEqual(p.read_inventory(),([],None))

    def test_same_type_vmid_reuse_needs_explicit_new_incarnation(self):
        import native_universal as u
        old=binding()
        fresh=binding(incarnation="4"*64,pin="5"*64,key_id="6"*64")
        prior=state([old])
        p=profile(Path("/tmp/review"))
        inv=inventory(guest(fresh))
        with self.assertRaises(ValueError):u.make_plan(p,prior,inv,intent(),issued=1000,expires=1300)
        with self.assertRaises(ValueError):u.make_plan(p,prior,inv,intent(action("ROTATE",old,fresh)),issued=1000,expires=1300)
        plan=u.make_plan(p,prior,inv,intent(action("REPLACE",old,fresh)),issued=1000,expires=1300)
        self.assertIn(old["credential_id"],plan["candidate_state"]["retired_credentials"])
        self.assertIn(old["certificate_sha256"],plan["candidate_state"]["retired_certificates"])
        no_proof=inventory({**guest(old),"incarnation":None})
        with self.assertRaises(ValueError):u.make_plan(p,prior,no_proof,intent(),issued=1000,expires=1300)

if __name__=="__main__":unittest.main()
