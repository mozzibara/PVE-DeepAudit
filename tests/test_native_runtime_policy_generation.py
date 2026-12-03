"""RED: runtime policy generation must fail closed and not reuse retired material."""
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"ops/native"))

class RuntimePolicyGenerationTests(unittest.TestCase):
    def test_absent_descriptor_preserves_legacy_but_orphan_denies(self):
        from pve_deepaudit import policy_generation as g
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            cfg=root/"descriptor.json"
            store=root/"store"
            store.mkdir()
            host=root/"legacy-host";pbs=root/"legacy-pbs"
            with patch.object(g,"RUNTIME_CONFIG",cfg),patch.object(g,"AUTHORITY_ROOT",store):
                self.assertEqual(g.resolve_roots(host,pbs),(host,pbs))
                (store/"runtime-active.json").write_bytes(b"{}")
                with self.assertRaises(ValueError):g.resolve_roots(host,pbs)

    def test_material_key_identity_uses_same_domain_and_separate_index(self):
        from pve_deepaudit import policy_generation as g
        import native_provisioning as n
        index=b"I"*32
        key=b"K"*32
        self.assertEqual(g.credential_id(index,key),n.credential_id(index,key))
        self.assertNotEqual(g.index_tag(index),g.credential_id(index,key))
        with self.assertRaises(ValueError):g.credential_id(index,index)

    def test_runtime_activation_is_separate_signature_namespace(self):
        import native_activation as a
        import native_authority as d
        self.assertNotEqual(a.NAMESPACE,d.NAMESPACE)
        self.assertEqual(a.NAMESPACE,"pve-deepaudit-universal-activation")

if __name__=="__main__":unittest.main()
