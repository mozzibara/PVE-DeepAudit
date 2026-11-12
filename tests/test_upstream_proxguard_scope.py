"""ProxGuard storage and access findings checked against safe PVE projections."""
import hashlib
import json
import unittest
from pve_deepaudit.security_extensions import scoped_storage_auth_checks


def r(eid, value):
    return {"id": eid, "status": "ok", "truncated": False,
            "_stdout": json.dumps(value)}


class StorageSecurityTests(unittest.TestCase):
    def test_explicit_client_options_only(self):
        rules = scoped_storage_auth_checks({"cluster-storage-config": r("1", [
            {"storage": "backup-nfs", "type": "nfs", "options": "vers=4,no_root_squash"},
            {"storage": "media-cifs", "type": "cifs", "options": "file_mode=0777"},
            {"storage": "unproven-nfs", "type": "nfs"},
            {"storage": "private-cifs", "type": "cifs", "options": "file_mode=0600"},
        ])})
        self.assertEqual({x["rule_id"] for x in rules},
                         {"NFS_NO_ROOT_SQUASH_OBSERVED", "CIFS_BROAD_MODE_OBSERVED"})
        self.assertTrue(all(x["evidence_ids"] == ["1"] for x in rules))
        self.assertNotIn("unproven-nfs", json.dumps(rules))

    def test_root_account_token_count_without_token_id(self):
        h = hashlib.sha256(b"root@pam").hexdigest()[:16]
        val = scoped_storage_auth_checks({"token-metadata-" + h: r("2", {
            "count": 2, "unrestricted": 0, "uncertain": 1})})
        self.assertEqual(val[0]["rule_id"], "PVE_ROOT_TOKEN_VISIBLE")
        self.assertNotIn("secret", json.dumps(val))
        self.assertEqual(scoped_storage_auth_checks({}), [])

if __name__ == "__main__":
    unittest.main()
