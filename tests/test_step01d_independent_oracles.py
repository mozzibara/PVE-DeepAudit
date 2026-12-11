"""STEP 01-D independent synthetic regression oracles (Increment 7/8).

All inputs are synthetic. No real PVE, guest, storage, network, signing or
external command execution; rejected SafeRunner commands use fail-fast mocks.
The legacy fixed limits are not new Universal Local policy requirements.
"""
import copy
import hashlib
import hmac
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from pve_deepaudit import autonomous_runtime as a, policy_generation as pg, admin_readonly_runtime as r
from pve_deepaudit.command import SafeRunner, allowed, _safe_auth_response
from pve_deepaudit.evidence import EvidenceStore
from pve_deepaudit.volume_assurance import project_volume_inventory, assess_volume_references
from pve_deepaudit.direct_evidence import record_direct
from pve_deepaudit.history import diff_reports
from pve_deepaudit.admin_readonly_projection import plan_admin_routes
from pve_deepaudit.admin_readonly_runtime import fixed_lxc_argv, Operation, admin_collection_completion
from pve_deepaudit.smart_model_assurance import smart_model_assurance
from pve_deepaudit.evidence_routes import projection_route
from pve_deepaudit.pool_membership_assurance import pool_hash, project_pool_members
from pve_deepaudit.storage_detail_preview import project_volume_detail, volume_evidence_name, preview_evidence_name


def rec(id, value, status='ok'):
    return {'id': id, 'status': status, 'truncated': False, '_stdout': json.dumps(value)}


class IndependentFixtureProbes(unittest.TestCase):

    def test_storage_missing_config_and_denial_are_independent(self):
        key = b'Q' * 32
        vol = 'local:100/rootfs'
        payload = json.loads(project_volume_inventory(json.dumps([{'volid': vol, 'content': 'rootdir'}]), 'local', key, 'rootdir'))
        valid = {'node-storage': rec('1', [{'storage': 'local', 'content': 'rootdir', 'active': 1}]), 'volume-content-rootdir-local': rec('2', payload)}
        guest = {'type': 'lxc', 'vmid': '100', 'config_status': 'ok', 'config': {'rootfs': vol}}
        positive, _ = assess_volume_references(valid, [guest], secret=key)
        self.assertEqual((positive['status'], positive['volumes_visible'], positive['guest_disk_references'], positive['unreferenced_candidate_total']), ('observed-local-only', 1, 1, 0))
        denied = copy.deepcopy(valid)
        denied['volume-content-rootdir-local']['status'] = 'error'
        for label, records, g in [('missing-config', valid, {**guest, 'config': None}), ('denied-storage', denied, guest)]:
            with self.subTest(label=label):
                out, _ = assess_volume_references(records, [g], secret=key)
                self.assertEqual(out['status'], 'partial')
                self.assertEqual(out['reference_coverage'], 'partial')
                self.assertFalse(out['deletion_safe'])
                self.assertFalse(out['cross_node_visibility_proven'])

    def test_volume_hmac_independent_reference(self):
        raw = 'local:100/vm-100-disk-0.raw'
        for key in (b'A' * 32, b'B' * 32):
            output = json.loads(project_volume_inventory(json.dumps([{'volid': raw}]), 'local', key, 'images'))
            self.assertEqual(output['items'][0]['volume_hash'], hmac.digest(key, raw.encode(), 'sha256').hex())
            self.assertNotIn(raw, json.dumps(output))

    def test_wrong_label_does_not_even_lookup_or_capture(self):
        for content, name in [('images', 'unprojected-content'), ('backup', 'not-projected')]:
            with self.subTest(content=content), tempfile.TemporaryDirectory() as tmp:
                store = EvidenceStore(Path(tmp))
                runner = SafeRunner(store)
                with patch('pve_deepaudit.command.shutil.which', side_effect=AssertionError('lookup must not run')) as lookup, patch('pve_deepaudit.command.bounded_capture', side_effect=AssertionError('capture must not run')) as capture:
                    with self.assertRaises(ValueError):
                        runner.run('host', name, ('pvesh', 'get', '/nodes/pve/storage/local/content', '--content', content, '--output-format', 'json'))
                    lookup.assert_not_called()
                    capture.assert_not_called()
                    self.assertEqual(store.manifest(), [])

    def test_direct_text_limit_and_cap_are_distinct(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = EvidenceStore(Path(tmp))
            argv = ['pbs-get']
            with self.assertRaises(ValueError):
                record_direct(store, 'pbs-readonly', 'fixture', argv, 'ok', 'x' * 150001, '', 0, 0, 2000)
            self.assertEqual(store.manifest(), [])
            r = record_direct(store, 'pbs-readonly', 'fixture', argv, 'ok', json.dumps({'rows': list(range(300))}), '', 0, 0, 200)
            saved = json.loads((store.path / r['path']).read_text())
            p = json.loads(saved['stdout'])
            self.assertFalse(p['interpreted'])
            self.assertTrue(p['projected_payload_exceeded_cap'])
            self.assertFalse(saved['truncated'])

    def test_model_firmware_report_is_recomputed_after_each_change(self):

        def disk(fw, raw):
            return {'identity': 'wwn-sha256:a', 'identity_secondary': 'model-serial-sha256:same', 'model': 'WD', 'firmware': fw, 'ata_attributes': {'197': raw}}
        before = {'findings': [], 'coverage': {}, 'metrics': {'disks': [disk('FW1', 1)]}}
        for fw, expected in [('FW2', None), ('FW1', 8), ('FW2', None)]:
            with self.subTest(fw=fw):
                after = {'findings': [], 'coverage': {}, 'metrics': {'disks': [disk(fw, 9)]}}
                out = diff_reports(before, after)
                self.assertEqual([x['increase'] for x in out['disk_metric_increases']], [] if expected is None else [expected])
                self.assertEqual(len(out['disk_ata_trend_uncertainties']), 1 if expected is None else 0)

    def test_completion_truth_table_independent(self):
        for stable in (False, True):
            for uncertain in (False, True):
                for stopped in (False, True):
                    for outcomes in (['bounded-complete'], ['incomplete'], ['bounded-complete', 'incomplete']):
                        with self.subTest(stable=stable, uncertain=uncertain, stopped=stopped, outcomes=outcomes):
                            expected = 'STOPPED' if not stable or uncertain or stopped else 'PARTIAL' if 'incomplete' in outcomes else 'COMPLETED_BOUNDED_ROUTES'
                            self.assertEqual(admin_collection_completion(outcomes, inventory_stable=stable, execution_uncertain=uncertain, collection_stopped=stopped), expected)

    def test_fixed_lxc_requires_typed_exact_operation_and_target(self):
        target = plan_admin_routes([{'type': 'lxc', 'vmid': '123', 'status': 'running'}])[0]
        self.assertEqual(fixed_lxc_argv(target, Operation.KERNEL), ('/usr/sbin/pct', 'exec', '123', '--', '/usr/bin/uname', '-srm'))
        for changes in ({'vmid': '0123'}, {'vmid': 123}, {'route': 'other'}, {'state': 'stopped'}, {'reason': 'other'}, {'type': 'qemu'}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                fixed_lxc_argv({**target, **changes}, Operation.KERNEL)
        with self.assertRaises(ValueError):
            fixed_lxc_argv(target, 'sh')

    def test_smart_conflict_count_is_per_attribute_and_not_prediction(self):
        disks = [{'identity_confidence': 'serial', 'smart_status': 'passed', 'ata_attribute_details': {'5': {'device_threshold_crossed': True}, '197': {'device_threshold_crossed': True}}}, {'identity_confidence': 'collision', 'smart_status': 'failed', 'ata_attribute_details': {'5': {'device_threshold_crossed': True}}}]
        out, findings = smart_model_assurance(disks)
        self.assertEqual(out['device_reported_threshold_crossings'], 3)
        self.assertEqual(out['smart_passed_threshold_conflicts'], 2)
        self.assertEqual(out['collision_devices'], 1)
        self.assertFalse(out['predictive_failure_scoring_enabled'])
        self.assertFalse(out['vendor_raw_value_interpretation_proven'])


class IndependentOracles(unittest.TestCase):

    def test_documented_action_registry_not_self_membership(self):
        expected = ('inventory', 'guests', 'smart-raid', 'docker', 'storage', 'backup', 'network', 'pbs')
        self.assertEqual(a.ACTIONS, expected)
        self.assertEqual(len(set(a.ACTIONS)), 8)
        self.assertEqual(a.MAX_ACTIONS, 8)
        for value in expected:
            with self.subTest(value=value):
                self.assertEqual(a.validate_decision(json.dumps({'next_action': value}), {value}), value)
        for value in ('other', 'inventory;echo', 'shell'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                a.validate_decision(json.dumps({'next_action': value}), {value})

    def test_fixed_legacy_disk_limit_at_edges(self):
        for n in (0, 15, 16, 17, 19):
            with self.subTest(n=n):
                rows = [{'name': 'sd' + chr(97 + i), 'type': 'disk'} for i in range(n)] + [{'name': '/dev/invalid', 'type': 'disk'}]
                out = a.dynamic_targets('disks', rows)
                self.assertEqual(out['limit'], 16)
                self.assertEqual(out['eligible'], n)
                self.assertEqual(out['truncated'], n > 16)
                self.assertEqual(out['targets'], ['sd' + chr(97 + i) for i in range(min(n, 16))])

    def test_optional_storage_positive_gate_cannot_skip(self):
        k = b'K' * 32
        v = 'local:backup/vzdump-qemu-101.vma.zst'
        q = 'local:qemu:101'
        va = ('pvesh', 'get', '/nodes/pve/storage/local/content/backup/vzdump-qemu-101.vma.zst', '--output-format', 'json')
        qa = ('pvesh', 'get', '/nodes/pve/storage/local/prunebackups', '--type', 'qemu', '--vmid', '101', '--output-format', 'json')
        for vd in (False, True):
            for pr in (False, True):
                with self.subTest(vd=vd, pr=pr):
                    self.assertIs(allowed(va, volume_detail_enabled=vd, prune_preview_enabled=pr), vd)
                    self.assertIs(allowed(qa, volume_detail_enabled=vd, prune_preview_enabled=pr), pr)
        vn = 'volume-detail-' + hmac.digest(k, v.encode(), 'sha256').hex()[:24]
        pn = 'storage-prune-preview-' + hmac.digest(k, ('storage-prune-preview-target\x00' + q).encode(), 'sha256').hex()[:24]
        self.assertEqual(volume_evidence_name(k, v), vn)
        self.assertEqual(preview_evidence_name(k, q), pn)
        self.assertEqual(projection_route(va, vn), 'volume-detail')
        self.assertEqual(projection_route(qa, pn), 'prune-preview')
        for cmd in (va, qa):
            bad = (cmd[0], 'delete', *cmd[2:])
            self.assertFalse(allowed(bad, volume_detail_enabled=True, prune_preview_enabled=True))

    def test_pool_hmac_independent_reference(self):
        pool = 'storage-vm-pool'
        raw = json.dumps([{'poolid': pool, 'members': [{'type': 'qemu', 'vmid': 101}, {'type': 'lxc', 'vmid': 102}, {'type': 'storage', 'storage': 'private'}]}])
        for key in (b'A' * 32, b'B' * 32):
            expected = hmac.digest(key, ('pool:' + pool).encode(), 'sha256').hex()[:24]
            self.assertEqual(pool_hash(key, pool), expected)
            doc = json.loads(project_pool_members(raw, pool, key))
            self.assertEqual(doc['pool_hash'], expected)
            self.assertEqual(doc['members'], ['lxc/102', 'qemu/101'])
            self.assertFalse(doc['full_cluster_pool_visibility_proven'])
            self.assertNotIn(pool, json.dumps(doc))

    def test_principal_hmac_independent_reference(self):
        userid = 'fixture@pam'
        raw = json.dumps([{'userid': userid, 'enable': 1, 'expire': 0}])
        tfa = json.dumps([{'userid': userid, 'entries': [{'type': 'totp', 'enable': 1, 'secret': 'TEST_ONLY_SECRET'}]}])
        for key in (b'A' * 32, b'B' * 32):
            exp = hmac.digest(key, userid.encode(), 'sha256').hex()
            for name, data in (('pve-users', raw), ('pve-tfa-metadata', tfa)):
                result = _safe_auth_response(name, data, principal_key=key)
                parsed = json.loads(result)
                if name == 'pve-users':
                    self.assertEqual(parsed[0]['principal_sha256'], exp)
                else:
                    self.assertEqual(set(parsed['principals']), {exp})
                    self.assertEqual(parsed['principals'][exp]['enabled_factors'], 1)
                self.assertNotIn(userid, result)
                self.assertNotIn('TEST_ONLY_SECRET', result)

    def test_credential_id_independent_domain_oracle(self):
        index = b'I' * 32
        self.assertEqual(pg.index_tag(index), hmac.digest(index, b'pve-deepaudit-universal-index-v1', 'sha256').hex())
        for key in (b'K' * 32, b'L' * 32):
            self.assertEqual(pg.credential_id(index, key), hmac.digest(index, b'pve-deepaudit-universal-credential-v1\x00' + key, 'sha256').hex())
        with self.assertRaises(ValueError):
            pg.credential_id(index, index)

    def test_parent_and_detail_hmac_independent_reference(self):
        vol = 'local:vm-101-disk-0'
        parent = 'local:base-100-disk-0'
        raw = json.dumps([{'volid': vol, 'parent': parent}])
        detail = json.dumps({'size': 1024, 'format': 'raw', 'notes': 'TEST_ONLY_PRIVATE'})
        for key in (b'A' * 32, b'B' * 32):
            inv = json.loads(project_volume_inventory(raw, 'local', key, 'images'))
            obj = json.loads(project_volume_detail(detail, key, vol))
            self.assertEqual(inv['items'][0]['parent_hash'], hmac.digest(key, parent.encode(), 'sha256').hex())
            self.assertEqual(obj['volume_hash'], hmac.digest(key, vol.encode(), 'sha256').hex())
            self.assertNotIn('TEST_ONLY_PRIVATE', json.dumps(obj))

    def test_digest_literal_canonical_reference(self):
        doc = {'z': 1, 'a': 'é', 'flag': True}
        raw = b'{"a":"\\u00e9","flag":true,"z":1}\n'
        self.assertEqual(pg.canonical(doc), raw)
        self.assertEqual(pg.digest(doc), hashlib.sha256(raw).hexdigest())
        self.assertNotEqual(pg.digest({**doc, 'z': 2}), hashlib.sha256(raw).hexdigest())

    def test_fixed_command_literals_not_registry_echo(self):
        target = plan_admin_routes([{'type': 'lxc', 'vmid': '123', 'status': 'running'}])[0]
        table = {r.Operation.KERNEL: ('/usr/bin/uname', '-srm'), r.Operation.OS: ('/bin/cat', '/etc/os-release'), r.Operation.SERVICE_UNITS: ('/usr/bin/systemctl', 'list-units', '--type=service', '--all', '--no-legend', '--no-pager', '--plain')}
        for op, args in table.items():
            self.assertEqual(r.fixed_lxc_argv(target, op), ('/usr/sbin/pct', 'exec', '123', '--', *args))

    def test_historical_classification_is_exact_enum(self):
        rows = json.loads((Path(__file__).resolve().parents[1] / 'docs/UPSTREAM-53-IMPLEMENTATION-LOOP-V052.json').read_text())['items']
        self.assertEqual(len(rows), 53)
        self.assertTrue(all((type(row['current_classification']) is str and row['current_classification'] in {'P', 'D', 'U', 'E'} for row in rows)))
        for bad in ('', 'PD', 'DU', None, 1):
            self.assertFalse(type(bad) is str and bad in {'P', 'D', 'U', 'E'})


if __name__ == "__main__":
    unittest.main()
