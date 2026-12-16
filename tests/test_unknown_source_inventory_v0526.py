"""Source-file classification and UNKNOWN anti-promotion test inventory.

Prevents a newly added analyzer from silently escaping all negative-input
tests. Infrastructure is classified explicitly, not claimed to have 45
independent functional test cases.
"""
from __future__ import annotations

from pathlib import Path
from types import CodeType
import unittest

from test_unknown_analyzer_matrix_v0526 import ANALYZER_CASES
from test_unknown_projection_matrix_v0526 import (
    INVALID_PROJECTOR_CASES, ImportBoundaryMatrix,
)

DIRECT = frozenset("""
auth_assurance backup backup_expectations backup_history_quality
backup_log_assurance backup_proof_chain bridge_vlan_runtime capacity
docker_inventory health lxc_mount_assurance management_security
mdraid_history mdraid_state metrics network_runtime_assurance
network_topology official_backup_inclusion p1_api_assurance
pbs_inventory_assurance pbs_job_assurance pbs_readonly
pool_membership_assurance pressure pve_resilience pve_status
qga_assurance root_token_assurance runtime_api_assurance
schedule_execution_assurance sdn_assurance security_extensions
smart_attribute_assurance smart_model_assurance smart_state
storage_detail_preview storage_plugin_assurance storage_risk_assurance
system_counters task_response topology usb_assurance
volume_assurance zfs_disk_aliases
""".split())

UNTRUSTED_IMPORTS = frozenset("""
adapters compliance_profiles config_archive external_security_adapters
osquery_adapter recovery_assurance realhost
""".split())

CROSS_LAYER = frozenset("""
history privacy_projection direct_evidence checks cli coverage_assurance reports
guest_evidence_import technical_reports predeploy_integration
""".split())

INFRASTRUCTURE = frozenset("""
__init__ __main__ ai attest collect command evidence evidence_routes portable_persistence diagnostic_labels feature_gaps
feature_priority heartbeat management_remote_tls safeio semantic_registry report_contract_v0534 ai_audit_tools autonomous_probes autonomous_runtime ssh_gateway privileged_broker release_management docker_proxy_guard tls_probe verify native_protocol policy_generation
""".split())


OFFLINE_GUEST_ANALYZERS = frozenset({"guest_package_assurance"})
GUEST_LOCAL_COLLECTORS = frozenset({"guest_readonly_collector"})
PROJECTED_WORKER_ADVISORS = frozenset({"analysis_projected"})
# Pure in-memory admin observation projections; negative cases in test_admin_readonly_projection.
ADMIN_READONLY_PROJECTORS = frozenset({"admin_readonly_projection"})
# No production transport: explicit bounded synthetic adapters only.
ADMIN_READONLY_REHEARSALS = frozenset({"admin_readonly_runtime"})
# Separate private local raw writer/supervisor; no normalized health claims.
# Its negative and interruption cases are test_local_audit.py.
LOCAL_RAW_INFRASTRUCTURE = frozenset({"local_audit"})
# MVP02 separate projection and bounded execution paths, not direct analyzers.
# Negative cases: test_mvp02_projection, test_mvp02_integration,
# test_mvp02_scheduler, test_mvp02_execution and test_mvp02_v2_boundary.
MVP02_OFFLINE_PROJECTIONS = frozenset({"mvp02_projection", "mvp02_local_audit"})
MVP02_BOUNDED_EXECUTION = frozenset({"mvp02_scheduler", "mvp02_execution", "mvp02_collector"})
# Signed admission/receipt infrastructure, not an analyzer or fixture source.
MVP02_NATIVE_ADMISSION = frozenset({"mvp02_admission"})
# Separate from production collectors: data-only, explicitly unverified imports.

class UnknownScopeInventory(unittest.TestCase):
    def test_every_pve_python_source_has_explicit_audit_classification(self):
        src = Path(__file__).resolve().parents[1] / "src" / "pve_deepaudit"
        actual = {p.stem for p in src.glob("*.py")}
        groups = (DIRECT, UNTRUSTED_IMPORTS, CROSS_LAYER, INFRASTRUCTURE, OFFLINE_GUEST_ANALYZERS, GUEST_LOCAL_COLLECTORS, PROJECTED_WORKER_ADVISORS, ADMIN_READONLY_PROJECTORS, ADMIN_READONLY_REHEARSALS, LOCAL_RAW_INFRASTRUCTURE, MVP02_OFFLINE_PROJECTIONS, MVP02_BOUNDED_EXECUTION, MVP02_NATIVE_ADMISSION)
        self.assertEqual(len(actual), 101)
        self.assertEqual(actual, set().union(*groups))
        for i, group in enumerate(groups):
            for other in groups[i + 1:]:
                self.assertFalse(group & other)

    def test_every_direct_analyzer_has_a_real_negative_function_case(self):
        actual = {
            symbol for _, test in ANALYZER_CASES
            for symbol in test.__code__.co_names if symbol in DIRECT
        }
        self.assertEqual(DIRECT, actual)
        self.assertGreaterEqual(len(ANALYZER_CASES), 45)

    def test_projection_boundary_is_in_functional_test_registry(self):
        actual = {
            symbol for _, test in INVALID_PROJECTOR_CASES
            for symbol in test.__code__.co_names
        }
        self.assertIn("privacy_projection", actual)
        self.assertIn("runtime_api_assurance", actual)
        self.assertIn("pbs_inventory_assurance", actual)
        self.assertIn("volume_assurance", actual)
        self.assertGreaterEqual(len(INVALID_PROJECTOR_CASES), 25)

    def test_import_boundary_matrix_includes_every_external_family(self):
        # Lambda bodies are nested code constants, not direct co_names.
        def names(code: CodeType) -> set[str]:
            found = set(code.co_names)
            for entry in code.co_consts:
                if isinstance(entry, CodeType):
                    found.update(names(entry))
            return found
        symbols = names(
            ImportBoundaryMatrix.test_invalid_external_spec_rejected_without_file_access_or_success
            .__code__
        )
        self.assertTrue(UNTRUSTED_IMPORTS - {"realhost"} <= symbols)
        self.assertIn("realhost", symbols)


if __name__ == "__main__":
    unittest.main()
