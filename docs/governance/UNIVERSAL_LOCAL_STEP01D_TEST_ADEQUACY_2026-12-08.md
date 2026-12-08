# STEP 01-D Increment 9 — independent regression integration

Status: ACCEPT_PREDEVELOP / test adequacy only; exact candidate CI pending until independently recorded on PR #158. The operator requested integration of the Increment 7 and 8 probes. Predecessor `5dbf807864528af1b1c81d80d65f93570870b233`, tree `5029944d6afb520d96f8ad18d885b5ce55dc882d`, had 16/16 workflows and 23/23 jobs PASS. Historical baseline remains `9124549934fcf6d002d6eba017b63d2fd8e71f8b`, tree `93f28cd1f6b704ffd2fd7690c518838f4a1b7570`.

## Scope and evidence

UC-03, UC-08, UC-13, UC-14, UC-17, UC-18, UC-19; Charter sections 2, 3, 5: fixed read-only commands, private evidence, accurate coverage, storage/SMART and guest report semantics. Existing test adequacy gaps are the only changes. No product code, command registry, limits, operational authority, workflow, or fixed-suite scripts modified. No real PVE, guest, storage or network access. The additional probes use synthetic input, isolated temporary evidence and fail-fast mocks; no real SafeRunner execution. Root/non-PVE assertions in the original standalone harness were not carried into module import: these are pure synthetic tests and must run in the existing full and Native test partitions. No production acceptance or signing.

Original review sources: [Increment 7](https://github.com/mozzibara/PVE-DeepAudit/pull/158#issuecomment-7511655045), [Increment 8](https://github.com/mozzibara/PVE-DeepAudit/pull/158#issuecomment-7512437031). Review archive SHA256, including individual member verification:

- Increment 7: `3139d19d3719b1b0abad1a5896cdef8b61f6ba13a157ad446b7edde0f3276d00`
- Increment 8: `90ef8dfec6c8c8b4c2ca9e8b2e6ad3b8edcc1fea62f9b3c8328d7bad67ca560d`

## Original test corrections (no deletion of test methods)

| Gap | Original test file | Replacement / strengthening |
|---|---|---|
| I7-F01 | tests/test_p0_seven_assurance.py | Positive reference control, config-only denial, storage-only denial, both failures preserved. |
| I7-F02 | tests/test_p0_seven_assurance.py | Remove stale result assertion after firmware mutation; recompute for match and repeated mismatch, verify uncertainty. |
| I7-F03 | tests/test_p0_seven_assurance.py | Both wrong-label tests now fail fast if executable lookup or capture is attempted and assert no calls. |
| I7-F04 | tests/test_p0_seven_assurance.py | Preserve existing key separation; new independent HMAC reference below. |
| I7-F05 | tests/test_direct_evidence_boundary_red_v0530.py | Add explicit 150001-character rejection and empty manifest; keep malformed and opaque input tests. |
| I8-F01 | tests/test_autonomous_runtime_v0537.py | Replace vacuous self-membership with exact documented eight families. |
| I8-F02 | tests/test_command_projection_registry_v0529.py | Require positive opt-in authorization before unconditional projection checks. |
| I8-F03 | tests/test_upstream_v052_convergence_matrix.py | Require exact set membership, not substring membership. |
| I8-F04 | existing consistency tests retained | Independent standard-library HMAC and canonical digest references below. |
| I8-F05 | existing registry/limit consistency tests retained | Independent literal fixed commands and legacy disk boundary below. |

## Official new suite

`tests/test_step01d_independent_oracles.py` contains all 18 original supplemental methods (8 Fixture + 10 Oracle), with equivalent test predicates, repository-relative historical document path and fail-fast lookup/capture mocks. Existing full, Native Worker-free, and fixed-suite discovery include this module. It has no Worker dependency. Existing consistency tests are retained; the new tests do not prove all crypto implementations or operational security.

| Group | Test methods (prefix `test_`) |
|---|---|
| I7 | storage_missing_config_and_denial_are_independent; volume_hmac_independent_reference; wrong_label_does_not_even_lookup_or_capture; direct_text_limit_and_cap_are_distinct; model_firmware_report_is_recomputed_after_each_change; completion_truth_table_independent; fixed_lxc_requires_typed_exact_operation_and_target; smart_conflict_count_is_per_attribute_and_not_prediction |
| I8 | documented_action_registry_not_self_membership; fixed_legacy_disk_limit_at_edges; optional_storage_positive_gate_cannot_skip; pool_hmac_independent_reference; principal_hmac_independent_reference; credential_id_independent_domain_oracle; parent_and_detail_hmac_independent_reference; digest_literal_canonical_reference; fixed_command_literals_not_registry_echo; historical_classification_is_exact_enum |

Targeted nonroot Python 3.13: 75/75 tests PASS across six test files (18 new + 57 existing). Isolated negative controls detected empty action registry, forced positive gate denial, multi-character category, stale firmware uncertainty, incorrect pool HMAC (5/5). These are deliberately injected bad fixture results, not product defects. Static persistence 95 modules, 166/166 classified, zero unclassified/stale; Native ops imports zero. Exact-head full CI must be rechecked; expected full suite 2270, Native 2184. Local environment skips and hosted CI remain distinct.

## Open acceptance

Prior 5030 baseline occurrences remain the historical review population; 2078 grouped context reviewed, 2952 pending, full Fixture certification not complete. Replaced predicates are explicitly tracked above; new assertions are additional, not a denominator change or proof that all prior assertions pass independent semantic review. D-03/D-04/D-05/D-06 PARTIAL; D-09 BLOCKED; D-10 requires exact candidate CI. STEP 01-D/02 PARTIAL, STEP 03 BLOCKED, PR #158 DRAFT, merge HOLD. Production HOLD, automatic deployment DISABLED; installed v0.5.51 unchanged by this work. No new actual PVE audit, installation, update, operational signature or deployment.
