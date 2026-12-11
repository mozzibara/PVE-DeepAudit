# Universal Local R33 — approved feature-pair scope control

Date: 2026-12-09 KST. Operator approval: adopt the I34 R33 feature adjudication in the official development register and fix the scope criteria to prevent repeated development of intentionally excluded features. This is a normative interpretation under UC-2026-12-08, not an amendment of the Charter, a new access grant, a release approval, or a finding of implementation/semantic closure.

## 1. Authoritative sources and precedence

- [Charter UC-2026-12-08](UNIVERSAL_LOCAL_CHARTER_2026-12-08.md) controls mission, authority, development order, AC-01–20 and actual acceptance.
- [I34 canonical feature-pair register (JSONL)](r33/i34/R33-pair-review.jsonl) contains 123 distinct IDs for 100 repositories and 27 feature candidates; [byte-identical CSV](r33/i34/R33-pair-review.csv) and [priority 36 CSV](r33/i34/R33-priority-36-review.csv) are projections of the same reviewed records, not additional findings.
- [Historical repository scope register](UNIVERSAL_LOCAL_R33_SCOPE_REGISTER_2026-12-09.csv) is preserved unchanged as repository-level source-review history. For the specific feature pair, the approved I34 disposition controls scope interpretation; do not infer that all functions of a repository are excluded/required from its name or rank. Earlier observations and tests remain valid only within their recorded limits.
- [I34 original review](r33/i34/README.md), [summary](r33/i34/summary.json), [G01 reproduction script](r33/i34/upid-pid-pstart-probe.py.txt) and [observed log](r33/i34/upid-pid-pstart-probe.log.txt) are immutable evidence snapshots. Their historical statements that no GitHub write occurred refer to the I34 review, not this adoption.
- The full independent evidence ZIP PVE-DeepAudit-R33-common-contract-review-I34.zip was verified before adoption: SHA256 5c0ab4dc10fd54c5917038d2e388a72ed45ea00a1fe7b4e6dc0fb6dd0de3725f, 121783 bytes, 13 files, 12 manifest entries verified. Seven original files are stored here with byte-identical Git Blob identities; the remaining supporting files stay in the original evidence ZIP. The reviewed source is I32 3044d9e4e692a667671d15d348a48e0293c1e60e, tree f594ecef1c6433643cf151fbe9310088f5dd40d8. I33 evidence SHA256 0b299818a5ab49244c7b92461293e43e77098f377f463f4d211f9ede1af25165. No new source or live acceptance implied.

## 2. Approved dispositions — exhaustive, mutually exclusive at pair level

| Exact register disposition | Count | Development rule |
|---|---:|---|
| EXCLUDED_ACTIVE_POLICY | 22 | Do not implement or repeatedly propose the excluded active capability under current UC. Generic safety principles remain references only. |
| ALTERNATE_BACKEND_EXCLUDED_COMMON_PRINCIPLE_REFERENCE | 4 | Do not add Firecracker/Kata/runc/libvirt execution backends; generic error/cleanup/state lessons may support existing required contracts. |
| LEGACY_DATA_ONLY_ACTIVE_EXCLUDED | 10 | Preserve existing verified data/Legacy contracts; do not introduce active scanning, policy engines or new operational authority. |
| REFERENCE_NOT_PRODUCT_REQUIREMENT | 1 | Design reference only; no product implementation obligation. |
| DEFERRED_EXTERNAL_NOT_WAIVED | 13 | Preserve unresolved external scope/evidence; no new external execution now. |
| DEFERRED_REMOTE_NOT_WAIVED | 5 | Preserve unresolved remote scope/evidence; no new remote execution now. |
| LATER_DOMAIN_REQUIRED_WHEN_APPLICABLE | 55 | Required in its approved later domain if applicable; do not pull forward as STEP02 feature expansion or silently waive. |
| COMMON_REQUIRED_PLUS_LATER_DOMAIN | 8 | Review common prerequisite now; retain later-domain implementation and evidence obligations. |
| CONDITIONAL_LATER_IF_APPLICABLE | 2 | Retain explicit applicability check and later evidence; no assumption of absence. |
| COMMON_PRINCIPLE_REFERENCE_DOMAIN_MAPPING_OPEN | 3 | Mapping evidence incomplete; investigate relevant selected upstream source, not speculative product feature. |
| Total | 123 | No blanket upstream parity or functional closure. |

The 26 active/backend exclusions, 10 Legacy-data-only pairs and one reference-only pair are 37 non-obligations for direct new implementation, not 37 retired Legacy contracts. The 18 deferred pairs are not permanent exclusions. The 55+8+2 later/conditional relations retain their existing approved obligations. Scope exclusion applies to the identified feature/operation, not an entire upstream repository. The register's domain_limit_and_excluded_operation field controls the exact boundary together with the Charter.

## 3. Mandatory anti-redevelopment gate

For every new proposal, issue, planned test, adapter, or upstream comparison, identify the exact R33 pair ID(s), UC/AC clause, Residual ID(s), active STEP, observable report/data requirement, existing Local implementation and known evidence. If no matching pair exists, first establish a concrete Charter-required gap; do not add an upstream feature merely because it exists. Check the canonical register before code changes.

- Excluded active/backend/Legacy-active capabilities: REJECT_OUT_OF_SCOPE or BLOCKED_BY_POLICY. Do not reopen, implement, or repeat source comparison solely to justify parity. Preserve historical tests/evidence. Reopen an excluded capability only on explicit operator scope/authority amendment consistent with UC, with recorded old/new disposition, reason and new acceptance boundary. Source write approval is not live permission.
- Reference-only: retain useful common principles; do not create a feature backlog. A concrete observed defect in an already-required Local boundary may be ACCEPT_OBSERVED_GAP without adopting the excluded mechanism; link the affected common contract and keep exclusion unchanged.
- Deferred: DEFER_UNPROVEN or BLOCKED_BY_POLICY as appropriate; preserve deferred reason, owner/STEP and prerequisite. No runtime access, credentials, remote API or active operation without separate authorization.
- Later/conditional: respect STEP sequence and applicability; current development may only repair a proved common prerequisite. Record later obligation rather than claiming completion or exclusion.
- Common: ACCEPT_PREDEVELOP only for an explicitly required, unfulfilled contract, or ACCEPT_OBSERVED_GAP for a reproducible defect. Search existing code/test evidence first, require minimal patch, RED/GREEN, independent oracle/mutation when useful, exact-head CI, and distinguish live evidence. Stop if already supported by verified evidence and no new gap exists.
- Mapping-open: obtain actual relevant function/schema/test evidence or record the mismatch; do not equate missing source correspondence with a product defect or claim feature parity.

Record the proposed classification, evidence pin, acceptance boundary and decision in the official development/Residual/Acceptance registers. Retain the I34 pair ID, append evidence with exact source pin and date; do not replace history, double count shared root causes or create new IDs for the same relation. Any new pair or scope reversal must be explicitly traced to the Charter and operator-approved scope where it changes authority or exclusions. A new upstream commit, stars, version, feature count, source re-read or passing generic test alone is not grounds for repeated development. If no new concrete gap exists, stop the branch with the existing bounded verdict. Do not use this gate to waive required R32 semantic or R33 functional review, to skip actual acceptance, or to weaken tests.

## 4. Remaining evidence and actionable gap

Priority union 36 relations / 28 repositories (15 directly STEP02-tagged); 33 exact pinned selected files retrieved; 18 additional prior common analogues retained; 69 scope-screened only. Review of selected contexts is not full-body/transitive proof. 22/22 existing targeted regressions passed; zero new functional closure credit. R33 OPEN.

I34 G01 is a single confirmed Local defect linked to R33-047-F08, R33-066-F01, R33-066-F08 and R33-067-F01; R14/R24/R32/R33. _local_task_keys accepts mismatching or incorrectly typed separately reported pid/pstart despite valid UPID syntax. Five negative cases accepted, two end-to-end negative cases counted as validated records; Raw unchanged. Fix only in a subsequent authorized source development increment: when present, exact integer (not bool) and match decoded UPID fields; preserve absence compatibility, Raw and no snapshot/identity-authenticity claim. Reproducer is historical evidence, not a regression that should continue to accept contradictions. G01 remains OPEN / UNCORRECTED, not four defects. R25 remains OPEN, R32 OPEN, R28 PARTIAL; three counter mappings remain unproved, not three confirmed product defects. No other residual disposition promoted.

STEP01-D and STEP02 PARTIAL; STEP03 BLOCKED. Offline implementation/acceptance, STEP01-D/02 completion, live acceptance, production release authorized all FALSE. PR158 DRAFT, main unchanged, installed v0.5.51 unchanged, production HOLD and automatic deployment DISABLED. No new commands, dependencies, signing, credentials, live PVE/PBS operations or deployment authority.

## 5. 2026-12-09 — I35 source-development evidence overlay

The I34 G01 uncorrected statement above is historical at scope adoption. Current G01 and newly observed G02 have targeted offline corrections; see [UNIVERSAL_LOCAL_INCREMENT35_REVIEW_2026-12-09.md](UNIVERSAL_LOCAL_INCREMENT35_REVIEW_2026-12-09.md) and [seven pair evidence overlay](r33/i35-feature-evidence-overlay.jsonl). Exact hosted I35 acceptance pending; no scope classification changes, no new closure credit, R33 OPEN. All 123 canonical I34 records and the anti-redevelopment gate remain unchanged.


## 2026-12-10 — operator-approved UC-R1

[UC-R1-2026-12-10](UNIVERSAL_LOCAL_GOVERNANCE_AMENDMENT_2026-12-10.md) governs risk-based verification responsibility and finite STEP01-D/02 exit, without changing UC/AC safety requirements, prior evidence or current completion flags. See [gate crosswalk](UNIVERSAL_LOCAL_COMMON_EXIT_GATE_2026-12-10.csv) and [residual responsibility overlay](UNIVERSAL_LOCAL_RESIDUAL_RESPONSIBILITY_2026-12-10.csv). Historical status rows are not promoted by adoption.
