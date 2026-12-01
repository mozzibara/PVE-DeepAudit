# P0 사전 개발 소스 수락 — 2026-12-01 (KST)

범위: [헌장](../PROJECT_CHARTER.md) §2~§7 및 [로드맵](../ROADMAP_PREDEPLOY_P0.md). **ACCEPT_PREDEVELOP**. 실제 장비 실행, 권한 설치, 독립 서명 또는 최종 설치 승인은 포함하지 않는다. 기능 추가 수가 아니라 확인된 계약의 정확성·개인정보·UNKNOWN 보전으로 수락한다.

## 최신 검증 소스

- Source candidate: `6750ca9b87126806285eb55fd6e5af271a95c261` (PR #101 squash; 설치 승인 아님).
- Public은 운영자가 개발 기간에만 적용한 상태. 기존 CI 장애 원인은 단정하지 않음. Actions full SHA pin + all-external approval은 운영자 화면으로 확인; 관리자 API 및 독립 보호 상태와 분리한다.
- [Postmerge CI #46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088): Python 3.11/3.13 각 1,852 unittest PASS, 각 21/21 workflow steps, 24 signed-worker/16 guest-security tests도 별도 단계 PASS, 88 modules/95 persistent-write sites/0 unclassified/0 stale. 실제 호스트 테스트 0.

| Gate | 소스/합성 검증 근거 | 수락 상태 | 운영/실측 |
|---|---|---|---|
| P0-G #79 | #85 독립 검증기·CODEOWNERS·부정 테스트 | SOURCE_READY / SYNTHETIC_VERIFIED | BLOCKED_OPERATOR_SETUP: 별도 identity/App/Ruleset/실제 부정 PR |
| P0-1 #80 | #87, postmerge #44027123043 | SOURCE_READY / SYNTHETIC_VERIFIED | 실제 identity/key/nonce/transport NOT_ASSESSED |
| P0-2 #81 | #88, postmerge #44028952991 | SOURCE_READY / SYNTHETIC_VERIFIED | 실제 게스트/권한/OS/Python/Docker NOT_ASSESSED |
| P0-3 #82 | #90/#92, postmerge #44034250672 | SOURCE_READY / SYNTHETIC_VERIFIED (bounded version/advisory claims) | 공식 issuer, 실제 backport/runtime UNKNOWN |
| P0-4 #83 | #94, postmerge #44038336349 | SOURCE_READY / SYNTHETIC_VERIFIED | 실제 private 보고서 검수 NOT_ASSESSED |
| P0-5 #84 | #96/#98, postmerge #44043854728/#44050320426 | SOURCE_READY / SYNTHETIC_VERIFIED (source contracts only) | root-owned transport, independent attestor/signer/worker OS sandbox/SSH and UID enforcement EVIDENCE_DEPENDENT/BLOCKED |
| P0-6 #84 | #96/#98/#100/#101, latest #46672469088 | SOURCE_READY / SYNTHETIC_VERIFIED (bounded representative E2E) | 실장비 NOT_ASSESSED |

## PR #100 RED/GREEN

- RED `0ba4fef689dbf1704251f9cf7a3e72f9711b6aa9` [#44051892738 attempt 2](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44051892738/attempts/2) 3.11 1,851 tests, 3 failures/14 errors; `ValueError not raised : disks` and missing rejection of invalid link shape observed. Subsequent subtests affected by previous failure; not 17 independent defects. 3.13 fail-fast canceled, not RED test result.
- Exact final HEAD `c34a49a6df12226d6fbe638a10e0fea157029a50`; [push #44055043985 attempt 2](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44055043985/attempts/2) and [PR #44055052269 attempt 2](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44055052269/attempts/2) GREEN. PR merge commit tree matched head; parent base `c200cfe80b844a503b753db84690675b499cc277`.
- Squash `bceb127275d8ad615d8c52211481a19892fe3a59`, [postmerge #46671751925](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46671751925) 1,851 PASS each. Same-run bounded evidence refs before guest import; orphan/type/cap rejection, no new commands or policy changes.

## PR #101 additional combined E2E

- HEAD `e458be8340d7db6177680dde7ebd75ba6fbb9818`, [PR #46672255998](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672255998) GREEN; squash `6750ca9b87126806285eb55fd6e5af271a95c261`, postmerge #46672469088 GREEN. Test-only change, first run passed, no new production defect or RED claimed.
- Existing storage/SMART/RAID/PVE backup scenario retained; production PBS GET projection (3 mocked requests, one denied/UNKNOWN), node-network/guest config projection and VLAN topology, four GET Docker response projection and guest inventory, signed qemu/lxc plus stopped/unknown guests all exercised in one run. Private MD/JSON, portable verification, safe export and secret markers tested. Earlier separate Collector.scan and Docker denied-container tests remain. No real host/socket execution.
- SMART passed != RAID healthy; PBS job last-run ok != restore/snapshot integrity; configured VLAN != packet forwarding/Internet reachability; absent coverage != healthy or zero inventory. No invented disk/service/guest/backup relationship. Real devices and unobserved topology remain UNKNOWN/NOT_ASSESSED.

## Remaining operator-only gates (do not bypass)

1. #79: rulesets GET [] / main protected=false at review; administrator-only independent developer identity, external pinned validator, independent App-issued required check, no bypass and real negative PR demonstration. Follow [OPERATOR_SETUP](../governance/OPERATOR_SETUP.md); do not create/sign/approve a substitute using the same AI identity.
2. #84: exact install candidate, independently signed artifact and trust policy, permissions and recovery path approval are not established. The existing worker/broker/SSH tests do not establish root-owned actual transport or operational trust; no autonomous L3 deploy. Separate approval before actual miniPC installation, no hardware access here.
3. Preserve Public development-only policy, do not upload real environment information. Before private restoration verify plan and protection functionality (private plan may differ); operator controls visibility. Prior public copies cannot be recalled. Previous public-readiness audit limitations remain.
4. Stop optional feature expansion unless a new reproducible, in-scope gap is observed; existing source/test contracts are accepted only within bounded scope.

`PREDEPLOY_P0_COMPLETE=FALSE`; `NOT_INSTALLED/BLOCKED`; no production authorization. #79 and #84 stay OPEN. Do not conflate source-ready with real-host verified or an independently enforced governance gate.
