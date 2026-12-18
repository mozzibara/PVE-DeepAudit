# PVE DeepAudit — MVP01/MVP02 최종 개발 보고서 및 V14 동결 기록
2026-12-18 KST | 제품 v0.5.55 | 개인용 Universal Local 범위

## 1. 승인 및 동결 경계
사용자는 "F05/V14 최종 동결 및 종료 승인합니다. 추가로 MVP01과 MVP02의 실제 개선 결과를 공식 최종 개발 보고서에 통합하세요. 그 후 범용 목적의 개발로 완성되었는지 코드를 최종 점검하세요. 현재 조사된 정보를 바탕으로 재구축을 진행할건데, 재구축 후에도 사용이 가능해야 합니다."라고 승인하였다. 기존 DEEPAUDIT-LEAN-DELIVERY-V1, MVP02-SCOPE-V2, MVP02-LEAN-FINAL-PATH-I33/V2 및 UC-R2 유지. 동결은 이미 완료된 1회 실제 운영 인수와 해당 제품 기준선에 한정하며, 반복 감사 및 재구축 적합성은 별도 후속 코드 점검 결과로 구분한다.
- MVP01 FROZEN: v0.5.53, product commit 1ff0695db48bdb11b8c830d431eeb8c5f72829af, tree 9c56eb0946706243a30144eed3904df77674a348, personal-local-v2.
- MVP02 FROZEN_BOUNDED: v0.5.55, product commit 9cda842fd0dfcc6d60aa2d960796c7686d25240c, tree 2ab3dc83eb6451fb7a2cd30c9ae0d4a8b82dc9dd, personal-local-v3. 설치 신원은 기존 운영자 반환 증거에 근거한다.
- V12 PASS_EQUIVALENT_EVIDENCE, V13 PASS_BOUNDED_OPERATOR_EVIDENCE, F04 COMPLETE_BOUNDED. V14 완료 효력은 별도 저장·재조회 종료 영수증에 따른다. BAK-16 Done. BAK-17은 저장 검증 후 종료한다.
- 별도 docs 브랜치에 이 보고서를 저장하고 Main 및 서명된 Kit의 정확한 제품 identity는 유지한다. 문서 commit은 설치 대상이 아니다. 새 태그/Release/제품 코드/테스트/워크플로우 변경 없음. Production HOLD, Auto Deploy DISABLED, full_inventory_verified=false. 운영 승인, 새 감사, 재구축 자체 또는 설치 권한을 이 동결이 부여하지 않는다.

## 2. 개발 및 검증 완료 범위
MVP01의 Native root 개인용 읽기 전용 조사, fixed probes, 서명/증거/비공개 보고/Replay 경계를 유지. MVP02 C01–16/T01–25 기존 제한적 오프라인 인수 재사용; v3 공정 순차 스케줄링, discovery, bounded pages, 24h absolute deadline(수집 23h), serial1, one-core25%, batch600s CPU60/90s, memory256/512MiB swap0 PID32, Raw4GiB/session6GiB, 안전 여유 max(2GiB,10%), pressure/containment/uncertainty 및 sealed private export. R01 QGA optional identity를 부분으로 분류, R02-A VLAN bounded compaction, R02-B PCI optional label projection 수정. R02-C–F 추가 개발은 기존 범위에서 필수로 입증되지 않음.
F01 exact candidate 16/16 workflows,25/25 jobs,7/7 artifacts; F02 Main 실제 10/11 workflows,14/16 jobs 성공, dedicated full-fixed 실패 및 두 번의 timeout 보존, 별도 사용자 승인에 따른 exact Main protected suites4/4와 Main artifacts4/4로 제한적 대체 인수. 원래 실패를 성공으로 변경하지 않음. 기존 CI를 재실행하지 않음.
F03/F04: 기존 signed active pair/trust 보존, one signed update/one consumed reservation, one actual final audit exit1 PARTIAL, one private export/download, 6645 members, recorded/local integrity5/5, mandatory Host9/9, eligible Guest core opportunities9/9, verified replay. Reviewer는 private raw/host에 직접 접근하지 않았으며 실제 운영자 반환 증거의 계약과 집계를 검증하였다.

## 3. 실제 개선 비교
| 지표 | TEST-01 v0.5.53 | TEST-02 v0.5.54 | FINAL v0.5.55 |
|---|---:|---:|---:|
| 유효 값 확보 등록 의미 필드 | 86 | 134 | 141 |
| 유효 Field-Scope 쌍 | 170 | 327 | 334 |
| 공통 스키마 유효 필드 (94개 후보) | 86 | 85 | 87 |
| 공통 스키마 Field-Scope 쌍 | 170 | 251 | 253 |
| v3 추가 표현 유효 필드 (85개 후보) | 미등록 | 49 | 54 |
| OBSERVED 값 인스턴스 | 6231 | 16278 | 16310 |
| PARTIAL 값 인스턴스 | 4093 | 110 | 196 |
| Guest package name 인스턴스 | 1232 | 2321 | 2321 |
| Guest 설치 service 행 | 598 | 1087 | 1087 |
| Guest runtime service 행 | 398 | 735 | 735 |
| Guest 설치 timer 행 | 36 | 70 | 70 |
| Guest runtime timer 행 | 36 | 65 | 65 |
등록 179개/19개 분야 비교, 동일 값/동일 대상 incarnation/전체 raw 필드 비교 아님. 공통 쌍 +48.82% vs TEST-01; TEST-02 대비 VLAN 3개 및 PCI 4개 의미 필드 확보, 172개 scope count 동일, 감소 0개. PCI 86개 부분 값 인스턴스. TEST-01 대비 34개 증가,53개 동일,7개 감소(디스크 model, Host executable summary 3개, QGA interface count, QEMU 선언 slot 2개); 손실 또는 표현 차이의 정확한 원인은 미확정. 38개 final 미확보 필드 보존.
| 분야 | TEST-01 | TEST-02 | FINAL |
|---|---:|---:|---:|
| Host Platform/Resource | 4/14 | 4/14 | 4/14 |
| Hardware | 0 | 5 | 9 |
| Host Storage | 6 | 24 | 24 |
| Host Network | 3 | 10 | 13 |
| Host Health | 0 | 0 | 0 |
| Host Backup/PVE | 3/0 | 3/2 | 3/2 |
| Packages/Systemd/Namespace | 8/24/7 | 8/24/7 | 8/24/7 |
| Executables | 6 | 3 | 3 |
| Guest Platform/Config/QGA | 4/2/5 | 5/2/5 | 5/2/5 |
| Docker/PBS/Native PBS/HAOS | 0/0/0/0 | 0/9/0/9 | 0/9/0/9 |
수집 단위 비교(v2 operation과 v3 disposition은 직접 비교하지 않음): TEST-02→FINAL planned394→394, attempted366→384, observed220→224, partial57→71, not attempted28→10, N/A87→87, uncertain1→1, unsupported1→1. 186개 Source 중 166 동일/20 상태 분포 변경. R01 QGA OSInfo uncertain→partial; 신규 process-names uncertainty에 대해 같은 target 후속10 차단/후속 release0; 원격 실제 종료 미증명. 24 batch, max CPU58.058530s/Wall567.468511118s, final recorded collection checkpoint10438.990234489s, total batch CPU1042.977082s; TEST-02 total1010.266474s/checkpoint10170.723261256s. Peak memory/PID/whole session time/guest load 직접 실측 없음.

## 4. 잔여 제한
기존 RR01–08 및 UC-R2 역사적 34 rows 유지. RR01 ZFS snapshot projection, RR02 Docker active daemon/transport, RR03 Native PBS authorization/detail, RR04 firewall guards, RR05 과거 rejected bytes 미보존, RR06 CI duration, RR07 역사적 R12/R32/R33/R34, RR08 applicability/physical/access/coverage 및 최종 process-names uncertainty. Native PBS/Docker/USB/FreeBSD 등 실제 완전 수집, backup restore, network reachability, physical identity, atomic snapshot, guest termination을 주장하지 않음. TEST-02 독립 historical outer digest 미확보(기존 descriptor/summary binding). 기존 V13 수락 범위에서 새 필수 결함은 입증되지 않았다. 다음 절의 반복 운용 제한은 별도로 명시하고 해결 전 범용 반복 운용 완료로 승격하지 않는다.

## 5. 동결 후 최종 범용성 코드 점검 (정적 검수, exact product commit)
범용의 범위는 임의 OS/Hypervisor/멀티노드 중앙관리 제품이 아니라, 지원되는 단일 PVE Host를 새 구성으로 재발견하고 승인된 수집 경로로 읽기 전용 감사하는 개인용 도구이다. 핵심 파일 native_preflight.py, native_operator.py, native_enrollment.py, mvp02_admission.py, mvp02_collector.py, mvp02_local_audit.py, release_management.py, cli.py 및 기존 admission test를 원격 exact SHA에서 읽었다. 전 저장소 모든 호출 경로 전수 재검증 및 새 호스트 실측은 아님.
| 항목 | 코드 근거 | 판정 |
|---|---|---|
| 재구축 Host 및 VM/LXC/PBS discovery | ops/native/native_preflight.py:141–157; native_enrollment.py:367–441; mvp02_collector.py:55–83 | 동적 발견 및 모든 발견 대상 disposition, 기존 VMID/개수 고정 아님 |
| 네트워크/디스크/스토리지 selector | mvp02_collector.py:265–315,387–410 | 현재 sealed discovery 및 typed selector, caller argv 금지 |
| 새 기기 identity | mvp02_admission.py:289–302,366–383 | node + machine-id 바인딩; 과거 서명 Plan 재사용 불가, 새 대상 승인 필요 |
| 초기 설치 | native_operator.py:170–239,256–309,484–513 | clean host prepare/install, root trust + signed pairs; 최초 accept는 legacy native-exec이며 v3 audit 자동 실행 아님 |
| 동일 버전 독립 실행 | cli.py:1275–1300; mvp02_admission.py:342–384 | fresh approval ID/plan/signature 경로 존재; clean state 조건 |
| 업데이트 후 동일 commit 새 감사 | mvp02_admission.py:77–108,189–230,366–383; tests/test_mvp02_admission.py:338–398 | BLOCKED_REPEAT_USE_AFTER_CONSUMED_UPDATE |
| 환경 지원 | native_operator.py preflight_ok; native_preflight.py inspect | PVE major8/9, Python>=3.11, root-owned trusted paths, fixed binaries, cgroup/resource and eligible access 필요; arbitrary environment PASS 아님 |
| 개인 운영 도우미 | 이전 F04/L09/Field 비교 런처 및 operator command defaults | evidence-specific pins/history/default target; 일반 제품 코드 아님, 새 환경 실행에 재사용 금지 |

핵심 확인: _reserved_update는 commit별 .reserved가 없으면 None을 반환하지만, v3 .reserved가 있고 .audit-consumed 또는 pending/checkpoint marker가 존재하면 ReleaseDenied. native_deep_plan과 _native_admission 모두 이를 호출한다. 실제 update consumed 후의 새 standalone approval도 plan/admission 단계에서 차단될 수밖에 없는 정상 코드 흐름이다. 기존 test_deep_update_signature_and_durable_consume_bind_exact_active_pair는 소비 후 update 및 standalone plan 두 형태의 재진입을 모두 거부하도록 명시한다. 이는 기존 1회 update acceptance/anti-replay 계약에 부합하지만, 동일 버전에서 환경 변경 이후 새로 승인된 독립 감사를 반복한다는 추가 사용자 목적을 충족하지 않는다. 소스에서 확인한 제약이며 현 Host 재감사 시도/새 테스트 실행 없음.
- 완전 초기화 및 새 설치: 과거 원본/keys/trust/ledger를 안전하게 보존(별도 private 역사 보관), 새 환경의 preflight/별도 설치 승인, 정확한 기존 제품 Kit·서명 경로, 새 대상 binding/새 standalone 승인으로 조건부 가능. 이전 archive나 ledger 삭제를 해결책으로 권고하지 않음. 새 Host 실제 설치/감사는 미실행.
- PVE/Guest/network/storage 재구성 후 기존 설치·ledger 유지 또는 복원: target/plan을 다시 생성해도 consumed-update gate가 남으면 현재 v0.5.55의 새 v3 감사는 차단. 재구축 후 반복 사용 완료라고 판정할 수 없음.
- 재구축 전후 검증은 동결된 이전 report를 별도 보존하고 새 session/report를 대조해야 한다. old audit/approval/attempt 재사용, identity 복제, 소비 기록 삭제, guard 우회 금지.

## 6. 후속 최소 개발 제안 (승인·실행 아님)
동결 제품은 그대로 유지. 재구축 후 반복 사용 요건을 위한 별도 작은 successor 후보만 검토할 것. 신규 standalone approval과 consumed update approval을 명시적으로 분리하고, 원래 update attempt 재소비/다운그레이드/불완전 ledger 우회는 계속 금지. 정상 완결된 consumed pair의 정확한 일치와 독립된 신규 approval ID/host/commit/signature 확인; pending/손상/mismatch fail closed. 기존 anti-replay와 lock/guard/자원/old replay 유지. RED: 업데이트 소비 후 새 standalone plan과 admission 거부. GREEN: 새 독립 서명 1회 허용, old approval/update/동일 신규 승인 재사용/미완료·변조 ledger 거부, clean install 경로 및 v2/v3 replay 회귀. 실제 환경은 별도 승인 후만 검수. 코드 수정·CI·제품 업데이트·추가 감사 없음. 신규 기능/과잉 개발 없음. 범용 반복 사용 판정 HOLD; 기존 승인 범위의 동결·종료는 historical bounded 상태로 유지.

## 7. 공식 증거
[MVP01 freeze](https://github.com/mozzibara/PVE-DeepAudit/pull/160#issuecomment-7674615398) · [Scope V2](MVP02-SCOPE-V2.md) · [Final Path approval](https://github.com/mozzibara/PVE-DeepAudit/pull/163#issuecomment-7800147201) · [F01](https://github.com/mozzibara/PVE-DeepAudit/pull/163#issuecomment-7803788293) · [V12](https://github.com/mozzibara/PVE-DeepAudit/pull/163#issuecomment-7807502661) · [F03](https://github.com/mozzibara/PVE-DeepAudit/pull/163#issuecomment-7823888660) · [F04-01](https://github.com/mozzibara/PVE-DeepAudit/pull/163#issuecomment-7825485984) · [actual audit](https://github.com/mozzibara/PVE-DeepAudit/pull/163#issuecomment-7829551912) · [L09](https://github.com/mozzibara/PVE-DeepAudit/pull/163#issuecomment-7830018114) · [V13 comparison](https://github.com/mozzibara/PVE-DeepAudit/pull/163#issuecomment-7830530650) · [Residual](https://github.com/mozzibara/PVE-DeepAudit/pull/162#issuecomment-7795248232) · [R02 C–F](https://github.com/mozzibara/PVE-DeepAudit/pull/162#issuecomment-7792360284) · [BAK-16](https://linear.app/bakedsubak/issue/BAK-16) · [BAK-17](https://linear.app/bakedsubak/issue/BAK-17).
