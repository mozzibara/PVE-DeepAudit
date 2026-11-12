# PVE DeepAudit v0.5.16 — 독립 보안·정확성 전역 경계 감사 (수정 릴리스 v0.5.17)

**감사 기준 커밋:** `main@4fee3288d7f47d074ca4859c77e5461af58a0e21` (v0.5.16).

**감사 대상:** Python CLI → `Collector` → `SafeRunner`/읽기 전용 명령 정책 → 비신뢰 PVE·PBS·ZFS·SMART 결과 → `EvidenceStore` → 백업·네트워크·스토리지·인증 분석 → JSON/HTML/Markdown 보고서 → `verify_run`/attestation → 별도 비root Codex 분석 경로. 신규 F03/F04/F05/F07/F08/F09/F14 기능과 기존 개인정보 최소화·권한·보고서 참조 검증 간 상호 영향에 집중했다.

**검사 종류:** 소스 수준 제어·데이터 흐름 검사, 실제 프로덕션 함수 추적, 악의적/불완전 API·명령 응답을 사용한 자체 Python 회귀 테스트, Python 3.11/3.13 CI 전체 suite, 컴파일·의존성 점검, 비특권 모의 수집 및 보고서 오프라인 검증. **실제 PVE/PBS/USB/네트워크 장비·독립 복원 시험이나 외부 침투 테스트는 수행하지 않았다.** 전체 코드의 모든 분기나 모든 third-party 버전의 완전성 보장은 아니다.

## 확인된 결함 및 처리

| ID | 심각도 | 교차 영향 및 실제 코드 근거 | 수정 및 테스트 |
| --- | --- | --- | --- |
| SA-01 | P0 / 수정 | `SafeRunner.allowed()`는 API 경로만 허용하고 `run()`은 일부 이름에만 사전 투영 처리를 강제했다. 허용 GET을 다른 검사 이름으로 호출하면 전용 projector를 우회해 원본 명령 결과를 일반 문자열 마스킹에만 맡길 수 있었다. | `_bound_pve_probe_name()`과 사전 실행 가드를 추가. 계정/TFA, 토큰, 작업/로그, VM/LXC 구성·스냅샷, QGA, SDN, HA, 노드/스토리지, 인증서, 방화벽 등 API 경로와 증거 이름/페이지 번호를 일치시키고 nft/bridge/docker/pveproxy 고정 명령도 동일하게 강제. 우회 시 **바이너리 탐색 전에 ValueError**, 영속 증거 없음. |
| SA-02 | P1 / 수정 | 사용자별 `/access/users/<userid>/token` GET의 출력만 최소화하고 argv의 `userid@realm` 경로는 `EvidenceStore.record()`에 남았다. | 명령 저장용 argv의 계정 selector만 `<redacted-principal>`로 교체. 런타임 실제 GET selector와 in-memory TFA 사용자 연계는 유지. |
| SA-03 | P1 / 수정 | `pve-acls` 응답의 관리자 역할 주체 및 자원 경로가 일반 evidence와 `PVE_BROAD_ADMINISTRATOR` 경고에 그대로 남을 수 있었다. | `_safe_acl_response()` 추가: `Administrator` 관측에 필요한 최소값만 남기고 비root 주체 및 ACL 자원 경로를 실행별 HMAC으로 가명화. 기존 기본 root@pam 예외와 비root 관리자 경고 유지. |
| SA-04 | P1 / 수정 | `verify_run()`의 기존 메트릭 참조 검사 범위에 v0.5.12~16 신규 `storage_correlations`, `volume_references`, `guest_backup_log_samples`, `backup_proof_chain` 등에서 사용되는 중첩 `evidence_id(s)`가 빠져 있었다. | 모든 메트릭의 중첩 `evidence_id`/`evidence_ids`를 유계 깊이/노드 수 내에서 탐색해 존재하지 않거나 형식이 틀린 참조를 거부한다. 선택적 구버전 지표 누락은 허용. |
| SA-05 | P1 / 수정 | `guest_vzdump_log_assurance()`는 동일 게스트 로그에 `Finished Backup`과 명시적 `failed`가 동시에 있을 경우 `conflicting-log-lines`로 분류하지만 실패 경고 개수에서 제외했다. | `failed`가 관측되면 완료 라인과 충돌하더라도 실패 경고를 유지. 종료 성공·저장 아티팩트·실복원 증거로 승격하지 않는다. |
| SA-06 | P1 / 수정 | F09에서 `all=1`/명시 VMID + `pool`의 조합은 풀 멤버 조회 거부/불일치 상태에도 예약 보호를 `declared`로 확정할 수 있었다. | 풀에서 `yes`가 명확히 확인되지 않은 혼합 선택은 `uncertain` 유지. 풀 단독의 명확한 membership yes/no 및 노드 제한은 유지. 비문자열 VMID 입력은 TypeError 대신 `unknown` 반환. |

## 교차 모듈 회귀 게이트

- `tests/test_v0516_independent_boundary_audit.py`: projector 바이패스의 **실행 전 거부**, 임의 API 검사 이름, 작업 페이지 200단위/UPID-상태·로그의 고정 이름, token GET의 계정 ID argv 제거, ACL 주체/리소스 HMAC화와 기존 비root 관리자 경고, 혼합 풀 선택 UNKNOWN, 비문자열 VMID, 신규 메트릭 중첩 참조 무결성.
- `tests/test_p1_f08_f05_followups.py`: 상충 백업 로그에서 완료 성공의 불확실성 및 명시적 실패 경고를 동시에 보존.
- 기존 530개 회귀 케이스 모두 실행. CI가 3.11/3.13에서 `compileall`, `pip check`, CLI 및 모의 수집/verify까지 수행한다.
- **검증 상태:** `main` 병합 후 Actions 결과를 통해 다시 확인할 것. 최신 CI가 성공하기 전에는 완료로 주장하지 않는다.

## 수정하지 않은 잔여 위협·정확성 한계

| 등급 | 잔여 항목 | 다음 검수·변경 조건 |
| --- | --- | --- |
| P1 / 개인정보 | `lsblk`, `smartctl`, guest config, backup job/ACL 외 PVE metadata의 **원시 디스크 시리얼/WWN, 게스트 이름, 볼륨 경로, 풀 식별자**가 범용 evidence에 존재할 수 있다. `redact()`는 이런 모든 비밀을 보장해 제거하지 않는다. | 내보내기 전 잠재적인 기기 식별자·스토리지 경로 전용 schema projector 및 실행 중 비영속 참조 별도 구현. 기존 F07/F04/F14 correlation 기능을 깨뜨리지 않는 회귀 테스트 후 전역 마이그레이션. **현재 보고서/증거를 공개 업로드하지 말 것.** |
| P1 / 완전성 | `verify_run`의 해시는 로컬 수정 여부만 검사한다. 같은 공격자가 report와 evidence 및 해시를 함께 바꾸는 위협은 차단하지 못한다. | 이미 제공하는 독립 키 기반 `attest`/`verify-attestation`와 외부 안전한 키/앵커를 사용할 것. |
| P1 / 정확성 | PVE API 호출 성공은 node-wide ACL, 숨겨진 백업/스냅샷/SDN 장치나 전체 작업 이력의 완전성을 보장하지 않는다. | PVE 8/9·실제 ACL별 부정/긍정 fixture, PBS 최신 네임스페이스별 검증 및 구간별 작업 페이지 교차 확인. |
| P1 / 하드웨어 | 두 베이 USB/UASP 장치 재연결 시 identity 지속성, idle 상태 spin-up, SMART vendor raw field 단위, OpenZFS 구조화된 JSON 출력은 현장 검증 전이다. | 읽기 전용 장치 상태 비교, bridge model/firmware별 증거; operator 승인 없는 reset·scrub·restore 금지. |
| P2 / 로컬 위협 | 로컬 감사 출력 디렉터리의 권한·심볼릭 링크 TOCTOU 및 외부 파일 수집 경로는 0700/0600·O_EXCL 등 기존 방어를 사용하나, 악의적인 동일 사용자 또는 root 프로세스까지 보장하는 격리 모델은 아니다. | 접근 제어된 전용 경로 사용 및 외부 서명/attestation; 적대적 로컬 공동 쓰기 환경에서 별도 적대적 테스트. |
| P2 / 신뢰 경계 | Codex/외부 보안 adapter 출력은 비신뢰 컨텐츠. 분석 결과가 독립적인 host 상태 확인이나 소스 원본 검증을 의미하지 않는다. | `ai.analyze`는 별도 비root 수동 실행; AI 출력을 검증된 발견 사항으로 자동 승격 금지. |

## 운영 원칙

- `SafeRunner`는 여전히 읽기 전용 명령만 허용하며, PVE/PBS 복원·스토리지 제거·RAID 재동기화·네트워크 변경은 추가하지 않았다.
- `--volume-inventory`는 기본 비활성화; API GET도 절전 중인 외장 디스크를 깨울 수 있어 명시적 opt-in만 가능하다.
- 기능의 `coverage=partial`과 `unknown`은 의도적인 안전 경계다. 테스트 통과는 실제 PVE 8/9/USB DAS/PBS 복원 성공이 아니다.
- 감사 완료 판단은 **양 Python CI + main 병합 후 CI 성공** 및 해당 커밋의 원본 보고서 검토를 기준으로 한다.

**파일 및 담당 함수:** `src/pve_deepaudit/command.py`, `verify.py`, `backup_log_assurance.py`, `schedule_execution_assurance.py`, `pool_membership_assurance.py`, `health.py` (경고 소비 경로), `evidence.py` (영속화 경계), `collect.py` (호출 매핑), `cli.py` (집계/보고서 출구).

*참고: 보안 평가는 코드 및 CI의 관측 범위에 국한하며 외부 인증이나 실제 하드웨어 합격 판정을 의미하지 않는다.*
