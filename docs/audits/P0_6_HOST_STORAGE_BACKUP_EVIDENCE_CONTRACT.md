# P0-6 — 호스트 스토리지·SMART·RAID·PBS·백업 증거 참조의 사전 저장 검증

적용 대상: [Issue #84](https://github.com/mozzibara/PVE-DeepAudit/issues/84) · `PROJECT_CHARTER.md` §2(1,2,5), §3(호스트·게스트·백업 기술 문서와 근거 무결성), §4-A(합성 최종 수락) · 변경 심사: **ACCEPT_PREDEVELOP**.

## 확인한 구체적 공백

기존 `predeploy_integration._validate_host_snapshot`은 동일한 실행의 `Collector`·`EvidenceStore`, 호스트 매니페스트 항목 및 디스크에 영속 저장된 개별 증거 파일의 SHA256을 검증했다. 그러나 `host_report.metrics`, `topology`, `network_topology`, `coverage`, `findings` 안에 저장되는 **중첩 `evidence_id`·`evidence_ids` 참조가 실제 그 실행의 매니페스트 ID인지**는 게스트 반입 전에 확인하지 않았다. 기존 `verify_run`이 일부를 보고서 파일 생성 후 확인하므로, 호스트→서명 게스트→운영자 전용 기술 보고서의 오프라인 연결 단계에서 고아 참조를 즉시 차단한다는 보장이 부족했다.

## 최소 소스 수정 및 정확성 경계

- 기존 `predeploy_integration.py`의 `_validate_host_snapshot`에 호출 한 곳만 추가하고, 그 앞의 검사 함수 `_validate_host_evidence_links`가 신뢰 매니페스트에서 유래한 ID 집합과 호스트 보고서의 의미 있는 증거 필드를 대조한다.
- 범위는 `summary`, `findings`, `metrics`, `topology`, `network_topology`, `coverage`, `adapters`로 한정한다. `evidence_id` 및 호스트/게스트 `inventory_source`, `config_evidence`, `snapshot_evidence`, `pending_evidence`, `runtime_evidence`는 단일 참조, `evidence_ids`, `internal_evidence`는 배열 참조다. 실재하지 않는 ID/위조 타입/배열 상한 초과는 **P0-1 게스트 서명 증거 반입 이전에 거부**한다. `None`/빈 값의 미수집 허용은 기존 계약대로 유지한다.
- `id`, `vmid`, `device`, `volume`, `network`, `storage` 등은 **증거 ID로 오인하지 않는다**. 장치·게스트 관계를 근거 없이 생성하지 않으며, 방문 수 50,000·깊이 28·배열 상한 4,000·객체 키 상한 2,500을 사용한다.
- `verify_run`은 기존 영속 파일 감사 경계에서 계속 실행한다. 이 사전 검증은 SHA/manifest 경계 또는 `verify_run`을 대체하거나 약화하지 않는다.

## 합성 P0-6 수락 범위

신규 `tests/test_predeploy_host_sources_p0_6.py`:

1. 불일치 `evidence_id(s)`를 호스트 디스크/SMART/RAID/PBS/백업·디스크 토폴로지/네트워크·finding/coverage에 각기 삽입하고, 서명 게스트 P0-1 반입과 기술 보고서 영속 저장 **이전 거부**를 검증한다. 문자열 대신 int/bool/비배열/초과 길이도 거부한다.
2. 기존 `SafeRunner`의 명령/증거 투영 경계에서 외부 subprocess를 **전부 mock**한다. 합성 USB 3TB 디스크 2개/SMART/MD RAID1 불완전 member bitmap, PVE 백업 목록과 PBS verify-job metadata(단지 마지막 작업 상태)를 `disk_metrics`, `mdraid_metrics`, `smart_model_assurance`, `build_topology`, `build_backup_proof_chain`의 실제 생산 분석기에 전달한다.
3. 이 호스트 보고서와 기존 서명된 VM/LXC, stopped/unknown 게스트를 `assemble_signed_reports`로 결합하여 스토리지/SMART/RAID/PBS/백업 자료와 근거 manifest가 Private Markdown·JSON에 존재하는지 대조한다. 그런 다음 `write_reports`, `write_technical_bundle`, `verify_run`, `export_safe_bundle`의 동일 실행 참조/PII 경계와 외부 집계만 확인한다.
4. UPS/USB 하드웨어가 실제 정상이라고 판정하지 않는다. `SMART passed`는 그 시점의 장치 보고이며 상태 전반의 보증이 아니다. `RAID degraded`, `backup artifact listed`, `PBS verify last run ok`는 각각 다른 관측 사실이다. `restore_verified`는 **false**, 개별 게스트의 물리 디스크 귀속·백업 복원 관계는 **UNKNOWN**을 유지하고, 누락된 호스트 네트워크 설정은 `partial`로 남긴다.
5. `SYNTHETIC-PRIVATE-USB-DISK-A/B`, 호스트 개인 디렉터리, PBS 저장소 식별자/백업 파일명은 GitHub/외부 safe export에 포함하지 않는다. 기록은 명시된 허용 스키마와 실행별 HMAC을 따른다.

**비포함:** 신규 root 명령, SMART self-test/디스크 깨우기, PBS verify/backup/restore 실행, guest exec/SSH, root Docker socket, RAID 복구, 운영자 소유 trust 정책 변경, 실제 PVE·미니PC 설치. 실장비 검수는 **EVIDENCE_DEPENDENT**이다.

## 검증 상태 기록 규칙

- RED: 호스트 nested orphan-reference 검증 부재를 먼저 재현한다. GitHub Actions 러너가 실제 실행되고 해당 단언이 실패한 로그가 확보되지 않은 상태라면, 단순 CI failure만으로 **RED 코드 실패를 확인했다고 주장하지 않는다**.
- GREEN: Python 3.11/3.13 **실제 job steps/test logs**, 전체 회귀, AST command/persistence/PII, 정확한 PR HEAD 및 병합 후 main CI가 모두 성공해야 수락한다. 특히 러너 이름이 비고 steps 0개인 workflow failure는 **CI_EXECUTION_BLOCKED**이며 테스트 실패/성공으로 판정하지 않는다.
- 새 코드의 출처 증명은 동일 실행 내부 참조 무결성만 의미하며, 운영자 PBS API 자격·실장비 디스크/게스트/스토리지 진실성, 완전한 백업 범위나 복원 성공을 입증하지 않는다.
- 사전 P0 전체 `PREDEPLOY_P0_COMPLETE=FALSE`, Issue #84 `OPEN/PARTIAL`, P0-G #79 관리자 독립 Rulesets `[]`/main 보호 미적용이면 최초 miniPC 설치 금지.

현재 PR/CI/이슈 링크와 실제 GREEN 상태는 운영자가 GitHub 확인 후 현황 문서에 반영한다.


## GitHub Actions 할당량 소진 시 소스 전용 대체 검증

일시적으로 GitHub-hosted Actions의 할당량이 소진되어 job의 `runner_name=""`, `steps=[]`가 반복된다. 이는 소스 테스트 실패와 다르며, RED/GREEN 합격으로도 취급하지 않는다.

- 기존 `.github/workflows/tests.yml`을 **변경하거나 우회 승인하지 않고**, `tools/run_source_verification.sh`를 격리된 **비root Ubuntu/WSL2 개발 Git clone**에서 직접 실행한다. 이 스크립트는 PVE가 감지되는 호스트에서 즉시 거부한다. `main`, dirty checkout에서도 거부한다.
- 실행 환경에는 `python3.11`, `python3.13`, `git`, `sha256sum`, Python venv/pip 및 패키지 빌드 의존성을 사전에 제공한다. 기존 워크플로의 소스 컴파일, 패키지 의존성 검사, 6개 AST/소스/증거/보고서 검사 및 모든 `unittest discover -s tests`를 각 Python 버전별로 실행한다.
- 실행 결과는 실행별 비공개 `0700` 디렉터리 안의 로그와 `receipt.json`으로만 기록한다. receipt에는 커밋 SHA, 브랜치, 테스트/감사명, 종료 코드, 로컬 로그 해시만 기록하고 개인 호스트 식별자, stdout/명령 원문, PVE 결과, 키를 업로드하지 않는다.
- 이 증거의 등급은 **`PASS_LOCAL_UNTRUSTED`**로 한정한다. 로컬 결과는 **독립 GitHub CI 체크, 외부 서명, 제삼자 코드 리뷰, P0-G 브랜치 보호 활성화, 실제 장비 시험을 대신하지 않는다**. 기존 `AGENTS.md`의 *CI-green exact PR HEAD only merge* 규칙을 임의 변경하지 않는다. GREEN GitHub CI가 복구될 때까지 초안 PR을 유지한다.
- 별도 환경의 검증 실행이 실제로 확인되지 않은 동안에는 `1,850 PASS`나 전체 회귀 성공을 주장하지 않는다. 현재 오프라인 격리 환경에서 실행한 것은 생산 리포지토리 전체가 아닌 **참조 검증 함수만 별도 추출한 Python 3.13 유닛 테스트 5개(PASS)**이다. 전체 소스 저장소 및 Python 3.11 실행은 현 도구 경계에서 접근되지 않았다.

사용 예시(별도 개발 머신의 비공개 Git clone에서만):

```bash
git switch feat/p0-6-host-evidence-relations
git pull --ff-only origin feat/p0-6-host-evidence-relations
bash tools/run_source_verification.sh
```

생성된 영수증은 `$HOME/pve-p0-check.*/receipt.json`에 생성되며, raw 테스트 로그는 비공개로 유지한다. 운영자의 별도 승인 전에는 미니PC에서 실행하지 않는다.


## 2026-12-01 CI 복구 및 추가 동일 실행 합성 수락

2026-12-01 KST: 기존 Private CI 러너 미할당 장애 후 운영자가 개발 기간에만 Public으로 전환. 정확한 PR #100 HEAD의 push/PR CI가 복구되었고 PR #100 및 합성 통합 검증 PR #101을 main에 병합했다. 최신 검증 소스 `6750ca9b87126806285eb55fd6e5af271a95c261`, [main CI #46672469088](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/46672469088), Python 3.11/3.13 각 **1,852 PASS**, 21/21 steps/job, AST 88 modules/95 persistence sites/0 unclassified. **P0-1~P0-6의 명시된 bounded source/synthetic 계약은 수락**하되 P0-G 독립 관리자 보호 및 설치용 독립 서명/권한·복구 계약 실증은 미완료. 설치 후보는 위 소스 SHA(서명된 설치 승인은 아님); 실제 배포 대상은 최종 승인에서 별도 고정. `PREDEPLOY_P0_COMPLETE=FALSE`, `NOT_INSTALLED/BLOCKED`. [최종 소스 수락 기록](P0_PREDEPLOY_SOURCE_ACCEPTANCE_2026-12-01.md). 아래 과거 PR 기록은 역사적 스냅샷이다.

- PR #100 RED 재현: #44051892738 attempt 2, 3.11 실제 누락 단언 실패, 3.13 fail-fast 취소. 최종 HEAD push/PR attempt 2 GREEN, main #46671751925 각 1,851 PASS.
- PR #101 기존 test_03 보존 + test_04에서 production collect_pbs_readonly (3 mocked GET, GC denied/UNKNOWN), build_network_topology (projected node and guest config), Docker GET response guard→docker_inventory→signed VM/LXC를 동일 run의 storage/SMART/RAID/backup→private reports→verify/safe export와 연결. 신규 production defect는 재현되지 않아 production 코드 변경 없음. #46672255998 및 #46672469088 각 1,852 PASS. 실제 PVE/PBS/Docker 네트워크 연결/운영 신뢰/복원 증명 없음.
