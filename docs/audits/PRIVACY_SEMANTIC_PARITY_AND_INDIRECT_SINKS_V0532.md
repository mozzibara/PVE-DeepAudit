# PVE DeepAudit v0.5.32 — 개인정보 보호 × 진단 의미 보존 및 간접 영속 저장 경계 감사

## 1. 검증 기준·범위·신뢰 수준

- 검수 시작 GitHub `main`: `e5e017b9daf87e777889cc83dd578964d4e7a589` (v0.5.31). 이전 감사 문서의 안전 판단을 새로운 보증으로 승계하지 않음.
- 정적 범위: `src/pve_deepaudit/`의 **74개 생산 Python 모듈**. `tools/audit_persistence_sinks.py`가 **39개** 정적 영속 I/O 또는 외부 프로세스 후보를 분류(기존 v0.5.31 **32개**). **미분류 0 / stale 등록 0**.
- 독립 점검 소스: `privacy_projection.py`, `portable_persistence.py`, `direct_evidence.py`, `evidence_routes.py`, `evidence.py`, `reports.py`, `ai.py`, `verify.py`, `attest.py`, `cli.py`, `command.py`; PVE/PBS·스토리지·SMART·백업·네트워크·외부 스캐너 생산 코드의 정적 출력 필드.
- **범위 구별**: 39개는 AST 정적 후보 개수이지 고유 디스크 쓰기 개수, 모든 런타임 분기 수, 실제 코드 커버리지 또는 개인정보 비유출 증명 수치가 아니다. 일부 자료 흐름과 제3자 실행기 내부 동작은 소스만으로 검증되지 않음.
- 구현 및 테스트: 합성 데이터만 사용. 장비에 쓰기 명령, 디스크 SMART 자가진단 시작, 스냅샷·백업 생성/삭제·복구를 실행하지 않음.

## 2. 발견 사항: 최초 실패 입력 → 사전 투영 결과 → 수정

| 분류 | 함수/경로 | 합성 재현 입력 · 실제 결함 | v0.5.32 처리 · 불변식 |
| --- | --- | --- | --- |
| 정확성 손실 | `portable_persistence.project_report.visit` | `metrics.smart_model_assurance.ata_attribute_details[].raw_value=7`, `manufacturer_threshold=36`; `device_reported_threshold_crossings=2`가 `field-hmac:<digest>` 키 아래에 저장되어 외부 진단 의미 상실 | 소스별 **명시적 키** 보존. 숫자/불리언 불변, `critical` 등 정의된 상태 유지 |
| 0/UNKNOWN 의미 손실 | 동일 함수 / `pbs_readonly` | `snapshot_count_verified=0`, `snapshot_count_complete=false`, `snapshot_verification.status=unknown`에서 스냅샷 수·검증 세부 필드 HMAC화 | `0`과 미확인 `unknown` 별도 보존; 0을 건강/백업 검증 성공으로 승격하지 않음 |
| 런타임 비교 손실 | 동일 함수 / VM/LXC | `pending_changes=1`, `mismatched=1`, `runtime_state_unknown=0`, `runtime_status=running`의 키 HMAC화 | 구조적 비교 키·계수 및 허용 상태 보존 |
| 관계/식별자 보호 | `direct_evidence._project` | `{"vmid":101,"ctid":202,"userid":"opaque-..."}`를 기존에는 정수 원문 또는 자유 문자열 영역으로 처리 | `vmid/ctid/guest_id/userid/owner/username/nodeid` 별도의 `id-hmac:` 처리. `count=0`과 `status=unknown` 유지 |
| 교차 증거 HMAC 불일치 | `command.SafeRunner.__init__` × `direct_evidence._key` × `portable_persistence` | 동일 VMID를 직접 증거와 portable 보고서에서 서로 다른 실행 키로 익명화할 위험 | 같은 `EvidenceStore`의 실행별 비밀키를 공유해 동일 필드·동일 값 → 동일 HMAC; 서로 다른 실행 → 다른 HMAC. 키 자체는 파일로 저장하지 않음 |
| 유용한 진단 설명 손실 | `portable_persistence._text` | 실제 `BACKUP_PROOF_CHAIN_RESTORE_UNVERIFIED`의 고정 `title/detail/target/source`가 전부 HMAC화 | 생산 코드에서 등록된 `rule_id`와 함께 **정적 AST 문자열 리터럴**로 선언된 진단 설명만 원문 보존. 외부/사용자 자유 문자열은 여전히 HMAC |
| 검증 출력 반사 | `verify.verify_run` | 변조된 보고서의 임의 `evidence_id`, `coverage` 동적 키 또는 `evidence/` 파일명이 오류 리스트에 복제 | 임의 값과 파일명 비공개. 정규형 `[0-9]{4,8}`인 실행 내부 증거 ID는 기존 링크 추적 정확성을 위해 보존 |
| 간접 영속 I/O 사각지대 | `tools/audit_persistence_sinks.Detector` | `from builtins import open as f`, `shutil.copyfile as alias`, `getattr(path,'write_text')`, `functools.partial(open,...)`가 기존 분류기를 우회 | 정적 별칭·바인딩 함수·부분 적용 함수·동적 `getattr` 후보 탐지 및 등록되지 않은 후보 CI 실패. 승인된 이름의 호출을 동일 함수에 더하더라도 전체 AST 위치 39개 기준선과 달라지면 실패. 일반 `getattr(obj,'status')`는 쓰기 후보로 취급하지 않음 |

### 소스별 허용 범위

- 보고서의 의미 보존은 `SOURCE_METRIC_FIELDS`에 열거된 **알려진 analyzer subtree**에서만 적용; 일반 외부 동적 JSON 키에 대한 전역 허용목록 확대가 아님.
- 계수·SMART 임계값·백업 수·Boolean·상태는 구조적 값으로 보존. `vmid`·`ctid` 등 신원 필드는 숫자여도 HMAC 대상.
- `rule_id`는 생산 코드에 존재하는 정적 선언 코드만 허용. `title/detail/target/source`는 별도의 정적 소스 문자열 조건을 만족해야 원문 노출.
- `report.json`, `report.md`, `report.html`는 동일한 사전 투영 객체에서 생성. 무결성 참조 `evidence_id(s)`, `evidence/NNNN.json`, `sha256`는 의도된 타입으로 보존.
- **의도적 비호환**: 이전에 원문으로 기록되던 숫자형 직접 증거 신원 필드는 이제 `id-hmac:` 문자열. 이에 의존하던 외부 프로그램은 타입/조인 처리를 갱신해야 함. 실행 간 동일 실물 식별자 비교는 계속 보증하지 않음.

## 3. RED/GREEN 근거와 CI

- 신규 합성 테스트: `tests/test_privacy_semantic_parity_red_v0532.py` — **14개 테스트**. SMART/PBS/백업/VM·LXC/네트워크·스토리지 Differential 비교, 암묵적 키 허용 차단, UNKNOWN/0, 동일 실행/다른 실행 ID, 고정 진단 설명, AST alias/getattr/partial/subprocess/logger/tempfile, 검증 출력 반사.
- 최초 RED [Actions 43498345663](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43498345663): **752 tests**, 7 failures / 4 errors; 의미 손실 및 간접 I/O 탐지 사각지대 재현.
- 후속 RED: [43499202179](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43499202179) (정적 진단 설명), [43499545882](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43499545882) (직접 증거 ID), [43499859804](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43499859804) (동적 getattr/partial), [43500151467](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43500151467) (오류 메시지 반사).
- GREEN 소스 동작 검증: [Actions 43500661095](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43500661095), **Python 3.11: 759 PASS; Python 3.13: 759 PASS**; 정적 분류 **74 modules / 39 sites / 0 unclassified / 0 stale**, source/command/direct evidence inventories, mock scan/verify 및 CLI smoke 성공.
- 추가 RED [Actions 43501339404](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43501339404): 등록된 함수에 동일한 쓰기 호출이 추가돼도 기존 AST 분류가 통과할 수 있는 문제와 소스 허용 키가 최상위 네임스페이스까지 새어 나오는 문제 재현. 정적 후보 총수 **39개**를 별도 승인값으로 고정하여 새 호출 추가 시 CI 검토를 강제하고, 소스별 허용 키는 `metrics` 네임스페이스에 한정.
- 기존 테스트 2개가 오류의 증거 ID 원문 표시를 기대하는 호환성 충돌을 드러냄. 보안상 임의 입력을 숨기되, 검증 가능한 **정규형 내부 증거 ID**는 출력하도록 수정. 기존 두 불변식을 삭제하거나 테스트를 완화하지 않음.
- 수치 해석: 정적 AST 후보 **39**, 통합 unittest **759**, v0.5.32 신규 보안·의미 테스트 **14**는 서로 다른 지표. 실제 줄/분기 커버리지는 **미측정**.

## 4. 간접 쓰기·외부 실행기 분류

| 경로 | 실제 파일 가능성 | 코드 내 통제 | 남은 불확실성 |
| --- | --- | --- | --- |
| `EvidenceStore.record/write/json → _private_write` | 있음, `evidence/NNNN.json`·`metadata/*.json` | 쓰기 전 소스별 투영/JSON 검증; O_EXCL·descriptor-relative·0600 | Python 런타임의 OS·파일시스템 저널/스왑 보장 범위 외 |
| `reports.write_reports` | 있음, JSON/MD/HTML | 공통 `project_report` 선행, 탈락 시 쓰기 금지, 세 파일 0600 | 클라우드·백업·외부 복제 보존은 운영자 경계 |
| `ai._bounded_codex` | `tempfile.TemporaryFile`은 익명 FD여도 임시 저장장치에 쓰일 수 있음; 자식 Codex는 로그/캐시 가능 | 모델 입력 사전 투영, read-only argv 계약, 유한 stdout/stderr, 임시 cwd 삭제, 출력 코드 검증 후 저장 | 자식 프로세스의 HOME/CODEX_HOME 로그·캐시·네트워크·OS sandbox 강제 여부는 **미증명** |
| `command.bounded_capture` | 부모는 PIPE로만 받음, 자식 실행기의 부수효과 별도 | 고정 read-only allowlist, `shell=False`, bounded capture | 외부 시스템 바이너리 내부 cache/log 기록은 이 AST에서 보증 불가 |
| `attest.seal_run` | 있음, 서명 메타데이터 파일 | 사전 verify·고정 서명 envelope·exclusive write | 외부 서명키 보존 관리 별도 |
| `verify_run` | 코드에서 읽기 전용; 결과 오류를 호출자가 CLI로 리다이렉션 가능 | untrusted path/reference/field 출력 최소화 | 호출자 shell redirect, terminal capture, CI log 복제는 통제 외 |
| `config_archive._file_digest` | 기존 파일 읽기만 | `os.O_RDONLY`, `getattr`는 사전 지정한 `stat_result` 속성 비교 | 런타임 monkeypatch/서드파티 모듈 동적 실행은 미증명 |
| `importlib`, `logging.FileHandler`, `shutil`, `io`, `tempfile`, `getattr`, `partial` | 사용 위치에 따라 있음 | 새 AST 탐지기에서 후보 생성; 신규 미등록 후보 CI 실패 | 동적 코드 생성·reflection/callable 재할당·임의 third-party는 전역 call graph/taint proof 아님 |

새 인벤토리는 동일 소스 분기의 `getattr` 후보를 여러 번 셀 수 있고, 한 개 호출에서 파일을 여러 개 생성할 수 있으므로 **39개를 실제 파일 수로 해석하지 않음**.

## 5. 추적 구조 및 영속 호환성

```text
PVE/PBS/외부 JSON/직접 증거
    ├─ In-memory analysis (raw source needed for correct checks)
    └─ Approved source projector (bounded, typed, HMAC per run)
          ├─ EvidenceStore.record → private evidence + manifest sha256
          ├─ project_portable_report → project_report → JSON/MD/HTML
          └─ AI _prompt(report) → bounded child → structured AI result → 0600 markdown
```

- 본 작업은 `SafeRunner` 읽기 전용 정책을 완화하지 않음. ID 연결에 사용하는 HMAC 키는 메모리에서만 보관.
- 보고서 내 `evidence_ids`·증거 매니페스트의 경로·sha256은 동일 실행에서 무결성 검사가 가능한 형태로 유지.
- PVE/PBS 스냅샷 개수 **0**은 수집 성공/전체 네임스페이스 관측/복구 가능성의 증명이 아님; 완전성 확인과 판정 코드는 별도.
- 원문 AI 응답·stderr·예외·자유 텍스트는 파일에 직접 쓰지 않고, 구조화된 진단 액션만 허용한다. AI 해석은 항상 비검증 결과이며 실제 백업 복구 성공 주장에 사용하지 않음.

## 6. 남은 위험과 후속 우선순위

1. **P0 — 외부 Codex 실행기에 대한 실측 검증**: 별도 권한 없는 계정/컨테이너에서 HOME/CODEX_HOME 및 `TMPDIR` 파일 생성, 로그/캐시, 프로세스 자식/네트워크/OS 강제를 별도 동적 계측. `--ephemeral` 및 `--sandbox read-only` 문자열만으로 무기록을 증명할 수 없음.
2. **P0 — 소스별 경계 후속 대조**: 본 변경의 허용 필드가 확인한 6개 analyzer subtree에 집중되어 있으므로, 나머지 동적 메트릭·PBS 정규화 세부 키·외부 진단 코드는 여전히 HMAC 키가 될 수 있음. 생산 코드 필드 스키마 대조 및 실제 검증 가능한 source-specific differential 테스트 추가.
3. **P1 — 동적 데이터 흐름**: runtime monkeypatch, 임의 `__getattr__`, factory 반환 callable, native extension, 서드파티 로그 및 import 부수효과는 AST 검사로 완전 증명되지 않음. 파일 I/O 추적/시스템콜 관측을 비특권 테스트 환경에서 수행.
4. **P1 — PVE 8/9·PBS·USB SAT/UASP 실환경 확인**: 권한별 응답, SMART 제조사 임계값, 논리/물리 디스크·VLAN·백업 계보, 복구 증거와 UNKNOWN 처리는 모의 테스트를 넘는 독립 증거 필요. 실제 운영 상태 변경 없이 승인된 읽기 전용 실측만 가능.
5. **P1 — 보존 및 재식별**: 0600 파일이어도 외부 백업·업로드·운영체제 스왑 및 실행 간 장치 추적(현재 불가)에 대한 별도 운영정책 필요.

**판정:** v0.5.32의 정의된 합성 보안 경계와 진단 의미 보존 테스트는 통과. 범위 외 소스/외부 실행기의 전체 개인정보 비유출이나 PVE/PBS 장치 진단 완전성을 입증했다는 의미는 아님.
