# PVE DeepAudit v0.5.34 — 전체 보고서 Schema Contract 및 실행 기반 Differential Test

## 1. 기준선 및 보안 원칙

- 개발 기준: `main` @ `3b543d4060cefebe98b4a00d3f5b0f365ce86751` (v0.5.33); [병합 후 CI 43506730725](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43506730725).
- 기존 v0.5.33: 75개 생산 Python 모듈, 31개 보고서 필드 생산 모듈, 27개 CLI metric + 2개 그래프 영역, 768개 정적 필드 후보와 자동 생성 테스트, 1,534개 전체 unittest, 개인정보/영속 AST 분류 39개.
- 이번 변경: 신규 타입 계약 생산 모듈을 포함해 생산 Python 모듈 **76개**. 기존 29개 도메인 및 768개 소스 필드 테스트는 삭제하거나 기대값 완화하지 않았다.
- 수집된 원본은 실행 메모리에서만 소비한다. `project_portable_report`와 `project_report`를 거친 데이터만 파일에 쓰며, 게스트·노드·외부 문자열은 실행별 HMAC으로 보호한다. 명령 허용목록과 검증된 증거 저장 경계는 그대로 사용한다.
- **정적 AST 후보, 실제 실행한 프로덕션 함수, 영속 JSON 값의 Differential 비교, 실제 PVE/PBS 하드웨어 테스트는 서로 다른 검증 등급**이다.

## 2. 확장된 보고서 스키마 추적

| 최상위 신규 영역 | 소스 생산 모듈 | 생산 함수 또는 엔트리 | 확인하는 구조 | 대표 데이터 보호 |
|---|---|---|---|---|
| `summary` | `collect.py` | `Collector.scan()` | node 문자열·guests 배열과 게스트 증거 참조 | 노드·게스트 HMAC, 매니페스트에 실제 존재하는 증거 ID만 유지 |
| `findings` | `checks.py`, `health.py` | `findings_for()`, `assess()` | finding 객체 배열, severity·rule_id·evidence_ids | 소스에 등록된 코드만 원문 허용, 자유 문자열 비식별화 |
| `coverage` | `checks.py`, `coverage_assurance.py` | `findings_for()`, `source_coverage()` | 동적 영역명을 키로 한 객체, attempted/successful/status/UNKNOWN | 동적 영역 키는 안전하게 비식별화, 0/False/None 분리 |
| `adapters` | `adapters.py`, `cli.py` | `import_findings()`, `scan()` | 어댑터 메타데이터 배열, 실패/정상 JSON 입력 | 외부 텍스트 불신, 소스 SHA-256/증거 ID 교차 검증 |
| `evidence_manifest` | `evidence.py` | `EvidenceStore.record()`, `manifest()` | ID·path·sha256·status·returncode 등 레코드 배열 | 해당 실행의 증거 파일 및 상태/해시/경로에 대한 `verify_run` 정합성 검사 |

`src/pve_deepaudit/report_contract_v0534.py`는 각 엔벌로프에 `container`, `producer_modules`, `producer_functions`, `fields`, `required`, `semantic type`를 등록한다. 이 정의가 **원문 저장 허용목록을 확대하는 것은 아니다.** 소스 AST의 정적 키 존재와 함수 존재를 재검증하며, 확인되지 않은 도메인/타입/생산 함수를 CI에서 거부한다. 입력 타입 검증은 기본형을 강제하고, 상태는 승인된 상태 코드 및 severity 별 허용 코드로 구분한다.

`tools/audit_report_contract_v0534.py`의 출처 대조 결과:
- 기존 등록 도메인 29 + 신규 최상위 도메인 5 = **34개**.
- 기존 정적 AST 필드 768 + 신규 자료형 계약 필드 **45** = **813개 등록 필드 후보**.
- 신규 출처 불명 계약 필드 **0**, 생산 함수 근거 누락 **0**, 자료형 미등록 계약 필드 **0**.
- 기존 `tools/audit_report_semantics.py`가 검증하는 768개 필드 중 **자료형 계약이 아직 없는 필드 768개**는 그대로 *정적 검증*으로만 분류한다.
- 이 813개를 실제 런타임 검증된 필드 813개라고 주장하지 않는다. 신규 45개 역시 16개 모의 시나리오에서 실제 관찰된 필드만 런타임 관찰로 분류한다.

## 3. 확인된 RED 결함과 GREEN 수정

| 영역 | RED에서 실제 검출한 문제 | GREEN 수정 | 영향 |
|---|---|---|---|
| 민감한 숫자형 식별자 | `vmid=True` 또는 `vmid=101.5` 값이 정수 ID HMAC 정책을 우회 | ID_FIELDS는 `str`·`int`·`None`만 지원. `bool`·`float`은 `ProjectionFailure` | 개인정보 원문 노출 및 자료형 모호성 차단 |
| 게스트 증거 연결 | `snapshot_evidence`, `inventory_source`가 HMAC 처리되어 `verify_run`에서 미등록 참조 발생 | 해당 `summary.guests[]` 증거 참조를 현재 `evidence_manifest`의 실제 ID에 연결하고, 미등록 ID 거부 | 증거 메니페스트·분석 결과의 참조 무결성 회복 |
| 출처 경계 | 중첩 구조의 `metrics`처럼 보이는 객체가 등록된 metric 영역이라고 오인될 위험 | `source_root` 인식은 진짜 보고서 루트의 `metrics` 직계에서만 수행 | 미검증 중첩 JSON의 출처 권한 승격 방지 |
| 진단 상태 정규화 | `observed-node-only`가 영속 경계에서 `unknown`으로 변환 | 소스에서 정의한 `observed-node-only`만 안전한 상태 집합에 등록 | 실제 관찰 범위의 의미 보존 |
| 정적 모듈 인벤토리 | 신규 모듈 1개 추가로 기존 75개 고정 단언 불일치 | 새 계약 파일을 infrastructure로 명시 분류하고 76개 기준 대조 | 누락 모듈이 정적 검사에서 조용히 제외되지 않음 |
| 타입·상태 코드 | 문자열이라는 이유만으로 유효하지 않은 상태를 계약상 정상값으로 인정할 위험 | 보고서의 유효한 상태 열거형, severity 범위 및 숫자/Boolean 자료형 검사 | `unknown`과 실제 정상 상태의 혼동 방지 |

기존 규칙을 완화해서 통과시키지 않았다. `snapshot_evidence` 같은 구조적 필드명이 과거 전역 등록되어 있다는 사실은 그 *값*의 원문 공개 권한을 주지 않는다. 오직 `summary`의 현재 실행 증거 참조만 명시적으로 보존한다.

RED 근거: [CI 43548489490](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43548489490) (잘못된 bool/float ID 2 실패 및 동적 key 전제 1 오류), [CI 43549325992](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43549325992) (게스트 참조 무결성 실패). 최초 GREEN: [CI 43549467648](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43549467648).

## 4. 합성 Runtime Differential 실행의 실제 의미

`tests/test_runtime_report_differential_v0534.py`는 다음 16개 서로 다른 모의 수집 시나리오에서 **실제 프로덕션 `cli.scan` 호출 및 보고서 저장 경로**를 실행한다:

`normal`, `no_response`, `missing_field`, `empty_list`, `empty_object`, `zero`, `false`, `explicit_unknown`, `invalid_status`, `wrong_type`, `partial`, `collection_failed`, `permission_denied`, `invalid_json`, `conflicting_evidence`, `oversized_or_sensitive`.

`normal`은 합성 외부 어댑터의 정상 JSON 가져오기, `invalid_json`은 합성 어댑터의 잘못된 JSON 실패도 함께 실행한다. 테스트는 `SafeRunner.run`을 메모리 기반 가짜 수집 결과로 대체하고, `subprocess.Popen`과 `socket.create_connection`을 차단하며, 운영 PVE/PBS 또는 실제 HDD 명령을 실행하지 않는다. 테스트용 JSON은 임시 디렉터리의 합성 데이터일 뿐 사용자의 운영 정보가 아니다.

각 실행에서 `생산 분석기의 메모리 원본 → 개인정보 사전 투영 → write_reports → report.json`을 확보해 **원본과 영속 출력**을 비교한다. 명시적 타입 변경, 배열/객체 구조 및 개수 손상, 증거 링크 손실, 미승인 개인정보 문자열이 발생하면 해당 시나리오가 실패한다. 허용된 `privacy_projection` 최상위 추가만 `NORMALIZED`로 인정하며, HMAC으로 변경한 값은 `PSEUDONYMIZED`, 동일한 수치·Boolean·None·정상 상태는 `PRESERVED`로 계수한다. 소스 증거가 부족하면 성공 건수로 산정하지 않는다. `REJECTED`, `SEMANTIC_REGRESSION`, `PRIVACY_REGRESSION`, `UNVERIFIED`는 새로운 **프로덕션 진단 상태가 아닌 테스트 측 분류**다.

CI 테스트 로그의 `V0534_RUNTIME_DIFFERENTIAL_JSON=` 줄은 기계가 읽을 수 있는 실행 결과 요약이다. 정적 후보 수나 생성된 테스트 수를 실행된 필드로 대체하지 않는다.

## 5. 확인된 CI 실행 데이터

검증 수치는 [Python 3.11/3.13 CI 43550340332](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43550340332)에서 동일 버전의 합성 테스트와 전역 감사 실행을 근거로 한다.

| 항목 | 관찰된 결과 | 증명 수준 |
|---|---:|---|
| 정적 보고서 등록 영역 | 34 | AST/출처 |
| 등록 필드 후보 | 813 (기존 768 + 신규 타입 계약 45) | 정적 스키마 |
| 기존 필드별 자동 테스트 | 768 유지 | 합성 필드 수준, 실제 분석기 분기 아님 |
| 16개 시나리오 실행 | 16 | 합성 프로덕션 런타임 |
| 실제 호출된 등록 엔벌로프 생산 함수 | 8 | 호출 프로파일 기반 |
| 45개 신규 타입 계약 중 실행 출력에서 관찰된 고유 필드 | 39 | 합성 런타임 필드 |
| 신규 타입 계약 중 미관찰 필드 | 6 | 정적 근거만 |
| 값/키 비교의 보존(PRESERVED) | 21,582 | 실행별·경로별 누적 관찰 |
| 계획된 비식별화(PSEUDONYMIZED) | 5,474 | 실행별·경로별 누적 관찰 |
| 정규화(NORMALIZED) | 30 | 실행별·경로별 누적 관찰 |
| 감지된 의미 손상 | 0 | 실행된 모의 시나리오 한정 |
| 감지된 개인정보 누출 | 0 | 실행된 모의 시나리오 한정 |
| `unittest` | 1,563 PASS × Python 3.11/3.13 | CI 합성 회귀 |
| 실물 PVE/PBS/HDD 직접 실행 | 0 | 미검증 |

**비교 건수는 독립적인 고유 필드나 실제 장비 검증 건수가 아니다.** 16번 실행에서 여러 필드가 반복 관찰된 누적 검사 횟수다. 정상 미수집 분기에서는 일부 어댑터의 선택 필드가 생성되지 않아 런타임 검증 수에 포함되지 않는다.

## 6. CI 명령

```bash
python tools/audit_source_inventory.py --format summary
python tools/audit_command_evidence_routes.py --format summary
python tools/audit_direct_evidence.py --format summary
python tools/audit_persistence_sinks.py --format summary
python tools/audit_report_semantics.py --format summary
python tools/audit_report_contract_v0534.py --format json
python -m unittest discover -s tests -v
pve-deepaudit --version
```

위 실행을 GitHub Actions `.github/workflows/tests.yml`의 Python 3.11, 3.13 매트릭스가 수행한다. 신규 contract 감사기에서 상위 도메인·필드의 함수 출처 근거가 사라지거나 CLI 보고서의 고정 최상위 키 목록이 달라지면 실패한다. 기존 768 필드에 새로운 정적 키가 생겨도 구형 감사기가 실패한다.

## 7. 향후 해결해야 할 미검증 영역

1. **실물 장비 미검증**: PVE 8/9, PBS ACL/권한/다양한 API 오류 및 SMART USB/SAT/UASP 상태의 실제 원본 자료형을 검증하지 않았다. 운영 명령 실행 승인은 별도의 안전성 검토가 필요하다.
2. **타입 계약 6개 미관찰**: 45개 신규 타입 계약 중 시나리오가 실제 출력하지 않은 선택 필드를 각 생산자의 추가 합성 fixture로 검증해야 한다.
3. **기존 768개 정적 필드의 생산 결과 자료형**: 기존 소스 인벤토리는 유지되지만 구형 768개 자동 테스트는 개별 생산 함수를 모두 실행하지 않는다. 실제 함수 호출의 정상·실패·부분/UNKNOWN 분기를 단계적으로 확대해야 한다.
4. **동적 키 충돌과 권한 맥락**: 등록된 고정 키의 출처 소유권이 외부 데이터에 의해 증명되지는 않는다. 단순 키 일치만으로 정상 판정을 내리지 않도록 데이터 provenance/권한 바인딩 개선이 필요하다.
5. **비-Python 기록 및 외부 실행기**: OS swap, 하위 프로세스와 모델 외부 로그, 서드파티 라이브러리 내부 파일 쓰기는 Python AST만으로 개인정보 안전을 입증할 수 없다.
6. **공식 API 스키마 대조**: Proxmox VE/PBS 버전별 업스트림 응답 자료형은 이번 개발에서 전수 실측되지 않았으며, DeepAudit의 가공형 계약과 직접 동일시해서는 안 된다.

**판정:** 5개 최상위 영역에 타입·정적 출처 계약을 추가했고 실제 프로덕션 CLI의 합성 런타임 값이 영속 보고서와 일치하는 경로를 16개로 넓혔다. 검증된 범위에서 기존 768 테스트를 유지한 채 식별자 자료형 및 게스트 증거 참조 경계의 결함을 수정했다. 실물 장비 및 미실행 생산 함수의 정확성은 아직 입증하지 않았다.
