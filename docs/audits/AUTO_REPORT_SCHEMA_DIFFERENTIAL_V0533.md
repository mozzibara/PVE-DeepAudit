# PVE DeepAudit v0.5.33 — 전체 보고서 생산자 소스 스키마 및 자동 Differential Test

## 1. 검증 범위와 정확한 주장

- 시작 기준: `main` @ `6b26000d9e487acc9b5c013b0204f1eb80cbf6a1`, v0.5.32, [CI 43501914514](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43501914514).
- 기본 실행 원칙: **읽기 전용, 비권한 합성 데이터, 원본은 메모리에서만, 영속 저장 전 비식별화, UNKNOWN/0 구별, 회귀 테스트 불변식 유지**.
- 기존 v0.5.32의 6개 부분적 metric-name 매핑을 보존하면서 **현재 CLI 보고서가 조립하는 27개 메트릭 영역 전부 + `topology`·`network_topology` 두 영역**을 등록.
- 위 29개 영역의 소스 생산자 **31개 Python 모듈**, 필드별 **768개 개별 자동 생성 테스트**. 스키마 도입으로 생산 모듈 총 **75개** (기준선 74개).
- 768은 *소스에서 정적 AST로 입증된 필드 후보* 수치다. Python 런타임 브랜치 수, 실행 커버리지, 공개 가능한 자연어 총량, 정상 장비에서 실제 출력되는 필드 수가 아니다. 원격 PVE/PBS와 HDD 실물에서 모든 수집 분기를 실행한 것은 아니다.
- 실질적인 런타임 경로 검증은 별도로 **격리된 synthetic-inert runner로 실제 `cli.scan()`와 생산 분석기·보고서 저장 과정을 실행**한 결과다. 모든 외부 subprocess 및 socket 호출은 테스트 중 금지한다.

## 2. 전체 보고서 도메인 분류 (29)

| 영역 | 포함된 CLI 보고서 메트릭 |
|---|---|
| 물리·스토리지 | `disks`, `storages`, `mdraid`, `storage_correlations`, `volume_references`, `smart_model_assurance` |
| VM/LXC·자원 | `pressure`, `vcpu_allocation`, `lxc_mounts`, `docker`, `system_counters` |
| 클러스터·네트워크·보안 | `cluster`, `resilience`, `network_policy_assurance`, `root_token_policy`, `tfa_principal_coverage`, `management_tls_remote` |
| 백업·복구·PBS | `backup_proof_chain`, `guest_backup_log_samples`, `backup_schedule_assurance`, `recovery_assurance`, `pbs_readonly`, `backup_history_quality`, `backup_expectations` |
| 외부 데이터·운영 | `host_config_integrity`, `osquery_packages`, `compliance_profiles` |
| 관계 그래프 | 최상위 `topology`, `network_topology` |

`summary`, `findings`, `coverage`, `adapters`, `evidence_manifest`의 기존 필드 투영·무결성 검사·저장 정책은 **그대로 유지**한다. 이번 768개 자동 생성 테스트의 도메인 수에는 이 다섯 최상위 엔벌로프가 포함되지 않는다. 이미 존재하는 해당 계층의 보안 테스트가 계속 실행되지만, 그 다섯 계층의 모든 동적 브랜치를 전수 실측했다는 뜻은 아니다.

## 3. 실제 코드와 대조하는 스키마 생성·승인 구조

```text
src/pve_deepaudit/cli.py (실제 metric dict 리터럴)
    └── 27개 메트릭 도메인 확인
각 생산 분석기 31개 소스의 AST.Dict / 서브스크립트 쓰기
    └── 고정 필드명 후보 수집 → 소스 AST와 1:1 검증
reviewed registry (JSON 데이터 파일 2개, Git 버전 관리)
    ├── metrics.* (27)
    └── topology / network_topology (2)
          │
          ├─ source registry validator: 새로운 키/누락 도메인 → CI 실패
          ├─ production project_report(): 등록된 구조적 키만 원문 유지
          └─ unittest dynamic generator: 각 필드의 숫자·상태·개인정보 확인
```

신규 파일:
- `src/pve_deepaudit/semantic_registry.py`: 두 파일의 정적 레지스트리를 크기·중복키·필드명·소스 선언과 함께 제한적으로 로드. 원격 파일·동적 파이썬 실행 사용하지 않음.
- `src/pve_deepaudit/data/report_source_schema_v0533_a.json`, `report_source_schema_v0533_b.json`: 도메인·생산 모듈·검토된 키 목록. 배포 패키지에 포함되는 데이터 파일.
- `tools/audit_report_semantics.py`: 실제 생산 코드 AST와 선언된 도메인·필드 키, CLI 보고서 도메인 이름을 매번 비교. 등록 누락·소스에서 입증되지 않은 필드 모두 실패 처리.
- `tests/test_auto_report_field_differential_v0533.py`: 768개의 테스트 메서드를 원본 스키마에서 동적 생성, 정적 소스와 런타임 모의 보고서 경계를 별도 검사.
- `portable_persistence.py`: 출처별 구조적 키 인정 경계를 29개 등록 영역으로 확장. 문자열·동적 식별자·알 수 없는 값에 대한 보호는 유지. 토폴로지의 노드/edge 참조는 공통 실행별 HMAC 도메인에서 연결되도록 보완.

**핵심 불변식:** *정적 생산 코드에 출현한 키라는 사실은 필드 이름의 구조적 의미를 증명하는 근거일 뿐, 그 값의 공개 허가가 아니다.* 임의 원문 문자열은 계속 비식별화된다. 올바른 상태·숫자·Boolean·실행 증거 참조만 정의된 정책에 맞게 유지한다. `vmid`·`ctid`·`owner_vmid` 등 식별자는 수치라도 실행별 HMAC 대상이다.

## 4. RED → GREEN 실험

| 단계 | 재현 / 수정 | 검사 |
|---|---|---|
| 정적 후보 추출 | 최초 814개 후보 중 46개는 딕셔너리 출력 키가 아닌 값 문자열 등이었음. 정규표현식만으로는 출처가 부족함 | [RED 43504792654](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43504792654): 입증되지 않은 필드 거부 |
| 실제 AST 근거로 재정리 | 29개 도메인에서 소스에 존재하는 필드 **768개**, 누락 0·출처 미확인 0 | [Audit 43505010316](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43505010316)에서 스키마 감사 자체 통과 (기존 테스트 회귀는 후속 수정) |
| 수치/상태 자동 Differential | 비정상 상태 문자열은 정해진 `UNKNOWN`, 임의 자유 문자열은 HMAC. 필드별 값 검사 규칙 분리 | [RED 43505182427](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43505182427): 자동 테스트에서 정확성·보안 불일치 발견 |
| 영역 경계 독립 검증 | 기존 v0.5.32의 출처 범위 호환성을 유지하면서, 최상위에 출처를 가장한 키가 놓여도 권한을 확대하지 않도록 조건식 수정 | [RED 43505288359](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43505288359) → 후속 GREEN |
| 전체 필드 회귀 | Python 3.11·3.13에서 **1,533 tests PASS**, 768개 소스 필드 테스트 포함 | [GREEN 43505490398](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43505490398) |
| 실제 출력 경로 | subprocess 및 socket 사용을 차단한 채 `cli.scan()`에서 계산된 메트릭, 사전 보고서, 영속 JSON을 비교. 보고서 무결성 검사도 실행 | [GREEN 43505769254](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43505769254): **1,534 tests × Python 3.11/3.13 PASS** |

## 5. 자동 필드별 테스트의 정확한 성격

**소스 기반 자동 테스트 768개**는 각 등록된 필드마다 서로 독립적으로 다음을 확인한다.

1. 실제 생산 소스 AST와 정확하게 연결된 필드명인가?
2. 등록된 출처 아래에서 구조적 필드명이 `field-hmac:`로 훼손되지 않는가?
3. 정수 0은 식별자가 아닌 한 0으로 유지되는가? 숫자형 VMID처럼 식별자인 경우 HMAC으로 변경되는가?
4. 패턴 없는 가상의 민감 문자열은 영속 객체에서 제거되는가?
5. 상태값의 불명확한 문자열은 정상으로 승격되지 않고 `UNKNOWN`으로 분류되는가?
6. 한 단계 중첩된 미등록 필드는 별도로 익명화되고, 등록된 하위 키는 사라지지 않는가?

**런타임 기반 모의 테스트**는 별도이며, 실제 보고서 조립 코드를 거치는 경로에 대해 입력 메모리의 보고서와 영속 JSON을 비교한다. 이 테스트는 고의로 모든 외부 명령과 네트워크를 차단하므로, *명령 미수집·UNKNOWN 분기에서 생산 함수가 실제로 만든 값*의 호환성 증거만 제공한다.

**토폴로지 Differential Test**는 같은 블록 장치의 `nodes[].device`와 `edges[].from`, 동일 네트워크 브리지의 `interfaces[].name`, `edges[].from`, `guest_links[].bridge`가 실행 내 동일한 가명으로 연결되면서 실행 간 HMAC이 달라지는지 검사한다.

세 보고서 포맷에 대한 개인정보 부재와 수치·UNKNOWN 보존도 검증한다. `EvidenceStore` 기존 SHA-256 링크·정규형 증거 ID·기존 매니페스트 검증을 변경하지 않는다.

## 6. 정적 후보, 실제 분기, 개인정보 경계의 분리

| 측정 대상 | v0.5.33 현재 상태 | 해석 제한 |
|---|---|---|
| 정적 소스 의사결정 지점 | `tools/audit_source_inventory.py`에서 별도 출력 | 전체 코드 실제 실행률을 뜻하지 않음 |
| AST 영속/외부 실행 후보 | **39개** (기존 등록 총수 유지, 미분류 0) | subprocess 내부 파일 I/O·OS swap은 여전히 미증명 |
| 소스 기반 스키마 필드 후보 | **768개**, 29개 영역 | 모든 정상/실패/부분수집 런타임 분기에서 출력된 필드 수가 아님 |
| 필드별 자동 Differential 테스트 | **768개 독립 unittest** | 인위적 숫자/문자열 값으로 수행하므로 모든 실제 API 타입을 증명하지 않음 |
| 테스트 전체 | **1,534개 × Python 3.11/3.13** (문서 작성 시점 GREEN) | 런타임 브랜치 커버리지 백분율 미측정 |
| 격리 모의 분석 | 실제 `cli.scan()` 분석·사전 보고서·영속 출력·verify 완료 | 합성으로 모든 수집을 unavailable 처리하므로 실측 수집 정확도는 주장하지 않음 |
| 개인정보 보안 | 합성 임의 식별·원문·그래프 간 join 등 검증된 경계 | 외부 Codex 로그/캐시, 서드파티 write, PVE/PBS 운영 환경은 별도 감사 필요 |

## 7. 실행 명령

```bash
python tools/audit_report_semantics.py --format summary
python tools/audit_report_semantics.py --format json
python -m unittest discover -s tests -p 'test_auto_report_field_differential_v0533.py' -v
python tools/audit_persistence_sinks.py --format summary
python -m unittest discover -s tests -v
pve-deepaudit --version
```

전체 테스트와 별도로 `.github/workflows/tests.yml`의 Python 3.11·3.13 매트릭스에서 스키마 감사기를 필수 단계로 실행한다.

## 8. 남은 위험과 다음 검증 우선순위

1. 정상 PVE 8/9·PBS 응답을 이용한 **구체적인 타입·자료형별 실출력 분기 검증**, 잘못된 상태값의 UNKNOWN 전환, SMART 제조사별 값, USB/SAT/UASP, VM/LXC 설정과 pending 조회. 합성 데이터만으로는 미증명.
2. CLI 외부에 공개된 `findings`, `coverage`, `summary`, `adapters`, `evidence_manifest`의 모든 동적 자료 흐름은 v0.5.31/32 보안 테스트와 `verify_run` 무결성 검사를 유지하지만, 이번 768개 필드 자동 생성 범위 밖이다.
3. 소스 AST의 고정 필드명에 기반한 등록은 실제 데이터 타입·허용 상태코드의 완전한 스키마가 아니다. 장래에는 PVE/PBS 공식 필드 타입별 JSON Schema 및 런타임 branch oracle을 추가해야 한다.
4. 도메인 내부 동적 키가 우연히 등록된 정적 필드명과 같아도, 구조적 키 자체는 보존될 수 있다. 외부 데이터의 숫자·상태가 검증된 장치 건강을 의미한다는 보증은 없다. 수집 출처와 권한 증거를 별도로 검사한다.
5. 외부 Codex/서드파티 실행기 내부 영속 저장, 런타임 monkeypatch, OS 스왑·파일시스템 로그, 장기 보존 정책은 현재 Python 소스 AST나 테스트만으로 안전성을 입증할 수 없다.

**결론:** 27개 CLI 메트릭 생산자와 두 관계 그래프의 고정 필드를 소스에 연결하고, 변경 시 회귀를 강제하는 자동 Differential 체계를 구현. 단, 모든 실제 장비/명령/권한 분기의 전체 진단 정확성이나 전역 개인정보 비유출을 증명했다는 주장은 하지 않는다.
