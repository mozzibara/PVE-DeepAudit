# PVE DeepAudit v0.5.30 — 전역 직접 EvidenceStore.record() 호출 전수 감사

## 0. 범위·기준·정책

- 기준: v0.5.29, main commit `58f8bc8bc6fe711d2cad65d6ecc4a033b8994eca`.
- 대상: 모든 `src/pve_deepaudit/*.py`에 존재하는 EvidenceStore `.record()` 직접 호출과, 해당 호출의 `category`, `name`, `argv`, `stdout`, `stderr`, 상태·리턴코드·캡.
- 목표: SafeRunner와 동일한 **원문 in-memory only / 영속 증거 사전 투영** 불변식을 적용. 일반 `EvidenceStore.redact`의 패턴 기반 탐지에 의존하지 않음.
- 원칙: 읽기 전용, 사용자 선택 및 opt-in 경계 유지, 누락 소스의 성공 상태 오판 금지, 개인정보 우선 최소화, 기존 경로 안전 회귀.
- 실제 Proxmox/PBS/장치/게스트/SSL 네트워크에 접근하지 않음. CI는 mock·임시 폴더에서 진행.

## 1. 실제 모든 저장 호출 지점

| 직접 호출 모듈 | 변경 전 직접 호출 | 입력 신뢰 경계 | 사전 투영 경로 |
| --- | ---: | --- | --- |
| `cli.py` | 13 | 외부 보고서, PBS 설정, 백업 정책 및 예외 | `record_direct()` |
| `pbs_readonly.py` | 23 | HTTPS GET 반환, PBS 이름·namespace 및 버전 | `record_direct()` |
| `adapters.py` | 3 | JSON/Lynis/Trivy 사용자 제공 파일 | `record_direct()` |
| `config_archive.py` | 2 | 호스트 설정 아카이브 checksum/stat | `record_direct()` |
| `external_security_adapters.py` | 1 | OSV/Grype/SCAP 파일 | `record_direct()` |
| `osquery_adapter.py` | 1 | 데이터 전용 패키지 목록 | `record_direct()` |
| `compliance_profiles.py` | 1 | XCCDF 프로필 JSON/XML | `record_direct()` |
| `recovery_assurance.py` | 1 | 재해 복구·백업 성공 증빙 | `record_direct()` |
| `management_remote_tls.py` | 1 | 승인된 호스트 대상 TLS 핸드셰이크 결과 | `record_direct()` |
| **합계** | **46** | **9개 생산 코드 모듈** | **46개 모두 사전 투영** |

별도 신뢰 경계:
- `command.py`의 `SafeRunner` 저장 호출 2개는 v0.5.29의 닫힌 명령→투영 등록표를 계속 사용한다.
- `direct_evidence.py`에 있는 유일한 `store.record()`는 **추가된 공통 사전 투영 후의 최종 영속화 지점**이다.
- 이 외의 직접 `.record()` 호출은 정적 AST 감사에서 **0개**로 검증됐다.

## 2. 개인정보 사전 투영 설계

신규 `src/pve_deepaudit/direct_evidence.py`의 핵심 계약:

1. category와 operation의 조합을 닫힌 7개 카테고리 정책(`CATEGORY_OPERATIONS`)에서 검사한다. 잘못된 카테고리 또는 PBS GET을 임의의 어댑터로 위장하는 조합은 저장 전에 거부.
2. 정확한 안전한 고정 증거 이름만 그대로 사용한다. 파일/namespace/대상별 동적 증거 이름은 실행별 32바이트 HMAC 키로 `direct-hmac:` 형식으로 투영한다.
3. 저장 argv에는 사전 허용된 작업 계열 1개와 `projection=direct-evidence-v1`만 기록한다. URL, 로컬 파일 경로, 내부 서버명, 계정, datastore/namespace, 오류 원문은 저장하지 않는다.
4. 성공 stdout의 JSON은 최대 중첩 깊이와 객체·배열 수량 상한을 적용해 모든 키·값을 재귀 투영한다. **명시적으로 허용된 스키마 필드명만 보존**한다. 알 수 없는 필드명·임의 문자열은 HMAC. 숫자·불리언·null, 유효한 SHA-256 무결성 식별자 및 제한된 안전 상태값은 보존한다.
5. 기존 Lynis/Trivy/일반 어댑터의 `source_sha256=...; size=...` 형식도 보수적으로 파싱하여 체크섬, 숫자 카운트, 정해진 형식의 버전·완료 여부를 유지한다. 파싱할 수 없는 원문은 최소 opaque envelope만 저장한다.
6. 모든 오류 stderr는 내용 대신 고정된 메시지만 저장한다. 실제 원문 stdout/stderr는 반환 객체의 `_stdout`, `_stderr`에 한시적으로 보존하며 증거 JSON·manifest에서는 제외한다.
7. JSON과 이미 투영된 문자열의 길이가 저장 캡을 초과하면 잘려서 잘못된 JSON이 저장되지 않도록 별도의 `interpreted=false` 최소 envelope를 저장한다.
8. 외부 보고서 import 실패의 `str(exc)` 원문이 최종 보고서 `detail`·`error`에 복사되는 세 경로를 제거하고 상수 오류 설명으로 대체한다.

**정확한 의미:** 캡슐화된 opaque JSON에서 `status=ok`는 해당 데이터 소스 호출이 성공했다는 뜻이지, 모든 하위 진단 자료가 유효하거나 복구 검증되었다는 뜻이 아니다. `interpreted=false`를 반드시 함께 해석한다.

## 3. RED → GREEN 증거 및 회귀 평가

초기 RED 테스트 `tests/test_direct_evidence_boundary_red_v0530.py`:
- 기존 소스의 직접 저장 호출 46곳은 공통 투영 없이 존재했다.
- 입력한 외부 어댑터 이름이 증거 `name`과 `argv`에서 원문으로 확인됐다.
- `stdout`에 임의 JSON 필드·문자열·stderr·동적 장치 이름을 넣었을 때, 패턴 기반 후처리만으로는 임의 민감 식별자를 안전하게 분리할 수 없었다.

GREEN 후:
- 9개 모듈/46개 호출 모두 `record_direct`를 통과하도록 변경.
- 7개 카테고리×허용 operation의 합집합, 미등록 조합, HMAC 실행별 분리, 오류 메시지, 비정형 stdout/JSON, 중첩 임의 키/문자열, 중복 JSON 키, cap 초과, 기존 checksum·숫자 지표 보존 테스트를 추가.
- `tools/audit_direct_evidence.py`는 전체 생산 코드의 Python AST를 스캔해 등록된 46 호출, SafeRunner의 2곳, 공통 투영기의 1곳을 각각 분류한다. 새로운 직접 `.record()` 또는 호출 수 변동은 CI에서 실패하여 명시적 재감사를 요구한다.
- Python 3.11/3.13 `unittest`, `compileall`, 정적 함수/분기 인벤토리, 모든 허용 명령→증거 투영 인벤토리, CLI 스모크와 unprivileged scan을 CI에서 수행한다.

검증 명령:

```bash
python tools/audit_direct_evidence.py --format summary
python tools/audit_direct_evidence.py --format json
python tools/audit_direct_evidence.py --format markdown
python -m unittest discover -s tests -v
```

## 4. 진단 기능과 보안 간 호환성

- 실제 수집 및 분석 코드는 종전과 같이 메모리에서 응답을 처리한다. 외부 어댑터의 무결성 SHA-256, 항목 수, Lynis hardening index, 명시적 PBS/스토리지 숫자 상태는 제한된 스키마 내에서 유지한다.
- 일부 저장 stdout의 자유 텍스트·사전 정의되지 않은 JSON 문자열/키·저장 name/argv는 더 이상 원문과 호환되지 않는다. 증거 파일을 직접 파싱하는 다른 도구는 변경된 schema를 확인해야 한다.
- 소스 파일 SHA-256은 검증 용도로 기존과 같은 digest 형식을 저장한다. 이 체크섬은 데이터 일치 여부를 서로 비교할 수 있는 안정적 식별자이므로 **비밀 값의 무조건적 익명화 증명이나 완전한 비연결성을 보장하지 않는다**.

## 5. 남은 엄격한 한계

1. AST로 인벤토리화한 46곳의 정확한 호출 지점과 공통 경계는 검증했지만, 외부 라이브러리의 반사(reflection), monkeypatch, native 계층 및 발생 가능한 모든 런타임 분기까지 검증했다는 뜻은 아니다.
2. `EvidenceStore.write()`, `EvidenceStore.json()` 또는 `reports.write_reports()`처럼 `.record()` 이외의 직접 파일 기록 경로는 별도 감사 범위이다.
3. 외부 보고서가 반환하는 자유 형식 finding title/detail, 어댑터 metadata 및 종합 보고서의 기타 사용자 제공 문자열은 일부 단순 비밀정보 정규식 기반 처리에 의존한다. **이번 작업만으로 모든 외부 보고서 내용의 개인정보 완전 비식별화를 주장하지 않는다.** 다음 차수에서 report/write 전체 sink를 점검해야 한다.
4. 입력 JSON의 유효성을 검증하지 못하면 `interpreted=false` envelope가 남으므로, 해당 응답에 근거한 성공/정상 판정을 하면 안 된다. 스키마가 축소된 내용에 의존하는 써드파티 parser도 보완할 필요가 있다.
5. Proxmox/PBS/스토리지 플러그인의 실제 GET 동작, USB HDD standby, 하드웨어 안전성, 백업 복원 무결성은 이번 mock CI로 입증되지 않는다.

## 6. 다음 안전한 확장

- `EvidenceStore.write/json`, 보고서 JSON/Markdown/HTML, external adapter metadata와 사용자 제공 finding title/detail을 포함한 **전체 영속 파일 기록 sink**를 AST와 실데이터 모의 fixture로 매핑.
- 외부 데이터 스키마별 수동 양방향 보고서 투영 작성, 암호문·URL/경로·Unicode/다중 인코딩 기반 악성 데이터 속성 테스트.
- 개인정보 노출 방지와 진단 정확도 사이의 정량적 필드 손실표 및 `UNKNOWN` 의미 회귀 분석.
