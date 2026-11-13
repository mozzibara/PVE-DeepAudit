# PVE DeepAudit v0.5.31 — 영속 파일 기록 경로 전체 감사

## 범위 및 결과

- 독립 재검수 기준선: \`main\` @ \`2b3f656a20dd81f5672f01f2bdd057164350c696\` (v0.5.30).
- 생산 Python 모듈: 73개 → 신규 투영 모듈 포함 74개.
- 전역 AST I/O 후보: **32개 호출 위치**, **미분류 0**, **등록표 내 미발견 위치 0**.
- 검사 스크립트: \`python tools/audit_persistence_sinks.py --format markdown\`; CI는 \`--format summary\`.
- 신뢰 수준: **코드 수준 전체 호출 지점 정적 분류**. 32는 런타임 분기 수·테스트 커버리지가 아님. 외부 실행기, 셸 리다이렉션, Python 표준 라이브러리 내부 파일 I/O, OS 스왑 및 실제 PVE 장치에서의 동작은 검증 범위 밖.
- 위험 범주: (1) 쓰기 전 사전 투영 (2) 정적·비민감 (3) 수정 전 투영 부족 (4) 수정 전 원문 기록 가능 (5) 증명되지 않은 외부 기록 (6) 의도적 제외.
- v0.5.30의 \`SafeRunner\` 및 \`record_direct\` 경계와 외부 데이터 읽기 규칙은 그대로 유지한다.

## 전체 32개 호출 지점 모듈별 매핑

하위 호출이 다수일 수 있으므로 표의 «호출 위치»는 \`ast.Call\` 개수이며, \`write_reports\`에서 3개 파일을 생성하는 등 실제 파일 개수와 다르다. 정확한 줄 번호와 각 개별 호출의 분류·출력 위치·권한·보존 정책은 위 스크립트의 Markdown/JSON 출력을 참조한다.

| 모듈 / 함수 | AST 호출 위치 | 입력 출처 | 파일 목적지 / 권한 | 사전 처리 | 변경 / 검증 |
| --- | ---: | --- | --- | --- | --- |
| \`evidence.py\`: \`__init__\`, \`record\`, \`_private_write\`, \`write\`, \`json\` | **12** | 등록된 PVE 명령 응답, 외부 증거, 직접 메타데이터, 테스트 보조 보고서 | \`evidence/NNNN.json\`, \`metadata/<static>.json\`, \`report.json\` / 파일 0600·디렉터리 0700 | 앞단 \`SafeRunner\`·\`record_direct\`; 직접 메타데이터는 strict JSON + \`direct_evidence._project\`, 직접 보고서는 \`project_report\` | **수정**, 새 테스트와 기존 증거/실호스트 모의 테스트 |
| \`reports.py\`: \`write_reports\` | **3** | 내장 수집기·외부 어댑터·운영자 보고서의 JSON/자유 텍스트 | \`report.json\`, \`report.md\`, \`report.html\` / 0600 | \`project_report\` 선행 + 3개 모두 생성 전 렌더링·\`O_EXCL\` | **수정**, 3포맷 비밀 유출 검증 |
| \`ai.py\`: \`_bounded_codex\`, \`analyze\` | **6** | 보고서에서 만드는 AI 입력, Codex 응답과 오류 | 익명 임시 입력 FD, 임시 작업 디렉터리, \`ai-analysis.md\` / 0600 | AI 입력 \`project_report\`; 출력 \`project_ai_result\`에서 코드/상태/증거ID만 허용 | **수정**, 임의 문자열·중복 키·미검증 ID 테스트 |
| \`attest.py\`: \`seal_run\` | **4** | 검증된 보고서 바이트의 SHA-256·HMAC 서명 | \`attestation.json\` / 0600 | \`verify_run\` 선행, 고정 필드·독립 서명키 기반만 기록 | **기존 유지**, 서명·검증 회귀 |
| \`command.py\`: \`SafeRunner.run\` | **2** | 명령 allowlist 응답 및 구조화된 PVE API | \`EvidenceStore.record\` → \`evidence/NNNN.json\` | v0.5.29 \`evidence_routes\` 경계·미등록 경로 차단 | **기존 유지**, 명령 매핑·기능 회귀 |
| \`direct_evidence.py\`: \`record_direct\` | **1** | 9개 생산 모듈의 외부/직접 증거 | \`EvidenceStore.record\` → \`evidence/NNNN.json\` | v0.5.30 강제 사전 투영·실행별 HMAC·bounded JSON | **기존 유지**, 직접 증거 감사 |
| \`cli.py\`: \`scan\` | **1** | 전체 수집·진단 결과 | \`write_reports\` → 3개 포맷 | \`project_portable_report\` + 추가 \`project_report\`, current-run HMAC | **수정**, 모의 스캔·verify CLI |
| \`safeio.py\`: \`read_regular_bounded\` | **1** | 로컬 지정 입력 파일 | **읽기 전용**, 영속 생성 없음 | O_RDONLY·일반 파일·한도·중간 변경 거부 | 분류만, 안전 읽기 테스트 |
| \`config_archive.py\`: \`_file_digest\` | **1** | 기존 구성 아카이브 | **읽기 전용**, 영속 생성 없음 | O_RDONLY·개인 권한·상태 및 digest만 추출 | 분류만, 아카이브 테스트 |
| \`pbs_readonly.py\`: \`_get_json\` | **1** | PBS HTTPS GET 응답 | **네트워크 읽기 전용**, 영속 생성 없음 | GET allowlist 후 \`record_direct\` 별도 사용 | 분류만, PBS 테스트 |
| **합계** | **32** | | | | **미분류 0** |

## 호출 그래프·사전 저장 계약

1. \`cli.scan → SafeRunner.run → [evidence route projector] → EvidenceStore.record → _private_write(evidence)\`
2. \`cli.scan/외부 어댑터 → record_direct → [direct_evidence projector] → EvidenceStore.record → _private_write(evidence)\`
3. \`cli.scan → project_portable_report → write_reports → project_report → JSON/Markdown/HTML → O_CREAT|O_EXCL\`
4. \`EvidenceStore.write/json → strict parse(no duplicate keys/nonfinite) → _project 또는 project_report → descriptor-relative private write\`
5. \`ai.analyze → read_regular_bounded(report) → _prompt(project_report) → Codex read-only contract → project_ai_result → ai-analysis.md\`
6. \`attest.seal_run → verify_run → hash/HMAC of report bytes → static envelope → attestation.json\`

## RED 재현과 GREEN 보완

- v0.5.30 \`redact()\`는 credential 모양이 아닌 임의 자유 텍스트를 통과시킬 수 있었다. 합성 마커로 기존 패턴 탐지의 한계를 재현한다(\`test_legacy_regex_scrubber_misses_opaque_source_data\`). 과거 커밋에서 별도 RED CI 실행을 했다고 주장하지 않는다.
- 최종 영속 경계는 단순 regex 마스킹으로 안전 여부를 결정하지 않는다. 명시적으로 승인된 상태·severity·정수·불리언·SMART 속성 번호·증거 참조·SHA-256을 유지한다.
- 자유 텍스트 \`title/detail/target/source/description/message\`, JSON 동적 키, 불분명한 ID는 실행별 HMAC으로 구조적 join만 보존한다. \`rule_id\`는 **실제 생산 코드에 선언된 정적 리터럴 코드만** 원문 유지; 임의 대문자 코드도 HMAC 처리한다.
- \`evidence_manifest\`의 \`name/category\`만 별도로 취급한다. 이 값은 해당 실행의 \`EvidenceStore.manifest()\`와 정확히 일치할 때만 보존하여 증거 본문과의 무결성 연결이 유지된다. 외부 보고서가 임의의 trusted manifest를 자체 주장해도 통과시키지 않는다.
- \`EvidenceStore.write/json\`의 임의 파일명·경로·일반 원문 출력은 거부한다. 기존 직접 \`report.json\` 작성은 **투영된 보고서**만 허용하여 모의 acceptance fixture와의 호환성을 확보한다.
- AI 결과는 자유 형식의 자연어를 파일에 기록하지 않고, 정해진 관찰 코드와 존재하는 증거 ID만 승인한다. 비구조적 응답은 \`UNKNOWN\`으로 표기한다. 모델이 반환한 문장이 진단 근거로 승격되지 않는다.
- **의도적 UNKNOWN 보정:** portable node HMAC만 있고 원본 노드-권한 맵 조인이 불가능한 경우, 오프라인 \`Sys.Audit\` 자체 증명은 거부한다. TLS·증거 무결성 등 독립적인 검사 결과는 그대로 유지한다.

## 기능 호환성·의도적 스키마 변화

- 보존: 증거 파일의 고정 ID/해시 경로, \`verified\` 참조, SMART 수치/불리언, backup/PBS NULL·UNKNOWN·count, VM/LXC 종류·상태·시도/성공 계수, run마다 동일한 HMAC의 관계, 파일 내 읽기 전용 증거 연결.
- 변경: 공개 가능한 진단 데이터와 추적 가능한 원본은 별도의 in-memory / persistent view로 취급. 보고서 내 임의 free-text 및 동적 JSON 키는 \`value-hmac:\`/\`field-hmac:\`가 될 수 있으며, AI markdown의 원문 설명은 저장되지 않는다. 이전 보고서 이용자에게 schema-aware 호환 처리가 필요할 수 있다.
- **잔여 정확성 위험:** 알려지지 않은 메트릭의 동적 키는 HMAC 처리되어 외부 소비자가 필드 의미를 잃을 수 있다. 소스별 허용목록을 보강할 때, 개인정보 보호를 완화하지 않고 계수·상태값 및 구조적 관계 복원 테스트를 추가한다.
- 모든 영속 파일은 로컬 비공개 작업 폴더에 위치한다. 사용자 셸 자체의 \`>\` 리다이렉션, 외부 Codex 바이너리의 자체 로그·캐시, OS 스왑/파일시스템 저널은 이 파이썬 코드의 기록 지점이 아니다.

## 검증·미검증 경계

- 74개 생산 모듈, **32개 정적 후보 전부 등록**, 미등록·stale 0.
- \`test_persistence_boundary_red_v0531.py\`는 합성 비밀값, URL/Base64/Unicode/JSON 문자열, 비정상 JSON/중복 키, 큰 구조, symlink, HMAC 분리, 보고서 3포맷, AI 결과 형식과 과거 regex 실패를 대상으로 한다.
- Python 3.11·3.13: **745개 unittest 각각 PASS**; AST 분류·CLI mock scan/verify도 PASS ([GREEN CI 43494187327](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43494187327)). 이 실행은 감사 문서 추가 이전의 코드 상태에 대한 확인이다.
- 코드 커버리지 비율 **미측정**; AST 위치 수는 실제 분기/경로 커버리지와 동일하지 않다.
- 실제 PVE 8/9, USB 디스크·SMART, PBS 인증 및 TLS, 외부 Codex 프로세스 내부 로그/임시 흔적, root-owned 시스템 경로, 장시간 보존/백업/복구 실험은 **미검증**.

## 다음 개발 우선순위

1. 소스별 추가 allowlist를 통한 보고서 동적 메트릭 의미 보존의 확장(원문 무조건 유지 금지).
2. AI 결과와 CLI 임시 작업 디렉터리에 대한 OS 수준의 로깅/스왑/보존 정책 점검.
3. 실제 PVE 8/9와 PBS 권한별 모의·운영자가 확인하는 합법적 읽기 전용 진단, 외부 USB SMART 및 저장소 연결 회귀.
4. 원본 파괴 없이 수행할 수 있는 보존 기간·권한 설정, 외부 백업 복사 시 암호화 및 접근 경계 실증.
