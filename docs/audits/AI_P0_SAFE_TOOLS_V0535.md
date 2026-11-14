# PVE DeepAudit v0.5.35 — 미니PC 첫 감사 전 AI P0 도구 보안·정확성 감사

## 기준선

- 시작 `main` 커밋: `325ad8478c0dd440117f49e8eb84dea31e4b323d` (PR #66 병합, Python 3.11/3.13 CI 성공, 1,566 unittest baseline).
- 목표: 실제 하이퍼바이저에 AI/원격 관리 권한을 주지 않고 `plan_scan`(실행 전 안내), `export_safe_bundle`(안전한 증거 전달), 비실행형 읽기 도구 구현.
- 기본 정책: **수집 명령 실행 없음 / 외부 네트워크 없음 / API 쓰기 없음 / 임의 셸 없음**. 모든 실물 PVE/PBS/HDD probe는 후속 별도 운영자 승인까지 미실행.
- 기준 문서: `PRELIVE_AI_TOOL_STRATEGY_V0534.md`, `AI_AUDIT_P0_P1_BACKLOG_V0534.json`; 원본 P0/P1 19개와 추가 17개 후보를 보존.

## 구현·경계

| 기능 | 공개 CLI | 실제 효과 | 보안 경계 |
|---|---|---|---|
| plan_scan | `plan-scan --profile baseline` 또는 `ai-tool plan_scan` | 실행 없이 `command.STATIC`의 고정 명령 후보, 위험도와 조건부 PVE/SMART/스토리지·게스트 흐름을 보여줌 | 허용목록은 현재 코드에서 읽음. **실제 실행 순서/대상 수는 live discovery 전엔 미확정**, 계획은 advisory-only |
| export_safe_bundle | `export-safe-bundle RUN --output-dir ABS_DIR` | 검증된 report.json 및 evidence_manifest로부터 최소화된 단일 0600 JSON 작성 | `verify_run` + 이중 report digest 확인 + 8 MB 읽기 제한; 보고서/증거의 원시 텍스트, `argv`, stdout/stderr, 토큰, 경로, 동적 레이블을 복사하지 않음 |
| get_capabilities | `ai-tool get_capabilities` | 정적 허용 도구 목록 조회 | 셸 및 host 접근이 제공되지 않는다고 명시 |
| get_findings | `ai-tool get_findings --run-dir RUN --limit N` | severity·등록 rule ID·canonical run-local evidence IDs | 등록 ID는 **코드에 존재하는 이름일 뿐** 실제 생산자 인증은 아님. title/detail 및 자유 문자열 제외 |
| get_coverage | `ai-tool get_coverage --run-dir RUN --limit N` | 수치 0, 명시적 status, 참조 ID | 출처 미확인 동적 coverage 키는 `unregistered-area`로만 표시 |
| read_evidence | `ai-tool read_evidence --run-dir RUN --evidence-id 0001` | SHA/상태/종료코드 등 매니페스트 메타데이터만 | 원시 stdout·stderr·명령 인자, 증거 파일 본문은 외부 AI에 미전달 |
| verify_run | `ai-tool verify_run --run-dir RUN` | 해시·참조 로컬 무결성 verdict | 공격자가 보고서+해시를 모두 수정할 가능성은 별도 외부 attestation 없이는 배제 못 함 |

AI 도구는 **새로운 `SafeRunner` 실행 경로가 아니다.** 조사가 더 필요한 경우 현재 버전은 명령을 직접 실행할 수 없고 운영자에게 별도 승인된 명령을 요청해야 한다. `run_named_probe`, 대화형 승인 정책, 호출 감사 로그/추적, MCP listener는 구현하지 않았다.

## 실제 장비 감사 전 잔여 P0

1. **AI-P0-02:** `plan_scan`은 정적 명령 후보 + 동적 경로 분류 제공까지만 구현. 정확한 실기기 명령 목록, 권한, USB·PBS I/O 영향은 실호스트 응답에 따라 변하므로 실행 전 승인용 자동 차단 기능이 필요하다.
2. **AI-P0-03:** `export_safe_bundle`은 로컬 SHA 기반 integrity만 강제. 변조에 대한 독립된 키 기반 `attest` / `verify-attestation`을 실제 반출 정책에 결합해야 한다. 선택 진단 문자열이 무조건 제외되므로 독립 AI가 세부 원인까지 검증할 수 있다고 주장하지 않는다.
3. **AI-P0-01:** 읽기 도구만 구현. 운영자 승인·요청 예산을 붙인 `run_named_probe`는 구현 전이며 이 단계에서 임의 셸로 대체할 수 없다.
4. **AI-P0-04:** tool 호출 감사 추적 및 승인 로그 기능은 별도 미구현.
5. **물리장비:** 단일 호스트/게스트/LXC/USB 2베이 외장 HDD의 actual `pvesh`/SMART/SAT/UASP/PBS 사용성을 본 작업에서 검증하지 않았다. `GET`/standby guard가 무영향을 보장하지 않는다.

## RED/GREEN 및 CI

- RED: `tests/test_ai_audit_tools_v0535.py`를 생산 모듈보다 먼저 추가. 신규 모듈 부재로 CI 실패. 이후 신규 검사에서는 실제 JSON 필드가 아니라 출력 설명에 들어 있던 `stdout` 표기까지 제외하는 테스트 조건을 충족하도록 도구의 설명 문구를 수정 (실제 증거 본문은 원래부터 전송하지 않음).
- GREEN: `tests/test_ai_audit_tools_v0535.py`의 안전한 계획, 알 수 없는 프로파일 거부, 민감정보·동적키·명시적 0·evidence ID, symlink·변조·초과 limit·미등록 도구 거부, 영속 권한 검증.
- `test_source_ast_inventory_v0527.py` / `test_unknown_source_inventory_v0526.py`는 신규 77번째 생산 모듈 `ai_audit_tools`을 infrastructure로 명시 분류.
- `tools/audit_persistence_sinks.py`는 3개 신규 등록 sink class(`os.open`, `os.fdopen`, `handle.write`), 총 **43개 AST 호출 후보**로 확대. 새 파일 쓰기가 이전 39개 허용 경로를 자동으로 상속하지 못함.
- CI Python 3.11/3.13: source AST/command route/직접 증거/영속 sink/보고서 스키마 감사, 전체 unittest, `plan-scan`, AI capability, 합성 `scan → verify → export` 및 AI 조회 CLI smoke.
- 실행된 프로덕션 함수 수와 실기기 검증 건수는 별도 기록하며, 정적 후보 수를 실런타임 증거로 계산하지 않는다.

## 실행 권고

1. 외부 Linux/Windows/WSL/Work 실행기에서 먼저 `plan-scan`과 `ai-tool get_capabilities`를 호출한다.
2. 실제 호스트의 조건부 스토리지/게스트/API GET 위험을 사람이 확인하고 승인하기 전에는 `scan` 실행 금지.
3. 최초 호스트 스캔은 기본 opt-in들을 비활성화한 상태에서 시작하되, **기본 상태 GET도 디스크 I/O 가능**하므로 완전 무영향이라고 소개하지 않는다.
4. 완성된 run을 `verify`로 검증하고 별도 0700 폴더에 `export-safe-bundle`. AI에게는 해당 JSON만 전달하며 실물 경로·원본 evidence 디렉터리는 전달하지 않는다.
5. 자세한 증거가 필요한 경우 읽기 전용으로 검토할 근거를 제안받되, 임의 명령 실행/도커 inspect/VM/LXC 변경 권한을 부여하지 않는다.
