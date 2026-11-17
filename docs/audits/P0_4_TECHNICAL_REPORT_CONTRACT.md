# P0-4 — 개인 운영자 전용 호스트·VM/LXC·서비스 기술 보고서 계약

- **대상:** Issue #83; 변경 분류 **ACCEPT_PREDEVELOP**.
- **상위 계약:** `docs/PROJECT_CHARTER.md` §2(1~6), §3, §4-A. 기존 `reports.py`, `portable_persistence.project_report`, P0-1 `guest_evidence_import._summarize`, P0-2 `guest_readonly_collector`, P0-3 `build_guest_package_input / assess_guest_packages / safe_guest_package_summary`를 재사용한다.
- **개발 단계:** SOURCE_READY / SYNTHETIC_VERIFIED는 *최종 3.11/3.13 CI 모두 통과한 HEAD*에 대해서만 승인한다. 합성 보고서와 실제 단일 노드 Proxmox 현장 검증은 별개다.

## 구현·데이터 흐름

1. 운영자가 별도로 승인·검증한 단일 PVE 호스트 보고서와 게스트별 P0-2 상세 데이터가 **메모리**에서 `build_technical_bundle(host_report, guest_payloads, secret, now, package_inputs=None)`로 전달된다. 본 API는 접속·수집·명령 실행·출처 서명/전송 검증을 수행하지 않는다.
2. 호스트 보고서는 기존 `project_report` 허용목록·실행별 HMAC으로 **먼저** 투영된다. VMID/노드/설정/진단 메트릭은 기존 프로젝터의 개인정보 경계를 따른다. 원본 PVE 인벤토리와 각 상세 게스트 입력은 실행 중에만 결합한다.
3. P0-1의 `_identity` 및 `_summarize`가 게스트 타입·VMID·시각·구조·수집 출처별 상태·중복 패키지를 검증한다. 호스트 인벤토리에 없는 게스트, 중복 VMID, 누락/위조된 매니페스트 증거 참조, 중지된 게스트의 현재 상세 자료는 거부한다.
4. P0-2의 정확한 설치 패키지 버전·Python 환경(venv/pipx/Conda)·systemd 서비스/타이머·Docker 컨테이너/이미지/볼륨/네트워크/Compose 메타데이터를 게스트별 **비공개** 문서로 표현한다.
5. P0-3의 `assess_guest_packages`에서 직접/전이/역의존성과 선택적·대체·플랫폼 미확정 간선, 사용 증거, 외부 취약점 공지 **주장**을 구분한다. 선택적인 외부 `package_inputs`는 **해당 게스트의 P0-2 패키지 식별자와 설치 버전 전체가 정확히 일치**하고 `inventory_complete=False`, `direct=unknown`이어야만 수용한다. 외부 서비스/스캐너 주장은 `external-unverified`를 벗어나지 않는다.
6. `system.json/.md`, `host.json/.md`, `guests/*.json/.md`, `services/*.json/.md`와 Mermaid 연결도를 생성한다. 참조가 확인되지 않은 스토리지·네트워크·백업은 `status=unknown`, 빈 인벤토리는 `null`(미수집)로 구분한다. 기존 PVE pending/runtime 값은 이미 허용목록으로 투영된 인벤토리에서만 가져온다.

## 영속 저장 및 외부 반출 경계

- 새로운 `write_technical_bundle`는 **기존 소유자 전용 디렉터리 0700**에서만 실행되며, 운영자 상세 파일 0600, 신규 하위 디렉터리 0700, `O_EXCL|O_NOFOLLOW` 쓰기를 요구한다. 경로 충돌·기존 파일 덮어쓰기·일반 공유 디렉터리 쓰기를 거부한다. 사용자가 전달한 raw stdout/stderr, 토큰, 인증키, 임의 개인 파일 내용 저장 불가.
- 문서는 **운영자 전용**이다. 전체 `system.json`에는 게스트 이름·패키지 이름/버전·서비스·의존성·관계가 있으므로 **GitHub/외부 AI에 업로드 금지**.
- `external_summary`만 비식별 집계 수치·기존 `project_report`의 **실행별 HMAC 식별자**를 담는다. 개별 패키지/서비스 이름, 버전, 원문 CVE, IP, 원본 VMID, raw 게스트 관측을 외부 출력하지 않는다.
- 영속 쓰기 AST 감사의 신규 4개 호출 지점(`os.open`, `os.fdopen`, `output.write`, `dest.mkdir`)은 `tools/audit_persistence_sinks.py`에 명시적으로 등록해 생산 모듈 86개/예상 쓰기·읽기/동적 호출 95개를 검수한다. AST PASS는 런타임 모든 경로·외부 플러그인에 대한 보증이 아니다.

## 의미론·정확성 한계

- `installed` ≠ 사용됨, systemd 활성 ≠ package 실사용 증명, Docker 컨테이너 실행 ≠ 모든 네트워크/데이터 정상. 외부 `verified-file-owner` 문자열도 독립 수집기 재현이 없으므로 **reported-runtime-use**에 불과하다.
- 미관측 서비스 ≠ 미사용, 시간 초과/부분/중지 게스트 ≠ 패키지 0건, 네트워크 리스너 ≠ 인터넷 접근 가능, 백업/스냅샷 ≠ 실제 복원 성공.
- `CVE reported-affected-unverified`, 원본 HMAC·SHA-256 일치, 정상 버전 비교는 실제 공식 발행자 인증 또는 백포트/패치 확인이 아니다. P0-3 미지원 Debian/RPM/APK 버전 문법은 UNKNOWN이다.
- 서비스별 호스트·게스트 연결은 **보고된 관계**이고 권한·통신·스토리지/볼륨·백업 상관성은 추가 근거가 없는 한 UNKNOWN이다. 실제 P0-1 서명 바인딩, P0-5 신뢰 통합 및 P0-6 최종 오프라인 전체 파이프라인 테스트가 남는다.

## 검증 및 수락 규칙

- RED: `tests/test_technical_reports_p0_4.py`를 먼저 추가한 커밋 `f85e954aae73d4b54d0f2a9156ca5bd7df452592`, [Actions 44036767949](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44036767949) 실패로 누락 재현.
- 기본 GREEN: 커밋 `f2f57b167b3f3a3dc3421dab89cf0b7112d918b7`, [Actions 44037446270](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44037446270) 성공. 이후 Markdown/P0-3 입력 연결/추가 부정 테스트의 최종 HEAD CI는 별도 검증.
- 수락 테스트: 혼합 VM/LXC, stopped/not-collected, 동명 패키지 다른 버전/환경, Python epoch 버전, systemd와 Docker 상태 차이, 외부 advisory claim/선택적 의존성 UNKNOWN, PVE config/pending, 누락/가짜 증거, 중복/교차 게스트·비밀 필드·패키지 바꿔치기, 외부 최소화 결과, 개인정보 안전 출력·파일 권한, 전체 이전 P0-1~P0-3 회귀, AST 및 Python 3.11/3.13 CI.
- *EVIDENCE_DEPENDENT*: 실제 호스트/게스트 출처·키/nonce, Docker 운영 프록시 자체 GET-only 차단, 독립 PVE/게스트 상태 및 보안 공지 신원·백포트·실패 복원 검증. 최초 미니PC 설치 **NOT_INSTALLED / BLOCKED**.
- P0-G #79 독립 관리자 Ruleset·별도 검증기 운영 활성화 필요. 조회 결과 Rulesets `[]`, main `protected=false`. 코드 병합은 관리자 강제 보호 완료를 뜻하지 않는다.
