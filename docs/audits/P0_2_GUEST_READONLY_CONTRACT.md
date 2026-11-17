# P0-2 — 게스트 내부 읽기 전용 수집 계약 (Issue #81 / PR #88)

**변경 심사:** `ACCEPT_PREDEVELOP`. 근거: `PROJECT_CHARTER.md` §2(3) 게스트 내부 패키지/런타임/서비스/컨테이너, §3 게스트별 상세 보고서 입력, §4-A 사전 개발 가능한 고정 수집기. 본 변경은 **비특권 단일 게스트 로컬 수집 코드**이며 실장비 증거가 아니다.

## 기존 경계 재사용

- `guest_readonly_collector.collect_guest()`는 실행자 비특권(루트·SSH_ORIGINAL_COMMAND 거부), 개별 게스트의 승인된 영역만 조사한다.
- `guest_evidence_import._summarize()`가 원본 스키마를 검증하되, `EvidenceStore.json()`에는 출처 상태/개수/실행별 HMAC 참조만 저장한다. 상세 자료가 운영자 전용 게스트 로컬 `0600` 파일 외부로 자동 유출되지 않는다.
- 기존 `_fixed_run()`와 `bounded_capture()`의 고정 인수, timeout 8초, 명령 결과 최대 4MB, 부분·거부 상태를 유지한다. 패키지 관리자 변경/업데이트/설치, 프로젝트 스크립트 실행은 없다.

## OS 패키지와 Python

- dpkg-query: 설치 표시 `ii`만 세고 모호한 조건·대체 의존성은 `dependency_constraints_partial`로 둔다.
- RPM: `rpm -qa --qf` 고정 인수만 허용하며 정확한 이름·버전/릴리스·아키텍처만 추출한다. RPM 의존성 완전성은 주장하지 않는다.
- APK: `apk info -v`의 `name-version-rN` 버전 경계를 보수적으로 분리한다. 불명확한 형식은 `malformed`와 `partial`로 취급한다.
- Python: 현재 인터프리터 및 명시적으로 승인된 최상위 검색 루트(최대 8개)의 바로 아래 한 단계만 검색한다. venv 최대 16개, 인터프리터/venv별 배포판 정보 상한 유지. pipx는 명시된 `pipx/venvs` 레이아웃의 일반 venv를 `pipx-NN`으로 표시하며 pipx 앱 실행·개인 경로 출력이 없다.
- Conda: 승인된 후보의 symlink 아닌 `conda-meta/*.json`만 비특권 `O_RDONLY|O_NOFOLLOW`로 읽는다. 각 16KiB, 최대 5000 항목. 이름·버전만 `conda-NN` 패키지로 투영; URL/채널/토큰/설치 prefix/빌드 스크립트·shell 명령은 저장하지 않는다. 의존성·직접 설치 여부는 `unknown`으로 남긴다.
- 승인 범위 밖·symlink·초과한 탐색·불완전 환경은 성공/빈 인벤토리로 해석하지 않는다. `venv_search_limited=True`를 계속 보전한다.

## systemd

- 정확히 `list-unit-files --type=service|timer`, `list-units --type=service|timer`의 이미 등록한 `systemctl` 비변경 조회만 실행한다.
- 각 영역의 `observed/unavailable/timeout/truncated`와 독립 설치·런타임 목록, 실패한 unit 이름을 구분한다. 서비스만 관찰되고 타이머가 실패하면 전체를 `partial`로 판정한다.
- 활성 유닛이 있다고 대응 패키지가 사용 중인 것으로 단정하거나, 보이지 않는 유닛을 미설치로 확정하지 않는다. 이는 P0-3의 관측/의존성 의미론에서 따로 판단한다.

## Docker 고정 GET 전용 수집 계약

- 기존 **운영자가 별도 제공해야 할** 루트 소유 `/run/pve-deepaudit/docker-readonly.sock`만 접근한다. 소켓의 root UID·타입, 소켓의 world 비허용, 부모 디렉터리의 root UID/쓰기 권한을 검사한다. `/var/run/docker.sock` 직접 사용, docker group, Docker CLI, 임의 host/URL/argv는 없다.
- 허용 경로는 **정확히 네 가지**: `GET /images/json?all=1`, `GET /containers/json?all=1`, `GET /volumes`, `GET /networks`.
- 컨테이너별 64자 해시 ID, 이미지 ID, 열거형 상태, **볼륨 이름·네트워크 이름의 관계** 및 고정 Docker Compose 라벨(`project`, `service`)만 보관한다. env, inspect, exec, secrets, port, IP, bind source, mountpoint, 임의 label은 모두 무시한다.
- 5초 소켓 타임아웃, HTTP 200/Content-Length 엄격 일치, 중복 헤더/JSON 키 거부, chunked/비정상 메시지 거부, 2MB 바이트 상한, 목록 최대 1000개 및 컨테이너당 연결 최대 64개. 응답이 누락되면 0건 관찰 성공으로 간주하지 않는다.
- **중요:** 본 저장소의 GET 클라이언트 제한이 Docker 데몬에 연결된 외부 프록시 자체의 권한을 강제하지는 않는다. 독립적으로 검증된 **실제 GET-only 프록시 설치/운영·POST/DELETE/exec 차단**은 P0-5의 운영·신뢰경계 선행조건이다. 이 PR로 루트 프록시 구현·배포/관리 권한을 승인받았다고 판단하지 않는다.

## 증거 및 수락 기준

- 중앙 P0-1 projector는 기존 네 영역(OS/Python/systemd/Docker)뿐 아니라 Docker 네 경로(`images`, `containers`, `volumes`, `networks`)의 각각 `observed/partial/not-collected/unknown`을 독립 보존한다.
- 신규 테스트 `tests/test_guest_readonly_p0_2.py`: 합성 pipx/Conda, symlink, 비밀 채널/경로, 서비스/타이머 상태, 실패, fixed GET 불변성, 컨테이너 이미지/볼륨/네트워크/Compose 관계, 중지된 컨테이너, 무효 응답/초과/중복 JSON, 프록시 소유자 거부, 중앙 개인정보/UNKNOWN 호환성.
- 전역 회귀/보안 AST 감사와 Python 3.11·3.13 Actions GREEN인 PR만 병합한다. `AGENTS.md`, `PROJECT_CHARTER.md`, 보호된 신뢰 정책은 수정하지 않는다.
- P0-2의 **소스 수락**과 **실제 게스트 신원·운영자 전용 GET-only proxy의 독립 검증**을 분리한다. 실장비 수집·프록시 구축·미니PC 설치는 `NOT_ASSESSED / BLOCKED` 유지. P0-G #79 및 P0-3~P0-6 선행조건 미완료.
