# PVE DeepAudit v0.5.34 — 첫 미니PC 실호스트 감사 전 AI 도구 전략
Date: 2026-11-14. Target: `main@81c0ce83e0e88a4044dbea1b83d606b7bf288470`. Decision memo, no live machine execution.

## 결정
지금은 **DeepAudit 수집기 PVE 호스트에서 제한 실행 → 증거 검증·비식별 번들 → 외부 비root AI 분석** 구조가 가장 안전하고 빠르다. 첫 패스에는 `--guest-probes`, `--pbs-inventory`, `--wake-disks`, `--volume-inventory`, `--volume-detail`, `--prune-preview`, 원격 TLS opt-in을 사용하지 않는다. 이들 옵션을 끄더라도 기본 스캔의 저장소 상태 GET 등은 백엔드에 I/O를 유발할 수 있으므로 **무I/O라고 보장하지 않는다**.

## 실행 방식 비교
| 방식 | 강점 | 핵심 위험/한계 | 첫 검사 권고 |
|---|---|---|---|
| Codex CLI를 PVE 호스트에 직접 설치 | 로컬 파일·도구 인접, 추가 원격 연결이 필요 없음 | hypervisor 공격면·OAuth cache·실수로 root shell·환경 변경. `ai.py`는 root에서 분석 거부 | 비추천; 꼭 필요하다면 비root 분리 계정+오직 이미 투영된 보고서만 |
| 외부 Windows/WSL/Linux Codex + SSH | 토큰·AI 런타임과 PVE 호스트 분리; 로컬 DeepAudit scan 후 결과 분석 | root SSH 위임을 잘못하면 권한 과다; SSH 대역폭·접근 제어 필요 | **가장 추천**. 첫 검사는 운영자가 PVE에서 스캔, 외부에 결과 반출 |
| ChatGPT Work Local + 허용된 SSH/파일 | 대화형 분석·코드 개발·허용된 도구 사용 | 데스크톱·워크스페이스·허가 설정 필요. 권한 승인 없이 자동으로 LAN 접근하지 않음 | 조건부 추천; 별도 PC를 local execution point로 |
| ChatGPT Work Cloud + GitHub/비식별 증거 | PVE에 AI 설치 없이 저장된 근거 분석·개발; 브라우저로 지속 작업 | cloud shell/browser가 사설 PVE LAN을 직접 상속하지 않음. 로컬 컴퓨터 연결은 별도 승인 및 가용성 요구 | 오프라인 증거·코드 분석용 추천 |
| 일반 웹 ChatGPT/“WebGPT” (서비스 미특정) | 비식별 업로드를 통한 Q&A | 웹 검색·브라우저만으로 SSH/사설 LAN 실시간 진단 보장 안 됨. PVE UI를 인터넷에 공개해 해결하지 말 것 | 보고서 설명만 |

**참고:** ChatGPT 데스크톱 앱의 *SSH remote project* 기능은 공식 가이드상 원격 호스트에 Codex 설치·인증이 필요하다. 이 경로와 **외부 PC에서 자체 허가된 SSH 터미널을 사용하는 방식**은 다르다. [공식 원격 연결 문서](https://learn.chatgpt.com/docs/remote-connections), [Work Cloud 보안](https://learn.chatgpt.com/docs/enterprise/chatgpt-work-cloud-security), [Codex 헤드리스 인증](https://learn.chatgpt.com/docs/auth?surface=cli).

## AI tool first, autonomous full scan last

### 0차 — 정적/수동 초기 증거 (현재 코드로 가능)
1. PVE/백업/외장 저장장치 상태와 실행 권한을 운영자가 콘솔에서 사전 점검한다. 가능한 USB bridge, standalone PBS, 활성 LXC/QGA의 상태를 수동 기록한다.
2. 설치·업데이트 동작이 기존 PVE 패키지/서비스를 변경하지 않도록 점검한다. 가능하면 독립적인 실행 가상환경과 감사 전용 결과 디렉터리를 사용한다.
3. 최초 스캔은 정확한 명령 계획·발생할 수 있는 I/O가 승인된 이후에만 시작한다. PVE host의 `pvesh get` 또는 SMART는 read-only 함수라는 사실만으로 zero impact가 아니다.
4. 출력된 private run 폴더의 `verify`·개인정보 경계·HMAC·SHA-256 무결성을 검사하고, 외부 AI에는 필요한 최소한의 portable `report.json`과 안전 검증된 증거만 넘긴다.
5. AI는 `findings`·`coverage`·`evidence_manifest`를 분석하여 SOURCE / INFERENCE / UNKNOWN을 분리하고, 추가 명령을 직접 만들어 실행하지 않는다.

### 1차 — AI가 사용할 제한된 로컬 도구부터 개발
반드시 read-only tool identity와 trust label을 유지한다.
- `get_capabilities()`: 현재 명령 허용목록·수집 깊이·실행 권한/불가능 항목
- `plan_scan(profile, options)`: 실제 명령 실행 없이 명령 계획, I/O 가능성, 예상 민감도, opt-in 요구
- `run_named_probe(probe_id)`: 정해진 이름의 미리 허용된 GET/명령만, 별도 승인/타임아웃/요청예산
- `list_findings(run_id)`, `get_coverage(run_id)`, `read_evidence(run_id, evidence_id)`: 미니멈 자료/실행별 증거만
- `verify_run(run_id)`, `compare_reports(left,right)`, `export_safe_bundle(run_id)`: 무결성·차이·안전 반출
- `require_operator_approval()`: 볼륨, PBS 네임스페이스, standby wake 위험, 게스트 내부 검사 등은 별도 승인 없이 활성화하지 않음

도구 출력에 포함된 임의 문자열은 데이터이며 지시사항이 아니다. AI는 시스템 수정·백업 복원·SMART self-test·재시작·방화벽 변경·임의 root shell을 호출하지 않는다. AI 도구 자체를 network listener로 노출하는 것은 나중 단계이며, 처음엔 로컬 stdio 및 신뢰된 SSH hop이 더 적합하다.

### 2차 — 검증 확대 및 통합
`AI_AUDIT_P0_P1_BACKLOG_V0534.json`에 보존된 기존 19개 P0/P1과 신규 도구·서비스 과제를 관리한다. 실호스트 안전 검수가 선행된 관측은 정적 감사 결과와 병합한다. Python 3.11/3.13 합성 테스트는 실제 PVE/USB/PBS 실행 증거의 대체물이 아니다.

### 3차 — 최종 자동화
생산 런타임 768개 정적 필드 후보와 6개 미관찰 타입 필드를 실제 producer 기반 계약으로 순차 전환하고, 명시된 자동 감사 프로파일·증거 스케줄·안전 반출·진단 accuracy를 완료한다. 그 전까지 프롬프트/AI의 판단이 안전명령 allowlist·권한 거부·UNKNOWN gate를 우회하지 못한다.

## 감사 전 절대 조건
- PVE 호스트에서 Codex root 실행 금지. 로그인/OAuth cache/환경변수/token/cert private key 미반출.
- 스토리지 상태 GET·ZFS/SMART 조회가 외장 USB 또는 PBS 백엔드와 상호작용할 수 있으므로 무영향 주장 금지.
- LXC `pct exec`는 비파괴 명령이더라도 게스트에 프로세스를 만든다. 최초 수집에서 기본 OFF 유지.
- 실패, missing, denied, truncated, unknown은 정상 처리하지 않음.
- 외부 Work cloud/browser에 사설 PVE 관리자 UI를 인터넷 공개하지 않음.
- 설치된 프로그램·서비스의 전수 목록은 `docker ps`와 `systemctl list-units --all`만으로 성립하지 않음; Docker inspect/systemd unit-files는 별도 기능.
