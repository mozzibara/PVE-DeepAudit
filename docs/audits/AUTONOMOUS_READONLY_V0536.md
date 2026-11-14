# v0.5.36 — 자율판단형 읽기 전용 감사 및 프로젝트 소스 수정 권한

**두 가지 권한의 명확한 구분**: AI는 프로젝트 Git 저장소에 파일 추가·삭제·수정·업데이트 및 테스트/PR/병합을 자율 수행할 수 있다. 실제 Proxmox 호스트/VM/LXC/PBS/스토리지·운영 네트워크에 대한 설정 변경이나 삭제는 허용되지 않는다. 진단 결과 파일(0700 폴더/0600 파일) 기록은 허용한다.

## v0.5.36 구현
- `ai-probe-catalog`: 기존 `command.STATIC` / `evidence_routes.STATIC_ROUTES`의 **일치성**을 검사해 AI가 선택 가능한 고정 읽기 전용 프로브 ID, 정확한 명령 인자, I/O 영향도 및 투영 경계를 제공.
- `ai-probe --probes ID1 ID2 ... --output PATH [--timeout N]`: AI가 순서·대상 영역을 자율 결정한 최대 16개 고정 프로브를 **추가 승인 없이** 실행. 단발 최대 120초/명령. `SafeRunner.run()`의 기존 allowlist/route/HMAC 검사 **반드시 통과**, 결과는 `EvidenceStore`/portable report의 증거 ID로 저장. 실패 항목은 UNKNOWN Finding.
- `ai-tool get_coverage/read_evidence`, `verify`, `export-safe-bundle`로 기존 결과를 제한 조회·무결성 검사·안전 반출. 대화형 에이전트가 이를 순환 호출하면 자율적인 증거 기반 감사로 확장할 수 있다.
- `AGENTS.md`: 자율적인 Git 파일 추가·수정·삭제·버전 변경/CI 수정까지 허용한다는 지침 및 root 호스트 수정 금지의 분리. GitHub 플러그인 연결 없이 실행 중인 상주 AI를 만들어 내는 것은 아님.

## 명령 예시
```bash
pve-deepaudit ai-probe-catalog
# 감사 출력 경로는 운영자가 미리 만들고 소유자-only 0700으로 관리
# 실제 호스트에서 실행하는 것은 관측 명령이며, 디스크 및 데몬 I/O를 유발할 수 있음
pve-deepaudit ai-probe --probes pveversion cpu free failed-services \
  --output /var/lib/pve-deepaudit/audits --timeout 20
pve-deepaudit verify /absolute/run/dir
pve-deepaudit ai-tool get_findings --run-dir /absolute/run/dir
```
주의: 명령 목록 ID는 `ai-probe-catalog`의 결과를 사용한다. `pveversion` 등은 예시이며, 실제 출력을 확인하기 전 확정하지 않는다.

## 엄격한 비지원 범위
- 자율 판단은 **등록된 정적 프로브**에만 적용. 동적 node/storage/VMID 경로, SMART 장치별 검사, PBS 원격 토큰 조회, guest `pct exec`는 기존 안전 검사 체계를 유지하며 본 배치 API에는 포함하지 않았다.
- `ai-probe`는 정해진 프로브를 실행하는 AI 도구 **실행기**이지 AI 추론 엔진은 아니다. 외부 Work/Codex 또는 기타 에이전트가 목록을 검토하고 실제 실행 인자를 선택해야 한다.
- 소스 변경 자동화는 **Git 작업 트리·PR·CI**에만 적용. 실제 호스트 실행 중인 DeepAudit 파일을 바꾸거나 자동 업데이트/재시작하지 않는다.
- `ai-probe` 보고서는 해당 프로브 결과의 건강도·독립 복원 증명을 뜻하지 않는다. 보고서에 익명 프로브 실패가 남으면 UNKNOWN으로 기록한다.
- 본 작업은 GitHub CI의 합성·테스트 환경만 검증. 실제 미니PC PVE/PBS/USB HDD 검사는 미실행.

## 계속 보완할 P0/P1
1. 실제 시뮬레이션/미니PC에서 명시적 PVE GET 및 동적 게스트 ID/스토리지 ID를 **개인정보 투영된 선택기**로 안전하게 수집하는 agent tool 확장.
2. 자율 감사 추론 루프의 독립 모델 실행기, 모델 출력 계약, 도구 호출 로그·예산 추적·실패 재시도.
3. 장치 I/O/스핀업을 허용하되 운영 상태 변경을 일으키는 모든 명령·API를 거부하는 실환경 통합 테스트.
4. 운영자가 선택한 외부 AI 실행 환경(Work/local)과 GitHub 연결을 통해 자동 Git 수정·테스트·PR·병합 루프 연계.
5. 기존 v0.5.34 100개 참고 저장소/P0·P1 보존 장부 유지. 최초 AI 도구 구현 여부만 갱신.

## 검증
`tests/test_autonomous_readonly_v0536.py`에 정적 프로브 전체 집합, 동적 임의 명령 거부, 중복/예산, 경계 우회 및 실제 `SafeRunner` + `EvidenceStore` + 보고서 검증 RED/GREEN을 추가한다. Python 3.11/3.13 CI 성공과 main 병합 CI 확인을 분리해 기록한다.
