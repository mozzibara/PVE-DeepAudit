# v0.5.37 — ChatGPT Work + GitHub + 미니PC PVE 자율 감사·코드 수정 연계

기준: `PVE DeepAudit v0.5.37`. 이 문서는 **실행 가능한 도구 프로토콜과 설치 절차**이며 **실제 미니PC 접속·인증·배포 완료 증거가 아니다**.

## 실행 위치 — 권고

1. **외부 Work Local / 승인된 Work Cloud 로컬 컴퓨터**: AI 판단, GitHub 저장소 코드 추가·수정·삭제, RED/GREEN 테스트, PR/CI 상태 관리, 안전한 감사 번들 분석.
2. **미니PC 전용 제한적 감사 계정**: DeepAudit Python CLI 및 `SafeRunner` 허용목록만 실행. 감사 증거는 운영자가 미리 생성한 전용 절대 경로 `/var/lib/pve-deepaudit/audits` 안에 보관. 계정 소유, 모드 0700 필수. 이 경로는 단순 예시이며 실제 계정 권한에 맞춰 사전 구성한다.
3. **GitHub**: `main`은 CI GREEN 버전을 가리키고, AI는 `AGENTS.md`에 따라 작업 브랜치·PR·CI 실패 수정·병합을 자율 수행. PVE 호스트의 설정·서비스·VM·디스크에는 Git 권한이 전파되지 않음.
4. **PBS**: 운영자가 소유한 독립 private 0600 JSON에 URL/token file 위치/옵션 CA를 지정. 모델 메시지에는 URL, 토큰, 경로를 절대 포함하지 않음. 실제 PBS token, TLS, ACL 검증은 실환경 단계까지 UNKNOWN.

### 실제 Work 연결은 별도 설정 작업

- ChatGPT 데스크톱/Work에서 **승인된 로컬 컴퓨터 접근**을 설정하고, 해당 PC에 PVE 사설망 SSH 연결과 GitHub 커넥터 권한이 있는지 확인해야 한다.
- Cloud Browser는 로컬 사설망 접근 권한이 자동으로 주어지지 않는다. PVE 관리 포트를 인터넷에 공개하거나 Codex를 PVE root에 설치하여 우회하지 않는다.
- Work Local 컴퓨터가 SSH 가능한 상태여야 `ai-audit-loop`의 stdio 상호작용을 제어할 수 있다. **이 GitHub PR은 PC와 미니PC 간 SSH 키·서버 사용자·실제 연결 자체를 설치하지 않았다**.
- remote Codex Project 기능을 선택할 경우 원격 Codex 설치·인증이 요구될 수 있으므로, 이는 외부 PC의 Work Local + 자체 SSH 명령 방식과 다르다.

## 모델-도구 반복 프로토콜

```bash
# 원격 미니PC의 별도 감사 계정에서, 출력 경로는 사전 구축되어야 함.
pve-deepaudit ai-audit-loop \
  --output /var/lib/pve-deepaudit/audits \
  --rounds 8 \
  --decision-provider stdio
```

프로세스는 매 라운드 stdout으로 다음과 같은 **비식별 요청 한 줄**을 출력한다.

```json
{"schema":"pve-deepaudit-work-stdio-decision-v1","type":"decision-request","permitted_fields_only":true,"state":{"completed":[],"pending":["inventory","guests","smart-raid","docker","storage","backup","network","pbs"],"observed":{},"status":{}}}
```

AI는 결과를 해석해 **다음 1행 JSON만** stdin에 기록해야 한다.

```json
{"next_action":"inventory"}
```

선택 가능한 항목: `inventory`(신뢰된 소스 목록), `guests`(동적 QEMU/LXC config/pending/current/snapshot/QGA), `smart-raid`(동적 smartctl standby, USB-SAT, NVMe/mdraid), `docker`(호스트 Docker, 선택적 LXC Docker), `storage`(선별된 active 스토리지 status/content GET), `backup`(백업 정책), `network`(브리지/host 및 node), `pbs`(운영자 고정 PBS GET). 모델은 명령, 실제 VMID, 저장소 이름, 토큰, URL, 경로를 전달할 수 없다.

임의/중복 키, 길이 초과, 미등록/반복 action은 거부하며 도구 호출 기록으로 남긴다. **모델 입력의 한 줄 전체 제한은 256바이트, 총 입력 시간은 최대 60초**이며, 한 바이트만 전달하고 연결이 중단되는 경우도 제한 시간 이후 거부한다. 정적 기본 전략은 AI가 아닌 결정적 fallback이며 `--decision-provider deterministic`일 때 사용한다.

### 판단 결과 피드백 및 종료 출력

다음 판단 요청의 `state`에는 실제 시스템 이름이 아니라 가족별 `status`, `finding_counts`, `finding_signals.by_severity`, 검토된 고정 `finding_signals.registered_rules` 및 누적 조회 개수가 포함된다. 모델이 더 정밀한 조사를 요청할 때 사용할 수 있는 것은 **등록된 검사 가족명**뿐이며, 임의 명령어나 대상 식별자는 불허한다.

STDIO 실행 종료 시에는 `{"type":"audit-complete","run_path_disclosed":false,...}` 형식의 최소화된 응답을 반환한다. **실제 miniPC 파일 경로를 모델에게 제공하지 않는다.** 원본 보고서 위치는 로컬 운영자만 관리하고, 외부 AI에 필요한 상세 결과는 `verify`와 `export-safe-bundle`을 통과한 최소화 자료로 별도 전달한다. stdio 계약만으로 양방향 SSH 도구가 자동으로 설치되지는 않는다.

## PBS 운영자 프로파일 (옵션)

루트 또는 전용 계정의 사전 관리 private JSON (600 권한):

```json
{"url":"https://pbs.example.invalid:8007","token_file":"/private/operator/pbs-token","ca_file":"/private/operator/ca.pem"}
```

```bash
pve-deepaudit ai-audit-loop --output /var/lib/pve-deepaudit/audits \
  --decision-provider stdio --pbs-config /private/operator/pbs-profile.json
```

이 프로파일은 **사용자/운영자만 작성**해야 한다. AI의 `next_action`으로 프로파일이나 인증 정보를 수정할 수 없다. 본 버전은 PBS 4.2+ 읽기 전용 inventory, job metadata를 기존 `collect_pbs_readonly`로 수집하되 실제 snapshot contents 검증, chunk integrity, restore 또는 전체 namespace recursion을 주장하지 않는다.

## GitHub 코드 자율 수정·재감사 루프

1. Work는 `main` 기준 실행 버전/CI를 기록하고, 비식별 `ai-tool` 및 `export-safe-bundle`로 현재 발견 사항과 누락 범위를 받는다.
2. 어떤 finding이 **PVE 환경 설정·권한 부족** 때문인지, **DeepAudit 코드/프로젝터 결함**인지 구분한다. UNKNOWN이면 증거 추가 조회만 수행하고 결함으로 추정해 코드를 수정하지 않는다.
3. 코드 결함 증거가 있으면 GitHub 작업 브랜치 생성 → 구체적 **RED 회귀 테스트** → 코드 추가·수정·삭제 → Python 3.11/3.13 전체 CI → 필요 시 수정 반복 → PR `main` 병합.
4. PR 병합 후 새 코드는 **GitHub에만 적용**된다. 미니PC에 설치된 생산 Audit CLI로 자동 배포되지는 않는다. 실호스트 재감사는 해당 수정 버전이 **별도 승인된 격리 감사 런타임**에 정확히 배포되었을 때만 의미가 있다.
5. 새 버전의 동일 읽기 전용 프로브를 반복 수행하여 기존 vs 신규 증거를 비교한다. 실제 하드웨어 결과 없이 CI PASS를 실측 수정 완료라고 표현하지 않는다.
6. 실제 호스트/VM/LXC/PBS 설정을 변경하는 코드는 프로덕션 감사 단계에서 절대 실행하지 않는다.

## 배포·보안상 아직 구현되지 않은 연결부

- Work와 PVE 감사 계정 사이의 **SSH 키·계정·전용 forced-command 게이트웨이 설치**는 수행하지 않았다.
- `ai-audit-loop`는 stdio 프로토콜을 제공하지만, **현재 이 채팅에서 실제 Work 에이전트가 이 스트림을 소비하는 연결은 없다**.
- GitHub 코드 갱신을 격리 감사 작업 공간에 반영하는 업데이트/롤백 배포 절차는 구축 전이다.
- 본 소스 모듈은 agent가 반복할 수 있는 *각 영역별 읽기 도구*를 제공하므로, 사용자 승인 없는 운영 호스트 변경 권한은 부여하지 않는다.
- 동일 기기에서 LXC `pct exec`를 사용하면 실행 중 게스트에 관측용 프로세스가 생긴다. `--lxc-process-read`을 신뢰된 환경에서 활성화할 때만 허용.
- PBS/스토리지 GET은 외장 HDD를 깨우거나 원격 백엔드 I/O를 유발할 수 있으며, 0영향을 보장하지 않는다.

## 감사 검증 완료 기준

- GitHub source/CI RED-GREEN ✅는 *프로젝트 코드 계약* 검증
- 원본 외부 API/PBS 실제 서버/USB SAT-UASP ✅는 별도 실장비 결과 필요
- Work↔미니PC SSH 연결 ✅는 실제 로그인·권한·이중 단말 검증 필요
- 재배포된 버전의 실행 해시 일치 ✅는 배포 프로세스와 실호스트 측 측정 필요
- 임의 사용자 명령/토큰·개인정보 유출 0 ✅는 synthetic test와 실환경 감독에서 함께 검증
