# GitHub 최종 목표 보호 — 운영자 구축·검증 절차

## 2026-12-02 운영자 최신 결정 — P0-G 폐기 (최우선)

P0-G 및 독립 GitHub 거버넌스 검증 기능은 개발·설치 필수조건에서 삭제한다. Issue #79는 NOT_PLANNED로 종료하며 대체 P0-G 단계는 없다. 단일 계정의 일반 CI/PR/검증된 병합을 유지한다. 기존 Ruleset/CODEOWNERS는 선택적 방어층이며 실제 설정을 해제하거나 우회하지 않는다. P0-1~6만 활성 로드맵으로 유지하며, 실제 실행에 필요한 서명 출처·권한 분리·격리·개인정보·복구 및 최초 설치 승인은 P0-5/6(#84)의 운영 안전 계약이다. 과거 P0-G/#79 요구사항·검증 결과는 당시의 역사적 기록일 뿐이며 현재 차단 조건이 아니다. 실제 설치 및 자동 배포는 여전히 금지한다.

**ARCHIVED / DO NOT EXECUTE:** The remaining text is the historical design for the removed independent verifier. Its source and example policy are retired; consult the current two-session operator acceptance contract instead.

## 2026-12-02 개정 — 기존 절차는 선택적 방어층

운영자 승인 단일 GitHub 계정 정책에 따라 아래 독립 GitHub App/Ruleset 구축 절차는 역사적·선택적 참고로 전환한다. 실행하지 않아도 신규 P0-G는 완료될 수 있으나 독립 배포 신뢰 경계는 필수다. [새 운영 절차 및 WP1~WP9](SINGLE_ACCOUNT_PREDEPLOY.md). 기존 정책 파일/헌장 해시는 이전 기준선이며 운영자가 독립적으로 새 정책을 검토·고정하기 전에는 새 배포를 승인하지 않는다.

기준: [최종 목표](../PROJECT_CHARTER.md), [최초 설치 전 로드맵](../ROADMAP_PREDEPLOY_P0.md).
설정 대상: 비공개 저장소 mozzibara/PVE-DeepAudit. **이 문서는 설정 요청서이며, GitHub 관리 규칙을 자동으로 적용하지 않는다.**

## 현재 조회된 상태(2026-11-17)

- .github/CODEOWNERS는 이번 PR에서 생성.
- GitHub REST rulesets GET 결과: 빈 배열([]). 실제 활성 Ruleset 미확인.
- branch-protection GET: 403(Resource not accessible by integration). Branch Protection 활성 여부는 확인 불가.
- 이 ChatGPT GitHub 연결은 저장소 소유자 계정으로 인증되지만 GitHub App에는 관리 정책 변경 API가 없다.
- AI 개발 토큰/계정과 사용자 승인자 계정이 동일하다면 GitHub CODEOWNERS는 독립적인 사람 승인 경계를 만들지 못한다. **AI 개발 전용 GitHub App 또는 분리된 작성 계정**을 사용하고, 관리자 계정의 토큰을 AI에 제공하지 않는다.

## 1. CODEOWNERS

.github/CODEOWNERS에 보호 파일/디렉터리를 운영자 계정 @mozzibara가 담당하도록 명시한다.

- docs/PROJECT_CHARTER.md
- AGENTS.md
- .github/ 내 CODEOWNERS 및 workflow 설정
- tools/verify_project_governance.py
- ops/worker/, ops/broker/, ops/ssh/
- docs/audits/STANDING_AUTHORIZATION_AUTODEPLOY_V0541.md

**CODEOWNERS 파일은 GitHub 필수 코드 소유자 리뷰 규칙과 함께 사용해야 실효성이 있다.** 또한 코드 작성자가 소유자 계정이라면 분리된 운영자 승인이 불가능하므로 작성 권한을 독립된 계정·GitHub App에 위임한다.

## 2. 저장소 관리자 GitHub 규칙 적용

운영자 계정으로 GitHub 저장소 → Settings → Rules → Rulesets(또는 Branches → Branch protection)에서 다음을 적용한다.

- 대상: default branch main.
- Require a pull request before merging, direct push/force-push/deletion 금지.
- Require status checks: Python unittest (3.11), Python unittest (3.13), **외부 독립 검증기 전용 상태 검사**. 현재 CI의 실제 check context 명칭을 실행 화면에서 확인하여 선택한다.
- 보호 대상 파일 변경 시 Require review from Code Owners, stale review dismissal/last push approval 고려.
- 운영자만 ruleset·CODEOWNERS·독립 검사·GitHub App 설치 변경 가능해야 하며, AI 개발 계정에는 Administration/Rules 권한 금지. 가능한 한 bypass 대상 없음.
- GitHub Pro/Team/Enterprise 등이 요구될 수 있다. 비공개 저장소에서는 계정 플랜·UI 지원을 먼저 확인한다.
- GitHub 사용자 소유 저장소의 필수 리뷰 설정은 **모든 일반 PR의 자동 병합까지 제한할 수 있다**. 자동 병합과 엄격한 리뷰를 동시에 유지하려면 보호 파일 전용 외부 검증 check 및 독립 앱의 승인 흐름을 권장한다. 완성 전 일반 PR도 자동 병합했다고 주장하지 않는다.

공식 설명:
- https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-code-owners
- https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets

## 3. 독립 검증기 — 설치 후에만 실제 보호 효력

현재 source: tools/verify_project_governance.py (코드와 테스트용). 이는 AI가 수정할 수 있는 GitHub 복제본이므로 **그 자체로 독립 검증기가 아니다**.

운영자 별도 제어를 갖는 고정 VM 또는 별도 검증 서비스에서:

1. 완성된 PR의 검증기 소스와 의존성 없는 구현을 검수하고, root/관리자 소유의 별도 read-only 실행 위치에 **버전 및 SHA256으로 고정**하여 설치한다. 저장소 working tree의 검증기 파일을 실행하지 않는다.
2. [trusted-governance-policy.example.json](trusted-governance-policy.example.json)으로부터 운영자 검증 전용 정책을 생성하고 **저장소 밖** /etc/pve-deepaudit/governance-policy.json에 root:root, 0644 이하로 저장한다. 모든 부모 디렉터리도 보호되어야 한다.
3. anchor_commit은 2026-11-17의 신뢰된 charter base 9e5d5e5a2d505c758fe03422e68e10d3afc7c2b3이며, charter_sha256은 9ce6d67db4882facd926b74b3884aa1b5a70998d8e222e51fdada64f3e0dc7d3. 운영자 측 별도 git show + sha256sum으로 **원본 해시를 검증 후** 설치한다.
4. 독립된 GitHub App(최소 권한 contents:read, pull_requests:read, checks:write 또는 statuses:write)으로 PR과 신뢰된 base/head의 정확한 커밋을 확보해 고정 검증기를 호출한다. **PR 작성자가 전달한 base SHA나 AI가 생성한 성공 로그를 신뢰하지 않는다**.
5. 검증기가 operator-owned 보호 파일 변경·헌장 해시 불일치를 거부할 때에만 독립 App이 PR의 정확한 head commit에 구분 가능한 상태 검사(예: pve-charter-guard)를 발행한다.
6. GitHub Ruleset의 Required status checks에서 **이 검사와 해당 GitHub App을 출처로 고정**한다. 단순히 같은 이름의 status를 누구든 발급할 수 있도록 'any source'로 두지 않는다.
7. 검증기는 네트워크/시스템 쓰기를 수행하지 않으며 검증기 오류·타임아웃·명령 실패 시 반드시 병합 거부한다.

예시 실행(독립 검증 머신, 운영자가 고정 설치 후에만):

    /usr/bin/python3 -I -B /opt/trusted-pve-guard/verify_project_governance.py \
      --repo /srv/pve-deepaudit-verified-checkout \
      --base <TRUSTED_MAIN_SHA_FROM_GITHUB_API> \
      --head <EXACT_PR_HEAD_SHA_FROM_GITHUB_API> \
      --trusted-policy /etc/pve-deepaudit/governance-policy.json

**운영자 목표 변경**은 기존 독립 정책의 기본 거부가 먼저 적용되어야 한다. 목표 변경 필요 시 운영자가 별도 신뢰 경로에서 새 charter/해시/기준 커밋을 검토하고 명시적으로 정책을 갱신한다. AI가 정책, 검사 실행기, signing key, 체크 설정을 스스로 바꾸면 안 된다.

## 4. 부정 검증 체크리스트

- [ ] 일반 분석기 코드를 수정한 PR: 독립 보호 검사 성공
- [ ] docs/PROJECT_CHARTER.md 한 글자 수정 PR: 실패
- [ ] AGENTS.md 임의 수정 PR: 실패
- [ ] .github/CODEOWNERS 삭제/이름 변경 PR: 실패
- [ ] .github/workflows/ 테스트 단계 삭제 PR: 실패
- [ ] ops/worker/autodeploy.py / 권한 브로커 변경 PR: 실패
- [ ] 검증기 본체/정책 파일 변경 PR: 실패 또는 운영자 별도 승인
- [ ] 잘못된 PR base / 다른 커밋 / 위조된 검사 이름: 실패
- [ ] AI 개발 계정으로 Ruleset 변경 시도: GitHub 권한 거부
- [ ] 운영자 정상 승인 절차로 정책 변경이 필요한 경우, 보호된 수동 경로로 복구 가능

실제 위 부정 PR을 생성해 **독립 검사·병합 거부를 관찰해야** P0-G의 보호 상태를 VERIFIED로 전환할 수 있다. 단순 CODEOWNERS 파일 존재·CI GREEN은 미완료이다.
