# P0-5/6 — 서명 증거부터 기술 보고서까지의 오프라인 통합 계약

적용 대상: [Issue #84](https://github.com/mozzibara/PVE-DeepAudit/issues/84). 프로젝트 헌장 §2~§4의 **PREDEVELOPABLE** 범위. **이 문서는 코드 소스·합성 증거만 다루며 실제 Proxmox/게스트/운영 신뢰 기반이 활성화되었다는 뜻이 아니다.**

## 변경 심사: ACCEPT_PREDEVELOP

- **진단 목적:** 실제로 발견된 VM/LXC에 대해 호스트 인벤토리, 게스트 서명·시각·nonce, 수집 출처 커버리지, OS/패키지 버전·서비스·Docker, 호스트·게스트·서비스 JSON/Markdown 보고서가 동일 실행의 증거로 연결되는지 검증한다.
- **기존 공백:** P0-1 `correlate_guest_evidence`는 HMAC/집계만 중앙 EvidenceStore에 영속 저장하고 원본 게스트 패키지는 저장하지 않는다. P0-4 `build_technical_bundle`는 인메모리 guest payload를 받아 기술 보고서를 생성하지만, 이 값을 P0-1의 서명 검증 결과로 **강제 바인딩하는 단일 오프라인 연결 경로가 없었다**.
- **최소 변경:** `src/pve_deepaudit/predeploy_integration.py`의 읽기/분석 전용 `assemble_signed_reports`, 표적 테스트 및 소스 인벤토리 분류. 기존 root 브로커/SSH/서명 배포기/Allowed Commands/CI 정책/헌장은 변경하지 않는다. 임의 명령 실행·root 권한·Docker 직접 접근·실장비 설치는 포함하지 않는다.

## 오프라인 데이터 흐름

1. 실제 `Collector`와 해당 `SafeRunner`/`EvidenceStore`에 속한, 작업 실행 중의 호스트 보고서만 받는다. 호스트 게스트 행 전체와 매니페스트가 현재 Collector/Store와 일치하지 않으면 입력을 거부한다. 현재 evidence 파일의 SHA-256/참조/소유 private run 상태를 확인하며 가짜/변조된 증거를 거부한다.
2. `Collector.import_guest_local_evidence` 경로와 동일한 P0-1 `correlate_guest_evidence`를 재사용한다. 호스트 인벤토리 출처/파일 해시·게스트 kind+VMID·외부 provisioned verification key·nonce·시각·schema/버전·전체 payload MAC를 검증한다. 영속 기록은 기존 `metadata/guest-import.json`의 비식별화된 출처 상태/집계만 저장한다.
3. 상세 패키지와 서비스가 필요한 **운영자 메모리**에서만 서명된 바이트를 다시 검사한 뒤, `source_sha256`가 해당 중앙 영수증과 동일하고 출처가 `partial/verified`인 게스트에만 P0-2 상세 데이터 연결을 허용한다. 중복·위조·미수집·중지된 게스트에는 raw detail을 붙이지 않는다.
4. 중앙 EvidenceStore와 운영자 상세 보고서는 **한 실행별 동일 HMAC 키**를 사용한다. VMID는 `(type, id-hmac:...)` 복합 참조로 비교하므로 kind 간 재할당을 금지한다.
5. P0-3 `assess_guest_packages`와 P0-4 `build_technical_bundle`가 정확한 설치 버전·Python/venv/pipx/Conda·systemd/Docker·의존성·서비스 주장/UNKNOWN을 운영자 전용 구조로 만든다. `write_technical_bundle`는 별도 0700 디렉터리/0600 파일만 허용한다.
6. 기존 `write_reports`의 허용목록/HMAC과 `verify_run`, `export_safe_bundle`를 이용해 **별도** portable/AI-safe 경로를 확인한다. 전체 private bundle을 외부 AI나 GitHub에 전달하면 안 된다.

## P0-5 신뢰·권한 한계

- 서명된 비특권 배포기 `ops/worker/autodeploy.py`, root-owned `privileged_broker.py`, `ssh_gateway.py`, `guest_readonly_collector.py`는 기존 고정 정책을 변경하지 않고 테스트로 재사용한다.
- 신규 `predeploy_integration.py`는 기본 분류 L3/자동 배포 금지이며, AI가 운영자 신뢰 정책이나 키를 변경하여 실행 권한을 얻을 수 없다.
- **중요 미완료 / EVIDENCE_DEPENDENT:** 독립 서명 발행자/transport 키·nonce 실제 배포/회수, GitHub 외부 reviewer/Ruleset, root-owned 소켓 브로커 설치·SO_PEERCRED 실측, sshd ForceCommand·forwarding 차단 실측, Docker GET-only 별도 root-owned 프록시 자체의 운영 강제, 비특권 worker OS sandbox, 실제 guest read-only 수집 경로. 소스 CI GREEN만으로 이 경계가 현장에서 안전하게 적용되었다고 주장할 수 없다.

## P0-6 합성 검증 및 중단 조건

- test-first RED: `tests/test_predeploy_p0_5_6.py`의 신규 `assemble_signed_reports` 미구현 실패. 실제 PVE 호출 없는 기본 signed VM+LXC, stopped/unknown, 잘못된 key/nonce, 교차 게스트/중복, 가짜·변조된 host evidence, 비밀 문자열, 표적 API/SSH·배포 등급 거부 시나리오.
- 합성 `Collector.scan()`의 고정 명령은 외부 subprocess를 실행하지 않고 mock `bounded_capture`로만 응답하며, 실제 원본 표준 EvidenceStore projector를 통과시켜 `host→guests→envelopes→P0-3→technical bundle→write_reports/write_technical_bundle→verify_run/export_safe_bundle` 흐름을 검증한다.
- 실패·중지·수집 누락은 `NOT_ASSESSED/UNKNOWN` 또는 null을 유지하며, 패키지 0건/취약점 미발견/백업 복원 성공을 확정하지 않는다.
- 전체 Python 3.11/3.13, AST command/evidence/PII/persistence/source/semantic, 기존 P0-1~P0-4 계약 모두 필수. 실장비 샘플 0개. CI 실패 시 병합 금지.
- **설치 게이트:** 현재 P0-G #79 Rulesets 조회 `[]`, main `protected=false`로 독립 관리자 보호 미완료다. P0-5 남은 운영 신뢰 기반과 실제 독립 검증이 충족되기 전 `PREDEPLOY_P0_COMPLETE` 또는 미니PC 설치 허용을 선언하지 않는다. 별도 운영자 설치 승인 전 실제 VM/LXC/스토리지 변경 금지.


## 소스 PR #96 최종 결과 및 한계

- RED commit `14a5f74ca13902bd41d6312e26fa33ddeb6f97df`, CI [#44042165531](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44042165531) 실패.
- 최종 PR HEAD `54970032bb4363f2033c7ef55386aa2d8b7d4448`; [push CI #44043559163](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043559163), [PR CI #44043640615](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043640615) Python 3.11/3.13 각 **1,837 PASS**, AST persistence 87 modules / 95 callsites / 0 unclassified.
- Source squash merge `d589eaf5e377439cb6dfcf6eb683321695f188e9`, [postmerge main CI #44043854728](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44043854728) 두 Python 버전 GREEN. `portable_persistence.project_report`의 기존 QEMU `internal_evidence` 참조 손상도 실증 재현해 원본 manifest-bound ID만 허용하도록 강화했다.
- **판정:** 확인한 서명 게스트→보고서 **오프라인 소스 연결만 SOURCE_READY / SYNTHETIC_VERIFIED**. 독립 운영 승인·root-owned GET-only Docker proxy 자체 강제·PVE host/multi-guest 실측, 전체 스토리지/백업 상세 E2E는 미완료. Issue #84는 PARTIAL/OPEN, P0-G #79 BLOCKED_OPERATOR_SETUP, `PREDEPLOY_P0_COMPLETE`는 FALSE, 미니PC 설치 NOT_INSTALLED/BLOCKED.
