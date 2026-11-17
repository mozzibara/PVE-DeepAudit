# P0-5 — Docker GET-only 프록시 독립 요청·응답 차단 계약 (소스 단계)

**Issue:** [#84](https://github.com/mozzibara/PVE-DeepAudit/issues/84) · **범위:** `PROJECT_CHARTER.md` §2(3), §3(게스트/서비스/컨테이너 기술 문서), §4-A(고정 프록시) · **심사:** ACCEPT_PREDEVELOP.

## 재현된 결함과 최소 수정

기존 `guest_readonly_collector._docker_get()`는 네 가지 정확한 GET을 요청하고 root-owned `/run/pve-deepaudit/docker-readonly.sock`를 확인한다. 그러나 별도 프록시가 HTTP 메서드/경로를 자체 거부하는지, Docker 원본의 `Env`, private `Labels`, `Mountpoint`, 호스트 경로, IP/MAC, 포트 등의 민감정보가 게스트에 그대로 전송되는지에 대한 **서버 측 독립 소스 계약이 없었다**.

신규 `src/pve_deepaudit/docker_proxy_guard.py`는 다음만 추가한다.

1. `authorize_docker_request(raw)`: 바이트 단위의 완전한 단일 HTTP/1.1 요청만 허용. 네 경로 `/images/json?all=1`, `/containers/json?all=1`, `/volumes`, `/networks`에 대한 `GET` + 정확한 Host/Connection 헤더 외 모든 메서드·경로·임의 헤더·본문·복수 요청·인코딩 변형·전송 모호성을 거부한다.
2. `minimize_docker_response(path, raw)`: ≤2MB, 중복 JSON 키/비정상 수치/불완전 목록 거부. Docker 원본을 기존 게스트 수집기와 호환되는 **필드 허용목록 형태**로 재구성한다. 이미지 ID/tag, 컨테이너 ID·이미지 ID·실행 상태·Docker 명명 볼륨/네트워크 이름, Compose project/service 두 필드, 볼륨/네트워크 name/driver 외 Docker 반환 필드는 모두 폐기한다. 조건이 모호하거나 malformed/incomplete이면 원본을 전달하거나 성공/0건으로 변환하지 않는다.
3. `serve_one(unix_socket, operator_query, authorized_uid=...)`: 한 Unix 소켓 요청을 `SO_PEERCRED`의 **비root UID 고정**과 3초 타임아웃으로 검사하고, 허용된 경로만 별도로 공급되는 운영자 전용 GET 백엔드로 전달한다. 미승인 요청은 403, 인증 완료 뒤 원본 읽기·투영 실패는 일반 503으로 응답하고 raw exception/경로/개인정보를 전송하지 않는다. HTTP 200의 본문은 필드별 최소화된 JSON만 허용한다.

**중요 신뢰 한계:** 이 소스에는 **소켓 바인딩/리스너, Docker 데몬의 원본 `/var/run/docker.sock` 연결 코드, root 실행, 서비스 설치, signer/키/권한 부여, upstream 호출 방식 구현이 없다.** `operator_query`는 운영자가 독립 소유·검수하는 read-only transport의 신뢰 경계이며, 이를 제공하지 않고서는 실제 Docker GET-only 서버가 구성되었다고 주장할 수 없다. 해당 백엔드의 GET-only 강제, Docker root 소켓 접근, OS sandbox, 리스너 소유자·UID·GID·권한, 역방향 프록시 없는 단일 요청 종료·시간 제한, 독립 P0-G 승인과 미니PC 설치는 계속 **EVIDENCE_DEPENDENT / OPERATOR_SETUP**이다. 소스 PR이 자동으로 root/guest/Docker 권한을 획득할 수 없다.

## 테스트/증거 및 개인정보 경계

- RED 우선: [테스트](../../tests/test_docker_proxy_contract_p0_5.py) 9개 기본 부정/허용 시나리오로 시작. 신규 모듈이 없어 GitHub CI 실패를 먼저 확인한다.
- GREEN: 네 고정 GET 일치, Docker 변경/exec/inspect/URI 변형/추가 헤더/파이프라이닝·raw-body 차단, 1,000행·2MB 상한, duplicate/nonfinite/malformed JSON 거부, 소켓 UID 차단, **실제 OS AF_UNIX `socketpair`** 기반 정상/거부/실패 프로토콜 검증.
- 추가 P0-6 합성 E2E: 최소화된 Docker 조회→기존 `docker_inventory`→서명 게스트→중앙 `assemble_signed_reports`→운영자 private 서비스·볼륨·네트워크 기술 문서→`verify_run`→외부 최소화 export까지 검증. Docker containers GET 실패는 빈 서비스 인벤토리/무위험이 아니라 `None/UNKNOWN`으로 유지한다.
- 이미지 태그·Compose project·서비스/볼륨 이름·설치 패키지 버전은 **운영자 전용 비공개 상세 보고서**에서만 노출 가능. GitHub/외부 AI 또는 무인 로그는 허용 집계/HMAC 참조만 포함한다. 백업 복원·인터넷 노출·패키지 실사용/보안 공지 적용은 끝까지 UNKNOWN으로 남긴다.
- Python 3.11/3.13 전체 회귀, 기존 명령·증거·PII·보고서·AST 검사, PR HEAD 및 main 병합 후 CI를 모두 확인한다. 실제 PVE/guest/Docker/SMART/스토리지 호출: **0건**.

## 변경 제외 및 차단

- `AGENTS.md`, `PROJECT_CHARTER.md`, `ops/worker`, `ops/broker`, `ops/ssh`, `.github/workflows`, 운영자 서명/배포/권한 경계는 변경하지 않는다.
- 새 통합 코드는 기존 worker auto-classifier 기준 **L3 / 자동 배포 금지**, root service/미니PC 운영 자동 적용 불가.
- **Issue #84는 PARTIAL/OPEN**, GitHub 독립 보호 **P0-G #79 BLOCKED_OPERATOR_SETUP**, `PREDEPLOY_P0_COMPLETE = FALSE`, 최초 미니PC 설치 **BLOCKED**. 실장비 최초 접근은 별도 신뢰 기반·사용자 승인 이후 단계다.


## Source PR #98 최종 CI 증거 및 부분 수락

- **RED:** `d75be49908d93b6a9d3a44cf1c3ead7a81bfa4c1`, [CI #44049317453](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44049317453) ImportError/미구현 출처.
- **GREEN:** PR [#98](https://github.com/mozzibara/PVE-DeepAudit/pull/98) 정확 HEAD `be13503a92bc11bb6379eb18842d123d8a273268`, [push CI #44050161260](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050161260) 및 [PR CI #44050170155](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050170155) Python 3.11/3.13 각 **1,848 PASS**, AST 88 modules / 95 reviewed persistence sites / unclassified 0. root/PVE/guest/real Docker calls **0**.
- **main:** squash `de0a4d01866709e1bbbaf9e0ff191abd83d15373`, [postmerge CI #44050320426](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/44050320426) Python 3.11/3.13 GREEN.
- **판정:** strict request+safe response guard **SOURCE_READY/SYNTHETIC_VERIFIED**. Operator-owned upstream, real root socket/UID isolation, signer/nonce transport, GitHub P0-G ruleset and full P0-6 storage/PBS runtime scenarios remain **EVIDENCE_DEPENDENT/OPEN**. No `PREDEPLOY_P0_COMPLETE`, no miniPC installation.
