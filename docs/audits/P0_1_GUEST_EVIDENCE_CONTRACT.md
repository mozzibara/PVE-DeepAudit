# P0-1 — VM/LXC 비특권 게스트 증거의 오프라인 신뢰 바인딩 계약

**적용:** Issue #80, `PROJECT_CHARTER.md` §2(게스트 내부), §3(증거·커버리지), §4-A(PREDEVELOPABLE).
**등급:** ACCEPT_PREDEVELOP. 실장비 수집·배포·게스트 신원 확인 완료를 뜻하지 않는다.

## 기존 수집기 재사용·변경 최소화

- 기존 `Collector.scan()`의 `guests`에는 PVE 자원 조회/기존 qm·pct 목록에서 발견된 `type`, `vmid`, `status`, `inventory_source`가 있다.
- `guest_readonly_collector.collect_guest()`는 승인된 게스트 **내부**에서 비특권으로 실행되는 기존 수집기이다. 반환한 상세 자료는 권한이 제한된 로컬 원본으로만 존재한다.
- 이번 소스는 `Collector.import_guest_local_evidence(envelopes, trusted_keys, challenges)`를 통해 **이미 확보된** 메모리 내 인벤토리와 외부에서 전달받은 증거를 결합한다. 자동 게스트 접속, pct/QGA 임의 셸, 설치, Docker root 소켓, 새 호스트 명령은 없다.

## 증거 계약 및 신뢰 전제

- `seal_guest_inventory()`는 `schema`/`collector_version`/`collector_schema`/`guest.type`/`guest.vmid`/`nonce`/`payload`를 정규 JSON 바이트로 HMAC-SHA256 바인딩한다. 이는 오프라인 테스트 가능한 **메시지 무결성 계약**이다.
- 신뢰 가능한 **게스트 출처**를 주장하기 위해서는 운영자가 별도 보호 채널에서 게스트별 독립 키와 일회성 nonce를 배포·검증해야 한다. 이 소스는 키를 생성·배포·저장하거나 외부 게스트 신원을 독립 증명하지 않는다. 키 탈취, 악의적 게스트가 발행하는 허위 데이터, 세션 외 재생 보호는 별도 운영 단계에서 검증한다.
- import 시 검증 키/nonce를 호스트 인벤토리의 `(type,vmid)`에만 연결한다. 동일 배치 중복 제출, 인벤토리 식별자 불일치, MAC·버전·스키마 오류, 누락·만료·미래 시각, 중복 패키지, 허용목록 밖의 필드, 잘못된 JSON·과다 입력은 보수적으로 거부한다.
- source 연결 증거 ID는 `EvidenceStore.manifest()`의 동일 런 호스트 인벤토리 기록으로 제한하고 저장된 인벤토리 증거 파일의 해시를 교차 검증한다. 임의 추가된 게스트 또는 존재하지 않는 ID를 신뢰하지 않는다.
- 수집 시각 허용 범위는 현재 시점 대비 과거 15분, 미래 5분 이내. 실제 최초 배포 전 시간 동기화 정책 및 키·nonce 수명은 운영자 권한 아래 별도 확인 필요.
- 입력 상한: envelope 8MB, 게스트 목록/제출 목록 각각 4,096, 기존 수집기별 패키지·서비스·Docker 이미지 상한 유지. 실패 메시지에 원본 JSON이나 개인 식별자를 출력하지 않는다.

## 저장 경계와 의미론

- 게스트의 **원시 패키지명·버전·경로·서비스명·이미지 태그·명령 stdout/stderr·키·nonce**는 중앙 EvidenceStore, 리포트, AI 응답에 저장하지 않는다.
- 검증된 구조화 결과에서 **출처별 상태**, 패키지 수, HMAC 대상 참조, 출처 payload의 SHA-256만 `EvidenceStore.json("metadata/guest-import.json")`에 전달한다. 기존 영속 경계의 `direct_evidence._project`가 실행별 HMAC으로 VMID를 저장 전에 변환한다. 증거 저장은 0600이고 실행 디렉터리는 0700이다.
- `source_status=verified`는 제출된 바이트와 외부 제공 키가 일치한다는 뜻일 뿐, 실제 게스트·OS의 현장 독립 검증이나 전체 인벤토리 완전성을 의미하지 않는다.
- `status=partial`은 유효한 제출 자료가 있으나 모든 내부 범위를 입증하지 못했다는 뜻이다. 게스트가 중지되었거나 런타임 상태가 UNKNOWN이면 `not-evaluated`로 유지한다. 제출 누락은 `not-collected`, 검증 실패는 `unverified`로 남긴다. 각 OS/Python/systemd/Docker 소스도 `observed`/`partial`/`not-collected`/`unknown`을 독립 기록한다.
- 저장되는 원본 SHA-256은 **출처 확인의 해시 참조**이지 원본 개인정보를 공개해도 된다는 허가가 아니다. 실제 수집 세션용 키 및 암호학적 송수신 전달은 미구현이다.

## 합성 수락 및 운영 금지

`tests/test_guest_evidence_import_p0_1.py`는 복수 VM/LXC·중지 게스트, 정상/오류/중복/변조/만료/권한 미등록/민감 필드/정적 저장 경계와 기존 Collector 연결을 검증한다. Python 3.11/3.13 전체 회귀와 AST 기반 개인정보·명령·영속 저장 분류 CI가 GREEN인 커밋만 병합한다.

**실제 미니PC 설치 및 실제 게스트 접속은 금지 유지.** P0-G 독립 GitHub 관리자 보호와 P0-2~P0-6 오프라인 완료·전체 설치 체크리스트 충족은 별도 선행 조건이다. 운영 결과가 없는 동안 P0-1의 상태는 최대 **SOURCE_READY / SYNTHETIC_VERIFIED**이며 `LIVE_VERIFIED`가 아니다.
