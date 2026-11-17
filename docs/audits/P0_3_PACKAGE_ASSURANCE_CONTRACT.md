# P0-3 — 게스트 패키지 의존성·사용 근거·배포판 공지 판정 계약

- **작업:** Issue #82, `ACCEPT_PREDEVELOP`.
- **헌장:** `PROJECT_CHARTER.md` §2(4) 및 §3 각 VM/LXC·서비스별 의존성·취약점·불확실성 보고 항목.
- **전제:** 분석은 `guest_package_assurance.py`의 **오프라인 입력**만 사용한다. 실제 VM/LXC 실행, root 명령, 패키지 설치, 취약점 DB 다운로드, 서비스 조회 권한, GitHub에 개인정보/패키지 저장은 추가하지 않는다.
- **최초 설치:** `PREDEPLOY_P0_IN_PROGRESS / NOT_INSTALLED`. 본 합성 테스트로 실장비 상태를 증명하지 않는다.

## P0-2 → P0-3 비공개 수집기 호환 어댑터

- `build_guest_package_input(guest_payload, now=...)`는 **메모리에서만** P0-1의 `_summarize` 구조/시간/비밀 필드 검증을 재사용한 뒤 P0-2의 OS 및 승인된 Python env 패키지를 P0-3의 데이터 전용 입력으로 변환한다. 외부 보안 공지나 실제 프로세스 명령은 호출하지 않는다.
- OS·pypi·Conda 생태계를 분리해 `(ecosystem, environment, name)` 정체성 및 이름/버전/허용된 의존 이름만 전달한다. 중복, 비정상 의존 이름, 패키지 수 초과, 공격적 필드는 거부한다.
- `direct_install="unknown"`이거나 직접 설치에 대한 독립 근거가 없으므로 `direct="unknown"`으로 유지한다. `inventory_complete=False`는 제한된 venv 검색/권한/패키지 관리자를 전체 인벤토리로 오인하지 않게 한다. systemd 단위명만으로 서비스→패키지를 결합하거나, 원격 보안 DB 없이 CVE를 생성하지 않는다.
- P0-3 분석 그래프는 `direct is True`인 경우에만 직접 선언 루트로 간주한다. **문자열 `"unknown"`은 True로 취급하지 않는다.** 모든 상세 행은 운영자 전용/private이며 중앙 EvidenceStore로 임의 저장되지 않는다.

## 기존 의미론을 유지한 최소 개선

1. 패키지는 `(ecosystem, environment, name)`으로 구분하고 설치 버전을 정확한 원문 식별자로 남긴다. `direct`는 외부 입력의 **선언값**이지 검증된 사용 이력은 아니다. 직접/전이/역의존성 그래프는 명확한 이름 간 연결에만 사용한다. 기존 `dependencies` 목록은 호환 유지.
2. 추가 `dependency_groups`는 구조화된 `alternatives` 1~250개와 `condition`(`required`, `extra-unselected`, `platform-unknown`)으로 표현한다. 단일 `required` 후보가 인벤토리에 있을 때만 확정 그래프 간선을 추가한다. 여러 대안·확인되지 않은 platform marker·선택되지 않은 extras는 `dependency_uncertainties`와 `unknown`으로 보전하고, 존재하지 않는 가상패키지를 **오류/미설치로 단정하지 않는다**.
3. 실행 서비스의 `verified-file-owner`/runtime-import 등의 기존 이름은 **외부 증거에 적힌 basis 주장**일 뿐 수집기 독립 검증은 아니다. 서비스 `state`가 `running`이어도 결과는 `reported-runtime-use`이다. 관측 서비스가 없는 패키지는 `usage: unknown`이다.
4. 선택적 `listener`는 `scope=loopback|non-loopback|unknown`, `protocol=tcp|udp`, `port=1..65535`의 제한된 사전 정의 필드만 허용한다. `reported-non-loopback-listener`는 인터넷 접근 가능성 검증이 아니다. 개인 IP/경로/서비스 raw stdout은 입력으로 허용하지 않는다.

## 인증된 배포판 보안 공지의 유효 범위

- 새 **순수 오프라인** `seal_distro_advisory(...)`는 테스트용 인증 envelope를 구축한다. `assess_guest_packages(..., advisory_bundle=..., trusted_advisory_key=..., expected_distro=..., expected_issuer=..., now=...)`는 외부 전달된 **32바이트 이상의 독립 키**로 HMAC-SHA256을 검증한다. 이 코드 자체는 **공식 벤더 서명 검증기나 독립 보안 공지 다운로드기가 아니다**. 보호된 실제 issuer 신뢰의 구축은 P0-5/운영 수락에 남는다.
- 서명 대상에는 스키마 버전, 공지 발행자 문자열, 배포판 식별자/릴리스/아키텍처, UTC 기준 공지 날짜와 최대 5,000개 제한된 패키지 상태 주장(공지 ID, OS 패키지 이름/정확한 설치 버전, `affected|fixed|not_affected|unknown`, `vendor-backport|vendor-package-release|vendor-applicability`)이 들어간다. 같은 공지의 중복, 변조, 생소한 공급자, 배포판/arch 불일치, 미래/30일 초과, 중복 JSON key, 1MB 초과는 **Fail Closed**.
- `debian/ubuntu → deb`, `alpine → apk`, `rhel/rocky/almalinux/fedora → rpm`를 확인하되 **공식 공지를 조회한 것이 아니라 입력 스코프를 검증한 것**이다. 정확히 `environment=os`의 패키지 이름/버전이 일치할 때에만 `distro_advisories`에 부착한다. pyenv·venv·컨테이너의 동명 패키지나 다른 OS 릴리스의 레코드로 전이하지 않는다.
- **의도적인 버전 비교 경계:** Debian `dpkg` / RPM EVR / APK의 패키지별 릴리스·백포트 의미론을 임의의 문자열·upstream semver 비교로 추측하지 않는다. 원본과 일치하는 **정확한 OS 버전의 공급자 주장**만 연결하고, 버전 차이가 있다면 `unmatched_distro_advisory_records`로 두어 `UNKNOWN`을 유지한다. 향후 검증된 공식 비교기/버전 구간과 실제 DB 근거가 확보되기 전까지 `>=`/ `<` 범위 예측이나 'upstream 버전 낮음 ⇒ 취약' 판정은 하지 않는다.
- 합성 HMAC 인증 결과도 `authenticated-vendor-claim-fixed` 등 **claim** 명칭을 유지하고 `advisory_trust=authenticated-source-not-live-verified`, `vulnerability_status=unknown-not-live-verified`이다. 서명 성립이 해당 신뢰 키의 실제 공식 출처, 게스트 배포판, 백포트 사실, 취약점 악용 가능성을 독립 증명하지는 않는다. 단순 외부 OSV/CVE 목록은 기존 `reported-*-unverified`로 유지하며 두 출처가 상충해도 임의 우선순위로 합치지 않는다.

## 개인정보·UNKNOWN/회귀·설치 수락

- `assess_guest_packages`의 상세 `packages`, `services`, `advisories`, `distro_advisories` 및 `dependency_uncertainties`는 **운영자 전용 비공개 데이터**로만 간주한다. 이를 `EvidenceStore`, GitHub 또는 클라우드에 직접 저장·전송하지 않는다.
- `safe_guest_package_summary`만 패키지·의존성 불확실성·인증된 출처 주장·reported listener의 **정수 집계**와 고정된 상태/스키마를 전달한다. 이름·버전·IP·원본 CVE·발행자·키는 전달하지 않는다.
- `tests/test_guest_assurance_p0_3.py`에서 P0-2→P0-3 검증된 구조 어댑터/Conda/UNKNOWN, 대안/extra/marker, 서비스·포트 증거, 합성 배포판 백포트 및 서로 다른 릴리스/아키텍처, 잘못된·만료된·변조된 공지, 중복 JSON, 환경 간 충돌, 기존 스캐너와의 상충, 빈 수집의 UNKNOWN 및 안전 요약을 검증한다. `tests/test_guest_package_assurance.py`의 v0.5.42 하위 호환도 유지한다.
- **실장비 검수에서 남는 것:** 실제 운영체제 ID/릴리스/아키텍처 독립 검증, 공식 배포판 신뢰 앵커와 취약점 공지 최신성·패키지 버전/백포트 비교, PID/파일 소유 및 소켓 관측과 독립 재현, 비공개 상세 기술 보고서·실장비 PII 검수. 모두 `EVIDENCE_DEPENDENT / NOT_ASSESSED`이며 P0-G와 P0-4/5/6 전에 미니PC 최초 설치 승인 불가.
