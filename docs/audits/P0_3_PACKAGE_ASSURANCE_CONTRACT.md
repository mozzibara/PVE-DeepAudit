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
- **버전 비교 경계 (PR #92 확대):** 최초 PR #90은 정확한 설치 버전과 일치하는 공급자 주장만 연결했다. 이제 `compare_distribution_versions(ecosystem, installed, reference)`가 **지원하는 제한된 Debian/RPM/APK 공식 버전 문법에만** -1/0/1을 반환하며 미지원/이상 형식은 `None → UNKNOWN`이다. 정확한 OS 버전의 공급자 주장은 계속 유지하고, 외부 SHA-256으로 고정된 원본 공지 파일의 `fixed_version`은 별도 범위 주장으로 취급한다. **비교기 성공은 보안 공지의 진실성이나 실장비 보안 상태를 의미하지 않는다.**
- 합성 HMAC 인증 결과도 `authenticated-vendor-claim-fixed` 등 **claim** 명칭을 유지하고 `advisory_trust=authenticated-source-not-live-verified`, `vulnerability_status=unknown-not-live-verified`이다. 서명 성립이 해당 신뢰 키의 실제 공식 출처, 게스트 배포판, 백포트 사실, 취약점 악용 가능성을 독립 증명하지는 않는다. 단순 외부 OSV/CVE 목록은 기존 `reported-*-unverified`로 유지하며 두 출처가 상충해도 임의 우선순위로 합치지 않는다.

## 개인정보·UNKNOWN/회귀·설치 수락

- `assess_guest_packages`의 상세 `packages`, `services`, `advisories`, `distro_advisories` 및 `dependency_uncertainties`는 **운영자 전용 비공개 데이터**로만 간주한다. 이를 `EvidenceStore`, GitHub 또는 클라우드에 직접 저장·전송하지 않는다.
- `safe_guest_package_summary`만 패키지·의존성 불확실성·인증된 출처 주장·reported listener의 **정수 집계**와 고정된 상태/스키마를 전달한다. 이름·버전·IP·원본 CVE·발행자·키는 전달하지 않는다.
- `tests/test_guest_assurance_p0_3.py`에서 P0-2→P0-3 검증된 구조 어댑터/Conda/UNKNOWN, 대안/extra/marker, 서비스·포트 증거, 합성 배포판 백포트 및 서로 다른 릴리스/아키텍처, 잘못된·만료된·변조된 공지, 중복 JSON, 환경 간 충돌, 기존 스캐너와의 상충, 빈 수집의 UNKNOWN 및 안전 요약을 검증한다. `tests/test_guest_package_assurance.py`의 v0.5.42 하위 호환도 유지한다.
- **실장비 검수에서 남는 것:** 실제 운영체제 ID/릴리스/아키텍처 독립 검증, 공식 배포판 신뢰 앵커와 취약점 공지 최신성·패키지 버전/백포트 비교, PID/파일 소유 및 소켓 관측과 독립 재현, 비공개 상세 기술 보고서·실장비 PII 검수. 모두 `EVIDENCE_DEPENDENT / NOT_ASSESSED`이며 P0-G와 P0-4/5/6 전에 미니PC 최초 설치 승인 불가.

## P0-3 배포판 고유 버전 비교기와 외부 고정 공지 검증 (PR #92)

**개발 분류:** `ACCEPT_PREDEVELOP` (헌장 §2(4), §3 패키지별 기술 문서의 정확한 버전/보안 공지 필드). 기존 오프라인 `guest_package_assurance.py`와 테스트만 변경; 실제 게스트/호스트 패키지 실행, 스캐너/DB 다운로드, root 권한, 자동 설치 없음.

### 독립적인 공식 알고리즘 근거 및 소스 테스트

- Debian `deb`: Debian Policy §5.6.12의 Epoch, upstream, 마지막 대시 이후 Debian revision, 틸드 정렬, 비숫자/숫자 구간 비교를 적용한다. 원문: https://www.debian.org/doc/debian-policy/ch-controlfields.html#version . `tests/test_guest_native_versions_p0_3.py`는 공식 정책 예제를 고정하고 **격리된 GitHub/Linux CI 러너 안에서만** `dpkg --compare-versions` 비교 오라클을 12쌍에 대조한다. 실제 운영 게스트에 실행 명령을 추가하지 않는다.
- RPM `rpm`: `[EPOCH:]VERSION[-RELEASE]`를 분리하고 ASCII 알파/숫자 구간, 틸드·캐럿 및 릴리스를 구분한다. 원문: https://rpm.org/docs/6.0.x/man/rpm-version.7 및 https://github.com/rpm-software-management/rpm/blob/master/rpmio/rpmvercmp.cc . 빠진 Release와 있는 Release를 임의로 같다고 비교하지 않으며, 허용되지 않는 문자열은 UNKNOWN.
- Alpine `apk`: 수치 세그먼트·단일 소문자 문자·`_alpha, _beta, _pre, _rc, _cvs, _svn, _git, _hg, _p` 접미사 및 `-rN`을 제한적으로 비교한다. 원문: https://github.com/alpinelinux/apk-tools/blob/master/doc/apk-package.5.scd . `~` commit-hash와 의미 보증이 어려운 선행 0 숫자 구간 등 미구현 부분은 **비교 실패/UNKNOWN**으로 돌린다. apk native 실행 검증이 없는 입력까지 포괄한다고 주장하지 않는다.
- 모든 비교 함수는 순수 Python/메모리 기반이며 `-1/0/+1/None`을 반환하고, 입력 문자열 길이 200자 이내·허용 문법을 검증한다. SemVer/PEP440 비교기를 OS 패키지의 대용으로 사용하지 않는다. P0-2 Python 패키지의 정상적인 PEP440 epoch(!)는 별도 **설치 버전 문자열**로 보존하되 배포판 버전 비교기로 오용하지 않는다.

### 보안 공지의 두 계약

1. **기존 정확 버전 일치:** `version`이 정확한 OS 환경 패키지와 일치하면 `authenticated-vendor-claim-*` 형태의 외부 HMAC 공급자 주장만 연결한다. 이전 PR #90과의 하위 호환을 유지한다.
2. **새 `fixed_version` 임계값:** 원본 공지에 정확한 `fixed_version`, 상태 `fixed`, `vendor-package-release` 또는 `vendor-backport` 근거가 있을 경우, **운영자가 별도 신뢰 경로에서 고정해 전달한 `pinned_advisory_sha256`**와 전체 공지 바이트의 SHA-256 일치 및 기존 HMAC/발행자/배포판 릴리스/아키텍처/공표시각 검증이 모두 통과해야 비교한다. 둘 다 없거나 둘 다 있는 버전 필드, 중복 주장, 조작된 digest, 검증 실패는 거부한다.
3. 설치 버전이 임계값보다 작으면 `authenticated-vendor-claim-below-fixed-threshold`, 크거나 같으면 `authenticated-vendor-claim-at-or-above-fixed-threshold`, 지원하지 않는 문법이면 `authenticated-vendor-claim-unknown-version-order`로 남긴다. 세 가지 모두 **공급자 주장**이며 실제 취약·패치 완료·인터넷 노출 검증이 아니다. 최종 `vulnerability_status=unknown-not-live-verified`를 유지한다.
4. `pinned_advisory_sha256`가 입력과 일치해도 이를 만든 주체의 공식 권한은 증명되지 않는다. 실제 공식 발행자 키·인증서/서명 체인과 원본 공식 공지의 외부 독립 확인, 실제 게스트 릴리스·패키지·백포트 근거는 `EVIDENCE_DEPENDENT / BLOCKED_OPERATOR_SETUP`. 임의 생성한 HMAC·해시는 공식 CVE 판정으로 승격할 수 없다.

### 수락·남는 제한

- 2026-11-17 합성 사전 개발: Debian/RPM/APK 비교 예제, Debian CI dpkg differential, 잘못된 버전/해시/형식·변조/중복 공지·RPM/Alpine 조건, 지원하지 않는 APK hash UNKNOWN, 배포판·OS 환경 분리, AI-safe 수치 요약, 기존 1,798개 회귀 테스트와 3.11/3.13 검증.
- P0-3 소스 게이트는 `SOURCE_READY / SYNTHETIC_VERIFIED`로 분류 가능하지만 **모든 실제 패키지 버전 및 취약점 검증을 뜻하지 않는다**. 지원되지 않는 비교 형태는 UNKNOWN으로 보전하고 이 사실을 P0-4 기술 보고서에 포함한다.
- **최초 miniPC 설치:** P0-G #79 및 P0-4/5/6 선행 조건 미완료로 `NOT_INSTALLED / BLOCKED`; 운영/실장비 실행 금지 유지.
