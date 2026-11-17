# PVE DeepAudit — VM/LXC 전체 패키지·의존성·취약점·서비스 사용 감사 범위

**상태:** v0.5.41 후속 1차 구현. 이번 변경은 게스트 패키지 자료 기반 분석 함수와 제한된 테스트를 추가하며, 실장비에 접속하거나 VM/LXC 내부에서 새 명령을 실행하지 않습니다.

## 전체 감사 대상

각 VM/LXC 내부의 OS 및 설치 프로그램, dpkg/apt·RPM·APK, Python 인터프리터와 개별 venv/pipx/Conda, Node/npm/pnpm/yarn, Java, Go 등 **발견된 환경 전체**를 인벤토리에 포함합니다. Docker/Compose는 실행·정지된 컨테이너뿐 아니라 이미지 내부 패키지와 SBOM, 볼륨, 리버스 프록시, 데이터베이스의 실제 연결 관계까지 별도의 감사 대상으로 분류합니다.

각 패키지의 실제 버전, 직접/전이/역의존성, 선언된 요구조건, 설치 환경, 설치 확인 여부, 서비스/프로세스 연결 여부, 알려진 보안 취약점과 출처·DB 갱신일을 기록합니다. 중지된 VM이나 읽기 권한이 없는 실행 환경도 삭제하지 않고 UNKNOWN으로 남깁니다.

## 취약점 판정

- Debian·Ubuntu·RPM·APK는 배포판과 릴리스의 보안 패치·백포트를 기준으로 판단하며 upstream 버전 문자열을 직접 비교해 CVE를 확정하지 않습니다.
- PyPI 등 생태계는 설치된 정확한 패키지 버전·환경과 공식 advisory의 영향 범위를 대조합니다.
- OSV/Grype/Trivy/pip-audit의 외부 결과는 출처·DB 신선도·배포판 적용 가능성을 확인하기 전까지 external-unverified입니다.
- 취약점이 보고되지 않았다는 사실을 안전하다고 판단하지 않습니다. 수정 가능 버전·지원 종료·노출·서비스 사용 여부를 별도 기록합니다.

검증 기준: Debian Security Tracker https://security-tracker.debian.org/tracker ; OSV Schema https://ossf.github.io/osv-schema/ ; Python Packaging Advisory Database https://docs.pypi.org/using-pypi/package-security/source-code-security/ .

## 서비스 사용의 근거

| 단계 | 의미 | 주의 |
|---|---|---|
| 설치 | OS/언어 환경에 존재 | 사용 여부 불명 |
| 의존성 선언 | 설정 또는 패키지 관계에 기록 | 실행 중 여부 불명 |
| 서비스 연결 | 실행 파일 소유 또는 런타임 대상 연관성 관찰 | 제한된 관찰 |
| 런타임 사용 | 프로세스와 라이브러리/모듈 관계를 실증 | 관찰 부재는 미사용 증거 아님 |
| 접근 가능성 | 서비스·네트워크·방화벽 교차 확인 | 포트 열림과 인터넷 노출은 다름 |

## 1차 코드 데이터 계약

- 위치: src/pve_deepaudit/guest_package_assurance.py
- 입력: pve-deepaudit-guest-packages-v1 — packages, services, advisories, inventory_complete
- 분석: 중복 패키지 거부, 환경 분리, 내부 의존성 및 역의존성, 직접 의존성으로부터의 전이적 접근, 미수집 의존성, 서비스-패키지 연결, 정확한 환경/버전의 외부 advisory 주장 연결
- 출력: operator-private 상세 패키지·버전·서비스 인벤토리와 **별도로** 식별자가 없는 safe_guest_package_summary() 집계
- 실패: 포맷 불명, 중복, 경로 삽입, 리스트 과대, 날짜 오류를 거부합니다.
- 제한: **게스트 조회·패키지 버전 비교·보안 백포트 판별·외부 advisory 검증·영속 보고서 통합 기능은 현재 없음.** 원본 상세 결과를 AI나 현행 portable 보고서에 직접 저장하지 마세요.

## 다음 개발·검증 게이트

1. 게스트마다 안전한 고정 명령·최소 권한 자료 수집기를 개발하고 기존 개인정보 투영·증거 기록 체계에 연결합니다. 임의 pct exec, QGA 쉘, Docker 소켓 AI 직접 노출은 금지합니다.
2. Python 가상환경·서비스·Docker 이미지별 설치 프로그램 목록을 실제 환경에서 검사하고 완전성 및 예외를 별도 기록합니다.
3. 배포판별 보안 공지와 데이터베이스 신선도를 검증한 뒤 CVE 판정을 고도화합니다.
4. 사용자만 접근 가능한 상세 기술 문서와 AI-safe 집계를 분리하고 증거 매니페스트·Differential Test를 확장합니다.
5. PVE 9 실장비에 대한 독립적인 권한 차단 테스트·커버리지 검사·보안 및 기능 회귀 검증을 수행합니다.

현재 CI가 성공하더라도 게스트 패키지 전수 수집과 실장비 취약점 진단이 완료된 것은 아닙니다.
