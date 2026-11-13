# PVE DeepAudit v0.5.29 — 전 허용 명령 × 영속 증거 투영 1:1 전수 감사

- 기준: `main@f13a5999270d1e739d578862e6935722b947abe0` (v0.5.28)
- 구현 브랜치: `feat/command-evidence-route-registry-v0529`
- 범위: `SafeRunner.run()`으로 들어오는 모든 고정·동적 읽기 전용 명령의 허용, 증거 이름, 프로젝터, 원문·stderr·argv 저장 경계. `EvidenceStore.record`를 직접 호출하는 외부 어댑터는 이번 변경 대상이 아니다.
- 실행: **실제 PVE/PBS API, SSH, SMART, HDD, USB, ZFS, VM/LXC, 네트워크 요청을 수행하지 않았다.** Mock `shutil.which`, `bounded_capture`, 가짜 `local_tls_fingerprint` 및 임시 EvidenceStore만 사용한다.

## 1. 허용 명령 인벤토리 — 누락 시 CI 실패

| 구간 | 현재 수 | 검사 및 인가 |
| --- | ---: | --- |
| `STATIC` 정확한 argv | **56** | **56개 전부** `STATIC_ROUTES`와 1:1, 중복 없는 증거 이름, 별칭 거부 |
| `GUEST_PROBES` | **5** | `pct exec`에 별도 opt-in, 정확한 게스트 VMID·명령/증거 이름 결합 |
| `PVE_PATHS` 정규식 | **49** | **49개 전부** 실제 형식의 경로 witness를 갖고 `allowed`·투영 경로 연결 검사 |
| PVE GET 고정 증거 슬롯 | **27** | 필수 projector ID 또는 명시적 opaque 분류 |
| PVE GET 동적 증거 이름 정규식 | **19** | 실행별 HMAC 이름, 작업 로그·스냅샷·볼륨·풀·사용자·QGA 포함 |
| SMART, udev, nvme, mdadm 정규식 | **4** | 동적 장치 이름/원장치 결합, SMART 모드 네 조합 검사 |
| 명시적 후방 호환 통제 | 기타 | 선택 볼륨 조회와 보존 미리보기는 각각 독립 opt-in·목표 허용목록을 요구 |

유일한 정답 소스는 `src/pve_deepaudit/evidence_routes.py`이다.
재현 가능 명령은 다음과 같다.

```bash
python tools/audit_command_evidence_routes.py --format summary
python tools/audit_command_evidence_routes.py --format json
python tools/audit_command_evidence_routes.py --format markdown
python -m unittest discover -s tests -v
```

JSON 출력에는 모든 고정 argv에 대한 **증거 이름 + 정확한 투영 경로**, 모든 PVE GET 고정/동적 증거 슬롯, 장치별 매칭 정규식 및 안전성 한계가 포함된다. `--format markdown`은 56개 고정 명령의 전체 대응표를 생성한다. 위 스크립트는 표를 만들 뿐 명령을 실행하지 않는다.

## 2. 원문 저장 가능 경로에 대한 RED → GREEN

| 기존 위험 | RED 확인 | 새 저장 경계 |
| --- | --- | --- |
| 임의의 고정 명령 증거 이름 허용 | 일부 별칭으로 pre-projector 우회 가능 | **모든 고정 argv**에 유일한 이름 고정. 이름 불일치 시 실행 전에 예외 |
| `pveversion`, `hostname`, `lscpu`, `systemctl`, `pvs`, `zfs list` 등의 원문 저장 | 특수 패턴이 아닌 민감 원문이 증거 파일에 기록됨 | `opaque_evidence`가 해석하지 않은 수집 사실만 기록. 런타임 분석은 `_stdout`의 임시 원문 이용 |
| PVE `/cluster/firewall/options`, `/access/permissions`, `/cluster/status` 등의 미분류 응답 | 임의 JSON 원문 저장 | PVE 이름과 API 경로를 결합하여 명시적 opaque 투영. JSON 원문은 영속화하지 않음 |
| `pct exec` 비Docker 경로 | OS·서비스·파일시스템 원문과 stderr 저장 | 게스트 명령별 등록표 + opaque 투영. 임의 alias 거부 |
| 모든 명령의 비구조화된 stderr | 성공·실패 모두에서 민감 텍스트 잔류 가능 | 상세 stderr는 저장하지 않고 통제된 메시지만 기록 |
| 동적 GET path, `UPID`, storage/VMID 등 argv | 부분 문자열 마스킹으로 누락 위험 | 저장 argv는 `[binary, projection=<route>]` + **안전한 고정 placeholder**로만 구성 |
| 저장 name 및 caller category | 일부 원시 스토리지 이름/게스트 ID/임의 category 저장 | 동적 이름과 미승인 category를 실행별 HMAC으로 치환 |
| `tls-local` 반환 dict와 직접 저장 경로 | 독립 경로의 비허용 메타데이터 통과 위험 | 고정 이름 강제, TLS fingerprint/버전/상태만 허용, 조기 기록 경로에도 안전 category 적용 |
| Hostname의 최종 보고서 재등장 | 증거 stdout은 차단해도 보고서 summary/node가 원문일 수 있음 | `project_portable_report`에서 summary.node HMAC, 다른 문자열 내 사용도 치환 |

고유 `opaque` route는 **프로젝터가 없다는 뜻이 아니다.** 의도적 투영 정책으로, `projection=opaque-source-transient-only`, `interpreted=false`, `raw_evidence_persisted=false` 형태의 최소 스키마만 남긴다. 즉 GET 성공을 **정상 상태 판정, 보안 적합성, 관측 완전성**으로 과장하지 않는다.

기존 전용 투영이 존재하는 SMART·lsblk·udev·NVMe·노드 디스크·VM/LXC 구성·HMAC·스토리지·백업·스냅샷·QGA·SDN·작업 로그·인증 메타데이터·방화벽·TLS·ZFS·브리지·저널에 대해서는 검증된 프로젝터를 유지한다. 예를 들어 **SMART 종료 코드가 비정상이어도** 기존 진단에 필요한 허용된 숫자 실패 카운터는 영속화하며, 오류 원문은 제외한다.

## 3. 증거 저장 완료 전 고정 불변식

1. `allowed(argv)` 통과: 알 수 없는 명령, 변경 명령, 셸은 거부.
2. `projection_route(argv,name)` 결정: 고정 명령 56개는 유일한 이름을 가지며, PVE GET과 장치·게스트 경로는 정규식 하나에 귀속; 불일치·미등록 경로는 **실행 전 거부**.
3. 기존 위험 기능은 추가 게이트 유지: `--wake-disks`, guest probes, backend detail/prune 별도 opt-in 및 지정 대상.
4. 결과 채널 분리: 전문 프로젝터가 아닌 명령의 stdout은 임시 `_stdout`에서만 분석. 저장 stdout은 불변 최소 envelope; stderr는 허용된 고정 진단만.
5. 증거 메타데이터 분리: argv는 원경로를 복원할 수 없는 명령 계열/route, name·category는 허용된 고정값이나 실행별 HMAC.
6. 추가 보고서 보호: 호스트 이름의 보고서 재유입을 차단. 임시 `_stdout` 필드는 manifest에 포함되지 않는다.
7. 성공·UNKNOWN의 의미 분리: 수집 명령의 종료 코드와 **진단적으로 충분한 자료 확보 여부**는 별개.

## 4. RED/CI 근거

- 최초 RED: [Actions run 43453867350](https://github.com/mozzibara/PVE-DeepAudit/actions/runs/43453867350). **711개 테스트 중 실패 57, 오류 1**. alias, raw stdout, stderr, args 및 동적 증거 이름.
- 1차 회귀 중 RED: 기존 공식 백업/인증/API/SMART 테스트에서 안전한 `<redacted-…>` 표식과 상태별 유효 SMART 수치까지 사라지는 역호환성을 확인하고 복구.
- `EvidenceStore`에 이미 생성된 정해진 `[REDACTED: task identifier]` 표식을 잘못된 JSON으로 오판하는 경계도 수정.
- 실행형 매트릭스: `tests/test_command_evidence_boundary_red_v0529.py`, `tests/test_command_projection_registry_v0529.py`. 56개 고정 명령, 49개 PVE GET witness, 5개 게스트 커맨드, SMART 4개 read-only arg 옵션과 복수 장치, LVM/ZFS/시스템/방화벽/백업·스토리지 관련 부정·긍정 경로.
- Python 3.11 및 3.13 `unittest`, syntax compile, CLI smoke, unprivileged mock scan, static AST inventory 및 closed-route CLI를 각 CI 행렬에서 검증.

## 5. 정확성/호환성 영향

- 실시간/프로세스 내부 분석은 이전과 동일하게 허용된 원문을 읽을 수 있도록 보존한다. 따라서 SMART 진단 숫자·백업 판정·게스트 진단 회귀에 대한 기존 테스트를 유지한다.
- 영속 증거의 `argv`, `name`, `stderr`, 일부 `stdout` 구조는 **의도적으로 변경**됐다. 이전 JSON을 직접 파싱하던 외부 프로그램은 변환이 필요할 수 있다. `schema_version`을 자동으로 상향하지는 않았다.
- `evidence_routes.py`는 고정 읽기 전용 명령 허용목록을 **확대하지 않는다**. 승인된 수집 경로가 추가되는 경우 등록표 및 부정·긍정 테스트를 같이 확장해야 한다.

## 6. 엄격한 한계와 다음 감사 범위

- 이 1:1 증명은 `SafeRunner.run` 경로에 한정한다. `EvidenceStore.record`를 **직접 호출하는** 외부 어댑터/파일 가져오기 경로는 별도이다.
- 정규식 경로 49개를 대표 입력으로 검증했으나, 가능한 모든 문자열 조합이나 모든 API 응답 스키마를 실제 PVE에서 읽었다는 뜻은 아니다.
- 정적 AST 의사결정 위치 수는 동적 실행 분기 커버리지가 아니다. 프로젝터 내부의 모든 필드 조합·중첩 형식에 대한 완전한 검증은 별도 과제이다.
- `project_portable_report`가 모르는 자유 텍스트, 타 외부 어댑터, 모든 URL/호스트명/계정의 완전 비식별화는 보장하지 않는다. 증거를 읽는 사용자는 저장 증거를 보안 데이터로 취급해야 한다.
- GET 호출도 일부 PVE 스토리지 플러그인에서 마운트나 활성화를 유발할 가능성이 있다. 실제 장비에서의 무기동은 별도 확인을 요구한다.
- 본 작업에서 실제 장비 동작, PBS/USB 경로의 물리적 읽기 전용 무결성, 모든 파일의 복구 가능성은 검증하지 않았다.
