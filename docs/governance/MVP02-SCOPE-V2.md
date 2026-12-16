# PVE DeepAudit — MVP02-SCOPE-V2 (저자원·24시간 분할 감사)

- 승인 식별자(본 계획 부여): `PVE-DEEPAUDIT-MVP02-SCOPE-01`
- 상태: `SCOPE_APPROVED / RESOURCE_POLICY_REVISED / PLAN_PREPARED / IMPLEMENTATION_NOT_STARTED`
- 개정: V1 원본 SHA-256 `ee46a78432148758f73bfb0eafff713972a624718f25a89cb45e5e84bb3952fd`; C01–C16 및 승인 범위 유지, C06을 전체 Host/Guest 세션 오케스트레이션으로 확대.
- 추가 사용자 요구 원문: “검사에 사용되는 시간은 길어도 괜찮습니다. 중요한건 자세히, 모든 정보를 검사하는 것입니다. 자원 제한이 문제라면, 한번에 많은 조사를 진행하는게 아닌, 작은 단위로 여러번 조사하도록 해도 됩니다. 자세한 방법은 알아서 추천안으로 선정해주세요. 시간은 최대 24시간으로 설정합니다. 다만 코드 병목으로 인한 무제한 대기 혹은 오류의 경우 정상 차단되도록 해야합니다. 나중에 미니pc 를 재구축하면 자원이 현재보다 부족해질 가능성이 있으니, 저자원에서도 상세 검사가 가능하도록 계획하세요.”
- 날짜: 2026-12-14 KST
- 범위: F01~F06, E01~E11 전체. F06+E06 통합, 16개 실행 계약. 기존 UC-R2 유지.
- 원문 승인: 기존 승인된 MVP-F01~F06과 다음 추가 범용 개발 항목을 MVP 02 개발 범위로 승인합니다: MVP-E01 USB SMART, MVP-E02 하드웨어 Inventory, MVP-E03 스토리지 상세 정보, MVP-E04 FreeBSD 범용 조사, MVP-E05 Linux·Appliance 조사, MVP-E06 Guest 전체 핵심 조사, MVP-E07 Docker Inventory, MVP-E08 PBS 상세 Inventory, MVP-E09 백업 파일 메타데이터, MVP-E10 네트워크 선언·Runtime, MVP-E11 PVE 운영 메타데이터. 중복 항목은 통합하고 MVP 01을 보존하면서 전체 개발 계약, 단계별 구현 및 검증 계획을 수립하세요. 실제 PVE 설치·업데이트·감사는 별도 승인 전 수행하지 마세요.

## 1. 기준선 및 증거

| 기준 | 고정값 |
|---|---|
| MVP01 제품 | v0.5.53 / `1ff0695db48bdb11b8c830d431eeb8c5f72829af` |
| Product Tree | `9c56eb0946706243a30144eed3904df77674a348` |
| 문서 Main | `3a0a73f4ecfce6ba5ddd919d83247b0345be5bce` |
| Main Tree | `68ce75bd62001bc3cde86a957fc7f9244ceec6b2` |
| 설치 Release(기존 증거) | `v0.5.53-1ff0695db48b` |
| 설치용 Native Kit | 기존 Manifest e48d518c0afd2c8701f00dc873afe537c5f9020030b47f704ce69f2e6c482083, 133 payloads. 실행 결과의 서명 release manifest와 구분 |
| STEP12 | [종료 영수증](https://github.com/mozzibara/PVE-DeepAudit/pull/160#issuecomment-7674231950) |
| MVP01 | [동결 기록](https://github.com/mozzibara/PVE-DeepAudit/pull/160#issuecomment-7674615398) |

2026-12-14 GitHub Main, product tree 및 두 영수증 재조회 일치. 제출 TEST-01 ZIP, 검수 등록부, Main AST artifact 내부 633-file 소스 아카이브 재열람. 감사 엔진 SHA-256 c24cdfebe5fcf7727366603cbe10719ede2a967d4c0860130ac29937bc8de4eb 일치. 기존 검수 등록부는 942 operations, 397 actual launches, 728 operation records, 132 guest probes, 107 report docs, 36 indexes. 실제 launch 396 SUCCESS, 1 RESOURCE_LIMIT; 실행되지 않은 ACCESS_UNAVAILABLE 331 및 NOT_ATTEMPTED 214. QGA 후속 차단 170, PBS/Docker 미설치 145, CPU 이후 미실행 199, 시스템 서비스 누락 11행. 수량은 명령/계획/관측 집계이며 시스템 건강/수집률이 아니다. 이 계획은 이전 독립 재검증 결과를 근거로 사용하며 이번에는 전체 Raw replay를 다시 실행하지 않았다.

## 2. 규범 계약

1. MVP01은 immutable commit/tree 및 기존 signed pair/Raw/Report/영수증을 유지한다. 향후 개발 브랜치 제안: `feature/mvp02-universal-detail`, base exact document Main. 새 제품 버전 후보 `0.5.54` (버전 이력 확인 후 확정). 별도 PR, 승인 전 main merge 금지. 신규 개발이 기존 STEP12 완료를 취소하지 않는다.
2. 한 번의 운영자 실행; 기존 trusted Control, signed release, exact commit/manifest, one-use update 및 SSH identity 정책 유지. 새로운 profile/digest/schema(예: personal-local-v3) 추가; 기존 v2 계약/옛 Raw 해석 및 report bytes 변경 금지. 역사적 데이터의 교정 분석은 별도 derivative이며 원본이나 기존 report에 덮어쓰지 않는다. 신규 profile은 실제 option/profile/budget을 plan, signature binding, raw/report, result/verification에 동일하게 기록. old result hardcoded false를 새 profile에 그대로 사용하지 않는다.
3. 고정 typed read-only argv/API, target selection validated. 임의 shell, 명령 조합, guest input 실행, new authentication/privilege, network scan, guest start, service activation, disk mount, storage activation, SMART self-test, backup/restore, credential collection, 자동 repair/retry/deploy 금지. 실행 잠금·private Raw/Report 생성·cgroup 관리 등 감사 자체의 정상 writes는 허용. 읽기 동작의 power/atime/log 영향은 명시; no-wake 절대 보장 금지.
4. 새로운 수집 경로에는 source ID, capability/applicability, target binding, bounds, privacy projection, raw provenance, normalized schema, reason taxonomy, representative positive/negative fixture 및 replay test를 연결. 기존 수집기 중 안전 검토된 command/parser/projector를 재사용하되 legacy 전체 orchestration이나 위험 command를 그대로 호출하지 않는다. 공식 지원 여부는 구현 단계에서 대상 설치 버전의 문서/소스와 검증. 지원하지 않는 기능은 explicit UNKNOWN/UNSUPPORTED, PASS 아님.
5. 공개 저장소에는 합성/비식별 fixture, 코드, 공개 가능한 정책과 최소 결과만. 실제 TEST-01 ZIP/운영 digest/경로/Guest ID/자격증명은 외부에 공개하지 않는다. private technical metadata는 개인 저장. secret/environment/whole config dump 금지. Docker labels/options, PBS owner/ACL, repo URL 등은 필요한 필드만 투영. 안전한 raw capture 자체의 범위 설계; 단순 보고서 마스킹으로 raw 비밀 유출을 덮지 않는다.
6. 필수 Host 기준 수집 실패=exit 3; integrity 미검증=4; 사전 조건=2; interruption=130; bounded success=0, verified partial=1. 새 데이터의 상태와 capability를 구분. full_inventory_verified=false 정책 유지. 정상 제외가 false partial을 만들지 않되 누락을 성공으로 승격하지 않는다.

## 3. 통합 개발 계약 등록부 (16개)

우선순위 P0=실제 핵심 누락 해결, P1=승인된 일반 상세 수집, P2=관리 메타데이터. 모두 scope 내 필수 개발/판정 대상이며 순위는 제외 승인 아님. 각 행의 완료 조건은 오프라인 구현/검증 조건; 실환경 수집 성공은 별도 gate.

| 계약 | 승인 매핑 | 우선순위 | 구현 및 완료 조건 | 검증 |
|---|---|---|---|---|
| C01 | F01 | P0 | PVE text/QGA base64 응답 형식을 별도 인식; 실제 응답의 선택 truncation 필드 부재를 공식 계약에 맞게 처리. 완료/exit/타입/중복/인코딩/잘림/대상 guard 유지. _guest_observation 및 후속 route 연계 | T01 실제 관측 형태의 비식별 RED→GREEN; malformed, signal, nonzero, truncated, ambiguous encoding 거부; 원본 미수집 후속 출력 생성 금지 |
| C02 | F02 | P1 | systemd unit 이름 및 escaping 문법의 field-specific parser, credential 문자열이 정상 service identifier라는 이유로 누락하지 않음. 실제 credential content 불수집 | T02 11개 누락 행에 해당하는 합성 fixture, 정상/escaped/invalid/injection/secret-field 테스트 |
| C03 | F03 | P1 | package/capability 기반 applicability. 완전한 설치 목록에서 앱 부재가 확정된 경우만 NOT_APPLICABLE; 부분 목록은 UNKNOWN, 설치되었으나 권한/daemon 접근 불가 ACCESS_UNAVAILABLE. raw collection state와 semantic state 분리 | T03 145개 관련 기존 상태 원인 재현; installed/absent/unknown/denied cases; 불필요 launch 0 |
| C04 | F04 | P1 | service files/units, timer files/units 및 개별 source coverage 독립 판정; 집계는 필수 source의 실제 상태로 계산 | T04 서비스 부분/타이머 정상 fixture; 정상 timer OBSERVED 유지, 부분 service 유지 |
| C05 | F05 | P1 | physical/partition/dm/md/ZFS zvol/loop 등 유형 구분, zd 계열 Raw를 유용한 virtual node로 보존. SMART 적격 장치 후보에서 virtual 제외. 부모 관계는 증거 기반 | T05 실제 4 zvol 형태 및 unknown/mixed parent fixture; 중복/alias/잘못된 물리 연결 방지 |
| C06 | F06+E06 | P0 | 24시간 단일 승인 세션, Host/Guest 전체 작업 DAG, 저자원 직렬 bounded batch, core-first breadth-first 및 round-robin, 완료 단위 봉인/체크포인트, 전체 조사 계획의 유한 종료. 자원 압력에 따라 신규 작업만 보류/재배정. 기존 target guard 유지, 불확실 작업 재실행 금지. §4 개정 자원/감시 계약 적용 | T06/T17–T25: 12/9 및 다수 대상 모델, 저자원/장시간/누적 예산/페이지/오류/timeout/재시작/호스트 reboot/저장소 부족/검증 중단/동일 세션 중복 실행 시험. 핵심 기회 및 모든 적격 작업 disposition; 실제 수집 성공은 별도 검증 |
| C07 | E01 | P0 | 적격 USB SMART 기본값을 새 profile에 편입. USB VID/PID, transport/device type, power guard, boot/device identity 확인. 지원 경로만 read, standby/unsupported/unknown 명시. no wake guarantee 없음 | T07 active/standby/unknown bridge/power failure/identity drift/virtual device/SMART exit bit mask; self-test/enable/force prohibited; 실제 USB 호환성은 live gate |
| C08 | E02 | P1 | DMI/sysfs/PCI/USB/hwmon, 메모리 slot/size/speed, BIOS, device driver, sensors/팬. 기존 collect sensors·USB 재사용; dmidecode/lspci는 신규 safe route 검토 | T08 정상/누락 도구/VM/비지원 DMI/sensor/부분 행; credential/serial privacy policy, 명령 누락 independent |
| C09 | E03 | P1 | LVM PV/VG/LV/thin data+metadata, 기존 안전한 local mount capacity/inodes, ZFS properties/snapshot/scrub metadata, PVE volume relations. C05 유형 모델 재사용 | T09 기존 inactive/remote/automount 경로 접근 금지, command JSON malformed/alias/multipath/partial; backend activation 없음 |
| C10 | E04 | P0 | FreeBSD kernel/OS/package/process/interface/route/listener/mount/df/PF 조회. existing admin fixed command + projection 우선 재사용, 지원된 QGA 및 PVE 응답이 확인된 경우. OPNsense 전용 설정/secret 제외 | T10 FreeBSD+QGA capability fixture, supported/missing command, Linux parser 적용 금지, OS 미확정 시 추론 금지 |
| C11 | E05 | P1 | Debian/RPM/APK 및 지원 init 분류; HAOS는 제한적 QGA/서비스 메타데이터, 기타 OS는 capability 기반. 기존 Debian-only metadata guard 개선 | T11 deb/rpm/apk/systemd/non-systemd/HAOS/unknown fixture; 실제 지원만 OBSERVED, 잘못된 OS 추정 금지 |
| C12 | E07 | P1 | Docker 기존 active daemon에 한해 고정 GET list/정형 조회, container state/image/ports/network/volume/mount/restart/Compose 관계. list route 재사용, 상세 inspect는 별도 검토·허용 필드 투영; raw secret/env/label/options 과수집 금지 | T12 already-running and activation-excluded, daemon inactive/socket activation blocked, missing engine, injection, bounded JSON, secrets redaction before persistence, no POST/exec/pull |
| C13 | E08 | P0/P1 | PBS version, datastore, task, verify/prune/GC/sync, capacity, namespace/group/snapshot owner/protected/verify metadata where supported and authorized; existing local and pbs_readonly projections reuse. 기존 인증/ACL만 사용, 권한/지원 불명은 명시 | T13 local PBS installed/missing/denied, version/endpoints, pagination, partial ACL/namespace, no token read/export/creation, no task initiation/restore; actual PBS core coverage live gate |
| C14 | E09 | P1 | 이미 활성화된 적격 local mounts의 backup filename/size/time metadata 기본 편입, symlink/path/race/entry/output bounds. mount/activate/automount/content read 금지 | T14 existing bounded helper reuse, eligible vs remote/unmounted/symlink/changed mount, pagination/limits, no backup contents |
| C15 | E10 | P1 | NIC speed/duplex/driver/firmware, bridge/bond/VLAN/IPv6, DNS config safe fields, PVE firewall & SDN declaration versus runtime, host-guest relations. existing network APIs/projections reuse. declaration vs observation vs connectivity distinct | T15 topology fixture, missing interface/driver, SDN unsupported, mismatch and drift, private identifiers & secret field projection; no active network probes |
| C16 | E11 | P2 | users/roles/ACL metadata, HA, replication, snapshot/pending, time sync, subscription, repository, boot/uptime, bounded logs. fixed read-only API/version checks; no password/token/key/auth URL or user business data | T16 enabled/absent/forbidden/not-supported, partial page, secret projection, log caps, no HA/replication/snapshot mutation |

## 4. Scheduler & resource design — V2 선정안 (규범)

### 4.1 목표 및 세션 경계
- **LOW_RESOURCE_DEEP** 신규 profile의 설계 후보명. 운영자 1회 실행/승인으로 Host, Guest 전체 작업을 세션 내부에서 순차 분할 실행. 모든 C01–C16 적용 가능 범위를 최대한 수집하고, 계획 소진 즉시 종료. 24시간(86,400초)은 목표 시간이 아닌 절대 상한. 서버 측 수집, checkpoint, cooldown, 종료 처리, report 생성, independent replay를 포함. 전송은 별도 bounded fetch이며 감사 재실행 금지. 부팅 간 deadline 리셋 금지. 실제 OS suspend 포함 경과시간을 셀 수 있는 Linux CLOCK_BOOTTIME 등 monotonic 기준 검증; clock 변경으로 연장 금지. 호스트 reboot/세션 소유권 상실은 중단 처리, 자동 재시작/재승인 금지.
- 23시간까지 수집을 허용하되 저장·검증 시간 추정에 따라 더 일찍 신규 작업 admission 중단. 기본 마지막 1시간을 봉인·보고·재검증에 예약. 24시간 도달 시 살아있는 정상 감독 프로세스가 작업 중단/검증 미완료 판정. 시간 한도 밖에서 추가 probe 또는 무한 join 금지. 비정상 커널/하드웨어/원격 guest task의 실제 종료 시점은 절대 보장하지 않음. `UNCERTAIN_EXECUTION` 및 격리 상태 유지.
- `full_inventory_verified=false` 유지. 모든 발견 대상과 계획된 적용 가능 source/field/페이지의 disposition 추적. 명령 성공률을 수집률로 간주하지 않음. 자료량과 시간/접근/안전 제한 때문에 완전한 수집을 보장할 수 없으면 명시적으로 PARTIAL/UNKNOWN. 원본 수집 범위, 분석 범위, private report 범위 및 미수집 원인 구분.

### 4.2 순차 분할 작업
1. R0: Host/PVE/Guest 전수 discovery, bounded paging, 유형/상태/적격성 및 조사 DAG 생성. 고정 Guest 8개 제한으로 영구 배제하지 않고 모든 발견 대상의 유한 작업 목록/페이지를 유지. 900 Operation 상수도 신규 profile에서 페이지/작업별 제한으로 대체, 역사적 v2 유지.
2. R1: 모든 적격 Host/Guest 핵심 OS/상태/하드웨어/네트워크/스토리지 최소 조사. Host 신규 상세 작업이 Guest 전체의 기회를 소진하지 않도록 core reserve 확보.
3. R2: OS별 상세 패키지·서비스·프로세스·네트워크·마운트 등, 라운드마다 대상 간 순환. R3: 적용 가능한 USB SMART, Docker, PBS, LVM/ZFS/백업, 네트워크 및 PVE 상세 수집. R4: 남은 페이지/후속 의존 작업/독립 조사, 지원되는 범위에서 유한 페이지 종료 확인. R5: sealed unit의 streaming merge, report 및 replay. 기본 동시 collector 1, target-local batch는 작은 유한 묶음. 기존 root/guest target guard, identity, signed provenance 유지. guard 공유는 동일 target generation과 before/after drift 검증이 성립하는 bounded batch만 허용.
4. 작업 unit은 고정 source ID+target+generation+page/cursor+policy version으로 식별. 각 unit의 planned/started/terminal state, 실제 argv/API ID, 시간, CPU, bytes, source hash, 적용성/누락 원인과 checkpoint를 기록. 완료 unit 재실행 금지. 시작하지 않은 작업만 같은 세션에서 다음 batch에 이월. 이미 실행된 오류/timeout/불확실 unit은 자동 retry 금지. 안전한 독립 작업은 계속, 공유 경계나 대상 identity가 불확실하면 해당 target/전체 stage 중단. 명시적 별도 승인 없이 종료된 세션 재개 금지. 부분 출력은 보존, 성공으로 승격 금지.
5. batch 종료 시 원본 조각과 index를 불변 봉인하고 원자적으로 checkpoint publish, 기존 결과 overwrite 금지. crash 중 pending record는 terminal success로 간주하지 않음. 하나의 session lock, 동일 제품/profile/target binding 및 session sequence 유지. 최종 report는 시간 범위와 각 관측 시각, drift/conflict, 페이지 누락, 중간 실패 표시. 24시간 조사 결과는 원자적 시점 snapshot 아님.

### 4.3 권장 저자원 기본값 — 선정된 초기 구현/검증 정책 (실환경 적용은 별도 승인)
| 항목 | 기본 설계값 |
|---|---|
| 전체 session wall | 86,400초 (수집+봉인+보고+재검증), 종료 즉시 반환 |
| 신규 작업 수집 cutoff | 최대 82,800초, 최소 마지막 3,600초 finalization 예약; 추정 필요시간에 따라 조기 cutoff |
| 동시 collector | 1 (동일 target에 동시 probe 없음) |
| collector CPU rate | 논리 CPU 1개 기준 25% (`cpu.max=25000 100000` 후보); 고부하 시 10%/일시 정지, 검증된 범위에서만 자동 복귀 |
| 세션 CPU | 300초 총량 절단 제거. 25% rate와 절대 deadline 아래 이론상 21,600 CPU초(6시간 상당; quota burst/회계 차이 별도); 실제 모든 batch 합산, counter reset으로 무한 실행 금지. 감독/시스템/guest 부하는 별도이며 포함하지 않는 범위 명시 |
| batch | 최대 10분 wall, CPU 60초 soft admission stop / 90초 hard safety cap; 현재 작업의 예산 예약, hard cap 중단 시 해당 unit 불확실 처리, 미시작 unit만 이월 |
| 작업 timeout | 일반 30초, 검토된 느린 조회 120초, 예외적 유한 작업 최대 300초; 절대 deadline/잔여 batch에 맞춰 더 짧게 제한 |
| worker memory | 256 MiB 목표, 512 MiB 초기 hard cap, swap 0, PID32; 대표 저자원 fixture에서 검증. 필요한 headroom 없으면 신규 작업 유예, memory 한도 내 분할/streaming 우선. 미충족 시 명시적 blocker; 무조건 512 MiB에서 모든 source 가능하다고 주장하지 않음 |
| priority | nice +10, 지원되는 경우 idle I/O priority (감사 자체 프로세스만), background service 변경 금지 |
| 자원 압력 | MemAvailable/PSI/CPU/load/공간을 bounded interval(15초 후보)로 관측; 메모리 headroom floor=max(256MiB, 실제 검증된 작업 예산+감독/OS 예약을 충족하는 값) 및 운영 부하 threshold를 fixture로 확정. 독립 OS/guest 영향 완전 통제 불가. cooldown 30–120초, 연속 pressure wait 최대 15분, 같은 24시간 budget에 포함; persistent pressure면 PARTIAL/blocked, 무한 대기 금지 |
| Raw segment | 기존 4 MiB streaming 단위 재사용; 전체 output을 RAM에 쌓지 않음 |
| 출력 상한 | 일반 명령 16 MiB 초기/큰 paged source 256 MiB 이내, page/cursor 단위 유한 bounds; Raw 총 4 GiB ceiling, 전체 감사 저장량 6 GiB ceiling(Report/metadata 포함), 기존 여유 2 GiB와 filesystem 10% 중 큰 값을 안전 예약. 실제 free와 report reserve에 따라 더 낮은 admission; 저장 공간 부족 시 sealed partial. 기존 자료 자동 삭제 금지. 4/6 GiB는 구현 검증 후보 상한, 미확보 자료를 억지로 잘라 성공 처리 금지 |
| 다운로드 | 기존 SSH host identity 유지, 한 session, heartbeat/진행 감시, idle 120초/전송 절대 60분 후보. 실패 시 서버 원본 보존, `--fetch-only` 명시적 재호출. 장시간 결과는 private local spool; console progress는 stderr, stdout machine-readable 유지 |

CPU/memory 숫자는 선택된 개발 기본값이며 실환경 적합성은 테스트 필요. 25%는 전체 4코어의 25%가 아니라 1개 논리 CPU 상당의 25%. Host collector cgroup은 guest 측 실행의 CPU/memory/종료를 강제하지 않음. 별도 guest task identity/timeout/uncertainty 처리. cgroup controller 생성/활성화나 기존 서비스 이동은 실제 별도 승인 없이는 금지.

### 4.4 Watchdog 및 유한 실패 계약
- 기존 `local_audit.py` `_limits`(3600), `_DEADLINE`, `CPU_BUDGET_USEC`, `CGROUP_LIMITS`, admission/operation constants, `_DERIVED_DEADLINE`(cooperative only)과 `release_management.py` PERSONAL_CHILD_TIMEOUT=1860, PERSONAL_REPLAY_TIMEOUT=300, PERSONAL_OPERATOR_TIMEOUT=2220 및 `ops/native/native_operator.py` timeout, CLI/update/profile/digest/result/verification, 통합 다운로드 script를 함께 개정. 새 profile만 적용; v2 역사적 constants/schema/verifier 그대로.
- 제어/감독 프로세스는 worker와 별도 bounded 감시 경계에서 동작; 압력에 의해 수집 worker가 멈춰도 독립 deadline/heartbeat 관측. supervisor 자체 무한 wait 금지. 작업별 PID/cgroup/remote identity, started marker, progress sequence 기록. 단순 heartbeat나 무의미한 출력은 의미 있는 progress로 인정하지 않음. heartbeat 10초, supervisor stale 60초 후보, per-unit absolute timeout 30/120/300초 우선, batch 10분, session 24시간. report/replay도 bounded subprocess/streaming checkpoints와 독립 절대 deadline. 제한 시간은 새로운 output에 의해 리셋하지 않음.
- timeout 시 TERM 후 5초, 필요 시 소유한 worker boundary KILL 후 최대 10초 재확인(잔여 전체 deadline 내). 외부/기존 PVE service/guest를 임의 종료하지 않음. uninterruptible I/O(D-state), host freeze, remote QGA task 등의 종료 확인 불가 시 `UNCERTAIN_EXECUTION`; 같은 target 후속 실행 차단, shared containment 불확실하면 전체 수집 중단. 무한 join/lock 대기/재시도 금지. supervisor가 정상 작동 가능한 범위의 종료 및 정확한 상태 반환을 시험하고, 물리적 강제 종료 보장하지 않음.
- 실패 분류: 정상 계획 소진, 안전한 batch rollover, 자원 압력 유예, 지원/접근 제한, command failure, timeout, no-progress, storage reserve, session deadline, uncertain execution, integrity failure. exit 0/1/2/3/4/130 기존 의미 보존; 새 timeout/uncertainty 상태의 exit 매핑 명시, 검증된 부분 결과만 exit1. 집계/정규화/검증 실패는 sealed Raw 보존하되 verified report/완전 수집으로 선언 금지.
- 실제 시간 24시간을 소요하는 시험을 모든 CI에서 요구하지 않음. monotonic fake clock/accelerated scheduler fixtures + 실제 짧은 Linux cgroup/timeout/process cleanup + 저메모리/CPU pressure 실측 + 중간 종료/아카이브 fixture. 24시간 실환경 안정성은 별도 승인 live gate에서만 검증; 합성시험 결과를 live 증거로 승격하지 않음.

### 4.5 수집 품질·개발 검증 추가 등록부
| Test | 필수 검증 |
|---|---|
| T17 | 24h absolute deadline, clock jump, suspend accounting, 23h cutoff/finalization reservation, parent/child/CLI deadline alignment |
| T18 | batch rollover, all eligible targets/finite pages, >8 guest / >900 planned operations, completed unit exactly-once, no retry of failed/uncertain unit |
| T19 | 25% one-core rate, 256MiB target/512MiB hard, PID32, pressure and cooldown, aggregate accounting, non-PVE disposable fixture |
| T20 | hang, output flood, silent process, ignored TERM, detached descendant, blocked report/replay, stale heartbeat/no progress; bounded stop or explicit uncertain |
| T21 | target churn/reboot, old checkpoint, crash during publish, lock conflict, uncertain guest execution; no unauthorized resume or reuse |
| T22 | large paged inventory, output and filesystem caps, streaming verify, storage reserve, no auto delete, partial report correctly graded |
| T23 | Native signed profile/budget binding, exact actual options/results, old v2 replay byte equality, timeout/exit consistency |
| T24 | integrated audit/download, long SSH progress/idle, transport fail and fetch-only, no automatic audit retry, unique private artifact |
| T25 | comparison same 12/9 workload and synthetic larger/low-resource workload: eligible target opportunity, required field/source dispositions, actual observed field count, missing reasons, guard overhead, peak memory/PID, CPU/wall/bytes; no fabricated coverage |

## 5. State and data contracts

- `OBSERVED`: verified actual source, applicable, normalized within scope; `PARTIAL`: valid subset plus missing detail; `NOT_APPLICABLE`: positively established scope exclusion; `UNSUPPORTED`: known platform/tool capability unavailable; `ACCESS_UNAVAILABLE`: eligible but access not available; `UNKNOWN`: insufficient evidence; `GUEST_STOPPED`, `DEFERRED_*`, `NOT_ATTEMPTED`, `RESOURCE_LIMIT`, `UNCERTAIN_EXECUTION`: explicit lifecycle/budget state. Preserve raw execution state separately (SUCCESS is not OBSERVED). No blanket PASS for unsupported/missing. Package absence must have reliable complete inventory evidence; otherwise UNKNOWN. `BOUNDED_SUCCESS` is bounded coverage, not full inventory/health.
- Keep historical raw/profile/registry digests, signed identities and deterministic replay. New report pages and coverage fields versioned; no reinterpretation of historical hash manifests. Candidate evidence derivative references source snapshot, actual fields versus synthetic tests labeled. New option actual states (USB SMART, mounted backup metadata, safe export, bounds) validated by trusted Control and replay; safe export default remains off. Existing Native install/update paths must distinguish legacy vs new profile and reject mismatched plan/manifest/confirmation.
- Audit+download script version independently, not silently modify MVP01 script. Pin exact approved new commit, trusted Control, strict host key. One explicit audit, download only exact new result; do not conflate exit 1 with transport fail. fetch-only mode, ambiguity/no overwrite/symlink/failed archive handling, archive CRC and byte transfer verification, Windows redirected Downloads, private file permissions; no automatic upload/GitHub publication. Audit authorization separate from operator download choice; do not attach raw to public CI.

## 6. Ten implementation and acceptance stages

| Stage | Scope | Deliverables / gate |
|---|---|---|
| M02-00 | Planning / exact baseline | Scope register, immutable pins, private evidence inventory, affected module & test mapping, baseline discrepancy register. Current stage: plan prepared; no writes to repo. |
| M02-01 | C01–C05 | Actual evidence RED before fixes, minimal compatible changes, T01–T05, old replay unchanged. |
| M02-02 | C06 | Fair scheduler and budget accounting, deterministic tests T06, implement 24h session/batch/watchdog/low-resource policy and T17–T25, verify CPU/guard overhead and thresholds. |
| M02-03 | C07/C10/C11 | USB SMART, FreeBSD, Linux/Appliance support; typed routes/eligibility/read-only negative tests T07/T10/T11. |
| M02-04 | C08/C09/C14 | Host hardware/storage and existing mounted backup metadata; topology and bounded guard tests T08/T09/T14. |
| M02-05 | C12/C13 | Docker/PBS scope with applicable-only access; local/fixture tests T12/T13; no new service/auth provisioning. |
| M02-06 | C15/C16 | network and PVE management metadata; T15/T16 and explicit secret exclusions. |
| M02-07 | Integrated offline candidate | New version/profile/signature/registry/replay/report/native control and update contract, new standalone script, exact offline CI, artifacts, no inherited pass; prepare PR candidate. |
| M02-08 | Independent acceptance / merge | Verify exact head/base/tree/blob, changed paths, CI logs and used artifact bytes, coverage contract register. Present candidate for separate main merge approval; after authorized merge verify exact new main CI. No live actions. |
| M02-09 | Separate actual installation & comparison/freeze | Only after explicit approvals: signed update with existing trust and retained previous pair, one controlled audit and private result retrieval; compare TEST-01 and TEST-02; freeze MVP02 only after gates. No actual installation/update/audit currently authorized. |

## 7. Verification gates

- V01 immutable baseline: product and doc exact pins, original closure + MVP receipt, historical archives untouched. V02 source scope and version/profile: complete F/E→C→T trace, no unrelated features. V03 exact historical replay: same v2 status, report byte equality, origin/integrity, optional sanitized derivative with new parser. V04 actual defect RED/GREEN C01–05; old test failures not hidden. V05 16/16 contract dispositions with representative positive & negative tests, unsupported real-world targets retained. V06 scheduler and bounds: deterministic 12/9 fixture, fair core goal, no unbounded retries, resource stop, churn/uncertainty; verify T17–T25 including absolute deadline, no-progress, low-resource, batch rollover, sealed checkpoint and watchdog. V07 source safety/privacy: fixed argv/GET, no mutations, secret pre-persistence constraints, static persistence/Native dependency audits; no new privilege. V08 native integration: verified options, profile, plan/signature, lock, errors, exit codes, historical compatibility; all new artifacts REVIEW_ONLY. V09 script fixtures: normal/partial/blocked/SSH fail/ambiguous/archive tamper/fetch-only/Windows path; actual Windows/PVE pending. V10 exact full CI: 9 workflows/13 jobs Main push baseline, expected PR+push 16 workflows/23 jobs if existing trigger matrix unchanged; derive actual workflow matrix from candidate, all required runs/jobs success, inspect logs, skipped conditional steps only. V11 artifact identity: download actual used Native Kit and relevant acceptance archives, CRC/SHA, manifest/payload/source tree and exact head/merge identity. Review-only artifact != installed authorization. V12 independent stored verification + user approval: exact candidate report, remaining limitations, separate merge approval. V13 live candidate: after separate explicit approval, exact signed install and one audit; integrity 5/5, all eligible guest core opportunities where budget permits, USB/PBS/Docker/FreeBSD only where eligible; compare actual evidence. V14 MVP02 final closure: no known mandatory defect in accepted scope, limitations retained, exact stored docs/receipt after approval. No live PASS inferred from offline CI.

## 8. Test comparison and success criteria

| Metric | MVP01 TEST-01 | MVP02 expected evidence |
|---|---|---|
| Guest discovery | 12, running 9 | all visible discovered; 9/9 core opportunities in equivalent fixture; actual target count may differ |
| QGA | 2 successful envelopes misclassified; 170 dependent ops blocked | both observed shapes accepted under verified conditions, no false follow-up block; live QGA capability result separate |
| Systemd | 11 normal rows excluded | zero known valid-row exclusion on fixtures, preserve true invalid rows |
| Not applicable | 145 app-absent ops misclassified | correct semantic status for proven absence; no artificial PARTIAL; uncertain remains UNKNOWN |
| CPU | 300.059776 sec, 1 RESOURCE_LIMIT, 199 later not attempted | 24h bounded serial batches, core-first fair allocation, measured improvement under equivalent workload, no 300s session hard stop; actual limits and reasons |
| USB SMART | default off | eligible guard-compatible targets default attempted, standby/unknown unsupported correctly represented |
| PBS | real PBS core not reached | real PBS eligible core targeted; existing credentials only; counts and limitations |
| Integrity | host/guest/origin/private replay/private permissions true | preserve applicable 5/5 and old replay, no fabricated source |
| Report | 107 files | deterministic versioned pages, counts not target; no missing verified pages |
| Coverage | PARTIAL | improvement per applicable domain/source/field, not blanket success; full_inventory_verified=false |

## 9. Reuse and code review inventory

- `src/pve_deepaudit/local_audit.py`: qga_transport_state, _guest_operation, _guest_metadata_eligibility, _fair_guest_admission/_guest_candidate_groups/_dynamic_schedule, _personal_coverage_summary/_personal_audit_outcome, report pages, USB/backup helpers. Existing admission is already fair by type at target admission but not full core sweep; change actual schedule, not just labels.
- `admin_readonly_runtime.py` / `admin_readonly_projection.py`: FreeBSD, HAOS, distro, QGA decoder, local PBS, fixed Docker GET list candidate. Existing fixed Docker list path doesn't prove active daemon or support all inspect fields; verify new detail paths and guard. `docker_inventory.py` limited existing projection, do not claim full reuse.
- `collect.py`: existing sensors, lsusb -t, PV/VG/LV JSON, PVE firewall GET, df/PVE storage status candidates; never blindly reuse broad df/pvesm backend probes. DMI/PCI/NIC detail needs explicit new route review.
- `pbs_readonly.py`, `pbs_inventory_assurance.py`, `pbs_job_assurance.py`: existing scoped authenticated metadata/projection; no automatic credential extraction or role creation, new selectors/version semantics reviewed.
- `release_management.py`, `cli.py`, `ops/native/native_enrollment.py`, Native Kit & workflows: current v2 result flags false, exact profile/signature/replay binding. Add reviewed new profile and version without invalidating old. Existing `tests/test_local_*`, `test_admin_readonly_*`, `test_native_personal_update.py`, `test_pbs_*`, `test_trove_docker_inventory.py`, `test_cv4pve_*`, `test_universal_transition_ast.py`, `test_snapshot_usb_hardening.py`, `test_release_version_contract.py` reuse for representative tests.

## 10. Authority / present disposition

Planning only completed; C01–16 implementation not started, T01–25 new tests not run. Existing MVP01 PASS is historical. No GitHub write, branch, tag, commit, release or new product installed. No actual PVE access, audit, signing, key generation, transfer, staging, update, rollback or deployment. Production HOLD, Auto Deploy DISABLED. Existing R12/R32/R33/R34 limitations remain, no historical exhaustive reopening. Actual new environment verification, current official tool compatibility and chosen resource defaults/thresholds remain pending implementation and separate live approval. The 24h maximum and split execution approach are user-directed; numeric batch/CPU/memory/storage/watchdog thresholds are selected engineering defaults to validate, not measured guarantees. Branch/profile/version names and test thresholds are planning proposals, not independently approved release metadata. The plan is local; it may be saved to a new dedicated development branch during implementation, excluding private evidence.

References: [MVP01 source](https://github.com/mozzibara/PVE-DeepAudit/tree/1ff0695db48bdb11b8c830d431eeb8c5f72829af), [UC-R2](https://github.com/mozzibara/PVE-DeepAudit/blob/3a0a73f4ecfce6ba5ddd919d83247b0345be5bce/docs/governance/UNIVERSAL_LOCAL_PERSONAL_USE_AMENDMENT_2026-12-11.md), [manual](https://github.com/mozzibara/PVE-DeepAudit/blob/3a0a73f4ecfce6ba5ddd919d83247b0345be5bce/docs/governance/PERSONAL_LOCAL_OPERATOR_MANUAL_V053.md), [final receipt](https://github.com/mozzibara/PVE-DeepAudit/pull/160#issuecomment-7674231950), [MVP01 designation](https://github.com/mozzibara/PVE-DeepAudit/pull/160#issuecomment-7674615398).
