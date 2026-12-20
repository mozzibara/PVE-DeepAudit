# MVP03-W2-MINIMUM-PRIVACY-ALLOWLIST-V1 — 승인 후보

- 작성일: 2026-12-20 KST
- 상태: PROPOSED / OWNER_FIELD_APPROVAL_PENDING / NO_LIVE_AUTHORITY
- 제품: `03510c9ef824d9f0405349727d483319407e23b3`, tree `2b731d9df0bf2364d3c829b4eb613138dbd89d6d`
- 정책: `6cef917954e01e11de36af5154a58413cdf78234`의 `MVP03-W2-MANDATORY-IMPLEMENTATION-SCOPE-2026-12-20.md`, C02/A01/A02, T06/T07/T14/T17, UC-R2, 기존 Native 허용목록.
- 목적: 이미 승인된 W2 필수 범위에 필요한 최소 신규 실제 값만 허용하는 후보. 기존 Native Route의 승인과 Legacy parser 존재는 새로운 실제 값의 승인으로 간주하지 않는다. 이 문서는 정책 초안이며 코드/정책 정본/실제 실행을 변경하지 않는다.

## 1. 공통 계약과 저장 위치

아래 표의 `P`는 **제안된 신규 실제 값**이며, 소유자의 정확한 본 문서 승인과 버전별 Route/schema 검증 및 코드·합성·CI 인수 전에는 활성화할 수 없다. `E`는 현재 Native에서 이미 허용된 값에 대한 재사용으로 기존 조건을 유지한다. `T`는 검증 중 메모리 내 일시 사용만 허용하는 후보로 영속 저장 금지, `X`는 신규 수집/저장 금지, `D`는 조건 미입증으로 보류한다. 이 표는 기존 E 권한을 확장하지 않는다.

- `S1`: 기존 C06 사유 세션 내 등록된 Operation의 **정규화된 projected capture** (원본 응답 전체가 아님). Segment/ledger의 기존 배치, 해시, source digest, 중복 거부, 수명/용량 계약 적용.
- `S2`: 같은 세션의 `guest-NNN.json` 및 기존 승인된 보고서 페이지의 `w2_native` typed 영역. Operation/evidence ID 및 필드 qualification으로 S1에 결합. Receipt에는 해시·고정 상태만. 소유자 전용 디렉터리 0700, 파일 0600, nofollow 및 exclusive 생성. 신규 저장소·DB·원격 sink 없음.
- `M`: 해당 고정 요청의 한시적 메모리. Projection 전에 원본 자유문자열을 로그, 임시파일, exception message, manifest, stdout diagnostic, report, receipt 또는 artifact로 복사하지 않는다.
- `Z`: 모든 P/T의 실제 값은 Safe/Public/AI Export, GitHub, Linear, 외부 전송 및 텔레메트리에서 제외. 기존 Native R07 private archive는 세션 전체 파일을 그대로 복사하므로 Safe Export와 다르다. P의 값을 포함할 수 있는 실제 private retrieval은 별도 정확한 운영 승인 전 금지. 필드별 마스킹이 자동으로 된다고 주장하지 않는다. 기존 E의 export 계약은 변경하지 않는다.
- `S1→S2 / Z`는 각 P 항목에 공통 적용. T는 M만, export 없음. 단위 변환은 지원 버전 공식 schema에 근거하고 미확인 단위를 추측하지 않는다.
- 필드마다 `DECLARED_API_REPORTED`, `CURRENT_CONFIG_REPORTED`, `PENDING_ADD/CHANGE/DELETE`, `OBSERVED_RUNTIME`, `NOT_OBSERVED`, `ACCESS_UNAVAILABLE`, `UNSUPPORTED`, `NOT_APPLICABLE`, `UNQUALIFIED`, `TARGET_CHANGED`, `DEFERRED_SIZE_LIMIT` 중 적용 가능한 상태를 보존. 0/false/빈 목록과 누락은 구별. 선언/현재 설정은 실제 적용 또는 연결의 보증 아님. 정규화된 결과와 원본이 동일하다고 표현하지 않는다.
- `U`는 strict uint64 (bool 불허), `B`는 bool 또는 검증된 API의 0/1 표현만, `N`은 finite nonnegative bounded decimal/number (NaN/Infinity, bool, 모호한 단위 거부). 표의 수치 제한은 저장 상한 후보이며 PVE 버전별 실제 허용 범위를 추가로 적용한다. 미지원/미확인 enum은 원문 대신 UNKNOWN. 중복 키/옵션/슬롯, overflow, 잘못된 타입, 범위초과 거부. 정상/누락 상태는 분리.

## 2. 고정 출처 후보

| 코드 | 출처 / 결합 | 현재 상태 |
|---|---|---|
| C | 기존 `/usr/bin/pvesh get /nodes/{node}/{qemu|lxc}/{vmid}/config --output-format json`; 발견된 고정 node/type/vmid만 | 기존 guard-config 재사용; 신규 typed projection 별도 namespace, digest/lock/vmid 의미 불변 |
| CC | 같은 config GET의 version-qualified current 옵션(`current=1` 의미를 정확한 PVE 8/9 schema에서 검증 후 고정 등록; 자유 인수 금지) | 신규 Route 등록 필요; 현재 활성화 금지 |
| R | 기존 `/nodes/{node}/{type}/{vmid}/status/current` GET | guard-status의 기존 pid/uptime/state 유지, 신규 gauge 독립 projection; running qualified generation만 |
| P | 기존 `/nodes/{node}/{type}/{vmid}/pending` GET | category/pending/delete/current_present 기존 E; 신규 고정 키 및 typed values만 후보 |
| S | 기존 `/nodes/{node}/{type}/{vmid}/snapshot` 목록 GET | E 그대로; 이름 및 snapshot config dump 금지 |
| H | 기존 host P2 storage/ZFS/LVM, bridge/VLAN, host/guest mountinfo fixed projection | 기존 source 재사용, 부족하면 명시 unavailable, 임의 path stat/탐색 금지 |
| G | 승인될 고정 Workload cgroup-v2 sample (아래 §5) | 실제 구현/Route 승인 및 운영 실행 아직 없음 |
| F | 기존 service health/status/restart-state 고정 evidence | 기존 E만 재사용; W3 Docker/PBS 별도 |

모든 C/CC/P/S/R/H 조합은 기존 C06 guard/target-stop 및 scheduler 계약을 재사용한다. 정지 게스트는 외부 선언만, 실행·start 금지. CC의 version-specific parameter 및 exact parser는 적용 전 확인하며 API 반환 기본 config를 effective라고 표시하지 않는다.

## 3. W2-1: 선언 및 관측 필드 (C02/T06/T07)

아래 키는 source의 실제 필드 또는 property-string 내 고정 subkey. `P` 전부 S1→S2 / Z. Q=QEMU, L=LXC, QL=양쪽. CC/P의 신규 값도 동일 필드·동일 투영 이외의 권한 없음.

| 출처/적용 | 원본 키 또는 고정 subkey | 자료형·최소 projection | 결정 / 목적 |
|---|---|---|---|
| C/QL | digest, lock, vmid | 현재 guard의 엄격한 digest/lock 상태/vmid | E 기존 신원 결합; 중복 저장 없음 |
| C/QL | cores | U, 1..65535; version bound | P CPU 구성 |
| C/Q | sockets, vcpus | U, sockets 1..65535; vcpus 0..65535, 0 의미 버전별 확인 | P topology/hotplug 선언 |
| C/Q | cpu (cputype/default property) | 고정 enum host,kvm64,qemu64,x86-64-v2,x86-64-v2-AES,x86-64-v3,x86-64-v4,other_builtin,custom,unknown. 후자 두 값은 분류만; custom 이름·flags·vendor 문자열 제외 | P CPU 유형 분류 |
| C/QL | cpulimit | N, CPU 개수 단위, 명시 0 보존, version bound; 0을 무조건 unlimited로 해석하지 않음 | P 선언 quota |
| C/QL | cpuunits | U; version/controller별 유효 범위; cgroup v1/v2 값 혼용 금지 | P 선언 weight |
| C/Q | numa, numaN | B 또는 고정 슬롯 카운트 및 유효 범위 내 노드/CPU 개수와 memory MiB→bytes (NUMA CPU ID 목록·hostnode ID 미저장) | P topology 요약 |
| C/QL | memory | U, MiB→bytes 검증 후 변환 | P 선언 메모리 |
| C/Q | balloon | U, MiB→bytes, 명시 0 보존 | P balloon 선언 |
| C/L | swap | U, MiB→bytes | P swap 선언 |
| C/QL | ostype | 버전별 표준 타입을 제한된 계열 enum linux/windows/bsd/solaris/other/unknown, L의 distro는 debian/ubuntu/alpine/archlinux/fedora/centos/rocky/almalinux/opensuse/gentoo/devuan/other/unknown; 원본 임의 문자열 제외 | P OS 분류, 실제 OS 아님 |
| C/Q | bios | enum seabios/ovmf/unknown | P firmware 유형 |
| C/Q | machine | enum i440fx/q35/virt/other/unknown; exact 표준 version suffix는 숫자 major/minor만, custom/raw 미저장 | P machine 유형 |
| C/Q | scsihw | enum lsi/lsi53c810/megasas/pvscsi/virtio-scsi-pci/virtio-scsi-single/unknown (version verified subset) | P controller 유형 |
| C/Q | agent.enabled, agent.type | B, type virtio/isa/unknown; 기타 property는 제외 | P QGA 설정, capability 아님 |
| C/QL | onboot, template, protection | B | P 시작/보호 선언 |
| C/QL | startup.order/up/down | U; order/지연 초, version bound | P 부팅 순서·지연 |
| C/Q | boot.order, bootdisk | 이미 허용된 fixed slot token(ide/sata/scsi/virtio/net + index 등 공식 목록), 순서 최대 128, 중복 거부; 임의 이름 미저장. old boot 문자 코드는 supported fixed enum으로만 분류 | P 부팅 선언 |
| C/L | unprivileged | B, 누락 시 unknown | P LXC 선언 privilege |
| C/L | features.nesting/keyctl/fuse/mknod/force_rw_sys | B | P LXC 기능 선언 |
| C/L | features.mount | fixed fs enum ext4/xfs/btrfs/nfs/nfs4/cifs/fuse/overlay/tmpfs/other, 최대 16; custom raw 제외, 버전 검증 | P mount capability 분류 |
| C/QL | clone/template linkage | 승인된 기존 managed base volume selector에 대한 explicit relation / fixed enum full/linked/unknown, 필요한 관계 존재 및 evidence only. 새로운 임의 VMID/이름/lineage 미저장 | P 조건부, 직접 증거 없으면 D |
| C/Q | ideN/sataN/scsiN/virtioN/unusedN/efidisk0/tpmstate0 | 고정 slot family/index, source kind managed/device-path/path/empty/media/cloudinit/unknown; canonical selector 기존 E만; source kind의 path 문자열 없음 | E+P 선언 슬롯 inventory, 최대 128 |
| C/L | rootfs/mpN | 고정 slot 및 source kind managed/bind/device/unknown; canonical selector 기존 E만 | E+P mount 선언 |
| C/Q,L | disk/rootfs/mp size | U bytes, official suffix/base verified; overflow/불명 단위 거부 | P 선언 크기 |
| C/Q | disk cache | enum none/directsync/writethrough/writeback/unsafe/unknown | P I/O 정책 |
| C/Q | disk discard, media | enum on/ignore/unknown; media disk/cdrom/unknown | P 장치 의미 |
| C/Q | disk backup/replicate/ro/ssd/iothread | B (지원 슬롯에만) | P 옵션 선언 |
| C/L | rootfs/mp backup/replicate/ro/quota/acl | B (지원 슬롯에만) | P mount·백업 정책 |
| C/Q | usbN, hostpciN | fixed slot family/index, category usb-port/usb-id/mapped/spice/pci-address/unknown (version-supported only), presence 및 count; 원본 USB serial/ID/PCI BDF/resource mapping 이름 미저장 | P passthrough 슬롯/유형, 실제 장착 아님 |
| C/QL | netN bridge/tag/firewall | 기존 canonical bridge/tag 1..4094/firewall bool | E 기존 범위 |
| C/Q | netN model | enum virtio/e1000/e1000e/rtl8139/vmxnet3/other/unknown, MAC 제외 | P NIC 모델 분류 |
| C/L | netN type | enum veth/other/unknown | P NIC 유형 분류 |
| C/QL | netN trunks | 유효 VLAN ID 1..4094, 지원 schema에서 명시된 개별 ID 또는 range를 정규화된 중복 없는 bounded range로 저장, 최대 128 ranges; 범위 초과 명시 defer, 임의 text 미저장 | P VLAN 선언 |
| C/QL | netN link_down | B | P 선언 link 상태 |
| R/QL | status/qmpstatus, pid, uptime, vmid, lock | 기존 guard 그대로, 신규 PID 사본 없음 | E |
| R/QL | cpu | finite N ratio 0..1, 정확한 버전 단위 검증 시만; 범위 밖은 unknown | P 관측 CPU 비율 |
| R/QL | cpus | N, version-defined CPU count/limit 의미 및 units 별도, 정수 여부 schema 검증 | P 관측 CPU 수치 |
| R/QL | mem,maxmem | U bytes, 정확한 schema 확인 | P 관측 메모리 |
| R/Q | balloon,freemem | U bytes, source-specific 확인 | P 관측 메모리 |
| R/L | swap,maxswap | U bytes | P 관측 swap |
| R/QL | template | B, 실제 template runtime 증거와 혼동 금지 | P API 상태 |
| P/QL | category,pending,delete,current_present | 기존 bool/category 그대로 | E |
| P/QL | key,value,pending,delete | 위 C 표의 P/E 고정 키/slot만; 현재·pending 각각 동일 typed projection. add/change/delete는 explicit API 존재·delete code 기반; 모호한 경우 unknown, raw key/value 금지. 비지원 키는 category 집계만 | P 변경 판별; 추가 수집 없음 |
| S/QL | current,snaptime,parent_present,running | 기존 bool/epoch/개수 및 집계만 | E, full snapshot config 금지 |

비필수 disk/network I/O 누계(diskread/diskwrite/netin/netout), 임의 HA state object, custom cpu flags/args, hookscript, name/description, cloud-init fields, SSH keys, guest full config는 신규 허용하지 않는다. E 아닌 기존 Legacy 항목을 이 표로 일반 허용하지 않는다. 선언 slots count의 완전성은 원본 parsing/coverage가 실제로 완전할 때만 true.

## 4. W2-2: Storage/Mount/Network 관계 (A01/T06/T07/T14)

| 출처 | 필드 | 자료형·projection | 결정 / sink |
|---|---|---|---|
| H+C | canonical storage/volume, backend metadata match, existing bridge/VLAN observations | 기존 P2/P3 approved selectors and states | E 기존 projection 및 sink |
| C+H | mount_source_kind, mount_destination_kind, mount_slot | fixed category managed/bind/device/root/other/unknown + fixed slot ID, no path | P S1→S2/Z |
| C+H | source_relation, destination_relation, backing_relation, readonly_declared, readonly_observed, backup_declared, replica_declared | typed states MATCH/AMBIGUOUS/UNAVAILABLE/UNKNOWN/NOT_APPLICABLE, B where qualified; fixed source/slot/evidence IDs only. 동일 이름이 물리 연결을 증명하지 않음 | P S1→S2/Z |
| H | host/guest mountinfo matched source/destination, flags | transient exact equality or independently qualified device relation in same session; no raw path/mount ID/dev tuple; projection only relation state + bounded RO/RW flags | T for identity M; P relation S1→S2/Z only if fixed route proves binding |
| C+H | bridge/VLAN/port relation, runtime_attachment_state | existing allowed bridge label, bounded typed tag/trunk and match state; actual port attachment only if already-qualified source proves, no reachability claim | E+P S1→S2/Z |
| C+H | storage_disabled/default/firewall default | preserve explicit/absent/unknown distinction, no false default | E; W4 separately |
| H | raw bind/source/destination paths, mount/root/namespace identity, dev major/minor, private network addresses, MAC | transient binding only if fixed evidence source/Route review permits; no new raw persistence, no arbitrary path stat/traversal, no hash of private path unless separately approved | T M only; otherwise D/X |

No Docker/Samba-specific business mapping or additional scanner. If existing count-only mountinfo cannot establish relation, return ACCESS_UNAVAILABLE. No arbitrary filesystem traversal. Cross-session path aliases and stable raw-hash IDs are excluded; fixed existing slot/evidence IDs sufficient for this proposal.

## 5. W2-3: workload cgroup-v2 (A02/T14/T17)

Candidate G route, not currently implemented or approved for execution. One bounded read-only sample per qualified running target, inside existing serial scheduler/budget. No caller-provided PID/path, no path naming inference. Use authoritative supported PVE PID/source and actual kernel process membership; pre/post bind to target/config/status, boot, PID and starttime, mount/cgroup namespace, cgroup dir inode and ancestor identity. `openat`/dirfd, O_RDONLY/O_NOFOLLOW/O_CLOEXEC, fixed filenames, regular cgroupfs verification, no symlink/traversal, no write, bounded ancestor depth <=32, sample bytes <=4096/file (smaller existing cap wins); no broad process/descendant scans. Missing/locked/stopped/drift/unavailable: fail closed. Do not change audit Worker Leaf, delegate/enable controllers or start workloads. Membership validation must not persist raw `cgroup.procs` or global PID list; bounded proof or unknown.

| Source fixed file | Allowed key/type & units | Projection/sink/limit |
|---|---|---|
| cpu.weight | U 1..10000; 0 only with verified version-specific idle semantics (else unqualified), no dedicated CPU claim | P S1→S2/Z |
| cpu.max | `{quota_usec: U positive or literal max, period_usec: U positive}` (kernel version ranges); no ratio inference of reserved cores | P S1→S2/Z |
| cpu.stat | usage_usec,user_usec,system_usec,nr_periods,nr_throttled,throttled_usec,nr_bursts,burst_usec U; version-supported keys only | P S1→S2/Z; cumulative counter not rate |
| memory.min,memory.low | U bytes; any `max` only if supported by exact interface/version, otherwise unqualified | P S1→S2/Z; local protection not min-of-ancestors |
| memory.high,memory.max,memory.swap.max | U bytes or literal max, version qualified | P S1→S2/Z; high throttle vs hard max distinct |
| memory.current,memory.swap.current | U bytes | P S1→S2/Z; sampled, not lifetime max |
| memory.events | low,high,max,oom,oom_kill,oom_group_kill,sock_throttled U, kernel-supported; fixed label for hierarchical/local-only mount semantics or UNKNOWN | P S1→S2/Z; no causal health inference |
| cpu.pressure,memory.pressure,io.pressure | some/full fixed sections if present; avg10/60/300 bounded 0..100 decimal, total U usec; missing full not 0 | P S1→S2/Z; no monitoring |
| qualified ancestors cpu.max,memory.max,memory.swap.max | same typed controls, ordinal depth only (<=32), observed completeness flag, minimum hard upper bound only if fully qualified; shared quota not dedicated, no effective protection from simple minimum | P S1→S2/Z |
| pre/post transient identity | existing qualified target and status, boot UUID, PID/starttime, namespace inode, cgroup dev/inode/dirfd, mountinfo selectors, membership/ancestor chain | T M only; no raw IDs/paths, no hash/pseudonym of private identifiers persisted |
| sample qualification | monotonic offset in existing session bounded time; target/evidence IDs already permitted; state, before/after match B, ancestry_complete B, scope flags | P S1→S2/Z; no absolute timestamp or new host identifier needed |
| F existing service evidence | existing fixed status/health/restart evidence | E existing; new restart count/policy deferred unless exact fixed source and purpose proven; no arbitrary service name/config |

No `memory.reclaim`, `cgroup.kill`, controller writes, other files, PID list or process arguments. An ancestor hard cap is an upper bound, not guaranteed allocation; weight/protection semantics are distinct. Counter increase requires another separately authorized sample; not proposed here. Unsupported cgroup v1/hybrid returns unsupported, not assumed v2.

## 6. W2-4: integration/acceptance/negative contract

- Existing `_project_stdout` and `_verify_projected_stdout`, `_work_specs`, `production_dispatch`, `Ledger.put`, existing report paging and pinned source digest. New projection must have strict canonical allowlist and validate normalized representation, never use generic Legacy projector as permission. Existing guard digest/lock/pid/uptime and target stop unchanged. No new persistence primitive. Keep exact historical source for historical replay; no schema/byte-layout compatibility assertion without proof.
- Verify actual config semantics against supported installed version before source Route activation; no arbitrary `pvesh` arguments, no snapshot name lookups, no changed privilege. Separate existing Route reuse from new CC/G read-only route registration.
- Positive/negative tests: false/0/missing/invalid/duplicate/overflow/NaN, type-specific slots and property strings, stopped/running/drift/lock, current/pending distinctions, unsupported controller and ancestor depth, PID reuse and namespace changes, wrong cgroup fs/dirfd/symlink, unknown paths, byte/time/resource limits and target-stop, 128-volume/32-NIC cap, 513-target partial/complete fixture, deterministic receipt replay. Sentinels for paths, MAC/IP, IDs and secrets must be absent in every sealed normalized member/report/diagnostic, and safe export must exclude new fields. Do not claim actual private R07 archive is redacted. No actual operation in development.
- Fixed limits unchanged: total 24h, 23h collection/1h finalization, one collector, CPU 25% of one CPU, 600s batch, CPU 60/90s, memory high/max 256/512 MiB, swap 0, pids 32, raw 4GiB/total 6GiB, disk reserve max(2GiB,10%), metadata 64KiB. If field or report exceeds limits, retain existing evidence, explicit deferred/unknown or fail-closed. No resource change or extra retry.

## 7. Deny list (no new capture/persistence authorization)

X: password/token/key/secret/SSH keys/auth URL/env/cloud-init payload/credentials/full configuration or arbitrary command output/content; raw descriptions/comments/name/hostname not already allowed; arbitrary paths, MAC/IP, USB serial/vendor/product IDs, PCI opaque selector/resource mapping names, principal/owner/user IDs, raw cgroup/namespace/mount/process identity; raw full snapshots/config/custom CPU flags, args, hookscript content, custom lxc config, idmap ranges. Existing E values remain subject to original authorization. T exception is narrowly limited to identities required for qualified read-only in-memory binding as stated in §4–5, not credential extraction. No raw hashes/aliases of disallowed identities, outbound transfer or arbitrary commands. Actual install/update/audit/sign/replay/export/SSH/PBS/permission changes and Main merge remain separately gated.

## 8. Evidence and limits

- Exact source archive from CI 50566279992, Artifact 17341786582, candidate source SHA256 `42d26f464be0eafd1d5900013823675f1776427b5ab9361af584acc29165afab`; exact tree independently reconstructed. `mvp02_execution.py` 3579–3626 (guard), 1830–1868 (P/S), 4801+ (pure W2), `mvp02_collector.py` 180+, 449+, 520+, 544+, 901+, 2154+, 2608+ (private R07 archive), `local_audit.py` 388–424 (private permissions), 4889+, 5870+, 7036+, `runtime_api_assurance.py` 12–20/58–139 (Legacy typed concepts, not new Native authorization), `lxc_mount_assurance.py` 18–142 (Legacy mount concepts), `admin_readonly_runtime.py` 661+.
- Official policy: https://github.com/mozzibara/PVE-DeepAudit/blob/6cef917954e01e11de36af5154a58413cdf78234/docs/governance/MVP03-W2-MANDATORY-IMPLEMENTATION-SCOPE-2026-12-20.md
- Public reference: https://github.com/proxmox/qemu-server/blob/master/src/PVE/API2/Qemu.pm ; https://github.com/proxmox/pve-docs/blob/master/generated/pct.conf.5-opts.adoc ; https://github.com/proxmox/pve-docs/blob/master/pct.adoc ; https://docs.kernel.org/admin-guide/cgroup-v2.html ; https://docs.kernel.org/6.1/admin-guide/cgroup-v2.html . Public master docs are not exact installed PVE 8/9 evidence. The official PVE HTML qm.conf/pct.conf/API viewer could not be opened in this review. All version-specific enums, units and parameter compatibility remain gated before activation; proposal ceilings are conservative policy selections, not universal Proxmox maxima.
- No live evidence, private audit files, host/PBS commands or actual export used. Prior 03510c9e CI is 8/9 workflows, 12/14 jobs; RR06 OPEN. This proposal does not accept W2 or inherit W1 equivalence. W2 PARTIAL_IMPLEMENTATION/OPEN, BAK-20 In Progress, Production HOLD, Auto Deploy DISABLED.

## 9. Approval wording

Recommended exact approval only after review of this candidate: “MVP03-W2-MINIMUM-PRIVACY-ALLOWLIST-V1의 P 및 T 항목과 S1/S2/M/Z 제한을 승인합니다. E 기존 계약과 X/D 차단을 보존하고, 실제 실행 없이 고정 Route·Projection·Replay 및 합성 검증을 개발하세요. 별도 실제 운영 승인, RR06, MVP01/MVP02/W1 및 Main 병합 금지를 유지하세요.”

Until explicit approval of the concrete list, status PROPOSED. Even approval of this list alone does not authorize actual collection, installation, update, signing, export, replay on real data, privilege or Main merge. Any further field/type/route/export expansion needs separate owner approval.
