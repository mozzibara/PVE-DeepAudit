# 2026-12-08 — Universal Local audit direction (operator-approved)

**Current governing policy:** [UC-2026-12-08](docs/governance/UNIVERSAL_LOCAL_CHARTER_2026-12-08.md) and [migration register](docs/governance/UNIVERSAL_LOCAL_MIGRATION_2026-12-08.md). Host-native root, fixed read-only probes, one operator launch, immediate private raw persistence, separate Safe Bundle; service-specific authentication/commands deferred. This supersedes conflicting historical active scope/approval/privacy gates ONLY for the future local mode. Existing legacy contracts, installed v0.5.51, consumed records, prior evidence, read-only/no mutation, source integrity and CI remain preserved. Source/design work permitted; actual PVE audit/deploy/sign/credential changes not authorized. Automatic deployment DISABLED, production HOLD. STEP 00 scope approved; STEP 01 file inventory/disposition complete, semantic review incomplete. No implementation or live acceptance claimed. The remainder of this file is historical and must not override UC for new local mode.

---

# PVE DeepAudit security policy

## 2026-12-02 — Native Root 기본 아키텍처 전환 (운영자 명시 결정, 최우선)

기본 배포는 PVE 호스트의 운영자 승인·서명된 불변 릴리스에서 root로 읽기 전용 수집·결정론적 분석·증거 및 기술 보고서를 생성하는 Native Root 모드로 전환한다. 기존 P0-1~6 진단·개인정보·UNKNOWN·검증 계약과 자율 GitHub 소스 개발/CI/PR은 보존한다. P0-G는 폐기 유지. 외부 protected Worker, 5개 Worker 계정, 이중 Python Rootfs, Worker release/approval 서명 및 Attestor는 기본 설치의 선행조건이 아니다. 기존 코드는 선택적 고급 모드로 보존하되 신규 자동 배포 승인·활성화 없음. Native root 코드 변경은 운영자 별도 검토·정확한 SHA/서명·승인 및 복구 계획 필수; 기존 L0~L2 비특권 Worker 예외를 root에 확장하지 않는다. AI root shell, 임의 명령, host/guest/PBS 설정 변경, 자동 복구·수리 금지 유지. Codex CLI/OAuth/API 키는 PVE root에 설치하지 않는다. 외부 AI는 검증된 최소화 보고서와 고정 검사 ID만 사용한다. 실제 원격 연동·게스트 전송은 EVIDENCE_DEPENDENT. Native Install Kit는 아직 미제작, 기존 Operator Kit v2는 기본 경로에서 대체 예정이며 PVE에서 실행 금지. 이번 전환은 설계 및 첫 의존성 경계 구현; 기존 비운영 Worker PASS는 Native 인수 증거가 아니다. PREDEPLOY_P0_COMPLETE=FALSE; INSTALLATION_AUTHORIZED=FALSE; NOT_INSTALLED; AUTOMATIC_DEPLOYMENT=DISABLED. 아래 과거 Worker 전제·요구사항은 Native 기본 경로에 적용되지 않는다. [새 아키텍처 및 로드맵](docs/governance/NATIVE_ROOT_ARCHITECTURE.md).

## Trust boundaries

1. **Collector:** runs fixed host-side read commands only, without shell, on an explicitly trusted PVE host. Running it with root privileges exposes root-readable system metadata, so audit the source first. VM/LXC lifecycle and configuration writes are not implemented.
2. **Guest inspection:** default disabled for LXC command execution. --guest-probes only executes a fixed command set inside already-running LXC. It creates short-lived processes and may be logged. Running QEMU guests are queried only through fixed Guest Agent OS, filesystem and network metadata endpoints; arbitrary QGA shell execution is intentionally not included.
3. **Third-party findings:** imported through data-only JSON. External tools are neither installed nor executed by the adapter. Treat claims as unverified until independently confirmed.
4. **Codex AI:** MUST run as a different, no-sudo unprivileged OS account. Running as root is programmatically blocked. Only compact summary fields are transmitted; raw command evidence is not supplied.
5. **Artifacts:** scan output is private by default (0700 directory; 0600 files). Reports may contain network, storage, service and hostname metadata. Do not publish, upload to untrusted services, or put in Git.
6. **Credentials:** never check in CODEX_HOME, auth.json, API keys, Proxmox passwords or tokens. Redaction is best-effort, **not** guaranteed. Raw Proxmox config may contain sensitive values; audit outputs require protected storage.

## Threats / residual risks

- Prompt injection through imported findings or machine logs: AI prompt labels evidence untrusted; not a complete defense. The dedicated OS account and read-only sandbox provide defense in depth.
- Codex sandbox escape or unsafe config: the wrapper uses --ignore-user-config and --sandbox read-only, but OS-level user isolation is required. Do not grant AI access to privileged SSH keys or PVE management sockets.
- Read-only probes can still alter non-configuration state (access log entries, disk wakeups, guest process table). No strict zero-side-effect promise.
- Host commands may invoke distribution helpers/plugins. Review OS packages. Do not run on an untrusted host.
- External JSON is bounded to 1 MB and 1000 items; malformed inputs are rejected, not executed.
- Current subprocess stdout/stderr is capped in retained evidence; prefer imposing an external resource limit on very large installations.
- No automatic remediation, command generation, deletion, restoring, or changing VM/host configuration exists.

## Reporting a vulnerability

Use a private security report in the repository; avoid posting secrets, full audit logs or access tokens in public issues. Preserve evidence hashes when reporting a reproducible failure.


## v0.2 specific mitigations

- Portable disk metrics use a serial-derived SHA-256 fingerprint instead of raw device serial. The private raw SMART evidence may still contain serial numbers; keep it local.
- The default SMART JSON read requests standby avoidance; this is best-effort. Only `--wake-disks` intentionally bypasses this guard. USB bridges can still perform internal commands that wake hardware.
- Redaction examines nested JSON and scalar credential-like values but remains best-effort. No automatic upload of raw evidence is permitted.
- New security observations are warnings/info, not remediation commands. An external firewall may protect the host even if the Proxmox firewall is disabled.
- `compare` never claims a missing finding was fixed, because failed probes can hide it.

## v0.3 controls

- Subprocess output is bounded in memory and the entire subprocess group is
  terminated on timeout or overflow; no unlimited temporary file spooling.
- Dynamic Proxmox paths accept GET only, validated node/VMID/storage/UPID.
- Private evidence may still contain operational metadata. Report metrics
  hash disk WWN/serial; synthetic identifier collisions block trend matching.
- HMAC keys must remain external to the run and protected by mode 0600.
- Neither key attestation nor read-only backup artifact inspection proves
  a successful restore.

## v0.5.1 security boundaries

- The Proxmox certificate-info endpoint can return full PEM. DeepAudit accepts
  it into bounded process memory but saves only SHA-256, validity, public-key
  size, SAN count and an optional Boolean expected-host match. Subject, issuer,
  SAN strings and PEM are discarded at the collection boundary.
- A TCP/TLS handshake is attempted only to 127.0.0.1:8006; it hashes the served
  DER certificate without issuing an HTTP request. This cannot prove a
  remote client trusts the chain or can reach the management interface.
- nft ruleset and table output is reduced before writing evidence to
  structural counts, with no rule expressions, IP addresses or comments.
  Neither presence nor running status alone proves effective packet filtering.
- Backup history is bounded to five 200-row pages within a 90-day query window.
  Concurrent task creation can reorder pages; duplicates and truncation are
  reported as unknown/incomplete, not certified complete.
- The recovery metadata importer never contacts PBS or restores data. Strict
  schema validation rejects unknown/free-text fields. Source timestamps,
  verification outcomes, encryption and restore-drill dates remain **external
  assertions**, even when the source hash is preserved.
- Per-user token and TFA data is permission-filtered; masked output does not
  imply exhaustive global security coverage. Optional management DNS/IP is
  compared before evidence persistence and only a Boolean result is saved.

## Independent v0.5.1 security audit findings

- Secret-bearing **JSON member names** were masked in addition to values.
- External adapter, recovery and HMAC key input use bounded descriptor-based
  reads with non-symlink regular-file checks, mitigating final-component path
  substitution and FIFO/device denial of service.
- Codex output capture is bounded and terminates a dedicated process group
  on output overflow or timeout; the result is created with atomic O_EXCL and
  mode 0600 rather than a path recheck followed by overwrite.
- CI checkout/setup-python actions are pinned to verified Git commit SHAs,
  not mutable major tags. Updates now require an explicit reviewed SHA bump.
- These controls do not guarantee protection from secrets encoded in wholly
  unknown formats. The audit root must still be trusted and reports private.
- The official PVE archive API can return its final status in the `status`
  field. A permission-filtered or 90-day task archive never certifies complete
  lifetime backup history or a successful restoration.


## v0.5.2 optional network and external-data threat model

- PBS is opt-in only. Three bounded HTTPS GET requests to verify/GC/prune job listings require a private nonsymlinked token file and TLS hostname/CA validation. No redirect, authentication bypass, raw response storage, job execution or restore verification. Permission-filtered counts never prove full datastore visibility.
- Management TLS opt-in performs a single CA-trusted, hostname-validated handshake against an explicitly provided host/port. It does not send HTTP, prove remote internet exposure or observe firewall efficacy from external networks. No target name is persisted.
- Host archive opt-in streams SHA-256 from existing mode-0600 regular files with size/time/inode checks, never extracts private archives. Matching bytes are not proof of independent media, content quality, encryption or restore success.
- Imported osquery/OSV/Grype/SCAP JSON/XML is bounded and projected to hashed identifiers and limited rule states; no scanner/SQL executes. Vulnerability DB provenance, policy applicability and origin authenticity remain external-unverified.
- Docker arbitrary labels are eliminated before evidence persistence. Network IP/MAC fields are excluded from the portable relationship graph. Hashed labels and local interface names can still be identifying metadata; preserve private artifacts.
- Schedule-check and two-point performance rates are local observations, not secure third-party schedulers or bandwidth throughput certifications. All mutating PVE/MCP/guest commands remain excluded.


ComplianceAsCode importing validates an XML Benchmark/Profile document with bounded size/elements, rejects DTD/entity and extra processing instructions and stores only hashes/counters. No host policy evaluation or generated remediation is executed; output remains external-unverified.
