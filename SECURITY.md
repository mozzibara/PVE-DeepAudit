# PVE DeepAudit security policy

## Trust boundaries

1. **Collector:** runs fixed host-side read commands only, without shell, on an explicitly trusted PVE host. Running it with root privileges exposes root-readable system metadata, so audit the source first. VM/LXC lifecycle and configuration writes are not implemented.
2. **Guest inspection:** default disabled for LXC command execution. --guest-probes only executes a fixed command set inside already-running LXC. It creates short-lived processes and may be logged. Running QEMU guests are queried through Guest Agent OS-info only; arbitrary QGA shell execution is intentionally not included.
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
