# PVE DeepAudit v0.5.39 — isolated privileged read-only broker

## Implementation status

The code implements an **optional** root-owned Unix Domain Socket collection broker connected to the v0.5.38 SSH forced-command gateway. This is **source/CI implementation**, not installation or live access to the Proxmox mini-PC. GitHub integration alone cannot open a private LAN SSH session.

The operator must provision a root-owned immutable installed release, separate non-root SSH auditor, socket directory, policies and server host key. Merging a PR never deploys code to a hypervisor.

## A / B / C decision

| Candidate | Diagnostic scope | Security/maintenance trade-off | Decision |
|---|---|---|---|
| Root-owned Unix Domain Socket + SO_PEERCRED | Local root-only pvesh, guarded SMART, NVMe, mdRAID, bounded host metadata | Root service is trusted code; immutable root-owned release and tight socket policy are critical | **Implemented**, opt-in |
| Proxmox HTTPS API token (GET only, privilege separated) | VM/LXC, node, storage, backup via Proxmox ACLs | Native ACL but no raw SMART/USB access; CA/token lifecycle | Complementary future backend, NOT installed |
| Fixed sudo/doas helper | Selected executable actions | Privilege rule drift; argument/input parsing hazards | Not selected; **no sudo ALL** |

Official Proxmox user and token permissions, including PVEAuditor,
VM.Audit, Datastore.Audit and Sys.Audit, are described at:
https://github.com/proxmox/pve-docs/blob/master/pveum.adoc

Linux Unix Domain Socket SO_PEERCRED reference:
https://man7.org/linux/man-pages/man7/unix.7.html

## Authority and data flow

1. ChatGPT Work Local may choose one of eight *existing* audited family IDs, encoded as strict JSON, through the seven-verb SSH gateway. It cannot submit a raw shell command or VMID.
2. The SSH gateway loads an owner-protected configuration; optional broker_socket must be the exact literal /run/pve-deepaudit/broker.sock. Work cannot choose the Unix socket path.
3. The existing SafeRunner validates the source command, bound evidence name, source projector, guest/disk wake rules.
4. For registered privileged families only, SafeRunner forwards the in-process argv and trusted evidence name to a local broker client. A connection failure NEVER falls back to local direct execution.
5. The root broker verifies SO_PEERCRED UID, separately validates a root-owned exact-schema policy, rechecks SafeRunner's static/dynamic allowlist and projection route, and applies its **own** restricted PVE GET URL vocabulary and physical resource scope.
6. The broker runs an absolute fixed executable with a bounded child-process capture routine (shell=False, safe environment, process group timeout and maximum output).
7. The broker discards raw stderr. Transient raw stdout travels back over a root-owned group-restricted Unix socket to the unprivileged dedicated audit process. SafeRunner performs existing privacy projection BEFORE persistent EvidenceStore writes.
8. Work receives only the existing verified/minimized report and completion summary. No root shell, arbitrary file download, PVE mutation method, package update or CI-triggered deployment action exists.

The broker itself returns a generic denied response and writes only an enum-only outcome event to the system journal. The SSH gateway's separate private JSONL ledger and flock remain in force.

## Dynamic resource rules and limitations

Two operator-controlled broker modes are available:

- pinned: only explicitly listed VMIDs, storage IDs and device names, under one pinned Proxmox node.
- verified-inventory: fresh root-side pvesh cluster/resources, node/storage, or lsblk JSON must confirm the requested guest type/VMID, storage or physical device. The AI does not supply discovery contents. Membership is validated for each privileged selector, rather than accepting an arbitrary ID matching a regex.

Default policy disables QGA GETs and storage content GETs. Enabling QGA permits a narrow, pre-registered informational GET that can contact the guest agent. Enabling storage content metadata may access a storage backend or cause I/O. SMART requires -n standby, but some USB bridges or disks may still wake up. No host scan can guarantee zero physical side effects. PVE GET prune-preview, full arbitrary volume detail, password/token reads, VM start/stop, PVE POST/PUT/DELETE, guest-process pct exec, restore, scrub, RAID repair and SMART self-test are absent from the privileged broker.

The existing non-root Docker inventory and PBS TLS/token GET adapter retain their own safeguards. Docker-in-LXC process probes are separately opt-in at the existing gateway and disabled in the sample. Backup job success is not restore proof. A replaced or inconsistent USB bridge/device remains unverified even if a SMART command returns success.

The privileged broker **does not yet cover every SafeRunner PVE GET route**. Unsupported or inaccessible sources must remain unavailable/UNKNOWN. The independent two-tier source allowlist is intentionally narrower than the command.py validator.

## Operator-only deployment (NOT performed by this PR)

Use ops/broker/privileged-broker-policy.example.json and ops/broker/privileged-broker.service.example as references only. Verify the actual pve node name, dedicated non-root client's numeric UID and primary GID. The service policy file must be root:root 0600 or 0400, with root-owned non-writable parent directories. The Unix socket directory /run/pve-deepaudit must be root:root 0755 and contain no symlinks. The server creates a root-owned 0660 socket restricted to the configured client GID and additionally checks SO_PEERCRED UID. The CLI privileged-broker entrypoint refuses a non-root process or a forced-command SSH environment.

The systemd service must use a **pinned, reviewed root-owned** executable and virtual environment. Work/GitHub clones must NEVER be writable by or hot-loaded into a running root broker. The SSH gateway remains a normal non-root account with an operator-owned 0640 policy. Use ops/broker/ssh-gateway-with-broker.example.json only after creating/validating the actual socket.

An operator with console access must check service policy, sshd -t, sshd -T -C, host key fingerprint, socket ownership, signed/reviewed release, SELinux/AppArmor/systemd conditions, and negative tests against shell, SFTP/SCP, forwarding, VMID guessing and concurrent sessions. Preserve a rollback and an independent access route before any SSH or systemd change. This repository does not remotely provision root accounts or reload PVE services.

## Test and evidence matrix

- Independent broker policy schema, duplicate keys and root client rejection
- PVE GET-only command whitelist; unknown endpoints and operation methods denied
- VMID/guest-kind/node/storage/device selectors denied unless pinned or verified from the server's own current inventory
- SMART standby gate; no arbitrary device/shell/argument injection
- SO_PEERCRED caller UID checking
- SafeRunner integration without direct-execution fallback
- Raw stderr elimination, source-bound projection preservation, generic transport denials
- Existing SSH exclusive session and seven-verb request validation
- Source AST persistence registry includes root socket creation, root-only chown/chmod, owner-checked unlink and enumerated syslog
- Existing full Python 3.11/3.13 regression, evidence route registry and report schema tests remain mandatory

Local/CI verification commands:

    python -m unittest discover -s tests -v
    python tools/audit_persistence_sinks.py --format summary
    python tools/audit_command_evidence_routes.py --format summary
    python tools/audit_direct_evidence.py --format summary
    python tools/audit_report_semantics.py --format summary

Successful CI proves only isolated source behavior against mocks and fixtures. It **does not** establish a live Work Local-to-miniPC connection or PVE 8/9/SMART/USB hardware correctness.

## Future isolated deployment and loop

GitHub PR and merge are free to update the **repository**, not the installed root executable. After CI succeeds, a human-operated immutable-release updater should install an approved SHA into a new root-owned version directory, run offline tests, switch a reviewed service reference, retain old releases, and provide a manual rollback. An audit finding should be rerun against an independently authorized new version and compared with the old evidence; UNKNOWN must not be promoted to healthy due only to missing data.

Work Local/private network reachability, host key pinning, actual SSH accounts, root service installation and real mini-PC acceptance remain explicitly **unverified** in the repository.
