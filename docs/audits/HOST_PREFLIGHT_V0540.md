# PVE DeepAudit v0.5.40 — non-installing miniPC host compatibility preflight

## Boundaries and implementation status

This is **pre-installation observation**, not installation and not a live PVE acceptance test. The script at
\`ops/preflight/readonly_preflight.py\` depends only on Python's standard library and is designed
for **stdin-only execution** with \`/usr/bin/python3 -I -B -\`. It does not import
the DeepAudit package, write files, allocate directories, change permissions,
run smartctl/lsblk/pvesh, run an active audit, interact with VM/LXC guests,
start/stop/reload services, install packages, change SSH, or modify Proxmox.

It may read public executable metadata, protected operator policy files
(if the invoking user already has permission), and short fixed-command output:
\`/usr/bin/python3 -I -B -c ...\`, \`/usr/bin/pveversion --version\`,
\`/usr/bin/systemctl show ...\`, and **only with an explicit real client address**,
\`/usr/sbin/sshd -T -C ...\`. No network requests or privilege escalation.

**Important boundary:** login/audit operations on a host may produce operating-system access logs.
"Does not modify Proxmox" here means **no deliberate configuration, application-data, service,
disk, VM/LXC or package writes**. Host logging, ordinary command execution and observational
device queries do not prove physically zero side effects.

## Trusted source and execution

Use a previously verified copy of the **private GitHub** repo on the operator's
workstation (not a writable worktree auto-loaded into a root daemon).
Confirm the reviewed commit and SHA-256 of the preflight script through an
independent channel. Do not copy the script to the hypervisor if an existing
operator-controlled authenticated SSH channel can deliver it over stdin.

From the workstation, while in the checkout root:

\`\`\`sh
# REPLACE with an existing authorized administrator host/account. This MUST
# NOT be the restricted seven-verb pve-audit ForceCommand account.
# Verify and pin the server's SSH host key OUTSIDE this step first.
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes operator@PVE_HOST \
  '/usr/bin/python3 -I -B -' < ops/preflight/readonly_preflight.py

# Only when the effective SSH Match parameters are actually known:
ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes operator@PVE_HOST \
  '/usr/bin/python3 -I -B - --ssh-client-addr CLIENT_ADDRESS --ssh-client-host CLIENT_HOST' \
  < ops/preflight/readonly_preflight.py
\`\`\`

A non-root administrator account can run this safely, but it may not read
private policies. **UNKNOWN is the correct result** in that case. For authoritative
root-owned metadata inspection, use an already authorized root console/session
without changing SSH, sudoers, user or service configuration. The tool never
requests or grants root access.

Do not run a remote \`curl | sh\` installer, don't disable SSH host key checking,
and don't invent a network address to turn SSH Match checks green.

## Checks and interpretation

| Domain | Check | Failure meaning |
|---|---|---|
| PVE version | \`pveversion --version\` fixed informational query | Only PVE 9 approved; EOL PVE 8 is blocked |
| System runtime | x86_64 and \`/usr/bin/python3\` 3.11+ | Impossible or unobserved launcher |
| Broker binaries | exact pinned paths for pvesh/smartctl/nvme/mdadm/udevadm/nft/lsblk | pvesh required, optional diagnostic scope warns |
| Release directory | root:root, nonwritable to others, no symlink | Missing means preparation, unsafe existing directory blocks |
| Active pointer | root-owned relative \`releases/vX.Y.Z-<12hex>\` only | Unexpected target blocks |
| Signer file | root-managed public key metadata and strict principal syntax | No trust anchor means preparation; no cryptographic verification without signed bundle |
| Broker policy | private JSON, node matches running node (comparison only), peer UID/GID, fixed UDS | Wrong scope/identity blocks; raw identifiers withheld |
| SSH gateway policy | non-root, pinned broker socket, owner-only audit location shape | Authority or path mismatch blocks |
| Broker service | loaded/inactive and exact frozen-lifecycle Python entrypoint | Legacy entrypoint blocks; no \`systemctl\` mutation |
| Effective SSH | \`sshd -T -C\` using *actual* client address/host | Old \`venv\` ForceCommand or enabled forwarding blocks |
| UDS conflict | fixed runtime socket directory and socket inode metadata | Existing unknown socket blocks, missing means preparation |
| Real miniPC | physical USB bridge, SMART standby, guest integrations, actual PVE API | **UNKNOWN** until separate live read-only acceptance |

All stdout is a bounded structured JSON report with static check IDs,
status enums and fixed descriptions. It omits hostname, IP, node, UID/GID values,
VMIDs, disk serials, MACs, config body, stdout/stderr of diagnostics and
signing-key content.

Result statuses: \`PASS\` = requirement observed; \`WARN\` = optional capability
or inactive-state operator review; \`PREPARE\` = expected pre-install missing
provisioning; \`UNKNOWN\` = insufficient authority/observation; \`BLOCK\` =
concrete incompatibility or unsafe existing configuration. Final decisions:
\`BLOCKED\` (exit 2), \`NOT_READY\` (exit 1), and \`REVIEW_REQUIRED\` (exit 0).
**Even zero blockers cannot be interpreted as automatic deployment approval.**
Manual trust bootstrap and live read-only PVE/hardware inspection remain UNKNOWN.

## Static compatibility issue corrected in examples only

The old \`ops/ssh/sshd-pve-audit.conf.example\` and
\`ops/ssh/authorized_keys.example\` used
\`/opt/pve-deepaudit/venv/bin/pve-deepaudit\`, while
the v0.5.40 privileged broker example uses
\`/opt/pve-deepaudit/active/entrypoint.py\`.
The examples now point to the **same signed active release** via
\`/usr/bin/python3 -I -B\`. Editing examples in GitHub **does not**
change an actual Proxmox installation or SSH server. Effective SSH Match,
authorized_keys paths, host key pinning, service user and gateway
config still require independent operator review.

## Supported and unsupported confidence

Official Proxmox documentation: v9 uses Debian 13 (Trixie);
v8 uses Debian 12 (Bookworm) and reached EOL in August 2026.
References:
- https://github.com/proxmox/pve-docs/blob/master/pve-faq.adoc
- https://www.proxmox.com/en/about/company-details/press-releases/proxmox-virtual-environment-9-0

No package install or migration from PVE 8 to 9 is attempted or suggested by
this tool. PVE root API availability and actual \`/dev\`/USB/SMART behavior
cannot be inferred from binary existence alone.

## Offline test plan

\`\`\`sh
python -m unittest discover -s tests -p 'test_host_preflight_v0540.py' -v
python -m unittest discover -s tests -v
python tools/audit_persistence_sinks.py --format summary

# Expected NOT_READY or BLOCKED on CI/non-Proxmox:
python -I -B ops/preflight/readonly_preflight.py
\`\`\`

The synthetic tests check no privileged probing, no host mutation,
missing installation, EOL PVE, insufficient Python, optional missing
binaries, legacy service/SSH mismatches, unsafe policies/permissions,
hostname/secret suppression, exact socket and release path constraints.
The existing 82-module production source and 83-site production
persistence inventory are unchanged; the **standalone** preflight is
separately subject to an AST rejection test for known write/privilege
primitives. This AST check does not prove that external programs have no
side effects.

**Actual miniPC acceptance: NOT RUN.** An operator must execute the
stdin-only read-only preflight and share only its minimized JSON result
before installation can be evaluated.
