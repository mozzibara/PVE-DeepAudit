# v0.5.38 — Work Local ↔ Proxmox SSH forced-command audit gateway

## Scope, explicit limits, and deployment state

The *repository* implements `pve-deepaudit ssh-gateway --config FILE`. The gateway reads `SSH_ORIGINAL_COMMAND` and accepts **exactly one** of seven hard-coded verbs, never a shell command or its arguments. No operator paths, raw stdout/stderr, guest identifiers, disk IDs, access tokens, or exception strings are transmitted to an AI client. GitHub code **does not itself install SSH accounts, keys or services on the miniPC**.

**Important Proxmox technical limitation:** the upstream `pvesh` tool is **root-only** (official source: https://github.com/proxmox/pve-docs/blob/master/pvesh.adoc). A normal `pve-audit` user can collect only the subset of host evidence that OS permissions permit. PVE API-based VM/LXC/storage inspection will be denied or UNKNOWN. Do not silently call such results a full Proxmox audit. For complete inventory, a separately designed root-owned *read-only privileged broker* or a narrowly scoped PVE HTTPS API token backend is required. A dedicated forced-command root SSH key is technically possible, but grants elevated attack surface and is **not the default or automatically installed by this project**. It requires an explicit operator root-risk acceptance, root-owned immutable program files, SSH key policy and `allow_root:true` in a private config. No `sudo ALL` rule is provided.

## Workflow and enforced commands

```text
Work Local on a trusted workstation
  └─ SSH (-T; pinned server host key, dedicated ED25519 public key)
     └─ sshd Match User pve-audit + AuthorizedKeysFile root-owned
        └─ ForceCommand /opt/pve-deepaudit/venv/bin/pve-deepaudit ssh-gateway --config /etc/pve-deepaudit/ssh-gateway.json
           ├─ capabilities
           ├─ audit-stdio       (Work chooses among 8 family IDs over stdin JSON)
           ├─ audit-deterministic (bounded fallback, NOT an LLM)
           ├─ latest-verify
           ├─ latest-findings
           ├─ latest-coverage
           └─ latest-bundle     (verified minimized JSON, never raw evidence)
```

Any other `SSH_ORIGINAL_COMMAND`—empty shell login, `bash`, `scp`, `sftp`, `rm`, multi-argument strings, quotes, slash paths, semicolons, unknown options—fails closed. The forced-command script never interpolates the original command into a shell. OpenSSH must **independently** disable PTY, TCP forwarding, agent forwarding, X11, tunnel and arbitrary environment; ForceCommand alone does not block forwarding.

`audit-stdio` uses the v0.5.37 `read_model_json_line` decoder (256 bytes maximum, entire line timeout 60 seconds). Work receives the permitted-family list and bounded coverage/registered finding summaries, and responds with `{"next_action":"inventory"}` etc. The operator may instead use `audit-deterministic` when no AI model is connected. The gateway emits only the minimized `audit-complete` response, with `run_path_disclosed=false`, and `latest-bundle` provides a separately verified immutable evidence snapshot. Latest means the latest private run **only**; if its report is broken/unverified, the gateway refuses rather than returning an earlier healthy run.

**Concurrency bound:** the gateway also creates an owner-only `ssh-gateway-audit.lock` and holds a nonblocking Linux `flock` throughout `audit-stdio` and `audit-deterministic`. A second SSH session gets a fail-closed refusal, not a concurrent expensive PVE/SMART scan. The lock and event ledger live inside the pre-provisioned private audit directory. This does not prevent local administrator-initiated scans outside the SSH gateway.

Every authorized request appends a source-registered, private JSONL event with `timestamp`, `action`, `outcome` only. A `started` event must be recorded before running any probe, and a terminal `ok` event must be recorded before claiming successful completion. There is a fixed 1 MiB log cap; a full/untrusted/symlinked log fails closed. SSH server logs remain the source for authentication details; the custom event file intentionally omits client IP, account names and original untrusted command text. Audit probes write their existing run-private `EvidenceStore` files, and source changes happen only through GitHub PR/CI.

## Reproducible operator-controlled installation plan (NOT automatically executed)

The examples in [ops/ssh](../../ops/ssh) are deliberately nonfunctional until a real public key, actual PVE node path and policy are installed by an operator. **Back up existing SSH configuration and maintain an independent emergency console before editing SSH settings.**

1. **Dedicated account and owner-only outputs**. On the actual miniPC, the operator may provision an account `pve-audit` without sudo, with an SSH-compatible shell (ForceCommand launches through the login shell), and a private directory:
   ```bash
   sudo useradd --system --create-home --shell /bin/sh pve-audit
   sudo install -d -o root -g root -m 0755 /var/lib/pve-deepaudit
   sudo install -d -o pve-audit -g pve-audit -m 0700 /var/lib/pve-deepaudit/audits
   sudo install -d -o root -g root -m 0755 /etc/pve-deepaudit
   sudo install -d -o root -g root -m 0755 /etc/ssh/authorized_keys
   ```
   These are **mutating provisioning commands**, not DeepAudit audit probes; execute only in a separate authorized admin session. Check whether `pve-audit` already exists first. The installed `/opt/pve-deepaudit/venv` and its parent must be root-owned and *not writable by the SSH audit account*.
2. **Operator-owned policy**. Copy `ops/ssh/gateway.config.example.json` to `/etc/pve-deepaudit/ssh-gateway.json`, then protect it as `root:pve-audit` **0640**. A 0600 file owned by the executing account is also supported, but a root-owned policy is preferable for tamper-resistance. The existing output directory must remain owned by the executing account and 0700. The optional `pbs_profile` may only point to a separately provisioned, private, operator-pinned PBS configuration. Do not give the Work model file/path/endpoint input capabilities.
3. **One forced-command SSH key**. Install a verified public key, never a private key, following `ops/ssh/authorized_keys.example`. Create `/etc/ssh/authorized_keys/pve-audit` root-owned, 0644, and include `restrict,command="..."` in the key options. The corresponding **private** key remains on the trusted workstation.
4. **Separate sshd Match block**. Integrate `ops/ssh/sshd-pve-audit.conf.example` into the applicable SSHD configuration in the correct order. `Match User pve-audit` defines ForceCommand, root-owned AuthorizedKeysFile and `DisableForwarding yes`, `PermitTTY no`, `PermitTunnel no`, `PermitUserEnvironment no`, `PermitUserRC no`, publickey-only authentication and no TCP/agent/X11 forwarding. Be careful with other `Match` blocks: settings are order-dependent. Root login is **not** changed by the example.
5. **Check and activate under an independent console**. Test first with `sudo sshd -t` and `sudo sshd -T -C user=pve-audit,host=localhost,addr=127.0.0.1` and inspect `forcecommand`, `disableforwarding`, `permittty`, `passwordauthentication`, `authorizedkeysfile`; only then independently approve an SSH reload. Do **not** reload `sshd` automatically from an AI audit.
6. **Work Local SSH validation**. Verify the server's actual host-key fingerprint using a trusted independent channel before adding it to `known_hosts`. Example commands from an approved Work Local machine:
   ```bash
   ssh -T -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ClearAllForwardings=yes \
     -i ~/.ssh/pve-work-audit pve-audit@PRIVATE_MINIPC_HOST capabilities

   ssh -T -o StrictHostKeyChecking=yes -o ForwardAgent=no -o ClearAllForwardings=yes \
     -i ~/.ssh/pve-work-audit pve-audit@PRIVATE_MINIPC_HOST audit-stdio
   ```
   The audit agent reads one `decision-request` JSON line, answers with one enumerated `next_action` JSON line, and repeats until `audit-complete`. Do not open the PVE admin port to the public Internet merely to enable Cloud Work.
7. **Negative tests**. Confirm interactive `ssh ...` (without a command), `ssh ... /bin/sh`, `ssh -N -L ...`, SCP/SFTP and path/option injection are denied. Confirm the allowed commands return no host paths/credentials, owner-only run data and an audit-event ledger. Validate the `pvesh` root-only limitation on the actual node rather than assuming a restricted account can perform PVE GET.

## Threat and acceptance matrix

| Scope | Source / CI proof | Live verification still required |
|---|---|---|
| SSH command injection | Exact action dictionary rejects multiword, shell, path, unknown flags | Real sshd ForceCommand and key restrictions |
| SSH session escape/forward | SSH config sample disables forwarding, PTY, environment | `sshd -T -C`, real rejected TCP/SFTP/PTY attempts |
| Source config | Owner-only 0600 or root-owned group-readable 0640; duplicate/extra keys rejected | Actual ownership, venv protection and no sudo |
| Work stdout | `work_safe_completion` + verified minimized getters; never raw evidence | Actual remote session and out-of-band host identity |
| Event ledger | O_NOFOLLOW/dirfd, owner-only 0600, max size; only enum action and outcome | Physical host disk and concurrent-session behavior |
| PVE API inventory | Existing immutable SafeRunner source commands | **Root-only pvesh**; not provided by non-root gateway |
| Raw disk/PBS | Existing bounded source projections and TLS policy | USB bridge effects, real PBS permissions, real restore correctness |
| Work code self-fix | Existing connected GitHub PR/CI workflow | Working Work Local agent, SSH link, immutable code deployment and re-audit |

## Security priorities after v0.5.38

1. Optional root-owned read-only helper/broker with Unix-domain socket and `SO_PEERCRED` (or separately audited scoped PVE REST GET token) for full non-root audit, *not* a broad `sudo` exemption.
2. Real `sshd -T` and forced-key negative tests on the miniPC. Unit-test simulations do **not** imply the login sandbox is secure.
3. Safe operator-mediated immutable updater with commit SHA pinning and an audited rollback path. No automatic PVE host executable changes during a live audit.
4. Model/Work Local connectivity verification plus versioned secure evidence handoff; keep raw host evidence local.

No SSH key, server IP, PBS credential, or actual miniPC access is embedded in this repository.
