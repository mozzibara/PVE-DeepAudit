# PVE DeepAudit v0.5.43 — Guest-local fixed read-only inventory

**Scope:** source and CI implementation. Live Proxmox, VM, LXC, guest OS, container image proxy and Windows Work Local acceptance: **NOT RUN**. The guest collector does not automatically install or run from the PVE host.

## 1. Why use a guest-local account?

The hypervisor QGA provides bounded OS/filesystem/network metadata, not complete package/runtime visibility. The root PVE broker intentionally denies unrestricted QGA guest-exec and arbitrary \`pct exec\`. To avoid weakening that trust boundary, \`pve_deepaudit.guest_readonly_collector\` is executed **inside** an explicitly authorized running Linux VM or LXC as a **pre-existing, non-root** OS user with the reviewed source package installed.

No sudo, guest package manager updates, installation, guest service changes, shell injection, root SSH or host-side guest execution is added. Subprocesses can generate ordinary guest logs and CPU/IO, so "read only" means no intentional configuration change, not no effects. Stopped guests remain NOT_ASSESSED and must not be started automatically.

## 2. Supported probes and exact depth

| Area | Observed evidence | Limits / UNKNOWN conditions |
|---|---|---|
| Debian/dpkg | \`dpkg-query -W\` installed package name/version/architecture, simple single-name dependency clauses | dpkg alternatives, virtual packages and constraints unresolved; non-installed dpkg records ignored; manual/direct install unknown |
| RPM | installed name/version-release/architecture via one fixed \`rpm -qa --qf\` | RPM dependency edges, epoch/vendor/source RPM and update availability uncollected |
| Alpine/APK | installed name/version via one fixed \`apk info -v\` | architecture/dependency provenance uncollected; ambiguous format partial |
| Python | \`importlib.metadata\` for current interpreter and shallow (one-level) approved venv roots | no arbitrary project code or environment interpreter executed; all other Python installations/Conda/pipx may remain UNKNOWN |
| systemd | fixed \`list-unit-files\` and \`list-units\`, service definitions and observed states | socket activation, timers, unit file content, dependencies and process owner attribution not covered |
| Docker images | fixed GET \`/images/json?all=1\` via an **independently operator-provisioned root-owned GET-only Unix proxy** \`/run/pve-deepaudit/docker-readonly.sock\` | no direct Docker daemon socket, docker group, POST/EXEC, image layers/SBOM, inspect, labels/environments, package enumeration in images; missing/unsafe proxy gives unavailable |
| CVE/OSV | no live vulnerability scan by this collector | requires separate independently verified distro-aware advisory correlation |
| Guest identity | no raw guest hostname/IP/VMID written | operator must independently bind local evidence to verified PVE VM/LXC inventory |

Input parser rejects malformed package/name/version tokens. Missing binaries, command failure, timeout, output cap, malformed lines and unsupported cases remain unavailable/partial. It cannot certify that every guest package/runtime has been discovered.

**Important:** RPM/APK are not authoritative dependency graph collectors, nor are Python environment metadata and Docker image tags proofs of application runtime usage. Do not convert missing link evidence into "unused".

## 3. Prerequisites and private execution

* Python >=3.11 available **inside each guest**, and the reviewed signed PVE DeepAudit package installed in a trusted guest environment; this is an **operator-controlled initial install** and not part of automatic read-only scanning.
* Existing non-root guest operator account, no docker-group/sudo/root shell access granted to AI.
* Pre-create one output directory owned by the executing account, mode 0700. Use a **new** file name for each run (O_EXCL, no overwrite; files 0600).
* Each \`--venv-root\` must be an explicit **absolute, nonsymlink** subdirectory under \`/opt\`, \`/srv\`, \`/var/lib\` or the executing user's home. Depth is one child; at most 8 roots and 16 venvs, and each venv's \`pyvenv.cfg\` and site-packages directories must be observable without following symlink directories.
* Do not run as root or with a forced SSH command. The guest process does not require hypervisor PVE access.

Illustrative commands, **executed from inside the chosen guest terminal**, where the package is already reviewed and installed:

~~~sh
# Operator once, as the intended non-root guest account:
install -d -m 700 "$HOME/.local/share/pve-deepaudit/private"

# Inspection: the output JSON remains private inside this guest.
python3 -I -B -m pve_deepaudit.guest_readonly_collector \
  --private-output "$HOME/.local/share/pve-deepaudit/private/guest-001.json" \
  --venv-root /opt/app/venvs

# Only when a root-owned GET-only Docker proxy has been installed, reviewed
# and verified independently. Do not grant the user docker group access:
python3 -I -B -m pve_deepaudit.guest_readonly_collector \
  --private-output "$HOME/.local/share/pve-deepaudit/private/guest-002.json" \
  --docker-images
~~~

If an example root does not exist, omit the argument or expect partial coverage. Do **not** paste private inventory JSON into AI prompts, GitHub issues, Work Cloud or a public artifact.

## 4. Technical control invariants

- All external argv accepted by \`_fixed_run\` are exact immutable tuples; no arbitrary executable/argument, \`shell=True\`, package install, write or restart.
- Command output captured through the existing process-group-killing, timeout/output-bounded \`bounded_capture\` and normalized into *allowlisted* metadata records; raw stdout/stderr and configuration values are not persisted.
- Docker lookup is an opt-in fixed HTTP GET through a literal socket path only. The privileged Docker daemon socket \`/var/run/docker.sock\` is never opened by this module. Image tags are private operational metadata, not an AI input.
- The output parent must exist, have exact 0700 permissions and be owned by the effective UID; the output file uses O_CREAT|O_EXCL|O_NOFOLLOW and 0600 with an 8 MB cap. On failed write, the newly created file is removed. Existing files are never overwritten.
- Detailed values are **operator-private normalized source records**, not a proven safe PVE EvidenceStore projector. The module prints only aggregate counts to stdout.
- Because self-reporting provenance cannot independently establish guest identity, all detailed files have \`external_binding_required: true\`. A future trusted host/guest import must bind source VMID, proof of collection, verified evidence HMAC, and exact ownership before comparing guests.
- Source code is not automatically deployed by the v0.5.41 worker gate; the current path is not an L2 auto-deploy allowlist module. It requires operator reviewed installation and later signed integration.

## 5. Testing and live acceptance

Offline tests in \`tests/test_guest_readonly_collector_v0543.py\` cover exact command vocabulary, dpkg status and dependency uncertainty, systemd stopped/active state, untrusted venv and symlink refusal, private file permissions, root denial, Docker GET-only socket request, size/error limits and no secret-bearing stdout. Existing Python 3.11/3.13 full CI, persistence AST registry and source module inventory must also pass.

A real-device acceptance requires:
1. An operator-provisioned package in **one disposable/test VM or LXC**; verify UID, site packages and package manager status.
2. Confirm the expected OS packages and systemd units against a separate guest-local read-only reference.
3. Inspect venv roots with an actual test venv; note missing interpreter/Conda/pipx as gaps.
4. If Docker is present, review a GET-only proxy implementation and its negative POST/PUT/DELETE tests **before** allowing image query. No proxy implementation is delivered in this phase.
5. Inspect raw local output permissions, absence of secrets, byte integrity, and independent PVE guest ID binding. Test an unsuccessful read and over-limit response.
6. Only then register a pre-persistence projector and read-only trusted evidence import for main DeepAudit portable reports. Never add guest raw output to \`ai-tool\` or \`export-safe-bundle\` directly.

**Status vocabulary:** observed, partial, unavailable, timeout, truncated, not-enabled. \`COLLECTED_PARTIAL_SCOPE\` CLI success is **not** complete package/VM audit.
