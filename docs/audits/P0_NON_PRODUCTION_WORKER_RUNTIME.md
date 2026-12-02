# Non-production Worker runtime acceptance (2026-12-02)

ACCEPT_PREDEVELOP. Charter technical-report integrity, UNKNOWN and trusted Worker execution boundary, #79/#84. No PVE/OCI configuration change, production keys, operator provisioning, live collection or automatic deployment enablement. Dedicated GitHub-hosted Ubuntu VM only; read-only Actions token, checkout credentials not persisted, scrubbed process environment. The script refuses PVE/previous setup paths. CI fixture account creation and /opt ownership tightening are never operator installation instructions.

## Reproduced source defects

- PR #107: CLI-only health accepted a broken advisory and false NO_ADDITIONAL_FINDINGS. RED #46795840898; GREEN #46795944794/#46795953062. Health evaluates six projected-only synthetic inputs and exact closed response schema; no private data. In-process candidate behavior can still be deceptive; not proof of arbitrary code safety.
- PR #108: approval could expire after check_candidate and before pointer switch. RED #46796968330; GREEN #46797062893/#46797071458, each 1,898 tests. Recheck original signed validity immediately before os.replace; durable recovery retains previous signed release on expiry. Squash ac7e7115f64ed861ed748b5608d0ecc3e9950509.

## Actual hosted runner evidence and iterations

- d1f162187572b9ef9891c1652e611d5ea575dd73, #46796204817/#46796211863: fail protected rootfs ancestor. Actual /opt mode 0777 later observed.
- 2b8aa331f0177c371ea9147f0fd7abae1c72cfe1, #46796464302/#46796469803: rootfs digest passed, OpenSSH keygen failed for numeric-only UIDs. Provision five non-login NSS accounts in disposable VM only.
- b6c8a1f1cd633d18f1a3a7ccaa4f3b2237926759, #46796695794: rootfs, role isolation passed; Bubblewrap network namespace loopback setup denied. Ubuntu package provides extra bwrap-userns-restrict profile; load that exact distro profile in CI, no global sysctl/AppArmor relaxation.
- 2d12e4144d12c869dfafef082a00b5c480e0b3a5, #46796883621 (push) and #46796889756 (PR): actual Bubblewrap 0.9.0 with Python 3.11/3.13 probe and functional health passed; real separate key permissions, actual isolated projected UNKNOWN result, actual signed activation, baseline rotation, subsequent broken advisory rejected before activation, previous signed baseline healthy and journal cleared. The historical output actual_rollback refers to recovery without switching that broken candidate. Follow-up adds actual interrupted pointer reversal to remove that ambiguity.

## Acceptance boundary

The workflow executes the real isolated_runner, supervisor, recovery and rotation functions using a synthetic fixture Git repository, fixture CI assertions and ephemeral keys (never real operator credentials). Actual user namespace/effective UID/GID, zero effective/permitted caps, NoNewPrivs, network interface isolation, RO mount denial and tmpfs write via pinned probe. Actual separate UID key denial and real detached signatures. Actual functional health and runtime IPC. Follow-up creates a durable journal with actual updater UID, switches to a staged signed candidate in a simulated interrupted transition, and invokes actual recover; verify pointer and journal. This is not a power-loss measurement. Fixture CI assertions are not independent remote CI evidence or full fixed-suite execution. The dedicated workflow is not an additional production authorization gate by itself.

Final exact push/PR/postmerge logs must be checked against current main. Retain SOURCE_READY/SYNTHETIC_VERIFIED for accepted source contracts and NON_PRODUCTION_RUNTIME_VERIFIED_BOUNDED only for observed successful checks. Full fixed tests inside rootfs, exact CI attempt identity across all phases, production signer/rootfs bootstrap, protected private report transport, real resource limits/cgroup and power interruption, actual operator independent environment and live PVE are not accepted. #79/#84 OPEN, PREDEPLOY_P0_COMPLETE=FALSE, INSTALLATION_AUTHORIZED=FALSE, NOT_INSTALLED, automatic deployment disabled.

## Service resource acceptance extension (2026-12-02)

The existing hosted runtime acceptance now runs a transient systemd service using the exact example's Service settings (only ExecStart is replaced with a synthetic fixture probe). It reads actual cgroup v2 memory.max, pids.max and cpu.max, checks NoNewPrivs, rejects writes to the protected trusted tree, checks the intended attestor writable path, and runs actual bwrap probe/health under both interpreters within the service. No permanent service is enabled, no power-loss or OOM stress test, and the actual production coordinator service remains unexecuted. Only an observed successful CI result is acceptance evidence. P0-G remains retired; this is P0-5 runtime containment.
