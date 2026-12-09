# Universal Local increment 16 — R10/R11 persistence and crash review

Baseline: 72a0f8a9beaa6518b68cdd47c3bd2b29657f8b4b, tree 70a2fb357e8808fea062d6fe8579d8772a7e12af, 16/16 workflows and 23/23 jobs PASS (PR 158 final CI comment 7535362628). Scope: R10/R11 and related multi-run closure. No operational access or execution authority.

## Observed defects and corrections

- I16-F01: `_private_dir` transferred descriptor ownership after closing the previous descriptor. A Linux close error after release could lead to closing a reused descriptor and leaking the child. Transfer ownership before close; never retry released descriptor. Independent real descriptor reuse oracle.
- I16-F02: `_run` folder close failure prevented parent descriptor/lock release. Nested finally releases the parent even on folder close error. Independent lock reacquisition oracle. A late close error does not invalidate an already durable commit.
- RED 2 errors on predecessor; GREEN 2/2. No new product persistence sites or commands.

## Executed local matrix

| Contract | Cases |
|---|---:|
| Seven metadata checkpoints x fourteen injected faults | 98 |
| v1/v2 stdout/stderr stream faults | 20 |
| Seven derived publication routes; common faults and document cut points | 98 |
| Descriptor ownership and parent lock | 2 |
| Second segment failure with first durable segment retained | 5 |
| Multi-run closure failure with independent earlier commit preserved | 1 |
| Total R10 cases | 224 |
| Actual owned child SIGKILL cut points (including committed positive) | 10 |

Nine new unittest methods include a negative hosted-image gate. Separate exec child and witnessed READY replace initial fork-based harness; the initial nonroot targeted invocation timed out and is not counted as a pass. Final nonroot full 2342 executed, 2281 PASS, 61 environment skips, 0 failures/errors, 285.481 s, exit 0. Native 2256 executed, 2230 PASS, 26 environment skips, 0 failures/errors, 273.599 s, strict exit 2. Persistence 173/173, 95 modules, no stale/unclassified sites; Native ops imports 0, direct unprojected evidence calls 0.

## Actual filesystem replay implementation

`tools/ci_local_crash_replay.py` runs only in the disposable GitHub-hosted supervisor cgroup and private mount namespace, with no `/etc/pve`. Fixed ten cut points, new exclusive 96 MiB regular ext4 images, owned loop and dm-linear mapping, direct I/O. Suspend mapping without filesystem freeze or clean unmount; clone only the backing regular image; resume and clean up original. Require dirty journal in clone; SHA-256; offline e2fsck journal_only; require recovery flag cleared; mount replay read-only with noload; verify prior inode/bytes, incomplete rejection, retained checkpointed bytes and committed positive. Only owned scratch cleanup. Existing cgroup fixture invokes the helper after its original checks; no workflow changes. Local environment lacks required privileged mount/device/filesystem capabilities; actual image replay not executed locally. Exact candidate hosted result pending. Crash-image replay is not physical power-loss or exhaustive block-order proof.

## Disposition

R10 PARTIAL: expanded explicit matrix and fixed two product defects; not every reachable syscall combination or adversarial filesystem interleaving proved. R11 PARTIAL: process-cut matrix PASS; actual ext4 replay implemented, hosted evidence pending; physical storage durability remains unproved. R09 evidence strengthened, not closed. Preserve other residual classifications, 2078/5030 historical semantic credit, 2952 remaining and 23 indirect consumers. STEP01-D/02 PARTIAL; STEP03 BLOCKED. PR 158 DRAFT; main merge HOLD; production HOLD; automatic deployment DISABLED. No actual PVE access, audits, changes, signing, installation or deployment.
