# STEP 02 known residual contract register — increment 12

Source review baseline b6d4a4fec1988c57e2c71b97ae10ea357fb22007; see increment 11 review, STEP02 design/acceptance and increment 12 review. Preserve UC-01–20 and AC-01–20. This is a work/evidence partition, not a waiver or change to scope. OFFLINE_SOURCE = code/fixture work without real PVE; DISPOSABLE_LINUX = real nonproduction kernel/storage evidence; LIVE_PVE = target compatibility/physical evidence under separate STEP 11 approval; OPERATOR_DECISION = change of authority or prerequisite; LATER_STEP = already designated source-specific/detail scope, not a new STEP 02 requirement. PASS_LOCAL means tested sub-contract only; all parent P0 gates remain PARTIAL. Exact candidate hosted CI remains pending.

| ID | Area | Contract / remaining evidence | Class | State / acceptance boundary |
|---|---|---|---|---|
| R01 | P0-01 | Attach preparation and descriptor close fault; distinguish known launch denial | OFFLINE_SOURCE | PASS_LOCAL: no subsequent command, cleanup and independent positive control |
| R02 | P0-01 | Lock, output and cgroup binding checks; combined failure closure | OFFLINE_SOURCE | Prior+new fixtures; remaining race/fault matrix, no claim of global protection against noncooperating privileged callers |
| R03 | P0-01 | Exact default 300 CPU-second aggregate exhaustion | DISPOSABLE_LINUX | OPEN: bounded 200000us fixture and readback pass; full default stress not run, no actual PVE needed |
| R04 | P0-01 | PID/OOM/setsid, teardown and absent/delegation faults | DISPOSABLE_LINUX | Prior actual kernel fixture PASS; candidate hosted fixture pending; more injected teardown and absent-controller paths open |
| R05 | P0-01 | Stale owned leaf reconciliation and predelegated parent provisioning | OPERATOR_DECISION | Fail closed already; no automatic cleanup/mutation or kill of unidentified processes |
| R06 | P0-01 | Uninterruptible kernel I/O and daemon-side QGA/LXC execution | DISPOSABLE_LINUX / LIVE_PVE | OPEN: disposable error-device tests can exercise uncertain return, actual daemon/device behavior target-dependent; cannot guarantee termination |
| R07 | P0-02 | Compound metadata fsync+rollback and derived-directory publication | OFFLINE_SOURCE | Prior independent fixtures pass; retain pending markers and Raw; additional combinations open |
| R08 | P0-02 | Session closure read-set binding and legacy v1 hash at consumption | OFFLINE_SOURCE | PASS_LOCAL: reject changed bytes before receipt or consumption |
| R09 | P0-02 | Independent host/guest closures and multi-run publication failure | OFFLINE_SOURCE | PASS_LOCAL for pending second run comparison; combined requires both sealed; no all-runs atomic transaction; more cross-run fault cases open |
| R10 | P0-02 | Complete per-write/close/rename/fsync/ENOSPC and concurrent namespace no-overwrite matrix | OFFLINE_SOURCE | OPEN: prioritize reachable failure pairs and partial bytes/unknown, not combinatorial success claims |
| R11 | P0-02 | Abrupt process death and disposable filesystem crash/replay | DISPOSABLE_LINUX | Prior SIGKILL fixture PASS; full crash-point matrix open, no physical storage guarantee |
| R12 | P0-02 | Actual storage/controller power loss durability and free-space behavior | LIVE_PVE | OPEN: cannot prove target hardware from simulated exceptions; no destructive test authorization |
| R13 | P0-03 | Dynamic remaining time, byte caps and weighted share | OFFLINE_SOURCE | PASS_LOCAL for monotonic+arithmetic fixture; storage headroom and cumulative elapsed/boundary fault tests remain |
| R14 | P0-03 | Large segments and strict row parsing, malformed/oversized result | OFFLINE_SOURCE | Prior streaming fixture; additional bounded parser/pagination cases open; cap/partial distinct from absent |
| R15 | P0-03 | QGA single page overflow, partition selectivity and RPM/APK/Pacman coverage | OFFLINE_SOURCE / LATER_STEP | OPEN: only reviewed Debian partitions; safe new source-specific read review STEP 06–08; no speculative route |
| R16 | P0-03 | Backup task window beyond five fixed pages and stable snapshot | LATER_STEP / LIVE_PVE | Bounded partial foundation; source-specific task API STEP 04; live archive drift not snapshot proof |
| R17 | P0-03 | Guest transport truncation and explicit completion flags | LIVE_PVE | Existing synthetic contracts pass; real QGA/PVE version behavior unknown |
| R18 | P0-04 | Fixed host argv including page/window and reviewed ip alias | OFFLINE_SOURCE | PASS_LOCAL, attempted digest only; prior unmarked raw not retroactively certified |
| R19 | P0-04 | Invalid preflight and uncertainty continuation policy | OFFLINE_SOURCE | Prior+new tests; further negative CLI/probe sequence and safe preflight matrix open |
| R20 | P0-04 | Default host 900s and combined/guest 1800s bounds, desired policy alignment | OPERATOR_DECISION | Preserve defaults; no unilateral scope/budget increase |
| R21 | P0-04 | Canonical binary/tool paths, permissions, local node and delegated cgroup prerequisites | LIVE_PVE | OPEN: target PVE8/9 and exact installed packages; noncanonical executable unavailable, no fallback |
| R22 | P0-04 | Detailed approved read-only endpoint and tool coverage | LATER_STEP | STEP 03–08, not claim complete from common runner |
| R23 | P0-05 | Deterministic private comparison verification | OFFLINE_SOURCE | PASS_LOCAL including CLI tamper rejection; identity/full inventory false |
| R24 | P0-05 | Host/guest/combined report raw rechecks and publication | OFFLINE_SOURCE | New rechecks and prior normal/tamper fixtures; additional cross-run races and active private-report semantics open |
| R25 | P0-05 | Independent physical identity/incarnation and identity-qualified deltas | OFFLINE_SOURCE / LIVE_PVE | Contract can be designed offline, actual stable identity and drift evidence target-dependent; no guessed identity |
| R26 | P0-05 | Detailed topology/correlation/normalized fields and report pagination across all layers | LATER_STEP | STEP 09 and source coverage STEP 03–08 |
| R27 | P0-06 | Safe host sequence and guest UNKNOWN contradiction | OFFLINE_SOURCE | PASS_LOCAL; actual ordinary failure continuation positive control |
| R28 | P0-06 | Complete allowlist negative matrix, bounded parser and dataflow/noninterference | OFFLINE_SOURCE | OPEN: exact field origin, secret fixture and all export paths; no actual private host data needed |
| R29 | P0-06 | Raw/private permission and real filesystem behavior | DISPOSABLE_LINUX / LIVE_PVE | Prior fixture evidence; exact production mount/owner restrictions need live read-only acceptance |
| R30 | P0-06 | Independent authentication or stable cross-export identity | OPERATOR_DECISION | Not supplied by local consistency or per-export HMAC; no new signing/auth requirements inferred |
| R31 | P0-07 | Saved guest consumer start/result/exit consistency | OFFLINE_SOURCE | PASS_LOCAL; prior guest and parser regression retained |
| R32 | P0-07 | Full transitive Legacy execution separation, 23 indirect consumers and 2952 Assertion semantics | OFFLINE_SOURCE | OPEN STEP 01-D; recover exact prior registers or reconstruct IDs, no double counting |
| R33 | P0-07 | 100 upstream source-to-Local functional connections and approved domain mapping | OFFLINE_SOURCE / LATER_STEP | OPEN: historical path map only; no blanket upstream parity objective |
| R34 | P0-07 | Actual PVE/LXC/QGA/PBS compatibility and source-origin target mapping | LIVE_PVE | STEP 11 after all required source/fixture gates; no current operational authority |

Explicitly unproved: all possible fault combinations, hard I/O deadline, physical power loss, hostile privileged concurrent mutation, independent authenticity/incarnation, full upstream and assertion semantics. Preserve current stop/partial contracts. Work requiring no actual PVE is not automatically completed or deferred merely because operational testing is later. Full hosted CI alone cannot close these semantic gates.


## 2026-12-09 I20 final / I21 candidate addendum
See [exact hosted evidence and remaining limitations](UNIVERSAL_LOCAL_INCREMENT20_REVIEW_2026-12-09.md). I20 hosted 16/16 workflows and 23/23 jobs PASS; I21 targeted 11/11 PASS, exact hosted CI pending. No historical evidence removed and no parent gate promoted. R28 PARTIAL, R32/R33 OPEN, STEP01-D/02 PARTIAL, STEP03 BLOCKED; existing operator/live/later boundaries unchanged.


## 2026-12-09 — Increment 23 candidate
I22 exact head 3a8b2f5a0aa4513c46cd1bacdeffcaa3b7f6f56c passed 16/16 workflows, 23/23 jobs (core actual full 2384/Native 2298 each, zero failures/errors/skips). I23 bounded R28 guest Safe projection and R25 reported-identity candidate comparison v2, retaining v1 verification, targeted 10/10 and duplicate-exclusion mutation detected 2/2; exact hosted CI pending. R33 100-row preliminary scope screen: 16 new selected source-body reviews, six test-source reviews, 81 of remaining 97 not newly body-reviewed. See docs/governance/UNIVERSAL_LOCAL_INCREMENT23_REVIEW_2026-12-09.md and UNIVERSAL_LOCAL_R33_SCOPE_REGISTER_2026-12-09.csv. R32/R33/R25 OPEN; R28 PARTIAL; no gate promotion. STEP01-D/02 PARTIAL, STEP03 BLOCKED, PR158 draft, main/production HOLD, auto deployment DISABLED; no live changes.


## 2026-12-09 — I24 candidate
I23 ee840e427f6839bb1b4b041ae03aedb17d1b1ee1, tree f52f8265978bc24ed3addc724faaf05f248e6816: 16 workflows/23 jobs successful. Core logs: full 2389 each (148108512650,148108513072,148108492074,148108491750), Native 2303 each (148108512897,148108513311,148108491556,148108491306), zero failures/errors/skips. Other 15 job success metadata, not full renewed log/artifact audits. Source artifact 16257660980 SHA256 15a55f1963292a2978fa02d292fa042db0b7d8c30797291f34f5958b4ce507ec; historical and current source trees independently matched.

I24 R28/R25 observed-gap fixes and R32 independent oracles: focused 791 PASS; 100 public negative and 52 diagnostic cases; 3/3 mutation detection; seven static audits PASS. See governance/UNIVERSAL_LOCAL_INCREMENT24_REVIEW_2026-12-09.md and R28/R32 registers. Exact I24 hosted CI pending, no contract promotion. R25/R32/R33 OPEN, R28 PARTIAL, STEP01-D/02 PARTIAL, STEP03 BLOCKED; DRAFT/HOLD/DISABLED; no live changes.
