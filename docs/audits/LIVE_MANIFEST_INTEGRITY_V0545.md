# v0.5.45 — full-scan manifest equality regression (ACCEPT_OBSERVED_GAP)

A signed v0.5.44 production transition succeeded, but the local Native
scan failed its report integrity gate. No live host evidence is committed.
The first privacy projection performs broad selector substitution across
the already source-minimized manifest. A collision with a static label
changes the manifest, causing the subsequent trusted-manifest equality
condition to fail and the second projection to pseudonymize metadata.
This is a source-supported defect mechanism; the exact private selector
in the live run is intentionally not collected.

Fix: the actual scan supplies the same store snapshot to both stages.
Only an explicitly supplied, equal in-process store snapshot is excluded
from broad masking; every other field remains subject to all existing
privacy checks. The final projection rejects mismatching trusted input
before writing instead of silently falling through. Verification remains
unchanged, including every hash, metadata equality and Native digest.
No failed report or attempt ledger is rewritten. Untrusted input receives
no exemption. Synthetic actual CLI Native scan and two-stage collision
tests use inert sources; test negative mismatch and untrusted projection.
No root authority, new probes, host configuration, automatic recovery or
deployment is authorized. Actual signed upgrade and fresh local acceptance
are separate operator gates.
