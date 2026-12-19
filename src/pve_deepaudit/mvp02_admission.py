"""P4 v3 signed admission and local Control C06 handoff; no install grant."""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict
import hashlib
import json
from pathlib import Path
import re
import stat
import time

from . import release_management as rm, mvp02_execution as ex
from .mvp02_scheduler import SessionDeadline, SESSION_SECONDS, COLLECTION_SECONDS, FINALIZATION_SECONDS, NS

PLAN_SCHEMA = "pve-deepaudit-native-deep-execution-v1"
MANIFEST_SCHEMA = "pve-deepaudit-deep-session-v1"
NAMESPACE = "pve-deepaudit-deep-execution"
SCOPE = "all-discovered-local-host-and-guests"
MAX_PLAN = 16384
UPDATE_ATTEMPT = "pve-deepaudit-native-deep-update-attempt-v1"
_ACTIVE = ContextVar("mvp02_native_admission", default=None)


def _require(condition):
    if not condition:
        raise rm.ReleaseDenied("MVP02 signed execution binding rejected")


def _hex(value, length):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{%d}" % length, value) is not None


def _canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _review_binding(review):
    _require(type(review) is dict and review.get("schema") == "pve-deepaudit-deep-profile-review-v1"
             and review.get("profile") == rm.DEEP_PROFILE and review.get("signature_valid") is True
             and review.get("review_only") is True and review.get("execution_authorized") is False
             and review.get("installation_authorized") is False and review.get("actual_options_verified") is False
             and review.get("actual_pve") is False)
    body = {k: v for k, v in review.items() if k != "review_sha256"}
    _require(review.get("review_sha256") == _sha(_canonical(body)))
    for name, size in (("commit", 40), ("manifest_sha256", 64), ("registry_sha256", 64)):
        _require(_hex(review.get(name), size))
    _require(type(review.get("release_id")) is str and rm.RELEASE_ID.fullmatch(review["release_id"])
             and review["release_id"].endswith("-" + review["commit"][:12]))
    _require(_canonical(review.get("requested_options")) == _canonical({"usb_smart": True,
             "mounted_backup_metadata": True, "safe_export": False})
             and _canonical(review.get("budget")) == _canonical({"session_seconds": SESSION_SECONDS,
             "collection_seconds": COLLECTION_SECONDS, "finalization_seconds": FINALIZATION_SECONDS,
             "policy": asdict(ex.Policy()), "cgroup": dict(ex.LIMITS)}))
    return {"profile": review["profile"], "commit": review["commit"], "release_id": review["release_id"],
            "manifest_sha256": review["manifest_sha256"], "registry_sha256": review["registry_sha256"],
            "review_sha256": review["review_sha256"], "options": review["requested_options"], "budget": review["budget"]}


def _update_binding(record, commit):
    _require(type(record) is dict and set(record) == {"schema", "old_commit", "new_commit",
             "plan_sha256", "bundle_approval_sha256", "control_manifest_sha256", "release_manifest_sha256"}
             and record["schema"] == UPDATE_ATTEMPT
             and record["new_commit"] == commit and _hex(record["old_commit"], 40)
             and record["old_commit"] != commit and _hex(record["plan_sha256"], 64)
             and _hex(record["bundle_approval_sha256"], 64)
             and _hex(record["control_manifest_sha256"], 64) and _hex(record["release_manifest_sha256"], 64))
    return dict(record)


def _terminal_claims(commit, active, *, update, deadline, require_empty=False):
    """Reconcile current-version private claims with already sealed receipts.

    The caller holds the existing active release lock. This is a bounded
    metadata check, not a new replay or a live collection. Historical v2
    one-use markers remain opaque and are never upgraded to v3 authority.
    """
    import os
    from . import local_audit as raw
    directory = rm.NATIVE_SESSION_LEDGER
    rm._protected_parent(directory)
    ledger = raw._private_dir(directory)
    audit_fd = None
    try:
        # Independently enumerate the native run namespace as well as claims.
        # Otherwise a removed or zeroed standalone claim can be mistaken for
        # an absent claim or an opaque v2 marker and its approval reused.
        rm._protected_parent(rm.NATIVE_AUDIT_ROOT)
        audit_fd = raw._private_dir(rm.NATIVE_AUDIT_ROOT)
        audit_names = os.listdir(audit_fd)
        _require(len(audit_names) < 16384)
        audit_snapshot = raw._file_snapshot(audit_fd)
        _require(set(audit_names) == set(audit_snapshot))
        names = os.listdir(ledger)
        _require(len(names) < 8192)
        snapshot = raw._file_snapshot(ledger)
        _require(set(names) == set(snapshot))
        updates = 0
        sessions = set()
        all_claims = {}
        for name in names:
            _require(deadline.remaining_ns(collection=True) > 0)
            _require(re.fullmatch(r"[0-9a-f]{64}\.used", name) is not None)
            data = raw._read_blob(ledger, name, 4096, metadata=True)
            if not data:  # original v2 one-use marker, no v3 claim
                continue
            claim = json.loads(data, object_pairs_hook=rm._pairs)
            _require(type(claim) is dict)
            if claim.get("schema") == "pve-deepaudit-admin-launch-v1":
                _require(_hex(claim.get("commit"), 40) and claim["commit"] != commit)
                continue
            _require(set(claim) == {"schema", "plan_sha256", "session", "commit"}
                     and claim["schema"] == PLAN_SCHEMA and _hex(claim["commit"], 40)
                     and _hex(claim["plan_sha256"], 64)
                     and type(claim["session"]) is str
                     and re.fullmatch(r"run-[0-9a-f]{32}", claim["session"]) is not None
                     and data == _canonical(claim))
            session = claim["session"]
            _require(session not in all_claims)
            all_claims[session] = claim
            if claim["commit"] != commit:
                continue
            _require(not require_empty)
            sessions.add(session)
            leaf_path = rm.NATIVE_AUDIT_ROOT / session
            leaf = raw._private_dir(leaf_path)
            try:
                outer = raw._meta(leaf, "manifest.json")
                _require(type(outer) is dict and set(outer) == {
                    "schema", "session", "boot", "node", "window", "source_sha256",
                    "admission", "collection_started_elapsed_ns"}
                    and outer["schema"] == "pve-deepaudit-native-c06-v1"
                    and outer["session"] == session)
                admission = validate_start_manifest(outer["admission"])
                _require(admission["session"] == session and admission["commit"] == commit
                         and admission["plan_sha256"] == claim["plan_sha256"]
                         and outer["boot"] == admission["boot"]
                         and outer["source_sha256"] == admission["registry_sha256"]
                         and type(outer["collection_started_elapsed_ns"]) is int
                         and 0 <= outer["collection_started_elapsed_ns"] < COLLECTION_SECONDS * NS
                         and all(admission.get(k) == v for k, v in active.items())
                         and name == _sha(admission["approval_id"].encode("ascii")) + ".used")
                prior_update = admission["signed_plan"].get("update")
                if prior_update is not None:
                    _require(update is not None and prior_update == update)
                    updates += 1
                report = raw._meta(leaf, "report.json")
                binding = native_result_binding(admission, True)
                _require(type(report) is dict and report.get("private_only") is True
                         and report.get("full_inventory_verified") is False
                         and all(_canonical(report.get(k)) == _canonical(v) for k, v in binding.items()))
                receipt = raw._meta(audit_fd, session + "-native-verification.json")
                _require(type(receipt) is dict and type(receipt.get("exit_code")) is int
                         and receipt["exit_code"] in (0, 1))
                status = {0: "BOUNDED_SUCCESS", 1: "PARTIAL"}[receipt["exit_code"]]
                _require(report.get("state") == status)
                closure = {"schema": "pve-deepaudit-native-deep-receipt-v1",
                           **{k: admission[k] for k in ("profile", "session", "commit",
                               "manifest_sha256", "registry_sha256", "plan_sha256")},
                           "admission_sha256": _sha(_canonical(admission)),
                           "actual_options": admission["approved_options"], "actual_options_verified": True,
                           "actual_pve": True, "observation_scope": binding["observation_scope"],
                           "full_inventory_verified": False, "audit_status": status,
                           "exit_code": receipt["exit_code"], "report_sha256": ex._digest(report)}
                _require(_canonical(raw._meta(leaf, "native-closure.json")) == _canonical(closure))
                body = {**closure, "integrity_verified": True}
                expected = {**body, "replay": {"state": "REPLAY_VERIFIED", "integrity_verified": True,
                                              "result_sha256": ex._digest(body)}}
                _require(_canonical(receipt) == _canonical(expected)
                         and _canonical(raw._meta(audit_fd, session + "-native-verification.json")) == _canonical(expected))
                raw._check_binding(audit_fd, session, leaf)
                raw._check_path_binding(leaf_path, leaf)
            finally:
                os.close(leaf)
        # The native v3 runner owns run-<hex> at the top-level audit root;
        # v2 Personal and administrative runs use separate namespaces.
        # Check both final and interrupted receipt names. Do not replay or
        # reinterpret a historical version's reports.
        for name in audit_names:
            _require(deadline.remaining_ns(collection=True) > 0)
            match = re.fullmatch(r"(run-[0-9a-f]{32})(-native-verification\.json(?:\.pending|\.checkpoint\.pending)?)?", name)
            if match is None:
                continue
            session, receipt_name = match.groups()
            _require(session in all_claims)
            claim = all_claims[session]
            if claim["commit"] == commit:
                _require(session in sessions)
                continue  # current claims already require exact terminal evidence
            # A historical claim cannot hide a current run by changing only
            # its commit. Check available historical identity metadata, while
            # leaving an interrupted historical run and its consumed slot intact.
            if receipt_name:
                if receipt_name != "-native-verification.json":
                    continue
                prior = raw._meta(audit_fd, name)
                _require(type(prior) is dict and prior.get("session") == session
                         and prior.get("commit") == claim["commit"]
                         and prior.get("plan_sha256") == claim["plan_sha256"])
            else:
                leaf_path = rm.NATIVE_AUDIT_ROOT / session
                leaf = raw._private_dir(leaf_path)
                try:
                    try:
                        prior = raw._meta(leaf, "manifest.json")
                    except FileNotFoundError:
                        # No completed receipt means this can be an earlier
                        # version's interrupted, still-consumed run.
                        _require(session + "-native-verification.json" not in audit_snapshot)
                    else:
                        _require(type(prior) is dict and prior.get("schema") == "pve-deepaudit-native-c06-v1"
                                 and prior.get("session") == session and type(prior.get("admission")) is dict
                                 and prior["admission"].get("commit") == claim["commit"]
                                 and prior["admission"].get("plan_sha256") == claim["plan_sha256"])
                    raw._check_binding(audit_fd, session, leaf)
                    raw._check_path_binding(leaf_path, leaf)
                finally:
                    os.close(leaf)
        _require(updates == (1 if update is not None else 0)
                 and deadline.remaining_ns(collection=True) > 0)
        raw._finish_snapshot(directory, ledger, snapshot)
        raw._finish_snapshot(rm.NATIVE_AUDIT_ROOT, audit_fd, audit_snapshot)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, RecursionError) as exc:
        raise rm.ReleaseDenied("Native audit history requires operator reconciliation") from exc
    finally:
        if audit_fd is not None:
            os.close(audit_fd)
        os.close(ledger)


def _reserved_update(commit, *, consume=False, expected=None, active=None, deadline=None):
    """Preserve the one-use update ledger; admit only reconciled new approvals.

    v2 records are not interpreted as v3 approval. The release lock surrounds
    this check and consumption. A consumed record alone is never terminal.
    """
    import os
    from . import local_audit as raw
    _require(_hex(commit, 40))
    folder = rm.NATIVE_AUDIT_ROOT.parent
    stem = "integration-update-" + commit
    marker = folder / (stem + ".reserved")
    name = stem + ".audit-consumed"
    # A missing final name is not proof of absence if publication was interrupted.
    _require(not any(os.path.lexists(folder / (n + suffix))
                     for n in (marker.name, name) for suffix in (".pending", ".checkpoint.pending")))
    if not consume and not os.path.lexists(marker):
        _require(not os.path.lexists(folder / name))
        if active is not None:
            _terminal_claims(commit, active, update=None, deadline=deadline)
        return None
    rm._protected_parent(folder)
    fd = raw._private_dir(folder)
    try:
        data = _private_approval_input(marker, 8192)
        record = json.loads(data, object_pairs_hook=rm._pairs)
        if not consume and type(record) is dict and record.get("schema") == "pve-deepaudit-native-update-attempt-v1":
            if active is not None:
                _terminal_claims(commit, active, update=None, deadline=deadline)
            return None
        record = _update_binding(record, commit)
        _require(data == _canonical(record))
        if os.path.lexists(folder / name):
            _require(not consume and active is not None
                     and _private_approval_input(folder / name, 8192) == data
                     and active["control_manifest_sha256"] == record["control_manifest_sha256"]
                     and active["manifest_sha256"] == record["release_manifest_sha256"])
            _terminal_claims(commit, active, update=record, deadline=deadline)
            raw._check_path_binding(folder, fd)
            return None
        if consume:
            _require(record == expected)
            raw._check_path_binding(folder, fd)
            raw._publish(fd, name, record)
        elif active is not None:
            _terminal_claims(commit, active, update=None, deadline=deadline, require_empty=True)
        return record
    finally:
        os.close(fd)


def _history_binding(review, control_commit, control_manifest_sha256, target_sha256):
    """Bind old terminal metadata to independent active installation and host."""
    return {**{k: review[k] for k in ("profile", "commit", "release_id", "manifest_sha256",
                                      "registry_sha256", "review_sha256")},
            "control_commit": control_commit, "control_manifest_sha256": control_manifest_sha256,
            "target_sha256": target_sha256}


def _operator_deadline(start, boot):
    """Carry the trusted local operator's original in-boot clock, never renew."""
    deadline = SessionDeadline()
    _require(type(start) is int and 0 <= start <= deadline._start and ex._boot_id() == boot)
    deadline._start = start
    _require(deadline.remaining_ns(collection=True) > 0)
    return deadline


def make_plan(review, *, control_commit, control_manifest_sha256, target_sha256, approval_id,
              issued_at, expires_at, update=None):
    """Build canonical signing bytes from independently verified review inputs."""
    _require(_hex(control_commit, 40) and _hex(control_manifest_sha256, 64)
             and _hex(target_sha256, 64) and _hex(approval_id, 32)
             and type(issued_at) is int and type(expires_at) is int
             and 0 <= issued_at < expires_at <= issued_at + SESSION_SECONDS)
    if update is not None:
        update = _update_binding(update, review["commit"])
        _require(update["control_manifest_sha256"] == control_manifest_sha256
                 and update["release_manifest_sha256"] == review["manifest_sha256"])
    return _canonical({"schema": PLAN_SCHEMA, **_review_binding(review),
                       "control_commit": control_commit, "control_manifest_sha256": control_manifest_sha256,
                       "target_sha256": target_sha256, "scope": SCOPE, "approval_id": approval_id,
                       "issued_at": issued_at, "expires_at": expires_at,
                       **({"update": update} if update is not None else {})})


def verify_plan(data, signature, signers, *, review, control_commit, control_manifest_sha256,
                target_sha256, now, update=None):
    """Verify exact canonical bytes, including all review and target bindings.

    Inputs named review/control/target must originate independently of the plan.
    Signature verification is not execution or consumption authority.
    """
    _require(type(data) is bytes and 0 < len(data) <= MAX_PLAN and type(now) is int)
    try:
        plan = json.loads(data, object_pairs_hook=rm._pairs)
        _require(type(plan) is dict)
        expected = make_plan(review, control_commit=control_commit,
                             control_manifest_sha256=control_manifest_sha256, target_sha256=target_sha256,
                             approval_id=plan["approval_id"], issued_at=plan["issued_at"], expires_at=plan["expires_at"], update=update)
        _require(data == expected and plan["issued_at"] <= now < plan["expires_at"])
    except (KeyError, TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise rm.ReleaseDenied("Invalid MVP02 execution plan") from exc
    signature, signers = Path(signature), Path(signers)
    for path, cap in ((signature, 8192), (signers, 32768)):
        rm.read_regular_bounded(path, cap, min_bytes=1, require_single_link=True)
    rm._command(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", rm.SIGNER_IDENTITY,
                 "-n", NAMESPACE, "-s", str(signature)], data=data)
    return {"plan": plan, "plan_sha256": _sha(data)}


def start_manifest(verified, *, session, boot, deadline):
    """New operational schema, initial state only; never claims actual observation."""
    plan = verified["plan"]
    _require(verified["plan_sha256"] == _sha(_canonical(plan)) and plan["schema"] == PLAN_SCHEMA
             and type(session) is str and re.fullmatch(r"run-[0-9a-f]{32}", session) is not None
             and type(boot) is str and re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", boot) is not None
             and type(deadline) is SessionDeadline and deadline.remaining_ns(collection=True) > 0)
    end, cutoff = deadline.absolute_ns(), deadline.absolute_ns(collection=True)
    _require(end - cutoff == (SESSION_SECONDS - COLLECTION_SECONDS) * NS)
    return {"schema": MANIFEST_SCHEMA, "profile": plan["profile"], "session": session, "boot": boot,
            "commit": plan["commit"], "release_id": plan["release_id"], "manifest_sha256": plan["manifest_sha256"],
            "control_commit": plan["control_commit"], "control_manifest_sha256": plan["control_manifest_sha256"],
            "review_sha256": plan["review_sha256"], "scope": plan["scope"],
            "registry_sha256": plan["registry_sha256"], "plan_sha256": verified["plan_sha256"],
            "signed_plan": plan,
            "approval_id": plan["approval_id"], "target_sha256": plan["target_sha256"],
            "approved_options": plan["options"], "budget": plan["budget"],
            "start_boottime_ns": end - SESSION_SECONDS * NS, "deadline_boottime_ns": end,
            "collection_cutoff_boottime_ns": cutoff, "state": "ADMITTED_NOT_STARTED",
            "actual_options": None, "actual_options_verified": False, "actual_pve": False,
            "fixture_only": False, "full_inventory_verified": False}


def _publish_deep_claim(approval_id, claim):
    """Reuse exclusive checkpointed publication, not a zero-length v2 marker.

    Under the release lock a pending or checkpoint-pending file blocks the
    next admission. No new on-disk schema; the final name and bytes stay
    compatible with existing v3 claims. Never remove or refund a used slot.
    """
    import os
    from . import local_audit as raw
    _require(_hex(approval_id, 32))
    directory = rm.NATIVE_SESSION_LEDGER
    rm._protected_parent(directory)
    fd = raw._private_dir(directory)
    name = _sha(approval_id.encode("ascii")) + ".used"
    try:
        _require(len(os.listdir(fd)) < 8192 and not raw._metadata_pending(fd, name))
        raw._check_path_binding(directory, fd)
        raw._publish(fd, name, claim)
        _require(not raw._metadata_pending(fd, name)
                 and raw._read_blob(fd, name, 4096, metadata=True) == _canonical(claim))
        raw._check_path_binding(directory, fd)
    except (OSError, ValueError, RuntimeError) as exc:
        raise rm.ReleaseDenied("Native session claim requires operator reconciliation") from exc
    finally:
        os.close(fd)


@contextmanager
def _native_admission(expected_commit, data, signature, *, target_sha256, session, deadline=None):
    """Internal runner boundary; no public invocation or launch path.

    Caller must derive target_sha256 from independently observed host identity,
    not the signed input. Lock remains held for the entire yielded context.
    Never refund consumption after a failed or interrupted session.
    """
    _require(_ACTIVE.get() is None)
    deadline = SessionDeadline() if deadline is None else deadline
    _require(type(deadline) is SessionDeadline and deadline.remaining_ns(collection=True) > 0)
    rm._require_root()
    rm._verify_control_origin()
    with rm.native_release_session(expected_commit) as release:
        signers, control_commit = rm._control_anchor()
        control = rm.verify_bundle(rm.CONTROL, signers, require_root_owned=True)
        _require(control["commit"] == control_commit and rm.native_services_inactive())
        # Exact signed active package must match independently trusted code.
        review = rm.review_deep_profile(rm.BASE / "releases" / release["release_id"], rm.TRUST,
                                        expected_commit=expected_commit,
                                        expected_manifest_sha256=release["manifest_sha256"])
        signature = Path(signature)
        rm._protected_parent(signature.parent)
        meta = signature.lstat()
        _require(stat.S_ISREG(meta.st_mode) and meta.st_uid == meta.st_gid == 0
                 and meta.st_nlink == 1 and not meta.st_mode & 0o022)
        verified = verify_plan(data, signature, signers, review=review, control_commit=control_commit,
                               control_manifest_sha256=control["manifest_sha256"], target_sha256=target_sha256,
                               now=int(time.time()), update=_reserved_update(expected_commit,
                                   active=_history_binding(review, control_commit, control["manifest_sha256"], target_sha256),
                                   deadline=deadline))
        manifest = start_manifest(verified, session=session, boot=ex._boot_id(), deadline=deadline)
        _require(verified["plan"]["issued_at"] <= int(time.time()) < verified["plan"]["expires_at"])
        _require(ex._boot_id() == manifest["boot"] and deadline.remaining_ns(collection=True) > 0)
        # Consume the signed update reservation before the execution approval.
        # A crash between the two claims remains a spent update, not a retry.
        if "update" in verified["plan"]:
            _reserved_update(expected_commit, consume=True, expected=verified["plan"]["update"])
        _publish_deep_claim(verified["plan"]["approval_id"], {
            "schema": PLAN_SCHEMA, "plan_sha256": verified["plan_sha256"],
            "session": session, "commit": expected_commit})
        token = _ACTIVE.set((manifest, _canonical(manifest), deadline))
        try:
            yield manifest, deadline
        finally:
            _ACTIVE.reset(token)


def require_active(manifest, deadline, *, collection=False):
    """Only the consumed in-process Context can authorize a native writer.

    The forked supervisor inherits this context; an offline manifest or a
    copied dictionary is not a grant. The existing lock remains held by the
    trusted Control process until cleanup and receipt publication terminate.
    """
    active = _ACTIVE.get()
    _require(active is not None and active[0] is manifest and active[2] is deadline
             and active[1] == _canonical(manifest) and ex._boot_id() == manifest["boot"]
             and deadline.remaining_ns(collection=collection) > 0)


def validate_start_manifest(manifest):
    """Structural replay binding, not an independent signature/host proof."""
    if type(manifest) is not dict or type(manifest.get("start_boottime_ns")) is not int:
        raise rm.ReleaseDenied("Invalid Native admission manifest")
    plan = manifest.get("signed_plan")
    _require(type(plan) is dict)
    review = {"schema": "pve-deepaudit-deep-profile-review-v1", "profile": plan.get("profile"),
              "commit": plan.get("commit"), "release_id": plan.get("release_id"),
              "manifest_sha256": plan.get("manifest_sha256"), "registry_sha256": plan.get("registry_sha256"),
              "requested_options": plan.get("options"), "budget": plan.get("budget"),
              "signature_valid": True, "review_only": True, "installation_authorized": False,
              "execution_authorized": False, "actual_options_verified": False, "actual_pve": False,
              "review_sha256": plan.get("review_sha256")}
    try:
        expected = make_plan(review, control_commit=plan["control_commit"],
                             control_manifest_sha256=plan["control_manifest_sha256"],
                             target_sha256=plan["target_sha256"], approval_id=plan["approval_id"],
                             issued_at=plan["issued_at"], expires_at=plan["expires_at"], update=plan.get("update"))
        _require(expected == _canonical(plan))
        start = manifest["start_boottime_ns"]
        rebuilt = start_manifest({"plan": plan, "plan_sha256": _sha(expected)}, session=manifest["session"],
                                 boot=manifest["boot"], deadline=SessionDeadline(clock_ns=lambda: start))
        _require(_canonical(rebuilt) == _canonical(manifest))
    except (KeyError, TypeError, ValueError, UnicodeError, RecursionError) as exc:
        raise rm.ReleaseDenied("Invalid Native admission manifest") from exc
    return manifest


def native_result_binding(manifest, discovered):
    """Bind effective configuration separately from observed source coverage."""
    _require(type(discovered) is bool)
    return {"schema": "pve-deepaudit-native-deep-report-v1", "profile": manifest["profile"],
            "fixture_only": False, "session": manifest["session"], "boot": manifest["boot"],
            "commit": manifest["commit"], "manifest_sha256": manifest["manifest_sha256"],
            "registry_sha256": manifest["registry_sha256"], "plan_sha256": manifest["plan_sha256"],
            "admission_sha256": _sha(_canonical(manifest)), "approval_id": manifest["approval_id"],
            "target_sha256": manifest["target_sha256"], "actual_options": manifest["approved_options"],
            "actual_options_verified": True, "actual_pve": discovered,
            "observation_scope": "recorded-native-discovery-not-live-replay"}


def native_target_identity():
    """Independent fixed local host binding; raw machine identity stays private."""
    from . import local_audit as raw
    node = raw._local_node()
    _require(type(node) is str and Path("/etc/pve").is_dir())
    path = Path("/etc/machine-id")
    rm._protected_parent(path.parent)
    meta = path.lstat()
    _require(stat.S_ISREG(meta.st_mode) and meta.st_uid == meta.st_gid == 0
             and meta.st_nlink == 1 and not meta.st_mode & 0o022)
    machine = rm.read_regular_bounded(path, 33, min_bytes=32, require_single_link=True).decode("ascii").rstrip("\n")
    _require(_hex(machine, 32) and machine != "0" * 32)
    return node, _sha(_canonical(["pve-deepaudit-native-target-v1", node, machine]))


def _native_deep_exec(expected_commit, data, signature, *, deadline=None):
    """Internal Control runner; only the separate v3 plan admits collection.

    The local entrypoint hands off its original deadline. No install or signing.
    """
    import uuid
    from . import mvp02_collector as collector, local_audit as raw
    admitted = False
    try:
        deadline = SessionDeadline() if deadline is None else deadline
        rm._require_root()
        rm._verify_control_origin()
        node, target = native_target_identity()
        until = int(time.time())
        window = {"node": node, "since": until - 90 * 86400, "until": until}
        raw._page_window(window, collector.PAGES)
        session = "run-" + uuid.uuid4().hex
        with _native_admission(expected_commit, data, signature, target_sha256=target,
                               session=session, deadline=deadline) as (manifest, _):
            admitted = True
            return collector._run_native_session(rm.native_audit_root(), manifest, deadline, node=node, window=window)
    except KeyboardInterrupt:
        return {"profile": rm.DEEP_PROFILE, "exit_code": 130, "integrity_verified": False}
    except Exception:
        # No verified receipt or retry. A consumed slot remains consumed.
        return {"profile": rm.DEEP_PROFILE, "exit_code": 4 if admitted else 2,
                "integrity_verified": False}


def _private_approval_input(path, cap):
    path = Path(path)
    rm._protected_parent(path.parent)
    meta = path.lstat()
    _require(stat.S_ISREG(meta.st_mode) and meta.st_uid == meta.st_gid == 0
             and meta.st_nlink == 1 and not meta.st_mode & 0o077)
    return rm.read_regular_bounded(path, cap, min_bytes=1, require_private=True, require_single_link=True)


def native_deep_exec(expected_commit, plan, signature, plan_sha256, confirmation, *, update_start=None, update_boot=None):
    """Local trusted Control entry; no key use, signing, installation or retry."""
    try:
        deadline = SessionDeadline()
        _require(_hex(expected_commit,40) and _hex(plan_sha256,64)
                 and confirmation == "DEEP:" + expected_commit + ":" + plan_sha256)
        rm._require_root()
        rm._verify_control_origin()
        data = _private_approval_input(plan, MAX_PLAN)
        _private_approval_input(signature, 8192)
        _require(_sha(data) == plan_sha256 and deadline.remaining_ns(collection=True)>0)
        document = json.loads(data, object_pairs_hook=rm._pairs)
        _require(type(document) is dict)
        if "update" in document:
            deadline = _operator_deadline(update_start, update_boot)
        else:
            _require(update_start is None and update_boot is None)
        return _native_deep_exec(expected_commit, data, Path(signature), deadline=deadline)
    except KeyboardInterrupt:
        return {"profile": rm.DEEP_PROFILE, "exit_code": 130, "integrity_verified": False}
    except (rm.ReleaseDenied, OSError, ValueError, RuntimeError):
        return {"profile": rm.DEEP_PROFILE, "exit_code": 2, "integrity_verified": False}


def native_deep_plan(expected_commit, approval_id, issued_at, expires_at):
    """Prepare unsigned canonical bytes from installed, independent trust.

    This does not reserve or consume approval, sign, or run an audit.
    """
    rm._require_root()
    rm._verify_control_origin()
    with rm.native_release_session(expected_commit) as release:
        signers, control_commit = rm._control_anchor()
        control = rm.verify_bundle(rm.CONTROL, signers, require_root_owned=True)
        _require(control["commit"] == control_commit and rm.native_services_inactive())
        review = rm.review_deep_profile(rm.BASE / "releases" / release["release_id"], rm.TRUST,
                                        expected_commit=expected_commit, expected_manifest_sha256=release["manifest_sha256"])
        _, target = native_target_identity()
        _require(type(issued_at) is int and type(expires_at) is int and issued_at <= int(time.time()) < expires_at)
        return make_plan(review, control_commit=control_commit, control_manifest_sha256=control["manifest_sha256"],
                         target_sha256=target, approval_id=approval_id, issued_at=issued_at, expires_at=expires_at,
                         update=_reserved_update(expected_commit,
                             active=_history_binding(review, control_commit, control["manifest_sha256"], target),
                             deadline=SessionDeadline()))


def native_deep_export(expected_commit,session,admission_sha256,receipt_sha256,confirmation):
    """Separate explicit retrieval; no approval consumption or new audit."""
    from . import mvp02_collector as collector
    _require(_hex(expected_commit,40) and _hex(admission_sha256,64) and _hex(receipt_sha256,64)
             and type(session) is str and re.fullmatch(r"run-[0-9a-f]{32}",session) is not None
             and confirmation=="EXPORT:"+expected_commit+":"+session+":"+receipt_sha256)
    rm._require_root()
    rm._verify_control_origin()
    with rm.native_release_session(expected_commit):
        return collector.export_native_session(rm.native_audit_root(),session=session,commit=expected_commit,
                    admission_sha256=admission_sha256,receipt_sha256=receipt_sha256)
