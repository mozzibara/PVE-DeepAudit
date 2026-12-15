"""P4 v3 signed admission primitives; no CLI, collector launch or install grant."""
from __future__ import annotations

from contextlib import contextmanager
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


def make_plan(review, *, control_commit, control_manifest_sha256, target_sha256, approval_id,
              issued_at, expires_at):
    """Build canonical signing bytes from independently verified review inputs."""
    _require(_hex(control_commit, 40) and _hex(control_manifest_sha256, 64)
             and _hex(target_sha256, 64) and _hex(approval_id, 32)
             and type(issued_at) is int and type(expires_at) is int
             and 0 <= issued_at < expires_at <= issued_at + SESSION_SECONDS)
    return _canonical({"schema": PLAN_SCHEMA, **_review_binding(review),
                       "control_commit": control_commit, "control_manifest_sha256": control_manifest_sha256,
                       "target_sha256": target_sha256, "scope": SCOPE, "approval_id": approval_id,
                       "issued_at": issued_at, "expires_at": expires_at})


def verify_plan(data, signature, signers, *, review, control_commit, control_manifest_sha256,
                target_sha256, now):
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
                             approval_id=plan["approval_id"], issued_at=plan["issued_at"], expires_at=plan["expires_at"])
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
            "approval_id": plan["approval_id"], "target_sha256": plan["target_sha256"],
            "approved_options": plan["options"], "budget": plan["budget"],
            "start_boottime_ns": end - SESSION_SECONDS * NS, "deadline_boottime_ns": end,
            "collection_cutoff_boottime_ns": cutoff, "state": "ADMITTED_NOT_STARTED",
            "actual_options": None, "actual_options_verified": False, "actual_pve": False,
            "fixture_only": False, "full_inventory_verified": False}


@contextmanager
def _native_admission(expected_commit, data, signature, *, target_sha256, session):
    """Internal future runner boundary; no public invocation or launch path.

    Caller must derive target_sha256 from independently observed host identity,
    not the signed input. Lock remains held for the entire yielded context.
    Never refund consumption after a failed or interrupted session.
    """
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
        deadline = SessionDeadline()
        verified = verify_plan(data, signature, signers, review=review, control_commit=control_commit,
                               control_manifest_sha256=control["manifest_sha256"], target_sha256=target_sha256,
                               now=int(time.time()))
        manifest = start_manifest(verified, session=session, boot=ex._boot_id(), deadline=deadline)
        _require(verified["plan"]["issued_at"] <= int(time.time()) < verified["plan"]["expires_at"])
        _require(ex._boot_id() == manifest["boot"] and deadline.remaining_ns(collection=True) > 0)
        rm._protected_parent(rm.NATIVE_SESSION_LEDGER)
        rm._claim_native_session(rm.NATIVE_SESSION_LEDGER, verified["plan"]["approval_id"],
                                 receipt=_canonical({"schema": PLAN_SCHEMA, "plan_sha256": verified["plan_sha256"],
                                                     "session": session, "commit": expected_commit}))
        yield manifest, deadline
