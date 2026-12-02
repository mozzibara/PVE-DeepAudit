"""Native v1 session state machine and unattended controller, no host authority.

Only trusted local adapters may supply callbacks. No subprocess, transport,
model, credentials, root code update, or persistent service is implemented here.
The synchronous session is single-client; STOP is between calls, not live
process termination. Real peer authentication/OS deadlines remain external.
"""
from __future__ import annotations
import re
import secrets
import time
from .autonomous_runtime import ACTIONS

SHA = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
REQUEST = re.compile(r"[0-9]{8}\Z")
OPERATIONS = {
    "CAPABILITIES": set(), "REQUEST_SCAN": {"session_id", "expected_commit"},
    "STATUS": {"session_id"}, "GET_SAFE_RESULT": {"session_id", "expected_report_sha256"},
    "REQUEST_FAMILY": {"session_id", "family", "expected_report_sha256"},
    "STOP": {"session_id"},
}


class ProtocolDenied(ValueError):
    pass


class NativeSession:
    def __init__(self, commit, collect, read, *, clock=time.monotonic):
        if type(commit) is not str or not COMMIT.fullmatch(commit):
            raise ProtocolDenied("Invalid approved commit")
        self.commit, self.collect, self.read = commit, collect, read
        self.session = secrets.token_hex(16)
        self.seen, self.families = set(), set()
        self.clock, self.deadline = clock, clock() + 600
        self.digest = None
        self.stopped = False
        self.busy = False

    def handle(self, request):
        if type(request) is not dict or type(request.get("operation")) is not str:
            raise ProtocolDenied("Invalid request")
        op, rid = request["operation"], request.get("request_id")
        if (op not in OPERATIONS or set(request) != {"operation", "request_id"} | OPERATIONS[op]
                or type(rid) is not str or not REQUEST.fullmatch(rid)
                or rid in self.seen or len(self.seen) >= 64 or self.busy):
            raise ProtocolDenied("Invalid or replayed request")
        if op != "CAPABILITIES" and request["session_id"] != self.session:
            raise ProtocolDenied("Stale session")
        if self.stopped or self.clock() >= self.deadline:
            raise ProtocolDenied("Session closed or expired")
        self.seen.add(rid)
        if op == "CAPABILITIES":
            return {"session_id": self.session, "commit": self.commit,
                    "families": list(ACTIONS), "automatic_deployment_enabled": False}
        if op == "STOP":
            self.stopped = True
            return {"status": "STOPPED"}
        if op == "STATUS":
            return {"status": "READY" if self.digest is None else "COMPLETE_WITH_LIMITATIONS",
                    "report_sha256": self.digest, "rounds": len(self.families)}
        if op == "REQUEST_SCAN":
            if self.digest is not None or request["expected_commit"] != self.commit:
                raise ProtocolDenied("Wrong release or scan already requested")
            family = None
        else:
            if self.digest is None or request["expected_report_sha256"] != self.digest:
                raise ProtocolDenied("Stale or absent result digest")
            if op == "GET_SAFE_RESULT":
                # Callback is trusted local verification; this v1 state
                # machine exports only its digest acknowledgement. Rich
                # projected bundle transfer remains the existing safe tool.
                if self.read(self.digest) != self.digest:
                    self.stopped = True
                    raise ProtocolDenied("Result verification failed")
                return {"report_sha256": self.digest, "verified": True}
            family = request["family"]
            if (type(family) is not str or family not in ACTIONS or
                    family in self.families or len(self.families) >= 8):
                raise ProtocolDenied("Unregistered or exhausted family")
            self.families.add(family)
        self.busy = True
        try:
            digest = self.collect(family)
            if (type(digest) is not str or not SHA.fullmatch(digest) or
                    self.clock() >= self.deadline):
                raise ProtocolDenied("Invalid or expired collection result")
            self.digest = digest
            return {"status": "COMPLETE_WITH_LIMITATIONS", "report_sha256": digest}
        except Exception:
            self.stopped = True
            raise ProtocolDenied("Collection failed or expired") from None
        finally:
            self.busy = False


def run_controller(exchange, expected_commit, decide):
    """Synthetic/client-side bounded loop. No code writes or model calls.

    A trusted caller can implement decide using separately verified safe
    evidence. The decision is only a registered family, stop, or source-defect;
    actual GitHub changes must follow the existing authorized PR process.
    """
    seq = 0
    def send(op, **fields):
        nonlocal seq
        seq += 1
        return exchange({"operation": op, "request_id": f"{seq:08d}", **fields})
    result = send("CAPABILITIES")
    if result["commit"] != expected_commit:
        raise ProtocolDenied("Installed release mismatch")
    sid = result["session_id"]
    scan = send("REQUEST_SCAN", session_id=sid, expected_commit=expected_commit)
    digest = scan["report_sha256"]
    status = "COMPLETE_WITH_LIMITATIONS"
    used = set()
    for rounds in range(9):
        ack = send("GET_SAFE_RESULT", session_id=sid, expected_report_sha256=digest)
        if ack != {"report_sha256": digest, "verified": True}:
            raise ProtocolDenied("Unverified result")
        decision = decide({"report_sha256": digest, "rounds": rounds})
        if decision == "source-defect":
            status = "WAITING_OPERATOR_RELEASE_APPROVAL"
            break
        if decision == "stop":
            break
        if (type(decision) is not str or decision not in ACTIONS or
                decision in used or rounds == 8):
            status = "BLOCKED"
            break
        used.add(decision)
        updated = send("REQUEST_FAMILY", session_id=sid, family=decision,
                       expected_report_sha256=digest)["report_sha256"]
        if updated == digest:
            status = "COMPLETE_WITH_LIMITATIONS"
            break
        digest = updated
    send("STOP", session_id=sid)
    return {"status": status, "report_sha256": digest, "rounds": len(used),
            "automatic_deployment_enabled": False, "installation_authorized": False}
