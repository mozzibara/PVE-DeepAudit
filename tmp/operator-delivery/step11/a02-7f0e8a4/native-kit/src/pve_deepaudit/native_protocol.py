"""Native v1 session state machine and unattended controller, no host authority.

Only trusted local adapters may supply callbacks. No subprocess, transport,
model, credentials, root code update, or persistent service is implemented here.
The synchronous session is single-client; STOP is between calls, not live
process termination. Real peer authentication/OS deadlines remain external.
"""
from __future__ import annotations
import json
import re
import secrets
import time
import socket
import struct
import os
import stat
import select
import sys
from .autonomous_runtime import ACTIONS
from .ai_audit_tools import _verified_report, _bundle, SAFE_COVERAGE_AREAS, SAFE_SEVERITIES, SAFE_STATUSES, EVIDENCE_ID
from .portable_persistence import _source_rule_ids
from .diagnostic_labels import valid_probe_type, valid_failure_kind
from .direct_evidence import _no_duplicate_keys
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{64}\Z")
COMMIT = re.compile(r"[0-9a-f]{40}\Z")
REQUEST = re.compile(r"[0-9]{8}\Z")
SCHEMA = "pve-deepaudit-native-request-v1"
OPERATIONS = {
    "CAPABILITIES": set(), "REQUEST_SCAN": {"session_id", "expected_commit"},
    "STATUS": {"session_id"}, "GET_SAFE_RESULT": {"session_id", "expected_report_sha256"},
    "REQUEST_FAMILY": {"session_id", "family", "expected_report_sha256"},
    "STOP": {"session_id"},
}


class ProtocolDenied(ValueError):
    pass


class NativeSession:
    def __init__(self, commit, collect, read, *, clock=time.monotonic, families=ACTIONS, scoped_families=False):
        if type(commit) is not str or not COMMIT.fullmatch(commit):
            raise ProtocolDenied("Invalid approved commit")
        if type(families) is not tuple or len(set(families)) != len(families) or any(f not in ACTIONS for f in families):
            raise ProtocolDenied("Invalid Native family registry")
        self.allowed_families = families
        self.scoped_families = scoped_families
        self.result_family = None
        self.commit, self.collect, self.read = commit, collect, read
        self.session = secrets.token_hex(16)
        self.seen, self.families = set(), set()
        self.clock, self.deadline = clock, clock() + 600
        self.digest = None
        self.stopped = False
        self.busy = False

    def handle_json(self, raw: bytes) -> bytes:
        if type(raw) is not bytes or not 0 < len(raw) <= 4096:
            raise ProtocolDenied("Request frame exceeds bound")
        try:
            request = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                                 parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        except (UnicodeError, ValueError, RecursionError):
            raise ProtocolDenied("Invalid JSON request") from None
        result = json.dumps(self.handle(request), allow_nan=False, separators=(",", ":")).encode()
        if len(result) > 2_000_000:
            raise ProtocolDenied("Response frame exceeds bound")
        return result

    def handle(self, request):
        if type(request) is not dict or type(request.get("operation")) is not str:
            raise ProtocolDenied("Invalid request")
        op, rid = request["operation"], request.get("request_id")
        if (op not in OPERATIONS or set(request) != {"schema", "operation", "request_id"} | OPERATIONS[op]
                or request.get("schema") != SCHEMA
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
                    "families": list(self.allowed_families), "automatic_deployment_enabled": False}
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
                # read is a trusted adapter mapping digest to a local run;
                # clients cannot provide paths or dictate how to verify it.
                try:
                    run = self.read(self.digest)
                    if not isinstance(run, Path):
                        raise ProtocolDenied("Trusted run registry required")
                    scope = self.result_family if self.scoped_families else None
                    report, payload, verified = _verified_report(run, require_native=scope is None,
                                                                 require_family=scope)
                    safe = validate_safe_result(_bundle(report, payload, verified), self.digest)
                    if self.clock() >= self.deadline:
                        raise ProtocolDenied("Result verification expired")
                except Exception:
                    self.stopped = True
                    raise ProtocolDenied("Result verification failed") from None
                return {"report_sha256": self.digest, "verified": True, "safe_result": safe}
            family = request["family"]
            if (type(family) is not str or family not in self.allowed_families or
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
            self.result_family = family
            return {"status": "COMPLETE_WITH_LIMITATIONS", "report_sha256": digest}
        except Exception:
            self.stopped = True
            raise ProtocolDenied("Collection failed or expired") from None
        finally:
            self.busy = False


def validate_safe_result(data, digest):
    """Validate every external analysis field, reject arbitrary strings/keys.

    Integrity is relative to a verified local report and authenticated
    transport; this function itself does not attest a remote peer.
    """
    def exact(value, names):
        if type(value) is not dict or set(value) != set(names.split()):
            raise ProtocolDenied("Unexpected safe result fields")

    def count(value):
        if type(value) is not int or not 0 <= value <= 1_000_000_000:
            raise ProtocolDenied("Invalid safe result count")

    def refs(value):
        if type(value) is not list or len(value) > 200 or any(
                type(v) is not str or not EVIDENCE_ID.fullmatch(v) for v in value):
            raise ProtocolDenied("Invalid safe result evidence references")

    exact(data, "schema source_integrity overview findings coverage evidence truncated note")
    if (data["schema"] != "pve-deepaudit-ai-safe-bundle-v1" or
            data["note"] != "Free text, dynamic names, and raw command payloads withheld; diagnostic scope is partial, not proof of system health."):
        raise ProtocolDenied("Unknown safe bundle schema")
    integrity = data["source_integrity"]
    exact(integrity, "verified evidence_count report_sha256 authenticity")
    if (integrity["verified"] is not True or integrity["report_sha256"] != digest or
            type(digest) is not str or not SHA.fullmatch(digest) or
            integrity["authenticity"] != "local-hash-only-no-external-attestation"):
        raise ProtocolDenied("Unverified or mismatched safe result")
    count(integrity["evidence_count"])
    overview = data["overview"]
    exact(overview, "guest_count finding_count coverage_area_count report_contains_private_raw_evidence")
    if overview["report_contains_private_raw_evidence"] is not False:
        raise ProtocolDenied("Private content denied")
    if overview["guest_count"] is not None:
        count(overview["guest_count"])
    count(overview["finding_count"])
    count(overview["coverage_area_count"])
    exact(data["truncated"], "findings coverage evidence")
    for group in ("findings", "coverage", "evidence"):
        if type(data[group]) is not list or len(data[group]) > 200 or type(data["truncated"][group]) is not bool:
            raise ProtocolDenied("Invalid safe result list")
    rules = _source_rule_ids()
    for item in data["findings"]:
        exact(item, "index severity rule_id rule_provenance evidence_ids free_text_exposed")
        count(item["index"])
        if (type(item["severity"]) is not str or item["severity"] not in SAFE_SEVERITIES or
                type(item["rule_id"]) is not str or item["rule_id"] not in rules | {"unregistered"} or
                item["rule_provenance"] != "registered-label-not-origin-attestation" or
                item["free_text_exposed"] is not False):
            raise ProtocolDenied("Unexpected finding values")
        refs(item["evidence_ids"])
    for item in data["coverage"]:
        required = {"index", "area", "status", "evidence_ids"}
        counts = {"attempted", "successful", "observed", "unverified_count"}
        booleans = {"reconciled", "complete", "deletion_safe"}
        if (type(item) is not dict or not required <= set(item) or
                set(item) - required - counts - booleans):
            raise ProtocolDenied("Unexpected coverage fields")
        count(item["index"])
        if (type(item["area"]) is not str or item["area"] not in SAFE_COVERAGE_AREAS | {"unregistered-area"} or
                type(item["status"]) is not str or item["status"] not in SAFE_STATUSES):
            raise ProtocolDenied("Unexpected coverage values")
        refs(item["evidence_ids"])
        for field in counts & set(item):
            if item[field] is not None:
                count(item[field])
        for field in booleans & set(item):
            if item[field] is not None and type(item[field]) is not bool:
                raise ProtocolDenied("Invalid coverage Boolean")
    for item in data["evidence"]:
        # Accept historical v1 bundles without the two additive enums.
        base = set("id status returncode truncated sha256 raw_payload_exposed".split())
        if type(item) is not dict or set(item) not in (base, base | {"probe_type", "failure_kind"}):
            raise ProtocolDenied("Unexpected evidence fields")
        if "probe_type" in item and not (valid_probe_type(item["probe_type"]) and
                                          valid_failure_kind(item["failure_kind"])):
            raise ProtocolDenied("Unexpected diagnostic metadata")
        if (type(item["id"]) is not str or not EVIDENCE_ID.fullmatch(item["id"]) or
                type(item["status"]) is not str or item["status"] not in SAFE_STATUSES or
                (item["returncode"] is not None and type(item["returncode"]) is not int) or
                type(item["truncated"]) is not bool or
                type(item["sha256"]) is not str or not SHA.fullmatch(item["sha256"]) or
                item["raw_payload_exposed"] is not False):
            raise ProtocolDenied("Unexpected evidence values")
    return data


def semantic_signature(safe):
    """Compare minimized diagnostic semantics, not run IDs, hashes or timestamps.

    A changed signature is a changed observable summary, not proof of new
    physical evidence or remediation. Hidden/truncated details stay unknown.
    """
    def stable(rows, excluded):
        return sorted(json.dumps({k: v for k, v in row.items() if k not in excluded},
                                 sort_keys=True, separators=(",", ":")) for row in rows)
    return json.dumps({
        "overview": safe["overview"],
        "findings": stable(safe["findings"], {"index", "evidence_ids"}),
        "coverage": stable(safe["coverage"], {"index", "evidence_ids"}),
        "truncated": safe["truncated"],
    }, sort_keys=True, separators=(",", ":"))


def run_controller(exchange, expected_commit, decide, *, develop=None, verify_candidate=None):
    """Bounded external loop; callbacks are local trusted adapters.

    A model may choose only a family, stop or source-defect. The latter is
    not itself proof: a separately trusted development adapter must supply
    exact merged/CI-verified candidate evidence, never runtime authorization.
    """
    seq = 0
    def send(op, **fields):
        nonlocal seq
        seq += 1
        request = {"schema": SCHEMA, "operation": op, "request_id": f"{seq:08d}", **fields}
        return validate_native_reply(request, exchange(request))
    result = send("CAPABILITIES")
    if (type(result) is not dict or result.get("commit") != expected_commit or
            type(result.get("families")) is not list or
            any(type(f) is not str or f not in ACTIONS for f in result["families"])):
        raise ProtocolDenied("Installed release or family registry mismatch")
    allowed_families = set(result["families"])
    sid = result["session_id"]
    digest = None
    status = "COMPLETE_WITH_LIMITATIONS"
    used = set()
    candidate = None
    prior = set()
    try:
        scan = send("REQUEST_SCAN", session_id=sid, expected_commit=expected_commit)
        digest = scan["report_sha256"]
        for rounds in range(9):
            ack = send("GET_SAFE_RESULT", session_id=sid, expected_report_sha256=digest)
            if (type(ack) is not dict or set(ack) != {"report_sha256", "verified", "safe_result"} or
                    ack["report_sha256"] != digest or ack["verified"] is not True):
                raise ProtocolDenied("Unverified result")
            safe = validate_safe_result(ack["safe_result"], digest)
            signature = semantic_signature(safe)
            if signature in prior:
                status = "COMPLETE_WITH_LIMITATIONS"
                break
            prior.add(signature)
            state = {"report_sha256": digest, "rounds": rounds, "safe_result": safe,
                     "pending_families": sorted(allowed_families - used)}
            decision = decide(state)
            if decision == "source-defect":
                status = "SOURCE_DEFECT_REVIEW_REQUIRED"
                if develop is not None:
                    proposal = develop(state)
                    if (type(proposal) is dict and set(proposal) == {"status", "commit"} and
                            proposal["status"] == "MERGED_CI_VERIFIED" and
                            type(proposal["commit"]) is str and COMMIT.fullmatch(proposal["commit"]) and
                            proposal["commit"] != expected_commit and
                            verify_candidate is not None and
                            verify_candidate(proposal["commit"]) is True):
                        candidate = proposal["commit"]
                        status = "WAITING_OPERATOR_RELEASE_APPROVAL"
                break
            if decision == "stop":
                break
            if (type(decision) is not str or decision not in allowed_families or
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
    finally:
        try:
            send("STOP", session_id=sid)
        except (ProtocolDenied, OSError):
            pass
    return {"status": status, "report_sha256": digest, "rounds": len(used),
            "candidate_commit": candidate, "automatic_deployment_enabled": False,
            "installation_authorized": False}


def _native_peer(conn, uid):
    if (not isinstance(conn, socket.socket) or conn.family != socket.AF_UNIX or
            type(uid) is not int or uid < 0):
        raise ProtocolDenied("Unix peer required")
    peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _, actual, _ = struct.unpack("3i", peer)
    if actual != uid:
        raise ProtocolDenied("Unauthorized local peer")


def _transport_input_pending(fd):
    """Disconnect or unsolicited pipelined input ends the one-request stream."""
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLHUP | select.POLLERR | select.POLLNVAL)
    return bool(poller.poll(0))


def _native_read(conn, size, deadline, cancelled=None):
    buf = bytearray()
    while len(buf) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ProtocolDenied("Native frame deadline")
        if cancelled is not None and cancelled():
            raise ProtocolDenied("Native transport closed or pipelined")
        conn.settimeout(min(remaining, 0.25) if cancelled is not None else remaining)
        try:
            data = conn.recv(min(65536, size - len(buf)))
        except socket.timeout:
            if cancelled is not None:
                continue
            raise
        if not data:
            raise ProtocolDenied("Incomplete Native frame")
        buf.extend(data)
    return bytes(buf)


def _native_frame(conn, maximum, deadline, cancelled=None):
    size = int.from_bytes(_native_read(conn, 4, deadline, cancelled), "big")
    if not 0 < size <= maximum:
        raise ProtocolDenied("Native frame size denied")
    return _native_read(conn, size, deadline, cancelled)


def native_socket_reply(conn, session: NativeSession, allowed_uid: int) -> bool:
    """Authenticate actual Unix peer before reading or dispatching a request.

    The local owner creates the socket and session. One connection carries
    one request; the session and authorization must be kept server-side.
    """
    try:
        _native_peer(conn, allowed_uid)
        remaining = session.deadline - session.clock()
        request = _native_frame(conn, 4096, time.monotonic() + min(60, remaining))
        response = session.handle_json(request)
        conn.settimeout(5)
        conn.sendall(len(response).to_bytes(4, "big") + response)
        return True
    except (ProtocolDenied, OSError, ValueError, TypeError):
        return False


def native_socket_request(conn, request, *, expected_uid: int, cancelled=None):
    """Unprivileged client side of the fixed JSON exchange, not a shell."""
    _native_peer(conn, expected_uid)
    raw = json.dumps(request, allow_nan=False, separators=(",", ":")).encode()
    if not 0 < len(raw) <= 4096:
        raise ProtocolDenied("Native request size denied")
    conn.settimeout(5)
    conn.sendall(len(raw).to_bytes(4, "big") + raw)
    data = _native_frame(conn, 2_000_000, time.monotonic() + 610, cancelled)
    try:
        reply = json.loads(data.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError):
        raise ProtocolDenied("Invalid Native response") from None
    return validate_native_reply(request, reply)


CI_PR_WORKFLOWS = tuple(".github/workflows/" + name + ".yml" for name in (
    "tests", "full-fixed-acceptance", "worker-runtime", "operator-disabled-stage",
    "operator-kit-review", "native-runtime", "native-kit-review", "native-regression"))
CI_MAIN_WORKFLOWS = CI_PR_WORKFLOWS + (".github/workflows/remote-main-observation.yml",)


def verify_github_candidate(fetch, commit, pr_number, *, repository="mozzibara/PVE-DeepAudit",
                            required_pr=CI_PR_WORKFLOWS, required_main=CI_MAIN_WORKFLOWS):
    """External Controller verification using a trusted GitHub REST GET adapter.

    fetch accepts only the relative paths constructed below, under the pinned
    repository. No model-supplied success string, workflow name, URL or key
    grants execution authority. Recheck current main after all observations.
    """
    def sha(value):
        return type(value) is str and COMMIT.fullmatch(value) is not None

    def successful(ref, branch, required, events, required_event=None):
        page = fetch("/actions/runs?head_sha=" + ref + "&per_page=100")
        rows = page["workflow_runs"]
        if (type(rows) is not list or len(rows) != page["total_count"] or
                not 0 < len(rows) <= 100 or not required):
            return False
        found = set()
        for row in rows:
            if row["head_sha"] != ref:
                return False
            # A new development ref can trigger CI for the very same SHA.
            # Only the intended ref contributes to or invalidates its proof.
            if row["head_branch"] != branch or row["event"] not in events:
                continue
            if row["status"] != "completed" or row["conclusion"] != "success":
                return False
            expected = required_event or (
                "workflow_run" if row["path"] == ".github/workflows/remote-main-observation.yml"
                else "push")
            if row["event"] == expected:
                found.add(row["path"])
        return set(required) <= found

    try:
        if not sha(commit) or type(pr_number) is not int or pr_number <= 0:
            return False
        pr = fetch("/pulls/" + str(pr_number))
        head = pr["head"]["sha"]
        if (pr["merged"] is not True or pr["merge_commit_sha"] != commit or
                pr["base"]["ref"] != "main" or pr["base"]["repo"]["full_name"] != repository or
                pr["head"]["repo"]["full_name"] != repository or not sha(head)):
            return False
        main = fetch("/branches/main")["commit"]
        exact = fetch("/git/commits/" + head)
        tree = main["commit"]["tree"]["sha"]
        if (main["sha"] != commit or exact["sha"] != head or
                not sha(tree) or exact["tree"]["sha"] != tree):
            return False
        if not successful(head, pr["head"]["ref"], required_pr, {"pull_request", "push"}, "pull_request"):
            return False
        if not successful(commit, "main", required_main, {"push", "workflow_run", "workflow_dispatch"}):
            return False
        return fetch("/branches/main")["commit"]["sha"] == commit
    except (KeyError, TypeError, ValueError, OSError, RuntimeError):
        return False


def serve_native_session(conn, session: NativeSession, allowed_uid: int) -> bool:
    """One authenticated connected stream and bounded server-owned session.

    No listener/privilege grant. An independently provisioned service owns
    the connected socket; a bad frame/disconnect terminates the session.
    """
    try:
        _native_peer(conn, allowed_uid)
        for _ in range(64):
            if session.stopped:
                return True
            if session.clock() >= session.deadline:
                return False
            if not native_socket_reply(conn, session, allowed_uid):
                return False
        return session.stopped
    except (ProtocolDenied, OSError, ValueError):
        return False
    finally:
        session.stopped = True


def validate_native_reply(request, reply):
    """The same closed response contract applies to socket and external relay."""
    def sha(value):
        return type(value) is str and SHA.fullmatch(value) is not None
    if type(request) is not dict or type(reply) is not dict:
        raise ProtocolDenied("Invalid Native reply")
    operation = request.get("operation")
    if operation == "CAPABILITIES":
        if (set(reply) == {"session_id", "commit", "families", "automatic_deployment_enabled"}
                and type(reply["session_id"]) is str
                and re.fullmatch(r"[0-9a-f]{32}", reply["session_id"])
                and type(reply["commit"]) is str and COMMIT.fullmatch(reply["commit"])
                and reply["automatic_deployment_enabled"] is False
                and type(reply["families"]) is list
                and len(reply["families"]) <= len(ACTIONS)
                and all(type(f) is str and f in ACTIONS for f in reply["families"])
                and len(set(reply["families"])) == len(reply["families"])):
            return reply
    elif operation in ("REQUEST_SCAN", "REQUEST_FAMILY"):
        if (set(reply) == {"status", "report_sha256"} and
                reply["status"] == "COMPLETE_WITH_LIMITATIONS" and sha(reply["report_sha256"])):
            return reply
    elif operation == "STATUS":
        if (set(reply) == {"status", "report_sha256", "rounds"} and
                type(reply["rounds"]) is int and 0 <= reply["rounds"] <= 8 and
                ((reply["status"] == "READY" and reply["report_sha256"] is None and reply["rounds"] == 0)
                 or (reply["status"] == "COMPLETE_WITH_LIMITATIONS" and sha(reply["report_sha256"])))):
            return reply
    elif operation == "GET_SAFE_RESULT":
        digest = request.get("expected_report_sha256")
        if (set(reply) == {"report_sha256", "verified", "safe_result"} and
                sha(digest) and reply["report_sha256"] == digest and reply["verified"] is True):
            validate_safe_result(reply["safe_result"], digest)
            return reply
    elif operation == "STOP" and reply == {"status": "STOPPED"}:
        return reply
    raise ProtocolDenied("Unexpected Native response")


NATIVE_GATEWAY_SOCKET = Path("/run/pve-deepaudit-native.sock")


def _read_native_line(fd: int, maximum: int, deadline: float) -> bytes:
    # No buffered read-ahead or unbounded readline across SSH pipes.
    data = bytearray()
    while len(data) <= maximum:
        remaining = deadline - time.monotonic()
        if remaining <= 0 or not select.select([fd], [], [], remaining)[0]:
            raise ProtocolDenied("Native stream deadline")
        char = os.read(fd, 1)
        if char == b"\n":
            if not data:
                raise ProtocolDenied("Empty Native stream frame")
            return bytes(data)
        if not char:
            raise ProtocolDenied("Native stream closed")
        data.extend(char)
    raise ProtocolDenied("Native stream frame exceeds bound")


def native_gateway_stdio() -> bool:
    """Nonroot OpenSSH ForceCommand relay, no shell or path input."""
    uid = os.geteuid()
    if uid == 0 or os.environ.get("SSH_ORIGINAL_COMMAND") != "native-stdio":
        raise ProtocolDenied("Fixed nonroot Native forced command required")
    parent = NATIVE_GATEWAY_SOCKET.parent.lstat()
    meta = NATIVE_GATEWAY_SOCKET.lstat()
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != 0 or parent.st_mode & 0o022 or
            not stat.S_ISSOCK(meta.st_mode) or meta.st_uid != uid or
            stat.S_IMODE(meta.st_mode) != 0o600):
        raise ProtocolDenied("Untrusted Native socket path")
    deadline = time.monotonic() + 610
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(5)
        conn.connect(str(NATIVE_GATEWAY_SOCKET))
        _native_peer(conn, 0)
        for _ in range(64):
            raw = _read_native_line(sys.stdin.fileno(), 4096, min(deadline, time.monotonic()+60))
            try:
                request = json.loads(raw.decode("utf-8"), object_pairs_hook=_no_duplicate_keys,
                    parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
            except (ValueError, RecursionError):
                raise ProtocolDenied("Malformed Native request") from None
            reply = native_socket_request(conn, request, expected_uid=0,
                                          cancelled=lambda: _transport_input_pending(sys.stdin.fileno()))
            print(json.dumps(reply, separators=(",", ":"), allow_nan=False), flush=True)
            if request["operation"] == "STOP":
                return True
    return False
