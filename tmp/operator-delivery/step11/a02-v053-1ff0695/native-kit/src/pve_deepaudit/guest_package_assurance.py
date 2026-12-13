"""Data-only VM/LXC package/dependency/runtime correlation, never a guest executor.

All detailed output is operator-private and MUST pass a separate projector
before persistence. Do not send package names, versions, environments, service
names or advisory sources to model-facing summaries.
"""
from __future__ import annotations

from collections import defaultdict, deque
from datetime import date, datetime
import hashlib
import hmac
import json
import re
from typing import Any

INPUT_SCHEMA = "pve-deepaudit-guest-packages-v1"
OUTPUT_SCHEMA = "pve-deepaudit-guest-package-assessment-v1"
MAX_PACKAGES = 10000
MAX_EDGES = 60000
MAX_SERVICES = 5000
MAX_ADVISORIES = 5000
IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:-]{0,199}\Z")
VERSION_IDENT = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+~:!-]{0,199}\Z")
ENV = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z")
ADVISORY = re.compile(r"(?:CVE-[0-9]{4}-[0-9]{4,}|GHSA-[A-Za-z0-9-]+|OSV-[A-Za-z0-9-]+)\Z")
ECOSYSTEMS = frozenset({"deb", "rpm", "apk", "pypi", "conda", "npm"})
STATES = frozenset({"running", "stopped", "failed", "unknown"})
BASIS = frozenset({"verified-file-owner", "verified-runtime-import", "declared-dependency"})
STATUS = frozenset({"affected", "fixed", "not_affected", "unknown"})
DEPENDENCY_CONDITIONS = frozenset({"required", "extra-unselected", "platform-unknown"})
ADVISORY_SCHEMA = "pve-deepaudit-distro-advisory-bundle-v1"
ADVISORY_MAX_BYTES = 1_000_000
ADVISORY_MAX_AGE_DAYS = 30
DISTRO_ECOSYSTEMS = {
    "debian": "deb", "ubuntu": "deb", "alpine": "apk",
    "rhel": "rpm", "rocky": "rpm", "almalinux": "rpm", "fedora": "rpm",
}
VENDOR_BASIS = frozenset({"vendor-backport", "vendor-package-release",
                          "vendor-applicability"})



def _text(value: Any, regex: re.Pattern[str]) -> bool:
    return type(value) is str and regex.fullmatch(value) is not None


def _key(item: dict) -> tuple[str, str, str]:
    return item["ecosystem"], item["environment"], item["name"]


def _cmp_values(a: str, b: str) -> int:
    return (a > b) - (a < b)


def _cmp_numbers(a: str, b: str) -> int:
    # Avoid integer-conversion denial-of-service on long numeric portions.
    a, b = a.lstrip("0") or "0", b.lstrip("0") or "0"
    return _cmp_values(len(a), len(b)) or _cmp_values(a, b)


def _deb_parts(version: str) -> tuple[str, str, str] | None:
    # Debian Policy §5.6.12. Last dash delimits the Debian revision.
    if type(version) is not str or len(version) > 200:
        return None
    if not re.fullmatch(r"(?:[0-9]+:)?[0-9][A-Za-z0-9.+~\-]*", version):
        return None
    epoch, separator, rest = version.partition(":")
    if not separator:
        rest, epoch = epoch, "0"
    if "-" in rest:
        upstream, revision = rest.rsplit("-", 1)
        if (not upstream or not revision or
                not re.fullmatch(r"[A-Za-z0-9+.~]+", revision)):
            return None
    else:
        upstream, revision = rest, "0"
    if not re.fullmatch(r"[0-9][A-Za-z0-9.+~\-]*", upstream):
        return None
    return epoch, upstream, revision


def _deb_char_order(value: str, index: int) -> int:
    if index >= len(value):
        return 0
    char = value[index]
    if char == "~":
        return -1
    if ("A" <= char <= "Z") or ("a" <= char <= "z"):
        return ord(char)
    return ord(char) + 256


def _deb_segment_compare(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        while ((i < len(a) and not a[i].isdigit()) or
               (j < len(b) and not b[j].isdigit())):
            result = _cmp_values(_deb_char_order(a, i), _deb_char_order(b, j))
            if result:
                return result
            if i < len(a) and not a[i].isdigit():
                i += 1
            if j < len(b) and not b[j].isdigit():
                j += 1
        start_i, start_j = i, j
        while i < len(a) and a[i].isdigit():
            i += 1
        while j < len(b) and b[j].isdigit():
            j += 1
        result = _cmp_numbers(a[start_i:i], b[start_j:j])
        if result:
            return result
    return 0


def _rpm_parts(version: str) -> tuple[str, str, str | None] | None:
    # rpm-version(7): [EPOCH:]VERSION[-RELEASE], no dashes in components.
    if type(version) is not str or len(version) > 200:
        return None
    match = re.fullmatch(
        r"(?:(?P<epoch>[0-9]+):)?"
        r"(?P<version>[A-Za-z0-9][A-Za-z0-9._+~^]*)"
        r"(?:-(?P<release>[A-Za-z0-9][A-Za-z0-9._+~^]*))?",
        version,
    )
    if match is None:
        return None
    return match["epoch"] or "0", match["version"], match["release"]


def _rpm_segment_compare(a: str, b: str) -> int:
    # Only ASCII legal EVR segments. Tilde sorts before end; caret sorts
    # after end but before an actual newer ordinary version segment.
    i = j = 0
    separators = "._+"
    while i < len(a) or j < len(b):
        while i < len(a) and a[i] in separators:
            i += 1
        while j < len(b) and b[j] in separators:
            j += 1
        left, right = a[i:i+1], b[j:j+1]
        if left == "~" or right == "~":
            if left != right:
                return -1 if left == "~" else 1
            i += 1
            j += 1
            continue
        if left == "^" or right == "^":
            if not left:
                return -1
            if not right:
                return 1
            if left != right:
                return -1 if left == "^" else 1
            i += 1
            j += 1
            continue
        if not left or not right:
            return (bool(left) > bool(right)) - (bool(left) < bool(right))
        is_numeric = left.isdigit()
        first_i, first_j = i, j
        if is_numeric:
            while i < len(a) and a[i].isdigit():
                i += 1
        else:
            while i < len(a) and a[i].isalpha():
                i += 1
        if right.isdigit():
            while j < len(b) and b[j].isdigit():
                j += 1
        else:
            while j < len(b) and b[j].isalpha():
                j += 1
        if is_numeric != right.isdigit():
            return 1 if is_numeric else -1
        result = (_cmp_numbers(a[first_i:i], b[first_j:j]) if is_numeric else
                  _cmp_values(a[first_i:i], b[first_j:j]))
        if result:
            return result
    return 0


_APK_SUFFIX_ORDER = {
    "alpha": -4, "beta": -3, "pre": -2, "rc": -1,
    "cvs": 1, "svn": 2, "git": 3, "hg": 4, "p": 5,
}
_APK_VERSION_RE = re.compile(
    r"(?P<num>[0-9]+(?:\.[0-9]+)*)"
    r"(?P<letter>[a-z]?)"
    r"(?P<suffix>(?:_(?:alpha|beta|pre|rc|cvs|svn|git|hg|p)[0-9]*)*)"
    r"(?:-r(?P<revision>[0-9]+))?\Z"
)
_APK_SUFFIX_RE = re.compile(r"_(alpha|beta|pre|rc|cvs|svn|git|hg|p)([0-9]*)")


def _apk_parts(version: str) -> tuple[list[str], str, list[tuple[int, str]], str] | None:
    # Alpine apk-package(5). Intentionally reject commit-hash '~' and numeric
    # subparts with leading zeros: these require apk-native comparison proof.
    if type(version) is not str or len(version) > 200:
        return None
    match = _APK_VERSION_RE.fullmatch(version)
    if match is None:
        return None
    numbers = match["num"].split(".")
    if any(len(number) > 1 and number.startswith("0") for number in numbers):
        return None
    suffixes = [
        (_APK_SUFFIX_ORDER[name], index or "0")
        for name, index in _APK_SUFFIX_RE.findall(match["suffix"])
    ]
    revision = match["revision"] or "0"
    if len(revision) > 1 and revision.startswith("0"):
        return None
    return numbers, match["letter"], suffixes, revision


def _apk_compare(a: tuple[list[str], str, list[tuple[int, str]], str],
                 b: tuple[list[str], str, list[tuple[int, str]], str]) -> int:
    av, al, asuffix, arev = a
    bv, bl, bsuffix, brev = b
    for idx in range(min(len(av), len(bv))):
        result = _cmp_numbers(av[idx], bv[idx])
        if result:
            return result
    if len(av) != len(bv):
        return _cmp_values(len(av), len(bv))
    result = _cmp_values(al, bl)
    if result:
        return result
    for idx in range(max(len(asuffix), len(bsuffix))):
        arank, anum = asuffix[idx] if idx < len(asuffix) else (0, "0")
        brank, bnum = bsuffix[idx] if idx < len(bsuffix) else (0, "0")
        result = _cmp_values(arank, brank) or _cmp_numbers(anum, bnum)
        if result:
            return result
    return _cmp_numbers(arev, brev)


def compare_distribution_versions(ecosystem: str, installed: str,
                                  reference: str) -> int | None:
    """Distro-native *bounded* EVR ordering; unsupported syntax -> UNKNOWN.

    These are pure Python source interpretations of documented official
    algorithms, not an actual dpkg/rpm/apk runtime oracle. Exact matching
    alone never proves a CVE/OS version is really installed.
    """
    if ecosystem == "deb":
        left, right = _deb_parts(installed), _deb_parts(reference)
        if left is None or right is None:
            return None
        return (_cmp_numbers(left[0], right[0]) or
                _deb_segment_compare(left[1], right[1]) or
                _deb_segment_compare(left[2], right[2]))
    if ecosystem == "rpm":
        left, right = _rpm_parts(installed), _rpm_parts(reference)
        if left is None or right is None:
            return None
        if (left[2] is None) != (right[2] is None):
            return None  # Cannot safely assume omitted RELEASE equivalence.
        return (_cmp_numbers(left[0], right[0]) or
                _rpm_segment_compare(left[1], right[1]) or
                _rpm_segment_compare(left[2] or "", right[2] or ""))
    if ecosystem == "apk":
        left, right = _apk_parts(installed), _apk_parts(reference)
        return None if left is None or right is None else _apk_compare(left, right)
    return None


def _advisory_bytes(value: Any) -> bytes:
    try:
        result = json.dumps(value, sort_keys=True, separators=(",", ":"),
                            ensure_ascii=True, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, OverflowError, RecursionError):
        raise ValueError("Invalid offline advisory bundle") from None
    if len(result) > ADVISORY_MAX_BYTES:
        raise ValueError("Unbounded offline advisory bundle")
    return result


def _advisory_key(key: Any) -> bytes:
    if type(key) is not bytes or len(key) < 32:
        raise ValueError("No out-of-band advisory verification key")
    return key


def _advisory_mac(key: bytes, body: dict[str, Any]) -> str:
    return hmac.new(_advisory_key(key),
                    b"pve-deepaudit-p0-3-vendor-fixture-v1\\0" + _advisory_bytes(body),
                    hashlib.sha256).hexdigest()


def seal_distro_advisory(*, distro: dict[str, str], issuer: str,
                         as_of: str, records: list[dict[str, Any]],
                         key: bytes) -> bytes:
    """Offline data-only fixture builder, NOT vendor authenticity or guest proof.

    Real acceptance requires an independently pinned issuer key and separately
    verified OS identity. This source code does not provision that trust.
    """
    body = {"schema": ADVISORY_SCHEMA, "distro": distro, "issuer": issuer,
            "as_of": as_of, "records": records}
    return _advisory_bytes({**body, "mac": _advisory_mac(key, body)})


def _verified_distro_claims(
    bundle: bytes, key: bytes, expected_distro: dict[str, str],
    expected_issuer: str, now: date,
    pinned_advisory_sha256: str | None = None,
) -> list[dict[str, Any]]:
    """Authenticate only a bounded assertion and exact distribution scope.

    Even a valid MAC is not confirmation that the external supplier is an
    authoritative vendor, or that the actual guest runs the claimed release.
    Only documented, explicitly bounded distro-native version forms are
    compared. Source pinning is independent *input*, never self-provided
    vendor proof or evidence of an actual installed guest.
    """
    if type(bundle) is not bytes or len(bundle) > ADVISORY_MAX_BYTES:
        raise ValueError("Unbounded source advisory")
    if pinned_advisory_sha256 is not None:
        if (type(pinned_advisory_sha256) is not str or
                re.fullmatch(r"[0-9a-f]{64}", pinned_advisory_sha256) is None or
                not hmac.compare_digest(
                    hashlib.sha256(bundle).hexdigest(), pinned_advisory_sha256)):
            raise ValueError("Independently pinned advisory bundle mismatch")
    if type(expected_distro) is not dict or set(expected_distro) != {
            "id", "release", "arch"}:
        raise ValueError("Missing verified-by-operator OS scope")
    distro_id = expected_distro["id"]
    if (type(distro_id) is not str or distro_id not in DISTRO_ECOSYSTEMS or
            not _text(expected_distro["release"], IDENT) or
            not _text(expected_distro["arch"], IDENT) or
            not _text(expected_issuer, IDENT) or type(now) is not date):
        raise ValueError("Invalid advisory scope")
    try:
        def unique_pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for name, value in items:
                if name in result:
                    raise ValueError("Duplicate advisory JSON key")
                result[name] = value
            return result

        obj = json.loads(bundle.decode("utf-8"), object_pairs_hook=unique_pairs,
                         parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (UnicodeError, ValueError, RecursionError):
        raise ValueError("Invalid advisory JSON") from None
    if type(obj) is not dict or set(obj) != {
            "schema", "distro", "issuer", "as_of", "records", "mac"}:
        raise ValueError("Invalid advisory envelope")
    if (obj["schema"] != ADVISORY_SCHEMA or
            obj["distro"] != expected_distro or obj["issuer"] != expected_issuer or
            type(obj["mac"]) is not str or
            re.fullmatch(r"[a-f0-9]{64}", obj["mac"]) is None):
        raise ValueError("Cross-distribution advisory or missing trust")
    body = {k: v for k, v in obj.items() if k != "mac"}
    if not hmac.compare_digest(_advisory_mac(key, body), obj["mac"]):
        raise ValueError("Advisory fixture authenticity mismatch")
    try:
        timestamp = date.fromisoformat(obj["as_of"])
        age = (now - timestamp).days
        if not 0 <= age <= ADVISORY_MAX_AGE_DAYS:
            raise ValueError()
    except (TypeError, ValueError):
        raise ValueError("Future, stale, or invalid advisory date") from None
    rows = obj["records"]
    if type(rows) is not list or len(rows) > MAX_ADVISORIES:
        raise ValueError("Unbounded vendor assertions")
    seen: set[tuple[str, str, str]] = set()
    for record in rows:
        exact_keys = {"id", "ecosystem", "package", "version", "status", "basis"}
        range_keys = {"id", "ecosystem", "package", "fixed_version", "status", "basis"}
        if type(record) is not dict or set(record) not in (exact_keys, range_keys):
            raise ValueError("Malformed or ambiguous vendor assertion")
        is_range = "fixed_version" in record
        if (is_range and (pinned_advisory_sha256 is None or
                          type(record["status"]) is not str or
                          record["status"] != "fixed" or
                          type(record["basis"]) is not str or
                          record["basis"] not in {
                              "vendor-package-release", "vendor-backport"})):
            raise ValueError("Unpinned or ambiguous fixed-version assertion")
        if (not _text(record["id"], ADVISORY) or
                type(record["ecosystem"]) is not str or
                record["ecosystem"] != DISTRO_ECOSYSTEMS[distro_id] or
                not _text(record["package"], IDENT) or
                not _text(record["fixed_version" if is_range else "version"], IDENT) or
                type(record["status"]) is not str or
                record["status"] not in STATUS or
                type(record["basis"]) is not str or
                record["basis"] not in VENDOR_BASIS):
            raise ValueError("Out-of-scope vendor assertion")
        identity = (record["id"], record["ecosystem"], record["package"])
        if identity in seen:
            raise ValueError("Duplicate vendor assertion")
        seen.add(identity)
    return rows


def build_guest_package_input(guest_payload: dict[str, Any], *,
                              now: datetime) -> dict[str, Any]:
    """Private, data-only adapter from P0-2 verified structural guest payload.

    P0-1's strict guest envelope payload validator is used before reading
    fields. Even a validated envelope has unverified local completeness,
    package-manager direct-install reason and systemd package attribution.
    Do not infer those fields or persist the original payload.
    """
    from .guest_evidence_import import _summarize
    _summarize(guest_payload, now=now)

    source_rows = [guest_payload["os"]["packages"]]
    source_rows.extend(env["packages"]
                       for env in guest_payload["python"]["environments"])
    normalized: list[dict[str, Any]] = []
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    for rows in source_rows:
        for item in rows:
            grouped[(item["ecosystem"], item["environment"], item["name"])].append(item)
    variants: list[dict[str, Any]] = []
    for rows in source_rows:
        for item in rows:
            ecosystem = item["ecosystem"]
            environment = item["environment"]
            name, version = item["name"], item["version"]
            if (ecosystem not in ECOSYSTEMS or
                    not _text(environment, ENV) or not _text(name, IDENT) or
                    not _text(version, VERSION_IDENT)):
                raise ValueError("Unsupported guest package semantic identity")
            dependencies = item.get("dependencies", [])
            if (type(dependencies) is not list or
                    any(not _text(dep, IDENT) for dep in dependencies)):
                raise ValueError("Ambiguous package dependency is not a graph edge")
            identity = (ecosystem, environment, name)
            if len(grouped[identity]) > 1:
                variants.append({key: item[key] for key in
                                 ("ecosystem", "environment", "name", "version", "architecture")})
                continue
            if len(normalized) >= MAX_PACKAGES:
                raise ValueError("Cannot prove full bounded guest package conversion")
            normalized.append({
                "ecosystem": ecosystem, "environment": environment,
                "name": name, "version": version,
                "dependencies": dependencies,
                "direct": "unknown",  # direct_install from P0-2 is not attested
            })
    return {
        "schema": INPUT_SCHEMA,
        "inventory_complete": False,  # bounded venv search never proves totality
        "packages": normalized,
        **({"unresolved_variants": variants} if variants else {}),
        "services": [],  # unit name != independently proved package ownership
        "advisories": [],  # no official advisories fetched in guest collector
    }


def _validate(data: Any) -> dict[tuple[str, str, str], dict]:
    if (type(data) is not dict or
            set(data) not in (
                {"schema", "inventory_complete", "packages", "services", "advisories"},
                {"schema", "inventory_complete", "packages", "services", "advisories", "unresolved_variants"}) or
            data["schema"] != INPUT_SCHEMA or type(data["inventory_complete"]) is not bool):
        raise ValueError("Invalid guest inventory contract")
    for key, cap in (("packages", MAX_PACKAGES), ("services", MAX_SERVICES),
                     ("advisories", MAX_ADVISORIES)):
        if type(data[key]) is not list or len(data[key]) > cap:
            raise ValueError("Unbounded guest inventory")
    index: dict[tuple[str, str, str], dict] = {}
    edges = 0
    for row in data["packages"]:
        if (type(row) is not dict or
                not {"ecosystem", "environment", "name", "version",
                     "dependencies", "direct"}.issubset(row) or
                not set(row).issubset({"ecosystem", "environment", "name", "version",
                                      "dependencies", "direct", "dependency_groups"}) or
                type(row["ecosystem"]) is not str or row["ecosystem"] not in ECOSYSTEMS or
                not _text(row["environment"], ENV) or
                not _text(row["name"], IDENT) or not _text(row["version"], VERSION_IDENT) or
                not (type(row["direct"]) is bool or row["direct"] == "unknown") or
                type(row["dependencies"]) is not list or
                len(row["dependencies"]) > 250 or
                any(not _text(x, IDENT) for x in row["dependencies"])):
            raise ValueError("Invalid package record")
        groups = row.get("dependency_groups", [])
        if type(groups) is not list or len(groups) > 250:
            raise ValueError("Unbounded optional dependency groups")
        for group in groups:
            if (type(group) is not dict or set(group) != {
                    "alternatives", "condition"} or
                    type(group["condition"]) is not str or
                    group["condition"] not in DEPENDENCY_CONDITIONS or
                    type(group["alternatives"]) is not list or
                    not 1 <= len(group["alternatives"]) <= 250 or
                    any(not _text(choice, IDENT) for choice in group["alternatives"]) or
                    len(set(group["alternatives"])) != len(group["alternatives"])):
                raise ValueError("Invalid dependency ambiguity contract")
            edges += len(group["alternatives"])
        edges += len(row["dependencies"])
        if edges > MAX_EDGES:
            raise ValueError("Dependency edge limit exceeded")
        ident = _key(row)
        if ident in index:
            raise ValueError("Duplicate package identity")
        index[ident] = row
    variants = data.get("unresolved_variants", [])
    if (type(variants) is not list or len(index) + len(variants) > MAX_PACKAGES or
            (variants and data["inventory_complete"])):
        raise ValueError("Unbounded or falsely complete package variants")
    variant_groups = defaultdict(set)
    for row in variants:
        if (type(row) is not dict or set(row) != {"ecosystem", "environment", "name", "version", "architecture"} or
                row["ecosystem"] not in ("deb", "rpm", "apk") or row["environment"] != "os" or
                not _text(row["name"], IDENT) or not _text(row["version"], VERSION_IDENT) or
                not _text(row["architecture"], IDENT) or row["architecture"] == "unknown"):
            raise ValueError("Invalid unresolved package variant")
        ident = _key(row)
        variant = (row["architecture"], row["version"])
        if ident in index or variant in variant_groups[ident]:
            raise ValueError("Duplicate or overlapping package variant")
        variant_groups[ident].add(variant)
    if any(len(group) < 2 for group in variant_groups.values()):
        raise ValueError("Unresolved package variant requires multiple observations")
    for row in data["services"]:
        if (type(row) is not dict or
                not {"service", "ecosystem", "environment", "package",
                     "state", "basis"}.issubset(row) or
                not set(row).issubset({"service", "ecosystem", "environment",
                                      "package", "state", "basis", "listener"}) or
                not _text(row["service"], IDENT) or
                type(row["ecosystem"]) is not str or row["ecosystem"] not in ECOSYSTEMS or
                not _text(row["environment"], ENV) or not _text(row["package"], IDENT) or
                type(row["state"]) is not str or row["state"] not in STATES or
                type(row["basis"]) is not str or row["basis"] not in BASIS):
            raise ValueError("Invalid service observation")
        if "listener" in row:
            listener = row["listener"]
            if (type(listener) is not dict or
                    set(listener) != {"scope", "protocol", "port"} or
                    type(listener["scope"]) is not str or
                    listener["scope"] not in {
                        "loopback", "non-loopback", "unknown"} or
                    type(listener["protocol"]) is not str or
                    listener["protocol"] not in {"tcp", "udp"} or
                    type(listener["port"]) is not int or
                    not 1 <= listener["port"] <= 65535):
                raise ValueError("Invalid network listener assertion")
    for row in data["advisories"]:
        if (type(row) is not dict or
                set(row) != {"id", "ecosystem", "environment", "package", "version",
                             "status", "source", "database_as_of"} or
                not _text(row["id"], ADVISORY) or
                type(row["ecosystem"]) is not str or row["ecosystem"] not in ECOSYSTEMS or
                not _text(row["environment"], ENV) or
                not _text(row["package"], IDENT) or not _text(row["version"], IDENT) or
                type(row["status"]) is not str or row["status"] not in STATUS or
                not _text(row["source"], IDENT) or
                type(row["database_as_of"]) is not str or
                re.fullmatch(r"\d{4}-\d\d-\d\d", row["database_as_of"]) is None):
            raise ValueError("Invalid external advisory result")
        try:
            date.fromisoformat(row["database_as_of"])
        except ValueError:
            raise ValueError("Impossible advisory database date") from None
    return index


def assess_guest_packages(
    data: dict[str, Any], *,
    advisory_bundle: bytes | None = None,
    trusted_advisory_key: bytes | None = None,
    expected_distro: dict[str, str] | None = None,
    expected_issuer: str | None = None,
    now: date | None = None,
    pinned_advisory_sha256: str | None = None,
) -> dict[str, Any]:
    """Analyze private, externally supplied guest evidence without execution.

    Optional authenticated vendor assertions are scope- and exact-version-bound.
    Authentication does not independently establish vendor authority, the
    guest OS identity, live package state, or vulnerability exploitability.
    """
    index = _validate(data)
    vendor_rows: list[dict[str, Any]] = []
    if advisory_bundle is not None or any(x is not None for x in (
            trusted_advisory_key, expected_distro, expected_issuer,
            pinned_advisory_sha256)):
        if (advisory_bundle is None or trusted_advisory_key is None or
                expected_distro is None or expected_issuer is None):
            raise ValueError("Incomplete out-of-band advisory trust context")
        vendor_rows = _verified_distro_claims(
            advisory_bundle, trusted_advisory_key, expected_distro,
            expected_issuer, now if now is not None else date.today(),
            pinned_advisory_sha256=pinned_advisory_sha256)
    graph = defaultdict(set)
    reverse = defaultdict(set)
    missing = []
    uncertainties: list[dict[str, Any]] = []
    for identity, item in index.items():
        for dep in item["dependencies"]:
            target = (identity[0], identity[1], dep)
            if target in index:
                graph[identity].add(target)
                reverse[target].add(identity)
            else:
                missing.append({"package": identity[2], "dependency": dep,
                                "state": "missing-in-observed-inventory" if
                                data["inventory_complete"] else "unknown-partial-inventory"})
        for group in item.get("dependency_groups", []):
            alternatives = group["alternatives"]
            condition = group["condition"]
            if condition == "extra-unselected":
                state = "extra-not-observed"
            elif condition == "platform-unknown":
                state = "platform-marker-unknown"
            elif len(alternatives) > 1:
                # Exactly one installed alternative still does not prove the
                # package manager's chosen provider or feature-marker result.
                state = "alternative-unresolved"
            else:
                target = (identity[0], identity[1], alternatives[0])
                if target in index:
                    graph[identity].add(target)
                    reverse[target].add(identity)
                    continue
                state = ("unknown-partial-inventory" if not data["inventory_complete"]
                         else "missing-in-observed-inventory")
            uncertainties.append({
                "package": identity[2], "condition": condition,
                "alternatives": alternatives, "state": state})
    service_map = defaultdict(list)
    unmatched_services = 0
    for record in data["services"]:
        key = (record["ecosystem"], record["environment"], record["package"])
        if key not in index:
            unmatched_services += 1
        else:
            listener = record.get("listener")
            exposure = ("reported-non-loopback-listener" if
                        listener is not None and listener["scope"] == "non-loopback"
                        else "reported-loopback-listener" if listener is not None and
                        listener["scope"] == "loopback" else "unknown")
            service_map[key].append({"name": record["service"], "state": record["state"],
                                     "basis": record["basis"], "exposure": exposure,
                                     "trust": "external-unverified"})
    advisories = defaultdict(list)
    unmatched_advisories = 0
    for record in data["advisories"]:
        key = (record["ecosystem"], record["environment"], record["package"])
        if key not in index or record["version"] != index[key]["version"]:
            unmatched_advisories += 1
        else:
            advisories[key].append({"id": record["id"],
                                    "state": "reported-" + record["status"] + "-unverified",
                                    "source": record["source"],
                                    "database_as_of": record["database_as_of"]})
    distro_advisories: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
    unmatched_distro = 0
    for record in vendor_rows:
        identity = (record["ecosystem"], "os", record["package"])
        if identity not in index:
            unmatched_distro += 1
            continue
        if "fixed_version" in record:
            relation = compare_distribution_versions(
                record["ecosystem"], index[identity]["version"],
                record["fixed_version"])
            if relation is None:
                state, scope = ("authenticated-vendor-claim-unknown-version-order",
                                "unknown")
            elif relation < 0:
                state, scope = ("authenticated-vendor-claim-below-fixed-threshold",
                                "lt-fixed-version")
            else:
                state, scope = ("authenticated-vendor-claim-at-or-above-fixed-threshold",
                                "gte-fixed-version")
            trust = "pinned-source-claim-not-live-verified"
        else:
            if index[identity]["version"] != record["version"]:
                unmatched_distro += 1
                continue
            state = "authenticated-vendor-claim-" + record["status"]
            scope = "exact-installed-version"
            trust = ("pinned-source-claim-not-live-verified" if
                     pinned_advisory_sha256 is not None else
                     "authenticated-source-not-live-verified")
        distro_advisories[identity].append({
            "id": record["id"],
            "state": state,
            "basis": record["basis"],
            "version_relation": scope,
            "trust": trust})
    roots = {key for key, value in index.items() if value["direct"] is True}
    reachable = set(roots)
    queue = deque(roots)
    while queue:
        for target in graph[queue.popleft()]:
            if target not in reachable:
                reachable.add(target)
                queue.append(target)
    records = []
    for key in sorted(index):
        row = index[key]
        attached = service_map[key]
        running = any(s["state"] == "running" and
                      s["basis"] in {"verified-file-owner", "verified-runtime-import"}
                      for s in attached)
        records.append({
            "ecosystem": key[0], "environment": key[1], "name": key[2],
            "installed_version": row["version"], "direct_declared": row["direct"],
            "transitively_reachable": key in reachable,
            "dependencies_in_inventory": sorted(x[2] for x in graph[key]),
            "reverse_dependency_count": len(reverse[key]),
            "usage": "reported-runtime-use" if running else
                     "service-linked-unverified" if attached else "unknown",
            "services": attached, "advisories": advisories[key],
            "distro_advisories": distro_advisories[key],
        })
    return {
        "schema": OUTPUT_SCHEMA, "scope": "single externally supplied guest",
        "input_trust": "external-unverified",
        "inventory_status": ("claimed-complete-not-verified" if data["inventory_complete"]
                             else "partial"),
        "packages_count": len(records),
        **({"unresolved_variants": data["unresolved_variants"]}
           if data.get("unresolved_variants") else {}),
        "dependency_edges_observed": sum(len(v) for v in graph.values()),
        "missing_dependencies": missing,
        "unmatched_service_records": unmatched_services,
        "unmatched_advisory_records": unmatched_advisories,
        "unmatched_distro_advisory_records": unmatched_distro,
        "dependency_uncertainties": uncertainties,
        "advisory_trust": (
            "pinned-source-claim-not-live-verified" if
            pinned_advisory_sha256 is not None else
            "authenticated-source-not-live-verified" if
            advisory_bundle is not None else "external-unverified"),
        "vulnerability_status": "unknown-not-live-verified",
        "packages": records,  # PRIVATE; MUST NOT go directly to AI/export.
        "limitations": [
            "No live guest collection or authenticity attestation",
            "No distro-aware version comparison or backport verification",
            "No service absence interpreted as package unused",
            "Advisory source claims externally supplied and unverified",
            "Unknown package environments and incomplete inventory cannot be ruled out",
            "Alternative/optional/conditional dependency groups remain unresolved without observed selection",
            "An authenticated offline advisory is a source claim, not proof of vendor authority, guest release, or live CVE applicability",
            "A non-loopback listener claim is not proof of Internet reachability",
        ],
    }


def safe_guest_package_summary(result: dict[str, Any]) -> dict[str, Any]:
    """Return only bounded aggregate counts, excluding all package identities."""
    if type(result) is not dict or result.get("schema") != OUTPUT_SCHEMA:
        raise ValueError("Unexpected guest assessment")
    rows = result["packages"]
    return {
        "schema": "pve-deepaudit-guest-package-safe-summary-v1",
        "packages_observed": result["packages_count"] + len(result.get("unresolved_variants", [])),
        "dependency_edges_observed": result["dependency_edges_observed"],
        "missing_or_unknown_dependencies": len(result["missing_dependencies"]),
        "reported_runtime_use": sum(x["usage"] == "reported-runtime-use" for x in rows),
        "external_affected_claims": sum(a["state"] == "reported-affected-unverified"
                                        for x in rows for a in x["advisories"]),
        "inventory_coverage": result["inventory_status"],
        "vulnerability_verification": result.get(
            "advisory_trust", "external-unverified"),
        "authenticated_distro_claims": sum(
            len(x.get("distro_advisories", [])) for x in rows),
        "ambiguous_dependency_groups": len(result.get("dependency_uncertainties", [])),
        "reported_nonloopback_listeners": sum(
            s.get("exposure") == "reported-non-loopback-listener"
            for x in rows for s in x["services"]),
        "guest_internal_coverage_complete": False,
    }
