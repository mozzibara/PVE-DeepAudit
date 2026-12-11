#!/usr/bin/env python3
"""Verify a Universal Local source artifact without extracting or executing it.

Expected commit, tree and outer SHA256 must come from the independent exact
GitHub run/repository review, not from the artifact. This is G10-10 source
identity evidence only, not CI success, semantic coverage or STEP10 acceptance.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
from pathlib import Path
import re
import zipfile

BASE_COMMIT = "9124549934fcf6d002d6eba017b63d2fd8e71f8b"
BASE_TREE = "93f28cd1f6b704ffd2fd7690c518838f4a1b7570"
SOURCE_NAMES = ("baseline-source-REVIEW-ONLY.zip", "candidate-source-REVIEW-ONLY.zip")
INDEX_NAME = "transition-ast.json"
SUMMARY_NAME = "transition-summary.json"
CHECKSUM_NAME = "source-archives.SHA256SUMS"
MAX_ZIP = 64 * 1024 * 1024
MAX_EXPANDED = 128 * 1024 * 1024
MAX_MEMBER = 32 * 1024 * 1024
MAX_ENTRIES = 10000


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _git_hash(kind, data):
    return hashlib.sha1(kind + b" " + str(len(data)).encode("ascii") + b"\0" + data).digest()


def _members(archive):
    infos = archive.infolist()
    if len(infos) > MAX_ENTRIES or sum(i.file_size for i in infos) > MAX_EXPANDED:
        raise ValueError("Archive exceeds evidence bounds")
    result = {}
    for info in infos:
        name = info.filename
        parts = name.removesuffix("/").split("/")
        if (info.orig_filename != name or not name or len(name) > 1024 or len(parts) > 64 or
                any(p in ("", ".", "..") for p in parts) or "\\" in name or
                any(ord(ch) < 32 for ch in name) or info.flag_bits & 1 or
                name in result or info.file_size > MAX_MEMBER):
            raise ValueError("Unsafe, duplicate or oversized archive member")
        result[name] = info
    return result


def _tree(archive, expected_commit):
    if archive.comment != expected_commit.encode("ascii"):
        raise ValueError("Source archive commit comment mismatch")
    entries = _members(archive)
    root, directories, blobs = {}, set(), {}
    for name, info in entries.items():
        mode = info.external_attr >> 16
        path = name.removesuffix("/")
        if info.is_dir():
            if info.file_size or mode not in (0, 0o40755, 0o40770, 0o40775):
                raise ValueError("Unexpected directory entry")
            directories.add(path)
            continue
        if mode not in (0, 0o100644, 0o100755):
            raise ValueError("Unsupported source archive object mode")
        data = archive.read(info)  # CRC checked by zipfile
        digest = _git_hash(b"blob", data)
        blobs[path] = digest.hex()
        node = root
        parts = path.split("/")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
            if type(node) is not dict:
                raise ValueError("Conflicting archive path")
        if parts[-1] in node:
            raise ValueError("Conflicting archive path")
        node[parts[-1]] = (b"100755" if mode == 0o100755 else b"100644", digest)
    if any(d in blobs or not any(p.startswith(d + "/") for p in blobs) for d in directories):
        raise ValueError("Conflicting or empty source directory")

    def digest_tree(node):
        entries = []
        for name, value in node.items():
            encoded = name.encode("utf-8")
            is_dir = type(value) is dict
            mode, digest = (b"40000", digest_tree(value)) if is_dir else value
            entries.append((encoded + (b"/" if is_dir else b""), mode + b" " + encoded + b"\0" + digest))
        return _git_hash(b"tree", b"".join(value for _, value in sorted(entries)))

    return digest_tree(root).hex(), blobs


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate evidence JSON key")
        result[key] = value
    return result


def _json(data):
    def invalid(_):
        raise ValueError("Non-finite evidence JSON constant")
    return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=invalid)


def verify_source_artifact(data, *, expected_sha256, expected_commit, expected_tree):
    if (type(data) is not bytes or len(data) > MAX_ZIP or
            not re.fullmatch(r"[0-9a-f]{64}", expected_sha256) or
            not re.fullmatch(r"[0-9a-f]{40}", expected_commit) or
            not re.fullmatch(r"[0-9a-f]{40}", expected_tree) or _sha256(data) != expected_sha256):
        raise ValueError("Outer artifact digest or expected identity invalid")
    with zipfile.ZipFile(io.BytesIO(data)) as outer:
        entries = _members(outer)
        if set(entries) != {*SOURCE_NAMES, INDEX_NAME, SUMMARY_NAME, CHECKSUM_NAME} or any(i.is_dir() for i in entries.values()):
            raise ValueError("Unexpected source artifact membership")
        checksums = outer.read(CHECKSUM_NAME).decode("ascii").splitlines()
        if len(checksums) != 2:
            raise ValueError("Invalid source archive checksum manifest")
        expected = {}
        for line in checksums:
            match = re.fullmatch(r"([0-9a-f]{64})  ([-A-Za-z]+\.zip)", line)
            if not match or match[2] not in SOURCE_NAMES or match[2] in expected:
                raise ValueError("Invalid source archive checksum entry")
            expected[match[2]] = match[1]
        identities, baseline_blobs = {}, None
        for name, commit, tree in zip(SOURCE_NAMES, (BASE_COMMIT, expected_commit), (BASE_TREE, expected_tree)):
            content = outer.read(name)
            if _sha256(content) != expected[name]:
                raise ValueError("Inner source archive digest mismatch")
            with zipfile.ZipFile(io.BytesIO(content)) as inner:
                observed, blobs = _tree(inner, commit)
            if observed != tree:
                raise ValueError("Independent Git tree mismatch")
            if name == SOURCE_NAMES[0]:
                baseline_blobs = blobs
            identities[name] = {"sha256": expected[name], "commit": commit, "tree": observed, "files": len(blobs)}
        index_raw, summary_raw = outer.read(INDEX_NAME), outer.read(SUMMARY_NAME)
        index, summary = _json(index_raw), _json(summary_raw)
        if (type(index) is not dict or type(summary) is not dict or summary.get("index_sha256") != _sha256(index_raw) or
                any(index.get(key) != summary.get(key) for key in ("schema", "baseline", "tree", "scope", "totals")) or
                index.get("schema") != "pve-deepaudit-universal-transition-ast-v1" or index.get("baseline") != BASE_COMMIT or index.get("tree") != BASE_TREE or
                type(index.get("files")) is not list or type(summary.get("files")) is not list):
            raise ValueError("Transition index/summary mismatch")
        paths, rows = set(), []
        for row in index["files"]:
            if (type(row) is not dict or type(row.get("path")) is not str or row["path"] in paths or
                    row.get("git_blob_sha") != baseline_blobs.get(row["path"]) or row["path"] not in baseline_blobs):
                raise ValueError("Transition index source identity mismatch")
            paths.add(row["path"])
            rows.append({"path": row["path"], "disposition": row["primary_disposition"], "lines": row["lines"],
                         **{key: len(row.get(key, [])) for key in ("functions", "calls", "assertions", "separate_dependency_leads")}})
        required = {path for path in baseline_blobs if path.startswith(("src/pve_deepaudit/", "tests/"))}
        if paths != required or summary["files"] != rows:
            raise ValueError("Transition index coverage or summary rows mismatch")
    return {"scope": "G10-10-source-archive-identity-only", "outer_sha256": expected_sha256,
            "source_archives": identities, "transition_index_sha256": _sha256(index_raw),
            "indexed_baseline_files": len(paths), "source_identity_verified": True,
            "ci_success_verified": False, "semantic_acceptance_verified": False, "step10_complete": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--tree", required=True)
    args = parser.parse_args()
    with args.archive.open("rb") as stream:
        data = stream.read(MAX_ZIP + 1)
    result = verify_source_artifact(data, expected_sha256=args.sha256, expected_commit=args.commit, expected_tree=args.tree)
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
