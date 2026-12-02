#!/usr/bin/env python3
"""External, unauthenticated, read-only public GitHub REST review adapter.

Run on an external Linux workstation, never on PVE or as root. This review
tool is not part of the signed Native runtime package. It has no write,
token, deployment, command execution or model-call capability.
"""
from __future__ import annotations
import argparse
import http.client
import json
import os
from pathlib import Path
import re
import ssl
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from pve_deepaudit.native_protocol import verify_github_candidate
from pve_deepaudit.direct_evidence import _no_duplicate_keys

PREFIX = "/repos/mozzibara/PVE-DeepAudit"
MAX_RESPONSE = 4_000_000
PATH = re.compile(r"(?:/pulls/[1-9][0-9]{0,9}|/branches/main|"
                  r"/git/commits/[0-9a-f]{40}|"
                  r"/actions/runs\?head_sha=[0-9a-f]{40}&per_page=100)\Z")


def external_only():
    if (getattr(os, "geteuid", lambda: 1)() == 0 or Path("/etc/pve").exists()):
        raise ValueError("External nonroot workstation only")


def public_get(path: str) -> dict:
    external_only()
    if type(path) is not str or not PATH.fullmatch(path):
        raise ValueError("REST path denied")
    # Fixed origin, platform CA validation, no proxy, redirect or auth token.
    conn = http.client.HTTPSConnection("api.github.com", timeout=10,
                                       context=ssl.create_default_context())
    try:
        conn.request("GET", PREFIX + path, headers={
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "PVE-DeepAudit-external-review",
        })
        response = conn.getresponse()
        if response.status != 200:
            raise ValueError("GitHub public GET not successful")
        data = response.read(MAX_RESPONSE + 1)
        if not 0 < len(data) <= MAX_RESPONSE:
            raise ValueError("GitHub response outside permitted size")
        parsed = json.loads(data.decode("utf-8"),
                            object_pairs_hook=_no_duplicate_keys,
                            parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if type(parsed) is not dict:
            raise ValueError("Expected GitHub object")
        return parsed
    except (http.client.HTTPException, OSError, UnicodeError, RecursionError):
        raise ValueError("GitHub observation unavailable") from None
    finally:
        conn.close()


def review_candidate(commit, pr_number):
    verified = verify_github_candidate(public_get, commit, pr_number)
    return {"status": "MERGED_CI_VERIFIED" if verified else "NOT_VERIFIED",
            "installation_authorized": False,
            "automatic_deployment_enabled": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--commit", required=True)
    parser.add_argument("--pr", required=True, type=int)
    args = parser.parse_args(argv)
    result = review_candidate(args.commit, args.pr)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "MERGED_CI_VERIFIED" else 2


if __name__ == "__main__":
    raise SystemExit(main())
