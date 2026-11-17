#!/usr/bin/env bash
# Quota-free developer source test matrix. Do NOT run on the PVE miniPC.
set -Eeuo pipefail
umask 077
[[ $(id -u) != 0 ]] || { echo 'BLOCKED: root execution' >&2; exit 2; }
[[ ! -e /etc/pve/version ]] && ! command -v pveversion >/dev/null 2>&1 || { echo 'BLOCKED: PVE host' >&2; exit 2; }
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
[[ -f "$ROOT/AGENTS.md" && -f "$ROOT/pyproject.toml" && -d "$ROOT/tests" ]] || { echo 'BLOCKED: expected repository root' >&2; exit 2; }
[[ -z $(git -C "$ROOT" status --porcelain) ]] || { echo 'BLOCKED: dirty checkout' >&2; exit 2; }
BRANCH="$(git -C "$ROOT" branch --show-current)"
[[ "$BRANCH" != main && -n "$BRANCH" ]] || { echo 'BLOCKED: test a PR branch only' >&2; exit 2; }
SHA="$(git -C "$ROOT" rev-parse HEAD)"
BASE="$HOME"
if [[ -v PVE_LOCAL_CHECK_DIR ]]; then BASE="$PVE_LOCAL_CHECK_DIR"; fi
mkdir -p "$BASE"
RUN="$(mktemp -d "$BASE/pve-p0-check.XXXXXXXX")"
chmod 700 "$RUN"
RESULTS="$RUN/checks.tsv"
: > "$RESULTS"
FAILED=0
run_check() {
  local version="$1" label="$2" code=0 logfile
  shift 2
  logfile="$RUN/$version-$label.log"
  (cd "$ROOT" && "$@") > "$logfile" 2>&1 || code=$?
  printf '%s\t%s\t%s\t%s\n' "$version" "$label" "$code" "$(sha256sum "$logfile" | cut -d' ' -f1)" >> "$RESULTS"
  if [[ $code == 0 ]]; then
    printf 'PASS %s %s\n' "$version" "$label"
    if [[ "$label" == unittest ]]; then grep -E '^Ran [0-9]+ tests ' "$logfile" | tail -1 || true; fi
  else
    printf 'FAIL %s %s (private log: %s)\n' "$version" "$label" "$logfile" >&2
    FAILED=1
  fi
}
for version in 3.11 3.13; do
  if ! command -v "python$version" >/dev/null 2>&1; then
    printf '%s\t%s\t127\t%s\n' "$version" interpreter missing >> "$RESULTS"
    echo "BLOCKED missing python$version" >&2
    FAILED=1
    continue
  fi
  VENV="$RUN/venv-$version"
  run_check "$version" venv "python$version" -m venv "$VENV"
  [[ -x "$VENV/bin/python" ]] || { FAILED=1; continue; }
  PY="$VENV/bin/python"
  run_check "$version" install "$PY" -m pip install --disable-pip-version-check --no-input -e "$ROOT"
  run_check "$version" compile "$PY" -m compileall -q "$ROOT/src" "$ROOT/tests" "$ROOT/ops/worker"
  run_check "$version" pip-check "$PY" -m pip check
  for check in audit_source_inventory audit_command_evidence_routes audit_direct_evidence audit_persistence_sinks audit_report_semantics audit_report_contract_v0534; do
    run_check "$version" "$check" "$PY" "$ROOT/tools/$check.py" --format summary
  done
  run_check "$version" unittest "$PY" -m unittest discover -s "$ROOT/tests" -v
done
python3 - "$SHA" "$BRANCH" "$RESULTS" "$RUN/receipt.json" "$FAILED" <<'PY'
import json,sys
from pathlib import Path
sha,branch,result_file,out,failed=sys.argv[1:]
checks=[]
for line in Path(result_file).read_text().splitlines():
    version,label,code,digest=line.split('\t')
    checks.append({'python':version,'check':label,'exit_code':int(code),'log_sha256':digest})
Path(out).write_text(json.dumps({
  'schema':'pve-deepaudit-offline-source-check-v1',
  'commit_sha':sha,'branch':branch,
  'status':'PASS_LOCAL_UNTRUSTED' if failed=='0' else 'BLOCKED',
  'github_ci_verified':False,'trusted_attestation':False,'host_verified':False,
  'checks':checks},indent=2)+'\n')
PY
printf 'Local-only receipt: %s\n' "$RUN/receipt.json"
[[ "$FAILED" == 0 ]] || { echo 'BLOCKED: not a verified GREEN' >&2; exit 1; }
echo 'PASS_LOCAL_UNTRUSTED: source tests only; not GitHub CI or install approval'
