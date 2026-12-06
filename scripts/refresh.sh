#!/usr/bin/env bash
# Refresh the CA analysis: inventory curl's bundle, measure what is due, refresh the
# surface measurements, summarise, commit.
#
# Used by the scheduled run. Safe to run by hand at any time; the CA pass is
# incremental, so a repeat run with nothing due just exits after the inventory step.
set -euo pipefail
cd "$(dirname "$0")/.."

PY="${PYTHON:-python3}"
LIMIT="${CA_LIMIT:-8}"

(cd ca-analysis && "$PY" ca_inventory.py --source curl)
(cd ca-analysis && "$PY" ct_volume.py --limit "$LIMIT" --max-children 40 --budget-minutes "${CA_BUDGET:-240}")
(cd ca-analysis && "$PY" summarize.py)

# Surface measurements are fast but network-dependent; never let them kill the run.
if [ "${SURFACE:-1}" = "1" ]; then
  (cd surface && "$PY" audit_dnssec.py) || echo "surface: dnssec failed"
  (cd surface && "$PY" audit_dkim.py) || echo "surface: dkim failed"
  (cd surface && "$PY" audit_oidc.py) || echo "surface: oidc failed"
  (cd surface && "$PY" audit_fleet.py --top "${FLEET_TOP:-300}") || echo "surface: fleet failed"
  (cd surface && "$PY" summarize.py) || echo "surface: report failed"
fi

git add ca-analysis/data ca-analysis/reports surface/data reports 2>/dev/null || true
if git diff --cached --quiet; then
  echo "refresh: no data changes"
else
  git commit -q -m "data: RSA-2048 surface snapshot $(date -u +%Y-%m-%dT%H:%MZ)"
  git push -q
  echo "refresh: committed and pushed"
fi
