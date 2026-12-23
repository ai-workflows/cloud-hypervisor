#!/usr/bin/env python3
"""Fail when a workflow job runs on a GitHub-hosted runner label (lanes-tracker#3314).

Reads every .github/workflows/*.y*ml with a YAML parser and inspects jobs.<id>.runs-on
(plain string, list, or an expression: every quoted label inside it counts, so
`${{ vars.X || 'ubuntu-24.04' }}` is caught). When runs-on reads a matrix value, the
strategy.matrix values are inspected too. Jobs listed in
.github/hosted-runs-on-allowlist.txt ("<workflow file>::<job id>" per line, '#' comments)
are the remaining exceptions; the list may only shrink. Use gcp-ubuntu-24-04 instead.

  check-hosted-runs-on.py            check; exit 1 on a non-allowlisted hosted job
  check-hosted-runs-on.py --print    print the current hosted jobs as allowlist lines
"""
import glob
import os
import re
import sys

import yaml

HOSTED = re.compile(r"(?<![\w.-])((?:ubuntu|windows|macos)-[\w.]+)(?![\w.-])")
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
ALLOW = os.path.join(ROOT, ".github", "hosted-runs-on-allowlist.txt")


def labels(value):
    if isinstance(value, str):
        return [m.group(1) for m in HOSTED.finditer(value)]
    if isinstance(value, list):
        return [x for item in value for x in labels(item)]
    if isinstance(value, dict):
        return [x for item in value.values() for x in labels(item)]
    return []


def hosted_jobs():
    found = {}
    for path in sorted(glob.glob(os.path.join(ROOT, ".github", "workflows", "*.y*ml"))):
        name = os.path.basename(path)
        with open(path, encoding="utf-8") as handle:
            doc = yaml.safe_load(handle) or {}
        for job_id, job in (doc.get("jobs") or {}).items():
            if not isinstance(job, dict) or "runs-on" not in job:
                continue
            runs_on = job["runs-on"]
            hits = labels(runs_on)
            if "matrix." in str(runs_on):
                hits += labels(job.get("strategy"))
            if hits:
                found[f"{name}::{job_id}"] = sorted(set(hits))
    return found


def main():
    found = hosted_jobs()
    if "--print" in sys.argv:
        for key in sorted(found):
            print(key)
        return 0
    allowed = set()
    if os.path.exists(ALLOW):
        with open(ALLOW, encoding="utf-8") as handle:
            for line in handle:
                line = line.split("#", 1)[0].strip()
                if line:
                    allowed.add(line)
    bad = {k: v for k, v in found.items() if k not in allowed}
    for key, hits in sorted(bad.items()):
        print(f"::error::{key} runs on GitHub-hosted {hits}; use gcp-ubuntu-24-04 (lanes-tracker#3314)")
    for key in sorted(allowed - set(found)):
        print(f"note: allowlist entry no longer needed, remove it: {key}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
