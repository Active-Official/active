#!/usr/bin/env python3
"""The MC expectation in the reference differential is configured, not
self-derived (SOLID-050).

A check that reads its expectation from the artefact it checks cannot
fail: an empty or short Monte Carlo dump would define its own pass. The
workflow must configure one count, generate that many documents, and
assert the dump against it.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI = ROOT / ".github" / "workflows" / "ci.yml"

CONFIGURED = '"300"'


def main() -> int:
    text = CI.read_text(encoding="utf-8")
    failures: list[str] = []
    if re.search(r"^\s*MC=\$\(wc -l", text, re.MULTILINE):
        failures.append("the MC expectation is derived from the dump (tautology)")
    if f"MC_CASES: {CONFIGURED}" not in text:
        failures.append(f"the configured MC count `MC_CASES: {CONFIGURED}` is missing")
    if text.count('ACTIVE_MC_CASES="$MC_CASES"') < 2:
        failures.append("the two MC generator runs do not read the configured count")
    if 'MC="$MC_CASES"' not in text:
        failures.append("the differential step does not use the configured count")
    if '--expect-mc "$MC"' not in text:
        failures.append("the differential is not given the configured expectation")
    if "ACTIVE_MC_CASES=300" in text:
        failures.append("a generator run hardcodes 300 instead of the configured count")
    if failures:
        for failure in failures:
            print(f"FAIL: {failure}", file=sys.stderr)
        return 1
    print("CI-MC-EXPECTATION-OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
