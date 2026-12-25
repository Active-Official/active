#!/usr/bin/env python3
"""Unit tests for the harness enforcement rules (CHECKLIST 3.001).

These tests pin the cross-implementation parity gate INSIDE
conformance/harness/run.py: identical codes, spans, and redacted JSON
across embeddings, with a failing overall run whenever the gate is
missing, red, or leaking. Weakening classify() or verify_parity() must
turn these tests red — that is the point: the gate cannot be quietly
relaxed.

Run from the repo root: ``python conformance/harness/test_run.py``.
CI runs this file before the shared harness (see conformance.yml).
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from run import PATHS, TIER1, classify, finalize_ok, parse_tally, verify_parity


def passing_report() -> dict:
    # Built from the live PATHS table so the fixture cannot drift from
    # the harness it tests: Tier-1 paths pass, everything else skips
    # openly. (The differential entry below stands in for a real
    # DIFFERENTIAL-OK run; diff_vectors.py proves the real thing.)
    paths = {}
    for name, _, _, _ in PATHS:
        if name in TIER1:
            paths[name] = {"status": "pass", "secret_clean": True}
        else:
            paths[name] = {"status": "skipped", "secret_clean": True}
    return {"paths": paths, "secret_leak": False, "ok": True}


class ClassifyTest(unittest.TestCase):
    def test_tally_match_is_pass(self) -> None:
        status, tally, clean = classify(0, "js-ok\n", r"^js-ok$")
        self.assertEqual((status, tally, clean), ("pass", "js-ok", True))

    def test_missing_tally_is_fail(self) -> None:
        status, _, _ = classify(0, "something else\n", r"^js-ok$")
        self.assertEqual(status, "fail")

    def test_skip_clean_exit_skips(self) -> None:
        status, _, clean = classify(0, "SKIP: zig not installed\n", r"^SMOKE-OK$")
        self.assertEqual(status, "skipped")
        self.assertTrue(clean)

    def test_skip_nonzero_exit_fails(self) -> None:
        # A runner that prints SKIP then fails must fail the run, never
        # pass silently. This is the P3-2 hardening; deleting the
        # code==0 requirement turns this test red.
        status, _, _ = classify(1, "SKIP: ext-ffi not available\n", r"^SMOKE-OK$")
        self.assertEqual(status, "fail")

    def test_missing_binary_skips(self) -> None:
        status, _, _ = classify(127, "MISSING BINARY: cargo\n", r"^test result: ok\.")
        self.assertEqual(status, "skipped")

    def test_raw_secret_never_counts_clean(self) -> None:
        # The leak gate reads RAW output: checking after scrub() would
        # pass every run by construction (old P3-1 dead code).
        status, _, clean = classify(0, "token hunter2 ok\n", r"^token .* ok$")
        self.assertFalse(clean)
        self.assertEqual(status, "fail")

    def test_zero_passed_cargo_tally_is_not_a_pass(self) -> None:
        # A filtered cargo run that matches no test exits 0 with
        # "0 passed"; the lineage paths require the exact 1-passed tally.
        self.assertIsNone(
            parse_tally(
                "test result: ok. 0 passed; 0 failed; finished in 0.01s",
                r"^test result: ok\. 1 passed",
            )
        )


class ParityTest(unittest.TestCase):
    def test_all_passing_report_holds(self) -> None:
        self.assertEqual(verify_parity(passing_report()), [])

    def test_missing_differential_gate_fails(self) -> None:
        # Deleting the differential path from PATHS must fail the run,
        # not silently drop the parity proof.
        report = passing_report()
        del report["paths"]["differential"]
        violations = verify_parity(report)
        self.assertTrue(
            any("differential" in v for v in violations),
            f"expected differential violation, got {violations}",
        )

    def test_red_differential_gate_fails(self) -> None:
        report = passing_report()
        report["paths"]["differential"] = {
            "status": "fail",
            "secret_clean": True,
        }
        violations = verify_parity(report)
        self.assertTrue(
            any("differential" in v for v in violations),
            f"expected differential violation, got {violations}",
        )

    def test_leaking_differential_gate_fails(self) -> None:
        report = passing_report()
        report["paths"]["differential"] = {
            "status": "pass",
            "secret_clean": False,
        }
        self.assertTrue(verify_parity(report))

    def test_failing_path_fails_parity(self) -> None:
        report = passing_report()
        report["paths"]["wasm"] = {"status": "fail", "secret_clean": True}
        violations = verify_parity(report)
        self.assertTrue(any("wasm" in v for v in violations), violations)

    def test_secret_leak_fails_parity(self) -> None:
        report = passing_report()
        report["secret_leak"] = True
        violations = verify_parity(report)
        self.assertTrue(any("leak" in v for v in violations), violations)

    def test_tier1_set_matches_wired_paths(self) -> None:
        # Every TIER1 name must exist in PATHS: renaming or deleting a
        # Tier-1 entry must turn this red, never silently shrink the gate.
        wired = {name for name, _, _, _ in PATHS}
        self.assertTrue(
            TIER1 <= wired, f"Tier-1 paths missing from PATHS: {TIER1 - wired}"
        )

    def test_skipped_tier1_path_fails_parity(self) -> None:
        # Tier-2 paths may skip openly, but a Tier-1 embedding that
        # skips (missing toolchain, unbuilt lib) is a failed run: there
        # is no parity proof without it.
        report = passing_report()
        report["paths"]["python"] = {"status": "skipped", "secret_clean": True}
        violations = verify_parity(report)
        self.assertTrue(any("python" in v for v in violations), violations)

    def test_missing_tier1_path_fails_parity(self) -> None:
        report = passing_report()
        del report["paths"]["c_abi"]
        violations = verify_parity(report)
        self.assertTrue(any("c_abi" in v for v in violations), violations)

    def test_timeout_always_fails(self) -> None:
        # A timeout fails even when the partial output happens to carry
        # a SKIP line or a matching tally.
        for out in ("SKIP: zig not installed\n", "SMOKE-OK\n"):
            status, _, _ = classify(0, out, r"^SMOKE-OK$", timed_out=True)
            self.assertEqual(status, "fail")

    def test_placeholders_never_count(self) -> None:
        import run as harness

        report = passing_report()
        old, harness.PLACEHOLDERS = harness.PLACEHOLDERS, ["future-lang"]
        try:
            report["paths"]["future-lang"] = {"status": "not-implemented"}
            # Placeholders must not create violations on their own.
            self.assertEqual(verify_parity(report), [])
        finally:
            harness.PLACEHOLDERS = old

    def test_skipped_differential_fails_parity(self) -> None:
        # A differential path that cannot run is not a passing proof:
        # missing toolchains must fail loudly, never silently pass. This
        # pins the strictness intentionally (local runs need built libs).
        report = passing_report()
        report["paths"]["differential"] = {
            "status": "skipped",
            "secret_clean": True,
        }
        violations = verify_parity(report)
        self.assertTrue(any("differential" in v for v in violations), violations)

    def test_missing_secret_clean_flag_fails(self) -> None:
        # Entries must state secret_clean explicitly; a missing flag
        # defaults closed (fail), never open.
        report = passing_report()
        del report["paths"]["wasm"]["secret_clean"]
        violations = verify_parity(report)
        self.assertTrue(any("wasm" in v for v in violations), violations)


class FinalizeTest(unittest.TestCase):
    def test_clean_run_is_ok(self) -> None:
        self.assertTrue(finalize_ok(False, []))

    def test_path_failure_is_not_ok(self) -> None:
        self.assertFalse(finalize_ok(True, []))

    def test_parity_violation_is_not_ok(self) -> None:
        # Bypassing verify_parity in main() must turn this red: the
        # overall verdict has to consult the parity gate.
        self.assertFalse(finalize_ok(False, ["differential missing"]))


class RegistryTest(unittest.TestCase):
    def test_wired_paths_complete(self) -> None:
        # Every coverage path must stay registered: deleting a PATHS
        # entry (Tier-1 or Tier-2) silently shrinks the gate, so adding
        # or removing a binding requires updating this list deliberately.
        expected = {
            "reference",
            "c_abi",
            "registry",
            "debug",
            "debug-cli",
            "effects",
            "effects-cli",
            "gas",
            "wasm",
            "go",
            "python",
            "js-native",
            "zig",
            "csharp",
            "cpp",
            "java",
            "lua",
            "ruby",
            "php",
            "fortran",
            "go-native",
            "haskell",
            "julia",
            "nim",
            "perl",
            "r",
            "ocaml",
            "crystal",
            "elixir",
            "dart",
            "vlang",
            "kotlin",
            "swift",
            "lineage",
            "lineage-cli",
            "index",
            "simulate",
            "simulate-cli",
            "query",
            "query-cli",
            "contracts",
            "crdt",
            "state",
            "clock",
            "differential",
        }
        wired = {name for name, _, _, _ in PATHS}
        self.assertEqual(wired, expected)
        # Tier-1 set: no extras, no omissions vs the wired table.
        self.assertTrue(
            TIER1 <= wired, f"Tier-1 paths missing from PATHS: {TIER1 - wired}"
        )


class ExpectationFilesTest(unittest.TestCase):
    def test_error_files_stored_sorted_set(self) -> None:
        # NORMALIZATION.md section 1 claims committed expectations are
        # stored sorted by convention; enforce it so the live comparison
        # and the stored files cannot drift apart silently.
        root = Path(__file__).resolve().parents[2]
        files = sorted((root / "conformance" / "errors").glob("*.json"))
        self.assertTrue(files, "no committed expectation files found")
        for f in files:
            codes = json.loads(f.read_text(encoding="utf-8"))["codes"]
            self.assertEqual(codes, sorted(set(codes)), f.name)

    def test_non_refused_cases_have_expected_values(self) -> None:
        # Static half of the missing-value fail-closed rule: every
        # clean/diagnosed non-pinned case must ship its committed value
        # file. Manifest kind "refused" is checked live instead of here:
        # strict violations (T003/T005/E023) surface as
        # Ok-plus-diagnostics with a value (see 0007/0010), and the live
        # gate fails any value-yielding case without its file
        # (check_values, pinned by test_diff_vectors.py).
        import tomllib

        root = Path(__file__).resolve().parents[2]
        manifest = tomllib.loads(
            (root / "conformance" / "manifest.toml").read_text(encoding="utf-8")
        )
        pins = {p["id"] for p in manifest.get("pins", [])}
        for case in manifest.get("cases", []):
            cid = case["id"]
            if cid in pins or case.get("kind") == "refused":
                continue
            self.assertTrue(
                (root / "conformance" / "expected" / f"{cid}.json").is_file(),
                f"non-refused case {cid} lacks expected value file",
            )


import re

BUNDLE_FIELDS = {"id", "surface", "file", "kind", "harness"}
SURFACE_HARNESS = {
    "lineage": "lineage",
    "simulation": "simulate",
    "index": "index",
    "query": "query",
    "view": "view",
    "crdt": "crdt",
    "state": "state",
    "negotiate": "negotiate",
    "evolve": "evolve",
}
DIRECTORY_SURFACES = {"lineage", "simulation", "index", "query", "negotiate", "evolve"}
FILE_SURFACES = {"view": ".json", "crdt": ".case", "state": ".statecase"}
KINDS_BY_SURFACE = {
    "lineage": {"clean"},
    "index": {"clean"},
    "evolve": {"clean"},
    "view": {"refused"},
    "simulation": {"clean", "refused"},
    "query": {"clean", "refused"},
    "crdt": {"clean", "refused"},
    "state": {"clean", "refused"},
    "negotiate": {"clean", "refused"},
}
VIEW_TUPLES = {
    "0132-view-budget-refusal": (
        "view",
        "errors/0132-view-budget-refusal.json",
        "refused",
        "view",
    ),
}
INDEX_TUPLES = {
    "0118-point-lookup": ("index", "index/0118-point-lookup", "clean", "index"),
    "0119-prefix-order": ("index", "index/0119-prefix-order", "clean", "index"),
    "0120-secret-non-emission": (
        "index",
        "index/0120-secret-non-emission",
        "clean",
        "index",
    ),
}
QUERY_TUPLES = {
    "0121-services-secret": (
        "query",
        "query/0121-services-secret",
        "clean",
        "query",
    ),
    "0122-index-differential": (
        "query",
        "query/0122-index-differential",
        "clean",
        "query",
    ),
    "0123-stale-view": ("query", "query/0123-stale-view", "clean", "query"),
    "0124-secret-path": ("query", "query/0124-secret-path", "clean", "query"),
    "0125-unbounded-refusal": (
        "query",
        "query/0125-unbounded-refusal",
        "refused",
        "query",
    ),
    "0126-sorted-order": ("query", "query/0126-sorted-order", "clean", "query"),
    "0127-determinism": ("query", "query/0127-determinism", "clean", "query"),
}

SIMULATION_TUPLES = {
    "0111-mock-env": ("simulation", "simulation/0111-mock-env", "clean", "simulate"),
    "0112-ambient-env": (
        "simulation",
        "simulation/0112-ambient-env",
        "refused",
        "simulate",
    ),
    "0113-mock-include": (
        "simulation",
        "simulation/0113-mock-include",
        "clean",
        "simulate",
    ),
    "0114-ambient-include": (
        "simulation",
        "simulation/0114-ambient-include",
        "refused",
        "simulate",
    ),
    "0115-mock-secret": (
        "simulation",
        "simulation/0115-mock-secret",
        "clean",
        "simulate",
    ),
    "0116-determinism": (
        "simulation",
        "simulation/0116-determinism",
        "clean",
        "simulate",
    ),
    "0117-stale-simulation": (
        "simulation",
        "simulation/0117-stale-simulation",
        "refused",
        "simulate",
    ),
}

LINEAGE_TUPLES = {
    "0103-base-only": ("lineage", "lineage/0103-base-only", "clean", "lineage"),
    "0104-include-winner-loser": (
        "lineage",
        "lineage/0104-include-winner-loser",
        "clean",
        "lineage",
    ),
    "0105-profile-winner-loser": (
        "lineage",
        "lineage/0105-profile-winner-loser",
        "clean",
        "lineage",
    ),
    "0106-local-over-include": (
        "lineage",
        "lineage/0106-local-over-include",
        "clean",
        "lineage",
    ),
    "0107-secret-withheld": (
        "lineage",
        "lineage/0107-secret-withheld",
        "clean",
        "lineage",
    ),
    "0108-include-graph-not-retained": (
        "lineage",
        "lineage/0108-include-graph-not-retained",
        "clean",
        "lineage",
    ),
    "0109-history-truncated": (
        "lineage",
        "lineage/0109-history-truncated",
        "clean",
        "lineage",
    ),
    "0110-determinism": ("lineage", "lineage/0110-determinism", "clean", "lineage"),
}


def _anchor(conformance: Path, file: object) -> tuple[bool, Path | None, str]:
    if not isinstance(file, str):
        return False, None, "file is not a string"
    if file == "":
        return False, None, "empty file"
    if file.startswith("/"):
        return False, None, "leading slash"
    if "\\" in file:
        return False, None, "backslash"
    if re.match(r"^[A-Za-z]:", file):
        return False, None, "drive letter"
    parts = file.split("/")
    if any(part == "" for part in parts):
        return False, None, "empty component"
    if any(part == "." for part in parts):
        return False, None, "dot component"
    if any(part == ".." for part in parts):
        return False, None, "dotdot component"
    root = conformance.resolve()
    resolved = (conformance / file).resolve()
    if resolved != root and root not in resolved.parents:
        return False, None, "outside conformance"
    return True, resolved, ""


def validate_manifest(
    manifest: dict,
    conformance: Path,
    paths_names: set[str],
    check_lineage_tuples: bool = True,
) -> list[str]:
    errors: list[str] = []
    bundles = manifest.get("bundles", [])
    cases = manifest.get("cases", [])
    pins = manifest.get("pins", [])

    case_ids: dict[str, int] = {}
    for case in cases:
        cid = case.get("id")
        if not isinstance(cid, str):
            errors.append("case id is not a string")
            continue
        case_ids[cid] = case_ids.get(cid, 0) + 1
        if case_ids[cid] > 1:
            errors.append(f"duplicate case id {cid}")

    bundle_ids: dict[str, int] = {}
    lineage_seen: dict[str, tuple[str, str, str, str]] = {}
    simulation_seen: dict[str, tuple[str, str, str, str]] = {}
    index_seen: dict[str, tuple[str, str, str, str]] = {}
    query_seen: dict[str, tuple[str, str, str, str]] = {}
    view_seen: dict[str, tuple[str, str, str, str]] = {}
    for bundle in bundles:
        fields = set(bundle.keys())
        if fields != BUNDLE_FIELDS:
            errors.append(f"bundle fields mismatch: {sorted(fields)}")
            continue
        values = {key: bundle[key] for key in BUNDLE_FIELDS}
        if not all(isinstance(value, str) for value in values.values()):
            errors.append(f"bundle {values.get('id')}: non-string field")
            continue
        bid = values["id"]
        bundle_ids[bid] = bundle_ids.get(bid, 0) + 1
        if case_ids.get(bid, 0) or bundle_ids[bid] > 1:
            errors.append(f"duplicate id across cases+bundles {bid}")
        surface = values["surface"]
        harness = values["harness"]
        kind = values["kind"]
        file = values["file"]
        if surface not in SURFACE_HARNESS:
            errors.append(f"{bid}: unknown surface {surface}")
            continue
        if SURFACE_HARNESS[surface] != harness:
            errors.append(f"{bid}: surface/harness unpaired {surface}/{harness}")
        if kind not in {"clean", "refused"}:
            errors.append(f"{bid}: bad kind {kind}")
        if kind not in KINDS_BY_SURFACE[surface]:
            errors.append(f"{bid}: kind {kind} not allowed for {surface}")
        anchored, resolved, why = _anchor(conformance, file)
        if not anchored:
            errors.append(f"{bid}: bad anchoring ({why})")
            continue
        if surface in DIRECTORY_SURFACES:
            if not resolved.is_dir():
                errors.append(f"{bid}: directory surface is not a directory")
        else:
            if not resolved.is_file():
                errors.append(f"{bid}: file surface is not a regular file")
            else:
                suffix = FILE_SURFACES[surface]
                if resolved.suffix != suffix:
                    errors.append(f"{bid}: wrong extension for {surface}")
        if surface == "view":
            if harness in paths_names:
                errors.append(f"{bid}: view harness must not name a PATHS entry")
        elif harness not in paths_names:
            errors.append(f"{bid}: harness {harness} has no PATHS entry")
        if surface == "view":
            view_seen[bid] = (surface, file, kind, harness)
        if surface == "lineage":
            lineage_seen[bid] = (surface, file, kind, harness)
        if surface == "simulation":
            simulation_seen[bid] = (surface, file, kind, harness)
        elif surface == "index":
            index_seen[bid] = (surface, file, kind, harness)
        if surface == "query":
            query_seen[bid] = (surface, file, kind, harness)

    for pin in pins:
        pid = pin.get("id")
        if not isinstance(pid, str):
            errors.append("pin id is not a string")
            continue
        if bundle_ids.get(pid, 0):
            errors.append(f"pin names a bundle {pid}")
        if case_ids.get(pid, 0) != 1:
            errors.append(f"pin names no single case {pid}")

    if check_lineage_tuples:
        if set(lineage_seen) != set(LINEAGE_TUPLES):
            errors.append(f"lineage id set mismatch: {sorted(lineage_seen)}")
        for bid, expected in LINEAGE_TUPLES.items():
            if lineage_seen.get(bid) != expected:
                errors.append(
                    f"lineage tuple mismatch {bid}: {lineage_seen.get(bid)} != {expected}"
                )
        if set(simulation_seen) != set(SIMULATION_TUPLES):
            errors.append(f"simulation id set mismatch: {sorted(simulation_seen)}")
        for bid, expected in SIMULATION_TUPLES.items():
            if simulation_seen.get(bid) != expected:
                errors.append(
                    f"simulation tuple mismatch {bid}: {simulation_seen.get(bid)} != {expected}"
                )
        if set(index_seen) != set(INDEX_TUPLES):
            errors.append(f"index id set mismatch: {sorted(index_seen)}")
        for bid, expected in INDEX_TUPLES.items():
            if index_seen.get(bid) != expected:
                errors.append(
                    f"index tuple mismatch {bid}: {index_seen.get(bid)} != {expected}"
                )
        if set(query_seen) != set(QUERY_TUPLES):
            errors.append(f"query id set mismatch: {sorted(query_seen)}")
        for bid, expected in QUERY_TUPLES.items():
            if query_seen.get(bid) != expected:
                errors.append(
                    f"query tuple mismatch {bid}: {query_seen.get(bid)} != {expected}"
                )
        if set(view_seen) != set(VIEW_TUPLES):
            errors.append(f"view id set mismatch: {sorted(view_seen)}")
        for bid, expected in VIEW_TUPLES.items():
            if view_seen.get(bid) != expected:
                errors.append(
                    f"view tuple mismatch {bid}: {view_seen.get(bid)} != {expected}"
                )
    return errors


class ManifestBundleCheckTest(unittest.TestCase):
    ROOT = Path(__file__).resolve().parents[2]
    CONFORMANCE = ROOT / "conformance"

    def real_manifest(self) -> dict:
        import tomllib

        return tomllib.loads(
            (self.CONFORMANCE / "manifest.toml").read_text(encoding="utf-8")
        )

    def paths_names(self) -> set[str]:
        return {entry[0] for entry in PATHS}

    def test_real_manifest_bundles_valid(self) -> None:
        errors = validate_manifest(
            self.real_manifest(), self.CONFORMANCE, self.paths_names()
        )
        self.assertEqual(errors, [], "\n".join(errors))

    def synthetic_tree(self, tmp: Path) -> dict:
        for directory in [
            "lineage/0103-base-only",
            "simulation/0111-x",
            "index/0118-x",
            "query/0121-x",
            "negotiate/0140-x",
            "evolve/0150-x",
        ]:
            (tmp / directory).mkdir(parents=True, exist_ok=True)
        (tmp / "view").mkdir(parents=True, exist_ok=True)
        (tmp / "crdt").mkdir(parents=True, exist_ok=True)
        (tmp / "state").mkdir(parents=True, exist_ok=True)
        (tmp / "view/view-x.json").write_text("{}\n", encoding="utf-8")
        (tmp / "crdt/crdt-x.case").write_text("x\n", encoding="utf-8")
        (tmp / "state/state-x.statecase").write_text("x\n", encoding="utf-8")
        bundles = [
            {
                "id": "0103-base-only",
                "surface": "lineage",
                "file": "lineage/0103-base-only",
                "kind": "clean",
                "harness": "lineage",
            },
            {
                "id": "0111-x",
                "surface": "simulation",
                "file": "simulation/0111-x",
                "kind": "clean",
                "harness": "simulate",
            },
            {
                "id": "0118-x",
                "surface": "index",
                "file": "index/0118-x",
                "kind": "clean",
                "harness": "index",
            },
            {
                "id": "0121-x",
                "surface": "query",
                "file": "query/0121-x",
                "kind": "refused",
                "harness": "query",
            },
            {
                "id": "view-x",
                "surface": "view",
                "file": "view/view-x.json",
                "kind": "refused",
                "harness": "view",
            },
            {
                "id": "crdt-x",
                "surface": "crdt",
                "file": "crdt/crdt-x.case",
                "kind": "clean",
                "harness": "crdt",
            },
            {
                "id": "state-x",
                "surface": "state",
                "file": "state/state-x.statecase",
                "kind": "clean",
                "harness": "state",
            },
            {
                "id": "0140-x",
                "surface": "negotiate",
                "file": "negotiate/0140-x",
                "kind": "clean",
                "harness": "negotiate",
            },
            {
                "id": "0150-x",
                "surface": "evolve",
                "file": "evolve/0150-x",
                "kind": "clean",
                "harness": "evolve",
            },
        ]
        return {
            "cases": [{"id": "0001-x", "file": "cases/0001-x.active"}],
            "bundles": bundles,
        }

    def assert_invalid(
        self, manifest: dict, conformance: Path, paths: set[str]
    ) -> None:
        errors = validate_manifest(
            manifest, conformance, paths, check_lineage_tuples=False
        )
        self.assertNotEqual(errors, [], "negative control was not refused")

    def test_synthetic_negative_controls(self) -> None:
        import copy
        import tempfile

        with tempfile.TemporaryDirectory() as raw:
            tmp = Path(raw)
            base = self.synthetic_tree(tmp)
            paths = {
                "lineage",
                "simulate",
                "index",
                "query",
                "crdt",
                "state",
                "negotiate",
                "evolve",
            }
            self.assertEqual(
                validate_manifest(
                    copy.deepcopy(base), tmp, paths, check_lineage_tuples=False
                ),
                [],
            )

            def mutate(index: int, **changes: object) -> dict:
                manifest = copy.deepcopy(base)
                manifest["bundles"][index].update(changes)
                return manifest

            self.assert_invalid(
                {
                    **copy.deepcopy(base),
                    "bundles": copy.deepcopy(base["bundles"])
                    + [copy.deepcopy(base["bundles"][0])],
                },
                tmp,
                paths,
            )
            self.assert_invalid(
                {
                    **copy.deepcopy(base),
                    "cases": copy.deepcopy(base["cases"])
                    + [copy.deepcopy(base["cases"][0])],
                },
                tmp,
                paths,
            )
            self.assert_invalid(
                {
                    **copy.deepcopy(base),
                    "pins": [{"id": "0103-base-only", "reason": "names a bundle"}],
                },
                tmp,
                paths,
            )
            self.assert_invalid(
                {
                    **copy.deepcopy(base),
                    "pins": [{"id": "9999-nope", "reason": "missing"}],
                },
                tmp,
                paths,
            )
            missing = copy.deepcopy(base["bundles"][0])
            del missing["harness"]
            self.assert_invalid(
                {**copy.deepcopy(base), "bundles": [missing]}, tmp, paths
            )
            extra = copy.deepcopy(base["bundles"][0])
            extra["extra"] = "x"
            self.assert_invalid({**copy.deepcopy(base), "bundles": [extra]}, tmp, paths)
            self.assert_invalid(mutate(0, kind=7), tmp, paths)
            self.assert_invalid(mutate(0, kind="diagnosed"), tmp, paths)
            self.assert_invalid(mutate(0, file="lineage/does-not-exist"), tmp, paths)
            self.assert_invalid(mutate(0, harness="simulate"), tmp, paths)
            self.assert_invalid(
                mutate(0, kind="refused"), tmp, paths
            )  # lineage clean only
            self.assert_invalid(mutate(4, harness="view"), tmp, paths | {"view"})
            self.assert_invalid(mutate(4, harness="nopath"), tmp, paths)
            self.assert_invalid(
                mutate(0, file="lineage/0103-base-only/document.active"),
                tmp,
                paths,
            )  # file where a directory is pinned
            self.assert_invalid(
                mutate(4, file="view"), tmp, paths
            )  # directory where a file is pinned
            self.assert_invalid(
                mutate(4, file="view/view-x.txt"), tmp, paths
            )  # wrong extension
            for bad in [
                "/lineage/0103-base-only",
                "C:/lineage/0103-base-only",
                "lineage\\0103-base-only",
                "lineage//0103-base-only",
                "lineage/./0103-base-only",
                "lineage/../0103-base-only",
                "../outside",
            ]:
                self.assert_invalid(mutate(0, file=bad), tmp, paths)


if __name__ == "__main__":
    unittest.main(verbosity=2)
