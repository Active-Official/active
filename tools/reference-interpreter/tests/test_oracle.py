"""Unit tests for the L-P37 reference interpreter itself.

These pin fixed vectors and the review-driven invariants the differential
would only catch when a Monte Carlo family happens to generate them:
blob v1/v2 identities, env-derived taint, dotted requires, tagged
non-finite export, truncating division, the all-node cycle check, the
depth budget, and strict `major.minor.patch` metadata.

Run from the repository root:
    python -m unittest discover -s tools/reference-interpreter/tests
"""

from __future__ import annotations

import json
import math
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from active_ref.api import evaluate_file, evaluate_source
from active_ref.eval import Budget, Engine, _semver, _version_at_least
from active_ref.export import content_hash, float_text, to_json_value
from active_ref.model import Value

UNTAINTED_BLOB = (
    "blake3:ef8a8525ffd1d32141916f461ccb49c92ee84d57279145268364fb7c1c179eea"
)
TAINTED_BLOB = "blake3:ab0710f2bf86f2984ecca1ca1e14e6d941bd3c614e1574ff5ac8c7ed7451fb73"


def records(outcome) -> list[tuple[str, str | None]]:
    return [(diag.code, diag.path) for diag in outcome.diagnostics]


class BlobIdentityTests(unittest.TestCase):
    def test_salt_matches_shipped_for_schema_and_profile(self) -> None:
        body = (
            's = secret("payload-secret")\nb = blob("text/plain", "payload-secret")\n'
        )
        schema = evaluate_source(
            'schema {\n  x = String\n}\nx = "a"\n' + body, "salt-schema"
        )
        self.assertEqual(
            to_json_value(schema.value)["b"]["$active.blob"]["hash"],
            "blake3:82828c8f93e37d9c1eae9233e8b53210d6c27121e22d864919711a61f86dcb88",
        )
        profile = evaluate_source('profile "p" {\n  y = 2\n}\n' + body, "salt-profile")
        self.assertEqual(
            to_json_value(profile.value)["b"]["$active.blob"]["hash"],
            "blake3:200b16bb6b6ca09e3ca6d4034354d83ebd3bc2f876a67c9dff0089ef40a4926a",
        )

    def test_untainted_blob_uses_the_v1_vector(self) -> None:
        outcome = evaluate_source('b = blob("text/plain", "hello")\n', "v1")
        self.assertEqual(outcome.diagnostics, [])
        blob = to_json_value(outcome.value)["b"]["$active.blob"]
        self.assertEqual(blob["hash"], UNTAINTED_BLOB)
        self.assertFalse(blob["tainted"])
        self.assertEqual(blob["media_type"], "text/plain")

    def test_tainted_blob_uses_the_salted_v2_vector(self) -> None:
        source = (
            'x = secret("payload-secret")\nb = blob("text/plain", "payload-secret")\n'
        )
        outcome = evaluate_source(source, "v2")
        self.assertEqual(outcome.diagnostics, [])
        blob = to_json_value(outcome.value)["b"]["$active.blob"]
        self.assertEqual(blob["hash"], TAINTED_BLOB)
        self.assertTrue(blob["tainted"])
        self.assertEqual(blob["media_type"], "***SECRET***")


class TaintTests(unittest.TestCase):
    def test_env_derived_secret_taints_a_blob_and_never_echoes(self) -> None:
        source = 's = secret(env.MY_SECRET)\nb = blob("text/plain", s)\n'
        outcome = evaluate_source(
            source, "env-secret", Engine(env={"MY_SECRET": "payload-secret"})
        )
        self.assertEqual(outcome.diagnostics, [])
        rendered = json.dumps(to_json_value(outcome.value))
        self.assertNotIn("payload-secret", rendered)
        blob = json.loads(rendered)["b"]["$active.blob"]
        self.assertTrue(blob["tainted"])
        self.assertEqual(blob["media_type"], "***SECRET***")
        self.assertEqual(blob["size"], 0)

    def test_derived_scalars_stay_material_in_every_form(self) -> None:
        source = (
            's = secret("payload-secret")\n'
            'c = s == "x"\n'
            't = "v=${c}"\n'
            "arr = [c]\n"
            "d = c == c\n"
            "e = c && true\n"
        )
        outcome = evaluate_source(source, "derived-material")
        self.assertEqual(outcome.diagnostics, [])
        value = to_json_value(outcome.value)
        self.assertEqual(
            value,
            {
                "s": "***SECRET***",
                "c": "***SECRET***",
                "t": "***SECRET***",
                "arr": ["***SECRET***"],
                "d": "***SECRET***",
                "e": "***SECRET***",
            },
        )

    def test_copied_substrings_and_keys_are_redacted(self) -> None:
        source = 's = secret("payload-secret")\nt = "x-payload-secret-y"\nfoo = 1\n'
        outcome = evaluate_source(source, "substring-copy")
        value = to_json_value(outcome.value, seeds=outcome.seeds)
        self.assertEqual(value["t"], "x-***SECRET***-y")
        keyed = evaluate_source('s = secret("foo")\nfoo = 1\n', "key")
        self.assertIn("***SECRET***", to_json_value(keyed.value, seeds=keyed.seeds))

    def test_a_material_plaintext_copy_never_confirms_a_guess(self) -> None:
        # SOLID-049 review: the copy exports redacted, so `==` must not
        # confirm a guessed plaintext copy; material never compares.
        source = (
            's = secret("oracle-copy")\n'
            'holder = { v = "oracle-copy" }\n'
            'probe = holder == { v = "oracle-copy" }\n'
            'nprobe = holder != { v = "oracle-copy" }\n'
        )
        outcome = evaluate_source(source, "material-equality")
        value = to_json_value(outcome.value, seeds=outcome.seeds)
        # P37-N2: a material Boolean is redacted on export, so neither
        # direction can confirm the guess.
        self.assertEqual(value["probe"], "***SECRET***")
        self.assertEqual(value["nprobe"], "***SECRET***")

    def test_a_comparison_inside_a_secret_locator_still_computes_its_text(self) -> None:
        # The locator's own expression is not an oracle: it computes the
        # secret's text, so the guard must not intercept it.
        source = 's = secret("${env.A == \'x\'}")\nlabel = "false"\n'
        outcome = evaluate_source(source, "locator-compare", Engine(env={"A": "x"}))
        value = to_json_value(outcome.value, seeds=outcome.seeds)
        self.assertEqual(value["s"], "***SECRET***")
        self.assertEqual(value["label"], "false")

    def test_a_plain_profile_override_at_a_secret_path_stays_material(self) -> None:
        source = (
            'a = secret("hunter2")\n'
            'profile "dev" {\n'
            "  a = 1\n"
            "}\n"
            'active_profile = "dev"\n'
        )
        outcome = evaluate_source(source, "profile-secret")
        value = to_json_value(outcome.value, seeds=outcome.seeds)
        self.assertEqual(value["a"], "***SECRET***")

    def test_a_blob_over_a_derived_scalar_is_tainted(self) -> None:
        source = (
            's = secret("payload-secret")\n'
            'c = s == "x"\n'
            't = "v=${c}"\n'
            'b = blob("text/plain", t)\n'
        )
        outcome = evaluate_source(source, "derived-blob")
        self.assertEqual(outcome.diagnostics, [])
        rendered = json.dumps(to_json_value(outcome.value))
        self.assertNotIn("payload-secret", rendered)
        blob = json.loads(rendered)["b"]["$active.blob"]
        self.assertTrue(blob["tainted"])
        self.assertEqual(blob["media_type"], "***SECRET***")
        self.assertEqual(blob["size"], 7)


class DiagnosticRecordTests(unittest.TestCase):
    def test_span_starts_at_the_unknown_unit_run(self) -> None:
        outcome = evaluate_source("bad0 = 2e0\n", "unit-span")
        self.assertEqual(
            [
                (d.code, d.span.line, d.span.column, d.span.end_column)
                for d in outcome.diagnostics
            ],
            [("E002", 1, 9, 11)],
        )

    def test_duplicate_diagnostics_are_kept(self) -> None:
        source = (
            "schema {\n"
            "  config = Table { flag = Bool }\n"
            '  user = String(requires = "config.flag")\n'
            "}\n"
            "config = { flag = true }\n"
        )
        outcome = evaluate_source(source, "duplicate-t004")
        # The engine reports a triggered missing key once; the CLI adds a
        # summary line, which is not part of the diagnostic record.
        self.assertEqual(
            [(d.code, d.path) for d in outcome.diagnostics],
            [("T004", "user")],
        )


class DynamicBudgetTests(unittest.TestCase):
    def test_alias_amplification_of_an_env_value_trips_the_total(self) -> None:
        source = "".join(
            f"a{i} = " + ("env.BIG" if i == 0 else f"a{i - 1}") + "\n"
            for i in range(20)
        )
        outcome = evaluate_source(
            source,
            "amplify",
            Engine(
                env={"BIG": "x" * 10_000},
                budget=Budget(max_total_value_size=50_000),
            ),
        )
        self.assertEqual(records(outcome), [("X006", None)])
        self.assertEqual(
            (
                outcome.diagnostics[0].span.line,
                outcome.diagnostics[0].span.column,
            ),
            (5, 6),
        )

    def test_patch_composed_depth_is_checked(self) -> None:
        source = 'base = { a = { b = 1 } }\n@patch("base.a.c", 2)\n'
        outcome = evaluate_source(
            source, "patch-depth", Engine(budget=Budget(max_depth=2))
        )
        self.assertEqual(records(outcome), [("X003", None)])

    def test_expression_nodes_do_not_deepen_the_value(self) -> None:
        source = "a = " + " + ".join(["1"] * 40) + "\n"
        outcome = evaluate_source(
            source, "binary-depth", Engine(budget=Budget(max_depth=1))
        )
        self.assertEqual(outcome.diagnostics, [])

    def test_patch_staging_charges_the_total_at_the_directive(self) -> None:
        big = "x" * 10_000
        source = "a = 0\n" + "".join(
            f'@patch("k{index}", "{big}")\n' for index in range(20)
        )
        outcome = evaluate_source(
            source,
            "patch-total",
            Engine(budget=Budget(max_total_value_size=50_000)),
        )
        self.assertEqual(records(outcome), [("X006", None)])


class EnvelopeModeTests(unittest.TestCase):
    def test_e036_is_a_data_mode_surface(self) -> None:
        envelope = (
            'envelope = { version = "1.0.0", tainted = false, payload = {} }\n'
            "x = env.Y\n"
        )
        config = evaluate_source(envelope, "e036-config", Engine(env={"Y": "1"}))
        self.assertEqual(config.diagnostics, [])
        data = evaluate_source(
            'active_mode = "data"\n' + envelope,
            "e036-data",
            Engine(env={"Y": "1"}),
        )
        self.assertEqual(records(data), [("E036", None)])

    def test_a_v1_envelope_with_capabilities_is_e042(self) -> None:
        # SOLID-062: a capability set on a v1 envelope is the same
        # capability-shape defect the source gate reports (E042).
        source = (
            'active_mode = "data"\n'
            'envelope = { version = "1.0.0", capabilities = ["evaluate"], '
            "tainted = false, payload = {} }\n"
        )
        outcome = evaluate_source(source, "v1-caps")
        self.assertEqual(records(outcome), [("E042", "envelope.capabilities")])
        clean = (
            'active_mode = "data"\n'
            'envelope = { version = "1.0.0", tainted = false, payload = {} }\n'
        )
        outcome = evaluate_source(clean, "v1-clean")
        self.assertEqual(outcome.diagnostics, [])

    def test_envelope_refusals_are_fatal(self) -> None:
        outcome = evaluate_source(
            'active_mode = "data"\nactive_capabilities = [1]\n', "e025"
        )
        self.assertIsNone(outcome.value)
        self.assertEqual(records(outcome), [("E025", "active_capabilities")])

    def test_a_derived_material_payload_breaks_a_false_claim(self) -> None:
        source = (
            's = secret("payload-secret")\n'
            'c = s == "x"\n'
            'active_mode = "data"\n'
            'envelope = { version = "1.0.0", tainted = false, payload = { p = c } }\n'
        )
        outcome = evaluate_source(source, "derived-payload")
        self.assertEqual(records(outcome), [("E035", "envelope.tainted")])

    def test_envelope_version_must_be_strict(self) -> None:
        source = (
            'active_mode = "data"\n'
            'envelope = { version = "1.banana", tainted = false, payload = {} }\n'
        )
        outcome = evaluate_source(source, "bad-version")
        self.assertEqual(records(outcome), [("E033", "envelope.version")])

    def test_v2_requires_a_matching_bound_result(self) -> None:
        budget = (
            "budget = { nodes = 100000, depth = 256, array_len = 100000, "
            "keys = 100000, wall_ms = 100, value_size = 10000000, "
            "total_size = 100000000 }"
        )
        missing = (
            'active_mode = "data"\n'
            'envelope = { version = "2.0.0", tainted = false, payload = { ok = true }, '
            f'receipt = {{ outcome = "clean", mode = "data", {budget} }} }}\n'
        )
        # The source gate refuses a clean v2 envelope with no `result` before
        # evaluation runs (E042), matching the shipped engine; the coalesced
        # post-evaluation E044 bound check covers a present-but-wrong digest.
        outcome = evaluate_source(missing, "missing-result")
        self.assertEqual(records(outcome), [("E042", "envelope.result")])
        wrong = (
            'active_mode = "data"\n'
            'envelope = { version = "2.0.0", profile = "data", tainted = false, '
            'payload = { ok = true }, result = "sha256:' + "0" * 64 + '", '
            f'receipt = {{ outcome = "clean", result = "sha256:{"0" * 64}", '
            f'mode = "data", {budget} }} }}\n'
        )
        outcome = evaluate_source(wrong, "wrong-result")
        self.assertEqual(records(outcome), [("E044", "envelope.result")])

    def test_sender_shape_is_e043(self) -> None:
        source = (
            'active_mode = "data"\n'
            'envelope = { version = "2.0.0", tainted = false, payload = {}, '
            'receipt = { outcome = "failed", failure_class = "other" }, '
            'sender = { id = "" } }\n'
        )
        outcome = evaluate_source(source, "bad-sender")
        self.assertEqual(records(outcome), [("E043", "envelope.sender.id")])

    def test_a_default_filled_payload_is_checked_after_transforms(self) -> None:
        source = (
            'active_mode = "data"\n'
            'schema = { envelope = Table(default = { version = "1.0.0", '
            'tainted = false, payload = secret("payload-secret") }) }\n'
        )
        outcome = evaluate_source(source, "default-taint")
        self.assertIsNone(outcome.value)
        self.assertIn(outcome.diagnostics[0].code, ("E035", "E044"))

    def test_a_substring_copy_in_the_payload_breaks_a_false_claim(self) -> None:
        source = (
            's = secret("payload-secret")\n'
            'active_mode = "data"\n'
            'envelope = { version = "1.0.0", tainted = false, '
            'payload = { p = "x-payload-secret-y" } }\n'
        )
        outcome = evaluate_source(source, "substring-payload")
        self.assertEqual(records(outcome), [("E035", "envelope.tainted")])


class PatchTests(unittest.TestCase):
    def test_dotted_rename_moves_the_leaf(self) -> None:
        outcome = evaluate_source('a = { b = 1 }\n@rename("a.b", "c")\n', "rename")
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"a": {"c": 1}})

    def test_metadata_rewrites_are_e019(self) -> None:
        patched = evaluate_source(
            '@patch("active_mode", "data")\nactive_mode = "config"\n', "meta-patch"
        )
        self.assertEqual(records(patched), [("E019", None)])

    def test_an_ai_immutable_overlap_is_e019(self) -> None:
        source = '# @ai_immutable: true\na = 1\n@patch("a", 2)\n'
        outcome = evaluate_source(source, "immutable")
        self.assertEqual(records(outcome), [("E019", None)])

    def test_schema_rewrites_and_dotted_rename_targets_are_e019(self) -> None:
        schema = '@patch("schema.x", 1)\nschema = { x = Int }\n'
        self.assertEqual(records(evaluate_source(schema, "schema")), [("E019", None)])
        dotted = 'a = 1\n@rename("a", "b.c")\n'
        self.assertEqual(records(evaluate_source(dotted, "dotted")), [("E019", None)])

    def test_a_malformed_patch_path_is_e019_not_a_crash(self) -> None:
        outcome = evaluate_source('a = 1\n@patch("a[x]", 2)\n', "bad-path")
        self.assertEqual(records(outcome), [("E019", None)])

    def test_patch_paths_validate_keys_and_indices(self) -> None:
        for path in ("a-b", "123", "a[-1]", "a[", ""):
            source = f'a = 1\n@patch("{path}", 2)\n'
            outcome = evaluate_source(source, f"bad-{path}")
            self.assertEqual(records(outcome), [("E019", None)], path)
        multi = 'a = [[1]]\n@patch("a[0][0]", 2)\n'
        outcome = evaluate_source(multi, "multi-index")
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"a": [[2]]})

    def test_an_out_of_bounds_set_warns_w004_and_retains_the_tree(self) -> None:
        # SOLID-058: Rust's `patch_set` returns false and rolls back; it
        # does not raise E019. The oracle must warn W004 and keep the tree.
        source = 'a = [1, 2]\n@patch("a[5]", 9)\n'
        outcome = evaluate_source(source, "oob-set")
        self.assertEqual(records(outcome), [("W004", None)])
        self.assertEqual(to_json_value(outcome.value), {"a": [1, 2]})

    def test_a_through_scalar_set_warns_w004_and_retains_the_tree(self) -> None:
        source = 'b = 1\n@patch("b.c", 2)\n'
        outcome = evaluate_source(source, "scalar-set")
        self.assertEqual(records(outcome), [("W004", None)])
        self.assertEqual(to_json_value(outcome.value), {"b": 1})

    def test_a_blocked_set_leaves_no_partial_intermediate(self) -> None:
        # The failed directive created `c` on the way to the blocked hop;
        # the whole tree must still be retained (Rust restores its staged
        # snapshot, so this is the same rule).
        source = 'x = 1\n@patch("c.d[0]", 2)\n'
        outcome = evaluate_source(source, "blocked-intermediate")
        self.assertEqual(records(outcome), [("W004", None)])
        self.assertEqual(to_json_value(outcome.value), {"x": 1})

    def test_two_blocked_sets_warn_once_each_and_retain_the_tree(self) -> None:
        source = 'a = [1]\nb = 1\n@patch("a[3]", 2)\n@patch("b.c", 3)\n'
        outcome = evaluate_source(source, "both-blocked")
        self.assertEqual(records(outcome), [("W004", None), ("W004", None)])
        self.assertEqual(to_json_value(outcome.value), {"a": [1], "b": 1})

    def test_a_valid_set_creates_intermediates_without_a_warning(self) -> None:
        source = 'a = { b = 1 }\n@patch("a.c.d", 2)\n'
        outcome = evaluate_source(source, "valid-set")
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"a": {"b": 1, "c": {"d": 2}}})

    def test_an_envelope_patch_is_applied_then_rechecked(self) -> None:
        # SOLID-059: `envelope` is not document metadata in Rust; the
        # patch lands and the post-evaluation envelope contract runs on
        # the patched tree. A valid payload rewrite passes.
        source = (
            'active_mode = "data"\n'
            'envelope = { version = "2.0.0", profile = "agent", capabilities = ["evaluate"], '
            "tainted = false, payload = null, "
            'receipt = { outcome = "failed", failure_class = "other", mode = "data", '
            'attenuation = { from = ["evaluate", "read-secrets", "inspect", "apply", "sign"], '
            'to = ["evaluate"], by = "local" } } }\n'
            '@patch("envelope.receipt.mode", "config")\n'
        )
        outcome = evaluate_source(source, "envelope-patch-valid")
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(
            to_json_value(outcome.value)["envelope"]["receipt"]["mode"], "config"
        )

    def test_an_invalid_envelope_patch_is_refused_by_the_recheck(self) -> None:
        # A patch that widens the evaluated declaration is E049, the same
        # code and message Rust's `check_attenuation` uses.
        source = (
            'active_mode = "data"\n'
            'envelope = { version = "2.0.0", profile = "agent", capabilities = ["evaluate"], '
            "tainted = false, payload = null, "
            'receipt = { outcome = "failed", failure_class = "other", mode = "data", '
            'attenuation = { from = ["evaluate", "read-secrets", "inspect", "apply", "sign"], '
            'to = ["evaluate"], by = "local" } } }\n'
            '@patch("envelope.capabilities", ["evaluate", "apply"])\n'
        )
        outcome = evaluate_source(source, "envelope-patch-widened")
        self.assertEqual(records(outcome), [("E049", "envelope.capabilities")])
        self.assertIsNone(outcome.value)

    def test_a_downgraded_v1_envelope_cannot_shed_a_narrowed_grant(self) -> None:
        # SOLID-004/SOLID-059 together: the source narrows to `evaluate`;
        # stripping the v2 fields and rewriting the version must be
        # refused after the patch, exactly as the Rust post-check does.
        source = (
            'active_mode = "data"\n'
            'envelope = { version = "2.0.0", capabilities = ["evaluate"], '
            "tainted = false, payload = { ok = true }, "
            'receipt = { outcome = "failed", failure_class = "other", mode = "data", '
            'attenuation = { from = ["evaluate", "read-secrets", "inspect", "apply", "sign"], '
            'to = ["evaluate"], by = "local" } } }\n'
            '@remove("envelope.capabilities")\n'
            '@remove("envelope.receipt")\n'
            '@patch("envelope.version", "1.0.0")\n'
        )
        outcome = evaluate_source(source, "envelope-downgrade")
        self.assertEqual(records(outcome), [("E049", "envelope.capabilities")])
        self.assertIsNone(outcome.value)


class ProfileAndCheckTests(unittest.TestCase):
    def test_an_unselected_profile_still_evaluates(self) -> None:
        source = 'a = 1\nprofile "p" {\n  x = 1 / 0\n}\n'
        outcome = evaluate_source(source, "unselected-profile")
        self.assertEqual(records(outcome), [("T001", None)])
        self.assertIsNone(outcome.value)

    def test_a_material_profile_selector_is_refused(self) -> None:
        # SOLID-057: a secret selector must not choose a configuration.
        source = 'a = secret("p")\nprofile "p" { x = 1 }\nactive_profile = a\n'
        outcome = evaluate_source(source, "material-selector")
        self.assertEqual(records(outcome), [("E027", None)])
        self.assertIsNone(outcome.value)

    def test_a_plain_copy_selector_is_allowed_and_redacted(self) -> None:
        # Rust's refusal is node/path-based: a plain string equal to a
        # secret is not material at this path. The export still redacts
        # the selector text.
        source = 'k = secret("p")\nprofile "p" { x = 1 }\nactive_profile = "p"\n'
        outcome = evaluate_source(source, "copy-selector")
        self.assertEqual(outcome.diagnostics, [])
        value = to_json_value(outcome.value, seeds=outcome.seeds)
        self.assertEqual(value["x"], 1)
        self.assertEqual(value["active_profile"], "***SECRET***")

    def test_checks_see_the_patched_final_tree(self) -> None:
        source = (
            "schema {\n"
            "  a = Int\n"
            "  check {\n"
            "    positive = a > 0\n"
            "  }\n"
            "}\n"
            "a = 1\n"
            '@patch("a", -1)\n'
        )
        outcome = evaluate_source(source, "check-final")
        self.assertEqual(records(outcome), [("T009", None)])

    def test_check_diagnostics_are_capped_with_w019(self) -> None:
        # SOLID-060: 1,024 T009 records, then one W019, matching Rust.
        rules = "".join(f"r{i} = false\n" for i in range(1025))
        source = f"schema {{ check {{\n{rules}}} }}\n"
        outcome = evaluate_source(source, "check-cap")
        codes = [diagnostic.code for diagnostic in outcome.diagnostics]
        self.assertEqual(codes.count("T009"), 1024)
        self.assertEqual(codes.count("W019"), 1)
        self.assertEqual(codes[-1], "W019")
        exact = "".join(f"r{i} = false\n" for i in range(1024))
        source = f"schema {{ check {{\n{exact}}} }}\n"
        outcome = evaluate_source(source, "check-exact")
        codes = [diagnostic.code for diagnostic in outcome.diagnostics]
        self.assertEqual(codes.count("T009"), 1024)
        self.assertNotIn("W019", codes)

    def test_constraints_use_value_and_root_keys(self) -> None:
        failing = evaluate_source(
            "# @constraint: value > 10\nx = 5\n", "constraint-fail"
        )
        self.assertEqual(records(failing), [("T006", "x")])
        passing = evaluate_source(
            "# @constraint: value > 10\nx = 15\n", "constraint-pass"
        )
        self.assertEqual(passing.diagnostics, [])
        rooted = evaluate_source("# @constraint: x > 10\nx = 5\n", "constraint-root")
        self.assertEqual(records(rooted), [("T006", "x")])

    def test_a_multibyte_secret_is_redacted_by_byte_length(self) -> None:
        source = 's = secret("日本語")\nt = "x日本語y"\n'
        outcome = evaluate_source(source, "multibyte")
        value = to_json_value(outcome.value, seeds=outcome.seeds)
        self.assertEqual(value["t"], "x***SECRET***y")


class IncludeLimitTests(unittest.TestCase):
    def test_the_thirty_third_include_is_e016(self) -> None:
        files = {}
        for index in range(34):
            nxt = f'include "f{index + 1}.active"\n' if index < 33 else ""
            files[f"f{index}.active"] = nxt
        files["main.active"] = 'include "f0.active"\n'
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for name, text in files.items():
            (root / name).write_text(text, encoding="utf-8")
        outcome = evaluate_file(str(root / "main.active"))
        self.assertIn("E016", [d.code for d in outcome.diagnostics])

    def test_a_malformed_pin_is_e015_and_never_merges(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "lib.active").write_text("a = 1\n", encoding="utf-8")
        for digits in (63, 65):
            (root / "main.active").write_text(
                f'include "lib.active" sha256:{"0" * digits}\n',
                encoding="utf-8",
            )
            outcome = evaluate_file(str(root / "main.active"))
            self.assertEqual(records(outcome), [("E015", None)], digits)
            self.assertIsNone(outcome.value)

    def test_included_metadata_stays_local_and_immutability_travels(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "meta.active").write_text(
            'active_mode = "data"\nactive_capabilities = ["eval"]\n', encoding="utf-8"
        )
        (root / "main.active").write_text(
            'include "meta.active"\ny = 2\n', encoding="utf-8"
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"y": 2})
        (root / "locked.active").write_text(
            "# @ai_immutable: true\nk = 1\n", encoding="utf-8"
        )
        (root / "main2.active").write_text(
            'include "locked.active"\n@patch("k", 9)\n', encoding="utf-8"
        )
        locked = evaluate_file(str(root / "main2.active"))
        self.assertIn("E019", [d.code for d in locked.diagnostics])

    def test_a_binary_include_is_e017(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "bin.active").write_bytes(b"\xff\xfe\x00\x01")
        (root / "main.active").write_text('include "bin.active"\n', encoding="utf-8")
        outcome = evaluate_file(str(root / "main.active"))
        self.assertIn("E017", [d.code for d in outcome.diagnostics])

    def test_a_drive_relative_name_is_e017_not_an_escape(self) -> None:
        outcome = evaluate_source('include "a:b"\n', "drive-relative")
        self.assertEqual(records(outcome), [("E017", None)])

    def test_a_5mib_include_is_admitted(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        (root / "big.active").write_text(
            "#" + "x" * (5 * 1024 * 1024) + "\nx = 1\n", encoding="utf-8"
        )
        (root / "main.active").write_text('include "big.active"\n', encoding="utf-8")
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"x": 1})


class RequiresTests(unittest.TestCase):
    def test_dotted_requires_targets_the_root(self) -> None:
        source = (
            "schema {\n"
            "  config = Table { flag = Bool }\n"
            '  user = String(requires = "config.flag")\n'
            "}\n"
            "config = { flag = true }\n"
        )
        outcome = evaluate_source(source, "dotted-requires")
        self.assertEqual(records(outcome), [("T004", "user")])
        self.assertEqual(to_json_value(outcome.value), {"config": {"flag": True}})

    def test_dotted_requires_accepts_a_present_target(self) -> None:
        source = (
            "schema {\n"
            "  config = Table { flag = Bool }\n"
            '  user = String(requires = "config.flag")\n'
            "}\n"
            'config = { flag = true }\nuser = "u"\n'
        )
        outcome = evaluate_source(source, "dotted-requires-present")
        self.assertEqual(outcome.diagnostics, [])


class ExportTests(unittest.TestCase):
    def test_content_hash_matches_the_shipped_lockfile(self) -> None:
        # `active lock` at c394f62 for `a = 1.0 / 10000000.0` (1e-7).
        outcome = evaluate_source("a = 1.0 / 10000000.0\n", "hash-float")
        self.assertEqual(
            content_hash(outcome.value, seeds=outcome.seeds),
            "sha256:b248271d18d09a840564eafaaeb935f11a4d44d6d90ac5b3baa9714420782816",
        )

    def test_redacted_secret_derived_hash_matches_the_lockfile(self) -> None:
        source = (
            's = secret("payload-secret")\n'
            'c = s == "x"\n'
            't = "v=${c}"\n'
            'b = blob("text/plain", t)\n'
        )
        outcome = evaluate_source(source, "hash-secret")
        self.assertEqual(
            content_hash(outcome.value, seeds=outcome.seeds),
            "sha256:bf108917571841a8f0d56b44162d714fc8b0f1f083f7790077fecf3592bb8b25",
        )

    def test_positive_exponent_hash_matches_the_lockfile(self) -> None:
        # `active lock` at c394f62 for 1e21.
        outcome = evaluate_source(
            "a = 1000000000000000000000.0\n", "hash-positive-exponent"
        )
        self.assertEqual(
            content_hash(outcome.value, seeds=outcome.seeds),
            "sha256:a18fbc0bcef4f91fedea4a6ff70089101462846a93a65795324a14b10cb5c4d9",
        )

    def test_float_spelling_matches_the_shipped_writer(self) -> None:
        # Ground truth from `active eval --format json` at c394f62.
        cases = {
            1e21: "1e+21",
            1e-7: "1e-7",
            -0.0: "0.0",
            2.0: "2.0",
            1e15: "1000000000000000.0",
            1e16: "1e+16",
            1e17: "1e+17",
            1e-4: "0.0001",
            1e-5: "0.00001",
            1e-6: "1e-6",
            1e-8: "1e-8",
            1.234e-5: "0.00001234",
            1.234e-6: "1.234e-6",
            1.2345678901234568e16: "1.2345678901234568e+16",
            1234567890123456.0: "1234567890123456.0",
            1 / 3: "0.3333333333333333",
            -1e-7: "-1e-7",
        }
        for value, expected in cases.items():
            self.assertEqual(float_text(value), expected, value)

    def test_nonfinite_floats_are_tagged_and_hashed_distinctly(self) -> None:
        self.assertEqual(
            to_json_value(Value.floating(math.inf)), {"$active.float": "inf"}
        )
        self.assertEqual(
            to_json_value(Value.floating(-math.inf)), {"$active.float": "-inf"}
        )
        self.assertEqual(
            to_json_value(Value.floating(math.nan)), {"$active.float": "nan"}
        )
        self.assertNotEqual(
            content_hash(Value.floating(math.inf)),
            content_hash(Value.floating(0.0)),
        )


class ArithmeticTests(unittest.TestCase):
    def test_integer_division_truncates_without_float_rounding(self) -> None:
        # 9007199254740993 is not representable as f64; the result must
        # come from integer truncation, not `int(a / b)`.
        source = "q = 9007199254740993 / 3\n"
        outcome = evaluate_source(source, "huge-div")
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"q": 3002399751580331})


class BudgetCodeTests(unittest.TestCase):
    def test_value_size_is_x006(self) -> None:
        outcome = evaluate_source(
            'a = "hello"\n', "x006", Engine(budget=Budget(max_value_size=3))
        )
        self.assertEqual(records(outcome), [("X006", None)])

    def test_data_mode_warns_for_array_length_and_keys(self) -> None:
        array = evaluate_source(
            'active_mode = "data"\na = [1, 2, 3, 4]\n',
            "w013-array",
            Engine(budget=Budget(max_array_len=5)),
        )
        self.assertEqual(records(array), [("W013", None)])
        keys = evaluate_source(
            'active_mode = "data"\na = 1\nb = 1\nc = 1\nd = 1\n',
            "w013-keys",
            Engine(budget=Budget(max_keys=5)),
        )
        self.assertEqual(records(keys), [("W013", None)])

    def test_value_size_precedes_depth_in_static_budgets(self) -> None:
        outcome = evaluate_source(
            "a = { b = { c = 1 } }\n",
            "precedence",
            Engine(budget=Budget(max_depth=1, max_value_size=1)),
        )
        self.assertEqual(records(outcome), [("X006", None)])

    def test_shared_aliases_trip_the_bound_instead_of_hanging(self) -> None:
        source = 'a0 = "xxxxxxxxxx"\n'
        for level in range(1, 21):
            source += f'a{level} = "${{a{level - 1}}}${{a{level - 1}}}"\n'
        outcome = evaluate_source(
            source,
            "blowup",
            Engine(budget=Budget(max_value_size=1000)),
        )
        self.assertEqual(records(outcome), [("X006", None)])


class PatternDialectTests(unittest.TestCase):
    def test_rust_regex_dialect_refuses_backreferences_and_lookaround(self) -> None:
        for pattern in ("(a)\\\\1", "(?=x)", "(?<!x)"):
            source = f'schema {{\n  s = String(pattern = "{pattern}")\n}}\ns = "aa"\n'
            outcome = evaluate_source(source, "pattern")
            self.assertEqual(records(outcome), [("T003", "s")], pattern)


class CycleAndBudgetTests(unittest.TestCase):
    def test_an_unselected_profile_participates_in_the_cycle_check(self) -> None:
        source = 'a = 1\nprofile "p" {\n  x = y\n  y = x\n}\nb = 2\n'
        outcome = evaluate_source(source, "profile-cycle")
        self.assertEqual(records(outcome), [("S001", None)])

    def test_depth_budget_is_x003(self) -> None:
        source = "a = { b = { c = { d = 1 } } }\n"
        outcome = evaluate_source(source, "depth", Engine(budget=Budget(max_depth=1)))
        self.assertEqual(records(outcome), [("X003", None)])


class SchemaMetadataTests(unittest.TestCase):
    def test_semver_is_strict_and_fails_closed(self) -> None:
        self.assertEqual(_semver("1.2.3"), (1, 2, 3))
        for bad in ("1.2", "1.2.3.4", "1.x.3", "", "1..3", "1.2.3-rc1"):
            self.assertIsNone(_semver(bad), bad)
        self.assertTrue(_version_at_least("1.10.0", "1.9.9"))
        self.assertFalse(_version_at_least("1.4.0", "9.0.0"))
        self.assertFalse(_version_at_least("1.4.0", "not-a-version"))

    def test_min_reader_rejects_a_malformed_version(self) -> None:
        source = 'schema { min_reader = "9.x.0"\na = Int\n}\na = 1\n'
        outcome = evaluate_source(source, "bad-min-reader")
        self.assertEqual(records(outcome), [("E020", None)])

    def test_min_reader_floor_is_t007(self) -> None:
        source = 'schema { min_reader = "9.0.0"\na = Int\n}\na = 1\n'
        outcome = evaluate_source(source, "floor", Engine(reader_version="1.4.0"))
        self.assertEqual(records(outcome), [("T007", None)])

    def test_schema_argument_expressions_see_the_root_scope(self) -> None:
        # SOLID-054: `default` (and every other argument expression)
        # resolves against the document root, not only `check`.
        source = "schema {\nx = Int\ny = Int(default = x + 1)\n}\nx = 1\n"
        outcome = evaluate_source(source, "arg-scope")
        self.assertEqual(to_json_value(outcome.value)["y"], 2)
        self.assertEqual(records(outcome), [("W005", "y")])
        ghost = "schema {\ny = Int(default = ghost + 1)\n}\n"
        outcome = evaluate_source(ghost, "arg-scope-ghost")
        codes = [code for code, _ in records(outcome)]
        # The unknown name is not silently resolved to root: it is W001,
        # or the arithmetic over its null fails closed with T001.
        self.assertTrue("W001" in codes or "T001" in codes, codes)

    def test_removed_in_uses_the_document_version_and_presence(self) -> None:
        # SOLID-053: the DOCUMENT schema version governs, and actual
        # presence is what triggers T008; the reader version never does.
        expired = (
            'schema {\nversion = "2.0.0"\na = Int(removed_in = "1.0.0")\n}\na = 1\n'
        )
        self.assertEqual(
            records(
                evaluate_source(expired, "removed", Engine(reader_version="1.4.0"))
            ),
            [("T008", "a")],
        )
        future = (
            'schema {\nversion = "1.0.0"\na = Int(removed_in = "2.0.0")\n}\na = 1\n'
        )
        self.assertEqual(records(evaluate_source(future, "removed-future")), [])
        absent = (
            'schema {\nversion = "2.0.0"\n'
            'a = Int(default = 1, deprecated = true, removed_in = "1.0.0")\n'
            "b = Int\n}\nb = 1\n"
        )
        self.assertEqual(
            records(evaluate_source(absent, "removed-absent", Engine(resilient=False))),
            [],
        )
        no_version = 'schema {\na = Int(removed_in = "1.0.0")\n}\na = 1\n'
        self.assertEqual(records(evaluate_source(no_version, "removed-no-version")), [])
        self.assertEqual(
            records(
                evaluate_source(
                    no_version, "removed-reader-only", Engine(reader_version="9.0.0")
                )
            ),
            [],
        )
        malformed = 'schema {\na = Int(removed_in = "1.x")\n}\na = 1\n'
        self.assertEqual(
            records(evaluate_source(malformed, "removed-bad")), [("E020", None)]
        )

    def test_removed_in_checks_nested_and_array_fields(self) -> None:
        source = (
            'schema {\nversion = "2.0.0"\n'
            't = Table { a = Int(removed_in = "1.0.0") }\n'
            'arr = Array<Table { a = Int(removed_in = "1.0.0") }>\n}\n'
            "t = { a = 1 }\narr = [{ a = 2 }]\n"
        )
        self.assertEqual(
            records(evaluate_source(source, "removed-nested")),
            [("T008", "t.a"), ("T008", "arr[0].a")],
        )


class IncludeModuleTests(unittest.TestCase):
    def _project(self, files: dict[str, str]):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        for name, text in files.items():
            (root / name).write_text(text, encoding="utf-8")
        return root

    def test_included_salt_matches_the_shipped_identity(self) -> None:
        root = self._project(
            {
                "lib.active": "y = 2\n",
                "main.active": (
                    'include "lib.active"\n'
                    's = secret("payload-secret")\n'
                    'b = blob("text/plain", "payload-secret")\n'
                ),
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(
            to_json_value(outcome.value)["b"]["$active.blob"]["hash"],
            "blake3:beeee5e4319b605b0e43a721405c31bc52571043f2abf47b5d2cc2eccd61c095",
        )

    def test_included_schema_applies_to_supplied_keys(self) -> None:
        root = self._project(
            {
                "lib.active": "schema {\n  a = Int\n}\n",
                "main.active": 'include "lib.active"\na = "x"\n',
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertIn(("T002", "a"), records(outcome))

    def test_equal_composites_in_two_includes_do_not_conflict(self) -> None:
        # SOLID-055: structural equality, not literal-only comparison.
        root = self._project(
            {
                "a.active": "arr = [1, 2]\nt = { x = 1 }\nd = 1500ms\n",
                "b.active": "arr = [1, 2]\nt = { x = 1 }\nd = 1500ms\n",
                "main.active": 'include "a.active"\ninclude "b.active"\n',
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(outcome.diagnostics, [])
        value = to_json_value(outcome.value)
        self.assertEqual(value["arr"], [1, 2])
        self.assertEqual(value["t"], {"x": 1})

    def test_different_composites_in_two_includes_conflict(self) -> None:
        root = self._project(
            {
                "a.active": "arr = [1, 2]\nd = 1500ms\n",
                "b.active": "arr = [1, 3]\nd = 2500ms\n",
                "main.active": 'include "a.active"\ninclude "b.active"\n',
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        codes = records(outcome)
        self.assertIn(("E046", "arr"), codes)
        self.assertIn(("E046", "d"), codes)

    def test_aliased_include_binds_the_root_directly(self) -> None:
        # SOLID-056: `alias.field` reaches the included field; the export
        # still nests the root under the alias key.
        root = self._project(
            {
                "lib.active": "x = 1\nnested = { y = 2 }\n",
                "main.active": (
                    'include "lib.active" as lib\nout = lib.x\nn = lib.nested.y\n'
                ),
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(outcome.diagnostics, [])
        value = to_json_value(outcome.value)
        self.assertEqual(value["out"], 1)
        self.assertEqual(value["n"], 2)
        self.assertEqual(value["lib"], {"x": 1, "nested": {"y": 2}})

    def test_two_aliases_for_one_include_resolve_independently(self) -> None:
        root = self._project(
            {
                "lib.active": "x = 1\n",
                "main.active": (
                    'include "lib.active" as a\n'
                    'include "lib.active" as b\n'
                    "first = a.x\nsecond = b.x\n"
                ),
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(outcome.diagnostics, [])
        value = to_json_value(outcome.value)
        self.assertEqual((value["first"], value["second"]), (1, 1))
        self.assertEqual(value["a"], {"x": 1})
        self.assertEqual(value["b"], {"x": 1})

    def test_an_alias_merges_with_a_local_table(self) -> None:
        # Rust parses `lib = { y = 9 }` as the merge target: local `y`
        # wins, the included `x`/`nested` are added, and `lib.x` resolves.
        root = self._project(
            {
                "lib.active": "x = 1\nnested = { y = 2 }\n",
                "main.active": (
                    'include "lib.active" as lib\n'
                    "lib = { y = 9 }\n"
                    "out = lib.y\nextra = lib.x\n"
                ),
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(outcome.diagnostics, [])
        value = to_json_value(outcome.value)
        self.assertEqual(value["out"], 9)
        self.assertEqual(value["extra"], 1)
        self.assertEqual(value["lib"], {"y": 9, "x": 1, "nested": {"y": 2}})

    def test_included_patch_applies(self) -> None:
        root = self._project(
            {
                "lib.active": '@patch("a", 5)\na = 1\n',
                "main.active": 'include "lib.active"\n',
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"a": 5})

    def test_private_include_is_referenceable_but_not_exported(self) -> None:
        root = self._project(
            {
                "vals.active": "a = 7\nb = 8\n",
                "main.active": 'include "vals.active" private\nx = a\n',
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"x": 7})

    def test_an_aliased_include_schema_reports_under_the_alias(self) -> None:
        root = self._project(
            {
                "lib.active": "schema {\n  a = Int\n}\n",
                "main.active": 'include "lib.active" as lib\nx = lib.a\n',
            }
        )
        outcome = evaluate_file(str(root / "main.active"))
        self.assertIn(("W001", "lib.a"), records(outcome))
        self.assertIn(("T004", "lib.a"), records(outcome))


class ComprehensionAndMergeTests(unittest.TestCase):
    """L-P12: array comprehensions and the `+` table union.

    The differential covers the corpus; these pin the clause spans, the
    binder shadowing, the static-source refusal classes, and the conflict
    record shape so a regression fails here first.
    """

    def test_expands_over_a_let_alias(self) -> None:
        outcome = evaluate_source(
            "let nums = [10, 20, 30]\nout = [ x + 1 for x in nums ]\n", "comp"
        )
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"out": [11, 21, 31]})

    def test_inline_source_and_nested_expansion(self) -> None:
        inline = evaluate_source("out = [ x * 2 for x in [1, 2, 3] ]\n", "comp")
        self.assertEqual(to_json_value(inline.value), {"out": [2, 4, 6]})
        nested = evaluate_source(
            "out = [ [ y for y in [1, 2] ] for x in [7, 8] ]\n", "comp"
        )
        self.assertEqual(to_json_value(nested.value), {"out": [[1, 2], [1, 2]]})

    def test_binder_shadows_a_let_of_the_same_name(self) -> None:
        outcome = evaluate_source("let x = 100\nout = [ x for x in [1, 2] ]\n", "comp")
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"out": [1, 2]})

    def test_material_element_exports_the_marker(self) -> None:
        outcome = evaluate_source(
            'out = [ secret("hunter2") for x in [1, 2] ]\n', "comp"
        )
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(
            to_json_value(outcome.value), {"out": ["***SECRET***", "***SECRET***"]}
        )

    def test_non_static_source_is_e050_at_the_clause(self) -> None:
        outcome = evaluate_source("nums = [1, 2]\nout = [ x for x in nums ]\n", "comp")
        self.assertIsNone(outcome.value)
        self.assertEqual(records(outcome), [("E050", None)])
        self.assertEqual(outcome.diagnostics[0].span.as_tuple(), (2, 11, 2, 14))

    def test_cyclic_sources_report_e051_at_the_clause(self) -> None:
        for source, span in [
            ("let a = a\nout = [ x for x in a ]\n", (2, 11, 2, 14)),
            ("let a = b\nlet b = a\nout = [ x for x in a ]\n", (3, 11, 3, 14)),
        ]:
            outcome = evaluate_source(source, "comp")
            self.assertIsNone(outcome.value)
            self.assertEqual(records(outcome), [("E051", None)])
            self.assertEqual(outcome.diagnostics[0].span.as_tuple(), span)

    def test_table_union_agrees_and_keeps_both_sides(self) -> None:
        outcome = evaluate_source(
            "let a = { x = 1 }\nlet b = { y = 2 }\nout = a + b\n", "merge"
        )
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"out": {"x": 1, "y": 2}})

    def test_table_union_conflict_is_e046_and_left_wins(self) -> None:
        outcome = evaluate_source(
            "let a = { x = 1 }\nlet b = { x = 2 }\nout = a + b\n", "merge"
        )
        self.assertEqual(records(outcome), [("E046", "x")])
        self.assertEqual(outcome.diagnostics[0].span.as_tuple(), (3, 9, 3, 10))
        self.assertEqual(to_json_value(outcome.value), {"out": {"x": 1}})

    def test_material_copies_never_agree_in_a_union(self) -> None:
        outcome = evaluate_source(
            'let s = secret("hunter2")\n'
            'let a = { x = "hunter2" }\n'
            'let b = { x = "hunter2" }\n'
            "out = a + b\n",
            "merge-material",
        )
        self.assertEqual(records(outcome), [("E046", "x")])
        self.assertEqual(to_json_value(outcome.value), {"out": {"x": "***SECRET***"}})

    def test_a_material_key_collapses_the_union_operand(self) -> None:
        outcome = evaluate_source(
            'let s = secret("hunter2")\n'
            "let a = { hunter2 = 1 }\n"
            "let b = { guess = 2 }\n"
            "out = a + b\n",
            "merge-key",
        )
        self.assertEqual(records(outcome), [("E046", None)])
        self.assertEqual(to_json_value(outcome.value), {"out": "***SECRET***"})

    def test_one_union_reports_the_smallest_conflict_path(self) -> None:
        outcome = evaluate_source(
            "let a = { b = 1, a = 1 }\nlet b = { b = 2, a = 2 }\nout = a + b\n",
            "merge-smallest",
        )
        self.assertEqual(records(outcome), [("E046", "a")])
        self.assertEqual(to_json_value(outcome.value), {"out": {"b": 1, "a": 1}})

    def test_an_enclosing_binder_source_is_not_static(self) -> None:
        outcome = evaluate_source(
            "let x = [9]\nout = [ [ y for y in x ] for x in [[1, 2]] ]\n", "comp"
        )
        self.assertIsNone(outcome.value)
        self.assertEqual(records(outcome), [("E050", None)])
        self.assertEqual(outcome.diagnostics[0].span.as_tuple(), (2, 13, 2, 16))

    def test_malformed_clauses_report_e002_at_the_clause_token(self) -> None:
        for source, span in [
            ("out = [ x in [1] ]\n", (1, 11, 1, 13)),
            ("out = [ x, y for y in [1] ]\n", (1, 14, 1, 17)),
            ("out = [ x for in [1] ]\n", (1, 15, 1, 17)),
        ]:
            outcome = evaluate_source(source, "comp")
            self.assertIsNone(outcome.value)
            self.assertEqual(records(outcome), [("E002", None)])
            self.assertEqual(outcome.diagnostics[0].span.as_tuple(), span)

    def test_a_binder_may_be_named_in(self) -> None:
        outcome = evaluate_source("out = [ in for in in [1, 2] ]\n", "comp")
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"out": [1, 2]})

    def test_structural_material_merges_as_opaque(self) -> None:
        # `n` feeds a secret locator, so a copy in a union is material and
        # never agrees in the shipped engine (round-14 review).
        outcome = evaluate_source(
            "n = 1\ns = secret(n)\na = { x = n }\nb = { x = n }\nout = a + b\n",
            "merge-structural",
        )
        self.assertEqual(records(outcome), [("E046", "x")])
        self.assertEqual(to_json_value(outcome.value)["out"], {"x": "***SECRET***"})

    def test_computed_secret_text_is_material(self) -> None:
        outcome = evaluate_source(
            'let t = secret("pre${1}")\n'
            'let a = { x = "pre1" }\n'
            'let b = { x = "pre1" }\n'
            "out = a + b\n",
            "merge-computed",
        )
        self.assertEqual(records(outcome), [("E046", "x")])
        self.assertEqual(to_json_value(outcome.value), {"out": {"x": "***SECRET***"}})

    def test_a_short_authored_secret_taints_a_blob(self) -> None:
        outcome = evaluate_source(
            'token = secret("Q")\nb = blob("text/plain", "prefixQsuffix")\n',
            "blob-short",
        )
        self.assertEqual(outcome.diagnostics, [])
        blob = to_json_value(outcome.value)["b"]["$active.blob"]
        self.assertEqual(blob["tainted"], True)

    def test_a_computed_secret_text_taints_a_blob(self) -> None:
        outcome = evaluate_source(
            'token = secret("p${1234}")\nb = blob("text/plain", "xxp1234yy")\n',
            "blob-computed",
        )
        self.assertEqual(outcome.diagnostics, [])
        blob = to_json_value(outcome.value)["b"]["$active.blob"]
        self.assertEqual(blob["tainted"], True)

    def test_quantity_locator_text_is_folded(self) -> None:
        # A quantity literal is its own node kind; the fold normalizes it
        # (bytes here) exactly as evaluation renders it (round-15 review).
        outcome = evaluate_source(
            'let t = secret("p${5.0MiB}")\n'
            'let a = { x = "p5242880" }\n'
            'let b = { x = "p5242880" }\n'
            "out = a + b\n",
            "merge-quantity",
        )
        self.assertEqual(records(outcome), [("E046", "x")])
        blob = evaluate_source(
            'token = secret("p${5.0MiB}")\nb = blob("text/plain", "xxp5242880yy")\n',
            "blob-quantity",
        )
        self.assertEqual(blob.diagnostics, [])
        self.assertEqual(
            to_json_value(blob.value)["b"]["$active.blob"]["tainted"], True
        )

    def test_constant_expression_locator_text_is_folded(self) -> None:
        for source, copy in [
            (
                (
                    'let t = secret("x${2 + 3}")\n'
                    'let a = { x = "x5" }\n'
                    'let b = { x = "x5" }\n'
                    "out = a + b\n"
                ),
                "x5",
            ),
            (
                (
                    'let t = secret("y${-5}")\n'
                    'let a = { x = "y-5" }\n'
                    'let b = { x = "y-5" }\n'
                    "out = a + b\n"
                ),
                "y-5",
            ),
        ]:
            outcome = evaluate_source(source, "merge-expr")
            self.assertEqual(records(outcome), [("E046", "x")], copy)
            self.assertEqual(
                to_json_value(outcome.value), {"out": {"x": "***SECRET***"}}
            )

    def test_a_bare_number_locator_does_not_redact_its_digits(self) -> None:
        outcome = evaluate_source('let s = secret(7)\nlabel = "7"\n', "num")
        self.assertEqual(outcome.diagnostics, [])
        self.assertEqual(to_json_value(outcome.value), {"label": "7"})

    def test_a_derived_value_from_a_locator_is_material(self) -> None:
        # The upward closure: a comparison that reads a locator-reachable
        # value is material, so two copies in a union conflict in the
        # shipped engine (round-15 review).
        outcome = evaluate_source(
            'pw = "hunter2"\nk = secret(pw)\nguess = pw == "hunter2"\n'
            "a = { x = guess }\nb = { x = guess }\nout = a + b\n",
            "merge-derived",
        )
        self.assertEqual(records(outcome), [("E046", "x")])
        self.assertEqual(to_json_value(outcome.value)["out"], {"x": "***SECRET***"})

    def test_an_environment_comparison_is_material(self) -> None:
        engine = Engine(env={"CHOICE": "foo"})
        outcome = evaluate_source(
            'choice = env.CHOICE\ntoken = secret("${choice == "foo"}")\n'
            'a = { x = "true" }\nb = { x = "true" }\nout = a + b\n',
            "merge-env",
            engine,
        )
        self.assertEqual(records(outcome), [("E046", "x")])
        blob = evaluate_source(
            'choice = env.CHOICE\ntoken = secret("${choice == "foo"}")\n'
            'b = blob("xxtrueyy", "true")\n',
            "blob-env",
            Engine(env={"CHOICE": "foo"}),
        )
        self.assertEqual(blob.diagnostics, [])
        self.assertEqual(
            to_json_value(blob.value)["b"]["$active.blob"]["tainted"], True
        )

    def test_half_away_quantity_rounding_matches_rust(self) -> None:
        # Rust rounds 0.5ms up (half away from zero); Python's round() is
        # banker's (round-15 review).
        rounded = evaluate_source('out = "d${0.5ms}"\n', "round")
        self.assertEqual(to_json_value(rounded.value), {"out": "d1ms"})
        folded = evaluate_source(
            'let t = secret("d${0.5ms}")\n'
            'let a = { x = "d1ms" }\n'
            'let b = { x = "d1ms" }\n'
            "out = a + b\n",
            "merge-round",
        )
        self.assertEqual(records(folded), [("E046", "x")])

    def test_extreme_quantity_rendering_matches_rust(self) -> None:
        # The largest bytes value saturates to i64::MAX, and the largest
        # float below 0.5 rounds down (round-16 review).
        huge = evaluate_source('out = "${20000000TiB}"\n', "huge")
        self.assertEqual(to_json_value(huge.value), {"out": "9223372036854775807"})
        below = evaluate_source('out = "${0.49999999999999994ms}"\n', "below")
        self.assertEqual(to_json_value(below.value), {"out": "0ms"})


class NumericParityTests(unittest.TestCase):
    """Round-18: exact numeric semantics shared with the Rust evaluator."""

    def test_exact_integer_and_duration_ordering(self) -> None:
        cases = [
            ("out = 9007199254740992 < 9007199254740993\n", True),
            ("out = 9007199254740993 > 9007199254740992.0\n", True),
            (
                "out = (9007199254740992ms + 1ms) > 9007199254740992ms\n",
                True,
            ),
        ]
        for source, expected in cases:
            outcome = evaluate_source(source, "order")
            self.assertEqual(outcome.diagnostics, [], source)
            self.assertEqual(to_json_value(outcome.value), {"out": expected}, source)

    def test_duration_scaling_and_division(self) -> None:
        cases = [
            ('out = "${1ms * 0.5}"\n', "1ms"),
            ('out = "${5ms / 2}"\n', "3ms"),
            ('out = "${2 * 1ms}"\n', "2ms"),
            (
                'out = "${(9007199254740992ms + 1ms) / 1ms}"\n',
                "9007199254740993",
            ),
            (
                'out = "${18446744073709551615ms / 1ms}"\n',
                "9223372036854775807",
            ),
        ]
        for source, expected in cases:
            outcome = evaluate_source(source, "dur")
            self.assertEqual(outcome.diagnostics, [], source)
            self.assertEqual(to_json_value(outcome.value), {"out": expected}, source)

    def test_duration_scaling_overflow_saturates_and_nan_is_t001(self) -> None:
        huge = evaluate_source(
            'out = "${18446744073709551615ms * 1.7976931348623157}"\n', "over"
        )
        self.assertEqual(huge.diagnostics, [])
        self.assertEqual(to_json_value(huge.value), {"out": "18446744073709551615ms"})
        negative = evaluate_source('out = "${1ms * -1}"\n', "neg")
        self.assertEqual([d.code for d in negative.diagnostics], ["T001"])

    def test_byte_negation_ties_and_saturation(self) -> None:
        cases = [
            ('out = "${-2.5B}"\n', "-3"),
            ('out = "${-0.5B}"\n', "-1"),
            ('out = "${-20000000TiB}"\n', "-9223372036854775807"),
        ]
        for source, expected in cases:
            outcome = evaluate_source(source, "bytes")
            self.assertEqual(outcome.diagnostics, [], source)
            self.assertEqual(to_json_value(outcome.value), {"out": expected}, source)

    def test_out_of_range_unit_literals_are_e023(self) -> None:
        huge = "9" * 400
        for suffix in (".0ms", ".0B", ".0Hz", ".0"):
            outcome = evaluate_source(f'out = "${{{huge}{suffix}}}"\n', "range")
            self.assertIsNone(outcome.value, suffix)
            self.assertEqual([d.code for d in outcome.diagnostics], ["E023"], suffix)

    def test_quantity_arithmetic_never_exports_infinity(self) -> None:
        huge = "1" + "0" * 308 + ".0"
        for expression in (f"{huge}Hz + {huge}Hz", f"{huge}Hz * 2"):
            outcome = evaluate_source(f'out = "${{{expression}}}"\n', "inf")
            self.assertIsNone(outcome.value, expression)
            self.assertEqual(
                [d.code for d in outcome.diagnostics], ["T001"], expression
            )

    def test_integer_millisecond_literals_are_exact(self) -> None:
        ordering = evaluate_source(
            "out = 9007199254740993ms > 9007199254740992ms\n", "exact"
        )
        self.assertEqual(ordering.diagnostics, [])
        self.assertEqual(to_json_value(ordering.value), {"out": True})
        rendered = evaluate_source('out = "${18446744073709551614ms}"\n', "exact")
        self.assertEqual(
            to_json_value(rendered.value), {"out": "18446744073709551614ms"}
        )

    def test_only_milliseconds_use_the_u64_integer_range(self) -> None:
        for suffix in ("B", "Hz", "s"):
            outcome = evaluate_source(f"out = 9223372036854775808{suffix}\n", "range")
            self.assertIsNone(outcome.value, suffix)
            self.assertEqual([d.code for d in outcome.diagnostics], ["E023"], suffix)

    def test_finite_quantity_literal_overflow_is_t001(self) -> None:
        huge = "1" + "0" * 308 + ".0"
        outcome = evaluate_source(f"out = {huge}GHz\n", "overflow")
        self.assertIsNone(outcome.value)
        self.assertEqual([d.code for d in outcome.diagnostics], ["T001"])

    def test_negation_of_affine_and_log_quantities(self) -> None:
        cases = [
            ('out = "${-3dB}"\n', "-3dB"),
            ('out = "${-0K}"\n', "0K"),
            ('out = "${-0.0Hz}"\n', "0Hz"),
            ('out = "${0.0Hz * -1}"\n', "0Hz"),
        ]
        for source, expected in cases:
            outcome = evaluate_source(source, "neg")
            self.assertEqual(outcome.diagnostics, [], source)
            self.assertEqual(to_json_value(outcome.value), {"out": expected}, source)


class DifferentialSchemaTests(unittest.TestCase):
    """Round-18: the harness refuses to certify incomplete vectors."""

    def test_an_mc_record_missing_projections_fails(self) -> None:
        import diff

        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "mc.jsonl"
            dump.write_text(
                json.dumps(
                    {
                        "family": 0,
                        "case": 0,
                        "source": "out = 1\n",
                        "ok": True,
                        "codes": [],
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            passed, total, failures = diff.run_mc(dump)
        self.assertEqual((passed, total), (0, 1))
        self.assertTrue(failures)

    def test_a_complete_mc_record_passes(self) -> None:
        import diff

        source = "out = 1\n"
        outcome = evaluate_source(source, "mc-0-0")
        record = {
            "family": 0,
            "case": 0,
            "source": source,
            "ok": True,
            "codes": [],
            "diag_records": [],
            "content_hash": content_hash(outcome.value, seeds=outcome.seeds),
            "value": to_json_value(outcome.value, seeds=outcome.seeds),
        }
        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "mc.jsonl"
            dump.write_text(json.dumps(record) + "\n", encoding="utf-8")
            passed, total, failures = diff.run_mc(dump)
        self.assertEqual((passed, total, failures), (1, 1, []))

    def test_a_failed_mc_record_requires_explicit_nulls(self) -> None:
        import diff

        source = "out = [1,\n"
        outcome = evaluate_source(source, "mc-0-1")
        self.assertIsNone(outcome.value)
        record = {
            "family": 0,
            "case": 1,
            "source": source,
            "ok": False,
            "codes": [d.code for d in outcome.diagnostics],
            "messages": [d.message for d in outcome.diagnostics],
            "diag_records": diff.diag_records(outcome),
            "content_hash": None,
            "value": None,
        }
        for drop in (None, "content_hash", "value"):
            candidate = dict(record)
            if drop is not None:
                del candidate[drop]
            with tempfile.TemporaryDirectory() as tmp:
                dump = Path(tmp) / "mc.jsonl"
                dump.write_text(json.dumps(candidate) + "\n", encoding="utf-8")
                passed, total, failures = diff.run_mc(dump)
            expected = 1 if drop is None else 0
            self.assertEqual(passed, expected, drop)
            self.assertEqual(total, 1)
            if drop is not None:
                self.assertTrue(failures)

    def test_json_equality_is_type_strict(self) -> None:
        import diff

        self.assertFalse(diff.json_equal(True, 1))
        self.assertFalse(diff.json_equal(1, 1.0))
        self.assertFalse(diff.json_equal({"a": True}, {"a": 1}))
        self.assertFalse(diff.json_equal([1, 2], [1, 2.0]))
        self.assertTrue(diff.json_equal(1, 1))
        self.assertTrue(diff.json_equal({"a": [1]}, {"a": [1]}))

    def test_leak_reports_never_disclose_the_seed(self) -> None:
        import diff

        failures = diff.scan_dump_messages(
            "case", {"messages": ["prefix Q suffix"]}, {"Q"}
        )
        self.assertTrue(failures)
        self.assertTrue(all("Q" not in failure for failure in failures))

        from active_ref.diag import Diagnostic
        from active_ref.eval import Outcome

        outcome = Outcome(
            None,
            [Diagnostic("E001", "error", "problem", path="path-Q")],
            {"Q"},
        )
        failures = diff.scan_leaks("case", outcome)
        self.assertTrue(failures)
        self.assertTrue(all("Q" not in failure for failure in failures))


if __name__ == "__main__":
    unittest.main()
