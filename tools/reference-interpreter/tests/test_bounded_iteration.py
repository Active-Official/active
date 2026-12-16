"""L-P15 bounded-iteration fixtures: the six spec examples and 0176.

Run from the repository root:
    python -m unittest tools/reference-interpreter/tests/test_bounded_iteration.py
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from active_ref.api import evaluate_file, evaluate_source
from active_ref.export import to_json_value

ROOT = Path(__file__).resolve().parents[3]
DIRECT = "comprehension recursion through binding 'xs' is forbidden (E061)"


def codes(outcome) -> list[str]:
    return [diag.code for diag in outcome.diagnostics]


class BoundedIterationTests(unittest.TestCase):
    def test_ex1_direct_recursion_names_the_binding(self) -> None:
        outcome = evaluate_source("let xs = [xs for x in [1]]\n", "ex1")
        self.assertEqual(codes(outcome), ["E061"])
        self.assertIsNone(outcome.value)
        self.assertEqual(outcome.diagnostics[0].message, DIRECT)

    def test_ex2_indirect_recursion_names_the_binding(self) -> None:
        outcome = evaluate_source(
            "let ys = xs\nlet xs = [ys for x in [1]]\n", "ex2"
        )
        self.assertEqual(codes(outcome), ["E061"])
        self.assertIsNone(outcome.value)

    def test_ex3_nested_outer_result_refuses(self) -> None:
        outcome = evaluate_source(
            "let xs = [[xs for y in [1]] for x in [1]]\n", "ex3"
        )
        self.assertEqual(codes(outcome), ["E061"])
        self.assertIsNone(outcome.value)

    def test_ex4_nested_outer_binder_passes(self) -> None:
        outcome = evaluate_source(
            "out = [[x + y for y in [10]] for x in [1, 2]]\n", "ex4"
        )
        self.assertEqual(codes(outcome), [])
        self.assertEqual(to_json_value(outcome.value)["out"], [[11], [12]])

    def test_ex5_binder_shadows_the_result_name(self) -> None:
        outcome = evaluate_source(
            "let x = [x for x in [1]]\nout = x\n", "ex5"
        )
        self.assertEqual(codes(outcome), [])
        self.assertEqual(to_json_value(outcome.value)["out"], [1])

    def test_ex6_binder_does_not_shadow_the_source(self) -> None:
        outcome = evaluate_source(
            "let x = [1, 2]\nout = [x for x in x]\n", "ex6"
        )
        self.assertEqual(codes(outcome), [])
        self.assertEqual(to_json_value(outcome.value)["out"], [1, 2])

    def test_0176_sidecar_path_refuses_e061(self) -> None:
        path = ROOT / "conformance" / "cases" / "0176-comprehension-recursion.active"
        outcome = evaluate_file(str(path))
        self.assertEqual(codes(outcome), ["E061"])
        self.assertIsNone(outcome.value)
        self.assertEqual(outcome.diagnostics[0].message, DIRECT)


if __name__ == "__main__":
    unittest.main()