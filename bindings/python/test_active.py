"""Conformance-facing tests for the Python binding (CHECKLIST 1.006).

Drives the shipped wasmtime path on the real module: ABI gate, eval value,
units refusal with a stable code, secret redaction, and determinism.
Run from the repo root: ``python bindings/python/test_active.py``.
Prints unittest's ``OK`` on success (the harness tally).
"""

import ast
import inspect
import json
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from active import MAX_INPUT_BYTES, ActiveError, Module


def _norm(text: str) -> str:
    return "".join(text.split())


def _ann(node: ast.expr | None) -> str | None:
    return None if node is None else _norm(ast.unparse(node))


def _default(node: ast.expr | None) -> str | None:
    return None if node is None else _norm(ast.unparse(node))


def _stub_params(fn: ast.FunctionDef) -> list[tuple]:
    args = fn.args
    pos = list(getattr(args, "posonlyargs", [])) + list(args.args)
    defaults: list[ast.expr | None] = [None] * (len(pos) - len(args.defaults)) + list(
        args.defaults
    )
    if pos and pos[0].arg in ("self", "cls"):
        pos = pos[1:]
        defaults = defaults[1:]
    out: list[tuple] = []
    for arg, default in zip(pos, defaults):
        out.append((arg.arg, "pos", _ann(arg.annotation), _default(default)))
    if args.vararg is not None:
        out.append((args.vararg.arg, "vararg", _ann(args.vararg.annotation), None))
    for arg, default in zip(args.kwonlyargs, args.kw_defaults):
        out.append((arg.arg, "kwonly", _ann(arg.annotation), _default(default)))
    if args.kwarg is not None:
        out.append((args.kwarg.arg, "kwarg", _ann(args.kwarg.annotation), None))
    return out


_KIND = {
    inspect.Parameter.POSITIONAL_ONLY: "pos",
    inspect.Parameter.POSITIONAL_OR_KEYWORD: "pos",
    inspect.Parameter.VAR_POSITIONAL: "vararg",
    inspect.Parameter.KEYWORD_ONLY: "kwonly",
    inspect.Parameter.VAR_KEYWORD: "kwarg",
}


def _runtime_params(fn: object) -> list[tuple]:
    out: list[tuple] = []
    for param in inspect.signature(fn).parameters.values():
        if param.name in ("self", "cls"):
            continue
        ann = param.annotation
        if ann is inspect.Parameter.empty:
            normalized_ann = None
        elif isinstance(ann, str):
            normalized_ann = _norm(ann)
        else:
            normalized_ann = _norm(str(ann))
        if param.default is inspect.Parameter.empty:
            normalized_default = None
        else:
            normalized_default = _norm(repr(param.default))
        out.append((param.name, _KIND[param.kind], normalized_ann, normalized_default))
    return out


def _runtime_return(fn: object) -> str | None:
    ann = inspect.signature(fn).return_annotation
    if ann is inspect.Signature.empty:
        return None
    return _norm(ann if isinstance(ann, str) else str(ann))


def _stub_mismatches(stub_text: str, runtime: object) -> list[str]:
    """Every way the stub disagrees with the shipped runtime API.

    Names, parameter names, parameter kinds, annotations, defaults, and
    return annotations all count. An empty list means the stub mirrors
    the runtime.
    """
    tree = ast.parse(stub_text)
    stub_funcs: dict[str, ast.FunctionDef] = {}
    stub_classes: dict[str, dict[str, ast.FunctionDef]] = {}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            stub_funcs[node.name] = node
        elif isinstance(node, ast.ClassDef):
            stub_classes[node.name] = {
                sub.name: sub for sub in node.body if isinstance(sub, ast.FunctionDef)
            }

    runtime_funcs = {
        name: obj
        for name, obj in vars(runtime).items()
        if inspect.isfunction(obj) and not name.startswith("_")
    }
    problems: list[str] = []
    if set(stub_funcs) != set(runtime_funcs):
        problems.append(
            f"module-level drift: stub {sorted(stub_funcs)} != runtime {sorted(runtime_funcs)}"
        )
    for name in sorted(set(stub_funcs) & set(runtime_funcs)):
        fn = runtime_funcs[name]
        if _stub_params(stub_funcs[name]) != _runtime_params(fn):
            problems.append(
                f"{name}: stub params {_stub_params(stub_funcs[name])} != "
                f"runtime {_runtime_params(fn)}"
            )
        if _ann(stub_funcs[name].returns) != _runtime_return(fn):
            problems.append(
                f"{name}: stub return {_ann(stub_funcs[name].returns)} != "
                f"runtime {_runtime_return(fn)}"
            )

    for cls_name, methods in stub_classes.items():
        runtime_cls = getattr(runtime, cls_name, None)
        if runtime_cls is None:
            problems.append(f"{cls_name}: declared in the stub, missing at runtime")
            continue
        if not methods:
            # Marker classes (e.g. ActiveError) declare no surface of
            # their own; inherited BaseException descriptors are not API.
            continue
        runtime_methods = {
            name
            for name, obj in inspect.getmembers(
                runtime_cls,
                predicate=lambda m: (
                    inspect.isfunction(m) or inspect.ismethoddescriptor(m)
                ),
            )
        }
        plain = {name for name in runtime_methods if not name.startswith("_")}
        extra = plain - set(methods)
        if extra:
            problems.append(
                f"{cls_name}: runtime methods absent from the stub: {sorted(extra)}"
            )
        for name, node in methods.items():
            target = getattr(runtime_cls, name, None)
            if target is None:
                problems.append(
                    f"{cls_name}.{name}: declared in the stub, missing at runtime"
                )
                continue
            if _stub_params(node) != _runtime_params(target):
                problems.append(
                    f"{cls_name}.{name}: stub params {_stub_params(node)} != "
                    f"runtime {_runtime_params(target)}"
                )
            if _ann(node.returns) != _runtime_return(target):
                problems.append(
                    f"{cls_name}.{name}: stub return {_ann(node.returns)} != "
                    f"runtime {_runtime_return(target)}"
                )
    return problems


class BindingTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = Module()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mod.close()

    def test_eval_value(self) -> None:
        self.assertEqual(self.mod.eval("port = 8080\n"), {"port": 8080})

    def test_clock_epoch_s_overloads(self) -> None:
        # L-P63: clock_epoch_s supplies clock.now; None uses the legacy
        # export; bool/non-int is TypeError and out-of-window ValueError
        # before allocation; a missing clock is E056.
        value = self.mod.eval("a = clock.now\n", clock_epoch_s=1796688000)
        self.assertEqual(value, {"a": {"$active.instant": {"epoch_s": 1796688000}}})
        self.assertEqual(
            self.mod.check("a = clock.now\n", clock_epoch_s=1796688000), []
        )
        with self.assertRaises(ActiveError) as ctx:
            self.mod.eval("a = clock.now\n")
        self.assertIn("E056", str(ctx.exception))
        self.assertTrue(
            any(d.code == "E056" for d in self.mod.check("a = clock.now\n"))
        )
        for bad in (True, False, "100", 1.5, 100.0):
            with self.assertRaises(TypeError):
                self.mod.check("a = 1\n", clock_epoch_s=bad)
        for bad in (253402300800, -62135596801):
            with self.assertRaises(ValueError):
                self.mod.eval("a = 1\n", clock_epoch_s=bad)
        self.assertEqual(
            self.mod.validate("a = clock.now\n", clock_epoch_s=0), []
        )
        value, diags = self.mod.eval_resilient(
            "a = clock.now\n", clock_epoch_s=0
        )
        self.assertEqual(value, {"a": {"$active.instant": {"epoch_s": 0}}})
        self.assertEqual(diags, [])
        print("clock_gate_precedence_matrix#py-clock-epoch-s ok")

    def test_wall_clock_is_reported_not_claimed(self) -> None:
        # wasm32 has no monotonic clock: the engine reports
        # wall_supported=false and the binding surfaces it, so a host does
        # not rely on a deadline this embedding cannot enforce.
        self.assertFalse(self.mod.wall_supported())

    def test_validate_with_budget_is_forwarded(self) -> None:
        # Tier-1 validate-with-budget: the budget reaches the engine. A
        # tight node ceiling refuses with X001, the sentinel disables it,
        # and an unknown field is a BAD_ARGUMENT diagnostic (never a
        # silent default).
        tight = self.mod.validate("port = 8080\n", {"max_nodes": 1})
        self.assertTrue(
            any(d.code == "X001" for d in tight),
            f"a tight node budget must refuse with X001: {tight}",
        )
        self.assertEqual(
            self.mod.validate("port = 8080\n", {"max_nodes": "unlimited"}),
            [],
        )
        bad = self.mod.validate("port = 8080\n", {"nope": 1})
        self.assertTrue(
            any(d.code == "BAD_ARGUMENT" for d in bad),
            f"an unknown budget field must be refused: {bad}",
        )

    def test_oversized_source_is_refused_before_allocation(self) -> None:
        # SOLID-081: the cap is checked before encoding/allocation. One
        # byte over is refused; exactly at the cap and the empty document
        # are accepted. A multibyte source between the character and byte
        # bounds is caught by the byte check.
        with self.assertRaises(ActiveError) as ctx:
            Module._encode_source("a" * (MAX_INPUT_BYTES + 1))
        self.assertIn("parse budget exceeded", str(ctx.exception))
        with self.assertRaises(ActiveError) as ctx:
            Module._encode_source("\u00e9" * (MAX_INPUT_BYTES // 2 + 1))
        self.assertIn("parse budget exceeded", str(ctx.exception))
        self.assertEqual(
            len(Module._encode_source("a" * MAX_INPUT_BYTES)), MAX_INPUT_BYTES
        )
        self.assertEqual(Module._encode_source(""), b"")

    def test_a_null_allocation_raises_instead_of_writing(self) -> None:
        # SOLID-081: a null allocator result must never be written
        # through; the binding raises its own error.
        mod = Module()
        try:
            mod._alloc = lambda store, size: 0
            with self.assertRaises(ActiveError) as ctx:
                mod._write(b"x")
            self.assertIn("allocation failed", str(ctx.exception))
        finally:
            mod.close()

    def test_empty_source_is_accepted(self) -> None:
        self.assertEqual(self.mod.check(""), [])

    def test_check_clean(self) -> None:
        self.assertEqual(self.mod.check('country = "NO"\n'), [])

    def test_units_refused_with_code(self) -> None:
        diags = self.mod.check("timeout = 5s + 512MiB\n")
        self.assertTrue(any(d.code == "T001" for d in diags))
        with self.assertRaises(ActiveError):
            self.mod.eval("timeout = 5s + 512MiB\n")

    def test_eval_resilient_carries_the_tree_without_claiming_success(self) -> None:
        # The repair entry point keeps the verdict honest (eval still
        # refuses) while handing a repair loop the engine's best-effort
        # tree plus diagnostics. A parse failure has no tree at all.
        t003 = (
            "schema = {\n"
            '  contact = String(format = "email"),\n'
            "}\n"
            'contact = "not-an-email"\n'
        )
        value, diags = self.mod.eval_resilient(t003)
        self.assertIsInstance(value, dict)
        self.assertTrue(any(d.code == "T003" for d in diags))
        with self.assertRaises(ActiveError):
            self.mod.eval(t003)
        clean_value, clean_diags = self.mod.eval_resilient("port = 8080\n")
        self.assertEqual(clean_value, {"port": 8080})
        self.assertEqual(clean_diags, [])
        broken_value, broken_diags = self.mod.eval_resilient("[unclosed\n")
        self.assertIsNone(broken_value)
        self.assertTrue(broken_diags)

    def test_check_carries_structured_spans(self) -> None:
        diags = self.mod.check("timeout = 5s + 512MiB\n")
        self.assertEqual(len(diags), 1)
        d = diags[0]
        self.assertEqual(d.code, "T001")
        self.assertEqual(d.severity, "error")
        self.assertEqual(d.span(), (1, 14, 1, 15))
        self.assertEqual(self.mod.check("port = 8080\n"), [])

    def test_secret_redacted(self) -> None:
        value = self.mod.eval('token = secret("hunter2")\n[out]\npass = token\n')
        # Parent-scope resolution (spec §2.4) makes `pass` a real reference
        # to the root secret, so it redacts rather than reading null.
        self.assertEqual(
            value, {"token": "***SECRET***", "out": {"pass": "***SECRET***"}}
        )
        self.assertNotIn("hunter2", json.dumps(value))
        diags = self.mod.check('token = secret("hunter2")\n[out]\nv = token + 1\n')
        self.assertTrue(diags, "expected a diagnostic")
        for d in diags:
            self.assertNotIn("hunter2", d.message)
        # Refusal paths must not leak either: messages and raised errors
        # carry codes and generic text only, never the secret.
        with self.assertRaises(ActiveError) as ctx:
            self.mod.eval('token = secret("hunter2")\n[out]\npass = token + 1\n')
        self.assertNotIn("hunter2", str(ctx.exception))

    def test_deterministic(self) -> None:
        src = "let x = 1 + 2\n[out]\nv = x * 3\n"
        self.assertEqual(self.mod.eval(src), self.mod.eval(src))

    def test_validate_agrees_with_check(self) -> None:
        # The validation step shares check's hermetic verdict path: same
        # codes, spans, severities, and per-item messages on every input,
        # clean or not. The differential harness pins cross-embedding
        # agreement; this pins the two entry points against each other.
        cases = [
            "port = 8080\n",
            "timeout = 5s + 512MiB\n",
            'token = secret("hunter2")\n[out]\npass = token\n',
            "[unclosed\n",
        ]
        keyed = lambda ds: [(d.code, d.span(), d.severity, d.message) for d in ds]
        for src in cases:
            self.assertEqual(
                keyed(self.mod.validate(src)),
                keyed(self.mod.check(src)),
                f"validate/check diverge on {src!r}",
            )

    def test_closed_module_fails_closed(self) -> None:
        # Using a module after close() raises ActiveError on every entry
        # point: never an UnboundLocalError, bare host exception, or a
        # plausible-looking empty result.
        mod = Module()
        mod.close()
        for op in (
            lambda: mod.check("port = 1\n"),
            lambda: mod.validate("port = 1\n"),
            lambda: mod.eval("port = 1\n"),
        ):
            with self.assertRaises(ActiveError):
                op()

    def test_stub_matches_runtime(self) -> None:
        # The .pyi stub must mirror the shipped API exactly: same public
        # functions, same classes, same method names, and the same
        # parameter names, kinds, annotations, defaults, and return
        # annotations. A stale stub, a dropped default, or a signature
        # change fails here.
        import active as runtime

        stub_path = Path(__file__).resolve().parent / "active.pyi"
        self.assertTrue(stub_path.is_file(), "active.pyi missing")
        problems = _stub_mismatches(stub_path.read_text(encoding="utf-8"), runtime)
        self.assertEqual(problems, [], "\n".join(problems))
        self.assertIn("default_wasm_path", stub_path.read_text(encoding="utf-8"))
        self.assertIn("span", dir(runtime.Diagnostic))

    def test_stub_drift_is_caught(self) -> None:
        # Negative control for the gate: a single changed default in an
        # otherwise exact stub must be reported. Without this, the gate's
        # sensitivity itself would be unproven.
        import active as runtime

        stub_path = Path(__file__).resolve().parent / "active.pyi"
        stub_text = stub_path.read_text(encoding="utf-8")
        drifted = stub_text.replace(
            "wasm_path: Path | str | None = None",
            'wasm_path: Path | str | None = "drift"',
            1,
        )
        self.assertNotEqual(drifted, stub_text, "the drift fixture did not apply")
        problems = _stub_mismatches(drifted, runtime)
        self.assertTrue(
            any("wasm_path" in problem for problem in problems),
            f"a changed default escaped the gate: {problems}",
        )

    def test_wasm_resolution_prefers_env_then_bundled(self) -> None:
        import active as runtime

        real = runtime.default_wasm_path()
        self.assertTrue(Path(real).is_file(), real)
        # $ACTIVE_WASM_PATH wins over every default.
        old = os.environ.get("ACTIVE_WASM_PATH")
        os.environ["ACTIVE_WASM_PATH"] = str(real)
        try:
            self.assertEqual(runtime.default_wasm_path(), Path(str(real)))
            with runtime.Module():
                pass
        finally:
            if old is None:
                del os.environ["ACTIVE_WASM_PATH"]
            else:
                os.environ["ACTIVE_WASM_PATH"] = old
        # A bogus explicit path fails closed with acquisition guidance.
        with self.assertRaises(ActiveError) as ctx:
            Module("/nonexistent/active_wasm.wasm")
        self.assertIn("ACTIVE_WASM_PATH", str(ctx.exception))


if __name__ == "__main__":
    unittest.main(verbosity=2)
