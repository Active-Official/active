"""Type stubs for the Active Python binding (Phase A, PROPOSAL §1.2).

Mirrors bindings/python/active.py exactly: same public functions,
classes, methods, and signatures. test_active.py::test_stub_matches_runtime
pins the mapping (names, arity, and defaults); keep both files in sync.
"""

from pathlib import Path


ABI_MAJOR: int
MAX_INPUT_BYTES: int


def default_wasm_path() -> Path: ...


class ActiveError(Exception): ...


class Diagnostic:
    code: str
    message: str
    line: int | None
    column: int | None
    end_line: int | None
    end_column: int | None
    severity: str | None
    def __init__(
        self,
        code: str,
        message: str,
        line: int | None = None,
        column: int | None = None,
        end_line: int | None = None,
        end_column: int | None = None,
        severity: str | None = None,
    ) -> None: ...
    def span(self) -> tuple[int, int, int, int] | None: ...


class Module:
    def __init__(self, wasm_path: Path | str | None = None) -> None: ...
    def __enter__(self) -> Module: ...
    def __exit__(self, *exc: object) -> None: ...
    def close(self) -> None: ...
    def wall_supported(self) -> bool: ...
    def check(
        self,
        source: str,
        budget: dict | None = None,
        *,
        clock_epoch_s: int | None = None,
    ) -> list[Diagnostic]: ...
    def validate(
        self,
        source: str,
        budget: dict | None = None,
        *,
        clock_epoch_s: int | None = None,
    ) -> list[Diagnostic]: ...
    def eval(
        self, source: str, *, clock_epoch_s: int | None = None
    ) -> dict: ...
    def eval_resilient(
        self, source: str, *, clock_epoch_s: int | None = None
    ) -> tuple[dict | None, list[Diagnostic]]: ...
