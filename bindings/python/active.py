"""Active Python binding, WASM-first (CHECKLIST 1.004-1.006).

Zero native compilation: the binding drives the zero-import
``active_wasm.wasm`` module through wasmtime and exposes the agent-loop
surface with opaque handles, an ABI major gate, and Allocator Model A
(the module's ``active_free`` frees everything the module allocated).

Ownership rules: a ``Module`` owns one instantiated evaluator confined to
the creating thread. One module per thread; never share a module across
threads, locking or not — the engine state is thread-confined by
construction. Use it as a context manager or call ``close()`` explicitly.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import wasmtime

ABI_MAJOR = 1

# LANG-C-003: the parser's input-bytes bound (spec/budgets.md §1). The
# binding measures before it encodes/allocates so an oversized source is
# refused without materialising it; the core still enforces the same cap
# with E029 for every other embedding.
MAX_INPUT_BYTES = 4 * 1024 * 1024


def _binding_version() -> str:
    """Distribution version for release-asset URLs. Reads the installed
    package metadata when available so the hint can never drift from
    the shipped version; falls back to the workspace version in-repo."""
    try:
        from importlib.metadata import version

        return version("active-lang")
    except Exception:
        return "1.4.0"


class ActiveError(Exception):
    """Any failure surfaced by the Active module or the binding."""


class Diagnostic:
    """One structured diagnostic from an evaluation envelope.

    ``message`` is the full diagnostics text (kept for prose readers);
    ``line``/``column``/``end_line``/``end_column`` carry the structured
    span when the core attributed one (None when spanless), and
    ``severity`` is the core severity string (error/warning/info/hint).
    """

    def __init__(
        self,
        code: str,
        message: str,
        line: int | None = None,
        column: int | None = None,
        end_line: int | None = None,
        end_column: int | None = None,
        severity: str | None = None,
    ) -> None:
        self.code = code
        self.message = message
        self.line = line
        self.column = column
        self.end_line = end_line
        self.end_column = end_column
        self.severity = severity

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Diagnostic({self.code}: {self.message[:80]})"

    def span(self) -> tuple[int, int, int, int] | None:
        """Structured span tuple, or None when the core left it spanless.

        Only complete spans are returned: a partial span (any slot
        missing) degrades to None rather than a tuple containing None,
        which callers treat identically to spanless.
        """
        parts = (self.line, self.column, self.end_line, self.end_column)
        if any(p is None for p in parts):
            return None
        return (self.line, self.column, self.end_line, self.end_column)  # type: ignore[return-value]


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def default_wasm_path() -> Path:
    """Resolve the evaluator WASM module for installed-package use.

    Order: ``$ACTIVE_WASM_PATH`` first, then a bundled
    ``active_wasm.wasm`` next to this file (placed there by
    ``packaging/fetch-wasm.py`` when the distributable is built),
    then the in-repo debug/release build (development). Packaged
    installs never depend on the repo target directory.
    """
    env = os.environ.get("ACTIVE_WASM_PATH")
    if env:
        return Path(env)
    bundled = Path(__file__).resolve().parent / "active_wasm.wasm"
    if bundled.is_file():
        return bundled
    return (
        _repo_root()
        / "target"
        / "wasm32-unknown-unknown"
        / "release"
        / "active_wasm.wasm"
    )


class Module:
    """One instantiated Active evaluator (opaque handle, do not share threads)."""

    def __init__(self, wasm_path: Path | str | None = None) -> None:
        path = Path(wasm_path) if wasm_path is not None else default_wasm_path()
        if not path.is_file():
            raise ActiveError(
                f"wasm module not found: {path} "
                "(pass wasm_path=..., set ACTIVE_WASM_PATH, or place "
                "active_wasm.wasm next to the package — see packaging/fetch-wasm.py "
                "or the release asset at "
                f"https://github.com/Active-Official/active/releases/tag/v{_binding_version()})"
            )
        self._store = wasmtime.Store()
        module = wasmtime.Module.from_file(self._store.engine, str(path))
        instance = wasmtime.Instance(self._store, module, [])
        exports = {e[0]: e[1] for e in instance.exports(self._store).items()}
        for name in (
            "active_alloc",
            "active_eval_json",
            "active_free",
            "active_abi_version",
        ):
            if name not in exports:
                raise ActiveError(f"module missing export: {name}")
        self._alloc = exports["active_alloc"]
        self._eval = exports["active_eval_json"]
        # Optional: a module built before the budget surface still works
        # for the default path; a budget call fails loudly instead of
        # ignoring the budget.
        self._eval_budget = exports.get("active_eval_json_budget")
        # L-P63: optional deterministic-clock export (same loud-failure
        # rule as the budget surface when a clock call is made).
        self._eval_options = exports.get("active_eval_json_options")
        self._free = exports["active_free"]
        self._mem = instance.exports(self._store)["memory"]
        major = exports["active_abi_version"](self._store)
        if major != ABI_MAJOR:
            raise ActiveError(
                f"ABI major mismatch: module reports {major}, "
                f"binding expects {ABI_MAJOR}"
            )
        self._closed = False
        self._wall_supported: bool | None = None

    def __enter__(self) -> Module:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._closed = True

    def _write(self, data: bytes) -> tuple[int, int]:
        if self._closed:
            raise ActiveError("module is closed")
        ptr = self._alloc(self._store, len(data))
        if not ptr:
            # A null allocation (transport cap or OOM) must never reach
            # `write`: that dereferences null. Fail as the binding's own
            # error, not a host crash.
            raise ActiveError(
                f"allocation failed for {len(data)} bytes "
                "(the WASM transport cap is 64 MiB)"
            )
        self._mem.write(self._store, data, ptr)
        return ptr, len(data)

    @staticmethod
    def _encode_source(source: str) -> bytes:
        """UTF-8 source bytes, refused before encoding if over E029's cap.

        UTF-8 is never shorter than the character count, so the cheap
        character check rejects an unbounded input without encoding it;
        the byte check then catches a multibyte source between those
        bounds. No allocation happens before either check.
        """
        if len(source) > MAX_INPUT_BYTES:
            raise ActiveError(
                f"parse budget exceeded: input is at least {len(source)} "
                f"bytes; the limit is {MAX_INPUT_BYTES}"
            )
        data = source.encode("utf-8")
        if len(data) > MAX_INPUT_BYTES:
            raise ActiveError(
                f"parse budget exceeded: input is {len(data)} bytes; "
                f"the limit is {MAX_INPUT_BYTES}"
            )
        return data

    def _read(self, ptr: int, size: int) -> bytes:
        # wasmtime read(store, start, stop) returns the byte range.
        try:
            return bytes(self._mem.read(self._store, ptr, ptr + size))
        except Exception as e:
            raise ActiveError(f"memory read failed: {e}") from e

    def _u32(self, ptr: int) -> int:
        try:
            return int.from_bytes(self._read(ptr, 4), "little")
        except ActiveError:
            raise
        except Exception as e:
            raise ActiveError(f"length slot unreadable: {e}") from e

    def _call_eval(self, source: str) -> dict:
        src = self._encode_source(source)
        # Pointers start null so the finally below frees exactly what was
        # allocated: if _write raises (closed module), there is no module
        # allocation to free and no UnboundLocalError masks the real error.
        sptr: int | None = None
        sn: int = 0
        slot: int | None = None
        res: int = 0
        env_len: int = 0
        try:
            sptr, sn = self._write(src)
            slot, _ = self._write(b"\x00" * 4)
            try:
                res = self._eval(self._store, sptr, sn, slot)
            except Exception as e:
                # wasmtime traps (OOM, stack exhaustion) surface as the
                # binding's own error type, never a bare host exception.
                raise ActiveError(f"evaluation trapped: {e}") from e
            try:
                env_len = self._u32(slot)
                raw = self._read(res, env_len)
            finally:
                # Registry-backed free is size-agnostic; a zero length
                # here only means the length slot itself was unreadable.
                self._free(self._store, res, env_len)
            try:
                env = json.loads(raw)
            except Exception as e:
                raise ActiveError(f"envelope is not JSON: {e}") from e
            if not isinstance(env, dict):
                raise ActiveError("envelope is not an object")
            self._wall_supported = env.get("wall_supported") is True
            return env
        finally:
            if sptr is not None:
                self._free(self._store, sptr, sn)
            if slot is not None:
                self._free(self._store, slot, 4)

    def wall_supported(self) -> bool:
        """Whether this embedding enforces a wall-clock deadline.

        ``False`` on wasm32: the module has no monotonic clock, so the
        wall-clock budget is not enforced and runs are bounded by the
        count and size budgets only. The value comes from the engine's
        own envelope, not a host guess; a module that omits it reads as
        ``False`` (never claim a deadline the module did not report).
        Hosts that need a hard timeout run the module under one.
        """
        if self._wall_supported is None:
            self._call_eval("")
        return bool(self._wall_supported)

    def _call_eval_budget(self, source: str, budget: dict) -> dict:
        """Evaluate with a host budget object through the WASM export.

        The payload is the seven-field budget object; a missing field (or
        an explicit 0) is the shipped default and ``"unlimited"`` is the
        disabled sentinel, exactly as the core resolves it. A malformed
        budget comes back as a BAD_ARGUMENT envelope, not a host error.
        """
        if self._eval_budget is None:
            raise ActiveError(
                "module predates budget validation "
                "(missing active_eval_json_budget); rebuild active_wasm.wasm"
            )
        src = self._encode_source(source)
        payload = json.dumps(budget, separators=(",", ":")).encode("utf-8")
        sptr: int | None = None
        sn: int = 0
        bptr: int | None = None
        bn: int = 0
        slot: int | None = None
        res: int = 0
        env_len: int = 0
        try:
            sptr, sn = self._write(src)
            bptr, bn = self._write(payload)
            slot, _ = self._write(b"\x00" * 4)
            try:
                res = self._eval_budget(self._store, sptr, sn, bptr, bn, slot)
            except Exception as e:
                raise ActiveError(f"evaluation trapped: {e}") from e
            try:
                env_len = self._u32(slot)
                raw = self._read(res, env_len)
            finally:
                self._free(self._store, res, env_len)
            try:
                env = json.loads(raw)
            except Exception as e:
                raise ActiveError(f"envelope is not JSON: {e}") from e
            if not isinstance(env, dict):
                raise ActiveError("envelope is not an object")
            self._wall_supported = env.get("wall_supported") is True
            return env
        finally:
            if sptr is not None:
                self._free(self._store, sptr, sn)
            if bptr is not None:
                self._free(self._store, bptr, bn)
            if slot is not None:
                self._free(self._store, slot, 4)

    def _call_eval_options(self, source: str, options: dict) -> dict:
        """Evaluate with a JSON options object through the WASM export.

        `options` admits `pure` (bool), `caps` (string), `budget` (the
        seven-field object), and `at` (epoch seconds, an integer in the
        admitted window). A malformed object comes back as a
        BAD_ARGUMENT envelope, not a host error.
        """
        if self._eval_options is None:
            raise ActiveError(
                "module predates the deterministic clock "
                "(missing active_eval_json_options); rebuild active_wasm.wasm"
            )
        src = self._encode_source(source)
        payload = json.dumps(options, separators=(",", ":")).encode("utf-8")
        sptr: int | None = None
        sn: int = 0
        optr: int | None = None
        on: int = 0
        slot: int | None = None
        res: int = 0
        env_len: int = 0
        try:
            sptr, sn = self._write(src)
            optr, on = self._write(payload)
            slot, _ = self._write(b"\x00" * 4)
            try:
                res = self._eval_options(self._store, sptr, sn, optr, on, slot)
            except Exception as e:
                raise ActiveError(f"evaluation trapped: {e}") from e
            try:
                env_len = self._u32(slot)
                raw = self._read(res, env_len)
            finally:
                self._free(self._store, res, env_len)
            try:
                env = json.loads(raw)
            except Exception as e:
                raise ActiveError(f"envelope is not JSON: {e}") from e
            if not isinstance(env, dict):
                raise ActiveError("envelope is not an object")
            self._wall_supported = env.get("wall_supported") is True
            return env
        finally:
            if sptr is not None:
                self._free(self._store, sptr, sn)
            if optr is not None:
                self._free(self._store, optr, on)
            if slot is not None:
                self._free(self._store, slot, 4)

    @staticmethod
    def _validate_clock_epoch_s(clock_epoch_s: object) -> int | None:
        """Validate the optional L-P63 clock argument before allocation.

        ``None`` means no clock. A bool or non-int is TypeError; an
        out-of-window integer is ValueError.
        """
        if clock_epoch_s is None:
            return None
        if isinstance(clock_epoch_s, bool) or not isinstance(clock_epoch_s, int):
            raise TypeError("clock_epoch_s must be an int or None")
        if clock_epoch_s < -62135596800 or clock_epoch_s > 253402300799:
            raise ValueError(
                "clock_epoch_s must be in [-62135596800, 253402300799]"
            )
        return clock_epoch_s

    def _call_eval_with(
        self, source: str, budget: dict | None, clock_epoch_s: int | None
    ) -> dict:
        """Dispatch one evaluation to the legacy or options export (C19).

        ``clock_epoch_s is None`` uses the legacy export (missing
        ``active_eval_json_options`` is not an error). A declared clock
        validates type/window first (before allocation), then requires
        the options export (missing = ActiveError naming
        ``active_eval_json_options``), never falling back to clockless.
        """
        validated = self._validate_clock_epoch_s(clock_epoch_s)
        if validated is None:
            if budget is None:
                return self._call_eval(source)
            return self._call_eval_budget(source, budget)
        if self._eval_options is None:
            raise ActiveError(
                "module predates the deterministic clock "
                "(missing active_eval_json_options); rebuild active_wasm.wasm"
            )
        options: dict = {"clock_epoch_s": validated}
        if budget is not None:
            options["budget"] = budget
        return self._call_eval_options(source, options)

    def check(
        self,
        source: str,
        budget: dict | None = None,
        *,
        clock_epoch_s: int | None = None,
    ) -> list[Diagnostic]:
        """Parse and evaluate; return structured diagnostics (empty if clean).

        The module runs the hermetic engine (resilient default), so this
        surfaces errors and repair warnings alike. One Diagnostic per
        envelope item, in core order (no dedup: recovery can legitimately
        repeat a code, and strict hosts compare the full list). Fail closed:
        an envelope without items is a version-skewed module, never a
        clean bill — returning [] here would be a false clean. An optional
        budget object is forwarded to the engine (see ``validate``).
        ``clock_epoch_s`` declares the deterministic instant (L-P63): None
        uses the legacy export, a value is validated before allocation and
        forwarded through ``active_eval_json_options``.
        """
        env = self._call_eval_with(source, budget, clock_epoch_s)
        return self._diagnostics(env)

    def _diagnostics(self, env: dict) -> list[Diagnostic]:
        """Structured diagnostics from one envelope (shared by check and
        the repair entry point)."""
        if not isinstance(env.get("items"), list):
            raise ActiveError("envelope without items: rebuild active_wasm.wasm")
        text = env.get("diagnostics", "") or ""
        out = []
        for item in env["items"]:
            if not isinstance(item, dict) or not item.get("code"):
                # A code-less item is envelope corruption, not a clean
                # diagnostic: fail closed instead of emitting an empty code.
                raise ActiveError("envelope item without code")
            span = item.get("span")
            if span is not None and not isinstance(span, dict):
                raise ActiveError("envelope item with bad span")
            span = span or {}
            out.append(
                Diagnostic(
                    item["code"],
                    item.get("message") or text,
                    line=span.get("line"),
                    column=span.get("column"),
                    end_line=span.get("end_line"),
                    end_column=span.get("end_column"),
                    severity=item.get("severity"),
                )
            )
        return out

    def validate(
        self,
        source: str,
        budget: dict | None = None,
        *,
        clock_epoch_s: int | None = None,
    ) -> list[Diagnostic]:
        """Validation step of the agent loop: the hermetic verdict.

        Returns the same structured diagnostics as check(): on this
        embedding the hermetic engine validates during evaluation, so
        check (diagnose) and validate (verify) share one verdict path
        and must always agree — the differential harness pins that.

        An optional ``budget`` object carries the seven engine ceilings
        (``max_nodes``, ``max_depth``, ``max_array_len``, ``max_keys``,
        ``max_wall_ms``, ``max_value_size``, ``max_total_value_size``).
        A missing field (or an explicit 0) is the shipped default;
        ``"unlimited"`` is the disabled sentinel. A malformed budget is
        refused as a BAD_ARGUMENT diagnostic, never ignored.

        Budgets, three layers, all fail-closed:
        * iteration budget: enforced by the caller (reference loops pass
          max_iters and stop on stuck codes);
        * engine budgets: the hermetic engine ships hard defaults
          (nodes, depth, array length, and wall clock); the count and
          size ceilings refuse instead of truncating. On this WASM
          (wasm32) embedding the wall-clock deadline is NOT enforced:
          the module has no monotonic clock and its envelope reports
          ``wall_supported = false`` (see ``wall_supported()``). Runs
          are bounded by the count and size budgets only; hosts that
          need a hard timeout run the module under one;
        * the optional per-call ``budget`` above, forwarded to the same
          engine (the C ABI surface exposes the same ceilings natively).
        """
        return self.check(source, budget, clock_epoch_s=clock_epoch_s)

    def eval(self, source: str, *, clock_epoch_s: int | None = None) -> dict:
        """Evaluate and return the redacted JSON value (raises on refusal).

        A malformed ok:true envelope (missing or non-dict value) raises
        instead of returning a plausible-looking empty dict.
        """
        env = self._call_eval_with(source, None, clock_epoch_s)
        if not env.get("ok", False):
            raise ActiveError(f"refused: {env.get('diagnostics', '')[:200]}")
        value = env.get("json")
        if not isinstance(value, dict):
            raise ActiveError("envelope ok without a JSON object value")
        return value

    def eval_resilient(
        self, source: str, *, clock_epoch_s: int | None = None
    ) -> tuple[dict | None, list[Diagnostic]]:
        """Repair-path evaluation: the best-effort tree plus diagnostics.

        The envelope's ``ok`` flag stays the verdict: an error-severity
        diagnostic still means refusal, and this entry never reports
        success. Repair loops need the engine's tree anyway to re-emit and
        re-check it, so this returns ``(value, diagnostics)`` even when the
        verdict is a refusal. ``value`` is ``None`` when the engine produced
        no object tree at all (a parse failure), which callers treat as
        unrepairable.
        """
        env = self._call_eval_with(source, None, clock_epoch_s)
        value = env.get("json")
        if not isinstance(value, dict):
            value = None
        return value, self._diagnostics(env)
