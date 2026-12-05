"""Evaluator: values, units, names, profiles, patches, budgets (L-P37).

Implements the shipped semantics the approved design and Bud's gap
decisions specify. The oracle is written from the spec; composite
equality is structural, matching the Rust evaluator.
"""

from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

from blake3 import blake3

from .desugar import ComprehensionRefusal, expand_comprehensions
from .diag import Diagnostic, Span
from .model import Blob, Module, Node, Value
from .units import (
    I64_MAX,
    I64_MIN,
    U64_MAX,
    _round_half_away,
    affine_or_log,
    canonicalize,
    format_amount,
    same_dimension,
)

# Rust's root-schema check diagnostic cap (validate.rs): 1,024 T009
# records, then one W019 notice (SOLID-060).
MAX_CHECK_DIAGNOSTICS = 1024


class EvalError(Exception):
    def __init__(
        self,
        code: str,
        message: str,
        span: Span | None = None,
        path: str | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.message = message
        self.span = span
        self.path = path


def type_name(value: Value) -> str:
    if value.kind == "quantity":
        return f"quantity:{value.unit.suffix}"
    return {
        "null": "null",
        "bool": "bool",
        "int": "int",
        "float": "float",
        "string": "string",
        "duration": "duration",
        "array": "array",
        "table": "table",
        "secret": "secret",
        "blob": "blob",
    }.get(value.kind, value.kind)


def _clamp_i64(n: int) -> int:
    return max(I64_MIN, min(I64_MAX, n))


def _clamp_u64(n: int) -> int:
    return max(0, min(U64_MAX, n))


def _float_result(value: float) -> Value:
    if not math.isfinite(value):
        raise EvalError("T001", "non-finite float result")
    return Value.floating(value)


def value_eq(a: Value, b: Value) -> bool:
    # Structural equality (spec 3.3). An explicit worklist mirrors the
    # Rust evaluator: arrays compare element-wise, tables compare their
    # key sets and values independent of insertion order, and every
    # scalar kind must match. Secrets and blobs never compare equal.
    work = [(a, b)]
    while work:
        x, y = work.pop()
        if x.kind != y.kind:
            return False
        if x.kind == "null":
            continue
        if (
            x.kind == "bool"
            or x.kind == "int"
            or x.kind == "float"
            or x.kind == "string"
            or x.kind == "duration"
        ):
            if x.data != y.data:
                return False
        elif x.kind == "quantity":
            if x.data != y.data or x.unit != y.unit:
                return False
        elif x.kind == "array":
            if len(x.data) != len(y.data):
                return False
            work.extend(zip(x.data, y.data))
        elif x.kind == "table":
            if x.data.keys() != y.data.keys():
                return False
            work.extend((value, y.data[key]) for key, value in x.data.items())
        else:
            return False
    return True


@dataclass
class Budget:
    max_nodes: int = 100_000
    max_depth: int = 256
    max_array_len: int = 100_000
    max_keys: int = 100_000
    max_value_size: int = 10_000_000
    max_total_value_size: int = 100_000_000
    max_wall_ms: int = 100

    def unlimited(self) -> Budget:
        return Budget(U64_MAX, U64_MAX, U64_MAX, U64_MAX, U64_MAX, U64_MAX, 0)

    @staticmethod
    def trusted() -> Budget:
        # Mirror `active-core::Budget::trusted()` (MC engine), wall limit
        # disabled as the MC dump sets UNLIMITED.
        return Budget(
            10_000_000,
            2_048,
            10_000_000,
            10_000_000,
            1_000_000_000,
            10_000_000_000,
            0,
        )


@dataclass
class Engine:
    resilient: bool = True
    profile_override: str | None = None
    budget: Budget = field(default_factory=Budget)
    env: dict[str, str | None] = field(default_factory=dict)
    pure: bool = False
    materialise_blobs: bool = False
    reader_version: str | None = None
    blob_salt: bytes | None = None
    mode_override: str | None = None


@dataclass
class Outcome:
    value: Value | None
    diagnostics: list[Diagnostic]
    seeds: set[str] = field(default_factory=set)


class Evaluator:
    def __init__(self, module: Module, engine: Engine):
        self.module = module
        self.engine = engine
        self.values: dict[int, Value] = {}
        self.visiting: set[int] = set()
        self.diagnostics: list[Diagnostic] = list(module.diagnostics)
        self.seeds: set[str] = set()
        self.nodes_visited = 0
        self.total_size = 0
        self.constants: dict[str, Value] = {}
        # L-P35 authority gate: the set this receiver granted for the
        # document. It defaults to the held set (all five) and is replaced
        # by `_authority_gate` on the pre-transform root when the envelope
        # declares a narrower set. `_envelope_check` compares the evaluated
        # declaration against it (the "changed after evaluation" rule).
        self.granted: frozenset[str] = _HELD_AUTHORITIES

    # -- entry ------------------------------------------------------------
    def run(self) -> Outcome:
        self._pure_check()
        # G02 phase order (matches the shipped engine): reader floors
        # refuse before the graph walk; the cycle check precedes the
        # static shape budgets (G16).
        self._reader_checks()
        # L-P12: expand comprehensions before the cycle check and the
        # walk, exactly like the shipped engine. A refused source is fatal
        # (E050/E051) and is attributed to the `for` clause.
        try:
            expand_comprehensions(self.module)
        except ComprehensionRefusal as refusal:
            raise EvalError(refusal.code, refusal.message, refusal.span) from None
        self._cycle_check()
        self._static_budgets()
        root = self.module.root
        value = self.eval_node(root)
        # Every profile evaluates, selected or not (spec §3.5): an error in
        # an unselected branch still refuses the document.
        for profile_node in self.module.profiles.values():
            self.eval_node(profile_node)
        self._mode(value)
        if self.module.mode == "data":
            self._progressive_warnings()
            # L-P35: the shipped engine runs the authority gate before the
            # walk, reading the source envelope. The oracle has no separate
            # source pass, so it runs the gate on the pre-transform root:
            # a profile or patch that rewrites `envelope.capabilities` is
            # then caught by the "changed after evaluation" rule in
            # `_envelope_check`, exactly as the shipped post-eval check
            # catches it.
            self.granted = self._authority_gate(value)
        value = self._apply_profile(value)
        value = self._apply_patches(value)
        value = self._validate(value)
        value = self._checks(value)
        value = self._constraints(value)
        self._envelope_check(value)
        # Accountant after defaults and checks: fills are real growth.
        self._check_result(value)
        # Export-side seeds (exact-match strings/keys and substring text).
        self.seeds.update(self._secret_literals())
        return Outcome(value, self.diagnostics, self.seeds)

    def _pure_check(self) -> None:
        if not self.engine.pure:
            return
        if self.engine.profile_override is not None:
            raise EvalError("E047", "pure evaluation refused a profile override")
        if any(stmt.pin is None for stmt in self.module.includes):
            raise EvalError("E047", "pure evaluation refused an unpinned include")
        for node in self.module.nodes:
            if node.kind == "env":
                raise EvalError(
                    "E047",
                    f"pure evaluation refused an env read: '{node.name}'",
                    node.span,
                )

    def _reader_checks(self) -> None:
        reader = self.engine.reader_version or "1.4.0"
        floor = getattr(self.module, "schema_min_reader", None)
        if floor and not _version_at_least(reader, floor):
            raise EvalError("T007", f"document requires reader {floor}")
        # `removed_in` is checked against the DOCUMENT schema version and
        # actual presence during validation (spec/schema-evolution.md §1);
        # the reader version governs only the reader floor above.

    def _checks(self, value: Value) -> Value:
        if self.module.schema is None:
            return value
        # Checks see the FINAL tree: profile/patch/default results replace
        # the cached root-key values before the predicates run.
        if value.kind == "table":
            root_fields = self.module.get(self.module.root).fields
            for key, final in value.data.items():
                node_id = root_fields.get(key)
                if node_id is not None:
                    self.values[node_id] = final
        emitted = 0

        def report(message: str, span: object) -> bool:
            """Append one T009, or W019 once the 1,024 cap is reached.

            Returns False when the cap stops the walk, matching Rust's
            `MAX_CHECK_DIAGNOSTICS` (SOLID-060).
            """
            nonlocal emitted
            if emitted >= MAX_CHECK_DIAGNOSTICS:
                self.diagnostics.append(
                    Diagnostic(
                        "W019",
                        "warning",
                        "check diagnostics truncated at 1024",
                        span=span,
                    )
                )
                return False
            self.diagnostics.append(Diagnostic("T009", "error", message, span=span))
            emitted += 1
            return True

        for name, expr in self.module.schema.checks:
            span = self.module.check_spans.get(expr)
            try:
                result = self.eval_node(expr)
            except EvalError:
                if not report(f"check '{name}' could not be evaluated", span):
                    return value
                continue
            if result.kind != "bool":
                if not report(f"check '{name}' must evaluate to a boolean", span):
                    return value
            elif not result.data:
                if not report(f"check '{name}' failed", span):
                    return value
        return value

    def _payload_material(self, value: Value) -> bool:
        seeds = self._secret_literals()

        def walk(current: Value) -> bool:
            if current.kind == "secret" or current.material:
                return True
            if current.kind == "blob":
                return current.data.tainted or self._material_tainted(
                    current.data.media_type, seeds
                )
            if current.kind == "string":
                return self._material_tainted(current.data, seeds)
            if current.kind == "table":
                for key, item in current.data.items():
                    if self._material_tainted(key, seeds) or walk(item):
                        return True
                return False
            if current.kind == "array":
                return any(walk(item) for item in current.data)
            return False

        return walk(value)

    def _span(self, path: str):
        return self.module.value_spans.get(path)

    def _constraints(self, value: Value) -> Value:
        if not self.module.constraints:
            return value
        from .parser import parse

        for path, source, span in self.module.constraints:
            target = value
            for segment in path.split("."):
                if target.kind != "table" or segment not in target.data:
                    target = None
                    break
                target = target.data[segment]
            try:
                synthetic = parse("__constraint = " + source + "\n", "__constraint")
                evaluator = Evaluator(synthetic, self.engine)
                evaluator.constants = (
                    {name: item for name, item in value.data.items()}
                    if value.kind == "table"
                    else {}
                )
                if target is not None:
                    evaluator.constants["value"] = target
                node_id = synthetic.get(synthetic.root).fields["__constraint"]
                result = evaluator.eval_node(node_id)
            except Exception:  # noqa: BLE001 - any predicate failure is T006
                result = None
            if result is None or result.kind != "bool" or not result.data:
                from .export import MARKER, _redact_text

                seeds = sorted(
                    {seed for seed in self._secret_literals() if seed},
                    key=lambda s: len(s.encode("utf-8")),
                    reverse=True,
                )
                rendered = _redact_text(source, seeds)
                if any(
                    len(seed.encode("utf-8")) >= 4 and seed in source for seed in seeds
                ):
                    rendered = MARKER
                self.diagnostics.append(
                    Diagnostic(
                        "T006",
                        "error",
                        f"constraint violation at '{path}': {rendered} does not hold",
                        path=path,
                        span=span,
                    )
                )
        return value

    def _bound_hash(
        self, payload: Value | None, tainted: bool, capability: str | None
    ) -> str:
        import hashlib
        import json

        budget = self.engine.budget
        defaults = Budget()
        pick = lambda used, default: default if used == 0 else used
        object_value = {
            "active.envelope": 2,
            "tainted": tainted,
            "mode": self.module.mode,
            "budget": {
                "nodes": pick(budget.max_nodes, defaults.max_nodes),
                "depth": pick(budget.max_depth, defaults.max_depth),
                "array_len": pick(budget.max_array_len, defaults.max_array_len),
                "keys": pick(budget.max_keys, defaults.max_keys),
                "wall_ms": pick(budget.max_wall_ms, defaults.max_wall_ms),
                "value_size": pick(budget.max_value_size, defaults.max_value_size),
                "total_size": pick(
                    budget.max_total_value_size, defaults.max_total_value_size
                ),
            },
            "value": _hash_projection(payload, self.seeds)
            if payload is not None
            else None,
        }
        if capability is not None:
            object_value["capability"] = capability
        version = getattr(self.module, "schema_version", None)
        if version is not None:
            object_value["schema_version"] = version
        profile = self.engine.profile_override
        if profile is None:
            root = self.module.get(self.module.root)
            selector = (
                root.fields.get("active_profile") if root.kind == "table" else None
            )
            if selector is not None:
                selected = self.values.get(selector)
                if selected is not None and self._selector_is_material(
                    selected, selector
                ):
                    raise EvalError(
                        "E027",
                        "active_profile selector is material; refusing to choose a profile",
                        self.module.get(selector).span,
                    )
                if selected is not None and selected.kind == "string":
                    profile = selected.data
        if profile is not None:
            object_value["profile"] = profile
        canonical = json.dumps(
            object_value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def _authority_gate(self, value: Value) -> frozenset[str]:
        """L-P35 review M4: the pre-walk authority gate.

        Mirrors `active-core::eval::evaluate_walk`: the evaluated envelope
        of a Data document may declare a `capabilities` subset of the held
        set. The declaration shape is refused E042 before the authority
        checks (the shipped gate calls `declared_capabilities` first), the
        declaration must be a subset of the held set and include
        `evaluate`, and a document that reads the environment or a secret
        literal must include `read-secrets`. Returns the granted set (the
        declared set, or the held set when the envelope declares none).
        """
        held = _HELD_AUTHORITIES
        if value.kind != "table":
            return held
        envelope = value.data.get("envelope")
        if envelope is None or envelope.kind != "table":
            return held
        declared = envelope.data.get("capabilities")
        if declared is None:
            return held
        version = envelope.data.get("version")
        if version is not None and version.kind == "string":
            major = version.data.split(".")[0]
            if major == "1":
                # The source gate (and the catalog's "shape defects use
                # E042 on both sides of the walk") makes a capability set
                # on a v1 envelope an E042 capability-shape defect
                # (SOLID-062). Receipt/sender stay E033 at the source gate.
                raise EvalError(
                    "E042",
                    "a v1 envelope cannot carry capabilities",
                    path="envelope.capabilities",
                )
        if declared.kind != "array" or any(
            item.kind != "string" for item in declared.data
        ):
            raise EvalError(
                "E042",
                "capabilities must be an array of strings",
                path="envelope.capabilities",
            )
        names = [item.data for item in declared.data]
        if len(names) != len(set(names)) or any(
            name not in _AUTHORITIES for name in names
        ):
            raise EvalError(
                "E042",
                "capabilities contain an unknown or duplicate name",
                path="envelope.capabilities",
            )
        granted = frozenset(names)
        missing = granted - held
        if missing:
            raise EvalError(
                "E049",
                f"capability '{sorted(missing)[0]}' is not held by this receiver",
            )
        if "evaluate" not in granted:
            raise EvalError(
                "E049", "capability 'evaluate' is not granted for this document"
            )
        if "read-secrets" not in granted:
            for node in self.module.nodes:
                if node.kind in ("env", "secret"):
                    raise EvalError(
                        "E049",
                        "capability 'read-secrets' is not granted for this document",
                        span=node.span,
                    )
        return granted

    def _envelope_check(self, value: Value) -> None:
        # The envelope contract is a Data-mode surface (spec/mode.md), and
        # every refusal is fatal in the shipped engine (a failed envelope
        # has no tree), so these raise instead of collecting.
        if self.module.mode != "data" or value.kind != "table":
            return
        caps = value.data.get("active_capabilities")
        if caps is not None:
            if caps.kind != "array" or any(item.kind != "string" for item in caps.data):
                raise EvalError(
                    "E025",
                    "active_capabilities must be strings",
                    self._span("active_capabilities"),
                    path="active_capabilities",
                )
            for item in caps.data:
                if item.data not in _KNOWN_CAPABILITIES:
                    raise EvalError(
                        "E034",
                        f"capability '{item.data}' is not offered by this host",
                        path="active_capabilities",
                    )
        envelope = value.data.get("envelope")
        if envelope is None:
            return
        if envelope.kind != "table":
            raise EvalError(
                "E033",
                "envelope must be a table",
                self._span("envelope"),
                path="envelope",
            )
        version = envelope.data.get("version")
        if version is None or version.kind != "string":
            raise EvalError(
                "E033",
                "envelope version is malformed",
                self._span("envelope.version"),
                path="envelope.version",
            )
        if _semver(version.data) is None:
            raise EvalError(
                "E033",
                "envelope version is malformed",
                self._span("envelope.version"),
                path="envelope.version",
            )
        major = version.data.split(".")[0]
        if major not in ("1", "2"):
            raise EvalError(
                "E033",
                f"unknown envelope major '{major}'",
                self._span("envelope.version"),
                path="envelope.version",
            )
        resolved_profile = None
        declared_caps = None
        if major == "2":
            # L-P35: `profile` is the wire name, `capability` the legacy
            # alias; both present must agree (E043).
            profile_node = envelope.data.get("profile")
            capability_node = envelope.data.get("capability")
            if (
                profile_node is not None
                and (
                    profile_node.kind != "string" or profile_node.data not in _PROFILES
                )
            ) or (
                capability_node is not None
                and (
                    capability_node.kind != "string"
                    or capability_node.data not in _PROFILES
                )
            ):
                raise EvalError(
                    "E043",
                    "envelope.profile must be strict, data, agent, or trusted",
                    path="envelope.profile",
                )
            if profile_node is not None and capability_node is not None:
                if profile_node.data != capability_node.data:
                    raise EvalError(
                        "E043",
                        "envelope.profile and legacy capability disagree",
                        path="envelope.profile",
                    )
            resolved = profile_node if profile_node is not None else capability_node
            # The `profile is required` refusal is deferred past the
            # attenuation block: the shipped engine only reaches it in its
            # post-evaluation `v2_budget_profile`, which runs after
            # `check_attenuation` and the result checks. So a v2 envelope
            # that omits `profile` *and* carries a bad attenuation is E042,
            # not E043 (review M4, ordering alignment).
            resolved_profile = resolved.data if resolved is not None else None
            caps_node = envelope.data.get("capabilities")
            if caps_node is not None:
                if caps_node.kind != "array" or any(
                    item.kind != "string" for item in caps_node.data
                ):
                    raise EvalError(
                        "E042",
                        "capabilities must be an array of strings",
                        path="envelope.capabilities",
                    )
                names = [item.data for item in caps_node.data]
                if len(names) != len(set(names)) or any(
                    name not in _AUTHORITIES for name in names
                ):
                    raise EvalError(
                        "E042",
                        "capabilities contain an unknown or duplicate name",
                        path="envelope.capabilities",
                    )
                declared_caps = names
                # L-P35 review M4: post-evaluation authority checks. Rust's
                # `check_attenuation` re-reads the evaluated `capabilities`
                # and refuses a set the receiver does not hold or one that
                # differs from the set the gate granted on the source
                # envelope (a profile or patch widened or rewrote it).
                if not set(declared_caps).issubset(_HELD_AUTHORITIES):
                    raise EvalError(
                        "E049",
                        "capabilities are not held by this receiver",
                        path="envelope.capabilities",
                    )
                if frozenset(declared_caps) != self.granted:
                    raise EvalError(
                        "E049",
                        "capabilities changed after evaluation",
                        path="envelope.capabilities",
                    )
            receipt = envelope.data.get("receipt")
            if receipt is None or receipt.kind != "table":
                raise EvalError(
                    "E042",
                    "envelope v2 requires a receipt",
                    path="envelope.receipt",
                )
            outcome = receipt.data.get("outcome")
            if (
                outcome is None
                or outcome.kind != "string"
                or outcome.data
                not in (
                    "clean",
                    "failed",
                )
            ):
                raise EvalError(
                    "E042",
                    "receipt.outcome must be clean or failed",
                    path="envelope.receipt.outcome",
                )
            if outcome.data == "failed":
                failure = receipt.data.get("failure_class")
                if (
                    failure is None
                    or failure.kind != "string"
                    or failure.data not in ("parse", "budget", "validation", "other")
                ):
                    raise EvalError(
                        "E042",
                        "receipt.failure_class is required on a failed outcome",
                        path="envelope.receipt.failure_class",
                    )
            else:
                mode = receipt.data.get("mode")
                if (
                    mode is None
                    or mode.kind != "string"
                    or mode.data
                    not in (
                        "config",
                        "data",
                    )
                ):
                    raise EvalError(
                        "E042",
                        "a clean receipt must carry its mode",
                        path="envelope.receipt.mode",
                    )
                budget_table = receipt.data.get("budget")
                limits = (
                    "nodes",
                    "depth",
                    "array_len",
                    "keys",
                    "wall_ms",
                    "value_size",
                    "total_size",
                )
                if (
                    budget_table is None
                    or budget_table.kind != "table"
                    or not all(
                        key in budget_table.data
                        and budget_table.data[key].kind == "int"
                        and budget_table.data[key].data > 0
                        for key in limits
                    )
                ):
                    raise EvalError(
                        "E042",
                        "a clean receipt must carry its seven positive budget limits",
                        path="envelope.receipt.budget",
                    )
            sender = envelope.data.get("sender")
            if sender is not None:
                if sender.kind != "table":
                    raise EvalError(
                        "E043",
                        "envelope.sender must be a table",
                        path="envelope.sender",
                    )
                sender_id = sender.data.get("id")
                if (
                    sender_id is None
                    or sender_id.kind != "string"
                    or not sender_id.data
                ):
                    raise EvalError(
                        "E043",
                        "envelope.sender.id must be a non-empty string",
                        path="envelope.sender.id",
                    )
                key = sender.data.get("key")
                signature = sender.data.get("signature")
                if (key is None) != (signature is None):
                    raise EvalError(
                        "E043",
                        "sender key and signature are given together",
                        path="envelope.sender",
                    )
                if signature is not None and (
                    signature.kind != "string"
                    or len(signature.data) != 128
                    or any(
                        char not in "0123456789abcdefABCDEF" for char in signature.data
                    )
                ):
                    raise EvalError(
                        "E043",
                        "sender signature must be 128 hex characters",
                        path="envelope.sender.signature",
                    )
        # Rust's source gate (`check_v2`) requires a clean v2 envelope to
        # carry a well-formed `result` and a matching `receipt.result`
        # before evaluation runs at all: a missing pair is E042, a
        # malformed envelope result is E043, a malformed receipt result is
        # E042 (review M4 ordering alignment). The post-evaluation E044
        # bound check below then compares the digest.
        if major == "2" and outcome.data == "clean":
            gate_result = envelope.data.get("result")
            gate_receipt_result = receipt.data.get("result")
            if gate_result is not None and (
                gate_result.kind != "string" or not _is_sha256(gate_result.data)
            ):
                raise EvalError(
                    "E043",
                    "envelope.result must be `sha256:<64 hex>`",
                    path="envelope.result",
                )
            if gate_receipt_result is not None and (
                gate_receipt_result.kind != "string"
                or not _is_sha256(gate_receipt_result.data)
            ):
                raise EvalError(
                    "E042",
                    "envelope.receipt.result must be `sha256:<64 hex>`",
                    path="envelope.receipt.result",
                )
            if gate_result is None or gate_receipt_result is None:
                raise EvalError(
                    "E042",
                    "a clean v2 envelope must carry `result` and `receipt.result`",
                    path="envelope.result",
                )
            if gate_result.data != gate_receipt_result.data:
                raise EvalError(
                    "E042",
                    "envelope.result and envelope.receipt.result must be equal",
                    path="envelope.result",
                )
        if major != "2":
            if envelope.data.get("capabilities") is not None:
                raise EvalError(
                    "E042",
                    "a v1 envelope cannot carry capabilities",
                    path="envelope.capabilities",
                )
            if (
                envelope.data.get("receipt") is not None
                or envelope.data.get("sender") is not None
            ):
                raise EvalError(
                    "E033",
                    "a v1 envelope cannot carry v2 receipt/sender fields",
                    path="envelope",
                )
            # SOLID-004: a v1 envelope carries no grant, so it can only
            # confer the held set. When the source declared a narrower
            # set, stripping the v2 fields and rewriting the version must
            # not re-widen the chain at the next hop.
            if self.granted != _HELD_AUTHORITIES:
                raise EvalError(
                    "E049",
                    "capabilities were removed after evaluation",
                    path="envelope.capabilities",
                )
        else:
            receipt = envelope.data.get("receipt")
            attenuation = (
                receipt.data.get("attenuation")
                if receipt is not None and receipt.kind == "table"
                else None
            )
            if attenuation is not None:
                if attenuation.kind != "table" or any(
                    key not in ("from", "to", "by") for key in attenuation.data
                ):
                    raise EvalError(
                        "E042",
                        "attenuation accepts exactly from, to, by",
                        path="envelope.receipt.attenuation",
                    )
            if declared_caps is None:
                if attenuation is not None:
                    raise EvalError(
                        "E042",
                        "an attenuation record requires envelope.capabilities",
                        path="envelope.receipt.attenuation",
                    )
                # L-P35 review M4: a Data envelope that advertises no grant
                # is the v1/local bridge only when the source declared
                # nothing; if the source narrowed the set, dropping
                # `capabilities` is stripping it, and the next hop would
                # re-grant its full held set.
                if self.granted != _HELD_AUTHORITIES:
                    raise EvalError(
                        "E049",
                        "capabilities were removed after evaluation",
                        path="envelope.capabilities",
                    )
            if declared_caps is not None:
                if attenuation is None:
                    if outcome.data == "clean":
                        raise EvalError(
                            "E042",
                            "a clean v2 envelope with capabilities requires its attenuation record",
                            path="envelope.receipt.attenuation",
                        )
                else:

                    def _set(key):
                        node = attenuation.data.get(key)
                        if (
                            node is None
                            or node.kind != "array"
                            or any(item.kind != "string" for item in node.data)
                        ):
                            raise EvalError(
                                "E042",
                                "attenuation sets must be arrays of strings",
                                path=f"envelope.receipt.attenuation.{key}",
                            )
                        names = [item.data for item in node.data]
                        if len(names) != len(set(names)) or any(
                            name not in _AUTHORITIES for name in names
                        ):
                            raise EvalError(
                                "E042",
                                "attenuation sets contain unknown or duplicate names",
                                path=f"envelope.receipt.attenuation.{key}",
                            )
                        return set(names)

                    from_set = _set("from")
                    to_set = _set("to")
                    if to_set != set(declared_caps) or not set(declared_caps).issubset(
                        from_set
                    ):
                        raise EvalError(
                            "E042",
                            "attenuation must narrow: from superset of to == envelope.capabilities",
                            path="envelope.receipt.attenuation",
                        )
                    by = attenuation.data.get("by")
                    sender = envelope.data.get("sender")
                    sender_id = (
                        sender.data.get("id")
                        if sender is not None and sender.kind == "table"
                        else None
                    )
                    expected_by = (
                        sender_id.data
                        if sender_id is not None and sender_id.kind == "string"
                        else None
                    )
                    ok = (
                        by is not None
                        and by.kind == "string"
                        and not any(ord(char) < 32 for char in by.data)
                        # L-P35 review M4/H7: `by` must not carry a secret
                        # literal or locator copy (one refusal for every
                        # failure so the field is not an equality oracle).
                        and not self._material_tainted(by.data, self._secret_literals())
                        and (
                            (expected_by is not None and by.data == expected_by)
                            or (expected_by is None and by.data == "local")
                        )
                    )
                    if not ok:
                        raise EvalError(
                            "E042",
                            "attenuation.by must equal sender.id, or `local` without a sender",
                            path="envelope.receipt.attenuation.by",
                        )
            # Deferred from the profile block above (review M4): the shipped
            # engine reaches this refusal only after `check_attenuation` and
            # the result checks.
            if resolved is None:
                raise EvalError(
                    "E043",
                    "envelope.profile is required",
                    path="envelope.profile",
                )
        tainted = envelope.data.get("tainted")
        if tainted is None:
            raise EvalError(
                "E035",
                "envelope is missing its tainted claim",
                path="envelope.tainted",
            )
        if tainted.kind != "bool":
            raise EvalError(
                "E035",
                "envelope tainted claim is not a boolean",
                path="envelope.tainted",
            )
        payload = envelope.data.get("payload")
        if payload is not None:
            actual = self._payload_material(payload)
            if tainted.data != actual:
                raise EvalError(
                    "E035",
                    "envelope taint claim does not match its payload",
                    path="envelope.tainted",
                )
        if major == "2" and outcome.data == "clean":
            # Rust's `check_v2_value` binds the result hash only for a
            # clean outcome; a failed receipt carries its audit record
            # without a payload digest (SOLID-059 recheck parity).
            result = envelope.data.get("result")
            receipt_result = (
                envelope.data["receipt"].data.get("result")
                if envelope.data["receipt"].kind == "table"
                else None
            )
            if result is None or result.kind != "string":
                raise EvalError(
                    "E044",
                    "a clean v2 envelope requires its bound result",
                    path="envelope.result",
                )
            expected = self._bound_hash(payload, bool(tainted.data), resolved_profile)
            if (
                result.data != expected
                or receipt_result is None
                or receipt_result.kind != "string"
                or receipt_result.data != expected
            ):
                raise EvalError(
                    "E044",
                    "envelope result does not match the bound payload",
                    path="envelope.result",
                )
        if (
            any(node.kind == "env" for node in self.module.nodes)
            or self.module.includes
            or self.module.profiles
        ):
            raise EvalError(
                "E036",
                "envelope document is not self-contained (env read)",
                next(
                    (node.span for node in self.module.nodes if node.kind == "env"),
                    None,
                ),
            )

    def _mode(self, value: Value) -> None:
        if value.kind != "table" or "active_mode" not in value.data:
            self.module.mode = "config"
            return
        marker = value.data["active_mode"]
        if marker.kind != "string" or marker.data not in ("config", "data"):
            raise EvalError(
                "E024",
                "invalid active_mode marker",
                self._span("active_mode"),
                path="active_mode",
            )
        self.module.mode = marker.data

    # -- budgets ----------------------------------------------------------
    def _cycle_check(self) -> None:
        roots: list[int] = [self.module.root]
        roots.extend(self.module.bindings.values())
        roots.extend(self.module.profiles.values())
        roots.extend(p.value for p in self.module.patches if p.value is not None)
        if self.module.schema is not None:
            for field in self.module.schema.fields.values():
                roots.extend(field.args.values())
            roots.extend(expr for _name, expr in self.module.schema.checks)
        color: dict[int, int] = {}
        for start in roots:
            stack: list[tuple[int, bool]] = [(start, False)]
            while stack:
                node_id, exiting = stack.pop()
                state = color.get(node_id, 0)
                if exiting:
                    color[node_id] = 2
                    continue
                if state == 1:
                    raise EvalError("S001", "cycle detected")
                if state == 2:
                    continue
                color[node_id] = 1
                stack.append((node_id, True))
                node = self.module.get(node_id)
                adjacent = list(node.children) + list(node.fields.values())
                if node.kind == "interpolate":
                    adjacent.extend(
                        part
                        for kind, part in node.parts
                        if kind == "expr" and isinstance(part, int)
                    )
                target = getattr(self.module, "ident_target", {}).get(node_id)
                if target is not None:
                    adjacent.append(target)
                stack.extend((child, False) for child in adjacent)

    def _topo_order(self) -> list[int]:
        order: list[int] = []
        color: dict[int, int] = {}
        for start in range(len(self.module.nodes)):
            stack: list[tuple[int, bool]] = [(start, False)]
            while stack:
                node_id, exiting = stack.pop()
                state = color.get(node_id, 0)
                if exiting:
                    color[node_id] = 2
                    order.append(node_id)
                    continue
                if state == 1:
                    raise EvalError("S001", "cycle detected")
                if state == 2:
                    continue
                color[node_id] = 1
                stack.append((node_id, True))
                node = self.module.get(node_id)
                adjacent = list(node.children) + list(node.fields.values())
                if node.kind == "interpolate":
                    adjacent.extend(
                        part
                        for kind, part in node.parts
                        if kind == "expr" and isinstance(part, int)
                    )
                target = getattr(self.module, "ident_target", {}).get(node_id)
                if target is not None:
                    adjacent.append(target)
                stack.extend((child, False) for child in adjacent)
        return order

    def _static_budgets(self) -> None:
        budget = self.engine.budget
        if len(self.module.nodes) > budget.max_nodes:
            raise EvalError(
                "X001",
                f"node budget exceeded ({len(self.module.nodes)} > {budget.max_nodes})",
            )
        keys = 0
        for node in self.module.nodes:
            if node.kind == "table":
                keys += len(node.fields)
            elif node.kind == "array" and len(node.children) > budget.max_array_len:
                raise EvalError(
                    "X004",
                    f"array length budget exceeded ({len(node.children)} > {budget.max_array_len})",
                    node.span,
                )
            if keys > budget.max_keys:
                raise EvalError(
                    "X005", f"key budget exceeded ({keys} > {budget.max_keys})"
                )
        bound_map = self._bound_values()
        bounds = [bound_map[i] for i in range(len(self.module.nodes))]
        depths = self._depth_values()
        # Per node (topological order in the shipped DP): value size is
        # checked before depth; the cumulative total is last (spec §2b).
        for node_id in self._topo_order():
            bound = bounds[node_id]
            if budget.max_value_size and bound > budget.max_value_size:
                raise EvalError(
                    "X006",
                    f"value size budget exceeded ({bound} > {budget.max_value_size})",
                    self.module.get(node_id).span,
                )
            if budget.max_depth and depths[node_id] > budget.max_depth:
                raise EvalError(
                    "X003",
                    f"depth budget exceeded ({depths[node_id]} > {budget.max_depth})",
                    self.module.get(node_id).span,
                )
        total = sum(bounds)
        if budget.max_total_value_size and total > budget.max_total_value_size:
            raise EvalError(
                "X006",
                f"total value size budget exceeded ({total} > {budget.max_total_value_size})",
            )

    def _max_depth(self) -> int:
        return max(self._depth_values().values(), default=0)

    def _deps(self, node_id: int, node: Node) -> list[int]:
        if node.kind == "ident":
            target = getattr(self.module, "ident_target", {}).get(node_id)
            return [target] if target is not None else []
        if node.kind in ("secret", "env"):
            # Material locators and defaults are not materialized copies.
            return []
        if node.kind == "table":
            return list(node.fields.values())
        if node.kind == "array":
            return list(node.children)
        if node.kind == "interpolate":
            return [part for kind, part in node.parts if isinstance(part, int)]
        return list(node.children)

    def _depth_values(self) -> dict[int, int]:
        """Value depth over the shipped DP arms (G02/§2b), never recursion.

        Only tables, arrays, interpolations, and blob constructions add a
        nesting level; a reference copies its target's depth. Expression
        nodes are parser-capped and do not deepen the value.
        """
        depths: dict[int, int] = {}
        for start in range(len(self.module.nodes)):
            stack: list[tuple[int, bool]] = [(start, False)]
            while stack:
                node_id, expanded = stack.pop()
                if node_id in depths:
                    continue
                node = self.module.get(node_id)
                if node.kind in ("table", "array", "content_addressed", "interpolate"):
                    deps = self._deps(node_id, node)
                    if expanded:
                        depths[node_id] = 1 + max(
                            (depths.get(child, 0) for child in deps), default=0
                        )
                    else:
                        stack.append((node_id, True))
                        stack.extend((d, False) for d in deps if d not in depths)
                elif node.kind in ("ident", "semantic"):
                    deps = self._deps(node_id, node)
                    if expanded:
                        depths[node_id] = depths.get(deps[0], 0) if deps else 0
                    else:
                        stack.append((node_id, True))
                        stack.extend((d, False) for d in deps if d not in depths)
                else:
                    depths[node_id] = 0
        return depths

    def _bound_values(self) -> dict[int, int]:
        """Iterative, memoized DP size bound with u64 saturation."""
        bounds: dict[int, int] = {}
        for start in range(len(self.module.nodes)):
            stack: list[tuple[int, bool]] = [(start, False)]
            while stack:
                current, expanded = stack.pop()
                if current in bounds:
                    continue
                node = self.module.get(current)
                deps = self._deps(current, node)
                if expanded:
                    bounds[current] = min(U64_MAX, self._bound_from(node, deps, bounds))
                else:
                    stack.append((current, True))
                    stack.extend((d, False) for d in deps if d not in bounds)
        return bounds

    def _bound(self, node_id: int) -> int:
        return self._bound_values().get(node_id, 1)

    def _bound_from(self, node: Node, deps: list[int], bounds: dict[int, int]) -> int:
        if node.kind == "literal":
            if node.value.kind == "string":
                return 1 + len(node.value.data.encode("utf-8"))
            return 1
        if node.kind == "quantity":
            return 1
        if node.kind == "ident":
            return bounds.get(deps[0], 1) if deps else 1
        if node.kind == "semantic":
            return bounds.get(deps[0], 1) if deps else 1
        if node.kind == "interpolate":
            total = 1
            for kind, part in node.parts:
                if kind == "lit":
                    total += len(part.encode("utf-8"))
                elif isinstance(part, int):
                    total += bounds.get(part, 1)
            return total
        if node.kind in ("table", "array", "content_addressed"):
            total = 1
            for dep in deps:
                total += bounds.get(dep, 1)
            return total
        if node.kind == "binary":
            total = 1
            for dep in deps:
                total += bounds.get(dep, 1)
            return total
        if node.kind == "unary":
            return 1 + (bounds.get(deps[0], 1) if deps else 0)
        # Secret/env lookups and any other leaf cost one unit.
        return 1

    def _value_children(self, value: Value) -> list[Value]:
        if value.kind == "array":
            return list(value.data)
        if value.kind == "table":
            return list(value.data.values())
        return []

    def _actual_metrics(
        self, root: Value
    ) -> tuple[int, int, int, Span | None, Span | None, dict[int, int]]:
        """(total, max node size, depth, max-size span, depth span, sizes)."""
        sizes: dict[int, int] = {}
        depths: dict[int, int] = {}
        max_size = 0
        max_span: Span | None = None
        max_depth = 0
        depth_span: Span | None = None
        stack: list[tuple[Value, bool]] = [(root, False)]
        while stack:
            value, expanded = stack.pop()
            key = id(value)
            if key in sizes:
                continue
            children = self._value_children(value)
            if expanded:
                if value.kind in ("table", "array"):
                    size = 1 + sum(
                        min(U64_MAX, sizes.get(id(child), 1)) for child in children
                    )
                    depth = 1 + max(
                        (depths.get(id(child), 0) for child in children), default=0
                    )
                elif value.kind == "string":
                    size = 1 + len(value.data.encode("utf-8"))
                    depth = 0
                else:
                    size = 1
                    depth = 0
                sizes[key] = min(U64_MAX, size)
                depths[key] = depth
                if sizes[key] >= max_size:
                    max_size = sizes[key]
                    max_span = value.span
                if depth >= max_depth:
                    max_depth = depth
                    depth_span = value.span
            else:
                stack.append((value, True))
                stack.extend(
                    (child, False) for child in children if id(child) not in sizes
                )
        total = 0
        stack = [root]
        while stack:
            value = stack.pop()
            total = min(U64_MAX, total + sizes.get(id(value), 1))
            stack.extend(reversed(self._value_children(value)))
        return total, max_size, max_depth, max_span, depth_span, sizes

    def _check_result(self, value: Value) -> None:
        budget = self.engine.budget
        (
            total,
            max_size,
            depth,
            max_span,
            depth_span,
            _sizes,
        ) = self._actual_metrics(value)
        if budget.max_value_size and max_size > budget.max_value_size:
            raise EvalError(
                "X006",
                f"value size budget exceeded ({max_size} > {budget.max_value_size})",
                max_span,
            )
        if budget.max_depth and depth > budget.max_depth:
            raise EvalError(
                "X003",
                f"depth budget exceeded ({depth} > {budget.max_depth})",
                depth_span,
            )
        if budget.max_total_value_size and total > budget.max_total_value_size:
            # Source-order accumulation: the span where the running total
            # crosses the limit, matching the shipped accountant.
            running = 0
            crossing: Span | None = None
            stack: list[tuple[Value, Span | None]] = [(value, value.span)]
            while stack:
                current, occurrence_span = stack.pop()
                running = min(U64_MAX, running + _charge_size(current))
                if running > budget.max_total_value_size and crossing is None:
                    crossing = occurrence_span
                if current.kind == "table" and isinstance(current.data, dict):
                    children = [
                        (
                            current.data[name],
                            (current.field_spans or {}).get(name)
                            or current.data[name].span,
                        )
                        for name in current.data
                    ]
                else:
                    children = [
                        (child, child.span) for child in self._value_children(current)
                    ]
                stack.extend(reversed(children))
            raise EvalError(
                "X006",
                f"total value size budget exceeded ({total} > {budget.max_total_value_size})",
                crossing if crossing is not None else value.span,
            )

    def _progressive_warnings(self) -> None:
        budget = self.engine.budget
        if self.module.mode != "data":
            return
        bound_map = self._bound_values()
        bounds = [bound_map[i] for i in range(len(self.module.nodes))]
        max_node_size = max(bounds, default=0)
        total = sum(bounds)
        keys = sum(
            1 for node in self.module.nodes if node.kind == "table" for _ in node.fields
        )
        max_arr = max(
            (len(node.children) for node in self.module.nodes if node.kind == "array"),
            default=0,
        )
        # G21 order: Nodes, ValueSize, Depth, TotalSize, ArrayLength, Keys.
        for label, used, limit in [
            ("Nodes", len(self.module.nodes), budget.max_nodes),
            ("ValueSize", max_node_size, budget.max_value_size),
            ("Depth", self._max_depth(), budget.max_depth),
            ("TotalSize", total, budget.max_total_value_size),
            ("ArrayLength", max_arr, budget.max_array_len),
            ("Keys", keys, budget.max_keys),
        ]:
            if limit and used * 5 >= limit * 4:
                self.diagnostics.append(
                    Diagnostic(
                        "W013",
                        "warning",
                        f"approaching {label} ({used} of limit {limit})",
                    )
                )

    # -- evaluation -------------------------------------------------------
    def eval_node(self, node_id: int) -> Value:
        if node_id in self.values:
            return self.values[node_id]
        if node_id in self.visiting:
            raise EvalError("S001", "cycle detected")
        self.visiting.add(node_id)
        node = self.module.get(node_id)
        if node.kind == "ident" and node.name in self.constants:
            return self.constants[node.name]
        if node.kind == "ident":
            target = getattr(self.module, "ident_target", {}).get(node_id)
            if target is None:
                # A copied dotted binder head has no authored node that
                # resolves at parse, so the walk reports it (R1: no field
                # access on an item).
                if node_id in getattr(self.module, "walk_w001_idents", ()):
                    self.diagnostics.append(
                        Diagnostic(
                            "W001",
                            "warning",
                            f"unresolved identifier `{node.name}`",
                            path=node.name,
                            span=node.span,
                        )
                    )
                return Value.null()
            value = self.eval_node(target)
            self.values[node_id] = value
            return value
        self.nodes_visited += 1
        try:
            value = self._eval(node, node_id)
        finally:
            self.visiting.discard(node_id)
        if value.span is None and node.span is not None:
            value.span = node.span
        self.values[node_id] = value
        return value

    def _eval(self, node: Node, node_id: int) -> Value:
        kind = node.kind
        if kind == "literal":
            return node.value
        if kind == "table":
            values: dict[str, Value] = {}
            # G02: evaluation follows the shipped graph walk. For
            # independent siblings that order is reverse source order
            # (petgraph's topological tie-break); it decides which error
            # is reported when several bindings fail independently.
            spans = {
                name: self.module.get(child).span for name, child in node.fields.items()
            }
            for name, child in reversed(list(node.fields.items())):
                values[name] = self.eval_node(child)
            return Value.table(
                {name: values[name] for name in node.fields}, field_spans=spans
            )
        if kind == "array":
            return Value.array([self.eval_node(c) for c in node.children])
        if kind == "binary":
            left = self.eval_node(node.children[0])
            right = self.eval_node(node.children[1])
            # L-P12: `+` on two tables is the L-P09 union, not arithmetic.
            # Material never agrees, so both operands are redacted first:
            # a material-key table collapses to one opaque value, and a
            # copy of secret/env text becomes the marker (round-13 review).
            if node.op == "+" and left.kind == "table" and right.kind == "table":
                seeds = self._merge_seeds()
                material_nodes = self._material_nodes()
                redacted_left = _redact_operand(
                    self.module, left, node.children[0], material_nodes, seeds
                )
                redacted_right = _redact_operand(
                    self.module, right, node.children[1], material_nodes, seeds
                )
                if redacted_left.kind != "table" or redacted_right.kind != "table":
                    self.diagnostics.append(
                        Diagnostic(
                            "E046",
                            "error",
                            "merge conflict at '<root>'",
                            path=None,
                            span=node.span,
                        )
                    )
                    return redacted_left
                reported: list[Diagnostic] = []
                merged = _merge_tables(
                    redacted_left, redacted_right, "", node.span, reported
                )
                self.diagnostics.extend(reported)
                return merged
            if node.op in ("==", "!="):
                # A material operand never compares: a Boolean would
                # confirm a plaintext copy of a secret (spec/secrets.md
                # §2). Same model as the merge arm above.
                seeds = self._merge_seeds()
                material_nodes = self._material_nodes()
                redacted_left = _redact_operand(
                    self.module, left, node.children[0], material_nodes, seeds
                )
                redacted_right = _redact_operand(
                    self.module, right, node.children[1], material_nodes, seeds
                )
                if node_id not in material_nodes and (
                    _redaction_changed(left, redacted_left)
                    or _redaction_changed(right, redacted_right)
                ):
                    result = Value.boolean(node.op == "!=")
                    # P37-N2: the material Boolean is redacted on export.
                    result.material = True
                    return result
            return _binary(node.op, left, right, node.span)
        if kind == "unary":
            child = self.module.get(node.children[0])
            if node.op == "-" and child.kind == "quantity":
                return self._negated_quantity(
                    child, node.span, self.module.get(node.children[0]).span
                )
            value = self.eval_node(node.children[0])
            return _unary(node.op, value, node.span)
        if kind == "env":
            name = (node.name or "").upper()
            if name in self.engine.env:
                raw = self.engine.env[name]
                if raw is not None:
                    return Value.string(raw)
                if node.children:
                    return self.eval_node(node.children[0])
                return Value.null()
            if node.children:
                return self.eval_node(node.children[0])
            return Value.null()
        if kind == "secret":
            locator = (
                self.eval_node(node.children[0]) if node.children else Value.null()
            )
            if locator.kind == "string":
                return Value.secret(locator.data)
            if locator.kind == "secret":
                return locator
            # A non-string locator is an empty secret; it is still material.
            return Value.secret("")
        if kind == "interpolate":
            out: list[str] = []
            material = False
            for part_kind, part in node.parts:
                if part_kind == "lit":
                    out.append(part)
                else:
                    value = self.eval_node(part)
                    if value.kind == "secret":
                        raise EvalError(
                            "S004", "secret used in interpolation", node.span
                        )
                    material = material or value.material
                    out.append(self._interpolate_value(value))
            result = Value.string("".join(out))
            result.material = material
            return result
        if kind == "quantity":
            amount = float(node.value)
            if amount < 0:
                # A signed quantity literal canonicalizes its magnitude
                # first and is then negated, exactly like Rust's unary
                # minus outside the quantity node (round-18 review).
                positive = self._canonical_quantity(abs(amount), node.unit, node.span)
                return _unary("-", positive, node.span)
            return self._canonical_quantity(amount, node.unit, node.span)
        if kind == "content_addressed":
            media = self.eval_node(node.children[0])
            data = self.eval_node(node.children[1])
            return self._eval_blob(media, data, node.span)
        if kind == "ident":
            # Unresolved identifiers become null with W001 during parse.
            return Value.null()
        raise EvalError("T001", f"unknown node kind {kind}", node.span)

    def _negated_quantity(
        self, node: Node, op_span: Span | None, literal_span: Span | None
    ) -> Value:
        # A negated Cel/Fahr literal is affine folding: the shipped span is
        # the literal. Absolute K (and durations) are arithmetic: the
        # operator is the span.
        span = (
            literal_span
            if node.unit.kind == "quantity" and node.unit.suffix in ("Cel", "Fahr")
            else op_span
        )
        if node.unit.suffix in ("Cel", "Fahr"):
            # Affine temperatures take the sign in source spelling, before
            # the affine conversion (Rust renders -40Fahr as 233.15K); the
            # absolute floor and finite checks still apply to the result
            # (round-18/19 reviews).
            return self._canonical_quantity(-float(node.value), node.unit, span)
        if node.unit.kind == "duration":
            positive = canonicalize(float(node.value), node.unit)
            if int(positive.value) != 0:
                raise EvalError("T001", "negated duration", span)
            return Value.duration(0)
        if node.unit.kind == "bytes":
            # Canonicalize the positive magnitude, then negate the integer:
            # rounding a negative scaled float independently would round
            # ties the wrong way (round-18 review).
            positive = canonicalize(float(node.value), node.unit)
            return Value.integer(_clamp_i64(-int(positive.value)))
        positive = canonicalize(float(node.value), node.unit)
        return _unary("-", Value.quantity(positive.value, positive.unit), span)

    def _secret_literals(self) -> list[str]:
        out: list[str] = []
        for node_id, node in enumerate(self.module.nodes):
            if node.kind != "secret":
                continue
            try:
                material = self.eval_node(node_id)
            except EvalError:
                continue
            if material.kind == "secret" and material.data:
                out.append(material.data)
        for value in self.values.values():
            if value.kind == "secret" and value.data:
                out.append(value.data)
        return out

    def _material_tainted(self, text: str, seeds: list[str]) -> bool:
        for seed in seeds:
            if text == seed:
                return True
            if len(seed.encode("utf-8")) >= 4 and seed in text:
                return True
        return False

    def _merge_seeds(self) -> list[str]:
        """Material text a table merge must never compare (L-P12 review).

        Computed once from the locator subtrees so a merge answers the same
        way wherever it sits in evaluation order.
        """
        cached = getattr(self, "_merge_seed_cache", None)
        if cached is None:
            cached = _structural_material_texts(self.module, self.engine.env)
            self._merge_seed_cache = cached
        return cached

    def _material_nodes(self) -> set[int]:
        """IR nodes in a secret locator's reach (structural material)."""
        cached = getattr(self, "_material_node_cache", None)
        if cached is None:
            cached = _structural_material_nodes(self.module)
            self._material_node_cache = cached
        return cached

    def _blob_seeds(self) -> list[str]:
        """Any-length material text for the blob rule (spec/blob.md 3)."""
        return list(dict.fromkeys(self._secret_literals() + self._merge_seeds()))

    def _eval_blob(self, media: Value, data: Value, span: Span | None) -> Value:
        if media.kind not in ("string", "secret"):
            raise EvalError("B001", "blob media type must be a string", span)
        if data.kind not in ("string", "secret"):
            raise EvalError("B001", "blob data must be a string", span)
        seeds = self._blob_seeds()
        media_text = media.data if media.kind == "string" else ""
        data_text = data.data if data.kind == "string" else ""
        # The blob rule is any-length (spec/blob.md 3): withholding a blob
        # cannot corrupt unrelated text, so a short or computed secret
        # embedded in the media type or payload taints it (round-14
        # review).
        tainted = (
            media.material
            or data.material
            or media.kind == "secret"
            or data.kind == "secret"
            or _material_substring(media_text, seeds)
            or _material_substring(data_text, seeds)
        )
        payload = data_text.encode("utf-8")
        media_bytes = media_text.encode("utf-8")
        hasher = blake3()
        if tainted:
            salt = _document_salt(self.module)
            hasher.update(b"active-blob/v2\x00")
            hasher.update(len(salt).to_bytes(8, "little"))
            hasher.update(salt)
        else:
            hasher.update(b"active-blob/v1\x00")
        hasher.update(len(media_bytes).to_bytes(8, "little"))
        hasher.update(media_bytes)
        hasher.update(len(payload).to_bytes(8, "little"))
        hasher.update(payload)
        return Value.blob(
            Blob(
                "blake3:" + hasher.hexdigest(), len(payload), media_text, tainted, None
            )
        )

    def _canonical_quantity(self, amount: float, unit, span: Span | None) -> Value:
        """One quantity literal's canonical value (round-18 review)."""
        canon = canonicalize(amount, unit)
        if canon.kind == "duration":
            return Value.duration(int(canon.value))
        if canon.kind == "int":
            return Value.integer(int(canon.value))
        if canon.unit.suffix == "K" and canon.value < 0.0:
            raise EvalError("T001", "value below absolute zero", span)
        if not math.isfinite(canon.value):
            # A finite source literal can still overflow during unit
            # scaling; never construct an infinite quantity (round-19).
            raise EvalError(
                "T001", "float overflow: the result is not representable", span
            )
        return Value.quantity(0.0 if canon.value == 0.0 else canon.value, canon.unit)

    def _interpolate_value(self, value: Value) -> str:
        if value.kind in ("string",):
            return value.data
        if value.kind == "int":
            return str(value.data)
        if value.kind == "float":
            if not math.isfinite(value.data):
                return (
                    "nan"
                    if math.isnan(value.data)
                    else ("inf" if value.data > 0 else "-inf")
                )
            if value.data == int(value.data):
                return str(int(value.data))
            from .export import float_text

            return float_text(value.data)
        if value.kind == "bool":
            return "true" if value.data else "false"
        if value.kind == "null":
            return "null"
        if value.kind == "duration":
            return f"{value.data}ms"
        if value.kind == "quantity":
            return format_amount(value.data, value.unit)
        if value.kind == "secret":
            raise EvalError("S004", "secret used in interpolation")
        raise EvalError("T001", f"cannot interpolate {type_name(value)}")

    # -- profiles and patches ---------------------------------------------
    def _selector_is_material(self, value: Value, node_id: int | None = None) -> bool:
        """A profile selector is material by node or by value.

        Matches Rust's `node_is_secret`/`path_is_secret` refusal
        (SOLID-057): a secret or a value in a secret locator's reach must
        not choose a profile. A plain string that merely equals a secret
        is not material at this path in Rust (the export redacts it by
        text, but selection is allowed), so no text check here.
        """
        if value.kind == "secret" or value.material:
            return True
        return node_id is not None and node_id in self._material_nodes()

    def _apply_profile(self, root: Value) -> Value:
        if root.kind != "table":
            return root
        selection: str | None = None
        if self.engine.profile_override is not None:
            selection = self.engine.profile_override
        elif "active_profile" in root.data:
            chosen = root.data["active_profile"]
            root_node = self.module.get(self.module.root)
            selector_id = (
                root_node.fields.get("active_profile")
                if root_node.kind == "table"
                else None
            )
            if self._selector_is_material(chosen, selector_id):
                # SOLID-057: a material selector would reveal information
                # about a secret through the chosen configuration; Rust
                # refuses it with E027 at the selector value node.
                selector_span = (
                    self.module.get(selector_id).span
                    if selector_id is not None
                    else chosen.span
                )
                raise EvalError(
                    "E027",
                    "active_profile selector is material; refusing to choose a profile",
                    selector_span,
                )
            if chosen.kind == "string":
                selection = chosen.data
            else:
                self.diagnostics.append(
                    Diagnostic(
                        "W002",
                        "warning",
                        "active_profile is not a string; no profile merges",
                    )
                )
                return root
        if selection is None:
            return root
        if selection not in self.module.profiles:
            self.diagnostics.append(
                Diagnostic(
                    "W002",
                    "warning",
                    f"profile `{selection}` is not defined; no profile merges",
                )
            )
            return root
        overlay = self.eval_node(self.module.profiles[selection])
        if overlay.kind != "table":
            return root
        material_paths = _material_paths(root)
        merged = _merge_profile(root, overlay)
        if material_paths:
            _mark_material_paths(merged, material_paths)
        return merged

    def _apply_patches(self, root: Value) -> Value:
        if root.kind != "table":
            return root
        value = root
        charged = 0
        budget = self.engine.budget
        metadata = (
            "active_mode",
            "active_capabilities",
            "active_profile",
            "schema",
        )
        for patch in self.module.patches:
            segments = _parse_path(patch.path)
            if segments and segments[0] in metadata:
                raise EvalError(
                    "E019",
                    f"patch cannot rewrite document metadata `{segments[0]}`",
                    patch.span,
                )
            if patch.kind == "rename" and any(
                marker in (patch.new_name or "") for marker in (".", "[", "]")
            ):
                raise EvalError(
                    "E019",
                    "rename target must be a single key name",
                    patch.span,
                )
            if (
                patch.kind == "rename"
                and len(segments) == 1
                and (patch.new_name or "") in metadata
            ):
                raise EvalError(
                    "E019",
                    f"patch cannot create document metadata `{patch.new_name}`",
                    patch.span,
                )
            for immutable in self.module.immutable_paths:
                if _paths_overlap(segments, immutable):
                    raise EvalError(
                        "E019",
                        f"patch target '{'.'.join(str(s) for s in segments)}' overlaps ai_immutable '{immutable}'",
                        patch.span,
                    )
            if patch.kind == "patch":
                staged = self.eval_node(patch.value)
                staged_size = self._actual_metrics(staged)[0]
                if budget.max_value_size and staged_size > budget.max_value_size:
                    raise EvalError(
                        "X006",
                        f"value size budget exceeded ({staged_size} > {budget.max_value_size})",
                        patch.span,
                    )
                charged = min(U64_MAX, charged + staged_size + len(segments))
                if (
                    budget.max_total_value_size
                    and charged > budget.max_total_value_size
                ):
                    raise EvalError(
                        "X006",
                        f"total value size budget exceeded ({charged} > {budget.max_total_value_size})",
                        patch.span,
                    )
                value, _applied = _set_path(
                    value, segments, staged, patch.path, self.diagnostics, patch.span
                )
            elif patch.kind == "remove":
                charged = min(U64_MAX, charged + 1 + len(segments))
                if (
                    budget.max_total_value_size
                    and charged > budget.max_total_value_size
                ):
                    raise EvalError(
                        "X006",
                        f"total value size budget exceeded ({charged} > {budget.max_total_value_size})",
                        patch.span,
                    )
                value = _remove_path(value, segments, self.diagnostics, patch.span)
            elif patch.kind == "rename":
                charged = min(U64_MAX, charged + 1 + len(segments))
                if (
                    budget.max_total_value_size
                    and charged > budget.max_total_value_size
                ):
                    raise EvalError(
                        "X006",
                        f"total value size budget exceeded ({charged} > {budget.max_total_value_size})",
                        patch.span,
                    )
                value = _rename_path(
                    value, segments, patch.new_name or "", self.diagnostics, patch.span
                )
        return value

    def _validate(self, value: Value) -> Value:
        # Local import avoids a module cycle (validate imports eval).
        from .validate import Validator

        if self.module.schema is None:
            return value
        return Validator(self, self.engine.resilient).validate(
            value, self.module.schema
        )


# -- operators ------------------------------------------------------------


def _join_path(path: str, key: str) -> str:
    return f"{path}.{key}" if path else key


def _material_text(text: str, seeds: list[str]) -> bool:
    """True when `text` is a whole material value or embeds one at the
    four-byte floor (spec/secrets.md 2)."""
    for seed in seeds:
        if not seed:
            continue
        if text == seed:
            return True
        if len(seed.encode("utf-8")) >= 4 and seed in text:
            return True
    return False


def _material_substring(text: str, seeds: list[str]) -> bool:
    """Any-length material containment, for whole-value surfaces (blobs)."""
    return any(seed and seed in text for seed in seeds)


def _resolve_node(module: Module, node_id: int | None) -> int | None:
    """Follow resolved name targets to the node that produces the value."""
    if node_id is None:
        return None
    targets = getattr(module, "ident_target", {})
    seen: set[int] = set()
    current: int | None = node_id
    while current is not None and current not in seen:
        seen.add(current)
        target = targets.get(current)
        if target is None:
            return current
        current = target
    return current


def _redact_operand(
    module: Module,
    value: Value,
    node_id: int | None,
    material_nodes: set[int],
    seeds: list[str],
) -> Value:
    """Replace a `+` operand's material with the opaque marker (L-P12).

    Classification mirrors the shipped walk: the value's IR node (locator
    subtrees and their resolved targets), a material scalar, a secret, a
    tainted blob, or a plain copy of material text. A table holding a
    material key collapses whole: key text decides collisions, so keeping
    the key would confirm a guessed key.
    """
    resolved = _resolve_node(module, node_id)
    if value.kind == "table":
        if any(_material_text(key, seeds) for key in value.data):
            return Value.secret("")
        node = module.get(resolved) if resolved is not None else None
        fields = node.fields if node is not None and node.kind == "table" else {}
        return Value.table(
            {
                key: _redact_operand(
                    module, item, fields.get(key), material_nodes, seeds
                )
                for key, item in value.data.items()
            },
            field_spans=value.field_spans,
        )
    if value.kind == "array":
        node = module.get(resolved) if resolved is not None else None
        elements = node.children if node is not None and node.kind == "array" else []
        return Value.array(
            [
                _redact_operand(
                    module,
                    item,
                    elements[index] if index < len(elements) else None,
                    material_nodes,
                    seeds,
                )
                for index, item in enumerate(value.data)
            ]
        )
    if value.kind == "secret":
        return value
    if value.kind == "blob":
        return Value.secret("") if value.data.tainted else value
    by_node = resolved is not None and resolved in material_nodes
    if value.material or by_node:
        return Value.secret("")
    if value.kind == "string" and _material_text(value.data, seeds):
        return Value.secret("")
    return value


def _redaction_changed(original: Value, redacted: Value) -> bool:
    """Whether ``_redact_operand`` replaced any leaf of ``original``.

    Mirrors the Rust ``RedactedOperand.changed`` flag without relying on
    value equality (the rule this guard protects).
    """
    if original.kind != redacted.kind:
        return True
    if original.kind == "table":
        return any(
            _redaction_changed(item, redacted.data[key])
            for key, item in original.data.items()
            if key in redacted.data
        )
    if original.kind == "array":
        return any(
            _redaction_changed(item, other)
            for item, other in zip(original.data, redacted.data)
        )
    return False


def _structural_material_nodes(module: Module) -> set[int]:
    """Nodes the shipped profile marks by locator structure (L-P12).

    The seeds are every value reachable from a `secret(...)` locator
    (following resolved names downward). From there the profile marks
    every node that depends on a seed — an operator, interpolation, or
    container — because a value derived from material is material
    (round-15 review). A sibling that merely shares a container is not
    marked: the upward walk visits parents, not their other children.
    """
    targets = getattr(module, "ident_target", {})
    deps: dict[int, list[int]] = {}
    parents: dict[int, list[int]] = {}
    for index, node in enumerate(module.nodes):
        edges = list(node.children) + list(node.fields.values())
        edges.extend(part for kind, part in node.parts if kind == "expr")
        target = targets.get(index)
        if target is not None:
            edges.append(target)
        deps[index] = edges
        for edge in edges:
            parents.setdefault(edge, []).append(index)
    out: set[int] = set()
    stack = [
        node.children[0]
        for node in module.nodes
        if node.kind == "secret" and node.children
    ]
    while stack:
        node_id = stack.pop()
        if node_id in out or not 0 <= node_id < len(module.nodes):
            continue
        out.add(node_id)
        stack.extend(deps.get(node_id, ()))
    # Upward: a derived value is material, but a container's other
    # children are not.
    ancestors = list(out)
    while ancestors:
        node_id = ancestors.pop()
        for parent in parents.get(node_id, ()):
            if parent not in out:
                out.add(parent)
                ancestors.append(parent)
    return out


def _static_value_text(value: Value) -> str | None:
    """A scalar value as interpolation renders it."""
    if value.kind == "string":
        return value.data
    if value.kind == "int":
        return str(value.data)
    if value.kind == "float":
        return _static_float_text(value.data)
    if value.kind == "bool":
        return "true" if value.data else "false"
    if value.kind == "duration":
        return f"{value.data}ms"
    if value.kind == "quantity":
        return format_amount(value.data, value.unit)
    if value.kind == "null":
        return "null"
    return None


def _canonical_value(canon) -> Value:
    """The value a canonicalized quantity becomes in evaluation."""
    if canon.kind == "duration":
        return Value.duration(int(canon.value))
    if canon.kind == "int":
        return Value.integer(int(canon.value))
    return Value.quantity(canon.value, canon.unit)


def _static_value(
    module: Module, node_id: int, seen: set[int], env: dict[str, str | None]
) -> Value | None:
    """Static scalar value of a node, for material-text seeding.

    Literals, quantities, unary and binary constant expressions,
    environment reads, and references to them. `None` when any part needs
    input the snapshot cannot give, a cycle is met, or the fold would fail
    in evaluation (round-15 review).
    """
    node = module.get(node_id)
    if node.kind == "literal":
        return node.value
    if node.kind == "quantity":
        amount = float(node.value)
        negated = amount < 0
        canon = canonicalize(abs(amount), node.unit)
        if canon.unit is not None and canon.unit.suffix == "K" and canon.value < 0.0:
            return None
        value = _canonical_value(canon)
        if not negated:
            return value
        try:
            return _unary("-", value, node.span)
        except EvalError:
            return None
    if node.kind == "env":
        # An absent name is unknown, not null: a default or a host
        # fallback may supply it (round-16 review).
        raw = env.get((node.name or "").upper())
        return Value.string(raw) if raw is not None else None
    if node.kind == "unary":
        inner = _static_value(module, node.children[0], seen, env)
        if inner is None:
            return None
        try:
            return _unary(node.op, inner, node.span)
        except EvalError:
            return None
    if node.kind == "binary":
        left = _static_value(module, node.children[0], seen, env)
        right = _static_value(module, node.children[1], seen, env)
        if left is None or right is None:
            return None
        try:
            return _binary(node.op, left, right, node.span)
        except EvalError:
            return None
    if node.kind == "ident":
        target = getattr(module, "ident_target", {}).get(node_id)
        if target is None or target in seen:
            return None
        seen.add(target)
        return _static_value(module, target, seen, env)
    return None


def _static_text(
    module: Module, node_id: int, seen: set[int], env: dict[str, str | None]
) -> str | None:
    """Static interpolation text of a node, as the evaluator renders it."""
    node = module.get(node_id)
    if node.kind == "interpolate":
        out: list[str] = []
        for kind, part in node.parts:
            if kind == "lit":
                out.append(part)
            else:
                text = _static_text(module, part, seen, env)
                if text is None:
                    return None
                out.append(text)
        return "".join(out)
    value = _static_value(module, node_id, seen, env)
    if value is None:
        return None
    return _static_value_text(value)


def _static_float_text(value: float) -> str:
    """A float as interpolation renders it (same rules as `_interpolate_value`)."""
    if not math.isfinite(value):
        return "nan" if math.isnan(value) else ("inf" if value > 0 else "-inf")
    if value == int(value):
        return str(int(value))
    from .export import float_text

    return float_text(value)


def _structural_material_texts(module: Module, env: dict[str, str | None]) -> list[str]:
    """Authored, environment, and statically-computed secret text.

    The oracle has no full structural profile, so the merge consults the
    locator subtrees directly: the folded locator text (`"pre${1}"` is
    `pre1`), literal text inside the subtree, and an env value. This is
    enough for the equality guard the shipped merge applies to copies.
    """
    texts: list[str] = []
    targets = getattr(module, "ident_target", {})
    for node_id, node in enumerate(module.nodes):
        if node.kind != "secret" or not node.children:
            continue
        seen: set[int] = set()
        stack = [node.children[0]]
        while stack:
            current_id = stack.pop()
            if current_id in seen or not 0 <= current_id < len(module.nodes):
                continue
            seen.add(current_id)
            current = module.nodes[current_id]
            if current.kind == "interpolate":
                # Only text-producing nodes seed text: a bare number has no
                # string form, but an interpolation of numbers does
                # (round-15 review).
                folded = _static_text(module, current_id, set(), env)
                if folded:
                    texts.append(folded)
            elif current.kind == "literal" and current.value.kind == "string":
                texts.append(current.value.data)
            elif current.kind == "env":
                name = (current.name or "").upper()
                raw = env.get(name)
                if raw:
                    texts.append(raw)
            elif current.kind == "ident":
                target = targets.get(current_id)
                if target is not None:
                    stack.append(target)
            else:
                stack.extend(current.children)
                stack.extend(current.fields.values())
    return texts


def _merge_equal(left: Value, right: Value) -> bool:
    """Raw-tree agreement for a `+` union (spec/specification.md 2.3).

    Material is never compared: a secret, a material scalar, and a tainted
    blob are unequal to everything, including themselves. Floats agree on
    NaN with NaN (the merge is not `==`). Blob identity is hash, size,
    media type, and taint; the retained payload is a cache.
    """
    if left.material or right.material:
        return False
    if left.kind != right.kind:
        return False
    kind = left.kind
    if kind == "null":
        return True
    if kind in ("bool", "int", "string", "duration"):
        return left.data == right.data
    if kind == "float":
        return left.data == right.data or (
            math.isnan(left.data) and math.isnan(right.data)
        )
    if kind == "quantity":
        return left.unit == right.unit and (
            left.data == right.data
            or (math.isnan(left.data) and math.isnan(right.data))
        )
    if kind == "blob":
        a, b = left.data, right.data
        return (
            not a.tainted
            and not b.tainted
            and a.hash == b.hash
            and a.size == b.size
            and a.media_type == b.media_type
        )
    if kind == "array":
        return len(left.data) == len(right.data) and all(
            _merge_equal(a, b) for a, b in zip(left.data, right.data)
        )
    if kind == "table":
        if set(left.data) != set(right.data):
            return False
        return all(_merge_equal(left.data[key], right.data[key]) for key in left.data)
    # A secret (or any other material kind) never agrees.
    return False


def _merge_tables(
    left: Value,
    right: Value,
    path: str,
    span: Span | None,
    reported: list[Diagnostic],
) -> Value:
    """Recursive Local-priority union of two tables (L-P12).

    Equal leaves agree and are kept; a path disagreement is E046 (error,
    left value wins) and the union continues, so resilient evaluation
    keeps its tree. Both operands are the author's own document, so no
    right-hand override is possible. One `+` reports one conflict: the
    lexicographically smallest path, so the diagnostic does not depend on
    operand order (the shipped merge's rule).
    """
    out = dict(left.data)
    spans = dict(left.field_spans or {})
    for key, right_value in right.data.items():
        if key not in out:
            out[key] = right_value
            spans.setdefault(key, (right.field_spans or {}).get(key))
            continue
        left_value = out[key]
        if left_value.kind == "table" and right_value.kind == "table":
            out[key] = _merge_tables(
                left_value, right_value, _join_path(path, key), span, reported
            )
            continue
        if _merge_equal(left_value, right_value):
            continue
        conflict_path = _join_path(path, key)
        if not reported or conflict_path < (reported[0].path or ""):
            reported[:] = [
                Diagnostic(
                    "E046",
                    "error",
                    f"merge conflict at '{conflict_path}'",
                    path=conflict_path or None,
                    span=span,
                )
            ]
    return Value.table(out, field_spans=spans)


def _binary(op: str, left: Value, right: Value, span: Span | None) -> Value:
    result = _binary_op(op, left, right, span)
    if left.material or right.material:
        result.material = True
    return result


def _binary_op(op: str, left: Value, right: Value, span: Span | None) -> Value:
    if op in ("==", "!="):
        equal = value_eq(left, right)
        return Value.boolean(equal if op == "==" else not equal)
    if op in ("&&", "||"):
        if left.kind != "bool" or right.kind != "bool":
            raise _type_error(op, left, right, span)
        return Value.boolean(
            (left.data and right.data) if op == "&&" else (left.data or right.data)
        )
    if op in ("<", "<=", ">", ">="):
        cmp = _compare(op, left, right, span)
        return Value.boolean(cmp)
    if left.kind == "int" and right.kind == "int":
        return _int_arith(op, left.data, right.data, span)
    if left.kind in ("int", "float") and right.kind in ("int", "float"):
        a = float(left.data)
        b = float(right.data)
        if op == "+":
            return _float_result(a + b)
        if op == "-":
            return _float_result(a - b)
        if op == "*":
            return _float_result(a * b)
        if op == "/":
            if b == 0:
                raise EvalError("T001", "division by zero", span)
            return _float_result(a / b)
    if left.kind in ("int", "float") and right.kind == "duration" and op == "/":
        if right.data == 0:
            raise EvalError("T001", "division by zero", span)
        return _float_result(float(left.data) * 1000.0 / float(right.data))
    if left.kind in ("int", "float") and right.kind == "duration" and op == "*":
        # A scalar times a duration is symmetric (spec 3.3, round-18).
        return _duration_arith(op, right, left, span)
    if left.kind == "duration":
        return _duration_arith(op, left, right, span)
    if left.kind == "quantity":
        return _quantity_arith(op, left, right, span)
    if left.kind == "int" and right.kind == "duration" and op in ("+", "-"):
        raise _type_error(op, left, right, span)
    raise _type_error(op, left, right, span)


def _int_arith(op: str, a: int, b: int, span: Span | None) -> Value:
    if op == "+":
        return Value.integer(_clamp_i64(a + b))
    if op == "-":
        return Value.integer(_clamp_i64(a - b))
    if op == "*":
        return Value.integer(_clamp_i64(a * b))
    if op == "/":
        if b == 0:
            raise EvalError("T001", "division by zero", span)
        if a == I64_MIN and b == -1:
            return Value.integer(I64_MAX)
        quotient = abs(a) // abs(b)
        return Value.integer(quotient if (a < 0) == (b < 0) else -quotient)
    raise EvalError("T001", f"unsupported operator {op}")


def _scale_dur(ms: int, factor: float, span: Span | None) -> int:
    """Rust's `scale_dur`: exact integral factors, half-away otherwise.

    Negative results are refused (not clamped to zero), NaN is a controlled
    T001, and positive overflow saturates at u64::MAX (round-18 review).
    """
    if math.isnan(factor):
        raise EvalError("T001", "float operation produced NaN", span)
    if math.isfinite(factor) and factor.is_integer() and 0 <= factor <= float(U64_MAX):
        return min(U64_MAX, ms * int(factor))
    scaled = float(ms) * factor
    if math.isnan(scaled):
        raise EvalError("T001", "float operation produced NaN", span)
    if scaled < 0:
        raise EvalError("T001", "negative duration result", span)
    return min(U64_MAX, _round_half_away(scaled))


def _duration_arith(op: str, left: Value, right: Value, span: Span | None) -> Value:
    a = int(left.data)
    if op in ("+", "-") and right.kind == "duration":
        b = int(right.data)
        result = a + b if op == "+" else a - b
        if result < 0:
            raise EvalError("T001", "negative duration result", span)
        return Value.duration(_clamp_u64(result))
    if op == "*" and right.kind in ("int", "float"):
        return Value.duration(_scale_dur(a, float(right.data), span))
    if op == "/" and right.kind in ("int", "float"):
        if right.data == 0:
            raise EvalError("T001", "division by zero", span)
        return Value.duration(_scale_dur(a, 1.0 / float(right.data), span))
    if op == "/" and right.kind == "duration":
        if right.data == 0:
            raise EvalError("T001", "division by zero", span)
        # Nonnegative exact integer division, clamped to the Int storage
        # range like Rust's i64::try_from(..).unwrap_or(i64::MAX).
        return Value.integer(_clamp_i64(a // int(right.data)))
    raise _type_error(op, left, right, span)


def _quantity_arith(op: str, left: Value, right: Value, span: Span | None) -> Value:
    if affine_or_log(left.unit) and op not in ("<", "<=", ">", ">=", "==", "!="):
        raise EvalError("T001", "affine/log quantities have no arithmetic", span)
    if op in ("+", "-") and right.kind == "quantity":
        if not same_dimension(left.unit, right.unit):
            raise _type_error(op, left, right, span)
        b = right.data
        result = left.data + b if op == "+" else left.data - b
        return _quantity_result(result, left.unit, span)
    if op == "*" and right.kind in ("int", "float"):
        return _quantity_result(float(left.data) * float(right.data), left.unit, span)
    if op == "/" and right.kind in ("int", "float"):
        if right.data == 0:
            raise EvalError("T001", "division by zero", span)
        return _quantity_result(float(left.data) / float(right.data), left.unit, span)
    if op == "/" and right.kind == "quantity":
        if not same_dimension(left.unit, right.unit):
            raise _type_error(op, left, right, span)
        if right.data == 0:
            raise EvalError("T001", "division by zero", span)
        return _float_result(float(left.data) / float(right.data))
    raise _type_error(op, left, right, span)


def _quantity_result(value: float, unit, span: Span | None) -> Value:
    """Quantity arithmetic never produces NaN or infinity (round-18)."""
    if not math.isfinite(value):
        raise EvalError("T001", "quantity arithmetic produced a non-finite value", span)
    return Value.quantity(0.0 if value == 0.0 else value, unit)


def _compare(op: str, left: Value, right: Value, span: Span | None) -> bool:
    # Exact comparison (spec/specification.md 3.3): Python's native
    # int/int and int/float comparisons are exact beyond 2^53, so do not
    # coerce to float (round-18 review).
    if (
        left.kind in ("int", "float")
        and right.kind in ("int", "float")
        or (
            left.kind == "duration"
            and right.kind == "duration"
            or left.kind == "quantity"
            and right.kind == "quantity"
            and same_dimension(left.unit, right.unit)
        )
    ):
        a, b = left.data, right.data
    else:
        raise _type_error(op, left, right, span)
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    return a >= b


def _unary(op: str, value: Value, span: Span | None) -> Value:
    result = _unary_op(op, value, span)
    if value.material:
        result.material = True
    return result


def _unary_op(op: str, value: Value, span: Span | None) -> Value:
    if op == "!":
        if value.kind != "bool":
            raise EvalError("T001", f"unsupported unary ! on {type_name(value)}", span)
        return Value.boolean(not value.data)
    if op == "-":
        if value.kind == "int":
            return Value.integer(_clamp_i64(-value.data))
        if value.kind == "float":
            return _float_result(-value.data)
        if value.kind == "duration":
            if value.data == 0:
                return value
            raise EvalError("T001", "negated duration", span)
        if value.kind == "quantity":
            negated = -value.data
            if value.unit.suffix == "K" and negated < 0.0:
                raise EvalError(
                    "T001", "negation produced a value below absolute zero", span
                )
            # Canonical zero: -0.0 is 0.0 in the value projection and the
            # hash (round-19 review). Decibels negate their amount; only
            # binary arithmetic is prohibited for affine/log units.
            return Value.quantity(0.0 if negated == 0.0 else negated, value.unit)
        raise EvalError("T001", f"unsupported unary - on {type_name(value)}", span)
    raise EvalError("T001", f"unknown unary operator {op}")


def _type_error(op: str, left: Value, right: Value, span: Span | None) -> EvalError:
    return EvalError(
        "T001",
        f"unsupported binary op {op} on {type_name(left)} and {type_name(right)}",
        span,
    )


# -- profile merge / patches ---------------------------------------------


def _merge_profile(base: Value, overlay: Value) -> Value:
    if base.kind != "table" or overlay.kind != "table":
        return overlay
    out = dict(base.data)
    for key, value in overlay.data.items():
        if key in out and out[key].kind == "table" and value.kind == "table":
            out[key] = _merge_profile(out[key], value)
        else:
            out[key] = value
    return Value.table(out)


def _paths_overlap(left: list[Any], right: str) -> bool:
    try:
        other = _parse_path(right)
    except EvalError:
        # An immutable path that the patch grammar cannot express (a
        # non-ASCII key, for example) still overlaps any ancestor write:
        # fail closed by comparing its raw segments.
        raw = right.split(".") if right else []
        text = [str(segment) for segment in left]
        return text[: len(raw)] == raw or raw[: len(text)] == text
    return left[: len(other)] == other or other[: len(left)] == left


def _parse_path(path: str) -> list[Any]:
    """Strict `segment { '[' digits ']' }` path, matching the parser."""
    if not path:
        raise EvalError("E019", "patch path is empty")
    segments: list[Any] = []
    for part in path.split("."):
        if not part or not (part[0].isalpha() or part[0] == "_"):
            raise EvalError("E019", f"invalid patch path segment `{part}`")
        cursor = 0
        while cursor < len(part) and (part[cursor].isalnum() or part[cursor] == "_"):
            cursor += 1
        name = part[:cursor]
        if not all(char.isascii() for char in name):
            raise EvalError("E019", f"invalid patch path segment `{part}`")
        segments.append(name)
        while cursor < len(part):
            if part[cursor] != "[":
                raise EvalError("E019", f"invalid patch path segment `{part}`")
            close = part.find("]", cursor)
            if close < 0:
                raise EvalError("E019", f"unclosed patch path index in `{part}`")
            digits = part[cursor + 1 : close]
            if not digits.isdigit():
                raise EvalError("E019", "patch path index is not an integer")
            segments.append(int(digits))
            cursor = close + 1
    return segments


def _set_path(
    value: Value,
    segments: list[Any],
    new: Value,
    target: str,
    diags: list[Diagnostic],
    span: Span | None,
) -> tuple[Value, bool]:
    """Set `new` at `segments`, creating missing intermediate tables.

    A path blocked by a scalar or an array index that does not exist warns
    W004 and leaves the whole tree unchanged, matching the Rust
    `patch_set`/`apply_patches` rollback (SOLID-058). Returns the value and
    whether the set applied, so a failed hop never leaves a partially
    created intermediate behind in an ancestor.
    """
    if not segments:
        return new, True
    head, rest = segments[0], segments[1:]
    if isinstance(head, int):
        if value.kind != "array" or head < 0 or head >= len(value.data):
            diags.append(
                Diagnostic(
                    "W004",
                    "warning",
                    f"patch target `{target}` is blocked or out of bounds",
                    span=span,
                )
            )
            return value, False
        items = list(value.data)
        if rest:
            updated, applied = _set_path(items[head], rest, new, target, diags, span)
            if not applied:
                return value, False
            items[head] = updated
        else:
            items[head] = new
        return Value.array(items), True
    if value.kind != "table":
        diags.append(
            Diagnostic(
                "W004",
                "warning",
                f"patch target `{target}` is blocked or out of bounds",
                span=span,
            )
        )
        return value, False
    fields = dict(value.data)
    if rest:
        child = fields.get(head)
        if child is None:
            # Match Rust's `patch_parent`: the type of the created
            # intermediate follows the next hop, so `a[0]` creates an
            # array and `a.b` creates a table.
            child = Value.array([]) if isinstance(rest[0], int) else Value.table({})
        updated, applied = _set_path(child, rest, new, target, diags, span)
        if not applied:
            return value, False
        fields[head] = updated
    else:
        fields[head] = new
    return Value.table(fields), True


def _remove_path(
    value: Value, segments: list[Any], diags: list[Diagnostic], span: Span | None
) -> Value:
    if not segments:
        return value
    head, rest = segments[0], segments[1:]
    if isinstance(head, int):
        if value.kind != "array" or head < 0 or head >= len(value.data):
            diags.append(
                Diagnostic("W004", "warning", "remove target missing", span=span)
            )
            return value
        items = list(value.data)
        if rest:
            items[head] = _remove_path(items[head], rest, diags, span)
        else:
            items.pop(head)
        return Value.array(items)
    if value.kind != "table":
        diags.append(Diagnostic("W004", "warning", "remove target missing", span=span))
        return value
    fields = dict(value.data)
    if head not in fields:
        diags.append(
            Diagnostic("W004", "warning", f"remove target `{head}` missing", span=span)
        )
        return value
    if rest:
        fields[head] = _remove_path(fields[head], rest, diags, span)
    else:
        del fields[head]
    return Value.table(fields)


def _rename_path(
    value: Value,
    segments: list[Any],
    new_name: str,
    diags: list[Diagnostic],
    span: Span | None,
) -> Value:
    if not segments:
        raise EvalError("E019", "rename needs a path", span)
    head, rest = segments[0], segments[1:]
    if isinstance(head, int):
        if value.kind != "array" or head < 0 or head >= len(value.data):
            raise EvalError("E019", "rename path out of bounds", span)
        items = list(value.data)
        items[head] = _rename_path(items[head], rest, new_name, diags, span)
        return Value.array(items)
    if value.kind != "table":
        raise EvalError("E019", "rename descends through a non-container", span)
    fields = dict(value.data)
    if head not in fields:
        diags.append(
            Diagnostic("W004", "warning", f"rename source `{head}` missing", span=span)
        )
        return value
    if rest:
        fields[head] = _rename_path(fields[head], rest, new_name, diags, span)
        return Value.table(fields)
    if new_name in fields:
        raise EvalError("E019", f"rename target `{new_name}` already exists", span)
    renamed: dict[str, Value] = {}
    for key, item in fields.items():
        renamed[new_name if key == head else key] = item
    return Value.table(renamed)


# -- blobs ----------------------------------------------------------------


def _semver(text: str) -> tuple[int, int, int] | None:
    """Strict `major.minor.patch` with u64 parts, like the shipped gate.

    An unparseable version fails the comparison closed: the caller has
    already rejected malformed metadata with E020, so this mirrors the
    Rust `version_at_least` defense-in-depth rule.
    """
    parts = text.split(".")
    if len(parts) != 3:
        return None
    out: list[int] = []
    for part in parts:
        if not part or not part.isdigit():
            return None
        value = int(part)
        if value > 0xFFFF_FFFF_FFFF_FFFF:
            return None
        out.append(value)
    return out[0], out[1], out[2]


def _version_at_least(have: str, need: str) -> bool:
    h = _semver(have)
    n = _semver(need)
    return h is not None and n is not None and h >= n


def _is_sha256(text: str) -> bool:
    """`sha256:<64 hex>`, the envelope result wire shape (Rust `is_sha256`)."""
    hex_digits = text[7:] if text.startswith("sha256:") else ""
    return len(hex_digits) == 64 and all(
        char in "0123456789abcdefABCDEF" for char in hex_digits
    )


# L-P35: envelope.profile is the sandbox/budget profile; the authority
# vocabulary is separate from the tool handshake names above.
_PROFILES = {"strict", "data", "agent", "trusted"}
_AUTHORITIES = {"evaluate", "read-secrets", "inspect", "apply", "sign"}
# The receiver's default held authority set (review M4). A Data envelope
# may declare any subset; the declaration must be a subset of the held
# set, include `evaluate`, and, when the document reads the environment or
# a secret literal, include `read-secrets` (the shipped gate order is
# E047 > E049 > E048 > E033/E042).
_HELD_AUTHORITIES = frozenset(_AUTHORITIES)

_KNOWN_CAPABILITIES = {
    "check",
    "eval",
    "convert",
    "lock",
    "audit",
    "explain",
    "generate",
    "fmt",
    "inspect",
    "graph",
    "repair",
    "doc",
    "serve",
}


def _charge_size(value: Value) -> int:
    if value.kind == "string":
        return 1 + len(value.data.encode("utf-8"))
    return 1


def _hash_projection(value: Value | None, seeds) -> object:
    from .export import MARKER, to_json_value

    if value is None:
        return None
    if value.kind == "secret" or (
        value.material and value.kind not in ("table", "array", "blob")
    ):
        return {"$active.secret": MARKER}
    if value.kind == "table":
        return {key: _hash_projection(item, seeds) for key, item in value.data.items()}
    if value.kind == "array":
        return [_hash_projection(item, seeds) for item in value.data]
    if value.kind == "blob":
        return {
            "$active.blob": {
                "hash": value.data.hash,
                "size": value.data.size,
                "media_type": value.data.media_type,
                "tainted": value.data.tainted,
            }
        }
    return to_json_value(value, seeds=seeds)


def _dotted(prefix: str, key: str) -> str:
    return f"{prefix}.{key}" if prefix else key


def _material_paths(root: Value, prefix: str = "") -> set[str]:
    found: set[str] = set()
    stack: list[tuple[Value, str]] = [(root, prefix)]
    while stack:
        value, path = stack.pop()
        if (
            value.kind in ("secret", "string")
            and value.material
            or value.kind == "blob"
            and value.data.tainted
        ):
            found.add(path)
        elif value.kind == "table":
            for key, item in value.data.items():
                stack.append((item, _dotted(path, key)))
        elif value.kind == "array":
            for item in value.data:
                stack.append((item, path))
    found.discard("")
    return found


def _mark_material_paths(root: Value, paths: set[str], prefix: str = "") -> None:
    if prefix in paths:
        _mark_material_tree(root)
        return
    if root.kind == "table":
        for key, item in root.data.items():
            _mark_material_paths(item, paths, _dotted(prefix, key))
    elif root.kind == "array":
        for item in root.data:
            _mark_material_paths(item, paths, prefix)


def _mark_material_tree(value: Value) -> None:
    if value.kind in ("table", "array"):
        children = value.data.values() if value.kind == "table" else value.data
        for item in children:
            _mark_material_tree(item)
    else:
        value.material = True


def _contains_secret(value: Value) -> bool:
    if value.kind == "secret" or value.material:
        return True
    if value.kind == "blob":
        return bool(value.data.tainted)
    if value.kind == "array":
        return any(_contains_secret(item) for item in value.data)
    if value.kind == "table":
        return any(_contains_secret(item) for item in value.data.values())
    return False


def _document_salt(module: Module) -> bytes:
    """Mirror the shipped arena projection in creation order.

    Main nodes keep parser creation order (interpolation/expression spans
    are not reliable ordering keys); the schema contributes a `?` per
    field plus `ST` at its source position; a profile table sits after
    its own fields; included nodes arrive after main nodes; the root
    table is last.
    """
    profile_ids = set(module.profiles.values())
    items: list[tuple[str, object]] = []
    for index, node in enumerate(module.nodes):
        if index == module.root or index in profile_ids or index in module.internal_ids:
            continue
        items.append(("node", (index, node)))
    # Schema: `?` per field, then ST, at the schema's source position.
    if module.schema is not None and module.schema_span is not None:
        position = 0
        for offset, (_kind, item) in enumerate(items):
            index, node = item
            if node.span is not None and node.span.line > module.schema_span.line:
                position = offset
                break
            position = offset + 1
        pseudo: list[tuple[str, object]] = [
            ("field", None) for _field in module.schema.fields
        ]
        pseudo.append(("schema", list(module.schema.fields)))
        items[position:position] = pseudo
    # Profile tables: after their last direct field.
    for node_id in module.profiles.values():
        table = module.get(node_id)
        positions = []
        for child in table.fields.values():
            for offset, (kind, item) in enumerate(items):
                if kind == "node" and item[0] == child:
                    positions.append(offset)
        insert_at = max(positions) + 1 if positions else 0
        items.insert(insert_at, ("node", (node_id, table)))
    if module.root is not None:
        items.append(("node", (module.root, module.get(module.root))))
    hasher = blake3()
    hasher.update(b"active-doc-salt/v1")
    for index, (kind, item) in enumerate(items):
        hasher.update(index.to_bytes(8, "little"))
        if kind == "field":
            hasher.update(b"?")
        elif kind == "schema":
            hasher.update(b"ST")
            for key in item:
                hasher.update(key.encode("utf-8"))
                hasher.update(b"\x00")
        else:
            node_index, node = item
            _salt_node(hasher, node, module, node_index)
    return hasher.digest()


def _salt_node(hasher, node, module, index) -> None:
    kind = node.kind
    if kind == "literal":
        hasher.update(b"L")
        _salt_scalar(hasher, node.value)
    elif kind == "quantity":
        hasher.update(b"Q")
        hasher.update(node.unit.suffix.encode("utf-8"))
    elif kind == "table":
        hasher.update(b"T")
        for key in node.fields:
            hasher.update(key.encode("utf-8"))
            hasher.update(b"\x00")
    elif kind == "array":
        hasher.update(b"A")
        hasher.update(len(node.children).to_bytes(8, "little"))
    elif kind == "secret":
        hasher.update(b"S")
    elif kind == "content_addressed":
        hasher.update(b"B")
    elif kind == "ident":
        target = getattr(module, "ident_target", {}).get(index)
        if target is not None:
            hasher.update(b"R")
        else:
            hasher.update(b"I")
            hasher.update((node.name or "").encode("utf-8"))
    elif kind == "env":
        hasher.update(b"E")
        hasher.update((node.name or "").encode("utf-8"))
    elif kind == "interpolate":
        hasher.update(b"P")
        hasher.update(len(node.parts).to_bytes(8, "little"))
    elif kind == "binary":
        hasher.update(b"O")
    elif kind == "unary":
        hasher.update(b"U")
    else:
        hasher.update(b"?")


def _salt_scalar(hasher, value: Value) -> None:
    if value.kind == "null":
        hasher.update(b"n")
    elif value.kind == "bool":
        hasher.update(b"t" if value.data else b"f")
    elif value.kind == "int":
        hasher.update(int(value.data).to_bytes(8, "little", signed=True))
    elif value.kind == "float":
        import struct

        hasher.update(struct.pack("<d", float(value.data)))
    elif value.kind == "string" or value.kind == "secret":
        hasher.update(b"s")
        hasher.update(len(value.data.encode("utf-8")).to_bytes(8, "little"))
    elif value.kind == "duration":
        hasher.update(b"d")
        hasher.update(int(value.data).to_bytes(8, "little"))
    elif value.kind == "quantity":
        hasher.update(b"q")
        hasher.update(value.unit.suffix.encode("utf-8"))
    elif value.kind == "table":
        hasher.update(b"T")
        for key in value.data:
            hasher.update(key.encode("utf-8"))
            hasher.update(b"\x00")
    elif value.kind == "array":
        hasher.update(b"A")
        hasher.update(len(value.data).to_bytes(8, "little"))
    elif value.kind == "blob":
        hasher.update(b"b")
        hasher.update(value.data.media_type.encode("utf-8"))
        hasher.update(b"t" if value.data.tainted else b"u")
