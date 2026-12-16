"""L-P12 expansion: array comprehensions (spec/grammar.md 2.6).

A comprehension is the sole element of its array. Expansion replaces the
array's element with one copy of the element expression per source item,
substituting each free occurrence of the binder with a copy of that item.
The source must be a statically-known, reference-closed array literal: a
literal `[ ... ]` or an acyclic `let` chain that reaches one. A sibling key
or any dynamic source is E050; a chain that revisits a node is E051.

The pass runs before the cycle check and before evaluation, exactly like
the shipped engine (which desugars at the head of its walk), so a cyclic
source reports E051 rather than the evaluator's S001. It is written from
the spec, independently of the Rust source.

The element copy is a value-only traversal: an identifier that merely
ends in the binder's name (`a.x`) is an ordinary member read and keeps its
resolved target. A dotted head (`x.a`, the binder heading a dotted name)
has no field access in R1, so it stays unresolved.
"""

from __future__ import annotations

from .diag import Span
from .model import Module, Node, Value

# Literal shapes a source subtree may contain (spec/budgets.md 1c and the
# reference-closed rule). An interpolation, a name, a reference, an env
# read, a secret, a blob, or a call is refused.
_CLOSED_KINDS = {"literal", "array", "table", "quantity", "unary", "binary"}


class ComprehensionRefusal(Exception):
    """Fatal expansion refusal (E050/E051) with the clause span."""

    def __init__(self, code: str, message: str, span: Span | None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.span = span


def expand_comprehensions(module: Module) -> None:
    """Expand every comprehension in a fixed point, innermost first.

    Raises `ComprehensionRefusal` when a source is dynamic (E050) or its
    `let` chain cycles (E051). L-P15 (spec/grammar.md 2.6): the static
    recursion check runs first and refuses E061.
    """
    _check_no_comprehension_recursion(module)
    while True:
        parents = _comprehension_parents(module)
        if not parents:
            return
        ready = [
            (comp, parent)
            for comp, parent in parents
            if not _has_comprehension(module, _child(module, comp, 0))
            and not _has_comprehension(module, _child(module, comp, 1))
        ]
        if not ready:
            # Only a source that never becomes comprehension-free can stall
            # a round; refuse rather than loop.
            comp, _parent = parents[0]
            raise ComprehensionRefusal(
                "E051",
                "array comprehension source resolves through a cycle",
                _node(module, comp).span,
            )
        for comp, parent in ready:
            _expand_one(module, comp, parent)


def _node(module: Module, node_id: int) -> Node:
    return module.nodes[node_id]


def _child(module: Module, node_id: int, index: int) -> int:
    return _node(module, node_id).children[index]


def _comprehension_parents(module: Module) -> list[tuple[int, int]]:
    """Every comprehension that is the sole element of an array.

    An orphaned comprehension (not an array element) is inert; the parser
    only produces the sole-element form.
    """
    sole_parent: dict[int, int] = {}
    for index, node in enumerate(module.nodes):
        if node.kind == "array" and len(node.children) == 1:
            sole_parent[node.children[0]] = index
    out: list[tuple[int, int]] = []
    for index, node in enumerate(module.nodes):
        if node.kind == "comprehension" and index in sole_parent:
            out.append((index, sole_parent[index]))
    return out


def _has_comprehension(module: Module, root: int) -> bool:
    seen: set[int] = set()
    stack = [root]
    while stack:
        node_id = stack.pop()
        if node_id in seen or not 0 <= node_id < len(module.nodes):
            continue
        seen.add(node_id)
        node = module.nodes[node_id]
        if node.kind == "comprehension":
            return True
        stack.extend(node.children)
        stack.extend(node.fields.values())
        stack.extend(part for kind, part in node.parts if kind == "expr")


def _value_children(node: Node) -> list[int]:
    out = list(node.children)
    out.extend(node.fields.values())
    out.extend(part for kind, part in node.parts if kind == "expr")
    return out


def _check_no_comprehension_recursion(module: Module) -> None:
    """Refuse direct or indirect comprehension recursion with E061.

    Static and before expansion (spec/grammar.md 2.6). The oracle covers
    parser-produced comprehensions only: host-built Ref shapes, the
    dead-check exemption, and owner-search parent edges the model does not
    represent are out of scope and are never claimed here.
    """
    comps = [
        index for index, node in enumerate(module.nodes) if node.kind == "comprehension"
    ]
    if not comps:
        return

    parents: dict[int, list[tuple[int, str]]] = {}

    def add_parent(parent: int, child: int, label: str) -> None:
        if 0 <= child < len(module.nodes):
            parents.setdefault(child, []).append((parent, label))

    for index, node in enumerate(module.nodes):
        if node.kind == "comprehension" and len(node.children) >= 2:
            add_parent(index, node.children[0], "element")
            add_parent(index, node.children[1], "source")
        else:
            for child in _value_children(node):
                add_parent(index, child, "other")
    for entries in parents.values():
        entries.sort()

    reverse_bindings: dict[int, list[str]] = {}
    for name, value in module.bindings.items():
        reverse_bindings.setdefault(value, []).append(name)
    for names in reverse_bindings.values():
        names.sort()

    field_owners: dict[int, list[tuple[str, str]]] = {}
    if 0 <= module.root < len(module.nodes):
        stack = [(module.root, "")]
        seen: set[int] = set()
        while stack:
            node_id, path = stack.pop()
            if node_id in seen or not 0 <= node_id < len(module.nodes):
                continue
            seen.add(node_id)
            node = module.nodes[node_id]
            if node.kind == "table":
                for key, child in node.fields.items():
                    child_path = f"{path}.{key}" if path else key
                    field_owners.setdefault(child, []).append((key, child_path))
                    stack.append((child, child_path))
    for owners in field_owners.values():
        owners.sort()

    ident_target = getattr(module, "ident_target", {})
    binder_marked = getattr(module, "binder_occurrences", set())
    visiting: set[str] = set()

    def closure(name: str) -> set[int]:
        root = module.bindings.get(name)
        if root is None:
            return set()
        if name in visiting:
            return set()
        visiting.add(name)
        out: set[int] = set()
        stack: list[tuple[int, frozenset[str]]] = [(root, frozenset())]
        seen: set[tuple[int, frozenset[str]]] = set()
        while stack:
            node_id, binders = stack.pop()
            if not 0 <= node_id < len(module.nodes):
                continue
            if (node_id, binders) in seen:
                continue
            seen.add((node_id, binders))
            node = module.nodes[node_id]
            if node.kind == "ident":
                name_text = node.name or ""
                head = name_text.split(".")[0]
                if node_id not in binder_marked and head not in binders:
                    target = ident_target.get(node_id)
                    if target is None:
                        target = module.bindings.get(name_text)
                    if target is not None:
                        out.add(target)
                        for target_name in reverse_bindings.get(target, ()):
                            out.update(closure(target_name))
                continue
            if node.kind == "comprehension" and len(node.children) >= 2:
                stack.append((node.children[0], binders | {node.name or ""}))
                stack.append((node.children[1], binders))
                continue
            for child in _value_children(node):
                stack.append((child, binders))
        visiting.discard(name)
        return out

    def scan(root: int, seed: frozenset[str]) -> set[int]:
        out: set[int] = set()
        stack: list[tuple[int, frozenset[str]]] = [(root, seed)]
        seen: set[tuple[int, frozenset[str]]] = set()
        while stack:
            node_id, binders = stack.pop()
            if not 0 <= node_id < len(module.nodes):
                continue
            if (node_id, binders) in seen:
                continue
            seen.add((node_id, binders))
            node = module.nodes[node_id]
            if node.kind == "ident":
                name_text = node.name or ""
                head = name_text.split(".")[0]
                if node_id not in binder_marked and head not in binders:
                    target = ident_target.get(node_id)
                    if target is None:
                        target = module.bindings.get(name_text)
                    if target is not None:
                        out.add(target)
                        for target_name in reverse_bindings.get(target, ()):
                            out.update(closure(target_name))
                continue
            if node.kind == "comprehension" and len(node.children) >= 2:
                stack.append((node.children[0], binders | {node.name or ""}))
                stack.append((node.children[1], binders))
                continue
            for child in _value_children(node):
                stack.append((child, binders))
        return out

    for comp in comps:
        node = module.nodes[comp]
        if len(node.children) < 2:
            continue
        element, source = node.children[0], node.children[1]
        binder = node.name or ""
        best: tuple[int, int, str] | None = None
        queue: list[tuple[int, frozenset[str], int]] = [(comp, frozenset(), 0)]
        seen: set[tuple[int, frozenset[str]]] = set()
        index = 0
        while index < len(queue):
            current, binders, distance = queue[index]
            index += 1
            if best is not None and distance > best[0]:
                break
            if (current, binders) in seen:
                continue
            seen.add((current, binders))
            names = list(reverse_bindings.get(current, ()))
            names.extend(key for key, _ in field_owners.get(current, ()))
            names = sorted(set(names))
            if names:
                targets = scan(element, binders | {binder})
                targets.update(scan(source, binders))
                if current in targets:
                    for name in names:
                        candidate = (distance, current, name)
                        if best is None or candidate < best:
                            best = candidate
            for parent, label in parents.get(current, ()):
                next_binders = binders
                if label == "element":
                    parent_node = module.nodes[parent]
                    if parent_node.kind == "comprehension":
                        next_binders = binders | {parent_node.name or ""}
                queue.append((parent, next_binders, distance + 1))
        if best is not None:
            raise ComprehensionRefusal(
                "E061",
                "comprehension recursion through binding "
                f"'{best[2]}' is forbidden (E061)",
                node.span,
            )


def _closed(module: Module, root: int) -> bool:
    seen: set[int] = set()
    stack = [root]
    while stack:
        node_id = stack.pop()
        if node_id in seen or not 0 <= node_id < len(module.nodes):
            continue
        seen.add(node_id)
        node = module.nodes[node_id]
        if node.kind not in _CLOSED_KINDS:
            return False
        stack.extend(node.children)
        stack.extend(node.fields.values())
    return True


def _resolve_source(module: Module, source: int, clause: Span | None) -> list[int]:
    """The source array's element ids, or a refusal.

    A `let` chain is followed through the parser's resolved targets, and
    only a target that is a `let` value may be followed: a sibling key, a
    dynamic expression, or an unresolved name is E050.
    """
    let_values = set(module.bindings.values())
    targets = getattr(module, "ident_target", {})
    visited: set[int] = set()
    current = source
    while True:
        if current in visited:
            raise ComprehensionRefusal(
                "E051",
                "array comprehension source resolves through a cycle",
                clause,
            )
        visited.add(current)
        node = _node(module, current)
        if node.kind == "array":
            if not _closed(module, current):
                raise ComprehensionRefusal(
                    "E050",
                    "array comprehension source must be reference-closed: "
                    "it contains a value that is not a literal",
                    clause,
                )
            return list(node.children)
        if node.kind == "ident":
            # A binder occurrence is inert: the enclosing comprehension's
            # binder shadows the name, so the source is not a static array
            # or `let` chain (round-13 review). Marked occurrences are
            # refused before the binding fallback can reach a shadowed let.
            if current in getattr(module, "binder_occurrences", ()):
                raise ComprehensionRefusal(
                    "E050",
                    "array comprehension source must be a statically-known "
                    "array literal",
                    clause,
                )
            # A resolved target is authoritative (sibling-first). A `let`
            # value that never entered a scope (a bare binding, or the
            # self-reference in `let a = a`) falls back to its binding.
            target = targets.get(current)
            if target is None:
                target = module.bindings.get(node.name or "")
            if target is None or target not in let_values:
                raise ComprehensionRefusal(
                    "E050",
                    "array comprehension source must be a statically-known "
                    "array literal",
                    clause,
                )
            current = target
            continue
        raise ComprehensionRefusal(
            "E050",
            "array comprehension source must be a statically-known array literal",
            clause,
        )


def _expand_one(module: Module, comp: int, parent: int) -> None:
    node = _node(module, comp)
    element, source = node.children[0], node.children[1]
    binder = node.name or ""
    items = _resolve_source(module, source, node.span)
    copies = [_copy(module, element, binder, item) for item in items]
    _node(module, parent).children = copies
    # Neutralise the clause so a stale reference cannot evaluate it again.
    module.nodes[comp] = Node("literal", value=Value.null(), span=node.span)


def _copy(module: Module, root: int, binder: str | None, item: int) -> int:
    """Copy the element subtree, substituting free binder occurrences.

    A bare occurrence of the binder (`binder is not None`) is replaced by a
    copy of the source item; every other node is copied with its span and
    its resolved name target, so the copy reads exactly what the authored
    node read. Item subtrees are closed literals, so their copies carry no
    names to resolve.
    """
    node = _node(module, root)
    if binder is not None and node.kind == "ident" and node.name == binder:
        return _copy(module, item, None, item)
    children = [_copy(module, child, binder, item) for child in node.children]
    fields = {
        name: _copy(module, child, binder, item) for name, child in node.fields.items()
    }
    parts = [
        (kind, _copy(module, part, binder, item) if kind == "expr" else part)
        for kind, part in node.parts
    ]
    clone = Node(
        kind=node.kind,
        value=node.value,
        children=children,
        fields=fields,
        name=node.name,
        op=node.op,
        unit=node.unit,
        span=node.span,
        parts=parts,
        include_line=node.include_line,
    )
    clone_id = module.add(clone)
    target = getattr(module, "ident_target", {}).get(root)
    if target is not None:
        module.ident_target[clone_id] = target
    if node.kind == "ident" and root in getattr(module, "binder_occurrences", ()):
        # A dotted binder head (`x.a`) stays unresolved in R1; the authored
        # node is never evaluated, so the copy carries the walk-time W001.
        walk_ids = getattr(module, "walk_w001_idents", None)
        if walk_ids is None:
            walk_ids = set()
            module.walk_w001_idents = walk_ids
        walk_ids.add(clone_id)
    return clone_id
