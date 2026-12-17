# ACTIVE Schema Validation (C-031)

Validation walks the fully evaluated value tree against the active schema
tree and reports every violation as a structured diagnostic. It runs
**after evaluation, after profile merge, and after patch application**
(spec §2.9 ordering), **before export and conversion**. Validation
never drops or rewrites user data: the single exception is resilient
default filling (§9), which only adds schema-declared values for
missing keys.

## 1. When validation runs

- Only when the document declares a schema (`Module::schema` is `Some`).
  Documents without schemas validate trivially (no diagnostics).
- Exactly once per `evaluate()` call, on the final merged result.
- `let` bindings are not validated: schemas describe the exported value
  tree, and bindings never export.

## 2. The walk

Validation pairs each schema node with its value by key, recursively:

- The root schema pairs with the root table; a nested schema field named
  `k` pairs with the value table's key `k` (including inline-table
  values: `{…}` literals are ordinary tables).
- Pairs are visited in **schema field order** (source order), so
  diagnostics are deterministic for a fixed input.
- Arrays pair positionally: element `i` validates against the element
  schema with path `<path>[<i>]`. Length is unconstrained (the grammar
  gives `Array` no length arguments).
- A schema field whose value key is absent is a **missing key** (§5).
  A value key with no schema field is **ignored** in open tables
  (open-world); closed tables reject it (§10).
- Constraint argument values (`min`, `max`, …) are read from the
  evaluated node map: they are ordinary expression nodes evaluated with
  the document (C-030). An argument that somehow has no evaluated value
  is skipped defensively (never a crash, never a false violation).

## 3. Type acceptance (T002 on mismatch)

| Schema type | Accepted values |
|---|---|
| `Null` | `null` only (absent keys are also accepted, §5) |
| `Bool` | booleans |
| `Int` | integers. Bytes literals (`512MiB`) evaluate to integers and check here, including `min`/`max` bounds |
| `Float` | floats **and integers** (widening: an integer is always exactly the value it names; the reverse is lossy and rejected) |
| `String` | strings |
| `Duration` | durations (normalized to ms at evaluation) |
| `Bytes` | integers (byte literals evaluate to integers, and plain
  integers are indistinguishable from them — any integer is accepted;
  byte-ness is erased at evaluation, a known limitation) |
| `Secret` | secrets |
| `Any` | anything, always valid |
| `Table` (open) | tables; nested entries recurse when the schema table has them |
| `Enum(…)` | strings are checked for membership in §4 (T003), non-strings fail here |
| `Array<T>` | arrays; every element recurses into `T` |
| `OneOf(A, B, ...)` | a value satisfying any branch (L-P10). Every branch is tried with its full constraints; a branch trial is transactional, so a failing branch leaves no diagnostic, fill, rename, or coercion behind. A side-effect-free branch win takes precedence over a branch that would need a resilient repair. No branch accepts produces one T002 naming the branch list and up to four branch reasons in source order (`(+N more branches)` beyond four); two branches that would each need a repair make the value ambiguous (T002) instead of letting branch order decide |

Anything else is T002: `schema violation at '<path>': expected <type>,
got <kind>`, where `<kind>` is the coarse kind name (`null`, `boolean`,
`number`, `string`, `duration`, `array`, `table`, `secret`,
`quantity:<unit>`). Kinds never contain values, so secrets cannot leak
through them.

## 4. Constraints (T003 on violation)

Checked only after the type accepts the value:

- **Numeric** (`Int`, `Float`): `min`/`max` compare in a common domain —
  integers as `i64`, floats as `f64`, durations in ms, byte counts as
  integers. An `Int` bound on a `Float` field (and vice versa) compares
  through `f64`. A bound of an incomparable kind (e.g. a string `min`
  on an `Int` field) is a **schema bug**, reported once as T003
  `incomparable min bound for Int fields` — it points at the value span
  like any other violation, never at secret data.
- **String**: `min_len`/`max_len` count Unicode scalar values
  (`str::chars().count()`); `pattern` must match (see below).
- **Duration/Bytes**: `min`/`max` accept duration values, byte-count
  integers, or plain integers (read as ms / bytes respectively). Any
  other bound kind — notably `Float` bounds on `Bytes` fields — is an
  incomparable-bound schema bug (below).
- **Enum**: membership in the declared member list, else T003 quoting
  the members: `not a member of Enum("a", "b")`. Members are grammar
  string literals, safe to quote. Optional parallel `descriptions`
  document each member; a length mismatch is a once-per-field T003
  schema bug and descriptions never affect membership
  (spec/schema-extensions.md section 3).
- **Schema bugs are reported once per schema field, not per value**: an
  uncompilable pattern or an incomparable bound emits a single T003 the
  first time the walk reaches it (deterministic: schema order decides);
  the broken constraint is then skipped for the remaining values while
  genuine per-value violations keep reporting per value.
- **Pattern**: unanchored regular-expression search via the `regex`
  crate (JSON-Schema-style: authors anchor with `^…$` for a full
  match). A pattern that fails to compile is a schema bug: T003
  `invalid pattern in schema`.
- **Pattern dialect (G24)**: the accepted language is the Rust `regex`
  crate's default syntax: character classes, anchors, Unicode classes,
  alternation, and repetition are in; backreferences and look-around are
  not (the crate rejects them). The dialect is closed: a second
  implementation must use a Rust-compatible engine (or prove the same
  language) and accept exactly this set. A conformance vector set covers
  character classes, anchors, Unicode, and invalid patterns.
- **Format**: `format = "email" | "uri" | "uuid" | "semver"` is an
  anchored full match checked after `pattern`. Mismatch is T003
  `does not match format '<name>'`. An unknown name or a non-string
  argument is a once-per-field T003 schema bug
  (`unknown format '<name>' in schema` for a literal name;
  `unknown format in schema` when the name is computed,
  `incomparable format bound for String fields`).
  Only the closed registry above is accepted so validators stay total
  (spec/schema-extensions.md section 1).
- **Documentation**: `description = "..."` is accepted on any field and
  ignored by validation; it is surfaced by docgen. It never affects
  verdicts (spec/schema-extensions.md section 2).

Detail strings are structural (`below minimum`, `above maximum`,
`too short`, `too long`, `does not match pattern`, …): evaluated
values and **computed** bounds are never echoed into messages (secret
invariant, §7). A bound or expectation the schema spells as a literal
is source text and is redacted when it carries authored material; evaluated surfaces also seed host values.

## 5. Missing keys (T004)

A schema field with no corresponding value key is T004 (`missing
required key`) unless:

- the field declares a `default` — strict mode still reports T004
  (explicitness), while resilient mode fills the default and records
  W005 instead (§9). A default that cannot be applied (defensive;
  unreachable on well-formed evaluations) reports T004 noting the
  failure rather than going silent. Deprecated fields with a
  default are exempt from strict explicitness (omission is the
  migration path; §9); or
- the field's type is `Null` **and it declares no default** — absence
  is equivalent to null. `Null` with a `default` follows the default
  rule above in both modes; or
- the field is absent **and** its `requires` target is absent or
  disabled — the conditional does not trigger. When the target is
  present and enabled (`true`, non-empty, non-zero; secrets count),
  the missing field is T004 naming both paths
  (`missing required key (required by present '<target>')`) for a
  literal target; a computed target renders `(required by a computed
  requires target)` and is never echoed. A resilient default fill
  satisfies presence (spec/schema-extensions.md section 4).

`requires` is a biconditional (L-P10): **field present iff trigger
enabled**. The excuse above covers the absent-field direction; the
reverse direction is T010 (`conditional field present while its
`requires` trigger is disabled`). A present field whose trigger is
absent, `false`, `""`, `0`, `null`, or an empty table/array is a
violation naming the field and, when the target is a real schema path,
the target. The four-row truth table:

| trigger | field | result |
|---|---|---|
| enabled | present | valid |
| enabled | absent | T004 (a resilient default fill still satisfies presence) |
| disabled/absent | absent | valid (B-001) |
| disabled/absent | present | T010 |

The span is the schema field's own span for a missing key (there is no
value to point at). T010 is about a *present* field, so it uses the
field's value span when resolvable and the schema field span otherwise.

Both directions read the **post-patch** evaluated tree: patches apply
before schema validation (§1), so a patch that enables or disables a
trigger — a sibling spelling or the document-root fallback — changes the
T004/T010 outcome exactly as an authored value would. The sibling
spelling is authoritative whenever it is present, even when its value
disables the trigger; the root fallback applies only when the sibling is
absent, so the two spellings cannot disagree. The root fallback never
reads the pre-patch arena value.

## 6. Modes

- **Strict** (`Engine.resilient == false`, the CLI default): all
  violations are collected in deterministic order, then evaluation
  fails with `EvalError::ValidationFailed` carrying every diagnostic.
  No value tree is returned: a violation is fatal. The CLI prints each
  diagnostic and exits 1.
- **Resilient** (`Engine.resilient == true`, CLI `--resilient`): the
  same diagnostics are collected and returned alongside the value
  tree, with schema defaults filled (§9) and schema-driven repairs
  applied (§10.1–§10.2). Export proceeds; the CLI
  exit code follows the standard policy (any Error diagnostic exits
  1, but the output is still produced).

`Engine::new()` defaults to resilient, preserving the alpha behavior
that evaluation succeeds; the CLI passes its `--resilient` flag into
the engine so the default invocation is strict.

## 7. Security and determinism

- Messages quote only schema-authored literals (paths, type names, redacted when material,
  enum members, and literal bounds/expectations) and kinds. Actual
  values and computed bounds never appear — a `secret()` value, an
  environment value, or any computed bound cannot reach a diagnostic,
  a log, or an export through validation.
- Same input → same diagnostics in the same order: schema field order
  drives the walk, message templates are fixed, and spans resolve
  deterministically (§8).

## 8. Span policy

Diagnostics prefer the **value span** (where the user fixes the
problem), resolved by walking the arena value tree alongside the
result tree: when a result key matches an arena child key, its
recorded span is used. Patched or profile-merged values attribute to
their key's home span in the base tree — deterministic and usually
where the key is declared; ideal patch-line provenance is future work
(see Memories-and-Observations 2026-10-16). Array elements resolve
positionally against the arena array when the lengths line up, so
nested arrays attribute to their own level. When no value span
resolves, the **schema field span** is used; missing-key diagnostics
always use the schema span. Every span carries its file in multi-file
documents.

## 9. Schema-driven defaults (C-032)

A schema field with a missing value and a declared `default` behaves
by mode:

- **Strict**: T004 (`missing required key`, with a message noting that
  strict mode requires explicit values despite the default). Strict
  means explicit: every value in the tree is written by someone.
  Exception: a *deprecated* field with a default may be omitted —
  omitting it is the migration path, so strict leaves the key absent
  instead of failing (resilient still fills it with W005; explicit
  use still warns via L005).
- **Resilient**: the evaluated default is inserted into the result
  tree at the missing key and a W005 warning is recorded (`filled
  missing key '<path>' from schema default`, at the schema field
  span). The filled value is then validated exactly like a written
  value, so a mistyped default surfaces as T002/T003 rather than
  corrupting the tree silently.

Only leaf fields fill: a missing table (even one whose schema has
entries) is T004 in both modes, and array positions are never
synthesized. Defaults are ordinary evaluated expressions, so they can
use literals, env refs, and arithmetic — and the usual secret rules
apply (a filled secret redacts on export; W005 never names values).

A default on a disjunction is the weakest disjunct (L-P10): it fills
only when no source provides the key (the L-P09 schema-default
priority), never participates in a merge conflict, and must satisfy at
least one branch of its own disjunction. That check runs on every
evaluation, in both modes (a bad default is a schema defect, not a
mode-dependent surprise), and reports one T002 naming the field, the
default, and the branch list. The check also covers computed defaults,
using the evaluated value.

## 10. Closed tables (C-032)

A schema table with `closed = true` rejects value keys with no
corresponding schema field: T005 (`unexpected key '<key>' in closed
table`) at the value expression's span (the parser records spans on
value nodes, so this is the token that produced the value — same line
as the key in practice), falling back to the schema table span when
unresolvable. Open tables (the default) keep ignoring extra keys.
Nesting composes: each table enforces its own flag.

**Root metadata exemption (G23).** At the document root only, the
closed-table check exempts three document metadata keys:
`active_mode`, `active_capabilities`, and `active_profile`. They
describe the document, not its data; a closed root must not reject its
own mode or the profile it selects. Nested tables keep the strict rule
(a nested `active_mode` is an ordinary key), and `envelope` is not
exempt unless a profile says otherwise.

Closing is auditable (L-P11). A clean evaluation that binds an L-T06
receipt records every closed table instance in `receipt.closed_tables`:
its dotted document path (`"."` for the root) and the key names present
at it, sorted. The entry is structural — key names only, never values or
material — and it is the receipt's "these keys were present when I
closed it". Opening or closing the flag later is a breaking change the
compatibility check reports (C046, `spec/schema-evolution.md` §2); the
promise is about keys, so closing never changes the evaluated value.

### 10.1 Key repair (C-016 phase 2, wired here)

An unexpected key is scored against the schema field names with the
phase-2 similarity engine (`best_key_match`). Suggestions clear the
medium band (≥ 0.70) in both modes — informational only, never
applied there. Renames additionally require the high band
(≥ 0.85, the C-016 item threshold). On a match:

- **Strict**: the T005 message gains `; did you mean '<field>'?`
  and a `KeyTypo` repair attachment (confidence = the score;
  `safe` follows the canonical near-identical-edit rule) for
  tooling (the LSP `apply healing` action). The tree is untouched:
  key identity is semantic, and strict mode requires explicitness —
  the missing field still reports T004 alongside.
- **Resilient**: when the value already type-checks against the
  suggested field and the target key is absent (never clobber a
  written key), the key is renamed in the result tree and an H005
  warning is recorded (`renamed key '<a>' to '<b>' (confidence
  <n>)`, with the applied repair attached; renames always warn,
  even at ≥ 0.95, because a key identity changed). The stale
  missing-key T004 for the healed path is retracted, queued
  default fills for it are cancelled, and the renamed subtree
  is revalidated like a written value — constraints still bite,
  and nested typos queue further renames to a fixpoint. A value at
  a structurally material path (a secret locator source, its
  aliases, a profile selection, or a fallback container) is never
  renamed: the taint map follows the source path, so moving the
  value would publish it. The T005 is collected with its suggestion
  and the tree is kept as-is. Otherwise (low score, mistyped value,
  or taken target) the T005 is collected with its suggestion and the
  tree is kept as-is. A rename target is applied verbatim; a target
  that is not a valid dotted path segment (for example a numeric key)
  is reachable by evaluation but not by later `@patch`/`inspect` paths,
  so identifier targets are the portable choice.

### 10.2 String coercion (C-016 phase 3, wired here)

A T002 mismatch where the value is a string that parses as the
target type (`Int`, `Float`, `Bool`, `Duration` via the phase-3
functions) is coercible:

- **Strict**: the T002 message notes coercibility (`expected
  Duration, got string (coercible under --resilient)`). A
  recognized sentinel word (`"unlimited"`, `"none"`, `"inf"`, …)
  is named by intent instead (`sentinel 'unlimited' signals limit
  but the schema designates no value — set an explicit value or a
  schema default`): sentinels are never mapped, because the schema
  language has no syntax for designating their values and guessing
  would invent data. The echoed word is safe — it is one of a
  fixed dictionary, never user data.
- **Resilient**: the parsed value replaces the string, an H007
  warning is recorded (value-free, per §7), and the coerced value
  is constraint-checked like a written one (an out-of-range
  coercion still reports T003).

**Accepted coercion vocabulary (LANG-B-024).** Coercion accepts exactly these
spellings; anything else keeps the T002:

| Target | Accepted spellings |
|---|---|
| `Int` | an optional sign and decimal digits (`"42"`, `"-7"`) |
| `Float` | an optional sign, digits, and at most one fraction (`"1.5"`, `"2"`, `"-0.25"`) |
| `Bool` | `true`/`yes`/`on`/`1` and `false`/`no`/`off`/`0`, case-insensitive |
| `Duration` | a non-negative number followed by a known unit suffix (`"5s"`, `"1.5h"`, `"300ms"`) |

A negative or non-finite duration is **rejected**, not clamped (the B-011
pin, `heal.rs:258-263`): clamping `"-5s"` to `0ms` turned an authoring
error (or a "no timeout" sentinel) into "expires immediately" behind a
generic H007. The T002 stands and the author sees the real problem. The
same rule governs arithmetic results (L-P44, `specification.md` §4.3): a
negative duration result is T001, never `0ms`.

Float coercion rejects exponent notation (`"1e3"`) and the `nan`/`inf`
spellings: the grammar has no exponent notation and non-finite values are
errors (LANG-B-009), so coercion never invents a spelling the language
cannot parse nor a value it cannot represent.

## 11. Cross-field checks (L-P19)

A root schema may declare named invariants over the whole document:

```active
schema {
  stage = String
  replicas = Int
  check {
    staging_replicas = stage != "staging" || replicas == 10
  }
}
```

or, in indentation style, `check:` with an indented body. Checks are
allowed only in the **root file's root schema**: a nested data-table
schema, a schema inside a profile, an include, or a nested schema type
that declares one is E020. A field named `check` remains an ordinary
field: the block forms are `check {` and `check:`, while a field is
`check = Type`.

- **Evaluation.** Each predicate is evaluated against the FINAL tree,
  after schema validation, `@constraint` enforcement, profile merge,
  patches, and resilient fills, in declaration order, under the same
  budget and wall clock. Identifiers are root keys; a `let` name or a removed key is T009.
  Dotted references and interpolations resolve through their authored
  value paths, so a removed or type-replaced value is not read from a
  stale node.
- **Incomparable operands.** `Secret` and non-scalar (`Array`/`Table`)
  operands of `==`/`!=` are incomparable: the predicate reports T009
  "could not be evaluated" rather than yielding a constant boolean. A
  check can never become an equality oracle. Any other type or
  arithmetic error (for example division by zero) is also T009, never a
  fatal T001.
- **Diagnostics.** A false predicate is `T009 check '<name>' failed`; a
  non-boolean result is `T009 ... must evaluate to a boolean, got
  <kind>`; an unresolvable predicate is `T009 ... could not be
  evaluated (an operand is missing, material, or not comparable)`. The
  rule name is redacted with the document's material model and the
  message never echoes a value or the predicate. Strict evaluation
  refuses; resilient evaluation collects T009 beside the tree. The T009
  list is capped at 1,024 with a W019 notice.
- **Formatter.** The authored predicate text is emitted verbatim (never
  re-rendered from the expression tree), so `a.port == b.port` keeps its
  meaning. Brace style emits `check { ... }`; indentation style emits
  `check:` with entries one level deeper; both round-trip and are
  idempotent.
- **Surfaces.** `active inspect` lists `{name, source}` (redacted);
  `active compatibility` reports C045 for a rule added, removed, or
  changed. JSON Schema and TypeScript/Go/Rust/Python generators cannot
  express cross-field invariants; they document the gap and leave the
  check in the source.
- **Provenance limit.** The L-T06 bound content hash binds the schema
  version, not the check rules; a rule edit is detected by C045 and the
  version discipline, not by the envelope hash.
- **Blob identity.** A blob's identity has no string interpolation
  form in a check; the rule reports T009. Compare media type/size via
  the schema's blob fields instead.
- **Conformance.** Vectors `0041-schema-check-pass` (clean) and
  `0042-schema-check-fail` (T009) run across the reference, WASM, C ABI,
  Python, and JS embeddings.

## 12. Contracts (L-P22)

A contract attaches an additional schema to one table, so a legacy document
can gain typing one table at a time. The annotation is the reserved table
entry `contract = Table { ... }` (spec/grammar.md section 2.10); it is stored
on the table's schema node, never on a value.

**Projection, not a close.** A contract `C` on table value `v` is the
restriction `v|C` of `v` to the keys `C` declares. A key outside `C` is the
outer schema's business: `C` never flags an extra key, and a top-level
`closed` inside `C` is E020. A table nested inside `C` is a real
sub-object, so its own `closed = true` keeps full force and reports T005 at
its nested path. A contract never fills a missing key: a leaf `default`
anywhere inside a contract is E020, so a passing document's value is
byte-identical with and without the contract.

**Placement.** The annotation may appear at the root schema, in a nested
table, in a `OneOf` branch table, in an `Array` element table, and in an
included schema. The projected path is the owning table's path: the root
contract projects onto the document root (`<root>` in compatibility paths),
a contract on field `server` onto `server`, a contract on the element table
of `Array` field `servers` onto each element (`servers[0]`, ... in the
diagnostic path), a contract on a `OneOf` branch table onto the field, and
an included contract onto the path it merges onto. A `contract =` inside a
contract is E020 at any depth. Schema entries inside a contract take the
live per-type argument set minus `default`; `description` and `requires`
attach to leaf entries only, never to a table entry. Contract metadata
(`version` / `min_reader` / `min_writer`) belongs to the contract's schema
node: it is parsed and compared as part of that contract and never sets the
document version or triggers the reader floor.

**Failure codes.**

| Condition | Code | Message |
|---|---|---|
| Non-`Table` right-hand side, top-level `closed`, leaf `default`, repeated `contract`, contract-in-contract, or the colon form | E020 | parse-time schema error |
| Extra key in a `Table { closed = true, ... }` nested inside a contract | T005 | `schema violation at '<nested-path>': unexpected key '<k>' in closed table` |
| Any contract projection failure (missing required key, type mismatch, `Enum`/`OneOf`/constraint/check/`requires` failure) | T011 | `contract violation at '<path>': <detail>` |

`<detail>` is the underlying schema message copied verbatim from what
T002/T003/T004 would have said at that path, so no value, computed bound, or
expression text is ever echoed (`<path>` is redacted through the document's
material model). The diagnostic carries no contract name: contracts are
unnamed, and path plus detail identify the failure. Every T011 span follows
the T0xx span policy (section 8): the failing projected path's value node
when the arena still lines up, otherwise the contract schema node for the
failing field or table, otherwise none.

**Order and counting.** Contracts on one table are tried in
`contract_identity_key` order, and the first failing projection reports one
T011. Inside one projection exactly one diagnostic is emitted: the first
failure in deterministic depth-first traversal (contract fields in declared
order, nested tables/arrays depth-first, contract check rules after fields
in source order); a nested-closed failure keeps T005. Later failures in that
projection and later contracts on the same table are not emitted. Outer
diagnostics accumulate as in live validation and are not suppressed by a
contract failure; across sibling tables, accumulation resumes. Root-schema
checks run after validation, so a contract T011 precedes a root-check T009.

**OneOf inside a contract.** A `OneOf` field's branch trials run exactly as
live. If no branch wins, the live T002 becomes the projection's single T011
at the field's projected path with the value-free branch-reason detail. A
contract on a branch table is part of that branch's trial: its failure is
rolled back with the trial, another branch may still win, and if every
branch loses the outer verdict is the live single T002. A contract always
projects with `resilient=false` semantics: no fill, coercion, or rename is
ever queued from inside a contract.

**Requires.** A contract field's `requires` resolves relative to its
contract table; a dangling target is the projection's single T011 with the
live T003 wording (never T003 and T011 together), and it consumes the
projection's one-diagnostic slot. A `requires` trigger declared only inside
a contract resolves at the projected path.

**Checks.** A `check { ... }` block is admitted at the root schema and at a
contract root. Contract check rules are evaluated against the projected
table value (a `Match` scrutinee inside such a rule is root-anchored as
L-P23 rules, never rebased), and a false, non-boolean, or unevaluable rule
is the projection's single T011 with the value-free T009-style detail. A
check in a nested table, in a nested table inside a contract, in a
`OneOf`/`Array` table, or in an included root schema is E020; an included
contract root check is admitted and runs.

**Demand cone.** Under `Demand::Cone`, a contract field is validated iff its
projected path or value node is in demand, by the same test outer fields
use; a contract key outside the cone is not validated and never reports a
missing-key T011 artifact. A demanded contract key validates exactly as in
the full run, so cone contract diagnostics are an ordered subsequence of the
full run's. A contract check runs only when its predicate's read paths,
mapped to projected value paths, intersect the cone segment-aware; an empty
or unresolvable footprint runs.

**Secrets and budgets.** A contract path may traverse a secret subtree; the
contract adds no rendering path, and `<path>`/`<detail>` are value-free and
redacted exactly as T002-T010. A contract's schema nodes count in the arena
(E029 at parse, X001 at evaluation), and projection walks only the keys it
declares, charging each visited node into the accounting budget bounded by
X006. An identity that cannot be encoded fails validation with one E020
before any other diagnostic. Budget overruns fail closed with exit 1;
`--resilient` never relaxes a contract (T011 is an Error in both modes).

**Merge.** Two contracts conjoined by include/profile schema merge are a
union deduplicated by `contract_identity_key`, in source/survivor order;
the L-P09 winner rule never drops a contract. Validation, compatibility
pairing, and JSON-Schema branch order are computed by sorting a copy by
identity at that use; the stored list stays in source/survivor order.

**Compatibility.** A contract appearance or removal is reported by
`active compatibility`: an added required key is C040, a narrowed type or
constraint is C042, a check added or changed is C045, nested closed
added/tightened is C046, an appearing contract with only optional fields is
C048, and a removed or loosened contract element is C050
(`CONTRACT_RELAXED`). Empty and metadata-only contracts emit no verdict and
generate no branch; C050 is informational and never fails a check or
validate run.

**Conformance.** Vectors 0141-0145 exercise opt-in clean, projection
violation (T011), a sibling leak control, nested closed (T005), and include
merge conjoin.
