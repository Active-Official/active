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

## 13. Exhaustive match (L-P23)

`match` is a contextual primary (`spec/grammar.md` §2.4) over a
root-anchored dotted path. Its scrutinee is typed, its arms are checked
exhaustive, and it is refused with E055 before evaluation when the type,
arm set, secret posture, or transform stability cannot be proved. Match is
one expression form: there are no guards, patterns beyond string members
and `_`, lambdas, or recursion.

**Resolution.** The scrutinee path is resolved in lockstep through the
final document root and the root schema. The document root is dereferenced
through any interleaving of `Ref`, `Semantic`, and `ApplyConstraint`
wrappers first; a wrapper cycle is E055 message 13. Each segment must name
a key of a value `Table` and a field of the corresponding `SchemaTable`;
a missing schema field is message 1, any other document/schema mismatch
(including a wrapper that is not a table) is message 13. The resolver never
consults `let` bindings, sibling scopes, named schemas, `OneOf` branches,
contracts, or array elements. The terminal schema node must be a
`SchemaField`; a terminal table or array is message 2 (`Table` or
`Array`), a bare Table-typed field is message 2, and any other non-enum
leaf is message 2 with its type label. Contract-declared fields are not
schema fields: a segment present only in a contract is message 1.

**Members.** `Enum(members)` contributes its members; `OneOf` contributes
the union of all-enum branches; a `Secret` branch anywhere in a `OneOf`
(or a terminal `Secret` type) is message 3, while a non-enum branch, an
empty branch list, or a branch cycle is message 2. A mixed or optional
enum is not inferred from a `OneOf`. Members are deduplicated in
first-schema-occurrence order. Arm
members must belong to that set (message 5), a repeated member is message
6, a second wildcard is message 8, and an arm after a wildcard is message
7. Every member must be covered unless a wildcard is present; missing
members are message 4 in schema order, at most eight named with a
`(+N more)` suffix.

**E055 closed messages.** `<path>` is the authored dotted spelling,
`<type>` a type label, `<m>` a schema member or authored pattern. No
evaluated value is rendered. Every authored component (path segment,
member, check name) is redacted at construction with the any-length
authored-text rule, not the four-byte value rule.

| # | Trigger |
|---|---|
| 1 | `match scrutinee '<path>' names no schema path` |
| 2 | `match scrutinee '<path>' has no enum type (it is <type>)` |
| 3 | `cannot match on a secret value: the member would be an oracle` |
| 4 | `match scrutinee '<path>' is missing member '<m>'` / `is missing members '<m1>', '<m2>'` |
| 5 | `match arm '<m>' is not a member of the enum` |
| 6 | `duplicate arm for member '<m>'` |
| 7 | `wildcard arm must be last` |
| 8 | `duplicate wildcard arm` |
| 9 | `match on '<path>' cannot prove its input and result are stable under a profile or patch` |
| 10 | `match scrutinee '<path>' evaluated to a non-member` |
| 11 | `match scrutinee '<path>' is null or missing` |
| 12 | `match scrutinee '<path>' did not evaluate to a string` |
| 13 | `match scrutinee '<path>' does not resolve to the same document and schema path` |

Messages 1, 2, 3, 4, 9, 10, 11, 12, 13 use the whole match node's span;
5 and 6 the offending arm pattern; 7 the first arm after the wildcard; 8
the second wildcard. The file is the match node's file. Static E055
refusals are fatal in strict and resilient modes.

**Static order.** For each match in arena order: resolution (1/13),
classification (3 then 2), transform stability (9), wildcard cardinality
(8), wildcard position (7), arm source order (5 then 6), uncovered members
(4). Only the first failure is reported. The static check runs once per
`evaluate_walk` call, after reference-aware DP bounds and before schema
validation executes, so E055 precedes T002-T009/T011. It judges the whole
arena: root and nested values, let bindings (demanded or not), profile
bodies, patch values, constraint slots, root and contract check predicates
(live or dead), annotations, envelope subtrees, and nested matches. An
undemanded match is still statically checked; it is evaluated only if its
context is evaluated. Expansion copies carry the authored span and file,
so one report never duplicates E055 from copies.

**Eager evaluation.** Every arm is an ordinary evaluated dependency:
counted by static node budgets, graphed, secret/effect/demand-scanned, and
evaluated in topological order. A type error, blob refusal, budget trip,
or diagnostic in a non-selected arm fails the run. The `Match` DP bound is
the maximum over arm bodies with no wrapper increment; the scrutinee is
bounded at its own node; every arm charges its own evaluation; only the
selected arm's clone is charged, through the same measured-clone rule as
`Ref` (a top-level blob payload is charged; a nested blob payload is not).
Selection returns exactly the selected arm's already-evaluated value.

**Runtime selection.** A structurally static secret scrutinee (secret
node/ancestor, profile-material node or path, or a `Secret` schema) or a
runtime `Value::Secret` (including a value containing one) is message 3
before any member comparison. Environment names are canonicalized to
uppercase at every secret-identity seed, propagation, and profile
comparison, so mixed-case `secret.env`/`env` spellings guard identically.
A plain string is never compared against
the secret text set to decide refusal: a guess equal to a secret must
not produce a different diagnostic than any other guess, which would be
an equality oracle. An exact member arm wins; a non-member string falls to `_`
when present, otherwise message 10; `Null` or no value at the path is
message 11; any other kind is message 12. A wildcard covers only
non-member strings: post-walk schema validation still reports the bad
scrutinee. In the main value walk a selected arm with no evaluated value
is S003. In predicate scope the same helper evaluates every arm in source
order with its own account; a non-selected missing value is not fatal, a
selected unevaluable value (missing, material, or over-depth) makes the
predicate unevaluable (T009, or an annotation is unevaluable) rather than
fatal, non-selected warnings are kept, and error-severity diagnostics are
fatal. Predicates evaluate the scrutinee from the final root tree; a
contract-projected arm name resolves against the projected table and maps
back to its root path.

**Transform stability.** Profiles and patches rewrite the result after
the walk, so a match must prove its selection remains explained by the
final tree. With no profile and no patch the check is a no-op. Otherwise
every match whose context cannot prove stability is refused message 9
(profile bodies, patch Set values, undemanded lets, annotation
predicates, and other non-root contexts). Patch targets and rename
destinations are canonicalized through `validate_patch_path` and
`render_path` before overlap (invalid host-built paths fail closed), so
`code[01]` and `code[+1]` overlap the footprint `code[1]`. A host-built
root profile body that cannot be proven to have a concrete write set
(Env, Array, empty root table, non-table, wrapper cycle) fails closed as
unbounded; an empty root write overlaps every non-empty footprint. A
root-walked match is refused
when a profile/patch write path overlaps its footprint: the authored
scrutinee path, every touched path of the Match and the dereferenced
scrutinee target, and every arm-body dependency (transitively through
lets). A root or contract check predicate whose scrutinee is read from
the final transformed tree is stable by construction and is refused only
on a footprint overlap; its arm dependencies are mapped from the
projected table to root paths, with lets resolved in their definition
scope. A single-segment contract arm Ref resolves to the projected
table field even when a same-named root key exists, and its footprint
records the owner-qualified path; a root field that is itself a
transparent wrapper (for example `tls = other`) keeps its own document
path before dereferencing, so the footprint still records `server.tls`.
Check predicate Ref resolution prefers the unwrapped inner Ref's
document path over an authored relative spelling (the relative spelling
is used only when no qualified path exists), so a nested let alias
resolves to `server.tls` even when a same-named root key exists, and an
unscoped secret arm stays silent. An unbounded footprint (computed
path or let cycle) refuses
message 9 fail-closed. The refusal is a conservative "cannot prove",
never a claim of proven instability.

**Determinism and costs.** Arm source order, schema order, arena order,
and profile/patch source order are the only ordering inputs. Eager
evaluation makes charges independent of the selected member. The
whole-arena first-failure rule is the same for strict, resilient,
eval, and active check. Check sites are ordered by schema node and
propagated in 64-site bitset blocks; a Match result path is read from a
node-indexed map, runtime seed text is merged from a high-water mark,
and Match selections are appended in O(1), then sorted once at each
replay/finalization boundary.
Annotation predicate recursion carries one depth/visit state: host-built
graphs stop at the parser's expression depth 64 and 1,000,000 visits,
returning the existing unevaluable-predicate result instead of
exhausting the host stack. Check-predicate visits are budgeted per rule,
so one shared expression DAG is re-walked independently by each rule.
Static plans require the runtime `scrutinee` node to resolve to the same
terminal as the authored path before classification, so a host-built
mismatch is message 13 even when the terminal is secret-typed. Host-built
Match paths are shape-checked like the parser and schema-form decoder
(non-empty, no empty or dotted segment, at most 256 segments) and fail
closed as message 13; path descent is ticked per segment. Let aliases
resolve to their real document paths for both footprint and predicate
reads. Enum member sets are classified once per terminal
schema node and shared by every Match plan; member classification is
charged to the static work counter before cloning, and plan lookup uses
the shared O(1) member set (one `Arc<str>` allocation per member). The
static work ceiling is linear in arena size, rule count, and owner
projections, never a match-count product; shared closure footprints are
memoized by child NodeId and overlap is checked per cached component.
Arm loops and missing-member collection are metered (the diagnostic
collects at most eight redacted names plus a count). Footprint path
selection uses real document paths (root tables and arrays), never
HashMap-order binding labels; duplicate binding labels are resolved
deterministically by smallest name. A Secret branch nested anywhere
inside a `OneOf` is message 3 (never an empty plan), and the E055 path
text redacts the joined dotted path as well as each segment. Post-walk
selected-arm finalization is memoized by selected body NodeId, shares
body-local relative material paths through `Arc`, shares the
locally-material text list when no path-specific text is added, dedups
text sources before cloning, and byte-charges each text clone (the
printed charge adds a constant per clone so secret length never
appears). Predicate-scope Match adapters borrow the scrutinee from the
result/overlay instead of cloning it, and annotation Ref/Ident arm
clones charge actual-minus-DP-bound before cloning. Each eager
predicate-scope Match arm's materialization is also byte-charged (with a
constant printed report) before it is retained, so many host-built arms
sharing one body cannot bypass the total-size budget. Closure reads are
memoized per node with an iterative DAG-safe Enter/Exit walk (cycles
fall back to the seen-guarded full walk for that root); wrapper tables
with no direct paths reuse a single child's Arc pointer, and identical
components dedup by Arc pointer identity; overlap ticks per component
comparison and descendant checks allocate no prefix strings. Static
closure/read walks and check-site reachability tick every node and every
child edge, including duplicate/shared edges before a seen set or cache
can skip them, so host-built fan-out cannot spend O(edges) work
unticketed or evade a short wall budget. Root-registered footprint
canonicalization, direct-name assembly, and closure merges tick every
arm edge, wrapper hop, and sort/merge input; the write-path and value-path
maps bound depth, cycles, and path entries (failing closed as msg9 on
truncation, and skipping write traversal entirely when no profile or
patch exists); contract ownership is skipped when there are no check
rules and otherwise computed once under the metered counter with a
bounded distinct-path count and O(1) owner dedup; owner membership and
clone work is ticked. Wrapper dereferences in the static check are
metered per hop and memoized per node; classification's cached
terminal/secret verdict is carried in the MatchPlan so runtime
`scrutinee_is_secret` is O(1) profile lookups plus the runtime
kind/structural value check and never rescans OneOf branches or wrapper
chains per Match. Static value paths retain every document path per node
(so shared-node aliases all enter check footprints), and profile/check
footprint walks key `seen` without copying long owner/path strings while
charging path and join bytes before allocation. Schema-default path
collection marks default-free subtrees once, so a shared schema DAG with
no defaults costs O(nodes) and cycles/depth are bounded. Overlap checks
charge write-path bytes, per-comparison common-prefix bytes, and each
segment-prefix search; descendants are tested before ancestors and path
byte/segment counts are capped fail-closed. Nested
`Value::Secret` texts inside host-built literal tables/arrays seed
recursively in both cold and memo-hit evaluation and in static profile
analysis; a 1-3 byte secret is exact-only in the substring redactor
(exact whole-value copies still redact) so a short value never rewrites
benign text, and short profile-fallback values follow the same gate.
Analyze-only doc generation marks every affected result path in the
reverse value-dependency closure of a Match (Binary, interpolation, Env
fallback, comprehension, wrappers, root Match) via a dedicated prefix
set that covers each result path's descendants; transparent
Ref/Semantic/ApplyConstraint wrappers are dereferenced before skipping
an enclosing Table/Array container, so an alias of a Match-containing
table keeps benign siblings visible, and only an affected root value
uses the empty prefix (`""`), which covers every descendant. Truncation
fails closed. Check predicate `Ref` targets that are let-binding nodes
unwrap the binding and prefer the inner Ref root path, using the authored
relative spelling only when no qualified path exists; arm lookup tries
the resolved candidates before an expression spelling, in both contract
and root checks. LSP
inlay hints build their secret profile with the walk's value seeds and
Match context, so a material Match result path publishes no normalized
value hint. Check-site alias resolution ticks every wrapper hop and
charges each alias path before inserting all of them; a non-path Ref arm
resolves through a one-time inverse binding-target map (smallest name)
instead of scanning bindings per arm. Check-site owner paths and contract
key sets are shared per contract via `Arc`, with path/key bytes charged
once and total retained bytes capped. The contract-owner walk charges
path-copy bytes before every clone; the demand-cone caller skips owner
collection when there are no check rules and otherwise routes through the
finite-capped budgeted walk with deadline sampling, passing the
precomputed value-path map into contract predicate path resolution.
The plan-less secret identity scan follows nested `OneOf` branches
recursively. `path_is_secret` has an allocation-free fast path for dotted
paths without indices and a segment-boundary prefix-set lookup for Match
result paths. A double-quoted Match arm pattern containing unescaped
`${` is refused as E002 rather than accepted as literal text.
The demand-cone closure charges cone-path bytes and segments, arena-scale
allocations, every profile/patch/merge/secret/annotation/binding loop,
path-index builds and sorts, and contract fixpoint rule/owner/candidate
comparisons; its schema-input, `requires`-chain, and all-path walks are
iterative with cycle/depth/entry/byte caps failing closed, and all
retained alias paths are kept per node so a shared alias produces a
complete cone. `Module::value_paths` expands each node once with depth
256, a 32 MB byte cap, and deterministic smallest binding names; static
Match paths add a 16 MB byte cap. The validator shares the value-path
map, inverse binding targets, material profile/redactor, and per-schema
contract rules, declared keys, identity, table, and list caches;
contract read-path walks poll the deadline with a byte cap, and the
contract identity pre-pass fails closed on schema cycles, depth, entries,
or bytes. A cone cost-model budget failure is reported explicitly
(`fallback_reason`) instead of silently widening to the whole document.
Host-built Match paths cap each segment at 1 MB and the whole path at
2 MB, and segment bytes are charged before the authored join, redaction,
or lookup. The runtime Match scrutinee guard treats only a top-level
`Value::Secret` or tainted blob as a runtime secret (a composite
scrutinee is already a message-12 non-string refusal), and the
structural secret containment scan is iterative with an allocation-free
scalar path. The runtime secret-text collector is iterative with in-place
scalar inspection. Validation's inverse binding targets are a cloned-name-
free id set built under deadline/accountant charges; Ref-arm resolution
returns borrowed paths and charges chain hops and path bytes against a
1 MB per-arm cap and the accountant before lookups. Contract read-path
derivation shares one cumulative 32 MB node/byte budget across the whole
validation pass, and check/annotation Match adapters charge the authored
join before constructing it. Static Match reverse/direct/closure index
builds charge every cloned path and cap each retained bucket at 16 MB.
Schema-form v4 Match encode and decode enforce the shared 1 MB segment and
2 MB total path caps. Schema-input and contract-owner pending stacks cap
pushes at 65,536 entries before allocating child paths.

**Schema forms.** A Match actually encoded in the schema closure raises
the form feature floor to 4 (contracts/per-table checks raise it to 3,
Clock/Instant to 5). A Match inside a check predicate is source-only and
never encoded; a Match redacted to the structural marker or outside the
schema closure does not raise the floor. A form-4 contract-free table
still carries a zero contract count.
