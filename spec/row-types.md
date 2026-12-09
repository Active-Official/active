# Row types for open/closed tables (L-P43)

Status: **normative specification, R4** — the design deliverable of Relay 10
Phase E1. It gives the schema layer's `closed` flag a row-type account so
that L-P09's unification has a type rule to follow. The implementation
stays boolean flags in v1; §5 says why, and §4 maps every existing flag
site.

The proposal this specification realizes, verbatim from
`audit-pack/INNOVATIONS.md:127` (703 characters, mechanically compared
in §8):

> - **L-P43 — PROPOSAL (steal): row types for open/closed tables.** Row polymorphism is the type-theoretic account of "this table has at least these keys, maybe more" (open) vs "exactly these keys" (closed). Active's `closed` flag is a boolean; row types would make open-vs-closed *compositional* (merging two open tables, closing a table, extending a closed table are all typed operations). Proposal: adopt row-type semantics for the schema layer's *specification* (even if the implementation stays boolean flags initially) so that L-P09's unification has a type rule to follow. *Value: medium (mostly conceptual hygiene). Effort: low (spec) → medium (implementation). Order: research track, with L-P09.*

Anchor: SOLID HEAD `2f9b009b` ("docs: row-type specification
corrections round 3 (L-P43)"). L-P09 commits `d4374e61` (unification core)
and `538c7383` (migration audit / release notes) are ancestors of HEAD.

Revision history:

| Rev | Date | Change |
|---|---|---|
| R1 | 2026-12-07 | First spec at HEAD 7949d34f. |
| R2 | 2026-12-08 | Bud's corrections: writable examples (`a = Int`), both merge directions by priority, schema merge separated from value unification, one check-point statement, inventory recounted, root metadata exemption and v1 flat scope, exercisable vectors, gate-0 evidence. |
| R3 | 2026-12-08 | Bud's round-2 findings: corrupted header repaired and the verbatim quote restored with `→`; §1 metalanguage-vs-writable convention stated once and every example probed; §2 include/include cascade stated with probe evidence and every E046-from-schema-merge claim removed; §3 keeps schema merge and value unification separate; §4 inventory recounted at 20aec5f7 (line-hits vs occurrences, scope and every exclusion justified, dispositions per hit class, self count corrected); §5 rejection list completed; §6 vector kinds aligned to the manifest legend and 0135 split into single-direction vectors; §7 negative controls fully specified; §8 gate-0 quote restored verbatim; §9–§11 added (open questions, rejected alternatives, citations). |
| R4 | 2026-12-08 | Bud's round-3 findings: §6.5 corpus verdicts re-probed and corrected (a schema-field disagreement resolves by priority with no rejection, and closed-table extension is a row-layer T005 with no unification opinion); §3 obligation restated as "no layer swallows another's rejection"; §4 inventory recounted at 2f9b009b (76/701/777, whole tree 239/1455/1568, self row 73/92) and the self-count convention stated; §5.5 field-metadata set completed (`removed_in`, leaf-level `deprecated`, Blob-only and Enum-only arguments); §6.3 auxiliary include fixtures specified; §5.7 comment names the merge site and no longer implies a mandatory edit; §10 rejection list completed (R-8, R-9); §2 type rules use the metalanguage `:`; §8 cross-reference fixed; §1 diagnostics quoted with backticks and the full diagnostic sets; anchor moved to 2f9b009b. |

---

## 1. The row, precisely defined

A **row** is a finite map from keys to types, plus an optional **row
variable** for the unknown remainder:

```
row      ::= "{" [ field { "," field } ] [ "|" row-var ] "}"
field    ::= label ":" type
row-var  ::= lowercase-ident
```

- `{ host: String, port: Int }` is **closed** (no row variable).
- `{ host: String, port: Int | r }` is **open** (`r` is the remainder).

This is **metalanguage**. It is not Active source; it names the rule the
implementation obeys. The convention for the rest of the document:

- `:` and `| row-var` appear **only** in the metalanguage above and in
  the type rules of §2.
- Active's **writable** schema syntax uses `=` for a field and a brace
  form for a table type. Concretely: `schema = { name = Type }`
  declares fields; a table field is `name = Table { field = Type }` (for
  example `Table { a = Int, b = String }`); and an open table takes an
  optional reserved `closed = true` (`spec/grammar.md:506`).
- Every writable example in this document was parsed by the shipped
  binary; the probe command and result appear with the example. The
  metalanguage is never a writable example.

The mapping from a writable table type to a row:

| Writable table type | Row | Probing command | Result |
|---|---|---|---|
| `Table { a = Int }` (open, the default) | `{ a: Int \| r }` | `active check` on `schema = { t = Table { a = Int } }` + `t = { a = 1 }` | rc 0, `OK` |
| `Table { a = Int, closed = true }` | `{ a: Int }` | `active check` on `schema = { t = Table { a = Int, closed = true } }` + `t = { a = 1, b = 2 }` | rc 1, T005 at `t.b` |

Two writable forms are **not** rows and are rejected by the parser:

| Writable input | Probe result |
|---|---|
| `schema = { t = Table { name = Type } }` | rc 1, **E020** ``unknown schema type `Type` `` (a table element must be `name = <known type>`) |
| `schema = { t = Table { a: Int } }` | rc 1, **E001** `expected Assign, found Colon`, then **E020** ``expected a schema entry (`name = Type`)``, then **E001** `expected Assign, found RBrace` (three diagnostics) |
| `schema = { t = Table { a = Int, closed = "yes" } }` | rc 1, **E020** `closed must be true or false`, then **E020** ``expected a schema entry (`name = Type`)`` (`spec/grammar.md:543`) |

IR and type sites: a schema table is `Node::SchemaTable { fields, closed,
meta }` (the `SchemaTable` variant in `active-core/src/ir.rs`; the
`SchemaField` struct is at `active-core/src/ir.rs:527`), and a table
type is `ActiveType::Table { closed: bool }`
(`active-core/src/types.rs:473-475`, default open at `:503`, name
`Table(closed)`/`Table` at `:523-529`).

---

## 2. The four operations, with type rules

### 2.1 Two layers

Every rule below says which layer it belongs to, because the two layers
are separate code:

- **Schema merge** — `Parser::merge_schemas_inner`
  (`active-core/src/parser/mod.rs:4157`). It unions fields with
  **local-wins on conflicts and cascade among includes**
  (`spec/grammar.md:518-520`) and sets the `closed` flag by the same
  priority rule (`parser/mod.rs:4184-4188`:
  `if overwrite && merged_closed != inc_closed { merged_closed =
  inc_closed; }`, applied at `:4254`). **It performs no value
  unification and never emits E046.**
- **Value unification** — `unify` (`active-core/src/unify.rs:1074`) with
  `MergePriority` (`unify.rs:288-293`) and `merge_agree` (`:1398`). Two
  sources of the **same priority** that disagree on a value are **E046**
  (`docs/diagnostics.md:70`: "two sources of the same priority
  disagree"); a higher priority wins.

**E046 is a value-level code.** `merge_schemas_inner` has no E046 path;
a schema-shape disagreement (one side `Table { a = Int }`, the other
`Int`) resolves by priority and reports nothing of its own. This is
probed in §2.4.

### 2.2 (a) Merge two open tables

```
Γ ⊢ { a: τ₁ | ρ₁ } + { b: τ₂ | ρ₂ } ⇒ { a: τ₁, b: τ₂ | ρ₃ }
```

Schema layer: fields union by `MergePriority`; the result stays open
(`ρ₃` is the metalanguage remainder, `closed = false`).

- Probe: `include "lib.active"` where `lib.active` has
  `schema = { t = Table { a = Int } }`, the document has
  `schema = { t = Table { b = Int } }`, and `t = { a = 1, b = 2 }`.
  Result: rc 0; `active eval` yields `{"t":{"a":1,"b":2}}` — both keys
  present, still open.
- Violation behaviour: none at the schema layer. At the **value** layer,
  an **equal-priority** collision (two includes) is E046; message
  `merge conflict at '<path>': <source> and <source> disagree`, exit 1
  (§2.5).

### 2.3 (b) Close, (c) extend, (d) open + closed

**(b) Close.** `Γ ⊢ { a: τ | ρ } ⇒ { a: τ }`. Sets `closed = true`.
Always allowed; **idempotent** — closing a closed table is rc 0.

- Probe: a closed schema defined by an include and again locally
  (`include "lib_cl.active"` + `schema = { t = Table { a = Int, closed =
  true } }`, both closed), `t = { a = 1 }`. Result: rc 0, `OK`.
- Violation behaviour: none.

**(c) Extend a closed table.** `Γ ⊢ { a: τ } + { b: σ } = ✗` at the
**validation** layer: **T005**, message `schema violation at '<path>':
unexpected key '<key>' in closed table`, exit 1
(`spec/validation.md:253-260`; code emitted at
`active-core/src/validate.rs:1476`, message built at `:1452`; rename
variants at `:2053` and `:2183`). The schema merge itself still unions
the fields; validation enforces the row rule against the merged closed
schema.

- Probe: `schema = { t = Table { a = Int, closed = true } }` +
  `t = { a = 1, b = 2 }`. Result: rc 1, T005 at `t.b`.

**(d) Merge open + closed — both directions by priority.** The schema
merge is **not commutative**; the flag follows the priority winner:

```
Γ ⊢ { a: τ | ρ } + { b: σ }      ⇒ { a: τ, b: σ }      (open is the include; closed is local)   ← stays closed
Γ ⊢ { a: τ }      + { b: σ | ρ } ⇒ { a: τ, b: σ | ρ }  (closed is the include; open is local)   ← stays open
```

- Probe (closed include, open local): `include "lib.active"` with a
  closed `t`, local `schema = { t = Table { a = Int } }`, value
  `t = { a = 1, b = 2 }`. Result: rc 0 — the local open table wins, the
  extra key is allowed.
- Probe (open include, closed local): `include "lib.active"` with an
  open `t`, local `schema = { t = Table { a = Int, closed = true } }`,
  value `t = { a = 1, b = 2 }`. Result: rc 1, T005 at `t.b` — the local
  closed table wins.

### 2.4 The three merge directions, with probes

A schema field under one key can be defined by the document and by any
number of includes. Two are decisive:

**Local beats include.**

- Probe: include `a = String`, local `a = Int`, value `a = 1` → rc 0
  (local Int enforced).
- Probe: include `a = Int`, local `a = String`, value `a = 1` → rc 1,
  T002 `schema violation at 't.a': expected String, got number` (local
  String enforced).

**Cascade among includes — the last include wins.**

- Probe: `include "lib_s_int.active"` (`t.a = Int`) then
  `include "lib_s_str.active"` (`t.a = String`), value `t = { a = 1 }`
  → rc 1, T002 `expected String, got number` (the **last** include,
  String, wins).
- Probe: the same two includes in the reverse order, value
  `t = { a = 1 }` → rc 0 (the last include, Int, wins).

**Schema-shape disagreement is a priority question, not E046.**

- Probe: include `t = Table { a = Int }`, local `t = Int`, value
  `t = { a = 1 }` → rc 1, T002 `schema violation at 't': expected Int,
  got table` (local `Int` wins; **no E046**).
- Probe: include `t = Int`, local `t = Table { a = Int }`, value `t = 1`
  → rc 1, T002 `expected Table, got number` (local table wins; **no
  E046**).

So a schema merge never reports E046, even when the two sides disagree
on shape or field type; the winner's type is what validation enforces
against the value.

### 2.5 The one value-level conflict: E046

**E046 fires only when two sources of the same priority disagree on a
value.** Includes are equal priority among themselves; the document is
stronger.

- Probe: `include "lib_k1.active"` (`k = 1`) and
  `include "lib_k2.active"` (`k = 2`), no local `k` → rc 1, E046
  `merge conflict at 'k': "include \"lib_k1.active\"" (line 1, include)
  and "include \"lib_k2.active\"" (line 1, include) disagree`.
- Probe: include `k = 1`, local `k = 2` → rc 0; `active eval` yields
  `{"k":2}` (local wins, no E046).

Message and exit: `merge conflict at '<path>': <source> and <source>
disagree`, exit 1 (`docs/diagnostics.md:70`). Values are never echoed;
two secrets never compare equal.

---

## 3. Interaction with L-P09 unification

There is **no single check point**, and this specification does not
invent one. Enforcement is split across three sites:

| Layer | Site | Role |
|---|---|---|
| Schema merge | `Parser::merge_schemas_inner`, `active-core/src/parser/mod.rs:4157` (flag at `:4184-4188`, applied `:4254`) | Composes rows; sets `closed` by priority. No E046. |
| Validation | `validate_table`, `active-core/src/validate.rs:1108` | Enforces the closed-table rule as **T005** (`:1452` message, `:1476`/`:2053`/`:2183` code sites). |
| Value unification | `unify`, `active-core/src/unify.rs:1074` (`MergePriority` `:288-293`, `merge_agree` `:1398`) | Equal-priority value conflicts → **E046**. |

The row spec's obligation is that these sites never contradict on a
document: the document is rejected when at least one layer rejects, and
no layer's rejection is swallowed by another. A rule that passes while
another layer rejects on the same input is a defect. The differential
test **T-E5** (`row_check_agrees_with_unification`) runs each document in
the corpus of §6.5 through the single reference entry point and asserts
the observed verdict equals the pinned verdict, including which layer
supplies the rejection.

---

## 4. Interaction with `closed`: the flag inventory

**Scope.** The `closed` flag is *defined, merged, and enforced* in the
reference surface, so the inventory covers four roots: `active-core/src`
(parser, IR, types, validation, unification), `active-cli` (the verdicts
and exit codes the specification is about), `spec` (normative text), and
`docs` (shipped documentation). Search term: the case-sensitive literal
`closed`; commands are recorded in §8.

**Line-hits vs occurrences.** A *line-hit* is a line that contains
`closed` (`git grep -c`); an *occurrence* is one match (`git grep -o`),
so a line with two matches counts once as a line-hit and twice as
occurrences. Both are reported because the earlier revision gave only
line-hits and a stale count.

At HEAD `2f9b009b`:

| Set | Files | Line-hits | Occurrences |
|---|---|---|---|
| Whole tree | 239 | 1455 | 1568 |
| **In scope** (`active-core/src`, `spec`, `docs`, `active-cli`) | **76** | **701** | **777** |
| Excluded (complement) | 163 | 754 | 791 |

**Method and the self-count convention.** Counts come from
`git grep -c closed 2f9b009b -- <roots>` (line-hits) and
`git grep -o closed 2f9b009b -- <roots>` (occurrences); the commands are
recorded in §8. Every row is taken at HEAD `2f9b009b`, the last
committed revision. That revision is the predecessor of this document,
so **the self row (`spec/row-types.md`) is the count in the committed R3
document, not in this in-flight revision**; using one revision for every
row is the only reproducible choice. R3 reported in-scope 667/734 and a
self row of 39/49; the first counted the predecessor for the self row and
the second was the R2 document's count. Both are corrected here.

**Dispositions per hit class.** Every in-scope line was read and
classified by hand (not by a lexical regex, which over-counts English
idioms as flag use):

| Class | Line-hits |
|---|---|
| Flag-bearing (the schema flag, its merge, or a site that consumes the parsed flag) | 440 |
| English-only (the word `closed` in prose: "closing quote", "fails closed", "closed over", "closing brace") | 261 |

The two classes sum to the 701 in-scope line-hits. R3's 406/261 summed
its 667 total, which counted the predecessor document for the self row.

By file: 13 files are flag-only, 46 are English-only, 17 are mixed. The
per-file table below lists all 76 in-scope files.

| File | Line-hits | Occurrences | Flag | English | Class |
|---|---|---|---|---|---|
| `active-cli/Cargo.toml` | 1 | 1 | 0 | 1 | english |
| `active-cli/src/main.rs` | 41 | 42 | 16 | 25 | mixed |
| `active-cli/tests/cli.rs` | 57 | 59 | 33 | 24 | mixed |
| `active-core/src/convert/capability.rs` | 1 | 1 | 0 | 1 | english |
| `active-core/src/convert/compat.rs` | 79 | 101 | 77 | 2 | mixed |
| `active-core/src/convert/doc.rs` | 3 | 3 | 3 | 0 | flag |
| `active-core/src/convert/explain.rs` | 5 | 6 | 5 | 0 | flag |
| `active-core/src/convert/gen.rs` | 32 | 33 | 28 | 4 | mixed |
| `active-core/src/convert/import.rs` | 4 | 4 | 4 | 0 | flag |
| `active-core/src/convert/inspect.rs` | 9 | 13 | 8 | 1 | mixed |
| `active-core/src/convert/membrane.rs` | 1 | 1 | 0 | 1 | english |
| `active-core/src/convert/mod.rs` | 2 | 2 | 0 | 2 | english |
| `active-core/src/convert/repair.rs` | 1 | 1 | 0 | 1 | english |
| `active-core/src/convert/schema_extract.rs` | 6 | 6 | 6 | 0 | flag |
| `active-core/src/convert/value_inspect.rs` | 3 | 4 | 2 | 1 | mixed |
| `active-core/src/debug.rs` | 16 | 16 | 0 | 16 | english |
| `active-core/src/desugar.rs` | 7 | 7 | 0 | 7 | english |
| `active-core/src/effects.rs` | 5 | 5 | 0 | 5 | english |
| `active-core/src/envelope.rs` | 57 | 60 | 46 | 11 | mixed |
| `active-core/src/eval/demand.rs` | 1 | 1 | 0 | 1 | english |
| `active-core/src/eval/mod.rs` | 20 | 20 | 3 | 17 | mixed |
| `active-core/src/fmt.rs` | 13 | 15 | 13 | 0 | flag |
| `active-core/src/heal.rs` | 1 | 1 | 0 | 1 | english |
| `active-core/src/ir.rs` | 15 | 15 | 15 | 0 | flag |
| `active-core/src/parser/lexer.rs` | 5 | 5 | 0 | 5 | english |
| `active-core/src/parser/mod.rs` | 45 | 49 | 41 | 4 | mixed |
| `active-core/src/provenance.rs` | 1 | 1 | 0 | 1 | english |
| `active-core/src/secret.rs` | 27 | 27 | 0 | 27 | english |
| `active-core/src/sign.rs` | 6 | 6 | 0 | 6 | english |
| `active-core/src/trace.rs` | 1 | 1 | 0 | 1 | english |
| `active-core/src/types.rs` | 5 | 5 | 5 | 0 | flag |
| `active-core/src/unify.rs` | 3 | 3 | 0 | 3 | english |
| `active-core/src/validate.rs` | 13 | 13 | 10 | 3 | mixed |
| `docs/FFI.md` | 5 | 5 | 0 | 5 | english |
| `docs/agent-headless.md` | 1 | 1 | 0 | 1 | english |
| `docs/binding-stability.md` | 1 | 1 | 0 | 1 | english |
| `docs/bindings.md` | 1 | 1 | 0 | 1 | english |
| `docs/completion-record.md` | 3 | 3 | 0 | 3 | english |
| `docs/deprecation.md` | 1 | 1 | 0 | 1 | english |
| `docs/diagnostics.md` | 17 | 23 | 15 | 2 | mixed |
| `docs/governance.md` | 1 | 1 | 0 | 1 | english |
| `docs/install.md` | 1 | 1 | 0 | 1 | english |
| `docs/research-test-index.md` | 5 | 5 | 0 | 5 | english |
| `docs/rfcs/0000-template.md` | 1 | 1 | 0 | 1 | english |
| `docs/security-hardening.md` | 7 | 7 | 0 | 7 | english |
| `docs/spec-test-matrix.md` | 3 | 5 | 3 | 0 | flag |
| `docs/threat-model-coverage.md` | 1 | 1 | 0 | 1 | english |
| `docs/tooling.md` | 7 | 7 | 2 | 5 | mixed |
| `docs/version-and-abi-policy.md` | 1 | 1 | 0 | 1 | english |
| `spec/agent-interchange-profile.md` | 5 | 5 | 0 | 5 | english |
| `spec/blob.md` | 1 | 1 | 0 | 1 | english |
| `spec/budgets.md` | 3 | 3 | 0 | 3 | english |
| `spec/converters.md` | 3 | 3 | 2 | 1 | mixed |
| `spec/debug.md` | 4 | 4 | 0 | 4 | english |
| `spec/dual-syntax.md` | 2 | 2 | 0 | 2 | english |
| `spec/effects.md` | 3 | 3 | 0 | 3 | english |
| `spec/formatter.md` | 2 | 3 | 1 | 1 | mixed |
| `spec/grammar.md` | 9 | 9 | 4 | 5 | mixed |
| `spec/lsp.md` | 3 | 3 | 0 | 3 | english |
| `spec/mode.md` | 1 | 1 | 1 | 0 | flag |
| `spec/observability.md` | 1 | 1 | 0 | 1 | english |
| `spec/partial-eval.md` | 3 | 3 | 0 | 3 | english |
| `spec/performance.md` | 1 | 1 | 0 | 1 | english |
| `spec/propose-verify.md` | 2 | 2 | 0 | 2 | english |
| `spec/registry.md` | 1 | 1 | 0 | 1 | english |
| `spec/repair.md` | 1 | 1 | 0 | 1 | english |
| `spec/reproducibility.md` | 7 | 7 | 0 | 7 | english |
| `spec/row-types.md` | 73 | 92 | 73 | 0 | flag |
| `spec/schema-evolution.md` | 9 | 13 | 9 | 0 | flag |
| `spec/schema-extensions.md` | 3 | 3 | 2 | 1 | mixed |
| `spec/schema-library.md` | 1 | 1 | 1 | 0 | flag |
| `spec/secrets.md` | 2 | 2 | 0 | 2 | english |
| `spec/specification.md` | 1 | 1 | 0 | 1 | english |
| `spec/threat-model.md` | 4 | 4 | 0 | 4 | english |
| `spec/tool-result-envelope.md` | 5 | 7 | 5 | 0 | flag |
| `spec/validation.md` | 9 | 10 | 7 | 2 | mixed |

The self row (`spec/row-types.md`) is counted **flag-bearing** because it
is the spec of the flag itself. Its count at HEAD `2f9b009b` is **73
line-hits / 92 occurrences** (the committed R3 document, per the
convention above).

**Disposition of the flag across the scope.** None of these sites is
deprecated, and this design changes no code. The one parser site
(`parser/mod.rs`, 41 flag lines) is where the row rule **attaches** to
the schema merge; the merge logic is unchanged. No `closed` behaviour
changes: the flag keeps its syntax, its T005 enforcement, its C046
compatibility reporting, and its auditable `receipt.closed_tables`
(`spec/validation.md:271-278`). This is a specification of the rule, not
an implementation of it.

**Root metadata exemption** (`spec/validation.md:263-269`; G23): at the
document root only, a closed table exempts `active_mode`,
`active_capabilities`, and `active_profile`. A nested closed table does
not.

- Probe: closed root (`schema = { host = String, closed = true }`) with
  `active_mode = "data"` → rc 0.
- Probe: closed root with an undeclared non-metadata key `extra` → rc 1,
  T005 at `extra`.
- Probe: **nested** closed table (`t`) with `t.active_mode` → rc 1, T005
  at `t.active_mode` (the exemption is root-only).
- Probe: open root with `active_mode` → rc 0.

The row model treats the exemption as a closed root row with a fixed
three-key metadata tail.

**v1 scope is flat.** This specification covers flat tables (fields of
scalar or `Table` type). Nested rows, `Array<Table>`, `OneOf` branches,
and field metadata are outside v1's row model and stay exactly as they
are; the field type is the type the schema parser reports
(`SchemaField`, `active-core/src/ir.rs:527`).

**Excluded areas.** The complement of the scope is 163 files / 754
line-hits / 791 occurrences. Each area is excluded for one of three
reasons: it is host/tooling that *consumes* the flag through the engine
and never redefines it; it is data (fixtures, expected outputs,
generated schemas); or it is unrelated prose.

| Area | Files | Line-hits | Reason for exclusion |
|---|---|---|---|
| `active-core` (outside `src`: tests, benches, `Cargo.toml`) | 43 | 343 | Test/bench scaffolding and the crate manifest; asserts the flag, does not define it |
| `conformance` | 18 | 115 | Vector fixtures, expected values, and the harness — data that consumes the engine |
| repo root (`CHANGELOG.md`, `README.md`, `AGENTS.md`, `VERSIONING.md`, `LICENSE-APACHE`) | 5 | 50 | Prose and license text |
| `active-ffi` | 8 | 41 | FFI host crate; consumes the engine |
| `bindings` | 14 | 38 | Language bindings; consume the engine |
| `tools` | 12 | 35 | Developer tooling |
| `tests` (top level) | 3 | 29 | Integration tests |
| `docs-site` | 15 | 26 | Generated site content |
| `active-lsp` | 6 | 24 | Editor host; consumes the engine |
| `schemas` | 9 | 10 | Generated JSON schemas |
| `active-wasm` | 5 | 9 | Wasm host; consumes the engine |
| `prompts` | 5 | 8 | Agent prompt text |
| `playground` | 5 | 7 | Playground host |
| `agent-kit` | 4 | 6 | Agent kit scripts |
| `editors` | 3 | 4 | Editor integrations |
| `fuzz` | 3 | 3 | Fuzz targets |
| `.github` | 2 | 2 | CI configuration |
| `active` | 1 | 2 | Launcher script |
| `active-fmt` | 1 | 1 | Formatter crate (consumes the engine) |
| `packaging` | 1 | 1 | Packaging metadata |

---

## 5. What row types do NOT do

The complete rejection list for v1; §10 gives the rationale per entry.

1. **No new syntax.** No row variable in Active source; the row is
   metalanguage (§1).
2. **No dependent types** (L-P08 rejected).
3. **No ADTs / sum types** (L-P24 rejected).
4. **No change to the evaluated value.** A document that passes
   evaluates to the same value as before (`spec/validation.md:278`),
   pinned by T-E6.
5. **No change to field metadata.** The full set of schema arguments is
   unchanged (`spec/grammar.md:500-511`; the `Blob` arguments at
   `:471-472`): `Int`/`Float` and `Duration`/`Bytes` take `min`, `max`,
   `default`; `String` takes `min_len`, `max_len`, `pattern`, `format`,
   `default`; `Bool`/`Null`/`Secret`/`Any` take `default`; `Enum` takes
   positional members plus the `Enum`-only `descriptions`; `Array` takes
   only `<T>`; `Table` takes only `{...}` plus the reserved
   `closed = true`; `Blob` adds `media_type`, `max_size`; every type
   accepts `description` and `requires`; every leaf accepts the
   leaf-level `deprecated`; evolution metadata accepts `removed_in`.
   (R2 listed only `min, max, pattern, requires, default`; R3 added the
   rest but omitted `removed_in`, labelled `deprecated` type-level when
   it is leaf-level, and left the `Blob`-only and `Enum`-only arguments
   unqualified. All are corrected here.)
6. **No non-flat rows.** Nested rows, `Array<Table>`, and `OneOf`
   branches are outside v1 (§4).
7. **No mandatory implementation change.** The implementation stays
   boolean flags in v1; nothing in this specification forces a code
   change. The row rule attaches at one site, the schema merge
   (`Parser::merge_schemas_inner`, `active-core/src/parser/mod.rs:4157`).
   If a maintainer adds a clarifying comment there it should read
   "row-type semantics, boolean-flag implementation (L-P43 v1)"; the
   comment is optional documentation and is not a required edit.

---

## 6. Conformance vectors

### 6.1 Where L-P43 sits in the manifest

The manifest is consumed to `0102`
(`0100-include-equal-arrays`, `0101-material-profile-selector`,
`0102-v1-envelope-capabilities`). Reserved after it: L-P65
`0103-0110`, L-P61 `0111-0117`, L-P42 `0118-0120`, L-P58 `0121-0127`,
L-P56 `0128-0132`. **L-P43 takes `0133-0140`** — eight ids, one more
than the R2 block because 0135 is split into two single-direction
vectors (§6.4). Phase G continues at `0141`.

### 6.2 Manifest kinds (the legend, quoted)

`conformance/manifest.toml:3-14`: kinds are **`clean`** (value, no
diagnostics), **`diagnosed`** (value plus code set: recovery and warning
cases), and **`refused`** (code set; no value at the CLI layer). The
legend adds, verbatim: "Refused-kind cases with strict violations
(T003/T005/E023) still surface Ok-plus-diagnostics (codes plus a value)
at the embedding layer, exactly as the reference core suite blesses;
their committed expected values are required, not optional."
Spans are advisory in the reference suite (G-017); the stricter
cross-embedding proof is in `conformance/NORMALIZATION.md` and
`conformance/harness/diff_vectors.py`.

The R2 table used kinds `pass`/`refused`; `pass` is not a manifest kind
and is replaced by `clean`.

### 6.3 Fixture format

Each vector is one manifest entry:

```toml
[[cases]]
id = "0133-row-merge-two-open"
file = "cases/0133-row-merge-two-open.active"
kind = "clean"
```

- `file` is the writable document (schema plus value, or includes), in
  `conformance/cases/`.
- An include-based vector ships its include targets as sibling files in
  `conformance/cases/`, named with the vector id as a prefix (for example
  `0133-lib-a.active`, `0133-lib-b.active`). Include paths resolve
  relative to the including file, so `file` names only the main document
  and the fixture set is self-contained under `cases/`.
- The committed value is `conformance/expected/<id>.json` (redacted JSON;
  a raw secret fails the run). For `refused`-kind strict violations the
  value is still required (per §6.2).
- The committed ordered code set is `conformance/errors/<id>.json`.

### 6.4 Vector table

| ID | Fixture | Pins | Kind |
|---|---|---|---|
| 0133 | merge two open | both keys present; still open; extends further (T-E1) | `clean` |
| 0134 | close then extend | T005 at the extra key (T-E2) | `refused` |
| 0135 | open include + closed local | flag = closed; extra key → T005 (T-E3, open→closed) | `refused` |
| 0136 | closed include + open local | flag = open; extra key allowed (T-E3, closed→open) | `clean` |
| 0137 | two includes collide on one value key at equal priority | E046 with both source identities (T-E4) | `refused` |
| 0138 | differential anchor: two includes collide on `t.a` under an agreeing schema | row layer accepts; value unification rejects with E046 at `t.a` (T-E5) | `refused` |
| 0139 | evaluated value unchanged | same value before/after the row check (T-E6) | `clean` |
| 0140 | close idempotent | closing a closed table succeeds (T-E7) | `clean` |

Probe evidence for each: 0133 (§2.2), 0134 (§2.3c), 0135 (§2.3d),
0136 (§2.3d), 0137 (§2.5), 0138 (§6.5, case C), 0139 (§3), 0140 (§2.3b).
0137 is the equal-priority direction, so it is `refused` (E046); a
local-over-include collision is rc 0 and is not a vector.

### 6.5 T-E5: the differential corpus, with probe-backed verdicts

T-E5 runs each corpus document through the single reference entry point
(`active check`, with `active eval` to capture the value) and asserts the
observed verdict equals the pinned verdict. The corpus exercises both
layers and records which layer supplies each rejection. The two layers
have disjoint rejection causes — the row layer rejects schema-shape and
closed-table violations (T002/T005), value unification rejects
equal-priority value collisions (E046) — so the property the test pins
is that neither layer swallows the other's rejection and the document is
rejected when at least one layer rejects.

Each row is a live probe (the document, then the observed verdict):

| Case | Document | Row layer (merge + validation) | Value unification | Pinned verdict (probe) |
|---|---|---|---|---|
| A | two includes, disjoint fields `t.a`/`t.b`; value `t = { a = 1, b = 2 }` | fields union, open → accept | no shared value → accept | rc 0, `{"t":{"a":1,"b":2}}` |
| B | two includes agree on field `t.a` (`Int`) and on value `t = { a = 1 }` | field agrees → accept | values agree → accept | rc 0, `{"t":{"a":1}}` |
| C | two includes agree on field `t.a` (`Int`); value nodes disagree (`t = { a = 1 }` vs `t = { a = 2 }`) | fields agree → **accept** | equal priority → **reject (E046)** | rc 1, E046 `merge conflict at 't.a'` (sources `lib_k1`/`lib_k2`); document rejects |
| D | local `t = { a = 2 }` over an include's `t = { a = 1 }` (same schema) | local field wins → accept | higher priority wins → accept | rc 0, `{"t":{"a":2}}` |
| E | closed table `t` plus an extra value key `t.b` | **reject (T005)** at `t.b` | no value conflict → accept | rc 1, T005 `unexpected key 'b' in closed table`; document rejects |

Cases C and E are the two decisive directions: C is where the row layer
accepts and unification rejects; E is where the row layer rejects and
unification accepts. In both, the document follows the rejecting layer,
so neither layer's rejection is swallowed. A merge that dropped the
equal-priority collision would turn C into rc 0 (NC-E1).

The R3 corpus asserted, for its row 2 (field types disagree), "both
report the conflict", and for its row 4 (closed local + extra key),
"both fail". Both verdicts were wrong. A schema-field disagreement is
resolved by priority with no rejection at either layer (probes d8, d10,
d11: T002 from validation only, never E046), and closed-table extension
is a row-layer T005 with no unification opinion (probe d3). The corpus
above replaces those rows with cases whose verdicts match the probes.

---

## 7. Named tests and negative controls

| Test | Name | Pins |
|---|---|---|
| T-E1 | `row_merge_two_open_tables_unifies_remainders` | 0133 |
| T-E2 | `row_close_table_forbids_extension` | 0134 |
| T-E3 | `row_merge_open_with_closed_flag_follows_winner` | 0135, 0136 (both directions) |
| T-E4 | `row_key_collision_equal_priority_is_e046` | 0137 |
| T-E5 | `row_check_agrees_with_unification` | 0138, §6.5 |
| T-E6 | `row_types_do_not_change_evaluated_values` | 0139 |
| T-E7 | `row_close_is_idempotent` | 0140 |

The R2 name for T-E3 (`row_merge_open_with_closed_keeps_closed_keys`)
described only one direction; it is renamed to name the rule the probe
shows (the flag follows the priority winner).

Negative controls, each fully specified as **break → expected failure →
restore → assertion**:

- **NC-E1** — *Break:* make the document-level check accept an
  equal-priority value collision (drop the E046 reporting). *Fail:* T-E5
  must fail on corpus case C of §6.5 (the document stops rejecting while
  the pinned unification outcome is reject). *Restore:* revert. *Assert:*
  the suite is red before the restore and green after.
- **NC-E2** — *Break:* allow extending a closed table in the row path
  (skip the T005 check). *Fail:* T-E2 must fail (0134 no longer
  refuses), and T-E5 case E of §6.5 stops rejecting. *Restore:* revert.
  *Assert:* red then green.
- **NC-E3** — *Break:* drop a key in the row path so the value changes.
  *Fail:* T-E6 must fail (0139's value differs). *Restore:* revert.
  *Assert:* red then green.

---

## 8. Gate 0 evidence and scope

- **Verbatim quote (mechanical).** `audit-pack/INNOVATIONS.md:127` is a
  single 703-character line. The blockquote in this document was
  compared to it with a byte-equality script (read both with UTF-8, strip
  the leading `> `, compare with `==`): length 703, equal. The character
  after "Effort: low (spec) " is **U+2192 `→`**; R2 had written `-`, and
  it is restored verbatim (top of document, before §1).
- **L-P09 ancestry.** `git merge-base --is-ancestor d4374e61 HEAD` and
  `git merge-base --is-ancestor 538c7383 HEAD` both return 0 at
  `2f9b009b`.
- **Placeholder scan.** The file carries no placeholder marker: no
  at-sign delimited quote slot, no unfinished-task markers, no ellipsis
  standing in for omitted text, and no invented API. Every named symbol
  was located live (§11).
- **Syntax probes.** Every writable example was run through
  `target/debug/active.exe` (`active 1.4.0`) at `2f9b009b`; the probe
  command and result appear with the example, in §1–§6.
- **Inventory commands.**
  - Scope: `git grep -c closed 2f9b009b -- active-core/src spec docs
    active-cli` gives 76 files, 701 line-hits; `git grep -o closed
    2f9b009b -- active-core/src spec docs active-cli` gives 777
    occurrences.
  - Whole tree: `git grep -c closed 2f9b009b` gives 239 files, 1455
    line-hits; `git grep -o closed 2f9b009b` gives 1568 occurrences.
  - Excluded: 239 − 76 = 163 files, 1455 − 701 = 754 line-hits,
    1568 − 777 = 791 occurrences.
- **Anchor.** HEAD `2f9b009b`; every citation verified at that revision
  (§11).

---

## 9. Open questions

Each question keeps a recommendation; none blocks v1.

- **Q1 — Does `closed` become a real row variable in the
  implementation?** *Recommendation:* no in v1; keep the boolean and
  revisit in a dedicated implementation relay once a typed-merge consumer
  exists.
- **Q2 — Does the metalanguage get surface syntax?** *Recommendation:*
  no. A row variable in source would change the grammar and every
  embedding; the rule is useful as a specification without it.
- **Q3 — How do `OneOf` branches interact with rows?** *Recommendation:*
  out of v1. Each branch is its own row; a branch-level row variable is
  future work.
- **Q4 — Does `Array<Table>` propagate a row variable?** *Recommendation:*
  out of v1; element tables keep their own flag and no row variable
  crosses the array boundary.
- **Q5 — Is the root metadata exemption a row?** *Recommendation:* model
  it as a closed root row with a fixed three-key tail
  (`active_mode`, `active_capabilities`, `active_profile`); the tail is
  not present in a nested row.
- **Q6 — Should schema-shape disagreement raise E046?** *Recommendation:*
  no. E046 is value-level (two equal-priority sources disagree on a
  value); a schema-shape disagreement is resolved by priority and probed
  to succeed without E046 (§2.4).

---

## 10. Rejected alternatives

- **R-1: dependent types (L-P08).** Rejected upstream; a row variable is
  a type-level remainder, not a value-dependent type (§5 item 2).
- **R-2: algebraic data types (L-P24).** Rejected upstream; rows do not
  add sums (§5 item 3).
- **R-3: new surface syntax for the row variable.** Rejected (§5 item
  1); the grammar stays `name = Type` with the reserved `closed =
  true`.
- **R-4: attach E046 to the schema merge.** Rejected; the probes show a
  schema-shape disagreement resolves by priority and never emits E046
  (§2.4). E046 stays value-level (§2.5).
- **R-5: a single unified check point.** Rejected; enforcement is split
  across the schema merge, validation, and value unification (§3), and
  the specification states the split rather than inventing one.
- **R-6: make `closed` a non-boolean in v1.** Rejected; the flag stays a
  boolean and the row is the specification (§5 item 7).
- **R-7: non-flat rows in v1.** Rejected; nested rows, `Array<Table>`,
  and `OneOf` are out of scope (§5 item 6).
- **R-8: let the row check rewrite values (for example drop extra keys to
  satisfy a closed row).** Rejected; the row check is a verdict, and the
  evaluated value is unchanged (`spec/validation.md:278`), pinned by
  T-E6 (§5 item 4).
- **R-9: extend the field-metadata set as part of this design.**
  Rejected; L-P43 adds no schema argument. The argument set is fixed by
  `spec/grammar.md:500-511` (§5 item 5).

---

## 11. Citations

All file:line pairs verified at HEAD `2f9b009b`.

Specification of the flag:

- `spec/grammar.md:506` — the reserved `closed = true`.
- `spec/grammar.md:500-511` — the named-argument list per type.
- `spec/grammar.md:518-520` — merge rule: local-wins, cascade among
  includes; the `closed` flag follows the same rule.
- `spec/grammar.md:543` — `closed` non-boolean is E020.
- `spec/validation.md:253-260` — §10 closed tables, T005.
- `spec/validation.md:263-269` — root metadata exemption (G23).
- `spec/validation.md:271-278` — `receipt.closed_tables`; closing never
  changes the evaluated value.
- `spec/schema-evolution.md` — C046 rows (flag change is breaking both
  directions).

Diagnostics (`docs/diagnostics.md`):

- `:70` E046 (`merge conflict at '<path>'`).
- `:100` T002, `:101` T003, `:102` T004, `:103` T005.
- `:130` C046 (`table '<name>' closed (was open)` / opened).

Implementation:

- `active-core/src/types.rs:473-475` — `Table { closed: bool }`;
  `:503` default open; `:523-529` `name()`.
- `active-core/src/ir.rs:527` — `struct SchemaField`;
  `:1279` — `closed: bool`.
- `active-core/src/parser/mod.rs:4157` — `merge_schemas_inner`;
  `:4184` `let mut merged_closed = local_closed;`;
  `:4186` `if overwrite && merged_closed != inc_closed {`;
  `:4187` assignment; `:4254` `*closed = merged_closed;`.
- `active-core/src/unify.rs:288-293` — `MergePriority`;
  `:1074` — `unify`; `:1398` — `merge_agree`.
- `active-core/src/validate.rs:1108` — `fn validate_table`;
  `:1452` T005 message; `:1476`, `:2053`, `:2183` T005 code sites.

Manifest:

- `conformance/manifest.toml:3-14` — kind legend and the strict-violation
  note.
