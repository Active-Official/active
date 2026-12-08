# Row types for open/closed tables (L-P43)

Status: **normative specification (design deliverable of Relay 10 Phase E1).**
It defines row-type semantics for the schema layer. The implementation may
stay boolean flags initially; §5 says so and §4 maps every existing flag.

The proposal it specifies, verbatim from `audit-pack/INNOVATIONS.md:127`:

> - **L-P43 — PROPOSAL (steal): row types for open/closed tables.**
> Row polymorphism is the type-theoretic account of "this table has at
> least these keys, maybe more" (open) vs "exactly these keys"
> (closed). Active's `closed` flag is a boolean; row types would make
> open-vs-closed *compositional* (merging two open tables, closing a
> table, extending a closed table are all typed operations). Proposal:
> adopt row-type semantics for the schema layer's *specification*
> (even if the implementation stays boolean flags initially) so that
> L-P09's unification has a type rule to follow. *Value: medium
> (mostly conceptual hygiene). Effort: low (spec) → medium
> (implementation). Order: research track, with L-P09.*

Verified at SOLID HEAD `7949d34f`. L-P09 commits `d4374e61` through
`538c7383` are ancestors.

---

## 1. The row, precisely defined

A **row** is a finite map from keys to types, plus an optional **row
variable** for the unknown remainder:

```
row ::= "{" [ field { "," field } ] [ "|" row-var ] "}"
field ::= label ":" type
row-var ::= lowercase-ident          (the remainder)
```

- `{ host: string, port: int }` is **closed**: exactly these keys.
- `{ host: string, port: int | r }` is **open**: at least these keys, and
  `r` stands for the rest.
- A closed row is the case where the row variable is absent. An open row
  has one.

**Syntax in v1: none.** The row variable is metalanguage, used only in this
document. The document language keeps its schema syntax: `Table { ... }`
with an optional reserved `closed = true` (`spec/grammar.md:506`). The
implementation maps the flag to the row:

| Schema form | Row |
|---|---|
| `Table { a: Int }` (open, the default) | `{ a: Int | r }` |
| `Table { a: Int, closed = true }` | `{ a: Int }` |

This is the `Node::SchemaTable { fields, closed, meta }` representation
(`active-core/src/ir.rs` SchemaTable) and `ActiveType::Table { closed }`
(`active-core/src/types.rs:473-475`). No syntax changes; the decision is
recorded as an open question only if a coder disagrees (it would be Bud's
call, not a silent change).

---

## 2. The four operations, with type rules

Judgements are `Γ ⊢ row : Kind`-style with `τ` a value type and `ρ` a row
variable. Field types unify as L-P09 unifies values.

### (a) Merge two open tables

```
   ρ3 = ρ1 ⊎ ρ2      Γ ⊢ τ1 ~ τ2 = τ12 (for each shared label)
   -------------------------------------------------------------
   Γ ⊢ { a: τ1 | ρ1 } + { b: τ2 | ρ2 } = { a: τ12, b: τ2 | ρ3 }
```

The remainders unify to a fresh row variable `ρ3`; shared labels unify
their field types. Example: `{ a: Int | r1 } + { b: String | r2 } =
{ a: Int, b: String | r3 }`. Violation: a shared label whose types cannot
unify is a merge conflict, **E046** (`docs/diagnostics.md:70`).

### (b) Close a table

```
   -----------------------------
   Γ ⊢ { a: τ | ρ } ⇒ { a: τ }
```

Closing is **always allowed**, discards the remainder, and is
**idempotent**: closing a closed row returns it unchanged (T-E7). It is a
deliberate assertion that no further keys exist. Violation: none; closing
cannot fail.

### (c) Extend a closed table

```
   Γ ⊢ { a: τ } + { b: σ } = ✗
```

Extending a closed table is an error. It reuses the existing closed-table
diagnostic **T005** (`unexpected key '<key>' in closed table`,
`spec/validation.md:253-260`, `active-core/src/validate.rs:1476` and
`:2053`), not a new code. The schema merge itself still unions fields and
sets the flag by L-P09 priority (`spec/grammar.md:518-520`); the row rule
is enforced at validation against the merged closed schema, so no
existing evaluated value changes (§5).

### (d) Merge open + closed

```
   Γ ⊢ { a: τ | ρ } + { b: σ } = { a: τ, b: σ }
```

The closed table's keys are fixed; the open remainder survives only for
labels the closed table does not fix. A **key collision** between the open
remainder and a closed key follows the L-P09 winner rule, not a second
decision: the higher `MergePriority` wins, equal priority is E046 unless
the values agree (`active-core/src/unify.rs:288-293` `MergePriority`,
`:1398` `merge_agree`). Example: a local open key `a: Int` colliding with
an included closed key `a: String` -> local wins; two includes -> E046.

---

## 3. Interaction with L-P09 unification

The row rules are **checked at the unification points**, not beside them:

- Schema-level merges: `Parser::merge_schemas_inner`
  (`active-core/src/parser/mod.rs:4157`), the function that merges two
  `Node::SchemaTable` schema nodes and applies the `closed` flag by
  `MergePriority` (`:4184-4188`).
- Value-level merges: `unify` (`active-core/src/unify.rs:1074`) and its
  wrappers (`unify_with_limits` `:1194`), which already carry the
  `MergePriority` winner rule and `MergeRecord` provenance.

A row-type violation is a unification failure: the same diagnostic family
(E046 for a merge conflict, T005 for a closed-table extra key) and the
same exit. A row check that passes while unification fails (or the
reverse) on the same input is a **design defect**. The differential test
`row_check_agrees_with_unification` (T-E5) pins the agreement on a corpus
of merge fixtures.

---

## 4. Interaction with `closed`

Inventory at HEAD `7949d34f`: 528 occurrences of `closed` across 72 files
(`active-core/src`, `spec`, `docs`). Every file is listed with its count
and disposition. Within a file, a hit is in scope when it is the schema
flag or its consumer; the English word ("closing quote", "fails closed")
is out of scope and marked so. Mixed-role files list their flag-bearing
lines.

| File | Hits | Role | Disposition |
|---|---|---|---|
| `active-core/src/convert/compat.rs` | 79 | compatibility/evolution of the flag (L-P11, C046) | **Leaves.** The flag stays the surface; row semantics explain why open/close is breaking. |
| `active-core/src/envelope.rs` | 57 | schema in receipts/identity | **Leaves.** Not a row rule; the schema block is hashed as before. |
| `active-core/src/parser/mod.rs` | 45 | schema merge (`merge_schemas_inner` :4157) + English "closed" | **Changes (rule only, no syntax):** §2(c)/(d) attach here. The flag merge at :4184-4188 is unchanged. English hits out of scope. |
| `active-core/src/convert/gen.rs` | 32 | schema generation | **Leaves.** |
| `active-core/src/secret.rs` | 27 | material path/schema scanning | **Leaves.** |
| `active-core/src/eval/mod.rs` | 20 | evaluation, schema binding | **Leaves**; T005 comes from validation. |
| `docs/diagnostics.md` | 17 | T005/E046/C046 texts | **Leaves**; the spec cites them. |
| `active-core/src/debug.rs` | 16 | debug rendering | **Leaves.** |
| `active-core/src/ir.rs` | 15 | `Node::SchemaTable { closed }`, label/key (:809, :831, :850, :865) | **Leaves**; the row mapping is documented in §1. |
| `active-core/src/validate.rs` | 13 | T005 enforcement (:1476, :2053) | **Leaves**; §2(c) names it. |
| `active-core/src/fmt.rs` | 13 | formatter rendering | **Leaves.** |
| `spec/schema-evolution.md` | 9 | C046 | **Leaves**; cited by §4. |
| `spec/grammar.md` | 9 | `closed = true` syntax (:506, :520, :543) | **Leaves**; §1 cites it. |
| `spec/validation.md` | 9 | §10 closed tables (:253-278) | **Leaves**; §2(c) cites it. |
| `active-core/src/convert/inspect.rs` | 9 | inspection rendering | **Leaves.** |
| `active-core/src/desugar.rs` | 7 | desugaring | **Leaves.** |
| `docs/security-hardening.md` | 7 | prose | Out of scope (English). |
| `spec/reproducibility.md` | 7 | prose | Out of scope (English). |
| `docs/tooling.md` | 7 | prose | Out of scope (English). |
| `active-core/src/convert/schema_extract.rs` | 6 | schema extraction | **Leaves.** |
| `active-core/src/sign.rs` | 6 | signed schema identity | **Leaves.** |
| `active-core/src/effects.rs` | 5 | effect labels | **Leaves.** |
| `docs/research-test-index.md` | 5 | prose | Out of scope. |
| `docs/FFI.md` | 5 | prose | Out of scope. |
| `spec/tool-result-envelope.md` | 5 | receipt schema | **Leaves.** |
| `active-core/src/convert/explain.rs` | 5 | explain rendering | **Leaves.** |
| `active-core/src/types.rs` | 5 | `ActiveType::Table { closed }` (:473-475, :503, :523-529) | **Leaves**; §1 maps it to the row. |
| `spec/agent-interchange-profile.md` | 5 | prose | Out of scope. |
| `active-core/src/parser/lexer.rs` | 5 | English "closed quote" | Out of scope. |
| `active-core/src/convert/import.rs` | 4 | schema import | **Leaves.** |
| `spec/threat-model.md` | 4 | prose | Out of scope. |
| `spec/debug.md` | 4 | prose | Out of scope. |
| `spec/budgets.md` | 3 | prose | Out of scope. |
| `active-core/src/convert/value_inspect.rs` | 3 | inspection | **Leaves.** |
| `spec/converters.md` | 3 | prose | Out of scope. |
| `spec/partial-eval.md` | 3 | prose | Out of scope. |
| `spec/schema-extensions.md` | 3 | prose | Out of scope. |
| `spec/effects.md` | 3 | prose | Out of scope. |
| `docs/completion-record.md` | 3 | prose | Out of scope. |
| `spec/lsp.md` | 3 | prose | Out of scope. |
| `active-core/src/convert/doc.rs` | 3 | doc rendering | **Leaves.** |
| `active-core/src/unify.rs` | 3 | English "fail closed" (:247, :436, :1810) | Out of scope (English). |
| `spec/dual-syntax.md` | 2 | prose | Out of scope. |
| `spec/secrets.md` | 2 | prose | Out of scope. |
| `spec/formatter.md` | 2 | prose | Out of scope. |
| `spec/propose-verify.md` | 2 | prose | Out of scope. |
| `docs/spec-test-matrix.md` | 2 | prose | Out of scope. |
| `active-core/src/convert/mod.rs` | 2 | export | **Leaves.** |
| `spec/blob.md`, `spec/specification.md`, `spec/schema-library.md`, `spec/repair.md`, `spec/registry.md`, `spec/performance.md`, `spec/observability.md`, `spec/mode.md`, `docs/agent-headless.md`, `docs/binding-stability.md`, `docs/bindings.md`, `docs/deprecation.md`, `docs/governance.md`, `docs/install.md`, `docs/rfcs/0000-template.md`, `docs/threat-model-coverage.md`, `docs/version-and-abi-policy.md`, `active-core/src/eval/demand.rs`, `active-core/src/convert/repair.rs`, `active-core/src/heal.rs`, `active-core/src/convert/membrane.rs`, `active-core/src/provenance.rs`, `active-core/src/trace.rs`, `active-core/src/convert/capability.rs` | 1 each | mostly English prose or unrelated identifiers; `membrane.rs` is the boundary | **Leaves** for code consumers; **out of scope** for English prose. |

No hit is deprecated. No `closed` behaviour changes: the flag keeps its syntax, its T005 enforcement, its C046 compatibility reporting, and its auditable `receipt.closed_tables` (`spec/validation.md:271-278`). The row-type spec only supplies the type-theoretic reading of the same flag.

---

## 5. What row types do NOT do

- No new syntax in v1 (§1): the row variable is metalanguage.
- No dependent types (L-P08 rejected; do not smuggle them in).
- No full algebraic data types (L-P24 rejected).
- No change to the evaluated value: row types are a schema-layer check.
  A document that passes evaluates to exactly the same value as before;
  the property is pinned by `row_types_do_not_change_evaluated_values`
  (T-E6) and by the existing statement that closing never changes the
  evaluated value (`spec/validation.md:278`).
- No change to T005's message, C046's compatibility report, or the
  receipt's `closed_tables`.

---

## 6. Conformance vectors

Next free block after the Relay 10 batch reservations: manifest consumed
`0102`; L-P65 `0103-0110`; L-P61 `0111-0117`; L-P42 `0118-0120`; L-P58
`0121-0127`; L-P56 `0128-0132`. **L-P43 takes `0133-0139`** (Phase G
continues at `0140`). Verified against the manifest and the prior designs
before assignment.

| ID | Fixture | Pins | Harness path |
|---|---|---|---|
| 0133 | merge two open tables | Both keys present, remainder open, a further extension succeeds (T-E1). | `row-types` |
| 0134 | close then extend | T005 at the extra key (T-E2). | `row-types` |
| 0135 | open + closed merge | Both key sets; the closed keys fixed (T-E3). | `row-types` |
| 0136 | open remainder collides with a closed key | The L-P09 winner, not just an error (T-E4). | `row-types` |
| 0137 | row check vs unification differential | Agreement on the corpus (T-E5). | `row-types` |
| 0138 | evaluated value unchanged | Byte-identical values before/after (T-E6). | `row-types` |
| 0139 | close is idempotent | Closing a closed table succeeds (T-E7). | `row-types` |

The harness path `row-types` is new surface the coding phase must add.

### Named tests and controls for the coding phase

- **T-E1** `row_merge_two_open_tables_unifies_remainders`
- **T-E2** `row_close_table_forbids_extension`
- **T-E3** `row_merge_open_with_closed_keeps_closed_keys`
- **T-E4** `row_key_collision_open_remainder_vs_closed_follows_unification`
- **T-E5** `row_check_agrees_with_unification`
- **T-E6** `row_types_do_not_change_evaluated_values`
- **T-E7** `row_close_is_idempotent`
- **NC-E1** agreement: make the row check pass where unification fails; T-E5 must fail.
- **NC-E2** closed extension: allow extending a closed table; T-E2 must fail.
- **NC-E3** value stability: drop a key in the row-check path; T-E6 must fail.

Conflict notes carried: CN-E1 (no dependent types/ADTs), CN-E2 (the row check is at the unification point), CN-E3 (spec before code).
