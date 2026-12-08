# Row types for open/closed tables (L-P43)
- No open dependency.
- `closed` syntax: `spec/grammar.md:506`, `:518-520`; enforcement `spec/validation.md:253-278`; compatibility `spec/schema-evolution.md`.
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
- No open dependency.
# Row types for open/closed tables (L-P43)

Status: **normative specification, R2** (the design deliverable of Relay 10
Phase E1). It defines row-type semantics for the schema layer. The
implementation may stay boolean flags initially; §5 says so and §4 maps every
existing flag.

The proposal it specifies, verbatim from `audit-pack/INNOVATIONS.md:127`:

@LP43_QUOTE@

Verified at SOLID HEAD `4b67d354`. L-P09 commits `d4374e61` through
`538c7383` are ancestors.

Revision history:

| Rev | Date | Change |
|---|---|---|
| R1 | 2026-12-07 | First spec at HEAD 7949d34f. |
| R2 | 2026-12-08 | Bud's corrections: writable examples (`a = Int`), both merge directions by priority, schema merge separated from value unification, one check-point statement, inventory recounted at 4b67d354 (76 files / 669 line-hits, scope justified), root metadata exemption and v1 flat scope, exercisable vectors, gate-0 evidence. |

---

## 1. The row, precisely defined

A **row** is a finite map from keys to types, plus an optional **row
variable** for the unknown remainder:

```
row ::= "{" [ field { "," field } ] [ "|" row-var ] "}"
field ::= label ":" type
row-var ::= lowercase-ident
```

- `{ host: String, port: Int }` is **closed** (no row variable).
- `{ host: String, port: Int | r }` is **open** (`r` is the remainder).

**Syntax in v1: none.** The row variable is metalanguage. The document
keeps its schema syntax: `Table { name = Type }` with an optional reserved
`closed = true` (`spec/grammar.md:506`). Schema entries use `=`; `:`
(`Table { a: Int }`) is **E020** ("expected a schema entry (`name = Type`)")
plus **E001**, probed at HEAD, while `Table { a = Int }` is OK. The mapping:

| Schema form | Row |
|---|---|
| `Table { a = Int }` (open, default) | `{ a: Int | r }` |
| `Table { a = Int, closed = true }` | `{ a: Int }` |

`Node::SchemaTable { fields, closed, meta }` (`active-core/src/ir.rs`, the `SchemaTable` variant) and `ActiveType::Table { closed }` (`active-core/src/types.rs:473-475`).

---

## 2. The four operations, with type rules

### 2.1 Two layers, not one

**Schema merge** (parser) is `Parser::merge_schemas_inner`
(`active-core/src/parser/mod.rs:4157`): fields union with **local-wins on
conflicts and cascade among includes** (`spec/grammar.md:518-520`), and the
`closed` flag follows the same `MergePriority` winner rule
(`parser/mod.rs:4184-4188`: `if overwrite && merged_closed != inc_closed`).
It performs **no type unification and emits no E046**; `E046` is a
value-level merge-conflict code (`docs/diagnostics.md:70`).

**Value unification** is `unify` (`active-core/src/unify.rs:1074`) with
`MergePriority` (`unify.rs:288-293`): equal priority with disagreeing
values is E046; a higher priority wins (`merge_agree` at `:1398`).

Every rule below states which layer it is.

### 2.2 (a) Merge two open tables

Schema layer (field union, local-wins/cascade, no E046):

```
   Γ ⊢ { a = τ1 | ρ1 } + { b = τ2 | ρ2 } ⇒ { a = τ1, b = τ2 | ρ3 }
   (fields union by MergePriority; a shared label takes the winner)
```

`ρ3 = ρ1 ⊎ ρ2` is metalanguage for "the remainder is still open"; the
implementation flag is `closed = false`. Violation behaviour: none at the
schema layer (a shared label with different types takes the winner); at the
value layer the unified value may be E046. Message/exit: E046 (`merge
conflict at '<path>': <source> and <source> disagree`), exit 1.

(b) Close: `Γ ⊢ { a = τ | ρ } ⇒ { a = τ }`. Always allowed and idempotent;
sets `closed = true`. Violation: none, exit 0.

(c) Extend a closed table: `Γ ⊢ { a = τ } + { b = σ } = ✗` at **validation**:
T005 (`schema violation at '<path>': unexpected key '<key>' in closed
table`, `spec/validation.md:253-260`, exit 1). The schema merge itself still
unions the fields (local-wins); the row rule is enforced by validation
against the merged closed schema.

(d) Merge open + closed, **both directions by priority** (the schema merge
is not commutative):

```
   Γ ⊢ { a = τ | ρ } + { b = σ } ⇒ { a = τ, b = σ }     (open is the include, closed local)
   Γ ⊢ { a = τ } + { b = σ | ρ } ⇒ { a = τ, b = σ | ρ }  (closed is the include, open local)
```

The flag follows the winner: a local open table over an included closed one
stays **open** (`parser/mod.rs:4184-4188`); the reverse stays closed. Key
collision: `MergePriority` winner (`unify.rs:288-293`), E046 if equal and
disagreeing. Example: local open `a = Int` vs included closed `a = String`
-> local wins, table open.

---

## 3. Interaction with L-P09 unification

There is **no single check point**. Enforcement is split, and the row spec
states it rather than inventing one:

- The schema merge (`parser/mod.rs:4157`, flag at `:4184-4188`) composes rows and sets `closed`.
- Validation (`validate_table`, `active-core/src/validate.rs:1108`) enforces the closed-table rule as T005 (`:1476`, `:2053`).
- Value unification (`unify.rs:1074`) handles equal-priority value conflicts (E046).

A row rule that passes while validation fails (or the reverse) on the same
input is a defect. The differential `row_check_agrees_with_unification`
(T-E5) compares the **row verdict** (schema merge + validation) with the
**unification outcome** for merge fixtures, across the three layers, and
asserts both pass or both fail with the same winner.

---

## 4. Interaction with `closed`

Inventory at HEAD `4b67d354`, `git grep -n closed HEAD -- active-core/src spec docs active-cli`: **669 line-hits across 76 files** (this includes active-cli, which the batch scope now covers; the Relay §6.2 scope was active-core+spec, hence the earlier 570/73). A hit is *flag-bearing* when it is the schema flag or its consumer; English ("closing quote", "fails closed") is marked out of scope. Every file has a disposition; mixed-role files keep their flag-bearing lines under the disposition.

| File | Hits | Disposition |
|---|---|---|
| `active-cli/Cargo.toml` | 1 | Leaves (flag consumer) |
| `active-cli/src/main.rs` | 41 | Leaves (flag consumer) |
| `active-cli/tests/cli.rs` | 57 | Leaves (flag consumer) |
| `active-core/src/convert/capability.rs` | 1 | Leaves (flag consumer) |
| `active-core/src/convert/compat.rs` | 79 | Leaves (L-P11 compatibility of the flag) |
| `active-core/src/convert/doc.rs` | 3 | Leaves (flag consumer) |
| `active-core/src/convert/explain.rs` | 5 | Leaves (flag consumer) |
| `active-core/src/convert/gen.rs` | 32 | Leaves (flag consumer) |
| `active-core/src/convert/import.rs` | 4 | Leaves (flag consumer) |
| `active-core/src/convert/inspect.rs` | 9 | Leaves (flag consumer) |
| `active-core/src/convert/membrane.rs` | 1 | Leaves (flag consumer) |
| `active-core/src/convert/mod.rs` | 2 | Leaves (flag consumer) |
| `active-core/src/convert/repair.rs` | 1 | Leaves (flag consumer) |
| `active-core/src/convert/schema_extract.rs` | 6 | Leaves (flag consumer) |
| `active-core/src/convert/value_inspect.rs` | 3 | Leaves (flag consumer) |
| `active-core/src/debug.rs` | 16 | Leaves (flag consumer) |
| `active-core/src/desugar.rs` | 7 | Leaves (flag consumer) |
| `active-core/src/effects.rs` | 5 | Leaves (flag consumer) |
| `active-core/src/envelope.rs` | 57 | Leaves (flag consumer) |
| `active-core/src/eval/demand.rs` | 1 | Leaves (flag consumer) |
| `active-core/src/eval/mod.rs` | 20 | Leaves (flag consumer) |
| `active-core/src/fmt.rs` | 13 | Leaves (flag consumer) |
| `active-core/src/heal.rs` | 1 | Leaves (flag consumer) |
| `active-core/src/ir.rs` | 15 | Leaves (SchemaTable closed field and label/key) |
| `active-core/src/parser/lexer.rs` | 5 | Leaves (flag consumer) |
| `active-core/src/parser/mod.rs` | 45 | Changes (row rule attaches at the schema merge; the flag merge is unchanged) |
| `active-core/src/provenance.rs` | 1 | Leaves (flag consumer) |
| `active-core/src/secret.rs` | 27 | Leaves (flag consumer) |
| `active-core/src/sign.rs` | 6 | Leaves (flag consumer) |
| `active-core/src/trace.rs` | 1 | Leaves (flag consumer) |
| `active-core/src/types.rs` | 5 | Leaves (ActiveType::Table closed) |
| `active-core/src/unify.rs` | 3 | Leaves (flag consumer) |
| `active-core/src/validate.rs` | 13 | Leaves (T005 enforcement, section 2c) |
| `docs/agent-headless.md` | 1 | Out of scope (English prose) |
| `docs/binding-stability.md` | 1 | Out of scope (English prose) |
| `docs/bindings.md` | 1 | Out of scope (English prose) |
| `docs/completion-record.md` | 3 | Out of scope (English prose) |
| `docs/deprecation.md` | 1 | Out of scope (English prose) |
| `docs/diagnostics.md` | 17 | Leaves (the T005 row is cited) |
| `docs/FFI.md` | 5 | Out of scope (English prose) |
| `docs/governance.md` | 1 | Out of scope (English prose) |
| `docs/install.md` | 1 | Out of scope (English prose) |
| `docs/research-test-index.md` | 5 | Out of scope (English prose) |
| `docs/rfcs/0000-template.md` | 1 | Out of scope (English prose) |
| `docs/security-hardening.md` | 7 | Out of scope (English prose) |
| `docs/spec-test-matrix.md` | 3 | Out of scope (English prose) |
| `docs/threat-model-coverage.md` | 1 | Out of scope (English prose) |
| `docs/tooling.md` | 7 | Out of scope (English prose) |
| `docs/version-and-abi-policy.md` | 1 | Out of scope (English prose) |
| `spec/agent-interchange-profile.md` | 5 | Leaves (normative text; cited where it defines the flag) |
| `spec/blob.md` | 1 | Leaves (normative text; cited where it defines the flag) |
| `spec/budgets.md` | 3 | Leaves (normative text; cited where it defines the flag) |
| `spec/converters.md` | 3 | Leaves (normative text; cited where it defines the flag) |
| `spec/debug.md` | 4 | Leaves (normative text; cited where it defines the flag) |
| `spec/dual-syntax.md` | 2 | Leaves (normative text; cited where it defines the flag) |
| `spec/effects.md` | 3 | Leaves (normative text; cited where it defines the flag) |
| `spec/formatter.md` | 2 | Leaves (normative text; cited where it defines the flag) |
| `spec/grammar.md` | 9 | Leaves (normative text; cited where it defines the flag) |
| `spec/lsp.md` | 3 | Leaves (normative text; cited where it defines the flag) |
| `spec/mode.md` | 1 | Leaves (normative text; cited where it defines the flag) |
| `spec/observability.md` | 1 | Leaves (normative text; cited where it defines the flag) |
| `spec/partial-eval.md` | 3 | Leaves (normative text; cited where it defines the flag) |
| `spec/performance.md` | 1 | Leaves (normative text; cited where it defines the flag) |
| `spec/propose-verify.md` | 2 | Leaves (normative text; cited where it defines the flag) |
| `spec/registry.md` | 1 | Leaves (normative text; cited where it defines the flag) |
| `spec/repair.md` | 1 | Leaves (normative text; cited where it defines the flag) |
| `spec/reproducibility.md` | 7 | Leaves (normative text; cited where it defines the flag) |
| `spec/row-types.md` | 41 | Leaves (normative text; cited where it defines the flag) |
| `spec/schema-evolution.md` | 9 | Leaves (normative text; cited where it defines the flag) |
| `spec/schema-extensions.md` | 3 | Leaves (normative text; cited where it defines the flag) |
| `spec/schema-library.md` | 1 | Leaves (normative text; cited where it defines the flag) |
| `spec/secrets.md` | 2 | Leaves (normative text; cited where it defines the flag) |
| `spec/specification.md` | 1 | Leaves (normative text; cited where it defines the flag) |
| `spec/threat-model.md` | 4 | Leaves (normative text; cited where it defines the flag) |
| `spec/tool-result-envelope.md` | 5 | Leaves (normative text; cited where it defines the flag) |
| `spec/validation.md` | 9 | Leaves (normative text; cited where it defines the flag) |

No hit is deprecated. No `closed` behaviour changes: the flag keeps its syntax, its T005 enforcement, its C046 compatibility reporting, and its auditable `receipt.closed_tables` (`spec/validation.md:271-278`).

**Root metadata exemption** (`spec/validation.md:263-269`): a closed root exempts `active_mode`, `active_capabilities`, and `active_profile`; a nested closed table does not. The row model treats it as a special case of the closed-row rule at the root only.

**v1 scope is flat.** The row model here covers flat tables (fields of scalar or `Table` type). Nested rows, `Array<Table>`, `OneOf` branches, and field metadata (`min`, `max`, `pattern`, `requires`, `default`) are out of v1's row model and stay exactly as they are; τ's domain is the field type as the schema parser reports it (`SchemaField.typ`, `active-core/src/ir.rs:527-556`).

---

## 5. What row types do NOT do

No new syntax in v1 (§1); no dependent types (L-P08 rejected); no ADTs
(L-P24 rejected). No change to the evaluated value: a document that passes
evaluates to the same value as before (`spec/validation.md:278`); pinned by
T-E6. The implementation may stay boolean flags in v1; the check-site
comment must read "row-type semantics, boolean-flag implementation (L-P43
v1)" so a later reader does not mistake the flags for the absence of the
rule.

---

## 6. Conformance vectors

Manifest consumed to `0102`; L-P65 `0103-0110`; L-P61 `0111-0117`; L-P42
`0118-0120`; L-P58 `0121-0127`; L-P56 `0128-0132`. **L-P43 takes
`0133-0139`**; Phase G continues at `0140`.

Harness kind: `row-types` is a new Tier-2 path; each vector is one fixture (a document + schema pair) with an expected verdict.

| ID | Fixture | Pins | Kind |
|---|---|---|---|
| 0133 | merge two open | Both keys; still open; extends further (T-E1). | pass |
| 0134 | close then extend | T005 at the extra key (T-E2). | refused |
| 0135 | open + closed (both directions) | The closed keys fixed; the flag follows the winner (T-E3). | pass |
| 0136 | open remainder collides with a closed key | The L-P09 winner, not just an error (T-E4). | pass |
| 0137 | row vs unification differential | Agreement on the corpus (T-E5). | pass |
| 0138 | evaluated value unchanged | Byte-identical value before/after (T-E6). | pass |
| 0139 | close idempotent | Closing a closed table succeeds (T-E7). | pass |

Each vector has an exercisable fixture in the implementation relay: 0133 an open table extended by a second include; 0134 `Table { a = Int, closed = true }` with an extra `b`; 0135 both priority directions; 0136 a shared key with two priorities; 0137 the differential corpus; 0138 a document evaluated before and after the row check; 0139 a double close.

Named tests: T-E1 `row_merge_two_open_tables_unifies_remainders`, T-E2 `row_close_table_forbids_extension`, T-E3 `row_merge_open_with_closed_keeps_closed_keys`, T-E4 `row_key_collision_open_remainder_vs_closed_follows_unification`, T-E5 `row_check_agrees_with_unification`, T-E6 `row_types_do_not_change_evaluated_values`, T-E7 `row_close_is_idempotent`.
Negative controls: NC-E1 (make the row check pass where validation fails; T-E5 must fail), NC-E2 (allow extending a closed table; T-E2 must fail), NC-E3 (drop a key in the row path; T-E6 must fail).
Conflict notes: CN-E1 (no dependent types/ADTs), CN-E2 (row and unification agree), CN-E3 (spec before code).

---

## 7. Gate 0 evidence

- L-P09 DONE: `d4374e61` and `538c7383` are ancestors.
- L-P43 finding (INNOVATIONS.md:127): "Value: medium (mostly conceptual hygiene). Effort: low (spec) - medium (implementation)."
- `closed` syntax: `spec/grammar.md:506`, `:518-520`; enforcement `spec/validation.md:253-278`; compatibility `spec/schema-evolution.md`.
- No open dependency.
