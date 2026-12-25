# CRDT overlays (L-P33)

Status: normative. This document specifies the overlay format, its
canonical source rendering, merge, apply, trust, CLI surface, caps, and
diagnostics. The grammar is unchanged: an overlay is an ordinary Active
document.

## 1. Scope and boundary

An overlay is a mergeable set of **state** operations for agent fleets.
It never touches schema: the overlay has no schema, a `schema` root
statement is refused as an extra field, and every operation whose path's
first identifier segment is exactly `schema` is refused at shape
validation. Convergence is not correctness: after merge and apply the
schema check still runs on the final tree and still wins.

The overlay carries no vector clock and makes no causal claim. Each
operation carries a dot `(agent, counter)`; `counter` is a per-agent
sequence chosen by the author. Last-writer-wins is wall order: the
greatest `(counter, agent)` pair wins (higher counter, then
lexicographically greater agent id), with the known loss that a lower
counter loses even if its author observed the higher one.

The boundary is explicit: overlays are the only CRDT surface. Config
documents stay versioned, human-authored source. CRDT document storage
(L-P34) is rejected. No new `Value` variant, no network, no lock server,
no change to document merge semantics.

## 2. Overlay format

### 2.1 Root and closed shape

An overlay is parsed from bytes with string parsing: `resilient =
false`, `allow_parent_escapes = false`, `enable_includes = false`,
`include_loader = None`. An `include` statement in an overlay is the
live parse diagnostic E015 at the parse layer, before shape validation
and signature verification; no included file is read, and E015 is never
remapped to E058.

The root is exactly four fields, each present exactly once, in any
order:

```active
overlay_version = 1
overlay_kind = "authored"
agents = ["agent-a", "agent-b"]
operations = [
  { kind = "map_put", path = "services.web.timeout", value = 5s, agent = "agent-a", counter = 3 },
  { kind = "map_remove", path = "services.legacy.toggle", agent = "agent-b", counter = 4, observed = [{ agent = "agent-a", counter = 1 }] },
  { kind = "lww_set", path = "services.db.host", value = "db.internal", agent = "agent-a", counter = 5 },
  { kind = "gset_add", path = "tags", value = "blue", agent = "agent-b", counter = 6 }
]
```

No other root statement of any kind is allowed: no `let`, `profile`,
`schema`, `check` block, `@patch`, or `include`. Missing, extra, or
duplicate root field is shape E058. A duplicate key anywhere in the
overlay (root, operation table, observed dot, or a closed table value
at any depth) is refused as shape E058, never accepted by the live W011
last-wins healing. The shape scan first inspects the overlay parse's
healing diagnostics: any W011 is E058 at its span, ordered before every
other shape check. A parse whose healing diagnostics contain W014
(truncation notice) is likewise E058 at the same first-scan point,
whether or not a W011 survived and whether or not a duplicate key is
present: a truncated healing channel cannot prove the overlay
duplicate-free.

| Field | Rule |
|---|---|
| `overlay_version` | integer literal, exactly `1`; any other value is E058 |
| `overlay_kind` | string literal, exactly `authored` or `merged`; missing or other is E058 |
| `agents` | non-empty array literal of unique, non-empty string literals; any input order is legal; canonical output sorts bytewise; cap selected by `overlay_kind` |
| `operations` | array literal of operation tables; cap selected by `overlay_kind` |

Metadata is literal only: `overlay_version` is the integer literal `1`,
`overlay_kind`, `kind`, `path`, `agent`, and every agents/observed
agent are string literals, `counter` and every observed counter are
integer literals in `1..=i64::MAX`. Only `value` is a closed expression.

### 2.2 Operations

Each operation table is closed. Its fields are exactly:

- `kind`: string literal, one of `map_put`, `map_remove`, `lww_set`,
  `gset_add`.
- `path`: string literal satisfying the path grammar (§2.4).
- `value`: closed expression; present for `map_put`, `lww_set`,
  `gset_add`; forbidden for `map_remove`.
- `agent`: string literal; must be a member of `agents`.
- `counter`: integer literal in `1..=i64::MAX`.
- `observed`: non-empty array literal of `{ agent, counter }` tables;
  present for `map_remove` only (1 to 64 dots); forbidden for the other
  kinds.

A missing, extra, or duplicate field is E058. An observed dot table has
exactly `agent` (non-empty string literal) and `counter` (integer
literal in `1..=i64::MAX`). An observed agent need not be a member of
`agents` (an absent-dot tombstone for a future agent is legal). A
duplicate observed dot within one `map_remove` is shape E058, never
deduped; the same dot observed by two different removes is legal.

The kind order used for apply is fixed: `map_put` = 0, `lww_set` = 1,
`gset_add` = 2. `map_remove` takes no apply-order slot; it is the
tombstone pass only.

| Kind | Value rule | Terminal at apply |
|---|---|---|
| `map_put` | any closed value | any kind |
| `lww_set` | closed scalar-shaped expression (syntactic layer); evaluated scalar at apply | scalar only (table/array is E058) |
| `gset_add` | closed scalar-shaped expression (syntactic layer); evaluated scalar at apply | array only; `Value::Secret` is E058 on both sides |
| `map_remove` | no value; observed 1..=64 dots | tombstone pass only; never deletes base |

### 2.3 Dots and payload identity

The dot is `(agent, counter)`. Within one overlay every dot is unique; a
duplicate dot is shape E058. Across inputs, the same dot with the same
canonical payload is one operation (idempotence); the same dot with a
different payload is semantic E058.

Payload identity is exact equality of:

- `kind`;
- `path`;
- the canonical source bytes of `value` (absent for `map_remove`);
- the observed-dot set (sorted, for `map_remove` only).

`agent` and `counter` are the dot itself. Source spelling, field order,
agents order, and operation order never make two payloads differ; any
difference in the identity fields does.

### 2.4 Path grammar

```text
path = part { "." part }
part = identifier { "[" index "]" }
identifier = [A-Za-z_][A-Za-z0-9_]*
index = "0" | [1-9][0-9]*        (at most u32::MAX = 4294967295)
```

At most 256 segments count each identifier and each index. `a[0][1]` is
legal. Empty path or segment, trailing dot, quoted segment, wildcard,
and `a.[0]` are E058. Indices are canonical: `a[01]`, `a[+1]`, `a[]`,
`a[4294967296]`, and any larger index are E058 on every platform and
are never aliases of `a[1]`. The path string is the canonical identity
for operation sorting, winner selection, tombstone scoping, the conflict
report, and apply. Apply-order length counts identifier segments only
(array indices excluded).

Any operation whose path's first identifier segment is exactly `schema`
(`schema`, `schema.<...>`, `schema[<index>]...`, every kind including
`map_remove`, winner/loser/tombstoned alike) is shape E058 at layer 2,
before signature verification and semantic planning. Nested `x.schema`
is ordinary state.

### 2.5 Closed values and secret locators

A `value` is a closed expression: a literal, array/table of closed
values, an admitted secret locator, or an operator over those. No free
identifiers, `let`, document key, include, profile, or ambient scope is
allowed. The closed-value inventory over the 21 `Node` variants is:

- Accepted: `Literal`, `Array`, `Table`, `Unary`, `Binary`, an admitted
  secret locator, and a duration-normalizing `Quantity` (`5s` and
  `5000ms` both render `5000ms`, §3.1).
- Refused E058: `Env` (outside an admitted locator; contextual-value),
  `Interpolate`, `Comprehension`, `ContentAddressed`, `Semantic`, a
  `Quantity` whose unit does not normalize to a duration, `Ident`,
  `ApplyConstraint`, `PatchDirective`, `SchemaField`, `SchemaTable`,
  `SchemaArray`, `Ref`, `Secret` outside an admitted locator, `Match`,
  and `Clock` (L-P63: `clock.now` is non-closed at any depth).

The only admitted secret locator nodes are `Node::Secret` whose locator
is exactly `Node::Env { name, default: None }`, written
`secret.env("NAME")` or `secret(env.NAME)`. A default
(`secret(env.NAME ?: <expr>)`) is shape E058, never canonicalised by
dropping the default; every non-Env locator (literal, identifier,
binary/unary, table/array, nested secret, blob) is shape E058 alike,
losers included, before signature verification. The one parse-layer
exception is `secret.env(<non-string-literal>)`, which keeps the live
E003 parse diagnostic and is never accepted or relabelled E058.
`secret("literal")` is E058: an overlay is source-level CRDT state, and
a literal secret in it would make canonical merge output a plaintext
secret.

Scalar shape is two layers, both E058, losers included:

1. Shape layer (merge and apply, before signature payload semantics):
   an `lww_set`/`gset_add` value expression must be scalar-shaped
   syntactically: a scalar literal, unary/binary over scalar-shaped
   operands, or an admitted secret locator. A secret locator is a
   scalar-shaped operand at any depth, in `lww_set`/`gset_add` and in a
   `map_put` closed value. A table or array literal value in
   `lww_set`/`gset_add` is E058 even if it would lose. `map_put` has no
   scalar restriction at either layer.
2. Apply semantic layer: the evaluated value must be scalar (`Null`,
   `Bool`, `Int`, `Float`, `String`, `DurationMs`, `Secret`); `Secret`
   in a gset is E058 `secret-gset` on both sides; any other evaluated
   non-scalar is E058 at apply (the whole overlay is evaluated, losers
   and tombstoned operations included; merge never evaluates).

### 2.6 Caps

| Cap | `authored` | `merged` |
|---|---|---|
| operations | 50,000 | 100,000 |
| agents | 1,024 | 2,048 |
| observed dots total | 1,000,000 | 2,000,000 |
| observed dots per `map_remove` | 64 | 64 |
| path segments | 256 | 256 |

Authored caps are judged per input at the shape layer. Caps are checked
after the entries they count. Exceeding a cap is E058 naming the cap.

Merged caps are the semantic preflight after authorisation, judged on
the **deduped union**, never on the sum of the inputs:

- merged agents = `|agents(a) union agents(b)| <= 2,048`;
- merged operations = number of distinct dots in the union `<= 100,000`
  (the same dot with the same payload collapses and counts once; the
  same dot with a different payload is the semantic E058 dot conflict,
  judged as a conflict and never counted twice toward the cap);
- merged observed = number of distinct `(remove-dot, observed-dot)` pairs
  among the deduped union's `map_remove` operations `<= 2,000,000`, with
  the per-remove maximum 64 unchanged.

Two legal authored maxima union to exactly 100,000 / 2,048 / 2,000,000
and fit. Two legal merged maxima union to 200,000 / 4,096 / 4,000,000
and are refused before output with E058 merged-cap; the non-closure is
explicit and no artifact over cap is emitted.

Caps are shape ceilings, not reachability claims. The live 4 MiB parse
cap (E029) applies first under default limits; a merged output over
4 MiB needs the global `--max-input-bytes` raised to re-parse.

## 3. Canonical source rendering

`canonical_value_source(expr)` is the one source renderer for payload
identity, conflict values, and merge output; benign gset dedup/sort uses
the separate evaluated-scalar renderer in §3.3
(`canonical_evaluated_scalar_source`), never a second source
normalization. No arithmetic folding is performed: `1 + 2` renders
`1 + 2`, never `3`; `(1 + 2)` and `1 + 2` are the same tree and the same
bytes; `5s` and `5000ms` both render `5000ms`; `{ b = 1, a = 2 }` and
`{ a = 2, b = 1 }` render the same sorted-key table; `"a\n"` uses the one
escaped form.

### 3.1 Value and node forms

- `Null` -> `null`; `Bool` -> `true` / `false`.
- `Int` -> decimal without leading zero or `+`. `Int(i64::MIN)` renders
  exactly `-9223372036854775807 - 1` at root, as an array element, and
  as a table value, and exactly `(-9223372036854775807 - 1)` in operand
  position (either side of a `Binary` operator or under a `Unary`
  operator), so `0 + (-9223372036854775807 - 1)` never re-parses as
  `(0 + -9223372036854775807) - 1`.
- `Float`: non-finite (`inf`, `-inf`, `nan`) is E058
  non-source-value; `-0.0` renders `0.0`; otherwise Rust `Display` for
  `f64` (shortest round-trip, never exponent notation), with `.0`
  appended iff the Display output contains no `.`. Examples:
  `0.0` -> `0.0`, `-0.0` -> `0.0`, `1.0` -> `1.0`, `-2.5` -> `-2.5`,
  `0.1` -> `0.1`, `1e20` -> `100000000000000000000.0`,
  `1e-7` -> `0.0000001`.
- `String`: double-quoted; escapes are exactly the seven live escapes
  `\\`, `\"`, `\n`, `\r`, `\t`, `\0`, `\$`. Must-escape: `"` as `\"`,
  `\` as `\\`, LF as `\n`, CR as `\r`, TAB as `\t`, NUL as `\0`, and
  every `$` as `\$`. Any other C0 control or DEL has no live escape and
  is refused E058 non-source-value. All other characters, including
  non-BMP, render literally as UTF-8. There is no unicode-brace escape.
- `DurationMs(ms)` -> integer milliseconds plus `ms` (exact `u64`
  decimal), so `5s` and `5000ms` both render `5000ms`.
- `Array` -> `[` elements in authored order, comma+space, `]`; empty is
  `[]`. No trailing comma.
- `Table` -> `{` entries sorted by key bytewise, `key = value`,
  comma+space, `}`; empty is `{}`. No trailing comma. A key renders
  unquoted iff it matches `[A-Za-z_][A-Za-z0-9_]*` and is not a lexer
  keyword (`let`, `true`, `false`, `null`, `env`, `secret`, `blob`).
  There is no quoted-key form in Active table literals; any other key
  (empty, dotted, spaced, unicode, keyword) is E058 non-source-value
  wherever the renderer is reached, never quoted or escaped into a form
  that does not re-parse.
- An admitted secret locator renders `secret.env("NAME")`. Both admitted
  source spellings canonicalise to that form: `secret.env("NAME")` and
  `secret(env.NAME)`. The `env.NAME` form's name is the parser's
  canonical uppercase fold, so `secret(env.name)` canonicalises to
  `secret.env("NAME")`. The string form's NAME is carried exact with the
  seven escapes and is never case-folded, trimmed, or rewritten, so
  `secret.env("name")` is a different locator resolving the exact process
  variable name. No other locator form renders.
- `Quantity`, `Blob`, `Secret` (as a value), and non-finite `Float` are
  refused E058 non-source-value wherever the renderer is reached for
  gset/report.
- `Env` is refused E058 contextual-value, with or without a default.
- The renderer is an exhaustive match over the 21 `Node` variants with
  no wildcard arm. `Ident` is renderer-accepted and rendered bare for
  direct `canonical_value_source` unit fixtures only when its name
  matches `[A-Za-z_][A-Za-z0-9_]*` and is not a lexer keyword; any other
  `Ident` name (empty, digit-led, spaced/dotted/unicode, or keyword) is
  E058 non-closed and emits no bytes. Overlay shape still refuses every
  free `Ident` in a payload at layer 2 before payload-identity
  rendering, so no overlay payload containing `Ident` is accepted or
  emitted.

### 3.2 Operators and parentheses

The only binary operators the renderer accepts are `||`, `&&`, `==`,
`!=`, `<`, `<=`, `>`, `>=`, `+`, `-`, `*`, `/`; the only unary operators
are `-` and `!`. The renderer match over `BinOp` and `UnOp` is
exhaustive with no wildcard, so a new live operator fails compilation
until classified here. Binary operators render with single spaces around
them and left-associative levels; unary operators render as `-x` / `!x`.
Parentheses follow this exact rule and no other:

- Precedence, lowest to highest: `||`, `&&`, `==`/`!=`, `</<=/>/>=`,
  `+`/`-`, `*` and `/`, unary `-`/`!`.
- A binary child of a binary parent is parenthesised iff, as the LEFT
  operand, child precedence < parent precedence, or, as the RIGHT
  operand, child precedence <= parent precedence. A left-nested
  same-precedence child renders bare (`a - b - c` for `(a - b) - c`); a
  right-nested same-precedence child always keeps its parentheses
  (`a - (b - c)`, `a + (b + c)`, `a / (b / c)`, `a == (b == c)`),
  preserving tree identity on re-parse. A higher-precedence child on
  either side renders bare (`a + b * c`, `a * b + c`).
- A binary operand of a unary operator is always parenthesised
  (`-(a + b)`, `!(a && b)`).
- A unary operand of a binary operator renders bare with the operator
  directly prefixed (`-a + b`, `a * -b`).
- A unary operand of another unary operator is always parenthesised
  (`-(-a)`, `!(!a)`; `--a` and `!!a` are never emitted).
- The `Int(i64::MIN)` operand form is parenthesised in operand position
  regardless of these rules, including under a unary operator and on
  either side of a binary operator.

`Group` is erased. These rules are pinned by direct unit-renderer
fixtures constructed as node trees, not parsed as overlay payloads; no
such fixture is accepted as an overlay.

### 3.3 Evaluated scalar rendering

`canonical_evaluated_scalar_source(&Value) -> Result<String, E058>` is a
separate exhaustive match over the 12 `Value` variants with no wildcard,
used only for benign gset candidates (a material-derived candidate is
never passed to it):

- Accepted: `Null` -> `null`; `Bool` -> `true`/`false`; `Int` ->
  decimal, with `Int(i64::MIN)` rendering exactly
  `-9223372036854775807 - 1`; `Float` -> the
  canonical float algorithm above; `String` -> double-quoted with the
  seven escapes, with any other C0 control or DEL in the evaluated
  string E058 non-source-value; `DurationMs(ms)` -> `<ms>ms`.
- Refused E058: `Secret` (secret-gset; its material is never rendered,
  hashed into an identity, or compared), `Array`, `Table`, `Quantity`,
  `Blob`, and `Instant` (L-P63: the `$active.instant` wrapper is wire
  form, never source; non-scalar/non-source-value at any nesting; a
  table/array element is refused whole).

Identity for benign dedup/sort is exact equality of that rendering's
UTF-8 bytes: `Int(1)`, `Float(1.0)`, `String("1")`, and `DurationMs(1)`
are four distinct elements (`1`, `1.0`, `"1"`, `1ms`). Benign candidates
are taken base elements in authored order, then overlay `gset_add`
values in pinned apply order; the first benign candidate with a given
rendering is retained and later benign duplicates drop; the benign
prefix is sorted ascending bytewise by rendering, never by kind, numeric
value, or authored order.

### 3.4 Canonical overlay source

Canonical overlay bytes are exactly:

```text
overlay_version = 1\n
overlay_kind = "authored|merged"\n
agents = [<strings sorted bytewise, comma+space>]\n
operations = [\n
  { kind = "...", path = "...", [value = <canonical_value_source>, ]agent = "...", counter = N[, observed = [{ agent = "...", counter = N }, ...]] }\n
]\n
```

- Operation field order is exactly `kind`, `path`, `value` (absent for
  `map_remove`), `agent`, `counter`, `observed` (`map_remove` only).
- Operations are sorted by `(path, kind, agent, counter)` with `kind`
  compared as a string; agents are sorted bytewise; observed dots are
  sorted by `(agent, counter)`.
- Comma+space separates items; a comma ends each operation line except
  the last, which has none. No trailing comma in agents, observed,
  arrays, or table values.
- Two-space indent for operation lines. UTF-8, LF only, one final
  newline, no trailing spaces, no BOM.
- Strings outside `canonical_value_source` (every agents entry, `kind`,
  `path`, `agent`, every observed agent) and the secret locator NAME
  inside it are double-quoted with exactly the seven escapes. Any other
  C0 control or DEL in an agent name, path, or locator name is E058
  non-source-value at the shape layer, never emitted raw and never
  unicode-escaped. Sorting is by unescaped UTF-8 bytes; escaping never
  changes order or identity.

## 4. Merge

`merge(o1, o2)` is a dot-keyed set union plus an agent-set union.

- **Byte-identical no-op**: the two input files' raw bytes are identical
  byte for byte. This is not canonical or semantic equality: two
  semantically equal inputs differing in whitespace, comments, field
  order, agents order, or operation order are a non-noop merge requiring
  signed authorised inputs. A byte-identical merge returns `canon(a)`
  with its existing `overlay_kind`, unsigned. The no-op is judged only
  after both inputs parse and pass shape validation and after a supplied
  `--trust-keys` file has been read, loaded, and strict-validated; a
  supplied malformed trust file refuses even a byte-identical merge,
  while absent `--trust-keys` is allowed and no sidecar is read or
  verified for the no-op.
- **Non-noop**: both inputs must be signed and authorised (§6). Every
  non-noop merge emits `overlay_kind = "merged"` and is preflight-checked
  against the merged caps (§2.6).
- **Agents**: sorted union.
- **Operations**: union keyed by dot. Same dot + same canonical payload
  is one operation; same dot + different payload is E058.
- **Presence (OR-Map)**: a put dot is live iff no `map_remove` in the
  merged set has the same path and lists that dot in `observed`.
  Tombstones are scoped by `(path, observed dot)`. A remove at path `A`
  never removes a put at path `B`; an observed dot with no present put
  is a tombstone for the remove's own path only.
- **Observed-dot kinds**: an observed dot may tombstone a `map_put` or
  an `lww_set` at the same path. Naming a `gset_add` or a `map_remove`
  at any path (including the remove's own dot), or a `map_put`/`lww_set`
  at a different path, is semantic E058 at merge and at apply.
- **Put winner**: where two live `map_put`/`lww_set` operations name one
  path, the winner is the greatest `(counter, agent)` pair. Every other
  live put at the path is a loser in the conflict report.
- **G-set**: elements are `(dot, canonical value source)`; merge retains
  every live element by dot. Apply dedups equal canonical evaluated
  values in the target array (§5.5).
- **ACI**: on well-formed overlays `merge(a,b) = merge(b,a)`,
  `merge(merge(a,b),c) = merge(a,merge(b,c))`, and `merge(a,a) = canon(a)`
  (`a` itself only when it is canonical), as canonical bytes. The result
  is well-formed: every operation's agent remains in the union and every
  dot remains unique.
- **Complexity**: `BTreeMap` insert/sort, `O(n log n)` with
  `n <= 100,000`; there is no per-path quadratic scan.

## 5. Apply

`apply(overlay, document)` applies state operations to the evaluated
base document, then validates the final tree against the base schema.

### 5.1 Inputs, authorities, and defaults

Apply takes exactly the overlay and document positionals plus optional
`--trust-keys`, `--out`, and `--report`. There is no `--profile`, `--env`,
or `--budget-profile` flag on apply; an unlisted flag is a usage error
(exit 2). The base profile is the document default; the document's
`active_profile` selector selects a profile. Ordinary `env.*` reads in
the base use a hermetic empty environment snapshot: a miss is `Null`,
and the process environment is never read for ordinary env. The sole
ambient read is the secret locator (§5.2).

The base evaluation and the overlay evaluation each run under a fresh,
full strict budget with separate accountants: neither evaluation's
charges carry into, reduce, or share the other's allowance, and no
combined base+overlay ceiling exists. An evaluation that alone fits the
strict budget never trips because the other evaluation also spent
against its own. Strict wins in every budget dimension over any
document/profile budget default. Post-apply schema validation is not a
third budgeted evaluation.

### 5.2 Evaluation and the read-secrets gate

1. **Overlay parse and shape** run first (§2, §7).
2. **Base evaluation** parses the base document by the live `parse_file`
   mechanism (`enable_includes = true`, `include_loader = None`,
   `root_dir` = the document's directory, `allow_parent_escapes = false`,
   `resilient = false`; a parent-escaping include is refused by the live
   diagnostic). The base is evaluated without schema validation after
   every document transform (profile, patches). The base's declared
   schema is captured from the parsed base module before overlay
   evaluation or apply.
3. **Overlay whole evaluation** evaluates the entire overlay source,
   including losing and tombstoned operations: a secret read in a
   discarded operation still requires `read-secrets` (absent -> E049),
   and an evaluation error in a discarded operation is fatal and
   propagates. A `lww_set`/`gset_add` whose evaluated value is a
   table/array (even if the operation later loses) is E058.
4. **Read-secrets table** (ordinary `Env` is never a secret locator and
   never gates `read-secrets`; "reached" means the evaluation actually
   evaluates the node, whole-overlay evaluation included — a
   short-circuited or otherwise unevaluated node is unreached, a
   losing/tombstoned overlay operation that is evaluated is reached):

| Node | Input | Reached? | `read-secrets` | Behaviour |
|---|---|---|---|---|
| ordinary `env.NAME` | base | reached | not required | reads the hermetic empty snapshot only (default if written, else `Null`), never the process environment |
| ordinary `env.NAME` | base | unreached | not required | no read, no effect |
| ordinary `env.NAME` | overlay | reached or unreached | never demanded | shape E058 non-closed (closed values only; the sole Env exception is the secret locator), judged at shape validation before evaluation, losers included; no secret read |
| secret locator `secret.env("NAME")` / `secret(env.NAME)` | base | reached | required | absent = E049 before any secret read; present = NAME resolves from the process environment only, marker-only in every output/report |
| secret locator | base | unreached | not required | no E049, no secret read |
| secret locator | overlay | reached | required | absent = E049 before any secret read; present = NAME resolves from the process environment only, marker-only in result and report, including a losing/tombstoned operation whose value evaluation reaches |
| secret locator | overlay | unreached | not required | no E049, no secret read, planted value nowhere in output/report |

A secret locator resolves `NAME` from the process environment only,
only when `read-secrets` is granted (absent authority = E049 before any
read), and only the exact names the locators name are read; no other
process variable is consulted, the snapshot is never populated from the
process environment, and there is no `--env`/`--env-file` flag to supply
them. A missing secret variable yields the live empty `Secret`, rendered
only as the marker; no new diagnostic is invented. Secret locators
resolve from a secret-only map that is never inserted into the engine's
ordinary env snapshot, so a same-name ordinary read still sees `Null`.
An overlay-facing evaluation path supersedes the ordinary arena
read-secrets pre-scan for this command only: a secret locator present
only where evaluation does not reach it (an inactive-profile arm or an
undemanded binding arm) applies cleanly with no `read-secrets`; the same
locator reached refuses E049 before any secret read. Every other
surface's read-secrets rule is unchanged.

Any error-severity diagnostic from base or overlay evaluation is fatal
with its own code before tombstone/apply.

### 5.3 Tombstone pass and base path existence

Validate the same dot/observed rules as merge (§4), then compute the
`(path, dot)` tombstone set from every `map_remove`. A remove path is
valid when the base value has that path **or** an overlay put operation
(`map_put`/`lww_set`, live or tombstoned) names the exact path;
otherwise E058. A `gset_add` alone at that path does not validate a
remove. A remove never deletes a base value.

Base-tree path existence is exact: the remove's path exists in the
evaluated base tree iff walking its segments from the root succeeds at
every segment:

- an identifier segment succeeds iff the current value is a `Table`
  containing that key;
- an index segment succeeds iff the current value is an `Array` with
  index < its length.

The terminal value may be of any kind (`Null`, scalar, secret, empty
table/array all count present). A missing key, an index >= length, an
identifier segment on an `Array`, an index segment on a `Table`, or any
scalar/other intermediate (`Null`, `Bool`, `Int`, `Float`, `String`,
`DurationMs`, `Secret`, `Quantity`, `Blob`) makes the path not exist in
the base; it is never a separate intermediate-kind error for a remove,
and an existing ancestor never makes a descendant exist. Such a remove
is valid only via an overlay put at the exact path, else the E058 above.

### 5.4 Live sets, winners, and apply order

Drop put dots in the tombstone set; keep every other live put. At each
exact path there is one winner across live `map_put` and `lww_set`
together, the greatest `(counter, agent)`; collect every other live put
as a loser for the report. Every live `gset_add` applies; `map_remove`
is tombstone-pass only. Winner-only apply: only the winner is applied;
a loser is still evaluated with the whole overlay (evaluation error,
secret read, and scalar-shape refusals stay fatal) and is reported, but
it never creates intermediate tables, sets or deletes a value, blocks a
child path, or triggers an intermediate/terminal-kind E058. Those apply
refusals judge winners only. Winner selection is per exact path, not per
subtree: a sole child put under a scalar winner parent is that child's
winner and still E058.

Live operations apply in exactly this order:

```text
(identifier segment count excluding array indices,
 path,
 kind map_put=0 / lww_set=1 / gset_add=2,
 agent,
 counter) ascending
```

No other order exists: kind never outranks segment count or path, and
agent/counter never outrank kind. `map_remove` takes no apply-order
slot. For example, at one path a `gset_add` with the smaller agent and
counter still applies after the `map_put` winner that creates its array
(kind 0 before kind 2 at equal segment count and path); with base
`a = [1]`, a `gset_add` at `a` beside a `map_put` at `a[0]` applies the
gset first (equal segment count, path `a` before `a[0]`, kind never
consulted), yielding `[9, 1]` when the put sets `a[0] = 9`.

- **`map_put`**: create missing intermediate tables one key at a time.
  A non-table at an intermediate segment is E058. The final key may be
  scalar, table, or array. An index segment requires an existing array
  and an in-bounds slot; indices are not appended and arrays are not
  created by an index segment.
- **`lww_set`**: set a scalar leaf. A table/array at the terminal path
  is E058 (use `map_put` for a table). Intermediate tables are created
  as for `map_put`.
- **`gset_add`**: the path must resolve to an array (base or a prior
  live `map_put` that created one); otherwise E058. Base elements and
  evaluated overlay values are rendered by
  `canonical_evaluated_scalar_source` for benign candidates; a non-scalar
  value is E058; a `Value::Secret` element is E058 `secret-gset` on both
  base and overlay sides (overlay side in whole-overlay evaluation, base
  side at the winner apply slot, pre-dedup/mutation).
- **Overlap**: a live parent put is applied before a child (path length
  order). If the parent's value is a table, the child applies inside it;
  if the parent is a scalar, the child is E058. Two live puts at one
  path are already one winner.

### 5.5 G-set partition: benign and material-derived

At apply, gset candidates partition before any rendering, dedup, or
sort:

- A candidate is **material-derived** iff its overlay `gset_add`
  authored closed expression contains an admitted secret locator at any
  depth, or it is a base element at a base-material path (a base
  material path from the base profile's `path_is_secret` verdict).
- Every other candidate is **benign**.

Benign candidates dedup and sort by `canonical_evaluated_scalar_source`
of the evaluated `Value`: overlay `1 + 2` dedups against base `3`,
`5s` against `5000ms`, `-0.0` against `0.0`, and the benign result holds
the evaluated value once, sorted ascending bytewise by that rendering.
A source spelling never creates a duplicate benign element.

A material-derived candidate is never rendered, hashed, compared, deduped
against a benign candidate or another material-derived candidate, or
sorted by its evaluated value. Each is retained exactly once, in
candidate order (base elements in authored order, then overlay
`gset_add` values in pinned apply order), in fixed trailing slots after
every benign sorted element. Each such final index is material, so it
emits only as the marker. Result bytes, element count, and marker
position are therefore identical whatever value a material-derived
element evaluates to, and a benign element equal to that value still
emits benignly beside the marker. The renderer's non-finite-`Float` and
control-carrying-`String` refusals are benign-only: a material-derived
scalar of either kind is never rendered and takes its fixed trailing
marker slot, never an E058 its evaluated value could oracle.

### 5.6 Redaction union and material paths

The redaction profile is the union of both evaluations:

- Seeds are the base evaluation's seeds merged with the overlay
  evaluation's seeds.
- The profile is
  `SecretProfile::for_engine(base_module, base_engine, union_seeds)`,
  absorbing `SecretProfile::for_engine(overlay_module, overlay_engine,
  overlay_seeds)` through `absorb_material_profile`. The exact-literal
  set carries both sides' runtime seed values at any length, short
  secrets included. `absorb_material_profile` merges literals/exact
  literals/env names and OR-propagates `truncated`
  (`self.truncated |= other.truncated`); a truncated absorbed side makes
  the absorbing profile truncated and a truncated absorbing side stays
  truncated.
- Material paths: `absorb_material_profile` merges literals, exact
  literals, env names, and the truncated flag only, never paths or
  nodes, so the union additionally absorbs the final tree's material
  paths computed by provenance before `redact_value`, such that
  `path_is_secret(final path)` is true for each:
  1. **Overlay winner**: walk the winner's authored closed expression
     against its final path, recursing table/array literals to nested
     keys and array indices. Every non-container subexpression containing
     an admitted secret locator at any depth (reached or short-circuited
     in the evaluated winner) marks its corresponding final subpath
     material, so a derived `Bool`/`Int`/`String` at that subpath renders
     only as the marker and benign siblings are not marked by this
     clause.
  2. **G-set**: each material-derived candidate's fixed trailing final
     index (§5.5) is material; a benign element is never marked material
     merely because its evaluated rendering equals a material-derived
     candidate's value.
  3. **Base material paths** are retained, never removed by an overlay
     overwrite (fail-closed: a benign winner over a base-material path
     still renders the marker).

Neither side's seeds or profile alone is ever used: a base secret copied
into an overlay winner and an overlay secret copied into a base string
both render only as the marker, and a material predicate derived from a
secret is never an oracle. A truncated union never emits a result or
report: an apply that would otherwise succeed refuses exit 1 with
exactly

```text
[Error] E048: secret analysis truncated; refusing to emit the result or report
```

after the stored non-error diagnostics under the no-profile suppression,
before any result or report byte is emitted, any temp is created, any
rename happens, or stdout is written; nothing is written and pre-existing
`--out`/`--report` stay byte-identical.

### 5.7 Post-apply schema validation

The final tree is validated against the base document's declared schema,
captured from the parsed base module before overlay evaluation or apply.
The schema is never re-extracted from the final tree or result and is
never supplied, replaced, or weakened by the overlay or merged output,
including a table value at another path carrying a `schema` key. A base
document declaring no schema gets no invented post-apply schema
validation. A violation is the ordinary T-code and refuses the result:
convergence never wins.

### 5.8 Result JSON and conflict report

The apply result, to stdout and `--out` byte-identically, is
`envelope::canonical_json(value_to_json(redact_value(union_profile,
final_tree)))` plus one LF: object keys sorted recursively bytewise, no
insignificant whitespace, the live `value_to_json` mapping (reserved
wrappers, wire-key escaping, `-0.0` as `0.0`, secret as the marker, blob
identity with no payload). Escapes are the serde_json scalar escapes
that writer uses: quote and backslash escaped, backspace/form-feed/LF/CR/
TAB as the short escapes, every other C0 control as `\u00xx` with
lowercase hex, and slash, DEL, and non-ASCII emitted literally as UTF-8.
Integers are decimal; a finite Float is the serde_json shortest form; a
non-finite Float is the `$active.float` wrapper, never a bare token.

The conflict report is:

```json
{"conflicts":[{"path":"a","discarded":[{"agent":"agent-a","counter":1,"kind":"map_put","value":"1"}]}]}
```

- One entry per exact path with at least one loser; entries are sorted
  by exact path bytewise before redaction. Never a flat loser list, and
  never merged entries when two paths redact to the same spelling.
- `discarded` is sorted by `(agent, counter)` (the dot is unique, so
  kind never breaks a tie).
- `value` is `canonical_value_source` of the authored closed expression,
  never the evaluated value (`1 + 2` stays `1 + 2`; a secret locator
  stays `secret.env("NAME")`).
- Report losers are live non-winning `map_put`/`lww_set` only;
  tombstoned puts, `gset_add`, and `map_remove` are excluded.
- Whole-field redaction by the union profile: each `agent`, `path`, and
  `value` string field containing any exact material literal as a
  substring at any length (1-3 bytes included, embedded as in `xabx`
  with secret `ab`) is replaced whole by the marker `***SECRET***`;
  substring replacement inside the field never suffices, and
  length-gated `redact_text`/`redact_path` alone never governs these
  fields. A field with no exact-literal occurrence emits as
  authored/canonical.
- Entry keys are exactly `path`, `discarded` (the sole sorted-key
  exception; never canonical_json, which would sort `discarded` before
  `path`). Discarded object keys are `agent`, `counter`, `kind`,
  `value`; string/number encoding uses the writer's escapes/numbers.
- The report ends with one LF. An empty report is exactly
  `{"conflicts":[]}` plus LF (17 bytes).

## 6. Trust, signatures, and the fleet chain

### 6.1 One unsigned policy

- **Merge** requires a valid signature for both inputs and the signer's
  agent authorisation whenever the two inputs are not a byte-identical
  no-op. A byte-identical `a`/`a` merge returns `canon(a)` without a
  signature; no state changes.
- **Apply** requires a signed overlay and agent authorisation for every
  overlay, including an operation-free one. An empty signed overlay is a
  no-op returning the base document after normal evaluation/validation;
  an unsigned empty overlay is still E032.
- The policy does not distinguish same-agent from cross-agent: a
  same-agent non-noop merge/apply is signed too.
- Merge output is unsigned canonical source. To re-merge or apply it,
  sign it with the shipped signer: `active sign --key <secret> --kid
  <id> --as <merged-path> <merged-path>` writes `<merged-path>.sig`. No
  `overlay sign` command exists.

| Condition | Code |
|---|---|
| unsigned overlay, unknown key, malformed/unreadable sidecar, or signature mismatch | `E032` |
| expired key | `E037` |
| revoked key | `E038` |
| bound path/identity mismatch, role/version-carrying sidecar on overlay verify, refusable identity | `E039` |
| signer not authorised for a claimed agent | `E059` |
| overlay shape/version/field/cap/free-identifier/literal-secret | `E058` |
| apply path/table/array/value shape | `E058` |
| missing `evaluate`/`read-secrets`/`apply` authority | `E049` |
| post-merge/apply schema violation | the ordinary T-code |
| budget overrun during apply | the ordinary X-code |
| usage/flag error | exit 2 |

### 6.2 Sidecar and trusted keys

The overlay signature reuses the shipped Ed25519 sidecar (`<file>.sig`,
TOML with `kid`, `path`, optional `role`/`version`/`expires`, `sig`).
The signed digest is SHA-256 over `identity_bytes` + one NUL byte + the
exact file bytes. `identity_bytes` is exactly four LF-terminated labelled
lines, each always present with an empty value when the field is None:

```text
path=<normalised path>
role=<role-or-empty>
version=<version-or-empty>
expires=<expires-or-empty>
```

Signing emits lowercase hex; verification accepts public/sig hex exactly
as the live hex parser (trimmed, either case).

`TrustedKeys` gains `pub agents: HashMap<String, BTreeSet<String>>`
(populated only in Strict mode). `sign::load_trusted_keys_mode(text,
mode)` takes `TrustedKeysMode::Strict` or `TrustedKeysMode::Ordinary`;
`load_trusted_keys(text)` remains the Ordinary entry for existing
callers. Overlay merge/apply `--trust-keys` is the sole Strict caller in
this item.

**Ordinary mode**: existing behaviour byte for byte, except a duplicate
`agents` key in one `[[keys]]` entry is TOML duplicate-key malformation
(E032) in both modes. Ordinary mode never type-checks a syntactically
present `agents` value and always returns the agents map empty, so
`agents = 42`, `agents = "x"`, `agents = ["a", 1]`, and empty `agents`
load ignored there.

**Strict mode**:

- Top-level fields are exactly `keys` and optional `revoked`; any unknown
  top-level field is E032.
- `keys` is required and is an array of key entries; `keys = []` is the
  empty key set (legal shape, authorising no signer).
- Each `[[keys]]` entry's fields are exactly `id`, `public`, and optional
  `agents`. An empty entry, unknown entry field, duplicate kid, invalid
  kid, or malformed public key is E032.
- `agents`, when present, is an array of non-empty strings with no
  duplicate in one entry; otherwise E032 (never ignored, never E059).
- `revoked`, when present, is an array of kid strings; a malformed or
  duplicate revoked entry is E032. Each revoked entry satisfies the
  Strict predicate: non-empty and every character `c` has
  `!c.is_control()`, `!c.is_whitespace()`, and `c` not in `"`, `\`, `'`,
  `#`. Pre-emptive revocation of a kid with no `[[keys]]` entry is legal
  and retained; it refuses only a sidecar actually signed under that kid
  (E038).
- `agents` absent or empty authorises no agent (overlay use is E059).

Authorisation is set-based: the signer kid's `agents` set must contain
every agent in the overlay's `agents` list (merge: each input's list
against its own signer; a re-signed merged overlay: the full sorted union
against the merged signer). There is no super-key: if no single
authorised key covers the union, the chain stops with E059.

### 6.3 Overlay verification entry and identity refusal

`sign::verify_bytes_no_role_version(file_label, expected_path, bytes,
sidecar_text, trusted)` has the same parameters and return as
`verify_bytes`; success returns the signer kid. `verify_bytes` delegates
to the shared implementation with role/version allowed (ordinary
behaviour byte-identical); the new entry refuses a sidecar carrying
`role` or `version` (present even as an empty string) with E039
immediately after sidecar parse, before bound-path, revoked, unknown-kid,
expiry, and signature checks. `expires` stays allowed. `expected_path`
and `file_label` are both the supplied spelling of the input being
verified, never canonicalised.

An identity is **refusable** iff the supplied spelling contains a C0
control, DEL, or a double quote, or `normalize_identity(supplied)` is
empty. Backslash is a separator on all platforms (POSIX backslash
filenames are out of scope).

- **Sign**: `sign_bytes` refuses a refusable `binding.path`, and likewise
  a present `binding.role` or `binding.version` containing a C0 control,
  DEL, a double quote, or a backslash, before building any sidecar text,
  through its live String-error channel (no new code; CLI exit 1, no
  sidecar written or replaced), after the live kid check and before the
  `expires` check (the live trim-empty path refusal is retained beside
  it). This covers `active sign`, registry signing, and fixture signing.
- **Ordinary verify**: `verify_bytes`, `active verify`, signed-include,
  and registry verification are unchanged; no new pre-check. A refusable
  expected path alone refuses nothing; a sidecar whose path line carries
  a raw quote/control is malformed TOML and refuses E032 at sidecar
  parse; an unbound sidecar or a normalised bound/expected mismatch is
  E039 at the live bound-path point; a hand-crafted sidecar that parses
  and matches a refusable expected identity verifies exactly as live.
- **Overlay verification**: `verify_bytes_no_role_version` alone adds the
  check, at the bound-path point and nowhere earlier: after sidecar parse
  (malformed = E032) and the role/version E039, before revoked,
  unknown-kid, expiry, and signature, a refusable `expected_path` or a
  refusable sidecar bound path is E039 even when the two normalise equal.
  Shape, trust-load, sidecar-read/parse, and role/version outcomes all
  beat it; agent authorisation (E059) and later steps never see it.

### 6.4 Full chain

1. Each agent writes its canonical source overlay and signs it with a
   key whose `agents` contains that agent.
2. `active overlay merge a.active b.active --trust-keys keys.toml --out
   m1.active` verifies both signatures/authorisations and writes
   canonical source `m1.active`.
3. `active sign --key fleet.secret --kid fleet-2026 --as m1.active
   m1.active` writes `m1.active.sig` after the fleet key (whose `agents`
   contains the union) is in governance.
4. `active overlay apply m1.active config.active --trust-keys keys.toml
   --out result.json --report conflicts.json` verifies the merged
   signature, evaluates, applies, validates, and writes redacted JSON
   plus the redacted conflict report.
5. To merge `m1` with `m2`, repeat step 2; both files must be signed.
   Redacted `result.json` is an audit output and is never an overlay
   input.

## 7. CLI surface

```text
active overlay merge <a.active> <b.active>
    [--trust-keys <keys.toml>] [--out <merged.active>]
active overlay apply <overlay.active> <document.active>
    [--trust-keys <keys.toml>] [--out <doc.json>]
    [--report <report.json>]
```

### 7.1 Globals, parse mechanism, and authorities

The four live globals (`--max-input-bytes`, `--parse-wall-ms`,
`--sandbox-closure`, `--capability`) are the only globals. `--capability`
(repeatable) narrows the held set for the secondary authority checks; an
invalid capability name is the live `invalid --capability: ...` exit 1
before any file read or authority check. `--sandbox-closure` is not
closure-wired for overlay merge/apply: the live flag-drop scan runs
first (a declared dropped flag such as `--trust-keys`/`--lockfile` is its
exit-1 refusal), otherwise the live not-closure-wired exit-1 refusal
naming `eval`/`check`/`convert`/`graph`/`impact`/`why`/`inspect`; it
never loads a manifest and never supplies a clock.

Parse globals `--max-input-bytes` (default 4,194,304; 0 = unlimited) and
`--parse-wall-ms` (live default; 0 = unlimited) apply to every Active
parse below, each parse separately; oversize/wall refusal is the live
E029 parse diagnostic at that parse's pinned step. They do not resize
the fixed 4 MiB state-head/archive read cap, the trust/key/env-file/
lockfile reads, or any budget.

Parse options per input: `resilient = false` and
`allow_parent_escapes = false` throughout (no `--resilient`/
`--allow-parent-escapes` flag exists on these commands; either spelling
is usage exit 2). Overlay inputs parse from bytes with
`enable_includes = false`, `include_loader = None` (include = E015,
nothing read). The apply base document parses by the live `parse_file`
mechanism with `enable_includes = true`, `include_loader = None`,
`root_dir` = the document's directory, and parent-escaping includes
refused. No `--trust-keys` value is parse trust: `parse_file_with_trust`
is never used, no root or include sidecar is verified by parsing, no
sibling `active-lock.toml` is discovered (`include_lock = None`,
`include_store = None`).

Authorities: merge without `--out` = `inspect`; merge `--out` =
`inspect` + `apply`; apply = `evaluate` (`read-secrets` is the engine
gate only, iff a secret locator is reached in either input, E049 absent
before any secret read) and `apply` iff `--out` or `--report` is present;
stdout-only apply needs no `apply` authority. Authorities are checked
immediately after usage parsing and the invalid `--capability` check,
before `--sandbox-closure` and any file read, in this order, first
missing = E049 exit 1:

- merge: `[inspect, apply iff --out]`
- apply: `[evaluate, apply iff --out/--report]`

`required_authority` stays single-valued and returns `None` for overlay
merge and overlay apply; the ordered secondary checks are the sole
up-front authority gate. `read-secrets` is never returned by
`required_authority` and never an up-front secondary check on overlay
commands.

Order slot, exact: clap usage exit 2, then invalid `--capability` exit
1, then secondary authorities E049, then the `--sandbox-closure`
flag-drop/not-closure-wired exit 1, then aliasing exit 1. No file is
read before that slot ends (aliasing metadata only).

### 7.2 Aliasing and file identity

After authorities and before any file read or write (metadata/stat only,
no content read), every output path is refused if it aliases a protected
path by canonical identity or by file identity (hardlink), or if
distinctness cannot be proved.

- **Canonical identity**: the canonicalised path when it exists
  (symlink/junction/reparse resolved); otherwise the canonicalised parent
  plus the final name; otherwise the absolute lexically-normalised path.
  A sidecar's canonical identity (absent included) is the canonicalised
  parent of the input plus the input's final name plus `.sig`, or the
  lexical-fallback form when the parent cannot be canonicalised. A
  metadata-only stat of a sidecar path at this slot, following links, is
  allowed solely for file-identity comparison; no sidecar bytes are read
  and existence so observed is never used for the no-op, verification,
  or generation decisions.
- **File identity**: for a path that exists, identity is read from
  `fs::metadata` following links (never `symlink_metadata`, never
  spelling comparison). Unix: `(dev, ino)` via `MetadataExt`. Windows:
  `(volume serial, 64-bit file index)` through the direct kernel32 FFI
  (`CreateFileW` desired access 0, share read|write|delete,
  `OPEN_EXISTING`, `FILE_FLAG_BACKUP_SEMANTICS`, wide NUL-terminated
  path; interior NUL = identity None; `GetFileInformationByHandle`,
  `dwVolumeSerialNumber`, `nFileIndexHigh/Low` combined
  `high << 32 | low`, `CloseHandle` on every path; the unstable std
  Windows `MetadataExt` accessors are never used). The same query yields
  the link count where required (Unix `nlink()`, Windows
  `nNumberOfLinks`). Any other platform, a failed Windows open/query, or
  an interior NUL is identity None.
- **Verdict per output/protected pair**, first failing pair wins:
  canonical identities equal = alias refusal; else if both paths exist
  and file identities are equal = alias refusal (the hardlink case); else
  if either path's metadata fails with an error other than NotFound, or
  both exist and either file identity is None = cannot-prove-distinct
  refusal, fail-closed. A path whose metadata is NotFound (absent, or a
  dangling link) cannot be hardlinked to an existing file and is distinct
  by file identity; canonical identity still governs the absent-target
  forms.
- **Pair order**: merge checks `--out` against, in order, the left
  input, the right input, the supplied trust-keys file, the left sidecar,
  the right sidecar. Apply checks `--out` against, in order, the overlay,
  the document, the supplied trust-keys file, the overlay sidecar; then
  `--report` against the same four in the same order; then `--report`
  against `--out`. An unsupplied `--trust-keys` is not a pair. Input-input
  aliasing is not refused here (`merge a a` and two hardlinked input
  names stay the no-op/ordinary semantic judgement). An output hardlinked
  only to an unprotected file is not refused: the atomic write replaces
  the output name and the other name keeps the old bytes unchanged.
- **Refusal**: exit 1, no stdout, no diagnostics, no report bytes,
  nothing created, replaced, or truncated; stderr is exactly one
  LF-terminated line with roles only (no path echoed):
  `Error: refusing aliased output path: <output> aliases <protected>` or
  `Error: refusing aliased output path: cannot prove <output> is
  distinct from <protected>`, where `<output>` is exactly `--out` or
  `--report` and `<protected>` is exactly one of `left input`,
  `right input`, `overlay input`, `document input`, `trust-keys file`,
  `left sidecar`, `right sidecar`, `overlay sidecar`, `--out`.
- **Windows absent-target normalisation**: on Windows the identity
  comparison key folds every component by full Unicode case folding
  (each char through `to_lowercase` then `to_uppercase`, so Kelvin sign
  U+212A folds to `K`) and strips every trailing `.` and ` ` from each
  component, for absent targets and existing targets' canonical identity
  alike. The supplied spelling is still what any later open uses;
  normalisation is comparison-only and never rewrites a path. A final
  component that is all dots/spaces (empty after stripping) is refused
  with the component-check line below. Off Windows, POSIX identity stays
  byte-exact.
- **Windows ADS/reserved/short-name**: on Windows, before any stat or
  pair check in the aliasing slot, outputs in order (`--out` then
  `--report`), every ordinary component of the supplied output path
  (parent components included, drive/UNC prefix and root excluded, `.`
  and `..` navigation components excepted) is refused if (i) it contains
  a `:` (an NTFS alternate-data-stream colon, `name:stream` and
  `name:$DATA` alike, in a parent component exactly as in the final
  component), or (ii) its reserved-device base (component with trailing
  `.`/` ` stripped, taken before the first `.`, with trailing `.`/` `
  stripped again, full-case-folded) is one of `CON`, `PRN`, `AUX`, `NUL`,
  `CONIN$`, `CONOUT$`, `COM0`-`COM9`, `LPT0`-`LPT9`, or `COM`/`LPT`
  followed by a superscript digit U+00B9, U+00B2, or U+00B3, or (iii) it
  is all dots/spaces other than `.`/`..`. Refusal is exactly
  `Error: refusing aliased output path: <output> has a Windows
  alternate-data-stream or reserved-device component` + LF, exit 1,
  nothing created, never written through the stream or device; it beats
  the pair checks and every later IO/parse refusal. Off Windows no such
  check runs. Input paths are not component-checked. 8.3 short-name
  aliasing is judged only where canonicalisation can see it: an existing
  target or parent component is judged by its canonical identity; an
  absent final component that merely resembles a short name is out of
  scope.

### 7.3 Atomic replace-link writes

Every overlay file write (merge `--out`, apply `--out`, apply `--report`)
uses one primitive in `active-cli`: `pub(crate) fn
prepare_write_replace_link(path, bytes) -> Result<Prepared,
AtomicWriteError>` beside `prepare_write`, sharing one implementation
behind an internal target-mode distinction carried in `Prepared`.
`publish` keeps its signature and branches on that mode only for the
mandatory parent-directory sync. `prepare_write` itself is unchanged: a
symlink/reparse final component there still refuses as live.

The replace-link variant differs only in final-component handling: a
symlink, junction, or reparse point at the target (dangling included) is
replaced itself by the rename; its target is never opened, written
through, truncated, permission-cleared, or permission-restored, and the
former target stays byte- and permission-identical. There is no
delete-then-rename fallback; a rename the platform refuses over a link
or junction is a write-IO refusal, link and target unchanged, temp
removed.

Mechanics, both modes unless stated:

- The temp is a sibling in the target's parent directory (empty parent
  `.`) named `.{file-name}.tmp-<pid>-<random_token hex>-<attempt>`,
  attempt `0..16`, with a fresh 128-bit unpredictable token per attempt.
  The fallback stem is `file` when the final name is absent or non-UTF-8,
  and also when the derived temp component would exceed 240 UTF-16 code
  units (`.file.tmp-<pid>-<token hex>-<attempt>`).
- `OpenOptions::write(true).create_new(true)` only: an existing
  candidate (planted symlink/junction/FIFO included) is never followed,
  truncated, or written; `AlreadyExists` retries the next attempt;
  exhaustion after 16 is `TempCreateExhausted`; any other create error
  refuses immediately. Unix temp mode `0o600` from creation; Windows
  default inherited ACL; never widened before the rename.
- Bytes are `write_all` then `sync_all` on the temp before any rename; a
  write/sync failure removes the temp and leaves the target/link
  untouched. An unpublished temp is removed on every exit path; a
  publish failure removes it likewise; no temp is ever left behind,
  success included.
- Permissions: an existing regular target's permissions are captured
  before the rename and restored after it (Unix mode bits exactly;
  Windows the readonly attribute only: a readonly regular target's bit is
  cleared before the rename and restored after; rename failure restores
  it with bytes unchanged; restore failure after a successful rename is
  exit 1 with the new bytes published and no byte-identical claim). A
  replaced link and an absent target capture nothing: the published file
  is Unix mode `0o600` / Windows default inherited ACL, readonly false,
  whatever the former link target's mode was. Ownership/ACL/xattr are not
  preserved beyond that.
- Parent-directory sync: after the rename and any permission restore, on
  Unix the parent directory (empty parent `.`) is opened and `sync_all`ed
  before `publish` returns success. This, with the temp `sync_all`, is
  the commit-point durability claim; a directory open/sync failure is
  exit 1 with the new bytes published (never rolled back, never
  described as untouched). On Windows no parent-directory sync is
  performed or claimed: durability is the temp `sync_all` plus rename
  only. A permission-restore failure returns before the parent-directory
  sync, bytes published and no durability claimed for that publish.
  The parent-sync failure is carried by the one added
  `AtomicWriteError::PublishedParentSync { target, error }` variant;
  the live best-effort directory sync of other callers is unchanged.
- A publish failure at any stage stops the command's write phase: no
  later rename in a sequence is attempted, every unpublished temp is
  removed.

A test-only candidate-sequence seam makes the planted-temp sub-case
deterministic, and a test-only parent-directory-sync fault seam pins the
directory-sync failure row by unit instance.

### 7.4 Streams, diagnostics, and report placement

Every diagnostic or coded refusal on overlay commands is exactly one
physical stderr line, `[Error] CODE: <message>` or
`<file>:<line>:<col>: [Error] CODE: <message>` (non-error severities
likewise `[Warning]`/`[Info]`/`[Hint]`), with CR, LF, and other C0/DEL
controls in every interpolated file/path/message escaped (`\r`, `\n`,
`\u00xx`), so interpolated text can never forge a second anchored
diagnostic line.

Non-error diagnostics (Warning/Info/Hint severity, including healing
diagnostics) from overlay or base parse/evaluation are collected, never
printed as produced, and written and flushed to stderr in production
order immediately before the first rename, stdout, report, or error
emission on every merge/apply outcome. Production order is the sole
winner: overlay parse, then base parse+evaluate, then overlay whole
evaluation; left before right on merge. Each command stores exactly one
`Vec<Diagnostic>` of non-error diagnostics built in production order,
each source exactly once: a parse contribution is that module's
diagnostics then healing diagnostics; an evaluation contribution is the
evaluation-collected list with its module/healing prefix excluded.
Severity partition is exact: only Warning/Info/Hint enter the stored
Vec; an error-severity diagnostic is the refusal's error line, never also
a stored entry. W011/W014 healing diagnostics consumed by the shape scan
are stored and printed like any other non-error diagnostic before the
E058 error line. Evaluation-collected warnings preceding a fatal
EvalError are carried in the same stored Vec and printed before the error
line on every refusal. Stored diagnostics are held raw internally and
redacted exactly once, at emission, through the command's final pinned
profile.

The final profile ladder is exact:

- **Apply**: the redaction union profile once both base and overlay
  evaluations have completed and the union has been built; its
  final-tree material-path absorption governs result/report only and is
  never required to emit diagnostics. On any earlier apply refusal
  (overlay parse/shape, trust, signature, authorisation, base
  parse/evaluation, or overlay evaluation, fatal and budget refusals
  included) and whenever the built union profile is truncated, the
  no-profile suppression governs every stored diagnostic and the
  error-severity diagnostic alike. No partial profile (base-only,
  overlay-only, material-only, or seedless) is ever used on apply.
- **Merge**: each side's material profile is exactly
  `SecretProfile::analyze_with_profile(module, None)` (never
  `for_engine`, `with_context`, or a profile override), the left profile
  absorbing the right through `absorb_material_profile`, built after
  both parses and before any emission. If a side fails to parse, the
  successfully parsed side's profile alone; if neither parsed, no-profile
  suppression. A truncated merge profile is suppression-only: it never
  by itself refuses E048 or blocks canonical-source emission.

Diagnostic redaction method, exact: at emission, through that final
profile, `message` is `redact_authored_text(message)` (Some winning, else
unchanged); `path` and `file` are each `redact_authored_text` over the
whole joined spelling (Some winning), else `redact_identity(spelling)`;
`repair` is `redact_repair(repair)` in place, plus `redact_authored_text`
over the whole spelling of each path-bearing repair field. The same
per-field method governs an error-severity diagnostic's fields. In the
no-profile arm, `message` is suppressed to exactly the marker
`***SECRET***`, `path`/`file`/`repair` are suppressed to None,
`code`/`severity`/`span` are unchanged, and the raw message is never
emitted.

Plain IO lines, roles-only, exact: every uncoded file-read or file-write
IO refusal on overlay merge/apply is exactly one LF-terminated stderr
line, exit 1, no stdout: `Error: cannot read <role>` or `Error: cannot
write <role>`, with no path, supplied spelling, temp path, reason, or OS
error text ever interpolated. Read roles: merge left input, right input;
apply overlay input (the base document read stays E017; trust-keys and
sidecar reads stay E032). Write roles: `--out`, `--report`. The
`AtomicWriteError` stage/variant stays internal and its legacy Display,
path included, is never emitted on these surfaces. The line keeps its
error-precedence slot and never jumps the diagnostics queue: stored
non-error diagnostics at that slot are written first (redacted or
suppressed by the final-profile ladder), then the plain line.

Defaults and stream order on success:

- Result and report bytes are prepared first; then the `--report` file is
  renamed if present, then the `--out` file if present, then the stdout
  result is written and flushed if `--out` is absent, then the stderr
  report is written and flushed if `--report` is absent. Merge likewise
  renames `--out` or writes stdout, never both.
- On any refusal/failure before the write phase, no report bytes are
  emitted, created, or truncated into `--report` or stderr as a report,
  and a pre-existing `--report` file stays byte-identical. A stream
  write/flush failure is exit 1: already-renamed files and
  already-written stdout stand, never retracted or rolled back, and no
  later stream is written.
- Report bytes are success-only: a successful apply with no conflicts
  emits exactly `{"conflicts":[]}` + LF (17 bytes) to `--report` or
  stderr; with conflicts it emits the canonical conflict report + LF.
  Merge emits no report ever; `merge --report` is a usage error (exit 2).
- On success, merge stdout is the merged source only when `--out` is
  absent; with `--out`, stdout is empty. Apply stdout is the result JSON
  only when `--out` is absent; with `--out`, stdout is empty.
- Pair atomicity is per-write only: when both `--out` and `--report` are
  files, apply prepares and fsyncs both temps before either rename, then
  renames `--report` then `--out`, each publish completing its Unix
  parent-directory sync before the next. There is no pair atomicity and
  no commit point across the pair: a crash or failure between the renames
  leaves the new report beside the old/absent `--out` (exit 1, paths
  redacted in the error, never described as both-untouched or
  pair-atomic).

### 7.5 Error precedence, total

Merge:

1. clap usage exit 2, invalid `--capability` exit 1, secondary
   authorities E049, `--sandbox-closure` flag-drop/not-closure-wired
   exit 1 (all before any file read);
2. aliasing (metadata only);
3. file-read IO exit 1 (left then right);
4. parse own codes (left then right; includes disabled -> E015);
5. shape E058 (both inputs, left then right);
6. if `--trust-keys` is supplied, trust-keys file read + load and strict
   validation (unreadable file, malformed content, or strict-validation
   failure: E032, exit 1, no output) — this runs before the no-op return,
   so a supplied-but-malformed trust file refuses even a byte-identical
   merge;
7. byte-identical no-op returns `canon(a)` unsigned (absent
   `--trust-keys` is allowed; a supplied valid trust file does not make
   the no-op require signatures or agent authorisation — only the trust
   file itself is validated). No sidecar is read before the no-op return;
8. trust-keys load for non-noop (absent `--trust-keys` = E032);
9. sidecar verification per input left-then-right: the caller reads each
   input's sidecar file (`<input>.sig`, appended to the input path as
   supplied) only here and supplies its text to
   `verify_bytes_no_role_version`. A missing, unreadable, non-UTF-8, or
   directory sidecar is E032 here (never generic IO and never judged
   earlier); then malformed sidecar E032 parse; role-or-version-carrying
   sidecar E039 immediately after sidecar parse, before bound-path,
   revoked, unknown-kid, expiry, and signature; refusable
   expected/bound path E039; unbound/bound-path mismatch E039; revoked
   E038; unknown kid E032; malformed expires E032, expired E037;
   signature mismatch E032;
10. agent authorisation E059 (left then right, agents sorted);
11. semantic E058: dot conflict first, by `(agent, counter, path,
    kind-as-string)`; then observed-dot validity, first by remove
    operation `(path, agent, counter)`, then by observed dot
    `(agent, counter)`; then merged cap.

Apply:

1. clap usage exit 2, invalid `--capability` exit 1, secondary
   authorities E049, `--sandbox-closure` flag-drop/not-closure-wired
   exit 1, aliasing (`--out`/`--report` vs overlay/document/trust-keys/
   overlay sidecar/each other, metadata only);
2. IO: the overlay file read only, exit 1; the base document, trust-keys,
   and overlay sidecar are not read at this slot;
3. parse overlay; shape E058;
4. trust-keys file read + load + strict validation (absent = E032;
   unreadable/malformed/strict failure E032, before any sidecar
   judgement);
5. signature in the exact merge-9 sequence: the overlay sidecar
   (`<overlay>.sig` as supplied) is read by the caller only here and
   supplied as text; missing/unreadable/non-UTF-8/directory sidecar E032
   here; role/version E039 immediately after sidecar parse; then the rest
   of the sequence;
6. authorisation E059;
7. parse+evaluate base (own codes; missing/unreadable base = E017 here,
   so a missing base never beats a shape-bad overlay, trust/signature
   refusal, or E059);
8. evaluate overlay whole (own codes/E049);
9. semantic/apply E058 in apply order;
10. post-apply schema T-codes;
11. budget X-codes wherever evaluation trips;
12. write IO last.

E058 first-failure order within a layer: shape — root fields
(`overlay_version`, `overlay_kind`, `agents`, `operations`), then agents
in authored order, then operations in authored order (fields `kind`,
`path`, `value`/`observed`, `agent`, `counter`; path/schema-path, scalar
shape, closed inventory including duplicate table keys and literal
secret, duplicate dot/observed as encountered), caps after the entries
they count, renderer refusals last in their ruled sorted order
(operations sorted by `(path, kind-as-string, agent, counter)`,
depth-first left-to-right within the value; left input before right input
on merge). Non-payload canonical-overlay string refusals (other-C0/DEL
in an agents entry, an operation agent, or an observed agent; a C0/DEL
kind is unknown-kind and a C0/DEL path is path-grammar, each at its own
field) are shape refusals at their authored field slot above and beat
every payload renderer refusal. Renderer refusal naming vs emission
redaction: the condition and path/agent/counter naming is the raw
diagnostic's construction only; at emission the final-profile ladder
always wins (on apply the refusal is shape-layer and pre-union, so the
no-profile suppression emits exactly `[Error] E058: ***SECRET***` + LF).

Apply semantic order: overlay-evaluated refusals (secret/non-scalar gset,
lww/gset table) fire in pinned apply order in whole-overlay evaluation,
before tombstone/dot validity and any winner; then observed-dot/tombstone
validity (whole overlay), first by remove operation `(path, agent,
counter)`, then by observed dot `(agent, counter)`; then base/terminal
refusals only at each live winner's pinned apply-order slot (base
secret/non-scalar gset at that `gset_add`, pre-dedup/mutation;
terminal/intermediate mismatch at that winner; losers never fire
base/terminal).

## 8. Diagnostics and explainer

Codes:

- **E058**: overlay shape, dot conflict, renderer refusal, apply shape,
  and cap.
- **E059**: unauthorised overlay agent.
- Reused live codes: E032, E037, E038, E039, E049; T-codes post-apply;
  X-codes budget; E015 include-disabled parse; E017 base read; E003
  secret.env non-literal.

`docs/diagnostics.md` carries E058 and E059 rows appended in that order
at the end of the E0xx table. `convert::explain_code` returns exactly:

- E058: `The overlay is malformed or cannot be merged or applied: its
  shape, dots, paths, closed values or application to the base violate
  the overlay rules at the reported span. Fix the overlay document; a
  malformed overlay is refused whole, never partially merged or applied.`
- E059: `The overlay's agent is not authorised for this operation: the
  signing key is not authorised for a claimed agent. Re-issue the
  overlay under an authorised agent; an unauthorised overlay is never
  merged or applied.`

`active explain --from` cannot carry E058 or E059: only overlay
merge/apply raises them.

## 9. Conformance vectors

Vectors 0151-0155 are `[[bundles]]` entries with `surface = "crdt"` and
`harness = "crdt"`, under `conformance/crdt/`:

- 0151-merge-three: merge `((a merge b) merge c)`, canonical source bytes
  with all five dots and `overlay_kind = "merged"`; the intermediate
  `0151-ab.active` is signed and committed before `c`.
- 0152-add-wins: apply; an unobserved put survives; `{"a":2}`.
- 0153-lww-loser: apply; highest `(counter, agent)` wins and the loser is
  reported; `{"a":2}` plus the literal report.
- 0154-convergent-schema-violation: apply; post-apply schema check
  refuses `["T002"]`.
- 0155-unsigned-cross-agent: merge; unsigned non-noop is `["E032"]`.

All sidecars are pre-generated and committed, including
`0151-ab.active` and `0151-ab.active.sig`; the runner copies and
verifies only, never signs. The harness path is `crdt`, Tier-1, with the
sole executor `crdt_bundles_execute_exactly_five` in
`active-cli/tests/crdt_conformance.rs`; no generic runner evaluates
0151-0155.

## 10. Non-goals

- No CRDT for schema, ever; no schema evolution through overlays.
- No vector clock, no causal claim for LWW.
- No CRDT document storage (L-P34 rejected).
- No new `Value` variant, no network, no lock server.
- No overlay sign command; no super-key.
- No change to L-P09/L-P21 document merge semantics.
- No exponent notation in Active source; no quoted table keys.
