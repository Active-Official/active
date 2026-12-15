# Query (`active-query/v1`, L-P58): config as database

Status: normative for `active query`, the `active-query/v1` language, the
value-path index planner, materialised views, and the query report. The
query consumes the L-P42 value-path index (`spec/index.md`); effects are
`spec/effects.md`; receipts and the budget channel are `spec/simulation.md`
and `spec/budgets.md`.

A query reads an **evaluated** document. It never evaluates twice and
never rebases the evaluated value: candidates, effects, coverage and the
receipt result hash are properties of the whole document evaluation.

## 1. Grammar

The complete grammar is exactly:

```bnf
query       ::= selector [ "where" expr ]
selector    ::= pattern
pattern     ::= pat-seg { "." ident | "[" index "]" | ".*" }
pat-seg     ::= ident | "*"
expr        ::= or-expr
or-expr     ::= and-expr { "or" and-expr }
and-expr    ::= not-expr { "and" not-expr }
not-expr    ::= "not" not-expr | primary
primary     ::= "(" expr ")" | comparison | existence | type-test
comparison  ::= operand op literal
operand     ::= "." rel-path | "value"
rel-path    ::= ident { "." ident | "[" index "]" }
op          ::= "<" | "<=" | "=" | "!=" | ">" | ">="
literal     ::= number | duration | string | boolean | "null"
duration    ::= duration-number ( "ms" | "s" | "m" | "h" )
duration-number ::= [ "-" ] ( "0" | [1-9] digit* ) [ "." digit+ ]
existence   ::= "has" "." rel-path
type-test   ::= "is" type-name
type-name   ::= "secret" | "env" | "table" | "array"
              | "string" | "number" | "bool" | "null"
index       ::= "0" | [1-9] digit*
ident       ::= [A-Za-z_] [A-Za-z0-9_]*
              { "-" [A-Za-z0-9_] [A-Za-z0-9_]* }
digit       ::= [0-9]
number      ::= [ "-" ] ( "0" | [1-9] digit* )
              [ "." digit+ ] [ ("e"|"E") ["+"|"-"] digit+ ]
string      ::= '"' { string-char } '"'
string-char ::= unescaped | escape
unescaped   ::= any Unicode scalar except '"', "\" and U+0000..U+001F
escape      ::= "\" ( '"' | "\" | "/" | "b" | "f" | "n"
              | "r" | "t" | "u" hex hex hex hex )
hex         ::= digit | [a-f] | [A-F]
boolean     ::= "true" | "false"
```

Wildcards: `*` is a pat-seg only as the first segment; every later
wildcard is written `.*` (one level each, repeatable). `a.*` and `a . *`
are one spelling. `a.**` and a `*` that does not follow a dot are parse errors.

Lexical rules. Whitespace is space, tab, CR or LF between tokens, never
inside a token; there are no comments. Dot and star are separate tokens.
Keywords (`where`, `and`, `or`, `not`, `has`, `is`, `value`, `true`,
`false`, `null`, type names) are reserved only in their grammar
positions: a field named `has`, `is`, `value` or `secret` is a legal
selector or rel-path segment. `has` requires a leading dot; `has .*`,
`has .[0]` and `has value` are parse errors. Operand paths have a leading
`.`; a leading `[index]` and `*` anywhere are parse errors inside an operand
path (`.a[0]` is legal).

Strings are JSON strings (serde escaping: `\" \\ \/ \b \f \n \r \t
\uXXXX`, surrogate pairs; unescaped controls and single quotes are parse
errors); the literal value is the decoded string. Numbers have no leading
`+`, no leading zeros except `0`, no trailing dot, and no hex/octal/
underscore/Infinity/NaN. An integer-form literal fitting `i64` is an
integer literal; otherwise a finite `f64` is stored as its round-to-
nearest-even bit pattern (an overflow to infinity is a parse error). A
duration is a number and unit adjacent with no whitespace; it has no
exponent part; its milliseconds must be an exact integer in `i64` range
(`1.5s` is 1500, `0.0001s` and `999999999999999999h` are parse errors).
Indices fit `u32` with no sign and no leading zeros.

Number exactness caps (TOKENISATION, exact): the exponent part is at most
three digits and its value at most 400 in magnitude (`1e0001`, `1e9999`
and `1e-4000` are invalid number literals at the token start; `1e-400`
and `0.1e-323` are legal and round to the finite/subnormal results below).
At most 38 significant digits are allowed, significant meaning digits
from the first non-zero digit to the last non-zero digit inclusive across
the integer and fraction parts (leading and trailing zeros are not
significant; an all-zero mantissa has one significant digit). The
adjusted decimal exponent (the position of the first significant digit
relative to the decimal point) is judged before any rational is built:
above the finite-f64 decade the literal is an invalid number literal
(overflow), below the half-minimum-subnormal decade it is the legal
`0.0`, and inside a boundary decade the mantissa is compared exactly
against the round-to-nearest-even threshold. A finite literal is stored as
its exact round-to-nearest-even `f64` bits; a fractional/exponent or
out-of-`i64` integer literal that overflows to infinity is an invalid
number literal, never saturated. Durations apply the same decimal caps
and must convert to an exact integer millisecond count in `i64` range.


Bounds: query text at most 65536 UTF-8 bytes (checked first, position
65536); `(`-and-`not` nesting at most 64 (the 65th opener trips at its
first byte); selector segments at most 256 (the 257th trips at its first
byte); rel-path segments at most 256. Over a bound is a parse error, never
truncation. The first bound or error in left-to-right byte order wins; a
tie at one token reports nesting before segments.

Parse errors are exactly one row of the closed vocabulary: `expected
<thing>, found <token-kind>`; `unexpected end of input`; `invalid number
literal`; `invalid duration literal`; `invalid string literal`; `index
out of range`; `query too long`; `nesting too deep`; `too many
segments`; `invalid character`. Token kinds are `ident`, `keyword`,
`number`, `duration`, `string`, `operator`, `'('`, `')'`, `'['`, `']'`,
`'.'`, `'*'`, `end`. A parse error never echoes an identifier or a
string literal's content: the message names the token kind only. The
final line is `Error: query parse error at byte <n>: <message>`.

Example: `services.* where .timeout < 5s and is secret` is legal;
`services[01]`, `x where .a = 1.2.3`, `x where has timeout`, `a-` and
`a--b` are parse errors.

## 2. Semantics

### 2.1 Candidates

A candidate is a query-visible path of the evaluated value (the L-P42
three sets: excluded root metadata, let-only and profile-body-only paths
are never candidates; a schema-default-filled, profile-merged or nested
metadata-named path that is in the evaluated value is). A selector
matches on **segment lists**, never on the dotted spelling:

- an ident segment matches a table key segment exactly;
- `[i]` matches array index `i` exactly;
- `*` / `.*` matches exactly one level: one table key or one array index;
- a non-ident key (dotted, empty, bracketed) is one segment and is
  matchable only by a wildcard, never by an ident segment or string
  splitting.

Exact admission examines the scoped collision group for the selector
spelling; literal-prefix admission is index admission plus the unindexed
scoped range; no-literal-prefix admission scans the whole visible set.
Candidates are deduplicated by segment list and sorted by (path byte
order, segment-list order) only after the planner passes. Row values are
resolved by walking the evaluated tree by key/index, never by NodeId.

### 2.2 Type matrix

`is table/array/string/number/bool/null` is true iff the row variant is
in that test's set; `number` means Int or Float, never DurationMs or
Quantity; DurationMs, Quantity, Secret and Blob rows answer false to all
six. `is secret` is true whenever the row value or any node in its
subtree is the Secret variant, regardless of the effect union; otherwise
it reads the row's winner union (`contains-secret`). `is env` reads the
winner union (`reads-env`). An unknown winner union is labelled, never an
error: the test is false and the outcome's unknown-type-test flag is set
for every candidate whose such test is actually evaluated.

Comparisons. Int/Float against a number literal compare numerically;
Integer-vs-Float conversions are exact (i128/f64 decomposition beyond
2^53), never a lossy cast. NaN against a number literal: `=` false, `!=`
true, ordered comparisons false. DurationMs against a duration literal
compares milliseconds exactly (negative literals are below every row).
DurationMs against a plain number, Quantity against any literal, and
Array/Table/Secret/Blob against any literal are cross-type query errors.
String compares by bytes; Bool by false < true; Null against null is
`=` true and `!=` false, ordered comparisons error. An absent operand
(the rel-path does not resolve) makes the comparison false for every
operator, including `!=`; `has` is false; `is` tests on the row are
unaffected. Short-circuiting is left-to-right and an error in a skipped
branch never fires.

Operand and row paths in errors are redacted segment-wise (each key via
the material profile's `redact_text` then the sidecar profile's
`redact_authored_text`), joined, then whole-spelling redacted; a path
with a control character is stored as the marker. A comparison error's
final line is `Error: query comparison error at <redacted row path>:
<redacted operand path> compared with <literal kind>`, never echoing the
literal.

### 2.3 Secret and effects

A present operand is refused before comparison when its value subtree
carries `contains-secret`, when its value subtree contains a Secret node,
or when its winner union is unknown (a spelling collision or an
unprovable subtree). The refusals are `Error: query secret operand at
<path>: comparison refused` and `... : effects unknown, comparison
refused`. An absent operand is checked for neither: comparison is false
and the secret check never fires.

Per-row effects are the winner subtree union: the row, every dot/bracket
descendant, and any array-container ancestor record (the live
`path_matches` semantics). A `[]`-spelled record covers nothing. A row
whose spelling collides with another segment list, or the empty-string-key
row (which collides with the root entry), reports winner and loser effects
`"unknown"`; a Secret variant forces `contains-secret` into a known union
and `is secret` true even on an unknown union. Loser records travel only
in the separate labelled `loser_effects` list, never in the winner union;
each source is exactly `{"file", "kind", "label", "line"}` and entries
dedup by the canonical (source, effects) pair. No loser secret bit taints
the winner. Truncation is unknown, never a partial list.

## 3. The index and planner

The planner runs **after** document evaluation and material-profile/effect-
map construction, and **before** candidate row materialisation, union/loser
JSON, digest hashing, predicate evaluation and memo lookup. It counts one
closed table; the estimate is that sum:

| Term | Unit |
|---|---|
| R-visible | the scoped walk's returned examination count |
| R-index | exact 1; literal-prefix: returned `lookup_prefix` entries; no-literal 0 |
| R-fallback | exact: collision-group rows; literal-prefix: scoped range rows; no-literal: every visible path |
| R-shape | distinct shape-matched segment lists |
| R-dedup | `candidate_rows + admitted*(longest_admitted+1) + scoped_map_term` |
| R-sort | `candidate_rows * ceil(log2(candidate_rows+1)) * (longest_candidate+1)` |
| R-scan | per-row byte-scaled segment comparisons (no-literal: one full scan) |
| R-probe | index/scoped-map probes (exact, five literal-prefix probes, none no-literal) |
| M-subtree | per candidate/operand subtree examination, byte-scaled, plus value-subtree nodes and effects-JSON bytes |
| M-predicate | `candidate_rows * (1 + ast_nodes) + candidate_rows * decoded string bytes` |
| M-operand | operand walk units plus spelling-collision probe visits |
| M-row | `sum(segment count + key bytes)` per candidate (last) |
| M-sidecar | the sidecar profile's index accounted bytes (materialise only) |
| M-detail-sort | detail-list sort bound |
| M-loser-sort | loser-entry sort bound |
| M-digest | the four identity digest inputs plus extras and the distribution walk/sort (materialise only) |

Terms are `u64` saturating. The resolved ceiling is
`request.query_work_limit` or the budget-profile preset: strict 100000,
interactive 1000000, trusted 10000000 query-work units. No CLI flag
exists in v1. The planner compares its estimate to this ceiling, never to
the evaluation's `max_nodes`; `--limit` bounds results and never the
walk. `estimate == ceiling` runs; `estimate == ceiling + 1` refuses.

Refusal is X001 on stderr, exit 1, nothing on stdout:
`Error: X001: query planner estimate <estimate> exceeds query_work_limit
<query_work_limit> (resolve <resolve> + materialise <materialise>)`,
followed by `receipt: <canonical JSON failure receipt>` (result null,
effects and loser_effects `"unknown"`, demand `"all"`, gas bill
`"unknown"`, `materialise_static` true, `overrun` true, `limit_field`
`"query_work"`). Counting examinations are capped; an abort reports the
counted lower bound, never a claimed exact figure, with every not-yet-
counted term zero. Counting that completes is exact.

Pre-planner work outside the ceiling, named and bounded: query parse
(65536 bytes and grammar bounds); sidecar read/parse and evaluation
(parse limits and its budget); document root parse with includes sharing
the root anchor and arena (the wall budget slides on cumulative charged
bytes; `max_nodes` counts cumulatively; `max_input_bytes` caps each
source individually); document evaluation (resolved budget); profile
construction and effect-map construction (source caps and the live
WalkLimits caps); env validation/folding/snapshot (one pass each, linear
in name+value bytes). These are never claimed bounded by the query-work
ceiling.

The scoped walk visits only alignment/partial/subtree nodes and examined
siblings, pruning at maximal aligned nodes (exact/literal-prefix) or
visiting each evaluated field/element once (no-literal). Candidate
admission is the index/scoped range construction or the one no-literal
scan; the planner never sorts or dedups the whole visible set in any
class.

## 4. Views and the in-process memo

v1 has **no** materialised-view store and **no** persistent cache.
`--materialise` resolves the named view from the `views` sidecar and
recomputes it inline, in this process, from the current document
evaluation. The CLI builds a fresh memo per invocation and therefore
always recomputes. `ViewCache` is an in-process predicate memo only: it
can save predicate evaluation on a repeat core call with identical
identity; it never saves document evaluation, admission, planner or
receipt construction, and it is never a materialised view, a view store
or cross-run reuse.

The sidecar is a hermetic document whose root is exactly
`{ views = { <name> = "<query>", ... } }`; it is parsed includes-disabled
and evaluated with empty env, no fallback and the selected budget preset.
Every view's query is parsed at load; an invalid view anywhere refuses.
Duplicate keys at any level (parser W011 duplicate-key form) refuse
duplicate view names; merged repeated table bodies are legal. Error
variants: sidecar parse diagnostics are `SidecarDiagnostics`; closed-
schema, duplicate and invalid-view-query failures are `Sidecar`;
an unknown selected view is `UnknownView`; a sidecar budget overrun is
`Budget` with the sidecar receipt. Authored sidecar spellings are
suppressed pre-document (field-only), never echoed.

Memo identity is digests only: `name_digest`, `query_digest`,
`document_hash`, optional `profile_digest`, `budget_profile`, resolved
`max_nodes`, resolved `query_work_limit`, `env_digest`, `value_digest`
(the whole evaluated value, type-tagged) and `row_effects_digest` (the
ordered candidate segment lists, each row's winner and loser effects,
secret presence, collision flag, and the effect-distribution digest).
The raw name/query/profile spellings and the encoded value are hashed and
dropped, never stored or output. limit and format are not identity
fields. A hit returns the identical pre-limit outcome (rows before the
limit, per-row effects, total_matched); the truncated verdict and emitted
count are recomputed from the current `--limit`, and the receipt is always
fresh. On a memo hit the receipt gas query-work portion is
estimate-charged — the full query_resolve + query_materialise estimate as
if computed — not a measure of work actually done on the hit.

Ceilings are 128 entries and 16777216 accounted bytes; accounted bytes are
an allowance (identity string lengths, four 64-char digest allowances,
8 bytes per numeric identity field, 8 for total_matched and 1 for the
unknown flag, per-row path/key/effect/loser lengths and 64, plus 64),
never a measured heap figure or a memory bound. Eviction is LRU by last
access; an entry over the byte ceiling is computed and returned but not
inserted; a compute error caches nothing. A positional query never touches
the memo.

## 5. Redaction order

1. Evaluate once. 2. Build the material profile and effect map. 3. Plan
and, on a pass, sort admitted candidates. 4. Evaluate predicates with
secret/unknown checks before comparison. 5. Keep matched rows in order.
6. Apply `--limit`. 7. Redact for emission. 8. Marshal.

Every emitted string passes both profiles when both exist (materialise
form; positional form uses the document profile only). Result paths are
redacted segment-wise (material `redact_text`, then sidecar
`redact_authored_text`, indices kept) and then whole-spelling through both
profiles. The query text is rendered token-wise: every ident, number and
duration token and every string literal is judged by the any-length
authored predicate under both profiles; a material token is replaced by
`***SECRET***` (a string literal by the JSON-quoted marker), punctuation
and whitespace otherwise verbatim, followed by a whole-text occurrence
pass. A view name is whole-field redacted to the marker when either
profile proves it material. Effect/loser labels and loser source files
were redacted at map construction and receive a second sidecar pass at
report assembly, memo hits included. Gas bill paths receive the whole-
spelling document pass and then the sidecar pass. A receipt profile or
schema selector that is material under either profile refuses E027 on the
success path (`Error: E027: profile or schema selector is material;
refusing to emit the report`) and is null on every failure receipt. A
truncated document material profile refuses E048 before candidate
generation; a truncated sidecar profile refuses E048 immediately after
sidecar evaluation, before the closed-schema check, unknown-view
resolution or any document parse.

Diagnostics are collected raw and redacted once at storage: pre-document
form first (message `diagnostic suppressed: document profile
unavailable`, path/file/repair None), else truncated-profile form
(`diagnostic suppressed: secret analysis truncated`), else control-
character form (message `diagnostic suppressed: control character in
diagnostic`; a control-bearing path, file or repair is dropped to None
independently, clean fields retained), else ordinary redaction through every
existing profile, including every repair string field and whole-spelling
joined paths. Nothing is ever redacted-and-emitted through a truncated
profile.

## 6. The command

Two forms, one command:

```
active query "<query>" <file> [--format json|text] [--limit N]
             [--profile <name>] [--budget-profile <name>]
active query --materialise <view> <file> --views <views.active> [same]
```

Command-local flags are exactly `--format`, `--limit`, `--profile`,
`--budget-profile`, `--materialise`, `--views`, each at most once, each
requiring a value. Unknown, repeated or missing-value flags are usage
exit 2 before any file read; no command-local flag may precede the
subcommand. Global flags are the live four: `--capability NAME`
(repeatable), `--max-input-bytes BYTES`, `--parse-wall-ms MS`,
`--sandbox-closure MANIFEST`, in any position and either spelling. A
repeat of a single global is a clap usage error.

Defaults and bounds: `--format` text|json, default text; `--limit`
integer 1-10000, default 100; `--profile` any non-empty string (unknown
profile is evaluation's diagnostic path); `--budget-profile`
strict|interactive|trusted, default strict. `--views` without
`--materialise`, `--materialise` without `--views`, and a positional
query with `--materialise` are usage exit 2 by manual validation only.
The manual order is: format, limit, profile, budget-profile, materialise
(view-ident), views (non-empty), then form (views/materialise pairing,
positional count, query UTF-8). Everything after `--` is positional.

Authority: query requires `evaluate` then `inspect`, checked in `main`
immediately after the held set, before the trace check and before any
file read; `required_authority(query)` is none. `read-secrets` is
enforced inside both engines. `--sandbox-closure` is refused by a parsed
scan: `--profile` and `--budget-profile` hit `--sandbox-closure does not
silently drop ...`; the remaining local flags are exempt and fall through
to the not-closure-wired message (eval, check, convert, graph, impact,
why, inspect; query is not added).

Validation order, first failure wins: (1) clap, then manual usage; (2)
global `--capability` parse (unknown or duplicate names exit 1 with
`Error: invalid --capability: <parse error>`); (3) authority; (4) sandbox;
(5) positional query parse (exit 1 before any file read); (6) base-name
derivation; (7) bounded reads, sidecar then document; (8) core authority
re-check, request validation, sidecar parse/evaluate, sidecar truncated
check, closed-schema view parsing, selected view; (9) document parse;
(10) document evaluation; (11) demand `all`; (12) material profile and
effect map; (13) document truncated check; (14) planner counting and
refusal, then memo lookup; (15) predicate evaluation, limit, redact,
marshal.

Bounded reads. One helper reads a path with the per-root byte cap:
metadata first (symlinks to regular files followed; directories, FIFOs,
devices and dangling links refuse), oversize before allocating, open
read-only (Unix `O_NONBLOCK`), re-check the opened handle, read
`limit + 1` bytes, then validate UTF-8 last. Oversize outranks invalid
UTF-8. Messages: `Error: E029: parse budget exceeded: input is <n> bytes;
the limit is <limit>`, or `Error: cannot read <path as given>: <reason>`
with reason `not a regular file`, `not valid UTF-8`, or the io Display.
Limits are per root parse, never aggregate; includes share the root's
wall anchor and cumulative node budget. On Windows the non-blocking open
is not claimed; only the metadata/opened-handle regular-file checks and
the `limit + 1` read are.

Report JSON is one canonical object with keys sorted byte order at every
level and exactly one trailing LF: `query`, `receipt`, `results`,
`truncated`, `version` (integer 1), `view` (string or null). Each result
is exactly `{effects, loser_effects, path}`. The receipt is exactly
`{budget, capability, demand, effects, gas, loser_effects, mode, profile,
result, schema_version}`; absent optionals are null. `demand` is `"all"`.

Text grammar, exactly this line order with one trailing LF:

```
version: 1
view: <JSON string>                (only when non-null)
query: <JSON string>
<JSON string path>	effects=<set|none|unknown>	losers=<count|unknown>
truncated: true|false
receipt: sha256:<hex>
receipt.capability: strict|agent|trusted
receipt.demand: all
receipt.effects: unknown|none|<set joined ", ">
receipt.loser_effects: unknown|none|<count>
```

One result line per emitted row; zero results means no result lines.
Query and path strings are JSON-quoted, so no key or path can forge a
line. Text/JSON agreement is field-by-field (version, view, query, each
path/effects/loser count in order, truncated, receipt.result,
receipt.capability, receipt.demand, receipt.effects,
receipt.loser_effects); receipt fields with no text line (budget, gas,
mode, profile, schema_version) are JSON-only.

Exits: 0 ran (including zero results), 1 domain error, 2 usage. The
report goes to stdout; diagnostics and the failure final line(s) go to
stderr. A budget overrun (evaluation or sidecar) and a planner refusal
take the failure-receipt channel: the receipt line is canonical JSON on
stderr, with result null, effects and loser_effects `"unknown"`, demand
`"all"`, and gas in the failure shape (`bill` `"unknown"`,
`materialise_static` true, `overrun` true, `limit_field` the tripped
field or `query_work`). No X002 is generated by the planner; an
evaluation wall overrun is the evaluator's own X002 through the budget
channel. Query never demands a cone, so no W020 arises from query
demand.

## 7. Determinism

The report bytes are deterministic for the full request identity: query
text or `(view_name, views_source, views_name)`, document source, document
name, document path, include-loader behaviour, all three parse limits,
capabilities, profile, budget profile, max_nodes, query_work_limit, limit,
folded env, and format at the CLI. A difference in any identity field may
change the report and is never claimed byte-identical. Gas differs by
admission mode (the differential seam), never by run order; a memo hit
changes no bytes for the same identity. The planner, ordering and
redaction are deterministic: no clock, no ambient env outside the folded
request map, no RNG.

## 8. Vectors and controls

Vectors 0121-0127 exercise: services/secret rows (0121), index
differential with a computed row (0122), a stale view through a memo
(0123), an exact secret path and the CLI subset (0124), an unbounded
query refused X001 with the exact estimate (0125), sorted text order
(0126), and determinism with a fixed env snapshot (0127). Negative
controls break index admission, the unindexed range, shape matching,
secret emission, memo identity (all fields, row effects, value digest),
the estimate sum (M-subtree, R-fallback), the authority pre-check, the
ParseLimits mapping, the gas class seam, sidecar capabilities and the
sandbox parsed scan; each break must fail its named assertion and be
restored.
