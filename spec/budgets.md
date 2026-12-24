# How the Execution Budget Works (C-037)

This is the definitive answer to "how does the execution budget
work". ACTIVE stays loop-proof and CI-safe through **two
complementary halves**: static parser caps that reject pathological
*shape*, and a runtime accountant that aborts pathological
*execution*. Both halves are deterministic except wall-clock (noted
below), and exceeding any limit is a **hard error** — fatal in
strict and resilient modes alike, because budgets protect the
process, not the document.

## 1. The two halves

| Half | Where | What it caps | Failure mode |
|---|---|---|---|
| Static caps | Parser (per file, at parse time) | Input bytes (`max_input_bytes`, default 4 MiB, E029), arena nodes (1,000,000, E029), parse wall clock (`max_wall_ms`, base 100 ms + 30 ms/KiB, E029), expression nesting (64, E004), block nesting (64, E011), dotted table path segments (256, E011), schema-type nesting (64, E004), include depth (32 files, E016), include fan-out (256 resolutions / 16 MiB, E028). Applied-state head reads use the same fixed 4 MiB state-read cap (E042), independent of `--max-input-bytes`, which applies to the document and receipt parses only | **Fail closed** on the three work bounds (no tree is returned); diagnose with a span and **recover** on the shape bounds (substitute null / skip body) — parsing always terminates |
| Runtime accountant | Evaluator (`Engine::budget`) | Nodes visited, value nesting depth, array length, total keys, wall-clock time | **Abort** with X001–X006 — no value tree is returned |

The parser is recursive descent, so reaching the 64-level expression limit
uses several stack frames per level. The shipped CLI and language server run
parsing on a dedicated 32 MiB stack thread, which keeps the documented
limits reachable in unoptimized builds; embedders calling the library
directly should provide at least 4 MiB of stack (the reference tests and
release builds stay within that).

The halves compose: anything parseable is statically shallow, so the
evaluator's walk is a finite DAG traversal whose cost is linear in
the arena — the accountant then guards *scale* (a 50 MB monster
config fails fast with an X-code instead of eating CI) and
*pathological dynamics* (regex backtracking, merged nesting deeper
than any single file allows).

## 1b. The parse-phase work bounds (LANG-C-003)

Parsing runs before evaluation and before any runtime limit exists, so it
carries its own three bounds (`ParseOptions`). They are **hard ceilings
with a fail-closed exit**: when one trips, the partial arena is discarded,
the module carries exactly one E029, and nothing is evaluated. Handing a
truncated tree to evaluation would report phantom syntax errors for a
document whose only problem is size.

| Field | Default | Checked | Trip message |
|---|---|---|---|
| `max_input_bytes` | 4,194,304 (4 MiB) | String entry: `source.len()` before lexing. File entry (`parse_file`, `parse_file_with_trust`): file length from metadata **before** the read. Includes: metadata before the read, per file. Every embedding inherits it (CLI `--max-input-bytes`, FFI `active_parse_limits_set`, WASM and the converters call the same parse entry; the LSP adds its own 4 MiB document cap with a visible message). | `parse budget exceeded: input is <n> bytes; the limit is <n>` |
| `max_nodes` | 1,000,000 | Arena length, once per statement and per array element | `parse budget exceeded: node limit <n> reached` |
| `max_wall_ms` (base) | 100, plus 30 ms per KiB of charged input | Lexer loop every 2,048 iterations; statement loop every 16 statements; once per include | `parse budget exceeded: the <n> ms parse wall budget was reached` |

Design rules:

- **The size cap is the primary bound and it is deterministic.** Parsing
  is linear in input bytes, so capping bytes caps total parse work: the
  same document is rejected by the same bound on every machine, and the
  metadata check means an oversized file is never allocated. 4 MiB is
  more than an order of magnitude above the largest fixture in this
  repository (~250 KB) and leaves room for the 1 MB scalar literals §6
  keeps ordinary, plus the rest of a document around them.
- **The node cap is the deterministic backstop for expansion.** Includes
  compose up to 16 MiB of source into one arena, so a small root can
  still describe a large tree. 1,000,000 nodes is ten times the default
  evaluator `max_nodes` (100,000): a document that would be rejected by
  evaluation anyway never gets built.
- **The clock is a backstop against superlinear shape, not the routine
  bound.** It is excluded from the determinism contract for the same
  reason as X002 (§3). The budget is `base + 30 ms per KiB of charged
  input` - the root source plus every included source read so far, so an
  include graph is one parse whose bytes extend the budget they consume.
  The deadline therefore scales with the document: 122,980 ms for a
  maximum-size 4 MiB root, 4,900 ms for a 160 KB one. The rate is
  calibrated against the slowest shipped shape rather than the average:
  table-dense documents measured 18.6 ms/KiB unoptimized at 5,000 tables
  before P-001; with the shared enclosing field map (2026-11-16) the
  slowest measured shape is about 1.7 ms/KiB unoptimized, the same band as
  flat keys, strings, arrays, and interpolation-heavy input (0.7-2.0
  ms/KiB). 30 ms/KiB is therefore about 17x the slowest measured cost on
  the measured builds (unoptimized, Ryzen Windows), so a *linear* parse of
  a legal document did not trip the clock in those measurements, while a
  superlinear shape fails within a small multiple of its legitimate cost.
  A different host or build can be slower; the per-KiB allowance is the
  guard, and a document that still reads slowly for its size is a
  performance bug to report. Raise the base when you raise
  `max_input_bytes` for faster hardware expectations; the per-KiB allowance
  follows the size automatically. A
  document that still reads slowly for its size is a performance bug to
  report, not a reason to raise the rate: the clock is the guard, and
  `--parse-wall-ms` (or `ParseOptions::max_wall_ms`) is the escape hatch for
  a machine measured slower than the reference.
- **Match secret-guard ordering.** A document containing a Match uses a
  deterministic topological order that retains every dependency and pulls
  only the ancestor closure of `Secret` nodes ahead of the Match. This
  makes structural/kind secret values (including `Value::Secret`
  descendants) available before the member comparison without adding
  graph edges or reordering unrelated nodes. The guard never compares a
  plaintext string against the secret text set, so a guess cannot probe
  a secret through a diagnostic. The ordinary topological order remains
  the tie-breaker, so traces and costs stay deterministic.
- **Static Match work.** The whole-arena match check runs under the same
  evaluation deadline as the walk. Static index construction, check-site
  reachability, write-path collection, and both transform-footprint walks
  sample that deadline and a bounded work counter, so a pathological
  host-built shape fails closed instead of running past the ceiling.
  Check sites are ordered deterministically and reachability is
  propagated in 64-site bitset blocks over one shared child adjacency.
  The work ceiling scales with arena size, site blocks, and rule count,
  so a large shared check DAG is charged for its actual traversals
  rather than rejected by a fixed synthetic X001. Transform stability
  collects the write set once, sorts the footprint once, and performs a
  segment-aware metered join, so write×footprint comparisons cannot run
  outside the work bound. The check-predicate visit budget applies per
  rule, including contract projections, so independently re-walking one
  shared expression DAG in twelve checks does not consume a
  document-global allowance. Static Match indexes are built lazily only
  when a profile or patch makes transform stability relevant. Direct
  path membership is indexed once, closure reads are memoized per node
  with an iterative DAG-safe walk (a cycle falls back to the
  seen-guarded full walk for that root), and a wrapper/table that adds
  no direct path and reaches one child reuses the child's Arc pointer,
  so many inline wrapper tables around one shared closure add O(1) work
  per Match. Identical closure components are deduplicated by Arc
  pointer identity (no per-Match content re-hashing), and overlap ticks
  per component comparison with allocation-free descendant checks.
  Duplicate and shared child edges are ticked before any seen set,
  cache, or pointer dedup can skip them in the closure, read, and
  check-site reachability walks; host-built Match paths are shape-checked
  (at most 256 segments) and ticked per segment. Write-path and
  value-path maps bound cycles, depth (256), and path entries (65,536)
  before allocating child paths, skipping the write walk when there is
  no profile or patch; root-registered footprint canonicalization and
  closure merges tick per arm edge, wrapper hop, and sort/merge input;
  contract ownership is skipped without check rules and otherwise
  metered once with a bounded distinct-path count and O(1) owner dedup;
  static wrapper dereferences are ticked per hop and memoized per node;
  the cached MatchPlan terminal/secret verdict makes the runtime secret
  guard O(1) per Match with no OneOf rescan; profile/check footprint
  `seen` keys avoid copying long owner/path strings and path/join bytes
  are charged before allocation; and overlap checks charge path bytes,
  common-prefix comparison bytes, and each prefix search (with path
  byte/segment caps). Check-site alias resolution ticks wrapper hops and
  charges per alias path; non-path Ref arms use a one-time inverse
  binding map; check-site owner/key sets are shared per contract via Arc
  with byte charges and a retained-byte cap; owner-walk path copies are
  byte-charged; and the demand-cone caller skips owner collection without
  check rules and otherwise uses the finite-capped budgeted walk with
  deadline sampling and the precomputed value-path map. Schema-default
  path collection memoizes default-free subtrees and bounds cycles/depth.
  The static work ceiling is linear in arena size, rule count, and
  contract owner projections (never a match-count * arena product), so
  clock-less targets fail closed with X001 instead of permitting
  quadratic work. Footprint path selection uses real document paths
  only; duplicate binding labels resolve deterministically to the
  smallest name. Enum member classification and deduplication tick per
  member before cloning; the parser caps one `Enum(...)` at 4096 members
  (E020). Arm validation and missing-member collection tick per arm or
  missing member, and only the first eight redacted missing names are
  collected. Post-walk Match selection finalization charges each
  classified node/leaf to the accountant, byte-charges each deduplicated
  text clone with a constant printed report, samples the shared wall
  deadline every 256 steps, and classifies each distinct selected body
  once, sharing body-local relative material paths and locally-material
  texts through `Arc` when no path-specific text is added. Predicate
  Match adapters borrow their scrutinee; annotation Ref/Ident arm clones
  charge actual-minus-DP-bound before cloning, and every eager
  predicate-scope arm materialization is byte-charged (constant printed
  report) before retention. Nested `Value::Secret` texts in host-built
  literal containers seed recursively in cold and memo-hit paths; short
  profile-fallback and structural values stay exact-only in substring
  seeding. The demand-cone closure meters cone-path resolution, allocations,
  profile/patch/merge/secret/annotation/binding loops, path-index builds and
  sorts, schema-input and `requires` walks (iterative, with cycle, depth
  256, 65,536-entry, and 16 MB caps that fail closed), all-path alias maps
  (same caps), and contract fixpoint rule/owner/candidate/scope
  comparisons; a cone cost-model budget failure surfaces as an explicit
  failure model with `fallback_reason` rather than an all-document model.
  `Module::value_paths` expands each table node once with depth 256 and a
  32 MB byte cap; static Match value paths add a 16 MB byte cap and a
  metered one-pass inverse binding map; budgeted static walks charge path
  bytes against a 32 MB cap. Host-built Match paths cap segments at 1 MB
  and the whole path at 2 MB, charging segment bytes before authored text
  construction. The validator caches shared contract rules, declared keys,
  identities, tables, and lists per schema plus the material
  profile/redactor per validation pass, and its contract identity
  pre-pass bounds cycles, depth 256, 65,536 entries, and 16 MB and samples
  the deadline every node. The runtime secret-text collector is iterative
  (in-place scalar inspection); validation inverse binding targets are a
  cloned-name-free id set built under deadline/accountant charges; Ref-arm
  resolution borrows paths and charges hops and path bytes against a 1 MB
  per-arm cap and the accountant before lookups; contract read-path
  derivation uses one cumulative 32 MB node/byte budget across the pass;
  check/annotation Match joins charge their bytes before construction;
  static reverse/direct/closure index builds charge every cloned path and
  cap each retained bucket at 16 MB; schema-form v4 encode/decode enforce
  the 1 MB segment and 2 MB total Match path caps; and schema-input and
  contract-owner pending stacks cap pushes at 65,536 entries before
  allocating child paths. Clock-less
  targets rely on the work counter and the ordinary node, depth, and
  size budgets.
- **Clock-less targets have no parse clock.** `wasm32-unknown-unknown`
  and miri return no deadline (`Budget::wall_supported()` is false), and
  the size and node caps still bound the parse there. Termination never
  depends on the clock.

Tuning:

- Library: set the three `ParseOptions` fields. As with `Budget`
  (LANG-C-015), a zero field means the shipped default; disabling a bound
  takes the explicit sentinel (`UNLIMITED_PARSE_BYTES`,
  `UNLIMITED_PARSE_WALL_MS`, `UNLIMITED_PARSE_NODES`, or
  `ParseOptions::unlimited()`). `ParseOptions::default()`, `::strict()`,
  and `::resilient_mode()` share the shipped values.
- CLI: `--max-input-bytes <BYTES>` and `--parse-wall-ms <MS>` (the base)
  are global flags on every subcommand (defaults above; an explicit `0`
  opts out, an absent flag uses the default).
  Raise `--max-input-bytes` for generated input larger than 4 MiB; the
  wall allowance follows the size.
- FFI (C ABI v1): `active_parse_limits_set(max_input_bytes, max_wall_ms)`
  sets the same two bounds process-wide for every later parse; `0` keeps
  the shipped default, and the C boundary deliberately has no "unlimited".
- The parse bounds and the evaluator budget are separate: a document can
  parse cleanly and still fail X001. Sizing a host means choosing both.

## 1c. Array-comprehension expansion runs before budgeting

An array comprehension (`[ E for x in S ]`, grammar §2.6) is materialised
into a plain array literal at the head of the evaluation pipeline — after
the authority gates, before the cycle check and the static shape budgets.
The pass copies the element once per source item, so the expanded document
can be far larger than the authored one.

That work is charged against the **parse node cap**, not the runtime node
budget: the synthetic nodes are counted against `ParseOptions::max_nodes`
and against the arena the parser already filled, and tripping it emits
**E029** (`parse budget exceeded: node limit <n> reached while expanding an
array comprehension`) and refuses evaluation, exactly as a parse-time node
trip does. Node ids, charges, and `Origin` records are a pure function of
the authored document, so the pass is deterministic: two runs over the same
document build the same arena and the same `content_hash`.

The pass also honours the **evaluation wall clock** — the same resolved
`Budget::max_wall_ms` deadline the walk shares (§2, §3). It reads the clock
at each place it can spend real time without emitting: once per expansion
round, once per hop of a source `let` alias chain, and once per source item;
plus one sample every 64 emitted nodes. The node cap stays the
load-independent ceiling; the clock is the host-dependent backstop. A trip
there reports **X002** (`BudgetKind::WallClock`) rather than E029, because
the pass runs inside the evaluation pipeline, and it is excluded from the
determinism contract for the same reason as every other clock check (§3).
An explicitly unlimited wall clock (`UNLIMITED`; a CLI `--max-wall-ms 0`
maps to that sentinel) hands the pass no deadline at all, so the pass spends
no clock read on that path. The pass always sees a resolved budget: a
library `Budget` field of zero has already become the shipped default at the
evaluation boundary, so a library zero can never reach the pass as "no
deadline" (§2). The two spellings are distinct: the CLI flag has an
absent/0 distinction, the library struct does not.

The rule generalises. **Sugar desugars after parsing and before the budget
preflight, and the desugared tree is what every budget and the runtime
accountant count.** A later desugaring must charge the tree it produces,
never the authored shorthand, so no bound can be evaded by writing less —
otherwise a document that fits on the page could still exhaust the process.

Expansion is skipped for a document with no comprehension. The check is one
linear scan of the arena, so existing documents pay that scan and nothing
else — no clone, and no new nodes. The static recursion rule in
`spec/grammar.md` §2.6 runs before this expansion: a recursive comprehension
refuses E061 and consumes zero evaluation gas, while the parse cost already
spent stays parse cost. The check samples the same wall-clock backstop as
expansion, so a host deadline bounds it; a clock trip is X002, never E061.

## 2. The seven runtime limits

`Engine` carries a public `Budget`. A **library `Budget` field** of zero
means the shipped default, not unlimited: `Budget::resolve()` replaces zeros
with `Budget::default()`'s value at every evaluation boundary, so no one
disables a ceiling with a zeroed struct by accident. Disabling a limit is
explicit - `Budget::unlimited()` (the `eval::UNLIMITED` sentinel,
`u64::MAX`). The C ABI carries the same rule. The WASM JSON budget
argument (`active_eval_json_budget`) follows it too: a missing or zero
field is the shipped default, while the string `"unlimited"` is the
sentinel; unknown fields, negatives, and non-integers are refused with
`BAD_ARGUMENT`. On wasm32 the wall field is accepted but not enforced
(the envelope reports `wall_supported: false`), and the count and size
ceilings still bind.
The surfaces keep one rule with different spellings, because
only the CLI can see "absent": the library resolves a zero field to the
default, the FFI's `ActiveBudget` treats `0` as the shipped default (a test
pins it) and has no unlimited, and the CLI's `--max-*` flags use the default
when absent and map an explicit `0` to the sentinel (the documented
opt-out):

| Field | Code | Default | Rationale |
|---|---|---|---|
| `max_nodes` | X001 | 100,000 | Arena-length pre-check: the walk visits each node once, so this bounds total eval work. 10× headroom over the C-055 10k-node perf target |
| `max_depth` | X003 | 256 | Reference-aware value nesting depth (see §2b). Single files cap at 64, but composed includes and reference chains can stack deeper |
| `max_array_len` | X004 | 100,000 | Longest single array. Billion-laughs-class inputs die here with a span |
| `max_keys` | X005 | 100,000 | Total **value-table** keys across the arena (schema tables excluded: metadata with their own parser-side limits) |
| `max_wall_ms` | X002 | 100 | Wall-clock backstop (P-033's 50–100 ms). Guards what counts cannot: pathological dynamics and unknown-unknowns. (Patterns specifically cannot burn wall-clock: the regex engine is automata-based, linear-time by construction.) |
| `max_value_size` | X006 | 10,000,000 | Materialized value size in data units (see §2b). Kills exponential reference expansion before anything materializes |
| `max_total_value_size` | X006 | 100,000,000 | Cumulative materialized size across evaluation: the DP total seeds it, and every post-walk clone (patch sets, profile merges, default fills) charges against it. Caps the sum where per-node bounds cap each clone  It also charges **measured dynamic growth** (LANG-C-001): a doubling interpolation charges the string it builds, and every clone charges the target's real measured size above its DP bound, so a small document that amplifies an environment value into megabytes trips X006 deterministically instead of exhausting memory. |

Static shape checks (nodes, arrays, keys) run **before** the
walk as an iterative arena scan — deterministic, span-attributed to
the offending node (arrays) or global (nodes, keys), zero walk
overhead. Wall-clock samples during the walk (every 64 nodes, and
every 1 MiB of charged bytes), during validation (every 64 nodes),
around every constraint check,
and once more at the end of `evaluate()` (small documents take zero
walk samples). The sampling — not the limit — is what keeps C-055
green.

### 2b. Reference-aware materialization bounds

`let` references clone values: `a1 = [a0, a0]` doubles `a0`'s
materialized size at every level, so thirty innocent-looking lines
can demand 2³⁰ values. No shape scan sees this (the arena stays
small and shallow) and no walk sample lands (few nodes visited).
The defense is a **dynamic-programming bounds pass** over the
topological order — dependencies first, so every bound is final
when read:

- `size[node]` bounds materialized data units: scalars count 1
  (plus string bytes, which are source-proportioned), composites
  count 1 plus their children, and each `Ref` costs its target's
  full bound (the clone!). Interpolation sums its parts.
- `depth[node]` bounds value nesting through references: tables
  and arrays add one over their children, an interpolation adds one
  over the values it renders (references followed), everything else
  contributes nothing. A long `${…}` chain therefore trips X003
  instead of exhausting the process stack.
- A `match` adds no wrapper depth or size: its bound is the maximum
  over its arm bodies (the selected arm is one of them), never the sum of
  all arms. The scrutinee is bounded at its own node and is never added
  into the match. The cumulative total still sums the match bound in
  addition to every arm body, which is the conservative over-count the
  reference model already uses for reference-shaped containers.
  Every arm body is evaluated and charges its own work. Selecting an arm
  clones that arm's evaluated value through the same measured-clone rule
  as a `Ref`: the charge is the actual size above the arm's DP bound, and
  a top-level blob payload is charged while nested blob payloads are not.
  This clone charge applies in the main evaluator and in predicate scope;
  non-selected arms charge evaluation only, never a clone.
- Both saturate at `limit + 1`, so the numbers stay tiny and the
  pass stays linear even for exponential shapes; memoization makes
  shared subtrees O(1).
- Tripping either aborts with the offending node's span — before a
  single oversized value materializes. The DP total additionally
  seeds a cumulative account: patch sets charge measured clones plus
  path length, profile merges charge the merged subtree, default
  fills charge each inserted default — so many individually-legal
  clones still trip `max_total_value_size`. Operator-controlled
  dynamic values (environment, secrets) count 1 in the DP but charge
  actual-minus-bound deltas per clone during the walk, so large
  dynamic strings cannot hide behind static bounds either.

Under a **cone demand** (L-P40, `eval --path P` / `inspect --path P`)
the cumulative accountant is seeded with the *demanded closure's* DP
total rather than the whole-graph total. The closure total recomputes
each member's bound over the closure alone, counting only member
children — a container sums its members, a `Ref` copies its member
target — so an undemanded sibling contributes nothing, not even
through the whole-graph bound of a spine container that holds it.
Every closure bound is at most its whole-graph bound, so the seed is at
most the whole-graph total and cannot seed a trip the whole document
cleared. The whole-document static phase is unchanged and still runs
first, still fails closed: parse caps (E029), include caps (E028),
cycles (G16), the static shape scan (X001–X005), the whole-graph DP
total (X006) and depth (X003), and the whole-arena safety gates. A cone
therefore never hides a budget trip — the static bounds are
whole-document, and only the dynamic accountant that guards the walk is
scoped to what the walk materialises. An undemanded subtree that is
statically over budget still trips its X-code; an undemanded *dynamic*
amplifier that only the walk would materialise cannot deny service to
the cone.

Patch edits compose arena values at paths afterwards, so a
conditional post-patch result-depth walk (iterative, only when
patches ran) closes the remaining gap. Profile merges replace
key-wise and cannot deepen, so they need no re-check.

## 2c. The trace-size bound (X007)

`active debug --trace` (and a trace query, which records the same full
walk in memory) produces evaluated data, so it is charged. The
cumulative serialised `steps` array is bounded by `max_trace_bytes`:
the recorder charges each entry as it is appended and refuses past the
bound. This is a **debug-surface safety invariant**, not an eighth core
`Budget` field and not a command flag. Its profile values are:

| Profile | `max_trace_bytes` |
|---|---|
| strict (shipped default) | 64,000,000 |
| interactive / agent | 256,000,000 |
| trusted | 1,000,000,000 |

A caller raises the bound by selecting a budget profile
(`--budget-profile`), never by a `--max-trace-bytes` override; an
untrusted document therefore cannot ask for an unbounded trace. Past
the bound the command reports **X007** and emits no trace: no partial
record, with or without a marker. A partial trace would break the
whole-walk completeness rule (`spec/debug.md §7.1`) and a query over it
would answer wrongly while looking complete. Explicit per-field
`--max-*` limits do not change the trace bound; only a named profile
does.

## 2d. Gas metering (L-P64)

The budget is the gas limit, stated in the unit the DP already counts
(§2b). Gas is a **reading** of the shipped cost model and accountant,
not a second budget: there is no new limit, no tunable weight, no cost
DSL, and no machine-dependent term.

| Step | Gas | Scope |
|---|---|---|
| parse | 1 per authored source byte | the module's `source_text` |
| resolve | 1 per graph edge | the demand scope (whole document, or the cone's closure edges) |
| materialise | per value: the DP seed plus measured dynamic growth | the run's `ChargeReport::total`, or the static DP total when a caller ran no accountant |

`gas.total = parse + resolve + materialise`. The ceiling is the
effective `max_total_value_size` (the `UNLIMITED` sentinel renders as
`null`). The **bill** is the cost model's bounded top-256 node ranking
plus four reconciliations: `parse`, `resolve`, `dynamic` (materialise
minus the static DP total), and `other` (static units ranked out). The
bill rows plus those four terms equal `gas.total`; the bill never
exceeds 256 rows.

Gas is deterministic: the same module, budget, demand, profile, and
mode produce the same total and the same bill on every machine. Wall
clock is never a gas term; `max_wall_ms` remains a host backstop
(X002). An overrun remains an X001-X006 refusal (no new code): the eval
envelope's failure receipt carries the `gas` object so the refusal is a
bill, not a timeout. That receipt adds `overrun: true`, `limit_field`
(the tripped budget field), that field's `limit`, and
`materialise_static: true`; its `bill` is `"unknown"` because a failed
run does not return its runtime seeds, and a per-node bill from an
incomplete profile could leak env-secret key text or an unclamped
length. A success envelope receipt carries the same object; an envelope
run has no accountant report, so its `materialise` is the static DP
total. Surfaces that cannot supply the evaluator's complete runtime
profile (serve/gate/cache receipts and pre-evaluation refusals) omit the
member rather than emit a leaky or misleading bill.

## 2e. Lineage marshalled-output ceiling (L-P65)

`max_lineage_bytes` is 1048576 and `MAX_LINEAGE_HISTORY` is 8. Both are
surface safety invariants, not budget fields, not `--max-*` flags, and
not profile-dependent: `--budget-profile` selects evaluation limits only
and never moves this ceiling. A final lineage render of exactly 1048576
bytes is emitted; 1048577 or more refuses X008 before any byte is
emitted, with no partial record, and the refusal names the lineage
surface. Retained-chain truncation (`replaced_truncated`) is not X008.
The lineage surface emits no gas object.

The E053 secret-boundary refusal is not a budget or profile refusal, no
budget profile waives it, and it keeps its pinned priority before the
ceiling measure/X008.

The L-P56 view ceiling is §2f immediately after this section.

## 2f. View marshalled-output ceiling (L-P56)

`max_view_bytes` bounds the **fully rendered** view bytes before any
`--payload` or `--hash` projection, including the final LF that the human
and agent views emit. It is a surface safety invariant, not a `Budget`
field and not a `--max-*` flag. Its values are fixed per budget profile:
`strict` 16 MiB (16,777,216 bytes), `interactive` 64 MiB (67,108,864
bytes), `trusted` 256 MiB (268,435,456 bytes). An omitted
`--budget-profile` uses the strict value; `--max-*` values never change
it. The machine view's effective ceiling is
`min(max_view_bytes, 32 MiB)` because the Active-RPC document pair caps a
canonical image at 32 MiB.

Every view - human, agent and machine - measures its rendered bytes
against the ceiling before emitting a byte. `--check` measures the
rendered canonical form. A render at or below the ceiling is emitted; one
byte over refuses `X008` with no partial view and exit 1. The refusal
names the invoked surface:

`X008: marshalled <surface> output exceeds the <surface> byte ceiling (limit <N> bytes)`

with `<surface>` exactly `human`, `agent` or `machine` and `<N>` the
ceiling in decimal (the machine form uses the `min` above). No view flag
raises `max_view_bytes`, and the ceiling is never a budget-profile
evaluation limit.

## 2g. Overlay caps and apply budgets (L-P33)

CRDT overlays (`spec/crdt-overlays.md`) have shape caps, not a second
budget system:

| Cap | `authored` | `merged` |
|---|---|---|
| operations | 50,000 | 100,000 |
| agents | 1,024 | 2,048 |
| observed dots total | 1,000,000 | 2,000,000 |
| observed dots per `map_remove` | 64 | 64 |
| path segments | 256 | 256 |

Authored caps are judged per input at the shape layer. Merged caps are
the semantic preflight after authorisation, judged on the deduped union
(union agents, distinct dots, distinct `(remove-dot, observed-dot)`
pairs), never on the sum of the inputs; exceeding any cap is E058 naming
the cap. `overlay merge` does not evaluate values and spends no
evaluation budget. `overlay apply` evaluates the base and the overlay
under two separate fresh full strict budgets with separate accountants:
neither evaluation's charges carry into or share the other's allowance,
and no combined base+overlay ceiling exists. Strict wins in every budget
dimension over any document/profile default. Post-apply schema
validation is not a third budgeted evaluation. A budget trip is the
ordinary X-code.

## 3. Why wall-clock is special

Counts are deterministic: same input always trips (or clears) the
same count limit at the same node. Wall-clock is **intentionally
excluded** from the determinism contract — a loaded CI runner and an
idle laptop disagree about milliseconds. It is a backstop, not a
verdict: set `max_wall_ms: 0` to disable it wherever determinism
must be total (conformance runs do this). Never assert wall-clock
trips in tests except through decade-margin inputs (evil regexes
that take seconds against a millisecond limit).

The deadline is sampled on **two** axes, whichever comes first
(LANG-C-006): every 64 visited nodes, and every 1 MiB of value bytes the
accountant charges (`WALL_SAMPLE_BYTES`). The node axis alone never fires
on the documents that need it most - an 8-level environment doubling has
27 nodes and materialises megabytes, so its only check used to be the
closing one, 6-17x past the limit. The byte axis also runs *before* the
clone that pays for it (a `Ref` charges its measured delta first), so a
trip stops the walk ahead of the allocation. Byte sampling changes no
limit value, only when the deadline is observed.

## 4. Hard-error semantics

Budget violations return `EvalError::BudgetExceeded`, carrying the
first-tripped kind, the offending node's span when attributable,
and its file. There is no resilient downgrade: an over-budget
evaluation returns no tree in either mode. The CLI prints the X-code
like any error and exits 1. Normal diagnostics already collected
(warnings etc.) are discarded with the tree, because continuing would
defeat the protection - with one exception: when a budget trip aborts
evaluation, any already-collected progressive warnings (W013) are
attached to the `BudgetExceeded` error (`EvalError::attached_warnings`,
printed by the CLI before the X-code), so the operator sees both the trip
and the warning that preceded it.

## 5. Tuning

- Library: set `engine.budget` fields before `evaluate()`; read
  `Budget::default()` for the shipped profile — or start from a
  named preset: `Budget::strict()` (== default), `Budget::interactive()`,
  `Budget::trusted()` (see table).
- CLI: `eval`, `check`, `convert`, and `debug` accept
  `--budget-profile strict|interactive|trusted` (replacing every
  per-field limit) or the individual `--max-nodes`, `--max-depth`,
  `--max-array-len`, `--max-keys`, `--max-wall-ms`,
  `--max-value-size`, and `--max-total-value-size` flags (each
  defaulting to the shipped profile; `0` disables). Absurd durations
  use `checked_add` (degrading to no deadline where the platform
  would overflow) instead of panicking. `debug --replay` honors the
  same limits: a wall-bounded preflight mirrors `eval` and always runs
  (a caller's `max_wall_ms: 0` still gets the preflight under the
  canonical budget), then two identical canonical step/hash passes run
  under the finite **canonical wall budget** (`eval::CANONICAL_WALL_MS`,
  30 s - the `trusted` preset's wall clock; count, depth, array, key,
  and size limits still bind). Canonical passes cannot inherit the
  caller's clock (a document that just passed could fail the second pass
  on load alone) and never run without one (LANG-C-008): the same finite
  deadline everywhere keeps the pass reproducible and bounded. The
  audit/lock canonical hashing passes and the language server's step
  surface use the same policy.
- Performance work (C-055) tunes these numbers with measurements,
  never hunches: if the 10k-node benchmark regresses, the limits
  move only with a recorded rationale.

### Named presets (CHECKLIST F.005; supersedes G-010 rows)

Hosts must never invent unsafe limits: start from one of these rows
and tune with measurements. WASM embeddings run the shipped hard
budgets (no per-call budgets on that path — DERIVED Phase-2
decision) with the §6 wall-clock delta in force; reference agent
loops additionally enforce iteration budgets (`--max-iters` with
stuck-loop detection).

| Preset | Nodes | Depth | Array / Keys | Wall ms | Value / Total | Use |
|---|---|---|---|---|---|---|
| `strict` (== default) | 100,000 | 256 | 100,000 | 100 | 10M / 100M | The reference: CI and serverless loops |
| `interactive` | 1,000,000 | 512 | 1,000,000 | 2,000 | 100M / 1G | Human present, bigger local files |
| `trusted` | 10,000,000 | 2048 | 10,000,000 | 30,000 | 1G / 10G | Operator-trusted input at production scale |

`UNLIMITED` (`u64::MAX`) is never a preset: embedders accept that risk
field-by-field, never by profile name. Depth scales modestly
because shape protection is barely negotiable even for trusted
input; wall-clock on `trusted` is generous because batch jobs own
their machines, while `interactive` stays short because a human is
waiting.

## 6. What budgets do NOT do

- They do not cap scalar or environment string length separately:
  strings charge bytes against `max_value_size` / `max_total_value_size`
  (§2b), so length is governed proportionally and linearly, and a separate
  length knob would duplicate that dimension. 200KB–1MB scalars and 100KB
  environment values are ordinary within-budget inputs (decision memo
  2026-10-19: no amplification mechanism exists for strings, and the
  environment operator is a trusted actor per spec/threat-model.md §2).
- Platform delta (wasm32-unknown-unknown): `Instant` aborts on that target,
  so `max_wall_ms` degrades to disabled there (`Budget::wall_supported()`
  returns false). Termination still holds without it: count, depth, array,
  key, and value-size budgets bound the walk, and the `regex` crate matches
  in linear time, so no wall-clock backstop is needed for termination.
  Hosts on that target enforce their own timeouts (Worker terminate
  pattern) and must not promise in-module wall-clock enforcement.
- Platform delta (Miri): the interpreter's mock clock advances with
  interpreted work rather than real time, so any wall budget would trip
  spuriously; `Budget::wall_supported()` returns false under `cfg(miri)`
  and the remaining budgets still bind execution. Wall-clock enforcement
  is a host-time property and is covered natively, never under Miri.
  Stress inputs are scaled down under `cfg(miri)` (same code paths,
  smaller documents) because per-byte shadow-memory cost turns linear
  scans into multi-hour runs; native runs keep full sizes.
- They do not replace the parser caps (different half, different
  codes, recover-vs-abort semantics).
- They do not make validation cheaper than linear (validation walks
  what evaluation already bounded).
- They do not sandbox I/O: evaluation is hermetic by construction
  (no shell/network/filesystem in the grammar), so there is nothing
  to sandbox — budgets bound time and space only.
