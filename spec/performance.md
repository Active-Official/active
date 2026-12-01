# Performance & Incremental Evaluation (C-055, P-053)

Targets: 10 000-node configs evaluate under 50 ms p99 on
reference hardware; small edits re-evaluate only the affected
sub-DAG; memory stays linear in the IR. Continuous tracking via
criterion benches and the CodSpeed CI plugin.

## 1. Benchmarks (`active-core/benches/`, criterion)

The evaluator suite lives in `active-core/benches/eval.rs`, the tooling
hot paths in `active-core/benches/tooling.rs`, and the language-server
analysis paths in `active-lsp/benches/analysis.rs`. There is no separate
top-level `benchmarks/` directory.

- `parse_10k`: lex + parse a generated 10 000-node document
  (50 tables × 200 chained keys).
- `parse_wide_tables` (P-001): 2 000 sibling tables under one root, the
  shape whose parent-scope snapshot used to copy the whole enclosing map
  per table (13.62 ms/KiB measured before the shared snapshot; 0.56 ms/KiB
  after, 2026-11-16).
- `eval_10k`: full evaluation of the same document.
- `incremental_leaf_edit`: full evaluate, change one leaf,
  re-parse, `evaluate_incremental` on the reused engine.
- `eval_small`: a 2-key document (`a = 1`, `b = a`; baseline
  noise floor).
- `eval_wide_10k` (LANG-K-004): 10 000 independent root keys, the
  wide-flat shape with no chains.
- `scale/eval_100k_paths` (LANG-K-004): a 100 098-path document with zero
  secrets. Every sample asserts the LANG-K-001 fix: the profile is not
  truncated and the exported tree contains no `***SECRET***`.
- `incremental_large_literals` (LANG-K-004): a ~10 000-key document whose
  every tenth value is a 1 KiB string, measuring re-hash cost.
- `eval_10k_heap_peak` (LANG-K-004): heap high-water mark of one 10k
  evaluation, measured by a counting global allocator (portable; asserts
  the peak stays under 64 MiB).

Benches run with the production wall-clock backstop off - the explicit
`UNLIMITED` sentinel, since a zero field resolves to the shipped default
(LANG-C-015). Benches measure time themselves, and instrumentation
slowdown (valgrind simulation runs an order of magnitude slower) must
never abort a measurement. Count/depth/size budgets keep shipped defaults -
deterministic counts, unaffected by slowdown.

Measured 2026-11-16 on the reference machine (`cargo bench`, release
profile; medians): `eval_wide_10k` 15.1 ms, `scale/eval_100k_paths`
718.6 ms, `incremental_large_literals` 31.2 ms, `eval_10k_heap_peak`
35.6 ms with the heap peak under the 64 MiB bound.

Run with `cargo bench`. Two gates apply (LANG-K-002/K-004):

- **Hard panic gate, in `ci.yml` on Linux:** every bench target is
  compiled (`cargo bench --workspace --no-run`) and then executed once in
  test mode (`cargo bench -p <crate> --bench <target> -- --test` for
  `active-core` eval/tooling and `active-lsp` analysis). Criterion exits
  non-zero when a benchmark panics, and the gate does not depend on any
  external service.
- **Regression tracking, in `.github/workflows/codspeed.yml`:**
  `cargo codspeed build`, then the action with `mode: simulation` and
  `run: cargo codspeed run`. The repository is connected at codspeed.io
  (owner step completed 2026-11-20), so the upload authenticates and the
  run fails on a significant regression against the base branch; the
  step is a gate. OIDC (`id-token: write`) authenticates the public
  repository. Plain `cargo bench` under the action does not work — the
  compat crate requires the runner environment and panics without it —
  so the workflow shape follows the CodSpeed Rust docs exactly; local
  runs fall back to stock criterion.

## 2. Incremental evaluation (`Engine::evaluate_incremental`)

`evaluate()` is untouched (always full — every existing caller
keeps exact behavior). `evaluate_incremental(&self, module,
memo: &mut IncrementalMemo)` reuses the per-node entries memoized
from previous calls in `memo` (one memo per document for long-lived
hosts; sharing a memo across engines is supported — the env
test does exactly that):

- Node identity per entry: a keyed value path (`server.port`), or a
  keyed ancestor plus the child-slot chain for an anonymous node
  (`server.port/#0`); profiles root at `profile:<name>`, patches at
  `patch:<index>`. Entries are keyed by identity, so an edit that does
  not move a node keeps its entry.
- Two fingerprints per node. `self_fp` covers local inputs only (tag,
  literal, env value, keys, merge candidates) and folds each child
  slot's *identity*, never a dependency's value: one O(V) pass. `eval_fp`
  is the value fingerprint (dependencies folded by value), computed for
  a node that is evaluated. Seeds are nodes whose `self_fp` differs from
  the previous call, nodes with no comparable identity, and nodes with no
  entry; the affected set is the seeds plus their transitive dependents
  over the complete graph (table nodes included — the `impact` rendering
  exclusion is not an invalidation rule). A first call, a configuration
  change, an unkeyable document, or a missing baseline affects
  everything: the rule errs toward recomputation.
- The walk iterates the topological order and dispatches each node. An
  unaffected node is answered by one identity lookup (value, diagnostics,
  replayed charge, and size bookkeeping): no fingerprint is computed and
  no evaluation runs. An affected node evaluates and mints. Dispatch is
  O(V) and cheap, and doing it in topological order keeps served
  diagnostics and replayed charges in the same order a cold run produces;
  a separate pre-pass would reorder both (L-P30 review). `last_eval_count`
  counts evaluated nodes and `last_memo_hits` counts served ones; together
  they cover every value node. Nodes with no stable fingerprint - schema
  tables/fields/type expressions and their defaults, plus patch
  directives - are evaluated and counted as walked on every call.
  Demand-excluded nodes and check predicates are outside both.
  `active/analysis` reports the two counters plus `nodes_total` (the
  arena the walk analysed: the desugared module when a comprehension
  expanded).
- Served diagnostics are re-anchored: memo entries hold
  diagnostics (with positions) from an earlier parse, so the
  hit path rewrites each served diagnostic's span/file from
  the current module's tables for the hitting node. Required
  for "same input → same diagnostics" (the W001 stale-span
  bug: a moved unresolved identifier otherwise reports its old
  line). Sound because every diagnostic the walk emits is
  node-local; post-walk transforms (profiles, patches,
  validation) re-run every call rather than serving memoized
  diagnostics.
- Fingerprints are salted per memo (`memo_salt`, getrandom with a fixed
  fallback): they are never a stable cross-process oracle for short
  secret-derived values, and any collision search restarts per memo.
  Output determinism is unaffected — the salt only names internal
  values. The 64-bit width stays
  load-bearing (a collision would serve a stale value): see
  the threat-model note (spec/threat-model.md, memo entries).
- Telemetry per call: `last_eval_count` (actually evaluated) and
  `last_memo_hits`. Tests assert a leaf edit recomputes O(depth)
  nodes, not N.
- Memory: the store is capped at `max(1024, 4 × arena nodes)`
  entries per memo. Past the cap the least-recently-used node is evicted
  (a monotone tick), so a long-lived server keeps a working set instead
  of collapsing to zero hits; eviction affects hit rate only (never an
  input to results), and stale identities from renames and churn age out
  instead of accumulating. Engines are
  cheap to drop;
  long-lived servers (the language server) reuse one memo per
  document to compound the wins: `Doc.memo` is carried across
  `didOpen`/`didChange` and passed to every analysis re-run, so
  repeat analyses of an untouched buffer are cache hits.
- Demand-driven cone fetches (L-P40, C-013): a `--path`/`Cone(P)`
  fetch walks only the demanded closure, so peak memory and the
  dynamic budget charge stay proportional to the closure, never the
  document. This cone is distinct from the memo-invalidation cone
  above: that one is the set of fingerprints a changed node
  invalidates; this one is the set of values one query fetches. The
  closure is a superset of `P`'s dependency cone, so the printed
  value equals the projection of the full evaluation, while every
  static bound (parse and include caps, cycles, static shape, the
  whole-graph DP total and depth) still runs over the whole document
  and fails closed (`spec/budgets.md` §2;
  `spec/agent-interchange-profile.md` §4b). Entry points:
  `evaluate_demanded` in `active-core`; `eval --path`,
  `inspect --path`, and `budget explain --path` on the CLI.

## 3. Measured numbers (reference hardware, release profile)

Recorded 2026-10-16 (Ryzen local dev machine, Windows;
criterion means, 100 samples each):

- parse 10k: ~47 ms · eval 10k full: ~25 ms (p99 < 50 ms ✓,
  ~2× headroom)
- incremental leaf edit (novel value, full-depth invalidation):
  ~31 ms wall; 401 of 29 951 nodes re-evaluate (1.3% — the 200-deep
  edited chain, its reference nodes, and the root table;
  `leaf_edit_recomputes_only_the_affected_chain` pins the exact
  coverage `hits + evals` across both calls)
- per-node identity: the 9 950 identical `1` literals across the 50
  chains are separate entries, each evaluated once and served
  thereafter (no cross-node sharing); an edit that
  aliases a sibling chain (0→1) re-evaluates only the edited chain,
  its reference nodes, and the root - never the aliased chain, whose
  entries are keyed to its own identities
  (`edit_aliasing_an_existing_value_reevaluates_only_its_chain`)
- end-to-end `ACTIVE eval` (release CLI, pretty JSON to file):
  ~120 ms ≈ 36 ms startup/parse-input + 47 ms parse +
  25 ms eval + ~10 ms serialize; `ACTIVE check` (no serialize):
  ~111 ms. The in-process criterion numbers above are the
  C-055 acceptance basis; CLI startup is one-time process cost.
- memory: linear in the document plus identities that no longer
  exist (one entry per node identity; LRU ages stale ones out;
  steady-state re-evaluation allocates no new entries —
  `last_eval_count == 0` in
  `steady_state_reevaluation_serves_everything_from_memo`)

Optimization notes (2026-10-16): the first incremental cut was
slower than full eval (36.6 vs 25.5 ms) — a SipHash + `format!`
fingerprint pre-pass over the whole graph. Fixed by (1) an
inline FNV-1a mixer with zero-allocation structural hashing
(`FpHasher`/`fp_value`; 64-bit width is load-bearing — a
collision would serve a stale value), (2) fusing the pre-pass
into the topo walk with an arena-indexed cache (plain
`evaluate()` allocates nothing new), (3) hashing `BinOp`/`UnOp`
discriminants and `Unit` directly (added a `Hash` derive to
`Unit`). Result: −21% on the incremental path with no behavior
change (full-suite green, byte-identical trees).

Review round (2026-10-16, BYOK proxy): one Critical (W001
stale spans served from the memo after a re-parse — fixed by
re-anchoring served diagnostics to the current module, proven
by `moved_ident_serves_the_current_span` failing without the
fix), one High (unbounded memo growth across document versions
— fixed by the deterministic cap-and-evict), plus salt,
`Table::len` in the hash, value-compared config token, and six
new tests. Full triage record in
docs/Memories-and-Observations.md.

## 4. Testing contract

- 10k-node document evaluates correctly (values spot-checked).
- Incremental test: full count vs leaf-edit count, memo bounds,
  secret/env/profile invalidation cases.
- Benches compile and run (`cargo bench --no-run` in CI at
  minimum); codspeed workflow present.
