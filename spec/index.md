# Index

L-P42. The sorted value-path index replaces the secret profile's capped
path map for the 100k-path regime. It indexes paths and arena nodes only:
no value or secret payload crosses its API, and no serialised form exists.
Path spellings themselves may be material; the raw accessors are trusted
in-process surfaces, never emissions.

## 1. What is indexed

Three path sets exist and are never conflated.

- **Entry set**: exactly the final authoritative `SecretProfile` path
  entries, collected once at the end of profile construction and sorted
  by path byte order. Full dotted paths, secret paths included; entries
  are `(path, NodeId)` only. Loser paths are not indexed in v1. The set
  may contain `let`-only bindings, schema/metadata paths, profile-body
  paths, wildcard paths containing `[]` and the empty root path, because
  the existing secret consumers need them.
- **Walk set**: `Module::value_paths()`, a `NodeId -> String` naming aid
  for `let` bindings and root table fields. It does not descend arrays,
  may name only one path per node and is not the index's oracle.
- **Query-visible set**: concrete `(segment list, derived spelling)`
  pairs of the evaluated value, computed by
  `SecretProfile::query_visible_paths(&value)`. Tables contribute key
  segments, arrays index segments; the root metadata keys
  `active_mode`, `active_capabilities`, `active_profile` and `schema`
  and their subtrees are excluded. Exclusion is by segment identity, not
  spelling: a concrete key containing `.`, `[`, `]`, `[]`, whitespace or
  empty text is one visible Key segment, spelled verbatim. Equal
  spellings with different segment lists are distinct rows, ordered by
  path bytes and then segment list (Key before Index, keys by bytes,
  indices numerically).

## 2. The index type and public API

`active_core::secret::{SortedPathIndex, PathEntry, PathSegment,
VisiblePath}`; `SecretProfile::path_index()` returns the index that
replaced the private `paths` map.

```rust
pub struct PathEntry { pub path: String, pub node: NodeId }
pub struct SortedPathIndex { /* private sorted Vec + accounted bytes */ }
impl SortedPathIndex {
    pub fn from_entries(entries: impl IntoIterator<Item = (String, NodeId)>) -> Self;
    pub fn lookup(&self, path: &str) -> Option<NodeId>;
    pub fn lookup_prefix<'a>(&'a self, prefix: &str)
        -> impl Iterator<Item = (&'a str, NodeId)> + 'a;
    pub fn lookup_range<'a>(&'a self, start: &str, end: &str)
        -> impl Iterator<Item = (&'a str, NodeId)> + 'a;
    pub fn iter(&self) -> impl Iterator<Item = (&str, NodeId)> + '_;
    pub fn len(&self) -> usize;
    pub fn is_empty(&self) -> bool;
    pub fn accounted_bytes(&self) -> usize;
}

pub enum PathSegment { Key(String), Index(usize) }
pub struct VisiblePath { /* private segments + spelling */ }
impl VisiblePath {
    pub fn segments(&self) -> &[PathSegment];
    pub fn path(&self) -> &str;
}
impl SecretProfile {
    pub fn path_index(&self) -> &SortedPathIndex;
    pub fn query_visible_paths(&self, value: &Value) -> Vec<VisiblePath>;
    pub fn query_visible_paths_counted(&self, value: &Value) -> (Vec<VisiblePath>, usize);
    pub fn query_visible_paths_capped(&self, value: &Value, cap: usize)
        -> Result<(Vec<VisiblePath>, usize), usize>;
    // crate-private, consumed by Item 4's planner:
    pub(crate) fn query_visible_paths_scoped_capped(
        &self, value: &Value, scope: &VisibleScope, cap: usize)
        -> Result<(Vec<VisiblePath>, usize), usize>;
}
// crate-private: All | Exact { segments, probe_spelling }
//                | LiteralPrefix { segments, probe_spelling }
```

The public seeded evaluation entry that the bench and conformance runner
use is `Engine::evaluate_seeded_expanded(&Module, &Demand) ->
Result<(Value, Module, SecretRedactor), EvalError>`; it returns the value,
the expanded module actually walked and the evaluation seeds.

`lookup`, `lookup_prefix`, `lookup_range` and `iter` return raw entry
spellings and `VisiblePath::segments`/`path` return the raw segment list
and derived spelling. A Key can be material, so these are TRUSTED-ONLY
accessors for identity, matching and counting in-process; they are never
an emission surface. Reports, errors, logs and Debug use counts or the
segment-wise redacted spelling.

`lookup` is exact byte equality (no canonicalisation, no case folding;
`arr[00]` never finds `arr[0]`). `lookup_prefix` is segment-boundary: one
trailing `.` is stripped when the stem is non-empty and does not end with
`.`; matching is the exact entry plus the `.` and `[` child ranges,
implemented as two sorted ranges plus the exact entry. `lookup_range` is
a raw byte range, start-inclusive/end-exclusive; `start >= end` is empty.
Iteration is sorted byte order. `from_entries` sorts by `(path,
NodeId.0)`, keeps the smallest NodeId per duplicate path and shrinks the
vector. Debug for the index and entry prints counts/node only; the
segment and visible-path Debug print kinds/lengths only. `PathEntry` is
32 bytes on 64-bit targets and 16 on 32-bit targets, pinned by a
compile-time assert; accounted bytes are
`entries.len() * size_of::<PathEntry>() + sum(path.len())` with
saturating arithmetic, an accounting allowance and never measured heap.

## 3. Invariant and differential

For every path the profile walk registered, `index.lookup(path)` returns
the same NodeId the walk registered (or both are absent): the index is a
pure acceleration of that walk, never a second mapping. Construction is
the one sort of the final entry set.
The conformance runner is manifest-driven: every case either executes or
is excluded for exactly one reason (parse-refused or
evaluation-refused), and `executed + excluded == total` is asserted at run time.
For an executed case the entry set is iterated once in sorted order; a
path in the narrowed oracle membership (unique visible spelling, all-Key
ident segments, arena spine resolves, not computed/profile/patch/schema
filled) is compared against an independent arena segment walk. Every
other entry is counted by exclusion class. The walk set is checked for
membership (never absent) and the query-visible set for sorted order,
segment-list uniqueness, root-freedom and entry membership. Counts are
dynamic invariants, never a frozen number of cases. The three sets are
pinned by `index_three_sets_entry_walk_query_visible` on a real module
with a let binding, a profile body, an array, a secret path and the root
entry, plus a hand-built value with dotted, bracket, `[]`, empty and
collision keys.

`active query` (`spec/query.md`) consumes this index. Exact selectors
admit by the scoped segment collision group with a charged lookup
verification probe; literal-prefix selectors admit through
`lookup_prefix` plus the unindexed scoped spelling range; no-literal-
prefix selectors use the All-scope walk only. The index is never a
second mapping: the query differential (`query_index_matches_full_walk`)
asserts that index admission and a full visible scan agree on rows, and
the index-only entries (let, profile body, schema, wildcard spellings)
admit nothing.

## 4. Secrets, budgets, redaction

Entries carry no value or secret payload. A path spelling can be material,
so every raw spelling accessor is trusted-only (see §2). The build is charged once per
profile/gas reading in the materialise class: `gas_model` adds
`profile.path_index().accounted_bytes()` to the materialise units and
recomputes dynamic/total by the live saturating formulas. The
constructor stays infallible and no gas-total refusal exists: a gas
reading whose total exceeds its finite limit is reported as-is. Refusal
remains the evaluation budget's X001-X006 channel and, in query, the
planner's own work limit.

The query-visible walk is counted as

```
visible_visits = sum over every child examination of (1 + Key.len(), Index = 1)
               + sum over returned paths of (sum of Key.len() over segments)
               + sum over returned paths of segment count
```

including excluded root metadata keys, whose subtree is not descended.
Every increment is saturating and the abort check runs after each one in
walk order (child examination, then that child's returned-row segment
addition). The capped forms return `Err(counted_lower_bound)` as soon as
the running total exceeds the cap and no partial rows; `cap = usize::MAX`
never aborts and returns the saturating total. Rows are unsorted
traversal order, with no dedup or sort inside a capped/scoped accessor.
The uncapped forms take no budget and cannot refuse.
`query_visible_paths_counted` is the All form at `cap = usize::MAX`: it
returns the same rows as `query_visible_paths` in unsorted traversal order,
with no sort or dedup inside the accessor; only `query_visible_paths`
sorts by (path bytes, segment list).

Scoped forms visit only scope-relevant nodes and count only the
examinations and returned rows they run. `Exact { segments, probe }`
descends segment-prefix partials and spelling-aligned nodes, returns only
rows whose spelling equals the probe (the collision group), does not
descend past the equal segment list, and prunes at a maximal in-range
aligned node, so a descendant of a collision spelling is not visited. `LiteralPrefix { segments, probe }`
returns the matched segment-prefix subtree in full; outside it, a
spelling-aligned node whose spelling is in the probe's exact/dot/bracket
range is returned only when maximal (no ancestor is in range), and the
walk prunes at that maximal node. Proper-prefix ancestors are descended
but never returned. Root metadata keys are examined and dropped in every
scope. The scoped cap aborts with the same saturating `Err(counted)`
bound, and rows are traversal order with no sort or dedup.

The profile walk is bounded by `WalkLimits.max_paths` (10,000,000) and
`MAX_PATH_DEPTH`; the All query-visible walk is bounded by the evaluated
value's own shape and allocates one segment list and one spelling per
visible row (scoped forms allocate only for examined alignment/partial
nodes and returned rows). The index has no truncating cap: a walk that
hits a limit sets `truncated()` and the existing fail-closed surfaces
govern. The charge is the index's `accounted_bytes()` and, for Item 4,
the caller's `visible_visits`; neither bound is a charge.

## 5. Determinism

The sorted vector's iteration order is the determinism. Two builds of the
same entry set iterate and look up identically. Entries are collected
once from the final authoritative map; the byte-order sort erases that
map's order, and no map order reaches lookup, iteration or Debug. Unicode
paths compare by UTF-8 bytes.

## 6. Bench and ceiling

The bench id is exactly `scale/value_path_index`, registered inside the
existing `scale` criterion group. The deterministic fixture is a root
`services` table of 1,000 service tables `s0`..`s999`, each with 100 leaf
fields `f0`..`f99` (leaf value the field index), except
`services.s0.f0`..`services.s9.f0` are `secret("bench-secret-<i>")`.
The document is parsed once and evaluated once outside timing through
`Engine::evaluate_seeded_expanded` with the local `index_bench_engine`,
and the profile is `SecretProfile::for_engine(expanded_module, engine,
seeds)`. Before timing, the bench asserts the entry count 101,002
(including the root), the query-visible count 101,001,
`lookup("services.s999.f99")` returns a node, `lookup_prefix("services.s1.")`
returns 101 entries and `lookup_range("services.s1", "services.s2")`
returns 11,211 entries; it also asserts zero `***SECRET***` and zero
`bench-secret-` literals in index Debug, entry Debug, iteration paths
and the redacted path list, and checks the whole non-root entry set
against an independent arena segment walk. Setup (the entry-vector
clone) is outside timing; the timed `iter_batched` region builds the
index and runs the three queries. The 50 ms median-of-5 build+sort
ceiling is measured locally with
`cargo bench -p active-core --bench eval value_path_index -- --sample-size 10`
and recorded in RELAY-STATE; the bench contains no elapsed-time
assertion, so CI relies on the CodSpeed relative threshold.

## 7. Vectors and negative controls

| ID | Pins |
|---|---|
| 0118-point-lookup | present leaf/table, array element, secret path, absent path, absent child of a scalar, `arr[00]` vs `arr[0]` |
| 0119-prefix-order | `services`, `services.`, `services..`, `items`, `items[0]`, byte range, empty range, full sorted order with `servicesx` excluded |
| 0120-secret-non-emission | two secret paths (literal and env-fed), prefix over a secret subtree, redacted-list; literals and markers absent from Debug |

Negative controls: NC-D3 makes the index Debug print a path spelling ->
0120's Debug assertions fail. NC-D5 drops the index term in `gas_model`
-> `index_materialise_charge_exact` fails at the exact movement. Restore
each and re-run green.
