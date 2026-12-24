# Changelog

All notable changes to the Active language, toolchain, and
specification. (Entries below the rename keep their original
SOLID-era names: that history is accurate as written.) Versions
follow SemVer with a unified workspace version (spec/packaging.md §1);
the `active-infinity` name is not part of this workspace (VERSIONING.md
§4 - the placeholder member was retired, and the name belongs to the
standalone Infinity codec).

## [Unreleased]

- L-P17: applied-state artifacts land as `active state record` and
  `active state show`. A record recomputes the v2 bound content hash
  from the on-disk document and the receipt's own evaluation tuple
  (budget/profile/mode/schema), verifies payload, taint, and an
  optional sender signature, then signs a canonical JSON head
  (`state_version = 2`) and sidecar. The head stores the receipt
  digest, applier kid/path, bounded 8-entry history,
  `previous_state`, the evaluation tuple, env read-set, and a
  redacted `source_name`; archives retain 8 prior generations.
  `show` verifies trust, chain, and state shape before recomputing
  staleness under the stored tuple, with exact current/stale/
  unverifiable JSON shapes and `--require-current`. Record uses an
  OS exclusive lock file (never deleted, leftover safe), the
  replace-link atomic primitive, and lock-keyed generation
  allocation. Five `.statecase` conformance bundles 0156-0160 and
  eighteen named tests land with the behavior.
  `spec/applied-state.md` is new; audit-trail, threat-model, envelope
  authority, budgets, tooling, and diagnostics documentation is
  updated. No new diagnostic code, authority, registry entry, or
  value kind is added.
- L-P33: CRDT overlays for agent fleet state land as `active overlay
  merge` and `active overlay apply` (no new crate). An overlay is an
  ordinary Active document with `overlay_version = 1`, `overlay_kind =
  "authored" | "merged"`, unique non-empty `agents` (any input order;
  canonical output sorted), and `operations` of
  `map_put`, `map_remove` (path-scoped observed-remove), `lww_set`, and
  `gset_add`, each carrying a dot `(agent, counter)`. Merge is a
  dot-keyed union to canonical source (ACI on canonical forms; a
  byte-identical no-op is the only unsigned operation); apply evaluates
  the base and the whole overlay, applies winners in the pinned
  `(identifier segment count, path, kind, agent, counter)` order, reports
  losers in a redacted conflict report, revalidates the final tree
  against the base schema, and emits redacted JSON. Secrets are
  locator-only (`secret.env("NAME")`/`secret(env.NAME)`) in overlays;
  `read-secrets` is gated per reached locator on apply; redaction uses
  the union profile and final-tree material paths. Signatures reuse the
  Ed25519 sidecar with a Strict-loaded trusted-keys `agents` map (E059
  unauthorised agent, E058 overlay shape/conflict/apply/cap, E039
  role/version-carrying or refusable identity). Overlay outputs use a
  replace-link atomic write primitive, canonical/file-identity aliasing
  checks, and roles-only IO lines. Conformance vectors 0151-0155 run on
  the `crdt` harness path. Schema is never touched: convergence is not
  correctness, and post-apply validation wins. `spec/crdt-overlays.md`
  is the normative specification.
- L-P23: exhaustive `match` lands as one expression form,
  `match <dotted-path> { "member" => expr, _ => expr }`. `match` stays a
  contextual identifier (no keyword), so existing key/identifier forms are
  unchanged. The scrutinee is resolved in lockstep through document and
  schema; an enum or all-enum `OneOf` supplies the member set; duplicate
  arms, misplaced wildcards, and missing members are refused as E055, with
  the closed thirteen-message set. Every arm is evaluated eagerly, so a
  non-selected arm's diagnostics and charges are never hidden; the selected
  arm's already-evaluated value is returned and its clone charged by the
  `Ref` rule. A secret scrutinee (structural or runtime) is refused before
  any member comparison, and a profile/patch that could rewrite the
  scrutinee, result, or arm dependency is refused conservatively as
  unstable. The static check is whole-arena and runs once per evaluation
  before schema validation, fatal in strict and resilient modes, and
  inherited by eval, active check, FFI, WASM, LSP, and schema-form
  extraction. The schema form rises to version 4 when a Match is actually
  encoded; a Match in a check predicate is source-only. Conformance vectors
  0146-0150 pin clean selection, the missing-member refusal, an eager
  non-selected-arm T001, a clean secret arm, and the secret-scrutinee
  refusal.

- L-P22: gradual typing lands as per-table contracts. A reserved
  `contract = Table { ... }` entry inside any schema table attaches an
  additional schema that projects onto the keys it declares: it never
  closes the outer table and never fills a missing key, so a passing
  document's bytes are unchanged. Validation reports `T011 contract
  violation at '<path>': <detail>` (value-free, unnamed contract), a
  nested `closed = true` inside a contract keeps T005, and parse-time
  misuse (non-table right-hand side, top-level `closed`, leaf `default`,
  duplicate or nested `contract`) is E020. Contracts conjoin across
  includes by an injective `contract_identity_key`, travel through the
  schema form (version 3), the formatter, LSP hover and docgen, and
  compatibility gains `C050 CONTRACT_RELAXED`. Vectors 0141-0145 travel
  with the surface; `active explain --from` carries the T011 and C050
  guidance, and the FFI maps T011 to the schema-fail class.

- L-P56: the multi-modal view surface lands. `active-view
  human|agent|machine` renders one source as a formatter projection, a
  canonical JSON wrapper with metadata and `content_hash`, or a canonical
  Active Infinity image; all three are projections of one evaluation and
  never change the value. The agent/machine pipeline redacts once, the
  machine image strips payloads and collapses tainted blobs, `--check`
  compares exact bytes, and `--out` publishes atomically with identity,
  link and hardlink protection. `max_view_bytes` is a fixed per-profile
  ceiling (strict 16 MiB, interactive 64 MiB, trusted 256 MiB) refusing
  X008 before a byte. The SOLID leg adds the additive
  `active_core::parse_file_recovering` (the recovering twin of
  `parse_file`, sharing one read/options/include path), vectors 0128-0132,
  the view spec sections, and the `active-view` tooling entry.

- L-P15: comprehensions now carry the bounded-iteration discipline.
  The materialised tree stays charged against the parse node cap, and a
  new static check refuses direct or indirect comprehension recursion
  with E061 before expansion and evaluation, consuming zero evaluation
  gas; the message names the nearest authored binding, replacing the
  name with `***SECRET***` when material or an untrusted secret node
  makes it unsafe. Vectors 0175 (X001 output cap) and 0176 (E061) travel
  with the check, the oracle implements the rule, and spec §2.6,
  spec/budgets.md §1c, the diagnostics catalog and the FFI parse class
  are updated.

- L-P58: `active query` reads an evaluated document with the bounded
  `active-query/v1` predicate language, two forms (positional and
  `--materialise <view> --views <path>`), a closed sidecar schema and
  in-process predicate memo, and an index-driven planner with its own
  query-work ceiling (X001, strict 100k / interactive 1M / trusted 10M).
  Winner effects are the subtree union; loser effects travel separately
  as labelled `{source, effects}` entries; unknown and spelling-collision
  rows are labelled, never guessed. Reports are canonical JSON or a
  fixed text grammar, with a failure receipt on the budget and planner
  channels. Vectors 0121-0127, `spec/query.md`, effects §2.6, the index
  cross-reference, the diagnostics X001 note and the tooling entry
  travel with the command.

- L-P42: the secret profile's capped path map is replaced by a sorted
  `SortedPathIndex` (`(path, NodeId)` entries, exact lookup, segment-boundary
  prefix/range, accounted-byte charge in the materialise class, hand-written
  Debug), with the query-visible path walk (`PathSegment`/`VisiblePath`,
  `query_visible_paths` and capped forms), a public
  `Engine::evaluate_seeded_expanded` entry, vectors 0118-0120, the index
  conformance runner and differential, and spec/index.md.

### Add: simulation command (L-P61)

`active simulate <simulation.active> <document.active>` evaluates a
document under a mock environment/include closure. Flags are
`--format text|json`, `--out`, `--budget-profile
strict|interactive|trusted`, and `--today YYYY-MM-DD`. It requires
evaluate, inspect, and (with `--out`) apply. Exit 0 emits a report;
exit 1 covers E060 stale/malformed, E048 closure/profile, E015
containment, E027 material selectors, X001-X006 budget, and I/O; exit 2
is usage. `--out` is atomic, never aliases an input, and is untouched on
refusal. Vectors 0111-0117, `spec/simulation.md`, the sandbox §2b and
effects placements, the E060 diagnostics row, and the CI `simulation`
job travel with the command.

### Add: lineage command (L-P65)

`active lineage <path> <file>` reports
the provenance of one value path as a stable JSON or text record:
winning source, replacement chain, effect set, path-scoped value hash,
and time stamp. Flags are `--format text|json`, `--history 1-8`,
`--profile`, and `--budget-profile strict|interactive|trusted`. The
record goes to stdout; diagnostics and refusals go to stderr. Exit 0 is
a record, 1 is a fatal evaluation, E053, a missing path or the X008
1 MiB ceiling, and 2 is a usage error. The final marshalled record is
capped at 1048576 bytes, profile-invariant; X008 refuses before any byte
is emitted. `spec/lineage.md`, `spec/effects.md` §2.5,
`spec/budgets.md` §2e, the X008 row in `docs/diagnostics.md`, the
tooling entry, and the eight lineage conformance bundles 0103-0110
travel with the command.

### Fix: deterministic, bounded, attribution-complete effects (L-P45 close-out)

The effect derivation now walks one sorted path order and inserts every
winner before resolving any alias, so a profile winner whose child is a
reference keeps its `came-from-profile` attribution on every run;
unresolved aliases are resolved in a deterministic fixed point and never
leave a stale `unknown`. The derivation shares one retained-byte budget
across stored records, memo entries, and loser lists, stops walking when
the cap trips, and fails closed (`"unknown"` for every path) instead of
retaining unbounded clones. A local value that displaces an include leaf
now yields the include loser with `"unknown"` effects and its redacted
source attribution, without tainting the winner. That attribution uses
the full document path for a shadow inside a table body, and an alias to
an include-provided value carries the target's `came-from-include` bit
and label.
`SecretProfile::is_redacted` treats an already-redacted text as such, so
`inspect` no longer refuses a secret whose material value is exactly the
marker. `spec/effects.md` and `docs/diagnostics.md` state that an unknown
record is reported by inspect, `why`, and the receipt; the E053 refusal
covers only a known `contains-secret` record. Each fix carries a named
test and a negative control; the four LOW findings remain filed as
follow-ups.

### Fix: secret identity redaction cost and spec (L-P51 round-4 re-review)

`SecretRedactor` caches its separator-spanning index (two or more bytes
whose ends sit on `.`/`/`/`#`), longest first, and invalidates it on
insert; `redact_identity_with` borrows the cache instead of cloning and
sorting the whole material set on every diagnostic and trace path, and
drops the per-candidate snapshot. The segment, token, and final passes are
marker-aware, so a material value that is itself a substring of the marker
(`SECRET`) can no longer corrupt an already-emitted marker. `spec/
secrets.md` now states the shipped boundary-aligned run rule and marker
opacity; a docs-contract test pins the wording and the two examples stay
pinned by the secrets suite (a cache unit test covers invalidation).

The follow-up verification round found the complement regression: material
that itself embeds the marker was split before matching. `redact_identity_with`
now runs the unsplit marker pre-pass first, and the insert-path cache
invalidation zeroizes the cached plaintext before dropping it. Tests cover
the exact, embedded, and surrounding-text forms; the pre-pass has a negative
control.

### Feature: redacted schema-only extraction (RELAY-8, L-P59)

`active_core::convert::schema_extract` builds a deterministic,
self-contained encoding of a document's schema closure for live-config
retention: schema tables, fields, arrays, constraint arguments, and
metadata only, with material expressions replaced by the secret marker.
`module_from_schema_form` rebuilds a module that `compat::compare`
accepts, so compatibility survives a restart without journaling source or
secret literals. Every node variant is encoded explicitly; an
unpreservable expression is refused. Schema text is swept at any occurrence
length (short embedded secrets included) and markers stay opaque; value
encoding and decoding carry a 256-level depth bound, and an over-wide
length refuses the form instead of writing an undecodable one. Tests pin
determinism, secret removal, the documented secret-default equality,
hostile-form refusal, depth and length bounds, and schema-less documents.
Root-schema cross-field `check` rules are retained as redacted
`(name, source)` pairs (form version 2), so a check add/remove/reword
still yields C045 after a restart; the encoder and decoder share the
entry ceiling, the schema-closure walk and value codecs carry the same
depth bound, the decoder's arena count is bounded by the remaining bytes
before allocation, and the decoder refuses a form past the size ceiling.
Compatibility gains `C048` (a schema block
appeared; informational) and `C049` (a schema block was removed;
breaking) for the schema-less transitions `compare` cannot express.

### Feature: the document envelope type (RELAY-7)

`active_core::envelope::DocumentEnvelope` (with `DocumentReceipt`,
`DocumentGas`, `DocumentSender`, and the budget report) mirrors
`spec/tool-result-envelope.md` §1: it accepts the legacy `capability` alias
on read with agreement (E033), rejects unknown top-level members (E042),
validates v2 capabilities (E042), checks the sender shape (E043), and
round-trips through its `Value` form. It carries no serde derives by
design: `Value` has no `Serialize` (the membrane), and the wire form is
the canonical Infinity binary the RPC adapter builds. Tests cover v1/v2
round-trips, the alias, shape/authority defects, a failed receipt with an
unknown bill, redacted JSON, and the closed-shape rule; each negative
control fails.

### Docs: annotate cross-object requires in generated TypeScript (SOLID-094)

A `requires` target outside the table's own object cannot be enforced by
the zod `superRefine`, so the TypeScript interface now carries a
`requires: ... (cross-object; validate at the document root)` JSDoc on
that field instead of silently marking it optional. The cross-object test
asserts the annotation; disabling it fails.

### Fix: converter round-trip correctness (SOLID-095/096/097/098)

- A non-finite quantity now exports as the tagged `$active.float` form
  rather than null (evaluation still refuses it with T001); a finite
  quantity and a real null are unchanged.
- An integer duration magnitude normalizes to milliseconds through exact
  integer arithmetic, so `2^53+1` round-trips exactly; fractional
  durations keep the f64 path.
- Schema inspection reports `truncated` and `truncated_at_depth` instead
  of silently dropping fields past depth 64 (the parser cap makes this
  reachable for hand-built arenas).
- Go names derived from digit- or underscore-leading keys are exported
  while the JSON tag keeps the wire key; Python `TypedDict`s preserve case
  and emit a `__wire_keys__` mapping for sanitized names.

Tests cover each case, and each negative control fails.

### Fix: enforce the requires biconditional in the zod contract (SOLID-094)

The zod emitter made a `requires` field optional with no conditional
rule, so a present-when-disabled field (T010) and an absent-when-enabled
field (T004) both passed. A table-level `superRefine` now computes the
trigger's enabled state with the runtime's zero/false/empty rule
(including the duration and quantity wrappers) and rejects both
directions. Dotted or cross-object targets stay annotated, as JSON Schema
does. The codegen check compiles a Bool-trigger schema and proves the two
valid shapes pass while both invalid shapes fail.

### Fix: tighten the zero-quantity condition and refuse negative duration minima (SOLID-092/093)

The `Any`/`OneOf` disabled-trigger branch now requires the quantity
wrapper's `unit` and forbids extra keys at both levels, so only an exact
zero quantity matches the disabled set. A negative plain-integer Duration
minimum is no longer clamped to 0: the static-bound reader understands
unary minus, so a negative integer or negative duration literal falls
through to the incomparable refusal (the binding targets refuse; JSON
Schema renders `not: {}`). Tests cover a zero quantity with and without a
unit, extra keys, negative and non-negative bounds.

### Fix: closed-root generated contracts carry all metadata exemptions (SOLID-091)

The validator exempts `active_mode`, `active_capabilities`, and
`active_profile` at a closed root. The JSON Schema emitter omitted
`active_profile`, and the zod strict root omitted all three, so both
rejected valid documents. The JSON Schema, the TypeScript interface, and
the zod strict root now carry all three as optional members (unless the
schema declares the same name). The closed-root test checks all three
surfaces; disabling the zod emission fails it.

### Fix: report JSON Schema composite defaults that Active cannot carry (SOLID-090)

JSON Schema object/array defaults were silently dropped while the
optional-property note was suppressed merely because a default existed.
Active's `Table` and `Array` schema nodes carry no default argument, so
the default cannot be represented; the importer now emits a W012 note
naming the property and saying the default was dropped (and that an
optional property tightens to required). Scalar defaults are still
emitted with no note. The test covers object, array, and scalar
defaults; treating a composite default as emitted fails it.

### Fix: generated Duration contracts use the wire wrapper (SOLID-089)

The TypeScript/zod generators (shared by Pulumi and CDK) emitted a
Duration as a bare integer, but the wire form is
`{"$active.duration":{"ms":N}}`. The zod leaf and the TypeScript
interface now use the wrapper, and bounds or defaults apply to the inner
`ms`. A dedicated codegen check compiles a Duration schema and proves
the wrapper is accepted while a plain number, fractional `ms`, and
out-of-range `ms` are rejected.

### Docs: name the required VS Code binaries and fail clearly when missing (SOLID-087)

The VSIX README claimed "no Rust needed" while the extension needs the
`active-lsp` language server and the `active` CLI, neither of which the
vsix bundles. The README now lists both, how to obtain them, and both
path settings. A missing CLI produces an error naming `active.cli.path`
and the install command; a language-server start failure names
`active.languageServer.path`. The editor smoke points the CLI at a
missing path and asserts the actionable text; removing the ENOENT branch
fails it.

### Fix: free callback buffers in the allocating CRT (SOLID-086)

A host on a different Windows CRT could have its callback buffer freed by
the library's `free`, corrupting the heap. The additive setters
`active_set_include_loader_with_free` and
`active_set_env_lookup_with_free` carry a per-callback
`ActiveBufferFreeFn`; `take_buffer` calls it when present and keeps the
legacy `libc::free` when null. The old setters keep their behavior with a
prominent same-CRT warning in `active.h` and `docs/FFI.md`. The cbindgen
header is regenerated (drift test green) and the export gate calls both
new functions.

A test registers a custom free for an include buffer and an env buffer,
then shows the legacy setter stays on the libc path; ignoring the host
free fails it.

### Fix: surface JSON-export failures in Kotlin, R, and OCaml (SOLID-084/085)

A null `active_value_to_json` is a failure, not an empty value. Kotlin
now throws `IllegalStateException` with the ABI error code, R raises an R
error (the existing `R_UnwindProtect` cleanup still frees the value and
module on the longjmp), and OCaml raises `Failure`. Each has a test hook
that exercises the error path, and the smokes assert it.

OCaml's owned JSON string is registered in a custom block whose finalizer
frees it if `caml_copy_string` raises, so an unwind no longer leaks it.
Elixir already failed a null export (`refused`) and already checks
`enif_alloc_resource`; R already used `R_alloc` and `R_UnwindProtect`.
The fixed Kotlin, R, and OCaml smokes pass in the Linux toolchain image.

### Fix: require the expected verdict in the WASM conformance runner (SOLID-083)

The runner compared code sets but accepted a successful envelope for a
refused case and a refused envelope for a diagnosed one. Codes stay
sorted-unique sets (the committed vectors are sets; duplicates remain
legitimate). `diagnosed` now requires `ok: true` plus matching value and
code set; `refused` requires `ok: false`, the code set, and the value
(deep-equal when `expected/<id>.json` exists, null when absent; the
shim's empty-string refusal encoding reads as null). The runner
self-checks these rules on every run, so weakening them aborts before a
case is trusted. `0097-removed-in-present` gained its expected tree (a
refused envelope can still carry the best-effort value), keeping 88/102
with 14 pinned.

### Fix: make playground sharing explicit and add no-persistence mode (SOLID-080)

Evaluation no longer writes the URL hash or localStorage. Sharing is the
explicit Share action, gated by a consent notice and a checkbox; the
button stays disabled until the notice is accepted. A No persistence
toggle (also `?nopersist=1`) disables Share and the snippet-cache writes.
A shared URL loads the source and is announced in the page.

`playground/test-browser.js` drives the real page in headless Chrome:
evaluation and secret evaluation write nothing, Share writes only after
consent, no-persistence disables both, and a shared URL announces itself.
Re-adding an automatic hash write fails the test; CI installs
playwright-core and runs it.

### Fix: refuse oversized and null-allocated Python inputs before touching memory (SOLID-081)

`_write` now checks the allocator's pointer and raises `ActiveError`
instead of writing through null. `_encode_source` checks the 4 MiB
LANG-C-003 cap before encoding (a cheap character pre-check) and again on
the encoded bytes before allocating; an oversized source is refused with
the E029 message instead of being materialised. Tests cover the empty
document, exactly at the cap, one byte over, a multibyte source between
the character and byte bounds, and a forced null allocation; removing
either check fails them.

### Fix: decode C-ABI UTF-8 with NewString in the Java and Kotlin shims (SOLID-079)

Both shims passed the core's ordinary UTF-8 to `NewStringUTF`, which
expects modified UTF-8 (CESU-8): a supplementary character (an emoji) was
misdecoded and `U+0000` could truncate the string. Both now decode UTF-8
to UTF-16 and call `NewString`, which carries both exactly; invalid UTF-8
fails closed with null. The smoke tests assert a BMP character and an
emoji round-trip. The fixed Java and Kotlin smokes pass in the Linux
toolchain image; the pre-fix shape corrupts the emoji (Java negative
control).

### Feature: make the JS package self-contained and browser-capable (SOLID-078)

The published package now carries `active_wasm.wasm`: prepack copies the
release artifact and fails if it is missing, postpack removes it, and the
`files` list includes it. The Node entry (`active.js`) keeps `fs`/`path`
and the path precedence; a new `browser.js` uses fetch only (selected by
the `browser` field), and both wrap the same `Module` class in
`active-core.js`. Tests pack the tarball and assert every required file,
then load `browser.js` with Node builtins blocked and fetch-provided
bytes; removing the wasm from `files` fails the gate.

### Feature: surface wall support and add budgeted validation to WASM (SOLID-076/077)

The shim now returns `wall_supported` on every envelope (false on
wasm32, which has no monotonic clock), and the Python binding exposes
`wall_supported()` and qualifies its budget docstring: the wall deadline
is not enforced on wasm32, while the count and size ceilings still bind.

Both bindings accept an optional budget on `check`/`validate`. A new
`active_eval_json_budget` WASM export parses the seven `Budget` fields
(a missing field or `0` is the shipped default, `"unlimited"` is the
sentinel, and an unknown/negative/non-integer field is a
`BAD_ARGUMENT` envelope) and forwards it to the engine rather than
ignoring it. Tests pin X001 on a tight node budget, the sentinel,
`BAD_ARGUMENT`, `wall_supported=false`, and the stub/type surfaces; the
shim, the TypeScript declarations, the Python stub, `docs/bindings.md`,
and `spec/budgets.md` document the surface.

### Docs: list every live lint rule in the CLI reference (SOLID-132)

`docs-site/src/reference/cli.md` said ten lint rules; `ALL_RULES` and
`RULE_CODES` now carry seventeen (L017 `interchange-self-contained`
included), and `docs/lint-rules.md` already listed all seventeen. The
reference now says seventeen and names them all. `docs_contract.rs`
pins the count and requires every rule name in both the reference and
the catalog. The gitignored Agent Handbook was corrected in place
(MSRV 1.89, seven crates and their live names, `active` commands,
`active-reviewer`, the examples test path, Docker 29.9.3, current MCP
list). The frame-cap sub-claim stays false (spec/serve.md states the
16 MiB cap), the source-literal repair-record exception was not found
in the shipped diagnostics/repair docs, and the CodSpeed blocker is
recorded resolved in BLOCKS.md.

### Fix: make the Neovim smoke execute the runtime (SOLID-131)

The smoke returned success as soon as `luac -p` passed, so a
syntax-valid module that fails at load time was never caught. It now
runs `luac` and, independently, an `nvim --headless` check that
`dofile`s the module, calls `setup`, and asserts the command registers;
the marker is read from combined output (headless nvim prints to
stderr). CI installs nvim and Lua before the smoke, so the runtime runs
there. The `status()` comment now says the first redraw spawns the CLI
processes and later redraws read the cache. Negative controls: a
syntax-valid `error("runtime-boom")` fails the new gate, while the old
short-circuit still reports a false pass.

### Fix: discard a stale VS Code status refresh (SOLID-130)

`refreshStatus` awaited three CLI calls and then painted the bar with no
staleness check, so an edit or an editor switch during the calls could
show another document's (or an older version's) state. A generation
token plus a post-await `(uri, version)` check now discards any result
that a newer refresh or a changed document has superseded, on the
success and error paths. The editor smoke drives two deterministic
interleavings (switch during refresh, edit during refresh) and fails
without the guard; the earlier result repaints a stale `11/100` then.

### Fix: free every smoke allocation on the successful paths (SOLID-129)

The Rust native smoke called `active_value_to_json` twice and freed only
the second string, and it never freed the first module before shadowing
the handle. It now calls `to_json` once, frees that pointer, and frees
both modules. The Go smoke frees both allocation sets through defers, so
every return path (including errors) releases its buffers in LIFO order
before the runtime closes. Valgrind on the Linux cdylib (with a raised
wall clock so the instrumented run can finish) reports zero definite
and zero indirect leaks after the fix; the pre-fix shape reports 83
bytes definitely lost and 12 indirectly lost.

### Test: make the binding stub and type gates check what they claim (SOLID-128)

The JS type test bound only `evaluate`; it now binds
`evaluateResilient`'s report (verdict, best-effort value, diagnostics)
and includes a `@ts-expect-error` arity/shape sensitivity check. The
Python stub test compared name sets only; it now compares parameter
names, kinds, annotations, defaults, and return annotations for every
module function and declared method, with the stub's `...` defaults
made concrete (`= None`). A deliberate default drift test proves the
gate catches a changed default. The typed-array sub-claim was checked:
`active-shim.js` does accept an `ArrayBuffer` or view in its loader
(typed in `active-shim.d.ts`), so the audit's inability to confirm it
was mistaken; the public `active.d.ts` loader takes a path string, and
no gate change was needed there.

### Test: call every export in the FFI gate (SOLID-127)

`call_every_export.c` omitted `active_set_pure`,
`active_eval_sandboxed_len`, and `active_check_sandboxed_len`, so the
gate could not catch a break in them. The file now calls all three with
their header signatures. `header_callable.rs` also parses `active.h`
and the gate and fails when the gate does not name every export, so a
future export cannot be added silently.

### Docs: ship the license files with the active crate (SOLID-126)

`active/README.md` linked `LICENSE-APACHE` and `LICENSE-MIT` relative
to the crate directory, but the files existed only at the repository
root, so the links broke inside `active/` and in a packaged crate. The
crate now ships byte-identical copies (verified by
`cargo package -p active --list`), and `docs_contract.rs` pins the
links and the copy equality.

### Fix: emit W015 once per statement (SOLID-125)

The grammar specifies one W015 per statement at the first trailing
token, but the parser warned for every skipped token (`a = 1 2 3`
produced two). The body parser now remembers the line that already
warned and resets on a new statement, so one statement yields one
W015 at its first trailing token. The test pins `a = 1 2 3` at one,
a three-token run at one, the first token's span, and one warning per
statement across lines; the old loop produced four warnings in the
same test.

### Fix: make L014 ordering total and name the scope (SOLID-124)

`depends_on` is keyed by a `HashMap`, and L014 sorted only by line, so
two scopes on the same line (typically in different included files)
ordered differently between parses. The sort is now
(file, line, column, NodeId), which is total, and the finding carries
the scope's `path` and `file` instead of nulls. The test parses a
two-include document 24 times and requires one byte-identical order;
the old sort fails it within a few parses.

### Fix: path inspection reports a table entry as required (SOLID-123)

`schema_inspect` already reported a table entry as required, but
`inspect_path`'s schema contract hardcoded `required: false`. A table
entry has no default and no `Null` alternative, and the validator's
missing-key path requires it. Both inspection surfaces now agree; the
test covers a top-level table, an array element table, the schema view,
and a defaulted scalar that stays optional. Reverting the flag fails
the path assertions.

### Fix: the repair browser evaluates with the plan's strict engine (SOLID-122)

A resilient library caller's plan is strict (the loop needs raw
diagnostics), but the browser evaluated the original document with the
caller's resilient engine, so it showed W005 fills where the plan
repaired T004. `browser_model_with` now clones the caller's engine once,
forces strict, and uses that clone for both the plan and the browser
diagnostics. The test covers strict and resilient callers and asserts
the strict code set; reverting the clone brings W005 back and fails it.

### Fix: resolve the budget before the cost model sizes nodes (SOLID-121)

A direct library caller passing an all-zero `Budget` hit the
materialization placeholder: every node reported one unit and depth 0,
so the cost model understated the cost. Zero means the shipped default
(`Budget::resolve`), never a disabled ceiling. The cost model and the
bounds pass now resolve first, and the zero-only placeholder is gone;
`UNLIMITED` still computes exact units. Unit tests cover all-zero,
partly-zero, `Budget::unlimited()`, and an explicit `UNLIMITED`
sentinel; reverting the resolution makes the all-zero test fail with
one unit instead of eight.

### Spec: state the disjunction widening exception in the table (SOLID-119)

The compatibility table said every removed disjunction branch is C042
while the prose allowed a strictly-widening replacement with equal
`closed` flags. The table row now carries the exception, and a compat
test pins both halves: a widening replacement with different closed
flags reports C046 and C042, and one with equal flags reports nothing.
The checker already implemented the rule; no code behavior changed.

### Docs: compare timestamps by epoch, never by string order (SOLID-117)

The timestamps cookbook told readers that same-format UTC stamps order
lexicographically. Active orders numbers, durations, and same-unit
quantities only: `"2024-..." < "2025-..."` is T001. The cookbook now
shows the supported pattern (an integer epoch carried beside the
pattern-checked stamp) and a duration window, states the T001 refusal,
and ships as an executable `timestamps.active` sample. `docs_site.rs`
keeps the prose fence and the sample identical and asserts the values;
`regressions.rs` pins string equality with no ordering for all four
comparison operators.

### Docs: record the trace reader authority in threat coverage (SOLID-116)

The trust split (main document trusted, includes and overlays untrusted
by default) and the L-P51 trace surface were already reconciled; the
coverage row now also states that a trace travels with the `inspect`
grant only and that `--trace-replay` needs no evaluate authority
(spec/debug.md §7.2). `docs_contract.rs` pins the trust split, the
trace surface, and the read-only grant.

### Docs: state the enforced reader-floor rule everywhere (SOLID-115)

The T007 catalog row, the `Engine.reader_version` field doc, the
`check_reader_floor` doc, the CLI `--reader-version` help, the T007
explain guidance, and the reader-floor test header still called the
floors advisory when the host declares no version. The spec and the
evaluator enforce them with the running library as the reader, so every
passage now says that. The Debug command's orphaned budget help text is
restored to its budget field, and `docs_contract.rs` pins the corrected
rule across all six surfaces.

### Docs: map every spec chapter to its tests (SOLID-113)

`docs/spec-test-matrix.md` claimed that no chapter lacked an entry while
twenty chapters (agent interchange through viz) had none. All 40
`spec/*.md` files now have a row naming the test targets that pin them,
every named target is verified to exist, and the header states the
count and the one deliberate meta row. `docs_contract.rs` now fails
when a chapter is missing a row, when the stated count drifts, or when
a named target does not resolve.

### Docs: annotate the disjunction keyword correction (SOLID-114)

Two [0.1.0] entries disagreed: one said disjunctions emit `anyOf`, a
later feature entry said `oneOf`. The current spec and the L-P25
differential entry establish `anyOf`; the older entry now carries an
inline correction instead of being silently rewritten. No v0.1.0 tag
exists to check the original code, so the note names the later evidence.

### Docs: correct the Kit A identifier and duration claims (SOLID-112)

The migration guide said a bare unresolved identifier stays a string
with W001; it evaluates to `null` with W001. The guide now says so, and
explains that YAML 1.1 reads `NO` as boolean `false`, which the import
preserves (write `false` or `"NO"` deliberately). The duration example
now uses the `$active.duration` wrapper instead of the retired bare
`{"ms": ...}` shape.

### Fix: the Kit C example is a closed schema with enum tools (SOLID-111)

`kit-c-after.active` promised a closed schema and an enum tool
whitelist in its guide and header but shipped an open `Table` and
`Array<String>`. The table is now `closed = true` and `tools` is
`Array<Enum("search", "exec")>`. A test evaluates the shipped example,
then proves an extra agent field is T005 and a non-whitelisted tool is
T003 at `agent.tools[1]`.

### Docs: correct the error catalog's retired and auto-applied entries (SOLID-110)

`secret.env` is shown with its one-string-literal form; the retired W003
row is gone (the profile layer resolves the conflict without a warning);
H003 now says the repair is auto-applied at 0.90 confidence with a
warning; H005 now says resilient mode renames the key while strict only
suggests. The multi-region cookbook no longer claims a W003 diagnostic.

### Docs: match the README to the shipped behavior (SOLID-109)

The determinism claim now lists its inputs (environment values read,
selected profile, evaluator build, budgets); the T001 example shows the
actual dimension-mismatch message instead of values; and the pressure
example uses `101Pa` (the admitted suffix) instead of `101kPa`. The
`tokens`/`FLOPS` row was already correct and stays.

### Docs: qualify the p99 and universal parse-clock claims (SOLID-108)

The performance note asserted "p99 < 50 ms" from a criterion run that
reports means; it now states the measured mean and says the p99 was not
measured in that run (the acceptance target is unchanged). The parse
budget chapter said a linear parse "never trips the clock on any
build"; it now states the measured result on the measured builds
(unoptimized, Ryzen Windows) and keeps the per-KiB guard as the general
protection.

### Fix: the formatter evaluation target skips healed input (fuzz)

The official fuzz smoke found an input the parser heals (H001
unterminated string, W011 duplicate `let`); the display formatter
canonicalised it into text that evaluated, while the original failed.
Writing surfaces refuse healed input by design (SOLID-069), so the
`formatter_eval` target and the deterministic search now skip a module
with healing diagnostics instead of comparing the display form. The
artifact is in `fuzz/corpus/formatter/`.

### Docs: correct the L010 scope and content-addressing modes (SOLID-107)

`spec/linter.md` and `docs/lint-rules.md` said L010 fires for evolution
metadata, but the rule deliberately excludes it (L006 owns evolution
metadata; the code comment and `l010_ignores_evolution_metadata` pin
it). `docs-site`'s modes table said content addressing is "rejected as
a mode mismatch" in Config, while `spec/mode.md` says it exists in both
modes. Both docs now match the code: L010 covers content-addressed
values and capability declarations; content addressing exists in both
modes.

### Docs: scope the zero-means-default rule to library bounds (SOLID-106)

`spec/budgets.md` said a zero field means the shipped default while
another passage equated `UNLIMITED` with a CLI `--max-wall-ms 0`. The
CLI's zero spelling is deliberate and load-bearing: only a flag can be
absent, so the CLI maps an absent flag to the default and an explicit
`0` to the sentinel; the library struct has no absent state, so a zero
field resolves to the default. The chapter now names the scope
explicitly (library field vs CLI flag vs FFI, which has no unlimited)
and keeps the existing code and `UNLIMITED` value.

### Fix: import field names stay unique after renames and stringification (SOLID-104, SOLID-105)

The JSON Schema importer's contextual `schema` → `schema_` rename ran
after uniqueness allocation, so a property already named `schema_` was
overwritten (or the renamed field collided). The rename now joins the
same `disambiguate` allocation, keeping the pre-existing `schema_` and
emitting the renamed field as `schema__1` (or the next free suffix). The
YAML importer stringified non-string keys into a map with overwrite, so
numeric `1` and string `"1"` lost a value; stringified keys now share a
`taken` set and the second is suffixed with a W007 collision note. The
ported yaml-test M5DY case (two sequence keys stringified to `key`) now
keeps both values; its expectation and manifest note count are updated.

### Fix: L011 sees let-bound and sibling-relative self `requires` (SOLID-103)

`literal_text` read only a direct string literal, so a `let`-bound
`requires` target was invisible to L011; the self check compared only
the full field path, so `requires = "tls"` on `server.tls` passed. The
resolver now follows `Ref`/`Ident` bindings (depth-capped) and the self
check resolves the sibling-relative spelling. Tests cover direct,
let-bound, and sibling-relative self targets, plus a let-bound target
to another field.

### Fix: L017 is a configurable lint rule (SOLID-102)

L017 (`interchange-self-contained`) ran by default but was missing from
`ALL_RULES` and `RULE_CODES`, so the config machinery could not name it:
`disable` and `[severity]` refused the rule. It is now registered after
L016 (the numeric order), documented in `docs/lint-rules.md` and
`spec/linter.md`, and tested for the default, disabled, warning-severity,
and unknown-name cases.

### Fix: the formatter refuses host-built values beyond a depth guard (SOLID-101)

`render_expr` recursed without a depth limit, so a host-built arena (not
bounded by the parser's ceilings) could overflow the stack. The
formatter now tracks render depth and refuses past 256 levels with
`UnrenderableReference` (the parser caps expression and block nesting at
64 each, so a parsed document never reaches it); values beyond the
parser's 64-level expression ceiling are still refused by the existing
reparse check. Tests build a 300-deep host module (refused) and a
50-deep one (renders).

### Fix: schema metadata strings containing `${` round-trip (SOLID-099)

The formatter emitted schema metadata strings (deprecated reasons, enum
values, versions) as double-quoted text with the ordinary escape, which
does not escape `${`. A single-quoted metadata string with a literal
`${` therefore formatted to invalid source (the lexer reads the opener
as interpolation and the schema argument filter refuses it). The
schema-string emitter now uses the single-quoted literal form (escaping
`'`, `\`, and control characters) whenever the text contains `${`;
values keep the interpolation-aware double-quoted form. A round-trip
test covers a deprecated reason and an enum value, including a second
format for the fixed point.

### Fix: formatter evaluation checks fail visibly, and non-convergence refuses (SOLID-071, SOLID-100)

The `formatter_eval` fuzz target compared values only when both
evaluations succeeded, so a formatter that broke evaluation passed. It
(and the deterministic search) now fails when the input evaluates and
the formatted output does not, or the reverse; both failing stays
accepted as invalid-either-way. `stabilize` exhausted its 16 passes and
returned `Ok` with unstable text; exhaustion is now
`FormatError::DidNotConverge`, refused by `try_format` and mapped by
the FFI. The display form falls back to the authored bytes. A unit test
exercises the exhaustion branch with a zero-pass limit.

### Fix: underscores are refused in the fractional part (SOLID-070)

The lexer stripped `_` anywhere in a numeric token, so `1.2_3` parsed as
1.23 even though `spec/grammar.md` §1.5 allows separators only in the
integer part. The lexer now accepts them in the integer part and emits
E002 at an underscore in the fraction; `1_2.3` stays valid, while
`1._3` (the dot is the operator) is still refused as syntax. Tests
cover both.

### Fix: every format path shares the "never heal" gate (SOLID-069)

`try_format` checked output stability but not whether the input only
parsed after a repair, so the FFI `active_format` and the LSP style
conversion could format healed input while the CLI refused it. The gate
now lives in `try_format` (`FormatError::HealingRequired`), the FFI maps
it to `ACTIVE_ERR_PARSE`, and the new variant is part of the public
error enum. Tests cover the core refusal, a clean module, and the FFI
path.

### Fix: the agent-kit leak scan reads the full output (SOLID-074)

The eval loop scanned `json.dumps(r)`, which held only the last 300
characters for display, so a secret early in a long log passed. The
scan now reads the full stdout+stderr (`output_leaks`); only the tail is
kept for the report. Tests cover an early `hunter2`, an early API key,
clean output, and the full-output scan behind `run_loop`.

### Fix: every schema argument slot has a dependency edge (SOLID-067)

The graph connected only `min`/`max`/`min_len`/`max_len`/`pattern`/
`default` on a schema field, so a computed `format`, `description`,
`descriptions`, `requires`, `media_type`, `max_size`, or OneOf branch
was invisible to impact/why/ordering. Every slot that can hold an
expression now has its edge, and each OneOf branch links to its field.
A graph test covers every slot.

### Fix: the CI Monte Carlo expectation is configured, not self-derived (SOLID-050)

The reference differential computed its expected MC count from the dump
it was checking (`MC=$(wc -l < mc-a.jsonl)`), so an empty or short dump
passed. The workflow now configures `MC_CASES: "300"`, generates that
many, and asserts the dump against it with `--expect-mc`. A new
`conformance/evidence/ci_mc_expectation.py` guard runs in the
Conformance job and fails if the expectation is derived from the dump
again.

### Fix: cache writes and generator execution require `apply` (SOLID-047, SOLID-048)

The command-to-authority table granted `apply` for a proposal's
output/receipt and for eval's store/envelope/audit-trail, but not for
`propose --generator` (which spawns a shell) or `eval --cache` (which
writes cache entries and a key file). Both now require `apply`;
Inspect-only or Evaluate-only authority is refused with E049 before any
generator runs or cache directory is created. The cache-key test now
holds `apply` and proves that a narrower held set writes its own entry.

### Fix: cap Oracle check diagnostics at 1,024 with W019 (SOLID-060)

The Oracle emitted every failed check's T009, while Rust caps the list
at 1,024 and appends one W019. The Oracle now matches: 1,024 T009
records, then a single W019 at the truncating rule's span; exactly
1,024 failures emit no notice. Oracle tests cover 1,024 and 1,025.

### Fix: a v1 envelope's capability set is E042 on both gates (SOLID-062)

The source gate refused a v1 envelope carrying `capabilities` with
E042, while the post-evaluation gate used E033; the Oracle matched the
source gate. The post-evaluation gate now splits the v1 rule: a
capability set is E042 (the capability-shape defect the catalog assigns
to E042 on both sides of the walk), while receipt/sender remain E033.
Conformance 0102 and the envelope-gate tests pin both.

### Fix: a material profile selector is refused (SOLID-057)

The Oracle accepted a secret-derived `active_profile` selector and used
it to choose a configuration, while Rust refuses with E027. The
profile application and the bound-hash selector now refuse a selector
that is a Secret or lies in a secret locator's reach, at the selector
value node (the same span and message Rust uses). A plain string equal
to a secret is not material at this path in Rust: it stays selectable
and is redacted on export, and the Oracle now matches. Conformance case
0101 and Oracle tests cover both forms.

### Fix: include merge compares composites structurally; alias binds the root (SOLID-055, SOLID-056)

The Oracle compared two includes' values with a literal-only helper, so
equal arrays raised a false E046 (a scalar, array, or shape
disagreement is the real conflict rule). It now compares arrays
element-wise and tables key-wise; a secret or computed node stays
unequal, so material cannot become an include-merge oracle. An
`include ... as alias` bound the identifier to a wrapper table, so
`alias.field` was unresolved while `alias.alias.field` existed; the
binding now reaches the included root (the exported tree still nests
the root under the alias key, and a local table of the same name is the
merge target). Conformance cases 0099/0100 and Oracle tests cover one
alias, two aliases, a local-table collision, and equal/different
arrays, tables, and durations. The included-schema first-wins rule was
checked against Rust and is correct.

### Fix: schema argument expressions resolve against the root (SOLID-054)

The Oracle propagated the document root scope only to `check`
expressions; a `default`, bound, or other schema argument that read a
root key was unresolved (W001) where Rust resolved it. Every schema
argument expression (fields, nested tables, arrays, and OneOf branches)
now receives the root scope, with nearer scopes preserved. Conformance
case 0098 pins a `min = floor` bound; Oracle tests cover a default
expression and an unresolved name.

### Fix: `removed_in` uses the document version and actual presence (SOLID-053)

The Oracle's T008 used the reader version and refused every schema
field with an expired `removed_in` whether or not it was on the wire;
Rust rendered the field path twice (`old.old`). Both now follow
`spec/schema-evolution.md` §1: the DOCUMENT schema version governs,
only a present field is refused, and the diagnostic names the field
path. Conformance case 0097 and Rust/Oracle edge tests cover a future
removal, an absent field, a document with no version, nested and array
paths, and a patch-inserted field. The Oracle's schema parser also
accepts the `<`/`>` brackets of `Array<T>` (its lexer classifies them
as comparison operators), which the nested vector needs.

### Fix: material operands never compare (SOLID-049 review)

Structural equality made a composite comparison over a plaintext copy of
a secret observable: `holder == { v = "guess" }` exported `true` while
the copy itself was redacted. `==`/`!=` now classify both operands with
the merge's material model (`redact_operand`) and compare as never equal
when either is material, in the walk and in the constraint
re-evaluator; a comparison inside a secret locator still computes the
secret's text. The Python Oracle mirrors the rule (its material Boolean
is redacted on export, P37-N2). The spec states the schema-`check`
composite exception, the mismatched-kind `!=` result, and the Blob rule;
conformance case 0096 adds array-order and composite-`!=` evidence, and
the regression test pins mismatched-kind `!=`.

### Fix: a non-cone demand announces its whole-document fallback (SOLID-044)

`evaluate_demanded` silently replaced an indexed path, a top-level
binding name, a malformed path, or a missing key with a whole-document
run, so the caller could not learn which spellings the cone resolver
accepts. The fallback stays (the projection is identical), and the run
now carries W020 naming the spelling and the reason. W020 is
informational, like W018, so a valid projection keeps exit status 0;
`eval --path` and `inspect --path` print it on stderr. Tests cover
indexed, nested-indexed, binding, malformed, and missing-key paths, the
plain dotted path that stays a cone, and the CLI surfaces.

### Fix: `requires` trigger resolution is presence-first in the cone (SOLID-138)

`requires_target_materialised` checked every candidate spelling with
`.any()` while `requires_enabled` read the sibling and fell back to the
root. A cone that evaluated the root spelling but not the authoritative
sibling could read a disabled trigger and emit a false T010. Both sides
now share one resolution: the sibling spelling is authoritative when
present (even when disabled), the document root is the fallback only
when the sibling is absent, and the cone skips the conditional honestly
when the sibling was not evaluated. An `.any()` in the cone can no
longer stand in for the trigger. Tests pin sibling-beats-root,
root-fallback, and cone/full agreement.

### Fix: formatter display text stays parseable at the nesting bound (fuzz)

`fmt::format` returned the canonical text even when the fixed-point loop
found it did not re-parse, so a valid document whose expression sits at
the parser's nesting bound (a 63-`!` chain over an `env.X ?: default`)
was displayed as invalid source; the `formatter_eval` libFuzzer target
caught it. The display form now falls back to the authored bytes when
canonicalization cannot be trusted, matching the existing W015 fallback;
`try_format` still refuses with `OutputDoesNotParse`, so a writing
surface never persists the invalid text. The minimized input is in
`fuzz/corpus/formatter/` and a deterministic regression pins both
styles.

### Docs: one v1/v2 result-binding and receipt story (SOLID-040)

`spec/rpc-interop.md` stated the v1 payload-only `result` rule as if it
were universal. It now scopes the rule to v1 and states the v2 binding
(payload + schema version + profile + resolved budget + mode +
capability, `envelope::bound_content_hash`), matching the interchange
profile. The v2 example receipt in `spec/tool-result-envelope.md` showed
only outcome/result/mode; it now carries the full clean receipt
(diagnostics, schema version, mode, all seven resolved budget limits),
explains that `profile` appears when the receiver selects a document
profile, and is pinned as `examples/agent-interchange/tool-result-v2.active`
by `agent_interchange.rs` (including a recomputation of the bound hash).
A review round corrected the selector story: an interchange document
cannot *declare* a profile (E036), while a root `active_profile` selects
one and must be repeated in the receipt; the example writes the v2
`profile` spelling, and the test pins the clean diagnostics array. The
hash algorithm (SHA-256 for `result`) and the typed duration/quantity
wrappers are unchanged.

### Fix: `==`/`!=` are structural for arrays and tables (SOLID-038, SOLID-049)

`value_eq` had no `Array`/`Table` arms, so every composite compared false
even though the spec promised structural equality. Arrays now compare
element-wise in order; tables compare their key sets and the value at
each key, independent of insertion order (the same order-insensitive
identity `content_hash` gives). The comparison walks an explicit worklist,
so a deeply nested value cannot exhaust the call stack. The Python Oracle
mirrors the rule and conformance case 0096 pins both.

The same change corrects the spec's non-finite contradiction: a literal
that parses to `inf`/`nan` is E023 at parse, an arithmetic or quantity
result that overflows or is NaN is T001, and a resilient coercion that
would produce one is T002. The JSON export's `{"$active.float": ...}` tag
is defense in depth for a host-held value only; it is not a value source
or an alternate spelling, and a NaN is not reachable through evaluation.

### Docs: publishing is non-atomic; half-shipped tag recovery (SOLID-037)

`spec/packaging.md` admitted a missing trusted-publisher entry fails the
publish after earlier crates shipped, then claimed a tag "cannot be
half-shipped". Publishing is sequential and immutable, so it can. The
chapter now says the release is not atomic and adds the recovery
procedure: detect the published subset, publish only the missing crates
in dependency order (the workflow loop is not idempotent, so a completion
run targets the missing crates), or yank the shipped crates and publish a
new patch version in a fresh tag (a yank withdraws the version but does
not free it).

### Docs: content hashes prove the redacted projection, not secrets (SOLID-036)

The threat model claimed content hashes protected "what deploys must be
what was reviewed" without qualification. `content_hash` is over the
canonical redacted form, so a secret rotation, addition, or removal
leaves it unchanged. Asset 2 now states that split: a non-secret change
changes the hash; secret material does not; no unredacted hash is
defined, so secrets never enter hash inputs; overlay signatures bind the
sender and the same redacted content identity. This matches
`spec/reproducibility.md` §3.

### Docs: threat model states schema-injected values and trace coverage (SOLID-035, SOLID-116)

The schema-author trust row said schemas "never inject values", but
resilient mode injects the defaults a schema declares and applies
declared renames/coercions, all visible in the output and redacted when
material; strict mode injects nothing. The row (and the generated-bindings
row) now says a schema injects only the values it declares. The summary's
blanket "documents are untrusted" now matches the model: the main
document is trusted (the caller invoked the toolchain), includes and
overlays are untrusted unless signed or reviewed, and every document
stays hermetic and budgeted. The coverage doc's "no tracing framework"
claim is replaced by the L-P51 trace surface (`debug.rs`) and its
redaction tests; the "schemas never inject" coverage row is corrected
too.

### Docs: sandbox determinism qualified by the wall budget (SOLID-034)

`spec/sandbox.md` said a sandboxed evaluation reads no clock and promised
byte-identical results, but the caller's wall budget still applies, so
under load the same closure/config can be refused with X002. The opening
now says the ambient clock is not a value input while the wall budget is
the only clock use; §3 promises byte-identical value bytes, diagnostics,
and content hash for a run that is not wall-refused and states that the
refusal decision is timing-dependent; §4 notes X002 under load, the zero
→ shipped-default rule, and the `UNLIMITED` sentinel.

### Docs: audit-trail fatal-attempt rule and replay inputs corrected (SOLID-033, SOLID-120)

`spec/audit-trail.md` said both that every evaluation attempt is audited
(parse/budget included) and that fatal engine errors carry no audit trail.
The code audits them (`write_failed_parse_audit` for parse failures,
`write_audit_trail` with `failure_class = "budget"`/`"other"` on the eval
error path), so the exempting sentence is replaced with the actual rule:
a fatal attempt writes the audit with its code(s), failure class,
`result = null`, and no payload. The replay recipe now lists every
determinism input — source, budget, profile, mode, parse flags,
environment, evaluator build, and engine configuration — and states that a
different environment or build is not guaranteed to reproduce the hash.

### Docs: partial-eval and interchange agree on indexed demand paths (SOLID-032)

`spec/partial-eval.md` §1 said `--path` used the dotted/index path language
and that unknown/malformed paths fail closed, which read as indexed paths
being cone-resolvable. The interchange profile (§4b) and the code say an
indexed path or a top-level `let` name keeps the pre-L-P40 whole-document
walk (the projection is still correct; cost and charge are whole-document).
§1 now states that split explicitly, matching the interchange profile and
`cone_closure`/`demand_closure`; unknown and malformed paths still fail
closed. The limitation section already described the fallback.

### Audit: sandbox closure IDs are keyed per process (SOLID-031)

The closure id hashed raw env values with an unkeyed BLAKE3 domain
`active-sandbox-closure/v1`, so a logged id was an offline oracle: a
guessed low-entropy secret could be confirmed by recomputing the hash.
The id is now a keyed BLAKE3 (domain `/v2`) with a per-process 256-bit
key from OS randomness that is never logged (clock/pid/address fallback
when randomness is unavailable). Ids stay stable within a process for
memo/dedup and host equality logs, and differ across processes; nothing in
the shipped surfaces persists them. Tests recompute the old unkeyed
commitment and assert it no longer matches; the negative control restores
the unkeyed hash and fails. Normative: `spec/sandbox.md` §1.

### Audit: JNI throws on a failed native check (SOLID-030)

`nativeCheck` returned an empty diagnostic array when `active_check`
returned NULL (or the handle was zero), so a native failure looked like a
clean document. It now throws `ActiveException` with the thread's
`active_last_error` code (or a generic native-failure message when no code
is set) and never returns an empty array on that path; a non-NULL set with
zero diagnostics is still the clean result. A test hook exercises the
failure path; the JDK 21 smoke asserts the exception, and the pre-fix
binding fails that assertion (empty array).

### Audit: playground evaluates in a Worker with a timeout (SOLID-028, SOLID-029)

The shim exported only through CommonJS or `window`, so it could not load
in a Worker; it now also exports onto `self` (Worker first-class, page
`window` wins when both exist). The playground moved evaluation and hashing
into `worker.js`: requests carry ids, the Evaluate button is disabled while
a run is in flight, only the latest run renders, a 15 s timeout terminates
the Worker with a clear message, and a Worker load failure surfaces instead
of hanging. Hash-addressed share links verify through the Worker too.
Browser-verified with Playwright: fast/failing/two-quick evaluations, UI
timer firing during a 1 s heavy run, Worker-load failure, share-link
reopen, and tampered-link refusal.

### Audit: Elixir NIF routes handles through an owner-thread broker (SOLID-027)

The Elixir NIF created a shareable resource and called `active_check` /
`active_eval` directly from BEAM scheduler threads, while the resource
destructor freed the handle on an arbitrary GC thread; the C handle is
single-thread confined. Every native handle operation (parse, check,
eval, free) now runs on one dedicated broker thread. NIF calls enqueue a
job, wait for the broker, and build Erlang terms from plain C copies; the
destructor enqueues a free instead of freeing on the GC thread; unload
stops and joins the broker. A test-only `owner_token/0` lets the smoke
assert that every call executes on the broker thread, and the smoke adds
concurrent and resource-churn coverage. Verified in the all-toolchains
container (Elixir 1.14/OTP 25); the pre-fix NIF lacks `owner_token` and
fails the smoke.

### Audit: Java binding enforces creating-thread confinement (SOLID-026)

The Java binding freed the module from a `Cleaner` action (a different
thread) and allowed sequential cross-thread calls, violating the C ABI's
single-thread handle confinement. Every public method now records and
checks the creating thread and throws `IllegalStateException` from any
other thread, including `close()`; `close()` frees directly on the owner
and is idempotent. The Cleaner fallback is removed because the native
free is not thread-safe, so callers must close explicitly on the creating
thread (documented in the binding README/SPEC). Verified with the JDK 21
smoke in the all-toolchains container (`thread confinement ok`); the
pre-fix binding failed the same test.

### Audit: WASM validates the out_len slot against the live registry (SOLID-025)

Every WASM eval export wrote the envelope length through `out_len` after
checking only for null, so a stale, too-small, misaligned, or freed host
pointer could clobber unrelated linear memory. The exports now require
`out_len` to name a writable `usize` inside a live `active_alloc` buffer
(same registry discipline as `src_ptr`); a bad slot returns null with no
write. The check uses the platform `usize` width/alignment (4 on wasm32)
and allows aliasing the source buffer when it has room. Native tests
allocate the slot through `active_alloc`, matching the documented
contract; docs: `active-wasm` ABI comment and `docs/bindings.md`.

### Audit: FFI rejects the unlimited wall sentinel in trusted mode (SOLID-024)

`apply_budget`'s trusted branch short-circuited the tighten check, so
`max_wall_ms = u64::MAX` (the library's `eval::UNLIMITED` sentinel) was
accepted as an effectively unlimited clock although the struct doc says it
is rejected and `spec/budgets.md` states the C boundary has no
"unlimited". The sentinel is now refused explicitly in both modes before
the trusted branch; trusted mode still raises the wall clock to a concrete
value. `docs/FFI.md` previously documented `u64::MAX` as the way to
disable the wall clock; it now matches the spec and the code (old text:
"setting it to `u64::MAX` is the explicit way to disable that one limit";
new: the sentinel is rejected at this boundary in both modes).

### Audit: compat reports `requires` and deprecation changes (SOLID-023)

The compatibility checker ignored `requires` and `deprecated`. A new
`requires` condition (or a retargeted trigger) now reports C042: it
narrows applicability and can refuse documents that previously validated;
removing one is a widening and stays silent. A deprecation note added,
removed, or reworded reports **C047** at info severity (old documents
still validate), so removing a migration window is visible without being
called breaking. `expr_signature` canonicalises the trigger (cycle-safe).
Normative: `spec/schema-evolution.md`; `docs/diagnostics.md` C047.

### Audit: compat compares duration and quantity bounds by value (SOLID-022)

The compatibility checker recognised only Int/Float literal bounds, so
`min = 5s` and `min = 10s` were both "computed" and compared equal: a
tightening evaded C042. Duration literals now resolve to canonical
milliseconds and static quantity literals to their canonical value, so
tighten/loosen/same are distinguished by value; a literal and a duration
with the same value compare equal. Truly dynamic bounds keep the
conservative computedness rule. Normative: `spec/schema-evolution.md`.

### Audit: JSON Schema import no longer widens false or type arrays (SOLID-021)

A boolean `false` schema (accepts nothing) and a `type` array were both
approximated as `Any`, inverting or widening the contract. `false` and a
non-object root `type` now refuse the import (Active has no empty type);
`true` stays `Any`; a `type` array becomes `OneOf` of its members sharing
the object's other keywords, with unknown members noted W012 and skipped
and an empty/fully-unknown array refused. A non-string/non-array `type`
is a hard error. Normative: `spec/converters.md` §4.

### Audit: import validates quantity units (SOLID-020)

A foreign-format quantity wrapper's `unit` was concatenated into emitted
Active source as raw text, so a newline could inject statements. Import
now validates the unit against the parser's single admitted table
(`ADMITTED_UNIT_SUFFIXES`, shared with the lexer) and emits the canonical
`Unit::suffix`, never the input text. Any other unit is **E054**; the CLI
import exits nonzero and withholds the source. No historical exemption:
every admitted suffix still imports, unitless values are unchanged, and
a nested invalid quantity becomes `null` with the diagnostic. Normative:
`spec/converters.md` §2; `docs/diagnostics.md` E054.

### Audit: graph path reconstruction reuses one label map (SOLID-019)

`shortest_path` mapped each reconstructed element through `node_label`,
rebuilding the O(V) label map per element (O(L·V)); the renderers were
fixed with SOLID-014. It now builds one map per query and reuses it, so
the renderers and path reconstruction are O(V + E) / O(V + path). No map
is cached across queries. A test-only build counter pins one build per
query; the negative control restored the per-element call and counted
one build per path element. Normative: `spec/graph.md` §1.

### Audit: enum dedup keys are unambiguous (SOLID-016)

`OneOf` branch dedup keyed enums by their display label, which joins
members with `, `; `Enum("a","b")` and `Enum("a, b")` therefore collapsed
into one branch and the second enum's values were refused. `branch_key`
now uses a type key that quotes and escapes each enum member, so
distinct member lists stay distinct while genuinely identical enums
still dedup. The human-readable label is unchanged. Normative:
`spec/grammar.md` §2.10.

### Audit: `expr_signature` terminates on `Ref` cycles (SOLID-015)

Bindings resolve in parse order, so `let a = b` before `let b = a`
leaves both as `Ref`s and the graph records a back-edge. The schema
branch-signature walk recursed through `Ref` without a guard and
overflowed the stack on that document. It now carries a path-based
visited set and a 256-level depth cap; a cycle or an over-deep chain is
reported as opaque (`=?#id` in the branch key, `opaque` in
compatibility) instead of crashing.

### Audit: graph labels redact material names (SOLID-014)

Graph labels and impact/why paths are redacted at construction
(`graph::label_map`), so a material binding name or path segment renders
the marker in text, JSON, Mermaid, and DOT alike; a material node keeps
its edges. The CLI text renderer builds one redacted map with its
env-aware material profile and reuses it, which also removes the
per-node rebuild behind SOLID-019. Normative: `spec/graph.md` §1.

### Audit: IR Debug output redacts secret literals (SOLID-013)

`Module`'s `Debug` now collects the static `secret(...)` literals from
the arena (locator subtrees, `Ref`/`Ident` chains) and renders every
field through identity redaction, so arena literals, binding and profile
names, comments, diagnostics, and the authored `source_text` no longer
reach logs or panic messages verbatim. A document without secrets keeps
the normal dump; non-material literals still print. `Value::Secret`
already printed `Secret(***)`. Role-dependent redaction lives at the
module boundary because a standalone `Node` cannot tell a literal is a
locator. Normative: `spec/secrets.md` §3.

### Audit: parse diagnostics redact secret identifiers (SOLID-012)

Parse messages that name an authored identifier (duplicate profile,
duplicate check, unknown schema type, unknown tag) are now redacted
against the static `secret(...)` literals collected from the recovered
document, includes included. The redaction covers the message, path, and
repair text with the shared identity rule, so a one- to three-byte secret
identifier is hidden while a benign identifier still names the problem.
A runtime `secret.env(...)` value is unknowable before evaluation.
Normative: `spec/secrets.md` §3.

### Audit: generated defaults redact material keys (SOLID-011)

Schema generators now treat an object default's keys as copies, not just
its values. A key-only material default is emitted with the key replaced
by the identity marker (JSON Schema/OpenAPI), while a value-material
default keeps the established omission policy; Terraform still refuses
and Zod still keeps the field optional. Nested keys are redacted at any
depth, empty and benign objects are unchanged. Normative:
`spec/converters.md` §7.

### Audit: schema inspect redacts identity fields (SOLID-009)

The INSPECT v2 document now redacts each entry's `path` and `name` with
`SecretProfile::redact_identity`, so a schema field name or path segment
that equals a material value (including a one- to three-byte secret)
renders the marker. `kind`, `type`, and `required` stay structural and
queryable; a path with no material text is unchanged. Normative:
`spec/secrets.md` §3.

### Audit: lint JSON redacts short identities (SOLID-008)

The `lint --format json` report now redacts the structured `path` as well
as the message, and identity redaction catches one- to three-byte
material values: `.`, `/`, and `#` delimit segments and alphanumeric runs
form tokens, each exact-matched at any length, so `'ab'` is redacted
while `banana` stays intact. The rule lives once in
`SecretProfile::redact_identity` and the trace renderer uses it too.
SARIF carries no path field and is unchanged. Normative:
`spec/secrets.md` §3.

### Audit: validation reads the post-patch root for `requires` (SOLID-007)

Schema validation's `requires` root fallback now reads the evaluated tree
after patches, so a patch that enables or disables a root trigger changes
the T004/T010 outcome exactly as an authored value would. The pre-patch
arena map is still read for schema-owned arguments (bounds, defaults,
a computed target), matching the full evaluation; when no patch ran the
validator borrows the map entry at no cost. Normative:
`spec/validation.md` §5.

### Audit: cone validation includes `requires` triggers (SOLID-005)

A demand (cone) evaluation materialises the document field a literal
`requires` target names — the sibling-relative spelling, the
root-absolute spelling, and that field's own `requires` chain — so cone
validation emits the same T004/T010 diagnostics as a full evaluation.
Before this, the trigger value sat outside the cone and
`requires_target_materialised` skipped T010, letting a cone accept a
document the full run refuses. Computed targets (`requires = env("T")`)
remain runtime-only. Normative: `spec/partial-eval.md` §1.

### Audit: v1 envelope downgrade cannot shed a narrowed grant (SOLID-004)

A Data-mode source that declares a narrower `capabilities` set and then
patches its evaluated envelope to strip `capabilities`/`receipt`/`sender`
and rewrite `version` to 1.x is now refused with **E049**
(`capabilities were removed after evaluation`). A v1 envelope carries no
grant and can only confer the receiver's held set, so accepting the
downgrade would re-grant everything the receiver holds at the next hop.
A v1 envelope whose held set equals the grant is still accepted, and a
v1 envelope that still carries a v2 field remains **E033** by shape.
Normative: `spec/tool-result-envelope.md` §1.1b.

### Audit: Oracle patch parity (SOLID-058, SOLID-059)

The reference interpreter now matches the Rust patcher. A `@patch` whose
path is blocked by a scalar or whose array index is out of bounds warns
**W004** and leaves the tree unchanged (Rust's staged rollback), instead
of raising E019. `envelope` is no longer document metadata, so an
envelope patch is applied and the post-evaluation envelope contract runs
on the patched tree; the v1 downgrade refuses **E049**, and the result
hash is bound only for a clean outcome, matching Rust. Conformance
vectors 0092-0095 cover the downgrade refusal, blocked and valid sets,
and a valid envelope patch. The Oracle differential agrees on every
leg (95/95), and the former P37-N3 gap block is retired. Normative:
`spec/grammar.md` §2.9.

### L-P64: gas metering (deterministic cost semantics)

`active budget explain` now carries a `gas` object: one DP unit, the
parse-per-byte / resolve-per-edge / materialise-per-value table, a
deterministic total, the effective ceiling, and a bounded top-256 bill
whose rows plus `parse`, `resolve`, `dynamic`, and `other` sum to the
total. Gas is a reading of the shipped cost model and accountant, not a
second budget; wall clock is never a term. X001-X006 overruns carry the
same object in the eval failure receipt (with `overrun`, `limit_field`,
the tripped `limit`, a static-materialise flag, and a `bill` of
`"unknown"` because a failed run returns no runtime seeds), and success
envelopes carry it in the v2 receipt, built from the full runtime
profile and the expanded module. Surfaces without the complete runtime
profile omit the member rather than emit a leaky bill. Normative:
`spec/budgets.md` §2d,
`spec/tool-result-envelope.md` §1.1; docs: `docs/tooling.md` budget
explain. No new diagnostic code, no version bump.

### L-P45: env/secret/include/profile effects

Evaluation now records a closed four-effect set per value path -
`reads-env`, `contains-secret`, `came-from-include`,
`came-from-profile` - as a companion `EffectMap` beside the layer and
merge provenance maps; the `Value` type and the hashed canonical form
are unchanged. Derivation unions effects; a merged value carries the
winner's effects, with profile/base losers resolved post-hoc and
include losers retained as `"unknown"` with their source attribution
for `why`. Truncation and unresolvable winners are `"unknown"`, never
empty. `inspect --path` gains an `effects` object and the v2 receipt
carries the result's effect set; the inspect boundary refuses an
unredacted `contains-secret` value with **E053**. Normative:
`spec/effects.md`; docs: `docs/tooling.md` Inspector,
`docs/diagnostics.md` E053. The derivation covers profile-only paths,
patch-owned paths, env-default/secret-locator/blob children, profile
container inheritance, and agreed merges; labels are redacted through
the runtime profile; details and the map are byte-bounded; a
same-priority loser is `unknown`. `why` evaluates resiliently and needs
`evaluate`; a failed envelope's receipt reports `effects: "unknown"`.
No workspace version bump.

### L-P51: recorded, content-addressed debug traces

`active debug --trace <file>` records a full evaluation walk into an
L-T06 envelope v2: the shipped secret-safe steps plus the evaluation
identity inputs (source address, environment names, profile, mode, and
the resolved budget), each entry carrying the L-P30 node identity. The
trace is addressed by `sha256:` over its canonical redacted JSON, so a
session is shareable by hash; `--trace-replay --expect sha256:...`
loads a trace, verifies the address (payload, `result`, receipt, and
pin), and answers from the record without re-evaluating. `world(i)` is
the prefix of the recorded steps through cursor `i`; the fixed query
set is `--at <selector>` (including `taint:<path>`), `--at code:<CODE>`,
`--back N`, and `--forward N`, all through the shipped breakpoint
matcher. The recorded step array is charged against a new
`max_trace_bytes` bound (strict 64,000,000; interactive 256,000,000;
trusted 1,000,000,000); past it the command refuses with **X007** and
emits no trace. The bound is a safety invariant resolved from the
budget profile and has no command flag. Schema, bare-include, and
comprehension-generated artifacts are indexed by redacted, value-free
structural roots in an `@` namespace; identities are redacted through
the runtime secret profile as a whole and segment by segment, and trace
envelopes are written compactly so a deep legal trace always fits its
receiver. The reader accepts values up to the trusted
depth (a deeper value is refused at record time), and `--trace` needs
`evaluate`, `inspect`, and `apply` while a trace envelope grants its
receiver only `inspect`.
Normative: `spec/debug.md §7`,
`spec/budgets.md §2c`, `spec/tool-result-envelope.md §1.1c`; no
workspace version bump.

### L-P31: content-addressed registry and transparency log

A config version's shipped `content_hash` is now an address someone else
can fetch: `active publish` stores the canonical, redacted,
payload-free bytes in a registry directory and appends one signed,
hash-chained publication entry (`log_version` 1); `active fetch` verifies
both the bytes' hash and their inclusion in a chain that recomputes from
genesis; `active log verify` recomputes the chain and, with a trust file,
verifies every publisher signature (the shipped detached Ed25519 model,
bound to `registry/<address>`). A consumer declares its supersession
policy in `registry-policy.active` in its working directory (on by
default; `--policy` overrides it, `--no-policy` disables it for one
invocation; the table is `registry_policy` with `max_superseded_days`,
`allowed_publishers`, `require_signature`) and the client refuses with
`E052` and a nonzero exit when a version is too stale, the publisher is
not allowed, or a required signature is missing; `--resilient` does not
relax it. The registry records only - it never evaluates, never enforces
policy, and is never the only copy. v1 is single-writer per registry;
reads are unauthenticated and fully verifiable. A divergent or truncated
chain is refused against a recorded head (`--expect-head`); without a
pin, verification establishes internal chain integrity only. New normative surface:
`spec/registry.md`; vectors drive the real CLI against throwaway
registries and are part of the conformance harness. No workspace/package version bump and no package-registry publication; config publication through `active publish` is the feature.

### L-P30: the dependency graph is the incremental substrate

The memo is keyed by node identity (a keyed value path, or a keyed
ancestor plus child slots for anonymous nodes) instead of an opaque
fingerprint. A local-input fingerprint (`self_fp`, child slots folded by
identity) seeds the change; reachability over the complete dependency
graph — table nodes included — turns the seeds into the affected set, and
the topological walk iterates only that set. Every other node is served
by one identity lookup, so an edit skips the walk, not just evaluation.
The arbitrary half-drop eviction is replaced by per-node LRU under the
unchanged cap `max(1024, 4 × arena)`; stale identities from renames age
out. `active/analysis` keeps its shape: `memo_hits` is `nodes_served`,
and `nodes_walked + nodes_served` covers every value node (nodes with no
stable fingerprint - schema tables/fields/types and their defaults, and
patch directives - are walked each call; demand-excluded and check nodes
are outside both). Incremental output stays byte-identical
to a full evaluation. Equal values at different nodes are separate
entries by design, so a first call serves nothing; the old
fingerprint-shared aliasing is gone.

### L-P46 (recovery + quick fixes): the tree stays visible, the fix is one action

The language server surfaces the shipped `suggest` planner as an eighth
code action, **Mechanical fix**: a safe `KeyTypo` repair yields the exact
`@rename` directive (from the authored `T005` shape or the healed `H005`
shape the server actually sees), and a `T004` missing key with a static
schema default yields `@patch`. One `TextEdit` inserts the directive at
the document head, so a fix is atomic (L-P41) and identical to what
`active patch` prints. A parse-recovered document is announced once at
first publish as healed (a large document keeps its single analysis
announce), and its healing diagnostics always publish; symbols and
semantic tokens derive from the healed module and the text, so a hard
evaluation error never blanks the file. The large-document notice is now
written to the transport before the handler analyses the buffer (LANG-G-006
was documented as before-blocking but buffered until afterward). Every
`didChange` replaces the published set and memo-served diagnostics are
re-anchored, so no diagnostic is stale. Code actions plan only from
diagnostics the open buffer owns, across every family (healing, extract,
depends_on, mechanical): an include's findings carry include-local spans
and never edit the parent buffer. A new `active/analysis` method reports
`{nodes_walked, memo_hits, nodes_total}`, making the incremental contract
testable by work done. The graph-keyed substrate swap landed in L-P30
(the recorded follow-up commit `L-P46: incremental analysis (after
L-P30)` closes the split): an unchanged document now reports zero walked
nodes and serves everything (schema default expressions are the only
walked nodes), and a leaf edit walks only the affected set. No
diagnostic code is added.

### L-P21: merge contracts and blame

L-P09's merge already records, per path, which source won and which were
overridden. L-P21 gives a rejected merged value a source: when validation
fails at a path a profile or include wrote, the diagnostic names that
source (`... (introduced by profile "prod" at config.active:12)`). The
attribution uses the stable contract code (T002 and friends), never E046 —
a value disagreement between equal-priority operands is not an overlay
introducing a value — and never a budget or capability code. Plain include
fills, which conflict with nothing, are attributed through the include's
recorded source. `inspect`'s bounded `merge` record is the structured form
of the same attribution.

No priority level is added: the scale stays Default < Include < Local <
Profile, and no merge bypasses the schema validation that follows it. A
merge provenance map that hit its cap refuses to guess, and that refusal
covers include fallback too. Include attribution comes from the parser's
recorded sources and is valid until a later transform rewrites the subtree:
a patch marks every path it rewrote (and every descendant) in the
provenance, so a patched value is never blamed on the profile or include
that preceded it. Agreement is whole-value equality, so a table
composition is an introduction at the container path, while inherited
leaves keep the include attribution they already had. A runtime record at
an array container owns every element and takes precedence over deeper
include records.

Provenance is produced under isolation. Each walk records in its own
frame, so a reentrant host evaluation cannot contribute records or layers
to the outer document; owner and scope guards unwind on a caught panic; a
warm incremental run re-evaluates tables with deferred include merges so
its records match a cold run; and `inspect` redacts the layer text like any
other authored label, resolves array-container records, and reports no
merge source for a patch-rewritten value, from a truncated map, or when
the caller supplied no runtime map. `layer` records every patch operation
(`patch:set`, `patch:remove`, `patch:rename`), including a rename
destination. The public recorder helpers `begin_recording_owner` and
`begin_recording` now return unwind-safe guards (owner `finish`, scope
drop), and `finish_recording` is removed.

### L-P12: array comprehensions and `+` table merge

Arrays gain a comprehension body: `[ x * 2 for x in [1, 2, 3] ]` copies the
element once per source item. The source must be a statically-known,
reference-closed array — a literal `[ … ]` or an acyclic `let` chain to one;
a dynamic or sibling-key source is **E050**, and a source whose `let` chain
resolves through itself is **E051**. Expansion runs on a copy of the module
at the head of the evaluation pipeline, before the cycle check, so the
materialised tree is what every budget and the runtime accountant count: an
expansion over the parse node cap is **E029**, and over the wall clock
**X002**. A document with no comprehension is untouched: the pass clones
nothing and emits no nodes, and pays one linear scan.

`+` on two tables now merges instead of adding. The operands unify
recursively at Local priority (the L-P09 semantics), equal values agree, and
a scalar, array, or shape disagreement at a path is **E046 merge conflict**
with no silent right-hand override — resilient evaluation keeps the left
value, and `a + b` and `b + a` hash the same whenever the operands agree.
The syntax and the static-source rule are in `spec/grammar.md` §2.3/§2.6,
the lowering in `spec/specification.md`, the charging rule in
`spec/budgets.md` §1c, and both codes in `docs/diagnostics.md`.

Every surface follows the expansion. The linter walks comprehension bodies
(L002/L003/L004, and L005 through a schema array), so a body's references,
operators, and literals count; `viz budget` and `budget explain` report the
module the run evaluated (the materialised tree's node count and DP units,
not the authored shorthand); incremental evaluation re-anchors and
re-renders a table-`+` E046 at the current parse; and the FFI hosts see
E029 alongside E050/E051 as the parse class. Conformance gains 0078-0090,
including reversed merge operands and an element-span diagnostic.

Strict evaluation refuses a document with a merge conflict
(`ValidationFailed`, the strict constructor's documented contract);
resilient evaluation keeps the left value and reports E046. The refusal is
one terminal gate: every phase appends to the shared diagnostic set and the
run then refuses once, so a conflict collected early survives a later
schema, annotation, or check failure. Table-merge redaction absorbs every
material env value, including one a lazy host fallback supplies (pinned once
per evaluation and reused for the read), and a memo entry is invalidated
when that material snapshot changes, so a warm incremental run answers
exactly like a cold one. Material text is also folded from statically-known
locators (an interpolated secret is material at its computed value), the
blob payload rule uses the any-length exact set for authored, environment,
and computed text, and a strict taint refusal redacts repair payloads
exactly like the terminal refusal. The Python reference
interpreter (L-P37) implements both forms — comprehension expansion with
clause-spanned E050/E051 and the table union with E046 — so the
differential keeps 91/91 corpus and 300/300 Monte Carlo agreement.

### Security: ed25519-dalek 3 (RUSTSEC-2026-0620)

`ed25519-dalek` moves from 2.2 to 3.0, taking `curve25519-dalek` from
4.1.3 to 5.1.0 and clearing RUSTSEC-2026-0620 (a scalar-multiplication
bug in the AVX-512 backend). The signing and verification surface used by
envelope checks and signed overlays is unchanged (`SigningKey`,
`VerifyingKey`, `verify_strict`); the workspace gains the crate's
`signature` feature explicitly. No API or format change.

### L-P36: redaction membrane (type-enforced secrets)

`Value` no longer implements `serde::Serialize`. The only generic
serialization of an evaluated tree is the new sealed
`active_core::convert::RedactedValue`, which only `redact_value` (and
its `project` operation) can construct and whose `Serialize` is the
canonical `value_to_json` mapping; a host that forgets to redact a tree
cannot serialize it. `redact_value` now returns `RedactedValue`, the
four materialised `*_materialised` exporters take `&RedactedValue`, and
the profile-aware `*_with` exporters keep their signatures. This closes
the whole class of "raw tree reached a serializer" leaks at the type
level rather than by convention. `value_to_json`, `value_to_pretty_json`,
`value_to_yaml_string`, `value_to_toml_string`, and `content_hash`
remain the documented profile-unaware, identity-only surfaces.
`spec/secrets.md` and `spec/blob.md` state the rule and the new type.

### L-P28: hermetic evaluation sandbox

Adds `InputClosure`/`Sandbox`/`SandboxedModule` to active-core: a host
supplies the document, exact include bytes with SHA-256, declared env
names/values (or declared absence), and an optional profile; the engine
reads nothing else. Includes come from a closure loader, the closure env
replaces the ambient snapshot, and a guarded `evaluate_walk` refuses an
undeclared env/include/profile or a fallback with the new stable code
**E048**. The §7.2a JSON manifest is shared by the CLI
(`--sandbox-closure` on eval, check, convert, graph, impact, why, inspect;
other commands fail loudly until wired), FFI
(`active_eval_sandboxed`/`active_check_sandboxed`), WASM
(`active_eval_sandboxed_json`), and the LSP
(`analysis_with_closure`/`steps_snapshot_with_closure`). `spec/sandbox.md`
is normative; surface docs and the new-surface checklist are updated.

### L-P38: property tests as the spec

Adds generated property tests (`active-core/tests/properties.rs`) for
determinism, formatter idempotency, formatting semantic preservation,
the JSON wire fixed point, budget monotonicity, and secret
non-leakage. The wire property found and this change fixes three
spelling defects: quantities now import with a float spelling
(`5.0MiB`), zero renders signless for Float/Quantity (`-0.0` -> `0.0`,
G13), and an `ms`-suffixed duration literal accepts the full u64 range
while plain integers stay i64 with E023. `spec/converters.md` now
states that blob identities are export-only (P38-F1).

### L-P37: reference interpreter and differential testing

A second, independent implementation of Active's core semantics in
Python 3.12 (`tools/reference-interpreter/`, a test oracle outside the
workspace and never imported by a shipped crate) now agrees with the
shipped engine on **all 69 conformance cases and all 300 Monte Carlo
documents, with zero divergences**. The runner compares redacted JSON
values, ordered diagnostic records (code, severity, path, and span),
duplicate counts, and `content_hash`; a leak scan rejects any known raw
fixture secret and every runtime seed; two runs produce byte-identical
reports. A new required CI job (`reference-differential`) dumps the
deterministic MC corpus twice from the existing sweep
(`ACTIVE_MC_DUMP`), requires the dumps to match, and runs the
differential with the 69/300 count gate.

The implementation carries Bud's 21-gap adjudication into the spec:
normative recovery (H001-H004/W015, G05/G04), E002 for an unknown unit
run and integer-only underscores (G06), the shipped float spelling
(`1e+21`, `-0.0` -> `0.0`, G13), the canonical hash tuple (G14), the
complete operand matrix including same-dimension equality and the
quantity-scalar asymmetry (G18), the redaction passes (G19), the
document-salt layout (G20), the W013 order (G21), manifest-derived
conformance counts (G22), the three-key root closed-table exemption
(G23), the pattern dialect (G24), the structured diagnostic record/order/
spans (G01-G03), env snapshot semantics (G08), profile replacement (G10),
include post-order (G11), and the schema-parse table (G17). The G20 note
is corrected by evidence: the shipped salt domain hashes
`active-doc-salt/v1` with no trailing `0x00`, and the tainted 0018
identity reproduces byte-exactly.

Two code fixes land with tests and negative controls: cycle detection now
precedes the static shape budgets (G16; a cyclic over-budget document
reports S001, not X001), and `active_profile` joins the root
closed-table exemption (G23; a closed-root document that selects a
profile no longer fails T005). Composite equality stays shipped-false
(P37-N1, later candidate); secret-derived scalars redact by path
(P37-N2, now normative in `spec/secrets.md`).

The oracle also mirrors the envelope v2 receipt/sender/result shape and
bound-result check, final-tree schema checks and `@constraint` T006,
all-profile evaluation, included immutables/metadata/patch ordering,
UTF-8 byte secret thresholds, and the schema/profile/include document
salt projection; 62 oracle unit tests and 69/69 corpus plus 300/300 MC
records/spans/hashes are green.

### L-T05: `active serve` (stdio document transport)

A long-lived stdio server for Active documents: `u32` little-endian
length-prefixed JSON requests (`{id, source, name?, env?}`) and one L-T06
envelope v2 per response (`{id, envelope}`). The 16 MiB frame cap is
enforced from the length prefix before any allocation (an over-cap frame
gets one clean `E029` error frame and the server stops); a document over
the parse cap is refused before parsing. The server is hermetic: no
include reads (an `include` is E015) and no ambient environment (only the
request's `env`), carries no state between requests, and binds the same
`result` hash as `active eval --envelope`. Spec `serve.md`, vectors
`conformance/serve/`, docs `tooling.md`.

### L-P62: propose / gate loop with the verifier as the product

`active gate` verifies one candidate with the same per-file checks
`active test` runs (strict parse, healing refusal, canonical format,
strict evaluation and validation, project lint) and accepts or rejects
it; `--receipt` writes an L-T06 envelope v2 binding the redacted accepted
value. `active propose` runs the bounded verify → repair → re-verify loop
over a caller-supplied candidate or a `--generator` command (the request
goes to its stdin, the candidate comes back on stdout); the loop defaults
to two rounds, caps at five, and fails closed with H008 naming the
remaining checks. An output file is written only for an accepted
candidate. The `active verify` name stays the signature command; the
candidate verifier is `gate`. Spec `propose-verify.md`, vectors
`conformance/lp62/`, docs `tooling.md`.

### L-P53: repair steps carry proof sketches

Every applied step of `active repair` now carries a `proof` sketch checked
by the loop's next evaluation: the `CODE@path` diagnostics it removed, the
ones it introduced (none for a verified step), and every evaluated path
outside its own blast radius whose value changed. Both trees are redacted
before comparison, so material never enters it. The comparison is bounded
(65,536 visited values, 16 reported paths) and fails rather than
truncating. `--format text` prints a `proof:` line under each applied
step; the JSON plan and the browser model (which embeds the plan) carry
the object, and `docs/schemas/repair-plan.json` documents the shape.
Spec: `spec/repair-ui.md` section 3. Internally, `Engine::evaluate_tree`
runs the walk with validation disabled so the planner can compare trees
while the validation diagnostics are its input.

### L-P09: unification as the one merge semantics (2.0.0 language change)

Every source merge is one operation with priorities Default < Include <
Local < Profile. Tables merge recursively; equal values agree; a scalar,
array, or shape disagreement between same-priority sources is E046. The
first source in source order remains in resilient output; strict and
resilient both report the error. Provenance is a bounded side map
(65,536 paths, 8 MiB of path/source text, 16 losers per path) exposed by
`active inspect --path` (value report v2: `merge` plus truncation flags)
and by `Engine::evaluate_with_merges`; records never contain values.

Migration fallout: includes are equal-priority peers, so a document that
relied on the last include winning now reports E046 when the includes
disagree (a local key still beats every include). Repeated table headers
and brace/indent bodies merge instead of discarding the earlier body;
W011 no longer fires for table bodies (duplicate scalar keys keep it).
Schemas in repeated bodies follow the same Local/Include direction and
keep the first `closed` flag. Profiles merge at Profile priority, a
profile type change is not a warning (W003 is retired and reserved), a
material `active_profile` selector refuses with E027, and a profile's own
`active_profile` is allowed but never reselects or replaces the exported
selector. A table body cannot extend an alias (E046). Dotted headers cap
at 256 segments (E011). Conformance vectors 0043-0048.

### L-P19: root-schema `check` blocks (cross-field invariants)

A root schema may declare `check { name = predicate }` (or `check:` with an
indented body). Predicates are authored expressions evaluated against the
FINAL tree after schema validation, `@constraint`, profiles, patches, and
resilient fills, in declaration order. Identifiers are root keys; dotted
references and interpolations resolve through their authored paths.
Material and non-scalar `==`/`!=` operands are incomparable (T009), so a
check can never become an equality oracle. A false, non-boolean, or
unresolvable predicate is T009 naming the rule (redacted); strict refuses,
resilient collects. Checks are root-file/root-schema only: nested data
schemas and included files reject them (E020), and a duplicate schema's
discarded checks never run. The formatter emits the authored predicate
text in both styles, so dotted references survive. `active inspect`
lists checks (redacted) and `active compatibility` reports C045 for
added/removed/changed rules; code generators document that cross-field
checks are not representable. Spec `validation.md` section 11, grammar
2.10, diagnostics T009/C045; conformance vectors 0041/0042.

### L-P16: plan/apply split (`active plan`, `active apply`)

`active plan old new` shows what replacing the baseline with the
candidate does: the strict semantic diff, affected dependents, a risk
class (`breaking`/`behavior-change`/`review-required`), the steps an
approver accepts, and a per-user keyed plan hash (a MAC) over the
canonical plan. Paths are relative to `--root` (default: the inputs'
common ancestor); nothing is written unless `--output` names a plan
file, and `--fail-on-breaking` turns a breaking risk into a nonzero
exit. `active apply <plan> --approve <mac>` requires the plan's keyed
hash, confines both paths under `--root`, re-runs the strict review
(context, document and include hashes, diff, risk) on the exact files,
replaces the baseline atomically while preserving its mode (ACLs are not copied), and
writes a deterministic JSON receipt with the plan hash, root, both
hashes, the optional operator, and the receipt's own keyed hash. An
existing receipt is refused without `--force`; `apply` is offered by the
`trusted` sandbox profile only. `docs/schemas/plan.json` and
`plan-receipt.json` pin the shapes.

### L-P52: semantic diff (`active diff`)

`active diff <old> <new>` compares evaluated documents rather than text:
added, removed, and changed value paths with both type names and redacted
scalar echoes, schema compatibility findings (C040-C044), the dependents
of each changed path, and whether every compared value is equal.
Material is never compared: a secret or blob always reports
changed with a `***SECRET***` echo, so a diff cannot confirm a guess
(the two documents' material sets are unioned, so a value secret on one
side redacts on both), and every path (value, schema, impact) is redacted
segment by segment. The
impact section is bounded (64 keys / 4096 paths, `impact_truncated`).
`--format json` is pinned by `docs/schemas/diff.json`; text is the human
rendering. Both documents parse and evaluate strictly: an error or
warning refuses with its stable codes and a nonzero exit; schema findings
do not gate.

### L-P29: content-keyed evaluation cache

`active eval --cache <dir>` serves a repeat run from a stored entry when
the source and include hashes, mode, profile, resolved budget, input path,
environment values, and output variant are unchanged. Entry names are a
keyed BLAKE3 MAC using a per-user key file outside the cache directory
(`$ACTIVE_CACHE_KEY_FILE` or the platform config directory), so a
directory listing cannot confirm a guessed environment value or forge an
entry. Entries hold the JSON/YAML/TOML renderings, diagnostics, and the
L-T06 v2 receipt; they are read through a bounded regular-file reader and
rechecked after open. Writes are atomic; the root is 0700 and entries
0600 on Unix, with shared roots/entries refused. A material profile or
schema selector writes no entry, and an output beyond 32 MiB is printed
but not cached. Run observers and admission flags (`--audit-trail`,
`--envelope`, `--trace`, `--store`, `--trust-keys`, `--lockfile`,
`--envelope-trust`) bypass the cache with a warning. Spec
`reproducibility.md` section 4d.

### L-T06: envelope v2 with receipts and sender identity

The tool-result envelope gains major 2 (majors 1 and 2 are accepted;
unknown majors stay E033). A v2 envelope carries:

- `receipt` (required): the audit record for the attempt - `outcome`
  (`clean`/`failed`), `failure_class` (required when failed), diagnostics,
  the bound result, schema version, profile, mode, resolved budget, and
  include resolutions. A missing or malformed receipt is E042, so a
  parse/budget failure is exchangeable instead of an empty envelope.
- `sender` (optional): `{ id, key?, signature? }`. Key and signature are
  given together; the 128-hex Ed25519 signature covers the length-prefixed
  sender id, key id, envelope version, bound result, and canonical receipt
  digest (`envelope::sign_sender` / `verify_sender`). A malformed
  sender/result is E043; signature validity is a receiver-policy check.
- `result` binding: v2 hashes the key-sorted canonical tuple of payload +
  schema version + profile + resolved budget limits + mode + capability
  (`envelope::bound_content_hash`), closing the v1 gap where the hash
  bound only the value tree (LANG-F-009). A clean v2 result is required,
  `result` and `receipt.result` must be equal, and the post-evaluation
  check (`check_evaluated`, E044) catches profile/patch rewrites and
  payload substitution. V1 hashes are unchanged.
- Emitter: `active eval --envelope <out.json>` writes the v2 shape for a
  clean run and for parse/budget/validation failures (`payload = null`,
  failed receipt with its class).

Spec `tool-result-envelope.md` and `agent-interchange-profile.md`,
diagnostics E042/E043/E044, the explainer, conformance vectors 0039/0040,
and the core gate/helpers are updated in the same change.

### L-P03/L-P06: hash-pinned includes

`active lock` writes lockfile version 2 with `provenance.include_pins`
(spelling, root-relative identity, SHA-256) and records main/include
paths relative to the lockfile, so a moved project keeps its lock valid.
`active eval` resolves each include against those pins (E041 on a
mismatch; a new edge under an enforced lock is E041), and a v1 lockfile
still parses as legacy, admitting matching content in warn mode (W017).
Documents may also carry the pin themselves:
`include "lib.active" sha256:<hex>` (L-P06). The audit receipt records
`include_resolutions` with the source of every include. Lockfile v1
remains readable; re-run `active lock` to upgrade.

### L-P04: content-addressed include store

`--store <dir>` on `active eval` and `active lock` publishes every
include's source bytes under `<dir>/<sha256>` as an immutable, read-only
entry, deduplicating repeated includes at the storage layer. `active
store add|list|gc` manages the cache; `gc --root <lockfile>` keeps every
digest a lockfile records and deletes the rest (`--dry-run` reports
only). The store is a cache: evaluation still resolves from the declared
paths, and a write failure is the informational W018 with an unchanged tree
and exit status. Root defaults
to `$ACTIVE_STORE_DIR` or `~/.cache/active/store`.

### L-P32: per-evaluation include interning

Within one parse invocation, a filesystem include's source bytes are
read once per canonical path, so a mid-parse rewrite of a path that
still resolves does not change a later include's bytes (a deleted path
still fails E017 and a grown file can still fail the metadata bound).
Its lexed stream is interned by content hash. A repeated include of
identical content reuses the stream instead of lexing again; a host
loader is still called once per resolution. Verification (signatures,
pins, resolutions) still runs per include, the once-per-include wall
check still applies on a cache hit, and the C-002 resolution/byte caps
still bound a fan-out of distinct files. Values, file stamps,
annotations, content hashes, and audit fields are unchanged.

### L-P20: one-pass `active test`

`active test [paths...]` runs schema validation, lint, fmt-check, and
conformance vectors in one pass with one exit code, using only the
shipped core: `.active` files are walked (or named directly), evaluated
hermetically against the empty environment (or `--env KEY=VALUE`),
linted with each file's discovered `.active-lint.toml`, and compared
against the formatter's indent-style canonical output (includes are not
merged, matching `active fmt --check`). A file that needs repair fails
and points at `active repair`. A directory with
`conformance/manifest.toml` runs it automatically; `--conformance` names
one explicitly. Lint findings are notes by default and failures under
`--strict`; schema errors and formatting drift always fail. Empty walks
and empty/malformed manifests fail rather than passing vacuously. The
CLI gains a runtime `toml` dependency (already in the workspace
lockfile); no test framework is added.

### Master Program (CA, SC, R, PE, M, GQ, CAP, CG, D, T2, AK, AUD/OBS)

Additive surface, no version bump: content-addressed Blob values with
BLAKE3 identity and B00x diagnostics (`blob()`, `Blob` schema type,
`--materialise-blobs`), schema evolution metadata and the
`active compatibility` CLI (C04x/E040), multi-step `active repair`
with H006/H008 terminal states, demanded-cone `eval --path` plus FFI
`active_value_project` and LSP incremental memo, Config/Data mode
flag with W013 progressive warnings and E024, decidable graph
queries (`active graph query`), in-document `active_capabilities`
with E025, the capability handshake (`--check-doc`) and sandbox
profiles (`--sandbox`, 4 profiles). Capability descriptor grows 10
→ 13 tools (adds `lint`, `repair`, `compatibility`) plus `profiles`
and new `features` entries; the linter grows to ten rules with JSON
and SARIF 2.1.0 reports; INSPECT v2.

The same program also lands: multi-target code generation validated
against real ecosystems (JSON Schema Draft 2020-12, TypeScript + zod,
Go + validator, Python), Tier-1 packaging made live at 1.4.0 on
crates.io, npm, and PyPI with the universal artifact and SBOMs, the
Tier-2 binding contract formalized, an agent-kit evaluation gate over
ten vectors (including partial-eval cone agreement) with a 14-task
prompt pack, and audit/observability: `active eval --audit-trail`
writes a re-validatable, secret-redacted Active document, tracing is
opt-in and value-free, and Miri covers the trace and blob units.
Consumers pinning exact tool/feature sets should expect additions —
any incompatible change ships under a new major version per the
stability policy (spec/packaging.md §7, docs/version-and-abi-policy).

### Tooling hardening (review rounds)

- **Structural secret taint.** A plain value used as a `secret(...)`
  locator (a `let`, table field, or `env` lookup) and every
  interpolation, reference, or container built from it are material
  even without a `Value::Secret` marker. Step traces, `inspect`, and
  hover share one analysis (`active-core/src/secret.rs`), redact
  known secret substrings longest-first, and report `tainted: true`
  wherever a replacement happened. Containers keep their shape;
  material leaves carry the marker.
- **Audit hashes are canonical.** The audit and `lock` hash is computed
  on a materialised, redacted, payload-free tree, so
  `--materialise-blobs` cannot change a document's identity, and
  `debug --replay` uses the same policy: it reproduces an audit hash
  for payload-resident and `let`-bound secrets. `lock` withholds an
  environment value whose text matches a runtime secret. `budget
  explain`, `viz budget`, `graph query secret-tainted-cone`, and
  `viz taint` absorb the evaluator's seeds (the value-dependent
  queries materialise so a payload-resident secret is seen), and
  inspection's unseeded wrappers re-evaluate hermetically for computed
  secrets while the CLI passes the real seeds. Read-only taint and
  hashing passes materialise through a probe that skips per-alias
  payload accounting, so analysis cannot fail a document that
  exported within its budget; `debug` accepts the same `--max-*`,
  `--budget-profile`, `--resilient`, and `--allow-parent-escapes`
  inputs as `eval`, defaults to strict like `eval`, and renders
  identity-only steps. Replay runs an identity-only wall-bounded
  preflight that mirrors `eval`, then two canonical step/hash passes
  without a wall deadline. `--minimize` parses and evaluates candidates
  under the same mode, profile, parse options, and limits (wall-free
  unless `X002` is the target); it redacts duplicate copies of a secret
  value (another string, a blob payload, a comment, or a base64/hex
  encoding) with exact token matching, keeps canonical env names, and
  fails closed (every string literal) when a hard error stops the walk
  before all secret seeds are collected. Profile-selected `let` and
  computed values at material paths seed the same redactor. The audit document records its resolved
  budget and parse flags (including materialisation; limits above
  `i64::MAX` are refused on the audit path only), so a non-default run
  is self-describing and replayable.
- **Reduction fails closed.** `--minimize` now recognizes dot runs on
  either side of `env`, `secret env(`, and env calls with anything
  past the name (comma or not), and redacts every string literal in
  the document except canonical `secret.env("NAME")` names. The
  reducer also protects those call lines, so a binding literal can
  never be stranded.
- **Value-free type errors.** T001 and quantity messages render kind
  names; repair-browser, LSP, and CLI diagnostics no longer embed
  operands that may be material.
- **LSP correctness.** Formatting parses the buffer's own text with
  includes recorded but unresolved, so format-on-save never inlines
  included keys. The repair action uses the hermetic engine, strict
  budget, and the buffer's file context, so an included schema drives
  the same plan the CLI does.
- **Codegen v3.** Go, Rust, and Python Blob types model the
  `{"$active.blob": {…}}` wire wrapper (TypeScript already did). The
  codegen gate now decodes an actual `active eval` document in every
  target instead of asserting a hand-written shape.
- **Lint JSON stays lint-only.** Parse diagnostics for a broken file
  go to stderr; the pinned `^L[0-9]{3}$` array schema is unchanged and
  the gate covers the broken-file case.
- **Bounded diagnostic output.** Parser and lexer errors are retained
  up to 1024 diagnostics per parse in emission order (lexer errors
  first, then parser errors; the root cause of a single-phase flood
  is first). Beyond that only the pathological tail is dropped; the
  parse still fails, and occurrence reporting below the cap is
  unchanged. Validation (T-code) diagnostics are not capped: every
  violation is still reported.
- **Taint edges** use containment (`a -> a[0]`), never an
  empty-string parent, and inspect provenance keeps real keys such as
  `node_id`. `--max-attempts` requires `--minimize` (clap usage
  error otherwise).
- **Structural taint reaches transforms.** `inspect` resolves table
  fields ahead of `let` names, and maps `@patch` Set targets, profile
  fields, and schema defaults to their expressions, so a value that
  arrived through a transform is tainted exactly like an authored one.
  `viz taint` and the `secret-tainted-cone` graph query use the same
  model, so plain locator sources appear there too.
- **Secret-call spellings are case-insensitive.** `Secret(`,
  `secret.Env(`, and dotted identifier runs are recognized as calls,
  protected from reduction, and redacted fail-closed.
- **Blob identity taint follows the structural model.** Data or media
  material (including an `env` lookup used as a locator) taints the
  blob, refuses materialisation with B003, and redacts `media_type` in
  every export; B004 messages no longer echo the evaluated media type.
- **Redaction markers are opaque.** A secret whose text overlaps
  `***SECRET***` can no longer rewrite the marker.
- **Codegen v3 completion.** JSON Schema and OpenAPI model the
  `$active.blob` wrapper with a closed inner identity; the codegen gate
  rejects inner-only shapes and runs the Rust decode test for real.
  Helper type names are reserved so a user type can never collide.
- **LSP hermeticity.** Non-file buffers never read the working
  directory for includes; the repair action's ambient-environment
  isolation is regression-tested.
- **Structural model completion.** Inspect maps nested transform
  subtrees (a patch table, a nested profile table) and applies
  profiles before patches, matching evaluation order; inactive
  profiles no longer taint. Every `env` read of a secret-bound name
  is material (the lockfile rule, now shared). `let`-bound containers
  keep addressable paths, so step traces and inlay hints mark their
  material leaves. A container report is `tainted: true` whenever a
  child was marked, and viz emits containment edges only between
  emitted nodes.
- **Reduction spellings.** Bare case variants (`Secret(`/`SECRET(`)
  and an env call whose first argument is not a name
  (`secret.env(f(loc))`) are protected and fail closed.
- **Diagnostics.** T006 marks a material actual of any kind; B004
  echoes only the schema-authored expectation.
- **Blob exports.** JSON, YAML, TOML, `Debug`, and inspect share one
  tainted-media rule. The incremental memo hashes media material as
  well as data material, so an LSP edit cannot serve a stale
  untainted identity. Codegen models the optional `payload_b64` on
  every target, and the capability descriptor lists `codegen-rust`.
- **Path analysis is bounded.** A cyclic `let` container
  (`let t = { a = t }`) can no longer grow the structural path map
  without limit; the walk is depth- and size-capped, so every editor
  request terminates. `@rename`/`@remove` participate in the taint
  map, and a computed `active_profile` selector (an env read or
  interpolation) uses a taint-only union of every profile, failing
  closed. W002/W003 never echo a computed selector's value.
- **Lockfiles record blobs.** `active lock` emits a deterministic
  `[[blobs]]` array (path, hash, size, media type, taint) with a
  tainted identity's media type redacted. TOML uses the same nested
  `$active.blob` wrapper as JSON/YAML.
- **Codegen v4.** The optional `payload_b64` field changes every
  target's Blob shape, so the pipeline version is bumped.
- **Transform and selector fidelity.** `@rename` destinations resolve
  in the source parent (with missing sources left untouched), and
  `@remove` shifts array indices in the taint map exactly as the
  evaluator does. A computed `active_profile` selector unions every
  profile's *material paths* into a set, so a later benign profile
  cannot hide an earlier material one; engine profile overrides feed
  the same analysis. Transform maintenance is work-bounded.
- **Truncation fails closed.** When the path walk hits its depth or
  size cap, unknown paths report material rather than benign.
- **Schema-expression diagnostics.** B002/B004 and unknown-format
  T003 echo an expectation only when the schema spells a literal;
  a computed value is never echoed.
- **TOML block records and escaping.** `active lock` documents its
  deterministic `[[blobs]]` records, and the simple TOML literal
  escapes a blob media type as a JSON string (valid TOML).
- **Transform union completeness.** Nested-array `@remove` addresses
  shift in the taint map (`a.b[0]`), and the computed-selector union
  follows `@patch` Set, Remove, and Rename. If transform maintenance
  exceeds its work bound, the map is discarded and unknown paths
  report material (fail closed) instead of trusting stale entries.
- **Computed `requires`.** T004 echoes a `requires` target only when
  the schema spells a literal; a computed target stays value-free.
  The graph `secret-tainted-cone` query honors `--profile`.
- **Structural material stays inside.** `eval`, `convert`, `doc`,
  `lock`, the audit trail, the C ABI, and WASM redact structurally
  material values (plain locator sources, aliases, interpolations,
  containers) before serialization; content hashes are over the
  redacted tree, so a material value change no longer changes the
  hash. Audit results hash the full redacted tree before projection
  and payload stripping, and a strict validation failure writes an
  audit with `result = null` and `outcome = "failed"`.
- **Metadata is immutable after parse.** Patches and profiles cannot
  rewrite `active_mode`, `active_capabilities`, or `active_profile`
  (E019), so the exported marker always matches what the host
  resolved. `active_capabilities` is exempt from a closed root table.
- **Compatibility sees the whole schema.** Nested tables and arrays
  are compared at dotted paths (add/remove/type change), so a removed
  required array or a changed nested field is no longer "no changes".
- **Repair and formatter fidelity.** `--preserve` covers ancestors
  and descendants; partial repair JSON reports only the applied
  subset (unselected steps skipped, verdict re-evaluated); fill
  directives keep `${…}` literal via single quotes and refuse
  unrepresentable control characters; `active fmt` preserves
  `min_reader`/`min_writer` without a version.
- **Editor and query polish.** The `@ai_immutable` action skips
  multi-line string bodies, the mode marker inserts after a BOM,
  capability lists are linear to parse and print capped,
  `inspect`, `schema inspect`, `viz taint`, `viz budget`, and
  `budget explain` accept a `--profile` override (and `graph query`
  accepts it after the subcommand), viz byte sizes count redacted
  strings, and `--browser` rejects flags it cannot honor. The C ABI's
  secret predicate is recursive.
- **Profile overrides keep their material.** A profile may replace a
  locator source with a different value. The selected node now
  inherits the path's materiality, so `eval`, `inspect`, `viz taint`,
  `budget`, `lock`, and the content hash redact the override-selected
  value; before, an override could publish the selected material while
  the base literal stayed redacted. Container replacements mark their
  whole subtree (including a nested replacement under a merged table),
  deep alias chains merge instead of deleting live paths, schema
  defaults join the base material map and register wildcard paths
  (including defaults that contain arrays), and a truncated base walk
  keeps both new and overridden profile paths material. A computed
  selector marks its nodes as well as its paths, so step traces and
  lock provenance agree with the value redactor.
- **Provenance is profile-aware.** `active lock` withholds an env value
  that a profile places at a material path and records its drift hash
  instead (the graph walk alone cannot see the selection).
- **Env fallbacks are mapped.** `env.X ?: {…}` and `env.X ?: […]` keep
  the `Env` node at the path while registering the fallback's children,
  so a material child inside a fallback table or array redacts instead
  of exporting raw. Merge-vs-replace treats a table fallback as a table.
- **Taint paths survive partial walks and namespace collisions.** A
  profile walk that trips the path bound invalidates the overridden
  key as a whole (no partially registered benign base paths), a binding
  name never shadows a schema fill in the export map, and wildcard
  defaults expand per element so an explicitly written array element
  stays visible.
- **Patch paths are canonical and tree-only.** `arr[00]`/`arr[+0]`
  canonicalize to the index the evaluator uses before touching the
  taint map, a rename target stays verbatim (the evaluator accepts
  numeric keys, though such keys are not addressable by later dotted
  patch paths), and a `@rename` whose source is a binding (a W004 no-op
  in the evaluator) no longer moves the destination's materiality.
- **Profile replacements answer for themselves.** A profile value at a
  path covered by an explicit value or fill inherits that path's
  materiality; a profile that supplies a new value (an array element,
  an absent defaulted key) is material only when its own expression
  is. Inherited paths stay path-based, so marking a replacement no
  longer hides an unrelated binding that shares its literal target.
- **Traces and provenance honor path taint.** Debug steps render a
  material profile path with the marker (including internal profile
  containers), while a benign data node shared with that path stays
  visible in its own step; `lock` withholds env reads that are only
  path-tainted. A computed selector's unselected profiles no longer
  count as export or rename candidates, so a rename cannot clear a
  destination's taint and an unselected key cannot suppress a material
  default fill.
- **Redaction is linear, exact, and call-stable.** Redaction compiles
  the secret set into one Aho–Corasick noncontiguous automaton, so a
  scan costs O(text + matches) instead of O(secrets × text): a
  pathological secret set can no longer exhaust a budget and
  wholesale-mark benign values. A pattern longer than 4 KB stays out
  of the automaton and is scanned with `str::find`, so one huge secret
  costs no automaton memory; remaining values live in log-structured
  batches (one matcher per power-of-two group), so an insert costs
  O(1) amortized, a scan visits O(log n) automata, and interleaved
  insert/redact callers never rescan a growing pending set; a failed
  build falls back to a correct linear scan instead of reporting every
  text clean. Matching is leftmost-longest among known secrets,
  existing markers are opaque, a text shorter than the shortest secret
  is rejected in O(1), and repeated exports are byte-identical by
  construction. Profile merging uses a larger, separate bound so
  normal 10k-key profiles do not fail closed. A profile value at a
  material path is resolved statically (literals, `let` references,
  string interpolation, through long alias chains with cycle detection,
  deterministic root order, memoization, and shared node/byte/depth
  budgets that fail the analysis closed when exceeded) and
  seeds the redactor; seeding is deferred until after every profile and
  patch transform, so only a node still visible through a benign
  export path keeps its text readable. Only the selected profile
  contributes (all profiles only for a computed selector, none when no
  profile runs); a computed selector's material paths never enter the
  evaluated-tree map, so their recorded nodes seed directly under the
  conservative union. Memo-served nodes seed
  exactly like fresh ones. A copy of a material value elsewhere (a
  plain string, a comment, or a materialised payload) redacts, and a
  debug bundle keeps include targets, profile names, the
  active-profile selector, and patch path arguments readable even under
  the fail-closed sweep; bytes left between tokens by a healed or
  malformed string are swept too. A value that is exactly a material
  value redacts at any length (whole-value matching), while substring
  spreading stays limited to four bytes and up so a short value cannot
  rewrite unrelated text; constraint sources and T006 actuals (including
  host-only values, redacted before truncation), docgen intent/comment/
  schema prose, LSP hover annotations, L005 migration messages, generated
  code comments, schema inspect fields, and blob media types and payloads
  use the exact set. The
  debug gap sweep touches only true inter-token gaps and redacts a
  malformed interpolation as one slice, so it cannot rewrite identifiers
  or keywords. Runtime secrets seed the same redactor as authored literals: the evaluator returns every
  material node's text (covering `let`-bound and computed secrets and
  lazy host lookups), material environment values are merged, and every
  surface — CLI eval/convert/doc/lock/inspect, FFI, WASM, LSP hover,
  debug replay, and viz taint — absorbs them before rendering. A copy
  in a plain string, a blob media type, or a materialised payload is
  swept; a match drops the payload and marks the identity tainted. Tainted blobs never
  emit `payload_b64` through JSON, TOML, or the redacting `Serialize`
  impl, schema compatibility indexes rows by path (linear instead of
  quadratic), and LSP hover/inlay consult path materiality so a
  profile-selected value is redacted.
- **Analysis and redaction stay bounded.** Profile merging shares one
  work bound across fields and replacements; on exhaustion every node
  and env read is marked material, so paths, traces, and provenance all
  fail closed together. Nested default expansion charges a work budget
  and degrades to a fail-closed wildcard, env-name collection is cached
  per subtree, and redaction uses a single linear automaton, so a
  pathological secret set scans in time proportional to the text
  instead of running for minutes after evaluation.
  Incremental evaluation never memoizes a lazy env fallback answer, and
  the memo config token records the fallback presence.
- **Patch and transform modeling is structural.** A successful
  `@patch` Set registers its destination as a rename/default candidate;
  a failed Set (W004) registers nothing. Computed-selector profile
  paths are materialized before transforms and rewritten by Remove
  (index shift) and Rename, and schema defaults expand over containers
  introduced by profiles or successful Sets, per element.
- **Traces and materialisation follow path taint.** A step whose
  rendered path is material reports `tainted: true`, including a
  profile override of a base data path; the trace overlay follows
  same-parent renames, array-element no-ops, and index shifts after a
  removal. `--materialise-blobs` runs the demand on the redacted cone,
  so a node- or path-material blob fails closed with B003 instead of
  silently dropping its payload.
- **Env materiality follows the name.** An env read placed at a
  material profile path makes every read of that name material,
  including reads nested under interpolations, operators, quantities,
  blobs, and env fallbacks; the upward expression closure is extended
  after the profile so embedded strings and containers redact. A
  computed selector's runtime rename carries the source's materiality
  to the same-parent destination (`a.x` → `zz` marks `a.zz`). `inspect`
  treats a path-material blob as tainted and redacts its media type,
  and the step-path overlay follows Remove/Rename with the same-parent
  rule. A step whose own path is material reports `tainted: true`, so
  `--break taint` still selects it.
- **Material values never auto-rename.** Resilient H005 skips a source
  path that is structurally material: the taint map follows the source
  path, and moving the value would publish it. The typo degrades to a
  suggestion-only T005. Binding names no longer pollute data-path
  materiality, and a default's materiality applies only when the
  default can actually fill (an explicit value wins). A canceled fill
  may keep the healed key conservatively marked (hidden, never
  exposed).
- **Metadata is immutable at every depth.** Patches targeting
  `schema.x`, `active_mode.x`, `active_capabilities.x`, or
  `active_profile.x` are rejected with E019, so descendants cannot
  fabricate the metadata table the host resolved.
- **Editor actions respect physical strings.** The `@ai_immutable`
  action skips continuation lines of plain `"…"`/`'…'` strings as well
  as triple-quoted bodies, and zero-width insertions land after a BOM.
- **Repair never suggests metadata fills.** A schema default on a root
  metadata key is excluded from the plan (the engine rejects it), so
  every reported step is one the applier accepts.
- **Compatibility covers requiredness and element blobs.** Removing a
  default (optional → required) is C042, `Array<Blob>` element bounds
  and media are compared at `path[]` (nested arrays at `path[][]`), and
  newly pinning `max_size` is a breaking tightening.
- **Inspect handles nested arrays.** Every bracket index descends one
  schema level, so `arr[0][0].a` reports `Int`, not `Table`.
- **Audit paths are inert.** `$` is escaped in audit strings, so a
  source path containing `${…}` re-validates instead of interpolating.
- **Audit replay is complete.** The audit trail records the effective
  `profile` selector, `debug --replay` takes `--profile` and feeds it
  to both evaluation and redaction, and a strict validation failure
  writes `result = null` with `outcome = "failed"` (spec/audit-trail.md
  §1–2); other fatal engine errors carry no audit, as documented.
- **Repair verdict paths.** Partial-repair `final_codes` keep the
  `CODE@path` shape from the full plan, including validation
  diagnostics surfaced through `EvalError::ValidationFailed`.

### SOLID → Active rename

The language is renamed SOLID → Active across code, packages, docs,
and fixtures: crates `active`, `active-core`, `active-cli`,
`active-fmt`, `active-lsp` (+ `active-fuzz` harness); binaries
`active`, `active-fmt`, `active-lsp`; library `active_core`
(`ActiveType`, …) with the `active` facade crate; file extension
`.solid` → `.active`; editors, workflows, and release artifacts
follow. GitHub URLs and prior release notes keep their original
names (redirects/history).

## [1.4.0] — 2026-10-20

Embedding release, published to crates.io (`active`, `active-core`,
`active-cli`, `active-fmt`, `active-lsp`, plus first publishes of
`active-ffi` and `active-wasm`). New public crates are new
functionality, backward compatible: the frozen C ABI (opaque handles,
structured diagnostics, budgets, secret discipline, cbindgen header
with CI drift check) and the zero-import WebAssembly module (browsers,
Node, Deno, Bun via the JS/TS shim; Go over wazero with no cgo),
both running the same conformance manifest as the reference
implementation. Also aboard: the Miri-hardened wall-clock gate and
single-ownership FFI test host (full Miri 21 of 21 clean, zero
findings), the WASM-powered playground with headless-browser proof,
the enterprise README rewrite with Figma-composed banner and graphics,
and the secret taint plus dependency graph documentation. No language
changes: the 1.0 surface stays frozen.

## [1.3.0] — 2026-10-18

Units Phases B+C (AI-age trio + domain SI): token counts
(`tokens ktokens Mtokens`, glued spelling only), inference throughput
(`tok/s`), compute (`FLOPS TFLOPS PFLOPS`); pressure (`Pa bar psi`),
electrical (`V A W`, cross-dimension refuses), energy (`J kWh`),
force (`N`); angles (`deg rad`, radians canonical), rotation (`rpm`
retained); length (`meter km`, long-form only — `m` stays minutes);
mass (`kg g`); large bytes (`PiB EiB`, saturating); temperature
(`K Cel Fahr`, affine kelvin canonical, parser folds unary minus into
affine literals so the -40 crossover holds) and decibels (`dB`,
ordering-only — affine/log arithmetic refused). Same-suffix arithmetic
for all retained quantities. No changes to any previously-parseable
source (full suite green throughout).

## [1.2.0] — 2026-10-18

Units Phase A (Tier 0 gaps): percent `%` (dimensionless ratio, 100% = 1.0,
percent-form export, no implicit base, no clamping); frequency
`Hz kHz MHz GHz THz` (f64 hertz canonical, full arithmetic, case-sensitive
SI spellings); bits + data rates `b Kb Mb Gb bps Kbps Mbps Gbps MB/s`
(canonical bits / bits-sec, `MB/s` converts through megabytes, bits-bytes
mixing refused); `week` (exact 604800000ms) + `sec`/`min` long aliases
(canonical `s`/`m` respell; plurals refused); same-suffix arithmetic for
all retained quantities (rates included), cross-suffix stays dimensional
TypeError; explicit unary negation preserved on quantities. No changes to
any previously-parseable source (full suite green throughout).

## [1.1.0] — 2026-10-17

Hardening release, published to crates.io (`active`, `active-core`,
`active-cli`, `active-fmt`, `active-lsp`). No language changes:
the 1.0 surface is frozen. Tested brutally since 1.0.0 — lexer/parser
fuzz harness (no panics, no hangs), property-test invariants
(determinism, cycle detection, secret non-leakage), execution
budgets, and a 1500+ case research battery pinning YAML/TOML/JSON
failure lineages to diagnostics. Repository home moves to
`Active-Official/active` (mirror); personal repo renamed
`RatioArtificiosa/active-lang` (redirects preserved).

## [1.0.0] — 2026-10-16

First stable release. The C-090 readiness review
(spec/readiness-1.0.md) passes all ten success criteria; the
checklist (C-010 through C-090 plus C-070) is complete; the
conformance suite is green and this repository is the declared
reference implementation.

**Never published.** The `v1.0.0` tag exists and this entry declared it the
first stable release, but no registry ever carried 1.0.0 (crates.io jumps
0.1.0 -> 1.1.0, GitHub releases start at v1.1.0, PyPI/npm have no 1.0.0).
The first installable stable 1.x was 1.1.0. Do not retro-publish 1.0.0:
the code has moved on and a stale artifact would confuse the record.

Since 0.1.0-alpha.1: JSON keys serialize in source binding order
(`preserve_order`; conformance sidecars re-emitted), comment
attachment is file-aware across includes, schema entries take
per-field documentation comments, `solid doc` accepts
`--resilient`/`--allow-parent-escapes`, and the docs site gained
Terraform/CI cookbook entries.

## [0.1.0-alpha.1] — 2026-10-16

First public alpha of the complete roadmap state.

- Language: dual syntax (braces, indentation, mixed, dotted
  headers), interpolation with dependency edges, multi-line strings
  and semantic blocks, literal-path includes, profiles, structural
  patches, full schema language with strict/resilient validation,
  annotations (`@intent`, `@constraint`, `@ai_immutable`),
  transitive secret taint, execution budgets.
- Healing: three-phase engine (syntactic, schema-key H005,
  type-coercion H007) with the published confidence policy.
- Tooling: `solid` CLI (eval, check, graph, impact, why, convert,
  import, generate, doc, lock, keygen, sign, verify, fmt, lint),
  `solid-fmt`, `solid-ls` (LSP 3.17 over stdio), JSON/YAML/TOML
  converters, schema codegen (JSON Schema, OpenAPI, TypeScript, Go,
  Rust serde), Markdown/HTML/man docgen, Mermaid/DOT/JSON graphs.
- Reproducibility: hermetic evaluation, SHA-256 redacted-tree
  hashing, TOML lockfiles, Ed25519 signed overlays.
- Performance: 10k-node eval under 50 ms p99 with fingerprint
  incremental re-evaluation; CodSpeed-tracked criterion benches.
- Distribution: `solid-lang-core`, `solid-cli`, `solid-fmt`,
  `solid-ls` packaging metadata; 6-target release matrix; VS Code
  extension; Neovim plugin; standard schema library
  (`schemas/`); mdBook documentation site.
- Conformance: `tests/spec/` (13 pairs) is the official suite; this
  repository is the reference implementation for 1.0.

## [0.1.0] - 2026-10-16

**Published without a source commit.** crates.io carries 0.1.0 for the five
main crates, but no commit ever set the workspace version to plain 0.1.0:
the publish came from an uncommitted tree between `e680645` and `d5de9b3`
(both `0.1.0-alpha.1`). The version stays published (crates.io versions are
permanent, and it has users); it is not reproducible and is not the
reference for any behavior. `release.yml` now runs a provenance gate
(LANG-J-001) that fails a release whose tree is dirty, whose commit is not
the tag, or whose workspace version differs from the tag, so this cannot
recur.

### L-P47: hash-addressed playground snippets

A playground snippet can be shared as `#blake3:<hash>:<base64url source>`
so the link is its content: the page hashes the bytes and refuses on any
mismatch before showing or evaluating anything. A hash-only
`#blake3:<hash>` link resolves from a bounded local cache and is
re-verified on every read; a miss is a visible refusal, never a network
fetch. The self-contained form is the portable share; the cache (64
entries / 1 MiB, user-clearable) is per browser. Evaluation results are
cached in memory per session keyed by the hash, so re-opening the same
snippet does not re-evaluate it. There is no server storage, no upload
endpoint, and no pastebin: the URL carries the content, or the visitor's
own cache does.

The engine gained a BLAKE3 export (`active_blake3`), the shim a
`hash(source)` method (a stale module fails loudly), and the page a
"Share by hash" and "Clear cached snippets" control. The full scheme,
verification order, retention, and abuse rules are in `spec/playground.md`;
`playground/test-snippets.js` gates the logic against the real release
wasm in CI (round-trip, match, mismatch refusal, tampered-cache refusal,
cache bound, result cache). This lands after G-023 (`4800d2f`), whose
release-shaped playground bundle was served and exercised in a browser.

Follow-up hardening after review: the result cache stores a detached,
deeply frozen copy and caps the whole record (including `items`); both
compression directions use `pipeThrough` (a manual writer awaited before
the readable is consumed can deadlock on backpressure); a 404 example
cannot become editor content; 1- and 2-byte snippet links round-trip
(`atob` padding); cache enumeration ignores non-hash keys; and the
loader reports an HTTP status before the byte-source check. The freeze
is depth-unbounded (a 12-deep items chain is frozen), both decoders
refuse a base64 length `% 4 == 1`, `cacheClear` keeps non-hash keys, the
decompression reader is released on every exit, and the loader accepts
cross-realm buffers and views.

### L-P18: Pulumi, Terraform, and CDK generate targets (codegen half)

`active generate` speaks to the three IaC consumer tools while Active
stays the source of truth:

- `--to terraform|tf` emits an HCL `variables.tf`: one variable per root
  field with its native type, description, static default, `sensitive`
  for secrets, and validation blocks for integer-ness, bounds, string
  lengths, patterns, formats, enums, null-only fields, closed empty
  tables, and scalar-array element constraints. Duration and Bytes are
  canonical integer milliseconds/bytes, with an integrality check. The
  output is `terraform fmt`-canonical and `terraform validate`-clean; the
  gate also proves plan-time acceptance of valid values and rejection of
  out-of-range, wrong-enum, bad-format, fractional-duration, and
  extra-key values.
- Terraform refuses what it cannot state faithfully: a **structured
  table** (a `terraform plan` probe on 1.9.8 shows object conversion
  silently discards attributes outside the type, so the binding would
  drop keys), a `Blob`, a `OneOf`, a `requires`, an array of structured
  tables, a nested array, an array of Blobs or unions, a computed
  bound/length/pattern/format/default, and anything material (enum
  member, pattern, format, or default). HCL template sequences in
  authored prose or defaults (`${`, `%{`) are doubled (`$${`, `%%{`) so
  they render literally instead of interpolating; multi-line
  descriptions keep their line breaks. An array of empty closed tables
  validates every element. Refusals are hard errors naming the field —
  never silent drops. The codegen gate pins the whole refusal surface
  and verifies Terraform 1.9.8; it fails closed when Terraform is absent
  (an explicit `ACTIVE_ALLOW_NO_TERRAFORM=1` opt-out prints a visible
  SKIP for a documented structural run).
- `--to pulumi` and `--to cdk` emit the proven TypeScript interfaces +
  zod schema plus a native reader (`readPulumiConfig` on
  `pulumi.Config.getObject`, `readCdkContext` on
  `construct.node.tryGetContext`) that validates the `"active"` object
  before the program sees it. They inherit the TypeScript refusals.
- The zod target now uses Active's own anchored regex for every named
  format instead of zod's `.email()`/`.url()`/`.uuid()`: those are
  narrower (zod's email TLD rule rejects `a@b.c`, which Active accepts),
  so a binding built on them rejected valid documents. One regex source
  now drives JSON Schema, Terraform, and Zod.
- Two generator gaps surfaced while proving the targets: a table/array
  default (`Any(default = { flag = true })`) is a value expression, not a
  literal node, so it was treated as dynamic and its field as required;
  `static_value` now builds the static aggregate, the JSON Schema and Zod
  targets emit it, and the field is optional. `Any` fields also returned
  early with `true`, silently dropping their default/description/
  deprecated annotations; they now emit an empty schema object plus the
  shared annotations. Zod defaults are type-directed (a Duration default
  uses its canonical `ms` number, not the wire wrapper).
- No diagnostic code is minted: codegen refusals are hard `Err`s naming
  the field/feature, matching the existing Go/Rust refusal surface.
- The codegen gate grows: generated Pulumi/CDK modules are compiled with
  `tsc --strict` and run against the same valid/invalid values as the
  zod target; Terraform is `fmt`/`validate`/plan-tested; CI installs
  Terraform 1.9.8 for the gate. Spec `spec/converters.md` §7 records the
  mappings, refusals, and the regenerate-never-commit workflow.


### L-P44: units as types (dimensional analysis)

Dimensional safety is a named diagnostic on every arithmetic operation.
The evaluator's type step now reports `dimension mismatch: Add combines
quantity:V and quantity:A` (both dimensions named) instead of a generic
"unsupported binary op", and absolute temperature or decibels refuse
arithmetic with the rule named (`affine quantities have no arithmetic`)
while equality and ordering still work through the canonical form.

Negative duration results are T001, never clamped: `1s - 2s`,
`1s * -1`, and `1s / -2` used to silently produce `0ms` — the B-011
failure on the arithmetic surface, where an authoring mistake became
"expires immediately". The B-011 pin (negative durations are rejected,
`heal.rs:258-263`) now governs results as well as coercions; zero stays a
valid duration and addition overflow keeps its documented saturation
policy.

A scalar divided by a duration is the per-second rate (`1024B / 1s` →
`1024.0`; bytes are `Int` at evaluation, so this is the bytes/duration
rule). Division by zero names itself for durations, quantities, and a
scalar over a zero duration; the affine rule wins where both apply
(`20Cel / 0` is an affine-temperature error). Negating an absolute
temperature below 0 K is T001, and `-0K` exports as canonical `0.0 K`;
the parser's folding keeps valid negative Celsius/Fahrenheit readings.
`-0s` is zero, and decibel negation (`-3dB`, attenuation) is preserved.
A NaN factor is reported as NaN, never as a negative duration; duration
scaling overflow keeps the documented saturation policy, and integral
factors take an exact integer path. A folded `Cel`/`Fahr` literal below
0 K (`-300Cel`) is T001 rather than clamped to absolute zero, matching
the `-5K` rule. Negative zero is canonicalized to `0.0` in every numeric
dimension (one zero, one content hash). T001 is reused — its published
meaning already covers a dimension mismatch — so no diagnostic code is
minted. The rules live in the type-checking step of evaluation, the only
layer that sees operand dimensions (conflict note in
`audit-pack/DESIGN-L-P44.md` for Bud); the schema layer keeps
value-vs-bound dimension errors (T003).

Spec `specification.md` §4.1/§4.3 and `validation.md` §10.2 record the
table and the pin; tests in `active-core/tests/dimensions.rs` and the
evaluator's own unit tests cover each operation, the named errors, the
zero cases, and the unchanged values for dimension-correct documents;
conformance vectors 0062–0069.

### L-P25: generated contracts proven by differential test

The JSON Schema generator is now proven to be the contract, not a sketch.
`active-core/tests/generated_contracts.rs` walks every schema-bearing
`.active` file in the repository corpus (conformance cases, examples, the
standard schema library, docs-site, tests, agent-kit vectors, fixtures),
renders each schema back to Active source, generates boundary/omission/
extra-key/`requires` candidates from the schema tree (the deterministic
L-P66 family discipline), evaluates each through the shipped resilient
engine, and validates the wire JSON against the generated schema with the
pinned Python `jsonschema==4.26.0` already used by the codegen and
output-schema gates (an external batch check; the Rust dependency graph is
unchanged, and no network crates enter it). A verdict disagreement fails
the test; the Active schema is never loosened. 91 schemas and 1843
candidates pass with zero divergences; a coverage gate requires the
exercised schemas to remain the majority of the schema-bearing corpus,
so a growing pile of skips fails the test.

The differential test exposed and this change fixes the live contract
gaps: the schema now declares its dialect (`$schema: draft-07`);
disjunctions emit `anyOf` (Active accepts any branch; `oneOf` rejected an
`Int` of an `Int|Float`); `requires` emits the full biconditional as
`allOf` conditionals (forward enablement + the reverse T010 rule) instead
of a forward-only `dependentRequired` that ignored disabled triggers;
conditional fields are no longer in the unconditional `required` array
(the trigger-disabled T004 excuse) and every binding target (TypeScript,
Zod, Go, Rust, Python) types them optional; named formats emit Active's
own regex as `pattern` so `uuid`/`semver` are enforced where `format` is
annotation-only; blob `max_size` is a validating keyword and the wire
`media_type` accepts both the authored type and the redaction marker a
tainted identity exports; and a duration's `ms` magnitude carries
`minimum: 0`, so a negative duration no longer validates. Enablement
candidates for an `Any`/`OneOf` trigger cover every disabled literal
plus the zero-quantity wire shape (`0%`/`0Hz`), closing a fail-open
case. A closed root contract allows the document metadata keys the
validator exempts.

Review round two closed five more: a `requires` target spelled through a
`let` binding now resolves to the same conditionals as a literal, and a
target computed at evaluation time is listed under
`x-active-requires-computed` and counted instead of silently accepted;
the blob media `enum` accepts the tainted marker; the `Any` trigger's
zero-quantity shape; a statically known bound the engine cannot order
(`Int` min `50%`, float `Bytes`/`Duration` bounds, unit `min_len`)
renders an unsatisfiable field (`not: {}` with a `$comment`) instead of
a bound Active never enforces; and a unit-spelled static default
(`30s`, `1KiB`) renders its wire value and no longer makes the field
`required`.

Review round three closed the remaining boundary gaps: `let`-spelled
numeric bounds and unit blob `max_size` now reach every target (Go tags,
zod, JSON Schema) instead of being treated as dynamic; a dangling
literal `requires` target makes its table unsatisfiable (`not: {}`),
matching the T003 evaluation reports for every document; TypeScript/Zod,
Go, Rust, and Python refuse a schema with an unsatisfiable field (the
JSON Schema target states it exactly, including an unknown format name,
a static non-string pattern/format/media_type, and a negative or
non-integer blob `max_size`); Go carries Duration/Bytes bounds as
validator tags and zod carries the blob size/media constraints; the
harness walks `OneOf` branch tables for `requires` and bounds, includes
dangling-target and binding-bound fixtures, and its coverage commentary
records why parse-negative fixtures stay outside the ratio. Dotted or
root-absolute `requires` targets stay annotated `x-active-requires` and
counted as known limitations. Spec `spec/converters.md`,
`spec/schema-extensions.md` §4; conformance vectors 0059–0061 (Bytes
bound, Duration bound, nested requires-disabled T010).

### L-P41: patch and repair commits are atomic, with receipts

Patching is now validate-then-commit. The engine's `apply_patches` applies
the whole directive set to a staging clone and installs it only when every
directive succeeds; a fatal directive (metadata rewrite, immutable target,
invalid path, rename collision) leaves the caller's tree byte-identical.
A blocked or missing target stays W004 (a skip, not a failing directive).
A nested key typo now emits `@rename("server.old", "new")` — the parser's
plain-leaf form — instead of a dotted target the parser refused, so nested
typos reach clean; the full endpoint stays in the plan metadata, and the
destination/metadata/immutable checks resolve it under the source's parent
(which also closes the rename-to-absent-immutable-path gap).
`active repair --output` publishes through the atomic same-directory
temp-and-rename path: a refusal or graceful abort leaves the destination
byte-identical and no `.tmp` behind (a hard kill can leave a uniquely
named temp, never a partial destination). `--receipt` writes an L-T06 envelope
v2 (also atomically) on success and on refusal: the payload is the
structural applied set plus source/result hashes, the receipt carries
`applied` and `document_clean`, and directives/values never appear (a
directive can carry a value). A refused repair writes a failed receipt
with the attempted set and a failure class, and no output.

`active apply`'s plan receipt gains `steps` (the applied set);
a refused apply writes a `refusal` receipt (applied false, the stable
`[class]`, and the plan hash/steps only after the MAC and approval
verified) and never touches the baseline. All receipt writers now publish
atomically, including `write_envelope_v2`. The plan-receipt schema is
updated and the output-schema gate validates both the success and refusal
shapes. Honest scope: every shipped commit is single-file; no multi-file
overlay writer exists, so multi-file atomicity is not claimed (a future
overlay needs a two-phase journal). Spec repair §3.1, reproducibility §4e,
tool-result-envelope §1.1, audit-trail; docs/tooling; CLI + core tests and
three negative controls.

### L-P14: evaluated values are frozen at the boundary; determinism is D-1

`spec/reproducibility.md` §1.2 names the determinism property **D-1**: for
a fixed input tuple (source and include bytes, injected environment,
engine configuration, evaluator build), evaluation produces byte-identical
canonical JSON, identical diagnostics, and the same `content_hash` /
`bound_content_hash`; wall time may refuse a run but never changes a
value. A dedicated `determinism.rs` test pins the property for tables,
strict mode, injected env, redacted secrets, profiles, and fresh engines.
The `content_hash` canonicaliser now sorts object keys recursively, as
§3 has always specified (`serde_json` runs with `preserve_order`, so the
old code followed source order); the same table in another key order now
hashes identically, the hash stays over the redacted tree, and the two
shipped example envelopes whose payloads were not already sorted carry
refreshed hashes.
The boundary is now explicit: the C ABI value handle is opaque and every
reader takes `const` (only `active_value_free` takes a mutable pointer, for
ownership release); a header-surface test allowlists every `ActiveValue`
export and a runtime test proves mutating the returned JSON copy cannot
change the handle. The WASM JS shim deep-freezes its result record and
diagnostic items (asserted by the conformance runner), and its typings are
readonly. No export computes a hash over a host-owned mutable object, so a
host that copies and mutates a value holds a different value. Docs
(`docs/FFI.md`, `docs/bindings.md`), spec, and the boundary tests ship
together; no header change.

### L-P11: closing a table is an auditable promise

`active compatibility` now reports every `closed` flag change as C046 at
error severity, in both directions: closing rejects keys that were
addable, and opening withdraws the "no extra keys" promise readers may
rely on (a widening that adds or withdraws a promise is no longer treated
as a compatible branch relaxation). The schema root and disjunction
branches are covered; a close/open inside a `OneOf` is one C046, not a
removed branch. A clean L-T06 receipt gains `closed_tables`: every closed
schema table instance with its dotted document path and the key names
present at it (sorted, names only — never values or material, and the
walk runs over the redacted document). The member binds through
`receipt_digest`. Closing never changes the evaluated value. Surfaces
agree: the formatter renders and round-trips the flag, the validator owns
T005, codegen emits `additionalProperties: false`, and lint stays silent
(T005 is total; a lint duplicate would double-report). Spec validation
§10, schema-evolution §2, tool-result-envelope §1.1, diagnostics/explain,
conformance vector 0058.

### L-P10: schema disjunctions and the `requires` biconditional

Schema fields gain `OneOf(A, B, ...)`: a disjunction whose branches are
full schema types. A value is accepted when any branch accepts it (each
branch's constraints apply, and branch trials are transactional); a value
failing every branch is one T002 naming the branch list and up to four
branch reasons. Coercion needs exactly one coercible branch; two are
ambiguous. A default is the weakest disjunct, fills only when no source
provides the key, and must satisfy a branch — checked on every evaluation
in both modes. `requires` is now a biconditional: a present field with a
disabled trigger is the new T010, while B-001's absent-field excuse is
unchanged. JSON Schema and OpenAPI render `oneOf` with per-branch
constraints and the default (corrected later in this release: the
differential test found `oneOf` rejects an `Int` of an `Int|Float`
union, so the shipped keyword is `anyOf` - see the L-P25 entry above);
TypeScript, Zod, and Python render unions;
Go and Rust refuse instead of widening the field. `explain` gains T006 (a
pre-existing gap) and T010. Spec validation §3/§5/§9, grammar §2.10,
schema-evolution, converters; conformance vectors 0049–0053.

### L-P05: `eval --pure` (an enforced purity mode)

`active eval --pure` refuses ambient input before evaluation: any
`env.NAME` read (including a `secret.env` locator), any include without a
content pin, and any profile override is E047, fail-closed. The check
lives in the engine (`Engine.pure`), so FFI/WASM hosts get the same
refusal; the document's own profile block and `active_profile` key stay
allowed, and an injected environment snapshot is refused too. A pure
document evaluates identically with and without the mode (same bytes,
same content hash); default evaluation is unchanged. Spec
`spec/reproducibility.md` §1.1, `docs/tooling.md`, diagnostics/explain,
vectors 0054–0057 (the shim harnesses are pinned until they expose the
mode).
