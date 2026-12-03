# Debugger: steps, breakpoints, replay, reduction (TOOLING §5)

The debugger is a deterministic observer over the shipped evaluator.
It never re-implements evaluation and never reveals secret material.

## 1. Step trace (DEBUG.001)

`Engine::evaluate_with_steps(&module)` returns the same value and
diagnostics as `evaluate`, plus one `StepEvent` per arena node in
topological order:

```
StepEvent { node: u32, path: Option<String>, kind: String,
            tainted: bool, value: JSON, codes: [String] }
```

- `path` is the dotted value path when the node maps to one.
- `value` renders through the canonical redacting JSON mapping.
- `codes` lists diagnostics emitted while that node was evaluated.
- **Locator redaction:** every node inside a `secret(...)` locator
  subtree renders as `"***SECRET***"` with `tainted: true`. A literal
  locator is not Secret-kinded, so this is enforced structurally, not
  by the value kind. A container keeps its shape and each material
  leaf (string, number, …) renders the marker.
- **Complete sensitive set:** steps render after the walk, once every
  authored literal and runtime secret is known, so evaluation order
  cannot leak a copy into an earlier step. Any step whose render
  redacts a string or drops a blob payload reports `tainted: true`, so
  the `taint` breakpoint and the value never disagree.
- **Transforms run after the walk.** Profile merges, `@patch`
  directives, and schema-default fills apply to the final tree, so
  the root step shows the walked document; `eval` shows the
  post-transform tree. Inspect and hover resolve transform paths
  explicitly (the structural profile maps Set/Remove/Rename and
  schema defaults). A computed `active_profile` selector cannot be
  resolved statically, so the taint check consults a union of every
  profile and fails closed.

Determinism: same source, environment, profile, mode, and budget →
byte-identical step arrays.

## 2. Breakpoints (DEBUG.003)

Selectors match the first step:

| Selector | Matches |
|---|---|
| `taint` | first step whose value contains a secret |
| `path:<prefix>` | first step whose dotted path starts with the prefix |
| `code:<CODE>` | first step whose diagnostic codes include the code |
| `node:<n>` | the step at topological index `n` |
| `budget:<percent>` | the first step whose cumulative evaluated-node count reaches `percent`% of the configured `max_nodes` (1-100; a small document under a large budget never trips it, which is what a budget breakpoint is for) |
| `budget:nodes:<n>` | the n-th evaluated node (1-based), for deterministic small-budget checks |

The CLI prints steps through the match (or nothing and exits 1 when a
selector never matches). Budget selectors read the same resolved budget
the step engine runs under (`--budget-profile` or the explicit
`--max-*` flags), so a breakpoint and the limit that stopped evaluation
can never disagree.

## 3. Replay (DEBUG.004)

`debug::replay` compares the redacted content hash, the ordered
diagnostic codes, and the full step arrays. A wall-bounded preflight
runs with the same identity-only blobs as `eval` (no step collection),
so a document that evaluated successfully cannot fail replay on the
heavier canonical work (the preflight always runs: a caller's unlimited
wall clock is replaced by the canonical budget for it); two canonical
materialised step passes then run under the finite canonical wall budget
(`eval::CANONICAL_WALL_MS`, 30 s) and provide the hash, codes, and steps.
`--expect sha256:...` additionally pins the hash (the audit trail's
`result` value). Any mismatch exits non-zero. Replay hashes the
redacted, payload-free tree, so `--materialise-blobs` and
payload-resident secrets cannot change the identity. The budget and
mode are inputs: an audit produced under custom limits, `--resilient`,
or `--allow-parent-escapes` replays only when `active debug` receives
the same flags. Count and size limits still bind, so an untrusted
document fails fast. Steps are identity-only: payload bytes never enter
a `StepEvent`. A strict validation failure is not replayable: the audit
records `result = null` and `outcome = "failed"`, while replay returns
the validation error; compare the recorded code list instead.

## 4. Minimal failing case (DEBUG.005)

`debug::reduce(source, code, max_attempts)` deletes lines one at a time
while the target diagnostic code survives, through the real
parse/evaluate path. Lines that participate in a `secret(...)` call are
never deleted, so reduction cannot strand a secret literal outside a
redactable call. With a file context the reducer resolves includes, so
a code that lives in an included file is reproducible; signed reduction
(`--trust-keys` with `--minimize`) is rejected rather than silently
ignored. The result is always a subsequence of the original lines; the
attempt count is bounded and reported.

The bundle also reports `target_present` (whether the original source
emits the code at all); the CLI exits 1 when it is false, so an absent
target is never reported as a successful reduction. `debug::minimal_case`
wraps it with sizes for a regression bundle.

## 5. CLI

```
active debug --from <file> [--break SELECTOR] [--replay [--expect HASH]]
             [--minimize CODE] [--max-attempts N] [--format json|text]
             [--profile NAME] [--resilient] [--allow-parent-escapes]
             [--budget-profile P | --max-nodes N --max-depth N ...]
             [--trace FILE] [--at SELECTOR] [--back N | --forward N]
active debug --from <trace.json> --trace-replay [--expect HASH]
             [--at SELECTOR] [--back N | --forward N] [--format json|text]
```

Default action prints the step trace. JSON output wraps
`{breakpoint, matched, total_steps, steps}`; text output is one line per
step, then the breakpoint verdict.

Flag combinations are constrained: `--expect` requires `--replay` or
`--trace-replay`; `--break` conflicts with `--replay`, `--minimize`,
and the trace queries; `--replay` conflicts with `--minimize`;
`--max-attempts` requires `--minimize`; `--back` and `--forward`
conflict with each other; `--trace` conflicts with `--replay`,
`--minimize`, and `--break`; `--trace-replay` reads `--from` as the
trace file and refuses the input-evaluation flags (`--profile`,
`--resilient`, `--allow-parent-escapes`, `--trust-keys`, and explicit
`--max-*` limits) instead of ignoring them.
An invalid combination is a usage error (exit 2 for clap conflicts,
exit 1 for the runtime-checked pairs `--trust-keys`/`--minimize`,
`--expect` without a replay, and the `--trace-replay` input-flag
refusals), never a silently ignored flag. `--minimize` honors the budget,
`--profile`, `--resilient`, and `--allow-parent-escapes` inputs: the
reducer parses and evaluates candidates under the same mode, options,
profile, and count/size limits as the run being explained (it disables
the wall clock for candidates unless `X002` is the target, so reduction
is deterministic).

The `--minimize` report carries the reproduction inputs, not just the
source:

```json
{
  "target_code": "W005",
  "target_present": true,
  "attempts": 12,
  "original_bytes": 480,
  "reduced_bytes": 96,
  "reduced": "port = 1\n",
  "env": ["APP_PORT"],
  "budget": {
    "max_nodes": 100000,
    "max_depth": 256,
    "max_array_len": 100000,
    "max_keys": 100000,
    "max_wall_ms": 0,
    "max_value_size": 10000000,
    "max_total_value_size": 100000000
  }
}
```

`env` lists the environment variable names the document reads, sorted
and deduplicated; host values are never read, and the reduced source
already contains the same `env(...)` references. `budget` is the
effective resolved limit the reducer used (a wall clock is shown as 0
when it was disabled for determinism).

## 6. Secret guarantee

No step, breakpoint, replay report, or reduction bundle contains raw
secret material: the value mapping redacts Secret values, locator
subtrees are replaced structurally, and `--minimize` rewrites authored
secret literals to `"***SECRET***"`. A duplicate of a known secret
value elsewhere — another string token, a blob payload, a comment, or a
base64/hex encoding of the value — is redacted too. Matching uses exact
decoded token equality plus a substring match for known values of at
least four bytes (so a secret embedded in surrounding text is caught
while a short secret cannot rewrite unrelated strings); comments use
substring matching throughout (they are non-semantic); canonical
`secret.env("NAME")` arguments are exempt. Padded, unpadded,
and URL-safe base64 plus hex (with optional `0x` and whitespace) are
decoded when they form the whole value; an encoded secret embedded in a
longer string is not decoded. Both triple-quoted string forms are
dedented before matching; escaped dollars are unmarked in both the
`"""` and `"…"` forms where the lexer marks them (a genuine U+E000
stays). An interpolation keeps `${…}` in
its token text, so a known value anywhere in that text redacts the
token. If the document fails hard before every secret node is walked,
the bundle fails closed and redacts every string literal except
canonical env names and structural literals — include targets, profile
names, the active-profile selector, and `@patch`/`@remove`/`@rename`
path arguments (each one bare string token, never an interpolation) —
which the bundle must keep to stay reproducible. Bytes that a healed
or malformed token stream leaves between tokens are swept separately,
so a nested quote cannot carry a value past the token pass; a
recognized token, identifier, or keyword is never rewritten by that
sweep, and a malformed interpolation is redacted as one string slice. Taint
is structural, so a plain
value used as a locator (a `let`, a table field, an environment lookup)
and any interpolation, reference, or container built from it are
material even without a `Value::Secret` marker; containers keep their
shape and every material leaf carries the marker, whatever its kind
(a number used as a locator is material too). A profile or patch value
that sits at a material path seeds its resolved text, so a copy
elsewhere redacts; a node still visible through a benign export path
after every transform stays readable in that slot. Known secret
substrings
are redacted longest-first, and an existing marker is opaque to the
ordinary pass, so a secret whose text overlaps the marker cannot
rewrite it; a known value that itself contains the marker is matched
against the unsplit text first, so it can never hide behind the
marker. A line break
between `secret` and `(` (which the parser rejects) is normalized for
redaction only, so malformed calls still redact. The `secret` keyword
matches case-insensitively, so `Secret(` and `secret.Env(` are still
calls. `secret.env(NAME)` names are metadata and survive; later
arguments (such as a default) are redacted. If a call has any shape
other than `secret(` or `secret.env(` — stray dots beside `env`,
`secret env(`, a dotted identifier run, a case variant — or an env
call carries anything past its name, the redactor fails closed by
redacting every string literal in the document except the canonical
`secret.env("NAME")` names, and the reducer protects those call lines.
Regression tests pin the locator, let/env-backed, interpolation,
tainted-blob, newline, table-ref, reduction-stranding, and
malformed-punctuation cases.

## 7. Trace (DEBUG.006): record, address, cursor, queries

A trace is a recorded, content-addressed evaluation session: the full
ordered walk plus the identity inputs that make it reproducible. It
holds the shipped `StepEvent` array; it introduces no new observation,
no second evaluator, and no new value rendering. A debugging session
is served by reading the record: "the state of the world when this
value became tainted" is a query over recorded steps, never a re-run.

### 7.1 Format

```
Trace {
  trace_version: 1,
  source_sha256: "sha256:<64 lowercase hex>",
  env: [NAME, ...],             // names only, sorted and deduplicated
  profile: string | null,       // the effective --profile selector
  mode: "config" | "data",
  budget: { max_nodes, max_depth, max_array_len, max_keys,
            max_wall_ms, max_value_size, max_total_value_size },
  steps: [ { ...StepEvent fields..., identity: string } ]
}
```

Every entry is the shipped `StepEvent` (node, path, kind, tainted,
redacted value, codes) plus the L-P30 node identity computed at record
time from the live module (label map and graph): a keyed node's dotted
path, an anonymous node's rooted structural path (a keyed ancestor plus
`/<key>` or `/#<slot>`). A document whose nodes cannot be assigned
unique identities - two different nodes claiming one canonical path -
is refused for trace recording; an entry is never keyed by an arena
index, which is not stable across parses. If the graph map is
incomplete for a keyed entry, its recorded path is its identity.
Schema, check, and include artifacts that are not document value nodes
are rooted in an `@` namespace no value path can occupy:
`@schema`/`@schema:<name>`, a content-pinned `@include:<sha256>` when
the root carries an include stamp, or a value-free `@detached/<label>`;
duplicate roots get a deterministic ordinal. Every identity is redacted
through the evaluator's runtime secret profile as a whole and segment
by segment, so a key equal to a secret value is matched exactly even
when the secret is shorter than the substring floor, and a secret that
spans a separator (`a.b`, `s/#0`) is still caught. Detached labels keep only the schema
type kind, never a constraint argument or literal, and a redaction
collision gets a deterministic ordinal. An identity never embeds a
schema default, a literal value, or an arena index. `env` holds environment
**names**, never host values. Values are redacted
exactly as in §1, and the step array is a full walk: recording never
uses the incremental memo and never records a delta. Recording runs
the same two materialised passes as replay (§3) under the finite
canonical wall budget (LANG-C-008), and the recorded `budget` states
the limits those passes actually used.

### 7.2 Address and carriage

The trace serialises into the L-T06 tool-result envelope v2
(spec/tool-result-envelope.md §1.1c): the trace object is the payload,
and `result` is `sha256:<64 hex>` over the trace's canonical redacted
JSON (recursively sorted keys). The receipt is a clean v2 receipt with
`result`, `mode`, the optional document profile selector, and the
standard seven-field resolved budget. The envelope grants its receiver
`inspect` only (never the producer's evaluate/apply/sign set): a trace
is a read-only artifact, and a `--trace-replay` receiver therefore
needs only `inspect`. A source-backed query (`--at`/`--back`/`--forward`
without `--trace-replay`) evaluates the document and needs `evaluate`;
`--trace` evaluates, grants inspect, and writes, so the producer needs
`evaluate`, `inspect`, and `apply`. Two identical runs produce the
same address; a loaded trace is verified by recomputing it. `--expect
sha256:...` pins the address on both `--replay` (the evaluated
document) and `--trace-replay` (the trace). A payload whose recomputed
address differs from the envelope's `result` (or from the receipt's
`result`, or from `--expect`) is refused, and so is a `tainted` claim
that disagrees with the recorded steps. The receiver also requires the
received payload to be exactly the canonical recorded form: an unknown
or normalised member would otherwise let two different JSON documents
share one address. A trace envelope's v2 shape is checked explicitly
(version, receipt outcome/result/mode/profile/budget, the
capabilities/attenuation link when capabilities are present, and the
sender's shape when present), because a trace replay never runs the
document evaluation gate.

### 7.3 Cursor and world

A trace is a total order, and a cursor is an index into it. The world
at cursor `i` is:

```
world(i) = { steps[j] : j <= i }
```

Steps are in topological order, so `world(i)` is exactly the set of
nodes whose values were known when step `i` ran. Stepping back moves
the cursor; it undoes nothing, because the trace is immutable.
`world(i)` is a pure read of the record: byte-identical on repeated
reads, on any machine, once the trace is loaded. No query evaluates
the document.

### 7.4 Fixed query set

The surface is closed. `--at <selector>` resolves the first step the
selector matches through the §2 matcher and prints `world(i)`:

| Query | Answer |
|---|---|
| `--at <selector>` | the matched step (through the shipped matcher) and `world(i)` |
| `--at taint:<path>` | the first step at which `<path>` became tainted (`tainted: true` with a path starting with the prefix) and `world(i)` |
| `--at code:<CODE>` | the step that emitted `<CODE>` and `world(i)` |
| `--back N` | move the cursor back `N` steps from the matched step, or from the end of the walk when there is no `--at` |
| `--forward N` | move the cursor forward `N` steps from the matched step, or from the start of the walk when there is no `--at` |

A selector that matches nothing exits 1. JSON output wraps
`{trace, query, cursor, world}`; text output prints the world's steps
with their recorded identities and the cursor position. Every answer
is recorded steps, so there is no path from a query to secret
material.

### 7.5 Trace-size bound

The trace is evaluated data and is charged. `max_trace_bytes` bounds
the cumulative serialised step array (spec/budgets.md §2c): 64,000,000
bytes in the strict profile, 256,000,000 in interactive, 1,000,000,000
in trusted. The recorder charges each entry as it is appended. Past
the bound the command refuses with **X007** and emits no trace - no
partial record, with or without a marker. A partial trace would break
the §7.1 whole-walk rule and answer queries wrongly while looking
complete. The bound is a safety invariant, not a flag: raising it
requires selecting a budget profile, never a `--max-trace-bytes`
override. A loaded trace is checked against the receiver's profile
bound too; over it the receiver refuses with X007 and reports that the
trace **exceeds this receiver's bound** (the producer did emit it). A
writer serialises the trace envelope **compactly**: pretty indentation
grows with value nesting and could make a legal trace exceed the
receiver's cap; a writer refuses an envelope that would exceed that
cap. A receiver caps the file it will read at four times the bound plus
2 MiB (the compact envelope and receipt add bounded overhead); a larger
file is refused before it is read. A recorded value whose
evaluator depth passes 2048 (the trusted profile's `max_depth`) is
refused at record time; the JSON depth is that plus one, and the
reader accepts up to 3072 levels for the envelope and step wrappers, so
a legal trace always fits its own reader.

### 7.6 What a trace is not

A trace is not a second evaluation: it wraps the steps it is given.
It is not a delta: it records the whole walk. It is not mutable: a
cursor moves over the record. It is not a live debug-adapter protocol:
it is a recorded, shareable artifact. Redaction is inherited from §1
and §6 and is unchanged by recording.
