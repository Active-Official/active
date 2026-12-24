# Tooling guide (human + agent)

One page per surface. Every command below is covered by tests; the
machine-output shapes with a committed schema are pinned in
`docs/schemas/` and validated in CI.

## Language server

`active-lsp` speaks LSP 3.17 over stdio. Advertised capabilities:
diagnostics, hover, definition, references, rename, completion (schema
fields, lets, literals, units, mode/capability keys), code actions
(healing, extract-let, style conversion, depends_on, mode marker,
`@ai_immutable`, multi-step repair plan, and the per-diagnostic
mechanical fix), inlay hints, semantic tokens
(keyword/string/number/comment/property/variable/operator plus custom
`secret`, `mode`, `contentAddressed`, `schema`), full and range
formatting, document and workspace symbols, and the custom
`active/graph`, `active/impact`, `active/why`, and `active/analysis`
methods. A healed document is announced once at first publish and always
publishes its healing diagnostics; a mechanical fix inserts the exact
`@rename`/`@patch` directive `active patch` would print.

Analysis is hermetic (no ambient environment) and budgeted on both
halves; a trip publishes a coded diagnostic instead of hanging: E029 when
a parse bound trips (4 MiB input, 1,000,000 arena nodes, a parse wall
budget that scales with input), X0xx when evaluation exceeds the strict
budget.

## Inspector

```sh
active inspect --from svc.active                    # schema contract (INSPECT v2)
active inspect --from svc.active --path server.port # one value
active inspect --from svc.active --path token --format text
active inspect --from svc.active --path token --profile production
```

Path reports carry kind, redacted value, taint, size, content-addressed
identity (`blake3:…`, size, media type), schema constraints, and
dependency provenance. Version 2 adds `layer` and a bounded, redacted
`merge` record (winning source and losing source identities; no values;
truncation reported). The diagnostic side of the same attribution: a
validation failure at a path an include or profile wrote names that
source in its message (L-P21), and a plain include fill — which has no
merge conflict — is attributed through the include's recorded source.
The `layer` text is redacted like any other authored label. A patch-rewritten
value reports its `patch:<op>` layer (`patch:set`, `patch:remove`,
`patch:rename`, including a rename destination) and no merge source, an
array-container record covers every element, and a caller that supplies no
runtime map — or a truncated one — gets no guessed merge source. Taint is structural and value-aware: a plain
value used as a `secret(...)` locator (a `let`, table field, or `env`
lookup), any interpolation or container built from it, a copy of a
runtime secret, and a blob payload embedding one all report
`"***SECRET***"` with `tainted: true`, even though no `Value::Secret`
marker exists at runtime. The CLI evaluates through a taint probe that
retains payloads without charging per-alias copies, so a
payload-resident secret is noticed and the report still carries no
payload bytes. Inspection always uses the shipped default resource
limits (it has no `--max-*` flags); a document that needs a larger
budget must be evaluated by the embedding caller.
Containers keep their shape; only material leaves are replaced, and
known secret substrings are redacted anywhere they appear. Schema:
`docs/schemas/inspect-value.json`.

The schema report (`active schema inspect`, no `--path`) lists every
field with its kind, type, requiredness, constraints, and provenance. It
also carries `truncated` and `truncated_at_depth`: a hand-built arena
nested past the 64-level inspection bound reports truncation instead of
silently dropping fields (a parsed schema cannot reach it, because the
parser caps schema nesting at 64).

Every path report also carries an `effects` object (L-P45,
`spec/effects.md`): the closed set `reads-env`, `contains-secret`,
`came-from-include`, `came-from-profile`, with bounded labels (env
names, include labels, profile names) and never a value. A covered path
with no effects has an empty `set`; a path the recorder did not cover
reports the string `"unknown"`, never an empty claim. If the record says
`contains-secret`, the report's value must already be redacted; a raw
material value refused at that boundary is **E053**.
`active budget explain` carries a `gas` object (L-P64,
`spec/budgets.md` §2d): one DP unit, a parse/resolve/materialise table,
the run's deterministic total, the effective ceiling, and a bounded
top-256 bill whose rows plus `parse`, `resolve`, `dynamic`, and `other`
sum to the total. The text form prints the total, the ceiling, and the
top five bill rows. Gas is a reading of the shipped cost model, not a
second budget; overruns remain X001-X006 and their receipt carries the
same object.
`active why` carries the same effects for the winner plus a `losers`
array: a profile/base loser shows its resolved effects, an include
loser shows `"unknown"` with its label/file/line, and the merged value
is never tainted by a loser.

## Debugger

```sh
active debug --from svc.active                       # step trace (JSON)
active debug --from svc.active --break taint --format text
active debug --from svc.active --replay --expect sha256:…
active debug --from svc.active --minimize T003
active debug --from svc.active --trace session.json  # recorded trace
active debug --from svc.active --at taint:token      # taint moment
active debug --from svc.active --at taint:token --back 3
active debug --from session.json --trace-replay --expect sha256:...
```

Steps are secret-safe by construction (locator subtrees redacted).
Breakpoints: `taint`, `path:<prefix>`, `code:<CODE>`, `node:<n>`,
`budget:<percent>` (cumulative nodes against `max_nodes`), and
`budget:nodes:<n>` (the n-th evaluated node). Replay compares hashes,
codes, and traces. Reduction deletes lines while the target code
survives and exports the reproduction inputs: the reduced source, the
environment variable names it reads, and the effective budget.

`--trace FILE` records the full walk into an L-T06 envelope v2: the
trace is addressed by `sha256:` over its canonical redacted JSON, so a
session can be shared by hash. `--trace-replay` reads that envelope
from `--from`, verifies the address (and `--expect` when given), and
answers from the record; it never re-evaluates. `world(i)` is the
prefix of the recorded steps through cursor `i`; `--at SELECTOR`
resolves a moment through the breakpoint matcher (`taint:<path>` scopes
the taint query to a path), and `--back N` / `--forward N` move the
cursor. A trace that would exceed `max_trace_bytes` is refused with
**X007** and no trace is written; the bound follows the budget profile
and has no command flag. `--trace` evaluates, grants `inspect` to the
receiver, and writes, so the producer needs `evaluate`, `inspect`, and
`apply`. A source-backed query (`--at`/`--back`/`--forward` without
`--trace-replay`) evaluates the document and needs `evaluate`; only a
`--trace-replay` and its queries read a record with `inspect` alone.
Spec: `spec/debug.md §7`, `spec/budgets.md §2c`.

The debugger also has a language-server bridge (spec/lsp.md):
`active/debug/steps` takes `{textDocument: {uri}, breakpoint?}` and
returns the same redacted step array, so an editor can show the trace
without spawning the CLI. Spec: `spec/debug.md`.

## Visualizers

```sh
active viz graph  --from svc.active --format mermaid
active viz taint  --from svc.active
active viz taint  --from svc.active --profile production
active viz budget --from svc.active
active viz budget --from svc.active --profile production
active viz schema --from svc.active
active viz repair --from svc.active
```

Load any JSON export into `viz/index.html` for a dependency-free view.
Shapes: `docs/schemas/{graph,taint,budget}.json`.

## Serve documents over stdio (L-T05)

```sh
active serve --max-frame 16777216
```

A long-lived document transport: stdin carries `u32` little-endian
length-prefixed JSON requests (`{id, source, name?, env?}`), stdout
carries one L-T06 envelope v2 per request (`{id, envelope}`). The frame
cap is enforced from the length prefix before any allocation; an over-cap
frame gets one clean `E029` error frame and the server stops. The server
is hermetic (no include reads, no ambient environment — only the
request's `env`) and refuses a document over the parse cap before
parsing. EOF ends it. Spec: `spec/serve.md`; vectors:
`conformance/serve/`.

## Propose and gate (L-P62)

```sh
active gate svc.active --format json --receipt svc.receipt.json
active propose --request "a service on port 8080" \
  --generator "my-llm-cli" --rounds 2 --output svc.active
active propose --request "add a port" --candidate candidate.active
```

`active gate` verifies one candidate with the same per-file checks
`active test` runs (parse, healing, canonical format, strict evaluation
and validation, project lint) and accepts or rejects it; `--receipt`
writes an L-T06 envelope v2 whose `result` binds the redacted accepted
value. A clean receipt also audits every closed schema table
(`closed_tables`: dotted path plus the key names present, never values).
`active propose` runs the verify → repair → re-verify loop over a
caller-supplied candidate or a generator command (the request goes to
its stdin, the candidate comes from its stdout); the loop is bounded
(default 2 rounds, cap 5) and fails closed with H008 naming what
remains. An output file is written only for an accepted candidate. Spec:
`spec/propose-verify.md`; vectors: `conformance/lp62/`.

## Repair browser

```sh
active repair --from svc.active --browser
active repair --from svc.active --apply-step 0 --format text
active repair --from svc.active --cherry-pick server --output fixed.active
active repair --from svc.active --output fixed.active --receipt fixed.receipt.json
```

`--browser` pairs diagnostics with the multi-step plan (no source text,
so authored secrets are never echoed). Partial application applies only
safe steps inside the index bound or path prefix. Every applied step in
the plan carries a `proof` sketch (L-P53): the blocking codes it removed,
any it introduced, and any evaluated path outside its own that changed,
checked by the loop's next evaluation over redacted trees; `--format
text` prints it under each `applied` line. Spec: `spec/repair-ui.md`.

`--output` is a commit (L-P41): the composed source is validated first,
then published atomically (no partial file; a refusal leaves no temp, and a
hard kill can leave only a uniquely named one). The
`--receipt` L-T06 envelope records the applied set and the source/result
hashes on success, and a refusal writes a failed receipt with the
attempted set and a failure class - never a value or a directive's text.
A partial selection commits exactly the selected steps and reports the
subset's own verdict. Spec: `spec/repair.md` §3.1.

## Query CLIs

```sh
active graph svc.active query --query dependents-of --key server.port
active schema inspect --from svc.active --path port
active compatibility old.active new.active --format json
active capability --require-major 1
active mode --from svc.active --format json
active budget explain --from svc.active
active budget explain --from svc.active --path server.port
```

`eval --path P` and `inspect --path P` walk only the demanded cone `P`
(L-P40). The printed value equals the projection of the full value, and
evaluation and validation diagnostics are scoped to the cone's closure
(an ordered subsequence of the full run's records). The whole-document
static phase still runs first and still fails closed, so a cone never
hides a budget trip; the dynamic accountant charges only the closure, so
an undemanded dynamic amplifier cannot deny service to the cone.
`P` is a dotted path through the document root (`a.b`). A spelling the
cone resolver does not accept — an indexed path such as `arr[1]`, or a
top-level `let` binding name — keeps the pre-L-P40 whole-document walk;
`--path` still projects the correct value, so only the reported cost
model and `charge` describe the whole document for those spellings.
`--whole-document` on `eval` and `inspect` restores the pre-L-P40
behavior: walk the whole document and report its diagnostics while still
printing the cone. Whole-document surfaces (`lock`, `convert`, `doc`,
`gate`, envelopes, `debug --replay`) are unaffected. `--audit-trail` is
one of them: it forces the whole-document walk, so the audit's hash and
its `diagnostics` describe one reproducible whole-document run, while
`--path` still projects the printed value.
`budget explain --path P` runs the cone and reports that cone's cost
model (its `demand` names `P`); without `--path` it reports the full run.

## Database-style query (`active query`)

`active query` evaluates a document once and selects rows from the
evaluated value with `active-query/v1` (`spec/query.md`). Two forms:

```sh
active query "services.* where .timeout < 5s and is secret" svc.active
active query "services.db.password" svc.active --format json
active query --materialise short_services svc.active --views views.active
```

- Flags: `--format text|json` (default text), `--limit 1-10000` (default
  100), `--profile <name>`, `--budget-profile strict|interactive|trusted`
  (default strict), and the materialise pair `--materialise <view>
  --views <path>`. Global `--capability`, `--max-input-bytes`,
  `--parse-wall-ms` and `--sandbox-closure` keep their global meaning.
- Streams and exits: the report goes to stdout; diagnostics and the
  failure final line(s) go to stderr. Exit 0 ran (including zero rows),
  1 domain error, 2 usage.
- `--materialise` reads a sidecar whose root is exactly
  `views = { <name> = "<query>", ... }`, parses every query at load and
  resolves the named view; it still evaluates the document once and
  recomputes inline (the in-process memo is not a view store).
- A query whose planner estimate exceeds its own ceiling refuses X001
  before predicate evaluation, regardless of `--limit`, and prints a
  failure receipt; `--limit` bounds results, never the walk. `--max-nodes`
  is not a query flag: it would move the evaluation budget, not the
  planner.

## Multi-modal views (`active-view`, L-P56)

`active-view` renders one source as one of three projections:

```sh
active-view human   <file> [--style brace|indent|preserve] [--check] [--out <file>]
active-view agent   <file> [--payload|--hash] [--expect-hash <sha256>] [--out <file>]
active-view machine <file> [--out <file>] [--expect-hash <sha256>]
# common: --profile, --budget-profile, --max-*, --env KEY=VALUE, --pure
```

The human view formats the strict parse with `try_format` (default
`--style preserve`), keeps comments and include statements, never
evaluates, and refuses a healed source. `--check` renders nothing and
exits 0 only when the input bytes already equal the rendered bytes; any
other result is exit 1 with empty stdout. `--payload` and `--hash` are
agent-only projections of the one render; `--expect-hash` is legal on
agent and machine and compares the `content_hash`.

`--budget-profile strict|interactive|trusted` selects the fixed
`max_view_bytes` (16/64/256 MiB; machine effective
`min(ceiling, 32 MiB)`); `--max-*` never moves it. An explicit profile
wins over `--max-*` with one stderr warning. `--env` snapshots caller
pairs only (uppercase-folded); `--env` with `--pure` is usage exit 2, and
`--profile` with `--pure` refuses E047. The agent and machine views
evaluate strictly, redact once, and print diagnostics on stderr.

Streams and exits: stdout carries only the view (binary for machine,
with Windows stdout in binary mode and no CRLF translation); stderr
carries usage, the budget-profile warning, diagnostics, and one terminal
line. Exit 0 renders, 1 refuses, 2 is usage. Every usage reason is a
fixed `error: ...` line that never echoes an argv value, env name/value
or path.

`--out <file>` writes the fully rendered bytes atomically: render and
every refusal class decide first, then a temporary file in the target
directory is written, synced and renamed. An existing target is
byte-unchanged on any refusal. The final component must not be a
symlink/junction; `--out` may not be the input, an include, or a
multiple-hardlink target; an unprovable identity refuses. A write
failure is exit 1 with `error: cannot write --out file`. `--out -` is
stdout.

A rendered view over its ceiling refuses before any byte with
`X008: marshalled <surface> output exceeds the <surface> byte ceiling
(limit <N> bytes)` (`spec/budgets.md` §2f). Parse diagnostics are
recovered from the one parse and redacted before emission; an
error-severity parse or evaluation diagnostic refuses with no view, and
warning-only diagnostics render.

## Lineage

`active lineage <path> <file>` shows the provenance of one value path:
its winning source, the values it replaced, its effect set, its
path-scoped value hash, and its time stamp. The path grammar is the same
as `inspect --path`; a malformed path fails at projection with
`Error: cannot inspect ...`.

- Flags: `--format text|json` (default text), `--history 1-8` (default 1),
  `--profile <name>`, `--budget-profile strict|interactive|trusted`
  (default strict). No other lineage flag exists.
- Streams: the record is written to stdout; recoverable diagnostics and
  any refusal line are written to stderr. A refusal writes nothing to
  stdout.
- Exits: 0 on a record; 1 on a fatal evaluation, E053, a missing path or
  an X008 ceiling; 2 on a usage error.
- Ceiling: the final marshalled record is capped at 1 MiB
  (`MAX_LINEAGE_BYTES` 1048576). A final render over the cap refuses
  `X008: marshalled lineage output exceeds the lineage byte ceiling
  (limit 1048576 bytes)` before any byte is emitted. The ceiling is
  profile-invariant and is not a budget flag.
- Authority: both `evaluate` and `inspect`.

## Simulation

`active simulate <simulation.active> <document.active>` evaluates a
document under a mock environment/include closure and emits a report.
The simulation document supplies `environment`, `includes`, `profile`,
`models` and `stale_after`; the document never reads the ambient
environment or the real filesystem.

- Flags: `--format text|json` (default text), `--out <path>`,
  `--budget-profile strict|interactive|trusted` (default strict),
  `--today YYYY-MM-DD` (default the UTC system date). The four global
  flags (`--capability`, `--max-input-bytes`, `--parse-wall-ms`,
  `--sandbox-closure`) keep their global meaning.
- Authority: `evaluate`, then `inspect`, plus `apply` iff `--out`.
- Exits: 0 report; 1 every domain refusal (E060 stale/malformed, E048
  closure/profile/undeclared env, E015 containment, E027 material
  selector, X001-X006 budget, I/O); 2 usage.
- Streams: the report goes to stdout, or atomically to `--out`; on every
  refusal `--out` is untouched and stdout is empty. Diagnostics and the
  final refusal line go to stderr; a budget refusal adds one
  `receipt: <canonical JSON>` line.
- `--out` may not alias either input (file identity, not spelling):
  `Error: cannot write <path>: --out is the same file as the simulation
  input` (or document input), exit 1, inputs and pre-existing `--out`
  byte-identical.
- CI example: `cargo run --locked -q -p active-cli -- simulate
  tests/sim/prod-2027-01.active configs/service.active --format json
  --out target/simulation-report.json --budget-profile strict --today
  2027-02-15`.

## Semantic diff

```sh
active diff old.active new.active
active diff old.active new.active --format json
```

Compares the evaluated documents, not their text: every added, removed,
or changed value path with both types and a redacted scalar echo, the
schema compatibility findings (C040-C046), and the dependents of each
changed path (resolved to the longest dotted prefix, so a nested change
names its own consumers). `behaviour: identical` means every *compared*
value is equal; material values are never compared, so a secret or blob
path always reports changed with a `***SECRET***` echo and a
guess can never be confirmed. A value that only one document classifies
as secret (for example `env.X` becoming `secret(env.X)`) is redacted on
both sides. Value echoes and paths come from the
redacted trees, so a material key renders as the marker. `--format json`
emits one machine-readable document under `diff` (schema:
`docs/schemas/diff.json`). Both documents parse and evaluate strictly:
an error or warning refuses with its stable codes and a nonzero exit
(the `check`/`eval` convention). Schema findings do not gate. Use
`active compatibility` for a fail-closed schema gate.

## Plan and apply

```sh
active plan old.active new.active
active plan old.active new.active --output plan.json
active apply plan.json --approve mac:...
```

`plan` shows what replacing the baseline with the candidate does: the
strict semantic diff, the affected dependents, a risk class (`breaking`,
`behavior-change`, `review-required`), the steps an approver is accepting,
and a **per-user keyed plan hash** (a MAC) over the canonical plan. Paths
are stored relative to `--root` (default: the inputs' common ancestor),
so a plan is a confined, local artifact. Both documents must sit in the
same directory (relative includes resolve at the baseline), and the first
use may create the per-user key file. It writes no plan unless `--output`
names a file. `--fail-on-breaking` exits nonzero when the risk is
`breaking`.

`apply` is the separate, audited step. It requires `--approve` to equal
the plan's keyed hash; a plan edited after approval, or one minted by a
different user (no access to the key file), is refused. Paths are
resolved under `--root` (default: the plan file's directory) and must
stay inside it. Apply then **re-runs the strict review** on the exact
files — the recorded context (profile, budget, parent-escape policy,
trust), document hashes, include-graph hashes, diff, risk, and behaviour
must all match — before replacing the baseline atomically while
preserving its mode (and the Windows read-only bit; ACLs and extended
attributes are not copied). The receipt is written only after its
temporary file is prepared; an output or receipt may not overwrite the
baseline, candidate, plan, an include, the sibling lockfile, or the
trust-keys file. An existing receipt is refused unless `--force` is
passed, and `--force` only replaces a file that is an apply receipt.
`--format json` prints the receipt; the default `<plan stem>.receipt.json`
carries the plan hash, root, both document hashes, the applied steps, the
optional operator, and the receipt's own keyed hash. A refused apply
writes a refusal receipt instead (`applied: false`, a stable failure
class, and — only after the plan's hash and approval verified — the plan
hash and steps); the baseline is never touched and the receipt is
published atomically. Symlinked documents are refused. Refusals carry a stable class:
`[plan-shape]`, `[plan-hash]`, `[root]`, `[context]`, `[baseline]`,
`[candidate]`, `[drift]`, `[receipt]`, `[io]`.

`apply` is a write action and is offered by the `trusted` sandbox profile
only. Treat it as a deployment action: the approver must have reviewed
that local plan, and the baseline must be the reviewed one.

## CRDT overlays (`active overlay`)

```sh
active overlay merge <a.active> <b.active> [--trust-keys <keys.toml>] [--out <merged.active>]
active overlay apply <overlay.active> <document.active> [--trust-keys <keys.toml>] [--out <doc.json>] [--report <report.json>]
```

Overlays are mergeable state operations for agent fleets; they never
touch schema (`spec/crdt-overlays.md`). `merge` unions two overlays by
dot `(agent, counter)` and emits canonical source (`overlay_kind =
"merged"`); `apply` evaluates the base document and the whole overlay,
applies winners in the pinned apply order, revalidates the final tree
against the base document's declared schema, and emits redacted JSON.
Convergence is not correctness: a post-apply schema violation is the
ordinary T-code and refuses the result.

- **Signatures**: a byte-identical merge no-op is the only unsigned
  operation; every non-noop merge and every apply requires a valid
  Ed25519 sidecar (`<file>.sig`) and agent authorisation from a
  `--trust-keys` file whose `[[keys]]` entry carries an `agents` array
  covering the overlay's agents (E032/E037/E038/E039/E059; see
  `spec/threat-model.md` §4.1). Merge output is unsigned canonical
  source: sign it with `active sign --key <secret> --kid <id> --as
  <merged-path> <merged-path>`. There is no overlay sign command and no
  super-key.
- **Authorities**: `merge` needs `inspect` (`+ apply` with `--out`);
  `apply` needs `evaluate` (`+ apply` with `--out` or `--report`);
  `read-secrets` is the engine gate only, required iff a secret locator
  is reached in either input. `--sandbox-closure` is not closure-wired
  for overlay commands.
- **Flags**: only the globals `--max-input-bytes`, `--parse-wall-ms`,
  `--sandbox-closure`, `--capability` plus the command flags above; an
  unlisted flag (for example `--profile`, `--resilient`, `--report` on
  merge) is a usage error (exit 2).
- **Streams**: on success, merge writes canonical source to `--out` or
  stdout; apply writes result JSON to `--out` or stdout and the conflict
  report to `--report` or stderr. Non-error diagnostics go to stderr in
  production order before any output. A refusal before the write phase
  emits no report bytes and leaves pre-existing `--out`/`--report`
  untouched. Report bytes are success-only (`{"conflicts":[]}` + LF when
  empty).
- **Writes and aliasing**: every output is written atomically through
  the replace-link primitive (sibling temp, fsync, rename over the target
  name, Unix parent-directory fsync; a symlink/junction at the target is
  replaced itself and its target is never written through). Outputs that
  alias an input, the trust file, a sidecar, or each other by canonical
  path or hardlink are refused before any read; on Windows, ADS colons
  and reserved device components are refused for every output component.
  When both `--out` and `--report` are files, both temps are prepared
  before either rename, then `--report` is renamed before `--out`; there
  is no pair atomicity across the two files.
- **Exits**: 0 success, 1 domain refusal/diagnostic/IO, 2 usage.

## Applied state (`active state`)

```sh
active state record <document> --receipt <envelope.active> --key <secret> --kid <id> [--expires <date>] [--lockfile <file>] [--env-file <file>] [--state <path>] [--reason genesis|apply|rollback] [--envelope-trust <file>] [--allow-secret-hash]
active state show <document> [--state <path>] [--trust-keys <keys.toml>] [--lockfile <file>] [--env-file <file>] [--require-current]
```

The state artifact (`spec/applied-state.md`) is a signed, canonical-JSON
record of what was applied: the recomputed v2 bound content hash, the
receipt digest, the evaluation tuple, the applier, and a bounded
history chain. `record` recomputes the document hash from the on-disk
document and the receipt's own budget/profile/mode/schema tuple,
verifies payload, taint, and an optional sender signature, then signs
the head and sidecar and archives the predecessor. `show` verifies the
sidecar and trust file, checks the generation-1 chain, and recomputes
staleness under the stored tuple; it never probes infrastructure.

- **Paths**: `--state` is used as supplied; otherwise the state path is
  exactly `<document>.state`, the sidecar is `<state>.sig`, and archives
  are `<state>.<generation>`. The state path spelling is the sidecar
  identity and `applier.path`; `--state` overrides the document-derived
  spelling for show as well.
- **Authorities**: `record` needs `evaluate`, `apply`, and `sign` up
  front, plus `read-secrets` when the composed document module
  (including included fragments) contains env/secret nodes, or the
  envelope is tainted (checked after receipt/document parse, before any
  `--key`/`--env-file` read, evaluation, signing, or writing). `show` needs `inspect` then `evaluate`, then `read-secrets`
  after trust passes and only when the verified head requires it
  (`env_names` non-empty or `tainted`). `--sandbox-closure` is not
  closure-wired for state commands.
- **Verification**: `show` requires `--trust-keys`; without it the
  outcome is `{"reason":"no-trust-keys","state":"unverifiable"}`.
  The trust file uses the Ordinary loader (an `agents` value is not
  type-checked; a duplicate `agents` key is E032 in both modes), and
  the sidecar must be role/version-free (E039), bound to the state path
  (E039), unexpired (E037), unrevoked (E038), and signed by a trusted
  kid (E032). Record verifies its predecessor under an in-memory trust
  set derived from `--key`; key rotation cannot extend an existing
  state and starts a new genesis.
- **Environment**: `--env-file` supplies the evaluation environment
  snapshot as `NAME=VALUE` lines (LF/CRLF, `#` comments, no BOM, no
  quote processing). `record` stores only the names actually read
  (`env_names`), sorted and canonical uppercase; show requires the
  supplied name set to equal it exactly. Env-file errors name only the
  role and a 1-based line number, never content.
- **Secrets**: a document with a non-empty structural secret report is
  refused without `--allow-secret-hash`; the artifact records
  `secret_hash_allowed` only when that flag and the report are both
  present. The state hash commits to the secret marker; `source_name`
  is relativised/redacted with the record evaluation's exact profile.
  A truncated record profile refuses with
  `[Error] E048: secret analysis truncated; refusing to record state`.
- **Atomicity**: archives are written before the head through the
  replace-link atomic primitive; head and sidecar temps are both
  prepared before either rename, then head, then sidecar (the commit
  point). On Unix a writable+executable but unreadable parent
  directory cannot be opened for the directory fsync; state record
  still succeeds with the renames as the commit point and no
  parent-sync durability claimed, while a real sync failure refuses
  (overlay publication keeps the strict parent-sync contract). A crash
  between renames leaves the head unverified. The OS lock file is never
  deleted and a leftover unheld file does not block.
- **Output**: record prints `{"generation":N,"state":"<path>"}`;
  show prints exactly one current, stale, or unverifiable JSON shape.
  Non-error diagnostics precede the output/error on stderr; refusals
  are one escaped stderr line and no success JSON. Pruning failure is
  one plain `Warning: could not prune old state archive(s); committed
  state head is valid` line after the stored diagnostics and before
  stdout.
- **Exits**: 0 success/current, 0 stale unless `--require-current`, 1
  refusal/unverifiable/stale-with-`--require-current`, 2 usage
  (including invalid reason combinations).

## Toolchain self-check

```sh
active doctor                      # text report for the current directory
active doctor --path ../active-lang --format json
```

One command checks the things that silently differ between machines and
checkouts (LANG-H-001/H-002 class): the binary evaluates a known document
to the known value, a schema violation still reports an error-severity
diagnostic, a one-node budget still refuses a three-node document, and —
when `--path` names a source checkout — the CLI and workspace versions
agree, no network-capable crate is in `active-core`'s dependency closure
(DEC-002), `active-ffi/active.h` is present, and a built WASM artefact
exists. Each check reports `pass`, `warn`, `fail`, or `skip`; the JSON
form is `{"ok": bool, "checks": [{"id", "status", "detail"}]}` and any
`fail` exits non-zero, so CI can gate on it.

## Editors

VS Code/Cursor/VSCodium: install the vsix; the status bar shows mode,
node-budget percentage, and taint, and six commands wrap the CLIs above.
Neovim: add `editors/neovim` to runtimepath, call
`require('active').setup()`, and add `M.status()` to the status line.
Details and stretch-target gaps: `editors/README.md`.

## Linter

```sh
active lint --format text|json|sarif --disable-lint <rule> file.active
active lint --config .active-lint.toml file.active
```

Sixteen rules (catalog: `docs/lint-rules.md`); JSON and SARIF shapes are
pinned by `docs/schemas/lint.json` and SARIF 2.1.0. Project policy lives
in `.active-lint.toml` (discovered upward from each input file, or
pinned with `--config`): a `disable` array plus a `[severity]` table
(`off|error|warning|info|hint`). Unknown rules, unknown keys, and a
malformed discovered file are errors rather than silent no-ops.

## Include store

```sh
active eval  --store .cache/active doc.active
active lock  --store .cache/active doc.active -o active-lock.toml
active store add lib.active --store .cache/active
active store list --json --store .cache/active
active store gc --root active-lock.toml --store .cache/active
```

The store holds one immutable, read-only file per include SHA-256
(`<root>/<hex>`), deduplicating repeated includes of identical bytes.
Prefer a project-scoped root: `gc` roots come from one project's
lockfiles, so running it against the shared `~/.cache` store deletes
entries other projects still need.
`gc` keeps everything a given lockfile records and deletes the rest;
`--dry-run` reports without deleting. The store is a cache: evaluation
never reads it as an input, and a write failure is the informational
W018 while the tree and exit status stay unchanged. It contains raw include bytes (including secrets), so
point it at a directory with the source's confidentiality.

## Evaluation cache

```sh
active eval --cache .cache/active-eval doc.active
active eval --cache .cache/active-eval --format yaml doc.active
```

`eval --pure` (L-P05) refuses ambient input before the walk: any
`env.NAME` read (including a `secret.env` locator), any include without a
content pin, and any `--profile` override is E047. The document's own
`profile` block and `active_profile` key stay allowed. A document that is
pure evaluates identically with and without the flag.

A repeat run whose inputs are unchanged prints the stored result
without evaluating. The key is a keyed BLAKE3 MAC over the evaluator
version, the source and include content hashes, mode, profile, resolved
budget, the values of every environment variable the document names
(`env.NAME` or `secret.env(NAME)`), the input path, and the output
selectors (`--path`, `--materialise-blobs`, `--reader-version`,
`--resilient`, sandbox). One entry serves all three formats.
Diagnostics replay with the result, so stdout, stderr, and exit status
match the run that filled the entry.

The MAC key is a per-user file outside the cache directory:
`$ACTIVE_CACHE_KEY_FILE` when set, else `active/cache-key` under the
platform config directory (`%APPDATA%` on Windows, `$XDG_CONFIG_HOME` or
`~/.config` on Unix). It is generated on first use, created owner-only,
and refused if it is not a regular file owned by the running user and
readable only by them (Windows ACLs are not checked). Another user who
can list or write a private cache directory cannot compute an entry name
or confirm a guessed environment value; entries are not portable across
users or machines. Without a usable key file the run proceeds uncached.

Entries are JSON with a v2 receipt binding the value to its schema,
profile, budget, mode, and capability. A run whose profile or schema
selector is material writes no entry, so the selector never reaches
disk in cleartext. Entries hold the printed output,
including materialised blob payloads when `--materialise-blobs` was
used, so point `--cache` at a directory with the source's
confidentiality. On Unix the cache root must belong to the same user as
the key file, must not be a symlink or group/other-writable, and an
entry readable by or owned by another user is not served; Windows ACLs
are not checked. The cache is best-effort: a failed write is a warning,
and a corrupt, stale, or non-regular entry is a miss with a warning.
`--audit-trail`, `--envelope`, and `--trace` record or observe the run
itself, and `--store`, `--trust-keys`, `--lockfile`, and
`--envelope-trust` add side effects, signature policy, or parse-time
diagnostics outside the key, so those flags bypass the cache (with a
warning). The cache never supplies inputs: includes are re-read and
re-verified every run. Delete the directory to clear entries, including
ones left by a rebuild at the same version.

## One-pass test command

```sh
active test tests/fmt/indent --strict
active test --conformance conformance/manifest.toml
```

`active test` runs schema validation (a hermetic evaluation), lint,
fmt-check, and the conformance manifest in one pass with one exit code.
Directories are walked for `.active` files (hidden, `target`,
`node_modules`, and the `conformance` subtree owned by a discovered
manifest are skipped); a directory containing
`conformance/manifest.toml` runs it automatically unless `--conformance`
names one. The formatter check matches `active fmt --check` (indent
style, no include merge) and refuses files that need repair, pointing at
`active repair`. Lint uses the file's discovered `.active-lint.toml`;
findings are notes by default and failures under `--strict`. Schema
errors and non-canonical formatting always fail. Evaluation is hermetic
by default: pass `--env KEY=VALUE` (repeatable) for documents that read
the environment. An empty walk, an empty manifest, or a malformed one
fails rather than passing vacuously. No external test framework or new
tool is required.

## Playground loop

`playground/loop/` runs the full agent loop against the shipped CLI:
generate a JSON Schema contract, check the failing document, plan the
repair, apply one step (and see the truthful partial verdict), then
apply the plan and evaluate the clean result. `run.ps1` and `run.sh`
execute it; `transcript.txt` is a captured run of the shipped binary;
`cargo test -p active-cli --test loop_demo` asserts the same pipeline so
the transcript stays honest.



## Sandbox manifest (`--sandbox-closure`)

`active eval`, `active check`, `active convert`, `active graph`,
`active impact`, `active why`, and `active inspect` accept
`--sandbox-closure <manifest.json>` (each has a smoke test in the CLI
suite). Every other document command bails loudly under the flag until
its closure wiring lands; provenance-rebuilding commands (`lock`,
`repair`, `plan`, `compatibility`, `diff`, `apply`, `gate`, `propose`)
need a closure-aware provenance or two-closure model and are filed
follow-ups. `active test --sandbox-closure` also refuses loudly because
the closure-backed test runner is not shipped. Flags the adapter cannot
honour (`--profile`, `--trust-keys`, `--lockfile`, `--store`, `--cache`,
`--trace`, `--materialise-blobs`, `--path` outside inspect, `--peer`,
`--audit-trail`, `--envelope`, `--envelope-trust`, `--sandbox`,
`--reader-version`, `--pure`, budget flags) are rejected by name.
`--capability` is honoured: it narrows the held authority set inside the
closure exactly as it does outside, and an out-of-set env/secret read is
E049. The
manifest is the §7.2a envelope; `document_b64` may be
omitted, in which case the positional file is the document, and include
`bytes_b64` may be omitted when the manifest lists host-readable paths
(the CLI reads and digests them before building the closure — host I/O,
not engine I/O). The closure parse and guard are installed by the CLI
session; each evaluating command configures its engine through the
closure (ambient env cleared, closure env/profile and guard applied) and
an out-of-closure env/include/profile read is E048. Graph and impact are
parse-only; `why` evaluates resiliently under a bounded budget to derive
its effect/loser record and needs the `evaluate` authority
(`read-secrets` when the document reads env or a secret). `--resilient`
is accepted for symmetry; the explanatory report always tolerates
recoverable diagnostics. The
closure may carry secrets and is never logged or written to a
world-readable temp file. Full contract: `spec/sandbox.md`.

## Registry and transparency log (L-P31)

A config version's address is its shipped `content_hash`
(`sha256:<64 hex>` over the canonical, redacted, payload-free tree). A
registry directory stores the canonical bytes under that address and an
append-only, hash-chained log of publication events. The protocol is
normative in `spec/registry.md`; the registry records and never
evaluates, enforces policy, or holds the only copy.

```sh
# Generate the publisher key once (Ed25519; the shipped sign model)
active keygen --out ops

# Publish: evaluate, redact, canonicalise, store, append one signed entry
active publish svc.active --registry ./registry --key ops.secret --kid ops --name svc

# Fetch by address: hash AND inclusion must both verify
active fetch sha256:<64 hex> --registry ./registry --out svc.json
active fetch sha256:<64 hex> --registry ./registry --trust-keys trust.toml

# Recompute the chain (and verify every publisher signature with a trust file)
active log verify --registry ./registry --trust-keys trust.toml
```

`publish --name` (default: the file stem) is the logical config used by
supersession. The log entry's `signature` is a detached sidecar bound to
`registry/<address>`, so an entry cannot be replayed as another
publication.

**Consumer policy.** The supersession rule is the consumer's, declared in
the consumer's own document and evaluated by the client:

```active
registry_policy = {
  max_superseded_days = 30,       # refuse when superseded longer ago
  allowed_publishers = ["ops"],  # optional publisher allow-list
  require_signature = true,      # require --trust-keys and a valid signature
}
```

```sh
# Record the head once: `active log verify --registry ./registry --json`.
# A supersession policy requires it on every fetch (an unanchored rule can
# be defeated by truncating the log), and a signature requirement needs
# the trusted-key set.
active fetch sha256:<64 hex> --registry ./registry --policy policy.active \
  --trust-keys trust.toml --expect-head sha256:<recorded-head>
```

Any integrity or policy failure is `E052` with a nonzero exit and no
bytes; `--resilient` does not relax it. The policy file is `registry-policy.active` in the working directory and is on by default; `--policy <file>` overrides it and `--no-policy` disables it for one invocation. A regular file or a symlink to one applies; a directory or dangling symlink refuses (fail closed). All checks complete before output, and `--out` is atomic (same-directory temporary file and rename), so a refusal never leaves a partial file. A pinned head advances only when a new entry is appended; update the recorded head deliberately when the log grows. v1 is single-writer: an operator
owns the append key and the storage; reads are unauthenticated and fully
verifiable. A divergent or truncated chain is refused against a recorded
head (`--expect-head`); without a pin, verification establishes internal
chain integrity only.