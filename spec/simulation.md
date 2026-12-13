# Simulation

L-P61. `active simulate <simulation.active> <document.active>` evaluates a
document under a mock environment/include closure, refuses a stale
simulation (E060), and emits a report that never contains mock material.
It never reads the ambient environment or the filesystem for the
document's inputs: the simulation document is the only source of the
closure.

## 1. Schema

The evaluated simulation value is a table. Its root keys are exactly
`environment`, `includes`, `profile`, `models`, `stale_after`, all
optional; absent means an empty map/array or `None`. `null` for a root
field is a type refusal, never absent. Only `environment` values may be
`null` (declared absent).

- `environment`: table, name -> string|null. Names must be identifiers
  (ASCII letter or `_`, then ASCII alphanumerics/`_`); names fold with
  `canonical_env_name` (live folding; no wider claim). A duplicate after
  folding refuses. Values are never emitted.
- `includes`: array of tables with exactly `path` and `text`, both
  strings. `path` normalises by the live `normalize_include_key`:
  backslash, leading `/`, any `:`, a `..` segment, a control character,
  or over 1024 bytes refuses; empty and `.` segments drop
  (`lib//a`, `lib/./a` and `./lib/a` all normalise to `lib/a`); no
  surviving segment refuses. Duplicate normalised paths refuse. Text is
  never emitted.
- `profile`, `models`: non-empty strings. `profile` selects the
  DOCUMENT's profile; the simulation never selects its own.
- `stale_after`: string, validated by the date grammar at freshness.

First failure wins in this order: root-not-table; unknown root keys byte
order; `environment` type; per authored name byte order (invalid name,
value type, duplicate-after-folding); `includes` type; per element array
order (not-table, unknown keys byte order, missing `path`, missing
`text`, path type, text type, invalid key, duplicate-after-normalisation);
`profile` type; `models` type; `stale_after` type. A duplicate key at any
level, a duplicate `let` binding, or a duplicate schema field is the
parser's W011 duplicate-key form: in an otherwise successful simulation
parse it is a schema refusal before evaluation, message exactly
`duplicate key in simulation document`, key suppressed. The W011
duplicate-schema-header form is an ordinary Warning, never this refusal.

Every schema/normalisation refusal is field-only:
`Error: simulation schema: <message>`, exit 1, no diagnostic code. An
authored key/name/path is never echoed, redacted or marker form
included, because no document profile exists yet to prove it clean.
Wrapper simulation Info/Hint on a schema failure are likewise
pre-document suppressed.

## 2. Sandbox mapping and honesty

The simulation document parses includes-disabled (an `include` is the
hermetic E015 refusal), is evaluated hermetically (empty env, no
fallback, resilient false), and then builds ONE `InputClosure`:
`simulation.environment` as the closure env, `simulation.includes` as
the closure include files with computed SHA-256 digests, and
`simulation.profile` as the closure profile. The document is parsed
through `Sandbox::parse_deferring_profile_check` and evaluated through
`Sandbox::evaluate_for_simulation` exactly once; the closure guard
refuses any env read not declared by the closure and any include
outside it.

Honesty: the document never reads the ambient environment or the real
filesystem. An undeclared env read is E048; a relative include outside
the closure is E048; an absolute/escape/malformed include is E015
(containment); E016 is include cycle/depth only, never containment.
An undeclared simulation `profile` on a clean parse refuses E048 with
`sandbox profile `<name>` is not declared by the document`; the name
passes the structural (clean-parse) profile, the retained simulation
material and the echo authored form, becomes the marker when material,
and is omitted when a profile is truncated or the name carries a control
character. A parse Error or Warning outranks this refusal.
A sandboxed env read is still a `reads-env` effect against the closure
input. A simulation report marks `simulated: true` and introduces no
fifth effect; its effects are the document evaluation's effects under
the mock closure. Mock env names and include keys appear in the report
metadata; the environment table's values and the include source text
are never echoed as metadata. A document-derived value may still contain
a value it read (0111's plain `env.PORT` value is visible). A
`secret(...)`-wrapped mock value is still a secret and is redacted
exactly as a real secret.

`ambient_env` is a test/honesty seam, not an input the document can
read. The CLI passes the real process snapshot; it is planted on the
engine and immediately replaced by the closure env/guard, so the guard
refuses every ambient read. `ambient_env` is never serialised, never in
Debug, and each planted value must appear in no output.

## 3. Freshness and E060 (stale simulation)

A date is exactly `YYYY-MM-DD`: four digits, hyphen, two digits, hyphen,
two digits, year 0001-9999, month 01-12, day valid under Gregorian leap
years (divisible by 4; centuries only if divisible by 400). No time,
offset, week date, single-digit field, sign or whitespace. Comparison is
lexicographic on the validated form; `today == stale_after` is fresh.

`--today` defaults to the UTC date at command start (read once; core
never reads a clock). `today_source` is `"--today"` or `"system-date"`.
CI and every test/vector pass `--today` explicitly; the sole exemption
is `simulate_system_date_source_when_today_absent`.

E060 covers exactly malformed `stale_after` and a stale simulation.
Messages, stderr, nothing on stdout, exit 1, no report, `--out`
untouched:

- `Error: E060: simulation field `stale_after` is not a valid ISO date
  (want YYYY-MM-DD)` (the value is never echoed).
- `Error: E060: simulation is stale: today <today> (<today_source>) is
  after stale_after <stale_after>; re-date the simulation or pass
  --today`, where both dates are redacted through the retained
  simulation material profile, then the extracted-material authored-form
  echo pass (marker on either pass Some, or when simulation material is
  truncated). Comparison always uses the raw validated dates.

E060 never warns, never evaluates the document, never carries a
receipt. `active explain --from <file>` evaluates a document and cannot
carry E060; no explain fixture is claimed to surface it. The canned
guidance is `explain_code("E060")`, exactly:

> Stale simulation: the simulation document's stale_after date has
> passed (or is not a valid YYYY-MM-DD date), so it no longer describes
> the world it models. Re-date stale_after after reviewing the mock
> environment and includes, or pass --today to reproduce an earlier run;
> a stale simulation is refused, never warned, because a green run
> against a world that no longer exists certifies nothing.

## 4. Command

```text
active simulate <simulation.active> <document.active>
               [--format text|json] [--out <path>]
               [--budget-profile strict|interactive|trusted]
               [--today <iso-date>]
```

Both positionals are required. `--format` defaults to text and accepts
exactly `json|text`; `--budget-profile` defaults to strict and accepts
exactly `strict|interactive|trusted` (`ci` is a usage error); `--today`
must satisfy the date grammar; `--out` is any non-empty path. The four
global flags `--capability`, `--max-input-bytes`, `--parse-wall-ms`,
`--sandbox-closure` keep their global meaning. Any other flag (including
`--resilient`, `--pure`, `--profile`, `--sandbox`, `--envelope`,
`--trust-keys`, `--lockfile`, `--store`, `--cache`, and the BudgetArgs
limits) is a usage error, exit 2, before any file read.

Manual usage errors, one stderr line, exit 2, the value never echoed:
`error: invalid value for '--format': expected json|text`;
`error: invalid value for '--budget-profile': expected
strict|interactive|trusted`; `error: invalid value for '--today':
expected a valid ISO date (YYYY-MM-DD)`; `error: invalid value for
'--out': path must not be empty`.

Authority, in order after flag grammar and before any file read or
output: `evaluate`, then `inspect`, then `apply` iff `--out` is present.
Each refusal is `Error: E049: capability '<name>' is not granted` on
stderr, exit 1, nothing on stdout. `read-secrets` is enforced by the
engine. `--sandbox-closure` with simulate is refused: authority first,
then the parsed-flag scan (`--budget-profile`, `--today`, `--format`,
`--out`; the first present refuses with the live does-not-drop message),
then the not-closure-wired refusal naming eval, check, convert, graph,
impact, why, inspect.

Base names: both final components are derived from the raw argv
`Path::file_name()` before any file read. A path with no final component
refuses `path has no file name`; a non-UTF-8 final component refuses
`file name is not valid UTF-8`; a final component with a control
character or `\` refuses `file name is not a valid base name`. Each is
`Error: cannot read <path as given>: <reason>`, exit 1, no diagnostics,
no stale check, no file read. The operator path is echoed under PATH
ECHO ESCAPING (C0/DEL as `\u00XX`).

Validation order, first failure wins: (1) usage; (2) capability parse;
(3) authority; (4) sandbox refusals; (5) base names; `--out`/input
identity; (6) simulation bounded read; parse; duplicate-key W011; other
parse Warnings; evaluation; (7) closed schema; (8) freshness; (9)
document bounded read; (10) closure construction; (11) document parse
Warning gate, then undeclared-profile E048; (12) document evaluation;
(13) report.

Bounded reads: metadata first (a symlink to a regular file is followed;
a directory/FIFO/device/dangling symlink refuses before reading), the
size cap refuses oversize before allocation, the opened handle is
rechecked regular, the read is capped at `limit + 1`, and UTF-8 is
validated last (oversize outranks invalid UTF-8). Oversize is exactly
`Error: E029: parse budget exceeded: input is <n> bytes; the limit is
<limit>`; other failures are `Error: cannot read <path>: <reason>` with
reason `not a regular file`, `not valid UTF-8`, or the io Display. Each
root file has its own cap.

`--out` may not alias an input: file identity is `(dev, ino)` on Unix
and `(volume serial, file index)` on Windows; equal identities refuse
`--out is the same file as the simulation|document input`, unprovable
identities refuse `cannot prove --out is distinct from the
simulation|document input`. Exit 1, nothing on stdout, no diagnostics,
no file read, no temp; inputs and pre-existing `--out` are
byte-identical. The verdict is spelling-independent (same path, `./`,
absolute/relative, symlinked directory, symlink or hardlink --out) and
fail-closed when an identity cannot be proved. On success `--out` is
overwritten atomically; a write refusal is exactly
`Error: cannot write <path as given>: <reason>` with reason
`refusing to replace a symlink`, the io error Display,
`cannot create a temporary file`,
`published but could not restore permissions: <error>`, or
`rename failed and destination permissions could not be restored:
<restore>`; the temp path is never echoed, no refusal deletes or
truncates a user file, and the budget receipt goes to stderr, never into
`--out`.

## 5. Report

JSON is one canonical object, keys sorted byte order at every level, no
insignificant whitespace, one trailing LF. Keys exactly `document`,
`receipt`, `simulation`, `value`, `version`. `version` is integer 1.
`simulation` is exactly `{env_names, include_keys, models, simulated,
today, today_source}`; `models` is a string or null; `today` is the
stored redacted form (the date verbatim only when the document material,
simulation material and echo authored passes are all None, else the
marker); `simulated` is true; `env_names` are the folded declared names
and `include_keys` the normalised keys, each sorted by the unredacted
spelling and emitted redacted. `document` is exactly `{path,
source_name, value_hash}`; `path` is `""`; `source_name` is the document
base name passed through document material, simulation material and the
authored-form echo pass; `value_hash` is `sha256_hex(canonical_json(
value))` over the redacted value. `receipt` is exactly `{budget,
capability, effects, gas, mode, profile, result, schema_version}`;
absent optionals are null. `value` is the sealed redacted value JSON.

Receipt: `result` is `sha256:<hex>` from `bound_content_hash(redacted,
document_schema_version, effective_profile, budget, mode,
capability_label, payload_tainted(redacted))`. `capability` is the
profile label (`strict|agent|trusted`; interactive reports `agent`).
`schema_version` is the document-declared schema version or null.
`profile` is the effective document profile or null. `mode` is
`config|data`. `budget` is the resolved seven-field budget. `gas` is
`viz::gas_json(gas_model(module, budget, Demand::All, material, charge))`
with the simulation-material index and echo seed bytes charged through
the materialise class exactly once. `effects` is the winner union only
(`{set, reads-env, contains-secret, came-from-include,
came-from-profile}` or `"unknown"`); simulate never merges losers and
never emits `loser_effects` or `demand`.

Text grammar, LF endings, one trailing LF, fixed field order:
`version: 1`; `simulation.models: <json|null>`; `simulation.today:
<date|marker>`; `simulation.today_source`; `simulation.simulated: true`;
`simulation.env_names`/`include_keys` (JSON-quoted, comma+space joined,
`none` when empty); `document.source_name`; `document.path: ""`;
`document.value_hash`; `receipt.result`; `receipt.schema_version`;
`receipt.profile`; `receipt.capability`; `receipt.mode`;
`receipt.budget: nodes=<n> ... total_size=<n>`; `receipt.gas: <canonical
JSON>`; `receipt.effects: unknown|none|<set names>` with two-space
detail lines for non-empty reads-env, came-from-include and
came-from-profile (contains-secret detail is always empty); `value:
<canonical JSON>`.

A material effective-profile or schema-version selector refuses
`Error: E027: profile or schema selector is material; refusing to emit
the report`, exit 1, no report, selector never echoed. A truncated
document material profile refuses before it:
`Error: E048: secret analysis truncated; refusing to emit the report`.
Truncated outranks E027. Both are success-only; a failure receipt's
selectors are null when material.

Diagnostics print wrapper first (simulation Info/Hint), then the
variant list (document Error/Warning) in collected order, then the final
line(s); exact duplicates collapse to their first occurrence and are
never interleaved. A diagnostic with no file prints the fixed stage word
(`simulation` for the wrapper, `document` for the variant), never a
request base name that no failure-time profile can prove clean. Success
`diagnostics()` is simulation seam Info/Hint
then document seam Info/Hint, deduplicated the same way, each redacted
through the document material, simulation material and prose echo
passes. A diagnostic with no document profile (a parse Error, or a
document read after prepare) takes `diagnostic suppressed: document
profile unavailable`; a truncated applicable profile takes
`diagnostic suppressed: secret analysis truncated`; both suppress
path/file/repair and leave code/span/confidence unchanged. Otherwise C0
and DEL in a message render as `\u00XX`, and a control-bearing
path/file/repair is suppressed. Gas bill node paths take a joined-
spelling pass after `gas_json`: the whole dotted spelling and each
segment are redacted through document material, simulation material and
the authored-form echo, so a document secret spanning a separator never
leaks through a benign same-spelling path.

Budget overrun (X001-X006) from either document: nothing on stdout,
`--out` untouched, diagnostics on stderr, then `Error: <Xcode>:
<redacted message>`, then exactly one `receipt: <canonical JSON failure
receipt>` line, exit 1. The failure receipt has the success fields with
`result` null and `effects` `"unknown"`; `gas` is the failure shape
(bill `"unknown"`, `materialise_static: true`, `overrun: true`,
`limit_field`, `limit`); selectors are the failing module's own, null
when material or undeclared.

## 6. Determinism

Byte-identical report bytes are claimed only for the full request
identity: simulation source/name, document source/name, today,
today_source, budget profile, capabilities, all three parse limits, and
(at the CLI) format. `ambient_env` is the one named exception and must
never change the report; `--out` never enters the bytes. No determinism
is claimed across a system-date run, differing identity fields, or
stderr timing beyond the pinned partition order. Vector 0116 runs the
same request twice in-process and asserts byte equality.

## 7. CI use-case

`.github/workflows/ci.yml` job `simulation` (name `Simulation (L-P61)`,
ubuntu-latest, timeout 15) checks out, installs Rust **1.89.0** (never
`stable`), caches, runs:

```sh
cargo run --locked -q -p active-cli -- simulate \
  tests/sim/prod-2027-01.active configs/service.active \
  --format json --out target/simulation-report.json \
  --budget-profile strict --today 2027-02-15
```

then uploads `target/simulation-report.json` as artifact
`simulation-report` with `if: always()` and `if-no-files-found: ignore`
(a refusal leaves no file; the simulate step's exit is never masked).
Every action is pinned to a full commit SHA. `--today` is always
explicit; the system date is never read in CI. The fixture
`tests/sim/prod-2027-01.active` declares `models`, `stale_after`,
`profile`, `environment` (PORT, STRIPE_KEY) and one `includes` entry
(`lib/limits.active`); `configs/service.active` includes that mock-only
range, reads `env.PORT` and `secret(env.STRIPE_KEY)`, and declares the
`prod` profile. The synthetic `STRIPE_KEY` literal is fixture data and
must never appear in the report.

## 8. Vectors and negative controls

| ID | Pins |
|---|---|
| 0111-mock-env | clean; mock port visible; absent name declared; `--out report.json` |
| 0112-ambient-env | refused E048; planted ambient absent; declared-absent subcase clean |
| 0113-mock-include | clean; include_keys `["lib/limits.active"]`; came-from-include; `./` subcase clean |
| 0114-ambient-include | refused E048; relative-outside subcase E048; absolute `/etc/passwd` E015 |
| 0115-mock-secret | clean; marker; contains-secret+reads-env; capability `agent` |
| 0116-determinism | text; 32 env names + 8 includes + all effect kinds; two runs byte-identical |
| 0117-stale-simulation | refused E060; equality-is-fresh subcase clean |

Negative controls: NC-B1 skips the guarded engine's env replacement and
guard installation, so the ambient read succeeds and 0112 plus the core
honesty proptest fail. NC-B2 reverses `env_names`/`include_keys` when
building the report meta (the 0116 fixture has at least 2 distinct env
names and include keys whose sorted order differs from reverse order),
so 0116 determinism fails at the byte comparison. NC-B3 prints the mock
env table, so 0115 redaction fails. Restore each and re-run green.
