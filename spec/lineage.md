# Lineage

L-P65. `active lineage <path> <file>` answers one queryable provenance
question: where did the value at `<path>` come from, what did it replace,
and what effects does it carry? It is a read surface over one evaluation;
it never mutates a document and never adds an effect pass.

## 1. Record schema

The example document is:

```active
service = { timeout = env.TIMEOUT }
```

A record is one object with exactly these members, in this JSON shape
(keys sorted byte order at every level, no insignificant whitespace, one
trailing LF):

```json
{"at":"unknown","effects":{"came-from-include":[],"came-from-profile":[],"contains-secret":[],"reads-env":[],"set":[]},"path":"service.timeout","receipt":null,"replaced":[],"replaced_truncated":false,"source":{"column":23,"file":"document.active","kind":"document","label":null,"line":1},"value_hash":{"sha256":"f20e4586c63ba3b2c06a97c4e585acea4a2977c3d8d81dc2d1f2275439ad90a7"}}
```

- `path`: the queried path after the joined path transform (§3.3).
- `value_hash`: `{"sha256":"<64 lowercase hex>"}` for a canonical,
  secret-free value; `{"withheld":{"reason":"contains-secret"}}` when the
  value's effects contain `contains-secret`; `{"withheld":{
  "reason":"loser-value-not-retained"}}` for a replaced entry whose value
  is not retained; `{"withheld":{"reason":"effects-unknown"}}` when the
  effect map cannot prove the value secret-free (a truncated map).
- `effects`: `"unknown"` or an object with exactly `set`, `reads-env`,
  `contains-secret`, `came-from-include`, `came-from-profile`; `set`
  keeps the design order (reads-env, contains-secret, came-from-include,
  came-from-profile), every detail array is sorted byte order.
- `source`: one of the source objects in §2.
- `replaced`: the ordered replaced entries, each a record of this same
  shape with `replaced: []` and `receipt: null`.
- `replaced_truncated`: true iff a candidate was dropped (history bound,
  the candidate cap, the provenance byte cap, or a truncated merge/effect
  map).
- `receipt`: `null` in v1. The reserved form is a string for hand-built
  records only; v1 assembly never produces it.
- `at`: `"unknown"` in v1. The reserved log form is
  `{"log":{"address":"<addr>","index":<n>,"publisher":"<id>"}}` for
  hand-built records only.

The text form is:

```text
service.timeout
  value: sha256:f20e4586c63ba3b2c06a97c4e585acea4a2977c3d8d81dc2d1f2275439ad90a7
  source: document at "document.active":1:23
  effects: reads-env
    reads-env: "TIMEOUT"
  replaced: none
  receipt: none
  at: unknown
```

Two spaces indent a record; a nested replaced record adds four spaces per
depth. `replaced: none` means an empty list. A withheld value prints
`value: withheld (contains-secret)` (or the applicable reason). A source
line prints the source kind and its text transform; `unknown` names the
reason and attribution.

## 2. Provenance sources

Source assignment is one precedence, evaluated in this order:

1. **Truncated** (`merges.truncated()`): `unknown` with reason
   `not-evaluated`, never a document span.
2. **Patched** (`merges.is_patched(path)`): `unknown` with reason
   `no-merge-record` and the `@patch` attribution.
3. **Secret-profile** (effects Known contains-secret, winner Profile or a
   layer-only profile): `unknown` with reason `ambiguous-winner` and the
   profile attribution; no value hash is claimed.
4. **Merge**: the deepest merge record's winner, rendered as
   `profile` (Profile), `document` (Local), `include` (Include) or
   `default` (Default).
5. **Include**: the included value's `include` source.
6. **Layer**: the synthetic profile layer source, when no merge record
   exists.
7. **Span**: the document span of the winning node.
8. **Unknown**: `unknown` with reason `no-merge-record` and no
   attribution when nothing else applies.

A source object is `{"file":<string|null>,"kind":<kind>,"label":<string|null>,"line":<u32>,"column":<u32>}`
for `document`; `{"file":...,"kind":"include","label":...,"line":...}`
for `include`; the same shape for `profile` and `default`; and
`{"attribution":<attribution|null>,"kind":"unknown","reason":<reason>}`
for `unknown`. The document root and file are transformed lexically:
a file under the root keeps its relative path; an absolute path or one
escaping the root keeps only its final component; a path with no final
component is `null`. Include labels are unwrapped from
`include "<file>"`; profile labels from `profile "<name>"`; labels are
redacted under the material profile.

The replaced union is, in order: the patched pre-patch winner, the merge
record's losers, then `replaced_sources` (the include values displaced at
parse time). Candidates are deduplicated, the winner is excluded, and
the survivors are ordered by priority descending (Profile, Local,
Include, Default) and, within a priority, by reverse live order (the
later-spelled candidate first). Each candidate is rendered with its
matched effects when the effect map proves them, `"unknown"` otherwise.
`replaced_truncated` is true iff any candidate was dropped.

## 3. Command

### 3.1 Spelling

```text
active lineage <path> <file> [--format text|json] [--history 1-8]
                [--profile <name>] [--budget-profile strict|interactive|trusted]
```

`<path>` is a String; `<file>` is a PathBuf (a non-UTF-8 file name is
never a usage error). Both positionals are required. The four flags are
the only lineage flags; `--format` defaults to `text`, `--history` to 1,
`--budget-profile` to `strict`. A repeated flag, a missing value, any
other flag (including `--resilient`, `--pure`, `--trust-keys`,
`--lockfile`, `--store`, `--cache`, `--envelope`, `--whole-document`,
`--sandbox`, and every `--max-*` limit), `--format` outside
`json|text`, `--history` outside a single digit 1-8 (no sign, no leading
zeros), an empty `--profile`, or an unknown `--budget-profile` value is
a usage error: exit 2, nothing on stdout, before the document is read.

`--help`/`-h` exits 0. `--version`/`-V` are accepted only before the
subcommand; `lineage --version` is an unknown-flag usage error.

### 3.2 Authority

Lineage requires both `evaluate` and `inspect` content authority, checked
in that order after flag parsing and the unknown-capability check, and
before the sandbox refusal, the file read, and any output. Each refusal
is `Error: E049: capability '<name>' is not granted` on stderr, exit 1,
nothing on stdout. `read-secrets` is enforced by the engine when the
document reads env or secret material. No lineage capability or tool
name is added: the value-inspect tool identity is reused.

### 3.3 Path resolution

`<path>` uses the live `inspect --path` grammar: dot-separated keys
(`[A-Za-z_][A-Za-z0-9_]*`) each followed by zero or more `[n]` indices.
Leading zeros and a leading `+` are accepted (`a[01]` and `a[+1]`), and
both canonicalise to `a[1]`. When the grammar succeeds, the canonical
form (indices as plain decimal) is used for projection, effects, every
source resolver, assembly and the record's `path`. `Demand::Cone`
receives the path exactly as given.

A malformed path is not a usage error: it reaches projection and fails
there, exit 1, nothing on stdout, final line
`Error: cannot inspect `<redacted-path>`: <reason>`. The redacted path is
`redact_authored_text(redact_path(spelling))` over the whole spelling
(Some wins, None leaves the `redact_path` result). The reason is built
structurally from the exact path passed to projection, with every
backticked slot replaced by the redacted path; an unrecognised template
gives exactly `path resolution failed`.

### 3.4 Evaluation

Parse non-resiliently with `parse_file(file, options(false,false))`, never
`parse_input`. Evaluate once with `Demand::Cone(path as given)` on an
engine built from `Engine::new()` (resilient = true, ambient env,
`env_fallback = None`, `pure = false`, `materialise_blobs = true`,
`taint_probe = true`, the selected budget and profile override, the held
capability set, `reader_version = None`,
`envelope_gate = Some(EnvelopeGate::shipped())`, `envelope_trust = None`,
`blob_salt = None`). A comprehension document falls back to the whole
document with no W020; otherwise an unrepresentable cone spelling falls
back with W020. The one evaluation supplies value, diagnostics, layers,
merges and seeds. The shared assembly helper then projects, computes
material on both projection outcomes, computes effects on success only,
assembles (E053 inside), applies the path-length pre-check, renders, and
applies the final ceiling measure.

### 3.5 Exits and messages

- Success: exit 0, the record on stdout, recoverable diagnostics on
  stderr.
- Parse failure: the parse diagnostics on stderr, then `Error: parse
  failed`, exit 1, nothing on stdout.
- Fatal evaluation: the evaluation diagnostics and error on stderr,
  exit 1, no record, no gas object.
- Path not found/malformed: the collected diagnostics on stderr, then the
  final cannot-inspect line, exit 1, nothing on stdout.
- E053 boundary: diagnostics on stderr, then `Error: E053: ...`, exit 1,
  no record.
- X008 ceiling: diagnostics on stderr, then exactly
  `Error: X008: marshalled lineage output exceeds the lineage byte
  ceiling (limit 1048576 bytes)`, exit 1, zero stdout bytes.

## 4. Effects invariant

`lineage.effects` is the effect map's view for the path, with the one
came-from-include detail transform: the include detail array names the
redacted include file rather than the raw label. Lineage adds no effect,
no pass, and no effect-set member. A truncated map serialises `"unknown"`,
never a partial set. A replaced entry's effects are the map's matched
effects for that candidate when provable, `"unknown"` otherwise.

## 5. Secrets, budgets and redaction

`value_hash` is a path-scoped SHA-256 of the canonical redacted value.
It is withheld for `contains-secret`, for an unprovable (unknown) effect
map, and for a loser whose value is not retained. No raw secret, no raw
secret hash, no raw path and no raw include label reaches stdout or
stderr; the material profile is computed before any diagnostic is
printed.

`MAX_LINEAGE_BYTES` is 1048576. `MAX_LINEAGE_HISTORY` is 8. Both are
surface invariants, not budget fields or flags, and neither changes with
`--budget-profile`. The ceiling is applied after assembly and rendering:
a final render of exactly 1048576 bytes emits; 1048577 or more refuses
X008 before any byte is emitted. Retained-chain truncation is not X008:
it sets `replaced_truncated` and emits the truncated record unless the
final bytes exceed the ceiling.

The E053 secret-boundary refusal is not a budget or profile refusal; no
budget profile waives it, and it keeps its pinned priority before the
ceiling measure/X008.

## 6. Determinism

The same source, budget profile, profile selection, environment, history
and query path produce byte-identical stdout and the same stderr codes.
All maps that reach output are ordered; every vector is sorted where the
ruling requires it; no wall clock, RNG, locale or hash-map iteration
reaches a record. Vector 0110 runs the 0104 fixture twice and asserts
byte equality of the record and equality of the code list.

## 7. Vectors

The eight bundles live in `conformance/lineage/`:

| ID | Pins |
|---|---|
| 0103-base-only | Document span winner, plain env read, empty replaced |
| 0104-include-winner-loser | Include winner, include loser Unknown, E046 |
| 0105-profile-winner-loser | Profile winner, local and include losers, history 2 |
| 0106-local-over-include | Local winner, displaced include via replaced_sources |
| 0107-secret-withheld | contains-secret, withheld value hash, no raw secret |
| 0108-include-graph-not-retained | Profile winner over two disagreeing includes; merge losers carry both Include sources; replaced_sources empty; history 3; E046 |
| 0109-history-truncated | History 1 retains the first replaced entry, truncated true |
| 0110-determinism | Two runs on the 0104 fixture are byte-identical |

Negative controls: NC-A1 determinism breaks the replaced-order sort;
NC-A2 effects agreement reads a loser's effects for the winner; NC-A3
secret non-leakage emits the raw subtree hash; NC-A4 unknown never empty
drops the include-loser attribution. Each break makes its named test
fail; each restore returns the suite green.
