# Secret-safe tool-result envelope (normative, v1 and v2)

**Back-reference:** GAP-CLOSURE §2.9; L-T06. **Status:** normative for
the 1.x/2.x lines. This is the transport-agnostic result shape agents
exchange when plain JSON cannot carry taint, budgets, receipts, sender
identity, or content-addressed identity.

## 1. Minimum contents

| Field | Kind | Meaning |
|---|---|---|
| `version` | string `major.minor.patch` | Envelope schema version. Majors 1 and 2 are implemented; unknown majors are rejected |
| `profile` | string | Budget profile used for evaluation (`strict`/`data`/`agent`/`trusted`). v2 spelling; the legacy `capability` key is accepted as an alias and both must agree when present. A profile is a budget preset, never an authority (L-P35) |
| `capability` | string | Legacy alias for `profile` (v2 writes `profile`; v1 uses this key). Never an authority |
| `capabilities` | array of strings | v2 content authorities granted to the receiver: `evaluate`, `read-secrets`, `inspect`, `apply`, `sign`. Omission is the v1/local bridge (held set applies); transport hops must set it. The receiver refuses a set it does not hold, and evaluation uses only this set (L-P35) |
| `tainted` | boolean | The payload structurally contains a secret |
| `payload` | value or blob reference | The result itself |
| `budget` | optional object | `{nodes, depth, keys, value_size, total_size, headroom}` as observed |
| `diagnostics` | optional array | `{code, severity, path, span}` - never values |
| `repair` | optional plan | Multi-step plan (`RepairOutcome`) when the result needs work |
| `receipt` | **v2 required** object | Audit record for this result, including adversarial outcomes |
| `sender` | optional v2 object | `{ id, key?, signature? }` sender identity |
| `result` | optional string | Content hash. v1 binds the payload value tree only; v2 binds payload + schema version + profile + resolved budget + mode + capability. **Required for a clean v2 outcome** and must equal `receipt.result` |

**Two different `profile` fields.** `envelope.profile` (and its legacy
alias `envelope.capability`) is the **budget profile** that selected the
evaluation limits. `receipt.profile` is the **document profile
selector** (`--profile` or `active_profile`) that selected the document
profile block. They are different domains, may differ, and are bound in
different slots of the v2 result hash: the budget profile is the
`capability` slot, the document selector is the `profile` slot
(`envelope::bound_content_hash`). A writer must not feed one into the
other's slot.

**Capabilities are a set, never a grant that widens.** `capabilities`
is what the sender grants the receiver for this document. A sender can
emit only a subset of what it holds; a receiver accepts only a subset of
what it holds. Shape defects (non-array, non-string, unknown name,
duplicate) are **E042** both before and after the walk; authority
denials (not held by the receiver, changed after evaluation, widening
attenuation) are **E049**. A non-table envelope is **E033** at the gate,
before or after evaluation.

### 1.1a Authority vocabulary and operations

| Authority | Operations |
|---|---|
| `evaluate` | Any evaluation of a document (`eval`, `check`, `convert`, `audit`, `lock`, `why` (its effect/loser record), `overlay apply`, `state show` (staleness recomputation), FFI/WASM/LSP/server evaluation). The evaluator refuses with E049 when absent |
| `read-secrets` | Any evaluation of a document that can read an environment value or construct a secret. The evaluator pre-scans the arena and refuses with E049 when absent. `overlay apply` is the sole supersession: the engine gate is judged per reached secret locator (a secret locator where evaluation does not reach it demands no `read-secrets` and reads no secret); `read-secrets` is never an up-front authority on overlay commands |
| `inspect` | Tree- and document-reading surfaces: `graph`, `impact`, `inspect`, `explain`, `schema`, `viz`, `capability`, `compatibility`, `diff`, `plan` (without `--output`), `overlay merge` (without `--out`), `state show` (trust/state read), `doc`, `budget`, `mode`, `doctor`, `gate` (without `--receipt`), `fetch` (without `--out`), `log verify`, `debug --trace-replay` and its queries (source-backed `debug` modes evaluate, so they need `evaluate`) |
| `apply` | Workspace mutation: `apply`, `repair`, `store`, `state record` (archive/head/sidecar writes), writes to source/plan/lock/receipt/output paths (`fmt --write`, `plan --output`, `lock --output`, `propose --output`, `gate --receipt`, `eval --envelope/--audit-trail/--store`, `debug --trace` (also `evaluate` and `inspect`: it evaluates and the envelope grants inspect), `fetch --out`, `publish` (the registry write)), `overlay merge --out` (also `inspect`), `overlay apply --out`/`--report` (also `evaluate`) |
| `sign` | `sign`, `keygen`, `publish` (the publication signature), `state record` (state sidecar signature). Verification is public and needs no authority |

Overlay authorities are ordered and checked before any file read:
`overlay merge` requires `inspect`, then `apply` iff `--out` is present;
`overlay apply` requires `evaluate`, then `apply` iff `--out` or
`--report` is present (stdout-only apply needs no `apply`). The first
missing authority is E049 exit 1. `read-secrets` is the engine gate only
for `overlay apply`, judged inside evaluation when a secret locator is
reached.

The tool handshake names in `active_capabilities` (`check`, `eval`,
`convert`, ...) are a separate namespace: they are tools this host
offers (E034 when refused), not content authorities (E049). A document
may carry both.

### 1.1b Requiring capabilities on receive

Omission of `capabilities` is the v1/local bridge: the receiver applies
its held set. A relay or strict receiver that must distinguish omission
from stripping enables `EnvelopeGate::with_required_capabilities`, which
refuses a v2 envelope without the field (E042). Unsigned attenuation
links are assertions; only `sender.signature` over `receipt_digest`
binds them. A receiver that needs a chain verifies each link's `from`
against the prior hop's `to`; the shipped gate enforces the local link
(`to == capabilities` and `capabilities ⊆ from`).

A v1 envelope carries no grant, so it can confer only the receiver's
held set. When the source declared a narrower grant, an evaluated
envelope that strips `capabilities`/`receipt`/`sender` and rewrites the
version to a 1.x value is refused with **E049** (`capabilities were
removed after evaluation`), the same code and wording the v2 path uses
when `capabilities` disappears. A v1 envelope remains valid when the
held set and the grant agree; this rule does not refuse v1 documents.
A v1 envelope that still carries a v2 field is **E033** by shape.

### 1.1 Receipt (v2)

`receipt` carries the same evidence an `--audit-trail` file records, so
a parse failure or budget trip is exchangeable even when there is no
payload:

| Field | Kind | Meaning |
|---|---|---|
| `outcome` | `"clean"` or `"failed"` | Required. Whether the attempt produced a usable result |
| `failure_class` | `"parse"`, `"budget"`, `"validation"`, `"other"` | **Required when `outcome = "failed"`**; validated when present |
| `diagnostics` | optional array | Codes and paths; never values |
| `result` | optional string | The v2 bound content hash; required for a clean outcome and equal to `envelope.result` |
| `schema_version` | optional string | The schema version that validated the payload |
| `profile` | optional string | The effective **document** profile selector (a different domain from `envelope.profile`, the budget profile; see §1) |
| `mode` | optional `"config"` or `"data"` | The evaluated mode (closed set). **Required for a clean outcome** |
| `budget` | optional object | The **resolved limits** used for evaluation (the envelope's top-level `budget` is observed usage/headroom). **Required for a clean outcome**, with all seven fields: `nodes`, `depth`, `array_len`, `keys`, `wall_ms`, `value_size`, `total_size`, each a positive integer |
| `gas` | optional object | L-P64: the deterministic gas reading - `{unit: "dp-unit", table: {parse: "per_byte", resolve: "per_edge", materialise: "per_value"}, parse, resolve, materialise, total, limit, bill: {nodes, parse, resolve, dynamic, other, total, truncated}}`. `limit` is `null` when the ceiling is disabled; the bill rows plus `parse`/`resolve`/`dynamic`/`other` equal `total`. No wall-clock term. A failed budget receipt adds `overrun: true`, `limit_field` (the tripped budget field), that field's `limit`, `materialise_static: true`, and `bill: "unknown"` (a failed run does not return its runtime seeds, so a per-node bill could leak) |
| `effects` | optional object or `"unknown"` | L-P45: the result's effect set - `{set, reads-env, contains-secret, came-from-include, came-from-profile}` with bounded labels, never a value. `"unknown"` when the recorder was absent, truncated, or the outcome failed. A trace payload is a recorded debug walk, not an evaluated document result, so its receipt carries no `effects` |
| `diagnostics` | optional array of strings | Stable diagnostic codes (the audit file carries the full objects); never values |
| `include_resolutions` | optional array | `{path, resolved, sha256, source}` when includes were resolved |
| `applied` | optional array | L-P41: the commit set a repair receipt describes: `{kind, path, status, side_effects?, proof?}` entries. Paths, kinds, statuses, and proof codes/paths only — a repair directive can carry a value, so the directive text and every value are omitted. On a failed repair receipt it records the refused/attempted set |
| `document_clean` | optional boolean | L-P41: a repair receipt's verdict on the resulting document (independent of the tool outcome: a committed partial repair can be clean=false) |
| `attenuation` | optional object | L-P35 link: `{from, to, by}`; `to` equals `envelope.capabilities`, `from ⊇ to`, `by` equals `sender.id` or `local`. Required for a clean v2 outcome when `capabilities` is present. The sequence of receipts is the auditable chain; unsigned links are assertions |
| `closed_tables` | optional array | L-P11 audit of every closed schema table instance in a **clean** run: `{path, keys}` and exactly those two members. `path` is the dotted document path (`"."` is the root); `keys` are the key names present at that instance, sorted. Key names only — values and material never appear. Several structurally matching disjunction branches at one path record once. Absent when the schema declares no closed table or the outcome is failed |

A v2 envelope without `receipt` is refused with **E042**. A malformed
receipt (non-table, unknown `outcome`, unknown `failure_class`, a
non-`sha256:` result, or a malformed `closed_tables` member — not an array
of exactly `{path, keys}` tables with string names) is E042.
`closed_tables` is a sender claim bound by `receipt_digest` (and therefore
by a sender signature when one is present); the receiver gates its shape
and does not recompute it, because the envelope does not carry the schema
the claim was derived from. Because the claim is untrusted text, the
receiver refuses an audit entry that echoes text it already knows is
material (a producer redacts; a sender-side secret the receiver never saw
cannot be detected). Tools that log an envelope must treat every receipt
string as untrusted data, never as verified provenance.

### 1.1c Trace payloads (v2, L-P51)

A recorded debug trace (`spec/debug.md §7`) is one more v2 payload
kind. The payload is the trace object; `result` is the SHA-256 of the
trace's canonical redacted JSON (the trace's own address), not the
evaluated-document bound hash of §1. A clean v2 trace receipt carries
`outcome = "clean"`, `result` equal to `envelope.result`, `mode`, the
optional document profile selector, and the standard resolved `budget`
object with the seven fields of §1.1. A trace envelope grants only
`inspect`: replay is a read, and a receiver holding only `inspect`
accepts it. A receiver recomputes the address
from `payload` and requires it to equal `envelope.result`, the receipt's
`result`, and `--expect` when pinned; it also requires the envelope's
`tainted` claim to equal the trace's recorded taint (any recorded step
marks the trace tainted). The envelope and receipt shapes are unchanged;
only the payload kind and the trace-specific address rule are new.

### 1.2 Sender identity (v2)

`sender` names who produced the envelope:

- `id` - required, non-empty, control-free sender identity (an agent
  URI, a service name, a key id). It is an assertion unless `key` and
  `signature` are present.
- `key` - optional valid key id from the receiver's trust set.
- `signature` - optional Ed25519 signature, 128 hex characters, over
  `sender_message(id, key, version, result, receipt_digest)` with
  length-prefixed fields. `key` and `signature` are given together, and
  `receipt_digest` is the canonical digest of the full receipt
  (`envelope::receipt_digest`), so outcome, failure class, mode, profile,
  schema version, budget, and the closed-table audit cannot change after
  signing.

The signature is verified by the receiver policy step
(`envelope::verify_sender(public_hex, id, key, version, result,
receipt_digest, signature)`), not by the pre-evaluation gate. This binds
authorship to the exact payload and receipt: reusing the signature with
another result, receipt, sender, or key fails. A malformed sender block
is **E043**; an invalid signature is a receiver-policy refusal, not a
syntax error.

### 1.3 Machine view image (L-P56)

The machine view is one canonical Active Infinity image of a root table
with exactly four members in canonical order: `content_hash`, `metadata`,
`value`, and `view` (`"machine"`). `value` is the redacted evaluated value
after `strip_blob_payloads`: a secret and a tainted blob are the marker
`***SECRET***`, an untainted blob keeps its identity with no payload, and
no secret payload or untainted payload bytes enter the image. `metadata`
is the same identity tuple as the agent view: the resolved budget's seven
limits, the budget-profile `capability`, `mode`, the effective `profile`,
`schema` when declared, `schema_version` when declared, and `tainted`;
optional members are omitted.

The image is produced and consumed only through the public
`active_rpc::document::value_to_canonical_bytes` and
`value_from_canonical_bytes` pair, which validates canonical form before
decoding and caps an image at 32 MiB. The machine view therefore has no
streaming form and no second codec. It is a view artifact, not a call
result and not an envelope version: it has no `receipt` or `gas` member,
and it changes no ARP1 wire shape. Its rendered length is checked against
`min(max_view_bytes, 32 MiB)` (`spec/budgets.md` §2f) before a byte is
emitted; an overrun is X008 with `machine` named.

## 2. Rules

1. **No raw secrets.** The envelope never carries secret material on any
   path: payloads render through the redactor, diagnostics are
   value-free for secrets, and repair plans omit source text.
2. **Honor taint.** A receiver that displays or logs a `tainted: true`
   payload must preserve redaction; copying secret material into a log
   is a protocol violation.
3. **Budgets are local.** The `budget` field is a REPORT of usage and
   headroom, never a ceiling: evaluation under the envelope uses the
   RECEIVER's own sandbox profile, and a ceiling is never read from the
   sender's envelope, raised, or lowered by it (LANG-F-005). A future
   ceiling-carrying field must be separately named and the effective
   ceiling is the minimum of the local profile and the declared limits.
   The same holds for the deterministic clock (L-P63): v1 and v2
   envelopes carry no clock member, the `budget` field cannot smuggle
   one, and a document reading `clock.now` over the bridge is refused
   **E056** — the clock is a value input, never a capability, and the
   `capability` set and the E034 version gate are unchanged by it. A
   clock channel belongs to a later envelope version.
4. **Version gate.** A missing or non-parseable `version` is rejected;
   an unknown major is rejected (majors 1 and 2 are implemented). The
   gate runs before evaluation on the default path
   (spec/agent-interchange-profile.md §4): `E033` for the version, `E034`
   for capabilities outside the receiver's offered set, fatal in strict
   and resilient modes alike.
5. **Receipts survive failure.** A v2 envelope reports parse, budget,
   validation, and evaluation failures with `receipt.outcome = "failed"`
   and a `failure_class`; a failed attempt is never an empty envelope
   (LANG-F-010).
6. **Content addressing and binding.** A blob payload is identified by
   `blake3:<hex>`, size, and media type; receivers may short-circuit on
   identity equality. In v2, `result` (and `receipt.result`) MUST be
   `sha256:` over the canonical (key-sorted) tuple
   `{payload, schema_version, profile, resolved budget limits, mode,
   capability}` (the helper is `envelope::bound_content_hash`). A clean
   v2 result is required and the two fields must be equal. A v1 `result`
   binds the payload only; comparing it alone over-trusts the receipt
   (LANG-F-009).
7. **Sender binding.** A sender identity names its producer; when
   `sender.key`/`sender.signature` are present, the receiver verifies
   them against the bound result and the canonical receipt digest before
   acting. Signatures bind bytes by construction; the sender block adds
   *who* and *which receipt*, and the receipt digest prevents post-signing
   changes to outcome/class/mode/profile/schema/budget.
8. **Post-evaluation verification (normative).** The pre-evaluation gate
   sees the source AST only. Profiles and patches can rewrite or inject
   `envelope`, so every embedding re-checks the evaluated tree
   (`envelope::check_evaluated`): version, capabilities, self-containment,
   v2 shapes, and the bound result. A mismatch is **E044**, fatal in
   strict and resilient modes alike. The CLI emitter (`active eval
   --envelope <out.json>`) writes the same shape for success and for
   parse/budget/validation failures (`payload = null`, failed receipt).

## 3. JSON mapping

When a host cannot speak Active, the same fields map to JSON with these
invariants:

- Secrets → `"***SECRET***"` (never a value, never a partial hash of a
  low-entropy secret).
- Blobs → `{"$active.blob": {"hash": "blake3:.", "size": N,
  "media_type": ".", "tainted": bool}}`.
- Durations → `{"ms": N}`; quantities → `{"<suffix>": N}`.
- `receipt` and `sender` are ordinary JSON objects with the fields in
  §1.1/§1.2; `diagnostics` are stable code strings in the envelope (the
  audit artifact carries the full code/path objects), never values.
- Table key order is source order; consumers must not rely on it for
  identity (use `result`).

The mapping loses no taint, hash, budget, receipt, or sender metadata.

## 4. Example

`examples/agent-interchange/tool-result.active` is a conforming v1
envelope. `examples/agent-interchange/tool-result-v2.active` is a
conforming v2 envelope; the block below is that file. A v2 envelope adds
the required receipt, the bound result, and an optional sender identity:

```active
active_mode = "data"
active_capabilities = ["check", "eval"]

schema {
  version = "1.0.0"
}

envelope = {
  version = "2.0.0",
  profile = "strict",
  tainted = false,
  payload = { ok = true, port = 8080, service = "api" },
  receipt = {
    outcome = "clean",
    diagnostics = [],
    result = "sha256:db0538bec507a7e1fa49d4b79bf9103a548ac6db1a35b3b21fd4a2581099981f",
    schema_version = "1.0.0",
    mode = "data",
    budget = {
      nodes = 100000,
      depth = 256,
      array_len = 100000,
      keys = 100000,
      wall_ms = 100,
      value_size = 10000000,
      total_size = 100000000
    }
  },
  sender = { id = "agent://build-17" },
  result = "sha256:db0538bec507a7e1fa49d4b79bf9103a548ac6db1a35b3b21fd4a2581099981f"
}
```

A clean receipt carries the bound result plus the audit fields the bound
hash covers: `mode`, the resolved `budget` (all seven limits), and
`schema_version`/`profile` when the evaluated document supplies them —
each must match, and each is absent otherwise (a present value that
cannot match is E042). An interchange document cannot *declare* a
profile (a profile block is E036); a root `active_profile` key still
selects one by name, so when it is present `receipt.profile` must equal
it (an undeclared selector warns W002). This fixture carries neither, so
`receipt.profile` is absent; a receiver evaluating with `--profile` must
see a receipt that records the same selector, or E042. `diagnostics` is
part of the audit record and is empty for a clean outcome.

A secret-bearing variant is exercised by
`active-core/tests/agent_interchange.rs` and must evaluate with
`***SECRET***`. Conformance vectors 0039/0040 cover a clean v2 envelope
and a v2 envelope missing its receipt.

## 5. Relationship to the interchange profile

The interchange profile (`spec/agent-interchange-profile.md`) describes
the *document* contract for long-lived state; this envelope describes
the *result* contract for one tool call. Both share taint, budget, and
content-addressing rules, and both reject unknown majors.
