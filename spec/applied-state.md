# Applied-state artifact (`active state`) (L-P17)

This document is the normative contract for the applied-state artifact
written by `active state record` and read by `active state show`.
It is format `state_version = 2`. It introduces no new diagnostic code,
authority, registry entry, or value kind.

The artifact answers "what was applied?" from a signed record rather than
from live infrastructure: it binds the recomputed v2 content hash of the
applied document, the receipt digest, the evaluation tuple needed to
recompute that hash, the applier identity, and a bounded prior-generation
chain. `show` verifies the record and recomputes whether the on-disk
document and lockfile still match. It never probes the running world.

The mega-relay prompt's Item 11 rulings are the operative completions of
this document wherever a sentence below and the prompt differ. The
labels below name those supersessions explicitly.

---

## 1. Invariants

- A state binds a **recomputed** v2 bound content hash over the on-disk
  document, the receipt's own mode/profile/budget/schema inputs, the
  redacted evaluated value, and taint. A self-consistent but unrelated
  receipt/document pair is refused before signing.
- State is local, append-only history: `previous_state` equals the
  predecessor head's SHA-256, `generation` is predecessor + 1 under an
  exclusive lock, and rollback appends rather than rewrites.
- `show` never reports a stale state as current, never reports
  `stale:false` without a hash comparison, and never treats a missing
  lockfile, environment, document, or chain as a successful comparison.
- Secrets never enter the artifact or any display surface. The hash is
  over the secret marker, never the plaintext.
- Determinism: same document bytes + receipt + evaluation tuple +
  predecessor + lockfile bytes + env snapshot + signing key +
  `state_version` + `--allow-secret-hash` produce byte-identical state
  JSON. No wall clock, RNG, username, or absolute temp path enters.

---

## 2. Paths and state spelling

### 2.1 State path

`--state <path>` is used as supplied when present. Otherwise the state
path is exactly `<document as supplied>.state` with `.state` appended,
never canonicalised, never made absolute, and with no `./` stripped or
added. One spelling wins everywhere: record stdout `"state"`,
`applier.path`, the sidecar identity input (`expected_path`), and show's
head derivation. The sidecar is `<state>.sig`, the archive of generation
`g` is `<state>.<g>`, and show derives the head/sidecar/archive from the
document spelling exactly as record did when no `--state` was given.

### 2.2 source_name

`applied.source_name` is derived from the supplied document spelling by
the following total algorithm. It is never the raw supplied spelling by
default.

**(0) Classify first**, on the supplied spelling exactly as given, before
any separator replacement or relativisation. A spelling is
**absolute-class** iff it begins with:

- a UNC prefix (`\\server\share\...` or `//server/share/...`, mixed
  separators and `\\?\`/`\\.\` device prefixes included);
- a single leading separator (root-relative `\dir\app.active` or
  `/dir/app.active`);
- a drive-absolute prefix (`X:\` or `X:/`); or
- a drive-relative prefix (`X:dir\app.active`, `X:app.active`, bare
  `X:` — drive letter + colon NOT followed by a separator).

Every absolute-class spelling goes to step (2) and is never lexically
relativised under (1), so no server/share, root directory chain, or
drive-relative directory chain can leak into `source_name`.

**(1) Relativise** only a spelling classified relative under (0):
replace every backslash with `/`, split on `/`, drop empty and `.`
components, resolve each `..` against the preceding normal component
when one exists (never popping a leading `..`), keep any leading `../`
run, and rejoin with `/`. Thus `./deploy/../deploy/app.active` stores
`deploy/app.active`, while `a/app.active` and `b/app.active` stay
distinct. No filesystem access, canonicalisation, or symlink resolution
touches a relative spelling.

**(2) Canonicalise absolute-class spellings** by the operating system's
own resolution of the supplied spelling — for a drive-relative or
root-relative spelling that resolution uses the process's per-drive or
current-drive directory exactly as the OS defines it, the same
resolution by which the document was read at record step (2). The tool
guesses no per-drive cwd of its own and stores no part of that
OS-resolved directory chain beyond the relativised remainder/basename
below. Together with the process cwd (the document exists — it was read
at record step (2) — symlinks/junctions resolved, `.`/`..` removed): if
the canonical document is under the canonical cwd component-wise
(drive/UNC comparison case-insensitive on Windows), the relativised form
is the remainder with `/` separators; otherwise it is the final
component alone. An absolute path outside cwd never stores its directory
chain, home prefix, or username, and two such documents in different
directories may share a `source_name` (stated; distinctness is claimed
for relative identities only). On Windows the arms
`\\server\share\dir\app.active`, `\dir\app.active`,
`C:dir\app.active`, and `C:app.active` outside cwd store the basename
only; the root-relative and drive-relative arms repeated under cwd store
the remainder only, never the server, share, root chain, or
drive-relative chain.

**(3) Redact second**, with exactly the record evaluation's material
profile, `SecretProfile::for_engine(module, engine, seeds)` from that
same evaluation (the profile that redacts the receipt payload; never
`analyze()`, `with_context` without seeds, a default/empty profile, or a
second evaluation). An exact material literal occurring across a `/`
boundary of the relativised string makes the whole `source_name` the
marker; otherwise each `/`-separated component containing any exact
material literal as a substring at ANY length (1–3 bytes included,
embedded as in `xabx.active` with secret `ab`) is replaced WHOLE by the
marker component — never stored verbatim, never substring replacement —
and a component with no exact-literal occurrence goes through
`profile.redact_text`, `Some` replacing that component, rejoined with
`/`. The profile's exact-literal set carries the record evaluation's
runtime seed values at any length. No other redaction pass, username
scrub, or marker substitution runs.

**Truncated-profile record gate:** if that record evaluation profile is
truncated, its exact-literal set cannot prove any `source_name` component
clean, so record refuses exit 1 with exactly

```
[Error] E048: secret analysis truncated; refusing to record state
```

at the start of step (11), after the archive/prune alias check and before
state assembly, signing, and any archive, head, or sidecar write or
prune. Stored non-error diagnostics are written first under the
no-profile suppression (message the marker, path/file/repair None);
nothing is written or pruned, no generation is committed, the lock is
released, and stdout is empty. Every earlier record refusal keeps its
slot and beats this gate. Show takes no such gate (suppression only; it
emits no `source_name`).

Show never recomputes, compares, or stales on `source_name`; it is
informational only, and a moved/renamed document with matching hash
stays current. The bundle documents store `source_name` exactly
`app.active`.

The state path spelling is the caller's identity, not a document-name
display: per Section 2 it is stored verbatim in `applier.path`, signed
as the sidecar identity, and printed as record stdout `state`, even
when a document-derived spelling contains material text. `source_name`
is the redacted document-name surface. A caller whose document spelling
embeds material supplies an explicit `--state` spelling free of
material, so the component appears nowhere in the signed head or
stdout; the embedded-short sub-case records `xabx.active` with `--state
s.state`, stores `source_name` exactly `***SECRET***`, and pins the
default-spelling arm separately (stdout/applier.path follow the supplied
spelling while `source_name` is the marker).

### 2.3 Lockfile path

`applied.lockfile_path` is stored unredacted so show can open it; no
record/show stdout shape and no stderr diagnostic emits the stored value
(the show shapes in §6 are exhaustive and carry no path; an error naming
a lockfile names only the caller-supplied spelling). The unredacted
stored value exists only in the signed state file, which show opens but
never prints.

Bases are exact:

- Record's explicit `--lockfile` is read relative to the process cwd.
  The stored `lockfile_path` is derived against the **document
  directory**: canonicalise the existing lockfile and the document
  directory (symlinks/junctions resolved, `.`/`..` removed); if the
  canonical lockfile is under the canonical document directory, store
  the relative remainder with `/` separators (an absolute-under-document
  spelling and a symlink into the document directory therefore both
  store the canonical relative remainder, never the link spelling);
  otherwise store the canonical absolute path (a `..` escape from the
  document directory is absolute, never a stored `../` path).
- Show with no explicit `--lockfile` resolves a stored relative path
  against the document directory (never cwd, never the state file's
  directory) and a stored absolute path as-is.
- Show's explicit `--lockfile` resolves against cwd, is hash-compared
  only, and its spelling is never path-compared or stored.
- An explicit `--lockfile` with no recorded lockfile is not read and
  claims nothing; `lockfile` stays `not-recorded`.
- A `--lockfile` that is missing, unreadable, or a directory at record
  step (2a) is a plain `Error: cannot read lockfile` line, exit 1, no
  stdout.

### 2.4 Canonical JSON

State head bytes, record stdout, and show stdout are
`envelope::canonical_json` plus one LF: sorted keys recursively, no
insignificant whitespace, UTF-8, minimal writer escapes. Alternate
escape spellings of the same string (a `\u` escape for a printable
character, an escaped slash, uppercase hex in a control escape) are
non-canonical and are E042 at show step (4), never accepted as
semantically equal.

---

## 3. Artifact format v2

The head file is `<state>`, its sidecar is `<state>.sig`, and archives
are `<state>.<generation>`. The top level has exactly:

| Field | Type |
|---|---|
| `applied` | object |
| `applier` | object |
| `history` | array |
| `history_truncated` | boolean |
| `previous_state` | `null` or `sha256:<64 lowercase hex>` |
| `receipt_sender` | `null` or non-empty string: the verified `envelope.sender.id`, copied verbatim after sender verification succeeds; `null` iff the receipt carried no sender block |
| `secret_hash_allowed` | boolean |
| `state_version` | integer |

`applied` has exactly the following fields:

| Field | Type |
|---|---|
| `document_hash` | `sha256:<64 lowercase hex>` |
| `evaluation` | object |
| `generation` | integer `1..=i64::MAX` |
| `lockfile_hash` | optional `sha256:<64 lowercase hex>` |
| `lockfile_path` | optional non-empty string |
| `reason` | `genesis`\|`apply`\|`rollback` |
| `receipt` | `sha256:<64 lowercase hex>` — `envelope::receipt_digest` of the extracted `envelope.receipt` member, never the whole envelope, receipt file bytes, `envelope.result`, or a hash of any of those |
| `source_name` | non-empty string |

`evaluation` has exactly:

| Field | Type |
|---|---|
| `budget` | object of exactly `array_len`, `depth`, `keys`, `nodes`, `total_size`, `value_size`, `wall_ms`, each integer `1..=i64::MAX` |
| `budget_profile` | `strict`\|`data`\|`agent`\|`trusted` |
| `env_names` | array of strings |
| `mode` | `config`\|`data` |
| `profile` | `null` or non-empty string |
| `schema_version` | `null` or non-empty string |
| `tainted` | boolean |

`applier` has exactly `kid` (non-empty string) and `path` (non-empty
string). `history` entries have exactly `document_hash`, `generation`
(integer), and `reason` (`genesis`\|`apply`\|`rollback`).

### 3.1 Evaluation tuple

`budget` is the receipt's seven resolved limits, never the envelope's
observed usage/headroom.

`budget_profile` is the envelope's budget-profile label exactly as
`v2_budget_profile` reads it: `envelope.profile`, the legacy
`capability` alias accepted only when both agree, disagreement E043.
The closed set is `strict|data|agent|trusted`, stored verbatim, never
translated: an interactive run's label is `agent`, so state stores
`agent`, never `interactive`. `evaluation.profile` is the separate
`receipt.profile` document selector (or null) and the two are never
conflated, swapped, or derived from each other. The
bound_content_hash capability argument is that same stored label string.

`env_names` is the **read-set**: sorted canonical (uppercase-folded)
names for which the engine performed an env-snapshot lookup during
record evaluation — `Env` nodes actually reached, including through
`Secret` locators and profile/patch bodies actually evaluated, including
a lookup that missed and fell back to a default; NOT every name in
`--env-file`, NOT names merely present in source unreached or
undemanded, duplicates folded once. Record at the `Node::Env` evaluation
arm only; material-name pre-resolution and static scans must not record.
Schema defaults and check predicates are judged by that same arm rule: an
env lookup actually performed while evaluating a schema default or check
predicate during record evaluation is recorded, and a name merely
present in schema/check source that record evaluation never reaches is
not.

`profile` is the receipt's document selector (or null). `schema_version`
is the document-declared schema version or null, never the
workspace/package version. `tainted` is the recomputed payload taint.

### 3.2 State consistency

- `previous_state` is null iff `generation = 1`.
- Head `reason` is `genesis` iff `generation = 1`.
- A history entry's reason is `genesis` iff its generation is 1, else
  `apply`/`rollback`.
- Each budget limit is a JSON integer `1..=i64::MAX` (0, negative, float,
  string = E042).
- `env_names` entries each equal their own `canonical_env_name` fold
  (Unicode uppercase, not ASCII-only) and are strictly sorted in byte
  order, unique.
- The head file's bytes must equal the canonical re-serialisation of its
  parsed value (sorted keys, no insignificant whitespace, minimal writer
  escapes, UTF-8, final LF); any non-canonical byte spelling is E042 at
  show step (4) and refuses a record predecessor likewise.
- `lockfile_hash` and `lockfile_path` are present together or both
  absent.
- `document_hash`, `receipt`, `previous_state`, `lockfile_hash`, and
  every history entry's `document_hash` match `sha256:<64 lowercase hex>`
  exactly.
- `generation` is a JSON integer `1..=i64::MAX`; 0, negative, float,
  string, or > i64::MAX is E042, never coerced or wrapped.
- `mode` is in `{config,data}`; `budget_profile` is in
  `{strict,data,agent,trusted}`.
- `history_truncated` is always present and exactly
  `(generation - 1 > 8)`: false at generations 1–9, true from generation
  10.

`history` is newest-first, exactly `min(8, generation - 1)` entries
`{document_hash, generation, reason}` with generations `head-1`,
`head-2`, ... contiguous descending. A head whose history length,
generation sequence, or `history_truncated` value disagrees is malformed
E042 on show and refused on record.

The head reason is copied into its own history entry when it becomes a
predecessor; the new head reason is never written into the predecessor
entry (the 0160 vector pins prior `apply`, not the new `rollback`).

### 3.3 State version boundary

The state read cap is 4 MiB. A JSON syntax error, duplicate object key at
any level, non-object top level, or oversize is E042 (show step (4),
stderr, no stdout JSON; record refuses a predecessor likewise). A
parseable object whose `state_version` is missing, not an integer, or
`!= 2`, or whose `evaluation` member is missing/not an object, is
`unverifiable state-version-unknown` (show step (7), stdout JSON, exit
1) only after sidecar verification passes — never E042, never
stale/current. Record refuses such a predecessor E042 (never extends an
unknown-version state). The retained boundary applies only when the
head is otherwise step-(4)-clean; any independent E042 defect present
alongside it wins at show step (4), stderr only, no stdout JSON.

The same fixed 4 MiB read cap bounds the small side inputs state
commands load (`--key`, `--env-file`, `--envelope-trust`,
`--trust-keys`, and the sidecar), independent of `--max-input-bytes`,
which applies to the document and receipt parses only. An oversize
side input maps by role: a key or env-file is malformed (`Error:
malformed key`; `Error: malformed env-file` with no line suffix, and
show's `env-file-unreadable` detail is that same line); an unreadable or
oversize envelope-trust/trust-keys file is record's plain IO line
(`Error: cannot read envelope-trust file`) and show's E032 `cannot read
trusted-keys file`; an unreadable or oversize sidecar is E032 on both
sides (record's predecessor sidecar refusal with no-profile suppression;
show's E032 `state sidecar is missing or unreadable`). `--lockfile` is
streamed for its hash and never loaded whole; a missing, unreadable,
directory, or non-regular lockfile is record's plain IO line and show's
`lockfile-unreadable`.

### 3.4 Archives

Archives retain the same window: generations `max(1, head-8)..=head-1`
(inclusive both ends) as `<state>.<generation>` files. Older archives
are pruned after commit (the gen-10 boundary: history/archive
generations 9..2, generation 1 archive pruned, chain check to the
generation 9 archive still verifies). The archive of the predecessor is
written through the Item 10 replace-link atomic primitive before the new
head rename. Neither show nor record verifies the completeness or
hashes of older retained archives (generations head-8 .. head-2) or of
history entries against them; a missing, unreadable, or corrupt older
archive does not affect show, is not chain-missing/mismatch, and is
never repaired or re-created by record, which writes only the
predecessor archive and prunes beyond the window. The sole archive
verification claimed anywhere is the generation-1 archive against
`previous_state` at show step (6) (and its write at record step (11)).
An orphan archive with generation >= head generation is ignored by show.

---

## 4. Record: total precedence

`active state record <document> --receipt <envelope.active> --key <key>
--kid <id> [--expires <date>] [--lockfile <file>] [--env-file <file>]
[--state <path>] [--reason genesis|apply|rollback] [--envelope-trust
<file>] [--allow-secret-hash]`.

`--kid` is required (clap usage exit 2). The exact order is:

1. Clap usage exit 2 (syntactic only: invalid flag combo, missing
   `--kid`/`--receipt`/`--key`; reason-vs-predecessor is not decided
   here), then invalid `--capability` exit 1, then secondary authorities
   E049 (record `[evaluate, apply, sign]` up front, before any file
   read), then `--sandbox-closure` flag-drop/not-closure-wired exit 1,
   then the state-record identity refusal (lexical only, no stat/read,
   exit 1, no code, `Error: refusing a refusable state identity` + LF
   when the supplied state path carries a C0 control, DEL, or double
   quote, or normalises to empty), then the record aliasing check
   (metadata only, no
   predecessor byte read or existence conclusion): Windows component
   check on the supplied state path, then symlinked-head and
   hardlinked-head refusals, then pairs in the pinned order. The
   identity-then-aliasing order is sole and neither check runs at any
   other slot except the full recheck under the lock at step (10).
2. Document/receipt read IO exit 1.
3. (2a) `--lockfile` bytes (IO exit 1, directory included), then
   `--envelope-trust` load (IO/shape exit 1; **Ordinary** loader mode:
   a syntactically present `[[keys]].agents` value of any type is never
   type-checked and the agents map stays empty, unknown fields keep live
   ordinary-loader behaviour, and only sender verification uses the
   loaded keys), then validate `--expires` date (usage exit 2,
   `Error: refusing to sign with a malformed expiry (want YYYY-MM-DD)` +
   LF) — all before evaluation and before the lock. `--key` and
   `--env-file` are not read here.
4. (2b) Parse receipt first, then document. The receipt file is accepted
   either as a JSON object (the pretty JSON envelope `active gate
   --receipt` writes) or as an Active-syntax v2 envelope document (root
   table with an `envelope = { ... }` member); the receipt parses from
   bytes with includes disabled, and parse globals apply per parse
   (document and receipt separately; the 4 MiB default is E029). Parse
   diagnostics propagate as their own codes, never remapped to E042, and
   beat receipt shape (3) and the read-secrets gate (3a), whose
   arena/taint judgement reads exactly these parsed forms. A
   lockfile/envelope-trust/expires failure at (2a) beats both parses, and
   no parse runs before (2a). A syntactically valid receipt that is not
   an envelope document (non-object JSON root, malformed reserved JSON
   wrapper, or an Active root without an `envelope` table) is a
   step-(3) shape failure E042, judged after the document parse
   diagnostics. The Active-syntax receipt is evaluated without the
   receiver's envelope taint post-check (E035): its payload is already
   the redacted marker, and record verifies the taint claim against the
   on-disk document at step (6).
5. (3) Receipt shape E042, including the budget-profile label read here:
   `v2_budget_profile` absent, malformed, outside
   `{strict,data,agent,trusted}`, or `profile`/`capability` disagreement
   is E043 here, before Node::Env, evaluation, and every mismatch check,
   and distinct from sender-shape E043 at step (7). Intra-step order,
   first failure only: envelope version, outcome, result and
   `receipt.result` shape and equality, budget presence/shape (each of
   the seven receipt budget limits a JSON integer `1..=i64::MAX`, else
   E042 here), mode presence/shape, `receipt.profile` selector shape,
   then the budget-profile label E043 last within (3).
6. (3a) The conditional read-secrets gate: when the composed module
   (parsed document arena plus every included fragment, including
   through a Secret locator, profiles, patches, and check predicates)
   contains any `Node::Env` or `Node::Secret`, or the envelope is
   tainted, record also requires `read-secrets` — E049 here, before any
   `--key`/`--env-file` read, signing, or writing. A document/receipt
   with no env/secret node and no taint needs no `read-secrets`.
   (3b) Only after the gate passes (or does not apply): read `--key`
   (IO/malformed exit 1), then parse `--env-file` (IO/shape exit 1), in
   that order, still before evaluation and the lock.
7. (4) Node::Env without `--env-file` E042 (flag presence only,
   judged before the (3b) env-file parse is used for resolution).
8. (5) Evaluation own codes (budget X, authority E049, diagnostics).
9. (6) Receipt mismatch intra-order, first failure only: mode E044,
   taint E035, schema_version E044, profile-selector E044, bound hash
   E044, payload E044 (taint before hash/payload).
10. (7) Sender shape E043, then validity E045. A sender present without
    `--envelope-trust` is E045 at this step. An id-only sender (id
    present, neither key nor signature) is unverified by construction
    and refuses E045 at this step with or without `--envelope-trust`;
    `receipt_sender` is never the asserted id and nothing is recorded.
11. (8) Secret-hash gate E042.
12. (9) Lock acquisition (Section 8).
13. (10) Full aliasing recheck under the lock (same order and exact
    stderr as step (1), metadata only, before any predecessor read:
    Windows component check, symlinked-/hardlinked-head refusals, and
    every head/sidecar/lock canonical- and file-identity pair). A
    refusal here releases the lock and writes nothing.
14. Still under the lock at step (10): predecessor absence/presence
    determined first with no reason judgement; if present, head
    read/parse/shape/version (malformed/unknown-version E042) next; then
    sidecar read + verification (E032/E037/E038/E039); then
    genesis/apply/rollback-vs-presence generation consistency last.
    Predecessor sidecar bytes are read by the caller only here at step
    (10), under the lock. A missing, unreadable, non-UTF-8, or directory
    predecessor sidecar is E032. A malformed/unknown-version predecessor
    E042 and every sidecar failure beat invalid-reason exit 2, which
    fires only for a valid verified predecessor with `genesis`, or an
    absent predecessor with `apply`/`rollback`. Predecessor head and
    sidecar failures are untrusted local input outside the current
    document's profile, so their error lines use no-profile suppression
    (message the marker) exactly like show's code refusals: bound paths,
    key ids, and unknown member names from a predecessor are never
    echoed.
15. (11) Archive/prune alias check first (under the lock, after step
    (10) has completed in full — predecessor absence/presence, head
    read/parse/shape/version, sidecar read + verification,
    reason-vs-predecessor judgement, and the generation-overflow E042
    refusal — and before signing and any archive, head, or sidecar
    write or prune), then the truncated-profile E048 record gate, then
    archive write, signing with the `--key` read at (3b), head+sidecar
    write, prune of exactly the checked prune targets, IO exit 1. The
    lock is released on every exit path from (9) on.

No predecessor byte read/hashed nor existence judged before (9), except
the labelled metadata-only stat/canonicalisation/file-identity/link-count
queries in aliasing (3), barred from generation/reason judgement and
from any predecessor-existence conclusion; generation is allocated
under the lock as predecessor+1 (1 genesis), with no
retry-from-predecessor-read path. A predecessor at generation
`i64::MAX` refuses E042 under the lock before any archive, signing, or
head write.

### 4.1 Record verification of the document and receipt

Record verifies before signing (the sequence above is the operative
order):

1. Evaluate the on-disk document with `Engine.budget` = the receipt's
   seven limits, `Engine.profile_override` = `receipt.profile` (absent
   means the document's own `active_profile`), `module.mode` equal to
   `receipt.mode` (absent is E042; mismatch E044), the environment
   snapshot from `--env-file`, and all ordinary capabilities (the
   explicit record (3a) and show (8) E049 gates are the sole authority
   gates for read-secrets). Use `evaluate_with_seeds` so the redaction
   profile carries runtime seeds.
2. Build the redacted value with `SecretProfile::for_engine(module,
   engine, seeds)` and `convert::redact_value`. Compute
   `tainted = envelope::payload_tainted(&value)` and compare to
   `envelope.tainted`; mismatch E035.
3. Compare `document_schema_version(module)` with
   `receipt.schema_version`; mismatch E044. If `receipt.profile` is
   absent but the document carries an `active_profile` selector, E044.
   Compute `bound_content_hash(&redacted, schema_version,
   receipt.profile, &budget, mode, Some(&envelope.profile), tainted)`
   and require equality to both `envelope.result` and `receipt.result`;
   otherwise E044. Compare the canonical JSON of the redacted value with
   `envelope.payload`; otherwise E044.
4. Sender: if `envelope.sender` has id/key/signature, require
   `--envelope-trust`, load the trust set Ordinary, resolve
   `sender.key`, and call `verify_sender(sender.id, sender.key,
   envelope.version, envelope.result, receipt_digest(receipt),
   signature)`. Shape defects (missing/non-table sender, missing
   key/signature pairing, bad hex, and a tainted payload carrying a
   sender signature) are E043; validity failures (unknown key, no
   trust, bad signature, revoked sender key) are E045. No sender block
   records `receipt_sender: null`.
5. Secret hash: if the document's structural `contains-secret` report
   is non-empty and `--allow-secret-hash` is absent, E042. Set
   `secret_hash_allowed` exactly: true iff the flag is present AND the
   contains-secret report is non-empty.
6. Build the artifact with `document_hash` = the recomputed hash,
   `receipt` = `receipt_digest(receipt)`, `evaluation` = the tuple,
   and chain fields. Sign and write per Section 7.

### 4.2 Reason and generation

Genesis is generation 1 with `previous_state = null`, `history = []`,
head reason `genesis`; a non-genesis head defaults to `apply`; `rollback`
requires a predecessor and explicit `--reason rollback`. Invalid
combinations (genesis with predecessor, apply/rollback without
predecessor) are usage exit 2, named `invalid-reason`, with no
diagnostic code: `Error: invalid-reason: apply and rollback require a
predecessor` + LF or `Error: invalid-reason: genesis requires no
predecessor` + LF, after any stored non-error diagnostics. A predecessor
at `i64::MAX` is E042, never wrapped or saturated.

---

## 5. Show: total precedence

`active state show <document> [--state <path>] [--trust-keys <file>]
[--lockfile <file>] [--env-file <file>] [--require-current]`.

The up-front order is clap usage exit 2, invalid `--capability` exit 1,
secondary authorities E049 (`inspect`, then `evaluate`, before any file
read), and `--sandbox-closure` flag-drop/not-closure-wired exit 1. Then:

1. **No `--trust-keys`**: `unverifiable {"reason":"no-trust-keys"}`
   JSON, exit 1, before any trust-file, sidecar, or state judgement and
   before any read-secrets gate.
2. **Trust file**: a supplied `--trust-keys` file is read and loaded here
   in **Ordinary** mode (a syntactically present `[[keys]].agents` value
   of any type is never type-checked — a duplicate `agents` key is
   malformed E032 in both modes — and the agents map stays empty;
   unknown fields keep live ordinary-loader behaviour). Unreadable file
   or malformed trust content is E032, stderr only, no stdout JSON,
   before sidecar/state judgement.
3. **Sidecar verification**, exact sequence:
   - Head bytes read first (missing/unreadable/over the 4 MiB cap:
     E042, stderr only, beating every sidecar outcome).
   - Only then does the caller read the sidecar (`<state>.sig`) and
     supply its text to `verify_bytes_no_role_version`. A missing,
     unreadable, non-UTF-8, or directory sidecar is E032 here, after the
     head read.
   - Malformed sidecar E032 parse.
   - Role-or-version-carrying sidecar E039 immediately after sidecar
     parse, before bound-path, revoked, unknown-kid, expiry, and
     signature checks.
   - Unbound or bound-path mismatch E039.
   - Revoked kid E038.
   - Unknown kid E032.
   - Malformed expires E032, expired E037.
   - Signature mismatch E032 — all stderr only, no stdout.
4. **State E042**: JSON syntax/duplicate-key/non-object, required-field
   shape (except the version/evaluation-presence retained boundary
   alone), unknown member at any level, and value-consistency violations
   — stderr only, no stdout, beating the step-(7) retained boundary
   whenever both apply.
5. **Bound E039**: `applier.kid != sidecar kid` or
   `normalize_identity(applier.path) != normalize_identity(sidecar
   path)` — stderr only, no stdout (both sides normalised).
6. **Chain unverifiable JSON**, exact mapping (generation 1 has no
   chain check): the `<state>.<generation-1>` archive missing,
   unreadable, a directory, or over the 4 MiB state read cap is
   `chain-missing`; readable archive bytes whose sha256 differs from
   `previous_state` is `chain-mismatch`. The archive is hashed, never
   parsed, so no archive defect is ever E042 here.
7. **Version/evaluation unverifiable JSON** (`state-version-unknown`),
   only after sidecar verification passes and only if step (4) found no
   independent E042 defect.
8. **Read-secrets E049 gate** when the verified head requires it
   (`env_names` non-empty or `tainted`), before document evaluation and
   any secret env resolution. Steps (1)-(7) outcomes all beat it,
   including trust-load (2), revoked/unknown-kid (3).
9. **Staleness-impossible unverifiable JSON** with named reason;
   stale; current. `--require-current` affects only stale exit.

### 5.1 Step (9) internal order

First match wins, in exactly this sub-order:

- **(9a)** A supplied `--env-file` that is unreadable or malformed is
  `unverifiable env-file-unreadable`.
- **(9b)** The supplied name set (empty when no `--env-file`) unequal to
  `evaluation.env_names` is `unverifiable env-set-mismatch`.
- **(9c)** The document cannot be read, parsed, or evaluated under the
  stored tuple (stored budget, profile selector, mode - the parsed
  module's mode is set to the stored `evaluation.mode` before evaluation
  - and supplied env snapshot), or its current `schema_version`/taint
  cannot be recomputed,
  is `unverifiable document-unverifiable` — including a `clock.now`
  document after Item 12, which has no clock channel here. A post-record
  selector naming a missing profile (the engine's W002 unknown-profile
  diagnostic, whether from the document's own selector with a null
  stored profile or from a stored non-null profile override the document
  no longer defines) or a failing profile body (an evaluation error) is
  likewise `document-unverifiable`, never stale or current.
- **(9d)** The effective lockfile (explicit `--lockfile`, else the
  stored path resolved as ruled) missing, unreadable, or a directory is
  `unverifiable lockfile-unreadable`.
- **(9e)** Only then stale/current: stale iff the recomputed bound hash
  differs.

**Bound-hash inputs, stored vs current, exhaustive:** stored inputs are
the evaluation tuple — budget limits, `budget_profile` label (the
bound_content_hash capability argument), profile selector, mode, and
`env_names` with the supplied `--env-file` snapshot values — under which
the current document is re-evaluated, plus the stored `document_hash`
it is compared against; current inputs are the on-disk document (its
evaluated value), its CURRENT `schema_version`, and its CURRENT taint.
The stored `schema_version`/`tainted` are never recomputation inputs,
and the document's current profile selector, budget, or mode defaults
never replace the stored tuple (stored profile null excepted): a
changed mode/profile/budget default alone is not staleness; it matters
only through the recomputed hash under the stored tuple.

Stored profile null is **no-override**, never explicit-no-profile: show
sets `Engine.profile_override = evaluation.profile` exactly (`None` for
null, `Some(stored)` otherwise), so a non-null stored selector
overrides the document's current selector, while a null stored profile
lets the document's current `active_profile` selector apply at show
exactly as live `None` does. The bound-hash profile argument stays the
stored value (null), never the effective current selector. Record mints
null only selector-free (absent receipt profile + document selector =
profile-selector E044 at record), so a selector present at show was
added or changed post-record and is judged by staleness, never
retroactive E044.

A changed `schema_version` is stale even when the value is unchanged,
and the `document_hash` object shows stored vs that recomputed hash; or
a recorded lockfile hash differs. A lockfile or document difference
never masks a (9a)-(9d) unverifiable, and an unverifiable never reports
stale.

### 5.2 Show stdout shapes

Canonical sorted keys; `document_hash`/`lockfile` objects only in the
shapes shown:

- current: `{"generation":N,"lockfile":"not-recorded"|"verified","stale":false}`
- document-stale only: `{"document_hash":{"recomputed":"sha256:<hex>","stored":"sha256:<hex>"},"generation":N,"lockfile":"not-recorded"|"verified","stale":true}`
- lockfile-stale only: `{"generation":N,"lockfile":{"recomputed":"sha256:<hex>","stored":"sha256:<hex>"},"stale":true}`
- both stale: `{"document_hash":{"recomputed":"sha256:<hex>","stored":"sha256:<hex>"},"generation":N,"lockfile":{"recomputed":"sha256:<hex>","stored":"sha256:<hex>"},"stale":true}`
- unverifiable: `{"reason":"<named>","state":"unverifiable"}`, exit 1,
  reasons exactly `no-trust-keys`, `chain-missing`, `chain-mismatch`,
  `state-version-unknown`, `env-set-mismatch`, `env-file-unreadable`,
  `document-unverifiable`, `lockfile-unreadable`.

Show steps (2)/(3)/(4)/(5) code failures (E032/E037/E038/E039/E042) are
stderr only, no stdout JSON, exit 1. Unverifiable JSON appears at show
steps (1)/(6)/(7)/(9) only. `--require-current` affects only stale
exit: stale exits 1 with it, else 0.

---

## 6. Record stdout and show diagnostics

Record stdout is `{"generation":N,"state":"<state path as supplied>"}`
(canonical sorted keys, one LF), written and flushed only after the
head+sidecar commit point and the prune attempt. A stdout write/flush
failure is exit 1; the committed state stands and is never rolled back
or re-recorded.

Show stdout is the sole STDOUT output; its write/flush failure is exit
1 with no state change.

### 6.1 State diagnostic stream table

Non-error diagnostics (Warning/Info/Hint, healing included) are
collected, never printed as produced, never suppressed, never
interleaved into stdout, in production order, one physical stderr line
each in the Item 10 escaped format, written and flushed to stderr
immediately before the stdout JSON on every outcome that emits stdout
and immediately before the error line on every refusal that emits
none. A diagnostic write/flush failure is exit 1 with no stdout or
error line attempted and no stderr retry (on record success the
already-committed state stands, never rolled back or re-recorded).

Record production order is receipt parse (2b), then document parse
(2b), then document evaluation (5). Success stderr is those
diagnostics (empty when none) plus the prune warning after them, then
stdout JSON. Refusal after any of those steps: stderr is the
diagnostics collected before the refusal then the error line, no
stdout. Refusal before receipt parse (usage/authority/sandbox/
identity/aliasing/IO/(2a)): stderr is the error line only.

Show steps (1)-(8) run no document parse/evaluation, so no non-error
diagnostic exists there — unverifiable JSON outcomes (1)/(6)/(7) and
code refusals (2)/(3)/(4)/(5) and read-secrets E049 (8) carry stderr
empty except a code refusal's/E049's error line, stdout exactly as
pinned. At step (9), document parse/evaluation diagnostics are
collected in production order and written to stderr before the stdout
JSON on current, stale and `document-unverifiable` (9c) outcomes
alike (the error-severity diagnostic causing (9c), if any, is not also
printed as an error line — the unverifiable JSON is that outcome's
sole stdout and no error line accompanies it; preceding non-error
diagnostics still precede it on stderr). (9a)/(9b) unverifiable
outcomes run no document parse/evaluation and carry no diagnostics,
while a (9d) `lockfile-unreadable` outcome follows a successful (9c)
evaluation, so its collected diagnostics likewise precede its stdout
JSON on stderr.

### 6.2 Prune warning

A pruning failure is exactly one plain stderr line, never a
Diagnostic, never coded, never one line per target:

```
Warning: could not prune old state archive(s); committed state head is valid
```

It is drawn once per record if the step-(11) directory scan fails in
whole or part and/or any checked prune target's unlink fails for a
reason other than having already vanished; scan failure plus unlink
failures, and multiple unlink failures, still draw that one line only,
and a vanished target alone draws none. Roles only: no path, generation,
target count, or OS error text is echoed, so no redaction question
arises and no secret-bearing path component is ever verbatim; the
fixed line is emitted unredacted because it contains no interpolated
text. Order is total: stored non-error diagnostics first (redacted at
emission), then this line, then the stdout JSON, all after the
head+sidecar commit and the prune attempt; exit is unchanged by the
warning (record success stays exit 0), the committed head stands, and
a write/flush failure of the diagnostics-plus-warning stderr block is
the diagnostic write/flush failure above (exit 1, no stdout attempted,
no retry, committed state stands). No prune warning is ever emitted for
a pre-commit refusal, on show, or before the commit (a later stdout
failure does not retract it).

### 6.3 Plain IO lines (roles only)

Every uncoded file-read or file-write IO refusal on state commands is
exactly one LF-terminated stderr line, exit 1, no stdout, in exactly one
of two forms:

```
Error: cannot read <role>
Error: cannot write <role>
```

Read roles, exhaustive: `document`, `receipt`, `lockfile`,
`envelope-trust file`, `key`, `env-file` (a malformed key is exactly
`Error: malformed key` + LF, roles-only likewise, never key material;
an envelope-trust shape failure keeps the loader's E032; an env-file
malformed line keeps its line-number rule below with the role env-file
in place of any path). First failure only, in slot order. Write roles,
exhaustive: `state archive`, `state head`, `state sidecar`.

Env-file refusals are secret-safe: every env-file refusal/detail names
only the role env-file and, for a line-scoped defect, the 1-based line
number, in exactly `Error: malformed env-file at line <n>` + LF on
record (stored diagnostics first where the record diagnostic ruling
puts them) and as the stderr detail beside show's
`env-file-unreadable` JSON. Never the line content, a name, a value, a
duplicate name, invalid bytes, a parser snippet, or a value's length
or hash; a duplicate names the second occurrence's line only; invalid
UTF-8/NUL names the line when determinable else exactly `Error:
malformed env-file` + LF with no line suffix; a BOM is line 1. This
holds whether or not `read-secrets` is held.

---

## 7. Authorities

`required_authority` returns `None` for state record and state show
(never a single evaluate/apply/sign/inspect authority for either); the
ordered secondary checks below are the sole up-front authority gate.

- **Record:** `[evaluate, apply, sign]` up front, first missing = E049
  exit 1. Plus `read-secrets` conditionally (record step (3a)) when the
  composed module (parsed document arena plus every included fragment,
  including through a Secret locator, profiles, patches, and check
  predicates) contains any Node::Env or Node::Secret, or the envelope
  is tainted. Shape-only E042 beats the gate; the gate (E049 naming
  `read-secrets`, exit 1, no state/sidecar/archive, and no `--key` or
  `--env-file` read or parse before it) beats every evaluation-dependent
  refusal — env-without-`--env-file` E042, secret-bearing-without-
  `--allow-secret-hash` E042, and recomputation E044. A
  document/receipt with no env/secret node and no taint needs no
  `read-secrets`.
- **Show:** `[inspect, then evaluate]`, both before any file read
  (document, state head, sidecar, trust-keys, env-file, lockfile),
  first missing = E049 exit 1 naming that authority. `read-secrets` is
  not up-front: it is gated after the state head is read and its
  sidecar/trust verification has passed, before document evaluation
  and any secret env resolution, and only when the verified head
  requires it (`env_names` non-empty or tainted). Trust wins: a
  trust/sidecar failure (E032/E037/E038/E039) or a no-trust-keys/
  unverifiable outcome beats `read-secrets`; once trust passes, missing
  `read-secrets` refuses E049 before evaluation even if evaluation
  would have failed on its own codes.

No new authority is introduced. `spec/tool-result-envelope.md` records
the `state show`/`state record` operations under the existing
authority vocabulary.

---

## 8. Lock mechanics

The lock is an operating-system exclusive file lock: `File::try_lock`
on an opened handle to the file at the derived lock path (std-only,
MSRV 1.89; Gate 0 proved the API compiles and runs, no new dependency).

Identity is the lock FILE itself (the opened file object), never its
content, pid, or existence: the file is opened-or-created (never
create-new as the lock test), never truncated, and no content is ever
written to or read from it. The derived lock path is the canonicalised
head identity (existing target, else canonical parent + final name) +
`.lock`, so relative/absolute/`./`-prefixed and symlinked-parent-directory
spellings contend on the same OS lock. The lock file is never deleted,
renamed, replaced, broken, aged out, or stolen by the tool; a leftover
file with no holder does not block the next record, and manual removal
is never required.

Acquire: `try_lock`, on WouldBlock poll every 50 ms for up to 5 s total;
success within the window proceeds (the loser simply waited, then reads
the winner's predecessor at step (10)); still held after 5 s = exit 1,
no stdout, no state change, the stored non-error diagnostics preceding
exactly one LF-terminated roles-only error line:

```
Error: cannot acquire state lock: held by another record after 5 s
```

Release protocol: the handle is held from step (9) through head+sidecar
rename and archive pruning, then released by unlock + close on EVERY
exit path from (9) on. The tool never deletes the lock file. A
`try_lock` error other than WouldBlock is an immediate step-(9) refusal:

```
Error: cannot acquire state lock: state lock could not be acquired
```

never polled and never reported as the 5 s timeout; the sole exception
is an `Interrupted` error, retried inside the same 5 s deadline (the
deadline never extends). Every failure to open-or-create the derived
lock file read+write (parent present; the symlink/reparse/non-regular
refusal below and the absent-parent refusal below keep their own exact
lines and slots) is a step-(9) refusal:

```
Error: cannot acquire state lock: state lock file could not be opened
```

with no retry, the stored non-error diagnostics first, no state change,
nothing written or pruned, and no predecessor existence/generation
judged. On either refusal the handle, if opened, is closed and the lock
file is never deleted, renamed, or replaced; a lock file created by the
attempt may remain, unheld, and does not block the next record.

**Absent parent:** if the head's parent directory does not exist,
canonical parent resolution fails and the lexical-fallback identity is
comparison-only — it creates no directory and claims no lock identity.
Record then refuses at step (9):

```
Error: cannot acquire state lock: state head parent directory does not exist
```

with no directory, lock, archive, head, or sidecar created, no
predecessor existence or generation judged, and nothing written.

**Symlink/non-regular lock:** if the derived lock path exists as a
symlink, junction, reparse point, or any non-regular file (dangling
symlink included), record refuses exit 1 before locking:

```
Error: refusing aliased state output path: state lock is a symlink, reparse point, or non-regular file
```

the link and its target stay byte-identical, no state change. The
pre-open check is a path-as-found check; a concurrent external swap
between check, open, and `try_lock` is outside the guarantees.

### 8.1 Symlinked/hardlinked head

Show FOLLOWS a symlinked head, sidecar, and generation-1 archive to the
regular file each names, and reads a hardlinked head through either
name, judging the target's bytes at the pinned steps. A dangling link,
a link to a directory, or a link to a non-regular file is exactly the
missing/unreadable outcome of its step (head E042 at (3), sidecar E032
at (3), archive chain-missing at (6)), never a distinct symlink refusal
on show.

Record REFUSES a symlinked head (lstat, never following it): if the
head path itself is a symlink, junction, or reparse point — dangling
included — record refuses exit 1 at the step-(1) aliasing slot and
again on the full recheck under the lock at step (10), no diagnostic
code invented:

```
Error: refusing aliased state output path: state head is a symlink or reparse point
```

(the whole stderr at step (1); stored diagnostics precede it at step
(10)), the link and its target stay byte-identical, and no archive,
head, sidecar, or prune write happens.

Record REFUSES a hardlinked head: if the head exists as a regular file
whose link count (Unix `nlink()`, Windows `nNumberOfLinks`) is above 1,
record refuses exit 1 at the same two slots:

```
Error: refusing aliased state output path: state head has multiple hard links
```

through EITHER hardlink name; if the head exists and its link count
cannot be read (identity None or query failure), record refuses
fail-closed at the same slots:

```
Error: refusing aliased state output path: cannot prove state head has a single hard link
```

An absent head (genesis) has no link count and is not refused here.
Rationale: the derived lock is keyed on the canonicalised head path,
while a head write renames over the supplied NAME, so a symlinked head
(link path vs target path) and a hardlinked head (two names, one file,
two derived lock paths) would each split one state into two lock
identities that could interleave and fork generations; refusing both
keeps one lock identity per state for every name present at the checks.

Record still follows a symlinked predecessor SIDECAR for the step-(10)
read/verification, and every write (archive, head, sidecar) goes
through Item 10's replace-link atomic primitive, renaming its sibling
temp over the state path NAME, replacing a sidecar/archive link itself
and never writing through it: the former link target stays
byte-identical and permission-identical, and pruning unlinks archive
names only.

---

## 9. Aliasing and file identity

Record refuses, nothing written, when the head, its sidecar, or the
derived lock path aliases by canonical identity OR by file identity
the document, receipt, key, or a supplied env-file, lockfile, or
`--envelope-trust` file, or each other; an unsupplied optional input is
not a pair. Canonical identity, file identity (hardlink), link count,
the Windows every-component ADS/reserved check, verdicts, and
fail-closed cannot-prove-distinct are judged exactly as Item 10's
re-audit ruling (9) pins them: the same Item 2 file-identity mechanism
(`fs::metadata` following links; Unix dev+ino; Windows volume serial +
64-bit file index and `nNumberOfLinks` through the direct kernel32
`CreateFileW` + `GetFileInformationByHandle` FFI; None or failure is
cannot-prove-distinct, never a pass).

Order within the check, exact: first the Windows component check on
the supplied state path (every ordinary component, parent included,
exactly Item 10 ruling (9); derived suffixes never cure a reserved/ADS
component); then the symlinked-head and hardlinked-head refusals above;
then pairs in this order — head, sidecar, lock, each against document,
receipt, key, env-file, lockfile, envelope-trust file in that order
(supplied optionals only), then head against sidecar, head against
lock, sidecar against lock — first failing pair wins.

That check runs at step (1), immediately after the identity refusal
and before any file read (its stat/canonicalisation/file-identity
queries are the labelled metadata-only exception, barred from
generation/reason judgement and from any predecessor-existence
conclusion, the sidecar's metadata included and its bytes never read
here), and the identical check re-runs under the lock at step (10)
before any predecessor read.

**Refusal, exact:** exit 1, no stdout JSON, nothing created, replaced,
truncated, or pruned, one LF-terminated line, no path echoed (roles
only):

```
Error: refusing aliased state output path: <output> aliases <protected>
Error: refusing aliased state output path: cannot prove <output> is distinct from <protected>
Error: refusing aliased state output path: state head has a Windows alternate-data-stream or reserved-device component
```

where `<output>` is exactly `state head`, `state sidecar`, `state lock`,
or `state archive`, and `<protected>` is exactly one of `document`,
`receipt`, `key`, `env-file`, `lockfile`, `envelope-trust file`, `state
head`, `state sidecar`, `state lock`, `state archive`. At step (1) that
line is the whole stderr; at the step-(10) recheck and the archive
check below the stored non-error diagnostics precede it, as for any
post-evaluation refusal.

Show writes nothing, has no aliasing check, and read-only aliasing — a
symlinked or hardlinked head included — is judged by verification and
shape as usual.

### 9.1 Archive and prune targets

Archive/prune targets, known only under the lock after the predecessor
generation is read, are checked at exactly one slot: the START of step
(11), under the lock, after step (10) has completed in full and before
signing and before any archive, head, or sidecar write and any prune.
Pairwise precedence: a malformed/unknown-version predecessor E042,
every sidecar failure (E032/E037/E038/E039), the generation-overflow
E042, and invalid-reason exit 2 each beat an archive/prune alias
refusal, and the archive/prune check — target enumeration included —
never runs when step (10) fails.

**Target set, exact:** the archive-to-write exists only when a
predecessor is present and is exactly `<state>.<predecessor
generation>` (the new head generation minus 1), checked whether or not
that path already exists, absent-target canonical identity governing
exactly as Item 10 pins; a genesis record has no archive-to-write.
Prune targets are exactly the EXISTING paths named `<state>.<g>` where
`g` is an integer with `1 <= g <= H-9` (`H` the new head generation; the
set is empty when `H <= 9`) written in canonical decimal — no leading
zeros, no sign, no spaces, no further suffix. Enumeration is ONE scan
of the head's parent directory (empty parent is `.`) at that slot,
collecting the entries whose file name is exactly `<state final
component>.<g>` for such a `g` (entry-name matching byte-exact off
Windows; on Windows the state-final-component part is compared under
Item 10 ruling (9)'s Windows case folding, the `.<g>` suffix still
canonical-decimal exact, so a case-variant archive name is the same
prune target there and never escapes the check or the prune by case
alone), sorted in ascending generation order (entry-name bytes
breaking any tie); it is never range iteration over `1..=H-9`, so a
crafted huge generation cannot expand the work beyond the directory's
own entries, and that scan snapshot is the sole prune-target set for
both the check and the later prune.

An entry counts as existing by its directory entry/lstat, a dangling
symlink and a non-regular file included; an absent canonical path is
not a prune target, is not alias-checked, raises no
cannot-prove-distinct refusal, and is neither created nor deleted. A
file whose suffix is non-canonical or out of range — `<state>.001`,
`<state>.0`, `<state>.+1`, a generation above `H-9`, or a decimal value
too large to represent (compared without overflow, never wrapped or
truncated into range), and every like spelling — is not a prune
target: it is never alias-checked as one, never deleted by prune, and
is left untouched, the record otherwise proceeding exactly as if it
were absent. If that one directory scan fails, in whole or part, no
prune target is checked or deleted on this record (any partial set is
discarded, the archive-to-write still checked as above), the record
proceeds, and the prune warning follows the head+sidecar commit, exit
unchanged. A canonical file appearing after the scan is not a target
on this record and is not deleted, and a checked target that has
vanished before its unlink is already absent and draws no prune
warning, every other unlink failure keeping the pruning-failure
warning.

Check order within the slot, exact: the archive-to-write (when
present) against the same inputs in the same order, then against head,
sidecar, and lock; then each prune target in ascending generation
order against the same inputs and against head, sidecar, lock, and the
archive-to-write; canonical and file identity alike, the exact refusal
lines above with `<output>` state archive, stored diagnostics
preceding the error line, a refusal there releasing the lock and
writing and pruning nothing. A sidecar or archive hardlinked only to
an unprotected file is not refused: its write replaces that NAME
through Item 10's atomic primitive and the other name keeps the old
bytes; a lock hardlinked only to an unprotected file is likewise not
refused (cooperating records still contend on the one lock file;
false contention with another state's lock is safe, never a fork).

---

## 10. Atomicity, retention, and archive writes

Every state write goes through Item 10's `prepare_write_replace_link` /
`publish` replace-link atomic primitive: sibling `create_new` temps,
fsync, rename over the target name, Unix parent-directory sync; a
sidecar/archive link itself is replaced, its target never written
through. Archives are written before the head. Head and sidecar temps
are both prepared and fsynced before either rename; rename head then
sidecar; the sidecar rename plus its Unix parent-directory sync is the
commit point (Windows: sidecar rename, no directory-sync durability
claimed). State-only exception on Unix: a writable+executable but
unreadable parent directory cannot be opened read-only for the
directory fsync, and record still succeeds with the renames as the
commit point and no parent-sync durability claimed (a real sync
failure still refuses; overlay publication keeps the strict
parent-sync failure contract). A crash between the two renames leaves
a head with a
missing/old sidecar; show reports it unverified and never serves it as
valid. An orphan archive is ignored. There is no multi-file transaction
across archives; the head+sidecar pair is the commit point.

Retention: head plus `<state>.<generation>` archives for the last 8
prior generations, older pruned after commit. Only the generation-1
archive against `previous_state` at show step (6) is verified. A pruned
predecessor generation older than head-1 never affects show; only a
missing/pruned generation-1 archive is chain-missing unverifiable at
show step (6).

Replay: a still-valid old sidecar verifies; freshness comes from the
chain and a deployment pin held out of band
(`spec/threat-model.md`). No registry anchor is invented in v1. A key
holder can forge; that is the trust boundary.

---

## 11. Signature identity and state trust

The state sidecar uses the shipped `<file>.sig` format with
`role = None`, `version = None`, `expires` only via `--expires`, and
identity = the state path as supplied, normalised per `sign.rs`. Show
and predecessor verification use `verify_bytes_no_role_version` with
`expected_path` = the state path as supplied, so a role- or
version-carrying state sidecar is E039 immediately after sidecar
parse, before bound-path, revoked, unknown-kid, expiry, and signature
checks. The identity is `path || 0x00 || bytes` over exactly four
LF-terminated labelled lines:

```
path=<normalised state path>
role=
version=
expires=<expires-or-empty>
```

Show step (5) compares `applier.kid` to the returned signer kid and
`normalize_identity(applier.path)` to `normalize_identity(expected
state path)` (the bound sidecar path is already proven
normalised-equal to it inside verification); either mismatch is E039,
both sides normalised, never one side raw.

**Predecessor verification:** record constructs the complete
`TrustedKeys` literal in memory, every field named: `TrustedKeys {
keys: one-entry map { <--kid>: verifying half of --key }, revoked:
empty, agents: empty }` — no revocation entry is ever inserted, and
the agents map is empty exactly as Ordinary mode returns it. Verify
the predecessor head bytes + its sidecar text (read by the caller at
record step (10) only) with expected path = state path as supplied,
in the show-(3) sequence (missing/unreadable/non-UTF-8/directory or
malformed sidecar E032; role-or-version E039 immediately after
sidecar parse; bound-path E039; revoked n/a; unknown kid E032;
malformed expires E032, expired E037; signature mismatch E032).
`applier.kid` must equal `--kid` and
`normalize_identity(applier.path)` must equal
`normalize_identity(sidecar path)`, else E039 (both sides normalised).
Consequence: key rotation cannot extend an existing state (different
kid/key refuses E032/E039) — rotation starts a new state path at
genesis; an expired predecessor sidecar likewise refuses extension
E037. There is no accepted-risk unverified-predecessor path and no
`--trust-keys` flag on record.

---

## 12. Environment-file grammar and secret safety

`--env-file` is UTF-8 with no BOM; lines split on LF, one trailing CR
per line stripped (CRLF); blank lines and lines whose first character
is `#` are ignored; every other line is exactly `NAME=VALUE` with
`NAME` matching `[A-Za-z_][A-Za-z0-9_]*`, no spaces around `=`, `VALUE`
the verbatim remainder (may be empty, may contain `=`/`#`/spaces, no
quote processing, no trailing-space trim). Any other line, invalid
name, invalid UTF-8, NUL (anywhere on a line, comments and blank lines
included), or a duplicate name after
`canonical_env_name` folding (Unicode uppercase; exact duplicates
included) is malformed: record refuses exit 1 before evaluation, show
is `env-file-unreadable` before env-set comparison; never last-wins on
this surface. An env-file over the fixed 4 MiB side-input cap
(Section 3.3) is malformed with no line suffix. Names fold by `canonical_env_name` for the snapshot,
`env_names`, and the supplied-set comparison.

No-file show: no `--env-file` with `env_names=[]` proceeds (empty set
equals empty set); no `--env-file` with non-empty `env_names` is
`unverifiable env-set-mismatch` at show step (9), never
`env-file-unreadable`. A supplied `--env-file` with extra unread names
is allowed at record; only read names are recorded. Show requires the
supplied `--env-file` name set exactly equal `env_names`
(extra/missing = `env-set-mismatch`).

---

## 13. Diagnostics and codes

No new code is introduced. Reuse existing rows:

| Condition | Code |
|---|---|
| envelope sender shape, and budget-profile label read at record step (3) | E043 |
| sender unknown key, no trust, bad signature, revoked sender key, id-only sender | E045 |
| receipt shape/outcome/result, state shape/read cap/env/secret gates | E042 |
| recomputed bound hash/payload/schema mismatch | E044 |
| taint mismatch | E035 |
| state sidecar unsigned/unknown/mismatch | E032 |
| state sidecar expired | E037 |
| state sidecar revoked | E038 |
| state bound-path mismatch, role/version sidecar | E039 |
| authority missing | E049 |
| safe path redaction (existing E053 surfaces) | E053 |

E043 has exactly two uses here: the budget-profile label read at
record step (3) (the live `v2_budget_profile` behaviour, unchanged) and
sender shape at step (7). `docs/diagnostics.md` lists both uses; no
third E043 meaning is invented.

Unverifiable outcomes are JSON on stdout, never diagnostic codes.
Reason names are exactly the set in §5.2. Invalid reason combinations
use `invalid-reason` usage exit 2, no code.

---

## 14. Bundles

Vectors 0156-0160 are `.statecase` step sequences under
`conformance/state/`, five `[[bundles]]` ascending, `surface = "state"`,
`harness = "state"`, appended after every existing manifest entry.
`state_bundles_execute_all_five` in `active-cli/tests/cli.rs` discovers
the state bundles from the manifest, asserts the id set exactly
0156-0160 and count exactly 5, and executes each step sequence; the
`state` PATHS entry runs exactly that test, Tier-1.

### 14.1 Statecase schema

Top level exactly `{kid, steps}`; `kid` required string, exactly
`"fixture-state"`; `steps` required non-empty array of tables. Each
step: `op` required string in
`{record,show,write,tamper,restore,remove,copy}`. File-name fields
(`receipt`, `lockfile`, `env_file`, `envelope_trust`, `state`, `source`,
`destination`, `target`, `payload`, `expect_stdout`, `expect_state`)
are non-empty relative strings with no `..` component and no absolute
prefix; `reason` is a string in `{genesis,apply,rollback}`; `mkdir`,
`allow_secret_hash`, `require_current`, `trust_keys` are booleans
defaulting false; `expect_exit` is an integer in `0..=2` defaulting
0; `expect_codes` and `forbid_substrings` are arrays of strings
defaulting `[]`; `expect_stdout`/`expect_state` are optional. Per-op
required fields: record `{receipt}`; show `{}`; write
`{target,payload}`; tamper/restore/remove `{target}`; copy
`{source,destination}`; any other field for the op, wrong TOML type, or
missing required field is a bundle error.

`expect_codes` is the set of stderr codes extracted by the anchored
multiline pattern
`^(?:.*:[0-9]+:[0-9]+: )?\[Error\] ([A-Z][0-9]{3}): ` (greedy span
prefix), compared set-equal (order/duplicates in stderr irrelevant; a
code inside a message, path, stdout JSON, or non-error diagnostic
never counts, and escaped one-line diagnostics cannot forge an
anchored line).

Step side effects: `write`/`copy` overwrite an existing destination
FILE byte-exactly (truncate), never create parent directories, and a
directory destination, missing copy source, remove of a missing path
or of a directory, or `mkdir=true` where the name already exists (file
or directory) is a bundle error; `remove` deletes exactly the named
file.

Payload rules: every payload file a statecase names — `receipt`,
`lockfile`, `env_file`, `envelope_trust`, `payload`, `expect_stdout`,
`expect_state` — and the initial document payload must exist as a
readable regular file under `conformance/state/<id>-<slug>/` (the
relative path as named) before anything is copied or run; a missing,
unreadable, or directory payload is a bundle error. Sole exceptions:
a `lockfile` field naming a non-existent file passes the literal
relative name as `--lockfile` with no copy, and `mkdir=true` creates a
directory of the lockfile name in temp instead of copying a regular
file. `state`, `source`, `destination`, and `target` name temp paths
created or consumed by steps, not payloads.

Nested payload paths are `/`-separated relative paths — forward
slashes only, no backslash, drive prefix, or empty, `.`, or `..`
component; any other spelling is a bundle error. A copied payload
keeps its relative path exactly under temp, never flattened to its
basename, and the runner creates the payload's parent directories in
temp for that copy only — the sole exception to the step-op
never-create-parents rule. `argv` passes the same relative spelling as
named. `expect_stdout`/`expect_state` keep their nested path in the
bundle and are read in place, never copied. The same payload path
named by several steps/fields is one temp file, copied once; two
distinct payload paths that would collide in temp (case-insensitive
component equality, one naming a file where the other needs a
directory component, or either equalling or nesting under a
runner-generated name — `app.active`, `trust.toml`, `fixture.secret`,
`fixture.public`) are a bundle error before anything is copied or run.

`tamper` first requires exactly one match of
`"document_hash":"sha256:<64 lowercase hex>"` in the target bytes — a
missing, non-hex, uppercase, or multiply-occurring `document_hash` is a
bundle error before anything is saved or changed, never a product
refusal — then saves target bytes runner-side as `<target>.orig` in
temp and flips the first hex char of that sole match deterministically
(`0` becomes `1`, any other hex char becomes `0`), changing no other
byte; `restore` requires the runner-side `<target>.orig` (absent =
bundle error), copies it back over target byte-exact, and deletes the
`.orig`; `write` replaces target with the payload FILE's bytes
(`payload` names a payload file, never inline bytes).

Initial document payload mapping: before step 1 the runner copies
exactly one initial payload to `app.active` in temp —
`document-v1.active` for 0156/0157/0158/0160, `document-secret.active`
for 0159 — and no other payload becomes `app.active` except a write
step's named payload overwriting it (0158 `document-v2.active` then
`document-v1.active` restore-write; 0160 `document-v2.active` then
`document-v1.active` rollback-write); a missing initial payload is a
bundle error.

Runner argv exact:

```
record = state record app.active --receipt <receipt> --key fixture.secret --kid <kid>
         [--state <state>] [--lockfile <lockfile>] [--env-file <env_file>]
         [--envelope-trust <envelope_trust>] [--reason <reason>]
         [--allow-secret-hash]
show   = state show app.active [--state <state>]
         [--trust-keys trust.toml iff trust_keys]
         [--lockfile <lockfile>] [--env-file <env_file>]
         [--require-current]
```

No step may name a path outside temp (absolute path or `..` component =
bundle error). `expect_exit`/`expect_stdout`/`expect_codes`/
`forbid_substrings` are asserted on that step (stdout byte-exact from
the `expect_stdout` file; codes = set in stderr; `forbid_substrings`
absent from stdout+stderr); `expect_state` byte-compares the head after
that step. Fields not valid for the op are a bundle error: record
`{receipt, lockfile, env_file, envelope_trust, state, reason,
allow_secret_hash, mkdir with lockfile, expect_*}`; show `{state,
trust_keys, lockfile, env_file, require_current, mkdir with lockfile,
expect_*}`; write `{target, payload}`; tamper/restore/remove `{target}`;
copy `{source, destination}` (op itself always present; `expect_*` only
on record/show).

### 14.2 Fixture keys and receipts

The runner generates an ephemeral keypair per bundle via `active
keygen --out fixture` in temp, reads the public half from
`fixture.public` (never derives it from `fixture.secret`, never parses
keygen stdout for key material, never logs either half), writes
`trust.toml` with `[[keys]] id="fixture-state" public="<hex>"`, records
with `--kid fixture-state`, and uses the generated temp `trust.toml`
for show. The private half never leaves temp.

Receipts are committed v2-envelope fixtures generated once at
fixture-creation time by exactly one shipped-CLI invocation per
document in a fresh temp dir holding only that document under its
bare bundle name, cwd=temp:

```
active gate <document> --receipt <receipt> --budget-profile strict
```

and no other flag or global option. The construction tuple is:
document bytes as pinned; mode config; budget_profile label `strict`;
resolved budget = `Budget::strict()` (nodes 100000, depth 256,
array_len 100000, keys 100000, wall_ms 100, value_size 10000000,
total_size 100000000); document profile selector absent; env snapshot
empty, no env reads; held capabilities all five (no `--capability`
narrowing); sender absent; outcome clean with diagnostics `[]`; gate
exit 0/accept is required. The receipt file bytes are committed
VERBATIM as the gate wrote them, one receipt per document bytes (v1
port=5432, v2 port=5433, secret token; the pre-clock `receipt.active`
is the v1 receipt generation under this same tuple). Before commit
each receipt is verified field-by-field: version 2.0.0, profile and
capability both `strict`, tainted false (v1/v2) / true (secret,
payload token the marker, the literal secret nowhere in the receipt
bytes), payload the redacted evaluated value, result and
`receipt.result` the same sha256 bound hash, receipt outcome clean,
mode config, budget the strict tuple above, no
profile/schema_version/sender member.

Fixture documents are pinned byte-exact: 0156/0157/0158/0160-v1
`"port = 5432\n"`, 0160-v2 `"port = 5433\n"`, 0158 edited
`"port = 5433\n"` then restore-write of the original payload, 0159
`"token = secret(\"fixture-secret\")\n"` (literal secret, no env
locator; that exact string is the forbid_substring), lockfile payload
`active.lock` bytes `"lock-v1\n"`, `moved.lock` identical bytes,
edited lockfile `"lock-v2\n"`. Expected state JSON is derived from
these pinned fixtures, never hand-invented hashes.

### 14.3 Vector content

- **0156** record genesis + show clean, `expect_state` byte-exact, no
  archive.
- **0157** record, tamper `document_hash` hex char -> show E032,
  restore, copy head+sidecar to `other.active.state` -> show E039
  (bound path).
- **0158** record `--lockfile active.lock`, edit document ->
  `stale:true` + `--require-current` exit 1 same stdout, restore +
  lockfile edit -> stale lockfile object, `--lockfile moved.lock`
  hash-match -> `stale:false` (explicit precedence), `--lockfile
  missing.lock` -> `unverifiable lockfile-unreadable`, remove stored
  lockfile -> `unverifiable`, directory-as-lockfile -> `unverifiable`;
  each stdout pinned.
- **0159** literal-secret document (no env locator) + committed
  matching receipt, no `--env-file`, record without
  `--allow-secret-hash` -> E042, secret literal forbidden in
  stdout+stderr, no state/sidecar/archive created (the success arm
  recording `secret_hash_allowed:true` with `read-secrets` and the
  flag is pinned by the named test
  `state_secret_allowed_records_flag`).
- **0160** record v1 genesis, v2 apply gen2, v1 rollback gen3,
  history `[{gen2,apply},{gen1,genesis}]`, `previous_state` =
  sha256(gen2 head), `expect_state` byte-exact, show `stale:false`
  chain verified; archive assertion: archive file bytes hash to
  `previous_state` and to the gen-2 `expect_state` hash.

### 14.4 Pre-Clock fixture

Before any Clock code exists (Item 12), commit
`active-cli/tests/fixtures/state-pre-clock/` containing `app.active`
(`"port = 5432\n"`), `receipt.active` (the committed v2-envelope
receipt for that document generated once by the receipt-fixture
route), `app.active.state`, `app.active.state.sig`, and `trust.toml`.
Generation is exactly, in a fresh temp dir holding copies under those
bare names plus an ephemeral key:

```
active state record app.active --receipt receipt.active --key fixture.secret --kid fixture-state
```

(genesis, no lockfile, env-file, or expires; `trust.toml` carries kid
`fixture-state` and the public half read from `fixture.public`, the
same keygen mechanism as the bundles); the private key is never
committed. Item 12's `state_pre_clock_still_verified_current` copies
the five committed files to a fresh temp dir under the same bare
names, cwd=temp, and runs exactly `active state show app.active
--state app.active.state --trust-keys trust.toml`, consuming those
committed bytes unchanged and showing verified `stale:false`.

---

## 15. Rejection and non-goals

No infrastructure probing, no Terraform-style refresh, no network, no
secret values in the artifact, no CRDT storage, no change to L-P59
live config, no new `Value`, no breaking API change, no registry
anchor, no new diagnostic codes. The rejected directions stay rejected
(L-P08, L-P13, L-P24, L-P26, L-P34, the L-P18 direction); L-P50 and
L-P67 stay out of scope; the Lean oracle stays parked. Research/parked
items are never filed as rejections. Item 12 does not change state
readability: a pre-Clock recorded state still verifies/current.