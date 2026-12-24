# Threat Model (C-052, P-051)

What ACTIVE protects, from whom, and where the boundaries are.
Read with spec/reproducibility.md (provenance, lockfiles).

## 1. Assets

1. **Secret values** (`secret()` / `secret.env()`): highest value.
   Never appear in exports, diagnostics, logs, errors, hover
   text, lockfiles, graphs, or generated docs — only the
   `***SECRET***` marker does (C-036, audited).
2. **Evaluated configuration integrity**: what deploys must be
   what was reviewed. Protected by content hashes (C-051) over the
   **redacted** evaluated tree: a non-secret change changes the hash;
   a secret rotation, addition, or removal does **not** (spec/
   reproducibility.md §3). The hash proves the redacted projection,
   not the secret material, and no unredacted hash is defined — secrets
   never enter hash inputs. For overlays, signatures bind the sender and
   the same redacted content identity (this item).
3. **Provenance accuracy**: the record of where values came from
   (env names, include files, profile). Recorded verbatim for
   plain inputs; secret-bound inputs contribute hashes only.
4. **Operator control**: budgets bound every resource dimension
   (C-037); evaluation terminates or fails loudly.

## 2. Actors and trust

| Actor | Trust | Rationale |
|---|---|---|
| Document author (main file) | Trusted | Invoked the toolchain directly. |
| Include / overlay author | **Untrusted by default** | Shared libraries, vendored files, fetched snippets. Trusted only via signatures (§4) or explicit review. |
| Environment operator | Trusted for values, audited by name | Supplies env at deploy; every read is named in the manifest. Must route sensitive inputs through `secret()` — plain-env values record verbatim. |
| Schema author | Trusted for types and for the values it declares | Schemas constrain; in resilient mode they may inject the values they declare (default fills) and apply declared renames/coercions. Those values appear in the output and are redacted when material (SOLID-011); strict mode injects nothing. |
| AI agents (generator/editor) | Constrained | Prompt pack (C-053) + read-only queries (graph, hover); writes go through validated parses. |

## 3. Attack surfaces and mitigations

### 3.1 Malicious or compromised includes

Includes execute as data: they contribute bindings, tables, and
patches to the merged module. A hostile include can exfiltrate
(via interpolation into exported strings — blocked for secrets
by S004, but plain values DO export), override keys (local keys win;
  two includes that disagree at equal priority are E046, L-P09), or
  inject patches (applied post-evaluation).

Mitigations:

- Literal relative paths only; parent escapes and absolute paths
  rejected (E015); cycles rejected (E016); depth ≤ 32.
- Private includes never leak bindings (C-025).
- **Signed includes (§4)**: with `--trust-keys`, every include
  must carry a valid signature from the trusted set (E032
  otherwise). Unsigned ecosystems stay working by default;
  sealed deployments pass the flag.
- **Content-pinned includes (L-P03/L-P06)**: an inline
  `include "x" sha256:<hex>` binds the bytes the document expects, and
  an enforced lockfile (`--lockfile`, or the sibling `active-lock.toml`
  under `--trust-keys`) pins every include by resolved path and spelling.
  A changed include is E041; an include absent from an enforced lock is
  E041. A legacy lockfile without identity pins refuses a changed
  recorded include as `lockfile drift`, and resolves a new edge by
  content with W017 on a miss unless the include carries a matching
  inline pin.
- **Residual risk (documented)**: lockfiles are not signed. An attacker
  who can ship the document *and* its sibling lockfile can pin their own
  bytes; enforcement proves the evaluated graph matches the lock, not
  that the lock is trustworthy. Pin the lockfile's own hash through the
  deployment channel, or sign the document tree, when that matters.
- **Include store (L-P04, opt-in)**: `--store` writes the raw bytes of
  every include, including any secrets they contain, into a local cache
  (default `~/.cache/active/store`; root `0700`/entries `0400` on Unix,
  inherited ACLs plus the read-only attribute on Windows). The cache is
  read-only after write but not encrypted, and removing entries requires
  an explicit `active store gc`. Point `--store` at a directory with the
  same confidentiality as the sources; an in-repository path can be
  committed by `git add`, so keep it out of the worktree or ignore it.
- Patches overlapping `@ai_immutable` fail (E019/C-034).

### 3.2 Secret exfiltration

- Taint-as-kind: secrets propagate through every construction;
  exports redact; interpolation of secrets is a hard error
  (S004), not a tainting (stronger).
- Manifests, lockfiles, diagnostics, hover, hints, docs, graphs,
  and import errors carry markers/hashes, never values (each
  audited by test: search the artifact for the planted value).
- `value_hash` on a secret-bound env read is salted per lockfile, with
  the salt stored beside it (LANG-I-001). The salt defeats precomputed
  tables and cross-lockfile correlation; it cannot stop an offline
  dictionary guess at a low-entropy value, so a lockfile that carries a
  `value_hash` is itself sensitive material.
- Residual risk (accepted, documented): an author who puts a
  secret in a PLAIN `env` read or string literal has routed
  around the protection — the toolchain cannot distinguish
  sensitive plain data. Mitigation is social: lint rule L004
  flags probable literals, and this model says so plainly.
- Incremental memo entries (C-055): the memo is same-process
  memory holding evaluated values, including plaintext
  intermediates — same exposure as the evaluator's own value
  map, and never a cross-process artifact. Three properties
  bound the risk, all pinned by test or construction: (1)
  fingerprint keys are salted per memo, so a key is not a
  stable cross-process oracle for short secret-derived values;
  (2) `IncrementalMemo`'s `Debug` reports shape only (entry
  count, telemetry), never document content; (3) the 64-bit
  FNV-1a width is load-bearing — a collision would serve a
  stale value. Forging one against a salted, same-process memo
  (e.g. via a crafted document in a shared language-server
  engine) requires per-memo 2^64-scale work and yields only
  that process's values: documented here, not defended
  further — verify-on-hit would cost the memo its purpose.

### 3.3 Resource exhaustion

Budgets (nodes, depth, wall-clock, array length, total keys,
value size) fail closed (X001–X006) in both modes. Fuzzing
(C-012) proves arbitrary bytes terminate without panic.

### 3.4 Supply-chain: toolchain and schemas

- Lockfiles bind content hash + provenance + toolchain version;
  drift changes the hash.
- `ACTIVE generate` output is data-derived: it carries types and the
  schema's declared static defaults (values the schema author declares);
  material defaults are omitted or redacted (SOLID-011); dynamic bounds
  are skipped.
- Crates.io provenance and signed release binaries are C-056.

### 3.5 Signature scope

`--trust-keys` verifies the root document and its includes against the
trust set (see LANG-C-007). Signatures bind the signed identity
(relative path, optional role and version) and may carry an expiry; the
trust file may revoke key ids (LANG-I-002).

- Signatures authenticate AUTHORSHIP/INTEGRITY of the bound bytes for the
  bound identity, not safety of content: a signed include is still data,
  still validated, still budgeted. Trust != sandbox escape.
- Identity binding: a sidecar records the identity `path`, and
  verification refuses any other path (E039). Copying a signed overlay
  elsewhere fails closed.
- The signed identity is the spelling the importing document uses, so a
  signed `lib.active` copied into another directory under the same
  spelling is indistinguishable to the signature check. Eval-time lock
  pins key on the root-relative resolved identity for exactly this reason
  (L-P03, spec/reproducibility.md §4a): enable an enforced lockfile when
  same-spelling includes from several directories are in scope.
- Expiry: a sidecar may carry `expires = "YYYY-MM-DD"`; past it the
  sidecar fails closed (E037). Beyond that there is no timestamping: a
  still-valid, still-bound sidecar that is replayed verifies, and
  freshness comes from version control and lockfiles.
- Revocation: `revoked = ["kid", ...]` at the top of the trusted-keys
  file; a sidecar naming a revoked kid fails closed (E038). Rotation adds
  the new public key, re-signs, then removes the old.
- Key files are bearer credentials: `0600`, never committed,
  never logged. The CLI reads secret keys only from files (never
  argv, which leaks via process lists).

## 4. Signed overlays: format and enforcement

- **Algorithm**: Ed25519 over `sha256(identity || 0x00 || bytes)`, where
  the identity is the normalized `path`, optional `role` and `version`,
  and the optional `expires` (SHA-512 internal; deterministic, no
  randomness at verify time). A signature verifies only for its bound
  identity (LANG-I-002).
- **Keys**: TOML trusted-keys file —
  `[[keys]] id = "release-2026" public = "<64-hex>"`, plus an optional
  top-level `revoked = ["kid", ...]` list of revoked ids.
  Secret keys live in `<name>.secret` files (64 hex chars =
  32-byte seed); `ACTIVE keygen --out <prefix>` creates
  `<prefix>.secret` + `<prefix>.public` (the latter paste-ready
  for the TOML).
- **Sidecar**: `<file>.sig` with `kid = "<id>"`, the bound `path`
  (required), optional `role`/`version`, optional
  `expires = "YYYY-MM-DD"`, and `sig = "<128-hex>"` (TOML). Detached:
  the signed file is never modified, so signatures survive formatters.
  The identity the signer records is the exact spelling the document
  will use (`active sign --as <path>`); the root document's identity is
  the path the receiver passes to `parse_file_with_trust`.
- **No algorithm field** (LANG-I-009): the sidecar format carries `kid`,
  the identity fields, `expires`, and `sig`; the verifier's algorithm is
  Ed25519 and an unknown field cannot change it. A sidecar that claims a
  different algorithm is a no-op claim; a future algorithm needs a
  format-version marker before it can be negotiated.
- **Enforcement**: `Parser.trust: Option<TrustedKeys>`
  (`None` = no enforcement, all legacy behavior preserved;
  `parse_file_with_trust` feeds it). When set, every `include`
  load reads once and verifies the bytes in memory against a
  sibling sidecar from the set — no check/use gap on content;
  anything else is E032 (unsigned sidecar, unknown key,
  signature mismatch — each names the file and the reason, never
  key material). Key ids obey a strict charset at every layer
  (written, parsed, echoed) so diagnostics stay log-safe. CLI:
  `--trust-keys <file>` on
  eval/check/convert/lock/graph/doc/generate plus impact/why
  (all commands that resolve includes);
  `ACTIVE sign <file> --key <secret> --kid <id>` writes the
  sidecar (invalid kids refused before any file is touched);
  `ACTIVE verify <file> --trust-keys <toml>` is point-in-time
  attestation (exit 0/1).
- **Carve-outs (documented, not gaps)**: formatting never loads
  includes (`resolve_includes: false`), so `ACTIVE fmt` needs no
  flag; lint loads but never evaluates (read-only analysis).
  The language server evaluates dirty buffers for hover values
  without trust plumbing — hermetic and budgeted, but unsealed:
  do not open untrusted workspaces with secrets in env.

### 4.1 Overlay signatures and agent authorisation (L-P33)

CRDT overlays (`active overlay merge`/`active overlay apply`,
`spec/crdt-overlays.md`) reuse the sidecar and trust file with one
unsigned policy:

- A byte-identical merge no-op is the only unsigned overlay operation;
  it returns `canon(a)` after both inputs parse and shape-validate and
  after a supplied `--trust-keys` file is read and strict-validated.
  Every non-noop merge and every apply (including an empty overlay)
  requires a valid signature on each input and agent authorisation.
- `TrustedKeys` carries `pub agents: HashMap<String, BTreeSet<String>>`.
  `sign::load_trusted_keys_mode(text, mode)` selects
  `TrustedKeysMode::Strict` (overlay merge/apply `--trust-keys` only) or
  `TrustedKeysMode::Ordinary` (the existing `load_trusted_keys` entry,
  byte-identical behaviour for existing callers except a duplicate
  `agents` key in one `[[keys]]` entry is E032 in both modes). Ordinary
  mode never type-checks a present `agents` value and returns the agents
  map empty. Strict mode rejects unknown top-level or entry fields, a
  duplicate kid, a malformed `agents` array (each entry a non-empty
  string with no duplicates in one entry; an empty array is legal and
  authorises no agent), and a malformed or duplicate `revoked` entry (each revoked
  kid is non-empty with no control, whitespace, `"`, `\`, `'`, or `#`);
  `keys = []` is legal; a valid pre-emptive revoked kid with no key entry
  is retained and refuses only a sidecar signed under it (E038).
- Authorisation is set-based: the signer kid's `agents` set must contain
  every agent in the overlay's `agents` list; absent or empty `agents`
  authorises no agent (E059). There is no super-key: re-signing a merged
  overlay requires one key whose `agents` covers the full sorted union.
  Merge output is unsigned canonical source, signed with the shipped
  `active sign --as`; no overlay sign command exists.
- `sign::verify_bytes_no_role_version` is the overlay verification entry
  (same parameters and return as `verify_bytes`, which delegates with
  role/version allowed). It refuses a sidecar carrying `role` or
  `version` (even empty) with E039 immediately after sidecar parse,
  before bound-path, revoked, unknown-kid, expiry, and signature checks.
- Identity refusal scope: an identity is refusable iff the supplied
  spelling contains a C0 control, DEL, or a double quote, or
  `normalize_identity(supplied)` is empty (backslash is a separator on
  all platforms). `sign_bytes` refuses a refusable `binding.path` and a
  present refusable `role`/`version` (which also refuses backslash),
  after the kid check and before the `expires` check, through its live
  String-error channel (no new code, no sidecar written). Ordinary
  `verify_bytes`, `active verify`, signed-include, and registry
  verification are unchanged. `verify_bytes_no_role_version` adds the
  refusable-expected-or-bound-path E039 at the bound-path point, before
  revoked/unknown-kid/expiry/signature, even when both sides normalise
  equal.
- Overlay verification is scoped to the supplied spelling of each input
  (never canonicalised, never truncated to a basename): a copied overlay
  under another path fails E039 even with the same basename.

### 4.2 Applied-state signatures and replay (L-P17)

`active state record` writes a head `<state>` plus a detached
`<state>.sig` sidecar whose Ed25519 identity is the state path as
supplied (normalised per `sign.rs`) with `role` and `version` empty and
`expires` only from `--expires`. `verify_bytes_no_role_version` is the
same verification entry overlays use: a role- or version-carrying state
sidecar is E039 immediately after sidecar parse, before bound-path,
revoked, unknown-kid, expiry, and signature checks; `active verify` and
ordinary `verify_bytes` keep their live behaviour.

- State identity is the exact state path spelling, so a copied state
  fails E039 even when its basename matches. Show step (5) compares
  `applier.kid` to the signer kid and normalises `applier.path` against
  the bound sidecar path on both sides.
- Replay residual: a still-valid old sidecar verifies. Freshness is the
  signed `previous_state` chain (generation-1 archive verified against
  `previous_state` at show step (6)) plus a deployment pin held out of
  band; no registry anchor is invented. A key holder can forge; that is
  the trust boundary. Missing or pruned older archives are not claimed
  to prove completeness.
- Record verifies a predecessor with an in-memory `TrustedKeys` literal
  whose only key is the verifying half of `--key`, with empty `revoked`
  and empty `agents`; key rotation cannot extend a state (different
  kid/key refuses E032/E039) and starts a new state path at genesis. An
  expired predecessor sidecar refuses extension E037.
- Record also verifies the receipt's sender, when present, with
  `verify_sender` over the extracted `envelope.receipt` digest: a sender
  present without `--envelope-trust` or with an id-only assertion is
  E045, and an unverified sender id is never recorded.

## 5. Key-management expectations

1. Generate per-purpose keys (release, team, automation);
   never reuse a personal signing key for releases.
2. Store secret keys in a vault or `0600` files outside the repo
   (`ACTIVE keygen` creates the secret half `0600` atomically, with no
   write-then-chmod window, and pins the public half `0644`; on Windows
   both inherit the directory ACL, so generate them in an ACL-restricted
   directory);
   public halves live in-repo beside the documents they guard.
3. Rotate by adding the new public key, re-signing, then
   removing the old — the window where both verify is the
   migration window (revocation list in the trusted-keys file; see §3.5).
4. Signatures provide authorship for the bound path/role/version until
   expiry; lockfiles and version control provide freshness. Use both.
5. Compromise response: rotate keys, re-sign known-good bytes
   (verified against lockfile hashes from before the incident),
   redeploy. The lockfile hash tells you whether bytes changed.

## 6. Out of scope (C-070 re-affirmed)

No Turing-complete policy engine, no networked transparency log,
no encrypted values in documents (redaction, not encryption, is
the mechanism), no sandboxing beyond hermetic evaluation.
