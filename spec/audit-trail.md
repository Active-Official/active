# Audit Trail as Active Data (normative)

**Version:** 1.0
**Back-reference:** PROPOSAL §5.1; CHECKLIST AUD.001; GAP-CLOSURE §2.5.
**Status:** Normative. This document fixes the audit emission surface.

---

## 1. Emission

`active eval <file> --audit-trail <out.active>` writes a secret-redacted
evaluation log that is itself a valid Active document:

```active
audit = {
  tool = "active",
  version = "1.4.0",
  source = "svc.active",
  mode = "config",
  profile = "production",
  budget = { nodes = 100000, depth = 256, array_len = 100000, keys = 100000, wall_ms = 100, value_size = 10000000, total_size = 100000000 },
  parse = { resilient = false, allow_parent_escapes = false, materialise_blobs = false },
  include_resolutions = [{ path = "base.active", resolved = "base.active", sha256 = "sha256:<hex>", source = "lock-path" }],
  nodes = 42,
  diagnostics = ["T004@host"],
  result = "sha256:<hex of canonical redacted JSON>",
  outcome = "clean",
}
```

- Every evaluation ATTEMPT writes one when `--audit-trail` is requested,
  including failures that never produced a tree (LANG-F-010): a parse
  failure records the parse diagnostics and `failure_class = "parse"`; a
  budget trip records its carried warnings and `failure_class = "budget"`;
  a strict validation refusal records the validation diagnostics and
  `failure_class = "validation"`. `result` is `null` in all of them.
- `failure_class`: `parse` | `budget` | `validation` | `other`, present only
  on a failed attempt - it names which stage refused, so a dispute has
  evidence instead of an empty result.
- `peer`: optional sender identity supplied by the transport (`--peer`). It
  is omitted for local runs; a receiver records it so a rejected peer
  document is attributable.
- `evaluated_at` (L-P63): the caller-declared evaluation instant
  (`--at`), normalized to RFC-3339 UTC seconds. Present iff a
  well-formed `--at` was supplied to an audit-emitting run — on clean
  and failed attempts alike (a parse, budget, or validation failure
  still records it). A malformed `--at` records `failure_class =
  "other"` and no `evaluated_at`. Omitted entirely when no `--at` was
  supplied (no `null` placeholder), exactly as `peer` is omitted.
- `nodes`: IR arena size (evaluation scale proxy).
- `mode`: the resolved mode (`config` or `data`), recorded after
  includes and the root marker are resolved.
- `profile`: the effective profile selector, when one applies —
  either the literal `active_profile` value or a `--profile`
  override. The field is omitted when no selector is active. It is
  recorded so `active debug --replay --profile <name> --expect
  <result>` can reproduce the hash.
- `budget`: the resolved resource limits `{ nodes, depth, array_len,
  keys, wall_ms, value_size, total_size }`. Replay must be given the
  same limits to reproduce `result`.
- `parse`: `{ resilient, allow_parent_escapes, materialise_blobs }`,
  the parse/evaluation mode the audited run used. Replay must match
  `resilient` and `allow_parent_escapes`; the hash itself is canonical
  across `materialise_blobs` (payloads are stripped).
- `include_resolutions`: one entry per resolved include (L-P03/L-P06),
  `{ path, resolved, sha256, source }`. `path` is the spelling the
  document used, `resolved` is the identity recorded when a lock was
  active (root-relative when the root directory is known, so a shareable
  receipt does not name the author's home directory; an include outside
  the root uses `..` segments and stays absolute only when the two share
  no root or the parse has no root), `sha256` is the digest of the bytes
  read, and `source` is `inline` | `lock-path` | `lock-content` |
  `unpinned`. The field is omitted when the document has no includes.
  It records what was verified, not merely what was read.
- Limits are stored as Active integers, so any limit above
  `i64::MAX` is refused before the audit is written (use `0` for
  unlimited).
- `diagnostics`: sorted, deduped `CODE@path` items (bare codes for
  fatal loop-terminal errors, same convention as the repair plan's
  `final_codes`).
- `result`: `content_hash` of the evaluated value — computed over the
  canonical redacted form (materialised, redacted, payload-free), so
  raw secrets can never enter the log and `--materialise-blobs` cannot
  change the identity. On a failed evaluation with no value, `result`
  is `null` (see §2).
- `outcome`: `clean` or `failed` (mirrors the process exit contract).

## 2. Properties

- **Re-validatable:** the audit file passes `active check` cleanly
  (no trailing commas, no unbound markers).
- **Value-free:** only counts, codes, hashes, and metadata cross the
  boundary. Payload and secret bytes never appear (enforced by the
  failing-if-leaking audit test).
- **Available on failure too:** validation failures still emit the
  audit with `outcome = "failed"` and the collected codes.
- **Null result on failure:** when strict validation fails before
  producing a value, the audit is still written with `outcome =
  "failed"` and `result = null`. `null` is a valid Active value, so the
  audit stays re-validatable; consumers must treat `null` as "no value
  was produced" and never as an empty document hash.
- **Fatal attempts are audited too.** A parse failure, a budget trip, and
  any engine error that produces neither a value nor validation
  diagnostics still write the audit when `--audit-trail` was requested:
  the record carries the failing code(s), the matching `failure_class`
  (`parse`, `budget`, or `other`), `result = null`, and no payload. This
  is the same "every attempt" rule as §1; there is no fatal-error
  exemption.

**Commit receipts are a separate artifact (L-P41).** An audit trail
records an evaluation. A document commit (`active apply` of a plan, or
`active repair --output`) writes a commit receipt instead: the plan
receipt (`spec/reproducibility.md` §4e) or an L-T06 repair envelope
(`spec/repair.md` §3.1). Both are published atomically, both record the
applied set on success, and a refused commit writes a refusal receipt
with a stable failure class. The two families share the same principle -
an adversarial outcome leaves evidence - but a commit receipt never
substitutes for an evaluation audit.

**Applied-state artifacts are a separate artifact (L-P17).** A successful
`active state record` writes a signed head that binds the recomputed v2
bound hash of the applied document to its receipt, evaluation tuple,
applier identity, and prior-generation chain (`spec/applied-state.md`).
Record verifies before signing: an E042 receipt/state/env/secret-gate
refusal and an E044 recomputed-hash/payload/schema mismatch leave no
head, sidecar, or archive behind and are never audited as a successful
state record. The state head references the receipt digest; it does not
replace the evaluation audit or the L-P59 live chain. Item 11 adds no
new audit code.

## 3. Agent use

Agents archive one audit file per consequential evaluation for
replay and review: same source + budget + profile + mode + parse flags +
environment + evaluator build + engine configuration + caller-declared
instant (`--at`, recorded as `evaluated_at`) ⇒ same content hash.
A replay with a different environment or evaluator build is not
guaranteed to reproduce the hash. The fingerprint memo (PE.003) and the
audit record agree by construction (same redaction, same canonical form).

**End of audit-trail.md — AUD.001 complete.**
