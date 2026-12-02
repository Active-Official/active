# Active registry and transparency log (L-P31)

**Status:** normative for `active publish`, `active fetch`, and
`active log verify`. Where this document and the implementation disagree,
this document wins.

A config version is an address you can fetch and an event you can audit.
Publication is appended to a hash-chained log, so a replay is visible and
a consumer policy can refuse it. The config's home stays its own repo:
the registry is an address and a log, never a backup.

## 1. The address

A config version's address is its shipped content hash
(`spec/reproducibility.md` §3): `sha256:<64 lowercase hex>` over the
canonical, redacted, payload-free value tree. One config has exactly one
canonical address.

- The grammar is `sha256:` followed by exactly 64 lowercase hexadecimal
  digits. Uppercase hex is refused (the address is canonical text, not a
  lenient input).
- The address is computed by `content_hash`: the same value a lockfile
  records, so it cannot drift from an audit or a replay. A v1 envelope
  `result` carries that identity. A clean v2 envelope's `result` is the
  distinct `bound_content_hash` over payload + schema version + profile +
  resolved budget + mode + capability (`spec/tool-result-envelope.md`),
  so it is not the registry address.
- `blake3:` addresses are blob identities (`spec/blob.md`), a different
  identity space. A config does not receive a second address.
- The address is not a locator, not a lockfile, and not a blob identity.
  A lockfile pins an include graph at evaluation time; the registry
  addresses what a lockfile pins.

## 2. Registry storage (v1 binding)

A registry is a directory:

| Path | Content |
|---|---|
| `blobs/<64 hex>` | the canonical bytes of one addressed tree |
| `log.jsonl` | one canonical JSON log entry per line, append-only |

An implementation may expose this layout through any transport; the
semantics below are the protocol. `put` verifies the address against the
bytes before writing, never overwrites different bytes, and writes
atomically. `get` returns the bytes and the client verifies them; the
registry's word is never taken for content.

The registry records; it does not evaluate, decide policy, or hold the
only copy.

Bounds (v1): one payload is at most 64 MiB; one log line at most 64 KiB;
a log at most 100,000 entries and 256 MiB; a logical name at most 256
bytes, non-blank, with no control characters. Any violation is `E052`,
and no partial data is returned or written.

## 3. The log entry and its chain

Each line is one entry:

| Field | Meaning |
|---|---|
| `log_version` | `1` for this format |
| `seq` | zero-based position in the log |
| `address` | the published `sha256:` address |
| `name` | optional logical config name used by supersession policy |
| `publisher` | the signing key id |
| `time` | publication time, Unix seconds |
| `prev` | `genesis` for `seq` 0, else the previous entry's `hash` |
| `hash` | `sha256:<hex>` over the canonical body |
| `signature` | detached Ed25519 sidecar over the canonical body |

The **canonical body** is the canonical JSON of every field except `hash`
and `signature` (`name` is omitted when absent). `hash` is the SHA-256 of
that body. `signature` reuses the shipped detached-signature model
(`spec/grammar.md` overlay signatures): a sidecar bound to
`registry/<address>`, so an entry cannot be replayed as another address's
publication.

A verifier recomputes, from genesis: `log_version`, `seq`, `prev`, and
`hash`. The first mismatch is a hard refusal (`E052`). The log is
append-only; an entry once appended is never rewritten. `log_version` is
versioned from the first entry; a future format is a new version, never
an in-place reinterpretation of old entries.

A stateless verifier cannot distinguish a truncated history from a
shorter one. A consumer that recorded a head passes `--expect-head
<sha256:...>` to `fetch` or `log verify`; the client refuses a log whose
current head differs. This is how the fork rule is enforced against a
known prefix.

Inclusion means: the complete chain from genesis through the final entry
recomputes cleanly, and an entry for the address exists.

## 4. Publish

`active publish <file> --registry <dir> --key <secret> --kid <id>`:

1. evaluate the document under the normal strict/resilient policy and
   report its diagnostics;
2. materialise blobs when the engine normally strips them, redact with
   the effective profile, strip blob payloads, and compute the address
   from that canonical tree;
3. store the canonical bytes under the address;
4. append one signed entry, with `name` from `--name` or the file stem
   and `time` from the publication clock;
5. print the address, or a one-line JSON status with `--json`.

Publication requires `sign` and `apply` (plus the normal evaluation
authority): it consumes the key and writes the registry. A document with
fatal diagnostics or an analysis profile that hit its bounds is never
published.

## 5. Fetch verification

`active fetch <address> --registry <dir>` performs both checks and fails
closed if either fails:

1. **Hash.** Re-hash the fetched bytes; the digest must equal the
   address, and the bytes must parse as canonical JSON that re-encodes
   byte-for-byte.
2. **Inclusion.** The complete chain from genesis through the final entry
   must recompute cleanly (a break after the fetched entry is still a
   break), and the address must appear in it. With `--trust-keys`, the
   newest entry for the address must carry a signature by the key its
   `publisher` names. `--expect-head <sha256:...>` additionally pins the
   chain's current head.

A fetch that passes one check and fails the other returns no bytes and
exits nonzero with `E052`. All verification and policy checks complete
before any bytes are returned; `--out` is written by an atomic
same-directory temporary file and rename, so a refusal or failure cannot
leave a partial destination. `fetch` requires `inspect` (or `apply` with
`--out`); `log verify` requires `inspect`.

## 6. Consumer policy

The supersession policy is the consumer's rule, declared in the
consumer's own document and evaluated by the client. The registry never
enforces it.

```active
registry_policy = {
  max_superseded_days = 30,
  allowed_publishers = ["ops"],
  require_signature = true,
}
```

All fields are optional. The consumer's policy file is `registry-policy.active` in the working directory and applies to every `active fetch` by default; `--policy <file>` overrides it, and `--no-policy` disables it for one invocation. A present but invalid policy file refuses; it is never ignored. A regular file or a symlink to one applies; a directory or a dangling symlink refuses, and only a missing file means "no policy".

- **Supersession.** A later entry (higher `seq`) with the same logical
  `name` supersedes the fetched version; log order decides, so an entry
  cannot evade the rule by backdating its `time`. If
  `now - later.time` exceeds `max_superseded_days × 86,400` seconds, the
  fetch is refused. A supersession policy requires `--expect-head`
  (recorded from `log verify --json`): without an anchored head the
  operator could truncate the log and erase the supersession evidence.
- **Publisher.** `allowed_publishers`, when present, must contain the
  fetched entry's `publisher`.
- **Signature.** `require_signature` requires `--trust-keys` and a valid
  signature on the fetched entry.

A violation is `E052`, a nonzero exit, and no bytes. `--resilient` never
relaxes a policy refusal.

## 7. Operator and trust model

The registry is a **protocol with no mandated operator**: an operator is
whoever runs an instance. v1 is **single-writer**: the operator owns the
append key and the storage; reads are unauthenticated and every claim in
the log is independently verifiable.

A client that recorded a head (`--expect-head`) refuses a log whose
current head differs: rewriting or truncating the history is detectable
against that anchor. Without a recorded head, verification establishes
internal chain integrity only - a rewritten chain can recompute its own
hashes. This anchor is the property a transparency log provides;
multi-writer and gossip are out of scope for v1.

## 8. Diagnostics

`E052` is the registry refusal (`docs/diagnostics.md`): hash mismatch,
non-canonical bytes or log lines, missing inclusion, a broken or rewritten
chain, a head that differs from the recorded one, an unsupported
`log_version`, a resource bound, an untrusted or invalid publisher
signature, and a consumer-policy refusal. Messages name the address,
sequence, or rule, never a value.

## 9. Out of scope

- The registry is never the only copy of a config.
- The log is never mutable.
- Policy never lives in the registry.
- L-P31 is not a runtime config service (that is L-P59).
- Lockfiles are not replaced; the registry addresses what they pin.
- No second config identity and no new signature scheme.

## 10. Versioning

`log_version` 1 is the public format commitment. L-P31 makes no
workspace/package version bump and no crates.io, PyPI, or npm
publication; the version freeze stays. Config publication through
`active publish` is the feature; `VERSIONING.md` is the policy of record
for packages.