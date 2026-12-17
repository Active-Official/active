# ACTIVE Diagnostics Catalog

**Status:** living catalog (C-015). Every diagnostic the parser, resolver, and
evaluator can emit is listed here with its stable code, severity, span policy,
and repair policy. When a code is added, it is added here first (spec before
code). The catalog is the contract tools and agents rely on.

**Ranges:** `E0xx` syntax · `S0xx` semantic · `H0xx` healing · `T0xx`
type/constraint · `X0xx` execution budget · `W0xx` warnings · `B0xx`
content-addressed blobs · `C04x` schema compatibility (with the `E040`
breaking-change summary) · `L0xx` linter rules.

## Output format

```
<file>:<line>:<col>: [<Severity>] <code>: <message>
```

Spans are 1-based line/column, pointing at the offending token or node position.
Parse-time diagnostics carry spans by construction; evaluation-time diagnostics
carry spans via `Module::node_spans` (recorded by the parser for every node it
creates). A diagnostic without an attainable position omits the
`file:line:col:` prefix. In multi-file documents (includes, C-025), every
diagnostic carries the `file` it came from (`Diagnostic.file`); single-file
parses leave it unset and tools fall back to the input filename.

## Codes

### E0xx — Syntax (parser, severity Error)

| Code | Message | Span | Emitted when |
|---|---|---|---|
| E001 | `expected <TokenKind>, found <TokenKind>` | token | A required token is missing (unclosed `[table`, unclosed `{` block, or a `}` where an indentation block must close by Dedent) |
| E002 | `unexpected token <TokenKind>` / `sha256 content pins are only valid on the include statement line` | token | A token appears where no production accepts it; an `sha256:<hex>` pin on its own line (or away from an include statement) is refused instead of being dropped as a trailing token (L-P06) |
| E003 | `expected \`env\` after \`secret.\` (use secret.env(name))` / `secret.env() requires a string literal env var name` | token | Malformed `secret.env` form |
| E004 | `maximum expression nesting depth (64) exceeded` | token | Expression nesting exceeds the parser-side budget (C-037) |
| E011 | `maximum block nesting depth (64) exceeded` / `maximum table path depth (256) exceeded: <n> segments` | token, or the header's `]` | Structural (table/block) nesting exceeds the parser-side budget (C-037), or one dotted header names more than 256 segments (dotted paths do not consume the lexical block budget, so they have their own ceiling) |
| E012 | `unterminated interpolation: \`${\` has no matching \`}\`` | inside the string | A double-quoted string's `${` has no closing brace (C-023) |
| E013 | `empty interpolation: \`${}\` has no expression` | inside the string | A `${}` with no expression (C-023) |
| E005 | `unexpected character '<c>'` | token | A character no lexical rule accepts — never silently skipped |
| E006 | `tab character in leading whitespace; use spaces` | the tab | Indentation is spaces only (spec/dual-syntax.md §4.1); each tab counts as one column |
| E007 | `inconsistent dedentation` | line start | No enclosing indentation level matches; pops to the nearest level below |
| E008 | `block header has no indented body` | the colon | A `key:` header requires a deeper following line; no table is created |
| E009 | *(intentionally unassigned)* | — | Reserved gap: E008 reports missing bodies and E010 reports stray indentation; no diagnostic was ever needed between them, and codes are never reused, so E009 stays empty rather than being backfilled |
| E010 | `unexpected indentation` | line start | An Indent where no block header opened one; the line joins the enclosing block, and the matching Dedent is discarded by level comparison (spec/dual-syntax.md §6) |
| E014 | `expected a semantic tag ...` / `unknown semantic tag ...` / `a semantic tag must be followed by a multi-line string` | token | Malformed `@tag` blocks (C-024) |
| E015 | `include paths must be string literals` / `interpolation in include paths is a hard error` / `include paths must not escape the including directory` / `include statements require file-based parsing` / `include statement has a repeated sha256 pin; give the pin once` / `malformed include statement: <code>sha256</code> needs its value and may appear only once` (likewise `as`/`private`) | token | Malformed include statements (C-025, L-P06): non-literal paths, interpolated paths, absolute paths and `..` escapes (unless `allow_parent_escapes`), includes under string-based parsing, or a repeated or malformed include option. A malformed option never falls through to an ordinary key-value statement. In simulation, an absolute, escaping or malformed include is E015 containment |
| E016 | `circular include detected: ...` / `maximum include depth (32) exceeded` | token | An include cycle through the file graph, or nesting deeper than 32 files (C-025). E016 is cycle/depth only, never containment |
| E017 | `cannot read include file ...` | token | A missing or unreadable include target (C-025) |
| E018 | `profile blocks may only appear at document root` / `duplicate profile "name"` / `profile blocks need a string name` | token | Malformed profile blocks (C-027) |
| E019 | `patch statements may only appear at document root` / `expected ( after @patch/@remove/@rename` / `patch paths must be string literals` / `interpolation in patch paths is a hard error` / `rename target already exists` / `patch target '<path>' overlaps ai_immutable '<apath>'` | token | Malformed patch statements (C-028); patch edits overlapping `@ai_immutable` paths fail here too (C-034) |
| E020 | `schema tables need valid type expressions` / `unknown schema type` / `unknown argument for <Type>` / `Enum needs at least one value` | token | Malformed schema blocks (C-030): non-type entries, unknown types or arguments |
| E021 | `invalid @<kind> annotation: <detail>` | annotation comment span | Malformed annotations (C-033): bad `@intent` string, non-boolean `@ai_immutable`, empty or trailing `@constraint` payload. Truncated predicates keep their precise expression codes with rebased spans |
| E022 | ``depends_on` entries must be string literals` / ``depends_on` is only allowed as a direct table member` | token | Malformed dependency blocks (C-042): non-string array elements, or inline-table occurrences |
| E023 | `integer literal out of i64 range: `<text>`` / `float literal out of range: `<text>`; saturating at the largest representable value` | the literal token | An integer literal exceeds the i64 range, or a float literal overflows f64 (spec/specification.md §1.3, LANG-B-009): recorded as an error and the value saturates — never a silent `0` or a silent `inf` that would export as null |
| E024 | `active_mode must be "data" or "config"` / `unknown mode '<text>': want "data" or "config"` | marker key | Bad mode marker (Phase M): the `active_mode` key is not one of the two valid strings |
| E025 | `active_capabilities must be an array of strings` | marker key | Bad capabilities declaration (Phase CAP): entries must be tool-name strings; unknown names are refused at handshake time |
| E026 | `include path is not portable (got `<path>`): use '/' separators and a path relative to the including file` | include statement | A backslash separator or a Windows drive-letter absolute (`C:\x`, `C:/x`) in an include path (LANG-H-004). The form cannot mean the same file on every host, so it is refused on all of them instead of resolving per platform |
| E030 | `E030: <worker> panicked and the run was aborted; no partial output was released` | CLI process | Internal panic isolation (LANG-I-012): a worker thread panicked and the CLI refused to release partial output. This is an Active bug, never a document property; the panic payload is deliberately not echoed |
| E037 | `<file>: signature expired on <date>` | signature sidecar | A sidecar's `expires` date has passed (LANG-I-002). Re-sign with a fresh expiry; expiry never silently degrades to "unsigned" |
| E038 | `<file>: signing key '<kid>' is revoked by the trust file` | signature sidecar | The trusted-keys file lists the signing kid under `revoked` (LANG-I-002). Re-sign with a current key or issue a trust file that does not revoke it |
| E039 | `<file>: signature is bound to '<path>', not '<path>'` / `sidecar is not bound to a path` | signature sidecar | The signed identity does not match the path being verified (LANG-I-002). Sign the exact include spelling the document uses (`active sign --as <path>`); copying a signed overlay to another path fails |
| E027 | `profile cannot rewrite document metadata `<key>`` | profile block | A profile body tried to set document metadata (`active_mode`, `active_capabilities`, `schema`) that the mode/capability handshake or contract already read (LANG-A-009). `active_profile` is allowed in a profile body but never reselects and is not exported over the base selector. Distinct from E019: no patch directive was involved; patches additionally may not rewrite `active_profile`. In simulate/query, E027 also refuses a material profile or schema selector; the selector is never echoed. |
| E028 | `include fan-out budget exceeded (<n> resolutions); a document may include at most <n> files` / `include size budget exceeded (<n> bytes read); a document may include at most <n> bytes` | include statement | A document's include graph resolved more than 256 files or read more than 16 MiB through includes (LANG-C-002). Depth is bounded separately (32); this bounds breadth and repetition, which is what makes a fan-out graph exponential. |
| E041 | `include '<path>' content hash mismatch: the document pins sha256:<hex>, the file is sha256:<hex>` / `include '<path>' (<resolved>) does not match the lockfile pin (lockfile sha256:<hex>, file sha256:<hex>)` / `include '<path>' has no lockfile pin; re-run <code>active lock</code> before evaluating` | include statement | A hash-pinned include did not match its pin (L-P03/L-P06): the importing document carries an inline `sha256:` pin, or evaluation was given an enforced lockfile whose `provenance.include_pins` do not admit this include's resolved path or spelling. Fail-closed before the included file parses; the digests are named so the drift is diagnosable. A legacy v1 lock's recorded include that changed is refused earlier as `lockfile drift`, and a new edge it did not record resolves by content with W017 |
| E042 | `envelope v2 requires a `receipt` table; an adversarial outcome must ship its audit record` / `envelope.receipt must be a table` / `envelope.receipt.outcome must be "clean" or "failed"` / `envelope.receipt.failure_class must be one of "parse", "budget", "validation", "other" (required when outcome = "failed")` / `envelope.receipt.result must be `sha256:<64 hex>`` / `capabilities must be an array of strings` / `capabilities contain an unknown or duplicate name` / `attenuation accepts exactly from, to, by` / `a clean v2 envelope with capabilities requires its attenuation record` / `attenuation must narrow: from superset of to == envelope.capabilities` | `envelope` / `envelope.capabilities` / `envelope.receipt.attenuation` | A v2 envelope's receipt, capability set shape, or attenuation link is missing or malformed (L-T06, L-P35). Shape defects use E042 on both sides of the walk; authority denial uses E049. The receipt records the audit evidence, including parse/budget/validation failures, so an adversarial outcome is never an empty envelope. |
| E043 | `envelope.sender must be a table` / `envelope.sender.id must be a non-empty string` / `envelope.sender.key and envelope.sender.signature must be given together` / `envelope.sender.signature must be 128 hex characters` / `envelope.result must be `sha256:<64 hex>`` / `envelope.profile must be strict, data, agent, or trusted` / `envelope.profile is required` / `envelope.profile and legacy capability disagree` | `envelope` | A v2 envelope's sender identity, budget profile, or result hash is malformed (L-T06, L-P35). `envelope.profile` is the budget profile; `receipt.profile` is the document selector and a different domain. Signature *validity* is a receiver-policy check (`envelope::verify_sender`), not a syntax diagnostic. |
| E044 | `envelope.result does not match the bound payload/schema/profile/budget/mode/capability` | `envelope.result` | Post-evaluation v2 verification (L-T06): the pre-gate checks the source AST, but profiles and patches can rewrite or inject `envelope`, so the evaluated tree is checked again. A clean v2 `result` and `receipt.result` must equal the canonical bound hash over the redacted payload + schema version + profile + resolved budget + mode + capability. Fatal in strict and resilient modes |
| E045 | `sender signature cannot be verified: no trusted keys configured` / `sender key is not in the trusted set` / `sender signature is invalid: <reason>` | `envelope.sender` | A v2 envelope carries `sender.key`/`sender.signature`, but the receiver has no `--envelope-trust` set, the key id is not trusted, or the signature does not verify over the bound result + canonical receipt digest (L-T06). An unverified signature is never accepted; an id-only sender is an unauthenticated assertion |
| E046 | `merge conflict at '<path>': <source> and <source> disagree` / `merge target '<path>' is missing from the composed tree` / `merge target '<path>' has no evaluated value` / `merge candidate at '<path>' has no evaluated value` | the second source's position at the conflicting path, or the scope position for a malformed merge target | Two sources of the same priority disagree (L-P09). Tables merge recursively and equal values agree; a scalar, array, or shape disagreement between two includes or two repeated table bodies (header, brace, indentation, inline-then-body) is this error; a profile is the stronger Profile layer and overrides without E046. Two bodies for one profile name are already E018. The message names the path and both source identities; values are never echoed. Fatal in strict and resilient modes; resilient evaluation keeps the first source in source order. Secrets never compare equal, so two secret values conflict instead of becoming an equality oracle. The missing-target/candidate forms are fail-closed guards for a malformed host-built module; `depends_on` and other extracted metadata are never merge targets |
| E050 | `array comprehension source must be a statically-known array literal` / `array comprehension source must be reference-closed: it contains a value that is not a literal` / `array comprehension element references a missing node` / `array comprehension element contains an unsupported construct` | the comprehension's `for` clause | An array comprehension's source does not resolve to a static array literal — a dynamic expression, a sibling-key reference, or anything other than a literal `[ … ]` or an acyclic `let` alias chain to one (L-P12, spec/grammar.md §2.6). The first form is the general "not an array" refusal; the reference-closed form rejects a source that reads the document around it (a name, a reference, or a non-literal value) and never echoes the name, which can be a copy of secret material. Fail-closed: the pass refuses and no tree is produced. The last two forms are defensive guards for a malformed host-built module; messages never echo a value |
| E051 | `array comprehension source resolves through a cycle` | the comprehension's `for` clause | The `let` alias chain a comprehension source resolves through returns to itself (L-P12). Refused rather than materialised, so a self-referential expansion cannot diverge. Distinct from S001: this cycle is in parse-time source resolution, which runs before the dependency graph's cycle check |
| E053 | `E053: value carries `contains-secret`; it crosses this boundary only as a RedactedValue` | the value path | L-P45 effect boundary (spec/effects.md §3, §6): a value whose effect record says `contains-secret` was about to cross a serialisation or materialisation boundary unredacted. An unknown effect record is reported as `"unknown"` by inspect, `why`, and the receipt; no shipped surface refuses solely because a record is unknown. Fail closed for the contains-secret refusal: no value, nonzero exit; the message names the path/rule, never a value. `--resilient` never relaxes it. Lineage's Known contains-secret boundary refusal, including its parallel-walk divergence arm, is E053 with no record emitted; there is no path-not-found code. |
| E054 | `quantity at '<path>' has a unit that is not an admitted suffix; import refused` / `nested quantity has a unit that is not an admitted suffix; imported as null` | none (import-time) | A foreign-format quantity wrapper named a unit outside the parser's admitted table (`ADMITTED_UNIT_SUFFIXES`). The unit would be concatenated into Active source, so a newline or punctuation could inject statements; import validates at the wrapper and emits only the canonical `Unit::suffix`. Error-severity: the CLI import exits nonzero and withholds the source (SOLID-020) |
| E052 | `E052: <reason>` (registry refusal) | the address, or the log sequence for a chain defect | L-P31 registry verification: the fetched bytes do not hash to the address or are not canonical; the address is not included in the log; the chain does not recompute (a gap, a broken `prev`, a rewritten hash), is not canonical, has an unsupported `log_version`, or exceeds a resource bound; the head differs from `--expect-head`; a publisher signature is missing, untrusted, or invalid, or its key id differs from `publisher`; or the consumer's `registry_policy` refuses a superseded version, publisher, unsigned entry, or an unanchored supersession check. Fail closed: no bytes and a nonzero exit; the message names the address/sequence/rule, never a value. `--resilient` does not relax a `registry_policy` refusal |
| E049 | `capability '<name>' is not granted for this document` | the env/secret node for `read-secrets`; none for the envelope-set checks | L-P35 content authority: the envelope's `capabilities` set does not contain the authority an operation needs, or the receiver does not hold a capability the envelope claims. A producer cannot widen (it may only grant a subset of what it holds); a receiver refuses a set it does not hold; a profile name never grants authority. The message names the missing capability, never a value. `read-secrets` is required before the walk when the module contains env/secret nodes; outputs still redact |
| E048 | `sandbox refused an undeclared environment read `'<name>'`` / `sandbox refused a profile outside the closure` / `sandbox refused an env value outside the closure` / `sandbox refused an environment fallback` | the env reference when known; none for closure metadata | L-P28 sandbox: the evaluation input was not in its `InputClosure`. Covers an undeclared env name, an env value that differs from the closure snapshot, an include missing from the closure or with a changed SHA-256, a host profile outside the closure, a fallback source, and a secret-analysis truncated profile whose redaction cannot be honored. Fail-closed before or during the walk (E047 still wins when both pure and sandbox apply); the message names the input family and never a value. The truncated-profile subcase cannot be fixed by a larger closure. Simulation reuses E048 for an undeclared profile, an include outside the mock closure, and the ambient-guard refusal; X001-X006 remain the budget channel |
| E047 | `pure evaluation refused an env read: '<name>'` / `pure evaluation refused an unpinned include: '<as written>'` / `pure evaluation refused a profile override: '<name>'` | the env reference; the writing document (with the statement line in the message) for an include; none for an override | L-P05 `--pure`: the evaluation was asked to read no ambient input, and the document (or host) supplied one. The document's own profile block and `active_profile` key are document input and stay allowed; an injected environment snapshot is refused too, because purity means the document alone. Fail-closed before the walk; the default (non-pure) evaluation is unchanged |
| E029 | `parse budget exceeded: input is <n> bytes; the limit is <n>` / `parse budget exceeded: the <n> ms wall-clock limit was reached` / `parse budget exceeded: the <n> ms wall-clock limit was reached while lexing` / `parse budget exceeded: the <n> ms wall-clock limit was reached while lexing an include` / `parse budget exceeded: node limit <n> reached` / `parse budget exceeded: node limit <n> reached while expanding an array comprehension` | document start, the statement that crossed the bound, or the comprehension's `for` clause for the expansion variant | A parse crossed a hard bound before evaluation (LANG-C-003): input bytes (4 MiB), arena nodes (1,000,000), or the parse wall budget (100 ms base plus 30 ms per KiB of input). Fail-closed: the partial tree is discarded and the module carries this one diagnostic, so a pathological document never reaches evaluation as a truncated tree. The `… while expanding an array comprehension` variant applies the same node cap to the tree a comprehension materialises (L-P12, spec/budgets.md §1c); expansion's own wall-clock sample trips the runtime budget as X002 instead |
| E032 | `<file>: unsigned (no signature sidecar at '<sidecar>')` / `<file>: unknown signing key '<kid>'` / `<file>: signature mismatch (key '<kid>')` | include statement | An included file failed overlay enforcement (C-052): no sibling sidecar, a key outside the trusted set, or a bad signature. Fail-closed before a byte parses; key material never quoted |
| E036 | `interchange document reads the receiver's environment; ...` / `interchange document includes a file; ...` / `interchange document declares profiles; ...` | the env read, or none | A Data Mode interchange envelope is not self-contained (LANG-F-007): `env.*`, includes, or profiles would resolve against the receiver's ambient state and rebind the sender's meaning. Fatal before evaluation |
| E035 | `envelope.tainted is <bool> but the evaluated payload is <bool> (a tainted claim must match the payload's structural taint)` | `envelope.tainted` | The Data Mode interchange envelope's `tainted` claim disagrees with the evaluated payload in either direction (LANG-F-004). The claim is a sender assertion the receiver verifies; strict mode refuses, resilient mode reports alongside the tree |
| E033 | `envelope has no "version": a receiver must know which envelope semantics it is being asked to honor` / `envelope version is not major.minor.patch with numeric parts` / `envelope major <n> is not supported by this receiver; supported: <list>` / `envelope must be a table` | envelope table / `envelope.version` | A Data Mode interchange envelope is missing, malformed, claims a version this receiver cannot honor (LANG-C-004), or is not a table (L-P35): missing, not a literal `major.minor.patch` string, an envelope major outside the implemented set (default: majors 1 and 2), or a non-table value. Fails closed before evaluation, in strict and resilient modes alike |
| E034 | `a declared capability is not offered by this receiver; offered: <list>` | `active_capabilities` | A Data Mode document declares a capability outside the receiver's offered tool set (LANG-C-004). The set defaults to every tool the library ships; a host narrows it with `EnvelopeGate::with_tools`. Fails closed before evaluation |

| E060 | `E060: simulation is stale: today <today> (<today_source>) is after stale_after <stale_after>; re-date the simulation or pass --today` / `E060: simulation field `stale_after` is not a valid ISO date (want YYYY-MM-DD)` | none (global condition) | A simulation's `stale_after` is malformed or has passed (L-P61). Refused, never warned; the document is never evaluated; no receipt. The value and both dates are redacted before emission |
| E061 | `comprehension recursion through binding '<name>' is forbidden (E061)` / `comprehension recursion through binding '***SECRET***' is forbidden (E061)` | the comprehension's `for` clause | A comprehension refers, directly or indirectly, to a binding whose definition contains that comprehension (L-P15, spec/grammar.md §2.6). The check is static, before expansion and before evaluation; a refused comprehension consumes zero evaluation gas, and parse cost already spent stays parse cost. Distinct from E050 (the source is not a statically-known array or reads ambient input), E051 (the source `let` chain cycles at parse-time resolution), and S001 (the dependency graph has an evaluation-ordering cycle); E061 runs first, so a document that is both comprehension-recursive and a graph cycle refuses E061 only. The message names only the nearest matching authored owner, never secret material: when static literal material or an untrusted `Node::Secret` makes the name unsafe, the whole name is replaced by exactly `***SECRET***`. Fail-closed: no value is produced |

### S0xx — Semantic (evaluation, severity Error)

| Code | Message | Span | Emitted when |
|---|---|---|---|
| S001 | `cycle detected in dependency graph` | none (graph-wide) | The dependency graph has a cycle — detected **before any value is produced** |
| S002 | `missing root` | none | The module has no root table (should not occur via the parser) |
| S003 | `node <id> not found` | none | Internal: an arena id is absent (defensive) |
| S004 | `secret used in unsafe context` | none (by design — never echo positions of secret data into messages) | A `Secret` value reaches string interpolation |

### T0xx — Type / constraint (evaluation, severity Error)

| Code | Message | Span | Emitted when |
|---|---|---|---|
| T001 | `type error: unsupported binary op <op> on <lhs-kind> and <rhs-kind>` / `unsupported unary op <op> on <kind>` / `quantity requires numeric value, got <kind>` | node | An operator is applied to unsupported operands; dimension mismatches land here (e.g. `5s + 512MiB`). Operands render as kinds only (`secret`, `number`, `string`, …), never values |
| T002 | `schema violation at '<path>': expected <type>, got <kind>` | value node when resolvable through the arena, else the schema field span, else none | A value's kind does not match its schema type (spec/validation.md §3). `Int` is accepted where `Float` is expected (widening); every other mismatch fails, including `Float` where `Int` is expected |
| T003 | `schema violation at '<path>': <detail>` | same as T002 | A constraint fails: `<detail>` is one of `below minimum`, `above maximum`, `too short`, `too long`, `does not match pattern`, `not a member of Enum(<members>)`, `invalid pattern in schema`, `incomparable <bound> bound for <type> fields`. Enum members are schema literals, safe to quote; evaluated values and bounds are never echoed (secret invariant) |
| T004 | `schema violation at '<path>': missing required key (no default)` / `missing required key (strict mode requires explicit values despite a schema default)` / `missing required key (schema default could not be applied)` | schema field span | A schema field has no value. Without a `default` this fires in both modes; with a `default`, strict mode fires (explicitness) while resilient mode fills the default and records W005 instead (C-032); the third variant is a defensive safety net for unappliable defaults. Absent `Null`-typed keys without a declared default are allowed and never reported ; `(required by present '<target>')` when a `requires` trigger is present and enabled |
| T005 | `schema violation at '<path>': unexpected key '<key>' in closed table` | value expression span when resolvable (the token that produced the value), else the schema table span | A value key has no schema field inside a `closed = true` table (C-032). Key names are author-written identifiers, safe to quote |
| T006 | `constraint violation at '<path>': <source> does not hold (actual: <rendered>)` / `constraint violation at '<path>': <source> must evaluate to a boolean, got <kind>` | value span when resolvable, else the annotation comment span | A `@constraint` predicate fails (C-034). `<source>` is the author-written payload, truncated at 120 chars and rendered generic when it contains `secret(…)`; `<rendered>` is the actual value rendered safely (a material actual of any kind becomes `***SECRET***`, a string containing a known secret is redacted in place, and output truncates at 120 chars) |

| T008 | `field '<path>' was removed in schema <v> and is still present` | the field | A field whose `removed_in` version is at or below the document schema's own `version` is still on the wire (LANG-F-008). The removal schedule is enforced on the evaluation path, not only in the offline compatibility diff; strict refuses |
| T009 | `check '<name>' failed` / `check '<name>' must evaluate to a boolean, got <kind>` / `check '<name>' could not be evaluated (an operand is missing, material, or not comparable)` | the rule name's span | A root-schema `check` invariant (L-P19, spec/validation.md section 11) is false, non-boolean, or not evaluable against the final tree. The name is redacted; values and predicates are never echoed. Strict refuses; resilient collects |
| T010 | `schema violation at '<path>': field is present but its requires trigger '<target>' is disabled (absent, false, empty, or zero); remove the field or enable the trigger` | the field's value span when resolvable, else the schema field span | L-P10: `requires` is a biconditional (field present iff trigger enabled). This is the reverse of the B-001 excuse: the trigger switched the field off but the field is written. The target is named only when it resolves to a real schema path; a computed target is not echoed |
| T011 | `contract violation at '<path>': <detail>` | the failing projected path's value node when resolvable, else the contract schema node, else none | A value does not satisfy a contract declared on its table (L-P22, spec/validation.md section 12). `<detail>` is the underlying T002/T003/T004/T009-style message (type mismatch, missing required key, Enum/OneOf/constraint/check/requires failure), value-free. Contracts are unnamed: path and detail identify the failure. Distinct from T002/T003 (the schema's own type or constraint error) and from C050 (a compatibility report that a contract promise was withdrawn) |
| T007 | `document requires reader <min_reader>; this reader is <version>` | none (evaluation gate) | The document's schema `min_reader` is above the reader's version (spec/schema-evolution.md §1, LANG-B-021). The reader is the host's declared version; a host that declares none uses the running library, so the same refusal applies. |
### B0xx — Blob / content-addressed values (evaluation + validation, severity Error)

| Code | Message | Span | Emitted when |
|---|---|---|---|
| B001 | `blob() takes a string media type and string (or secret) data: blob("text/plain", "...")` | call site | Malformed `blob()` call (spec/blob.md §8): non-literal arguments or wrong arity; the node is still built so evaluation reports instead of panicking |
| B002 | `schema violation at '<path>': blob size <n> exceeds max_size <m>` (a computed bound omits `<m>`) | schema field span | Blob payload exceeds the schema `max_size` (spec/blob.md §4); the bound is echoed only when the schema spells a literal |
| B003 | `blob materialisation refused (B003): tainted blob payloads are never emitted` | none (demand-time) | `--materialise-blobs` demanded a tainted blob; fail closed with identity withheld (spec/blob.md §5) |
| B004 | `schema violation at '<path>': blob media type does not match expected '<b>'` | schema field span | Blob media type mismatches the schema `media_type` (exact match, spec/blob.md §4) |
| B005 | `blob materialisation refused (B005): blob payload was not retained; re-evaluate from source with materialisation enabled` | none (demand-time) | `--materialise-blobs` demanded a payload-less blob; fail closed instead of silently emitting identity (spec/blob.md §5) |

### C0xx/E04x — Schema compatibility (compat report, PROPOSAL §2.4)

| Code | Message | Span | Emitted when |
|---|---|---|---|
| C040 | `field '<name>' added without a default: old documents fail the new schema` (info variant when defaulted/Null) | compatibility report path | A required field was added; old documents fail the new schema. The info variant (defaulted/Null addition) means resilient evaluation still accepts old documents; strict mode still requires the value explicitly (T004) |
| C041 | `field '<name>' removed: old readers and writers lose data` (info variant when removed on schedule) | compatibility report path | A field was removed; scheduled removals (`removed_in` at or before the new version) are info |
| C042 | `field '<name>' type changed from <a> to <b>` / `blob '<path>' max_size tightened …` / `blob '<path>' media type changed …` | compatibility report path | A field type changed or a blob constraint tightened |
| C043 | `version regressed from <old> to <new>` | schema.version | The new schema version is older than the old one |
| C044 | `min_reader <floor> exceeds old version <old>: old readers are dropped` / `min_writer … : old writers are dropped` | schema.min_reader / schema.min_writer | The reader or writer floor leapfrogs the old version |
| C045 | a root-schema `check` rule was added, removed, or changed | `check.<name>` | Cross-field behavior changed (L-P19); documents that passed may now fail. Treat as breaking and version the schema deliberately |
| C046 | `table '<name>' closed (was open): ...` / `table '<name>' opened (was closed): ...` / `a disjunction branch table at '<name>' ...` / `the document's root table ...` (path `<root>`) | compatibility report path | A table's `closed` flag changed (L-P11). Both directions are breaking: closing rejects keys that were addable; opening withdraws the no-extra-keys promise readers may rely on. Version the schema and tell consumers, or restore the flag |
| C047 | `field '<name>' is now deprecated: plan a migration` / `field '<name>' is no longer deprecated: the migration window closed` / `field '<name>' deprecation note changed: the migration guidance moved` | compatibility report path | A deprecation note was added, removed, or reworded (SOLID-023). Informational: old documents still validate. A removal closes a migration window consumers planned around, so it is reported rather than silent |
| C048 | `a schema block appeared where the previous generation declared none` | `schema` | A live-config candidate added a schema block to a generation that declared none (L-P59 §6.8). Informational: a contract appears where none was promised, so existing documents are not rejected |
| C049 | `the schema block was removed: the contract consumers relied on is withdrawn` | `schema` | A live-config candidate dropped the schema block a generation declared (L-P59 §6.8). Breaking: consumers lose the contract they relied on, so the mutation is refused unless the policy explicitly allows breaking changes |
| C050 | `contract removed: the table's contract promise is withdrawn` / `contract key '<name>' removed: the promised key is no longer required` / `contract check '<name>' removed` / `contract key '<name>' loosened: <detail>` / `contract closed flag removed at '<path>'` / `contract metadata removed at '<path>'` | compatibility report path | A table's contract promise was withdrawn or loosened (L-P22): a contract or a required key was removed, a check was removed, a constraint was loosened, a nested closed flag was removed, or contract metadata was removed. Informational: old documents still validate, but consumers relying on the promise must be told, so version the schema deliberately |
| E040 | `E040: breaking schema changes detected` | none (report summary) | The compatibility report contains error-severity findings; the CLI exits nonzero |

### L0xx — Lint (linter, severity Warning, C-042)

| Code | Message | Span | Emitted when |
|---|---|---|---|
| L001 | `unused let binding '<name>'` | binding expression | A `let` is never referenced by any `Ref` |
| L002 | `missing depends_on entry for '<path>'` / `dangling depends_on path '<path>'` / `unnecessary depends_on entry '<path>'` | scope table or annotation site | A declared `depends_on` set is incomplete, unresolvable, self-scoped, or empty amid references |
| L003 | `expression complexity <n> exceeds limit <m>` | value expression | One key/let value holds more than 100 operator nodes |
| L004 | `possible hard-coded secret in key '<path>' (use secret() or secret.env())` | value expression | A pure string literal under a credential-named key (minus placeholders), or a high-entropy long literal anywhere. The value is never quoted |
| L005 | `deprecated field '<path>' is still used` / `deprecated field '<path>' is still used: <message>` | value expression | A value exists for a schema-deprecated field; migration message quoted when the schema provides one |
| L006 | `schema carries reader/writer or removal metadata but no version; add version = "x.y.z" so compatibility can be checked` | schema block | The schema uses `min_reader`, `min_writer`, or `removed_in` without `version` |
| L007 | `unknown capability '<name>' (not advertised by the descriptor)` | document | `active_capabilities` names a capability the shipped descriptor does not offer |
| L008 | `table '<path>' mixes cased and snake_case keys` | table node | One table mixes camel/Pascal-case keys with snake_case keys |
| L009 | `string literal at '<path>' is <n> bytes; consider blob() content addressing` | literal node | A string literal exceeds 65,536 bytes |
| L010 | `Data-oriented constructs without active_mode = "data"` | document root | Content-addressed values, evolution metadata, or capability declarations in Config Mode |
| L011 | `` `requires` on '<path>' is empty`` / `names itself` / `does not name a schema path` | schema field | A conditional-presence target is empty, self-referential, or dangling |
| L012 | `@constraint on '<path>' has no @intent description` | annotation | An enforced predicate has no prose explaining it |
| L013 | `ambiguous sibling keys ... in scope '<path>'` | table node | Sibling keys normalize to the same case/punctuation-insensitive identity, so a rename cannot choose |
| L014 | `` `depends_on` should precede keys ...`` | `depends_on` span | The declaration appears after an ordinary key in its scope |
| L015 | `document mixes brace-style and indentation-style tables; pick one style` | document root | The root document declares both block styles |
| L017 | `interchange document reads \`env.<name>\`; ...` / `... includes '<path>'; ...` / `... declares profiles; ...` | the env read, or none | Sender-side twin of E036 (LANG-F-007): an interchange document must be self-contained, so pin env values, inline includes, and send the selected profile's values |
| L016 | `include '<path>' uses an absolute path` / `escapes its directory` / `does not end in .active` / `is declared more than once` | include line | Include hygiene |

### W0xx — Warnings
| Code | Message | Span | Emitted when |
|---|---|---|---|
| W001 | `unresolved identifier '<name>'` | node | An identifier matches no sibling key and no `let` binding; the value becomes `null` |
| W002 | `unknown profile '<name>'` / `unknown profile (computed selector)` / `active_profile must be a string` | node | `active_profile` names no defined profile, or is not a string; no profile merges (C-027). A computed selector's value is never echoed |
| W003 | (retired) | none | Retired by L-P09 phase 4: a profile value is the Profile priority and wins a scalar/shape conflict without a warning; provenance records the winner. The code is reserved and never re-emitted, so scripts matching it see no new occurrences |
| W004 | `remove target '<path>' does not exist` / `rename source '<path>' does not exist` / `array index <i> out of bounds at '<path>'` | node | A patch target is missing; the operation succeeds idempotently (C-028) |
| W005 | `filled missing key '<path>' from schema default` | schema field span | Resilient mode inserted an evaluated schema default for a missing key (C-032); the filled value is then validated like any written value |
| W013 | `approaching <budget> (<used> of limit <limit>); hard ceilings apply in Data Mode exactly as in Config` | none (loop-level) | Data Mode progressive warning at 80% of any nonzero budget (M.004); informational only, evaluation continues; hard ceilings bind both modes |
| W014 | `further diagnostics truncated: the 1024-diagnostic output budget was reached` | none (parse-level) | The shared per-parse retention budget (errors + healing diagnostics) dropped records. Emitted exactly once, last in the list the caller receives: the error list when the parse fails (a fatal parse discards the module), the healing list when it succeeds. A lexer-cap drop sets the same flag, so lexical floods are never silent either. The parse result is unchanged; only the printed list is bounded (LANG-A-001/LANG-A-901). |

| W016 | `bare `{"ms": N}` object at '<path>' imported as a table; durations travel as {"$active.duration": {"ms": N}} (LANG-F-002)` | none (import-time) | A JSON/YAML/TOML document imports a bare duration-shaped object. The export never produces that shape for a duration any more (LANG-F-001), so the faithful reading is a table; the warning names the ambiguity so an RPC implementer does not guess wrong |
| W017 | `include '<path>' is not pinned by the lockfile; the file is trusted by path only` | include statement | An include resolved without a content pin against a legacy lockfile that predates `provenance.include_pins` (L-P03). Such a lockfile cannot name the includes it did not see, so it admits a new edge by content hash and warns on a miss; a lockfile that carries identity pins refuses the same shape as E041. Surfaces that apply the strict warning policy (for example `check`, `eval`, and `convert`) exit nonzero on the warning; `--resilient` continues. Diagnostic-only surfaces report it without changing their exit code. A trusted evaluation with no lockfile is unchanged: signature verification only |
| W019 | `check diagnostics truncated at 1024` | the truncating rule's span | More than 1,024 root-schema check rules failed (L-P19); the T009 list is capped and this warning marks it. Strict mode refuses; resilient mode returns the tree with the diagnostics collected. Fix the first rules |
| W018 | `include store write failed: <reason>` | include statement | The requested content-addressed store (`--store`, L-P04) could not publish an include's bytes. The store is a cache: evaluation continues with the bytes already read. The value tree and content hashes are unchanged; W018 is the only added diagnostic and is informational (severity Info), so it never changes the exit status in strict or resilient mode |
| W020 | `demand path '<path>' is not a document subtree (<reason>); the whole document was evaluated instead` | none (demand-level) | A `Cone` demand named an indexed path, a top-level binding, a malformed path, or a key that is not a document subtree (L-P40, SOLID-044). The whole-document fallback stays and the projected value is unchanged; the notice names the spelling and the reason so the caller can learn which paths are cone-resolvable. Severity Info (like W018): the fallback is designed behaviour, so it never changes the exit status. Emitted once per fallback, last in the diagnostic list |
| W015 | `trailing token after a complete value is ignored; separate statements with a newline` / `a second statement on the same line after a complete value is accepted but discouraged` | trailing token | A non-newline token follows a complete value (LANG-A-005). Announced instead of silently absorbed. The two pinned §4.1 quirks (`x = 5 5`, `d = 1.`) stay silent, and a comma between entries is a separator, never a stray. || W006 | `null has no TOML representation; omitted '<path>'` | none (export-time) | TOML export skips null-valued keys (C-046); announced per key, never silent |
| W007 | `imported key '<key>' sanitized to '<clean>'` / `duplicate key '<clean>' after sanitization; last wins` / `YAML non-string key stringified to '<key>'` / `YAML null key stringified to 'null'` | none (import-time) | Reverse converters (C-046) adapt foreign keys to ACTIVE identifiers; duplicates keep the last value like JSON itself |
| W008 | `TOML datetime at '<path>' imported as string` | none (import-time) | TOML datetimes have no ACTIVE equivalent; the RFC 3339 text survives (C-046) |
| W009 | `top-level <kind> wrapped as 'value'` | none (import-time) | A scalar/array document root becomes `value = …`, which is valid ACTIVE (C-046) |
| W010 | `integer <n> exceeds i64 range; emitted as float` / `non-finite <format> number at '<path>' converted to null` | none (import-time) | Unrepresentable numbers on import (C-046): u64 past i64::MAX loses precision as f64; NaN/inf (YAML `.nan`/`.inf`, TOML `nan`/`inf`) cannot survive the JSON model and become null — announced, never silent |
| W011 | `duplicate key '<key>'; last wins` | overwriting statement | Same-scope key, inline-table, or `let` redefinition keeps the last value (long-standing behavior) and now warns instead of staying silent (research P1-TI-012/HIST-YAML-004). Repeated table bodies (header, brace, indentation, or inline-then-body) no longer discard a body: they merge under unification (L-P09 phase 3), with E046 for a same-priority leaf disagreement. Include-merge paths never warn (cross-file composition is designed). |
| W012 | `JSON Schema '<construct>' at '<path>' has no Active counterpart; skipped` (plus tightening notes for optional-without-default, exclusive bounds, non-string enums/const) | none (import-time) | JSON Schema import (L-021, spec/converters.md §4): combinators, references, conditionals, per-item counts, and non-string const/enum have no Active shape; every skip is announced with its path, never silent |

### H0xx — Healing (implemented in C-016)

| Code | Message | Confidence | Strict | Resilient |
|---|---|---|---|---|
| H001 | `string literal reached end of input without a closing <q>; inserted` | 0.98 | applied (Info) | applied (Info) |
| H002 | `removed trailing comma before closing <delim>` / `removed stray comma` | 0.98 | applied (Info) | applied (Info) |
| H003 | `inserted missing comma between <elements\|table entries>` | 0.90 | applied (Warning) | applied (Warning) |
| H004 | `mismatched closing delimiter; replaced <a> with <b>` | 0.82 | E001 error | applied (Warning) |
| H005 | `unknown key '<typo>', did you mean '<suggestion>'?` / `renamed key '<a>' to '<b>' (confidence <n>)` | repair score | strict: T005 error + suggestion (threshold 0.70) + `KeyTypo` repair (never renames — key identity is semantic, and strict requires explicitness) | resilient: suggestion at ≥ 0.70; score ≥ 0.85 + value type-checks + target absent → rename + H005 warning (always warns, even ≥ 0.95); revalidated for constraints; stale missing-key T004 retracted; queued fills for the healed path cancelled; otherwise T005 warning + suggestion |
| H006 | `repair stuck: a previously seen diagnostic set returned after another repair step, stopping instead of looping` | none (loop-level) | `active repair` (or any planner-driven agent loop) detected a repeated code set over its full history (consecutive repeat or A→B→A oscillation) after applied steps: the trajectory is not converging. Inspect applied steps; remaining diagnostics need a new repair kind |
| H007 | `resilient: coerced value at '<path>' from string to <Kind>` | 0.90 | strict: T002 error noting coercibility under `--resilient` (sentinels recognized by intent, never mapped — no schema syntax designates their values) | resilient: parse + replace + H007 warning; coerced value constraint-checked like a written one |
| H008 | `unrepairable: <detail>` | none (loop-level) | `active repair` reached a terminal state: remaining diagnostics have no safe repair mapping, evaluation fails fatally, or the source does not parse. The agent loop must stop here |

Strict mode exits non-zero whenever any Warning is present (so an applied H003
still fails the process); `--resilient` exits zero in that case. Repairs below
the 0.70 floor are never applied — the input is rejected instead (E005 for
characters no rule accepts).

Phase 1 codes (H001–H004) are emitted by the lexer and parser; H005 is the
phase-2 semantic key repair, wired to schema-controlled tables in
validation: the similarity engine (`normalized_levenshtein` +
`keyboard_similarity` + `phonetic_similarity`, combined with a noisy-OR)
scores the typo against the schema field names via `best_key_match`
(≥ 0.85 band). Phase-3 coercions (`try_coerce_int`,
`try_coerce_duration`, `coerce_string_to`) are wired to validation
type mismatches (H007); `sentinel_meaning` is recognized in strict
T002 messages but never mapped to a value — the schema language has
no syntax for designating sentinel values, so guessing would invent
data (use an explicit value or a schema default instead).

### X0xx — Execution budget (evaluator, severity Error, always fatal)

| Code | Message | Span | Emitted when |
|---|---|---|---|
| X001 | `evaluation budget exceeded: node budget (limit N)` | none (global condition) | The arena holds more nodes than `Budget::max_nodes` (C-037) |
| X002 | `evaluation budget exceeded: time budget (limit N)` | current node when attributable | Wall-clock sampling trips `Budget::max_wall_ms` in milliseconds — intentionally excluded from the determinism contract (spec/budgets.md §3) |
| X003 | `evaluation budget exceeded: depth budget (limit N)` | offending node (arena DP) or none (patch-composed tree) | Reference-aware value nesting passes `Budget::max_depth`, or a patch composes a deeper final tree (C-037) |
| X004 | `evaluation budget exceeded: array budget (limit N)` | offending array | An array holds more elements than `Budget::max_array_len` (C-037) |
| X005 | `evaluation budget exceeded: key budget (limit N)` | none (global condition) | Value-table keys (schema tables excluded) pass `Budget::max_keys` (C-037) |
| X006 | `evaluation budget exceeded: value size budget (limit N)` | offending node | Materialized value size (reference expansion counted) passes `Budget::max_value_size`, or the cumulative total passes `Budget::max_total_value_size` — the billion-laughs killer (C-037) |
| X007 | `X007: trace size budget (limit N); the trace was not emitted` (record) / `...; the trace exceeds this receiver's bound` (replay) | none (global condition) | A recorded trace's cumulative serialised step array passes `max_trace_bytes` (L-P51, spec/debug.md §7.5, spec/budgets.md §2c). Recording refuses and emits no trace; a replay refuses a trace over the receiver's profile bound. The bound is a budget-profile safety invariant, not a `--max-trace-bytes` flag |
| X008 | `X008: marshalled <surface> output exceeds the <surface> byte ceiling (limit N bytes)` (lineage instance: `X008: marshalled lineage output exceeds the lineage byte ceiling (limit 1048576 bytes)`) | none (global condition) | Final marshalled output over its surface ceiling (lineage MAX_LINEAGE_BYTES 1048576; view max_view_bytes, Item 7 reuses verbatim with its surface named) refuses before any byte is emitted, no partial output, exit 1. The ceiling is a surface safety invariant, not a budget-profile field and not a --max-* flag; retained-chain truncation is not X008 |

`active query` (`spec/query.md`) reuses X001 for its own planner work
ceiling: `X001: query planner estimate <n> exceeds query_work_limit <n>
(resolve <n> + materialise <n>)`, followed by a `receipt:` line. It is
not an evaluation-budget trip and carries no budget-profile field; the
planner's own preset (100000 / 1000000 / 10000000) is the limit. X002
remains the evaluator's wall channel; the planner never reports X002.
Query adds no diagnostic code: document and sidecar E codes, E048/E027
for truncated material and material selectors, and the X001-X006 budget
channel cover it.

## Repair policy and confidence

Every diagnostic may carry a `Repair { original, suggested, kind, safe }` and a
`confidence` in `[0, 1]`. The confidence thresholds are fixed by the design:

| Confidence | Action |
|---|---|
| ≥ 0.95 | auto-apply |
| 0.85 – 0.94 | auto-apply and warn |
| 0.70 – 0.84 | apply only in resilient mode |
| < 0.70 | never auto-apply |

C-016 implements the H0xx repair range (see the table above); E004 is an
exact-position hard limit and W001 an unknown-name warning, neither of which
carries a repair suggestion.

## Severity levels

`Error` (evaluation cannot continue / the CLI exits non-zero), `Warning`
(the value is produced; `check` still reports), `Info`, `Hint` (linter-class
advisory, C-042).

## What is deliberately absent

- **No message ever contains secret material** (invariant; the proptest suite
  asserts it).
- **No `TODO` markers here** — this file is a deliverable, not code.
- Machine-readable output exists for the structured commands (`inspect`,
  `capability`, `explain`, `patch`, `repair`, `graph`, `compatibility`);
  `check` and `lint` stay text-first, with the stable codes and spans above
  as their machine contract.
