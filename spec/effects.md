# Effects (L-P45): env, secrets, include, and profile provenance

Status: normative for every effect-carrying surface. This spec defines
the closed effect set, its propagation, the no-drop invariant, and the
contracts of the surfaces that carry effects. The map is bounded as
§5 (C-001); `spec/tool-result-envelope.md` carries the receipt field;
`spec/debug.md` is unrelated.

## 1. The closed set

An effect is provenance, not bytes. Exactly four effects exist; a fifth
is a design change, not an implementation detail.

| Effect | Meaning | Detail carried |
|---|---|---|
| `reads-env` | The value was read from the environment, or derived from a value that was | the environment variable name, a label |
| `contains-secret` | The value is a secret, derived from a secret, or a profile-selected plain path that redaction turns into a marker | none; the path names the location, never the value |
| `came-from-include` | The value was introduced by an include | the include label |
| `came-from-profile` | The value was introduced by a profile overlay | the profile name |

The set is a fixed four-bit mask (`EffectSet`). The identifying details
are bounded labels (the same `MergeSource` labels L-P21 uses). A value,
a secret, or an env value never appears in a detail.

## 2. Propagation

### 2.1 Derivation is union

A value derived from other values carries the union of its inputs'
effects: interpolation, arithmetic, function application, table and
array construction, and every other read of an input. A value derived
from an env-reading value carries `reads-env`; a value derived from a
secret carries `contains-secret`. Details union and deduplicate. A
sandboxed env read during simulation is still a `reads-env` effect
against the closure input, not against the ambient environment.

A `match` contributes the union of its scrutinee and **every** arm body,
never only the selected arm: all arms are ordinary evaluated dependencies,
so the effects of a non-selected arm's reads, environment, and secrets are
part of the run exactly as if that expression were evaluated directly
(`spec/validation.md` §13). Selection chooses an already-evaluated value;
it does not narrow the effect set after the fact. A match inside a
profile, annotation, or check predicate contributes the same union for
its own context.

An alias's effects are its base target's effects; a profile winner at the
target never flows through an alias, because profile application is
post-evaluation and never re-resolves aliases.

Applying a CRDT overlay (L-P33, `spec/crdt-overlays.md`) adds the merged
operations' effects to the base: a winning `map_put`/`lww_set` carries
the effects of its authored closed expression (a secret locator
contributes `contains-secret`), a `gset_add` contributes its own value's
effects plus the base array's effects, and a tombstoned or losing
operation still evaluates (whole-overlay evaluation) so its reads and
secrets are part of the run's effect boundary even though it never
mutates the tree. Redaction follows the merged value: the union profile
and final-tree material paths make every secret-derived subpath material,
so an overlay secret copied into a base string and a base secret copied
into an overlay winner both cross the output boundary only as the
marker.

### 2.2 Merges: the winner decides, the losers are retained

For a merged value, L-P21's rule is the only rule:

- The value's effects are the **winner's** effects, through the
  deepest-relevant-record rule (exact proof only; the deepest record
  decides alone; a table record never proves a dotted child; an
  array-container record covers its elements). The winner's source
  gives `came-from-include`/`came-from-profile`; the winner value's
  own closure gives `reads-env`/`contains-secret`.
- The **losers' effects are retained for `why`** and never taint the
  winner. A profile or base loser is resolved post-hoc from the module
  graph and shows its effects; an include loser is `"unknown"` with its
  source attribution (label, file, line) because the included module's
  graph is not retained.
- **Agreement** shares the set (`agreed` records it).
- **Truncation** reports `"unknown"` for the affected paths, never an
  empty or partial claim.
- **Patches** drop the old record; the patched value's own closure is
  the record, and a stale merge loser at a patched path is `"unknown"`.

### 2.3 The secret rule

A profile-selected plain path that redaction turns into a marker
carries `contains-secret`; the redaction is the proof. A copy of a
runtime secret embedded in a plain string carries `contains-secret`
(the same sweep `redact_value` performs). A `Secret` value carries it
by construction. A content-addressed value whose payload or media type
is material carries it.

### 2.4 Reentrancy

The effect map is a **post-hoc derivation** from the module graph and
the provenance records the evaluation already produced; it holds no
evaluation-time frames. A host callback that evaluates another document
cannot contaminate this module's map, because the map is built from
this module after the walk. Two evaluations of the same module produce
the same map.

### 2.5 Lineage

Lineage is a consumer of the effect map: `lineage.effects` equals
`EffectMap::json_for(path)` except the came-from-include detail
transform (the detail array names the redacted include file rather than
the raw label). It adds no new effect, no new pass, and no effect-set
member; a truncated map serialises `"unknown"` and lineage never derives
a partial set.

### 2.6 Query effects

A query result row carries the union of its **winner** subtree effect
records (`spec/query.md` §2.3): the row's own record, every dot/bracket
descendant, and any array-container ancestor record the live
`path_matches` accepts. A `[]`-spelled record covers no concrete row and
contributes nothing. A Secret variant anywhere in the row value adds
`contains-secret` to a known union and makes `is secret` true even when
the union is unknown. An unknown-set path in the subtree, a truncated
map, a truncated detail list or a detail-union overflow is the string
`"unknown"`, never a partial union.

Loser records (L-P45) are carried separately in `loser_effects` and
never merge into the winner union. Each loser is a labelled source
object `{"file", "kind", "label", "line"}` plus its effects object or
`"unknown"`; entries dedup by the canonical (source, effects) pair and
a loser secret bit never makes the winner `contains-secret`. A
spelling-collision row (two segment lists with one spelling, including
the empty-key row against the root entry) reports both winner and loser
effects `"unknown"`, because the spelling-keyed map cannot prove which
segment list a record belongs to. There is no fifth effect and no
`[]`-wildcard enumeration.

## 3. The no-drop invariant and the membrane

A value carrying `contains-secret` crosses a **serialisation or
materialisation boundary** only as a redacted value. The effect record
makes the check possible without a profile at hand: the boundary checks
the record.

- **Precedence:** on a disagreement between the effect record and the
  membrane state, the effect wins and the operation **refuses**
  (fail closed). The operation never proceeds on one side's say-so.
- **L-P36 stays the membrane:** no generic serializer accepts an
  unredacted evaluated tree; no materialised payload exporter accepts
  one; a redacted tree is byte-identical through `Serialize` and
  `value_to_json`. L-P45 adds the record-based check; it does not create
  a second door.
- **No silent drop:** a surface that carries effects states so; a path
  the recorder did not cover is `"unknown"`, never an empty claim. A
  surface that cannot represent an unknown record must not present it as
  an empty claim.

## 4. Surfaces

### 4.1 `inspect --path`

The inspect report carries an `effects` object:

```json
{
  "effects": {
    "set": ["reads-env", "contains-secret"],
    "reads-env": ["PORT"],
    "contains-secret": [],
    "came-from-include": [],
    "came-from-profile": []
  }
}
```

A covered path with no effects carries an empty `set` (a positive
claim). A path the recorder did not cover carries the string
`"unknown"`. The report's `value` is redacted; if the record says
`contains-secret` and the value is not redacted, the command refuses
with **E053** and exits nonzero. The message names the path. A surface
that can represent `"unknown"` (inspect, `why`, the receipt) reports it.

A simulation report marks `simulated: true` and introduces no fifth
effect; its effects are the document evaluation's effects under the mock
closure.

### 4.2 `why`

`why` carries the winner's `effects` and a `losers` array. Each loser
object is the L-P21 source (`kind`, `file`, `line`, `label`) plus its
`effects`: an object for a profile/base loser, the string `"unknown"`
for an include loser (or any unresolvable loser). The merged value is
never tainted by a loser.

### 4.3 The receipt

The L-T06 v2 receipt carries the result's effect set under `effects`
(`spec/tool-result-envelope.md` §1.1). A missing recorder is the
string `"unknown"`, never an empty claim.

### 4.4 The hashed canonical form

The content hash excludes effects by design: the address is the same
for the same canonical bytes regardless of profile or include, so
provenance cannot move the address. A consumer that checks only the
hash gets identity, not provenance; the receipt must travel with it.
This exclusion is a contract, not an omission.

## 5. Budget

The effect map reuses L-P21's `MAX_PROVENANCE_BYTES` (8 MiB) and
`MAX_EFFECT_PATHS` (65,536). Each record is a fixed four-bit mask plus
bounded labels (4,096 bytes each, 64 per detail list); retained
path/detail bytes are charged, and a detail list that hits its bound
marks the record unknown. At either cap the map reports truncation, and
truncation means `"unknown"` for the affected paths, never a partial
set presented as complete.

## 6. Diagnostic

**E053** is the effect-boundary refusal: a value carrying
`contains-secret` was about to cross a boundary unredacted. An unknown
effect record is reported as `"unknown"` by inspect, `why`, and the
receipt; no shipped surface refuses solely because a record is unknown.
Messages name the path and the rule, never a value. A trace receipt
carries no evaluated-result effects: its payload is a recorded debug
walk, not a document result (`spec/tool-result-envelope.md` §1.1). `--resilient`
never relaxes an effect refusal. The code is allocated at
implementation and never reused.

## 7. Out of scope

No `Value` type change, no evaluation-time effect channel, no merge
semantics change, no new wire format, no sandbox change, no change to
the hashed canonical form's bytes. The sandbox (L-P28) consumes this
record; it is not part of this spec's implementation.
