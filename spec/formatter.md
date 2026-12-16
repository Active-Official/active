# ACTIVE Production Formatter (C-040/C-041)

The formatter is deterministic source-to-source normalization: parse
(without includes resolution, without evaluation) then re-emit in a
canonical layout. It never evaluates, never heals, and never touches
the value tree — formatting cannot change what a document means.

## 1. Styles

**Line endings (LANG-H-008).** Formatter output is LF-only on every
platform. CRLF input is accepted and normalized: the parser folds CRLF to
LF, and the formatter never re-emits a carriage return outside string
content (where it is escaped). A CRLF file is therefore not canonical, so
`--check` reports it as needing reformatting (`would reformat:`, exit 1)
until it is formatted once. This is deterministic and intentional: one
document has one canonical byte sequence, and a Windows checkout does not
produce a different one.

- **Indent** (default per P-040's human-indented default): `key:`
  headers with two-space indentation, `key = value` leaves. Empty
  tables emit as `key = {}` (a bodyless block is inexpressible
  otherwise).
- **Brace** (`--style brace`): `[name]` headers at top level,
  `key { … }` nested blocks, `key = value` pairs.
- **Preserve** (`--style preserve`): re-emit in the source's
  predominant style, canonical layout within. Mixed-style documents
  normalize to whichever style holds the majority of table blocks.

Canonical layout hoists root scalars above tables in both styles (required
for brace style by the block rules, applied to indent style for uniformity);
inside a block the original order is preserved. `active eval` JSON key order
follows the formatted order (LANG-D-003).

Guarantees (tested, spec/dual-syntax.md §8): idempotence
(`fmt(fmt(d)) == fmt(d)`), byte-for-byte round-trip of canonical
documents, comment/annotation/semantic-block survival in every mode,
and cross-style tree equality (both styles parse to the same IR).

A reference is re-emitted as the dotted path of the node it names
(`a.port == b.port`), written relative to the table body that contains it
(`is_prod` inside `[flags]`, `x.port` inside `[deeper]`) when that shorter
form resolves back to the same node. Two tables with the same leaf name
therefore stay distinct, and formatting never changes the evaluated value
of an expression: a path that a nearer table shadows, or that names the
enclosing table itself (which resolution refuses as a cycle), is not
emitted; the target's expression is inlined instead. A reference to a node
with no addressable name also inlines. Every written form resolves to the
node the source resolved to.

`format` is the display form. `fmt::try_format` is the fail-closed entry:
it returns an error when a reference has no renderable form (a graph the
parser never builds) or when the formatter's own output does not re-parse.
Every surface that writes text - `active fmt --write`/`--check`, the
`active-fmt` binary, LSP formatting edits, and the FFI formatter - uses
`try_format`, so a refusal is reported and nothing is written.

Idempotence is implemented as a fixed-point guarantee: comment attachment is
scored by source position (spec/dual-syntax.md section 7.2), so a comment whose
canonical position differs from where it was written can attach elsewhere after
one rewrite. `format` therefore re-parses and re-formats its own output until it
stops changing (at most sixteen passes) and returns that result, which makes
`format(parse(out)) == out` hold by construction without changing the attachment
rules. An already-canonical document costs one extra parse and format pass.

## 2. `ACTIVE fmt` contract

```
ACTIVE fmt [--style brace|indent|preserve] [--write] [--check] <file>...
```

The `active fmt` subcommand and the standalone `active-fmt` binary expose the
same flags (`--style brace|indent|preserve`, `--write`, `--check`);
`--bracketed` / `--indented` are accepted as aliases for `--style brace` /
`--style indent`.

At least one file is required; an empty file list is an error
(never a silent clean bill). The default style is `indent`.

- **Stdout mode** (default, exactly one file): print the formatted
  document to stdout. Multiple files without `--write`/`--check`
  are an error — concatenated outputs would be ambiguous.
- **`--write`**: rewrite each file in place with its formatted form.
  Prints `formatted <file>` per rewritten file. Files already
  canonical are left untouched (mtime preserved).
- **`--check`**: write nothing. Print `would reformat: <file>` per
  file whose canonical form differs, and exit 1 if any differ (0
  when all are clean). This is the CI mode.
- **CI gate:** `.github/workflows/ci.yml` job `active-fmt-check`
  builds the CLI and runs `--check` over the canonical corpora in
  `tests/fmt/brace/` (style `brace`) and `tests/fmt/indent/`
  (style `indent`). Regenerate a corpus with
  `active fmt --style <style> --write tests/fmt/<style>/*.active`.
  The showcase documents under `examples/` are authored teaching
  material (aligned columns, section blank lines) and sit outside
  the gate.
- `--write` and `--check` together are an error (contradictory).
- Exit codes: `0` = clean / written; `1` = differences found
  (`--check`), parse errors, I/O errors, a refused format, or flag misuse.
  Parse errors report diagnostics like `ACTIVE check` and abort before any
  write — a file that does not parse is never reformatted, and when
  several files are given, files before the failure keep their
  results (writes already done stay done). A refusal (a reference with no
  renderable form, or an output that would not re-parse) likewise writes
  nothing for that file.
- Formatting parses with includes **unresolved**
  (`resolve_includes = false`): the composition structure of the
  input survives byte-for-byte in intent (include statements stay
  where they are). Healing repairs do not run — fmt uses strict
  parse options, so a file needing repair fails instead.

## 3. `active-fmt` binary parity

The standalone `active-fmt` binary keeps its single-file behavior
and gains `--check` with identical semantics (no writes, names
differing files, exit 1 on differences). `--write` keeps working.

## 4. LSP readiness (C-043 consumes this)

`active_core::fmt::format(&Module, Style)` plus `Style::Preserve`
detection is the whole API the language server needs for format-on-
save and range-formatting-later: parse (recovering, so broken files
still produce a tree), format, apply as a full-document edit. No
formatter changes are expected for LSP work.

## 5. Schema re-emission (LANG-G-024)

A schema block is metadata, not data: the parser detaches it from the value
tree (spec/grammar.md §2.10), so the formatter re-emits it from the schema
tree rather than from the value fields. The placement is canonical:

- the root schema leads the document, before profiles and the root body;
- a nested schema leads its table's body, before `depends_on` and the keys
  it constrains (the tree is found by dotted path);
- a `Table { ... }` inside a type expression stays inline in that
  expression (`server = Table { host = String }`), recursively.

Indent style writes `schema:` with an indented body; brace style writes
`schema { ... }`. A closed schema leads its body with `closed = true`, and
the evolution metadata (`version`, `min_reader`, `min_writer`) follows;
entries keep source order because the schema tree preserves it. An empty
schema emits inline as `schema = {}` in every style, since indentation
style cannot express a bodyless block.

A data field literally named `schema` is never re-emitted as a block: every
table-valued form of that key is schema syntax (spec/grammar.md §2.10), so
emitting a block would turn data into metadata on the next parse. Only an
alias is possible there, and the alias name re-parses as data. This rule
keeps the formatter's fixed point honest: formatting a schema-bearing
document twice is a no-op and evaluation before and after is byte-identical.

## 6. Views (L-P56)

The **human view** is the formatter projection of the source and nothing
else: a strict parse followed by `try_format(module, style)`. The default
style is `Preserve`, which re-emits the source's predominant style; `brace`
and `indent` request that style explicitly. Comments, trivia, authored
order and inline tables are preserved as the formatter preserves them, and
include statements stay unresolved - a human view never reads an included
file and never merges one.

The human view does not evaluate. It carries no evaluated value, no
metadata and no redaction of its rendered source; an authored
`secret(...)` locator is source text and remains as written. Diagnostic
file and message text is redacted at the command boundary, never inside
the view bytes.

A source whose parse applied healing is refused. `try_format` returns
`HealingRequired` and the command exits 1 with the healing diagnostics;
the repair is never silently baked into human output. Human rendering is
therefore fail-closed.

The three views (human here, the agent wrapper in
`spec/converters.md` §1/§4, and the machine image in
`spec/tool-result-envelope.md`) are projections of one source and never
change evaluation. Every rendered view counts against `max_view_bytes`
(`spec/budgets.md` §2f), and a human `--check` compares the exact input
bytes with the rendered bytes, final LF included, with no newline, BOM or
trailing-whitespace normalisation: exit 0 only when they are already
byte-identical.