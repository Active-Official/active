//! Analysis backend for the Active language server (C-043/044/045,
//! spec/lsp.md): document model plus hover, definition, references,
//! rename, completions, diagnostics, inlay hints, code actions, and
//! semantic tokens over active-core.
//!
//! Conventions: positions are 0-based LSP line/UTF-16 character;
//! core spans are 1-based character columns. Conversions are exact
//! through UTF-16 helpers. Every handler is total:
//! unresolvable positions yield empty success, never errors. Secret
//! values render redacted in every response (C-036).

use std::collections::HashMap;

use active_core::{
    lint, parse_recovering, parse_text_recovering_with_file, secret::SecretProfile, AnnotationKind,
    Diagnostic, Engine, Module, Node, NodeId, ParseOptions, RepairKind, Severity, Value,
};
use lsp_types::{
    CodeAction, CodeActionKind, CompletionItem, CompletionItemKind, Hover, HoverContents,
    InlayHint, InlayHintKind, Location, MarkupContent, MarkupKind, Position, Range,
    SymbolInformation, SymbolKind, TextEdit, Url, WorkspaceEdit,
};
use serde_json::Value as JsonValue;

/// One open document: parsed module plus resilient evaluation.
/// `version` and the diagnostic lists feed C-044 publishing; kept
/// populated from day one so the model never changes shape.
pub struct Doc {
    pub uri: Url,
    pub text: String,
    /// Document version from the client, used by the didChange handler to
    /// ignore out-of-order older versions (LANG-G-017).
    pub version: i32,
    pub module: Module,
    /// Parse diagnostics: published by C-044 on open/change.
    #[allow(dead_code)]
    pub parse_diags: Vec<Diagnostic>,
    pub value: Option<Value>,
    /// Runtime secret seeds from the evaluation that produced `value`:
    /// material node text that may not appear in the tree (a
    /// `let`-bound computed secret). Hover seeds its redactor with
    /// these so a copy redacts.
    pub value_seeds: active_core::secret::SecretRedactor,
    /// Evaluation diagnostics (resilient): published by C-044.
    #[allow(dead_code)]
    pub eval_diags: Vec<Diagnostic>,
    pub lint_diags: Vec<Diagnostic>,
    /// L-P28 B4: this Doc came from an `InputClosure`. Handlers that
    /// would re-parse with a host file context or look up relative
    /// include stamps must not touch the disk.
    pub sandboxed: bool,
    /// Incremental memo (PROPOSAL §2.3, PE.003): reuses the evaluated
    /// tree when the fingerprint is unchanged. The token covers
    /// (resilient, profile, budget, materialise, mode) plus per-node
    /// structural hashes, so an untouched document re-analyzes as a
    /// microsecond cache hit while any flag or content change clears
    /// the store first. `#[allow(dead_code)]` because the field is
    /// threaded cross-crate (main.rs carries it across didChange).
    #[allow(dead_code)]
    pub memo: active_core::IncrementalMemo,
}

/// Parse buffer text, resolving includes against the file's own
/// directory for `file://` URIs (spec/lsp.md §1). Untitled or
/// unparseable-decision inputs parse hermetically instead.
/// `memo` carries the previous revision's incremental store: an
/// unchanged document reuses its evaluated tree (microsecond hit)
/// instead of re-walking the arena.
pub fn open_doc(
    uri: Url,
    text: String,
    version: i32,
    memo: Option<active_core::IncrementalMemo>,
) -> Doc {
    open_doc_with_budget(uri, text, version, memo, active_core::Budget::strict())
}

/// [`open_doc`] with a caller-selected evaluation budget. The server
/// always uses the strict preset; benchmarks use the canonical wall
/// bound so CodSpeed instrumentation cannot trip the 100 ms clock and
/// turn the measured document into a failed evaluation.
pub fn open_doc_with_budget(
    uri: Url,
    text: String,
    version: i32,
    memo: Option<active_core::IncrementalMemo>,
    budget: active_core::Budget,
) -> Doc {
    open_doc_impl(uri, text, version, memo, budget, 0)
}

/// [`open_doc_with_budget`] with an explicit parse wall-clock budget.
///
/// Property and benchmark tests assert analysis behavior, not parse
/// speed; a loaded CI runner can exceed the 100 ms default on a tiny
/// generated document (E029) even though the shipped default is correct.
/// `0` keeps the default. The server never calls this with a raised
/// value.
pub fn open_doc_with_parse_wall(
    uri: Url,
    text: String,
    version: i32,
    memo: Option<active_core::IncrementalMemo>,
    budget: active_core::Budget,
    parse_wall_ms: u64,
) -> Doc {
    open_doc_impl(uri, text, version, memo, budget, parse_wall_ms)
}

fn open_doc_impl(
    uri: Url,
    text: String,
    version: i32,
    memo: Option<active_core::IncrementalMemo>,
    budget: active_core::Budget,
    parse_wall_ms: u64,
) -> Doc {
    let file_options = ParseOptions {
        enable_includes: true,
        max_wall_ms: parse_wall_ms,
        ..Default::default()
    };
    // A non-file buffer has no directory to resolve against: record
    // include statements (the formatter reprints them) but never read
    // the server's working directory.
    let memory_options = ParseOptions {
        enable_includes: true,
        resolve_includes: false,
        max_wall_ms: parse_wall_ms,
        ..Default::default()
    };
    let (module, parse_diags) = match uri.to_file_path() {
        // File context is preserved on every path — including the
        // error path — so includes never fall back to resolving from
        // the server's working directory.
        Ok(path) => parse_text_recovering_with_file(&text, uri.as_str(), file_options, &path),
        Err(_) => {
            let (module, diags) = parse_recovering(&text, uri.as_str(), memory_options);
            (module, diags)
        }
    };
    let mut memo = memo.unwrap_or_default();
    // Analysis is hermetic and budgeted (spec/lsp.md §1, LSP.012):
    // the server never reads ambient environment values and every
    // evaluation fails closed on the strict preset. A trip surfaces
    // as the normal X00x diagnostic instead of a hung editor.
    let mut engine = Engine::hermetic();
    engine.budget = budget;
    let (value, eval_diags, value_seeds) =
        match engine.evaluate_incremental_with_seeds(&module, &mut memo) {
            Ok((v, d, seeds)) => (Some(v), d, seeds),
            // Hard evaluation failures (cycles, budgets, validation in
            // strict mode) still publish: the error becomes one
            // diagnostic alongside the module's own records, so
            // open/change handlers surface everything (C-044).
            // Messages are secret-safe by the C-036 audit.
            Err(e) => {
                let mut diags = vec![Diagnostic {
                    severity: Severity::Error,
                    code: e.code().to_string(),
                    message: e.to_string(),
                    path: None,
                    span: e.span().cloned(),
                    repair: None,
                    confidence: 1.0,
                    file: e.file().map(str::to_string),
                }];
                diags.extend(module.diagnostics.iter().cloned());
                diags.extend(module.healing.iter().cloned());
                (None, diags, active_core::secret::SecretRedactor::new())
            }
        };
    let lint_diags = lint(&module);
    Doc {
        uri,
        text,
        version,
        module,
        parse_diags,
        value,
        value_seeds,
        eval_diags,
        lint_diags,
        sandboxed: false,
        memo,
    }
}

/// Local file path backing a document, when it has one.
/// (C-044 incremental sync consumes `version`; kept here so the
/// document model never changes shape.)
#[allow(dead_code)]
pub struct DocVersion(pub i32);

// ------------------------------------------------------------------
// Positions and spans.
//
// Columns cross three frames: core spans are 1-based character
// columns, LSP uses 0-based UTF-16 code units. Every conversion
// below is explicit; non-ASCII documents are covered by tests.
// ------------------------------------------------------------------

/// UTF-16 code units in a string (LSP character units).
fn utf16_len(s: &str) -> u32 {
    s.encode_utf16().count() as u32
}

/// LSP content width of a `\n`-split line: LSP line positions
/// exclude the terminator, so a trailing carriage return (CRLF
/// documents) never counts toward columns or edit ranges.
fn line_content_width(line: &str) -> u32 {
    utf16_len(line.strip_suffix('\r').unwrap_or(line))
}

/// 0-based character index → UTF-16 column within one line.
fn char_to_utf16(line: &str, char_idx: usize) -> u32 {
    let mut units = 0u32;
    for (i, c) in line.chars().enumerate() {
        if i >= char_idx {
            break;
        }
        units += c.len_utf16() as u32;
    }
    units
}

/// UTF-16 column → 0-based character index, clamped to the line end
/// and snapped back to a character boundary (a cursor landing inside
/// a surrogate pair resolves to that character's start).
fn utf16_to_char(line: &str, col: u32) -> usize {
    let mut units = 0u32;
    for (i, c) in line.chars().enumerate() {
        let width = c.len_utf16() as u32;
        if units + width > col {
            return i;
        }
        units += width;
    }
    line.chars().count()
}

/// Byte offset of a 0-based (line, UTF-16 character).
pub fn offset_of(text: &str, line: u32, character: u32) -> usize {
    let mut offset = 0usize;
    for (i, l) in text.split('\n').enumerate() {
        if i as u32 == line {
            let char_idx = utf16_to_char(l, character);
            let mut byte = 0usize;
            for (j, c) in l.chars().enumerate() {
                if j >= char_idx {
                    break;
                }
                byte += c.len_utf8();
            }
            return offset + byte.min(l.len());
        }
        offset += l.len() + 1;
    }
    text.len()
}

/// 0-based LSP position of a byte offset (always a character
/// boundary at every call site: searches advance by whole
/// characters, scanners respect quotes and escapes).
pub fn position_of(text: &str, offset: usize) -> Position {
    let offset = offset.min(text.len());
    let mut line = 0u32;
    let mut start = 0usize;
    for l in text.split('\n') {
        if start + l.len() >= offset {
            let chars = l
                .get(..offset - start)
                .map(|p| p.chars().count())
                .unwrap_or(0);
            return Position {
                line,
                character: char_to_utf16(l, chars),
            };
        }
        start += l.len() + 1;
        line += 1;
    }
    Position { line, character: 0 }
}

/// Core 1-based span → LSP range.
pub fn range_of_span(text: &str, span: &active_core::diag::Span) -> Range {
    Range {
        start: core_to_lsp(text, span.line, span.column),
        end: core_to_lsp(text, span.end_line, span.end_column),
    }
}

/// Precomputed line starts for a document, so converting many diagnostics
/// is linear in the diagnostics instead of quadratic in the text:
/// `core_to_lsp` used to `split('\n').collect()` per position, which cost
/// ~2.8 s to publish 20k duplicate-key warnings on a 120 KB buffer.
pub(crate) struct LineIndex<'a> {
    text: &'a str,
    /// Byte offset of each line's first character (line 0 first).
    starts: Vec<usize>,
}

impl<'a> LineIndex<'a> {
    pub(crate) fn new(text: &'a str) -> Self {
        Self {
            text,
            starts: line_starts(text),
        }
    }

    pub(crate) fn position(&self, line_1: u32, col_1: u32) -> Position {
        position_in(self.text, &self.starts, line_1, col_1)
    }
}

/// Byte offset of each line's first character. Bulk callers cache this per
/// file so many diagnostics cost one pass over the text.
pub(crate) fn line_starts(text: &str) -> Vec<usize> {
    #[cfg(test)]
    LINE_INDEX_BUILDS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut starts = Vec::with_capacity(text.len() / 24 + 1);
    starts.push(0);
    for (offset, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(offset + 1);
        }
    }
    starts
}

/// Builds of the per-file line index, counted only under `cfg(test)`.
///
/// The LANG-C-005 follow-up is "one line index per file, not per
/// diagnostic"; a count proves that deterministically, where a wall-clock
/// ratio flakes on a loaded runner (it did, in the 2026-11-17 gate run).
#[cfg(test)]
static LINE_INDEX_BUILDS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
mod linearity_tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn publishing_many_diagnostics_builds_one_line_index() {
        // 20k duplicate keys heal to W011 warnings, capped at 1024 records
        // plus the single W014 truncation notice (parser contract: the
        // notice takes the slot just trimmed, so the published list is at
        // most cap + 1). The text is what made the old conversion
        // quadratic: it re-split the whole buffer per diagnostic (~2.8 s
        // before the index). The index build count is the invariant; no
        // clock is involved.
        let mut src = String::new();
        for _ in 0..20_000 {
            src.push_str("k = 1\n");
        }
        // A real file path: on Windows the literal `file:///many-...` URI
        // has no drive letter, so `to_file_path()` fails and the memory
        // parse path runs with a different cap accounting. Building the
        // URI from a temp path exercises the same path on every platform.
        let uri = Url::from_file_path(std::env::temp_dir().join("many-diagnostics.active"))
            .expect("file uri");
        let doc = open_doc(uri, src, 1, None);
        LINE_INDEX_BUILDS.store(0, Ordering::SeqCst);
        let groups = diagnostics_by_file(&doc, &|_: &str| None);
        let builds = LINE_INDEX_BUILDS.load(Ordering::SeqCst);
        let published: usize = groups.iter().map(|(_, diags)| diags.len()).sum();
        assert!(
            (1_000..=1_025).contains(&published),
            "duplicates must publish up to the diagnostic cap plus one truncation \
             notice, got {published}"
        );
        assert_eq!(
            builds, 1,
            "one line index per file: a per-diagnostic rebuild is the quadratic regression"
        );
        // The published ranges still point at real lines in the buffer.
        let first = groups
            .iter()
            .flat_map(|(_, diags)| diags.iter())
            .next()
            .expect("at least one diagnostic");
        assert!(first.range.start.line < 20_000, "{:?}", first.range);
    }
}

/// Core 1-based (line, char column) -> LSP position. Out-of-range
/// lines/columns clamp to the document (spans from recovering parses can
/// point past truncated text).
pub(crate) fn position_in(text: &str, starts: &[usize], line_1: u32, col_1: u32) -> Position {
    let line_0 = line_1
        .saturating_sub(1)
        .min(starts.len().saturating_sub(1) as u32);
    let start = starts[line_0 as usize];
    let end = starts
        .get(line_0 as usize + 1)
        .copied()
        .unwrap_or(text.len());
    let raw = &text[start..end];
    let line_text = raw.strip_suffix('\n').unwrap_or(raw);
    let char_idx = (col_1.saturating_sub(1) as usize).min(line_text.chars().count());
    Position {
        line: line_0,
        character: char_to_utf16(line_text, char_idx),
    }
}

pub(crate) fn range_in(text: &str, starts: &[usize], span: &active_core::diag::Span) -> Range {
    Range {
        start: position_in(text, starts, span.line, span.column),
        end: position_in(text, starts, span.end_line, span.end_column),
    }
}

/// Core 1-based (line, char column) -> LSP position via a one-shot index.
/// Single-shot callers use this; bulk conversion builds a [`LineIndex`]
/// once and calls `position` directly.
fn core_to_lsp(text: &str, line_1: u32, col_1: u32) -> Position {
    LineIndex::new(text).position(line_1, col_1)
}

/// Identifier characters for symbol lookup.
fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Identifier under a 0-based cursor (UTF-16 column), with its
/// 0-based UTF-16 column span. Operates on characters throughout.
pub fn word_at(text: &str, line: u32, character: u32) -> Option<(String, u32, u32)> {
    let line_text = text.split('\n').nth(line as usize)?;
    let chars: Vec<char> = line_text.chars().collect();
    let mut col = utf16_to_char(line_text, character).min(chars.len());
    // A cursor just past a word (or on punctuation) steps back onto
    // the word when possible, like editors do.
    if col > 0 && (col >= chars.len() || !is_word_char(chars[col])) {
        if !is_word_char(chars[col - 1]) {
            return None;
        }
        col -= 1;
    }
    if col >= chars.len() || !is_word_char(chars[col]) {
        return None;
    }
    let mut start = col;
    while start > 0 && is_word_char(chars[start - 1]) {
        start -= 1;
    }
    let mut end = col;
    while end < chars.len() && is_word_char(chars[end]) {
        end += 1;
    }
    let start_u16 = char_to_utf16(line_text, start);
    let end_u16 = char_to_utf16(line_text, end);
    let text: String = chars[start..end].iter().collect();
    Some((text, start_u16, end_u16))
}

/// Source range of a defining name on a 1-based line: the first
/// post-indent occurrence with identifier boundaries. Statement
/// heads are single-line by grammar, so the key always starts its
/// line (after `[` for headers). Keys are identifiers (ASCII), so
/// byte search is exact; emitted columns are UTF-16.
pub fn key_range_on_line(text: &str, line_1based: u32, key: &str) -> Option<Range> {
    key_range_on_line_before(text, line_1based, key, usize::MAX, true)
}

/// Same, but only occurrences ending at or before `max_end_char`
/// (0-based character count) qualify, and the *last* qualifier wins:
/// the key immediately precedes its value, so anchoring on the value
/// span's start disambiguates same-line duplicates (inline tables
/// like `[{p = 1}, {p = 2}]`). With no qualifier the first match
/// wins, preserving the unanchored contract.
fn key_range_on_line_before(
    text: &str,
    line_1based: u32,
    key: &str,
    max_end_char: usize,
    first_wins: bool,
) -> Option<Range> {
    let line_text = text.split('\n').nth(line_1based.checked_sub(1)? as usize)?;
    let indent = line_text.len() - line_text.trim_start().len();
    let mut search_from = indent;
    let mut found = None;
    while let Some(rel) = line_text[search_from..].find(key) {
        let start = search_from + rel;
        let after = start + key.len();
        let boundary = line_text
            .as_bytes()
            .get(after)
            .is_none_or(|c| !is_word_char(*c as char));
        if boundary {
            // Byte offsets here are character offsets: everything up
            // to and including the ASCII key is single-byte.
            let start_char = line_text[..start].chars().count();
            let end_char = start_char + key.chars().count();
            if end_char <= max_end_char {
                found = Some(Range {
                    start: Position {
                        line: line_1based.saturating_sub(1),
                        character: char_to_utf16(line_text, start_char),
                    },
                    end: Position {
                        line: line_1based.saturating_sub(1),
                        character: char_to_utf16(line_text, end_char),
                    },
                });
                if first_wins {
                    return found;
                }
            }
        }
        search_from = start + 1;
    }
    found
}

// ------------------------------------------------------------------
// Symbols: definition targets.
// ------------------------------------------------------------------

/// A resolvable symbol: a `let` binding or a table key.
#[derive(Debug, Clone)]
pub enum Target {
    Let { name: String, node: NodeId },
    Key { path: String, node: NodeId },
}

/// A brace token mark: (start, end, is_open) in 1-based character
/// coordinates for lexical scope-boundary detection.
type BraceMark = ((u32, u32), (u32, u32), bool);

/// A table scope derived from node spans: header start through the
/// deepest descendant end, at (line, column) precision. Mirrors
/// evaluator name resolution (siblings, then outer scopes, then
/// `let` bindings). Column precision matters: same-line sibling
/// blocks (`server { host = "a" } client { host = "b" }`) overlap in
/// lines but not in columns. Profile bodies are separate arena
/// trees and resolve as document scope — an approximation documented
/// in spec/lsp.md.
struct Scope {
    node: NodeId,
    path: String,
    depth: usize,
    start_line: u32,
    start_col: u32,
    end_line: u32,
    end_col: u32,
}

/// Whether a node belongs to this document: unstamped nodes do;
/// stamped nodes must match the document's own file. Includes merge
/// into one module with lifted spans that share the line space, so
/// file identity — not position — separates their scopes and values.
fn node_in_doc(doc: &Doc, id: NodeId) -> bool {
    match (doc.uri.to_file_path().ok(), doc.module.node_files.get(&id)) {
        (_, None) => true,
        (Some(main), Some(stamped)) => stamped == &main.to_string_lossy().into_owned(),
        (None, Some(stamped)) => stamped == doc.uri.as_str(),
    }
}

/// All table scopes with computed extents. The root clamps to line 1
/// so leading comments and gaps still resolve. Scopes from other
/// files (includes merged into this module, whose lifted spans share
/// the line space) are excluded: the cursor lives in this document,
/// and an overlapping line number in an included file must never
/// capture resolution. Nodes without a file stamp belong to this
/// document.
fn scopes(doc: &Doc) -> Vec<Scope> {
    let module = &doc.module;
    let mut out = Vec::new();
    let Some(root) = module.root else {
        return out;
    };
    // (node, path, depth); extents computed bottom-up after the walk.
    let mut order: Vec<(NodeId, String, usize)> = Vec::new();
    let mut stack = vec![(root, String::new(), 0usize)];
    while let Some((id, path, depth)) = stack.pop() {
        if !node_in_doc(doc, id) {
            continue;
        }
        if let Some(Node::Table { fields }) = module.get(id) {
            order.push((id, path.clone(), depth));
            let mut nested: Vec<_> = fields.iter().collect();
            nested.reverse();
            for (key, child) in nested {
                if matches!(module.get(*child), Some(Node::Table { .. })) {
                    let child_path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    stack.push((*child, child_path, depth + 1));
                }
            }
        }
    }
    // End positions bottom-up: a scope ends at its deepest
    // descendant's end. Other-file children never extend an extent:
    // their lifted spans live in this document's line space but
    // describe other text.
    let mut ends: HashMap<NodeId, (u32, u32)> = HashMap::new();
    for (id, _, _) in order.iter().rev() {
        let mut end = module
            .node_spans
            .get(id)
            .map(|s| (s.end_line, s.end_column))
            .unwrap_or((1, 1));
        if let Some(Node::Table { fields }) = module.get(*id) {
            for child in fields.values() {
                if !node_in_doc(doc, *child) {
                    continue;
                }
                end = end.max(
                    ends.get(child)
                        .copied()
                        .or_else(|| {
                            module
                                .node_spans
                                .get(child)
                                .map(|s| (s.end_line, s.end_column))
                        })
                        .unwrap_or(end),
                );
            }
        }
        ends.insert(*id, end);
    }
    for (id, path, depth) in order {
        let (start_line, start_col) = if depth == 0 {
            // The root clamps to the document start so leading
            // comments and gaps still resolve.
            (1, 1)
        } else {
            module
                .node_spans
                .get(&id)
                .map(|s| (s.line, s.column))
                .unwrap_or((1, 1))
        };
        let (end_line, end_col) = *ends.get(&id).unwrap_or(&(start_line, start_col));
        out.push(Scope {
            node: id,
            path,
            depth,
            start_line,
            start_col,
            end_line,
            end_col,
        });
    }
    // Lexical extension: a scope runs to its table's lexical
    // boundary, so fresh lines inside an open table — including
    // empty tables — still resolve and complete in that table.
    // Brace tables (`server { … }`) end at the matching close brace
    // (depth-counted over the lexer stream from the table's own
    // `{`); header tables (`[server]`, `server:`) run until the next
    // scope at their own depth or shallower begins, or the document
    // end. The root spans the whole document; deeper scopes never
    // bound their parents. (Overreach note: a dedented trailing key
    // after an indent-style block still falls inside the extended
    // scope — name resolution falls through to the outer scope
    // correctly, so only the completion source may differ. Documented
    // in spec/lsp.md §4.)
    let mut starts: Vec<((u32, u32), usize)> = out
        .iter()
        .map(|s| ((s.start_line, s.start_col), s.depth))
        .collect();
    starts.sort();
    let mut braces: Vec<BraceMark> = Vec::new();
    {
        use active_core::parser::TokenKind as K;
        let mut lexer = active_core::parser::Lexer::new(&doc.text);
        for tok in lexer.tokenize().tokens {
            match tok.kind {
                K::LBrace => braces.push(((tok.line, tok.col), (tok.end_line, tok.end_col), true)),
                K::RBrace => {
                    braces.push(((tok.line, tok.col), (tok.end_line, tok.end_col), false));
                }
                _ => {}
            }
        }
    }
    for scope in &mut out {
        if scope.depth == 0 {
            scope.end_line = u32::MAX;
            scope.end_col = u32::MAX;
            continue;
        }
        let start = (scope.start_line, scope.start_col);
        let bound = starts
            .iter()
            .find(|(s, d)| *s > start && *d <= scope.depth && *d > 0)
            .map(|(s, _)| *s);
        // The table's own `{`, if brace-style. Inline tables span
        // their opening brace, so a brace exactly AT the scope start
        // is the table's own; statement tables take the brace on the
        // name's own line past the name end (the grammar requires it
        // there). Anything later opens a nested block, not this
        // table — header tables (`[server]`, `server:`) match
        // nothing here.
        let name_len = scope
            .path
            .rsplit('.')
            .next()
            .map(|s| s.chars().count())
            .unwrap_or(0) as u32;
        let name_end = (scope.start_line, scope.start_col + name_len);
        let own_open = braces.iter().find(|(pos, _, is_open)| {
            *is_open && (*pos == start || (*pos >= name_end && pos.0 == scope.start_line))
        });
        let mut end = (scope.end_line, scope.end_col);
        // Header-style fallback extent: the line before the next
        // scope, or the document end. Brace tables with no matching
        // close (broken input) degrade to this rather than losing
        // their trailing lines.
        let header_ext = match bound {
            Some(limit) => {
                if limit.1 > 1 {
                    (limit.0, limit.1 - 1)
                } else if limit.0 > 1 {
                    (limit.0 - 1, u32::MAX)
                } else {
                    start
                }
            }
            None => (u32::MAX, u32::MAX),
        };
        match own_open {
            // Brace-style, with its `{` before any following scope:
            // close at the depth-matched `}` (never crossing into
            // the next scope's braces on broken input).
            Some((open_pos, _, _)) if bound.is_none_or(|limit| *open_pos < limit) => {
                let mut brace_depth = 0u32;
                let mut closed = false;
                for (pos, epos, is_open) in &braces {
                    if *pos < *open_pos {
                        continue;
                    }
                    if bound.is_some_and(|limit| *pos >= limit) {
                        break;
                    }
                    if *is_open {
                        brace_depth += 1;
                    } else if brace_depth > 0 {
                        brace_depth -= 1;
                        if brace_depth == 0 {
                            end = end.max(*epos);
                            closed = true;
                            break;
                        }
                    }
                }
                if !closed {
                    end = end.max(header_ext);
                }
            }
            _ => {
                end = end.max(header_ext);
            }
        }
        (scope.end_line, scope.end_col) = end;
    }
    out
}

/// Resolve the identifier under the cursor: innermost containing
/// scope's fields first, then outer scopes, then `let` bindings —
/// the evaluator's own precedence (siblings before lets).
pub fn symbol_at(doc: &Doc, line: u32, character: u32) -> Option<(String, Target)> {
    let (word, start_u16, _) = word_at(&doc.text, line, character)?;
    // Words inside comments and string literals are not symbols: the
    // word must sit on a main-stream identifier token or an
    // interpolation reference. Without this, hover/definition — and
    // worse, rename — can be initiated from prose that merely
    // mentions a real name.
    if !on_ident_token(doc, line, start_u16, &word) {
        return None;
    }
    let cursor_line = line + 1;
    let cursor_col = doc
        .text
        .split('\n')
        .nth(line as usize)
        .map(|l| utf16_to_char(l, character) as u32 + 1)
        .unwrap_or(1);
    let mut containing: Vec<&Scope> = Vec::new();
    // Scopes computed per call: documents are small and calls are
    // user-paced; clarity over caching (revisit with C-055 data).
    let all = scopes(doc);
    for scope in &all {
        if (scope.start_line, scope.start_col) <= (cursor_line, cursor_col)
            && (cursor_line, cursor_col) <= (scope.end_line, scope.end_col)
        {
            containing.push(scope);
        }
    }
    // Innermost first; ties (identical extents) break by path for
    // determinism.
    containing.sort_by(|a, b| b.depth.cmp(&a.depth).then_with(|| a.path.cmp(&b.path)));
    for scope in containing {
        if let Some(Node::Table { fields }) = doc.module.get(scope.node) {
            if let Some(child) = fields.get(&word) {
                let path = if scope.path.is_empty() {
                    word.clone()
                } else {
                    format!("{}.{word}", scope.path)
                };
                return Some((word, Target::Key { path, node: *child }));
            }
        }
    }
    if let Some(node) = doc.module.bindings.get(&word) {
        return Some((
            word.clone(),
            Target::Let {
                name: word,
                node: *node,
            },
        ));
    }
    None
}

/// Whether the word starting at a 0-based UTF-16 column sits on a
/// real identifier: a main-stream `Ident` token with the same text,
/// or an interpolation reference (`Ref` node, sub-lexed by the
/// parser with source-rebased spans) whose target's leaf name
/// matches. Comments, string contents, numbers, and keywords fail.
fn on_ident_token(doc: &Doc, line: u32, start_u16: u32, word: &str) -> bool {
    let Some(line_text) = doc.text.split('\n').nth(line as usize) else {
        return false;
    };
    // 1-based (line, character column) of the word start.
    let target = (line + 1, utf16_to_char(line_text, start_u16) as u32 + 1);
    let mut lexer = active_core::parser::Lexer::new(&doc.text);
    let lexed = lexer.tokenize();
    for tok in &lexed.tokens {
        if !matches!(tok.kind, active_core::parser::TokenKind::Ident) || tok.text != word {
            continue;
        }
        if tok.line == target.0 && tok.col <= target.1 && target.1 < tok.end_col {
            return true;
        }
    }
    // Interpolation uses live outside the main token stream.
    let mut names: HashMap<NodeId, String> = HashMap::new();
    for (name, id) in &doc.module.bindings {
        names.insert(*id, name.clone());
    }
    for (id, path) in doc.module.value_paths() {
        names
            .entry(id)
            .or_insert_with(|| path.rsplit('.').next().unwrap_or(&path).to_string());
    }
    for (i, node) in doc.module.arena.iter().enumerate() {
        let Node::Ref(target_id) = node else {
            continue;
        };
        if names.get(target_id).is_none_or(|n| n != word) {
            continue;
        }
        if let Some(span) = doc.module.node_spans.get(&NodeId(i as u32)) {
            if span.line == target.0 && span.column <= target.1 && target.1 < span.end_column {
                return true;
            }
        }
    }
    false
}

/// Owning key (or binding) for a cursor on a literal value: the
/// smallest value-node span containing the position. Powers hover on
/// non-identifier positions (spec/lsp.md §2).
fn owner_at(doc: &Doc, line: u32, character: u32) -> Option<(String, NodeId)> {
    let cursor_line = line + 1;
    // Character-based cursor column for span comparison.
    let line_text = doc.text.split('\n').nth(line as usize)?;
    let cursor_char = {
        let mut units = 0u32;
        let mut idx = 0usize;
        for (i, c) in line_text.chars().enumerate() {
            if units >= character {
                idx = i;
                break;
            }
            units += c.len_utf16() as u32;
            idx = i + 1;
        }
        idx
    };
    // (node, path, span area): bindings plus every table value in
    // this document. Included-file nodes are excluded (as in
    // `scopes`): their lifted spans share the line space but describe
    // other text, and must never win over local values.
    let mut candidates: Vec<(NodeId, String, u64)> = Vec::new();
    let mut consider = |id: NodeId, path: String| {
        if !node_in_doc(doc, id) {
            return;
        }
        let span = match doc.module.node_spans.get(&id) {
            Some(span) => span,
            None => return,
        };
        // Containment in character space (multi-line spans included).
        let starts_before = span.line < cursor_line
            || (span.line == cursor_line && span.column.saturating_sub(1) as usize <= cursor_char);
        let ends_after = span.end_line > cursor_line
            || (span.end_line == cursor_line
                && (span.end_column.saturating_sub(1) as usize) >= cursor_char);
        if starts_before && ends_after {
            let area = (span.end_line - span.line) as u64 * 1_000_000
                + (span.end_column.saturating_sub(span.column)) as u64;
            candidates.push((id, path, area));
        }
    };
    for (name, id) in &doc.module.bindings {
        consider(*id, name.clone());
    }
    if let Some(root) = doc.module.root {
        let mut stack = vec![(root, String::new())];
        while let Some((id, path)) = stack.pop() {
            if let Some(Node::Table { fields }) = doc.module.get(id) {
                for (key, child) in fields {
                    let child_path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    consider(*child, child_path.clone());
                    stack.push((*child, child_path));
                }
            }
        }
    }
    candidates.sort_by_key(|a| a.2);
    candidates
        .into_iter()
        .next()
        .map(|(id, path, _)| (path, id))
}

/// Defining range for a target in the owning document's text.
fn def_range(doc: &Doc, target: &Target) -> Option<Range> {
    let (name, node) = match target {
        Target::Let { name, node } => (name.as_str(), *node),
        Target::Key { path, node } => (path.rsplit('.').next().unwrap_or(path), *node),
    };
    let span = doc.module.node_spans.get(&node)?;
    // Table spans cover the name token: anchor on the end (see
    // `definition_at`).
    let anchor_col = match doc.module.get(node) {
        Some(Node::Table { .. }) => span.end_column,
        _ => span.column,
    };
    let anchor = anchor_col.saturating_sub(1) as usize;
    key_range_on_line_before(&doc.text, span.line, name, anchor, false)
        .or_else(|| key_range_on_line(&doc.text, span.line, name))
}

// ------------------------------------------------------------------
// Cross-file text.
// ------------------------------------------------------------------

/// File-identity comparison for paths: exact, then filesystem
/// canonicalization (which resolves 8.3 short-names vs long names and the
/// on-disk casing on case-insensitive filesystems). No case-folding
/// shortcut: on a case-sensitive filesystem `Main.active` and
/// `main.active` are two different files, and conflating them attaches
/// the wrong buffer, version, and diagnostics (LANG-H-005). Unresolvable
/// paths fall back to string equality.
fn paths_equal(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => false,
    }
}

/// URI-identity comparison for published groups: same string, or
/// same file by `paths_equal`. Non-file URIs (untitled:) compare by
/// string only — there is no filesystem identity to consult.
pub fn same_uri(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let (Ok(ua), Ok(ub)) = (Url::parse(a), Url::parse(b)) else {
        return false;
    };
    match (ua.to_file_path(), ub.to_file_path()) {
        (Ok(pa), Ok(pb)) => paths_equal(&pa.to_string_lossy(), &pb.to_string_lossy()),
        _ => false,
    }
}

/// Version of the open buffer behind a URI: exact URI match first,
/// then file-identity matching. Unknown files yield None (the
/// publisher omits the version rather than stamping another file's).
pub fn open_version(open: &HashMap<String, Doc>, uri: &Url) -> Option<i32> {
    if let Some(doc) = open.get(&uri.to_string()) {
        return Some(doc.version);
    }
    let target = uri.to_file_path().ok()?;
    let target_str = target.to_string_lossy();
    let mut fuzzy = None;
    for doc in open.values() {
        if let Ok(p) = doc.uri.to_file_path() {
            let candidate = p.to_string_lossy();
            if candidate == target_str {
                return Some(doc.version);
            }
            if fuzzy.is_none() && paths_equal(&candidate, &target_str) {
                fuzzy = Some(doc.version);
            }
        }
    }
    fuzzy
}

/// Text lookup by file path: open buffers first, then disk (saved
/// state). Unreadable files yield None and their references degrade
/// gracefully (node-span ranges still work — spans are file-local).
/// Buffer matching is by file identity: include stamps carry
/// canonical paths that may differ textually from the client's URI
/// for the same file, and a live buffer always beats stale disk.
pub fn lookup_text(open: &HashMap<String, Doc>, path: &str) -> Option<String> {
    let mut fuzzy = None;
    for doc in open.values() {
        if let Ok(p) = doc.uri.to_file_path() {
            let candidate = p.to_string_lossy();
            if candidate == path {
                return Some(doc.text.clone());
            }
            if fuzzy.is_none() && paths_equal(&candidate, path) {
                fuzzy = Some(doc.text.clone());
            }
        }
    }
    fuzzy.or_else(|| std::fs::read_to_string(path).ok())
}

/// File URI for a node, falling back to the owning document.
pub fn uri_for_node(doc: &Doc, node: NodeId) -> Url {
    if let Some(file) = doc.module.node_files.get(&node) {
        if let Ok(uri) = Url::from_file_path(file) {
            return uri;
        }
        if doc.sandboxed {
            // A closure include identity is not a host path. Never fall
            // back to the parent URI for an include node (rename safety).
            return sandbox_include_uri(file, &doc.uri);
        }
    }
    doc.uri.clone()
}

/// Text owning a URI: the open buffer when it is this document,
/// otherwise the lookup (other open buffers, then disk). Reference
/// sub-spans need source text; node-span ranges do not.
fn text_for_uri(doc: &Doc, lookup: &impl Fn(&str) -> Option<String>, uri: &Url) -> Option<String> {
    if *uri == doc.uri {
        return Some(doc.text.clone());
    }
    let path = uri.to_file_path().ok()?.to_string_lossy().into_owned();
    lookup(&path)
}

// ------------------------------------------------------------------
// Hover (C-043, spec/lsp.md §2).
// ------------------------------------------------------------------

/// Value kind name for the hover type fallback (spec/lsp.md §2).
/// `Secret` names the kind only — the value itself always renders
/// redacted through `render_hover_value`.
fn value_kind(value: &Value) -> &'static str {
    match value {
        Value::Secret(_) => "Secret",
        Value::String(_) => "String",
        Value::Int(_) => "Int",
        Value::Float(_) => "Float",
        Value::Bool(_) => "Bool",
        Value::Null => "Null",
        Value::DurationMs(_) => "Duration",
        Value::Instant(_) => "Instant",
        Value::Quantity(_, _) => "Quantity",
        Value::Array(_) => "Array",
        Value::Table(_) => "Table",
        // Identity only: hashes are metadata, never secret material.
        Value::Blob { .. } => "Blob",
    }
}

/// Short safe rendering for hover values: scalars inline (redacted),
/// composites by kind only. `profile` names the material nodes so a
/// scalar used as a secret locator (or an interpolation embedding one)
/// renders the marker instead of its text.
fn render_hover_value(
    profile: &SecretProfile,
    redactor: &active_core::secret::SecretRedactor,
    node: NodeId,
    path: &str,
    value: &Value,
) -> String {
    let composite = matches!(value, Value::Array(_) | Value::Table(_));
    let blob_identity_material = match value {
        Value::Blob { media_type, .. } => profile.blob_identity_is_material(media_type),
        _ => false,
    };
    if !composite
        && (profile.node_is_secret(node) || profile.path_is_secret(path) || blob_identity_material)
    {
        return active_core::secret::MARKER.to_string();
    }
    match value {
        Value::Secret(_) => active_core::secret::MARKER.to_string(),
        Value::String(s) => {
            // A whole value identical to a material value is a copy,
            // even when it is shorter than the substring threshold.
            if profile.is_material_text(s) {
                return active_core::secret::MARKER.to_string();
            }
            let redacted = redactor.redact_text(s).unwrap_or_else(|| s.clone());
            let quoted = format!("{redacted:?}");
            if quoted.chars().count() > 80 {
                format!("{}…", quoted.chars().take(79).collect::<String>())
            } else {
                quoted
            }
        }
        Value::Int(i) => i.to_string(),
        Value::Float(f) => f.to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Null => "null".to_string(),
        Value::DurationMs(ms) => format!("{ms} ms"),
        // L-P63: the LSP has no clock channel; hover names the kind and
        // never renders a value epoch (the schema hover kind is "Instant").
        Value::Instant(_) => "Instant".to_string(),
        Value::Quantity(n, unit) => format!("{n} {}", unit.suffix()),
        Value::Array(items) => format!("array[{}]", items.len()),
        Value::Table(map) => format!("table{{{}}}", map.len()),
        // Identity only: hover never renders payload bytes. A retained
        // payload verifies the hash, like every other renderer.
        Value::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => {
            let identity =
                active_core::blob::verified_identity(hash, *tainted, media_type, payload.as_ref());
            format!(
                "blob(blake3:{}, size={size}, tainted={tainted})",
                active_core::blob::hash_hex(&identity)
            )
        }
    }
}

/// Value at a dotted table path in the evaluated tree (tables only).
fn value_at_path<'v>(value: &'v Value, path: &str) -> Option<&'v Value> {
    let mut cursor = value;
    for segment in path.split('.') {
        match cursor {
            Value::Table(map) => cursor = map.get(segment)?,
            _ => return None,
        }
    }
    Some(cursor)
}

/// Schema type string at a dotted path (`Int`, `Array<String>`,
/// `Table`, …), or None when no schema covers it. Enum labels spell
/// their members, so material text is redacted.
fn schema_type_at_with_profile(
    module: &Module,
    path: &str,
    profile: &SecretProfile,
) -> Option<String> {
    fn render(module: &Module, id: NodeId, profile: &SecretProfile) -> String {
        let text = match module.get(id) {
            Some(Node::SchemaField { field }) => field.typ.name(),
            Some(Node::SchemaArray { element }) => {
                format!("Array<{}>", render(module, *element, profile))
            }
            Some(Node::SchemaTable { .. }) => "Table".to_string(),
            _ => "Any".to_string(),
        };
        profile.redact_authored_text(&text).unwrap_or(text)
    }
    let mut id = module.schema?;
    if path.is_empty() {
        return Some(render(module, id, profile));
    }
    for segment in path.split('.') {
        match module.get(id) {
            Some(Node::SchemaTable { .. }) => id = schema_child(module, id, segment)?,
            _ => return None,
        }
    }
    Some(render(module, id, profile))
}

/// Owning key (or binding) as a target for non-identifier
/// positions: literals and string contents resolve to the key whose
/// value contains them.
fn owner_target(doc: &Doc, line: u32, character: u32) -> Option<(String, Target)> {
    let (path, node) = owner_at(doc, line, character)?;
    let name = path.rsplit('.').next().unwrap_or(&path).to_string();
    let target = if doc.module.bindings.values().any(|id| *id == node) {
        Target::Let {
            name: name.clone(),
            node,
        }
    } else {
        Target::Key { path, node }
    };
    Some((name, target))
}

/// Cursor on an identifier token (resolved or not).
fn on_identifier_token(doc: &Doc, line: u32, character: u32) -> bool {
    match word_at(&doc.text, line, character) {
        Some((word, start, _)) => on_ident_token(doc, line, start, &word),
        None => false,
    }
}

/// Cursor inside a comment token. Comments initiate nothing (spec §3):
/// a name mentioned in prose is not the name.
fn in_comment(doc: &Doc, line: u32, character: u32) -> bool {
    let Some(line_text) = doc.text.split('\n').nth(line as usize) else {
        return false;
    };
    let cursor = (line + 1, utf16_to_char(line_text, character) as u32 + 1);
    let mut lexer = active_core::parser::Lexer::new(&doc.text);
    let lexed = lexer.tokenize();
    lexed.comments.iter().any(|(_, span)| {
        (span.line, span.column) <= cursor && cursor <= (span.end_line, span.end_column)
    })
}

/// Owning-key fallback for positions that are not identifiers (spec §3).
///
/// A literal or string content resolves to the key that owns it. An
/// unresolved identifier has no definition, and a comment never initiates
/// one; both return `None` instead of pretending the owning key is the
/// answer (LANG-G-009).
fn owner_fallback(doc: &Doc, line: u32, character: u32) -> Option<(String, Target)> {
    if on_identifier_token(doc, line, character) || in_comment(doc, line, character) {
        return None;
    }
    owner_target(doc, line, character)
}

pub fn hover_at(doc: &Doc, line: u32, character: u32) -> Option<Hover> {
    // L-P22: the `contract` entry is a reserved schema key with no value
    // node; hover it directly from the contract's declaration span.
    if let Some(hover) = contract_entry_hover(doc, line, character) {
        return Some(hover);
    }
    // Identifiers resolve by scope; anything else (literals,
    // punctuation-adjacent values) falls back to the owning key.
    let (name, target) = match symbol_at(doc, line, character) {
        Some(found) => found,
        None => owner_fallback(doc, line, character)?,
    };
    let (path, node) = match &target {
        Target::Let { name, node } => (name.clone(), *node),
        Target::Key { path, node } => (path.clone(), *node),
    };
    let mut lines: Vec<String> = Vec::new();
    // One profile serves the type, the value, the annotation prose, and
    // the deprecation reason: authored text can quote a secret too.
    let profile = SecretProfile::with_context(&doc.module, None, None, Some(&doc.value_seeds));
    profile.begin_redaction_pass();
    // A key label whose text is material renders the marker; the
    // any-length predicate is the whole-field rule (L-P22).
    let shown_name = profile
        .redact_authored_text(&name)
        .or_else(|| profile.redact_text(&name))
        .unwrap_or_else(|| name.clone());
    // Type: schema first, evaluated value kind as fallback (spec §2
    // requires one or the other — never a bare name when a value
    // exists).
    if let Some(typ) = schema_type_at_with_profile(&doc.module, &path, &profile) {
        lines.push(format!("**{shown_name}**: `{typ}`"));
    } else if let Target::Let { .. } = target {
        lines.push(format!("**{shown_name}** (let binding)"));
    } else {
        match doc
            .value
            .as_ref()
            .and_then(|root| value_at_path(root, &path))
        {
            Some(value) => lines.push(format!("**{shown_name}**: `{}`", value_kind(value))),
            // Evaluation produced nothing (a hard failure): render the
            // explicitly-absent marker instead of a bare name (spec §2,
            // LANG-G-018).
            None => lines.push(format!("**{shown_name}**: -")),
        }
    }
    // Value at the path (redacted; lets have no tree value). A failed
    // evaluation renders the explicitly-absent value too, so a broken
    // document never shows a blank where data belongs.
    if let Some(root) = doc.value.as_ref() {
        if let Some(value) = value_at_path(root, &path) {
            // Seed path-material plain values from the evaluated tree:
            // a profile-selected env copy is material by path, not by
            // value kind, and its text can appear in a sibling.
            let redactor = active_core::convert::redactor_with_runtime_secrets(&profile, root);
            lines.push(format!(
                "= {}",
                render_hover_value(&profile, &redactor, node, &path, value)
            ));
        }
    } else {
        lines.push("= -".to_string());
    }
    // Origin, include-aware.
    if let Some(span) = doc.module.node_spans.get(&node) {
        let origin = doc
            .module
            .node_files
            .get(&node)
            .cloned()
            .unwrap_or_else(|| doc.uri.to_string());
        lines.push(format!("defined at `{origin}:{}`", span.line));
    }
    // Annotations: intent, constraints, flags.
    if let Some(anns) = doc.module.annotations.get(&node) {
        for ann in anns {
            match &ann.kind {
                AnnotationKind::Intent(text) => {
                    let text = profile
                        .redact_authored_text(text)
                        .unwrap_or_else(|| text.clone());
                    lines.push(format!("> {text}"));
                }
                AnnotationKind::Constraint { source, .. } => {
                    let source = profile
                        .redact_authored_text(source)
                        .unwrap_or_else(|| source.clone());
                    lines.push(format!("constraint: `{source}`"));
                }
                AnnotationKind::AiImmutable(true) => lines.push("🔒 `ai_immutable`".to_string()),
                AnnotationKind::AiImmutable(false) => {}
            }
        }
    }
    // Schema deprecation flag at the path.
    if let Some(reason) = schema_deprecated_at(&doc.module, &path) {
        if reason.is_empty() {
            lines.push("⚠️ deprecated".to_string());
        } else {
            let reason = profile.redact_authored_text(&reason).unwrap_or(reason);
            lines.push(format!("⚠️ deprecated: {reason}"));
        }
    }
    // Active lint diagnostics on this exact path, if any.
    for diag in doc
        .lint_diags
        .iter()
        .filter(|d| d.path.as_deref() == Some(path.as_str()))
    {
        lines.push(format!("{}: {}", diag.code, diag.message));
        // Deterministic repair guidance (the same canned text as
        // `active explain`): an agent fixing a hover-visible finding
        // should not need a second command.
        let guidance = active_core::convert::explain::explain_code(&diag.code);
        if !guidance.is_empty() {
            lines.push(format!("_fix_: {guidance}"));
        }
    }
    Some(Hover {
        contents: HoverContents::Markup(MarkupContent {
            kind: MarkupKind::Markdown,
            value: lines.join("\n\n"),
        }),
        range: def_range(doc, &target),
    })
}

/// Hover on a `contract = Table { ... }` entry: the contract's projected
/// fields and check names, redacted with the document's material model.
fn contract_entry_hover(doc: &Doc, line: u32, character: u32) -> Option<Hover> {
    let line_text = doc.text.split('\n').nth(line as usize)?;
    let column = utf16_to_char(line_text, character) as u32 + 1;
    let index = LineIndex::new(&doc.text);
    for node in &doc.module.arena {
        let Node::SchemaTable { contracts, .. } = node else {
            continue;
        };
        for contract in contracts {
            let Some(span) = &contract.span else {
                continue;
            };
            if span.line != line + 1 || column < span.column || column > span.end_column {
                continue;
            }
            let profile =
                SecretProfile::with_context(&doc.module, None, None, Some(&doc.value_seeds));
            profile.begin_redaction_pass();
            let mut lines = vec!["**contract**: `Table`".to_string()];
            if let Some(Node::SchemaTable { fields, .. }) = doc.module.get(contract.schema) {
                let mut parts = Vec::new();
                for (name, id) in fields {
                    let shown = profile
                        .redact_authored_text(name)
                        .unwrap_or_else(|| name.clone());
                    let typ = schema_type_name(&doc.module, *id);
                    let typ = profile.redact_authored_text(&typ).unwrap_or(typ);
                    parts.push(format!("`{shown}`: `{typ}`"));
                }
                if !parts.is_empty() {
                    lines.push(format!("fields: {}", parts.join(", ")));
                }
            }
            if let Some(rules) = doc.module.schema_checks.get(&contract.schema) {
                if !rules.is_empty() {
                    let names: Vec<String> = rules
                        .iter()
                        .map(|rule| {
                            let shown = profile
                                .redact_authored_text(&rule.name)
                                .unwrap_or_else(|| rule.name.clone());
                            format!("`{shown}`")
                        })
                        .collect();
                    lines.push(format!("checks: {}", names.join(", ")));
                }
            }
            return Some(Hover {
                contents: HoverContents::Markup(MarkupContent {
                    kind: MarkupKind::Markdown,
                    value: lines.join("\n\n"),
                }),
                range: Some(Range::new(
                    index.position(span.line, span.column),
                    index.position(span.end_line, span.end_column),
                )),
            });
        }
    }
    None
}

/// Deprecated flag (`Some(reason)`, empty = bare) at a schema path.
fn schema_deprecated_at(module: &Module, path: &str) -> Option<String> {
    let mut id = module.schema?;
    let mut segments = path.split('.').peekable();
    loop {
        match module.get(id) {
            Some(Node::SchemaTable { .. }) => {
                let segment = segments.next()?;
                id = schema_child(module, id, segment)?;
            }
            Some(Node::SchemaField { field }) => {
                if segments.next().is_some() {
                    return None;
                }
                return field.deprecated.clone();
            }
            _ => return None,
        }
    }
}

// ------------------------------------------------------------------
// Definition, references, rename (C-043, spec/lsp.md §3).
// ------------------------------------------------------------------

pub fn definition_at(
    doc: &Doc,
    lookup: &impl Fn(&str) -> Option<String>,
    line: u32,
    character: u32,
) -> Vec<Location> {
    // Identifiers resolve by scope; a literal or string content falls back
    // to the owning key, while an unresolved identifier and a comment have
    // nothing to point at (spec §3, LANG-G-009).
    let Some((_, target)) =
        symbol_at(doc, line, character).or_else(|| owner_fallback(doc, line, character))
    else {
        return Vec::new();
    };
    let (node, name) = match &target {
        Target::Let { name, node } => (*node, name.as_str()),
        Target::Key { path, node } => (*node, path.rsplit('.').next().unwrap_or(path.as_str())),
    };
    let uri = uri_for_node(doc, node);
    // Key range needs the defining file's text; the search anchors
    // on the value span's start so same-line duplicates resolve to
    // the right declaration (unanchored first match as fallback).
    // Table nodes span their name token rather than a value, so they
    // anchor on the span end instead: anchoring on the start would
    // exclude the name itself and select an earlier duplicate.
    // Without text, the value-node span range still works — spans
    // are file-local.
    let range = text_for_uri(doc, lookup, &uri)
        .and_then(|text| {
            doc.module.node_spans.get(&node).and_then(|span| {
                let anchor_col = match doc.module.get(node) {
                    Some(Node::Table { .. }) => span.end_column,
                    _ => span.column,
                };
                let anchor = anchor_col.saturating_sub(1) as usize;
                key_range_on_line_before(&text, span.line, name, anchor, false)
                    .or_else(|| key_range_on_line(&text, span.line, name))
            })
        })
        .or_else(|| {
            doc.module.node_spans.get(&node).and_then(|span| {
                text_for_uri(doc, lookup, &uri).map(|text| range_of_span(&text, span))
            })
        });
    range
        .map(|range| vec![Location { uri, range }])
        .unwrap_or_default()
}

/// All reference ranges for a target node: resolved `Ref`s anywhere
/// in the merged arena (includes included — spans stay file-local),
/// plus `depends_on` string elements and patch source-path strings
/// that resolve to it. Unresolved idents are excluded: renaming one
/// would change its meaning.
fn reference_ranges(
    doc: &Doc,
    lookup: &impl Fn(&str) -> Option<String>,
    target: NodeId,
) -> Vec<(Url, Range)> {
    let mut out: Vec<(Url, Range)> = Vec::new();
    for (i, node) in doc.module.arena.iter().enumerate() {
        let id = NodeId(i as u32);
        if doc.sandboxed && !node_in_doc(doc, id) {
            continue;
        }
        match node {
            Node::Ref(t) if *t == target => {
                if let Some(span) = doc.module.node_spans.get(&id) {
                    let uri = uri_for_node(doc, id);
                    // Ranges need the owning file's text for UTF-16
                    // columns; without it the reference is skipped
                    // rather than mis-ranged (rename safety).
                    if let Some(text) = text_for_uri(doc, lookup, &uri) {
                        out.push((uri, range_of_span(&text, span)));
                    }
                }
            }
            Node::PatchDirective { op } => {
                // Patch source paths are string-encoded references.
                // The directive span covers only `@`; the helper
                // re-derives the source-path argument and sub-spans
                // the segments that resolve to the target.
                if let Some(span) = doc.module.node_spans.get(&id) {
                    let uri = uri_for_node(doc, id);
                    if let Some(text) = text_for_uri(doc, lookup, &uri) {
                        for range in patch_reference_ranges(&text, span, op, target, &doc.module) {
                            out.push((uri.clone(), range));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    // `depends_on` string elements with the same treatment. The
    // DependsOn span covers the array's `[`: element strings scan
    // forward from there, bounded by the element count.
    for (table, dep) in &doc.module.depends_on {
        for (element_index, path) in dep.paths.iter().enumerate() {
            // Prefix resolution: segment `i` refers to the node its
            // dot-prefix resolves to (paths are root-relative, like
            // the resolver). Only prefixes resolving to the target
            // are references of it — a same-named key in another
            // table never matches.
            let mut prefix = String::new();
            for (seg_index, segment) in path.split('.').enumerate() {
                if !prefix.is_empty() {
                    prefix.push('.');
                }
                prefix.push_str(segment);
                if doc.module.resolve_value_path(&prefix) != Some(target) {
                    continue;
                }
                if let Some(range) = depends_on_segment_range(
                    doc,
                    lookup,
                    *table,
                    &dep.span,
                    element_index,
                    seg_index,
                ) {
                    out.push((uri_for_node(doc, *table), range));
                }
            }
        }
    }
    out
}

/// Sub-spans of the segments of a patch directive's *source* path
/// that resolve to `target`. The directive span covers only `@`, so
/// the source-path argument — always argument 0 (`@patch`/`@remove`
/// take one path; `@rename`'s second argument is a destination name,
/// never a reference) — is re-derived by scanning `@name (` plus one
/// quoted string with backslash-escape awareness. Decoded characters
/// carry their absolute source offsets, so escapes never shift
/// ranges. Each dot-prefix of the decoded path resolves from the
/// document root; only prefixes resolving to `target` yield ranges
/// (a same-named key in another table never matches). Without text
/// (or on any shape surprise) the reference is skipped, never
/// mis-ranged.
fn patch_reference_ranges(
    text: &str,
    span: &active_core::diag::Span,
    op: &active_core::PatchOp,
    target: NodeId,
    module: &Module,
) -> Vec<Range> {
    let mut out = Vec::new();
    // Directive spans are 1-based character coordinates
    // (core_offset, never offset_of's UTF-16 frame).
    let base = core_offset(text, span.line, span.column);
    let rest = match text.get(base..) {
        Some(rest) => rest,
        None => return out,
    };
    // Directive name: `@` + word.
    let mut chars = rest.char_indices().peekable();
    if chars.next().map(|(_, c)| c) != Some('@') {
        return out;
    }
    let mut opname = String::new();
    while let Some(&(_, c)) = chars.peek() {
        if c.is_ascii_alphanumeric() || c == '_' {
            opname.push(c);
            chars.next();
        } else {
            break;
        }
    }
    // Sanity: the directive word matches the IR op; otherwise the
    // text and the tree disagree and no range is safe.
    match (opname.as_str(), op) {
        ("patch", active_core::PatchOp::Set { .. })
        | ("remove", active_core::PatchOp::Remove { .. })
        | ("rename", active_core::PatchOp::Rename { .. }) => {}
        _ => return out,
    }
    // The source path is always argument 0: skip whitespace, expect
    // `(`, skip whitespace, then read exactly one quoted string.
    // Anything else means the text and the tree disagree — skip.
    skip_ws(&mut chars);
    if chars.next().map(|(_, c)| c) != Some('(') {
        return out;
    }
    skip_ws(&mut chars);
    let quote = match chars.next() {
        Some((_, q @ ('"' | '\''))) => q,
        _ => return out,
    };
    // (absolute byte offset, byte length, char) per decoded char, so
    // escapes never shift the ranges below.
    let mut content: Vec<(usize, usize, char)> = Vec::new();
    let mut escaped = false;
    let closed = loop {
        match chars.next() {
            None => break false,
            Some((off, c)) => {
                if escaped {
                    content.push((base + off, c.len_utf8(), c));
                    escaped = false;
                    continue;
                }
                if c == '\\' {
                    escaped = true;
                    continue;
                }
                if c == quote {
                    break true;
                }
                if c == '\n' {
                    break false;
                }
                content.push((base + off, c.len_utf8(), c));
            }
        }
    };
    if !closed {
        return out;
    }
    // Split the decoded path into segments with record ranges.
    let mut segments: Vec<(String, usize, usize)> = Vec::new();
    let mut seg_start = 0usize;
    for (i, &(_, _, c)) in content.iter().enumerate() {
        if c == '.' {
            segments.push((
                content[seg_start..i].iter().map(|(_, _, c)| *c).collect(),
                seg_start,
                i,
            ));
            seg_start = i + 1;
        }
    }
    segments.push((
        content[seg_start..].iter().map(|(_, _, c)| *c).collect(),
        seg_start,
        content.len(),
    ));
    // Prefix resolution: segment `i` refers to the node its
    // dot-prefix resolves to. Only target prefixes yield ranges.
    let mut prefix = String::new();
    for (decoded, s, e) in &segments {
        if !prefix.is_empty() {
            prefix.push('.');
        }
        prefix.push_str(decoded);
        if module.resolve_value_path(&prefix) != Some(target) {
            continue;
        }
        if s == e {
            continue;
        }
        let abs_start = content[*s].0;
        let last = &content[e - 1];
        let abs_end = last.0 + last.1;
        out.push(Range {
            start: position_of(text, abs_start),
            end: position_of(text, abs_end),
        });
    }
    out
}

/// Skip ASCII whitespace (spaces, newlines) in a directive scan.
fn skip_ws(chars: &mut std::iter::Peekable<std::str::CharIndices<'_>>) {
    while matches!(chars.peek(), Some(&(_, c)) if c.is_whitespace()) {
        chars.next();
    }
}

/// Same as above, but the anchor span covers a whole `depends_on`
/// array: find the `element_index`-th string first, then the segment
/// within it. The caller gates correctness by resolving the element
/// path to the target node; this only locates the segment range
/// (element paths are plain dotted idents — escapes inside them are
/// out of scope and fall back to no range via the payload checks).
fn depends_on_segment_range(
    doc: &Doc,
    lookup: &impl Fn(&str) -> Option<String>,
    _table: NodeId,
    span: &active_core::diag::Span,
    element_index: usize,
    seg_index: usize,
) -> Option<Range> {
    let uri = uri_for_node(doc, _table);
    let text = text_for_uri(doc, lookup, &uri)?;
    // Array span starts at `[` (character coordinates, as above):
    // scan string literals in order.
    let start = core_offset(&text, span.line, span.column);
    let rest = text.get(start..)?;
    let mut found = 0usize;
    let mut chars = rest.char_indices().peekable();
    while let Some((offset, c)) = chars.next() {
        if c != '"' && c != '\'' {
            continue;
        }
        let quote = c;
        let content_start = offset + quote.len_utf8();
        // Find the closer, honoring backslash escapes.
        let mut escaped = false;
        let mut end = None;
        for (inner_offset, inner) in chars.by_ref() {
            if escaped {
                escaped = false;
                continue;
            }
            if inner == '\\' {
                escaped = true;
                continue;
            }
            if inner == quote {
                end = Some(inner_offset);
                break;
            }
        }
        let end = end?;
        if found == element_index {
            let payload = rest.get(content_start..end)?;
            let mut seg_start = 0usize;
            for (index, segment) in payload.split('.').enumerate() {
                if index == seg_index {
                    let abs_start = start + content_start + seg_start;
                    let abs_end = abs_start + segment.len();
                    let s = position_of(&text, abs_start);
                    let e = position_of(&text, abs_end);
                    return Some(Range { start: s, end: e });
                }
                seg_start += segment.len() + 1;
            }
            return None;
        }
        found += 1;
    }
    None
}

pub fn references_at(
    doc: &Doc,
    lookup: &impl Fn(&str) -> Option<String>,
    line: u32,
    character: u32,
    include_declaration: bool,
) -> Vec<Location> {
    let Some((_, target)) = symbol_at(doc, line, character) else {
        return Vec::new();
    };
    let node = match &target {
        Target::Let { node, .. } | Target::Key { node, .. } => *node,
    };
    let mut out: Vec<Location> = Vec::new();
    if include_declaration {
        out.extend(definition_at(doc, lookup, line, character));
    }
    for (uri, range) in reference_ranges(doc, lookup, node) {
        // The declaration itself is not a use (definition covers it
        // when requested).
        out.push(Location { uri, range });
    }
    // Deterministic: sort by file, then position.
    out.sort_by(|a, b| {
        a.uri
            .as_str()
            .cmp(b.uri.as_str())
            .then(a.range.start.line.cmp(&b.range.start.line))
            .then(a.range.start.character.cmp(&b.range.start.character))
    });
    out
}

/// Validate an identifier for rename targets. Beyond the shape
/// rule, reserved spellings are refused: hard keywords (`let`, `env`,
/// `secret`, `true`, `false`, `null` lex as non-identifier tokens)
/// and statement keywords (`include`, `as`, `private`, `profile`
/// steer parsing) would make the edited document invalid or change
/// how it parses. Contextual names that remain plain identifiers
/// (`prompt`, `policy`, `template`) stay allowed.
fn is_valid_ident(name: &str) -> bool {
    const RESERVED: &[&str] = &[
        "let", "env", "secret", "true", "false", "null", "include", "as", "private", "profile",
    ];
    if RESERVED.contains(&name) {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

pub fn rename_at(
    doc: &Doc,
    lookup: &impl Fn(&str) -> Option<String>,
    line: u32,
    character: u32,
    new_name: &str,
) -> Result<WorkspaceEdit, String> {
    if doc.sandboxed {
        return Err("rename is unavailable for closure-backed documents".into());
    }
    if !is_valid_ident(new_name) {
        return Err(format!("`{new_name}` is not a valid identifier"));
    }
    let Some((_, target)) = symbol_at(doc, line, character) else {
        return Err("no symbol at cursor".to_string());
    };
    let (node, path) = match &target {
        Target::Let { name, node } => (node, name.clone()),
        Target::Key { path, node } => (node, path.clone()),
    };
    // Hard boundary: immutable paths cannot be renamed (consistent
    // with the patch guard, spec/annotations.md §4).
    for anns in doc.module.annotations.values() {
        for ann in anns {
            if !matches!(ann.kind, AnnotationKind::AiImmutable(true)) {
                continue;
            }
            let overlaps = ann.path == path
                || ann.path.starts_with(&format!("{path}."))
                || path.starts_with(&format!("{}.", ann.path));
            if overlaps {
                return Err(format!(
                    "cannot rename `{}`: it overlaps ai_immutable `{}`",
                    path, ann.path
                ));
            }
        }
    }
    // Refuse renames onto an existing sibling: bindings collide in
    // the binding map, keys collide in their parent scope's fields
    // (not just the document root). The target itself is excluded by
    // node identity.
    if doc
        .module
        .bindings
        .get(new_name)
        .is_some_and(|taken| taken != node)
    {
        return Err(format!("`{new_name}` already names a let binding"));
    }
    // A `let` lives at document scope: renaming onto a root key would
    // shadow the binding everywhere (table fields win ties per
    // evaluator precedence) and rewrite uses into self-references.
    if let Target::Let { .. } = &target {
        let root_taken = match doc.module.root.and_then(|root| doc.module.get(root)) {
            Some(Node::Table { fields }) => fields.contains_key(new_name),
            _ => false,
        };
        if root_taken {
            return Err(format!("`{new_name}` already names a root key"));
        }
    }
    if let Target::Key { path, .. } = &target {
        let parent_path = path.rsplit_once('.').map(|(parent, _)| parent);
        let sibling_taken = match parent_path {
            None => match doc.module.root.and_then(|root| doc.module.get(root)) {
                Some(Node::Table { fields }) => {
                    fields.get(new_name).is_some_and(|sibling| sibling != node)
                }
                _ => false,
            },
            Some(parent) => match doc.module.resolve_value_path(parent) {
                Some(table) => match doc.module.get(table) {
                    Some(Node::Table { fields }) => {
                        fields.get(new_name).is_some_and(|sibling| sibling != node)
                    }
                    _ => false,
                },
                // Unresolvable parent (stale tree): fall back to
                // refusing only exact root collisions.
                None => false,
            },
        };
        if sibling_taken {
            return Err(format!("`{new_name}` already names a sibling key"));
        }
    }
    let mut refs = reference_ranges(doc, lookup, *node);
    // Include the declaration itself.
    if let Some(def) = definition_at(doc, lookup, line, character)
        .into_iter()
        .next()
    {
        refs.push((def.uri, def.range));
    }
    refs.sort_by(|a, b| {
        a.0.as_str()
            .cmp(b.0.as_str())
            .then(a.1.start.line.cmp(&b.1.start.line))
            .then(a.1.start.character.cmp(&b.1.start.character))
    });
    refs.dedup();
    let mut changes: HashMap<Url, Vec<TextEdit>> = HashMap::new();
    for (uri, range) in refs {
        changes.entry(uri).or_default().push(TextEdit {
            range,
            new_text: new_name.to_string(),
        });
    }
    Ok(WorkspaceEdit {
        changes: Some(changes),
        document_changes: None,
        change_annotations: None,
    })
}

// ------------------------------------------------------------------
// Semantic tokens (C-043, spec/lsp.md §6).
// ------------------------------------------------------------------

/// Fixed legend: indices are contractual.
pub fn token_legend() -> lsp_types::SemanticTokensLegend {
    use lsp_types::SemanticTokenType as T;
    lsp_types::SemanticTokensLegend {
        token_types: vec![
            T::KEYWORD,
            T::STRING,
            T::NUMBER,
            T::COMMENT,
            T::PROPERTY,
            T::VARIABLE,
            T::OPERATOR,
            // Custom types (LSP allows vendor types in the legend).
            // Values never travel in tokens: `secret` marks the
            // construct, not the material.
            T::new("secret"),
            T::new("mode"),
            T::new("contentAddressed"),
            T::new("schema"),
        ],
        token_modifiers: vec![],
    }
}

const TOK_KEYWORD: u32 = 0;
const TOK_STRING: u32 = 1;
const TOK_NUMBER: u32 = 2;
const TOK_COMMENT: u32 = 3;
const TOK_PROPERTY: u32 = 4;
const TOK_VARIABLE: u32 = 5;
const TOK_OPERATOR: u32 = 6;
const TOK_SECRET: u32 = 7;
const TOK_MODE: u32 = 8;
const TOK_CA: u32 = 9;
const TOK_SCHEMA: u32 = 10;

/// Classify one lexer token, with statement context for names:
/// binding names after `let`, tag names after `@`, table names
/// after `[`, and contextual keywords by text — otherwise keys
/// (followed by `=`, `:`, `{`, `[`) are properties and the rest are
/// variables.
fn classify(
    kind: &active_core::parser::TokenKind,
    text: &str,
    prev_significant: Option<&active_core::parser::TokenKind>,
    next_significant: Option<&active_core::parser::TokenKind>,
) -> Option<u32> {
    use active_core::parser::TokenKind as K;
    match kind {
        K::Secret => Some(TOK_SECRET),
        K::Blob => Some(TOK_CA),
        K::Let | K::Env | K::True | K::False | K::Null => Some(TOK_KEYWORD),
        K::String(_) | K::SingleString | K::MlString(_) | K::MlSingleString => Some(TOK_STRING),
        // An inline include content pin (`sha256:<hex>`, L-P06) is
        // literal data, rendered like a string by the client.
        K::HashPin(_) => Some(TOK_STRING),
        K::Integer | K::Float | K::Unit(_) => Some(TOK_NUMBER),
        K::Ident => {
            if matches!(text, "active_mode" | "active_capabilities") {
                return Some(TOK_MODE);
            }
            if text == "schema" {
                return Some(TOK_SCHEMA);
            }
            if text == "prompt" || text == "policy" || text == "template" {
                return Some(TOK_KEYWORD);
            }
            if matches!(text, "include" | "as" | "private" | "profile") {
                return Some(TOK_KEYWORD);
            }
            match prev_significant {
                // `let limit`: a definition, not a property.
                Some(K::Let) => Some(TOK_VARIABLE),
                // `[server]`: the table's name.
                Some(K::LBracket) => Some(TOK_PROPERTY),
                _ => match next_significant {
                    // `key =`, `key:`, `key {`, `key [` → property.
                    Some(K::Assign) | Some(K::Colon) | Some(K::LBrace) | Some(K::LBracket) => {
                        Some(TOK_PROPERTY)
                    }
                    _ => Some(TOK_VARIABLE),
                },
            }
        }
        K::At => Some(TOK_OPERATOR),
        K::Assign
        | K::Dot
        | K::Comma
        | K::QuestionColon
        | K::Plus
        | K::Minus
        | K::Star
        | K::Slash
        | K::EqEq
        | K::NotEq
        | K::Lt
        | K::LtEq
        | K::Gt
        | K::GtEq
        | K::AndAnd
        | K::OrOr
        | K::Bang
        | K::Colon
        | K::LBracket
        | K::RBracket
        | K::LBrace
        | K::RBrace
        | K::LParen
        | K::RParen => Some(TOK_OPERATOR),
        // Layout and terminators carry no semantic token.
        K::Eof | K::Newline | K::Indent | K::Dedent => None,
    }
}

/// Absolute (line, start, length, type) tokens for a document,
/// comments included. Multi-line tokens split per line; start and
/// length are UTF-16 code units per LSP.
pub fn semantic_tokens_absolute(text: &str) -> Vec<(u32, u32, u32, u32)> {
    let mut lexer = active_core::parser::Lexer::new(text);
    let lexed = lexer.tokenize();
    let lines: Vec<&str> = text.split('\n').collect();
    let mut out: Vec<(u32, u32, u32, u32)> = Vec::new();
    // Core/lexer columns are 1-based character columns; LSP semantic
    // tokens use 0-based UTF-16. Convert per line segment.
    let mut push_span = |line_1: u32, col_1: u32, end_line_1: u32, end_col_1: u32, typ: u32| {
        // Split multi-line spans per line.
        let mut line = line_1;
        let mut col = col_1;
        while line < end_line_1 {
            let line_text = lines.get(line as usize - 1).copied().unwrap_or("");
            let char_count = line_text.chars().count();
            let start_char = (col.saturating_sub(1) as usize).min(char_count);
            let start_u16 = char_to_utf16(line_text, start_char);
            let end_u16 = utf16_len(line_text);
            if end_u16 > start_u16 {
                out.push((line - 1, start_u16, end_u16 - start_u16, typ));
            }
            line += 1;
            col = 1;
        }
        let line_text = lines.get(line as usize - 1).copied().unwrap_or("");
        let char_count = line_text.chars().count();
        let start_char = (col.saturating_sub(1) as usize).min(char_count);
        let end_char = (end_col_1.saturating_sub(1) as usize).min(char_count);
        if end_char > start_char {
            let start_u16 = char_to_utf16(line_text, start_char);
            let end_u16 = char_to_utf16(line_text, end_char);
            out.push((line - 1, start_u16, end_u16 - start_u16, typ));
        }
    };
    // Skip layout tokens when peeking for key-vs-variable: one
    // filtered pass keeps the lookahead linear.
    let significant: Vec<&active_core::parser::Token> = lexed
        .tokens
        .iter()
        .filter(|tok| {
            use active_core::parser::TokenKind as K;
            !matches!(tok.kind, K::Newline | K::Indent | K::Dedent | K::Eof)
        })
        .collect();
    for (i, tok) in significant.iter().enumerate() {
        let prev_significant = if i > 0 {
            Some(&significant[i - 1].kind)
        } else {
            None
        };
        let next_significant = significant.get(i + 1).map(|later| &later.kind);
        if let Some(typ) = classify(&tok.kind, &tok.text, prev_significant, next_significant) {
            push_span(tok.line, tok.col, tok.end_line, tok.end_col, typ);
        }
    }
    // Comments ride the separate trivia stream: same encoding.
    for (_comment, span) in &lexed.comments {
        push_span(
            span.line,
            span.column,
            span.end_line,
            span.end_column,
            TOK_COMMENT,
        );
    }
    // Already line-ordered from the lexer; comments append in order
    // too (single pass). Sort defensively for the delta encoder.
    out.sort();
    out
}

/// Delta-encode absolute tokens per LSP (`deltaLine`, `deltaStart`,
/// `length`, `type`, `modifiers`).
pub fn encode_semantic_tokens(absolute: &[(u32, u32, u32, u32)]) -> Vec<lsp_types::SemanticToken> {
    let mut data = Vec::with_capacity(absolute.len());
    let (mut prev_line, mut prev_start) = (0u32, 0u32);
    for (line, start, length, typ) in absolute {
        data.push(lsp_types::SemanticToken {
            delta_line: line - prev_line,
            delta_start: if *line == prev_line {
                start - prev_start
            } else {
                *start
            },
            length: *length,
            token_type: *typ,
            token_modifiers_bitset: 0,
        });
        prev_line = *line;
        prev_start = *start;
    }
    data
}

// ------------------------------------------------------------------
// Completions, diagnostics, inlay hints (C-044, spec/lsp.md §4).
// ------------------------------------------------------------------

/// Identifier prefix immediately before a 0-based cursor: ASCII word
/// characters on the cursor's line. Empty when the cursor sits past
/// the line end or directly after a non-identifier character.
fn completion_prefix(text: &str, line: u32, character: u32) -> String {
    let Some(line_text) = text.split('\n').nth(line as usize) else {
        return String::new();
    };
    let chars: Vec<char> = line_text.chars().collect();
    let mut end = utf16_to_char(line_text, character).min(chars.len());
    end = end.min(chars.len());
    let mut start = end;
    while start > 0 && is_completion_char(chars[start - 1]) {
        start -= 1;
    }
    chars[start..end].iter().collect()
}

/// Completion identifier characters: word characters plus `.` so
/// dotted paths keep their qualifier (only the leaf filters).
fn is_completion_char(c: char) -> bool {
    is_word_char(c) || c == '.'
}

/// Schema field names valid at a dotted scope path: walk the active
/// schema tree by segment; a `SchemaTable` yields its field names
/// with type details, anything else yields nothing.
fn schema_names_at(
    module: &Module,
    scope_path: &str,
    profile: &SecretProfile,
) -> Vec<(String, String)> {
    let Some(mut id) = module.schema else {
        return Vec::new();
    };
    if !scope_path.is_empty() {
        for segment in scope_path.split('.') {
            match module.get(id) {
                Some(Node::SchemaTable { .. }) => {
                    id = match schema_child(module, id, segment) {
                        Some(next) => next,
                        None => return Vec::new(),
                    };
                }
                _ => return Vec::new(),
            }
        }
    }
    match module.get(id) {
        Some(Node::SchemaTable {
            fields, contracts, ..
        }) => {
            let mut entries: Vec<(&String, &NodeId)> = fields.iter().collect();
            for contract in contracts {
                if let Some(Node::SchemaTable {
                    fields: contract_fields,
                    ..
                }) = module.get(contract.schema)
                {
                    for (name, field) in contract_fields {
                        if !fields.contains_key(name) {
                            entries.push((name, field));
                        }
                    }
                }
            }
            entries
                .into_iter()
                .map(|(name, field)| {
                    let detail = match module.get(*field) {
                        Some(Node::SchemaField { field }) => field.typ.name(),
                        Some(Node::SchemaArray { element }) => {
                            format!("Array<{}>", schema_type_name(module, *element))
                        }
                        Some(Node::SchemaTable { .. }) => "Table".to_string(),
                        _ => "Any".to_string(),
                    };
                    // An enum detail spells its members.
                    let detail = profile.redact_authored_text(&detail).unwrap_or(detail);
                    (name.clone(), detail)
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

/// A schema table's child by segment: an outer field first, then a field
/// declared inside any contract on the table (the projected path, L-P22).
fn schema_child(module: &Module, table: NodeId, segment: &str) -> Option<NodeId> {
    let Some(Node::SchemaTable {
        fields, contracts, ..
    }) = module.get(table)
    else {
        return None;
    };
    if let Some(child) = fields.get(segment) {
        return Some(*child);
    }
    for contract in contracts {
        if let Some(Node::SchemaTable {
            fields: contract_fields,
            ..
        }) = module.get(contract.schema)
        {
            if let Some(child) = contract_fields.get(segment) {
                return Some(*child);
            }
        }
    }
    None
}

/// Type name of a schema node for completion detail lines.
fn schema_type_name(module: &Module, id: NodeId) -> String {
    match module.get(id) {
        Some(Node::SchemaField { field }) => field.typ.name(),
        Some(Node::SchemaArray { element }) => {
            format!("Array<{}>", schema_type_name(module, *element))
        }
        Some(Node::SchemaTable { .. }) => "Table".to_string(),
        _ => "Any".to_string(),
    }
}

/// Completion items at a 0-based cursor: schema fields for the
/// innermost containing scope, in-scope `let` bindings, and the
/// keywords `true`/`false`/`null` — prefix-filtered, alphabetical,
/// deterministic (spec/lsp.md §4).
pub fn completion_at(doc: &Doc, line: u32, character: u32) -> Vec<CompletionItem> {
    let raw_prefix = completion_prefix(&doc.text, line, character);
    // Only the leaf filters: `server.ho` completes `host`.
    let prefix = raw_prefix.rsplit('.').next().unwrap_or("").to_string();
    let cursor_line = line + 1;
    let cursor_col = doc
        .text
        .split('\n')
        .nth(line as usize)
        .map(|l| utf16_to_char(l, character) as u32 + 1)
        .unwrap_or(1);
    // Innermost containing scope's dotted path (file-local scopes):
    // same ordering as symbol resolution, first match wins.
    let mut containing: Vec<&Scope> = Vec::new();
    let all = scopes(doc);
    for scope in &all {
        if (scope.start_line, scope.start_col) <= (cursor_line, cursor_col)
            && (cursor_line, cursor_col) <= (scope.end_line, scope.end_col)
        {
            containing.push(scope);
        }
    }
    containing.sort_by(|a, b| b.depth.cmp(&a.depth).then_with(|| a.path.cmp(&b.path)));
    let scope_path = containing
        .first()
        .map(|scope| scope.path.clone())
        .unwrap_or_default();
    let mut items: Vec<CompletionItem> = Vec::new();
    let schema_profile =
        SecretProfile::with_context(&doc.module, None, None, Some(&doc.value_seeds));
    for (name, detail) in schema_names_at(&doc.module, &scope_path, &schema_profile) {
        if name.starts_with(&prefix) {
            // A schema field name whose text is material renders the
            // marker; the client still gets the completion slot. Field
            // names follow the whole-field rule, not the value-text rule.
            let label = schema_profile
                .redact_authored_text(&name)
                .unwrap_or_else(|| name.clone());
            items.push(CompletionItem {
                label,
                kind: Some(CompletionItemKind::FIELD),
                detail: Some(detail),
                ..Default::default()
            });
        }
    }
    let mut lets: Vec<&String> = doc.module.bindings.keys().collect();
    lets.sort();
    for name in lets {
        if name.starts_with(&prefix) {
            let label = schema_profile
                .redact_authored_text(name)
                .unwrap_or_else(|| name.clone());
            items.push(CompletionItem {
                label,
                kind: Some(CompletionItemKind::VARIABLE),
                ..Default::default()
            });
        }
    }
    for keyword in ["true", "false", "null"] {
        if keyword.starts_with(&prefix) {
            items.push(CompletionItem {
                label: keyword.to_string(),
                kind: Some(CompletionItemKind::KEYWORD),
                ..Default::default()
            });
        }
    }
    // L-P63: `now` is the clock's only member after `clock.`.
    if let Some(member_prefix) = clock_member_prefix(&doc.text, line, character) {
        if "now".starts_with(&member_prefix) {
            items.push(CompletionItem {
                label: "now".to_string(),
                kind: Some(CompletionItemKind::FIELD),
                detail: Some("declared evaluation instant".to_string()),
                ..Default::default()
            });
        }
    }
    // L-P63: inside a schema block the schema type names are offered
    // (including Instant). The list is the closed ActiveType set.
    if in_schema_block(&doc.text, line, character) {
        for ty in [
            "Null", "Bool", "Int", "Float", "String", "Duration", "Instant", "Bytes", "Secret",
            "Blob", "Any", "Table", "Enum", "Array", "OneOf",
        ] {
            if ty.starts_with(&prefix) {
                items.push(CompletionItem {
                    label: ty.to_string(),
                    kind: Some(CompletionItemKind::KEYWORD),
                    detail: Some("schema type".to_string()),
                    ..Default::default()
                });
            }
        }
    }
    // Unit suffixes after a numeric literal: the client replaces only
    // the unit part (a zero-width insertion right after the digits),
    // never the number itself.
    if let Some((digits, unit_prefix)) = split_numeric_prefix(&raw_prefix) {
        if !digits.is_empty() {
            let unit_cols = utf16_len(unit_prefix);
            let start = Position {
                line,
                character: character.saturating_sub(unit_cols),
            };
            for unit in UNIT_SUGGESTIONS {
                if unit.starts_with(unit_prefix) {
                    items.push(CompletionItem {
                        label: (*unit).to_string(),
                        kind: Some(CompletionItemKind::UNIT),
                        detail: Some("unit suffix".to_string()),
                        text_edit: Some(lsp_types::CompletionTextEdit::Edit(TextEdit {
                            range: Range {
                                start,
                                end: Position { line, character },
                            },
                            new_text: (*unit).to_string(),
                        })),
                        ..Default::default()
                    });
                }
            }
        }
    }
    // Root-level metadata keys (mode, capabilities, schema block).
    if scope_path.is_empty() {
        for (label, detail, insert) in [
            (
                "active_mode",
                "evaluation mode marker (\"config\" or \"data\")",
                "active_mode = \"data\"",
            ),
            (
                "active_capabilities",
                "declare the capabilities this document needs",
                "active_capabilities = [\"check\", \"eval\"]",
            ),
            ("schema", "schema block", "schema = {\n  \n}"),
        ] {
            if label.starts_with(&prefix) {
                items.push(CompletionItem {
                    label: label.to_string(),
                    kind: Some(CompletionItemKind::PROPERTY),
                    detail: Some(detail.to_string()),
                    insert_text: Some(insert.to_string()),
                    ..Default::default()
                });
            }
        }
    }
    items.sort_by(|a, b| a.label.cmp(&b.label));
    items
}

/// L-P63: the member prefix typed after `clock.` on the cursor line
/// (`clock.` -> Some(""), `clock.n` -> Some("n")); None otherwise.
fn clock_member_prefix(text: &str, line: u32, character: u32) -> Option<String> {
    let line_text = text.split('\n').nth(line as usize)?;
    let mut utf16 = 0u32;
    let mut cut = 0usize;
    for (byte, c) in line_text.char_indices() {
        if utf16 >= character {
            break;
        }
        utf16 += c.len_utf16() as u32;
        cut = byte + c.len_utf8();
    }
    let before = line_text[..cut.min(line_text.len())].trim_end();
    let idx = before.rfind("clock")?;
    let before_clock = &before[..idx];
    if before_clock
        .chars()
        .last()
        .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
    {
        return None;
    }
    let after_clock = before[idx + "clock".len()..].trim_start();
    let after_dot = after_clock.strip_prefix('.')?.trim_start();
    if after_dot
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        Some(after_dot.to_string())
    } else {
        None
    }
}

/// L-P63: whether the cursor sits inside any open `schema = { ... }`
/// block (nested Table blocks inside a schema block count as inside).
fn in_schema_block(text: &str, line: u32, character: u32) -> bool {
    let mut offset = 0usize;
    for (index, l) in text.split_inclusive('\n').enumerate() {
        if index as u32 == line {
            let mut utf16 = 0u32;
            let mut byte = 0usize;
            for c in l.chars() {
                if utf16 >= character {
                    break;
                }
                utf16 += c.len_utf16() as u32;
                byte += c.len_utf8();
            }
            offset += byte;
            break;
        }
        offset += l.len();
    }
    let before = &text[..offset.min(text.len())];
    let bytes = before.as_bytes();
    let mut stack: Vec<bool> = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
            }
            b'{' => {
                let mut j = i;
                while j > 0 && bytes[j - 1].is_ascii_whitespace() {
                    j -= 1;
                }
                let is_schema = j > 0 && bytes[j - 1] == b'=' && {
                    let mut k = j - 1;
                    while k > 0 && bytes[k - 1].is_ascii_whitespace() {
                        k -= 1;
                    }
                    let end = k;
                    let start = end.saturating_sub(6);
                    &before[start..end] == "schema"
                };
                stack.push(is_schema);
            }
            b'}' => {
                stack.pop();
            }
            _ => {}
        }
        i += 1;
    }
    stack.iter().any(|is_schema| *is_schema)
}

/// Unit suffixes offered after a numeric literal (spec/grammar.md §1.6).
const UNIT_SUGGESTIONS: &[&str] = &[
    "ns", "us", "ms", "s", "m", "h", "d", "week", "B", "KiB", "MiB", "GiB", "TiB", "KB", "MB",
    "GB", "TB", "%", "Hz", "kHz", "MHz", "GHz", "bps", "Kbps", "Mbps", "Gbps", "tokens", "ktokens",
    "Mtokens", "Pa", "bar", "psi", "V", "A", "W", "J", "kWh", "N", "deg", "rad", "rpm", "K", "Cel",
    "Fahr", "dB",
];

/// Split a completion prefix into its leading digits and the unit text
/// after them (`30m` -> `("30", "m")`, `30` -> `("30", "")`). Returns
/// `None` when the prefix does not start with a digit.
fn split_numeric_prefix(prefix: &str) -> Option<(&str, &str)> {
    if !prefix.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let split = prefix
        .char_indices()
        .find(|(_, c)| !c.is_ascii_digit())
        .map(|(i, _)| i)
        .unwrap_or(prefix.len());
    Some((&prefix[..split], &prefix[split..]))
}

// ------------------------------------------------------------------
// Formatting and symbols (LSP.008, LSP.010)
// ------------------------------------------------------------------

/// Formatting position of the end of a document (exclusive).
fn document_end(text: &str) -> Position {
    let mut line = 0u32;
    let mut character = 0u32;
    for ch in text.chars() {
        if ch == '\n' {
            line += 1;
            character = 0;
        } else {
            character += ch.len_utf16() as u32;
        }
    }
    Position { line, character }
}

/// Formatting sees only the buffer's own text. `open_doc` parses with
/// includes enabled and resolved, so `doc.module` holds included keys;
/// re-emitting that tree would inline private include content into the
/// user's file. The formatter contract requires a single-file parse.
fn formatting_module(doc: &Doc) -> Option<Module> {
    let options = ParseOptions {
        // Include statements are legal syntax in file context, but the
        // merge is skipped: formatting re-emits the buffer's own text.
        enable_includes: true,
        resolve_includes: false,
        ..Default::default()
    };
    active_core::parse_with(&doc.text, doc.uri.as_str(), options).ok()
}

/// Full-document formatting edit through the canonical engine. The
/// source's own style is preserved (`Style::Preserve`); a canonical
/// document yields no edit, so format-on-save is idempotent.
pub fn formatting_edits(doc: &Doc) -> Vec<TextEdit> {
    // Never reformat a buffer with parse errors: the recovering parser
    // produces a partial IR, and formatting that IR would rewrite the
    // user's broken text (turn `bad = = 2` into `bad = null`). Format
    // only once the document parses.
    if doc
        .parse_diags
        .iter()
        .any(|d| d.severity == Severity::Error)
    {
        return Vec::new();
    }
    let Some(module) = formatting_module(doc) else {
        return Vec::new();
    };
    // A document the parser had to repair is not formatted
    // (spec/formatter.md section 2, LANG-D-001): the edits would bake the
    // repair into the buffer. The published diagnostics explain the fix.
    if !module.healing.is_empty() {
        return Vec::new();
    }
    // A refused format yields no edit: the client must never apply text
    // the formatter could not vouch for.
    let Ok(formatted) = active_core::fmt::try_format(&module, active_core::Style::Preserve) else {
        return Vec::new();
    };
    if formatted == doc.text {
        return Vec::new();
    }
    vec![TextEdit {
        range: Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: document_end(&doc.text),
        },
        new_text: formatted,
    }]
}

/// Range formatting: compute the single canonical diff hunk and return
/// it only when it lies inside the requested line range. Clients keep
/// full-document formatting for wide changes; a hunk that spills past
/// the selection yields no edit rather than corrupting neighboring
/// lines (spec/lsp.md §2.2).
pub fn range_formatting_edits(doc: &Doc, range: Range) -> Vec<TextEdit> {
    if doc
        .parse_diags
        .iter()
        .any(|d| d.severity == Severity::Error)
    {
        return Vec::new();
    }
    let Some(module) = formatting_module(doc) else {
        return Vec::new();
    };
    // A document the parser had to repair is not formatted (LANG-D-001):
    // the edit would bake the repair into the buffer. Same rule as
    // `formatting_edits`.
    if !module.healing.is_empty() {
        return Vec::new();
    }
    let Ok(formatted) = active_core::fmt::try_format(&module, active_core::Style::Preserve) else {
        return Vec::new();
    };
    if formatted == doc.text {
        return Vec::new();
    }
    let original: Vec<&str> = doc.text.split('\n').collect();
    let updated: Vec<&str> = formatted.split('\n').collect();
    let mut prefix = 0usize;
    while prefix < original.len() && prefix < updated.len() && original[prefix] == updated[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < original.len().saturating_sub(prefix)
        && suffix < updated.len().saturating_sub(prefix)
        && original[original.len() - 1 - suffix] == updated[updated.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let original_end = original.len() - suffix;
    let updated_end = updated.len() - suffix;
    let sel_start = range.start.line as usize;
    let sel_end = range.end.line as usize;
    // The hunk must start inside the selection and end before its last
    // line, so every replaced byte sits inside `range`. The replacement is
    // bounded too: a hunk that grows past the selection would rewrite
    // lines the client did not select.
    if prefix < sel_start || prefix > sel_end || original_end > sel_end || updated_end > sel_end {
        return Vec::new();
    }
    let mut new_text = updated[prefix..updated_end].join("\n");
    if original_end < original.len() {
        new_text.push('\n');
    }
    let end = if original_end < original.len() {
        Position {
            line: original_end as u32,
            character: 0,
        }
    } else {
        document_end(&doc.text)
    };
    vec![TextEdit {
        range: Range {
            start: Position {
                line: prefix as u32,
                character: 0,
            },
            end,
        },
        new_text,
    }]
}

/// Flat document symbols: every value path and `let` binding with its
/// source range, sorted by position then name (deterministic).
/// `SymbolInformation::deprecated` is a required struct field that the
/// protocol now expresses through `tags`; there is no other way to
/// construct the type, so the deprecated field is explicitly allowed.
#[allow(deprecated)]
pub fn document_symbols(doc: &Doc) -> Vec<SymbolInformation> {
    let mut out: Vec<SymbolInformation> = Vec::new();
    // Outline labels are key/let names and container paths: material text
    // renders the marker like any other copy.
    let profile = SecretProfile::with_context(&doc.module, None, None, Some(&doc.value_seeds));
    // A let binding's value node also appears in `value_paths` under the
    // binding name; emitting it there AND as a VARIABLE below produced two
    // identical entries (LANG-G-019). The binding loop owns that symbol.
    let binding_nodes: std::collections::HashSet<_> =
        doc.module.bindings.values().copied().collect();
    for (id, path) in doc.module.value_paths() {
        if path.is_empty() || !node_in_doc(doc, id) || binding_nodes.contains(&id) {
            continue;
        }
        let range = doc
            .module
            .node_spans
            .get(&id)
            .map(|span| range_of_span(&doc.text, span))
            .unwrap_or_default();
        let raw_name = path.rsplit('.').next().unwrap_or(&path).to_string();
        let name = profile
            .redact_authored_text(&raw_name)
            .unwrap_or_else(|| raw_name.clone());
        let container_name = path
            .rsplit_once('.')
            .map(|(parent, _)| profile.redact_path(parent));
        out.push(SymbolInformation {
            name,
            kind: if id_is_table(&doc.module, id) {
                SymbolKind::OBJECT
            } else {
                SymbolKind::FIELD
            },
            tags: None,
            deprecated: None,
            location: Location {
                uri: doc.uri.clone(),
                range,
            },
            container_name,
        });
    }
    for (name, id) in &doc.module.bindings {
        if !node_in_doc(doc, *id) {
            continue;
        }
        let range = doc
            .module
            .node_spans
            .get(id)
            .map(|span| range_of_span(&doc.text, span))
            .unwrap_or_default();
        out.push(SymbolInformation {
            name: profile
                .redact_authored_text(name)
                .unwrap_or_else(|| name.clone()),
            kind: SymbolKind::VARIABLE,
            tags: None,
            deprecated: None,
            location: Location {
                uri: doc.uri.clone(),
                range,
            },
            container_name: None,
        });
    }
    out.sort_by(|a, b| {
        (
            a.location.range.start.line,
            a.location.range.start.character,
            &a.name,
        )
            .cmp(&(
                b.location.range.start.line,
                b.location.range.start.character,
                &b.name,
            ))
    });
    out
}

fn id_is_table(module: &Module, id: NodeId) -> bool {
    matches!(module.get(id), Some(Node::Table { .. }))
}

/// Workspace symbols across every open document, filtered by a
/// case-insensitive substring of the name (empty query returns all).
pub fn workspace_symbols<'a>(
    docs: impl Iterator<Item = &'a Doc>,
    query: &str,
) -> Vec<SymbolInformation> {
    let needle = query.to_lowercase();
    let mut out: Vec<SymbolInformation> = Vec::new();
    for doc in docs {
        for symbol in document_symbols(doc) {
            if needle.is_empty() || symbol.name.to_lowercase().contains(&needle) {
                out.push(symbol);
            }
        }
    }
    out.sort_by(|a, b| {
        (
            a.location.uri.as_str(),
            a.location.range.start.line,
            &a.name,
        )
            .cmp(&(
                b.location.uri.as_str(),
                b.location.range.start.line,
                &b.name,
            ))
    });
    out
}

/// One core diagnostic as an LSP diagnostic: stable code, severity/// mapping per spec §4, span ranges, `"active"` source. Span-less
/// diagnostics publish as zero-length ranges at (0,0) rather than
/// vanishing.
fn to_lsp_diagnostic(text: &str, diag: &Diagnostic) -> lsp_types::Diagnostic {
    let starts = line_starts(text);
    to_lsp_diagnostic_indexed(text, &starts, diag)
}

/// Bulk-conversion form: the caller supplies the document text and its
/// cached line starts, so a thousand diagnostics cost one pass over the
/// text, not a thousand.
fn to_lsp_diagnostic_indexed(
    text: &str,
    starts: &[usize],
    diag: &Diagnostic,
) -> lsp_types::Diagnostic {
    let range = diag
        .span
        .as_ref()
        .map(|span| range_in(text, starts, span))
        .unwrap_or(Range {
            start: Position {
                line: 0,
                character: 0,
            },
            end: Position {
                line: 0,
                character: 0,
            },
        });
    let severity = match diag.severity {
        Severity::Error => Some(lsp_types::DiagnosticSeverity::ERROR),
        Severity::Warning => Some(lsp_types::DiagnosticSeverity::WARNING),
        Severity::Info => Some(lsp_types::DiagnosticSeverity::INFORMATION),
        Severity::Hint => Some(lsp_types::DiagnosticSeverity::HINT),
    };
    lsp_types::Diagnostic {
        range,
        severity,
        code: Some(lsp_types::NumberOrString::String(diag.code.clone())),
        source: Some("active".to_string()),
        message: diag.message.clone(),
        ..Default::default()
    }
}

/// Everything the client should show for the open document: parse
/// errors, evaluation diagnostics (hard failures converted at
/// open), lint findings, and healing notices (already merged into
/// the evaluation records — never appended twice). Sorted by
/// position then code for determinism (spec/lsp.md §4). Included
/// files publish under their own URIs via `diagnostics_by_file`.
pub fn diagnostics_for(doc: &Doc) -> Vec<lsp_types::Diagnostic> {
    diagnostics_by_file(doc, &|_: &str| None)
        .into_iter()
        .find(|(uri, _)| *uri == doc.uri)
        .map(|(_, diags)| diags)
        .unwrap_or_default()
}

/// Whether a diagnostic belongs to the open document: unstamped
/// records do; stamped ones must match the document's own file.
fn diag_in_doc(doc: &Doc, diag: &Diagnostic) -> bool {
    match (&doc.uri.to_file_path().ok(), &diag.file) {
        (_, None) => true,
        (Some(main), Some(stamped)) => stamped == &main.to_string_lossy().into_owned(),
        // A non-file buffer's sandbox diagnostics are stamped with the
        // URI spelling; publish those, not foreign-file records.
        (None, Some(stamped)) => stamped == doc.uri.as_str(),
    }
}

/// Zero-length range at the document start for unlocatable
/// diagnostics (span-less records, or foreign files whose text
/// cannot be read): published rather than vanished (spec §4).
fn zero_range() -> Range {
    Range {
        start: Position {
            line: 0,
            character: 0,
        },
        end: Position {
            line: 0,
            character: 0,
        },
    }
}

/// Diagnostics grouped by owning file URI: the open document plus
/// one entry per included file with diagnostics. Included spans
/// resolve against the included file's text (lookup from open
/// buffers, then disk); unreadable files fall back to zero ranges
/// on their own URI — never mis-ranged against the parent
/// (spec/lsp.md §4). Files sort by URI for determinism.
/// Stamp lint diagnostics that carry no file but belong to an included
/// node. Lint runs on the merged module; its L012/L014/L016/L017 records
/// omit the file, which would otherwise publish include-local spans on
/// the parent buffer.
fn stamp_included_lint(doc: &Module, diagnostics: &mut [Diagnostic]) {
    for diagnostic in diagnostics {
        if diagnostic.file.is_some() {
            continue;
        }
        let Some(span) = diagnostic.span.as_ref() else {
            continue;
        };
        let hit = doc
            .node_spans
            .iter()
            .find(|(_, node_span)| node_span.line == span.line && node_span.column == span.column)
            .and_then(|(node, _)| doc.node_files.get(node))
            .filter(|stamp| stamp.starts_with("include:"))
            .cloned();
        if let Some(file) = hit {
            diagnostic.file = Some(file);
        }
    }
}

fn sandbox_include_uri(stamped: &str, parent: &Url) -> Url {
    let parent_path = parent
        .to_file_path()
        .ok()
        .map(|path| path.to_string_lossy().into_owned());
    if stamped == parent.as_str() || parent_path.as_deref() == Some(stamped) {
        return parent.clone();
    }
    fn encode(text: &str, out: &mut String) {
        for byte in text.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'-' | b'_') {
                out.push(byte as char);
            } else {
                use std::fmt::Write as _;
                let _ = write!(out, "%{byte:02X}");
            }
        }
    }
    let mut uri = String::from("active-sandbox://include/");
    encode(parent.as_str(), &mut uri);
    uri.push('/');
    encode(stamped, &mut uri);
    Url::parse(&uri).unwrap_or_else(|_| {
        Url::parse("active-sandbox://include/invalid").expect("static fallback uri")
    })
}

pub fn diagnostics_by_file(
    doc: &Doc,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Vec<(Url, Vec<lsp_types::Diagnostic>)> {
    use std::collections::BTreeMap;
    let mut groups: BTreeMap<String, (Url, Vec<lsp_types::Diagnostic>)> = BTreeMap::new();
    // The open document always publishes (possibly empty): clients
    // clear stale markers on every open/change.
    groups.insert(doc.uri.to_string(), (doc.uri.clone(), Vec::new()));
    // One line index per file, not per diagnostic (LANG-C-005 follow-up):
    // a duplicate-key document publishes one warning per duplicate, and
    // re-splitting the text for each of them made publishing quadratic
    // (2.8 s for 20k warnings on a 120 KB buffer, 80 s for a 3 MB one).
    let mut indexes: std::collections::HashMap<String, (String, Vec<usize>)> =
        std::collections::HashMap::new();
    let doc_index = line_starts(&doc.text);
    for diag in doc
        .parse_diags
        .iter()
        .chain(doc.eval_diags.iter())
        .chain(doc.lint_diags.iter())
    {
        if diag_in_doc(doc, diag) {
            groups
                .entry(doc.uri.to_string())
                .or_insert_with(|| (doc.uri.clone(), Vec::new()))
                .1
                .push(to_lsp_diagnostic_indexed(&doc.text, &doc_index, diag));
        } else if let Some(stamped) = diag.file.as_deref() {
            if doc.sandboxed {
                // Closure identities are root-relative keys, not host
                // paths. Publish them on a synthetic include URI with a
                // zero range; never disk-resolve or mis-range the parent.
                let uri = sandbox_include_uri(stamped, &doc.uri);
                let mut fallback = to_lsp_diagnostic("", diag);
                fallback.range = zero_range();
                groups
                    .entry(uri.to_string())
                    .or_insert_with(|| (uri, Vec::new()))
                    .1
                    .push(fallback);
                continue;
            }
            let uri = Url::from_file_path(stamped).unwrap_or_else(|_| doc.uri.clone());
            let converted = match lookup(stamped) {
                Some(text) => {
                    let entry = indexes.entry(stamped.to_string()).or_insert_with(|| {
                        let starts = line_starts(&text);
                        (text, starts)
                    });
                    to_lsp_diagnostic_indexed(&entry.0, &entry.1, diag)
                }
                None => {
                    let mut fallback = to_lsp_diagnostic("", diag);
                    fallback.range = zero_range();
                    fallback
                }
            };
            groups
                .entry(uri.to_string())
                .or_insert_with(|| (uri, Vec::new()))
                .1
                .push(converted);
        }
    }
    groups
        .into_values()
        .map(|(uri, mut diags)| {
            diags.sort_by(|a, b| {
                (a.range.start.line, a.range.start.character)
                    .cmp(&(b.range.start.line, b.range.start.character))
                    .then_with(|| code_key(a).cmp(&code_key(b)))
            });
            (uri, diags)
        })
        .collect()
}

/// Sort key for a published diagnostic's stable code.
fn code_key(d: &lsp_types::Diagnostic) -> String {
    match d.code.as_ref() {
        Some(lsp_types::NumberOrString::String(s)) => s.clone(),
        Some(lsp_types::NumberOrString::Number(n)) => n.to_string(),
        None => String::new(),
    }
}

/// Static kind name of a binding expression for `let` inlay hints:
/// literals, arrays, tables, and strings. Anything dynamic (refs,
/// env, interpolation, arithmetic) yields nothing.
fn static_node_kind(module: &Module, id: NodeId) -> Option<&'static str> {
    match module.get(id) {
        Some(Node::Literal(value)) => Some(value_kind(value)),
        Some(Node::Array { .. }) => Some("Array"),
        Some(Node::Table { .. }) => Some("Table"),
        Some(Node::Interpolate { .. }) => Some("String"),
        _ => None,
    }
}

/// Inlay hints for a document: after each data key's value and each
/// `let` binding, its type (`: Int`); durations and quantities
/// append the normalized form (`: Duration = 5000 ms`). Schema
/// types win over value kinds; secrets hint `: Secret` only.
/// Hints outside `range` (when given) are withheld (spec/lsp.md §4).
pub fn inlay_hints(doc: &Doc, range: Option<Range>) -> Vec<InlayHint> {
    let mut out = Vec::new();
    // Structural material never gets a normalized value hint: a plain
    // binding used as a secret locator is still material. Use the
    // evaluated Match selections too, so a material Match result path is
    // never treated as benign here.
    let profile = SecretProfile::with_context(&doc.module, None, None, Some(&doc.value_seeds));
    let mut push = |position: Position, label: String| {
        if let Some(filter) = range {
            if position < filter.start || position > filter.end {
                return;
            }
        }
        out.push(InlayHint {
            position,
            label: lsp_types::InlayHintLabel::String(label),
            kind: Some(InlayHintKind::TYPE),
            text_edits: None,
            tooltip: None,
            padding_left: Some(true),
            padding_right: None,
            data: None,
        });
    };
    // Data keys: schema type, else evaluated value kind.
    for (id, path) in doc.module.value_paths() {
        if !node_in_doc(doc, id) {
            continue;
        }
        let Some(span) = doc.module.node_spans.get(&id) else {
            continue;
        };
        let position = range_of_span(&doc.text, span).end;
        let mut label = match schema_type_at_with_profile(&doc.module, &path, &profile) {
            Some(typ) => format!(": {typ}"),
            None => match doc
                .value
                .as_ref()
                .and_then(|root| value_at_path(root, &path))
            {
                Some(value) => format!(": {}", value_kind(value)),
                None => continue,
            },
        };
        // Normalized form for durations and quantities (redacted
        // values never appear: secrets take the kind-only branch).
        // Byte quantities evaluate to plain integers, so the source
        // unit comes from the Quantity node when the value no longer
        // carries it.
        if !profile.node_is_secret(id) && !profile.path_is_secret(&path) {
            if let Some(root) = doc.value.as_ref() {
                match value_at_path(root, &path) {
                    Some(Value::DurationMs(ms)) => label.push_str(&format!(" = {ms} ms")),
                    Some(Value::Quantity(n, unit)) => {
                        label.push_str(&format!(" = {n} {}", unit.suffix()));
                    }
                    Some(Value::Int(n)) => {
                        if let Some(Node::Quantity { unit, .. }) = doc.module.get(id) {
                            label.push_str(&format!(" = {n} {}", unit.suffix()));
                        }
                    }
                    _ => {}
                }
            }
        }
        push(position, label);
    }
    // `let` bindings: static kinds only.
    let mut bindings: Vec<(&String, &NodeId)> = doc.module.bindings.iter().collect();
    bindings.sort_by(|a, b| a.0.cmp(b.0));
    for (_name, id) in bindings {
        if !node_in_doc(doc, *id) {
            continue;
        }
        let (Some(kind), Some(span)) = (
            static_node_kind(&doc.module, *id),
            doc.module.node_spans.get(id),
        ) else {
            continue;
        };
        push(range_of_span(&doc.text, span).end, format!(": {kind}"));
    }
    out.sort_by(|a, b| {
        (a.position.line, a.position.character).cmp(&(b.position.line, b.position.character))
    });
    out
}

// ------------------------------------------------------------------
// Code actions (C-045, spec/lsp.md §5).
// ------------------------------------------------------------------

/// Auto-apply confidence tier for healing actions (spec/healing.md,
/// C-016): repairs at or above this apply without asking.
const HEAL_APPLY_CONFIDENCE: f64 = 0.95;

/// Whether two LSP ranges touch (point selections inclusive): a
/// cursor parked at a diagnostic's edge counts as "at" it, so
/// touching edges qualify alongside overlaps.
fn ranges_touch(a: Range, b: Range) -> bool {
    let (a_start, a_end) = (
        (a.start.line, a.start.character),
        (a.end.line, a.end.character),
    );
    let (b_start, b_end) = (
        (b.start.line, b.start.character),
        (b.end.line, b.end.character),
    );
    a_start <= b_end && b_start <= a_end
}

/// All publishable diagnostics for action matching: parse, eval
/// (hard failures converted), lint. Healing rides inside the
/// evaluation records (merged once — see `diagnostics_for`).
fn action_diags(doc: &Doc) -> impl Iterator<Item = &Diagnostic> {
    // Only diagnostics the open buffer owns. An include's diagnostic is
    // published under the include's URI with include-local spans; an
    // action built from it would range against this buffer's text and
    // write into the wrong document (L-P46 review).
    doc.parse_diags
        .iter()
        .chain(doc.eval_diags.iter())
        .chain(doc.lint_diags.iter())
        .filter(move |diagnostic| diag_in_doc(doc, diagnostic))
}

/// Quickfix actions at a request range: healing repairs, extract
/// let, style conversions, missing depends_on entries — sorted by
/// title for determinism (spec/lsp.md §5).
pub fn code_actions(doc: &Doc, range: Range) -> Vec<CodeAction> {
    // A closure-backed Doc has no host file context: repair/depends_on
    // actions re-parse with a path, and include diagnostics are not
    // host files. Offer no disk-influenced actions.
    if doc.sandboxed {
        return Vec::new();
    }
    let mut out = Vec::new();
    out.extend(heal_actions(doc, range));
    out.extend(extract_action(doc, range));
    out.extend(convert_actions(doc));
    out.extend(depends_on_actions(doc, range));
    out.extend(mode_marker_action(doc, range));
    out.extend(annotation_action(doc, range));
    out.extend(repair_plan_action(doc));
    out.extend(mechanical_actions(doc, range));
    out.sort_by(|a, b| a.title.cmp(&b.title));
    out
}

/// Per-diagnostic mechanical fixes from the shipped suggest planner
/// (spec/lsp.md §5, action 8): a safe `KeyTypo` rename or a `T004` fill
/// with a static literal default. The directive is the exact line
/// `active patch` prints; inserting it at the document head (after a BOM)
/// is the edit the patch engine applies, so one `TextEdit` is atomic
/// (L-P41). Diagnostics with no mechanical directive get no action.
fn mechanical_actions(doc: &Doc, range: Range) -> Vec<CodeAction> {
    let profile = SecretProfile::analyze(&doc.module);
    let mut out = Vec::new();
    for diag in action_diags(doc) {
        let diag_range = diag
            .span
            .as_ref()
            .map(|span| range_of_span(&doc.text, span))
            .unwrap_or_else(zero_range);
        if !ranges_touch(diag_range, range) {
            continue;
        }
        for suggestion in active_core::convert::suggest_patches_structured_with_profile(
            &doc.module,
            std::slice::from_ref(diag),
            &profile,
        ) {
            let title = match suggestion.kind {
                active_core::convert::PatchKind::Rename => "Mechanical fix (rename)",
                active_core::convert::PatchKind::Fill => "Mechanical fix (fill)",
            };
            let insert = Position {
                line: 0,
                character: line_zero_column(doc),
            };
            out.push(CodeAction {
                title: title.to_string(),
                kind: Some(CodeActionKind::QUICKFIX),
                diagnostics: Some(vec![to_lsp_diagnostic(&doc.text, diag)]),
                edit: Some(single_file_edit(
                    doc.uri.clone(),
                    TextEdit {
                        range: Range {
                            start: insert,
                            end: insert,
                        },
                        new_text: format!("{}\n", suggestion.directive),
                    },
                )),
                ..Default::default()
            });
        }
    }
    out
}

/// Offer the Data Mode marker when the document does not declare one
/// and the request reaches the root (spec/mode.md; LSP.007).
fn mode_marker_action(doc: &Doc, range: Range) -> Vec<CodeAction> {
    if range.start.line > 0 || range.start.character > 0 {
        return Vec::new();
    }
    if doc.module.mode_marker {
        return Vec::new();
    }
    // A BOM occupies character 0: insert after it, never before.
    let character = u32::from(doc.text.starts_with('\u{feff}'));
    vec![CodeAction {
        title: "Set active_mode = \"data\"".to_string(),
        kind: Some(CodeActionKind::QUICKFIX),
        edit: Some(single_file_edit(
            doc.uri.clone(),
            TextEdit {
                range: Range {
                    start: Position { line: 0, character },
                    end: Position { line: 0, character },
                },
                new_text: "active_mode = \"data\"\n\n".to_string(),
            },
        )),
        ..Default::default()
    }]
}

/// Whether `line` (0-based) sits inside a string token. The opening
/// line itself is not inside; continuation lines are. Token spans honor
/// escapes, comments, and single-line strings, which a raw text scan
/// cannot. Plain `"…"`/`'…'` strings may span physical lines too, so
/// all four kinds participate.
fn inside_string_literal(doc: &Doc, line: u32) -> bool {
    use active_core::parser::{Lexer, TokenKind};
    let lexed = Lexer::new(&doc.text).tokenize();
    let target = line + 1;
    lexed.tokens.iter().any(|token| {
        matches!(
            token.kind,
            TokenKind::String(_)
                | TokenKind::SingleString
                | TokenKind::MlString(_)
                | TokenKind::MlSingleString
        ) && token.line < target
            && token.end_line >= target
    })
}

/// Insertion column for a line-0 edit: a BOM is not addressable
/// content, so every zero-width insert must land after it.
fn line_zero_column(doc: &Doc) -> u32 {
    u32::from(doc.text.starts_with('\u{feff}'))
}

/// Offer `@ai_immutable: true` above the statement under the cursor.
/// The action inserts a comment; it never rewrites the value.
fn annotation_action(doc: &Doc, range: Range) -> Vec<CodeAction> {
    // A continuation line of a multi-line string is value text, not a
    // statement: annotating it would rewrite the value.
    if inside_string_literal(doc, range.start.line) {
        return Vec::new();
    }
    let Some(line) = doc.text.split('\n').nth(range.start.line as usize) else {
        return Vec::new();
    };
    let trimmed = line.trim_start();
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with('@')
        || trimmed.starts_with('[')
        || !trimmed.contains('=')
    {
        return Vec::new();
    }
    vec![CodeAction {
        title: "Mark binding @ai_immutable".to_string(),
        kind: Some(CodeActionKind::QUICKFIX),
        edit: Some(single_file_edit(
            doc.uri.clone(),
            TextEdit {
                range: Range {
                    start: Position {
                        line: range.start.line,
                        character: if range.start.line == 0 {
                            line_zero_column(doc)
                        } else {
                            0
                        },
                    },
                    end: Position {
                        line: range.start.line,
                        character: if range.start.line == 0 {
                            line_zero_column(doc)
                        } else {
                            0
                        },
                    },
                },
                new_text: "# @ai_immutable: true\n".to_string(),
            },
        )),
        ..Default::default()
    }]
}

/// Offer the multi-step safe repair plan as one document edit. The
/// plan is computed by the shipped repair engine (strict engine,
/// bounded steps), so the action and `active repair` agree by
/// construction (LSP.007, REPAIR-UI semantics).
fn repair_plan_action(doc: &Doc) -> Vec<CodeAction> {
    // A closure-backed Doc has no host file context: repair re-parses
    // with a path and would read outside the closure. Offer no plan.
    if doc.sandboxed {
        return Vec::new();
    }
    // Same engine contract as the rest of the server: hermetic (no
    // ambient environment), strict budget, and the buffer's own
    // include context so an included schema plans the same repair the
    // CLI does.
    let mut engine = Engine::hermetic();
    engine.budget = active_core::Budget::strict();
    let file_ctx = doc.uri.to_file_path().ok();
    let outcome = active_core::convert::repair_with_engine(
        &doc.text,
        active_core::diag::RepairGoal::Validate,
        &[],
        8,
        &engine,
        file_ctx.as_deref(),
    );
    if outcome.steps.is_empty() || outcome.repaired_source == doc.text {
        return Vec::new();
    }
    let safe = outcome.steps.iter().filter(|step| step.safe).count();
    if safe == 0 {
        return Vec::new();
    }
    let noun = if outcome.steps.len() == 1 {
        "step"
    } else {
        "steps"
    };
    vec![CodeAction {
        title: format!("Apply safe repair plan ({} {noun})", outcome.steps.len()),
        kind: Some(CodeActionKind::QUICKFIX),
        edit: Some(single_file_edit(
            doc.uri.clone(),
            TextEdit {
                range: Range {
                    start: Position {
                        line: 0,
                        character: 0,
                    },
                    end: document_end(&doc.text),
                },
                new_text: outcome.repaired_source,
            },
        )),
        ..Default::default()
    }]
}

/// One edit to one file, as a workspace edit.
fn single_file_edit(uri: Url, edit: TextEdit) -> WorkspaceEdit {
    let mut changes = HashMap::new();
    changes.insert(uri, vec![edit]);
    WorkspaceEdit {
        changes: Some(changes),
        document_changes: None,
        change_annotations: None,
    }
}

/// Apply-healing actions for H-diagnostics touching the range whose
/// repair confidence reaches the auto-apply tier. Application honors
/// repair shape: empty `original` inserts at a point, otherwise the
/// span is replaced — except `InsertQuote`, whose diagnostic span
/// points at the string's opening delimiter while the repair belongs
/// at the string token's end (the coordinates the lexer healed
/// from); without that token no action is offered.
fn heal_actions(doc: &Doc, range: Range) -> Vec<CodeAction> {
    let mut out = Vec::new();
    for diag in action_diags(doc) {
        if !diag.code.starts_with('H') || diag.confidence < HEAL_APPLY_CONFIDENCE {
            continue;
        }
        let Some(repair) = diag.repair.as_ref() else {
            continue;
        };
        // Confidence alone is not enough: an explicitly unsafe
        // repair (H005 similarity without a passing safety check)
        // must never present as apply-ready, however it scored.
        if !repair.safe {
            continue;
        }
        let diag_range = diag
            .span
            .as_ref()
            .map(|span| range_of_span(&doc.text, span))
            .unwrap_or(zero_range());
        if !ranges_touch(diag_range, range) {
            continue;
        }
        let edit_range = match repair.kind {
            RepairKind::InsertQuote => {
                let Some(insert_at) = string_token_end(&doc.text, diag.span.as_ref()) else {
                    continue;
                };
                Range {
                    start: insert_at,
                    end: insert_at,
                }
            }
            _ if repair.original.is_empty() => Range {
                start: diag_range.start,
                end: diag_range.start,
            },
            _ => diag_range,
        };
        out.push(CodeAction {
            title: format!("Apply healing ({})", diag.code),
            kind: Some(CodeActionKind::QUICKFIX),
            diagnostics: Some(vec![to_lsp_diagnostic(&doc.text, diag)]),
            edit: Some(single_file_edit(
                doc.uri.clone(),
                TextEdit {
                    range: edit_range,
                    new_text: repair.suggested.clone(),
                },
            )),
            ..Default::default()
        });
    }
    out
}

/// End position of the string token starting at a span (1-based core
/// coordinates): locates the unterminated-string repair's true
/// insertion point. String tokens never span... they can span lines
/// (multi-line); the token end is authoritative either way.
fn string_token_end(text: &str, span: Option<&active_core::diag::Span>) -> Option<Position> {
    use active_core::parser::TokenKind as K;
    let span = span?;
    let mut lexer = active_core::parser::Lexer::new(text);
    for tok in lexer.tokenize().tokens {
        match tok.kind {
            K::String(_) | K::SingleString | K::MlString(_) | K::MlSingleString
                if tok.line == span.line && tok.col == span.column =>
            {
                return Some(core_to_lsp(text, tok.end_line, tok.end_col));
            }
            _ => {}
        }
    }
    None
}

/// Byte range of a core span, for containment checks against
/// selection offsets. Core positions are 1-based character
/// coordinates — never passed as UTF-16 columns (non-BMP characters
/// occupy two UTF-16 units but one character column).
fn span_byte_range(text: &str, span: &active_core::diag::Span) -> Option<(usize, usize)> {
    let start = core_offset(text, span.line, span.column);
    let end = core_offset(text, span.end_line, span.end_column);
    (start <= end).then_some((start, end))
}

/// Byte offset of a 1-based core (line, character-column) position:
/// the character-aware counterpart to `offset_of` (which takes
/// 0-based UTF-16). Out-of-range positions clamp to the document,
/// like every other mapping in this backend.
fn core_offset(text: &str, line_1: u32, col_1: u32) -> usize {
    let mut offset = 0usize;
    for (i, l) in text.split('\n').enumerate() {
        if i as u32 == line_1.saturating_sub(1) {
            let char_idx = (col_1.saturating_sub(1) as usize).min(l.chars().count());
            let mut byte = 0usize;
            for (j, c) in l.chars().enumerate() {
                if j >= char_idx {
                    break;
                }
                byte += c.len_utf8();
            }
            return offset + byte;
        }
        offset += l.len() + 1;
    }
    text.len()
}

/// Whether a byte range is extractable as a `let` value: some single
/// non-table value node's span must match it EXACTLY (partial-token
/// selections would emit invalid lets or corrupt the original), and
/// every reference inside must resolve to a `let` binding or a root
/// key — moving a scope-relative reference to document scope would
/// rebind it. Tables (inline or block) are excluded, as are schema
/// and patch nodes. Anything else is withheld rather than emitted
/// as an invalid let.
fn is_value_expression(doc: &Doc, start: usize, end: usize) -> bool {
    // LANG-G-004: the selection must be a COMPLETE value expression, not an
    // operator or a partial token that happens to share a span with a node
    // (selecting the `+` in `8080 + 80` used to offer `let extracted = +`).
    // Two independent checks, both cheap:
    //   1. it sits in a value position (preceded by `=`, an opener, or a
    //      separator; followed by a closer, a separator, or a line end), so
    //      a key name is never extracted by itself; and
    //   2. it parses on its own as a value (`x = <selection>`), which rejects
    //      operators, partial tokens, and multi-statement text.
    let Some(selected) = doc.text.get(start..end) else {
        return false;
    };
    if selected.trim().is_empty() {
        return false;
    }
    let before = doc.text[..start].trim_end().chars().next_back();
    let after = doc.text[end..].trim_start().chars().next();
    // Operands of a larger expression are values too: an operator on
    // either side means "inside an expression", not "this is a key".
    let operator = |c: char| {
        matches!(
            c,
            '+' | '-' | '*' | '/' | '%' | '?' | '<' | '>' | '!' | '&' | '|'
        )
    };
    // `=` is only an operator when doubled (`==`): a single `=` AFTER the
    // selection means the selection is a key (`port = 1`), which must never
    // be extracted as a value.
    let comparison_after = after == Some('=')
        && doc.text[end..]
            .trim_start()
            .strip_prefix('=')
            .is_some_and(|rest| rest.trim_start().starts_with('='));
    let value_position_before = matches!(before, None | Some('=' | '(' | '[' | '{' | ',' | ':'))
        || before.is_some_and(operator);
    let value_position_after = matches!(
        after,
        None | Some('\n' | '\r' | ',' | ')' | ']' | '}' | '#')
    ) || after.is_some_and(operator)
        || comparison_after;
    if !value_position_before || !value_position_after {
        return false;
    }
    if active_core::parse(&format!("x = {selected}\n"), "extract-probe").is_err() {
        return false;
    }
    // Scope safety for references inside the selection.
    let mut paths: HashMap<NodeId, String> = HashMap::new();
    for (id, path) in doc.module.value_paths() {
        paths.insert(id, path);
    }
    for (i, node) in doc.module.arena.iter().enumerate() {
        let Node::Ref(target) = node else {
            continue;
        };
        let Some(span) = doc.module.node_spans.get(&NodeId(i as u32)) else {
            continue;
        };
        let Some((ref_start, ref_end)) = span_byte_range(&doc.text, span) else {
            continue;
        };
        if ref_start < start || ref_end > end {
            continue;
        }
        if doc.module.bindings.values().any(|id| id == target) {
            continue;
        }
        match paths.get(target) {
            // Root keys resolve at document scope like bindings.
            Some(path) if !path.contains('.') => {}
            _ => return false,
        }
    }
    true
}

/// Extract-let action for a non-empty selection: insert the binding
/// after the last top-level `let` (or at the top of file) and
/// replace the selection with the fresh name.
fn extract_action(doc: &Doc, range: Range) -> Vec<CodeAction> {
    if range.start == range.end {
        return Vec::new();
    }
    let start = offset_of(&doc.text, range.start.line, range.start.character);
    let end = offset_of(&doc.text, range.end.line, range.end.character);
    if start >= end || !is_value_expression(doc, start, end) {
        return Vec::new();
    }
    let Some(selected) = doc.text.get(start..end).map(str::to_string) else {
        return Vec::new();
    };
    if selected.trim().is_empty() {
        return Vec::new();
    }
    // Fresh name past existing bindings and root keys.
    let mut name = "extracted".to_string();
    let mut counter = 2u32;
    let root_taken = |candidate: &str| {
        doc.module.bindings.contains_key(candidate)
            || doc
                .module
                .root
                .and_then(|root| doc.module.get(root))
                .and_then(|node| match node {
                    Node::Table { fields } => Some(fields.contains_key(candidate)),
                    _ => None,
                })
                .unwrap_or(false)
    };
    while root_taken(&name) {
        name = format!("extracted{counter}");
        counter += 1;
    }
    // Insertion after the last top-level `let` (or at the top of
    // file). Top-level means column 1: nested lets inside brace
    // blocks are indented by the canonical layout (a column-1 let
    // inside braces is pathological formatting the formatter would
    // fix — and inserting beside it stays valid regardless).
    let mut lexer = active_core::parser::Lexer::new(&doc.text);
    let last_let = lexer
        .tokenize()
        .tokens
        .iter()
        .filter(|tok| matches!(tok.kind, active_core::parser::TokenKind::Let) && tok.col == 1)
        .map(|tok| tok.line)
        .max();
    let (insert_at, insert_text) = match last_let {
        Some(line_1) => {
            let line_0 = line_1.saturating_sub(1);
            let width = doc
                .text
                .split('\n')
                .nth(line_0 as usize)
                .map(line_content_width)
                .unwrap_or(0);
            (
                Position {
                    line: line_0,
                    character: width,
                },
                format!("\nlet {name} = {selected}"),
            )
        }
        None => (
            Position {
                line: 0,
                character: line_zero_column(doc),
            },
            format!("let {name} = {selected}\n"),
        ),
    };
    let mut changes = HashMap::new();
    changes.insert(
        doc.uri.clone(),
        vec![
            TextEdit {
                range: Range {
                    start: insert_at,
                    end: insert_at,
                },
                new_text: insert_text,
            },
            TextEdit {
                range,
                new_text: name.clone(),
            },
        ],
    );
    vec![CodeAction {
        title: format!("Extract to let `{name}`"),
        kind: Some(CodeActionKind::QUICKFIX),
        edit: Some(WorkspaceEdit {
            changes: Some(changes),
            document_changes: None,
            change_annotations: None,
        }),
        ..Default::default()
    }]
}

/// Style-conversion actions: each direction offered only when it
/// would change the text, through the exact formatter.
fn convert_actions(doc: &Doc) -> Vec<CodeAction> {
    // Style conversion formats the whole file; never offer it for a
    // buffer with parse errors (the recovering IR is partial, and the
    // rewrite would corrupt the user's broken text).
    if doc
        .parse_diags
        .iter()
        .any(|d| d.severity == Severity::Error)
    {
        return Vec::new();
    }
    let Some(module) = formatting_module(doc) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let lines: Vec<&str> = doc.text.split('\n').collect();
    let full = Range {
        start: Position {
            line: 0,
            character: 0,
        },
        end: Position {
            line: lines.len().saturating_sub(1) as u32,
            character: lines.last().map(|l| line_content_width(l)).unwrap_or(0),
        },
    };
    for (label, style) in [
        ("brace", active_core::Style::Brace),
        ("indent", active_core::Style::Indent),
    ] {
        let Ok(converted) = active_core::fmt::try_format(&module, style) else {
            continue;
        };
        if converted == doc.text {
            continue;
        }
        out.push(CodeAction {
            title: format!("Convert to {label} style"),
            kind: Some(CodeActionKind::QUICKFIX),
            edit: Some(single_file_edit(
                doc.uri.clone(),
                TextEdit {
                    range: full,
                    new_text: converted,
                },
            )),
            ..Default::default()
        });
    }
    out
}

/// Missing-depends_on actions for L002 diagnostics touching the
/// range: append into the existing array, or create the line at the
/// scope's depth. The missing name parses from the diagnostic's
/// quoted message; the scope resolves from its path field.
fn depends_on_actions(doc: &Doc, range: Range) -> Vec<CodeAction> {
    let mut out = Vec::new();
    for diag in doc.lint_diags.iter() {
        // Lint runs on the merged module; an include-local L002 carries
        // include spans and must not edit the parent buffer (L-P46
        // review). The same ownership rule as every other action.
        if !diag_in_doc(doc, diag) {
            continue;
        }
        if diag.code != "L002" {
            continue;
        }
        // Machine repair metadata identifies the diagnostic even if
        // the prose ever changes; the message prefix is the fallback
        // for records predating the metadata.
        let has_repair = matches!(&diag.repair, Some(repair)
            if matches!(&repair.kind, RepairKind::Other(kind) if kind == "add_depends_on"));
        if !(has_repair || diag.message.starts_with("missing depends_on entry for '")) {
            continue;
        }
        let diag_range = diag
            .span
            .as_ref()
            .map(|span| range_of_span(&doc.text, span))
            .unwrap_or(zero_range());
        if !ranges_touch(diag_range, range) {
            continue;
        }
        // The missing path rides the repair record when present
        // (machine-readable); prose parsing is the fallback for
        // diagnostics predating the repair metadata.
        let name = match &diag.repair {
            Some(repair) if repair.original.is_empty() && !repair.suggested.is_empty() => {
                repair.suggested.clone()
            }
            _ => {
                let Some(parsed) = diag
                    .message
                    .strip_prefix("missing depends_on entry for '")
                    .and_then(|rest| rest.strip_suffix('\''))
                else {
                    continue;
                };
                parsed.to_string()
            }
        };
        let scope_path = diag.path.as_deref().unwrap_or("");
        let table = if scope_path.is_empty() {
            doc.module.root
        } else {
            doc.module.resolve_value_path(scope_path)
        };
        let Some(table) = table else {
            continue;
        };
        let edit = match doc.module.depends_on.get(&table) {
            // Append after the `[`: `"name", ` (or `"name"` into an
            // empty array, avoiding a trailing comma).
            Some(dep) => {
                let at = offset_of(
                    &doc.text,
                    dep.span.line.saturating_sub(1),
                    dep.span.column.saturating_sub(1),
                );
                let insert_text = if dep.paths.is_empty() {
                    format!("\"{name}\"")
                } else {
                    format!("\"{name}\", ")
                };
                // The span starts at the array's `[` by construction
                // (spec/linter.md §2); anything else is unsafe.
                if doc.text.get(at..at + 1) != Some("[") {
                    continue;
                }
                let position = position_of(&doc.text, at + 1);
                TextEdit {
                    range: Range {
                        start: position,
                        end: position,
                    },
                    new_text: insert_text,
                }
            }
            // Create the line at the scope's depth (formatter
            // canonicalizes placement on the next run).
            None => {
                let depth = scopes(doc)
                    .iter()
                    .find(|scope| scope.path == scope_path)
                    .map(|scope| scope.depth)
                    .unwrap_or(0);
                let (line_1, own_span) = match doc.module.node_spans.get(&table) {
                    Some(span) => (span.line, true),
                    None => (1, false),
                };
                let at = if scope_path.is_empty() || !own_span {
                    Position {
                        line: 0,
                        character: line_zero_column(doc),
                    }
                } else {
                    Position {
                        line: line_1,
                        character: 0,
                    }
                };
                TextEdit {
                    range: Range { start: at, end: at },
                    new_text: format!("{}depends_on = [\"{name}\"]\n", "  ".repeat(depth)),
                }
            }
        };
        out.push(CodeAction {
            title: format!("Add depends_on entry for '{name}'"),
            kind: Some(CodeActionKind::QUICKFIX),
            diagnostics: Some(vec![to_lsp_diagnostic(&doc.text, diag)]),
            edit: Some(single_file_edit(doc.uri.clone(), edit)),
            ..Default::default()
        });
    }
    out
}

// ------------------------------------------------------------------
// Dependency-graph queries (C-049, spec/graph.md §5).
// ------------------------------------------------------------------

/// Whole-document graph snapshot: Mermaid, DOT, and the JSON model.
pub fn graph_snapshot(doc: &Doc) -> (String, String, JsonValue) {
    (
        active_core::graph::to_mermaid(&doc.module),
        active_core::graph::to_dot(&doc.module),
        active_core::graph::to_graph_json(&doc.module),
    )
}

/// Impact query at a 0-based cursor: the symbol's path plus the
/// sorted paths of everything that transitively depends on it.
/// Identifiers and interpolation references initiate (like
/// references); anything else yields None.
pub fn impact_at(doc: &Doc, line: u32, character: u32) -> Option<(String, Vec<String>)> {
    let (_, target) = symbol_at(doc, line, character)?;
    let (node, path) = match &target {
        Target::Let { name, node } => (*node, name.clone()),
        Target::Key { path, node } => (*node, path.clone()),
    };
    Some((path, active_core::graph::impact_paths(&doc.module, node)))
}

/// Why query at a 0-based cursor: the symbol's path plus the sorted
/// paths it transitively depends on. Same initiation as impact.
pub fn why_at(doc: &Doc, line: u32, character: u32) -> Option<(String, Vec<String>)> {
    let (_, target) = symbol_at(doc, line, character)?;
    let (node, path) = match &target {
        Target::Let { name, node } => (*node, name.clone()),
        Target::Key { path, node } => (*node, path.clone()),
    };
    Some((path, active_core::graph::why_paths(&doc.module, node)))
}

// ------------------------------------------------------------------
// Tooling bridge: explainer and debugger over the open document.
// ------------------------------------------------------------------

/// Deterministic repair guidance for every diagnostic the live
/// analysis holds (parse, evaluation, and lint). Guidance is canned
/// per code, so no message text or value enters the payload.
pub fn explain_snapshot(doc: &Doc) -> JsonValue {
    let mut items: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    for diagnostic in doc
        .parse_diags
        .iter()
        .chain(doc.eval_diags.iter())
        .chain(doc.lint_diags.iter())
    {
        let span = diagnostic
            .span
            .as_ref()
            .filter(|_| {
                !(doc.sandboxed
                    && diagnostic
                        .file
                        .as_deref()
                        .is_some_and(|file| file.starts_with("include:")))
            })
            .map(|span| {
                format!(
                    "{}:{}-{}:{}",
                    span.line, span.column, span.end_line, span.end_column
                )
            });
        items.push((diagnostic.code.clone(), diagnostic.path.clone(), span));
    }
    serde_json::to_value(active_core::convert::explain::explain_structured(&items))
        .unwrap_or_else(|_| serde_json::json!([]))
}

/// Debugger bridge (spec/debug.md): the redacted step trace for the
/// open document, truncated through an optional breakpoint selector.
/// Runs the shipped evaluator - the server never re-implements a walk.
/// Work done by the last analysis of this document (L-P46): the walk's
/// node count, the memo hits, and the arena size. Tests assert incremental
/// behaviour by work done, never by timing. The counts come from the
/// existing memo, so the L-P30 substrate swap keeps this contract.
pub fn analysis_snapshot(doc: &Doc) -> JsonValue {
    // `nodes_total` is the arena the last walk analysed: a desugared
    // module when a comprehension expanded, so the work-done counts stay
    // coherent with `nodes_walked`/`memo_hits` (L-P46/L-P30).
    let total = if doc.memo.last_nodes_total > 0 {
        doc.memo.last_nodes_total
    } else {
        doc.module.arena.len() as u64
    };
    serde_json::json!({
        "nodes_walked": doc.memo.last_eval_count,
        "memo_hits": doc.memo.last_memo_hits,
        "nodes_total": total,
    })
}

pub fn steps_snapshot(doc: &Doc, selector: Option<&str>) -> JsonValue {
    // Hermetic like every other analysis surface: the server never reads
    // the ambient environment (spec/lsp.md §1), so a step cannot show a
    // host value that hover and diagnostics report as absent.
    let mut engine = Engine::hermetic();
    engine.resilient = true;
    // A language-server request must be reproducible: the canonical
    // finite wall budget, never the caller's clock and never none
    // (LANG-C-008).
    engine.budget = active_core::eval::canonical_budget(&engine.budget);
    let steps = match engine.evaluate_with_steps(&doc.module) {
        Ok((_, _, steps)) => steps,
        Err(error) => return serde_json::json!({"error": format!("{error}")}),
    };
    render_steps(steps, selector, engine.budget.max_nodes)
}

fn render_steps(
    steps: Vec<active_core::StepEvent>,
    selector: Option<&str>,
    max_nodes: u64,
) -> JsonValue {
    let total = steps.len();
    let matched = selector.and_then(|selector| {
        active_core::debug::breakpoint_index_with_budget(&steps, selector, max_nodes)
    });
    let mut shown = steps;
    if let Some(index) = matched {
        shown.truncate(index + 1);
    }
    serde_json::json!({
        "breakpoint": selector,
        "matched": matched,
        "total_steps": total,
        "steps": shown,
    })
}

#[cfg(test)]
mod blob_identity_tests {
    use super::*;

    #[test]
    fn hover_verifies_a_retained_blob_identity() {
        // A host-built untainted blob with a retained payload: hover must
        // verify the hash from the bytes, like every other renderer.
        let make = |bytes: &[u8]| active_core::Value::Blob {
            hash: [5u8; 32],
            size: bytes.len() as u64,
            tainted: false,
            media_type: "text/plain".to_string(),
            payload: Some(bytes.to_vec()),
        };
        let module = active_core::parse("x = 1\n", "hover").expect("parse");
        let profile = SecretProfile::analyze(&module);
        let redactor = profile.literals().clone();
        let one = render_hover_value(&profile, &redactor, NodeId(0), "", &make(b"one"));
        let two = render_hover_value(&profile, &redactor, NodeId(0), "", &make(b"two"));
        assert_ne!(one, two, "hover must verify the retained identity");
        assert!(!one.contains("05050505"), "the claimed hash leaked: {one}");
    }

    #[test]
    fn hover_redacts_a_material_blob_identity() {
        let module =
            active_core::parse("m = secret(\"x-private-type\")\n", "hover-media").expect("parse");
        let profile = SecretProfile::analyze(&module);
        let redactor = profile.literals().clone();
        let blob = active_core::Value::Blob {
            hash: [1u8; 32],
            size: 6,
            tainted: true,
            media_type: "x-private-type".to_string(),
            payload: None,
        };
        let rendered = render_hover_value(&profile, &redactor, NodeId(0), "", &blob);
        assert_eq!(
            rendered,
            active_core::secret::MARKER,
            "a material identity renders the marker"
        );
    }

    #[test]
    fn hover_redacts_a_material_key_label() {
        let src = "token_key = secret(\"token_key\")\npayload = { token_key = true }\n";
        let uri = Url::from_file_path(std::env::temp_dir().join("hover-material-key.active"))
            .expect("uri");
        let doc = open_doc(uri, src.to_string(), 1, None);
        // The key on the second line, indented inside the inline table.
        let hover = hover_at(&doc, 1, 13).expect("hover on the key");
        let text = match hover.contents {
            lsp_types::HoverContents::Markup(markup) => markup.value,
            other => format!("{other:?}"),
        };
        assert!(
            !text.contains("token_key"),
            "hover leaked a material key: {text}"
        );
        assert!(text.contains("***SECRET***"), "{text}");
    }

    #[test]
    fn outline_labels_redact_material_names() {
        let src = "marker = secret(\"token\")\n[token]\nok = true\n";
        let uri =
            Url::from_file_path(std::env::temp_dir().join("outline-key.active")).expect("uri");
        let doc = open_doc(uri, src.to_string(), 1, None);
        let symbols = document_symbols(&doc);
        assert!(
            symbols.iter().all(|symbol| symbol.name != "token"),
            "outline leaked a name: {:?}",
            symbols.iter().map(|s| &s.name).collect::<Vec<_>>()
        );
        assert!(
            symbols
                .iter()
                .all(|symbol| symbol.container_name.as_deref() != Some("token")),
            "outline leaked a container: {:?}",
            symbols
                .iter()
                .map(|s| &s.container_name)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn completion_labels_redact_material_names() {
        let src = "marker = secret(\"token\")\n\
                   schema = { token = String }\n\
                   token = \"x\"\n";
        let uri = Url::from_file_path(std::env::temp_dir().join("completion-material-key.active"))
            .expect("uri");
        let doc = open_doc(uri, src.to_string(), 1, None);
        let items = completion_at(&doc, 3, 0);
        assert!(
            items.iter().all(|item| item.label != "token"),
            "completion leaked a material label: {:?}",
            items.iter().map(|item| &item.label).collect::<Vec<_>>()
        );
        assert!(
            items
                .iter()
                .any(|item| item.label == active_core::secret::MARKER),
            "the marker label should still complete: {:?}",
            items.iter().map(|item| &item.label).collect::<Vec<_>>()
        );
        // A contract-declared key follows the same whole-field rule: a
        // short material substring inside `xabc` must not survive, even
        // though the value-text rule's four-byte floor would keep it (H3).
        let src = "s = secret(\"abc\")\n\
                   schema = { root = Table { contract = Table { xabc = Bool } } }\n\
                   root = {  }\n";
        let uri =
            Url::from_file_path(std::env::temp_dir().join("completion-material-contract.active"))
                .expect("uri");
        let doc = open_doc(uri, src.to_string(), 1, None);
        let items = completion_at(&doc, 2, 9);
        assert!(
            items.iter().all(|item| item.label != "xabc"),
            "contract completion leaked a material label: {:?}",
            items.iter().map(|item| &item.label).collect::<Vec<_>>()
        );
        assert!(
            items.iter().any(|item| item.label.contains("***SECRET***")),
            "the contract key still completes, redacted: {:?}",
            items.iter().map(|item| &item.label).collect::<Vec<_>>()
        );
    }
}

// ------------------------------------------------------------------
// L-P28 sandboxed analysis (spec/sandbox.md, spec/lsp.md).
// ------------------------------------------------------------------

/// Analyze an editor buffer whose inputs come from an `InputClosure`
/// built by the LSP host. Include bytes come from the closure only; env
/// is the closure's declared set; the closure profile is checked against
/// the document. Evaluation runs through `Sandbox`, so an out-of-closure
/// read is E048 and surfaces as a diagnostic.
///
/// A parse-time refusal returns `Ok(Doc)` with the sandbox diagnostics in
/// `parse_diags` and a recovery tree parsed without any include
/// resolution or host path canonicalization. The Doc is marked
/// `sandboxed`, so code actions (which would re-parse with a file
/// context) are empty; include-content diagnostics publish on
/// `active-sandbox://include/<key>`, never on the parent and never via a
/// host disk lookup.
pub fn analysis_with_closure(
    uri: Url,
    text: String,
    version: i32,
    closure: active_core::InputClosure,
) -> Result<Doc, Vec<Diagnostic>> {
    analysis_with_closure_capabilities(
        uri,
        text,
        version,
        closure,
        active_core::CapabilitySet::all(),
    )
}

/// L-P35: sandboxed analysis with the editor host's held authority set.
/// A document needing an authority outside `capabilities` is E049.
pub fn analysis_with_closure_capabilities(
    uri: Url,
    text: String,
    version: i32,
    closure: active_core::InputClosure,
    capabilities: active_core::CapabilitySet,
) -> Result<Doc, Vec<Diagnostic>> {
    if text != closure.document.as_ref() {
        return Err(vec![Diagnostic {
            severity: Severity::Error,
            code: "E048".into(),
            message:
                "sandboxed analysis text differs from the closure document; rebuild the closure"
                    .into(),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        }]);
    }
    let mut closure = closure;
    // Diagnostic file stamps must match the Doc URI, not the closure's
    // host-chosen source name, or diag_in_doc drops them at line 0.
    closure.source_name = uri
        .to_file_path()
        .map(|path| path.to_string_lossy().into_owned())
        .unwrap_or_else(|_| uri.as_str().to_string());
    let sandbox = active_core::Sandbox::new(closure).map_err(|error| {
        vec![Diagnostic {
            severity: Severity::Error,
            code: "E048".into(),
            message: error.to_string(),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        }]
    })?;
    let module = match sandbox.parse(ParseOptions::default()) {
        Ok(module) => module,
        Err(parse_diags) => {
            // A non-parse closure refusal (undeclared profile, E029
            // budget) stays Err: there is no validated module to publish,
            // and treating it as a recovery Doc would hide the refusal.
            if parse_diags.iter().any(|diag| {
                matches!(diag.code.as_str(), "E029" | "E042")
                    || diag.path.as_deref() == Some("active_profile")
            }) {
                return Err(parse_diags);
            }
            // B4: a parse-time closure failure (E048 include, syntax) is
            // published, not hidden behind Err. Recover the healed tree
            // without any include resolution so no host read happens; the
            // sandbox diagnostics stay authoritative.
            let base_options = ParseOptions {
                enable_includes: false,
                resolve_includes: false,
                ..Default::default()
            };
            // No file context: `parse_text_recovering_with_file`
            // canonicalizes the client path even with includes off, which
            // can block on a UNC path. Sandbox diagnostics are
            // authoritative; recovery must not touch host IO.
            let (recovered, _local) = parse_recovering(&text, uri.as_str(), base_options);
            let mut lint_diags = lint(&recovered);
            stamp_included_lint(&recovered, &mut lint_diags);
            return Ok(Doc {
                uri,
                text,
                version,
                module: recovered,
                parse_diags,
                value: None,
                value_seeds: active_core::secret::SecretRedactor::new(),
                eval_diags: Vec::new(),
                lint_diags,
                sandboxed: true,
                memo: active_core::IncrementalMemo::default(),
            });
        }
    };
    let mut engine = Engine::hermetic();
    engine.capabilities = capabilities;
    engine.budget = active_core::Budget::strict();
    let (value, eval_diags, value_seeds) = match sandbox.evaluate_with_seeds(&engine, &module) {
        Ok((value, diagnostics, seeds)) => (Some(value), diagnostics, seeds),
        Err(error) => {
            let mut diagnostics = vec![Diagnostic {
                severity: Severity::Error,
                code: error.code().to_string(),
                message: error.to_string(),
                path: None,
                span: error.span().cloned(),
                repair: None,
                confidence: 1.0,
                file: error.file().map(str::to_string),
            }];
            diagnostics.extend(module.module().diagnostics.iter().cloned());
            (
                None,
                diagnostics,
                active_core::secret::SecretRedactor::new(),
            )
        }
    };
    let mut lint_diags = lint(module.module());
    stamp_included_lint(module.module(), &mut lint_diags);
    let parse_diags = module.diagnostics().to_vec();
    let mut healing = module.healing().to_vec();
    Ok(Doc {
        uri,
        text,
        version,
        module: module.module().clone(),
        parse_diags,
        value,
        value_seeds,
        eval_diags: {
            let mut diags = eval_diags;
            diags.append(&mut healing);
            diags
        },
        lint_diags,
        sandboxed: true,
        memo: active_core::IncrementalMemo::default(),
    })
}

/// Debugger bridge for a closure-backed document: parse under the
/// closure, evaluate through the guarded engine, then render the same
/// step snapshot shape.
pub fn steps_snapshot_with_closure(
    closure: active_core::InputClosure,
    selector: Option<&str>,
) -> JsonValue {
    steps_snapshot_with_closure_capabilities(closure, selector, active_core::CapabilitySet::all())
}

/// L-P35: the closure-backed stepper with an explicit held authority set,
/// mirroring [`analysis_with_closure_capabilities`].
pub fn steps_snapshot_with_closure_capabilities(
    closure: active_core::InputClosure,
    selector: Option<&str>,
    capabilities: active_core::CapabilitySet,
) -> JsonValue {
    let sandbox = match active_core::Sandbox::new(closure) {
        Ok(sandbox) => sandbox,
        Err(error) => return serde_json::json!({"error": error.to_string()}),
    };
    let module = match sandbox.parse(ParseOptions::default()) {
        Ok(module) => module,
        Err(diagnostics) => {
            return serde_json::json!({
                "error": diagnostics
                    .first()
                    .map(|d| d.message.clone())
                    .unwrap_or_else(|| "sandbox refusal".to_string()),
                "code": diagnostics.first().map(|d| d.code.clone()),
            });
        }
    };
    let mut engine = Engine::hermetic();
    engine.capabilities = capabilities;
    engine.budget = active_core::eval::canonical_budget(&engine.budget);
    match sandbox.evaluate_with_steps(&engine, &module) {
        Ok((_, diagnostics, steps)) => {
            if let Some(error) = diagnostics.iter().find(|d| d.severity == Severity::Error) {
                return serde_json::json!({"error": error.message, "code": error.code});
            }
            render_steps(steps, selector, engine.budget.max_nodes)
        }
        Err(error) => serde_json::json!({"error": error.to_string(), "code": error.code()}),
    }
}
