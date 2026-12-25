//! Structural secret-taint analysis (TOOLING DEBUG.001, INSPECT.001-005,
//! spec/debug.md §5, spec/lsp.md §2).
//!
//! The evaluator marks `secret(...)` results with `Value::Secret`, but
//! material also flows through plain nodes: a binding used as a locator,
//! an environment lookup feeding one, an interpolation embedding either.
//! Consumers that publish values (step traces, `inspect`, hover) must
//! recognize those flows structurally, because the runtime value carries
//! no marker. This module computes, from the module alone:
//!
//! * every node reachable from a `secret(...)` locator, plus every node
//!   derived from one (an ancestor container, an interpolation part, a
//!   reference);
//! * every literal string inside that set, so renderings can redact
//!   *substrings* (an interpolated prefix/suffix hides the literal);
//! * value paths for the document tree, including array elements, so a
//!   caller can ask whether one path is secret material.
//!
//! All redaction is deterministic: known secrets are applied
//! longest-first, then lexicographically.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::sync::Arc;

use serde_json::Value as JsonValue;

use crate::ir::{InterpPart, Module, Node, NodeId, PatchOp, Value};

/// Replacement text for redacted material. Shared with the evaluator's
/// JSON mapping so every surface emits the same marker.
pub const MARKER: &str = "***SECRET***";

/// Byte length a redacted material value reports on a JSON-sized surface:
/// the quoted [`MARKER`] (`"***SECRET***"`). The budget dashboard and the
/// L-P40 cost report both size a material node at this length, never at
/// the material's own length (LANG-C-010).
pub const MARKER_SIZE: u64 = MARKER.len() as u64 + 2;

/// Shortest value allowed into a substring set. Whole-value (exact)
/// matching still covers shorter secrets; spreading a 1-3 byte value as
/// a substring would rewrite unrelated text (`secret("a")` must not
/// turn "banana" into confetti). Authored prose opts into the full set
/// deliberately (spec/secrets.md §3).
const MIN_SUBSTRING_BYTES: usize = 4;

/// Direct value-producing children of a node. Schema nodes are
/// excluded: they describe contracts and never evaluate to document
/// data, so following them would taint unrelated values.
pub fn node_children(node: &Node) -> Vec<NodeId> {
    match node {
        Node::Literal(_) | Node::Ident(_) | Node::PatchDirective { .. } | Node::Clock => Vec::new(),
        Node::Env { default, .. } => default.iter().copied().collect(),
        Node::Secret { locator } => vec![*locator],
        Node::ContentAddressed { media_type, data } => vec![*media_type, *data],
        Node::Ref(target) => vec![*target],
        Node::Interpolate { parts } => parts
            .iter()
            .filter_map(|part| match part {
                InterpPart::Expr(id) => Some(*id),
                InterpPart::Literal(_) => None,
            })
            .collect(),
        Node::Binary { lhs, rhs, .. } => vec![*lhs, *rhs],
        Node::Unary { expr, .. } => vec![*expr],
        Node::Array { elements } => elements.clone(),
        // L-P12: a comprehension is a container of the values its element
        // expression produces. Post-desugar trees never hold one; a
        // pre-desugar surface that walks the authored document (hover,
        // inspect, viz) still follows both children, so a secret inside
        // the element or the source stays material there.
        Node::Comprehension {
            element, source, ..
        } => vec![*element, *source],
        Node::Table { fields } => fields.values().copied().collect(),
        Node::Quantity { value, .. } => vec![*value],
        Node::ApplyConstraint { target, .. } => vec![*target],
        Node::SchemaField { .. } | Node::SchemaTable { .. } | Node::SchemaArray { .. } => {
            Vec::new()
        }
        Node::Semantic { inner, .. } => vec![*inner],
        // L-P23: every arm is evaluated eagerly, so every arm body is a
        // value child. The scrutinee is a read too: safety scans must see
        // its path even when graph construction has rewritten it to a Ref.
        Node::Match {
            scrutinee, arms, ..
        } => {
            let mut children = Vec::with_capacity(1 + arms.len());
            children.push(*scrutinee);
            children.extend(arms.iter().map(|arm| arm.body));
            children
        }
    }
}

/// Direct value children by module lookup (`NodeId`s dereference
/// through `Module::get`).
pub fn value_children(module: &Module, id: NodeId) -> Vec<NodeId> {
    module.get(id).map(node_children).unwrap_or_default()
}

/// Collect every `Value::Secret` text inside a value tree (top-level or
/// nested in tables/arrays). Runtime seeding and static profile analysis
/// both use this so a host-built literal table/array cannot hide a
/// secret child whose plaintext sibling copy would otherwise export raw.
/// The walk is iterative and inspects scalar children in place, so a
/// host-built deep composite cannot overflow the call stack; its work is
/// linear in the already-allocated value tree it is handed.
pub(crate) fn collect_value_secret_texts(value: &Value, out: &mut Vec<String>) {
    let mut stack = vec![value];
    while let Some(current) = stack.pop() {
        match current {
            Value::Secret(text) => out.push(text.to_string()),
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::Secret(text) => out.push(text.to_string()),
                        Value::Array(_) | Value::Table(_) => stack.push(item),
                        _ => {}
                    }
                }
            }
            Value::Table(map) => {
                for item in map.values() {
                    match item {
                        Value::Secret(text) => out.push(text.to_string()),
                        Value::Array(_) | Value::Table(_) => stack.push(item),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

/// Insert `root` and every value node reachable from it into `set`.
pub fn secret_subtree(module: &Module, root: NodeId, set: &mut HashSet<NodeId>) {
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !set.insert(id) {
            continue;
        }
        stack.extend(value_children(module, id));
    }
}

/// Patterns longer than this stay out of the automaton. A single very
/// long secret would otherwise cost one automaton state per byte
/// (tens of megabytes for a 500 KB value); `str::find` scans such a
/// pattern in linear time instead.
const MAX_AC_PATTERN: usize = 4096;

/// Per-pattern cursor over one marker-free segment: the next known
/// match start and whether the pattern has no further match in it.
/// Caching both keeps the linear fallback at O(text) per pattern
/// instead of rescanning the remainder after every match.
type PatternCursor = (Option<usize>, bool);

/// Next match of one linearly scanned pattern at or after `last`.
/// The cursor keeps each pattern's segment search linear: the search
/// resumes after the previous match and stops once the remainder is
/// too short.
fn linear_next(
    pattern: &str,
    segment: &str,
    last: usize,
    cursor: &mut PatternCursor,
) -> Option<(usize, usize)> {
    if cursor.1 {
        return None;
    }
    if pattern.len() > segment.len() - last {
        cursor.1 = true;
        return None;
    }
    let start = match cursor.0 {
        Some(start) if start >= last => start,
        _ => match segment[last..].find(pattern) {
            Some(relative) => {
                let start = last + relative;
                cursor.0 = Some(start);
                start
            }
            None => {
                cursor.1 = true;
                return None;
            }
        },
    };
    Some((start, start + pattern.len()))
}

/// Per-batch automaton cursor over one marker-free segment: the next
/// known match and whether the batch has no further match in it.
/// Caching the match keeps a distant match from re-scanning the suffix
/// for every earlier match.
type LevelCursor = (Option<(usize, usize)>, bool);

/// Next match of one batch automaton at or after `last`. The cursor
/// keeps the batch's segment search linear: a distant match is
/// remembered, and an exhausted batch is never scanned again.
fn level_next(
    automaton: &aho_corasick::AhoCorasick,
    segment: &str,
    last: usize,
    cursor: &mut LevelCursor,
) -> Option<(usize, usize)> {
    if cursor.1 {
        return None;
    }
    if let Some((start, end)) = cursor.0 {
        if start >= last {
            return Some((start, end));
        }
    }
    match automaton.find(&segment[last..]) {
        Some(found) => {
            let match_span = (last + found.start(), last + found.end());
            cursor.0 = Some(match_span);
            Some(match_span)
        }
        None => {
            cursor.1 = true;
            None
        }
    }
}

/// Keep the leftmost match; at the same start keep the longer one.
fn consider(start: usize, end: usize, best: &mut Option<(usize, usize)>) {
    let replace = match *best {
        None => true,
        Some((best_start, best_end)) => {
            start < best_start || (start == best_start && end > best_end)
        }
    };
    if replace {
        *best = Some((start, end));
    }
}

/// One log-structured batch of automaton-eligible values. The matcher
/// is built lazily and rebuilt only when the batch changes, so an
/// insert merges logarithmically and a scan visits O(log n) automata
/// instead of rescanning a growing pending set.
#[derive(Clone, Default)]
struct Level {
    values: Vec<String>,
    automaton: Option<std::sync::Arc<aho_corasick::AhoCorasick>>,
}

impl Level {
    fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Build the matcher for this batch. Values are sorted longest
    /// first so the automaton's leftmost-first tie-break keeps the
    /// longer match at an equal start.
    fn ensure(&mut self) -> Result<(), ()> {
        if self.values.is_empty() {
            self.automaton = None;
            return Ok(());
        }
        if self.automaton.is_some() {
            return Ok(());
        }
        self.values
            .sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        match aho_corasick::AhoCorasick::builder()
            .match_kind(aho_corasick::MatchKind::LeftmostFirst)
            // A long pattern would make the default automaton enumerate
            // a dense transition table. The noncontiguous NFA builds
            // and scans in linear time with bounded memory instead.
            .kind(Some(aho_corasick::AhoCorasickKind::NoncontiguousNFA))
            .build(self.values.iter().map(String::as_str))
        {
            Ok(built) => {
                self.automaton = Some(std::sync::Arc::new(built));
                Ok(())
            }
            Err(_) => Err(()),
        }
    }
}

/// A deterministic set of secret strings. Insertion is amortized
/// O(log n) (a HashSet guards duplicates; each value joins one
/// log-structured batch). Redaction scans at most O(log n) automata
/// plus one forward cursor pass per long pattern, so no insert pattern
/// costs a rescan of the text and no benign value is wholesale-marked.
/// L-P23 runtime material provenance for one selected Match arm.
///
/// The static profile cannot know which arm a walk selected. The
/// evaluator records that choice in the seed redactor, and the profile
/// that performs the final redaction replays it. Paths are relative to
/// the selected value, so the same record works at a document path, a
/// `let` alias, or a predicate-local result without inventing a second
/// absolute path map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MatchSelection {
    pub match_id: NodeId,
    pub body: NodeId,
    /// Material paths relative to the selected value. `""` is the
    /// selected value itself; table/array children use `.key`/`[index]`.
    /// Shared across every Match that selects the same body, so N
    /// Matches over one large body do not retain N copies.
    pub material_paths: Arc<[String]>,
    /// Document paths that resolve to the Match node (root fields,
    /// aliases, and let names). The relative paths are applied here.
    pub result_paths: Vec<String>,
    /// Path-only material string leaves in the selected value. These
    /// are exact-match material at any length and substring material
    /// only at the ordinary four-byte floor.
    pub material_texts: Arc<[String]>,
    /// The selected value contains structural material. This keeps the
    /// Match node itself material for node-based consumers, matching a
    /// direct structural composite.
    pub node_material: bool,
}

/// Runtime material metadata carried beside the secret text seeds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RuntimeMaterial {
    pub matches: Vec<MatchSelection>,
}

/// Rebuild a module with each evaluated Match replaced by the arm the
/// walk actually selected. The replacement keeps the Match's own NodeId
/// and copies the selected node's shape into that slot: the normal path
/// walk therefore retains the result path and the Match node's identity,
/// while an unselected arm has no edge to the result. A selected body
/// that is itself a Match is replayed first, so nested/aliased Matches
/// compose without ever copying unselected arm structure.
pub(crate) fn module_with_match_selections(
    module: &Module,
    selections: &[MatchSelection],
) -> Option<Module> {
    if selections.is_empty() {
        return None;
    }
    let mut adjusted = module.clone();
    let selected: HashMap<NodeId, NodeId> = selections
        .iter()
        .filter(|selection| {
            (selection.match_id.0 as usize) < adjusted.arena.len()
                && (selection.body.0 as usize) < adjusted.arena.len()
        })
        .map(|selection| (selection.match_id, selection.body))
        .collect();
    if selected.is_empty() {
        return None;
    }

    // Iterative post-order walk. A selected-arm chain can be as deep as
    // the arena, so recursion here would abort the host process on a
    // host-built module; `visiting`/`applied` keep the same cycle and
    // dependency semantics as the recursive form. Start ids are sorted,
    // so replay is deterministic regardless of the caller's selection
    // order.
    let mut starts: Vec<NodeId> = selected.keys().copied().collect();
    starts.sort_unstable_by_key(|id| id.0);
    let mut visiting = HashSet::new();
    let mut applied = HashSet::new();
    for start in starts {
        let mut stack = vec![(start, false)];
        while let Some((id, exiting)) = stack.pop() {
            if exiting {
                // Post-order: the selected body has already been replayed.
                if let Some(body) = selected.get(&id).copied() {
                    if matches!(adjusted.get(id), Some(Node::Match { .. })) {
                        if let Some(node) = adjusted.get(body).cloned() {
                            adjusted.arena[id.0 as usize] = node;
                        }
                    }
                }
                visiting.remove(&id);
                applied.insert(id);
                continue;
            }
            if applied.contains(&id) || !visiting.insert(id) {
                continue;
            }
            let Some(body) = selected.get(&id).copied() else {
                visiting.remove(&id);
                continue;
            };
            if body != id && selected.contains_key(&body) && !applied.contains(&body) {
                stack.push((id, true));
                stack.push((body, false));
                continue;
            }
            if matches!(adjusted.get(id), Some(Node::Match { .. })) {
                if let Some(node) = adjusted.get(body).cloned() {
                    adjusted.arena[id.0 as usize] = node;
                }
            }
            visiting.remove(&id);
            applied.insert(id);
        }
    }
    Some(adjusted)
}

impl RuntimeMaterial {
    fn record(&mut self, selection: MatchSelection) {
        // Append in O(1). Reads normalise by stable match_id sort and
        // keep the last record for a duplicate match_id, so a later
        // record/merge overrides without a per-Match scan or memmove.
        self.matches.push(selection);
    }

    fn merge(&mut self, other: &RuntimeMaterial) {
        for selection in &other.matches {
            self.record(selection.clone());
        }
    }
}

#[derive(Clone)]
pub struct SecretRedactor {
    /// Authoritative set, insertion order.
    values: std::cell::RefCell<Vec<String>>,
    seen: HashSet<String>,
    /// Shortest value, so a text that cannot contain any secret is
    /// rejected in O(1).
    min_len: std::cell::Cell<usize>,
    /// Automaton batches, each covering a disjoint subset of values.
    levels: std::cell::RefCell<Vec<Level>>,
    /// Patterns longer than [`MAX_AC_PATTERN`], scanned linearly.
    long: std::cell::RefCell<Vec<String>>,
    /// A matcher could not be built. Scanning stays correct but linear;
    /// never report a text clean because construction failed.
    linear_only: std::cell::Cell<bool>,
    /// Lazily built matcher over the values at or above a length, for
    /// substring probes that must ignore very short values. Keyed by
    /// the requested minimum so one build serves a whole pass.
    long_filtered: std::cell::RefCell<Option<(usize, Box<SecretRedactor>)>>,
    /// Known values that themselves contain [`MARKER`]. Segment
    /// scanning treats markers as opaque, so these are matched against
    /// the unsplit text before the ordinary pass; otherwise a secret
    /// that embeds the marker could never be redacted.
    marker_patterns: std::cell::RefCell<Vec<String>>,
    /// Values that can span a `.`/`/`/`#` separator, longest first. Built
    /// once and invalidated on insert (L-P51 re-review, MEDIUM A): identity
    /// redaction runs on every diagnostic and trace path, and rebuilding
    /// this list per call made the cost grow with the whole material set.
    spanning: std::cell::RefCell<Option<Vec<String>>>,
    /// L-P23: runtime-only material provenance for Match selection.
    pub(crate) runtime_material: RuntimeMaterial,
}

impl Drop for SecretRedactor {
    /// Scrub the stored plaintext (LANG-I-005). The substring matcher
    /// genuinely needs the bytes, so the honest fix is wipe-on-drop, not
    /// hashing. The aho-corasick levels hold internal pattern copies the
    /// crate's API cannot reach; they die with the redactor (documented
    /// residual in the fix record).
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for value in self.values.get_mut() {
            value.zeroize();
        }
        for value in self.long.get_mut() {
            value.zeroize();
        }
        for value in self.marker_patterns.get_mut() {
            value.zeroize();
        }
        for mut value in self.seen.drain() {
            value.zeroize();
        }
        if let Some(values) = self.spanning.get_mut() {
            for value in values {
                value.zeroize();
            }
        }
    }
}

impl std::fmt::Debug for SecretRedactor {
    /// Counts only: values are secret material and must not reach a
    /// diagnostic or a failed assertion's output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRedactor")
            .field("values", &self.values.borrow().len())
            .field("levels", &self.levels.borrow().len())
            .field("linear_only", &self.linear_only.get())
            .finish()
    }
}

impl PartialEq for SecretRedactor {
    /// Set equality: two redactors with the same values compare equal
    /// regardless of insertion order or batch state.
    fn eq(&self, other: &Self) -> bool {
        self.seen == other.seen
    }
}

impl Eq for SecretRedactor {}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self {
            values: std::cell::RefCell::new(Vec::new()),
            seen: HashSet::new(),
            min_len: std::cell::Cell::new(usize::MAX),
            levels: std::cell::RefCell::new(Vec::new()),
            long: std::cell::RefCell::new(Vec::new()),
            linear_only: std::cell::Cell::new(false),
            long_filtered: std::cell::RefCell::new(None),
            marker_patterns: std::cell::RefCell::new(Vec::new()),
            spanning: std::cell::RefCell::new(None),
            runtime_material: RuntimeMaterial::default(),
        }
    }
}

impl SecretRedactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Order-independent digest of the value set, for cache keys.
    ///
    /// An incremental memo must treat a change to the material text set as
    /// a configuration change (a merge or a blob taint consults it), but
    /// the values themselves are secret. The digest lives in memory only
    /// (memo keys are never persisted) and reveals nothing usable.
    pub fn digest(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let values = self.values.borrow();
        let mut sorted: Vec<&String> = values.iter().collect();
        sorted.sort_unstable();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        for value in sorted {
            value.hash(&mut hasher);
        }
        hasher.finish()
    }

    pub fn insert(&mut self, text: impl Into<String>) {
        let text = text.into();
        // Empty strings would match every position; they are not
        // material.
        if text.is_empty() || !self.seen.insert(text.clone()) {
            return;
        }
        // A substring cache built before this value existed would miss
        // it; drop it so the next probe sees the whole set. The spanning
        // cache holds plaintext, so wipe it before taking it (the Drop path
        // already does the same for the final copy).
        self.long_filtered.borrow_mut().take();
        {
            use zeroize::Zeroize;
            let mut spanning = self.spanning.borrow_mut();
            if let Some(values) = spanning.as_mut() {
                for value in values {
                    value.zeroize();
                }
            }
            spanning.take();
        }
        self.min_len.set(self.min_len.get().min(text.len()));
        if text.contains(MARKER) {
            // Segment scanning cannot see a pattern that spans the
            // marker; keep it for the unsplit pre-pass.
            self.marker_patterns.borrow_mut().push(text.clone());
        } else if text.len() > MAX_AC_PATTERN {
            self.long.borrow_mut().push(text.clone());
        } else {
            // Binary-counter placement: merge equal batches upward so
            // at most one batch per power-of-two size exists.
            let mut carry = vec![text.clone()];
            let mut levels = self.levels.borrow_mut();
            let mut index = 0;
            loop {
                if index == levels.len() {
                    levels.push(Level::default());
                }
                if levels[index].is_empty() {
                    levels[index].values = carry;
                    levels[index].automaton = None;
                    break;
                }
                let existing = std::mem::take(&mut levels[index].values);
                levels[index].automaton = None;
                carry.extend(existing);
                index += 1;
            }
        }
        self.values.borrow_mut().push(text);
    }

    /// Build every batch matcher. Called before a pass and before each
    /// scan, so a batch inserted after the last pass is covered.
    fn ensure_automata(&self) {
        if self.linear_only.get() {
            return;
        }
        let mut levels = self.levels.borrow_mut();
        for level in levels.iter_mut() {
            if level.ensure().is_err() {
                self.linear_only.set(true);
                for level in levels.iter_mut() {
                    level.automaton = None;
                }
                return;
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.values.borrow().is_empty()
    }

    /// Number of distinct values inserted. The Match runtime guard uses
    /// this as a high-water mark so a growing seed set is merged once per
    /// change rather than once per Match.
    pub fn len(&self) -> usize {
        self.values.borrow().len()
    }

    /// The cached separator-spanning index, longest first.
    fn ensure_spanning(&self) {
        if self.spanning.borrow().is_some() {
            return;
        }
        let mut values: Vec<String> = self
            .values
            .borrow()
            .iter()
            .filter(|value| {
                value.len() >= 2 && value.bytes().any(|byte| matches!(byte, b'.' | b'/' | b'#'))
            })
            .cloned()
            .collect();
        values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        *self.spanning.borrow_mut() = Some(values);
    }

    /// Borrow the spanning index, building it on first use. Kept private:
    /// the values are secret material.
    fn spanning_index(&self) -> std::cell::Ref<'_, Option<Vec<String>>> {
        self.ensure_spanning();
        self.spanning.borrow()
    }

    /// Snapshot of the known values, for callers that must replace
    /// exact occurrences inside malformed (untokenized) text. Crate
    /// internal: values are secret material.
    pub(crate) fn values_snapshot(&self) -> Vec<String> {
        self.values.borrow().clone()
    }

    /// True when `text` is exactly one of the known values (no
    /// substring matching). Used where a literal duplicate must be
    /// replaced without over-redacting longer or shorter strings.
    pub fn contains_exact(&self, text: &str) -> bool {
        self.seen.contains(text)
    }

    /// Replace every occurrence of every known value, regardless of
    /// length. Intended for authored display text (a constraint
    /// source, a comment) where over-redaction is preferable to a
    /// leak. Never use it on document data: a one-byte value would
    /// rewrite unrelated text.
    pub fn redact_every_occurrence(&self, text: &str) -> Option<String> {
        // The redactor's own automaton already covers every inserted
        // value at any length; rebuilding a copy per call made docgen
        // quadratic (a 310 KB document with 800 secrets took ~22 s).
        self.redact_text(text)
    }

    /// Redact every text field of a diagnostic repair record. Runtime
    /// secrets (a lazy host env value, a computed copy) live in this
    /// redactor, not in the authored profile, so both must sweep the
    /// repair payload beside the message.
    pub fn redact_repair(&self, repair: &mut crate::diag::Repair) {
        let sweep = |text: &mut String| {
            if let Some(redacted) = self.redact_every_occurrence(text) {
                *text = redacted;
            }
        };
        sweep(&mut repair.original);
        sweep(&mut repair.suggested);
        for path in &mut repair.side_effects {
            sweep(path);
        }
        for step in &mut repair.steps {
            sweep(&mut step.action);
            sweep(&mut step.target);
            sweep(&mut step.effect);
        }
    }

    /// Replace every occurrence of a known value of at least
    /// `min_bytes`. Used when sweeping display text where short values
    /// would rewrite unrelated fragments. Markers stay opaque.
    pub fn redact_text_min(&self, text: &str, min_bytes: usize) -> Option<String> {
        if self.is_empty() || text.len() < min_bytes {
            return None;
        }
        if self.min_len.get() >= min_bytes {
            return self.redact_text(text);
        }
        let mut filtered = SecretRedactor::new();
        for value in self.values.borrow().iter() {
            if value.len() >= min_bytes {
                filtered.insert(value.clone());
            }
        }
        filtered.redact_text(text)
    }

    /// True when `text` contains a known value of at least `min_bytes`.
    /// Very short values stay exact-match only: spreading a one- or
    /// two-byte secret as a substring would redact unrelated fragments
    /// of every string. Used by the debugger's duplicate pass, where
    /// the caller has no path context to redact a value in place.
    ///
    /// Scans through the same automata as [`Self::redact_text`]: a
    /// filtered matcher is built once per minimum length, so a pass
    /// over many tokens costs O(text) each instead of O(values ×
    /// text).
    pub fn contains_substring(&self, text: &str, min_bytes: usize) -> bool {
        if self.is_empty() || text.len() < min_bytes {
            return false;
        }
        if self.min_len.get() >= min_bytes {
            return self.redact_text(text).is_some();
        }
        let mut cache = self.long_filtered.borrow_mut();
        if cache.as_ref().is_none_or(|(min, _)| *min != min_bytes) {
            let mut filtered = SecretRedactor::new();
            for value in self.values.borrow().iter() {
                if value.len() >= min_bytes {
                    filtered.insert(value.clone());
                }
            }
            *cache = Some((min_bytes, Box::new(filtered)));
        }
        match cache.as_ref() {
            Some((_, filtered)) => filtered.redact_text(text).is_some(),
            None => false,
        }
    }

    pub fn merge(&mut self, other: &SecretRedactor) {
        if std::ptr::eq(self, other) {
            return;
        }
        let values = other.values.borrow().clone();
        for value in values {
            self.insert(value);
        }
        self.runtime_material.merge(&other.runtime_material);
    }

    /// Merge only values at least `min_bytes` long. Callers that keep a
    /// length-gated substring set (document data) use this so a short
    /// secret cannot rewrite unrelated text, while exact matching still
    /// covers the value elsewhere.
    pub fn merge_min(&mut self, other: &SecretRedactor, min_bytes: usize) {
        if std::ptr::eq(self, other) {
            return;
        }
        let values = other.values.borrow().clone();
        for value in values {
            if value.len() >= min_bytes {
                self.insert(value);
            }
        }
        self.runtime_material.merge(&other.runtime_material);
    }

    /// Record the arm a Match actually selected, with the material paths
    /// inside that selected value. Only the selected arm is recorded:
    /// an unselected secret arm must not taint the result.
    pub(crate) fn record_match_selection(&mut self, selection: MatchSelection) {
        self.runtime_material.record(selection);
    }

    pub(crate) fn match_selections(&self) -> &[MatchSelection] {
        &self.runtime_material.matches
    }

    /// Deterministic match_id order for replay/finalization, computed once
    /// per read boundary rather than per Match insertion. The sort is
    /// stable and a later record for the same match_id wins.
    pub(crate) fn sorted_match_selections(&self) -> Vec<MatchSelection> {
        let mut selections = self.runtime_material.matches.clone();
        selections.sort_by_key(|selection| selection.match_id.0);
        let mut out: Vec<MatchSelection> = Vec::with_capacity(selections.len());
        for selection in selections {
            if let Some(last) = out.last_mut() {
                if last.match_id == selection.match_id {
                    *last = selection;
                    continue;
                }
            }
            out.push(selection);
        }
        out
    }

    pub(crate) fn replace_match_selections(&mut self, mut selections: Vec<MatchSelection>) {
        selections.sort_by_key(|selection| selection.match_id.0);
        let mut out: Vec<MatchSelection> = Vec::with_capacity(selections.len());
        for selection in selections {
            if let Some(last) = out.last_mut() {
                if last.match_id == selection.match_id {
                    *last = selection;
                    continue;
                }
            }
            out.push(selection);
        }
        self.runtime_material.matches = out;
    }

    /// Replace every known secret substring. Returns the redacted text,
    /// or None when nothing matched (so callers can keep their fast
    /// path and report taint honestly).
    ///
    /// Existing markers are opaque: the ordinary pass splits the text
    /// on [`MARKER`] and scans only the non-marker segments. A known
    /// value that itself contains the marker is matched against the
    /// unsplit text first (see [`Self::expand_marker_patterns`]), so a
    /// secret can never hide behind the marker.
    pub fn redact_text(&self, text: &str) -> Option<String> {
        if text.is_empty() || self.min_len.get() == usize::MAX {
            return None;
        }
        // A text shorter than the shortest secret cannot match; no
        // automaton build is needed for it.
        if self.min_len.get() > text.len() {
            return None;
        }
        let expanded = self.expand_marker_patterns(text);
        let working = expanded.as_deref().unwrap_or(text);
        self.ensure_automata();
        let scanned = self.scan(working);
        match (expanded, scanned) {
            (None, None) => None,
            (Some(expanded), None) => Some(expanded),
            (None, Some(scanned)) | (Some(_), Some(scanned)) => Some(scanned),
        }
    }

    /// Replace every occurrence of a known marker-containing value with
    /// [`MARKER`]. Leftmost-longest, like the ordinary pass. `None`
    /// when no such value occurs, so the caller keeps its fast path.
    fn expand_marker_patterns(&self, text: &str) -> Option<String> {
        let patterns = self.marker_patterns.borrow();
        if patterns.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0usize;
        let mut changed = false;
        loop {
            let mut best: Option<(usize, usize)> = None;
            for pattern in patterns.iter() {
                if let Some(relative) = text[cursor..].find(pattern.as_str()) {
                    let start = cursor + relative;
                    let end = start + pattern.len();
                    if best.is_none_or(|(best_start, best_end)| {
                        start < best_start || (start == best_start && end > best_end)
                    }) {
                        best = Some((start, end));
                    }
                }
            }
            match best {
                Some((start, end)) => {
                    out.push_str(&text[cursor..start]);
                    out.push_str(MARKER);
                    cursor = end;
                    changed = true;
                }
                None => {
                    out.push_str(&text[cursor..]);
                    break;
                }
            }
        }
        changed.then_some(out)
    }

    /// Marks the start of an output pass. Batch matchers are built once
    /// here, so the pass itself does no build work and repeated exports
    /// are call-order independent.
    pub fn begin_pass(&self) {
        self.ensure_automata();
    }

    /// Scan one text across the batch automata and the linear
    /// partitions. The leftmost match wins; at the same start the
    /// longest wins. A batch or long pattern that finds nothing at or
    /// after the current position retires for the rest of the segment,
    /// so an absent matcher cannot rescan the suffix per match.
    fn scan(&self, text: &str) -> Option<String> {
        let levels = self.levels.borrow();
        let long = self.long.borrow();
        let linear = self.linear_only.get();
        let mut out: Option<String> = None;
        let mut offset = 0usize;
        // Existing markers are opaque: scan only non-marker segments.
        for (index, segment) in text.split(MARKER).enumerate() {
            if index > 0 {
                if let Some(buffer) = out.as_mut() {
                    buffer.push_str(MARKER);
                }
            }
            // The first match in a later segment must keep everything
            // before it, including the markers already in the text.
            let prefix = offset;
            offset += segment.len() + MARKER.len();
            let mut long_cursors: Vec<PatternCursor> = vec![(None, false); long.len()];
            let mut level_cursors: Vec<LevelCursor> = vec![(None, false); levels.len()];
            let mut pattern_cursors: Vec<Vec<PatternCursor>> = if linear {
                levels
                    .iter()
                    .map(|level| vec![(None, false); level.values.len()])
                    .collect()
            } else {
                Vec::new()
            };
            let mut last = 0usize;
            loop {
                let mut best: Option<(usize, usize)> = None;
                for (level_index, level) in levels.iter().enumerate() {
                    if linear {
                        let cursors = &mut pattern_cursors[level_index];
                        if cursors.iter().all(|cursor| cursor.1) {
                            continue;
                        }
                        for (pattern, cursor) in level.values.iter().zip(cursors.iter_mut()) {
                            if let Some((start, end)) = linear_next(pattern, segment, last, cursor)
                            {
                                consider(start, end, &mut best);
                            }
                        }
                    } else if let Some(automaton) = level.automaton.as_ref() {
                        if let Some((start, end)) =
                            level_next(automaton, segment, last, &mut level_cursors[level_index])
                        {
                            consider(start, end, &mut best);
                        }
                    }
                }
                for (pattern, cursor) in long.iter().zip(long_cursors.iter_mut()) {
                    if let Some((start, end)) = linear_next(pattern, segment, last, cursor) {
                        consider(start, end, &mut best);
                    }
                }
                let Some((start, end)) = best else { break };
                let buffer = out.get_or_insert_with(|| {
                    let mut buffer = String::with_capacity(text.len());
                    buffer.push_str(&text[..prefix]);
                    buffer
                });
                buffer.push_str(&segment[last..start]);
                buffer.push_str(MARKER);
                last = end;
            }
            if let Some(buffer) = out.as_mut() {
                buffer.push_str(&segment[last..]);
            }
        }
        out
    }
    /// Replace secret substrings inside every string of a rendered JSON
    /// tree. Returns true when anything was replaced.
    pub fn redact(&self, value: &mut JsonValue) -> bool {
        self.redact_inner(value)
    }

    fn redact_inner(&self, value: &mut JsonValue) -> bool {
        match value {
            JsonValue::String(text) => match self.redact_text(text) {
                Some(redacted) => {
                    *text = redacted;
                    true
                }
                None => false,
            },
            JsonValue::Array(items) => {
                let mut any = false;
                for item in items {
                    any |= self.redact_inner(item);
                }
                any
            }
            JsonValue::Object(map) => {
                let mut any = false;
                for item in map.values_mut() {
                    any |= self.redact_inner(item);
                }
                any
            }
            _ => false,
        }
    }
}

/// The media type a consumer may see. A tainted identity redacts its
/// media type (the wire shape is shared by JSON, YAML, TOML, `Debug`,
/// and inspect).
pub fn exposed_media_type(tainted: bool, media_type: &str) -> &str {
    if tainted {
        MARKER
    } else {
        media_type
    }
}

/// Remove one path and everything below it.
fn remove_subtree(paths: &mut HashMap<String, NodeId>, path: &str) {
    if path.is_empty() {
        paths.clear();
        return;
    }
    let dotted = format!("{path}.");
    let indexed = format!("{path}[");
    paths.retain(|key, _| key != path && !key.starts_with(&dotted) && !key.starts_with(&indexed));
}

/// Split a path into its parent and last segment:
/// `outer.a` → (`outer`, `a`), `a.b[0]` → (`a.b`, `[0]`), `a` → (``, `a`).
fn split_parent(path: &str) -> (&str, &str) {
    let dot = path.rfind('.');
    let bracket = path.rfind('[');
    match (dot, bracket) {
        (Some(d), Some(b)) if d > b => (&path[..d], &path[d + 1..]),
        (_, Some(b)) => (&path[..b], &path[b..]),
        (Some(d), None) => (&path[..d], &path[d + 1..]),
        (None, None) => ("", path),
    }
}

/// Remove a path, shifting later array indices down when the path names
/// an element (the evaluator's `Remove` semantics).
fn remove_path(paths: &mut HashMap<String, NodeId>, path: &str) {
    let (array, last) = split_parent(path);
    let Some(rest) = last.strip_prefix('[') else {
        remove_subtree(paths, path);
        return;
    };
    let Some((digits, _)) = rest.split_once(']') else {
        remove_subtree(paths, path);
        return;
    };
    let Ok(index) = digits.parse::<usize>() else {
        remove_subtree(paths, path);
        return;
    };
    if array.is_empty() {
        remove_subtree(paths, path);
        return;
    }
    remove_subtree(paths, path);
    let prefix = format!("{array}[");
    let mut moved: Vec<(String, NodeId)> = Vec::new();
    paths.retain(|key, value| {
        let Some(rest) = key.strip_prefix(&prefix) else {
            return true;
        };
        let Some((digits, tail)) = rest.split_once(']') else {
            return true;
        };
        let Ok(current) = digits.parse::<usize>() else {
            return true;
        };
        if current > index {
            moved.push((format!("{array}[{}]{tail}", current - 1), *value));
            false
        } else {
            true
        }
    });
    paths.extend(moved);
}

/// Move one path and everything below it. The evaluator's `@rename`
/// treats `to` as a plain key in the **same parent** as `from`
/// (spec/patches.md), so the destination is `parent(from)` + `to`. A
/// missing source is a no-op (the evaluator warns W004 and leaves the
/// tree intact).
fn rename_subtree(paths: &mut HashMap<String, NodeId>, from: &str, to: &str) {
    // Renaming an array element is a no-op in the evaluator (W004):
    // never relocate taint to a fabricated key.
    if split_parent(from).1.starts_with('[') {
        return;
    }
    let dotted = format!("{from}.");
    let indexed = format!("{from}[");
    let source_exists = paths.contains_key(from)
        || paths
            .keys()
            .any(|key| key.starts_with(&dotted) || key.starts_with(&indexed));
    if !source_exists {
        return;
    }
    let (parent, _) = split_parent(from);
    let dest = if parent.is_empty() {
        to.to_string()
    } else {
        format!("{parent}.{to}")
    };
    remove_subtree(paths, &dest);
    let mut moved: Vec<(String, NodeId)> = Vec::new();
    paths.retain(|key, value| {
        if key == from {
            moved.push((dest.clone(), *value));
            false
        } else if let Some(suffix) = key.strip_prefix(&dotted) {
            moved.push((format!("{dest}.{suffix}"), *value));
            false
        } else if let Some(suffix) = key.strip_prefix(&indexed) {
            moved.push((format!("{dest}[{suffix}"), *value));
            false
        } else {
            true
        }
    });
    paths.extend(moved);
}

/// Whether `key` is `base` or sits below it.
fn path_under(key: &str, base: &str) -> bool {
    key == base
        || key
            .strip_prefix(base)
            .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('['))
}

/// Remove a path from a path set, shifting later array indices when the
/// path names an element.
fn remove_from_set(set: &mut HashSet<String>, path: &str) {
    let (array, last) = split_parent(path);
    if let Some(rest) = last.strip_prefix('[') {
        if let Some((digits, _)) = rest.split_once(']') {
            if let Ok(index) = digits.parse::<usize>() {
                if !array.is_empty() {
                    let prefix = format!("{array}[");
                    let mut moved = Vec::new();
                    set.retain(|key| {
                        if path_under(key, path) {
                            return false;
                        }
                        if let Some(rest) = key.strip_prefix(&prefix) {
                            if let Some((digits, tail)) = rest.split_once(']') {
                                if let Ok(current) = digits.parse::<usize>() {
                                    if current > index {
                                        moved.push(format!("{array}[{}]{tail}", current - 1));
                                        return false;
                                    }
                                }
                            }
                        }
                        true
                    });
                    set.extend(moved);
                    return;
                }
            }
        }
    }
    set.retain(|key| !path_under(key, path));
}

/// Move a path set's entries with the evaluator's same-parent rename
/// rule.
fn rename_set(set: &mut HashSet<String>, from: &str, to: &str) {
    if split_parent(from).1.starts_with('[') {
        return;
    }
    if !set.iter().any(|key| path_under(key, from)) {
        return;
    }
    let (parent, _) = split_parent(from);
    let dest = if parent.is_empty() {
        to.to_string()
    } else {
        format!("{parent}.{to}")
    };
    set.retain(|key| !path_under(key, &dest));
    let moved: Vec<String> = set
        .iter()
        .filter(|key| path_under(key, from))
        .cloned()
        .collect();
    for key in moved {
        set.remove(&key);
        let suffix = &key[from.len()..];
        set.insert(format!("{dest}{suffix}"));
    }
}
/// Deepest path the walk registers. The trusted budget allows depth 2048,
/// so a shallower bound would truncate a document the evaluator accepted
/// and fail-closed every unregistered path as secret (LANG-K-001).
const MAX_PATH_DEPTH: usize = 2048;
/// Path-map cap. Every path maps to an arena node, and the trusted budget
/// allows 10,000,000 nodes, so an accepted document cannot exhaust this
/// map: the old 100,000 cap silently truncated a 100,099-path document,
/// after which every unregistered path read as secret and benign values
/// exported as `***SECRET***` (LANG-K-001). The map is linear in the
/// document, so it grows with the arena rather than bounding it.
const MAX_PATHS: usize = 10_000_000;
/// Bound transform maintenance: orphan patches on a huge document must
/// not turn analysis quadratic.
const MAX_TRANSFORM_WORK: usize = 2_000_000;

/// Bounds on one path walk. The shipped values exceed the trusted budget;
/// the fail-closed tail they leave is exercised by tests through a small
/// cap (`analyze_with_limits`), never by a real document (LANG-K-001).
#[doc(hidden)]
#[derive(Debug, Clone, Copy)]
pub struct WalkLimits {
    pub max_paths: usize,
    pub max_depth: usize,
}

impl Default for WalkLimits {
    fn default() -> Self {
        Self {
            max_paths: MAX_PATHS,
            max_depth: MAX_PATH_DEPTH,
        }
    }
}

/// Walk a value subtree from `root` under `base`, registering every
/// table field, array element, and reference target. Returns true when
/// a bound stopped the walk (the map is incomplete).
///
/// * `overwrite` values replace a mapping at the same path (transforms
///   win); otherwise the first mapping wins (a table field beats a
///   `let` binding, exactly like the evaluator).
/// * `replace_subtree` clears the path's existing descendants first: a
///   patch `Set` replaces the value wholesale.
pub(crate) fn walk_paths(
    module: &Module,
    root: NodeId,
    base: &str,
    paths: &mut HashMap<String, NodeId>,
    overwrite: bool,
    replace_subtree: bool,
    limits: WalkLimits,
) -> bool {
    let mut state = WalkState {
        paths,
        touched: None,
        overwrite,
        replace_subtree,
        limits,
        budget: None,
    };
    walk_paths_impl(module, root, base, &mut state)
        .map_err(|_| false)
        .unwrap_or(true)
}

/// L-P23 transform-stability analysis. `paths` keeps the live first-wins
/// (or overwrite) semantics; `touched` additionally records every path
/// through which a node was reached, including alias losers and
/// profile/patch write paths, so a match footprint cannot miss a shared
/// node's alternative spelling. Returns true when either bound stopped
/// the walk, making the result incomplete.
#[allow(dead_code)] // ordinary analysis entry point; Match uses the budgeted variant
pub(crate) fn walk_footprint(
    module: &Module,
    root: NodeId,
    base: &str,
    paths: &mut HashMap<String, NodeId>,
    touched: &mut HashMap<NodeId, std::collections::BTreeSet<String>>,
    limits: WalkLimits,
) -> bool {
    let mut state = WalkState {
        paths,
        touched: Some(touched),
        overwrite: false,
        replace_subtree: false,
        limits,
        budget: None,
    };
    walk_paths_impl(module, root, base, &mut state)
        .map_err(|_| false)
        .unwrap_or(true)
}

/// The mutable state of a path walk, grouped below the argument ceiling.
struct WalkState<'a> {
    paths: &'a mut HashMap<String, NodeId>,
    touched: Option<&'a mut HashMap<NodeId, std::collections::BTreeSet<String>>>,
    overwrite: bool,
    replace_subtree: bool,
    limits: WalkLimits,
    /// Optional shared evaluation budget for the static Match pass.
    budget: Option<WalkBudget<'a>>,
}

pub(crate) struct WalkBudget<'a> {
    pub module: &'a Module,
    pub deadline: Option<std::time::Instant>,
    pub wall_limit: u64,
    pub work: &'a mut u64,
    pub work_limit: u64,
}

impl WalkBudget<'_> {
    fn tick(&mut self, node: NodeId) -> Result<(), crate::eval::EvalError> {
        self.charge(node, 1)
    }

    fn charge_bytes(&mut self, node: NodeId, bytes: usize) -> Result<(), crate::eval::EvalError> {
        if bytes > 0 {
            self.charge(node, (bytes as u64 / 64).max(1))?;
        }
        Ok(())
    }

    fn charge(&mut self, node: NodeId, amount: u64) -> Result<(), crate::eval::EvalError> {
        let before = *self.work;
        *self.work = self.work.saturating_add(amount.max(1));
        if *self.work > self.work_limit {
            return Err(crate::eval::EvalError::budget_exceeded(
                crate::eval::BudgetKind::Nodes,
                self.work_limit,
                self.module,
                Some(node),
            ));
        }
        if before == 0 || before / 256 != *self.work / 256 {
            if let Some(end) = self.deadline {
                if std::time::Instant::now() >= end {
                    return Err(crate::eval::EvalError::budget_exceeded(
                        crate::eval::BudgetKind::WallClock,
                        self.wall_limit,
                        self.module,
                        Some(node),
                    ));
                }
            }
        }
        Ok(())
    }
}

/// Byte cap for cumulative path allocations in the budgeted static walk.
const MAX_WALK_PATH_BYTES: usize = 32_000_000;

/// Budgeted variant of `walk_paths` for the whole-arena static Match
/// pass. Ordinary analysis callers keep the cheaper unbudgeted entry.
#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_paths_budgeted(
    module: &Module,
    root: NodeId,
    base: &str,
    paths: &mut HashMap<String, NodeId>,
    overwrite: bool,
    replace_subtree: bool,
    limits: WalkLimits,
    budget: WalkBudget<'_>,
) -> Result<bool, crate::eval::EvalError> {
    let mut state = WalkState {
        paths,
        touched: None,
        overwrite,
        replace_subtree,
        limits,
        budget: Some(budget),
    };
    walk_paths_impl(module, root, base, &mut state)
}

/// Budgeted variant of `walk_footprint` used by transform stability.
#[allow(clippy::too_many_arguments)]
pub(crate) fn walk_footprint_budgeted(
    module: &Module,
    root: NodeId,
    base: &str,
    paths: &mut HashMap<String, NodeId>,
    touched: &mut HashMap<NodeId, std::collections::BTreeSet<String>>,
    limits: WalkLimits,
    budget: WalkBudget<'_>,
) -> Result<bool, crate::eval::EvalError> {
    let mut state = WalkState {
        paths,
        touched: Some(touched),
        overwrite: false,
        replace_subtree: false,
        limits,
        budget: Some(budget),
    };
    walk_paths_impl(module, root, base, &mut state)
}

fn walk_paths_impl(
    module: &Module,
    root: NodeId,
    base: &str,
    state: &mut WalkState<'_>,
) -> Result<bool, crate::eval::EvalError> {
    let WalkState {
        paths,
        touched,
        overwrite,
        replace_subtree,
        limits,
        budget,
    } = state;
    let overwrite = *overwrite;
    let replace_subtree = *replace_subtree;
    let limits = *limits;
    if replace_subtree {
        remove_subtree(paths, base);
    }
    let base_depth = if base.is_empty() {
        0
    } else {
        base.matches(['.', '[']).count() + 1
    };
    // `insert` is false while descending an `env.X ?: fallback`
    // expression: the path keeps the Env node (which the taint seeds
    // may mark), but the fallback's children are real value paths and
    // must be registered, or a material child inside a fallback table
    // or array has no path and exports raw.
    let mut stack = vec![(root, base.to_string(), base_depth, true)];
    let mut seen: HashSet<(NodeId, String, bool)> = HashSet::new();
    let mut truncated = false;
    let mut allocated_bytes = 0usize;
    let mut cap_exceeded = false;
    while let Some((id, path, depth, insert)) = stack.pop() {
        if let Some(budget) = budget.as_mut() {
            budget.tick(id)?;
        }
        if depth > limits.max_depth || paths.len() >= limits.max_paths {
            truncated = true;
            continue;
        }
        if budget.is_some() {
            let bytes = path.len();
            if allocated_bytes.saturating_add(bytes) > MAX_WALK_PATH_BYTES {
                truncated = true;
                break;
            }
            allocated_bytes = allocated_bytes.saturating_add(bytes);
            if let Some(budget) = budget.as_mut() {
                budget.charge_bytes(id, bytes)?;
            }
        }
        if !seen.insert((id, path.clone(), insert)) {
            continue;
        }
        if let Some(map) = touched.as_deref_mut() {
            if budget.is_some() {
                let bytes = path.len();
                if allocated_bytes.saturating_add(bytes) > MAX_WALK_PATH_BYTES {
                    truncated = true;
                    break;
                }
                allocated_bytes = allocated_bytes.saturating_add(bytes);
                if let Some(budget) = budget.as_mut() {
                    budget.charge_bytes(id, bytes)?;
                }
            }
            map.entry(id).or_default().insert(path.clone());
        }
        if insert {
            if budget.is_some() {
                let bytes = path.len();
                if allocated_bytes.saturating_add(bytes) > MAX_WALK_PATH_BYTES {
                    truncated = true;
                    break;
                }
                allocated_bytes = allocated_bytes.saturating_add(bytes);
                if let Some(budget) = budget.as_mut() {
                    budget.charge_bytes(id, bytes)?;
                }
            }
            if overwrite {
                paths.insert(path.clone(), id);
            } else {
                paths.entry(path.clone()).or_insert(id);
            }
        }
        match module.get(id) {
            Some(Node::Table { fields }) => {
                for (key, child) in fields {
                    let bytes = path.len().saturating_add(key.len()).saturating_add(1);
                    if budget.is_some() {
                        if allocated_bytes.saturating_add(bytes) > MAX_WALK_PATH_BYTES {
                            truncated = true;
                            cap_exceeded = true;
                            break;
                        }
                        allocated_bytes = allocated_bytes.saturating_add(bytes);
                        if let Some(budget) = budget.as_mut() {
                            budget.charge_bytes(*child, bytes)?;
                        }
                    }
                    let child_path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    stack.push((*child, child_path, depth + 1, true));
                }
            }
            Some(Node::Array { elements }) => {
                for (index, child) in elements.iter().enumerate() {
                    let index_text = index.to_string();
                    let bytes = path
                        .len()
                        .saturating_add(index_text.len())
                        .saturating_add(2);
                    if budget.is_some() {
                        if allocated_bytes.saturating_add(bytes) > MAX_WALK_PATH_BYTES {
                            truncated = true;
                            cap_exceeded = true;
                            break;
                        }
                        allocated_bytes = allocated_bytes.saturating_add(bytes);
                        if let Some(budget) = budget.as_mut() {
                            budget.charge_bytes(*child, bytes)?;
                        }
                    }
                    stack.push((*child, format!("{path}[{index}]"), depth + 1, true));
                }
            }
            Some(Node::Ref(target)) => stack.push((*target, path, depth, insert)),
            // Defensive: the parser folds constraints into
            // `module.annotations` today, but the IR variant is public
            // and preserves the value shape.
            Some(Node::ApplyConstraint { target, .. }) => {
                stack.push((*target, path, depth, insert));
            }
            Some(Node::Semantic { inner, .. }) => {
                stack.push((*inner, path, depth, insert));
            }
            Some(Node::Env {
                default: Some(default),
                ..
            }) => stack.push((*default, path, depth, false)),
            _ => {}
        }
        if cap_exceeded {
            break;
        }
    }
    Ok(truncated)
}

/// Normalize concrete array indices to `[]` (`arr[0][12].a` →
/// `arr[][].a`). Schema-default paths use the wildcard because one fill
/// expression can materialize at any element index.
fn wildcard_indices(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > i + 1 && j < bytes.len() && bytes[j] == b']' {
                out.push_str("[]");
                i = j + 1;
                continue;
            }
        }
        let ch = path[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Whether a patch Set destination is reachable in the current tree:
/// an existing scalar blocks a key/index descent, an index needs an
/// array container and an in-bounds slot, and a new final key needs a
/// table parent (patch application creates intermediate tables).
fn patch_destination_applies(module: &Module, paths: &HashMap<String, NodeId>, path: &str) -> bool {
    let is_scalar = |known: &str| {
        paths.get(known).is_some_and(|id| {
            // An env-fallback value can evaluate to a table; follow it
            // (`is_table_like`) instead of trusting the node kind.
            !matches!(module.get(*id), Some(Node::Array { .. })) && !is_table_like(module, *id)
        })
    };
    let Ok(segments) = crate::parser::validate_patch_path(path) else {
        return false;
    };
    let mut current = String::new();
    for (index, segment) in segments.iter().enumerate() {
        let last = index + 1 == segments.len();
        match segment {
            crate::parser::PathSeg::Key(key) => {
                if !current.is_empty() && is_scalar(&current) {
                    return false;
                }
                if last {
                    return true;
                }
                current = if current.is_empty() {
                    key.clone()
                } else {
                    format!("{current}.{key}")
                };
            }
            crate::parser::PathSeg::Index(wanted) => {
                let stem = format!("{current}[");
                let mut max_index: Option<usize> = None;
                for known in paths.keys() {
                    let Some(rest) = known.strip_prefix(&stem) else {
                        continue;
                    };
                    let Some(end) = rest.find(']') else {
                        continue;
                    };
                    if let Ok(value) = rest[..end].parse::<usize>() {
                        max_index = Some(max_index.map_or(value, |m| m.max(value)));
                    }
                }
                let Some(max_index) = max_index else {
                    return false;
                };
                if *wanted > max_index {
                    return false;
                }
                if last {
                    return true;
                }
                current = format!("{current}[{wanted}]");
            }
        }
    }
    false
}

/// Expand a default-path pattern (`arr[].a[0]`) over the known element
/// containers (`arr[0]`, `arr[1]`, …). No wildcard alias is emitted:
/// one alias for several concrete sub-paths would make materiality
/// depend on map iteration order.
fn expand_default_path(
    pattern: &str,
    data_paths: &HashSet<String>,
    work: &mut usize,
) -> Vec<String> {
    *work = work.saturating_add(data_paths.len().max(1));
    if *work > MAX_TRANSFORM_WORK {
        return vec![pattern.to_string()];
    }
    let Some(bracket) = pattern.find("[]") else {
        return vec![pattern.to_string()];
    };
    let prefix = &pattern[..bracket];
    let suffix = &pattern[bracket + 2..];
    let stem = format!("{prefix}[");
    let mut out = Vec::new();
    for data in data_paths {
        let Some(rest) = data.strip_prefix(&stem) else {
            continue;
        };
        let Some(end) = rest.find(']') else {
            continue;
        };
        let index = &rest[..end];
        if index.is_empty()
            || !index.bytes().all(|b| b.is_ascii_digit())
            || !rest[end + 1..].is_empty()
        {
            continue;
        }
        let concrete = format!("{prefix}[{index}]{suffix}");
        out.extend(expand_default_path(&concrete, data_paths, work));
    }
    if out.is_empty() {
        vec![pattern.to_string()]
    } else {
        out
    }
}

/// Materiality contributed by one schema default: each concrete
/// expansion is material when no explicit data covers that exact path
/// (the fill cannot run).
fn add_default_material_paths(
    path: &str,
    data_paths: &HashSet<String>,
    out: &mut HashSet<String>,
    work: &mut usize,
) {
    for concrete in expand_default_path(path, data_paths, work) {
        if !data_paths.contains(&concrete) {
            out.insert(concrete);
        }
    }
}

/// Canonical spelling of a patch path: parse and render through the
/// same `PathSeg` machinery the evaluator uses, so `arr[00]` and
/// `arr[0]` address one map entry. Invalid paths yield `None` (the
/// evaluator rejects them; analysis skips the transform).
pub(crate) fn canonical_patch_path(path: &str) -> Option<String> {
    let segments = crate::parser::validate_patch_path(path).ok()?;
    Some(crate::validate::render_path(&segments))
}

/// Canonical decimal spelling for concrete array indices in a query
/// path (`arr[00]` → `arr[0]`), matching the map keys the walk and
/// patch code produce.
fn canonical_indices(path: &str) -> String {
    let bytes = path.as_bytes();
    let mut out = String::with_capacity(path.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            if j < bytes.len() && bytes[j] == b'+' {
                j += 1;
            }
            let start = j;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            if j > start && j < bytes.len() && bytes[j] == b']' {
                if let Ok(value) = path[start..j].parse::<usize>() {
                    out.push('[');
                    out.push_str(&value.to_string());
                    out.push(']');
                    i = j + 1;
                    continue;
                }
            }
        }
        let ch = path[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Whether `from` names a path the evaluated tree owns (or a table
/// containing one). Bindings are not tree paths.
fn tree_path_exists(export_paths: &HashSet<String>, from: &str) -> bool {
    export_paths.contains(from) || export_paths.iter().any(|path| path_under(path, from))
}

/// Whether a path is material in the base tree, accepting the array
/// wildcard spelling on either side (`arr[].a` vs `arr[0].a`).
fn path_is_material(material_paths: &HashSet<String>, path: &str) -> bool {
    material_paths.contains(path) || material_paths.contains(&wildcard_indices(path))
}

/// Deterministic overlay entry: when one node is material at several
/// paths, the lexicographically smallest wins (map iteration order must
/// not decide a trace label).
fn set_material_path(map: &mut HashMap<NodeId, String>, node: NodeId, path: &str) {
    match map.get(&node) {
        Some(existing) if existing.as_str() <= path => {}
        _ => {
            map.insert(node, path.to_string());
        }
    }
}

/// Rename destinations inside a computed-profile path record.
fn rename_computed_paths(
    entries: &mut Vec<(String, NodeId)>,
    from: &str,
    to: &str,
    clear_destination: bool,
) {
    if split_parent(from).1.starts_with('[') {
        return;
    }
    let (parent, _) = split_parent(from);
    let dest = if parent.is_empty() {
        to.to_string()
    } else {
        format!("{parent}.{to}")
    };
    // A rename whose source exists in the evaluated tree moves the
    // value; an existing destination is an E019 error, so dropping the
    // destination record is safe there. When the source may come from a
    // computed profile the rename may be a W004 no-op instead, and the
    // destination value survives: keep both records (a union) so a
    // no-op cannot erase a live seed.
    if clear_destination {
        entries.retain(|(known, _)| !path_under(known, &dest));
    }
    for (path, _) in entries.iter_mut() {
        if path_under(path, from) {
            let suffix = &path[from.len()..];
            *path = format!("{dest}{suffix}");
        }
    }
}

/// Drop removed computed-profile paths and shift later array indices.
fn remove_computed_paths(entries: &mut Vec<(String, NodeId)>, path: &str) {
    let (array, last) = split_parent(path);
    let Some(rest) = last.strip_prefix('[') else {
        entries.retain(|(known, _)| !path_under(known, path));
        return;
    };
    let Some((digits, _)) = rest.split_once(']') else {
        entries.retain(|(known, _)| !path_under(known, path));
        return;
    };
    let Ok(index) = digits.parse::<usize>() else {
        entries.retain(|(known, _)| !path_under(known, path));
        return;
    };
    let prefix = format!("{array}[");
    entries.retain_mut(|(known, _)| {
        if path_under(known, path) {
            return false;
        }
        if array.is_empty() {
            return true;
        }
        let Some(tail) = known.strip_prefix(&prefix) else {
            return true;
        };
        let Some((digits, rest)) = tail.split_once(']') else {
            return true;
        };
        let Ok(current) = digits.parse::<usize>() else {
            return true;
        };
        if current > index {
            *known = format!("{prefix}{}]{}", current - 1, rest);
        }
        true
    });
}

/// Keep the trace-path overlay in step with a rename.
fn rename_material_node_paths(map: &mut HashMap<NodeId, String>, from: &str, to: &str) {
    // Renaming an array element is a W004 no-op in the evaluator.
    if split_parent(from).1.starts_with('[') {
        return;
    }
    let (parent, _) = split_parent(from);
    let dest = if parent.is_empty() {
        to.to_string()
    } else {
        format!("{parent}.{to}")
    };
    for path in map.values_mut() {
        if path_under(path, from) {
            let suffix = &path[from.len()..];
            *path = format!("{dest}{suffix}");
        }
    }
}

/// Keep the trace-path overlay in step with a removal, including the
/// evaluator's array-index shift.
fn remove_material_node_paths(map: &mut HashMap<NodeId, String>, path: &str) {
    let (array, last) = split_parent(path);
    let Some(rest) = last.strip_prefix('[') else {
        map.retain(|_, known| !path_under(known, path));
        return;
    };
    let Some((digits, _)) = rest.split_once(']') else {
        map.retain(|_, known| !path_under(known, path));
        return;
    };
    let Ok(index) = digits.parse::<usize>() else {
        map.retain(|_, known| !path_under(known, path));
        return;
    };
    let prefix = format!("{array}[");
    map.retain(|_, known| {
        if path_under(known, path) {
            return false;
        }
        if array.is_empty() {
            return true;
        }
        let Some(tail) = known.strip_prefix(&prefix) else {
            return true;
        };
        let Some((digits, rest)) = tail.split_once(']') else {
            return true;
        };
        let Ok(current) = digits.parse::<usize>() else {
            return true;
        };
        if current > index {
            *known = format!("{prefix}{}]{}", current - 1, rest);
        }
        true
    });
}

/// Fail closed after an analysis bound: every node and env read is
/// treated as material, so node-based surfaces (traces, provenance)
/// cannot publish an unprocessed profile value.
fn mark_all_material(module: &Module, nodes: &mut HashSet<NodeId>, envs: &mut HashSet<String>) {
    for (index, node) in module.arena.iter().enumerate() {
        nodes.insert(NodeId(index as u32));
        if let Node::Env { name, .. } = node {
            // One casing for env names everywhere (LANG-H-003).
            envs.insert(crate::eval::canonical_env_name(name));
        }
    }
}

/// Bound on node visits across one analysis' static resolution. A
/// profile may reference a large shared subtree from many paths; the
/// cache resolves each node once, and this stops a crafted graph from
/// costing unbounded CPU.
const MAX_STATIC_WORK: usize = 2_000_000;
/// Bound on resolved bytes held by one analysis' resolver.
const MAX_STATIC_BYTES: usize = 16 * 1024 * 1024;
/// Recursion bound for one chain. Cycles are detected exactly by the
/// `visiting` set; this keeps a crafted deep chain off the stack.
/// Exceeding it fails the whole analysis closed, like the other bounds.
const MAX_STATIC_DEPTH: usize = 1024;

/// Inputs the static resolver needs beyond the module.
///
/// `snapshot` is the engine's closed environment. `pins` records, per
/// material name, what a lazy host fallback answered (`Some(None)` is a
/// refusal). `defaults_known` says whether absence is authoritative: with
/// no fallback configured, an absent read really is its authored default
/// (or null). `node_values` holds the walk's evaluated values by node, so
/// a post-transform fold reads each read's actual value instead of
/// guessing from a name-keyed map (round-18 review).
#[derive(Default, Clone, Copy)]
pub(crate) struct StaticEnv<'a> {
    pub snapshot: Option<&'a HashMap<String, String>>,
    pub pins: Option<&'a HashMap<String, Option<String>>>,
    pub defaults_known: bool,
    pub node_values: Option<&'a HashMap<NodeId, Value>>,
}

/// The static scalar value of a node, for material-text seeding: literals,
/// quantities, unary and binary constant expressions, environment reads,
/// unresolved names (which evaluate to null), and references to them.
/// `None` when any part needs input the resolver cannot give, a cycle is
/// met, or a fold would fail in evaluation.
fn static_value(module: &Module, id: NodeId, depth: usize, env: StaticEnv<'_>) -> Option<Value> {
    if depth > MAX_STATIC_DEPTH {
        return None;
    }
    match module.get(id)? {
        Node::Literal(value) => Some(value.clone()),
        Node::Quantity { value, unit } => {
            let Node::Literal(number @ (Value::Int(_) | Value::Float(_))) = module.get(*value)?
            else {
                return None;
            };
            crate::eval::normalize_quantity(number, unit).ok()
        }
        Node::Unary { op, expr } => {
            let inner = static_value(module, *expr, depth + 1, env)?;
            crate::eval::eval_unary(*op, &inner).ok()
        }
        Node::Binary { op, lhs, rhs } => {
            let left = static_value(module, *lhs, depth + 1, env)?;
            let right = static_value(module, *rhs, depth + 1, env)?;
            crate::eval::eval_binary(*op, &left, &right).ok()
        }
        Node::Env { name, default } => {
            // Effective-environment semantics (round-18 review):
            // 1. this node's evaluated value, when the walk has one;
            // 2. the host snapshot;
            // 3. a pinned fallback answer (`Some(None)` = refused);
            // 4. an authored default only when absence is known (no lazy
            //    fallback can still supply a value).
            if let Some(value) = env.node_values.and_then(|values| values.get(&id)) {
                return Some(value.clone());
            }
            let key = crate::eval::canonical_env_name(name);
            if let Some(text) = env.snapshot.and_then(|snapshot| snapshot.get(&key)) {
                return Some(Value::String(text.clone()));
            }
            let resolved = match env.pins.and_then(|pins| pins.get(&key)) {
                Some(Some(text)) => return Some(Value::String(text.clone())),
                Some(None) => true,
                None => env.defaults_known,
            };
            if resolved {
                return match default {
                    Some(default) => static_value(module, *default, depth + 1, env),
                    None => Some(Value::Null),
                };
            }
            None
        }
        Node::Ref(target) => static_value(module, *target, depth + 1, env),
        Node::Ident(name) => {
            // A leftover identifier is an unresolved name; resilient
            // evaluation reports W001 and produces null, so its text is
            // material at "null" (round-18 review).
            match module.bindings.get(name) {
                Some(target) => static_value(module, *target, depth + 1, env),
                None => Some(Value::Null),
            }
        }
        Node::Semantic { inner, .. } => static_value(module, *inner, depth + 1, env),
        _ => None,
    }
}

/// The interpolation text of a scalar literal, exactly as the evaluator
/// renders it (same formatting calls). Structured values, secrets, and
/// blobs have no static string form and return `None`.
fn static_literal_text(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Int(number) => Some(number.to_string()),
        Value::Float(number) => Some(number.to_string()),
        Value::Bool(flag) => Some(flag.to_string()),
        Value::DurationMs(ms) => Some(format!("{ms}ms")),
        Value::Quantity(number, unit) => Some(unit.format_amount(*number)),
        Value::Null => Some("null".to_string()),
        _ => None,
    }
}

/// Static string resolution through literals, references, bindings,
/// semantic wrappers, and interpolations of the same. Used to seed a
/// profile-supplied value at a material path without running the
/// evaluator. `None` when any part needs runtime input (env,
/// arithmetic, calls), when a reference cycle is met, or when the
/// shared budget is exhausted; evaluator seeds still cover every
/// shipped export path in those cases.
#[derive(Default)]
struct StaticStrings<'a> {
    /// Effective environment semantics for `env` reads (round-18 review).
    env: StaticEnv<'a>,
    cache: HashMap<NodeId, Option<Rc<str>>>,
    visiting: HashSet<NodeId>,
    work: usize,
    bytes: usize,
    exhausted: bool,
}

impl<'a> StaticStrings<'a> {
    /// True when `id` is or reaches a content-addressed node through
    /// references or bindings. Used to fail the seeding closed when an
    /// interpolated identity cannot be folded (round-19 review).
    fn reaches_blob(&self, module: &Module, id: NodeId, depth: usize) -> bool {
        if depth > MAX_STATIC_DEPTH {
            return false;
        }
        match module.get(id) {
            Some(Node::ContentAddressed { .. }) => true,
            Some(Node::Ref(target)) => self.reaches_blob(module, *target, depth + 1),
            Some(Node::Ident(name)) => module
                .bindings
                .get(name)
                .is_some_and(|target| self.reaches_blob(module, *target, depth + 1)),
            Some(Node::Semantic { inner, .. }) => self.reaches_blob(module, *inner, depth + 1),
            Some(Node::Match { arms, .. }) => arms
                .iter()
                .any(|arm| self.reaches_blob(module, arm.body, depth + 1)),
            _ => false,
        }
    }
    fn get(&mut self, module: &Module, id: NodeId) -> Option<Rc<str>> {
        self.get_at(module, id, 0)
    }

    fn get_at(&mut self, module: &Module, id: NodeId, depth: usize) -> Option<Rc<str>> {
        if self.exhausted {
            return None;
        }
        // The cache answers before the depth check: a value resolved
        // through a shallow path is still that value at any depth.
        if let Some(hit) = self.cache.get(&id) {
            return hit.clone();
        }
        if depth > MAX_STATIC_DEPTH {
            // A chain this deep cannot be resolved safely, and returning
            // `None` only for this node would let the analysis depend on
            // where the caller started. Fail the whole analysis closed.
            self.exhausted = true;
            return None;
        }
        // A reference cycle cannot produce text. Stop on the revisit
        // instead of counting hops, so a long alias chain resolves; the
        // separate depth bound below fails the analysis closed past it.
        if !self.visiting.insert(id) {
            return None;
        }
        self.work = self.work.saturating_add(1);
        if self.work > MAX_STATIC_WORK {
            self.exhausted = true;
            self.visiting.remove(&id);
            return None;
        }
        let resolved: Option<Rc<str>> = match module.get(id) {
            // Only text-producing nodes seed material *text*. A bare number
            // has no string form to copy; its value matters only inside an
            // interpolation, where the Interpolate arm renders it
            // (round-15 review).
            Some(Node::Literal(Value::String(text))) => {
                if self.charge(text.len()) {
                    Some(Rc::from(text.as_str()))
                } else {
                    None
                }
            }
            Some(Node::Ref(target)) => self.get_at(module, *target, depth + 1),
            Some(Node::Ident(name)) => match module.bindings.get(name) {
                Some(target) => self.get_at(module, *target, depth + 1),
                // An unresolved name evaluates to null (W001); its text is
                // material at "null" (round-18 review).
                None => {
                    if self.charge(4) {
                        Some(Rc::from("null"))
                    } else {
                        None
                    }
                }
            },
            Some(Node::ContentAddressed { .. }) => {
                // A blob identity is salted and taint-dependent; a bare
                // blob node (an ancestor of a secret) has no text to seed.
                // An *interpolated* identity is handled in the Interpolate
                // arm, where it fails closed (round-18 review).
                None
            }
            Some(Node::Semantic { inner, .. }) => self.get_at(module, *inner, depth + 1),
            Some(Node::Interpolate { parts }) => {
                let mut out = String::new();
                let mut complete = true;
                for part in parts {
                    match part {
                        crate::ir::InterpPart::Literal(text) => {
                            if !self.charge(text.len()) {
                                complete = false;
                                break;
                            }
                            out.push_str(text);
                        }
                        crate::ir::InterpPart::Expr(expr) => {
                            let text = self.get_at(module, *expr, depth + 1).or_else(|| {
                                // A numeric or arithmetic part has no
                                // text of its own but renders inside the
                                // interpolation (`2 + 3` is `5`).
                                static_value(module, *expr, depth + 1, self.env)
                                    .and_then(|value| static_literal_text(&value))
                                    .map(Rc::from)
                            });
                            if text.is_none() && self.reaches_blob(module, *expr, depth + 1) {
                                // An interpolated blob identity is salted
                                // and taint-dependent, directly or through
                                // a reference; fail the seeding closed
                                // rather than leave a copy of it
                                // unclassified (round-18/19 reviews).
                                self.exhausted = true;
                            }
                            match text {
                                // The child charged its own text; the
                                // concatenation adds the same bytes
                                // again to the retained output.
                                Some(text) => {
                                    if !self.charge(text.len()) {
                                        complete = false;
                                        break;
                                    }
                                    out.push_str(&text);
                                }
                                None => {
                                    complete = false;
                                    break;
                                }
                            }
                        }
                    }
                }
                if complete {
                    Some(Rc::from(out))
                } else {
                    None
                }
            }
            _ => None,
        };
        self.visiting.remove(&id);
        self.cache.insert(id, resolved.clone());
        resolved
    }

    /// Charge `bytes` against the shared budget before allocating.
    /// Exhaustion is sticky: every later resolution returns `None`, so
    /// the analysis fails closed deterministically instead of seeding
    /// whichever nodes happened to be visited first.
    fn charge(&mut self, bytes: usize) -> bool {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MAX_STATIC_BYTES {
            self.exhausted = true;
            false
        } else {
            true
        }
    }
}

/// Names of every env read anywhere in a value subtree, including
/// operands, interpolation parts, quantities, blob media/data, and env
/// fallbacks. A material profile value makes every read it contains
/// material under the env-name rule. Results are cached per node: a
/// profile may reference one large shared subtree many times.
fn collect_env_names(
    module: &Module,
    root: NodeId,
    names: &mut HashSet<String>,
    cache: &mut HashMap<NodeId, HashSet<String>>,
) {
    if let Some(found) = cache.get(&root) {
        names.extend(found.iter().cloned());
        return;
    }
    let mut found: HashSet<String> = HashSet::new();
    let mut stack = vec![root];
    let mut seen: HashSet<NodeId> = HashSet::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        if let Some(Node::Env { name, .. }) = module.get(id) {
            // Evaluation folds env names to uppercase (LANG-H-003);
            // secret identity must use the same canonical spelling.
            found.insert(crate::eval::canonical_env_name(name));
        }
        stack.extend(value_children(module, id));
    }
    names.extend(found.iter().cloned());
    cache.insert(root, found);
}

/// Whether a value is a table after following references (profile
/// merges recurse into tables; they replace scalars). Follows the whole
/// chain with a visited set: an eight-hop cap would misclassify a deep
/// alias as a scalar, and the profile branch would then delete live
/// material paths the evaluator still merges. A reference cycle cannot
/// evaluate; return `true` (conservative merge) rather than replace.
pub(crate) fn is_table_like(module: &Module, id: NodeId) -> bool {
    enum Step {
        Enter(NodeId, usize),
        Exit(NodeId),
    }
    let mut stack = vec![Step::Enter(id, 0)];
    let mut seen = HashSet::new();
    let mut active = HashSet::new();
    while let Some(step) = stack.pop() {
        match step {
            Step::Exit(id) => {
                active.remove(&id);
            }
            Step::Enter(current, depth) => {
                if depth > 256 {
                    return true;
                }
                if active.contains(&current) {
                    // A reference cycle cannot evaluate; retain the
                    // conservative table-merge classification.
                    return true;
                }
                if !seen.insert(current) {
                    continue;
                }
                match module.get(current) {
                    Some(Node::Table { .. }) => return true,
                    Some(Node::Ref(target)) => {
                        active.insert(current);
                        stack.push(Step::Exit(current));
                        stack.push(Step::Enter(*target, depth + 1));
                    }
                    // The fallback of `env.X ?: expr` is the value when the
                    // variable is unset; treat a table fallback as a table so
                    // a profile merge matches what the evaluator can produce.
                    Some(Node::Env {
                        default: Some(default),
                        ..
                    }) => {
                        active.insert(current);
                        stack.push(Step::Exit(current));
                        stack.push(Step::Enter(*default, depth + 1));
                    }
                    Some(Node::ApplyConstraint { target, .. }) => {
                        active.insert(current);
                        stack.push(Step::Exit(current));
                        stack.push(Step::Enter(*target, depth + 1));
                    }
                    Some(Node::Semantic { inner, .. }) => {
                        active.insert(current);
                        stack.push(Step::Exit(current));
                        stack.push(Step::Enter(*inner, depth + 1));
                    }
                    // L-P23: a Match is table-like when any arm is,
                    // conservative for profile merges (design §3). The
                    // worklist is iterative and depth-bounded so a
                    // host-built arm chain cannot overflow the call stack.
                    Some(Node::Match { arms, .. }) => {
                        active.insert(current);
                        stack.push(Step::Exit(current));
                        for arm in arms {
                            stack.push(Step::Enter(arm.body, depth + 1));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    false
}

/// The profile selector the document carries: absent, statically
/// named, or computed (a value expression we cannot resolve).
enum ProfileSelection {
    None,
    Named(String),
    Computed,
}

/// Resolve a value expression to a static string when it has one:
/// a literal, an all-literal interpolation (an escaped `$` parses that
/// way), or a reference chain to either. Never resolves through an
/// expression part, which may be material.
fn static_string(module: &Module, id: NodeId) -> Option<String> {
    let mut current = id;
    let mut seen = HashSet::new();
    loop {
        if !seen.insert(current) {
            return None;
        }
        match module.get(current) {
            Some(Node::Literal(Value::String(text))) => return Some(text.clone()),
            Some(Node::Ref(target)) => current = *target,
            Some(Node::Interpolate { parts }) => {
                let mut out = String::new();
                for part in parts {
                    match part {
                        InterpPart::Literal(text) => out.push_str(text),
                        InterpPart::Expr(_) => return None,
                    }
                }
                return Some(out);
            }
            _ => return None,
        }
    }
}

/// Follow the root `active_profile` node. A static string is named; any
/// other expression is computed.
fn profile_selection(module: &Module) -> ProfileSelection {
    let Some(root) = module.root else {
        return ProfileSelection::None;
    };
    let Some(Node::Table { fields }) = module.get(root) else {
        return ProfileSelection::None;
    };
    let Some(id) = fields.get("active_profile") else {
        return ProfileSelection::None;
    };
    match static_string(module, *id) {
        Some(name) => ProfileSelection::Named(name),
        None => ProfileSelection::Computed,
    }
}

/// Public helper for diagnostics: the selector's literal value when the
/// document spells one (never a computed value, which may be material).
pub fn active_profile_name(module: &Module) -> Option<String> {
    match profile_selection(module) {
        ProfileSelection::Named(name) => Some(name),
        _ => None,
    }
}

/// Whether the document carries an `active_profile` selector at all,
/// named literal or computed expression alike. Record's receipt
/// profile-selector gate needs presence: a receipt without a `profile`
/// member cannot bind any authored selector.
pub fn active_profile_selector_present(module: &Module) -> bool {
    !matches!(profile_selection(module), ProfileSelection::None)
}

/// Map schema-default paths to their default expression nodes. Runs
/// after explicit values, so a document value always wins.
fn collect_default_paths(
    module: &Module,
    id: NodeId,
    prefix: &str,
    paths: &mut HashMap<String, NodeId>,
    limits: WalkLimits,
) -> bool {
    // First mark which schema nodes can reach a default at all. A shared
    // schema DAG with no defaults then costs O(nodes), not one traversal
    // per expanded path. Cycles are ignored as they contribute no new
    // default unless another branch reaches one.
    enum MarkStep {
        Enter(NodeId),
        Exit(NodeId),
    }
    let mut has_default: HashMap<NodeId, bool> = HashMap::new();
    let mut active: HashSet<NodeId> = HashSet::new();
    let mut stack = vec![MarkStep::Enter(id)];
    while let Some(step) = stack.pop() {
        match step {
            MarkStep::Enter(node) => {
                if has_default.contains_key(&node) || active.contains(&node) {
                    continue;
                }
                match module.get(node) {
                    Some(Node::SchemaField { field }) => {
                        has_default.insert(node, field.default.is_some());
                    }
                    Some(Node::SchemaTable { fields, .. }) => {
                        active.insert(node);
                        stack.push(MarkStep::Exit(node));
                        for child in fields.values() {
                            stack.push(MarkStep::Enter(*child));
                        }
                    }
                    Some(Node::SchemaArray { element }) => {
                        active.insert(node);
                        stack.push(MarkStep::Exit(node));
                        stack.push(MarkStep::Enter(*element));
                    }
                    _ => {
                        has_default.insert(node, false);
                    }
                }
            }
            MarkStep::Exit(node) => {
                active.remove(&node);
                let has = match module.get(node) {
                    Some(Node::SchemaTable { fields, .. }) => fields
                        .values()
                        .any(|child| has_default.get(child).copied().unwrap_or(false)),
                    Some(Node::SchemaArray { element }) => {
                        has_default.get(element).copied().unwrap_or(false)
                    }
                    _ => false,
                };
                has_default.insert(node, has);
            }
        }
    }
    if !has_default.get(&id).copied().unwrap_or(false) {
        return false;
    }
    let mut truncated = false;
    let mut seen: HashSet<(u32, String)> = HashSet::new();
    let mut stack = vec![(id, prefix.to_string(), 0usize)];
    while let Some((node, path, depth)) = stack.pop() {
        if depth > limits.max_depth || seen.len() >= limits.max_paths {
            truncated = true;
            break;
        }
        if !seen.insert((node.0, path.clone())) {
            continue;
        }
        match module.get(node) {
            Some(Node::SchemaTable { fields, .. }) => {
                for (key, child) in fields {
                    if !has_default.get(child).copied().unwrap_or(false) {
                        continue;
                    }
                    if seen.len() >= limits.max_paths {
                        truncated = true;
                        break;
                    }
                    let child_path = if path.is_empty() {
                        key.clone()
                    } else {
                        format!("{path}.{key}")
                    };
                    stack.push((*child, child_path, depth + 1));
                }
                if truncated {
                    break;
                }
            }
            Some(Node::SchemaField { field }) => {
                if let Some(default) = field.default {
                    truncated |= walk_paths(module, default, &path, paths, false, false, limits);
                }
            }
            Some(Node::SchemaArray { element })
                if has_default.get(element).copied().unwrap_or(false) =>
            {
                if seen.len() >= limits.max_paths {
                    truncated = true;
                    break;
                }
                // Fills materialise inside an array element, so their
                // paths carry an index. Register a wildcard (`arr[].a`)
                // and let `path_is_secret` normalize concrete indices:
                // the evaluated tree has `arr[0].a`, which the map can
                // never enumerate.
                let element_prefix = if path.is_empty() {
                    "[]".to_string()
                } else {
                    format!("{path}[]")
                };
                stack.push((*element, element_prefix, depth + 1));
            }
            _ => {}
        }
    }
    truncated
}

/// One entry: the full dotted path and the arena node it resolves to.
/// The entry never carries a value or secret payload; `path` is a raw
/// spelling that can be material and is trusted in-process only.
#[derive(Clone)]
pub struct PathEntry {
    pub path: String,
    pub node: NodeId,
}

impl std::fmt::Debug for PathEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PathEntry {{ node: {} }}", self.node.0)
    }
}

/// The sorted value-path index. Entries are `(path, NodeId)` only and the
/// vector is kept sorted by path byte order; iteration order is the
/// determinism.
#[derive(Clone, Default)]
pub struct SortedPathIndex {
    entries: Vec<PathEntry>,
    accounted_bytes: usize,
}

impl std::fmt::Debug for SortedPathIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SortedPathIndex {{ entries: {}, accounted_bytes: {} }}",
            self.entries.len(),
            self.accounted_bytes
        )
    }
}

impl SortedPathIndex {
    /// Build from `(path, node)` pairs. A total order (path bytes, then
    /// NodeId.0) makes sort instability unobservable; duplicate paths keep
    /// the smallest NodeId. Accounted bytes are an exact formula below
    /// saturation, never measured heap.
    pub fn from_entries(entries: impl IntoIterator<Item = (String, NodeId)>) -> Self {
        let mut entries: Vec<PathEntry> = entries
            .into_iter()
            .map(|(path, node)| PathEntry { path, node })
            .collect();
        entries.sort_unstable_by(|left, right| {
            left.path
                .cmp(&right.path)
                .then(left.node.0.cmp(&right.node.0))
        });
        entries.dedup_by(|later, first| later.path == first.path);
        entries.shrink_to_fit();
        let accounted_bytes = entries
            .len()
            .saturating_mul(std::mem::size_of::<PathEntry>())
            .saturating_add(
                entries
                    .iter()
                    .map(|entry| entry.path.len())
                    .fold(0usize, usize::saturating_add),
            );
        Self {
            entries,
            accounted_bytes,
        }
    }

    /// Exact byte equality: the index never canonicalises a spelling.
    /// TRUSTED-ONLY: the path is a raw spelling and is never an emission
    /// surface; callers redact segment-wise before printing.
    pub fn lookup(&self, path: &str) -> Option<NodeId> {
        self.entries
            .binary_search_by(|entry| entry.path.as_str().cmp(path))
            .ok()
            .map(|index| self.entries[index].node)
    }

    /// Segment-boundary prefix: a single trailing `.` is stripped when the
    /// stem is non-empty and does not itself end with `.`; matching is the
    /// exact entry plus the `.` and `[` children ranges. TRUSTED-ONLY raw
    /// spellings, never an emission surface.
    pub fn lookup_prefix<'a>(
        &'a self,
        prefix: &str,
    ) -> impl Iterator<Item = (&'a str, NodeId)> + 'a {
        let stripped = strip_trailing_segment(prefix);
        let dot = format!("{stripped}.");
        let bracket = format!("{stripped}[");
        let entries = &self.entries;
        let exact = entries
            .binary_search_by(|entry| entry.path.as_str().cmp(stripped))
            .ok()
            .map(move |index| (entries[index].path.as_str(), entries[index].node))
            .into_iter();
        let dot_start = entries.partition_point(|entry| entry.path.as_str() < dot.as_str());
        let dot_end = entries.partition_point(|entry| {
            entry.path.as_str() < dot.as_str() || entry.path.starts_with(dot.as_str())
        });
        let bracket_start = entries.partition_point(|entry| entry.path.as_str() < bracket.as_str());
        let bracket_end = entries.partition_point(|entry| {
            entry.path.as_str() < bracket.as_str() || entry.path.starts_with(bracket.as_str())
        });
        exact
            .chain(
                entries[dot_start..dot_end]
                    .iter()
                    .map(|entry: &PathEntry| (entry.path.as_str(), entry.node)),
            )
            .chain(
                entries[bracket_start..bracket_end]
                    .iter()
                    .map(|entry: &PathEntry| (entry.path.as_str(), entry.node)),
            )
    }

    /// Raw byte range, start-inclusive/end-exclusive; not segment-boundary.
    /// TRUSTED-ONLY raw spellings, never an emission surface.
    pub fn lookup_range<'a>(
        &'a self,
        start: &str,
        end: &str,
    ) -> impl Iterator<Item = (&'a str, NodeId)> + 'a {
        let ordered = start < end;
        let from = if ordered {
            self.entries
                .partition_point(|entry| entry.path.as_str() < start)
        } else {
            0
        };
        let to = if ordered {
            self.entries
                .partition_point(|entry| entry.path.as_str() < end)
        } else {
            0
        };
        self.entries[from..to]
            .iter()
            .map(|entry: &PathEntry| (entry.path.as_str(), entry.node))
    }

    /// Sorted raw spellings; TRUSTED-ONLY and never an emission surface.
    pub fn iter(&self) -> impl Iterator<Item = (&str, NodeId)> + '_ {
        self.entries
            .iter()
            .map(|entry: &PathEntry| (entry.path.as_str(), entry.node))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn accounted_bytes(&self) -> usize {
        self.accounted_bytes
    }
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<PathEntry>() == 32);
#[cfg(target_pointer_width = "32")]
const _: () = assert!(std::mem::size_of::<PathEntry>() == 16);

#[derive(Clone, PartialEq, Eq, Hash)]
pub enum PathSegment {
    Key(String),
    Index(usize),
}

impl std::fmt::Debug for PathSegment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PathSegment::Key(key) => write!(f, "Key({})", key.len()),
            PathSegment::Index(_) => write!(f, "Index"),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct VisiblePath {
    segments: Vec<PathSegment>,
    path: String,
}

impl std::fmt::Debug for VisiblePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "VisiblePath {{ segments: {}, path_len: {} }}",
            self.segments.len(),
            self.path.len()
        )
    }
}

impl VisiblePath {
    /// TRUSTED-ONLY raw segment list (a Key can be material); never an
    /// emission surface. Redact segment-wise before printing.
    pub fn segments(&self) -> &[PathSegment] {
        &self.segments
    }

    /// TRUSTED-ONLY raw derived spelling; never an emission surface.
    pub fn path(&self) -> &str {
        &self.path
    }
}

// The Exact/LiteralPrefix variants are the planner-facing scope forms
// defined here for Item 4; Item 3 uses All through the capped accessor.
#[allow(dead_code)]
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum VisibleScope {
    All,
    Exact {
        segments: Vec<PathSegment>,
        probe_spelling: String,
    },
    LiteralPrefix {
        segments: Vec<PathSegment>,
        probe_spelling: String,
    },
}

impl std::fmt::Debug for VisibleScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VisibleScope::All => f.write_str("VisibleScope::All"),
            VisibleScope::Exact {
                segments,
                probe_spelling,
            } => write!(
                f,
                "VisibleScope::Exact {{ segments: {}, probe_len: {} }}",
                segments.len(),
                probe_spelling.len()
            ),
            VisibleScope::LiteralPrefix {
                segments,
                probe_spelling,
            } => write!(
                f,
                "VisibleScope::LiteralPrefix {{ segments: {}, probe_len: {} }}",
                segments.len(),
                probe_spelling.len()
            ),
        }
    }
}

const ROOT_METADATA_KEYS: [&str; 4] = [
    "active_mode",
    "active_capabilities",
    "active_profile",
    "schema",
];

fn row_cost(segments: &[PathSegment]) -> usize {
    segments
        .iter()
        .map(|segment| match segment {
            PathSegment::Key(key) => key.len(),
            PathSegment::Index(_) => 0,
        })
        .fold(0usize, usize::saturating_add)
        .saturating_add(segments.len())
}

fn extend_spelling(spelling: &str, segment: &PathSegment, has_previous: bool) -> String {
    match segment {
        PathSegment::Key(key) => {
            if has_previous {
                format!("{spelling}.{key}")
            } else {
                key.clone()
            }
        }
        PathSegment::Index(index) => format!("{spelling}[{index}]"),
    }
}

enum VisibleAction<'a> {
    Visit {
        value: &'a Value,
        segments: Vec<PathSegment>,
        spelling: String,
        in_range_ancestor: bool,
        in_subtree: bool,
    },
    ExpandChildren {
        value: &'a Value,
        parent_segments: Vec<PathSegment>,
        parent_spelling: String,
        next: usize,
        in_range_ancestor: bool,
        in_subtree: bool,
    },
}

fn spelling_aligned(spelling: &str, probe: &str) -> bool {
    spelling == probe
        || probe.starts_with(&format!("{spelling}."))
        || probe.starts_with(&format!("{spelling}["))
        || spelling.starts_with(&format!("{probe}."))
        || spelling.starts_with(&format!("{probe}["))
}

fn spelling_in_range(spelling: &str, probe: &str) -> bool {
    spelling == probe
        || spelling.starts_with(&format!("{probe}."))
        || spelling.starts_with(&format!("{probe}["))
}

fn visible_rows(
    value: &Value,
    cap: usize,
    scope: &VisibleScope,
) -> Result<(Vec<VisiblePath>, usize), usize> {
    let mut rows = Vec::new();
    let mut counted = 0usize;
    let Value::Table(_) = value else {
        return Ok((rows, 0));
    };
    let examine = |counted: &mut usize, segment: &PathSegment| -> Result<(), usize> {
        let increment = match segment {
            PathSegment::Key(key) => 1usize.saturating_add(key.len()),
            PathSegment::Index(_) => 1,
        };
        *counted = counted.saturating_add(increment);
        if *counted > cap {
            Err(*counted)
        } else {
            Ok(())
        }
    };
    let mut stack: Vec<VisibleAction<'_>> = Vec::new();
    stack.push(VisibleAction::ExpandChildren {
        value,
        parent_segments: Vec::new(),
        parent_spelling: String::new(),
        next: 0,
        in_range_ancestor: false,
        in_subtree: false,
    });
    while let Some(action) = stack.pop() {
        match action {
            VisibleAction::ExpandChildren {
                value,
                parent_segments,
                parent_spelling,
                next,
                in_range_ancestor,
                in_subtree,
            } => {
                let child = match value {
                    Value::Table(table) => table
                        .get_index(next)
                        .map(|(key, child)| (PathSegment::Key(key.clone()), child)),
                    Value::Array(values) => values
                        .get(next)
                        .map(|child| (PathSegment::Index(next), child)),
                    _ => None,
                };
                let Some((segment, child)) = child else {
                    continue;
                };
                if parent_segments.is_empty() {
                    if let PathSegment::Key(key) = &segment {
                        if ROOT_METADATA_KEYS.contains(&key.as_str()) {
                            examine(&mut counted, &segment)?;
                            stack.push(VisibleAction::ExpandChildren {
                                value,
                                parent_segments,
                                parent_spelling,
                                next: next + 1,
                                in_range_ancestor,
                                in_subtree,
                            });
                            continue;
                        }
                    }
                }
                examine(&mut counted, &segment)?;
                stack.push(VisibleAction::ExpandChildren {
                    value,
                    parent_segments: parent_segments.clone(),
                    parent_spelling: parent_spelling.clone(),
                    next: next + 1,
                    in_range_ancestor,
                    in_subtree,
                });
                let has_previous = !parent_segments.is_empty();
                let mut segments = parent_segments;
                segments.push(segment.clone());
                let spelling = extend_spelling(&parent_spelling, &segment, has_previous);
                stack.push(VisibleAction::Visit {
                    value: child,
                    segments,
                    spelling,
                    in_range_ancestor,
                    in_subtree,
                });
            }
            VisibleAction::Visit {
                value,
                segments,
                spelling,
                in_range_ancestor,
                in_subtree,
            } => {
                let (returns, descend, in_range) = match scope {
                    VisibleScope::All => (true, true, false),
                    VisibleScope::Exact {
                        segments: selector,
                        probe_spelling,
                    } => {
                        let partial =
                            selector.starts_with(&segments) && segments.len() < selector.len();
                        let matched = segments == *selector;
                        let aligned = spelling_aligned(&spelling, probe_spelling);
                        let in_range = spelling_in_range(&spelling, probe_spelling);
                        (
                            spelling == *probe_spelling,
                            !matched && (partial || aligned),
                            in_range,
                        )
                    }
                    VisibleScope::LiteralPrefix {
                        segments: selector,
                        probe_spelling,
                    } => {
                        let partial =
                            selector.starts_with(&segments) && segments.len() < selector.len();
                        let in_scope_subtree = segments.starts_with(selector);
                        let aligned = spelling_aligned(&spelling, probe_spelling);
                        let in_range = spelling_in_range(&spelling, probe_spelling);
                        let maximal = in_range && !in_range_ancestor && !in_scope_subtree;
                        (
                            in_scope_subtree || maximal,
                            in_scope_subtree || partial || aligned,
                            in_range,
                        )
                    }
                };
                let literal_subtree = matches!(
                    scope,
                    VisibleScope::LiteralPrefix { segments: selector, .. }
                        if segments.starts_with(selector)
                );
                let pruned = in_range
                    && !in_range_ancestor
                    && !in_subtree
                    && !literal_subtree
                    && !matches!(scope, VisibleScope::All);
                if returns {
                    counted = counted.saturating_add(row_cost(&segments));
                    if counted > cap {
                        return Err(counted);
                    }
                    rows.push(VisiblePath {
                        segments: segments.clone(),
                        path: spelling.clone(),
                    });
                }
                if !descend || pruned {
                    continue;
                }
                let child_in_range = in_range_ancestor || in_range;
                let child_in_subtree = match scope {
                    VisibleScope::LiteralPrefix {
                        segments: selector, ..
                    } => segments.starts_with(selector),
                    _ => false,
                };
                stack.push(VisibleAction::ExpandChildren {
                    value,
                    parent_segments: segments,
                    parent_spelling: spelling,
                    next: 0,
                    in_range_ancestor: child_in_range,
                    in_subtree: child_in_subtree,
                });
            }
        }
    }
    Ok((rows, counted))
}

fn segment_order(left: &PathSegment, right: &PathSegment) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (left, right) {
        (PathSegment::Key(a), PathSegment::Key(b)) => a.cmp(b),
        (PathSegment::Key(_), PathSegment::Index(_)) => Ordering::Less,
        (PathSegment::Index(_), PathSegment::Key(_)) => Ordering::Greater,
        (PathSegment::Index(a), PathSegment::Index(b)) => a.cmp(b),
    }
}

fn sort_visible(rows: &mut [VisiblePath]) {
    rows.sort_by(|left, right| {
        left.path.cmp(&right.path).then_with(|| {
            left.segments
                .iter()
                .zip(&right.segments)
                .find_map(|(a, b)| {
                    let order = segment_order(a, b);
                    (!order.is_eq()).then_some(order)
                })
                .unwrap_or_else(|| left.segments.len().cmp(&right.segments.len()))
        })
    });
}

fn strip_trailing_segment(prefix: &str) -> &str {
    if let Some(stem) = prefix.strip_suffix('.') {
        if !stem.is_empty() && !stem.ends_with('.') {
            return stem;
        }
    }
    prefix
}

/// Structural view of the secret material in one module.
#[derive(Clone, Default)]
pub struct SecretProfile {
    nodes: HashSet<NodeId>,
    paths: SortedPathIndex,
    /// Paths from **all** profiles that are material, used when the
    /// selector is computed: a set, never a last-wins map, so a later
    /// benign profile cannot hide an earlier material one.
    fallback_secret_paths: HashSet<String>,
    /// Analyze-only Match result paths whose whole subtree is
    /// conservative material (the seed-less `collect_items` fallback).
    /// Kept separate from exact draft paths so a Match-returning table
    /// covers its descendants but a benign sibling table does not.
    match_result_paths: HashSet<String>,
    /// A bound stopped the walk, so unknown paths must fail closed.
    truncated: bool,
    literals: SecretRedactor,
    /// Environment names whose read sits at a material path (including
    /// profile-selected values). Provenance withholds these values even
    /// when the node itself is not globally tainted.
    material_envs: HashSet<String>,
    /// A material path for a node that is only path-tainted (a profile
    /// selection). Step traces use it so a shared benign node stays
    /// visible in the export while its material step redacts.
    material_node_paths: HashMap<NodeId, String>,
    /// Export-tree paths (root and selected profile), so a trace can
    /// tell a binding label from a data path.
    data_paths: HashSet<String>,
    /// Nodes still visible through a benign export path after every
    /// transform. A path-material value outside this set is material
    /// even when its source node is also used benignly elsewhere that
    /// the profile overrode.
    export_visible: HashSet<NodeId>,
    /// Nodes served at a material path in the final tree. Unlike
    /// [`Self::material_node_paths`] this is a set computed after every
    /// transform, so a patched-over path no longer counts.
    material_at_path: HashSet<NodeId>,
    /// Exact path → node for computed-profile paths. `paths` keeps the
    /// base tree when the selector is computed, so value lookups must
    /// consult these records first. Deterministically first-wins.
    computed_path_nodes: HashMap<String, NodeId>,
    /// Every material value's text, at any length. Consulted only at
    /// whole-value boundaries: a short material value must redact an
    /// identical copy, while spreading it as a substring would rewrite
    /// unrelated text (that stays limited to [`Self::literals`]).
    exact_literals: SecretRedactor,
    /// Echo-profile seed bytes (sum of distinct seed lengths + 8), zero
    /// for document/structural profiles. Item 2's S gas term.
    echo_seed_bytes: u64,
}

impl std::fmt::Debug for SecretProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "SecretProfile {{ nodes: {}, index_entries: {}, index_accounted_bytes: {}, fallback_secret_paths: {}, truncated: {}, literals: {}, material_envs: {}, material_node_paths: {}, data_paths: {}, export_visible: {}, material_at_path: {}, computed_path_nodes: {}, exact_literals: {} }}",
            self.nodes.len(),
            self.paths.len(),
            self.paths.accounted_bytes(),
            self.fallback_secret_paths.len(),
            self.truncated,
            self.literals.len(),
            self.material_envs.len(),
            self.material_node_paths.len(),
            self.data_paths.len(),
            self.export_visible.len(),
            self.material_at_path.len(),
            self.computed_path_nodes.len(),
            self.exact_literals.len()
        )
    }
}

impl SecretProfile {
    /// Analyze a module with the document's own profile selector.
    pub fn analyze(module: &Module) -> Self {
        Self::analyze_with_profile(module, None)
    }

    /// Analyze a module, optionally with an engine/CLI profile override.
    /// Costs one pass over the arena plus one walk of the value tree.
    pub fn analyze_with_profile(module: &Module, override_profile: Option<&str>) -> Self {
        Self::analyze_with_limits(module, override_profile, WalkLimits::default())
    }

    /// The analysis with explicit walk bounds. The shipped bounds exceed
    /// the trusted budget, so an accepted document never truncates; tests
    /// use a small cap to exercise the fail-closed tail (LANG-K-001).
    #[doc(hidden)]
    pub fn analyze_with_limits(
        module: &Module,
        override_profile: Option<&str>,
        limits: WalkLimits,
    ) -> Self {
        Self::analyze_with_env(module, override_profile, limits, None)
    }

    /// The analysis with an environment snapshot for static folds. An
    /// interpolation or comparison over `env.X` is material at its
    /// computed text only when the value is known (round-15 review).
    fn analyze_with_env(
        module: &Module,
        override_profile: Option<&str>,
        limits: WalkLimits,
        env: Option<&HashMap<String, String>>,
    ) -> Self {
        // Seeds: every node reachable from a `secret(...)` locator.
        let mut nodes: HashSet<NodeId> = HashSet::new();
        let mut material_envs: HashSet<String> = HashSet::new();
        let mut material_node_paths: HashMap<NodeId, String> = HashMap::new();
        let mut literal_secret_texts: HashSet<String> = HashSet::new();
        for (index, node) in module.arena.iter().enumerate() {
            if let Node::Secret { locator } = node {
                secret_subtree(module, *locator, &mut nodes);
            } else if let Node::Literal(value) = node {
                if crate::eval::value_has_secret(value) {
                    nodes.insert(NodeId(index as u32));
                    let mut texts = Vec::new();
                    collect_value_secret_texts(value, &mut texts);
                    literal_secret_texts.extend(texts);
                }
            }
        }

        // A variable that feeds a secret anywhere is secret everywhere
        // (spec/reproducibility.md §2): every `env` read of the same
        // name is material, even a later, unrelated-looking one.
        let mut env_names: HashSet<String> = HashSet::new();
        for id in &nodes {
            if let Some(Node::Env { name, .. }) = module.get(*id) {
                env_names.insert(crate::eval::canonical_env_name(name));
            }
        }
        if !env_names.is_empty() {
            for (index, node) in module.arena.iter().enumerate() {
                if let Node::Env { name, .. } = node {
                    if env_names.contains(&crate::eval::canonical_env_name(name)) {
                        nodes.insert(NodeId(index as u32));
                    }
                }
            }
        }

        // Derived: an ancestor container, an interpolation, a reference
        // or an operator whose operand is material. Build the reverse
        // (child → parents) map once and walk upward from the seeds:
        // linear in the arena and exact, with no fixpoint rounds.
        if !nodes.is_empty() {
            let mut parents: Vec<Vec<NodeId>> = vec![Vec::new(); module.arena.len()];
            for (index, node) in module.arena.iter().enumerate() {
                let parent = NodeId(index as u32);
                if let Node::Match { arms, .. } = node {
                    // L-P23: a secret arm must not taint the Match node
                    // through the arm edge, because the selected arm is
                    // not known during structural analysis. Keep only the
                    // Match -> parent edge so the selected value still
                    // carries its own material identity up the tree. The
                    // eager scans see every arm through node_children.
                    let _ = arms;
                } else {
                    for child in node_children(node) {
                        if let Some(slot) = parents.get_mut(child.0 as usize) {
                            slot.push(parent);
                        }
                    }
                }
            }
            // Deferred merge candidates (L-P09) are inputs to the scope
            // table's value even though they are not AST fields. Marking
            // the scope (and its ancestors) material when a candidate is
            // material is the fail-closed direction.
            for (scope, pending) in &module.merge_pending {
                for entry in pending {
                    for candidate in &entry.candidates {
                        if let Some(slot) = parents.get_mut(candidate.node.0 as usize) {
                            slot.push(*scope);
                        }
                    }
                }
            }
            let mut stack: Vec<NodeId> = nodes.iter().copied().collect();
            while let Some(id) = stack.pop() {
                if let Some(list) = parents.get(id.0 as usize) {
                    for parent in list {
                        if nodes.insert(*parent) {
                            stack.push(*parent);
                        }
                    }
                }
            }
        }

        // Authored strings inside material nodes: the locator literal,
        // a literal referenced by the locator, and so on. Interpolation
        // literal parts are deliberately absent — they are the benign
        // scaffolding, not the material.
        let mut literals = SecretRedactor::new();
        for id in &nodes {
            if let Some(Node::Literal(Value::String(text))) = module.get(*id) {
                // Short structural values are exact-only; spreading a
                // 1-3 byte value as a substring rewrites unrelated text.
                if text.len() >= MIN_SUBSTRING_BYTES {
                    literals.insert(text.clone());
                }
            }
        }
        for text in &literal_secret_texts {
            // Short secret values are exact-only (the caller inserts every
            // collected text into exact_literals unconditionally); letting
            // a 1-3 byte value into the substring set would rewrite benign
            // text elsewhere.
            if text.len() >= MIN_SUBSTRING_BYTES {
                literals.insert(text.clone());
            }
        }

        // Paths for every value node reachable from the root: tables,
        // array elements, and references (which keep the referrer's
        // path). The root walk runs FIRST: a table field wins ties
        // against a `let` binding, exactly like the evaluator. Binding
        // subtrees are walked too, so `t.a` inside a `let t = {…}` is
        // addressable and taint-checkable.
        let mut truncated = false;
        let mut paths: HashMap<String, NodeId> = HashMap::new();
        // Data paths are the exportable tree. Bindings are a separate
        // namespace: a `let` name colliding with a profile key must not
        // make that key look material.
        let mut data_paths: HashSet<String> = HashSet::new();
        if let Some(root) = module.root {
            truncated |= walk_paths(module, root, "", &mut paths, true, false, limits);
            data_paths.extend(paths.keys().cloned());
        }
        // Paths the evaluated document actually provides: the root
        // tree plus profile overrides and patch destinations. Binding
        // names are deliberately absent: a `let` never shadows a
        // schema fill in the exported tree.
        let mut export_paths = data_paths.clone();
        for (name, id) in &module.bindings {
            truncated |= walk_paths(module, *id, name, &mut paths, false, false, limits);
        }
        // A schema default may itself be material (an env locator) and
        // a profile may override that path before the fill runs.
        // Collect defaults into a scratch map before materiality is
        // computed; merge them into the path map after transforms so
        // patches still win.
        let mut default_paths: HashMap<String, NodeId> = HashMap::new();
        let defaults_truncated = match module.schema {
            Some(schema) => collect_default_paths(module, schema, "", &mut default_paths, limits),
            None => false,
        };
        if defaults_truncated {
            truncated = true;
            default_paths.clear();
        }
        // Paths that are material in the base tree (explicit values and
        // schema defaults, before any profile selection). A profile
        // override replaces the value at a path; when that path is a
        // locator source (or derives from one), the replacement is
        // material too, whatever node the override names (`n = env.X`
        // under one profile, a literal under another). The selected
        // node therefore inherits the path's materiality; the root-only
        // node set cannot know about it.
        let mut material_paths: HashSet<String> = paths
            .iter()
            .filter(|(path, id)| data_paths.contains(*path) && nodes.contains(*id))
            .map(|(path, _)| path.clone())
            .collect();
        if !defaults_truncated {
            let mut default_work = 0usize;
            for (path, id) in &default_paths {
                if nodes.contains(id) {
                    add_default_material_paths(
                        path,
                        &data_paths,
                        &mut material_paths,
                        &mut default_work,
                    );
                }
            }
        }
        // Evaluation applies the selected profile first, then patches.
        // Profile tables merge (their fields override per key); a
        // profile scalar replaces. A computed selector cannot be
        // resolved, so **every** profile contributes material paths to
        // a taint-only set: the union never lets a later benign profile
        // hide an earlier material one. An explicit override does not
        // discharge that union when the document's own selector is
        // computed: the evaluator can still resolve and apply it, so
        // selecting another profile must not declassify its value.
        let mut fallback_secret_paths: HashSet<String> = HashSet::new();
        let document_selection = profile_selection(module);
        let selection = match override_profile {
            Some(name) if !matches!(document_selection, ProfileSelection::Computed) => {
                ProfileSelection::Named(name.to_string())
            }
            Some(_) => ProfileSelection::Computed,
            None => document_selection,
        };
        // A bound that already stopped the base walk makes every known
        // path unreliable. Profile paths must then stay unknown (fail
        // closed) instead of registering as benign values.
        let base_truncated = truncated;
        // Base values per path, before any profile field overwrites
        // them: merge-vs-replace is decided per path, not only at the
        // profile field's top level (a nested replacement under a
        // merged table still replaces its own value).
        let base_paths = paths.clone();
        // Every path contributed by a computed-selector profile: after
        // env-name propagation, a later-material node makes its path
        // material even though the profile was processed first (map
        // iteration order must not decide taint).
        let mut computed_profile_paths: Vec<(String, NodeId)> = Vec::new();
        // Shared work bound across profile fields: each field walks a
        // fresh map, so the per-map MAX_PATHS alone cannot bound the
        // merged analysis. On exhaustion, fail closed for the document.
        let mut profile_work = 0usize;
        let mut env_name_cache: HashMap<NodeId, HashSet<String>> = HashMap::new();
        // Profile merging is legitimately O(fields × paths) on large
        // documents; a separate, larger bound keeps normal 10k-key
        // profiles exact while still bounding a pathological merge.
        const MAX_PROFILE_WORK: usize = 20_000_000;
        match selection {
            ProfileSelection::Named(name) => {
                if let Some(id) = module.profiles.get(&name) {
                    if let Some(Node::Table { fields }) = module.get(*id) {
                        for (key, child) in fields {
                            let base_node = base_paths.get(key).copied();
                            // Merge only when BOTH sides are tables: a
                            // profile table over a scalar replaces the
                            // whole value, so its leaves are new.
                            let merge = is_table_like(module, *child)
                                && base_node.is_some_and(|b| is_table_like(module, b));
                            let mut profile_paths = HashMap::new();
                            let profile_truncated = walk_paths(
                                module,
                                *child,
                                key,
                                &mut profile_paths,
                                true,
                                !merge,
                                limits,
                            );
                            truncated |= profile_truncated;
                            profile_work = profile_work
                                .saturating_add(profile_paths.len())
                                .saturating_add(paths.len());
                            if profile_work > MAX_PROFILE_WORK {
                                truncated = true;
                                paths.clear();
                                fallback_secret_paths.clear();
                                mark_all_material(module, &mut nodes, &mut material_envs);
                                break;
                            }
                            if base_truncated || profile_truncated {
                                // Fail closed: mark the whole selected
                                // subtree, keep every path material, and
                                // never publish them as known-benign.
                                for node in profile_paths.values() {
                                    secret_subtree(module, *node, &mut nodes);
                                }
                                fallback_secret_paths.extend(profile_paths.keys().cloned());
                                // Known base paths under the overridden
                                // key are stale: partial registration
                                // would bypass the global fail-closed
                                // check for them.
                                remove_subtree(&mut paths, key);
                                fallback_secret_paths.insert(key.clone());
                                continue;
                            }
                            // Per-path merge decision: a nested table at
                            // a scalar base path replaces that value.
                            let mut replaces: Vec<String> = Vec::new();
                            let mut replacement_prefixes: Vec<String> = Vec::new();
                            for (path, node) in &profile_paths {
                                let path_merge = is_table_like(module, *node)
                                    && base_paths
                                        .get(path)
                                        .is_some_and(|b| is_table_like(module, *b));
                                if !path_merge {
                                    replaces.push(path.clone());
                                    // A replacement of an existing
                                    // material value is material; a
                                    // profile-provided value at an
                                    // absent path answers for itself.
                                    let provided_only = !data_paths.contains(path);
                                    if !provided_only && path_is_material(&material_paths, path) {
                                        replacement_prefixes.push(path.clone());
                                    }
                                }
                            }
                            profile_work = profile_work
                                .saturating_add(replaces.len().saturating_mul(paths.len()));
                            if profile_work > MAX_PROFILE_WORK {
                                truncated = true;
                                paths.clear();
                                fallback_secret_paths.clear();
                                mark_all_material(module, &mut nodes, &mut material_envs);
                                break;
                            }
                            for path in &replaces {
                                remove_subtree(&mut paths, path);
                                // The replaced subtree is gone from the
                                // evaluated tree; its paths are re-added
                                // below only where the profile provides
                                // them.
                                export_paths.retain(|key| !path_under(key, path));
                            }
                            for (path, node) in &profile_paths {
                                let provided_only = !data_paths.contains(path);
                                let own = nodes.contains(node);
                                let inherited =
                                    !provided_only && path_is_material(&material_paths, path);
                                let under = replacement_prefixes
                                    .iter()
                                    .any(|prefix| path_under(path, prefix));
                                if own {
                                    nodes.insert(*node);
                                    fallback_secret_paths.insert(path.clone());
                                    set_material_path(&mut material_node_paths, *node, path);
                                    collect_env_names(
                                        module,
                                        *node,
                                        &mut material_envs,
                                        &mut env_name_cache,
                                    );
                                } else if inherited || under {
                                    // Path-inherited materiality stays
                                    // path-based: exports and debug
                                    // consult the path, so a shared
                                    // literal is not globally marked.
                                    fallback_secret_paths.insert(path.clone());
                                    set_material_path(&mut material_node_paths, *node, path);
                                    collect_env_names(
                                        module,
                                        *node,
                                        &mut material_envs,
                                        &mut env_name_cache,
                                    );
                                }
                            }
                            let profile_keys: Vec<String> = profile_paths.keys().cloned().collect();
                            paths.extend(profile_paths);
                            export_paths.extend(profile_keys);
                        }
                    }
                }
            }
            ProfileSelection::Computed => {
                'profiles: for id in module.profiles.values() {
                    if let Some(Node::Table { fields }) = module.get(*id) {
                        for (key, child) in fields {
                            let base_node = base_paths.get(key).copied();
                            let merge = is_table_like(module, *child)
                                && base_node.is_some_and(|b| is_table_like(module, b));
                            let mut profile_paths = HashMap::new();
                            let profile_truncated = walk_paths(
                                module,
                                *child,
                                key,
                                &mut profile_paths,
                                true,
                                !merge,
                                limits,
                            );
                            truncated |= profile_truncated;
                            profile_work = profile_work
                                .saturating_add(profile_paths.len())
                                .saturating_add(paths.len());
                            if profile_work > MAX_PROFILE_WORK {
                                truncated = true;
                                paths.clear();
                                fallback_secret_paths.clear();
                                mark_all_material(module, &mut nodes, &mut material_envs);
                                break 'profiles;
                            }
                            if base_truncated || profile_truncated {
                                for node in profile_paths.values() {
                                    secret_subtree(module, *node, &mut nodes);
                                }
                                fallback_secret_paths.extend(profile_paths.keys().cloned());
                                remove_subtree(&mut paths, key);
                                fallback_secret_paths.insert(key.clone());
                                continue;
                            }
                            // A computed selector is a fail-closed
                            // union for materiality, but it does not
                            // prove any one profile ran: profile paths
                            // are not export/rename candidates.
                            let mut replacement_prefixes: Vec<String> = Vec::new();
                            computed_profile_paths
                                .extend(profile_paths.iter().map(|(p, n)| (p.clone(), *n)));
                            for (path, node) in &profile_paths {
                                let path_merge = is_table_like(module, *node)
                                    && base_paths
                                        .get(path)
                                        .is_some_and(|b| is_table_like(module, *b));
                                if path_merge {
                                    continue;
                                }
                                let provided_only = !data_paths.contains(path);
                                if !provided_only {
                                    // A possible selection may replace
                                    // this base value, so the path is not
                                    // a stable benign export: no profile
                                    // run can be proven. Drop it from
                                    // visibility instead of suppressing a
                                    // seed based on the base tree.
                                    export_paths.retain(|known| !path_under(known, path));
                                    if path_is_material(&material_paths, path) {
                                        replacement_prefixes.push(path.clone());
                                    }
                                }
                            }
                            for (path, node) in profile_paths {
                                let provided_only = !data_paths.contains(&path);
                                let own = nodes.contains(&node);
                                let inherited =
                                    !provided_only && path_is_material(&material_paths, &path);
                                let under = replacement_prefixes
                                    .iter()
                                    .any(|prefix| path_under(&path, prefix));
                                if own || inherited || under {
                                    set_material_path(&mut material_node_paths, node, &path);
                                    fallback_secret_paths.insert(path.clone());
                                    collect_env_names(
                                        module,
                                        node,
                                        &mut material_envs,
                                        &mut env_name_cache,
                                    );
                                    if own {
                                        nodes.insert(node);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            ProfileSelection::None => {}
        }
        // A variable that is material at one read is material at every
        // read (spec/reproducibility.md §2): propagate profile-selected
        // env names to all of their Env nodes before the final scan.
        let mut propagated_envs: HashSet<NodeId> = HashSet::new();
        for (index, node) in module.arena.iter().enumerate() {
            if let Node::Env { name, .. } = node {
                if material_envs.contains(&crate::eval::canonical_env_name(name)) {
                    let id = NodeId(index as u32);
                    if nodes.insert(id) {
                        propagated_envs.insert(id);
                    }
                }
            }
        }
        // An expression that embeds a newly material env read is
        // material too (interpolation, operator, quantity, blob). The
        // upward closure ran before the profile, so extend it now.
        if !propagated_envs.is_empty() {
            let mut parents: Vec<Vec<NodeId>> = vec![Vec::new(); module.arena.len()];
            for (index, node) in module.arena.iter().enumerate() {
                let parent = NodeId(index as u32);
                for child in node_children(node) {
                    if let Some(slot) = parents.get_mut(child.0 as usize) {
                        slot.push(parent);
                    }
                }
            }
            for (scope, pending) in &module.merge_pending {
                for entry in pending {
                    for candidate in &entry.candidates {
                        if let Some(slot) = parents.get_mut(candidate.node.0 as usize) {
                            slot.push(*scope);
                        }
                    }
                }
            }
            let mut stack: Vec<NodeId> = propagated_envs.into_iter().collect();
            while let Some(id) = stack.pop() {
                if let Some(list) = parents.get(id.0 as usize) {
                    for parent in list {
                        if nodes.insert(*parent) {
                            stack.push(*parent);
                        }
                    }
                }
            }
        }
        // A path from a computed-selector profile whose node became
        // material late (a second profile placed the same env name at
        // a material path) is material too.
        for (path, node) in &computed_profile_paths {
            if nodes.contains(node) {
                fallback_secret_paths.insert(path.clone());
            }
        }
        let mut work = 0usize;
        for id in &module.patches {
            work = work.saturating_add(
                paths
                    .len()
                    .saturating_add(fallback_secret_paths.len())
                    .max(1),
            );
            if work > MAX_TRANSFORM_WORK {
                // Fail closed: known paths may now be stale, so forget
                // them and let unknown paths report material. Defaults
                // must not re-register paths the abandoned transforms
                // could have made material.
                paths.clear();
                fallback_secret_paths.clear();
                mark_all_material(module, &mut nodes, &mut material_envs);
                truncated = true;
                break;
            }
            match module.get(*id) {
                Some(Node::PatchDirective {
                    op: PatchOp::Set { path, value },
                }) => {
                    let Some(path) = canonical_patch_path(path) else {
                        continue;
                    };
                    // Model success before registering: a failed Set
                    // (W004) does not create the path, while a
                    // successful one is a real rename/default
                    // candidate.
                    let applies = patch_destination_applies(module, &paths, &path);
                    truncated |= walk_paths(module, *value, &path, &mut paths, true, true, limits);
                    // A patch replaces the evaluated value; old
                    // fallback paths at/under it are stale, and the
                    // patch expression's material paths take over.
                    fallback_secret_paths.retain(|known| !path_under(known, &path));
                    let mut patched = HashMap::new();
                    truncated |=
                        walk_paths(module, *value, &path, &mut patched, true, true, limits);
                    if applies {
                        // A Set replaces the subtree: the old
                        // descendants are no longer part of the tree.
                        export_paths.retain(|key| !path_under(key, &path));
                        export_paths.extend(patched.keys().cloned());
                        // A Set replaces the subtree: profile paths
                        // under it are stale, and so is the old value's
                        // step label (the new value answers for itself).
                        computed_profile_paths.retain(|(known, _)| !path_under(known, &path));
                        remove_material_node_paths(&mut material_node_paths, &path);
                    }
                    for (known, node) in patched {
                        if nodes.contains(&node) {
                            fallback_secret_paths.insert(known);
                        }
                    }
                }
                Some(Node::PatchDirective {
                    op: PatchOp::Remove { path },
                }) => {
                    let Some(path) = canonical_patch_path(path) else {
                        continue;
                    };
                    remove_path(&mut paths, &path);
                    remove_from_set(&mut fallback_secret_paths, &path);
                    remove_from_set(&mut export_paths, &path);
                    remove_material_node_paths(&mut material_node_paths, &path);
                    remove_computed_paths(&mut computed_profile_paths, &path);
                }
                Some(Node::PatchDirective {
                    op: PatchOp::Rename { from, to },
                }) => {
                    // Canonicalize the source (indices); the target is
                    // a key the evaluator accepts verbatim (`123` is a
                    // valid key, though not a segment shape accepted by
                    // `validate_patch_path`).
                    let from = canonical_patch_path(from).unwrap_or_else(|| from.clone());
                    let to = to.clone();
                    // Renames touch evaluated-tree keys only. A binding
                    // is not a tree key: the evaluator warns W004 and
                    // leaves the destination in place, so the taint map
                    // must not move the destination's materiality.
                    if !tree_path_exists(&export_paths, &from) {
                        // A computed selector may resolve to a profile
                        // that defines the source at runtime. Fail
                        // closed: carry the source's materiality to the
                        // destination instead of clearing it.
                        let root = from.split(['.', '[']).next().unwrap_or(from.as_str());
                        let profile_defined = module.profiles.values().any(|id| {
                            matches!(
                                module.get(*id),
                                Some(Node::Table { fields, .. }) if fields.contains_key(root)
                            )
                        });
                        if profile_defined {
                            // Same-parent destination, matching the
                            // evaluator (`a.x` renamed to `zz` becomes
                            // `a.zz`, never a bare top-level key).
                            let (parent, _) = split_parent(&from);
                            let dest = if parent.is_empty() {
                                to.clone()
                            } else {
                                format!("{parent}.{to}")
                            };
                            let mut affected: Vec<String> = fallback_secret_paths
                                .iter()
                                .filter(|path| path_under(path, &from))
                                .cloned()
                                .collect();
                            if paths.get(&from).is_some_and(|id| nodes.contains(id)) {
                                affected.push(from.clone());
                            }
                            let mut moved = false;
                            for path in affected {
                                moved = true;
                                let suffix = &path[from.len()..];
                                fallback_secret_paths.insert(format!("{dest}{suffix}"));
                            }
                            if moved {
                                fallback_secret_paths.insert(dest);
                            }
                            rename_material_node_paths(&mut material_node_paths, &from, &to);
                            // Computed-profile records follow the same
                            // same-parent move. The destination is only
                            // known to be replaced when the source still
                            // exists in the transform-maintained tree; a
                            // source removed or moved by an earlier patch
                            // makes this rename a W004 no-op, so keep both
                            // records.
                            let source_present = data_paths.contains(&from)
                                && (paths.contains_key(&from)
                                    || paths.keys().any(|key| path_under(key, &from)));
                            rename_computed_paths(
                                &mut computed_profile_paths,
                                &from,
                                &to,
                                source_present,
                            );
                        }
                        continue;
                    }
                    rename_subtree(&mut paths, &from, &to);
                    rename_set(&mut fallback_secret_paths, &from, &to);
                    rename_set(&mut export_paths, &from, &to);
                    rename_material_node_paths(&mut material_node_paths, &from, &to);
                    rename_computed_paths(&mut computed_profile_paths, &from, &to, true);
                }
                _ => {}
            }
        }
        // Schema defaults fill absent paths during evaluation; explicit
        // values and transforms (inserted above) win. When any bound
        // stopped a walk, skip defaults: registering an unvisited path
        // as a benign default would defeat fail-closed analysis. Each
        // pattern expands over known element containers, so materiality
        // is per element and never depends on map iteration order.
        if !truncated {
            // Containers may be introduced by profiles or successful
            // patch Sets, not only by the root walk: expand defaults
            // over every container the evaluated tree can have.
            let mut expansion_paths: HashSet<String> = paths.keys().cloned().collect();
            expansion_paths.extend(computed_profile_paths.iter().map(|(path, _)| path.clone()));
            let mut expansion_work = 0usize;
            for (path, node) in default_paths {
                for concrete in expand_default_path(&path, &expansion_paths, &mut expansion_work) {
                    if export_paths.contains(&concrete) {
                        // Explicit values, profile overrides, and patch
                        // destinations win over a fill.
                        paths.entry(concrete.clone()).or_insert(node);
                    } else {
                        // A binding-only entry is not the exported
                        // value: the evaluator fills this path, so the
                        // fill node wins over the placeholder.
                        paths.insert(concrete.clone(), node);
                    }
                    // The filled path is part of the evaluated document,
                    // so a node there can be benignly export-visible.
                    export_paths.insert(concrete);
                }
            }
        }

        // Environment reads that are material anywhere (node-level
        // seeds or a path-tainted profile selection) are withheld by
        // provenance even when their node is shared with a benign read.
        for (index, node) in module.arena.iter().enumerate() {
            if let Node::Env { name, .. } = node {
                if nodes.contains(&NodeId(index as u32)) {
                    material_envs.insert(crate::eval::canonical_env_name(name));
                }
            }
        }
        // A node is export-visible when some path the evaluated document
        // actually provides maps to it and neither the node nor that
        // path is material. `paths` also holds binding names and stale
        // nodes from failed Sets, so visibility is filtered by
        // `export_paths` (root tree + the selected profile's paths +
        // successful patch destinations + filled defaults).
        //
        // Visibility suppresses *literal* seeding only. The path-aware
        // renderer redacts a material path on its own; the seed exists
        // to catch copies of the text elsewhere (`dup`, a blob payload).
        // When the same node is still exported through a benign path,
        // its text legitimately appears there, so spreading the seed
        // would corrupt that benign value.
        let mut export_visible: HashSet<NodeId> = HashSet::new();
        for (path, id) in &paths {
            if !export_paths.contains(path) {
                continue;
            }
            if !nodes.contains(id) && !fallback_secret_paths.contains(path) {
                export_visible.insert(*id);
            }
        }
        // Every material path's current value is material: read the node
        // from the post-transform map, so a value a later profile or
        // patch moved or replaced is judged where it now is.
        //
        // Roots are visited in a deterministic order. A deep chain that
        // a shallow alias also reaches resolves differently depending on
        // which root the resolver saw first (the shared suffix is cached
        // below the depth bound), so hash order would leak into the
        // analysis result.
        let mut material_at_path: HashSet<NodeId> = HashSet::new();
        let mut static_strings = StaticStrings {
            env: StaticEnv {
                snapshot: env,
                ..StaticEnv::default()
            },
            ..StaticStrings::default()
        };
        let mut exact_literals = SecretRedactor::new();
        for text in &literal_secret_texts {
            exact_literals.insert(text.clone());
        }
        let mut fallback_order: Vec<&String> = fallback_secret_paths.iter().collect();
        fallback_order.sort();
        for path in fallback_order {
            let Some(node) = paths.get(path).copied() else {
                continue;
            };
            material_at_path.insert(node);
            if export_visible.contains(&node) {
                continue;
            }
            let Some(text) = static_strings.get(module, node) else {
                continue;
            };
            // Exact matching is safe at any length: an identical copy
            // must redact, while a short value stays out of the
            // substring set below.
            exact_literals.insert(text.to_string());
            // Short values are exact-only even when structurally secret:
            // the exact redactor already holds them, and a 1-3 byte
            // substring pattern would rewrite benign text elsewhere.
            if text.len() < MIN_SUBSTRING_BYTES {
                continue;
            }
            literals.insert(text.to_string());
        }
        // Structural material: every literal inside a locator subtree,
        // including nodes that never enter the exported tree.
        let mut node_order: Vec<NodeId> = nodes.iter().copied().collect();
        node_order.sort_by_key(|id| id.0);
        for id in node_order {
            if export_visible.contains(&id) {
                continue;
            }
            if let Some(text) = static_strings.get(module, id) {
                exact_literals.insert(text.to_string());
                // Whole-value matching covers a short structural value;
                // spreading it as a substring would rewrite unrelated
                // text (a `secret("a")` must not corrupt "banana").
                if text.len() >= MIN_SUBSTRING_BYTES {
                    literals.insert(text.to_string());
                }
            }
        }
        // A computed selector cannot prove which profile ran, so its
        // paths stay out of `paths` and `export_paths`; the recorded
        // node is nevertheless material under every possible selection.
        // Use the maintained path records rather than the single-path
        // node map: a sibling transform erases one record, and the other
        // still answers. Seed directly (the union is deliberately
        // conservative).
        let mut computed_order: Vec<&(String, NodeId)> = computed_profile_paths.iter().collect();
        computed_order.sort_by(|a, b| a.0.cmp(&b.0).then(a.1 .0.cmp(&b.1 .0)));
        for (path, node) in computed_order {
            if !fallback_secret_paths.contains(path) && !nodes.contains(node) {
                continue;
            }
            material_at_path.insert(*node);
            if export_visible.contains(node) {
                continue;
            }
            let Some(text) = static_strings.get(module, *node) else {
                continue;
            };
            exact_literals.insert(text.to_string());
            if text.len() < MIN_SUBSTRING_BYTES {
                continue;
            }
            literals.insert(text.to_string());
        }
        // An exhausted static resolver cannot know which values it
        // missed. Fail closed for the whole analysis: every literal is
        // material and every path is unknown, so no surface can publish
        // a value based on which nodes happened to be visited first.
        if static_strings.exhausted {
            truncated = true;
            mark_all_material(module, &mut nodes, &mut material_envs);
            export_visible.clear();
            material_at_path.extend(nodes.iter().copied());
            for node in &module.arena {
                if let Node::Literal(Value::String(text)) = node {
                    literals.insert(text.clone());
                    exact_literals.insert(text.clone());
                }
            }
        }
        // Exact value lookups for computed selectors need a concrete
        // path → node map; `paths` still holds the base tree there.
        // Sorted for a deterministic first-wins choice when two
        // profiles record the same path.
        let mut lookup_order: Vec<&(String, NodeId)> = computed_profile_paths.iter().collect();
        lookup_order.sort_by(|a, b| a.0.cmp(&b.0).then(a.1 .0.cmp(&b.1 .0)));
        let mut computed_path_nodes: HashMap<String, NodeId> = HashMap::new();
        for (path, node) in lookup_order {
            computed_path_nodes.entry(path.clone()).or_insert(*node);
        }
        Self {
            nodes,
            paths: SortedPathIndex::from_entries(paths),
            fallback_secret_paths,
            match_result_paths: HashSet::new(),
            truncated,
            literals,
            material_envs,
            material_node_paths,
            data_paths,
            export_visible,
            material_at_path,
            computed_path_nodes,
            exact_literals,
            echo_seed_bytes: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }

    /// Every non-root visible path of the evaluated value, sorted by
    /// (path byte order, segment-list order). The receiver is unused:
    /// visibility is a property of the value tree alone.
    pub fn query_visible_paths(&self, value: &Value) -> Vec<VisiblePath> {
        let (mut rows, _) = visible_rows(value, usize::MAX, &VisibleScope::All)
            .expect("an unlimited visible walk never aborts");
        sort_visible(&mut rows);
        rows
    }

    pub fn query_visible_paths_counted(&self, value: &Value) -> (Vec<VisiblePath>, usize) {
        visible_rows(value, usize::MAX, &VisibleScope::All)
            .expect("an unlimited visible walk never aborts")
    }

    pub fn query_visible_paths_capped(
        &self,
        value: &Value,
        cap: usize,
    ) -> Result<(Vec<VisiblePath>, usize), usize> {
        self.query_visible_paths_scoped_capped(value, &VisibleScope::All, cap)
    }

    pub(crate) fn query_visible_paths_scoped_capped(
        &self,
        value: &Value,
        scope: &VisibleScope,
        cap: usize,
    ) -> Result<(Vec<VisiblePath>, usize), usize> {
        visible_rows(value, cap, scope)
    }

    /// The value-path index that replaced the `paths` map.
    pub fn path_index(&self) -> &SortedPathIndex {
        &self.paths
    }

    /// Analyze with the environment snapshot and runtime seeds that
    /// produced a tree. Every export surface needs this trio; keeping it
    /// in one place stops a surface from absorbing only part of it.
    pub fn with_context(
        module: &Module,
        override_profile: Option<&str>,
        env: Option<&HashMap<String, String>>,
        seeds: Option<&SecretRedactor>,
    ) -> Self {
        // L-P23: a Match's selected arm is runtime information. Rebuild
        // the analysis view with each evaluated Match replaced by a
        // reference to the arm that was actually selected, so the normal
        // structural walk sees the result's real provenance. Unselected
        // arms have no edge to the result in this view.
        let selections = seeds
            .map(|seeds| seeds.sorted_match_selections())
            .unwrap_or_default();
        let selected_module = module_with_match_selections(module, &selections);
        let analysis_module = selected_module.as_ref().unwrap_or(module);
        let mut profile = Self::analyze_with_env(
            analysis_module,
            override_profile,
            WalkLimits::default(),
            env,
        );
        if let Some(env) = env {
            profile.absorb_environment(env);
        }
        if let Some(seeds) = seeds {
            profile.absorb_secrets(seeds);
        }
        profile
    }

    /// Analyze for an engine and absorb its environment plus the seeds
    /// from its evaluation.
    pub fn for_engine(
        module: &Module,
        engine: &crate::eval::Engine,
        seeds: &SecretRedactor,
    ) -> Self {
        Self::with_context(
            module,
            engine.profile_override.as_deref(),
            Some(&engine.env),
            Some(seeds),
        )
    }

    /// True when an environment read of this name is material at any
    /// path, including a profile-selected value that is only
    /// path-tainted.
    pub fn env_is_material(&self, name: &str) -> bool {
        self.material_envs
            .contains(&crate::eval::canonical_env_name(name))
    }

    /// Insert runtime secret seeds collected by the evaluator. Seeds
    /// cover material node values that never enter the exported tree
    /// (a `let` binding, a computed interpolation, a lazy host env
    /// lookup), so any copy of their text redacts on every surface.
    ///
    /// L-P23: the evaluator also records which arm each Match selected
    /// and where that value sits in the exported tree. Replaying those
    /// paths here makes `analyze` + `absorb_secrets` equivalent to
    /// `for_engine` for selected-arm material, including path-material
    /// short values and composite leaves, while unselected arms stay
    /// disconnected from the result.
    pub fn absorb_secrets(&mut self, seeds: &SecretRedactor) {
        self.absorb_seed_text(seeds);
        self.absorb_match_material(seeds);
    }

    /// Merge the seed redactor's text channels only. Callers that replay
    /// Match selections separately use this to avoid applying them twice.
    pub(crate) fn absorb_seed_text(&mut self, seeds: &SecretRedactor) {
        self.literals.merge_min(seeds, MIN_SUBSTRING_BYTES);
        self.exact_literals.merge(seeds);
    }

    /// Merge seed text inserted after `start`, returning the new
    /// high-water mark. The Match runtime guard keeps the mark across
    /// the walk, so a growing seed set is copied once per change.
    pub(crate) fn absorb_seed_text_from(&mut self, seeds: &SecretRedactor, start: usize) -> usize {
        let values = seeds.values.borrow();
        for value in values.iter().skip(start) {
            if value.len() >= MIN_SUBSTRING_BYTES {
                self.literals.insert(value.clone());
            }
            self.exact_literals.insert(value.clone());
        }
        values.len()
    }

    /// Analyze-only fallback for surfaces with no runtime seed channel:
    /// every Match result path is potentially material. The engine path
    /// remains precise by using `for_engine` and selected-arm replay.
    pub(crate) fn mark_match_results_conservative(&mut self, module: &Module) {
        let matches: Vec<NodeId> = module
            .arena
            .iter()
            .enumerate()
            .filter(|(_, node)| matches!(node, Node::Match { .. }))
            .map(|(index, _)| NodeId(index as u32))
            .collect();
        if matches.is_empty() {
            return;
        }
        let Some(root) = module.root else {
            return;
        };
        // Every expression that value-depends on a Match (Binary,
        // interpolation, Env fallback, comprehension, table/array
        // container, wrapper) can carry its result. Compute the reverse
        // dependency closure over node_children and mark every path that
        // maps to a node in it.
        let mut affected: HashSet<NodeId> = matches.into_iter().collect();
        let mut parents: Vec<Vec<NodeId>> = vec![Vec::new(); module.arena.len()];
        for (index, node) in module.arena.iter().enumerate() {
            let parent = NodeId(index as u32);
            for child in node_children(node) {
                if let Some(slot) = parents.get_mut(child.0 as usize) {
                    slot.push(parent);
                }
            }
        }
        let mut stack: Vec<NodeId> = affected.iter().copied().collect();
        while let Some(id) = stack.pop() {
            if let Some(list) = parents.get(id.0 as usize) {
                for parent in list {
                    if affected.insert(*parent) {
                        stack.push(*parent);
                    }
                }
            }
        }
        let mut paths: HashMap<String, NodeId> = HashMap::new();
        let truncated = walk_paths(
            module,
            root,
            "",
            &mut paths,
            false,
            false,
            WalkLimits::default(),
        );
        if truncated {
            // The full path walk did not finish; fail closed for every
            // path rather than marking only the prefix it reached.
            self.truncated = true;
        }
        for (path, id) in paths {
            if !affected.contains(&id) {
                continue;
            }
            // A Table/Array in the reverse closure is an enclosing
            // container (root or nested) whose child depends on a Match;
            // the result path itself is recorded by the child node.
            // Marking the container would redact benign siblings. Follow
            // transparent wrappers (Ref/Semantic/ApplyConstraint) first:
            // an alias Ref around such a table is also just a container
            // alias, not a Match result. A Match that RETURNS a table is
            // the Match node itself, so its prefix still covers all
            // descendants.
            let mut concrete = id;
            let mut seen = HashSet::new();
            for _ in 0..=256 {
                if !seen.insert(concrete) {
                    break;
                }
                match module.get(concrete) {
                    Some(Node::Ref(target)) => concrete = *target,
                    Some(Node::Semantic { inner, .. }) => concrete = *inner,
                    Some(Node::ApplyConstraint { target, .. }) => concrete = *target,
                    _ => break,
                }
            }
            if matches!(
                module.get(concrete),
                Some(Node::Table { .. } | Node::Array { .. })
            ) {
                continue;
            }
            self.match_result_paths.insert(path);
        }
    }

    fn match_result_covers(&self, path: &str) -> bool {
        if self.match_result_paths.is_empty() {
            return false;
        }
        if self.match_result_paths.contains("") || self.match_result_paths.contains(path) {
            return true;
        }
        // A prefix covers `path` only at a segment boundary; checking
        // each boundary in the set is O(segments) and allocation-free.
        for (index, byte) in path.bytes().enumerate() {
            if index > 0
                && matches!(byte, b'.' | b'[')
                && self.match_result_paths.contains(&path[..index])
            {
                return true;
            }
        }
        false
    }

    /// Apply the runtime Match selection records. The selected arm's
    /// material paths are rebased under every document path the Match
    /// occupies, so a result stays material while an unselected arm
    /// contributes no path at all.
    pub(crate) fn absorb_match_material(&mut self, seeds: &SecretRedactor) {
        let mut paths: Vec<(String, NodeId)> = self
            .paths
            .iter()
            .map(|(p, id)| (p.to_string(), id))
            .collect();
        for selection in seeds.sorted_match_selections() {
            for text in selection.material_texts.iter() {
                // Whole-value copies redact at any length. Path-only
                // substring material stays behind the four-byte floor,
                // so a short value never rewrites unrelated text.
                self.exact_literals.insert(text.clone());
                if text.len() >= MIN_SUBSTRING_BYTES {
                    self.literals.insert(text.clone());
                }
            }
            for result in &selection.result_paths {
                for relative in selection.material_paths.iter() {
                    let path = if relative.is_empty() {
                        result.clone()
                    } else if relative.starts_with('[') {
                        format!("{result}{relative}")
                    } else {
                        format!("{result}.{relative}")
                    };
                    self.fallback_secret_paths.insert(path.clone());
                    let id = self
                        .value_node_at(&path)
                        .or_else(|| self.value_node_at(result))
                        .unwrap_or(selection.match_id);
                    paths.push((path, id));
                    self.material_at_path.insert(id);
                    if relative.is_empty() {
                        self.material_at_path.insert(selection.match_id);
                        if selection.node_material {
                            self.nodes.insert(selection.match_id);
                        }
                    }
                }
            }
        }
        if !paths.is_empty() {
            self.paths = SortedPathIndex::from_entries(paths);
        }
    }

    /// Re-seed text with effective-environment semantics.
    ///
    /// The structural analysis runs before the walk knows the engine (and
    /// before a lazy fallback is pinned). `pins` and `defaults_known`
    /// supply the missing half: a pinned refusal or a run with no fallback
    /// makes absence authoritative, so an authored default (or null) is
    /// the real value. Existing text stays; this only adds, with the
    /// analysis' own length rules and fail-closed tail (round-18 review).
    pub fn absorb_static_text(
        &mut self,
        module: &Module,
        env: &HashMap<String, String>,
        pins: &HashMap<String, Option<String>>,
        defaults_known: bool,
    ) {
        let context = StaticEnv {
            snapshot: Some(env),
            pins: Some(pins),
            defaults_known,
            node_values: None,
        };
        self.seed_static(module, context, env);
    }

    /// Re-seed text from the walk's per-node values (post-transform
    /// predicates and checks). Each environment read folds to the value
    /// evaluation actually produced for that node, so two reads with
    /// different authored defaults cannot be conflated (round-18 review).
    pub fn absorb_static_text_from_values(
        &mut self,
        module: &Module,
        env: &HashMap<String, String>,
        values: &HashMap<NodeId, Value>,
        pins: &HashMap<String, Option<String>>,
        fallback_present: bool,
    ) {
        let context = StaticEnv {
            snapshot: Some(env),
            pins: Some(pins),
            defaults_known: !fallback_present,
            node_values: Some(values),
        };
        self.seed_static(module, context, env);
    }

    fn seed_static(
        &mut self,
        module: &Module,
        context: StaticEnv<'_>,
        env: &HashMap<String, String>,
    ) {
        let mut strings = StaticStrings {
            env: context,
            ..StaticStrings::default()
        };
        let mut order: Vec<NodeId> = self.nodes.iter().copied().collect();
        order.sort_by_key(|id| id.0);
        for id in order {
            if self.export_visible.contains(&id) {
                continue;
            }
            if let Some(text) = strings.get(module, id) {
                self.exact_literals.insert(text.to_string());
                if text.len() >= MIN_SUBSTRING_BYTES {
                    self.literals.insert(text.to_string());
                }
            }
        }
        let mut path_order: Vec<NodeId> = self.material_at_path.iter().copied().collect();
        path_order.sort_by_key(|id| id.0);
        for id in path_order {
            if self.nodes.contains(&id) || self.export_visible.contains(&id) {
                continue;
            }
            if let Some(text) = strings.get(module, id) {
                self.exact_literals.insert(text.to_string());
                if text.len() >= MIN_SUBSTRING_BYTES {
                    self.literals.insert(text.to_string());
                }
            }
        }
        if strings.exhausted {
            // Fail closed for the whole profile, exactly like the
            // structural analysis: every node and environment name is
            // material, every path is unknown, and every literal redacts.
            self.truncated = true;
            mark_all_material(module, &mut self.nodes, &mut self.material_envs);
            self.export_visible.clear();
            self.material_at_path.extend(self.nodes.iter().copied());
            for node in &module.arena {
                if let Node::Literal(Value::String(text)) = node {
                    self.literals.insert(text.clone());
                    self.exact_literals.insert(text.clone());
                }
            }
            self.absorb_environment(env);
        }
    }

    /// Insert one evaluated material value's text (a read's actual value,
    /// host or authored default). Each read contributes its own text, so a
    /// name-keyed map cannot drop or collide values (round-18 review).
    pub fn absorb_value_text(&mut self, text: &str) {
        if text.len() >= MIN_SUBSTRING_BYTES {
            self.literals.insert(text.to_string());
        }
        self.exact_literals.insert(text.to_string());
    }

    /// Absorb another document's material text and env names.
    ///
    /// A semantic diff compares two documents: a value that is secret on
    /// only one side (for example `token = env.X` becoming
    /// `token = secret(env.X)`) must redact on BOTH sides, or the diff
    /// itself becomes the oracle the redaction exists to prevent. The
    /// union is one-way per call; callers absorb both directions.
    pub fn absorb_material_profile(&mut self, other: &SecretProfile) {
        self.literals
            .merge_min(&other.literals, MIN_SUBSTRING_BYTES);
        self.exact_literals.merge(&other.exact_literals);
        self.material_envs
            .extend(other.material_envs.iter().cloned());
        self.truncated |= other.truncated;
    }

    /// L-P33: absorb final-tree material paths into the fail-closed path
    /// set consulted by [`Self::path_is_secret`]. Overlay apply computes
    /// these by provenance (winner secret-derived subpaths, gset material
    /// trailing indices) and retains the base profile's material paths.
    pub fn absorb_material_paths<I>(&mut self, paths: I)
    where
        I: IntoIterator<Item = String>,
    {
        self.fallback_secret_paths.extend(paths);
    }

    /// Insert every material environment value into the literal set.
    /// A runtime secret can be copied into an exported value through a
    /// path the export tree does not carry (a `let` binding, a profile
    /// replacement); seeding the value here makes the copy redact
    /// wherever it surfaces. Call after analysis, before export.
    pub fn absorb_environment(&mut self, env: &HashMap<String, String>) {
        let values: Vec<String> = self
            .material_envs
            .iter()
            .filter_map(|name| env.get(name).cloned())
            .collect();
        for value in values {
            if value.len() >= MIN_SUBSTRING_BYTES {
                self.literals.insert(value.clone());
            }
            self.exact_literals.insert(value);
        }
    }

    /// True when `text` is exactly a material value, at any length.    /// Whole-value boundaries use this; substring redaction stays in
    /// [`Self::literals`] so a short value cannot rewrite unrelated
    /// text.
    pub fn is_material_text(&self, text: &str) -> bool {
        self.exact_literals.contains_exact(text)
    }

    /// True when a blob identity string (media type) is material: an
    /// exact match at any length, or any occurrence of a material value
    /// at any length. This is deliberately broader than
    /// [`Self::redact_text`] (review 65/67): the export replaces the
    /// WHOLE media type with the marker and withholds the payload, so
    /// over-matching cannot corrupt unrelated text, while a media type
    /// that embeds a short secret would otherwise publish it.
    /// `spec/blob.md` §3 states this exception; `spec/secrets.md` §2's
    /// four-byte floor governs text that redaction could rewrite.
    pub fn blob_identity_is_material(&self, text: &str) -> bool {
        self.is_material_text(text) || self.exact_literals.redact_text(text).is_some()
    }

    /// The exact material-value set, for surfaces that render whole
    /// values (inspect, graph, viz, trace).
    pub fn exact_literals(&self) -> &SecretRedactor {
        &self.exact_literals
    }

    /// Redact authored display text (a constraint source, a comment, a
    /// doc intent) with every material value, including short ones.
    /// Over-redaction is acceptable for prose; document data uses the
    /// length-gated path.
    pub fn redact_authored_text(&self, text: &str) -> Option<String> {
        self.exact_literals.redact_every_occurrence(text)
    }

    /// L-P17 source_name redaction: an exact material literal occurring
    /// across a `/` boundary replaces the whole name with the marker;
    /// otherwise each `/`-separated component containing any exact
    /// material literal at any length is replaced whole by the marker
    /// component, and a component with no exact-literal occurrence goes
    /// through the length-gated `redact_text` pass.
    pub fn redact_source_name(&self, relative: &str) -> String {
        for literal in self.exact_literals.values_snapshot() {
            if literal.contains('/') && relative.contains(&literal) {
                return crate::secret::MARKER.to_string();
            }
        }
        let mut parts = Vec::new();
        for component in relative.split('/') {
            if self.exact_literals.contains_substring(component, 1) {
                parts.push(crate::secret::MARKER.to_string());
            } else if let Some(marker) = self.redact_text(component) {
                parts.push(marker);
            } else {
                parts.push(component.to_string());
            }
        }
        parts.join("/")
    }

    /// Redact a diagnostic repair record. Repair text quotes source
    /// tokens and dotted paths, any of which can be material; the
    /// message and structured path are redacted elsewhere, and this
    /// covers the repair payload beside them.
    pub fn redact_repair(&self, repair: &mut crate::diag::Repair) {
        if let Some(text) = self.redact_authored_text(&repair.original) {
            repair.original = text;
        }
        if let Some(text) = self.redact_authored_text(&repair.suggested) {
            repair.suggested = text;
        }
        for path in &mut repair.side_effects {
            *path = self.redact_path(path);
        }
        for step in &mut repair.steps {
            if let Some(text) = self.redact_authored_text(&step.action) {
                step.action = text;
            }
            step.target = self.redact_path(&step.target);
            if let Some(text) = self.redact_authored_text(&step.effect) {
                step.effect = text;
            }
        }
    }

    /// True when the node is still rendered through a benign export path
    /// after every transform (the value is legitimately visible there).
    pub fn node_is_export_visible(&self, id: NodeId) -> bool {
        self.export_visible.contains(&id)
    }

    /// The path at which a node is material without being globally
    /// marked (a profile selection), for step-trace rendering.
    pub fn material_path_for(&self, id: NodeId) -> Option<&str> {
        self.material_node_paths.get(&id).map(String::as_str)
    }

    /// True when the node is served at a material path in the final
    /// tree, even if the node is also used benignly elsewhere. Computed
    /// after every profile and patch, so a replaced value drops out.
    pub fn node_is_path_material(&self, id: NodeId) -> bool {
        self.material_at_path.contains(&id)
    }

    /// True for a path the exported tree owns (root or selected
    /// profile), false for a binding-only label.
    pub fn is_data_path(&self, path: &str) -> bool {
        self.data_paths.contains(path)
    }

    /// True when the node's value is secret material or derives from it.
    pub fn node_is_secret(&self, id: NodeId) -> bool {
        self.nodes.contains(&id)
    }

    /// Node addressed by a dotted/indexed path (`a.b[0]`), when known.
    pub fn path_node(&self, path: &str) -> Option<NodeId> {
        self.paths.lookup(path)
    }

    /// Node that answers for a path in the evaluated value. A computed
    /// profile record wins over the base-tree mapping: `paths` never
    /// receives computed profile paths, so the base node there can be
    /// stale (a possible profile may have replaced the value).
    pub fn value_node_at(&self, path: &str) -> Option<NodeId> {
        self.computed_path_nodes
            .get(path)
            .copied()
            .or_else(|| self.paths.lookup(path))
    }

    /// True when a bound stopped the analysis: every path the walk never
    /// registered is treated as material, so a surface must not present
    /// this profile's output as a benign export (LANG-K-001). The caps now
    /// exceed the trusted budget (10,000,000 paths, depth 2048), so an
    /// accepted document cannot set this; it stays as the honest signal for
    /// a host that raised the parse caps past the evaluator's scale.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// True when the path's value is secret material or derives from it.
    pub fn path_is_secret(&self, path: &str) -> bool {
        // Fast allocation-free path for the common dotted path without
        // indices: canonical_indices and wildcard_indices are identities.
        if !path.as_bytes().contains(&b'[') {
            if self.fallback_secret_paths.contains(path) || self.match_result_covers(path) {
                return true;
            }
            if let Some(id) = self.paths.lookup(path) {
                return self.nodes.contains(&id);
            }
            return self.truncated;
        }
        // Patch paths and caller queries may spell indices loosely
        // (`arr[00]`, `arr[+0]`); the map uses canonical decimals.
        let canonical = canonical_indices(path);
        let path = canonical.as_str();
        // The union set wins over a benign base mapping (computed
        // selectors must fail closed). Analyze-only Match result paths
        // cover their own descendants (a Match-returning table/array).
        if self.fallback_secret_paths.contains(path) || self.match_result_covers(path) {
            return true;
        }
        let wildcard = wildcard_indices(path);
        if let Some(id) = self.paths.lookup(path) {
            // A known concrete path decides for itself: an explicit
            // value wins over a wildcard schema default that cannot
            // fill it (`arr[0].a` written vs `arr[].a` default).
            return self.nodes.contains(&id);
        }
        if self.fallback_secret_paths.contains(&wildcard) {
            return true;
        }
        // Unknown exact path: a wildcard default (`arr[].a`) applies.
        if wildcard != path && self.path_at_is_secret(&wildcard) {
            return true;
        }
        // A path the walk registered and did not mark is benign; an
        // unknown path after a bound stopped the walk fails closed.
        self.paths.lookup(&wildcard).is_none() && self.truncated
    }

    fn path_at_is_secret(&self, path: &str) -> bool {
        self.paths
            .lookup(path)
            .is_some_and(|id| self.nodes.contains(&id))
            || self.fallback_secret_paths.contains(path)
    }

    /// Authored literal strings inside material nodes.
    pub fn literals(&self) -> &SecretRedactor {
        &self.literals
    }

    /// Environment names whose values are material under this profile.
    /// The evaluator consults them to mark a blob whose payload copies
    /// a host value, without materialising every payload first.
    pub fn material_envs(&self) -> &HashSet<String> {
        &self.material_envs
    }

    /// Marks the start of an output pass. Pending literals are folded
    /// into the automaton once here; the matcher keeps no other pass
    /// state, so repeated exports are call-order independent.
    pub fn begin_redaction_pass(&self) {
        self.literals.begin_pass();
    }

    /// Redact secret substrings in a rendered tree.
    pub fn redact_json(&self, value: &mut JsonValue) -> bool {
        fn walk(value: &mut JsonValue, exact: &SecretRedactor, literals: &SecretRedactor) -> bool {
            match value {
                JsonValue::String(text) => {
                    if exact.contains_exact(text) {
                        *text = MARKER.to_string();
                        true
                    } else {
                        literals.redact(value)
                    }
                }
                JsonValue::Array(items) => {
                    let mut hit = false;
                    for item in items {
                        hit |= walk(item, exact, literals);
                    }
                    hit
                }
                JsonValue::Object(map) => {
                    let mut hit = false;
                    // A key that is material text is a copy, exactly like
                    // a value: render the marker in its place. The key
                    // text never survives, and a collision with another
                    // material key merges deterministically.
                    let entries: Vec<(String, JsonValue)> =
                        std::mem::take(map).into_iter().collect();
                    for (key, mut item) in entries {
                        let export_key =
                            if exact.contains_exact(&key) || literals.redact_text(&key).is_some() {
                                hit = true;
                                MARKER.to_string()
                            } else {
                                key
                            };
                        hit |= walk(&mut item, exact, literals);
                        map.insert(export_key, item);
                    }
                    hit
                }
                _ => false,
            }
        }
        walk(value, &self.exact_literals, &self.literals)
    }

    /// L-P61/L-P58 echo profile: seeded only with mock material, empty
    /// path index, never truncated. The seeds are partitioned once: every
    /// seed into `exact_literals`, seeds of >= 4 bytes also into
    /// `literals`. Never build this from ordinary metadata: it is an
    /// echo-only profile, not a document analysis.
    pub(crate) fn echo_only<I>(seeds: I) -> Self
    where
        I: IntoIterator<Item = String>,
    {
        let mut literals = SecretRedactor::new();
        let mut exact_literals = SecretRedactor::new();
        let mut distinct = HashSet::new();
        let mut echo_seed_bytes = 0u64;
        for seed in seeds {
            if seed.is_empty() {
                continue;
            }
            if distinct.insert(seed.clone()) {
                echo_seed_bytes = echo_seed_bytes
                    .saturating_add(seed.len() as u64)
                    .saturating_add(8);
            }
            exact_literals.insert(seed.clone());
            if seed.len() >= 4 {
                literals.insert(seed);
            }
        }
        Self {
            nodes: HashSet::new(),
            paths: SortedPathIndex::default(),
            fallback_secret_paths: HashSet::new(),
            match_result_paths: HashSet::new(),
            truncated: false,
            literals,
            material_envs: HashSet::new(),
            material_node_paths: HashMap::new(),
            data_paths: HashSet::new(),
            export_visible: HashSet::new(),
            material_at_path: HashSet::new(),
            computed_path_nodes: HashMap::new(),
            exact_literals,
            echo_seed_bytes,
        }
    }

    pub(crate) fn echo_seed_bytes(&self) -> u64 {
        self.echo_seed_bytes
    }

    /// PROSE echo form: exact match at any seed length, else a substring
    /// replacement of seeds >= 4 bytes only.
    pub(crate) fn redact_echo_text(&self, text: &str) -> Option<String> {
        if self.exact_literals.contains_exact(text) {
            Some(MARKER.to_string())
        } else {
            self.literals.redact_text(text)
        }
    }

    /// WHOLE-FIELD echo form: exact-or-any-length-substring material
    /// redacts the whole field to the marker; never a partial replacement.
    pub(crate) fn redact_echo_authored_text(&self, text: &str) -> Option<String> {
        if self.blob_identity_is_material(text) {
            Some(MARKER.to_string())
        } else {
            None
        }
    }

    /// Redact secret substrings in text.
    pub fn redact_text(&self, text: &str) -> Option<String> {
        // A whole value identical to a material value is material at
        // any length; substring matching stays length-gated so a short
        // value cannot rewrite unrelated text.
        if self.exact_literals.contains_exact(text) {
            return Some(MARKER.to_string());
        }
        self.literals.redact_text(text)
    }

    /// True when `text` carries every known material value only as the
    /// opaque [`MARKER`]: an already-redacted text is not material.
    ///
    /// A material value that *is* the marker (a secret whose text is
    /// `***SECRET***`) expands to itself, so the redaction source and the
    /// input agree and the text is redacted. Raw material always changes
    /// the text (a longer value shrinks to the marker, or a marker-free
    /// value is replaced), so equality is an exact test rather than a
    /// second matcher.
    pub fn is_redacted(&self, text: &str) -> bool {
        match self.redact_text(text) {
            None => true,
            Some(redacted) => redacted == text,
        }
    }

    /// Redact a dotted/indexed value path segment by segment. Each key
    /// segment is a whole authored value, so a short material key is
    /// matched exactly even though the same text embedded in a longer
    /// path is not a substring match. Indices are structure and stay.
    pub fn redact_path(&self, path: &str) -> String {
        if path.is_empty() {
            return String::new();
        }
        let mut out = String::with_capacity(path.len());
        for (index, segment) in path.split('.').enumerate() {
            if index > 0 {
                out.push('.');
            }
            let (key, indices) = match segment.find('[') {
                Some(bracket) => (&segment[..bracket], &segment[bracket..]),
                None => (segment, ""),
            };
            match self.redact_text(key) {
                Some(redacted) => out.push_str(&redacted),
                None => out.push_str(key),
            }
            out.push_str(indices);
        }
        out
    }
}

/// Apply `f` to the text outside every [`MARKER`] occurrence, leaving the
/// markers themselves opaque. A secret that is a substring of the marker
/// (`SECRET`) must never be redacted inside an already-redacted identity
/// (L-P51 re-review, LOW marker re-processing).
fn map_outside_markers<F: Fn(&str) -> String>(text: &str, f: F) -> String {
    if !text.contains(MARKER) {
        return f(text);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(position) = rest.find(MARKER) {
        out.push_str(&f(&rest[..position]));
        out.push_str(MARKER);
        rest = &rest[position + MARKER.len()..];
    }
    out.push_str(&f(rest));
    out
}

/// Identity redaction against a plain value set.
///
/// `.` delimits path segments and every run of alphanumerics/`_` is a
/// whole token; each is exact-matched at any length (so a 1-3 byte
/// secret between punctuation is caught while `banana` is not), and a
/// final pass applies the four-byte substring rule outside any marker.
/// A value of two or more bytes whose two ends sit on a `.`/`/`/`#`
/// separator (or an identity end) is matched as a boundary-aligned run,
/// longest first; that rule is what catches `a.b` and `s/#` without
/// widening short-substring matching (`a.b` inside `a.bc` stays intact).
/// [`SecretProfile::redact_identity`] delegates here; parse diagnostics
/// use it directly because their module is still being built when the
/// messages are minted (SOLID-012).
pub fn redact_identity_with(redactor: &SecretRedactor, identity: &str) -> String {
    if redactor.is_empty() || identity.is_empty() {
        return identity.to_string();
    }
    // Material that itself contains MARKER must be matched against the
    // unsplit identity before any marker-aware split: the split would cut
    // the value apart, so no chunk could match it. This is the same
    // pre-pass `redact_text` runs (L-P51 final re-review, marker regression).
    let mut working = redactor
        .expand_marker_patterns(identity)
        .unwrap_or_else(|| identity.to_string());
    // Separator-spanning material. The index is cached on the redactor
    // (invalidated on insert), so this pass borrows instead of cloning and
    // sorting the whole material set on every diagnostic and trace path.
    {
        let spanning = redactor.spanning_index();
        if let Some(values) = spanning.as_deref() {
            let separator = |byte: u8| matches!(byte, b'.' | b'/' | b'#');
            for secret in values {
                if secret.len() > working.len() {
                    continue;
                }
                let bytes = working.as_bytes();
                let mut rebuilt = String::with_capacity(working.len());
                let mut last = 0;
                let mut index = 0;
                let mut replaced = false;
                while index + secret.len() <= bytes.len() {
                    let end = index + secret.len();
                    let hit = &bytes[index..end] == secret.as_bytes()
                        && working.is_char_boundary(index)
                        && working.is_char_boundary(end)
                        && (index == 0 || separator(bytes[index - 1]))
                        && (end == bytes.len() || separator(bytes[end]));
                    if hit {
                        rebuilt.push_str(&working[last..index]);
                        rebuilt.push_str(MARKER);
                        last = end;
                        index = end;
                        replaced = true;
                    } else {
                        index += 1;
                    }
                }
                if replaced {
                    rebuilt.push_str(&working[last..]);
                    working = rebuilt;
                }
            }
        }
    }
    let identity = working.as_str();
    let redact_piece = |piece: &str| -> String {
        if redactor.contains_exact(piece) {
            return MARKER.to_string();
        }
        redactor
            .redact_text_min(piece, MIN_SUBSTRING_BYTES)
            .unwrap_or_else(|| piece.to_string())
    };

    // Path segments: a key that is exactly a short secret (including
    // one with punctuation) is caught here. Markers are opaque.
    let segmented = map_outside_markers(identity, |chunk| {
        let mut out = String::with_capacity(chunk.len());
        for (index, segment) in chunk.split('.').enumerate() {
            if index > 0 {
                out.push('.');
            }
            out.push_str(&redact_piece(segment));
        }
        out
    });

    // Whole tokens: prose and identifiers beside arbitrary punctuation
    // (`'ab'`, `(ab)`, `ab:`). Markers stay opaque through this pass too.
    let tokenized = map_outside_markers(&segmented, |chunk| {
        let mut out = String::with_capacity(chunk.len());
        let mut token = String::new();
        for ch in chunk.chars() {
            if ch.is_alphanumeric() || ch == '_' {
                token.push(ch);
            } else {
                if !token.is_empty() {
                    out.push_str(&redact_piece(&token));
                    token.clear();
                }
                out.push(ch);
            }
        }
        if !token.is_empty() {
            out.push_str(&redact_piece(&token));
        }
        out
    });

    // Whole identity: a value that spans a separator or embeds in a
    // longer run at the usual four-byte floor, outside every marker.
    map_outside_markers(&tokenized, redact_piece)
}

impl SecretProfile {
    /// Redact a structured identity (a display path, an address, a
    /// diagnostic message) segment by segment.
    ///
    /// A one- to three-byte secret is below the substring floor, so
    /// `redact_text` alone misses it when it sits between separators.
    /// Two passes close that: `.`/`/`/`#` delimit path and address
    /// segments, and every run of alphanumerics/`_` is a whole token
    /// (so `'ab'`, `(ab)`, and `ab:` match while `banana` does not).
    /// Both passes exact-match each segment/token against the material
    /// set. The final whole-string pass catches a secret that spans a
    /// separator (`a.b`, `s/#0`) or embeds in a longer run at the usual
    /// four-byte floor. This is the one helper every identity-bearing
    /// surface uses (L-P51 review 3, SOLID-008).
    pub fn redact_identity(&self, identity: &str) -> String {
        redact_identity_with(&self.exact_literals, identity)
    }
}

#[cfg(test)]
mod spanning_cache_tests {
    use super::*;

    #[test]
    fn the_spanning_index_is_cached_and_invalidated_on_insert() {
        let mut redactor = SecretRedactor::new();
        assert_eq!(
            redactor
                .spanning_index()
                .as_deref()
                .map(|values| values.len()),
            Some(0)
        );
        redactor.insert("plain");
        assert_eq!(
            redactor
                .spanning_index()
                .as_deref()
                .map(|values| values.len()),
            Some(0)
        );
        redactor.insert("a.b");
        {
            let index = redactor.spanning_index();
            let values = index.as_deref().expect("built");
            assert_eq!(values.len(), 1);
            assert_eq!(values[0], "a.b");
        }
        redactor.insert("longer/c");
        {
            let index = redactor.spanning_index();
            let values = index.as_deref().expect("built");
            assert_eq!(values.len(), 2);
            assert_eq!(values[0], "longer/c");
            assert_eq!(values[1], "a.b");
        }
    }

    #[test]
    fn a_large_plain_profile_keeps_the_spanning_index_empty() {
        let mut redactor = SecretRedactor::new();
        for index in 0..2_000 {
            redactor.insert(format!("plain-value-{index}"));
        }
        // No value contains `.`, `/`, or `#`: identity redaction must not
        // walk or clone a 2,000-entry candidate list on every call.
        assert_eq!(
            redactor
                .spanning_index()
                .as_deref()
                .map(|values| values.len()),
            Some(0)
        );
        assert_eq!(
            redact_identity_with(&redactor, "root.other-field"),
            "root.other-field"
        );
    }
}

#[cfg(test)]
mod index_tests {
    use super::*;

    fn node(id: u32) -> NodeId {
        NodeId(id)
    }

    #[test]
    fn index_path_entry_size_by_pointer_width() {
        assert_eq!(
            std::mem::size_of::<PathEntry>(),
            if cfg!(target_pointer_width = "64") {
                32
            } else {
                16
            }
        );
    }

    #[test]
    fn index_materialise_charge_clamped_exact() {
        use crate::eval::cost::gas_model;
        use crate::eval::demand::ChargeReport;
        let mut source = String::new();
        for index in 0..100 {
            source.push_str(&format!("a{index} = {index}\n"));
        }
        let module = crate::parser::parse(&source, "clamped").expect("parse");
        let mut profile = SecretProfile::analyze(&module);
        // Synthetic clamped fixture: the static class units of the 100-node
        // document exceed one entry's accounted bytes, so charge.total=0
        // lands below static and dynamic saturates to zero.
        profile.paths = SortedPathIndex::from_entries([("a0".to_string(), node(0))]);
        let index_units = profile.path_index().accounted_bytes() as u64;
        let budget = crate::eval::Budget::trusted();
        let charge = ChargeReport { total: 0, limit: 1 };
        let charged = gas_model(
            &module,
            &budget,
            &crate::Demand::All,
            &profile,
            Some(charge),
        );
        let empty = SecretProfile::default();
        let base = gas_model(&module, &budget, &crate::Demand::All, &empty, Some(charge));
        assert_eq!(charged.materialise_units, index_units);
        assert_eq!(charged.dynamic_units, 0, "dynamic clamps at zero");
        assert_eq!(charged.total, base.total + index_units);
        assert_eq!(
            format!("{:?}", charged.nodes),
            format!("{:?}", base.nodes),
            "ranked bill nodes unchanged"
        );
    }

    #[test]
    fn index_clone_default_preserve_profile_derives() {
        let empty = SortedPathIndex::default();
        assert!(empty.is_empty());
        assert_eq!(empty.accounted_bytes(), 0);
        let built = SortedPathIndex::from_entries(vec![
            ("a.b".to_string(), node(7)),
            ("c".to_string(), node(8)),
        ]);
        let cloned = built.clone();
        assert_eq!(
            built.iter().collect::<Vec<_>>(),
            cloned.iter().collect::<Vec<_>>(),
            "clone iterates identically"
        );
        let profile = SecretProfile::default();
        let cloned_profile = profile.clone();
        assert_eq!(format!("{profile:?}"), format!("{cloned_profile:?}"));
        assert_eq!(cloned_profile.path_index().accounted_bytes(), 0);
    }

    #[test]
    fn index_from_entries_dedup_smallest_node_wins() {
        for order in [
            vec![
                ("a".to_string(), node(2)),
                ("a".to_string(), node(1)),
                ("b".to_string(), node(3)),
            ],
            vec![
                ("a".to_string(), node(1)),
                ("b".to_string(), node(3)),
                ("a".to_string(), node(2)),
            ],
            vec![
                ("b".to_string(), node(3)),
                ("a".to_string(), node(2)),
                ("a".to_string(), node(1)),
            ],
        ] {
            let index = SortedPathIndex::from_entries(order);
            assert_eq!(index.len(), 2);
            assert_eq!(index.lookup("a"), Some(node(1)), "smallest NodeId wins");
            assert_eq!(index.lookup("b"), Some(node(3)));
        }
    }

    #[test]
    fn index_accounted_bytes_formula_exact() {
        let entries = vec![("ab".to_string(), node(1)), ("cde".to_string(), node(2))];
        let index = SortedPathIndex::from_entries(entries);
        let expected = 2usize
            .saturating_mul(std::mem::size_of::<PathEntry>())
            .saturating_add(5);
        assert_eq!(index.accounted_bytes(), expected);
        assert_eq!(
            std::mem::size_of::<PathEntry>(),
            if cfg!(target_pointer_width = "64") {
                32
            } else {
                16
            }
        );
    }

    #[test]
    fn index_debug_never_prints_paths() {
        let index = SortedPathIndex::from_entries(vec![("sk_secret_path".to_string(), node(1))]);
        let debug = format!("{index:?}");
        assert!(!debug.contains("sk_secret_path"), "{debug}");
        assert!(debug.starts_with("SortedPathIndex { entries: 1"), "{debug}");
        let entry = &index.entries[0];
        let debug = format!("{entry:?}");
        assert_eq!(debug, "PathEntry { node: 1 }");
    }

    #[test]
    fn index_lookup_range_edges_exact() {
        let index = SortedPathIndex::from_entries(vec![
            ("a".to_string(), node(0)),
            ("b".to_string(), node(1)),
            ("c".to_string(), node(2)),
            ("services.s10".to_string(), node(3)),
            ("services.s1x".to_string(), node(4)),
        ]);
        let collect = |start: &str, end: &str| {
            index
                .lookup_range(start, end)
                .map(|(path, _)| path.to_string())
                .collect::<Vec<_>>()
        };
        assert!(collect("b", "b").is_empty(), "start == end");
        assert!(collect("c", "b").is_empty(), "start > end");
        assert_eq!(collect("", "b"), ["a"]);
        assert_eq!(
            collect("b", "zzzz"),
            ["b", "c", "services.s10", "services.s1x"]
        );
        assert_eq!(
            collect("services.s1", "services.s2"),
            ["services.s10", "services.s1x"],
            "raw byte range, not segment-boundary"
        );
        assert_eq!(index.lookup("arr[00]"), None);
    }

    #[test]
    fn index_lookup_prefix_trailing_dot_equivalent() {
        let index = SortedPathIndex::from_entries(vec![
            ("items".to_string(), node(0)),
            ("items-foo".to_string(), node(1)),
            ("items.foo".to_string(), node(2)),
            ("items2".to_string(), node(3)),
            ("items2.name".to_string(), node(4)),
            ("items[0]".to_string(), node(5)),
            ("items[0].name".to_string(), node(6)),
            ("services".to_string(), node(7)),
            ("services.s1".to_string(), node(8)),
            ("servicesx".to_string(), node(9)),
        ]);
        let collect = |prefix: &str| {
            index
                .lookup_prefix(prefix)
                .map(|(path, _)| path.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            collect("items"),
            ["items", "items.foo", "items[0]", "items[0].name"],
            "segment-boundary prefix never matches items-foo or items2"
        );
        assert_eq!(collect("items"), collect("items."));
        assert_eq!(
            collect("services"),
            ["services", "services.s1"],
            "servicesx is not a child"
        );
        assert!(collect("services..").is_empty());
        assert!(collect(".").is_empty());
        assert_eq!(collect("items[0]"), ["items[0]", "items[0].name"]);
        assert!(
            collect("").is_empty(),
            "empty prefix matches no fixture entry"
        );
        assert_eq!(index.iter().count(), index.len());
    }

    #[test]
    fn index_lookup_prefix_two_ranges_items_foo() {
        let index = SortedPathIndex::from_entries(vec![
            ("items".to_string(), node(0)),
            ("items-foo".to_string(), node(1)),
            ("items.foo".to_string(), node(2)),
            ("items2".to_string(), node(3)),
            ("items2.name".to_string(), node(4)),
            ("items[0]".to_string(), node(5)),
            ("items[0].name".to_string(), node(6)),
        ]);
        let got: Vec<&str> = index.lookup_prefix("items").map(|(path, _)| path).collect();
        assert_eq!(
            got,
            ["items", "items.foo", "items[0]", "items[0].name"],
            "two ranges plus the exact entry, never items-foo/items2"
        );
    }

    #[test]
    fn index_three_sets_entry_walk_query_visible() {
        let source = "let bound = 1\nlet generated_default = 1\nschema = { arr = Array<Table { a = Int(default = generated_default) }> }\narr = [{}]\nitems = [10, 20]\nsecret_value = secret(\"sk-three-sets\")\nprofile \"prod\" { items = [3] }\n";
        let module = crate::parser::parse(source, "three-sets").expect("parse");
        let mut engine = crate::eval::Engine::hermetic();
        engine.resilient = true;
        engine.budget = crate::eval::Budget::trusted();
        let (value, expanded, seeds) = engine
            .evaluate_seeded_expanded(&module, &crate::Demand::All)
            .expect("evaluate");
        let profile = SecretProfile::for_engine(&expanded, &engine, &seeds);
        let entry: HashSet<&str> = profile.path_index().iter().map(|(path, _)| path).collect();
        let walk: HashSet<String> = expanded.value_paths().into_values().collect();
        let visible_rows = profile.query_visible_paths(&value);
        let visible: Vec<&str> = visible_rows.iter().map(|row| row.path()).collect();
        let mut entry_paths: Vec<&str> = entry.iter().copied().collect();
        entry_paths.sort_unstable();
        assert_eq!(
            entry_paths,
            [
                "",
                "arr",
                "arr[0]",
                "arr[0].a",
                "bound",
                "generated_default",
                "items",
                "items[0]",
                "items[1]",
                "secret_value"
            ],
            "entry set exact membership"
        );
        let mut walk_paths: Vec<&str> = walk.iter().map(String::as_str).collect();
        walk_paths.sort_unstable();
        assert_eq!(
            walk_paths,
            ["arr", "bound", "generated_default", "items", "secret_value"],
            "walk set exact membership (no array descent)"
        );
        assert!(
            visible.contains(&"arr[0].a"),
            "the filled array element is visible: {visible:?}"
        );
        // Hand-built non-ident keys: segment identity, spellings and order.
        use indexmap::IndexMap;
        let mut hand = IndexMap::new();
        hand.insert("a.b".to_string(), Value::Int(1));
        let mut nested = IndexMap::new();
        nested.insert("b".to_string(), Value::Int(2));
        hand.insert("a".to_string(), Value::Table(nested));
        hand.insert(
            "arr".to_string(),
            Value::Array(vec![Value::Int(3), Value::Int(4)]),
        );
        hand.insert("arr[0]".to_string(), Value::Int(5));
        hand.insert("[]".to_string(), Value::Int(6));
        let mut empty_child = IndexMap::new();
        empty_child.insert("b".to_string(), Value::Int(7));
        hand.insert(String::new(), Value::Table(empty_child));
        let rows = profile.query_visible_paths(&Value::Table(hand));
        let rendered: Vec<(&str, Vec<PathSegment>)> = rows
            .iter()
            .map(|row| (row.path(), row.segments().to_vec()))
            .collect();
        assert_eq!(
            rendered,
            vec![
                ("", vec![PathSegment::Key(String::new())]),
                (
                    ".b",
                    vec![
                        PathSegment::Key(String::new()),
                        PathSegment::Key("b".into())
                    ]
                ),
                ("[]", vec![PathSegment::Key("[]".into())]),
                ("a", vec![PathSegment::Key("a".into())]),
                (
                    "a.b",
                    vec![PathSegment::Key("a".into()), PathSegment::Key("b".into())]
                ),
                ("a.b", vec![PathSegment::Key("a.b".into())]),
                ("arr", vec![PathSegment::Key("arr".into())]),
                (
                    "arr[0]",
                    vec![PathSegment::Key("arr".into()), PathSegment::Index(0)]
                ),
                ("arr[0]", vec![PathSegment::Key("arr[0]".into())]),
                (
                    "arr[1]",
                    vec![PathSegment::Key("arr".into()), PathSegment::Index(1)]
                ),
            ],
            "non-ident keys stay single segments; equal spellings are distinct rows"
        );
    }

    #[test]
    fn index_scoped_visible_rows_exact() {
        use indexmap::IndexMap;
        let table = |pairs: Vec<(&str, Value)>| {
            let mut map = IndexMap::new();
            for (key, value) in pairs {
                map.insert(key.to_string(), value);
            }
            Value::Table(map)
        };
        let value = table(vec![
            ("a.b", Value::Int(0)),
            ("a", table(vec![("b", table(vec![("c", Value::Int(1))]))])),
            (
                "services",
                table(vec![
                    ("s1", table(vec![("f", Value::Int(2))])),
                    ("s2", Value::Int(3)),
                ]),
            ),
            ("", table(vec![("b", Value::Int(4))])),
        ]);
        let profile = SecretProfile::default();
        let exact = VisibleScope::Exact {
            segments: vec![PathSegment::Key("a".into()), PathSegment::Key("b".into())],
            probe_spelling: "a.b".into(),
        };
        let (rows, exact_counted) = profile
            .query_visible_paths_scoped_capped(&value, &exact, usize::MAX)
            .expect("exact");
        assert_eq!(exact_counted, 26, "Exact visible_visits");
        let rendered: Vec<(&str, Vec<PathSegment>)> = rows
            .iter()
            .map(|row| (row.path(), row.segments().to_vec()))
            .collect();
        assert_eq!(
            rendered,
            vec![
                ("a.b", vec![PathSegment::Key("a.b".into())]),
                (
                    "a.b",
                    vec![PathSegment::Key("a".into()), PathSegment::Key("b".into())]
                ),
            ],
            "Exact returns the collision group, never proper-prefix ancestors"
        );
        let (counted_rows, _) = profile.query_visible_paths_counted(&value);
        assert_eq!(
            counted_rows.first().map(VisiblePath::path),
            Some("a.b"),
            "_counted is unsorted All traversal order"
        );
        let sorted_rows = profile.query_visible_paths(&value);
        assert_eq!(
            sorted_rows.first().map(VisiblePath::path),
            Some(""),
            "query_visible_paths sorts by path bytes"
        );
        // Exact prunes at the maximal in-range collision spelling: a
        // descendant of a.b.c is not visited.
        let dotted = table(vec![
            (
                "a",
                table(vec![(
                    "b",
                    table(vec![("c", table(vec![("d", Value::Int(1))]))]),
                )]),
            ),
            ("a.b.c", table(vec![("d", Value::Int(2))])),
        ]);
        let (rows, counted) = profile
            .query_visible_paths_scoped_capped(&dotted, &exact, usize::MAX)
            .expect("exact dotted");
        assert_eq!(
            rows.iter().map(VisiblePath::path).collect::<Vec<_>>(),
            ["a.b"],
            "only the exact segment row, never the dotted a.b.c descendant"
        );
        assert_eq!(
            counted, 14,
            "pruned at a.b.c: the a.b.c.d descendant is never examined"
        );
        let prefix = VisibleScope::LiteralPrefix {
            segments: vec![PathSegment::Key("services".into())],
            probe_spelling: "services".into(),
        };
        let (rows, counted) = profile
            .query_visible_paths_scoped_capped(&value, &prefix, usize::MAX)
            .expect("literal prefix");
        let paths: Vec<&str> = rows.iter().map(|row| row.path()).collect();
        assert_eq!(
            paths,
            ["services", "services.s1", "services.s1.f", "services.s2"],
            "LiteralPrefix returns the matched subtree in full, traversal order"
        );
        assert_eq!(counted, 71, "LiteralPrefix visible_visits");
        assert_eq!(
            profile.query_visible_paths_scoped_capped(&value, &prefix, 70),
            Err(71),
            "cap below the counted total aborts with the lower bound"
        );
        assert!(
            profile
                .query_visible_paths_scoped_capped(&value, &prefix, 71)
                .is_ok(),
            "a cap at the counted total admits"
        );
        // Empty root key with a child spells `.b`, never `b`.
        let empty = table(vec![("", table(vec![("b", Value::Int(0))]))]);
        let rows = profile.query_visible_paths(&empty);
        let spellings: Vec<&str> = rows.iter().map(|row| row.path()).collect();
        assert_eq!(spellings, ["", ".b"]);
        assert_eq!(
            rows[1].segments(),
            &[
                PathSegment::Key(String::new()),
                PathSegment::Key("b".into())
            ]
        );
    }

    #[test]
    fn index_secret_profile_debug_nonempty_counts_only() {
        let source =
            "let s = secret(\"sk-debug-material\")\nplain = 1\nprofile \"p\" { plain = s }\n";
        let module = crate::parser::parse(source, "debug").expect("parse");
        let profile = SecretProfile::analyze(&module);
        let debug = format!("{profile:?}");
        let expected = format!(
            "SecretProfile {{ nodes: {}, index_entries: {}, index_accounted_bytes: {}, fallback_secret_paths: {}, truncated: {}, literals: {}, material_envs: {}, material_node_paths: {}, data_paths: {}, export_visible: {}, material_at_path: {}, computed_path_nodes: {}, exact_literals: {} }}",
            profile.nodes.len(),
            profile.paths.len(),
            profile.paths.accounted_bytes(),
            profile.fallback_secret_paths.len(),
            profile.truncated,
            profile.literals.len(),
            profile.material_envs.len(),
            profile.material_node_paths.len(),
            profile.data_paths.len(),
            profile.export_visible.len(),
            profile.material_at_path.len(),
            profile.computed_path_nodes.len(),
            profile.exact_literals.len()
        );
        assert_eq!(debug, expected, "exact 13-field count-only Debug");
        assert!(!debug.contains("sk-debug-material"), "{debug}");
        assert!(!debug.contains("plain"), "{debug}");
    }

    #[test]
    fn index_root_metadata_excluded_nested_schema_visible() {
        use indexmap::IndexMap;
        let table = |pairs: Vec<(&str, Value)>| {
            let mut map = IndexMap::new();
            for (key, value) in pairs {
                map.insert(key.to_string(), value);
            }
            Value::Table(map)
        };
        let value = table(vec![
            ("active_mode", table(vec![("x", Value::Int(1))])),
            ("schema", table(vec![("y", Value::Int(2))])),
            (
                "nested",
                table(vec![("schema", table(vec![("z", Value::Int(3))]))]),
            ),
            ("keep", Value::Int(4)),
        ]);
        let rows = SecretProfile::default().query_visible_paths(&value);
        let paths: Vec<&str> = rows.iter().map(|row| row.path()).collect();
        assert_eq!(
            paths,
            ["keep", "nested", "nested.schema", "nested.schema.z"],
            "root metadata subtrees are excluded; a nested same-name field is visible"
        );
    }

    #[test]
    fn index_visible_capped_wide_root_aborts() {
        use indexmap::IndexMap;
        let mut map = IndexMap::new();
        for index in 0..10_000 {
            map.insert(format!("k{index}"), Value::Int(index));
        }
        let profile = SecretProfile::default();
        let value = Value::Table(map);
        let error = profile
            .query_visible_paths_capped(&value, 1)
            .expect_err("cap 1 aborts on the first root examination");
        assert!(error > 1, "the abort reports the counted lower bound");
        let (rows, counted) = profile
            .query_visible_paths_capped(&value, usize::MAX)
            .expect("unlimited");
        assert_eq!(rows.len(), 10_000);
        assert!(counted > rows.len());
    }

    #[test]
    fn index_secret_profile_debug_counts_only() {
        let profile = SecretProfile::default();
        let debug = format!("{profile:?}");
        assert_eq!(
            debug,
            "SecretProfile { nodes: 0, index_entries: 0, index_accounted_bytes: 0, fallback_secret_paths: 0, truncated: false, literals: 0, material_envs: 0, material_node_paths: 0, data_paths: 0, export_visible: 0, material_at_path: 0, computed_path_nodes: 0, exact_literals: 0 }"
        );
    }
}
