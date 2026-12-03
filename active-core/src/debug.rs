//! Debugger primitives: breakpoints, deterministic replay, and
//! minimal failing-case reduction (TOOLING DEBUG.001-005).
//!
//! Everything here is a pure function of the shipped evaluator and the
//! step trace from `Engine::evaluate_with_steps`. Values are redacted by
//! construction; breakpoints select, never reveal, secret material.

use serde_json::{json, Value as JsonValue};

use crate::eval::StepEvent;
use crate::{Engine, EvalError, Module};

/// Minimum length for a substring duplicate match. A shorter structural
/// secret is still matched exactly: spreading it as a substring would
/// redact unrelated fragments of every string in the bundle.
const MIN_SUBSTRING_SEED: usize = 4;

/// First step index matching a breakpoint selector:
/// `taint`, `path:<prefix>`, `code:<CODE>`, `node:<n>` (0-based
/// topological index), `budget:<percent>`, or `budget:nodes:<n>`.
/// Unknown selectors match nothing. Budget selectors resolve against
/// the shipped default limit; callers with a configured budget use
/// [`breakpoint_index_with_budget`].
pub fn breakpoint_index(steps: &[StepEvent], selector: &str) -> Option<usize> {
    breakpoint_index_with_budget(steps, selector, crate::Budget::default().max_nodes)
}

/// Budget-aware breakpoint matching. `budget:<percent>` matches the
/// first step at which the cumulative evaluated-node count reaches
/// `percent`% of `max_nodes` (so a small document under a large budget
/// never trips it, which is the point of a budget breakpoint);
/// `budget:nodes:<n>` matches the n-th evaluated node (1-based) for
/// deterministic tests and small budgets.
pub fn breakpoint_index_with_budget(
    steps: &[StepEvent],
    selector: &str,
    max_nodes: u64,
) -> Option<usize> {
    breakpoint_index_iter(steps.iter(), selector, max_nodes)
}

/// The one breakpoint matcher, over any iterator of recorded steps. The
/// slice and recorded-trace surfaces share it, so a selector can never
/// mean two different things (L-P51).
fn breakpoint_index_iter<'a>(
    mut steps: impl Iterator<Item = &'a StepEvent>,
    selector: &str,
    max_nodes: u64,
) -> Option<usize> {
    if selector == "taint" {
        return steps.position(|step| step.tainted);
    }
    if let Some(prefix) = selector.strip_prefix("path:") {
        return steps.position(|step| step.path.as_deref().is_some_and(|p| p.starts_with(prefix)));
    }
    if let Some(code) = selector.strip_prefix("code:") {
        return steps.position(|step| step.codes.iter().any(|c| c == code));
    }
    if let Some(index) = selector
        .strip_prefix("node:")
        .and_then(|n| n.parse::<usize>().ok())
    {
        return steps.nth(index).map(|_| index);
    }
    // `budget:nodes:<n>` first: `budget:` is a prefix of it.
    if let Some(n) = selector
        .strip_prefix("budget:nodes:")
        .and_then(|n| n.parse::<usize>().ok())
    {
        if n == 0 {
            return None;
        }
        return steps.nth(n - 1).map(|_| n - 1);
    }
    if let Some(percent) = selector.strip_prefix("budget:") {
        let percent = percent.parse::<u64>().ok()?;
        // Documented range is 1-100; 0 would match step 0 and is not a
        // threshold.
        if percent == 0 || percent > 100 || max_nodes == 0 {
            return None;
        }
        let limit = max_nodes.saturating_mul(percent) / 100;
        return steps
            .enumerate()
            .position(|(index, _)| (index as u64) + 1 >= limit);
    }
    None
}

/// The trace-size bound (L-P51 DEBUG.006). This is a safety invariant,
/// not a command flag: a caller raises it by selecting a budget profile
/// (`TraceLimit::interactive`/`trusted`), never by overriding the limit
/// on the trace command. Past the bound the trace command refuses and
/// emits nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceLimit {
    pub max_trace_bytes: u64,
}

impl Default for TraceLimit {
    /// Strict profile: ample headroom over the 10k-node performance
    /// target (a rendered step is roughly tens to a few hundred bytes).
    fn default() -> Self {
        Self {
            max_trace_bytes: 64_000_000,
        }
    }
}

impl TraceLimit {
    pub fn strict() -> Self {
        Self::default()
    }

    pub fn interactive() -> Self {
        Self {
            max_trace_bytes: 256_000_000,
        }
    }

    pub fn trusted() -> Self {
        Self {
            max_trace_bytes: 1_000_000_000,
        }
    }

    /// Explicit unlimited sentinel for embedders that own the process
    /// (the CLI never exposes it as a flag).
    pub fn unlimited() -> Self {
        Self {
            max_trace_bytes: crate::eval::UNLIMITED,
        }
    }
}

/// A trace recording refused to produce a record. The budget variant is
/// the fail-closed `max_trace_bytes` trip (**X007**); no partial trace is
/// ever returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraceError {
    Budget {
        limit: u64,
    },
    /// A loaded trace exceeds the receiver's profile bound. This is a
    /// receive refusal, not a record refusal: the trace exists.
    ReceiverBound {
        limit: u64,
    },
    MissingSourceHash,
    /// The graph cannot assign a unique L-P30 identity to every recorded
    /// node. A trace is refused rather than keyed by an arena index.
    AmbiguousIdentity,
    /// A recorded step has neither a keyed path nor a structural root
    /// identity. A trace is refused rather than keyed by an arena index.
    UnindexedStep {
        node: u32,
    },
    /// A value is deeper than the trace reader accepts.
    TooDeep {
        depth: u64,
        limit: u64,
    },
    /// A canonical recording pass failed to evaluate.
    Evaluation(String),
    /// The two canonical passes disagreed; a trace must be reproducible
    /// before it is emitted.
    Unstable,
    Serialize(String),
}

impl TraceError {
    /// Stable diagnostic code when one applies. A trace-size trip is a
    /// budget diagnostic in the X0xx family.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            TraceError::Budget { .. } | TraceError::ReceiverBound { .. } => Some("X007"),
            TraceError::MissingSourceHash
            | TraceError::AmbiguousIdentity
            | TraceError::UnindexedStep { .. }
            | TraceError::TooDeep { .. }
            | TraceError::Evaluation(_)
            | TraceError::Unstable
            | TraceError::Serialize(_) => None,
        }
    }
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TraceError::Budget { limit } => write!(
                f,
                "X007: trace size budget (limit {limit}); the trace was not emitted"
            ),
            TraceError::ReceiverBound { limit } => write!(
                f,
                "X007: trace size budget (limit {limit}); the trace exceeds this receiver's bound"
            ),
            TraceError::MissingSourceHash => {
                write!(
                    f,
                    "the module carries no source SHA-256; a trace cannot be bound"
                )
            }
            TraceError::AmbiguousIdentity => write!(
                f,
                "the document's nodes cannot be assigned unique L-P30 identities; \
                 a trace cannot be indexed"
            ),
            TraceError::UnindexedStep { node } => write!(
                f,
                "recorded step node {node} has no stable identity; \
                 a trace cannot be indexed"
            ),
            TraceError::TooDeep { depth, limit } => write!(
                f,
                "recorded value depth {depth} exceeds the trace cap of {limit}; \
                 the trace was not emitted"
            ),
            TraceError::Evaluation(message) => {
                write!(f, "cannot record a trace: {message}")
            }
            TraceError::Unstable => write!(
                f,
                "two canonical trace passes disagreed; the trace was not emitted"
            ),
            TraceError::Serialize(message) => write!(f, "cannot serialise the trace: {message}"),
        }
    }
}

impl std::error::Error for TraceError {}

/// The resolved evaluation limits recorded with a trace, so a session
/// can be reproduced under the same profile. Field names match the
/// budget surface (`Budget`), never host values.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TraceBudget {
    pub max_nodes: u64,
    pub max_depth: u64,
    pub max_array_len: u64,
    pub max_keys: u64,
    pub max_wall_ms: u64,
    pub max_value_size: u64,
    pub max_total_value_size: u64,
}

impl From<&crate::Budget> for TraceBudget {
    fn from(budget: &crate::Budget) -> Self {
        Self {
            max_nodes: budget.max_nodes,
            max_depth: budget.max_depth,
            max_array_len: budget.max_array_len,
            max_keys: budget.max_keys,
            max_wall_ms: budget.max_wall_ms,
            max_value_size: budget.max_value_size,
            max_total_value_size: budget.max_total_value_size,
        }
    }
}

/// One recorded step: the shipped, already-redacted `StepEvent` plus the
/// L-P30 node identity computed at record time (L-P51 §3.3). Anonymous
/// nodes get their rooted structural path. A document whose nodes cannot
/// be assigned unique identities is refused; an entry is never keyed by
/// an arena index.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct TraceStep {
    #[serde(flatten)]
    pub step: StepEvent,
    pub identity: String,
}

/// A recorded evaluation (L-P51 §3): the identity inputs plus the full
/// ordered walk. The trace holds only redacted steps and environment
/// *names*; it is immutable once recorded.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Trace {
    pub trace_version: u32,
    pub source_sha256: String,
    pub env: Vec<String>,
    pub profile: Option<String>,
    pub mode: String,
    pub budget: TraceBudget,
    pub steps: Vec<TraceStep>,
}

/// Trace record version. Bumped only when the recorded shape changes.
pub const TRACE_VERSION: u32 = 1;

impl Trace {
    /// Content address of the canonical redacted trace: the same
    /// sorted-key canonical JSON writer the shipped hashes use. Two
    /// identical runs produce the same address.
    pub fn hash(&self) -> Result<String, TraceError> {
        let payload =
            serde_json::to_value(self).map_err(|e| TraceError::Serialize(e.to_string()))?;
        Ok(crate::provenance::content_hash_json(&payload))
    }

    /// The world at a cursor (L-P51 §4.1): the nodes resolved up to and
    /// including that step, in topological order. Pure read; nothing is
    /// re-evaluated and nothing is rewritten.
    pub fn world(&self, cursor: usize) -> &[TraceStep] {
        if self.steps.is_empty() {
            return &[];
        }
        &self.steps[..=cursor.min(self.steps.len() - 1)]
    }

    /// True when any recorded step carries redacted material. The
    /// envelope's `tainted` claim must agree with this value.
    pub fn tainted(&self) -> bool {
        self.steps.iter().any(|entry| entry.step.tainted)
    }

    /// Compact serialised size of the step array: the quantity
    /// `max_trace_bytes` bounds.
    pub fn steps_bytes(&self) -> Result<u64, TraceError> {
        serde_json::to_vec(&self.steps)
            .map(|bytes| bytes.len() as u64)
            .map_err(|error| TraceError::Serialize(error.to_string()))
    }

    /// Enforce the trace-size invariant on a loaded record. A producer
    /// may hand a receiver a trace recorded under a larger profile; the
    /// receiver's bound still applies.
    pub fn check_limit(&self, limit: TraceLimit) -> Result<(), TraceError> {
        if crate::Budget::is_unlimited(limit.max_trace_bytes) {
            return Ok(());
        }
        let bytes = self.steps_bytes()?;
        if bytes > limit.max_trace_bytes {
            return Err(TraceError::ReceiverBound {
                limit: limit.max_trace_bytes,
            });
        }
        Ok(())
    }
}

/// The trace's source address: the parser's raw digest in the shipped
/// `sha256:` spelling. A module without one cannot be bound.
fn trace_source_address(module: &Module) -> Result<String, TraceError> {
    let source_hex = module.source_sha256.as_str();
    if source_hex.len() != 64
        || !source_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err(TraceError::MissingSourceHash);
    }
    Ok(format!("sha256:{source_hex}"))
}

/// Deepest evaluated value a trace may carry. The trusted profile's
/// `max_depth` is 2048; the reader accepts the extra envelope/step
/// wrappers above that. A document evaluated under an explicit deeper
/// `--max-depth` is refused at record time instead of writing a trace
/// the reader would reject.
pub const MAX_TRACE_VALUE_DEPTH: u64 = 2048;

/// Redact an identity segment by segment. A short material key is
/// matched exactly as a whole segment even though it is not a substring
/// of the longer path; `.` separates value path keys, and `/`/`#`
/// separate structural slots.
fn redact_identity(material: &crate::secret::SecretProfile, identity: &str) -> String {
    let mut out = String::with_capacity(identity.len());
    let mut segment = String::new();
    for ch in identity.chars() {
        if matches!(ch, '.' | '/' | '#') {
            out.push_str(&material.redact_path(&segment));
            out.push(ch);
            segment.clear();
        } else {
            segment.push(ch);
        }
    }
    out.push_str(&material.redact_path(&segment));
    // A secret can span a separator (`a.b`, `s/#0`); the whole-string
    // pass catches it after the exact segment pass.
    material.redact_text(&out).unwrap_or(out)
}

/// Nesting depth of a JSON value, iteratively (no recursion limit).
fn json_depth(value: &serde_json::Value) -> u64 {
    let mut deepest = 1u64;
    let mut stack: Vec<(&serde_json::Value, u64)> = vec![(value, 1)];
    while let Some((value, depth)) = stack.pop() {
        deepest = deepest.max(depth);
        match value {
            serde_json::Value::Array(items) => {
                for item in items {
                    stack.push((item, depth + 1));
                }
            }
            serde_json::Value::Object(map) => {
                for item in map.values() {
                    stack.push((item, depth + 1));
                }
            }
            _ => {}
        }
    }
    deepest
}

/// Record a trace from an already-completed full walk (L-P51 §3, §6).
/// This function never evaluates and never renders a value: it wraps the
/// steps it is given, computes the node identity per entry, and charges
/// the serialised step array against `limit`. It builds the static
/// secret profile; callers with runtime env/secret values should use
/// [`record_trace_with_material`] (the canonical recorder does). A
/// comprehension document must already be expanded (the canonical
/// recorder does that); this function indexes the module it is given.
pub fn record_trace(
    module: &Module,
    budget: &crate::Budget,
    profile: Option<&str>,
    steps: &[StepEvent],
    limit: TraceLimit,
) -> Result<Trace, TraceError> {
    let material = crate::secret::SecretProfile::analyze(module);
    record_trace_with_material(module, budget, profile, steps, limit, &material)
}

/// [`record_trace`] with the evaluator's full runtime secret profile.
/// Every identity is redacted through it; a keyed node uses its already
/// redacted step path, and an anonymous node's structural path is
/// redacted segment by segment. Redaction collisions get a deterministic
/// ordinal so identities stay unique.
pub fn record_trace_with_material(
    module: &Module,
    budget: &crate::Budget,
    profile: Option<&str>,
    steps: &[StepEvent],
    limit: TraceLimit,
    material: &crate::secret::SecretProfile,
) -> Result<Trace, TraceError> {
    // Fail before doing any serialisation work on an unusable module.
    let source_sha256 = trace_source_address(module)?;
    let identities = crate::eval::trace_identities(module).ok_or(TraceError::AmbiguousIdentity)?;
    // Build identities first (cheap strings, no step clones), redacted
    // segment by segment so a short secret key is still matched exactly.
    // Bound the eager reservation: an over-bound trace must not reserve
    // capacity for every step before the first charge (a 10M-node walk
    // would otherwise allocate gigabytes). The vectors grow as needed.
    let reserve = steps.len().min(1024);
    let mut identities_out: Vec<String> = Vec::with_capacity(reserve);
    for step in steps {
        let depth = json_depth(&step.value).saturating_sub(1);
        if depth > MAX_TRACE_VALUE_DEPTH {
            return Err(TraceError::TooDeep {
                depth,
                limit: MAX_TRACE_VALUE_DEPTH,
            });
        }
        let raw_identity = step
            .path
            .clone()
            .or_else(|| identities.get(&crate::ir::NodeId(step.node)).cloned())
            .ok_or(TraceError::UnindexedStep { node: step.node })?;
        identities_out.push(redact_identity(material, &raw_identity));
    }
    // Redaction can collapse two identities (two keys containing the
    // same secret); keep them unique deterministically in walk order.
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    for identity in &mut identities_out {
        let base = identity.clone();
        let mut candidate = base.clone();
        let mut ordinal = 0usize;
        while !used.insert(candidate.clone()) {
            ordinal += 1;
            candidate = format!("{base}#{ordinal}");
        }
        *identity = candidate;
    }
    // Charge as each entry is appended: the bound is a safety limit, so
    // an over-bound trace must not build every cloned step first. Exact
    // serialised array length: brackets plus each entry plus commas.
    let mut recorded = Vec::with_capacity(reserve);
    let mut charged: u64 = 2;
    if !crate::Budget::is_unlimited(limit.max_trace_bytes) && charged > limit.max_trace_bytes {
        return Err(TraceError::Budget {
            limit: limit.max_trace_bytes,
        });
    }
    for (index, step) in steps.iter().enumerate() {
        let entry = TraceStep {
            step: step.clone(),
            identity: identities_out[index].clone(),
        };
        let encoded =
            serde_json::to_vec(&entry).map_err(|error| TraceError::Serialize(error.to_string()))?;
        charged = charged.saturating_add(encoded.len() as u64);
        if index > 0 {
            charged = charged.saturating_add(1);
        }
        if !crate::Budget::is_unlimited(limit.max_trace_bytes) && charged > limit.max_trace_bytes {
            return Err(TraceError::Budget {
                limit: limit.max_trace_bytes,
            });
        }
        recorded.push(entry);
    }
    let mut env: Vec<String> = module
        .arena
        .iter()
        .filter_map(|node| match node {
            crate::ir::Node::Env { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    env.sort();
    env.dedup();
    Ok(Trace {
        trace_version: TRACE_VERSION,
        source_sha256,
        env,
        profile: profile.map(str::to_string),
        mode: match module.mode {
            crate::ir::Mode::Config => "config",
            crate::ir::Mode::Data => "data",
        }
        .to_string(),
        budget: TraceBudget::from(&budget.resolve()),
        steps: recorded,
    })
}

/// Record a trace from the canonical pass pair (L-P51 §3.4). This
/// mirrors `replay`: two materialised step passes, a digest comparison,
/// and only then the record. The engine must already be configured for
/// the run (profile, limits, materialised payloads, taint probe); the
/// query surfaces never call this.
pub fn record_trace_canonical(
    module: &Module,
    engine: &Engine,
    profile: Option<&str>,
    limit: TraceLimit,
) -> Result<Trace, TraceError> {
    // Exactly replay's rule (LANG-C-008): a canonical pass never runs
    // under a caller's tighter clock or an unbounded one; it runs under
    // the finite canonical wall budget, and the trace records those
    // effective limits.
    let mut canonical = engine.clone();
    canonical.budget = crate::eval::canonical_budget(&engine.budget);
    // L-P12: a comprehension expands after parse. The walk sees the
    // generated nodes, so the trace must index the expanded module; the
    // source hash still names the authored bytes.
    let deadline =
        std::time::Instant::now() + std::time::Duration::from_millis(canonical.budget.max_wall_ms);
    let expanded = crate::desugar::expand_if_needed(module, &canonical.budget, Some(deadline))
        .map_err(|error| TraceError::Evaluation(error.to_string()))?;
    let module: &Module = expanded.as_ref();
    let (_, _, first, _) = canonical
        .evaluate_with_steps_and_seeds(module)
        .map_err(|error| TraceError::Evaluation(error.to_string()))?;
    let first_digest = steps_digest(&first);
    drop(first);
    let (_, _, second, second_seeds) = canonical
        .evaluate_with_steps_and_seeds(module)
        .map_err(|error| TraceError::Evaluation(error.to_string()))?;
    if first_digest != steps_digest(&second) {
        return Err(TraceError::Unstable);
    }
    // The runtime profile carries the env/secret values this walk saw;
    // a key or schema text equal to one of them is redacted from every
    // identity, not just from the step path.
    let material = crate::secret::SecretProfile::for_engine(module, &canonical, &second_seeds);
    record_trace_with_material(
        module,
        &canonical.budget,
        profile,
        &second,
        limit,
        &material,
    )
}

/// Index of the step a trace selector names, through the shipped
/// breakpoint matcher. `taint:<path>` is the path-scoped taint query
/// (L-P51 §5.1); every other selector is the shipped vocabulary.
pub fn trace_selector_index(trace: &Trace, selector: &str, max_nodes: u64) -> Option<usize> {
    if let Some(prefix) = selector.strip_prefix("taint:") {
        return trace.steps.iter().position(|entry| {
            entry.step.tainted
                && entry
                    .step
                    .path
                    .as_deref()
                    .is_some_and(|path| path.starts_with(prefix))
        });
    }
    breakpoint_index_iter(
        trace.steps.iter().map(|entry| &entry.step),
        selector,
        max_nodes,
    )
}

/// Resolve the cursor for the fixed query set (L-P51 §5.1). Starting
/// positions are the matched step when `--at` is given, the end of the
/// walk for `--back`, and the start for `--forward`; `--at` composes
/// with a relative move.
pub fn trace_cursor(
    trace: &Trace,
    at: Option<&str>,
    back: Option<usize>,
    forward: Option<usize>,
    max_nodes: u64,
) -> Option<usize> {
    if trace.steps.is_empty() {
        return None;
    }
    if let Some(selector) = at {
        let mut index = trace_selector_index(trace, selector, max_nodes)?;
        if let Some(n) = back {
            index = index.saturating_sub(n);
        }
        if let Some(n) = forward {
            index = index.saturating_add(n).min(trace.steps.len() - 1);
        }
        return Some(index);
    }
    if let Some(n) = back {
        return Some((trace.steps.len() - 1).saturating_sub(n));
    }
    if let Some(n) = forward {
        return Some(n.min(trace.steps.len() - 1));
    }
    Some(trace.steps.len() - 1)
}

/// Load and verify a trace payload (L-P51 §3.2). The recomputed hash
/// must equal the envelope's `result` and, when given, the `--expect`
/// pin. A malformed or edited payload is refused; nothing is re-run.
pub fn verify_trace_payload(
    payload: &JsonValue,
    expected: Option<&str>,
) -> Result<(Trace, String), String> {
    let trace: Trace = serde_json::from_value(payload.clone())
        .map_err(|error| format!("trace payload is not a recorded trace: {error}"))?;
    if trace.trace_version != TRACE_VERSION {
        return Err(format!(
            "trace version {} is not supported (want {TRACE_VERSION})",
            trace.trace_version
        ));
    }
    let source_hex = trace
        .source_sha256
        .strip_prefix("sha256:")
        .ok_or_else(|| "trace source_sha256 is not a `sha256:` address".to_string())?;
    if source_hex.len() != 64
        || !source_hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    {
        return Err("trace source_sha256 is not 64 lowercase hex digits".to_string());
    }
    if trace.mode != "config" && trace.mode != "data" {
        return Err(format!(
            "trace mode `{}` is not `config` or `data`",
            trace.mode
        ));
    }
    for (name, value) in [
        ("max_nodes", trace.budget.max_nodes),
        ("max_depth", trace.budget.max_depth),
        ("max_array_len", trace.budget.max_array_len),
        ("max_keys", trace.budget.max_keys),
        ("max_wall_ms", trace.budget.max_wall_ms),
        ("max_value_size", trace.budget.max_value_size),
        ("max_total_value_size", trace.budget.max_total_value_size),
    ] {
        if value == 0 {
            return Err(format!(
                "trace budget `{name}` is zero (want a resolved limit)"
            ));
        }
    }
    if trace.steps.is_empty() {
        return Err("trace has no recorded steps".to_string());
    }
    // The address must cover the received payload exactly. Deserialising
    // first would otherwise ignore unknown members, letting two different
    // JSON documents share one address (a tamper-detection gap).
    let normalised = serde_json::to_value(&trace)
        .map_err(|error| format!("trace payload cannot be normalised: {error}"))?;
    if crate::envelope::canonical_json(&normalised) != crate::envelope::canonical_json(payload) {
        return Err(
            "trace payload is not in canonical recorded form (unknown or normalised fields)"
                .to_string(),
        );
    }
    let hash = trace
        .hash()
        .map_err(|error| format!("cannot address the trace: {error}"))?;
    if let Some(expected) = expected {
        if expected != hash {
            return Err(format!(
                "trace hash {hash} does not match the expected pin {expected}"
            ));
        }
    }
    Ok((trace, hash))
}

/// Deterministic replay: compare the redacted content hash, the
/// diagnostic code lists, and the step traces. A wall-bounded preflight
/// mirrors `eval` (identity-only blobs, no step collection); two
/// canonical materialised step passes then run without a wall deadline
/// and provide the hash, codes, and steps. When `expected` is given,
/// the first hash must equal it (the audit trail's `result` value).
/// Uses the shipped default budget; callers whose audit ran under a
/// different limit pass it to [`replay_with_budget`].
pub fn replay(
    module: &Module,
    expected: Option<&str>,
    override_profile: Option<&str>,
) -> Result<JsonValue, String> {
    replay_with_budget(
        module,
        expected,
        override_profile,
        &crate::Budget::default(),
        false,
    )
}

/// Replay under an explicit budget and resilient mode. `resilient`
/// matches the audited run: `eval` and the audit trail are strict by
/// default, so replay is strict too. The wall-bounded preflight mirrors
/// `eval`'s work; the two canonical step/hash passes have no wall
/// deadline, so a successful first pass cannot turn into a
/// timing-dependent mismatch.
pub fn replay_with_budget(
    module: &Module,
    expected: Option<&str>,
    override_profile: Option<&str>,
    budget: &crate::Budget,
    resilient: bool,
) -> Result<JsonValue, String> {
    replay_with_budget_and_capabilities(
        module,
        expected,
        override_profile,
        budget,
        resilient,
        crate::CapabilitySet::all(),
    )
}

/// L-P35 review M6: replay under an explicit held authority set.
pub fn replay_with_budget_and_capabilities(
    module: &Module,
    expected: Option<&str>,
    override_profile: Option<&str>,
    budget: &crate::Budget,
    resilient: bool,
    capabilities: crate::CapabilitySet,
) -> Result<JsonValue, String> {
    let mut engine = Engine::new();
    engine.capabilities = capabilities;
    engine.profile_override = override_profile.map(str::to_string);
    engine.resilient = resilient;
    engine.budget = *budget;
    // The wall-bounded preflight mirrors `eval` exactly: identity-only
    // blobs, no step collection. Materialising for the canonical passes
    // below would copy every payload per alias and could trip X002 on a
    // document `eval` accepted. It ALWAYS runs (LANG-C-008): a caller that
    // asked for an unlimited wall clock still gets the preflight under the
    // finite canonical budget, so the pass keeps a second line of defence.
    let mut preflight = engine.clone();
    if budget.max_wall_ms == crate::eval::UNLIMITED || budget.max_wall_ms == 0 {
        // LANG-C-008 + C-015: an unlimited caller (the explicit sentinel;
        // 0 would resolve to the default anyway) still gets the preflight
        // under the finite canonical budget.
        preflight.budget = crate::eval::canonical_budget(budget);
    }
    let _preflight = preflight
        .evaluate_with_seeds(module)
        .map_err(|e| e.to_string())?;
    // Canonical audit form: materialise so payload-resident secrets are
    // visible to the redactor, then strip payloads so the identity does
    // not depend on the flag the audited run used. The probe skips
    // per-alias payload accounting; count/size limits still bind so an
    // untrusted document fails fast instead of exhausting memory. These
    // passes run under the finite canonical wall budget (LANG-C-008): they
    // cannot inherit a caller's tighter clock, and they never run without
    // one.
    engine.budget = crate::eval::canonical_budget(&engine.budget);
    engine.materialise_blobs = true;
    engine.taint_probe = true;
    let (first, first_diags, first_steps, first_seeds) = engine
        .evaluate_with_steps_and_seeds(module)
        .map_err(|e| e.to_string())?;
    // Hash the first canonical tree before the second pass so only one
    // materialised tree is live at a time.
    let profile = crate::secret::SecretProfile::for_engine(module, &engine, &first_seeds);
    let first_hash = crate::provenance::content_hash(&crate::convert::strip_blob_payloads(
        crate::convert::redact_value(&profile, &first).as_value(),
    ));
    let first_codes: Vec<String> = first_diags.iter().map(|d| d.code.clone()).collect();
    let first_steps_digest = steps_digest(&first_steps);
    let first_steps_len = first_steps.len();
    drop(first_steps);
    drop(first_diags);
    drop(first);

    let (second, second_diags, second_steps, second_seeds) = engine
        .evaluate_with_steps_and_seeds(module)
        .map_err(|e| e.to_string())?;
    let second_profile = crate::secret::SecretProfile::for_engine(module, &engine, &second_seeds);
    let second_hash = crate::provenance::content_hash(&crate::convert::strip_blob_payloads(
        crate::convert::redact_value(&second_profile, &second).as_value(),
    ));
    let second_codes: Vec<String> = second_diags.iter().map(|d| d.code.clone()).collect();
    let steps_match = first_steps_digest == steps_digest(&second_steps);
    drop(second_steps);
    drop(second_diags);
    drop(second);
    let expected_ok = expected.is_none_or(|text| text == first_hash);
    let ok = first_hash == second_hash && first_codes == second_codes && steps_match && expected_ok;

    Ok(json!({
        "ok": ok,
        "hash": first_hash,
        "second_hash": second_hash,
        "codes": first_codes,
        "steps": first_steps_len,
        "steps_match": steps_match,
        "expected": expected,
        "expected_match": expected_ok,
    }))
}

/// Digest of a step array, so two passes can be compared without
/// retaining both rendered vectors.
fn steps_digest(steps: &[StepEvent]) -> [u8; 32] {
    let bytes = serde_json::to_vec(steps).unwrap_or_default();
    *blake3::hash(&bytes).as_bytes()
}

/// Evaluation inputs for reduction, so a minimized case is produced
/// under the same mode, parse options, profile, and limits as the run
/// it explains. `Default` is the strict shipped profile.
#[derive(Clone, Copy, Default)]
pub struct DebugOptions<'a> {
    pub resilient: bool,
    pub allow_parent_escapes: bool,
    pub profile: Option<&'a str>,
    pub budget: Option<&'a crate::Budget>,
    /// L-P35 review M6: the caller's held authorities. `None` keeps the
    /// historical full-authority behavior for existing embedders; the
    /// CLI passes its `--capability` set.
    pub capabilities: Option<crate::CapabilitySet>,
}

/// Reduce a failing document by deleting lines while the target
/// diagnostic code survives. Deterministic (top-down, first productive
/// deletion wins), bounded by `max_attempts` parse/evaluate cycles.
/// The reduced source is always a subsequence of the original lines.
pub fn reduce(source: &str, target_code: &str, max_attempts: usize) -> (String, usize) {
    reduce_with(source, target_code, max_attempts, None)
}

/// File-aware reduction: `file_ctx` enables include resolution so a
/// target code that lives in an included file is reproducible.
pub fn reduce_with(
    source: &str,
    target_code: &str,
    max_attempts: usize,
    file_ctx: Option<&std::path::Path>,
) -> (String, usize) {
    reduce_with_options(
        source,
        target_code,
        max_attempts,
        file_ctx,
        DebugOptions::default(),
    )
}

/// File-aware reduction under explicit evaluation inputs.
pub fn reduce_with_options(
    source: &str,
    target_code: &str,
    max_attempts: usize,
    file_ctx: Option<&std::path::Path>,
    options: DebugOptions<'_>,
) -> (String, usize) {
    let protected = secret_call_lines(source);
    // Keep the protected flag attached to the line itself: line
    // numbers shift as lines are removed, so an index set would drift.
    let mut lines: Vec<(String, bool)> = source
        .split('\n')
        .enumerate()
        .map(|(index, line)| {
            let keep = protected.contains(&((index + 1) as u32));
            (line.to_string(), keep)
        })
        .collect();
    let mut attempts = 0usize;
    let mut progressed = true;
    while progressed && attempts < max_attempts && lines.len() > 1 {
        progressed = false;
        let mut index = 0usize;
        while index < lines.len() {
            // Never delete a line that participates in a secret call:
            // removing the use would strand its literal outside any
            // redactable context (a leak in the exported bundle).
            if lines[index].1 {
                index += 1;
                continue;
            }
            if attempts >= max_attempts {
                break;
            }
            let mut trial = lines.clone();
            trial.remove(index);
            let candidate = trial
                .iter()
                .map(|(line, _)| line.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            attempts += 1;
            if still_fails(&candidate, target_code, file_ctx, options) {
                lines = trial;
                progressed = true;
            } else {
                index += 1;
            }
        }
    }
    (
        lines
            .iter()
            .map(|(line, _)| line.as_str())
            .collect::<Vec<_>>()
            .join("\n"),
        attempts,
    )
}

/// Whether `text` still produces `target_code` through the shipped
/// parse/evaluate path (parse diagnostics and terminal error codes
/// included).
fn still_fails(
    text: &str,
    target_code: &str,
    file_ctx: Option<&std::path::Path>,
    options: DebugOptions<'_>,
) -> bool {
    let parse_options = crate::ParseOptions {
        // String-based reduction stays hermetic: includes resolve only
        // when a file context was supplied.
        enable_includes: file_ctx.is_some(),
        allow_parent_escapes: options.allow_parent_escapes,
        resilient: options.resilient,
        ..Default::default()
    };
    let parsed = match file_ctx {
        Some(path) => crate::parse_text_recovering_with_file(
            text,
            &path.to_string_lossy(),
            parse_options,
            path,
        ),
        None => crate::parse_recovering(text, "reduce", parse_options),
    };
    let (module, parse_diags) = parsed;
    if parse_diags.iter().any(|d| d.code == target_code) {
        return true;
    }
    // The shipped CLI never evaluates a module with parse errors (in
    // either mode; resilient heals warnings, not syntax errors), so a
    // runtime code cannot be "present" through the real path.
    if parse_diags
        .iter()
        .any(|d| d.severity == crate::diag::Severity::Error)
    {
        return false;
    }
    let mut engine = Engine::new();
    engine.resilient = options.resilient;
    engine.profile_override = options.profile.map(str::to_string);
    if let Some(capabilities) = options.capabilities {
        engine.capabilities = capabilities;
    }
    if let Some(budget) = options.budget {
        engine.budget = *budget;
    }
    // Reduction must not depend on machine load: candidates run without
    // a wall deadline (count/size limits still bind), except when the
    // wall-clock code itself is the target.
    if target_code != "X002" {
        // Candidates run under the canonical finite clock (LANG-C-008).
        engine.budget = crate::eval::canonical_budget(&engine.budget);
    }
    match engine.evaluate(&module) {
        Ok((_, diagnostics)) => diagnostics.iter().any(|d| d.code == target_code),
        // Strict validation surfaces its diagnostics inside the error;
        // the target may be any of them, not only the wrapper code.
        Err(EvalError::ValidationFailed { diagnostics }) => {
            diagnostics.iter().any(|d| d.code == target_code)
        }
        Err(error) => error.code() == target_code,
    }
}

/// Minimal-failing-case export: the reduced source plus the metadata a
/// regression needs (target code, attempts, sizes). Authored
/// `secret("…")` literals are redacted in the exported text: the bundle
/// is display data, never a secret carrier.
pub fn minimal_case(source: &str, target_code: &str, max_attempts: usize) -> JsonValue {
    minimal_case_with(source, target_code, max_attempts, None)
}

/// File-aware minimal case (includes resolve, so included targets are
/// reproducible).
pub fn minimal_case_with(
    source: &str,
    target_code: &str,
    max_attempts: usize,
    file_ctx: Option<&std::path::Path>,
) -> JsonValue {
    minimal_case_with_options(
        source,
        target_code,
        max_attempts,
        file_ctx,
        DebugOptions::default(),
    )
}

/// File-aware minimal case under explicit evaluation inputs.
pub fn minimal_case_with_options(
    source: &str,
    target_code: &str,
    max_attempts: usize,
    file_ctx: Option<&std::path::Path>,
    options: DebugOptions<'_>,
) -> JsonValue {
    let (reduced, attempts) =
        reduce_with_options(source, target_code, max_attempts, file_ctx, options);
    let target_present = still_fails(source, target_code, file_ctx, options);
    // Seeds cover values the source-level locator scan cannot see:
    // environment reads, computed interpolations, and multi-line
    // dedenting. The evaluator runs under the same options as the run
    // being explained.
    let seeds = bundle_seeds(source, file_ctx, options);
    let reduced = redact_secret_literals(&reduced, &seeds.0, &seeds.1, seeds.2);
    // Measure the delivered text, after redaction can change its size.
    let reduced_bytes = reduced.len();
    // Environment variable names the document reads, sorted. Values
    // never enter the bundle: the reduced source already carries the
    // same `env("NAME", ...)` references, so reproduction needs the
    // host to supply them, and naming them leaks nothing new.
    let env = env_names(source, file_ctx, options);
    let mut effective_budget = options.budget.copied().unwrap_or_default();
    // Candidates run without a wall deadline unless the wall timeout
    // itself is the target (X002), so the report shows the limit the
    // reducer actually enforced.
    if target_code != "X002" {
        effective_budget = crate::eval::canonical_budget(&effective_budget);
    }
    json!({
        "target_code": target_code,
        "target_present": target_present,
        "attempts": attempts,
        "original_bytes": source.len(),
        "reduced_bytes": reduced_bytes,
        "reduced": reduced,
        "env": env,
        "budget": budget_json(&effective_budget),
    })
}

/// JSON view of the effective budget so a reduced case can be replayed
/// under exactly the limits that produced it.
fn budget_json(budget: &crate::Budget) -> JsonValue {
    json!({
        "max_nodes": budget.max_nodes,
        "max_depth": budget.max_depth,
        "max_array_len": budget.max_array_len,
        "max_keys": budget.max_keys,
        "max_wall_ms": budget.max_wall_ms,
        "max_value_size": budget.max_value_size,
        "max_total_value_size": budget.max_total_value_size,
    })
}

/// Environment variable names referenced by the document, sorted and
/// deduplicated. Only names: no host value is read.
fn env_names(
    source: &str,
    file_ctx: Option<&std::path::Path>,
    options: DebugOptions<'_>,
) -> Vec<String> {
    let parse_options = crate::ParseOptions {
        enable_includes: file_ctx.is_some(),
        allow_parent_escapes: options.allow_parent_escapes,
        resilient: options.resilient,
        ..Default::default()
    };
    let (module, _) = match file_ctx {
        Some(path) => crate::parse_text_recovering_with_file(
            source,
            &path.to_string_lossy(),
            parse_options,
            path,
        ),
        None => crate::parse_recovering(source, "minimize", parse_options),
    };
    let mut names: Vec<String> = module
        .arena
        .iter()
        .filter_map(|node| match node {
            crate::ir::Node::Env { name, .. } => Some(name.clone()),
            _ => None,
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Runtime secret seeds for a reduction bundle. Evaluation uses the
/// caller's options (profile, parse flags, limits) with no wall
/// deadline; seeds are collected during the walk, so a hard error keeps
/// the material text discovered so far. A document with no secret,
/// environment, or profile input skips the walk entirely.
fn bundle_seeds(
    source: &str,
    file_ctx: Option<&std::path::Path>,
    options: DebugOptions<'_>,
) -> (
    crate::secret::SecretRedactor,
    crate::secret::SecretRedactor,
    bool,
) {
    let parse_options = crate::ParseOptions {
        enable_includes: file_ctx.is_some(),
        allow_parent_escapes: options.allow_parent_escapes,
        resilient: options.resilient,
        ..Default::default()
    };
    let (module, _) = match file_ctx {
        Some(path) => crate::parse_text_recovering_with_file(
            source,
            &path.to_string_lossy(),
            parse_options,
            path,
        ),
        None => crate::parse_recovering(source, "minimize", parse_options),
    };
    if !module_is_material(&module) {
        return (
            crate::secret::SecretRedactor::new(),
            crate::secret::SecretRedactor::new(),
            false,
        );
    }
    let mut engine = Engine::new();
    // Seeds are a value snapshot, not a verdict: evaluate resiliently so
    // a strict validation failure still yields the material strings the
    // bundle must redact. Seeds are written during the walk, so a hard
    // error keeps what was discovered.
    engine.resilient = true;
    engine.profile_override = options.profile.map(str::to_string);
    if let Some(capabilities) = options.capabilities {
        engine.capabilities = capabilities;
    }
    if let Some(budget) = options.budget {
        engine.budget = *budget;
    }
    engine.budget = crate::eval::canonical_budget(&engine.budget);
    let (outcome, mut seeds) = engine.evaluate_collecting_seeds(&module);
    // A hard error can stop the walk before later secret nodes; the
    // bundle then fails closed by redacting every string literal.
    let has_secret = module
        .arena
        .iter()
        .any(|node| matches!(node, crate::ir::Node::Secret { .. }));
    let fail_closed = outcome.is_err() && has_secret;
    // Profile-authored literals at material paths are known secrets
    // even when their node value is path-material only.
    let profile = crate::secret::SecretProfile::with_context(
        &module,
        options.profile,
        Some(&engine.env),
        Some(&seeds),
    );
    seeds.merge(profile.literals());
    // Exact matching at any length is separate from the substring set:
    // a short value must match a whole token, never spread through
    // unrelated prose.
    let exact = profile.exact_literals().clone();
    (seeds, exact, fail_closed)
}

fn module_is_material(module: &Module) -> bool {
    !module.profiles.is_empty()
        || module.arena.iter().any(|node| {
            matches!(
                node,
                crate::ir::Node::Secret { .. } | crate::ir::Node::Env { .. }
            )
        })
}

/// Replace secret-bearing string literals in exported source with a
/// fixed marker. Two passes:
///
/// 1. **Semantic** (recovering parse): every string literal that feeds a
///    `secret(...)` locator — including through a `let`/table binding —
///    is replaced by its source span.
/// 2. **Lexical fallback** (unparseable source): the lexer stream finds
///    `secret` followed by parentheses and a string token, handling
///    whitespace, nested parentheses, triple-quoted strings, and
///    unterminated strings.
///
/// `secret.env(NAME)` names are not material and pass through.
///
/// 3. **Duplicates** (value pass): any other string token whose decoded
///    value equals a known secret value (authored locator or evaluator
///    seed, including env/computed/interpolated values) is replaced
///    too, and any comment containing one is redacted wholesale. A
///    base64 or hex encoding of a known value counts as a duplicate.
fn redact_secret_literals(
    source: &str,
    seeds: &crate::secret::SecretRedactor,
    exact: &crate::secret::SecretRedactor,
    fail_closed: bool,
) -> String {
    // Line breaks between `secret` and `(` are rejected by the parser
    // but still denote a call for display purposes. Normalize the gap
    // in place (newlines → spaces) so a recovering parse sees the call
    // and every span maps 1:1 back to the original bytes.
    let normalized = normalize_secret_gaps(source);
    let line_starts = line_byte_starts(&normalized);
    let offsets = |span: &crate::diag::Span| span_offsets_with(&line_starts, &normalized, span);
    let mut spans = semantic_secret_spans(&normalized);
    // The lexical pass also covers malformed calls and locators the
    // parser cannot resolve. Overlaps are unioned below.
    spans.extend(lexical_secret_spans(&normalized));
    if spans.is_empty() && seeds.is_empty() && exact.is_empty() && !fail_closed {
        return source.to_string();
    }
    let mut ranges: Vec<(usize, usize)> = spans.iter().filter_map(offsets).collect();
    ranges.sort_unstable();
    // Coalesce overlapping/adjacent ranges (an interpolated string
    // contains its literal parts; replacing both with stale offsets
    // would corrupt the text and can split a UTF-8 boundary).
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (start, end) in ranges {
        if start >= end || end > source.len() {
            continue;
        }
        if !source.is_char_boundary(start) || !source.is_char_boundary(end) {
            continue;
        }
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let lexed = crate::parser::Lexer::new(&normalized).tokenize();
    let env_names = env_name_span_keys(&lexed.tokens);
    let structural = structural_span_keys(&lexed.tokens);
    // Authored locator values (decoded token text).
    let mut authored = crate::secret::SecretRedactor::new();
    for token in &lexed.tokens {
        if !is_string_token(token) {
            continue;
        }
        let Some((start, end)) = offsets(&token_span(token)) else {
            continue;
        };
        if merged.iter().any(|&(s, e)| start >= s && end <= e) {
            authored.insert(decoded_token_text(token).unwrap_or_else(|| token.text.clone()));
        }
    }
    // Duplicates of a known value elsewhere in the document (a blob
    // payload, a copy, an echo) leak just as badly as the locator.
    let mut extras: Vec<(usize, usize)> = Vec::new();
    for token in &lexed.tokens {
        if !is_string_token(token) {
            continue;
        }
        let Some((start, end)) = offsets(&token_span(token)) else {
            continue;
        };
        if merged.iter().any(|&(s, e)| start >= s && end <= e) {
            continue;
        }
        if env_names.contains(&token_key(token)) || structural.contains(&token_key(token)) {
            continue;
        }
        if fail_closed {
            extras.push((start, end));
            continue;
        }
        let matched = if token.text.contains("${") {
            // An interpolation keeps `${…}` in the token text; the
            // resolved value is unavailable, so fail closed on a known
            // substring of four bytes or more. An exact whole token
            // also counts, and the literal parts alone are tested so a
            // secret split across an interpolation is caught.
            let elided = strip_interpolation_exprs(&token.text);
            authored.contains_exact(&token.text)
                || exact.contains_exact(&token.text)
                || authored
                    .redact_text_min(&token.text, MIN_SUBSTRING_SEED)
                    .is_some()
                || seeds
                    .redact_text_min(&token.text, MIN_SUBSTRING_SEED)
                    .is_some()
                || authored
                    .redact_text_min(&elided, MIN_SUBSTRING_SEED)
                    .is_some()
                || seeds.redact_text_min(&elided, MIN_SUBSTRING_SEED).is_some()
                || exact.contains_exact(&elided)
        } else {
            match decoded_token_text(token) {
                Some(value) => {
                    // Exact (whole-token) duplicates catch the common
                    // copy; a substring match catches a secret embedded
                    // in surrounding text. Values shorter than four
                    // bytes stay exact-only so a tiny secret cannot
                    // redact unrelated text everywhere.
                    value_is_known(&value, &authored, seeds)
                        || exact.contains_exact(&value)
                        || authored.contains_substring(&value, MIN_SUBSTRING_SEED)
                        || seeds.contains_substring(&value, MIN_SUBSTRING_SEED)
                }
                None => false,
            }
        };
        if matched {
            extras.push((start, end));
        }
    }
    // A healed quote can split `"x"secret"y"` into string and
    // identifier tokens. A run of adjacent string tokens (no structural
    // punctuation between them) reconstructs the original text from its
    // literal parts; redact the whole run on a hit. Valid constructs
    // (`"a", "b"`, `"a" + "b"`, `f("a", "b")`) are excluded by the
    // punctuation test.
    let string_tokens: Vec<&crate::parser::Token> = lexed
        .tokens
        .iter()
        .filter(|token| is_string_token(token))
        .collect();
    let structural = |between: &str| {
        between.bytes().any(|byte| {
            matches!(
                byte,
                b',' | b')'
                    | b'('
                    | b'{'
                    | b'}'
                    | b'['
                    | b']'
                    | b';'
                    | b'='
                    | b'+'
                    | b':'
                    | b'|'
                    | b'&'
            )
        })
    };
    let is_joiner = |byte: u8| {
        !byte.is_ascii_whitespace()
            && !matches!(
                byte,
                b',' | b')'
                    | b']'
                    | b'}'
                    | b'('
                    | b'['
                    | b'{'
                    | b'+'
                    | b';'
                    | b'='
                    | b':'
                    | b'|'
                    | b'&'
            )
    };
    let mut index = 0usize;
    while index + 1 < string_tokens.len() {
        let mut end_index = index;
        while end_index + 1 < string_tokens.len() {
            let first = string_tokens[end_index];
            let second = string_tokens[end_index + 1];
            if second.line.saturating_sub(first.line) > 1 {
                break;
            }
            let (Some((_, first_end)), Some((second_start, _))) =
                (offsets(&token_span(first)), offsets(&token_span(second)))
            else {
                break;
            };
            if second_start < first_end || second_start > normalized.len() {
                break;
            }
            if structural(&normalized[first_end..second_start]) {
                break;
            }
            end_index += 1;
        }
        if end_index == index {
            index += 1;
            continue;
        }
        let (Some((start, first_end)), Some((second_start, end))) = (
            offsets(&token_span(string_tokens[index])),
            offsets(&token_span(string_tokens[end_index])),
        ) else {
            index = end_index + 1;
            continue;
        };
        if end <= start || end > normalized.len() || second_start < first_end {
            index = end_index + 1;
            continue;
        }
        let mut joined = String::new();
        for token in &string_tokens[index..=end_index] {
            if let Some(text) = decoded_token_text(token) {
                joined.push_str(&text);
            }
        }
        let mut hit = authored.contains_exact(&joined)
            || exact.contains_exact(&joined)
            || authored
                .redact_text_min(&joined, MIN_SUBSTRING_SEED)
                .is_some()
            || seeds.redact_text_min(&joined, MIN_SUBSTRING_SEED).is_some();
        if !hit && end_index == index + 1 {
            // Two adjacent literal islands with identifier bytes
            // between them: the slice itself also carries the value.
            let after_first = normalized.as_bytes().get(first_end).copied();
            let before_second = normalized
                .as_bytes()
                .get(second_start.saturating_sub(1))
                .copied();
            if after_first.is_some_and(is_joiner) && before_second.is_some_and(is_joiner) {
                let slice = &normalized[start..end];
                hit = authored
                    .redact_text_min(slice, MIN_SUBSTRING_SEED)
                    .is_some()
                    || seeds.redact_text_min(slice, MIN_SUBSTRING_SEED).is_some()
                    || exact
                        .values_snapshot()
                        .iter()
                        .any(|value| !value.is_empty() && slice.contains(value));
            }
        }
        if hit {
            extras.push((start, end));
        }
        index = end_index + 1;
    }
    // Bare-token runs: an invalid document can carry the secret as an
    // identifier or operator run (`token = sk_live_…`), which the
    // string-token passes never visit. Join adjacent tokens (no
    // whitespace between them) and redact a run that carries a known
    // value.
    let mut runs: Vec<(usize, usize, String)> = Vec::new();
    let mut current: Option<(usize, usize, String)> = None;
    for token in &lexed.tokens {
        let synthetic = matches!(
            token.kind,
            crate::parser::TokenKind::Newline
                | crate::parser::TokenKind::Indent
                | crate::parser::TokenKind::Dedent
                | crate::parser::TokenKind::Eof
        );
        if is_string_token(token) || synthetic {
            if let Some(run) = current.take() {
                runs.push(run);
            }
            continue;
        }
        let Some((start, end)) = offsets(&token_span(token)) else {
            if let Some(run) = current.take() {
                runs.push(run);
            }
            continue;
        };
        match current.as_mut() {
            Some((_, previous_end, text)) if *previous_end == start => {
                text.push_str(&token.text);
                *previous_end = end;
            }
            _ => {
                if let Some(run) = current.take() {
                    runs.push(run);
                }
                current = Some((start, end, token.text.clone()));
            }
        }
    }
    if let Some(run) = current {
        runs.push(run);
    }
    for (start, end, text) in runs {
        let hit = authored.contains_exact(&text)
            || exact.contains_exact(&text)
            || authored
                .redact_text_min(&text, MIN_SUBSTRING_SEED)
                .is_some()
            || seeds.redact_text_min(&text, MIN_SUBSTRING_SEED).is_some();
        if hit {
            extras.push((start, end));
        }
    }
    // Comments are non-semantic: redact the whole comment when it
    // contains a known value (substring match is the fail-closed rule).
    // Lex the original text: `normalized` blanks comment bytes so the
    // recovering parser sees no comment at all.
    let comment_lex = crate::parser::Lexer::new(source).tokenize();
    let source_starts = line_byte_starts(source);
    let mut comment_ranges: Vec<(usize, usize)> = Vec::new();
    for (_, span) in &comment_lex.comments {
        let Some((start, end)) = span_offsets_with(&source_starts, source, span) else {
            continue;
        };
        let text = &source[start..end];
        // Comments are display prose: every occurrence counts, at any
        // length (spec/debug.md §6). Document data stays length-gated.
        let authored_hit = authored.redact_text(text).is_some();
        if fail_closed || authored_hit || seeds.redact_text(text).is_some() {
            comment_ranges.push((start, end));
        }
    }
    // A string token that ends at a `${` opener means the lexer split
    // a malformed interpolation: the interior is tokenized as ordinary
    // identifiers, so the token passes cannot see it. When the
    // outer-string-to-closing-brace slice carries a known value, redact
    // the whole slice as string content.
    let mut malformed_spans: Vec<(usize, usize)> = Vec::new();
    for (index, token) in lexed.tokens.iter().enumerate() {
        if !is_string_token(token) || !token.text.ends_with("${") {
            continue;
        }
        let Some((start, _)) = offsets(&token_span(token)) else {
            continue;
        };
        for next in &lexed.tokens[index + 1..] {
            if next.line != token.line {
                break;
            }
            if next.text.contains('}') {
                // The closer can live inside the next string token
                // (`"}y"`), so take the whole token.
                if let Some((_, end)) = offsets(&token_span(next)) {
                    let slice = &normalized[start..end];
                    let hit = authored
                        .redact_text_min(slice, MIN_SUBSTRING_SEED)
                        .is_some()
                        || seeds.redact_text_min(slice, MIN_SUBSTRING_SEED).is_some()
                        || exact
                            .values_snapshot()
                            .iter()
                            .any(|value| !value.is_empty() && slice.contains(value));
                    if hit {
                        malformed_spans.push((start, end));
                    }
                }
                break;
            }
        }
    }
    let mut all: Vec<(usize, usize)> = merged
        .iter()
        .copied()
        .chain(extras)
        .chain(comment_ranges)
        .chain(malformed_spans)
        .collect();
    all.sort_unstable();
    let mut coalesced: Vec<(usize, usize)> = Vec::new();
    for (start, end) in all {
        match coalesced.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => coalesced.push((start, end)),
        }
    }
    // A healed or malformed token stream can leave data bytes between
    // tokens (a nested quote inside an interpolation is one example),
    // so a token-span pass is not a complete sweep. Block every token:
    // only true inter-token gaps are swept, so a secret that collides
    // with an identifier or keyword cannot rewrite code. Gaps are not
    // code, so both the four-byte substring sweep and an exact
    // occurrence pass (quoted marker, any length) apply there.
    let token_ranges: Vec<(usize, usize)> = lexed
        .tokens
        .iter()
        .filter_map(|token| offsets(&token_span(token)))
        .collect();
    let mut blocked: Vec<(usize, usize)> = coalesced.clone();
    blocked.extend(token_ranges);
    // Comments are handled by their own pass; the gap sweep must not
    // rewrite them.
    blocked.extend(
        comment_lex
            .comments
            .iter()
            .filter_map(|(_, span)| span_offsets_with(&source_starts, source, span)),
    );
    blocked.sort_unstable();
    let mut merged_blocked: Vec<(usize, usize)> = Vec::new();
    for (start, end) in blocked {
        match merged_blocked.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged_blocked.push((start, end)),
        }
    }
    let mut edits: Vec<(usize, usize, String)> = coalesced
        .iter()
        .map(|(start, end)| {
            let replacement = if source[*start..].starts_with('#') {
                "# ***SECRET***".to_string()
            } else {
                "\"***SECRET***\"".to_string()
            };
            (*start, *end, replacement)
        })
        .collect();
    let sweep = |gap: &str| -> String {
        let mut swept = gap.to_string();
        if let Some(text) = authored.redact_text_min(&swept, MIN_SUBSTRING_SEED) {
            swept = text;
        }
        if let Some(text) = seeds.redact_text_min(&swept, MIN_SUBSTRING_SEED) {
            swept = text;
        }
        // A short value can only survive in a malformed gap, where the
        // lexer produced no token for it. Replace whole occurrences
        // with a quoted marker so the surrounding string stays
        // well-formed. Longest value first, so a shorter value cannot
        // split a longer one.
        let mut exact_values = exact.values_snapshot();
        exact_values.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        for value in exact_values {
            if !value.is_empty() && swept.contains(&value) {
                swept = swept.replace(&value, &format!("\"{}\"", crate::secret::MARKER));
            }
        }
        swept
    };
    let mut cursor = 0usize;
    for (start, end) in merged_blocked {
        if start > cursor {
            let gap = &source[cursor..start];
            let swept = sweep(gap);
            if swept != gap {
                edits.push((cursor, start, swept));
            }
        }
        cursor = cursor.max(end);
    }
    if cursor < source.len() {
        let gap = &source[cursor..];
        let swept = sweep(gap);
        if swept != gap {
            edits.push((cursor, source.len(), swept));
        }
    }
    edits.sort_unstable_by_key(|edit| edit.0);
    let mut out = String::with_capacity(source.len());
    let mut last = 0usize;
    for (start, end, replacement) in edits {
        if start < last {
            continue;
        }
        out.push_str(&source[last..start]);
        out.push_str(&replacement);
        last = end;
    }
    out.push_str(&source[last..]);
    out
}

/// True when a decoded token value is a known secret, exactly or via a
/// base64/hex encoding of one.
fn value_is_known(
    value: &str,
    authored: &crate::secret::SecretRedactor,
    seeds: &crate::secret::SecretRedactor,
) -> bool {
    if authored.contains_exact(value) || seeds.contains_exact(value) {
        return true;
    }
    if let Some(decoded) = decode_base64(value) {
        if authored.contains_exact(&decoded) || seeds.contains_exact(&decoded) {
            return true;
        }
    }
    if let Some(decoded) = decode_hex(value) {
        if authored.contains_exact(&decoded) || seeds.contains_exact(&decoded) {
            return true;
        }
    }
    false
}

fn decode_base64(value: &str) -> Option<String> {
    use base64::Engine as _;
    let compact: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let engines = [
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
    ];
    for engine in engines {
        if let Ok(bytes) = engine.decode(&compact) {
            if let Ok(text) = String::from_utf8(bytes) {
                return Some(text);
            }
        }
    }
    None
}

fn decode_hex(value: &str) -> Option<String> {
    let compact: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect::<String>()
        .trim_start_matches("0x")
        .to_string();
    let chars: Vec<char> = compact.chars().collect();
    if chars.len() < 2 || !chars.len().is_multiple_of(2) {
        return None;
    }
    let mut bytes = Vec::with_capacity(chars.len() / 2);
    for pair in chars.as_chunks::<2>().0 {
        let digit = |c: char| c.to_digit(16).map(|d| d as u8);
        bytes.push(digit(pair[0])? * 16 + digit(pair[1])?);
    }
    String::from_utf8(bytes).ok()
}

/// Span key of a lexer token.
fn token_key(token: &crate::parser::Token) -> (u32, u32, u32, u32) {
    (token.line, token.col, token.end_line, token.end_col)
}

/// Keys of the first string argument of every `secret.env("NAME")`
/// call: canonical env names are not material and stay readable.
fn env_name_span_keys(
    tokens: &[crate::parser::Token],
) -> std::collections::HashSet<(u32, u32, u32, u32)> {
    let mut out = std::collections::HashSet::new();
    for index in 0..tokens.len() {
        if !is_secret_token(tokens, index) {
            continue;
        }
        let line = tokens[index].line;
        let mut probe = index + 1;
        // Strict same-line shape: `secret` `.` `env` `(` [`(`…] STRING.
        // A loose lookahead could cross a line and exempt a later call.
        let expect = |probe: usize, text: &str| {
            tokens
                .get(probe)
                .is_some_and(|token| token.line == line && token.text == text)
        };
        if !expect(probe, ".") {
            continue;
        }
        probe += 1;
        if !expect(probe, "env") {
            continue;
        }
        probe += 1;
        if !expect(probe, "(") {
            continue;
        }
        probe += 1;
        while expect(probe, "(") {
            probe += 1;
        }
        if let Some(token) = tokens.get(probe) {
            if token.line == line && is_string_token(token) && is_env_name(&token.text) {
                out.insert(token_key(token));
            }
        }
    }
    out
}

/// A canonical environment name: identifier shape. Anything else in
/// `secret.env(...)` is not trustworthy and stays redactable.
fn is_env_name(text: &str) -> bool {
    let mut chars = text.chars();
    chars
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Tokens whose text is document structure rather than data: `include`
/// targets, profile names, the active-profile selector, and the path
/// arguments of `@patch`/`@remove`/`@rename`. A minimal case must keep
/// them readable, or the bundle can no longer resolve includes, select
/// the profile, or apply its patches. Each shape must start a line and
/// close on that same line; an incomplete shape is not trusted, so
/// fail-closed still redacts it.
fn structural_span_keys(
    tokens: &[crate::parser::Token],
) -> std::collections::HashSet<(u32, u32, u32, u32)> {
    // Bracket depth at each token. Structural keywords and directives
    // are document-level; a table field that happens to be named
    // `active_profile` (or a nested `include = "…"`) is data, not
    // structure. String tokens never change the depth.
    let mut depth_at: Vec<usize> = Vec::with_capacity(tokens.len());
    let mut depth = 0usize;
    for token in tokens {
        depth_at.push(depth);
        if is_string_token(token) {
            continue;
        }
        match token.text.as_str() {
            "{" | "[" | "(" => depth += 1,
            "}" | "]" | ")" => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    // First non-synthetic token of each source line. Indent/Dedent sit
    // on the same line as the token they precede, so a naive
    // "previous token's line" test misses a header or statement after
    // a dedented block.
    let mut first_on_line = vec![false; tokens.len()];
    let mut previous_line = u32::MAX;
    for (index, token) in tokens.iter().enumerate() {
        if matches!(
            token.kind,
            crate::parser::TokenKind::Newline
                | crate::parser::TokenKind::Indent
                | crate::parser::TokenKind::Dedent
                | crate::parser::TokenKind::Eof
        ) {
            continue;
        }
        if token.line != previous_line {
            first_on_line[index] = true;
            previous_line = token.line;
        }
    }
    let mut out = std::collections::HashSet::new();
    // After a `[table]` or `[[array]]` header, a line such as
    // `active_profile = "…"` is a field of that table until a root
    // declaration ends the header body (spec/grammar.md §2.0). The
    // header scope follows the enclosing block, so a Dedent out of it
    // clears the scope.
    let mut block_depth = 0usize;
    let mut header_depth: Option<usize> = None;
    for index in 0..tokens.len() {
        match tokens[index].kind {
            crate::parser::TokenKind::Indent => {
                block_depth += 1;
                continue;
            }
            crate::parser::TokenKind::Dedent => {
                block_depth = block_depth.saturating_sub(1);
                if header_depth.is_some_and(|depth| block_depth < depth) {
                    header_depth = None;
                }
                continue;
            }
            crate::parser::TokenKind::Newline | crate::parser::TokenKind::Eof => continue,
            _ => {}
        }
        let line = tokens[index].line;
        if !first_on_line[index] || depth_at.get(index).copied().unwrap_or(0) != 0 {
            continue;
        }
        if !is_string_token(&tokens[index]) && tokens[index].text == "[" && block_depth == 0 {
            let closes = tokens[index + 1..]
                .iter()
                .take_while(|token| token.line == line)
                .any(|token| !is_string_token(token) && token.text == "]");
            if closes {
                header_depth = Some(block_depth);
            }
            continue;
        }
        // A quoted key (`"active_profile" = …`) is data, never the
        // keyword.
        if is_string_token(&tokens[index]) {
            continue;
        }
        let same_line = |at: usize| tokens.get(at).is_some_and(|token| token.line == line);
        let next_string = |at: usize| {
            tokens.get(at).filter(|token| {
                token.line == line && is_string_token(token) && !token.text.contains("${")
            })
        };
        let text = tokens[index].text.as_str();
        // Root declarations end a header body, but only genuine
        // statements: `include = 1` and `profile: 1` are ordinary keys
        // (spec/grammar.md §2.7/§2.9). Indented lines are inside a
        // block, never root.
        let root_statement = block_depth == 0
            && (text == "let"
                || text == "@"
                || (matches!(text, "include" | "profile") && next_string(index + 1).is_some()));
        if root_statement {
            header_depth = None;
        }
        let after_header = header_depth.is_some();
        let at_root = !after_header && block_depth == 0;
        match text {
            "include" | "profile" if at_root => {
                if let Some(token) = next_string(index + 1) {
                    out.insert(token_key(token));
                }
            }
            "active_profile" if at_root => {
                if same_line(index + 1) && tokens[index + 1].text == "=" {
                    if let Some(token) = next_string(index + 2) {
                        out.insert(token_key(token));
                    }
                }
            }
            "@" => {
                let directive = tokens[index + 1].text.as_str();
                let is_directive =
                    same_line(index + 1) && matches!(directive, "patch" | "remove" | "rename");
                if !is_directive || !same_line(index + 2) || tokens[index + 2].text != "(" {
                    continue;
                }
                // Find the matching close on this line first: an
                // unclosed directive is malformed and exempts nothing.
                // String tokens never count as punctuation: a value
                // such as `"("` must not change the nesting.
                let mut probe = index + 3;
                let mut depth = 1usize;
                let mut close = None;
                while let Some(token) = tokens.get(probe) {
                    if token.line != line {
                        break;
                    }
                    if !is_string_token(token) {
                        match token.text.as_str() {
                            "(" => depth += 1,
                            ")" => {
                                depth = depth.saturating_sub(1);
                                if depth == 0 {
                                    close = Some(probe);
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    probe += 1;
                }
                let Some(close) = close else {
                    continue;
                };
                // Only path arguments are structure: the path of
                // `@patch`/`@remove`, the source and target of
                // `@rename`. A value argument is data and goes through
                // the normal redaction passes. A path must be a single
                // bare string token; an expression that builds one from
                // several tokens is not trusted, so none of its parts
                // are exempt.
                let path_args = if directive == "rename" { 2 } else { 1 };
                let mut depth = 1usize;
                let mut argument = 0usize;
                let mut tokens_in_argument = 0usize;
                let mut strings_in_argument = 0usize;
                let mut lone_string = None;
                for token in &tokens[index + 3..close] {
                    if !is_string_token(token) {
                        match token.text.as_str() {
                            "(" => {
                                depth += 1;
                                tokens_in_argument += 1;
                                continue;
                            }
                            ")" => {
                                depth = depth.saturating_sub(1);
                                tokens_in_argument += 1;
                                continue;
                            }
                            "," if depth == 1 => {
                                if argument < path_args
                                    && tokens_in_argument == 1
                                    && strings_in_argument == 1
                                {
                                    if let Some(key) = lone_string {
                                        out.insert(key);
                                    }
                                }
                                argument += 1;
                                tokens_in_argument = 0;
                                strings_in_argument = 0;
                                lone_string = None;
                                continue;
                            }
                            _ => {
                                tokens_in_argument += 1;
                                continue;
                            }
                        }
                    }
                    tokens_in_argument += 1;
                    strings_in_argument += 1;
                    // An interpolated token is not a static path; its
                    // `${…}` content must go through redaction.
                    lone_string = if token.text.contains("${") {
                        None
                    } else {
                        Some(token_key(token))
                    };
                }
                if argument < path_args && tokens_in_argument == 1 && strings_in_argument == 1 {
                    if let Some(key) = lone_string {
                        out.insert(key);
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Text with `${…}` expressions removed, for matching a secret that a
/// malformed interpolation splits across literal parts.
fn strip_interpolation_exprs(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '$' && chars.peek() == Some(&'{') {
            chars.next();
            let mut depth = 1usize;
            for inner in chars.by_ref() {
                match inner {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// Decoded value of a string token. `token.text` is the decoded literal
/// text (an interpolation's `${…}` stays in the text; nested tokens are
/// not part of the lexer stream). Multi-line strings are dedented.
fn decoded_token_text(token: &crate::parser::Token) -> Option<String> {
    use crate::parser::TokenKind as K;
    let (decoded, marks) = match &token.kind {
        K::MlString(positions) => {
            let (text, marks) =
                crate::parser::ml_text_and_marks(&token.text, token.line, token.col, positions);
            (text, Some(marks))
        }
        K::MlSingleString => (crate::parser::strip_common_indent(&token.text), None),
        // A plain string keeps its `\$` sentinel; the lexer records the
        // sentinel in the position map. Without the marks a duplicate of
        // `"pa\$word"` would keep U+E000 and under-redact.
        K::String(positions) => (
            token.text.clone(),
            Some(
                token
                    .text
                    .chars()
                    .enumerate()
                    .map(|(index, c)| {
                        c == crate::parser::ESCAPED_DOLLAR
                            && positions.get(index) == Some(&crate::parser::SENTINEL_POS)
                    })
                    .collect(),
            ),
        ),
        K::SingleString => (token.text.clone(), None),
        _ => return None,
    };
    let mut out = String::with_capacity(decoded.len());
    for (index, c) in decoded.chars().enumerate() {
        if c == crate::parser::ESCAPED_DOLLAR {
            // Only an escaped `\$` carries a sentinel mark; a genuine
            // U+E000 is user data and stays as-is.
            let escaped = marks
                .as_ref()
                .and_then(|marks| marks.get(index))
                .is_some_and(|marked| *marked);
            out.push(if escaped { '$' } else { c });
        } else {
            out.push(c);
        }
    }
    Some(out)
}

/// True for a token that carries a string value.
fn is_string_token(token: &crate::parser::Token) -> bool {
    matches!(
        token.kind,
        crate::parser::TokenKind::String(_)
            | crate::parser::TokenKind::SingleString
            | crate::parser::TokenKind::MlString(_)
            | crate::parser::TokenKind::MlSingleString
    )
}

/// Source span of a lexer token.
fn token_span(token: &crate::parser::Token) -> crate::diag::Span {
    crate::diag::Span {
        line: token.line,
        column: token.col,
        end_line: token.end_line,
        end_column: token.end_col,
    }
}

/// Replace newlines in a `secret`…`(` gap with spaces (length-preserving),
/// so the recovering parser accepts a call broken across lines and span
/// offsets stay valid against the original text.
fn normalize_secret_gaps(source: &str) -> String {
    let line_starts = line_byte_starts(source);
    let lexed = crate::parser::Lexer::new(source).tokenize();
    let tokens = &lexed.tokens;
    let mut bytes = source.as_bytes().to_vec();
    // Blank comment text first (preserving newlines): a comment inside
    // a `secret`…`(` gap must not swallow the call when the newline is
    // turned into a space.
    for comment in &lexed.comments {
        if let Some((start, end)) = span_offsets_with(&line_starts, source, &comment.1) {
            for byte in &mut bytes[start..end] {
                if !matches!(*byte, b'\n' | b'\r') {
                    *byte = b' ';
                }
            }
        }
    }
    let span_of = |token: &crate::parser::Token| crate::diag::Span {
        line: token.line,
        column: token.col,
        end_line: token.end_line,
        end_column: token.end_col,
    };
    for index in 0..tokens.len() {
        if !is_secret_token(tokens, index) {
            continue;
        }
        let Some(call) = call_opening(tokens, index + 1, tokens[index].text == "secret") else {
            continue;
        };
        let probe = call.open;
        let Some((_, gap_start)) =
            span_offsets_with(&line_starts, source, &span_of(&tokens[index]))
        else {
            continue;
        };
        let Some((gap_end, _)) = span_offsets_with(&line_starts, source, &span_of(&tokens[probe]))
        else {
            continue;
        };
        if gap_start < gap_end && gap_end <= bytes.len() {
            for byte in &mut bytes[gap_start..gap_end] {
                if matches!(*byte, b'\n' | b'\r') {
                    *byte = b' ';
                }
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|_| source.to_string())
}

/// String literals that feed a `secret(...)` locator, following
/// references and containers.
fn semantic_secret_spans(source: &str) -> Vec<crate::diag::Span> {
    let (module, _) = crate::parse_recovering(source, "redact", crate::ParseOptions::default());
    let mut spans = Vec::new();
    for node in &module.arena {
        if let crate::ir::Node::Secret { locator } = node {
            let mut set = std::collections::HashSet::new();
            collect_for_redaction(&module, *locator, &mut set);
            for id in set {
                let is_string = matches!(
                    module.get(id),
                    Some(crate::ir::Node::Literal(crate::ir::Value::String(_)))
                        | Some(crate::ir::Node::Interpolate { .. })
                );
                if is_string {
                    if let Some(span) = module.node_spans.get(&id) {
                        spans.push(span.clone());
                    }
                }
            }
        }
    }
    spans
}

/// Line numbers (1-based) that participate in a secret call: the line
/// with the `secret` keyword through the closing parenthesis. The
/// reducer never deletes these lines, so a reduced bundle can never
/// strand a secret literal outside a redactable call.
fn secret_call_lines(source: &str) -> std::collections::HashSet<u32> {
    use crate::parser::TokenKind as K;
    let mut lexer = crate::parser::Lexer::new(source);
    let lexed = lexer.tokenize();
    let tokens = &lexed.tokens;
    let mut lines = std::collections::HashSet::new();
    let mut index = 0usize;
    while index < tokens.len() {
        if !is_secret_token(tokens, index) {
            index += 1;
            continue;
        }
        let start_line = tokens[index].line;
        let Some(call) = call_opening(tokens, index + 1, tokens[index].text == "secret") else {
            index += 1;
            continue;
        };
        let mut probe = call.open;
        let mut depth = 0i32;
        let mut end_line = start_line;
        while probe < tokens.len() {
            match tokens[probe].kind {
                K::LParen => depth += 1,
                K::RParen => {
                    depth -= 1;
                    if depth == 0 {
                        end_line = tokens[probe].end_line;
                        break;
                    }
                }
                _ => {}
            }
            end_line = tokens[probe].end_line;
            probe += 1;
        }
        for line in start_line..=end_line {
            lines.insert(line);
        }
        index = probe.max(index + 1);
    }
    lines
}

/// Collect a locator subtree (following references) for redaction.
fn collect_for_redaction(
    module: &crate::Module,
    root: crate::NodeId,
    set: &mut std::collections::HashSet<crate::NodeId>,
) {
    use crate::ir::Node;
    let mut stack = vec![root];
    while let Some(id) = stack.pop() {
        if !set.insert(id) {
            continue;
        }
        match module.get(id) {
            Some(Node::Ref(target)) => stack.push(*target),
            Some(Node::ApplyConstraint { target, .. }) => stack.push(*target),
            Some(Node::Interpolate { parts }) => {
                for part in parts {
                    if let crate::ir::InterpPart::Expr(expr) = part {
                        stack.push(*expr);
                    }
                }
            }
            Some(Node::Binary { lhs, rhs, .. }) => {
                stack.push(*lhs);
                stack.push(*rhs);
            }
            Some(Node::Unary { expr, .. }) => stack.push(*expr),
            Some(Node::Array { elements }) => stack.extend(elements.iter().copied()),
            Some(Node::Table { fields }) => stack.extend(fields.values().copied()),
            Some(Node::Quantity { value, .. }) => stack.push(*value),
            Some(Node::Semantic { inner, .. }) => stack.push(*inner),
            Some(Node::ContentAddressed { media_type, data }) => {
                stack.push(*media_type);
                stack.push(*data);
            }
            Some(Node::Env {
                default: Some(default),
                ..
            }) => stack.push(*default),
            Some(Node::Secret { locator }) => stack.push(*locator),
            _ => {}
        }
    }
}

/// Lexer-based fallback: from every `secret` keyword, find the call's
/// opening parenthesis (tolerating malformed punctuation) and redact
/// every string token up to its matching close parenthesis. This covers
/// `secret ("x")`, `secret(("x"))`, triple-quoted strings, extra
/// arguments, and unterminated strings (the lexer heals them).
fn lexical_secret_spans(source: &str) -> Vec<crate::diag::Span> {
    use crate::parser::TokenKind as K;
    let mut lexer = crate::parser::Lexer::new(source);
    let lexed = lexer.tokenize();
    let tokens = &lexed.tokens;
    let mut spans = Vec::new();
    // Names of canonical `secret.env("NAME", …)` calls across the
    // document: the fail-closed sweep below keeps them visible.
    let mut canonical_env_names: std::collections::HashSet<(u32, u32, u32, u32)> =
        std::collections::HashSet::new();
    for probe in 0..tokens.len() {
        if !is_secret_token(tokens, probe) {
            continue;
        }
        let Some(call) = call_opening(tokens, probe + 1, tokens[probe].text == "secret") else {
            continue;
        };
        if !call.canonical_env || call.malformed {
            continue;
        }
        let mut first = skip_layout(tokens, call.open + 1);
        while matches!(tokens.get(first).map(|t| &t.kind), Some(K::LParen)) {
            first = skip_layout(tokens, first + 1);
        }
        if let Some(token) = tokens.get(first) {
            if matches!(
                token.kind,
                K::String(_) | K::SingleString | K::MlString(_) | K::MlSingleString
            ) && is_env_name(&token.text)
            {
                canonical_env_names.insert((token.line, token.col, token.end_line, token.end_col));
            }
        }
    }
    let mut index = 0usize;
    while index < tokens.len() {
        if !is_secret_token(tokens, index) {
            index += 1;
            continue;
        }
        // The gap was normalized to spaces, so the call opens at the
        // next token; `secret.env("NAME")` is a name (metadata), so its
        // first string is exempt but later arguments are still scanned.
        let Some(call) = call_opening(tokens, index + 1, tokens[index].text == "secret") else {
            index += 1;
            continue;
        };
        let open = call.open;
        let skip_first_string = call.canonical_env && !call.malformed;
        // The env-name exemption applies only when the first argument
        // is itself a string (grouping parentheses allowed), so
        // `secret.env(default = "x", "NAME")` and
        // `secret.env(f("x"))` redact their nested strings.
        let mut lookahead = skip_layout(tokens, open + 1);
        while matches!(tokens.get(lookahead).map(|t| &t.kind), Some(K::LParen)) {
            lookahead = skip_layout(tokens, lookahead + 1);
        }
        let first_arg_plain = matches!(
            tokens.get(lookahead).map(|t| &t.kind),
            Some(K::String(_) | K::SingleString | K::MlString(_) | K::MlSingleString)
        );
        let mut depth = 0i32;
        let mut cursor = open;
        let mut seen_string = false;
        let mut seen_comma = false;
        let mut exempt_span: Option<crate::diag::Span> = None;
        let mut first_string_index: Option<usize> = None;
        while cursor < tokens.len() {
            match tokens[cursor].kind {
                K::LParen => depth += 1,
                K::RParen => {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
                K::Comma if depth == 1 => seen_comma = true,
                K::String(_) | K::SingleString | K::MlString(_) | K::MlSingleString => {
                    let exempt =
                        skip_first_string && first_arg_plain && !seen_comma && !seen_string;
                    seen_string = true;
                    let token = &tokens[cursor];
                    let span = crate::diag::Span {
                        line: token.line,
                        column: token.col,
                        end_line: token.end_line,
                        end_column: token.end_col,
                    };
                    if exempt {
                        first_string_index = Some(cursor);
                        exempt_span = Some(span);
                    } else {
                        spans.push(span);
                    }
                }
                _ => {}
            }
            cursor += 1;
        }
        // An env call with more tokens after the first argument — a
        // comma, a named `default =`, anything — may reference a
        // binding/table we cannot resolve lexically. Note that a
        // missing comma is precisely the malformed shape a reader
        // would still treat as a second argument, so count tokens, not
        // separators.
        let extra_env_args = skip_first_string
            && first_string_index.is_some_and(|first| {
                tokens[first + 1..cursor].iter().any(|token| {
                    !matches!(
                        token.kind,
                        K::Comma | K::LParen | K::RParen | K::Newline | K::Indent | K::Dedent
                    )
                })
            });
        // Fail closed: a malformed spelling, an env call whose first
        // argument is not a name, or an env call carrying anything
        // beyond its name redacts every string literal in the document
        // except canonical env names.
        if call.malformed
            || (skip_first_string && !first_arg_plain)
            || (skip_first_string && (seen_comma || extra_env_args))
        {
            for token in tokens {
                if matches!(
                    token.kind,
                    K::String(_) | K::SingleString | K::MlString(_) | K::MlSingleString
                ) {
                    let span = crate::diag::Span {
                        line: token.line,
                        column: token.col,
                        end_line: token.end_line,
                        end_column: token.end_col,
                    };
                    let is_exempt = exempt_span.as_ref().is_some_and(|e| {
                        e.line == span.line
                            && e.column == span.column
                            && e.end_line == span.end_line
                            && e.end_column == span.end_column
                    }) || canonical_env_names.contains(&(
                        span.line,
                        span.column,
                        span.end_line,
                        span.end_column,
                    ));
                    if !is_exempt {
                        spans.push(span);
                    }
                }
            }
        }
        index = cursor.max(index + 1);
    }
    spans
}

/// Skip layout trivia (newline/indent/dedent) before a punctuation
/// token; a call can be broken across lines outside brackets.
/// Shared call-opening scan: skip layout, tolerate any run of `.`
/// tokens and one `env`, then require `(`. Returns the parenthesis
/// index, whether the call is an env lookup, and whether it is the
/// canonical single-dot `secret.env(...)` form (the only form whose
/// first string argument is an exempt name).
struct CallOpen {
    open: usize,
    canonical_env: bool,
    /// Anything other than exactly `secret(` or `secret.env(`: the
    /// shape is not trustworthy, so redaction fails closed over the
    /// whole document.
    malformed: bool,
}

/// Case-insensitive `secret` keyword or identifier. Malformed spellings
/// (`Secret(`) are still secret calls for display purposes.
fn is_secret_token(tokens: &[crate::parser::Token], index: usize) -> bool {
    use crate::parser::TokenKind as K;
    let is_call = tokens.get(index).is_some_and(|token| {
        matches!(token.kind, K::Secret | K::Ident) && token.text.eq_ignore_ascii_case("secret")
    });
    if !is_call {
        return false;
    }
    // `a.secret.env(NAME)` is a member, not the keyword call.
    let mut probe = index;
    while probe > 0 {
        probe -= 1;
        match tokens[probe].kind {
            K::Newline | K::Indent | K::Dedent => continue,
            K::Dot => return false,
            _ => break,
        }
    }
    true
}

fn call_opening(
    tokens: &[crate::parser::Token],
    start: usize,
    spelling_ok: bool,
) -> Option<CallOpen> {
    use crate::parser::TokenKind as K;
    let mut probe = skip_layout(tokens, start);
    let mut dots_before_env = 0usize;
    let mut dots_after_env = 0usize;
    let mut env = false;
    let mut ident_run = false;
    loop {
        match tokens.get(probe).map(|t| &t.kind) {
            Some(K::Dot) => {
                if env {
                    dots_after_env += 1;
                } else {
                    dots_before_env += 1;
                }
                probe = skip_layout(tokens, probe + 1);
            }
            Some(K::Env) => {
                env = true;
                probe = skip_layout(tokens, probe + 1);
            }
            // Any identifier between `secret` and `(` (a case variant
            // such as `Env`, or a dotted member run) still opens a
            // reader-plausible call. It is malformed, not ignored.
            Some(K::Ident) => {
                ident_run = true;
                probe = skip_layout(tokens, probe + 1);
            }
            _ => break,
        }
    }
    if !matches!(tokens.get(probe).map(|t| &t.kind), Some(K::LParen)) {
        return None;
    }
    let canonical_env = env && dots_before_env == 1 && dots_after_env == 0 && !ident_run;
    // Whitespace is not a malformation; stray dots, identifiers around
    // `env`, or a case-divergent keyword are. A malformed shape still
    // opens a call (the parenthesis is there), so callers can protect
    // and fail closed.
    let malformed = if env {
        !canonical_env
    } else {
        dots_before_env != 0 || ident_run
    } || !spelling_ok;
    Some(CallOpen {
        open: probe,
        canonical_env,
        malformed,
    })
}

fn skip_layout(tokens: &[crate::parser::Token], mut index: usize) -> usize {
    use crate::parser::TokenKind as K;
    while index < tokens.len() && matches!(tokens[index].kind, K::Newline | K::Indent | K::Dedent) {
        index += 1;
    }
    index
}

/// Convert a 1-based core span into byte offsets in `text`.
/// Span offsets with a precomputed line index (per-comment scanning is
/// otherwise O(comments × source)).
fn span_offsets_with(
    line_starts: &[usize],
    text: &str,
    span: &crate::diag::Span,
) -> Option<(usize, usize)> {
    let start = byte_at(line_starts, text, span.line, span.column)?;
    let end = byte_at(line_starts, text, span.end_line, span.end_column)?;
    (end > start).then_some((start, end))
}

fn line_byte_starts(text: &str) -> Vec<usize> {
    // The lexer skips a leading BOM, so line-1 columns count from after
    // it; start the first line at the BOM's byte length.
    let bom = if text.starts_with('\u{feff}') { 3 } else { 0 };
    let mut starts = vec![bom];
    for (index, byte) in text.bytes().enumerate() {
        if byte == b'\n' {
            starts.push(index + 1);
        }
    }
    starts
}

fn byte_at(starts: &[usize], text: &str, line: u32, column: u32) -> Option<usize> {
    let start = *starts.get(line.checked_sub(1)? as usize)?;
    let rest = &text[start..];
    let line_text = rest.split('\n').next().unwrap_or("");
    let target = column.checked_sub(1)? as usize;
    let mut seen = 0usize;
    for (offset, ch) in line_text.char_indices() {
        if seen == target {
            return Some(start + offset);
        }
        seen += 1;
        let _ = ch;
    }
    (seen == target).then_some(start + line_text.len())
}

/// Escape control characters in untrusted text surfaces (paths, kinds,
/// identities) so a recorded payload cannot inject terminal escapes or
/// forged lines. JSON output is already escaped by serde_json.
fn escape_control(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        // Cc plus the Cf/bidi controls that can spoof a terminal line.
        let unsafe_display = ch.is_control()
            || matches!(
                ch,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202E}'
                    | '\u{2060}'..='\u{2064}'
                    | '\u{2066}'..='\u{206F}'
                    | '\u{FEFF}'
                    | '\u{FFF9}'..='\u{FFFB}'
                    | '\u{E0001}'
                    | '\u{E0020}'..='\u{E007F}'
            );
        if unsafe_display {
            out.push_str(&format!("\\u{{{:x}}}", ch as u32));
        } else {
            out.push(ch);
        }
    }
    out
}

/// One rendered step body (values redacted), shared by the slice and
/// recorded-trace renderers so both surfaces print the same fields.
fn render_step_body(step: &StepEvent) -> String {
    format!(
        "node{} {}: {} = {}{}{}",
        step.node,
        escape_control(step.path.as_deref().unwrap_or("(internal)")),
        escape_control(&step.kind),
        escape_control(&serde_json::to_string(&step.value).unwrap_or_else(|_| "null".into())),
        if step.codes.is_empty() {
            String::new()
        } else {
            format!(" codes={:?}", step.codes)
        },
        if step.tainted { " tainted" } else { "" },
    )
}

/// Human rendering of a step trace (values redacted).
pub fn render_steps(steps: &[StepEvent]) -> String {
    let mut out = String::new();
    for (index, step) in steps.iter().enumerate() {
        out.push_str(&format!("#{index} {}\n", render_step_body(step)));
    }
    out
}

/// Human rendering of a recorded trace: the same line as [`render_steps`]
/// with the recorded node identity, so anonymous entries are addressable
/// in text too.
pub fn render_trace_steps(steps: &[TraceStep]) -> String {
    let mut out = String::new();
    for (index, entry) in steps.iter().enumerate() {
        out.push_str(&format!(
            "#{index} [{}] {}\n",
            escape_control(&entry.identity),
            render_step_body(&entry.step)
        ));
    }
    out
}
