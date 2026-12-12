//! L-P65 lineage: one queryable provenance answer for one document path.
//!
//! This module consumes the public surfaces of `unify` (merge provenance),
//! `effects` (the L-P45 effect map), `secret` (the redaction profile), and
//! `convert` (projection, redaction, JSON). It changes none of their shapes.
//!
//! The record is rendered by hand: the JSON grammar is canonical (keys
//! sorted byte order at every level, no insignificant whitespace, exactly
//! one trailing LF) and the types carry no serde derives, so no accidental
//! serialisation can widen the shape.
//!
//! Ordering in this module is total and deterministic: every map that
//! reaches output is a `BTreeMap`, every vector is explicitly sorted where
//! the ruling requires it, and no wall clock, RNG, locale or `HashMap`
//! iteration reaches a record.

use std::collections::BTreeMap;

use crate::convert::{project_path, redact_value, value_to_json};
use crate::effects::{effect_map, EffectMap, EffectRecord, EffectSet, EffectsView};
use crate::eval::{Engine, LayerMap};
use crate::ir::{Module, Node, NodeId, PatchOp, Value};
use crate::secret::{SecretProfile, SecretRedactor};
use crate::unify::{MergePriority, MergeProvenance, MergeRecord, MergeSource};

/// Largest final marshalled lineage output. A surface safety invariant,
/// profile-invariant, never a budget field or a flag.
pub const MAX_LINEAGE_BYTES: usize = 1_048_576;
/// Replacements retained by `--history`; the assembly clamps into 1..=8.
pub const MAX_LINEAGE_HISTORY: usize = 8;
/// Most raw replaced candidates collected before exclusions and dedup.
/// Assembly-internal; never re-exported.
const MAX_LINEAGE_CANDIDATES: usize = 65_536;
/// The fixed label of a patch directive's attribution.
const PATCH_LABEL: &str = "@patch";
/// The fixed label of an include whose spelling canonicalises to nothing.
const UNNAMED_INCLUDE: &str = "(unnamed include)";

/// One queryable provenance answer for one document path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineageRecord {
    pub path: String,
    pub value_hash: LineageHash,
    pub source: LineageSource,
    pub replaced: Vec<LineageRecord>,
    pub replaced_truncated: bool,
    pub effects: LineageEffects,
    pub receipt: Option<String>,
    pub at: LineageTime,
}

/// Identity of the redacted value at the queried path. `Withheld` is a
/// deliberate absence: hashing a secret, or a path whose effects cannot
/// be proven, would be an oracle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineageHash {
    Sha256(String),
    Withheld { reason: &'static str },
}

/// Which source supplied the winning value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineageSource {
    Document {
        file: Option<String>,
        line: u32,
        column: u32,
        label: Option<String>,
    },
    Include {
        file: Option<String>,
        line: u32,
        label: String,
    },
    Profile {
        file: Option<String>,
        line: u32,
        label: String,
    },
    Default {
        file: Option<String>,
        line: u32,
        label: Option<String>,
    },
    Unknown {
        reason: UnknownReason,
        attribution: Option<Attribution>,
    },
}

/// Whatever survives about a source that cannot be named as the winner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribution {
    pub kind: AttributionKind,
    pub label: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttributionKind {
    Local,
    Include,
    Profile,
    Default,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownReason {
    NotEvaluated,
    NoMergeRecord,
    IncludeGraphNotRetained,
    AmbiguousWinner,
}

/// The effect record at the path, redacted. `contains_secret` is always
/// empty: the bit lives in `set`, never as a detail list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EffectSummary {
    pub set: Vec<String>,
    pub reads_env: Vec<String>,
    pub contains_secret: Vec<String>,
    pub came_from_include: Vec<String>,
    pub came_from_profile: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineageEffects {
    Known(EffectSummary),
    Unknown,
}

/// Publication position, never a wall clock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineageTime {
    Log {
        index: u64,
        address: String,
        publisher: String,
    },
    Unknown,
}

/// The one assembly error (E053). Path resolution is the caller's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LineageError {
    SecretBoundary {
        message: String,
        redacted_path: String,
    },
}

impl std::fmt::Display for LineageError {
    /// Exactly `E053: <message> at path `<redacted_path>``.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LineageError::SecretBoundary {
                message,
                redacted_path,
            } => write!(f, "E053: {message} at path `{redacted_path}`"),
        }
    }
}

impl std::error::Error for LineageError {}

/// One assembly input bundle. `value` is the evaluated root from the one
/// evaluation; `path` is the canonical path.
pub struct LineageInput<'a> {
    pub module: &'a Module,
    pub value: &'a Value,
    pub layers: &'a LayerMap,
    pub merges: &'a MergeProvenance,
    pub effects: &'a EffectMap,
    pub material: &'a SecretProfile,
    pub document_root: &'a str,
    pub document_file: &'a str,
    pub path: &'a str,
    pub history: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineageFormat {
    Json,
    Text,
}

/// The shared helper's result. `material` is trusted in-process only: it
/// exists so the caller can redact diagnostics before printing. It is
/// never serialised.
#[derive(Clone)]
pub enum LineageOutcome {
    Rendered {
        rendered: String,
        material: SecretProfile,
    },
    PathNotFound {
        reason: String,
        redacted_path: String,
        material: SecretProfile,
    },
    SecretBoundary {
        error: LineageError,
        material: SecretProfile,
    },
    Ceiling {
        material: SecretProfile,
    },
}

/// Hand-written: the live `SecretProfile` Debug prints its material maps,
/// so a derived Debug here would leak them. Counts/lengths only.
impl std::fmt::Debug for LineageOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LineageOutcome::Rendered { rendered, .. } => f
                .debug_struct("Rendered")
                .field("rendered_len", &rendered.len())
                .finish(),
            LineageOutcome::PathNotFound {
                reason,
                redacted_path,
                ..
            } => f
                .debug_struct("PathNotFound")
                .field("reason_len", &reason.len())
                .field("redacted_path_len", &redacted_path.len())
                .finish(),
            LineageOutcome::SecretBoundary { error, .. } => match error {
                LineageError::SecretBoundary {
                    message,
                    redacted_path,
                } => f
                    .debug_struct("SecretBoundary")
                    .field("message_len", &message.len())
                    .field("redacted_path_len", &redacted_path.len())
                    .finish(),
            },
            LineageOutcome::Ceiling { .. } => f.write_str("Ceiling"),
        }
    }
}

/// The one assembly entry. E053 is owned here exactly once.
pub fn assemble_lineage(input: &LineageInput<'_>) -> Result<LineageRecord, LineageError> {
    let material = input.material;
    let path = input.path;
    let history = input.history.clamp(1, MAX_LINEAGE_HISTORY);
    let root = redact_or(material, input.document_root);

    let view = input.effects.view(path);
    let truncated = input.merges.truncated();

    // The redacted projection is needed by the E053 criterion and by hash
    // arm (3). It is computed once from the same evaluation.
    let mut projection: Option<Result<(serde_json::Value, String), ()>> = None;
    if let EffectsView::Known(record) = &view {
        if record.set.contains(EffectSet::CONTAINS_SECRET) || !truncated {
            let redacted = redact_value(material, input.value);
            projection = Some(canonical_projection(input.value, redacted.as_value(), path));
        }
    }

    // E053 criterion: judged on the supplied effects view, before row (1)
    // forces Unknown. A truncated merge map never suppresses it.
    if let EffectsView::Known(record) = &view {
        if record.set.contains(EffectSet::CONTAINS_SECRET) {
            let text = match projection.as_ref().expect("projection computed") {
                Ok((_, text)) => text.clone(),
                Err(()) => {
                    return Err(LineageError::SecretBoundary {
                        message: secret_boundary_unknown_message(),
                        redacted_path: redact_joined_path(material, path),
                    });
                }
            };
            let redacted = material.is_redacted(&text);
            if let Err(message) = crate::effects::check_secret_boundary(&view, redacted) {
                return Err(LineageError::SecretBoundary {
                    message,
                    redacted_path: redact_joined_path(material, path),
                });
            }
        }
    }

    // Winner value hash, in the ruled order.
    let value_hash = match &view {
        EffectsView::Unknown => LineageHash::Withheld {
            reason: "effects-unknown",
        },
        EffectsView::Known(record) => {
            if truncated {
                LineageHash::Withheld {
                    reason: "effects-unknown",
                }
            } else if record.set.contains(EffectSet::CONTAINS_SECRET) {
                LineageHash::Withheld {
                    reason: "contains-secret",
                }
            } else {
                match projection.as_ref().expect("projection computed") {
                    Err(()) => LineageHash::Withheld {
                        reason: "effects-unknown",
                    },
                    Ok((json, canonical)) => {
                        if projection_carries_material(material, json, canonical) {
                            LineageHash::Withheld {
                                reason: "contains-secret",
                            }
                        } else {
                            LineageHash::Sha256(crate::provenance::sha256_hex(canonical.as_bytes()))
                        }
                    }
                }
            }
        }
    };

    // Effects: row (1) forces Unknown from truncated merges alone.
    let effects = match &view {
        EffectsView::Known(record) if !truncated => {
            LineageEffects::Known(effect_summary(record, material, &root))
        }
        _ => LineageEffects::Unknown,
    };

    // Resolvers.
    let deepest = deepest_merge(input.merges, path);
    let include = include_hit(input.module, path);
    let layer = layer_hit(input.layers, path);
    let layer_name = layer.and_then(|(_, value)| value.strip_prefix("profile:"));
    let patched = input.merges.is_patched(path);
    let span = span_hit(input.module, input.document_file, &root, material, path);
    let secret_profile_row = matches!(
        &view,
        EffectsView::Known(record) if record.set.contains(EffectSet::CONTAINS_SECRET)
    ) && (deepest
        .map(|(_, record)| record.winner.priority == MergePriority::Profile)
        .unwrap_or(false)
        || (deepest.is_none() && include.is_none() && layer_name.is_some()));

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Row {
        Truncated,
        Patched,
        SecretProfile,
        Merge,
        Include,
        Layer,
        Span,
        Unknown,
    }
    let row = if truncated {
        Row::Truncated
    } else if patched {
        Row::Patched
    } else if secret_profile_row {
        Row::SecretProfile
    } else if deepest.is_some() {
        Row::Merge
    } else if include.is_some() {
        Row::Include
    } else if layer_name.is_some() {
        Row::Layer
    } else if span.is_some() {
        Row::Span
    } else {
        Row::Unknown
    };

    let best = if let Some((_, record)) = deepest_merge(input.merges, path) {
        Some(WinnerKind::Merge(record.winner.clone()))
    } else if let Some((_, source)) = include_hit(input.module, path) {
        Some(WinnerKind::Include(source.clone()))
    } else if let Some((_, value)) = layer_hit(input.layers, path) {
        value
            .strip_prefix("profile:")
            .map(|name| WinnerKind::LayerProfile {
                name: name.to_string(),
                source: synthesised_layer_source(input.module, name, path),
            })
    } else {
        span.as_ref().map(|hit| WinnerKind::Span {
            file: hit.file.clone(),
            line: hit.line,
        })
    };

    let winner = match row {
        Row::Merge => deepest.map(|(_, record)| WinnerKind::Merge(record.winner.clone())),
        Row::Include => include.map(|(_, source)| WinnerKind::Include(source.clone())),
        Row::Layer => layer_name.map(|name| WinnerKind::LayerProfile {
            name: name.to_string(),
            source: synthesised_layer_source(input.module, name, path),
        }),
        Row::SecretProfile => {
            if let Some((_, record)) = deepest {
                Some(WinnerKind::Merge(record.winner.clone()))
            } else {
                layer_name.map(|name| WinnerKind::LayerProfile {
                    name: name.to_string(),
                    source: synthesised_layer_source(input.module, name, path),
                })
            }
        }
        Row::Span => span.as_ref().map(|hit| WinnerKind::Span {
            file: hit.file.clone(),
            line: hit.line,
        }),
        Row::Truncated => best.clone(),
        Row::Patched => Some(WinnerKind::Patch),
        Row::Unknown => None,
    };

    // Replaced union: reserve the patched pre-patch winner first against
    // the caps (its live order stays last), then (a) merge losers, then
    // (b) replaced_sources.
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut cap_dropped = false;
    let mut count = 0usize;
    let mut byte_used = 0usize;
    let mut byte_cap = crate::unify::MAX_PROVENANCE_BYTES;
    let mut reserved: Option<Candidate> = None;
    let mut patch_predecessor_missing = false;
    if patched {
        if let Some(source) = pre_patch_winner(input.module, deepest, include, layer_name, path) {
            let bytes = source_bytes(&source);
            count = 1;
            byte_used = bytes;
            byte_cap = byte_cap.max(bytes);
            let layer_owned = layer_name.map(str::to_string);
            reserved = Some(Candidate {
                source,
                live: usize::MAX,
                from_b: false,
                from_c: true,
                layer_name: layer_owned,
            });
        } else {
            // A patched value whose predecessor is not retained must not
            // claim a complete replacement history.
            patch_predecessor_missing = true;
        }
    }
    'collect: {
        if count >= MAX_LINEAGE_CANDIDATES {
            cap_dropped = true;
            break 'collect;
        }
        if let Some((_, record)) = deepest {
            for source in &record.losers {
                let bytes = source_bytes(source);
                if count >= MAX_LINEAGE_CANDIDATES || byte_used.saturating_add(bytes) > byte_cap {
                    cap_dropped = true;
                    break 'collect;
                }
                candidates.push(Candidate {
                    source: source.clone(),
                    live: candidates.len(),
                    from_b: false,
                    from_c: false,
                    layer_name: None,
                });
                count += 1;
                byte_used += bytes;
            }
        }
        for key in matching_keys(&input.module.replaced_sources, path) {
            if let Some(sources) = input.module.replaced_sources.get(key) {
                for source in sources {
                    let bytes = source_bytes(source);
                    if count >= MAX_LINEAGE_CANDIDATES || byte_used.saturating_add(bytes) > byte_cap
                    {
                        cap_dropped = true;
                        break 'collect;
                    }
                    candidates.push(Candidate {
                        source: source.clone(),
                        live: candidates.len(),
                        from_b: true,
                        from_c: false,
                        layer_name: None,
                    });
                    count += 1;
                    byte_used += bytes;
                }
            }
        }
    }
    if let Some(mut reserved) = reserved {
        reserved.live = candidates.len();
        candidates.push(reserved);
    }

    // Winner exclusion. Row (2) keeps the pre-patch winner; every other
    // row excludes candidates equal to the winner (or, under row (1), to
    // best_surviving).
    if row != Row::Patched {
        if let Some(winner) = &winner {
            candidates.retain(|candidate| {
                !excluded(
                    winner,
                    candidate,
                    input.module,
                    input.document_file,
                    &root,
                    material,
                    path,
                )
            });
        }
    }

    // Dedup: raw equality first, then transformed identity. Both passes
    // are keyed maps (not nested scans), so the work is O(n log n) even at
    // MAX_LINEAGE_CANDIDATES; the earliest live occurrence keeps its
    // position and unknown-wins merges the flags.
    let mut raw_index: BTreeMap<MergeSource, usize> = BTreeMap::new();
    let mut deduped: Vec<Candidate> = Vec::new();
    for candidate in candidates {
        if let Some(&index) = raw_index.get(&candidate.source) {
            let existing = &mut deduped[index];
            existing.from_b |= candidate.from_b;
            existing.from_c |= candidate.from_c;
            if existing.layer_name.is_none() {
                existing.layer_name = candidate.layer_name;
            }
            continue;
        }
        raw_index.insert(candidate.source.clone(), deduped.len());
        deduped.push(candidate);
    }
    let mut identity_index: BTreeMap<(MergePriority, Option<String>, u32, String), usize> =
        BTreeMap::new();
    let mut collapsed: Vec<Candidate> = Vec::new();
    for candidate in deduped {
        let identity = candidate_identity(&candidate, input.module, &root, material, path);
        if let Some(&index) = identity_index.get(&identity) {
            let existing = &mut collapsed[index];
            existing.from_b |= candidate.from_b;
            existing.from_c |= candidate.from_c;
            continue;
        }
        identity_index.insert(identity, collapsed.len());
        collapsed.push(candidate);
    }

    // REPLACED ORDER: priority descending, ties reverse live order, raw
    // source ascending as the final tiebreak.
    collapsed.sort_by(|left, right| {
        priority_rank(right.source.priority)
            .cmp(&priority_rank(left.source.priority))
            .then_with(|| right.live.cmp(&left.live))
            .then_with(|| left.source.cmp(&right.source))
    });

    let history_dropped = collapsed.len() > history;
    collapsed.truncate(history);

    let display_path = redact_joined_path(material, path);
    let mut records: Vec<LineageRecord> = collapsed
        .iter()
        .map(|candidate| LineageRecord {
            path: display_path.clone(),
            value_hash: LineageHash::Withheld {
                reason: "loser-value-not-retained",
            },
            source: loser_source(candidate, input.module, &root, material, path),
            replaced: Vec::new(),
            replaced_truncated: false,
            effects: replaced_effects(
                input.effects,
                candidate,
                path,
                material,
                &root,
                input.merges.truncated(),
            ),
            receipt: None,
            at: LineageTime::Unknown,
        })
        .collect();

    // Replaced-array byte ceiling: keep the retained prefix, drop whole
    // tail records until the canonical JSON array alone fits.
    let mut rendered: Vec<String> = records
        .iter()
        .map(|record| {
            let mut out = String::new();
            render_json_record(record, &mut out);
            out
        })
        .collect();
    let mut array_len = 2usize;
    for (index, entry) in rendered.iter().enumerate() {
        array_len += entry.len();
        if index > 0 {
            array_len += 1;
        }
    }
    let mut byte_dropped = false;
    while array_len > MAX_LINEAGE_BYTES && !rendered.is_empty() {
        let removed = rendered.pop().expect("non-empty");
        let before = rendered.len() + 1;
        array_len -= removed.len();
        if before >= 2 {
            array_len -= 1;
        }
        byte_dropped = true;
    }
    records.truncate(rendered.len());

    let replaced_truncated = cap_dropped
        || history_dropped
        || byte_dropped
        || patch_predecessor_missing
        || deepest
            .map(|(_, record)| record.losers_truncated)
            .unwrap_or(false)
        || truncated
        || input.effects.is_truncated()
        || input.effects.losers_truncated();

    let source = match row {
        Row::Truncated => LineageSource::Unknown {
            reason: UnknownReason::NotEvaluated,
            attribution: best
                .as_ref()
                .filter(|winner| !matches!(winner, WinnerKind::Span { .. }))
                .and_then(|winner| attribution_for(winner, input.module, &root, material, path)),
        },
        Row::Patched => LineageSource::Unknown {
            reason: UnknownReason::NoMergeRecord,
            attribution: Some(patch_attribution(input.module, &root, material, path)),
        },
        Row::SecretProfile => LineageSource::Unknown {
            reason: UnknownReason::AmbiguousWinner,
            attribution: winner
                .as_ref()
                .and_then(|winner| attribution_for(winner, input.module, &root, material, path)),
        },
        Row::Merge => {
            let record = deepest.expect("merge row has a record").1;
            merge_source_variant(record, input.module, &root, material, &span, path)
        }
        Row::Include => {
            let source = include.expect("include row has a hit").1;
            LineageSource::Include {
                file: transform_file(material, &root, source.file.as_deref()),
                line: source.line,
                label: transform_merge_label(
                    material,
                    &root,
                    MergePriority::Include,
                    &source.label,
                ),
            }
        }
        Row::Layer => {
            let name = layer_name.expect("layer row has a name");
            let (file, line) = profile_body(input.module, name, path)
                .map(|node| {
                    (
                        transform_file(
                            material,
                            &root,
                            input.module.node_files.get(&node).map(String::as_str),
                        ),
                        input
                            .module
                            .node_spans
                            .get(&node)
                            .map_or(0, |span| span.line),
                    )
                })
                .unwrap_or((None, 0));
            LineageSource::Profile {
                file,
                line,
                label: redact_or(material, name),
            }
        }
        Row::Span => {
            let hit = span.as_ref().expect("span row has a hit");
            LineageSource::Document {
                file: Some(hit.file.clone()),
                line: hit.line,
                column: hit.column,
                label: None,
            }
        }
        Row::Unknown => LineageSource::Unknown {
            reason: UnknownReason::NoMergeRecord,
            attribution: records
                .first()
                .map(attribution_of_entry)
                .map(Some)
                .unwrap_or(None),
        },
    };

    Ok(LineageRecord {
        path: display_path,
        value_hash,
        source,
        replaced: records,
        replaced_truncated,
        effects,
        receipt: None,
        at: LineageTime::Unknown,
    })
}

/// The shared assembly-prep helper. Order is exact and shared by the CLI
/// and the core bundle runner.
#[allow(clippy::too_many_arguments)]
pub fn prepare_lineage(
    module: &Module,
    engine: &Engine,
    value: &Value,
    layers: &LayerMap,
    merges: &MergeProvenance,
    seeds: &SecretRedactor,
    path_as_given: &str,
    canonical_path: Option<&str>,
    document_root: &str,
    document_file: &str,
    history: usize,
    format: LineageFormat,
) -> LineageOutcome {
    let projection_path = canonical_path.unwrap_or(path_as_given);
    let projected = project_path(value, projection_path);

    // Material exists on both projection outcomes, before any printing.
    let material = SecretProfile::for_engine(module, engine, seeds);

    match projected {
        Ok(_) => {
            let effects = effect_map(module, layers, Some(merges), Some(&material));
            let input = LineageInput {
                module,
                value,
                layers,
                merges,
                effects: &effects,
                material: &material,
                document_root,
                document_file,
                path: projection_path,
                history,
            };
            match assemble_lineage(&input) {
                Ok(record) => {
                    // Path-length pre-check before final rendering.
                    if record.path.len() > MAX_LINEAGE_BYTES {
                        return LineageOutcome::Ceiling { material };
                    }
                    let rendered = match format {
                        LineageFormat::Json => render_lineage_json(&record),
                        LineageFormat::Text => render_lineage_text(&record),
                    };
                    if lineage_output_within_ceiling(&rendered) {
                        LineageOutcome::Rendered { rendered, material }
                    } else {
                        LineageOutcome::Ceiling { material }
                    }
                }
                Err(error) => LineageOutcome::SecretBoundary { error, material },
            }
        }
        Err(error) => {
            let redacted_path = sanitize_path_text(&redact_joined_path(&material, projection_path));
            let reason = path_reason(&material, projection_path, &redacted_path, &error);
            LineageOutcome::PathNotFound {
                reason,
                redacted_path,
                material,
            }
        }
    }
}

/// Render the canonical JSON form plus one trailing LF.
pub fn render_lineage_json(record: &LineageRecord) -> String {
    let mut out = String::new();
    render_json_record(record, &mut out);
    out.push('\n');
    out
}

/// Render the text form plus one trailing LF.
pub fn render_lineage_text(record: &LineageRecord) -> String {
    let mut out = String::new();
    render_text_record(record, 0, &mut out);
    out
}

/// True when the final marshalled bytes fit the lineage ceiling.
pub fn lineage_output_within_ceiling(rendered: &str) -> bool {
    rendered.len() <= MAX_LINEAGE_BYTES
}

// ---------------------------------------------------------------------------
// Assembly internals
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Candidate {
    source: MergeSource,
    /// Position in live order (merge losers, then replaced_sources, then
    /// the patched winner). `usize::MAX` while the patched winner is only
    /// reserved; assigned when collection finishes.
    live: usize,
    from_b: bool,
    from_c: bool,
    /// Some(name) for the synthesised layer-profile candidate.
    layer_name: Option<String>,
}

#[derive(Clone)]
enum WinnerKind {
    Merge(MergeSource),
    Include(MergeSource),
    LayerProfile { name: String, source: MergeSource },
    Span { file: String, line: u32 },
    Patch,
}

struct SpanHit {
    file: String,
    line: u32,
    column: u32,
}

fn secret_boundary_unknown_message() -> String {
    // The live Unknown-arm message, obtained from the one owner so the
    // wording can never drift.
    crate::effects::check_secret_boundary(&EffectsView::Unknown, false)
        .expect_err("Unknown arm always refuses")
}

fn priority_rank(priority: MergePriority) -> u8 {
    match priority {
        MergePriority::Default => 0,
        MergePriority::Include => 1,
        MergePriority::Local => 2,
        MergePriority::Profile => 3,
    }
}

fn source_bytes(source: &MergeSource) -> usize {
    source.label.len() + source.file.as_ref().map_or(0, String::len)
}

fn redact_or(material: &SecretProfile, text: &str) -> String {
    material
        .redact_authored_text(text)
        .unwrap_or_else(|| text.to_string())
}

/// The joined path transform: whole-spelling authored redaction, with the
/// segment-wise path redaction as the fallback when nothing is replaced.
fn redact_joined_path(material: &SecretProfile, spelling: &str) -> String {
    material
        .redact_authored_text(spelling)
        .unwrap_or_else(|| material.redact_path(spelling))
}

/// A path echoed in a diagnostic is one line: C0/C1 controls (including
/// ESC) become U+FFFD so a hostile argv path cannot forge or split the
/// final stderr line.
fn sanitize_path_text(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { '\u{FFFD}' } else { ch })
        .collect()
}

fn unwrap_include_label(label: &str) -> &str {
    label
        .strip_prefix("include \"")
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| {
            label
                .strip_prefix("include '")
                .and_then(|rest| rest.strip_suffix('\''))
        })
        .unwrap_or(label)
}

fn unwrap_profile_label(label: &str) -> &str {
    label
        .strip_prefix("profile \"")
        .and_then(|rest| rest.strip_suffix('"'))
        .or_else(|| {
            label
                .strip_prefix("profile '")
                .and_then(|rest| rest.strip_suffix('\''))
        })
        .unwrap_or(label)
}

fn transform_merge_label(
    material: &SecretProfile,
    root: &str,
    priority: MergePriority,
    label: &str,
) -> String {
    let unwrapped = match priority {
        MergePriority::Include => unwrap_include_label(label),
        MergePriority::Profile => unwrap_profile_label(label),
        _ => label,
    };
    let redacted = redact_or(material, unwrapped);
    if priority == MergePriority::Include {
        match canonicalise_file(root, &redacted) {
            Some(canonical) => redact_or(material, &canonical),
            None => UNNAMED_INCLUDE.to_string(),
        }
    } else {
        redacted
    }
}

fn transform_file(material: &SecretProfile, root: &str, file: Option<&str>) -> Option<String> {
    let file = file?;
    let redacted = redact_or(material, file);
    canonicalise_file(root, &redacted).map(|canonical| redact_or(material, &canonical))
}

#[derive(Clone, PartialEq, Eq)]
enum LexPrefix {
    Unc { server: String, share: String },
    DriveAbs(char),
    DriveRel(char),
    Root,
    Relative,
    IncompleteUnc,
}

fn has_escape(components: &[String]) -> bool {
    components.iter().any(|component| component == "..")
}

fn split_components(rest: &str) -> Vec<String> {
    let mut components: Vec<String> = Vec::new();
    for component in rest.split('/') {
        if component.is_empty() || component == "." {
            continue;
        }
        if component == ".." {
            if let Some(last) = components.last() {
                if last != ".." {
                    components.pop();
                    continue;
                }
            }
            components.push("..".to_string());
        } else {
            components.push(component.to_string());
        }
    }
    components
}

/// TOTAL lexical classification: no filesystem access, no case folding of
/// components, no symlinks.
fn parse_lexical(text: &str) -> (LexPrefix, Vec<String>) {
    let slashed = text.replace('\\', "/");
    if let Some(rest) = slashed.strip_prefix("//") {
        if !rest.starts_with('/') {
            // Exactly two leading slashes and a third byte that is not a
            // slash: a complete UNC needs a non-empty server and share.
            let mut parts = rest.splitn(3, '/');
            let server = parts.next().unwrap_or("");
            let share = parts.next();
            match share {
                Some(share)
                    if !server.is_empty()
                        && !share.is_empty()
                        && server != "."
                        && server != ".."
                        && share != "."
                        && share != ".." =>
                {
                    return (
                        LexPrefix::Unc {
                            server: server.to_string(),
                            share: share.to_string(),
                        },
                        split_components(parts.next().unwrap_or("")),
                    );
                }
                _ => return (LexPrefix::IncompleteUnc, Vec::new()),
            }
        }
        return (LexPrefix::Root, split_components(&slashed));
    }
    if slashed.starts_with('/') {
        return (LexPrefix::Root, split_components(&slashed));
    }
    let bytes = slashed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let letter = (bytes[0] as char).to_ascii_lowercase();
        if bytes.len() >= 3 && bytes[2] == b'/' {
            return (LexPrefix::DriveAbs(letter), split_components(&slashed[3..]));
        }
        return (LexPrefix::DriveRel(letter), split_components(&slashed[2..]));
    }
    (LexPrefix::Relative, split_components(&slashed))
}

fn canonicalise_file(root: &str, file: &str) -> Option<String> {
    let (file_prefix, file_components) = parse_lexical(file);
    if file_prefix == LexPrefix::IncompleteUnc {
        // Incomplete-UNC null beats every other treatment.
        return None;
    }
    let (root_prefix, root_components) = parse_lexical(root);
    let prefix_matches = match (&file_prefix, &root_prefix) {
        (LexPrefix::Root, LexPrefix::Root) => true,
        (LexPrefix::DriveAbs(left), LexPrefix::DriveAbs(right)) => left == right,
        (
            LexPrefix::Unc {
                server: left_server,
                share: left_share,
            },
            LexPrefix::Unc {
                server: right_server,
                share: right_share,
            },
        ) => {
            left_server.eq_ignore_ascii_case(right_server)
                && left_share.eq_ignore_ascii_case(right_share)
        }
        (LexPrefix::Relative, LexPrefix::Relative) => true,
        _ => false,
    };
    if prefix_matches
        && root_prefix != LexPrefix::IncompleteUnc
        && !has_escape(&root_components)
        && !has_escape(&file_components)
        && file_components.len() >= root_components.len()
        && file_components[..root_components.len()] == root_components[..]
    {
        let remainder = &file_components[root_components.len()..];
        if remainder.is_empty() {
            return None;
        }
        return Some(remainder.join("/"));
    }
    // Under-root did not apply: a relative file keeps its whole resolved
    // path, never its final component.
    if file_prefix == LexPrefix::Relative && !has_escape(&file_components) {
        if file_components.is_empty() {
            return None;
        }
        return Some(file_components.join("/"));
    }
    // Every other case reduces to the final normal component.
    file_components
        .iter()
        .rev()
        .find(|component| *component != "..")
        .cloned()
}

fn matching_keys<'a, V>(map: &'a BTreeMap<String, V>, path: &str) -> Vec<&'a String> {
    let mut keys: Vec<&String> = Vec::new();
    if let Some((key, _)) = map.get_key_value(path) {
        keys.push(key);
    }
    for (index, byte) in path.bytes().enumerate() {
        if byte == b'[' {
            let prefix = &path[..index];
            if let Some((key, _)) = map.get_key_value(prefix) {
                if !keys.iter().any(|existing| existing.as_str() == prefix) {
                    keys.push(key);
                }
            }
        }
    }
    keys.sort();
    keys
}

fn path_matches_key(key: &str, path: &str) -> bool {
    // One exact-proof rule: a container record proves its own path and its
    // array elements, never a dotted child the base may have authored.
    crate::contracts::path_matches(key, path)
}

fn deepest_merge<'a>(
    merges: &'a MergeProvenance,
    path: &str,
) -> Option<(&'a str, &'a MergeRecord)> {
    merges
        .iter()
        .filter(|(key, _)| path_matches_key(key, path))
        .max_by_key(|(key, _)| key.len())
}

fn include_hit<'a>(module: &'a Module, path: &str) -> Option<(&'a str, &'a MergeSource)> {
    matching_keys(&module.include_sources, path)
        .into_iter()
        .filter_map(|key| {
            module
                .include_sources
                .get(key)
                .map(|source| (key.as_str(), source))
        })
        .max_by_key(|(key, _)| key.len())
}

fn layer_hit<'a>(layers: &'a LayerMap, path: &str) -> Option<(&'a str, &'a String)> {
    matching_keys(layers, path)
        .into_iter()
        .filter_map(|key| layers.get_key_value(key))
        .max_by_key(|(key, _)| key.len())
        .map(|(key, value)| (key.as_str(), value))
}

fn walk_from(module: &Module, start: Option<NodeId>, path: &str) -> Option<NodeId> {
    let mut node = start?;
    for part in path.split('.') {
        let key = part.split('[').next().unwrap_or(part);
        match module.arena.get(node.0 as usize) {
            Some(Node::Table { fields }) => {
                node = *fields.get(key)?;
            }
            _ => return None,
        }
        if part.contains('[') {
            return Some(node);
        }
    }
    Some(node)
}

fn span_node(module: &Module, path: &str) -> Option<NodeId> {
    walk_from(module, module.root, path)
}

fn profile_body(module: &Module, name: &str, path: &str) -> Option<NodeId> {
    let root = module.profiles.get(name)?;
    walk_from(module, Some(*root), path)
}

fn excluded_kind(module: &Module, node: NodeId) -> bool {
    matches!(
        module.arena.get(node.0 as usize),
        Some(Node::SchemaField { .. })
            | Some(Node::SchemaTable { .. })
            | Some(Node::SchemaArray { .. })
            | Some(Node::PatchDirective { .. })
    )
}

fn span_hit(
    module: &Module,
    document_file: &str,
    root: &str,
    material: &SecretProfile,
    path: &str,
) -> Option<SpanHit> {
    let node = span_node(module, path)?;
    if excluded_kind(module, node) {
        return None;
    }
    let span = module.node_spans.get(&node)?;
    let node_file = module.node_files.get(&node)?;
    let transformed_node = transform_file(material, root, Some(node_file))?;
    let transformed_document = transform_file(material, root, Some(document_file))?;
    if transformed_node != transformed_document {
        return None;
    }
    Some(SpanHit {
        file: transformed_node,
        line: span.line,
        column: span.column,
    })
}

fn synthesised_layer_source(module: &Module, name: &str, path: &str) -> MergeSource {
    let (file, line) = profile_body(module, name, path)
        .map(|node| {
            (
                module.node_files.get(&node).cloned(),
                module.node_spans.get(&node).map_or(0, |span| span.line),
            )
        })
        .unwrap_or((None, 0));
    MergeSource::new(
        MergePriority::Profile,
        file,
        line,
        format!("profile \"{name}\""),
    )
}

fn pre_patch_winner(
    module: &Module,
    deepest: Option<(&str, &MergeRecord)>,
    include: Option<(&str, &MergeSource)>,
    layer_name: Option<&str>,
    path: &str,
) -> Option<MergeSource> {
    if let Some((_, record)) = deepest {
        return Some(record.winner.clone());
    }
    if let Some((_, source)) = include {
        return Some(source.clone());
    }
    layer_name.map(|name| synthesised_layer_source(module, name, path))
}

fn candidate_layer_name(candidate: &Candidate) -> Option<&str> {
    candidate.layer_name.as_deref()
}

fn candidate_display(
    candidate: &Candidate,
    module: &Module,
    root: &str,
    material: &SecretProfile,
    path: &str,
) -> (String, Option<String>) {
    if let Some(name) = candidate_layer_name(candidate) {
        let (file, _) = profile_body(module, name, path)
            .map(|node| {
                (
                    transform_file(
                        material,
                        root,
                        module.node_files.get(&node).map(String::as_str),
                    ),
                    module.node_spans.get(&node).map_or(0, |span| span.line),
                )
            })
            .unwrap_or((None, 0));
        return (redact_or(material, name), file);
    }
    let label = transform_merge_label(
        material,
        root,
        candidate.source.priority,
        &candidate.source.label,
    );
    let file = transform_file(material, root, candidate.source.file.as_deref());
    (label, file)
}

fn candidate_identity(
    candidate: &Candidate,
    module: &Module,
    root: &str,
    material: &SecretProfile,
    path: &str,
) -> (MergePriority, Option<String>, u32, String) {
    let (label, file) = candidate_display(candidate, module, root, material, path);
    (
        candidate.source.priority,
        file,
        candidate.source.line,
        label,
    )
}

fn winner_display(
    winner: &WinnerKind,
    module: &Module,
    root: &str,
    material: &SecretProfile,
    path: &str,
) -> (MergePriority, Option<String>, u32, String, Option<String>) {
    match winner {
        WinnerKind::Merge(source) | WinnerKind::Include(source) => (
            source.priority,
            transform_file(material, root, source.file.as_deref()),
            source.line,
            transform_merge_label(material, root, source.priority, &source.label),
            None,
        ),
        WinnerKind::LayerProfile { name, source } => {
            let (file, line) = profile_body(module, name, path)
                .map(|node| {
                    (
                        transform_file(
                            material,
                            root,
                            module.node_files.get(&node).map(String::as_str),
                        ),
                        module.node_spans.get(&node).map_or(0, |span| span.line),
                    )
                })
                .unwrap_or((
                    transform_file(material, root, source.file.as_deref()),
                    source.line,
                ));
            (
                MergePriority::Profile,
                file,
                line,
                redact_or(material, name),
                Some(name.clone()),
            )
        }
        WinnerKind::Span { file, line } => (
            MergePriority::Local,
            Some(file.clone()),
            *line,
            file.clone(),
            None,
        ),
        WinnerKind::Patch => (MergePriority::Local, None, 0, String::new(), None),
    }
}

#[allow(clippy::too_many_arguments)]
fn excluded(
    winner: &WinnerKind,
    candidate: &Candidate,
    module: &Module,
    document_file: &str,
    root: &str,
    material: &SecretProfile,
    path: &str,
) -> bool {
    if matches!(winner, WinnerKind::Patch) {
        return false;
    }
    let (winner_priority, winner_file, winner_line, winner_label, _) =
        winner_display(winner, module, root, material, path);
    if let WinnerKind::Span { file, line } = winner {
        return candidate.source.priority == MergePriority::Local
            && candidate.source.line == *line
            && transform_file(material, root, candidate.source.file.as_deref()).as_deref()
                == Some(file.as_str());
    }
    let (candidate_label, candidate_file) =
        candidate_display(candidate, module, root, material, path);
    let raw_winner = match winner {
        WinnerKind::Merge(source) | WinnerKind::Include(source) => Some(source),
        WinnerKind::LayerProfile { source, .. } => Some(source),
        _ => None,
    };
    if let Some(raw_winner) = raw_winner {
        if candidate.source == *raw_winner {
            return true;
        }
    }
    winner_priority == candidate.source.priority
        && winner_file == candidate_file
        && winner_line == candidate.source.line
        && winner_label == candidate_label
        && transform_file(material, root, Some(document_file)).is_some()
}

fn attribution_for(
    winner: &WinnerKind,
    module: &Module,
    root: &str,
    material: &SecretProfile,
    path: &str,
) -> Option<Attribution> {
    match winner {
        WinnerKind::Patch => Some(Attribution {
            kind: AttributionKind::Unknown,
            label: redact_or(material, PATCH_LABEL),
            file: None,
            line: None,
        }),
        WinnerKind::Span { file, line } => Some(Attribution {
            kind: AttributionKind::Local,
            label: file.clone(),
            file: Some(file.clone()),
            line: if *line > 0 { Some(*line) } else { None },
        }),
        WinnerKind::LayerProfile { name, .. } => {
            let (file, line) = profile_body(module, name, path)
                .map(|node| {
                    (
                        transform_file(
                            material,
                            root,
                            module.node_files.get(&node).map(String::as_str),
                        ),
                        module.node_spans.get(&node).map_or(0, |span| span.line),
                    )
                })
                .unwrap_or((None, 0));
            Some(Attribution {
                kind: AttributionKind::Profile,
                label: redact_or(material, name),
                file,
                line: if line > 0 { Some(line) } else { None },
            })
        }
        WinnerKind::Merge(source) | WinnerKind::Include(source) => {
            let kind = match source.priority {
                MergePriority::Local => AttributionKind::Local,
                MergePriority::Include => AttributionKind::Include,
                MergePriority::Profile => AttributionKind::Profile,
                MergePriority::Default => AttributionKind::Default,
            };
            Some(Attribution {
                kind,
                label: transform_merge_label(material, root, source.priority, &source.label),
                file: transform_file(material, root, source.file.as_deref()),
                line: if source.line > 0 {
                    Some(source.line)
                } else {
                    None
                },
            })
        }
    }
}

fn attribution_of_entry(record: &LineageRecord) -> Attribution {
    match &record.source {
        LineageSource::Document {
            file, line, label, ..
        } => Attribution {
            kind: AttributionKind::Local,
            label: label.clone().unwrap_or_default(),
            file: file.clone(),
            line: if *line > 0 { Some(*line) } else { None },
        },
        LineageSource::Include { file, line, label } => Attribution {
            kind: AttributionKind::Include,
            label: label.clone(),
            file: file.clone(),
            line: if *line > 0 { Some(*line) } else { None },
        },
        LineageSource::Profile { file, line, label } => Attribution {
            kind: AttributionKind::Profile,
            label: label.clone(),
            file: file.clone(),
            line: if *line > 0 { Some(*line) } else { None },
        },
        LineageSource::Default { file, line, label } => Attribution {
            kind: AttributionKind::Default,
            label: label.clone().unwrap_or_default(),
            file: file.clone(),
            line: if *line > 0 { Some(*line) } else { None },
        },
        LineageSource::Unknown { attribution, .. } => attribution.clone().unwrap_or(Attribution {
            kind: AttributionKind::Unknown,
            label: String::new(),
            file: None,
            line: None,
        }),
    }
}

fn patch_attribution(
    module: &Module,
    root: &str,
    material: &SecretProfile,
    path: &str,
) -> Attribution {
    let directives = patch_directives(module, path);
    let (file, line) = if directives.len() == 1 {
        let node = directives[0];
        match module.node_spans.get(&node) {
            Some(span) => (
                transform_file(
                    material,
                    root,
                    module.node_files.get(&node).map(String::as_str),
                ),
                if span.line > 0 { Some(span.line) } else { None },
            ),
            None => (None, None),
        }
    } else {
        (None, None)
    };
    Attribution {
        kind: AttributionKind::Unknown,
        label: redact_or(material, PATCH_LABEL),
        file,
        line,
    }
}

fn patch_directives(module: &Module, path: &str) -> Vec<NodeId> {
    let Some(query) = crate::parser::validate_patch_path(path).ok() else {
        return Vec::new();
    };
    let mut hits = Vec::new();
    for node in &module.patches {
        let Some(Node::PatchDirective { op }) = module.arena.get(node.0 as usize) else {
            continue;
        };
        let mut matched = false;
        for written in directive_paths(op) {
            let Ok(candidate) = crate::parser::validate_patch_path(&written) else {
                continue;
            };
            if segment_prefix(&candidate, &query) || segment_prefix(&query, &candidate) {
                matched = true;
                break;
            }
        }
        if matched {
            hits.push(*node);
        }
    }
    hits
}

fn directive_paths(op: &PatchOp) -> Vec<String> {
    match op {
        PatchOp::Set { path, .. } => vec![path.clone()],
        PatchOp::Remove { path } => vec![path.clone()],
        PatchOp::Rename { from, to } => {
            vec![from.clone(), crate::ir::rename_destination(from, to)]
        }
    }
}

fn segment_prefix(short: &[crate::parser::PathSeg], long: &[crate::parser::PathSeg]) -> bool {
    if short.len() > long.len() {
        return false;
    }
    for (left, right) in short.iter().zip(long.iter()) {
        match (left, right) {
            (crate::parser::PathSeg::Key(a), crate::parser::PathSeg::Key(b)) if a == b => {}
            (crate::parser::PathSeg::Index(a), crate::parser::PathSeg::Index(b)) if a == b => {}
            _ => return false,
        }
    }
    true
}

fn loser_source(
    candidate: &Candidate,
    module: &Module,
    root: &str,
    material: &SecretProfile,
    path: &str,
) -> LineageSource {
    if let Some(name) = candidate_layer_name(candidate) {
        let (file, line) = profile_body(module, name, path)
            .map(|node| {
                (
                    transform_file(
                        material,
                        root,
                        module.node_files.get(&node).map(String::as_str),
                    ),
                    module.node_spans.get(&node).map_or(0, |span| span.line),
                )
            })
            .unwrap_or((None, 0));
        return LineageSource::Profile {
            file,
            line,
            label: redact_or(material, name),
        };
    }
    let (label, file) = candidate_display(candidate, module, root, material, path);
    match candidate.source.priority {
        MergePriority::Include => LineageSource::Unknown {
            reason: UnknownReason::IncludeGraphNotRetained,
            attribution: Some(Attribution {
                kind: AttributionKind::Include,
                label,
                file,
                line: if candidate.source.line > 0 {
                    Some(candidate.source.line)
                } else {
                    None
                },
            }),
        },
        MergePriority::Local => LineageSource::Document {
            file,
            line: candidate.source.line,
            column: 0,
            label: Some(label),
        },
        MergePriority::Profile => LineageSource::Profile {
            file,
            line: candidate.source.line,
            label,
        },
        MergePriority::Default => LineageSource::Default {
            file,
            line: candidate.source.line,
            label: Some(label),
        },
    }
}

fn merge_source_variant(
    record: &MergeRecord,
    module: &Module,
    root: &str,
    material: &SecretProfile,
    span: &Option<SpanHit>,
    path: &str,
) -> LineageSource {
    let source = &record.winner;
    let label = transform_merge_label(material, root, source.priority, &source.label);
    let file = transform_file(material, root, source.file.as_deref());
    match source.priority {
        MergePriority::Profile => LineageSource::Profile {
            file,
            line: source.line,
            label,
        },
        MergePriority::Local => LineageSource::Document {
            file,
            line: source.line,
            column: span.as_ref().map_or(0, |hit| hit.column),
            label: Some(label),
        },
        MergePriority::Include => LineageSource::Include {
            file,
            line: source.line,
            label,
        },
        MergePriority::Default => LineageSource::Default {
            file,
            line: source.line,
            label: Some(label),
        },
    }
    .with_path(path, module)
}

trait WithPath {
    fn with_path(self, path: &str, module: &Module) -> Self;
}

impl WithPath for LineageSource {
    fn with_path(self, _path: &str, _module: &Module) -> Self {
        self
    }
}

fn replaced_effects(
    effects: &EffectMap,
    candidate: &Candidate,
    path: &str,
    material: &SecretProfile,
    root: &str,
    merges_truncated: bool,
) -> LineageEffects {
    if merges_truncated
        || candidate.from_b
        || candidate.from_c
        || candidate.source.priority == MergePriority::Include
    {
        return LineageEffects::Unknown;
    }
    let Some(losers) = effects.losers_for(path) else {
        return LineageEffects::Unknown;
    };
    let identity = matched_identity(material, &candidate.source);
    let mut matches: Vec<&EffectsView> = Vec::new();
    for loser in losers {
        if matched_identity(material, &loser.source) == identity {
            matches.push(&loser.effects);
        }
    }
    let Some(first) = matches.first() else {
        return LineageEffects::Unknown;
    };
    if matches.iter().any(|view| *view != *first) {
        return LineageEffects::Unknown;
    }
    match first {
        EffectsView::Unknown => LineageEffects::Unknown,
        EffectsView::Known(record) if record.details_truncated => LineageEffects::Unknown,
        EffectsView::Known(record) => LineageEffects::Known(effect_summary(record, material, root)),
    }
}

fn matched_identity(
    material: &SecretProfile,
    source: &MergeSource,
) -> (MergePriority, Option<String>, u32, String) {
    (
        source.priority,
        source.file.as_deref().map(|file| redact_or(material, file)),
        source.line,
        redact_or(material, &source.label),
    )
}

fn effect_summary(record: &EffectRecord, material: &SecretProfile, root: &str) -> EffectSummary {
    let mut includes: Vec<String> = record
        .includes
        .iter()
        .map(|label| {
            let unwrapped = unwrap_include_label(label);
            let redacted = redact_or(material, unwrapped);
            canonicalise_file(root, &redacted)
                .map(|canonical| redact_or(material, &canonical))
                .unwrap_or_else(|| UNNAMED_INCLUDE.to_string())
        })
        .collect();
    includes.sort();
    includes.dedup();
    EffectSummary {
        set: record.set.names().into_iter().map(str::to_string).collect(),
        reads_env: record.env.iter().cloned().collect(),
        contains_secret: Vec::new(),
        came_from_include: includes,
        came_from_profile: record.profiles.iter().cloned().collect(),
    }
}

/// The replaced-array rendering measured by the ceiling, without a
/// trailing LF.
fn canonical_projection(
    raw: &Value,
    redacted: &Value,
    path: &str,
) -> Result<(serde_json::Value, String), ()> {
    let segments = crate::parser::validate_patch_path(path).map_err(|_| ())?;
    let mut raw_node = raw;
    let mut redacted_node = redacted;
    for (index, segment) in segments.iter().enumerate() {
        let last = index + 1 == segments.len();
        match segment {
            crate::parser::PathSeg::Key(key) => {
                let (raw_table, redacted_table) = match (raw_node, redacted_node) {
                    (Value::Table(raw_table), Value::Table(redacted_table)) => {
                        (raw_table, redacted_table)
                    }
                    _ => return Err(()),
                };
                if raw_table.len() != redacted_table.len() {
                    return Err(());
                }
                let ordinal = raw_table
                    .keys()
                    .position(|candidate| candidate == key)
                    .ok_or(())?;
                raw_node = raw_table.get(key).ok_or(())?;
                redacted_node = redacted_table
                    .get_index(ordinal)
                    .map(|(_, value)| value)
                    .ok_or(())?;
                let _ = last;
            }
            crate::parser::PathSeg::Index(wanted) => {
                let (raw_items, redacted_items) = match (raw_node, redacted_node) {
                    (Value::Array(raw_items), Value::Array(redacted_items)) => {
                        (raw_items, redacted_items)
                    }
                    _ => return Err(()),
                };
                if raw_items.len() != redacted_items.len() {
                    return Err(());
                }
                raw_node = raw_items.get(*wanted).ok_or(())?;
                redacted_node = redacted_items.get(*wanted).ok_or(())?;
                let _ = last;
            }
        }
    }
    let json = value_to_json(redacted_node);
    let canonical = crate::envelope::canonical_json(&json);
    Ok((json, canonical))
}

fn projection_carries_material(
    material: &SecretProfile,
    json: &serde_json::Value,
    canonical: &str,
) -> bool {
    fn walk(value: &serde_json::Value, material: &SecretProfile) -> bool {
        match value {
            serde_json::Value::String(text) => material.redact_authored_text(text).is_some(),
            serde_json::Value::Array(items) => items.iter().any(|item| walk(item, material)),
            serde_json::Value::Object(map) => map.iter().any(|(key, value)| {
                material.redact_authored_text(key).is_some() || walk(value, material)
            }),
            _ => false,
        }
    }
    walk(json, material) || material.redact_authored_text(canonical).is_some()
}

fn path_reason(
    material: &SecretProfile,
    projection_path: &str,
    redacted_path: &str,
    error: &str,
) -> String {
    let unknown_prefix = format!("unknown path `{projection_path}`: ");
    let invalid_prefix = format!("invalid demand path `{projection_path}`: ");
    let rebuilt = if let Some(remainder) = error.strip_prefix(&unknown_prefix) {
        match remainder {
            "no such key" | "index out of bounds" | "shape mismatch" => {
                Some(format!("unknown path `{redacted_path}`: {remainder}"))
            }
            _ => None,
        }
    } else if let Some(remainder) = error.strip_prefix(&invalid_prefix) {
        let body = if remainder == "empty path" || remainder == "empty segment" {
            Some(remainder.to_string())
        } else if remainder.starts_with("invalid key `") {
            Some(format!(
                "invalid key `{redacted_path}` in segment `{redacted_path}`"
            ))
        } else if remainder.starts_with("unexpected text in segment `") {
            Some(format!("unexpected text in segment `{redacted_path}`"))
        } else if remainder.starts_with("unclosed bracket in segment `") {
            Some(format!("unclosed bracket in segment `{redacted_path}`"))
        } else if remainder.starts_with("array index must be a non-negative integer in `") {
            Some(format!(
                "array index must be a non-negative integer in `{redacted_path}`"
            ))
        } else {
            None
        };
        body.map(|body| format!("invalid demand path `{redacted_path}`: {body}"))
    } else {
        None
    };
    let reason = rebuilt.unwrap_or_else(|| "path resolution failed".to_string());
    redact_or(material, &reason)
}

// ---------------------------------------------------------------------------
// JSON rendering
// ---------------------------------------------------------------------------

fn push_json_string(out: &mut String, text: &str) {
    out.push_str(&serde_json::to_string(text).expect("string serialises"));
}

fn push_string_array(out: &mut String, values: &[String]) {
    out.push('[');
    for (index, value) in values.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        push_json_string(out, value);
    }
    out.push(']');
}

fn push_opt_string(out: &mut String, value: &Option<String>) {
    match value {
        Some(value) => push_json_string(out, value),
        None => out.push_str("null"),
    }
}

fn push_zero_or_null(out: &mut String, value: u32) {
    if value == 0 {
        out.push('0');
    } else {
        out.push_str(&value.to_string());
    }
}

fn render_json_record(record: &LineageRecord, out: &mut String) {
    out.push_str("{\"at\":");
    match &record.at {
        LineageTime::Unknown => out.push_str("\"unknown\""),
        LineageTime::Log {
            index,
            address,
            publisher,
        } => {
            out.push_str("{\"address\":");
            push_json_string(out, address);
            out.push_str(",\"index\":");
            out.push_str(&index.to_string());
            out.push_str(",\"publisher\":");
            push_json_string(out, publisher);
            out.push('}');
        }
    }
    out.push_str(",\"effects\":");
    match &record.effects {
        LineageEffects::Unknown => out.push_str("\"unknown\""),
        LineageEffects::Known(summary) => {
            out.push_str("{\"came-from-include\":");
            push_string_array(out, &summary.came_from_include);
            out.push_str(",\"came-from-profile\":");
            push_string_array(out, &summary.came_from_profile);
            out.push_str(",\"contains-secret\":");
            push_string_array(out, &summary.contains_secret);
            out.push_str(",\"reads-env\":");
            push_string_array(out, &summary.reads_env);
            out.push_str(",\"set\":");
            push_string_array(out, &summary.set);
            out.push('}');
        }
    }
    out.push_str(",\"path\":");
    push_json_string(out, &record.path);
    out.push_str(",\"receipt\":");
    push_opt_string(out, &record.receipt);
    out.push_str(",\"replaced\":[");
    for (index, entry) in record.replaced.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        render_json_record(entry, out);
    }
    out.push(']');
    out.push_str(",\"replaced_truncated\":");
    out.push_str(if record.replaced_truncated {
        "true"
    } else {
        "false"
    });
    out.push_str(",\"source\":");
    render_json_source(&record.source, out);
    out.push_str(",\"value_hash\":");
    match &record.value_hash {
        LineageHash::Sha256(hash) => {
            out.push_str("{\"sha256\":");
            push_json_string(out, hash);
            out.push('}');
        }
        LineageHash::Withheld { reason } => {
            out.push_str("{\"withheld\":{\"reason\":");
            push_json_string(out, reason);
            out.push_str("}}");
        }
    }
    out.push('}');
}

fn render_json_source(source: &LineageSource, out: &mut String) {
    match source {
        LineageSource::Document {
            file,
            line,
            column,
            label,
        } => {
            out.push_str("{\"column\":");
            out.push_str(&column.to_string());
            out.push_str(",\"file\":");
            push_opt_string(out, file);
            out.push_str(",\"kind\":\"document\",\"label\":");
            push_opt_string(out, label);
            out.push_str(",\"line\":");
            push_zero_or_null(out, *line);
            out.push('}');
        }
        LineageSource::Include { file, line, label } => {
            out.push_str("{\"file\":");
            push_opt_string(out, file);
            out.push_str(",\"kind\":\"include\",\"label\":");
            push_json_string(out, label);
            out.push_str(",\"line\":");
            push_zero_or_null(out, *line);
            out.push('}');
        }
        LineageSource::Profile { file, line, label } => {
            out.push_str("{\"file\":");
            push_opt_string(out, file);
            out.push_str(",\"kind\":\"profile\",\"label\":");
            push_json_string(out, label);
            out.push_str(",\"line\":");
            push_zero_or_null(out, *line);
            out.push('}');
        }
        LineageSource::Default { file, line, label } => {
            out.push_str("{\"file\":");
            push_opt_string(out, file);
            out.push_str(",\"kind\":\"default\",\"label\":");
            push_opt_string(out, label);
            out.push_str(",\"line\":");
            push_zero_or_null(out, *line);
            out.push('}');
        }
        LineageSource::Unknown {
            reason,
            attribution,
        } => {
            out.push_str("{\"attribution\":");
            match attribution {
                Some(attribution) => render_json_attribution(attribution, out),
                None => out.push_str("null"),
            }
            out.push_str(",\"kind\":\"unknown\",\"reason\":");
            push_json_string(out, unknown_reason(reason));
            out.push('}');
        }
    }
}

fn render_json_attribution(attribution: &Attribution, out: &mut String) {
    out.push_str("{\"file\":");
    push_opt_string(out, &attribution.file);
    out.push_str(",\"kind\":");
    push_json_string(out, attribution_kind(attribution.kind));
    out.push_str(",\"label\":");
    push_json_string(out, &attribution.label);
    out.push_str(",\"line\":");
    match attribution.line {
        Some(line) => out.push_str(&line.to_string()),
        None => out.push_str("null"),
    }
    out.push('}');
}

fn unknown_reason(reason: &UnknownReason) -> &'static str {
    match reason {
        UnknownReason::NotEvaluated => "not-evaluated",
        UnknownReason::NoMergeRecord => "no-merge-record",
        UnknownReason::IncludeGraphNotRetained => "include-graph-not-retained",
        UnknownReason::AmbiguousWinner => "ambiguous-winner",
    }
}

fn attribution_kind(kind: AttributionKind) -> &'static str {
    match kind {
        AttributionKind::Local => "local",
        AttributionKind::Include => "include",
        AttributionKind::Profile => "profile",
        AttributionKind::Default => "default",
        AttributionKind::Unknown => "unknown",
    }
}

// ---------------------------------------------------------------------------
// Text rendering
// ---------------------------------------------------------------------------

fn push_indent(out: &mut String, width: usize) {
    for _ in 0..width {
        out.push(' ');
    }
}

fn render_text_record(record: &LineageRecord, indent: usize, out: &mut String) {
    push_indent(out, indent);
    out.push_str(&record.path);
    out.push('\n');
    let field = indent + 2;
    push_indent(out, field);
    out.push_str("value: ");
    match &record.value_hash {
        LineageHash::Sha256(hash) => {
            out.push_str("sha256:");
            out.push_str(hash);
        }
        LineageHash::Withheld { reason } => {
            out.push_str("withheld (");
            out.push_str(reason);
            out.push(')');
        }
    }
    out.push('\n');
    push_indent(out, field);
    out.push_str("source: ");
    render_text_source(&record.source, out);
    out.push('\n');
    push_indent(out, field);
    out.push_str("effects: ");
    match &record.effects {
        LineageEffects::Unknown => out.push_str("unknown"),
        LineageEffects::Known(summary) if summary.set.is_empty() => out.push_str("none"),
        LineageEffects::Known(summary) => {
            out.push_str(&summary.set.join(", "));
            for (name, values) in [
                ("reads-env", &summary.reads_env),
                ("came-from-include", &summary.came_from_include),
                ("came-from-profile", &summary.came_from_profile),
            ] {
                if values.is_empty() {
                    continue;
                }
                out.push('\n');
                push_indent(out, field + 2);
                out.push_str(name);
                out.push_str(": ");
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.push_str(", ");
                    }
                    push_json_string(out, value);
                }
            }
        }
    }
    out.push('\n');
    push_indent(out, field);
    out.push_str("replaced: ");
    if record.replaced.is_empty() {
        out.push_str("none");
    } else {
        out.push_str(&record.replaced.len().to_string());
    }
    if record.replaced_truncated {
        out.push_str(" (truncated)");
    }
    out.push('\n');
    for entry in &record.replaced {
        render_text_record(entry, indent + 4, out);
    }
    push_indent(out, field);
    out.push_str("receipt: ");
    match &record.receipt {
        Some(receipt) => push_json_string(out, receipt),
        None => out.push_str("none"),
    }
    out.push('\n');
    push_indent(out, field);
    out.push_str("at: ");
    match &record.at {
        LineageTime::Unknown => out.push_str("unknown"),
        LineageTime::Log {
            index,
            address,
            publisher,
        } => {
            out.push_str("log ");
            out.push_str(&index.to_string());
            out.push(' ');
            push_json_string(out, address);
            out.push(' ');
            push_json_string(out, publisher);
        }
    }
    out.push('\n');
}

fn render_text_source(source: &LineageSource, out: &mut String) {
    match source {
        LineageSource::Document {
            file,
            line,
            column,
            label,
        } => {
            out.push_str("document");
            if let Some(label) = label {
                out.push(' ');
                push_json_string(out, label);
            }
            push_text_at(out, file, *line, Some(*column));
        }
        LineageSource::Include { file, line, label } => {
            out.push_str("include ");
            push_json_string(out, label);
            push_text_at(out, file, *line, None);
        }
        LineageSource::Profile { file, line, label } => {
            out.push_str("profile ");
            push_json_string(out, label);
            push_text_at(out, file, *line, None);
        }
        LineageSource::Default { file, line, label } => {
            out.push_str("default");
            if let Some(label) = label {
                out.push(' ');
                push_json_string(out, label);
            }
            push_text_at(out, file, *line, None);
        }
        LineageSource::Unknown {
            reason,
            attribution,
        } => {
            out.push_str("unknown (");
            out.push_str(unknown_reason(reason));
            if let Some(attribution) = attribution {
                out.push_str("; ");
                out.push_str(attribution_kind(attribution.kind));
                out.push(' ');
                push_json_string(out, &attribution.label);
                push_text_at(out, &attribution.file, attribution.line.unwrap_or(0), None);
            }
            out.push(')');
        }
    }
}

fn push_text_at(out: &mut String, file: &Option<String>, line: u32, column: Option<u32>) {
    match file {
        Some(file) if line > 0 => {
            out.push_str(" at ");
            push_json_string(out, file);
            out.push(':');
            out.push_str(&line.to_string());
            if let Some(column) = column {
                if column > 0 {
                    out.push(':');
                    out.push_str(&column.to_string());
                }
            }
        }
        Some(file) => {
            out.push_str(" at ");
            push_json_string(out, file);
        }
        None if line > 0 => {
            out.push_str(" at line ");
            out.push_str(&line.to_string());
        }
        None => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::Engine;
    use crate::unify::{MergePriority, MergeSource};
    use sha2::{Digest, Sha256};

    fn evaluate_doc(
        source: &str,
        env: &[(&str, &str)],
    ) -> (
        Engine,
        Module,
        Value,
        LayerMap,
        MergeProvenance,
        SecretRedactor,
    ) {
        let module = crate::parse(source, "doc.active").expect("parse");
        let engine = Engine::hermetic().with_env(std::collections::HashMap::from_iter(
            env.iter().map(|(k, v)| (k.to_string(), v.to_string())),
        ));
        let (value, _diags, layers, merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        (engine, module, value, layers, merges, seeds)
    }

    fn assemble_with(
        source: &str,
        path: &str,
        history: usize,
        env: &[(&str, &str)],
    ) -> LineageRecord {
        let (engine, module, value, layers, merges, seeds) = evaluate_doc(source, env);
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let effects = effect_map(&module, &layers, Some(&merges), Some(&material));
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: "",
            document_file: "doc.active",
            path,
            history,
        };
        assemble_lineage(&input).expect("assemble")
    }

    fn sha256_of(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        format!("{:x}", hasher.finalize())
    }

    fn base_record(label: String) -> LineageRecord {
        LineageRecord {
            path: "p".to_string(),
            value_hash: LineageHash::Sha256("0".repeat(64)),
            source: LineageSource::Document {
                file: Some("doc.active".to_string()),
                line: 1,
                column: 1,
                label: Some(label),
            },
            replaced: Vec::new(),
            replaced_truncated: false,
            effects: LineageEffects::Known(EffectSummary {
                set: Vec::new(),
                reads_env: Vec::new(),
                contains_secret: Vec::new(),
                came_from_include: Vec::new(),
                came_from_profile: Vec::new(),
            }),
            receipt: None,
            at: LineageTime::Unknown,
        }
    }

    #[test]
    fn lineage_value_hash_canonical_redacted() {
        let record = assemble_with("xab = \"xab\"\n", "xab", 1, &[]);
        let expected = sha256_of(b"\"xab\"");
        match &record.value_hash {
            LineageHash::Sha256(hash) => assert_eq!(hash, &expected),
            other => panic!("expected canonical hash, got {other:?}"),
        }
        let rendered = render_lineage_json(&record);
        assert!(!rendered.contains("***SECRET***"));
        assert!(rendered.contains(&expected));

        let quoted = assemble_with("a = \"a\\\"\"\n", "a", 1, &[]);
        let expected_quoted = sha256_of(b"\"a\\\"\"");
        match &quoted.value_hash {
            LineageHash::Sha256(hash) => assert_eq!(hash, &expected_quoted),
            other => panic!("expected escaped hash, got {other:?}"),
        }
        let lf = assemble_with("a = \"a\\n\"\n", "a", 1, &[]);
        let expected_lf = sha256_of(b"\"a\\n\"");
        match &lf.value_hash {
            LineageHash::Sha256(hash) => assert_eq!(hash, &expected_lf),
            other => panic!("expected LF hash, got {other:?}"),
        }
    }

    #[test]
    fn lineage_value_hash_withheld_unknown_effects() {
        let module = crate::parse("x = secret(\"ab\")\n", "doc.active").expect("parse");
        let engine = Engine::hermetic();
        let (value, _diags, layers, _merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let mut merges = MergeProvenance::with_limit(0);
        merges.record_for_test(
            "x",
            MergeSource::new(
                MergePriority::Profile,
                Some("doc.active".to_string()),
                1,
                "prod",
            ),
        );
        assert!(merges.truncated());
        let effects = effect_map(&module, &layers, Some(&merges), Some(&material));
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: "",
            document_file: "doc.active",
            path: "x",
            history: 1,
        };
        let record = assemble_lineage(&input).expect("assemble");
        assert!(matches!(record.effects, LineageEffects::Unknown));
        assert!(matches!(
            record.value_hash,
            LineageHash::Withheld {
                reason: "effects-unknown"
            }
        ));
        match &record.source {
            LineageSource::Unknown {
                reason,
                attribution,
            } => {
                assert!(matches!(reason, UnknownReason::NotEvaluated));
                if let Some(attribution) = attribution {
                    assert_ne!(attribution.kind, AttributionKind::Local);
                }
            }
            other => panic!("expected truncated Unknown, got {other:?}"),
        }
        assert!(record.replaced.is_empty());
        assert!(record.replaced_truncated);
    }

    #[test]
    fn lineage_value_hash_withheld_contains_secret() {
        let record = assemble_with("token = secret(\"ab\")\n", "token", 1, &[]);
        assert!(matches!(
            record.value_hash,
            LineageHash::Withheld {
                reason: "contains-secret"
            }
        ));
        assert!(matches!(record.effects, LineageEffects::Known(_)));
        let rendered = render_lineage_json(&record);
        assert!(!rendered.contains("sha256:\""));
        assert!(rendered.contains("\"reason\":\"contains-secret\""));
    }

    #[test]
    fn lineage_value_hash_parallel_walk_marker_key_positional() {
        let first = assemble_with("a = env.X\n", "a", 1, &[("X", "1")]);
        let second = assemble_with("a = env.X\n", "a", 1, &[("X", "2")]);
        let summary = |record: &LineageRecord| match &record.effects {
            LineageEffects::Known(summary) => summary.clone(),
            LineageEffects::Unknown => panic!("expected Known effects"),
        };
        let left = summary(&first);
        let right = summary(&second);
        assert_eq!(left.set, right.set);
        assert_eq!(left.reads_env, right.reads_env);
        assert_eq!(left.came_from_include, right.came_from_include);
        assert_eq!(left.came_from_profile, right.came_from_profile);
        let hash = |record: &LineageRecord| match &record.value_hash {
            LineageHash::Sha256(hash) => hash.clone(),
            other => panic!("expected hash, got {other:?}"),
        };
        assert_ne!(hash(&first), hash(&second));
    }

    #[test]
    fn lineage_receipt_at_null_unknown_v1() {
        let record = assemble_with("a = 1\n", "a", 1, &[]);
        assert!(record.receipt.is_none());
        assert!(matches!(record.at, LineageTime::Unknown));
    }

    #[test]
    fn lineage_json_grammar_exact_keys() {
        let record = base_record("label".to_string());
        let rendered = render_lineage_json(&record);
        let expected = concat!(
            "{\"at\":\"unknown\",\"effects\":{\"came-from-include\":[],",
            "\"came-from-profile\":[],\"contains-secret\":[],\"reads-env\":[],",
            "\"set\":[]},\"path\":\"p\",\"receipt\":null,\"replaced\":[],",
            "\"replaced_truncated\":false,\"source\":{\"column\":1,",
            "\"file\":\"doc.active\",\"kind\":\"document\",\"label\":\"label\",",
            "\"line\":1},\"value_hash\":{\"sha256\":\"",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "\"}}\n"
        );
        assert_eq!(rendered, expected);
        assert!(rendered.ends_with('\n'));
    }

    #[test]
    fn lineage_text_grammar_exact() {
        let record = base_record("label".to_string());
        let rendered = render_lineage_text(&record);
        let expected = concat!(
            "p\n",
            "  value: sha256:0000000000000000000000000000000000000000000000000000000000000000\n",
            "  source: document \"label\" at \"doc.active\":1:1\n",
            "  effects: none\n",
            "  replaced: none\n",
            "  receipt: none\n",
            "  at: unknown\n"
        );
        assert_eq!(rendered, expected);
        assert!(rendered.ends_with('\n'));
        assert!(!rendered.contains('\t'));
    }

    #[test]
    fn lineage_source_text_transform_redacts_and_canonicalises() {
        let module = crate::parse("s = secret(\"ab\")\n", "doc.active").expect("parse");
        let material = SecretProfile::analyze(&module);
        assert_eq!(
            transform_merge_label(
                &material,
                "",
                MergePriority::Include,
                "include \"lib/a.active\""
            ),
            "lib/a.active"
        );
        assert_eq!(
            transform_merge_label(&material, "", MergePriority::Profile, "profile \"prod\""),
            "prod"
        );
        assert_eq!(
            transform_merge_label(&material, "", MergePriority::Include, "include \"ab\""),
            "***SECRET***"
        );
        assert_eq!(
            transform_file(&material, "", Some("a/b")),
            Some("a/b".to_string())
        );
        assert_eq!(
            transform_file(&material, "dir", Some("dir/doc.active")),
            Some("doc.active".to_string())
        );
        assert_eq!(
            transform_file(&material, "", Some("./dir/doc.active")),
            Some("dir/doc.active".to_string())
        );
        assert_eq!(
            transform_file(&material, "", Some("/etc/passwd")),
            Some("passwd".to_string())
        );
        assert_eq!(
            transform_file(&material, "", Some("C:\\secret\\file.active")),
            Some("file.active".to_string())
        );
        assert_eq!(
            transform_merge_label(&material, "", MergePriority::Local, "local @patch"),
            "local @patch"
        );
    }

    #[test]
    fn lineage_source_precedence_truncated_patched_secret_profile() {
        let truncated = assemble_with("a = 1\n", "a", 1, &[]);
        let _ = truncated;

        let module = crate::parse("a = 1\n", "doc.active").expect("parse");
        let engine = Engine::hermetic();
        let (value, _diags, layers, _merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let mut merges = MergeProvenance::new();
        merges.record_for_test(
            "a",
            MergeSource::new(
                MergePriority::Local,
                Some("doc.active".to_string()),
                1,
                "local",
            ),
        );
        merges.mark_patched("a");
        let effects = effect_map(&module, &layers, Some(&merges), Some(&material));
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: "",
            document_file: "doc.active",
            path: "a",
            history: 1,
        };
        let patched = assemble_lineage(&input).expect("assemble");
        match &patched.source {
            LineageSource::Unknown {
                reason,
                attribution,
            } => {
                assert!(matches!(reason, UnknownReason::NoMergeRecord));
                let attribution = attribution.as_ref().expect("patch attribution");
                assert!(matches!(attribution.kind, AttributionKind::Unknown));
                assert_eq!(attribution.label, "@patch");
            }
            other => panic!("expected patched Unknown, got {other:?}"),
        }

        let secret = assemble_with(
            "active_profile = \"prod\"\nprofile \"prod\" { token = secret(\"ab\") }\n",
            "token",
            1,
            &[],
        );
        match &secret.source {
            LineageSource::Unknown { reason, .. } => {
                assert!(matches!(reason, UnknownReason::AmbiguousWinner))
            }
            other => panic!("expected secret-profile Unknown, got {other:?}"),
        }

        // 0106 channel: parse-time displacement records replaced_sources
        // and leaves no merge record at the path.
        let dir106 = temp_dir("0106-channel");
        std::fs::write(dir106.join("lib.active"), "service = { timeout = 10 }\n")
            .expect("write lib");
        std::fs::write(
            dir106.join("doc.active"),
            "include \"lib.active\"\nservice = { timeout = 20 }\n",
        )
        .expect("write doc");
        let module106 =
            crate::parse_file(&dir106.join("doc.active"), Default::default()).expect("parse 0106");
        let engine106 = Engine::hermetic();
        let (_, _, _, merges106, _) = engine106
            .evaluate_with_layers_merges_and_seeds(&module106)
            .expect("evaluate 0106");
        assert!(module106.replaced_sources.contains_key("service.timeout"));
        assert!(merges106.get("service.timeout").is_none());
        let _ = std::fs::remove_dir_all(&dir106);

        // 0108 channel (BUD-RULING-0108): a selected profile overrides the
        // path, two includes disagree, replaced_sources stays empty, and
        // the merge record's losers carry both Include sources.
        let dir108 = temp_dir("0108-channel");
        std::fs::write(dir108.join("a.active"), "service = { timeout = 10 }\n").expect("write a");
        std::fs::write(dir108.join("b.active"), "service = { timeout = 20 }\n").expect("write b");
        std::fs::write(
            dir108.join("doc.active"),
            "include \"a.active\"\ninclude \"b.active\"\nactive_profile = \"prod\"\nprofile \"prod\" {\n  service = { timeout = 30 }\n}\n",
        )
        .expect("write doc");
        let module108 =
            crate::parse_file(&dir108.join("doc.active"), Default::default()).expect("parse 0108");
        let engine108 = Engine::hermetic();
        let (value108, diags108, layers108, merges108, seeds108) = engine108
            .evaluate_with_layers_merges_and_seeds(&module108)
            .expect("evaluate 0108");
        assert!(!module108.replaced_sources.contains_key("service.timeout"));
        let merge108 = merges108.get("service.timeout").expect("merge record 0108");
        assert_eq!(merge108.winner.priority, MergePriority::Profile);
        assert!(merge108
            .losers
            .iter()
            .any(|source| source.priority == MergePriority::Include));
        assert!(diags108.iter().any(|d| d.code == "E046"));
        let material108 = SecretProfile::for_engine(&module108, &engine108, &seeds108);
        let effects108 = effect_map(&module108, &layers108, Some(&merges108), Some(&material108));
        let input108 = LineageInput {
            module: &module108,
            value: &value108,
            layers: &layers108,
            merges: &merges108,
            effects: &effects108,
            material: &material108,
            document_root: dir108.to_str().expect("root"),
            document_file: "doc.active",
            path: "service.timeout",
            history: 3,
        };
        let lineage108 = assemble_lineage(&input108).expect("assemble 0108");
        assert_eq!(lineage108.replaced.len(), 3);
        assert!(!lineage108.replaced_truncated);
        assert!(matches!(lineage108.source, LineageSource::Profile { .. }));
        let _ = std::fs::remove_dir_all(&dir108);
    }

    #[test]
    fn lineage_container_merge_does_not_prove_a_dotted_child() {
        let record = assemble_files(
            &[(
                "main.active",
                "active_profile = \"prod\"\nprofile \"prod\" {\n  service = { port = 1 }\n}\nservice = { host = \"h\", port = 2 }\n",
            )],
            "main.active",
            "service.host",
            1,
            &[],
        );
        match &record.source {
            LineageSource::Document { .. } => {}
            other => panic!("container merge must not prove a dotted child: {other:?}"),
        }
        if let LineageEffects::Known(summary) = &record.effects {
            assert!(!summary.set.iter().any(|set| set == "came-from-profile"));
        } else {
            panic!("expected Known effects for the base child");
        }
    }

    #[test]
    fn lineage_effects_truncation_sets_replaced_truncated() {
        // Zero replacements: a truncated effect map still marks the chain.
        let (engine, module, value, layers, merges, seeds) = evaluate_doc("a = 1\n", &[]);
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let mut effects = crate::effects::EffectMap::new();
        effects.force_truncated();
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: "",
            document_file: "doc.active",
            path: "a",
            history: 1,
        };
        let record = assemble_lineage(&input).expect("assemble");
        assert!(record.replaced.is_empty());
        assert!(record.replaced_truncated);

        // One replacement: the same flag with a retained candidate.
        let (engine, module, value, layers, merges, seeds) = evaluate_doc(
            "active_profile = \"prod\"\nprofile \"prod\" {\n  a = 2\n}\na = 1\n",
            &[],
        );
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let mut effects = crate::effects::EffectMap::new();
        effects.force_truncated();
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: "",
            document_file: "doc.active",
            path: "a",
            history: 2,
        };
        let record = assemble_lineage(&input).expect("assemble");
        assert_eq!(record.replaced.len(), 1);
        assert!(record.replaced_truncated);
        assert!(matches!(
            record.replaced[0].effects,
            LineageEffects::Unknown
        ));
    }

    #[test]
    fn lineage_patched_predecessor_marks_truncated() {
        let record = assemble_with("a = 1\n@patch(\"a\", 2)\n", "a", 1, &[]);
        // The pre-patch document value is not retained by the patch
        // transform, so the history is explicitly incomplete.
        assert!(record.replaced.is_empty());
        assert!(record.replaced_truncated);
        assert!(matches!(
            record.source,
            LineageSource::Unknown {
                reason: UnknownReason::NoMergeRecord,
                ..
            }
        ));
    }

    #[test]
    fn lineage_truncated_row_never_local_attribution() {
        let mut module = crate::parse("a = 1\n", "doc.active").expect("parse");
        module.replaced_sources.insert(
            "a".to_string(),
            vec![MergeSource::new(
                MergePriority::Local,
                Some("doc.active".to_string()),
                1,
                "local",
            )],
        );
        let engine = Engine::hermetic();
        let (value, _diags, layers, _merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let mut merges = MergeProvenance::with_limit(0);
        merges.record_for_test(
            "other",
            MergeSource::new(
                MergePriority::Profile,
                Some("doc.active".to_string()),
                1,
                "prod",
            ),
        );
        assert!(merges.truncated());
        let effects = effect_map(&module, &layers, Some(&merges), Some(&material));
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: "",
            document_file: "doc.active",
            path: "a",
            history: 1,
        };
        let record = assemble_lineage(&input).expect("assemble");
        match &record.source {
            LineageSource::Unknown {
                reason,
                attribution,
            } => {
                assert!(matches!(reason, UnknownReason::NotEvaluated));
                if let Some(attribution) = attribution {
                    assert_ne!(attribution.kind, AttributionKind::Local);
                }
            }
            other => panic!("expected truncated Unknown, got {other:?}"),
        }
    }

    #[test]
    fn lineage_candidate_dedup_is_linear() {
        let sources: Vec<MergeSource> = (0..20_000)
            .map(|index| {
                MergeSource::new(
                    MergePriority::Include,
                    Some("lib.active".to_string()),
                    (index % 1000) + 1,
                    format!("include \"x{index}\""),
                )
            })
            .collect();
        let start = std::time::Instant::now();
        let record = assemble_with_replaced(sources, 8);
        let elapsed = start.elapsed();
        assert!(
            elapsed < std::time::Duration::from_secs(10),
            "candidate dedup took {elapsed:?}"
        );
        assert!(record.replaced_truncated);
    }

    #[test]
    fn lineage_default_unreachable_schema_fill_unknown() {
        let module = crate::parse("a = 1\n", "doc.active").expect("parse");
        let engine = Engine::hermetic();
        let (value, _diags, layers, _merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let mut merges = MergeProvenance::new();
        merges.record_for_test(
            "a",
            MergeSource::new(
                MergePriority::Default,
                Some("lib.active".to_string()),
                3,
                "lib.active",
            ),
        );
        let effects = effect_map(&module, &layers, Some(&merges), Some(&material));
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: "",
            document_file: "doc.active",
            path: "a",
            history: 1,
        };
        let record = assemble_lineage(&input).expect("assemble");
        match &record.source {
            LineageSource::Default { file, line, label } => {
                assert_eq!(file.as_deref(), Some("lib.active"));
                assert_eq!(*line, 3);
                assert_eq!(label.as_deref(), Some("lib.active"));
            }
            other => panic!("expected Default, got {other:?}"),
        }

        let fill = assemble_with("schema = { a = Int(default = 5) }\n", "a", 1, &[]);
        assert!(matches!(
            fill.source,
            LineageSource::Unknown {
                reason: UnknownReason::NoMergeRecord,
                ..
            }
        ));
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "active-lineage-{tag}-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn assemble_files(
        files: &[(&str, &str)],
        main: &str,
        path: &str,
        history: usize,
        env: &[(&str, &str)],
    ) -> LineageRecord {
        let dir = temp_dir("files");
        for (name, content) in files {
            std::fs::write(dir.join(name), content).expect("write fixture");
        }
        let main_path = dir.join(main);
        let module = crate::parse_file(&main_path, crate::parser::ParseOptions::default())
            .expect("parse file");
        let engine = Engine::hermetic().with_env(std::collections::HashMap::from_iter(
            env.iter().map(|(k, v)| (k.to_string(), v.to_string())),
        ));
        let (value, _diags, layers, merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let effects = effect_map(&module, &layers, Some(&merges), Some(&material));
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: dir.to_str().expect("root"),
            document_file: main,
            path,
            history,
        };
        let record = assemble_lineage(&input).expect("assemble");
        let _ = std::fs::remove_dir_all(&dir);
        record
    }

    #[test]
    fn lineage_replaced_union_dedup_unknown_wins() {
        let record = assemble_files(
            &[
                ("lib.active", "a = 3\n"),
                (
                    "main.active",
                    "include \"lib.active\"\nactive_profile = \"prod\"\nprofile \"prod\" { a = 2 }\na = 1\n",
                ),
            ],
            "main.active",
            "a",
            8,
            &[],
        );
        assert_eq!(record.replaced.len(), 2);
        assert!(matches!(
            record.replaced[0].source,
            LineageSource::Document { .. }
        ));
        match &record.replaced[1].source {
            LineageSource::Unknown {
                reason,
                attribution,
            } => {
                assert!(matches!(reason, UnknownReason::IncludeGraphNotRetained));
                assert_eq!(
                    attribution.as_ref().map(|entry| entry.kind),
                    Some(AttributionKind::Include)
                );
            }
            other => panic!("expected include loser Unknown, got {other:?}"),
        }
        assert!(!record.replaced_truncated);
    }

    #[test]
    fn lineage_replaced_order_priority_desc_reverse_live() {
        let record = assemble_files(
            &[
                ("lib.active", "a = 3\n"),
                (
                    "main.active",
                    "include \"lib.active\"\nactive_profile = \"prod\"\nprofile \"prod\" { a = 2 }\na = 1\n",
                ),
            ],
            "main.active",
            "a",
            1,
            &[],
        );
        assert_eq!(record.replaced.len(), 1);
        assert!(matches!(
            record.replaced[0].source,
            LineageSource::Document { .. }
        ));
        assert!(record.replaced_truncated);
        let text = render_lineage_text(&record);
        assert!(!text.contains("newest"));
        assert!(!text.contains("oldest"));
    }

    #[test]
    fn lineage_loser_effects_matching_and_truncated_iff() {
        let record = assemble_files(
            &[
                ("lib.active", "a = 3\n"),
                (
                    "main.active",
                    "include \"lib.active\"\nactive_profile = \"prod\"\nprofile \"prod\" { a = 2 }\na = env.X\n",
                ),
            ],
            "main.active",
            "a",
            2,
            &[("X", "1")],
        );
        assert_eq!(record.replaced.len(), 2);
        match &record.replaced[0].effects {
            LineageEffects::Known(summary) => {
                assert!(summary.set.contains(&"reads-env".to_string()));
                assert!(summary.reads_env.contains(&"X".to_string()));
            }
            LineageEffects::Unknown => panic!("matched loser must be Known"),
        }
        assert!(matches!(
            record.replaced[1].effects,
            LineageEffects::Unknown
        ));
        assert!(!record.replaced_truncated);
    }

    fn padded_record(pad: usize) -> LineageRecord {
        base_record("a".repeat(pad))
    }

    fn pad_to(target: usize, format: LineageFormat) -> LineageRecord {
        let base = padded_record(0);
        let base_len = match format {
            LineageFormat::Json => render_lineage_json(&base).len(),
            LineageFormat::Text => render_lineage_text(&base).len(),
        };
        padded_record(target - base_len)
    }

    #[test]
    fn lineage_chain_at_cap_emits() {
        let json = pad_to(MAX_LINEAGE_BYTES, LineageFormat::Json);
        let rendered_json = render_lineage_json(&json);
        assert_eq!(rendered_json.len(), MAX_LINEAGE_BYTES);
        assert!(lineage_output_within_ceiling(&rendered_json));
        assert!(!json.replaced_truncated);
        let text = pad_to(MAX_LINEAGE_BYTES, LineageFormat::Text);
        let rendered_text = render_lineage_text(&text);
        assert_eq!(rendered_text.len(), MAX_LINEAGE_BYTES);
        assert!(lineage_output_within_ceiling(&rendered_text));
        assert!(!text.replaced_truncated);
    }

    #[test]
    fn lineage_chain_over_cap_refuses_x008_without_output() {
        let json = pad_to(MAX_LINEAGE_BYTES + 1, LineageFormat::Json);
        let rendered_json = render_lineage_json(&json);
        assert_eq!(rendered_json.len(), MAX_LINEAGE_BYTES + 1);
        assert!(!lineage_output_within_ceiling(&rendered_json));
        assert!(!json.replaced_truncated);
        let text = pad_to(MAX_LINEAGE_BYTES + 1, LineageFormat::Text);
        let rendered_text = render_lineage_text(&text);
        assert_eq!(rendered_text.len(), MAX_LINEAGE_BYTES + 1);
        assert!(!lineage_output_within_ceiling(&rendered_text));
        assert!(!text.replaced_truncated);
    }

    fn assemble_with_replaced(sources: Vec<MergeSource>, history: usize) -> LineageRecord {
        let mut module = crate::parse("a = 1\n", "doc.active").expect("parse");
        module.replaced_sources.insert("a".to_string(), sources);
        let engine = Engine::hermetic();
        let (value, _diags, layers, merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let material = SecretProfile::for_engine(&module, &engine, &seeds);
        let effects = effect_map(&module, &layers, Some(&merges), Some(&material));
        let input = LineageInput {
            module: &module,
            value: &value,
            layers: &layers,
            merges: &merges,
            effects: &effects,
            material: &material,
            document_root: "",
            document_file: "doc.active",
            path: "a",
            history,
        };
        assemble_lineage(&input).expect("assemble")
    }

    #[test]
    fn lineage_chain_truncated_iff_dropped() {
        let small = vec![
            MergeSource::new(
                MergePriority::Include,
                Some("lib.active".to_string()),
                1,
                "include \"lib.active\"",
            ),
            MergeSource::new(
                MergePriority::Local,
                Some("doc.active".to_string()),
                2,
                "local",
            ),
        ];
        let exact = assemble_with_replaced(small.clone(), 2);
        assert!(!exact.replaced_truncated);
        assert_eq!(exact.replaced.len(), 2);
        let plus_one = assemble_with_replaced(small.clone(), 1);
        assert!(plus_one.replaced_truncated);
        assert_eq!(plus_one.replaced.len(), 1);

        let large: Vec<MergeSource> = (0..300)
            .map(|index| {
                MergeSource::new(
                    MergePriority::Include,
                    Some("lib.active".to_string()),
                    index + 1,
                    format!("include \"{}\"", "x".repeat(4096)),
                )
            })
            .collect();
        let capped = assemble_with_replaced(large.clone(), MAX_LINEAGE_HISTORY);
        assert!(capped.replaced_truncated);
        assert!(capped.replaced.len() < large.len());
        let rendered = render_lineage_json(&capped);
        assert!(lineage_output_within_ceiling(&rendered));
    }
}
