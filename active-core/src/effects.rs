//! L-P45: effect tracking for env/secret.
//!
//! A value's provenance effect is part of what the value is: it is
//! recorded where the value is made, travels with the value, and any
//! boundary that would drop it refuses instead of proceeding silently.
//!
//! The effect set is closed at four bits -
//! `reads-env`, `contains-secret`, `came-from-include`,
//! `came-from-profile` - and lives in a per-path companion map beside
//! F-014's layer map and L-P21's merge provenance. The `Value` type is
//! unchanged. A path the recorder did not cover is `unknown`, never an
//! empty set; truncation means unknown, never a partial claim.
//!
//! The map is derived from the evaluated module and the provenance the
//! evaluation already recorded: env and secret nodes in each value's
//! dependency closure give `reads-env`/`contains-secret`; the layer map
//! and L-P21's winner rules give the include/profile source. That keeps
//! the derivation in one canonical pass over the dependency graph and
//! adds no second evaluation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::contracts;
use crate::ir::{Module, Node, NodeId};
use crate::secret::SecretProfile;
use crate::unify::{MergePriority, MergeProvenance, MergeSource};

/// Largest effect map kept in memory; the same bound as L-P21's
/// provenance map. Reaching it reports truncation, and truncation means
/// every uncovered path is `unknown` (fail closed).
pub const MAX_EFFECT_PATHS: usize = crate::unify::MAX_PROVENANCE_PATHS;
/// Longest detail label kept per effect (labels only, never values).
const MAX_DETAIL_BYTES: usize = 4_096;

/// The closed effect set (design D1): exactly four bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, PartialOrd, Ord, Hash)]
pub struct EffectSet(u8);

impl EffectSet {
    pub const READS_ENV: u8 = 1 << 0;
    pub const CONTAINS_SECRET: u8 = 1 << 1;
    pub const CAME_FROM_INCLUDE: u8 = 1 << 2;
    pub const CAME_FROM_PROFILE: u8 = 1 << 3;

    pub fn empty() -> Self {
        Self(0)
    }

    pub fn contains(self, bit: u8) -> bool {
        self.0 & bit != 0
    }

    pub fn insert(&mut self, bit: u8) {
        self.0 |= bit;
    }

    pub fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn bits(self) -> u8 {
        self.0
    }

    /// The four effect names present, in the fixed design order.
    pub fn names(self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.contains(Self::READS_ENV) {
            out.push("reads-env");
        }
        if self.contains(Self::CONTAINS_SECRET) {
            out.push("contains-secret");
        }
        if self.contains(Self::CAME_FROM_INCLUDE) {
            out.push("came-from-include");
        }
        if self.contains(Self::CAME_FROM_PROFILE) {
            out.push("came-from-profile");
        }
        out
    }
}

/// One value's effects plus the bounded identifying details (env names,
/// include labels, profile names). Never a value.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EffectRecord {
    pub set: EffectSet,
    pub env: BTreeSet<String>,
    pub includes: BTreeSet<String>,
    pub profiles: BTreeSet<String>,
    /// A detail list hit its per-record bound. Truncation means unknown,
    /// never a partial set presented as complete.
    pub details_truncated: bool,
}

impl EffectRecord {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
            && self.env.is_empty()
            && self.includes.is_empty()
            && self.profiles.is_empty()
            && !self.details_truncated
    }

    fn union(&mut self, other: &EffectRecord) {
        self.set = self.set.union(other.set);
        self.details_truncated |= other.details_truncated;
        for name in &other.env {
            if !self.env.contains(name) {
                if self.env.len() >= 64 {
                    self.details_truncated = true;
                } else {
                    self.env.insert(bounded(name));
                }
            }
        }
        for label in &other.includes {
            if !self.includes.contains(label) {
                if self.includes.len() >= 64 {
                    self.details_truncated = true;
                } else {
                    self.includes.insert(bounded(label));
                }
            }
        }
        for name in &other.profiles {
            if !self.profiles.contains(name) {
                if self.profiles.len() >= 64 {
                    self.details_truncated = true;
                } else {
                    self.profiles.insert(bounded(name));
                }
            }
        }
    }

    fn into_json(self) -> serde_json::Value {
        serde_json::json!({
            "set": self.set.names(),
            "reads-env": self.env.into_iter().collect::<Vec<_>>(),
            "contains-secret": Vec::<String>::new(),
            "came-from-include": self.includes.into_iter().collect::<Vec<_>>(),
            "came-from-profile": self.profiles.into_iter().collect::<Vec<_>>(),
        })
    }
}

fn profile_name(label: &str) -> &str {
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

fn include_label(label: &str) -> &str {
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

/// The include source covering `path`: the longest key in
/// `module.include_sources` that `contracts::path_matches` accepts.
/// `include_sources` is built from value paths, which do not descend
/// arrays; a container key covers its elements (spec §2.2). Longest wins
/// so a nested include outranks its parent (Bud round 4, M-1).
fn include_source_at<'a>(module: &'a Module, path: &str) -> Option<&'a MergeSource> {
    module
        .include_sources
        .iter()
        .filter(|(candidate, _)| contracts::path_matches(candidate, path))
        .max_by_key(|(candidate, _)| candidate.len())
        .map(|(_, source)| source)
}

fn bounded(text: &str) -> String {
    if text.len() <= MAX_DETAIL_BYTES {
        return text.to_string();
    }
    let mut cut = MAX_DETAIL_BYTES;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text[..cut].to_string()
}

/// Redact an authored effect label (env name, include/profile label,
/// source file) like L-P21's blame suffix. Effects never carry a value,
/// and a label that contains one is material too.
fn redact_label(profile: Option<&SecretProfile>, text: &str) -> String {
    match profile {
        Some(profile) => profile
            .redact_authored_text(text)
            .unwrap_or_else(|| text.to_string()),
        None => text.to_string(),
    }
}

/// A merge source with its label and file redacted for the effect view.
fn redact_source(
    profile: Option<&SecretProfile>,
    source: &crate::unify::MergeSource,
) -> crate::unify::MergeSource {
    let mut source = source.clone();
    source.label = redact_label(profile, &source.label);
    if let Some(file) = source.file.as_deref() {
        source.file = Some(redact_label(profile, file));
    }
    source
}

/// What a lookup knows about one path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectsView {
    /// The recorder was absent or truncated: the effects are not known.
    Unknown,
    /// The recorder covered the path (possibly with an empty set).
    Known(EffectRecord),
}

/// A losing merge side and the effects its value would have had.
/// Include losers are `Unknown`: the included module's graph is not
/// retained, so the value-derived effects cannot be recovered. Their
/// source attribution is always present.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoserEffects {
    pub source: MergeSource,
    pub effects: EffectsView,
}

/// Per-path effect records, bounded like L-P21's provenance map.
#[derive(Debug, Clone)]
pub struct EffectMap {
    records: BTreeMap<String, EffectRecord>,
    /// Loser effects by the merged path, for `why`. Kept beside the
    /// winner map; the `MergeRecord` shape is unchanged.
    losers: BTreeMap<String, Vec<LoserEffects>>,
    /// Paths whose winner could not be resolved post-hoc. A per-path
    /// unknown is fail-closed without discarding the rest of the map.
    unknown: BTreeSet<String>,
    /// Paths the derivation proved it covered. A path absent from both
    /// this set and `records` is unknown, never a positive empty claim
    /// (alias/computed paths are the common case).
    covered: BTreeSet<String>,
    /// Paths whose record was inserted by a winner (merge, include,
    /// profile, or patch). An alias may copy target attribution only for
    /// a non-authoritative base record; an authoritative winner is never
    /// overwritten (H1/M-2).
    authoritative: BTreeSet<String>,
    losers_truncated: bool,
    truncated: bool,
    /// Retained path/detail bytes, bounded like L-P21 (C-001).
    bytes: usize,
    byte_limit: usize,
}

impl Default for EffectMap {
    fn default() -> Self {
        Self {
            records: BTreeMap::new(),
            losers: BTreeMap::new(),
            unknown: BTreeSet::new(),
            covered: BTreeSet::new(),
            authoritative: BTreeSet::new(),
            losers_truncated: false,
            truncated: false,
            bytes: 0,
            byte_limit: crate::unify::MAX_PROVENANCE_BYTES,
        }
    }
}

impl EffectMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// A map with an explicit retained-byte ceiling, for the truncation
    /// tests; the shipped entry point always uses the provenance bound.
    pub(crate) fn with_limit(byte_limit: usize) -> Self {
        Self {
            byte_limit,
            ..Self::default()
        }
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// Test hook: mark the map truncated without building a byte-limit
    /// document. Used by the lineage truncation tests.
    #[cfg(test)]
    pub(crate) fn force_truncated(&mut self) {
        self.truncated = true;
    }

    pub fn losers_truncated(&self) -> bool {
        self.losers_truncated
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The effect record for a path. The deepest exact or array-container
    /// record wins (an array container covers its elements, exactly as
    /// L-P21's attribution does); a complete map with no matching record
    /// is a positive empty claim. A truncated map is `Unknown` for every
    /// path, never a partial guess.
    pub fn view(&self, path: &str) -> EffectsView {
        if self.truncated
            || self
                .unknown
                .iter()
                .any(|unknown| contracts::path_matches(unknown, path))
        {
            return EffectsView::Unknown;
        }
        let best = self
            .records
            .iter()
            .filter(|(record_path, _)| contracts::path_matches(record_path, path))
            .max_by_key(|(record_path, _)| record_path.len());
        match best {
            Some((_, record)) if record.details_truncated => EffectsView::Unknown,
            Some((_, record)) => EffectsView::Known(record.clone()),
            None => {
                if self
                    .covered
                    .iter()
                    .any(|covered| contracts::path_matches(covered, path))
                {
                    EffectsView::Known(EffectRecord::empty())
                } else {
                    EffectsView::Unknown
                }
            }
        }
    }

    /// The effect set for a whole result (the union of every recorded
    /// value), used by the v2 receipt. A truncated map reports
    /// `"unknown"`, never a partial union.
    pub fn union_json(&self) -> serde_json::Value {
        if self.truncated || !self.unknown.is_empty() {
            return serde_json::Value::String("unknown".to_string());
        }
        let mut union = EffectRecord::empty();
        for record in self.records.values() {
            union.union(record);
        }
        if union.details_truncated {
            return serde_json::Value::String("unknown".to_string());
        }
        union.into_json()
    }

    /// The JSON form used by inspect (an object, or the string
    /// `"unknown"`), per design §6.1.
    pub fn json_for(&self, path: &str) -> serde_json::Value {
        match self.view(path) {
            EffectsView::Unknown => serde_json::Value::String("unknown".to_string()),
            EffectsView::Known(record) => record.into_json(),
        }
    }

    /// The losing sides' effects for `why`, keyed by the deepest merge
    /// record that matches the path. `"unknown"` when truncation means
    /// the list cannot be trusted; `[]` means the merge had no losers.
    /// Include losers are objects with a string `"unknown"` effect and
    /// their source attribution.
    pub fn losers_json(&self, path: &str) -> serde_json::Value {
        if self.truncated || self.losers_truncated {
            return serde_json::Value::String("unknown".to_string());
        }
        let best = self
            .losers
            .iter()
            .filter(|(record_path, _)| contracts::path_matches(record_path, path))
            .max_by_key(|(record_path, _)| record_path.len());
        match best {
            None => serde_json::Value::Array(Vec::new()),
            Some((_, losers)) => serde_json::Value::Array(
                losers
                    .iter()
                    .map(|loser| {
                        let mut value = serde_json::to_value(&loser.source)
                            .unwrap_or_else(|_| serde_json::json!({}));
                        value["effects"] = match &loser.effects {
                            EffectsView::Unknown => {
                                serde_json::Value::String("unknown".to_string())
                            }
                            EffectsView::Known(record) if record.details_truncated => {
                                serde_json::Value::String("unknown".to_string())
                            }
                            EffectsView::Known(record) => record.clone().into_json(),
                        };
                        value
                    })
                    .collect(),
            ),
        }
    }

    /// The typed loser view for callers that render text.
    pub fn losers_for(&self, path: &str) -> Option<&[LoserEffects]> {
        if self.truncated || self.losers_truncated {
            return None;
        }
        self.losers
            .iter()
            .filter(|(record_path, _)| contracts::path_matches(record_path, path))
            .max_by_key(|(record_path, _)| record_path.len())
            .map(|(_, losers)| losers.as_slice())
    }

    /// Drop every record at or below a path a patch rewrote/removed.
    fn prune_subtree(&mut self, path: &str) {
        let dot = format!("{path}.");
        let bracket = format!("{path}[");
        let under = |candidate: &str| {
            candidate == path || candidate.starts_with(&dot) || candidate.starts_with(&bracket)
        };
        self.records.retain(|candidate, _| !under(candidate));
        self.covered.retain(|candidate| !under(candidate));
        self.unknown.retain(|candidate| !under(candidate));
        self.authoritative.retain(|candidate| !under(candidate));
        self.losers.retain(|candidate, _| !under(candidate));
    }

    fn mark_covered(&mut self, path: &str) {
        if self.covered.len() >= MAX_EFFECT_PATHS && !self.covered.contains(path) {
            self.truncated = true;
            return;
        }
        self.covered.insert(bounded(path));
    }

    /// Mark a path whose record is a winner (merge/include/profile/patch).
    /// Only these paths refuse an alias's target attribution; a plain base
    /// record at an alias root still unions it (M-2).
    fn mark_authoritative(&mut self, path: &str) {
        if self.authoritative.len() >= MAX_EFFECT_PATHS && !self.authoritative.contains(path) {
            self.truncated = true;
            return;
        }
        self.authoritative.insert(bounded(path));
    }

    fn is_authoritative(&self, path: &str) -> bool {
        self.authoritative.contains(path)
    }

    /// Attach an include's provenance to an alias record. An alias's
    /// effects are its base target's effects: the include identity comes
    /// from the base path (`module.include_sources`), never from the
    /// target's winner-aware record. An empty base with a covering include
    /// source gains an include-only record (Bud round 4, option a).
    fn union_include_source(
        &mut self,
        store_path: &str,
        profile: Option<&SecretProfile>,
        source: &MergeSource,
    ) -> bool {
        let Some(existing) = self.records.get(store_path) else {
            return true;
        };
        let label = bounded(&redact_label(profile, include_label(&source.label)));
        let mut labels = Vec::new();
        let mut overflow = false;
        let mut added = 0usize;
        if !existing.includes.contains(&label) {
            if existing.includes.len() >= 64 {
                overflow = true;
            } else {
                added = label.len();
                labels.push(label);
            }
        }
        if added > 0 && !self.charge_bytes(added) {
            return false;
        }
        let Some(existing) = self.records.get_mut(store_path) else {
            return true;
        };
        existing.set.insert(EffectSet::CAME_FROM_INCLUDE);
        for label in labels {
            existing.includes.insert(label);
        }
        if overflow {
            existing.details_truncated = true;
        }
        true
    }

    fn record_bytes(record: &EffectRecord) -> usize {
        record.env.iter().map(String::len).sum::<usize>()
            + record.includes.iter().map(String::len).sum::<usize>()
            + record.profiles.iter().map(String::len).sum::<usize>()
    }

    /// Charge retained bytes against the one derivation budget shared by
    /// stored records, memo entries, and loser records. Tripping the cap
    /// marks the map truncated (every path unknown) and reports failure.
    fn charge_bytes(&mut self, bytes: usize) -> bool {
        if self.truncated {
            return false;
        }
        if self.bytes.saturating_add(bytes) > self.byte_limit {
            self.truncated = true;
            return false;
        }
        self.bytes += bytes;
        true
    }

    fn try_charge(&mut self, path: &str, record: &EffectRecord) -> bool {
        self.charge_bytes(path.len() + Self::record_bytes(record))
    }

    /// Charge one memo entry: a fixed header term plus the borrowed label
    /// bytes, so the memo cannot outgrow the same ceiling as the map.
    fn charge_memo(&mut self, record: &EffectRecord) -> bool {
        const MEMO_ENTRY_OVERHEAD: usize = 64;
        self.charge_bytes(MEMO_ENTRY_OVERHEAD.saturating_add(Self::record_bytes(record)))
    }

    fn insert(&mut self, path: &str, record: EffectRecord) {
        if record.is_empty() || self.truncated {
            return;
        }
        if !self.records.contains_key(path) && self.records.len() >= MAX_EFFECT_PATHS {
            self.truncated = true;
            return;
        }
        let key = bounded(path);
        if !self.try_charge(&key, &record) {
            return;
        }
        self.records.insert(key, record);
    }

    /// Insert a patch-owned record even when its effect set is empty: a
    /// patched path is covered, and an empty set is a positive claim.
    fn insert_force(&mut self, path: &str, record: EffectRecord) {
        if self.truncated {
            return;
        }
        if !self.records.contains_key(path) && self.records.len() >= MAX_EFFECT_PATHS {
            self.truncated = true;
            return;
        }
        let key = bounded(path);
        if !self.try_charge(&key, &record) {
            return;
        }
        self.records.insert(key.clone(), record);
        self.mark_authoritative(&key);
    }
}

fn node_effects(
    module: &Module,
    id: NodeId,
    memo: &mut HashMap<NodeId, EffectRecord>,
    visiting: &mut HashSet<NodeId>,
    profile: Option<&SecretProfile>,
    map: &mut EffectMap,
) -> EffectRecord {
    if map.truncated {
        return EffectRecord::empty();
    }
    if let Some(found) = memo.get(&id) {
        return found.clone();
    }
    if !visiting.insert(id) {
        return EffectRecord::empty();
    }
    let mut record = EffectRecord::empty();
    if profile.is_some_and(|profile| profile.node_is_secret(id)) {
        record.set.insert(EffectSet::CONTAINS_SECRET);
    }
    if let Some(node) = module.get(id) {
        match node {
            Node::Env { name, default } => {
                record.set.insert(EffectSet::READS_ENV);
                record.env.insert(bounded(&redact_label(
                    profile,
                    &crate::eval::canonical_env_name(name),
                )));
                if let Some(default) = default {
                    let child = node_effects(module, *default, memo, visiting, profile, map);
                    record.union(&child);
                }
            }
            Node::Secret { locator } => {
                record.set.insert(EffectSet::CONTAINS_SECRET);
                let child = node_effects(module, *locator, memo, visiting, profile, map);
                record.union(&child);
            }
            Node::Literal(crate::ir::Value::String(text)) => {
                // A plain copy of a secret value is material too: the
                // redaction profile is the proof (design §4.3).
                if profile.is_some_and(|profile| {
                    profile.is_material_text(text) || profile.redact_text(text).is_some()
                }) {
                    record.set.insert(EffectSet::CONTAINS_SECRET);
                }
            }
            Node::ContentAddressed { data, media_type } => {
                let material = profile.is_some_and(|profile| {
                    profile.node_is_secret(*data) || profile.node_is_secret(*media_type)
                });
                if material {
                    record.set.insert(EffectSet::CONTAINS_SECRET);
                }
                // The media type and data are value-producing children;
                // `blob(t, env.DATA)` reads env.
                for child in [*data, *media_type] {
                    let child_record = node_effects(module, child, memo, visiting, profile, map);
                    record.union(&child_record);
                    if map.truncated {
                        break;
                    }
                }
            }
            _ => {
                for child in crate::secret::node_children(node) {
                    let child_record = node_effects(module, child, memo, visiting, profile, map);
                    record.union(&child_record);
                    if map.truncated {
                        break;
                    }
                }
            }
        }
    }
    visiting.remove(&id);
    if map.charge_memo(&record) {
        memo.insert(id, record.clone());
    }
    record
}

/// Table fields below a node, following `Ref` aliases.
fn table_fields(module: &Module, id: NodeId) -> Option<&indexmap::IndexMap<String, NodeId>> {
    let mut current = id;
    for _ in 0..64 {
        match module.get(current)? {
            Node::Table { fields } => return Some(fields),
            Node::Ref(target) => current = *target,
            _ => return None,
        }
    }
    None
}

/// A profile table inherits only keys the profile does not override.
/// Union those base children; arrays are replaced wholesale.
fn inherited_table_effects(
    module: &Module,
    base: NodeId,
    winner: NodeId,
    memo: &mut HashMap<NodeId, EffectRecord>,
    visiting: &mut HashSet<NodeId>,
    profile: Option<&SecretProfile>,
    map: &mut EffectMap,
) -> EffectRecord {
    let mut inherited = EffectRecord::empty();
    let (Some(base_fields), Some(winner_fields)) =
        (table_fields(module, base), table_fields(module, winner))
    else {
        return inherited;
    };
    for (key, child) in base_fields {
        if winner_fields.contains_key(key) {
            continue;
        }
        let record = node_effects(module, *child, memo, visiting, profile, map);
        inherited.union(&record);
        if map.truncated {
            break;
        }
    }
    inherited
}

/// One document-path step inside a table, following `Ref` aliases.
fn child_key(module: &Module, id: NodeId, key: &str) -> Option<NodeId> {
    let mut current = id;
    for _ in 0..64 {
        match module.get(current)? {
            Node::Table { fields } => return fields.get(key).copied(),
            Node::Ref(target) => current = *target,
            _ => return None,
        }
    }
    None
}

/// Resolve a document path below a root node (a profile body or the
/// base document). Array indices are structure: the containing array
/// node's effects cover its elements.
fn resolve_at(module: &Module, root: NodeId, path: &str) -> Option<NodeId> {
    if path.is_empty() {
        return Some(root);
    }
    let mut current = root;
    for segment in path.split('.') {
        let key = segment.split('[').next().unwrap_or(segment);
        if key.is_empty() {
            return None;
        }
        current = child_key(module, current, key)?;
    }
    Some(current)
}

/// The effects a losing side would have contributed. A profile or base
/// loser is resolvable post-hoc; an include loser is not, because the
/// included module's graph is not retained. Include attribution still
/// travels in `LoserEffects.source`.
#[allow(clippy::too_many_arguments)]
fn loser_effects(
    module: &Module,
    path: &str,
    source: &MergeSource,
    winner_priority: MergePriority,
    memo: &mut HashMap<NodeId, EffectRecord>,
    visiting: &mut HashSet<NodeId>,
    profile: Option<&SecretProfile>,
    map: &mut EffectMap,
) -> EffectsView {
    match source.priority {
        MergePriority::Include => EffectsView::Unknown,
        MergePriority::Profile => {
            let name = profile_name(&source.label);
            let Some(root) = module.profiles.get(name) else {
                return EffectsView::Unknown;
            };
            let Some(node) = resolve_at(module, *root, path) else {
                return EffectsView::Unknown;
            };
            let mut record = node_effects(module, node, memo, visiting, profile, map);
            record.set.insert(EffectSet::CAME_FROM_PROFILE);
            record
                .profiles
                .insert(bounded(&redact_label(profile, name)));
            EffectsView::Known(record)
        }
        MergePriority::Default | MergePriority::Local => {
            // A same-scale loser's node is the first candidate in the
            // composed tree, i.e. the winner. Resolving it would report
            // the winner's effects as the loser's: unknown, never a guess.
            if !matches!(
                winner_priority,
                MergePriority::Profile | MergePriority::Include
            ) {
                return EffectsView::Unknown;
            }
            let Some(root) = module.root else {
                return EffectsView::Unknown;
            };
            let Some(node) = resolve_at(module, root, path) else {
                return EffectsView::Unknown;
            };
            let mut record = node_effects(module, node, memo, visiting, profile, map);
            // A base loser that came from an include carries the include
            // identity of that base path (Bud round 3).
            if let Some(source) = include_source_at(module, path) {
                record.set.insert(EffectSet::CAME_FROM_INCLUDE);
                record.includes.insert(bounded(&redact_label(
                    profile,
                    include_label(&source.label),
                )));
            }
            EffectsView::Known(record)
        }
    }
}

/// Prove coverage below one value root: follow `Ref` aliases and walk
/// table/array children, recording only paths not already covered by
/// the winner-aware pass. This is what makes `alias.x`, a patched
/// subtree, and a profile-only table addressable as covered (empty) or
/// known instead of an unchecked positive empty set.
#[allow(clippy::too_many_arguments)]
fn cover_value(
    module: &Module,
    id: NodeId,
    store_path: &str,
    source_path: &str,
    profile_source: bool,
    authoritative: bool,
    map: &mut EffectMap,
    memo: &mut HashMap<NodeId, EffectRecord>,
    visiting: &mut HashSet<NodeId>,
    profile: Option<&SecretProfile>,
    node_paths: &HashMap<NodeId, String>,
    winner_nodes: &HashMap<String, NodeId>,
    seen: &mut HashSet<(NodeId, String)>,
    deferred: &mut BTreeSet<(String, String)>,
    depth: usize,
) {
    if map.truncated {
        return;
    }
    if depth > 256 || !seen.insert((id, store_path.to_string())) {
        return;
    }
    let was_covered = map.covered.contains(store_path);
    map.mark_covered(store_path);
    if store_path == source_path {
        // A path the winner-aware pass already covered has an empty
        // record by definition; do not recompute it from the base node
        // (that would resurrect a profile-overridden env/secret).
        if !map.records.contains_key(store_path) && (authoritative || !was_covered) {
            let mut record = node_effects(module, id, memo, visiting, profile, map);
            if profile_source {
                record.set.insert(EffectSet::CAME_FROM_PROFILE);
            }
            // A profile winner at this path owns the record; an include
            // there is a loser and must not taint the winner (L-P45-F1).
            // The patch-descendant case is a filed residual.
            // A profile winner at this path owns the record; an include
            // there is a loser and must not taint the winner (L-P45-F1).
            // The patch-descendant case is a filed residual.
            if !profile_source {
                if let Some(source) = include_source_at(module, source_path) {
                    record.set.insert(EffectSet::CAME_FROM_INCLUDE);
                    record.includes.insert(bounded(&redact_label(
                        profile,
                        include_label(&source.label),
                    )));
                }
            }
            if profile.is_some_and(|profile| profile.path_is_secret(source_path)) {
                record.set.insert(EffectSet::CONTAINS_SECRET);
            }
            if authoritative {
                // A patch/profile subtree owns these paths, including
                // paths whose effect set is empty (a positive claim).
                map.insert_force(store_path, record);
            } else if !record.is_empty() {
                map.insert(store_path, record);
            }
        }
    } else if !map.is_authoritative(store_path) {
        // An alias's effects are its base target's effects. Never copy
        // the target's winner-aware record: a profile winner at the
        // target is post-evaluation and does not re-resolve the alias.
        // The base record is reused when present, otherwise derived from
        // the base node. Include provenance comes from the base identity
        // (the longest covering key) and attaches even to an empty base
        // (Bud round 4, option a).
        let mut record = match map.records.get(store_path) {
            Some(existing) => existing.clone(),
            None => node_effects(module, id, memo, visiting, profile, map),
        };
        let base_empty = record.is_empty();
        let source = include_source_at(module, source_path);
        if let Some(source) = source {
            record.set.insert(EffectSet::CAME_FROM_INCLUDE);
            record.includes.insert(bounded(&redact_label(
                profile,
                include_label(&source.label),
            )));
        }
        if base_empty && source.is_some() {
            // An include-only record is deferred so the resolver inserts
            // it after every base record exists; never a winner copy.
            deferred.insert((store_path.to_string(), source_path.to_string()));
        } else if !record.is_empty() {
            map.insert(store_path, record);
        }
    }
    match module.get(id) {
        Some(Node::Ref(target)) => {
            let next_source = node_paths
                .get(target)
                .map(String::as_str)
                .unwrap_or(source_path);
            // An alias-descendant walk follows the BASE subtree only; a
            // winner-descendant walk follows the effective winner (a
            // profile table can carry children the base does not). The
            // destination path is what decides: a Ref whose target path
            // differs from the store path is an alias.
            let alias_walk = next_source != store_path;
            let next_id = if alias_walk {
                *target
            } else {
                winner_nodes.get(next_source).copied().unwrap_or(*target)
            };
            cover_value(
                module,
                next_id,
                store_path,
                next_source,
                profile_source,
                authoritative,
                map,
                memo,
                visiting,
                profile,
                node_paths,
                winner_nodes,
                seen,
                deferred,
                depth + 1,
            );
        }
        Some(Node::Table { fields }) => {
            for (key, child) in fields {
                let child_store = if store_path.is_empty() {
                    key.clone()
                } else {
                    format!("{store_path}.{key}")
                };
                let child_source = if source_path.is_empty() {
                    key.clone()
                } else {
                    format!("{source_path}.{key}")
                };
                cover_value(
                    module,
                    *child,
                    &child_store,
                    &child_source,
                    profile_source,
                    authoritative,
                    map,
                    memo,
                    visiting,
                    profile,
                    node_paths,
                    winner_nodes,
                    seen,
                    deferred,
                    depth + 1,
                );
            }
        }
        Some(Node::Array { elements }) => {
            for (index, child) in elements.iter().enumerate() {
                let child_store = format!("{store_path}[{index}]");
                let child_source = format!("{source_path}[{index}]");
                cover_value(
                    module,
                    *child,
                    &child_store,
                    &child_source,
                    profile_source,
                    authoritative,
                    map,
                    memo,
                    visiting,
                    profile,
                    node_paths,
                    winner_nodes,
                    seen,
                    deferred,
                    depth + 1,
                );
            }
        }
        _ => {}
    }
}

/// The deepest merge record that covers `path` (L-P21's attribution
/// rule: the deepest record decides alone).
fn deepest_merge<'a>(
    merges: &'a MergeProvenance,
    path: &str,
) -> Option<(&'a str, &'a crate::unify::MergeRecord)> {
    merges
        .iter()
        .filter(|(record_path, _)| contracts::path_matches(record_path, path))
        .max_by_key(|(record_path, _)| record_path.len())
}

/// Derive the effect map for one evaluation. `layers` is F-014's map;
/// `merges` is L-P21's provenance when recorded. The map is complete or
/// explicitly truncated; the caller must not present a missing record as
/// an empty effect set.
pub fn effect_map(
    module: &Module,
    layers: &BTreeMap<String, String>,
    merges: Option<&MergeProvenance>,
    profile: Option<&SecretProfile>,
) -> EffectMap {
    effect_map_inner(
        module,
        layers,
        merges,
        profile,
        crate::unify::MAX_PROVENANCE_BYTES,
    )
}

fn effect_map_inner(
    module: &Module,
    layers: &BTreeMap<String, String>,
    merges: Option<&MergeProvenance>,
    profile: Option<&SecretProfile>,
    byte_limit: usize,
) -> EffectMap {
    let mut map = EffectMap::with_limit(byte_limit);
    // One deterministic path order for every phase. A HashMap walk made
    // alias resolution depend on insertion order: an early alias could
    // see a missing target and leave a stale unknown, or a late alias
    // could overwrite a profile winner (H1).
    let path_map = module.value_paths();
    let mut path_entries: Vec<(NodeId, String)> = path_map
        .iter()
        .map(|(id, path)| (*id, path.clone()))
        .collect();
    path_entries.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0 .0.cmp(&b.0 .0)));
    let mut memo: HashMap<NodeId, EffectRecord> = HashMap::new();
    let mut visiting: HashSet<NodeId> = HashSet::new();
    let mut deferred: BTreeSet<(String, String)> = BTreeSet::new();
    // Patch directives own the written paths: a Set's value closure is
    // the record; Remove/Rename writes are unknown. The tree node at a
    // patched path may still be the pre-patch value.
    let mut patch_sets: BTreeMap<String, NodeId> = BTreeMap::new();
    let mut patched_paths: BTreeSet<String> = BTreeSet::new();
    for id in &module.patches {
        if let Some(Node::PatchDirective { op }) = module.get(*id) {
            match op {
                crate::ir::PatchOp::Set { path, value } => {
                    patch_sets.insert(path.clone(), *value);
                    patched_paths.insert(path.clone());
                }
                crate::ir::PatchOp::Remove { path } => {
                    patched_paths.insert(path.clone());
                }
                crate::ir::PatchOp::Rename { from, to } => {
                    patched_paths.insert(from.clone());
                    patched_paths.insert(crate::ir::rename_destination(from, to));
                }
            }
        }
    }
    let mut seen: HashSet<(NodeId, String)> = HashSet::new();
    let mut winner_nodes: HashMap<String, NodeId> = HashMap::new();

    // Phase 1: every winner record. No alias is resolved here, so the
    // result cannot depend on which path happened to be walked first.
    let mut profile_covers: Vec<(NodeId, String)> = Vec::new();
    for (id, path) in &path_entries {
        if map.truncated {
            break;
        }
        let mut record = node_effects(module, *id, &mut memo, &mut visiting, profile, &mut map);
        let base_record = record.clone();
        let mut profile_cover: Option<NodeId> = None;
        let mut winner_node = *id;
        map.mark_covered(path);
        if map.truncated {
            break;
        }
        // The winner's effects are the value's effects. For a merged
        // path the composed base node may be a loser; resolve the
        // winning profile/base node at this path instead. A profile
        // winner that cannot be resolved is a per-path unknown.
        if let Some(merges) = merges {
            if !merges.truncated() {
                if let Some((record_path, merge_record)) = deepest_merge(merges, path) {
                    if !merges.is_patched(record_path) {
                        match merge_record.winner.priority {
                            MergePriority::Profile => {
                                let name = profile_name(&merge_record.winner.label);
                                let resolved = module
                                    .profiles
                                    .get(name)
                                    .and_then(|root| resolve_at(module, *root, path));
                                match resolved {
                                    Some(node) => {
                                        record = node_effects(
                                            module,
                                            node,
                                            &mut memo,
                                            &mut visiting,
                                            profile,
                                            &mut map,
                                        );
                                        // A table winner inherits only
                                        // base keys it does not override;
                                        // arrays are replaced wholesale.
                                        let inherited = inherited_table_effects(
                                            module,
                                            *id,
                                            node,
                                            &mut memo,
                                            &mut visiting,
                                            profile,
                                            &mut map,
                                        );
                                        record.union(&inherited);
                                        record.set.insert(EffectSet::CAME_FROM_PROFILE);
                                        record
                                            .profiles
                                            .insert(bounded(&redact_label(profile, name)));
                                        profile_cover = Some(node);
                                        winner_node = node;
                                    }
                                    None => {
                                        map.unknown.insert(path.clone());
                                        continue;
                                    }
                                }
                                if merge_record.agreed {
                                    // Equal values keep the base's own
                                    // effects (an env read can agree with a
                                    // profile literal).
                                    record.union(&base_record);
                                }
                            }
                            MergePriority::Local | MergePriority::Default => {
                                if let Some(node) =
                                    module.root.and_then(|root| resolve_at(module, root, path))
                                {
                                    record = node_effects(
                                        module,
                                        node,
                                        &mut memo,
                                        &mut visiting,
                                        profile,
                                        &mut map,
                                    );
                                    winner_node = node;
                                }
                            }
                            MergePriority::Include => {
                                // The composed field node is the included
                                // value; its graph is in this module.
                            }
                        }
                    }
                }
            }
        }
        // Include fills that did not travel through a merge still came
        // from the include named by the parser. A profile/local winner
        // means the include is a loser: its attribution must not taint
        // the winner (design §4.2).
        let include_winner = !patched_paths.contains(path)
            && match merges {
                None => true,
                Some(merges) if merges.truncated() => true,
                Some(merges) => deepest_merge(merges, path)
                    .is_none_or(|(_, record)| record.winner.priority == MergePriority::Include),
            };
        if include_winner {
            if let Some(source) = include_source_at(module, path) {
                record.set.insert(EffectSet::CAME_FROM_INCLUDE);
                record.includes.insert(bounded(&redact_label(
                    profile,
                    include_label(&source.label),
                )));
            }
        }
        // L-P21's deepest-record rule names the winner for merged paths.
        if let Some(merges) = merges {
            if !merges.truncated() && !merges.is_patched(path) {
                if let Some(source) =
                    contracts::blamed_source(merges, &module.include_sources, path)
                {
                    match source.priority {
                        MergePriority::Include => {
                            record.set.insert(EffectSet::CAME_FROM_INCLUDE);
                            record.includes.insert(bounded(&redact_label(
                                profile,
                                include_label(&source.label),
                            )));
                        }
                        MergePriority::Profile => {
                            record.set.insert(EffectSet::CAME_FROM_PROFILE);
                            record.profiles.insert(bounded(&redact_label(
                                profile,
                                profile_name(&source.label),
                            )));
                        }
                        _ => {}
                    }
                }
            }
        }
        // F-014's layer map names the profile for a selected path even
        // when no merge record exists (plain profile selection).
        if let Some(layer) = layers.get(path) {
            if let Some(name) = layer.strip_prefix("profile:") {
                record.set.insert(EffectSet::CAME_FROM_PROFILE);
                record
                    .profiles
                    .insert(bounded(&redact_label(profile, name)));
            }
        }
        if profile.is_some_and(|profile| profile.path_is_secret(path)) {
            record.set.insert(EffectSet::CONTAINS_SECRET);
        }
        map.insert(path, record);
        let winner_owned = merges.is_some_and(|merges| {
            !merges.truncated()
                && deepest_merge(merges, path)
                    .is_some_and(|(record_path, _)| !merges.is_patched(record_path))
        }) || include_source_at(module, path).is_some()
            || layers.contains_key(path);
        if winner_owned {
            map.mark_authoritative(path);
        }
        winner_nodes.insert(path.clone(), winner_node);
        if let Some(node) = profile_cover {
            profile_covers.push((node, path.clone()));
        }
    }

    // Phase 1b: profile-only descendants, now that every winner exists.
    profile_covers.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0 .0.cmp(&b.0 .0)));
    for (node, path) in &profile_covers {
        if map.truncated {
            break;
        }
        cover_value(
            module,
            *node,
            path,
            path,
            true,
            true,
            &mut map,
            &mut memo,
            &mut visiting,
            profile,
            &path_map,
            &winner_nodes,
            &mut seen,
            &mut deferred,
            0,
        );
    }

    // A profile can introduce a path the base tree does not contain, so
    // it is absent from the value paths. The layer map names it; resolve
    // the profile node and record it (an empty set is a positive claim).
    let mut layer_covers: Vec<(NodeId, String)> = Vec::new();
    for (path, layer) in layers {
        if map.truncated {
            break;
        }
        let Some(name) = layer.strip_prefix("profile:") else {
            continue;
        };
        let resolved = module
            .profiles
            .get(name)
            .and_then(|root| resolve_at(module, *root, path));
        match resolved {
            Some(node) => {
                // A root record may already exist from the main pass;
                // still cover its profile-only descendants. Do not
                // overwrite the winner record with a second copy.
                if !map.records.contains_key(path) {
                    let mut record =
                        node_effects(module, node, &mut memo, &mut visiting, profile, &mut map);
                    record.set.insert(EffectSet::CAME_FROM_PROFILE);
                    record
                        .profiles
                        .insert(bounded(&redact_label(profile, name)));
                    if profile.is_some_and(|profile| profile.path_is_secret(path)) {
                        record.set.insert(EffectSet::CONTAINS_SECRET);
                    }
                    map.insert_force(path, record);
                }
                winner_nodes.insert(path.clone(), node);
                layer_covers.push((node, path.clone()));
            }
            None => {
                if !map.records.contains_key(path) {
                    map.unknown.insert(path.clone());
                }
            }
        }
    }
    layer_covers.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0 .0.cmp(&b.0 .0)));
    for (node, path) in &layer_covers {
        if map.truncated {
            break;
        }
        cover_value(
            module,
            *node,
            path,
            path,
            true,
            true,
            &mut map,
            &mut memo,
            &mut visiting,
            profile,
            &path_map,
            &winner_nodes,
            &mut seen,
            &mut deferred,
            0,
        );
    }

    // A profile body can introduce a table the base tree lacks, and the
    // merge/layer map may name only its children. Walk an active
    // profile's top-level fields when a merge under that field has this
    // profile as winner, so profile-only descendants are covered.
    // Profile names are sorted so two profiles introducing overlapping
    // paths cannot race.
    let mut profile_names: Vec<(&String, &NodeId)> = module.profiles.iter().collect();
    profile_names.sort_by(|a, b| a.0.cmp(b.0));
    let mut field_covers: Vec<(NodeId, String)> = Vec::new();
    for (name, root) in profile_names {
        if map.truncated {
            break;
        }
        let Some(fields) = table_fields(module, *root) else {
            continue;
        };
        for (key, child) in fields {
            let path = key.clone();
            let prefix = format!("{path}.");
            let active = layers
                .get(&path)
                .is_some_and(|layer| layer == &format!("profile:{name}"))
                || merges.is_some_and(|merges| {
                    merges.iter().any(|(record_path, record)| {
                        let record_path: &str = record_path;
                        record.winner.priority == MergePriority::Profile
                            && profile_name(&record.winner.label) == name.as_str()
                            && (record_path == path.as_str()
                                || record_path.starts_with(prefix.as_str()))
                    })
                });
            if active {
                field_covers.push((*child, path));
            }
        }
    }
    field_covers.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0 .0.cmp(&b.0 .0)));
    for (child, path) in &field_covers {
        if map.truncated {
            break;
        }
        cover_value(
            module,
            *child,
            path,
            path,
            true,
            true,
            &mut map,
            &mut memo,
            &mut visiting,
            profile,
            &path_map,
            &winner_nodes,
            &mut seen,
            &mut deferred,
            0,
        );
    }

    // Patch-owned paths override the composed tree node, including an
    // empty record (a positive claim). Only an applied directive (the
    // recorder marks it) prunes the subtree; a skipped W004 directive
    // leaves the base record alone. A successful Remove/Rename has no
    // value to record: pruning leaves the path uncovered (unknown),
    // never a poisoned union.
    let mut patch_covers: Vec<(NodeId, String)> = Vec::new();
    for (path, value) in &patch_sets {
        if map.truncated {
            break;
        }
        if !merges.is_none_or(|merges| merges.is_patched(path)) {
            continue;
        }
        map.prune_subtree(path);
        let mut record = node_effects(module, *value, &mut memo, &mut visiting, profile, &mut map);
        if profile.is_some_and(|profile| profile.path_is_secret(path)) {
            record.set.insert(EffectSet::CONTAINS_SECRET);
        }
        map.insert_force(path, record);
        patch_covers.push((*value, path.clone()));
    }
    patch_covers.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0 .0.cmp(&b.0 .0)));
    for (value, path) in &patch_covers {
        if map.truncated {
            break;
        }
        cover_value(
            module,
            *value,
            path,
            path,
            false,
            true,
            &mut map,
            &mut memo,
            &mut visiting,
            profile,
            &path_map,
            &winner_nodes,
            &mut seen,
            &mut deferred,
            0,
        );
    }
    for path in &patched_paths {
        if patch_sets.contains_key(path) {
            continue;
        }
        if merges.is_none_or(|merges| merges.is_patched(path)) {
            map.prune_subtree(path);
        }
    }

    // Fill coverage below every base root last: aliases (`alias.x`) and
    // containers that the value paths themselves do not descend. By now
    // the winner-aware records (including profile-only paths and patches)
    // exist, so an alias copies the target's record instead of walking
    // its base node.
    for (id, path) in &path_entries {
        if map.truncated {
            break;
        }
        cover_value(
            module,
            *id,
            path,
            path,
            false,
            false,
            &mut map,
            &mut memo,
            &mut visiting,
            profile,
            &path_map,
            &winner_nodes,
            &mut seen,
            &mut deferred,
            0,
        );
    }

    // Resolve deferred aliases once every target is known. A target that
    // is itself deferred resolves on a later round, so a chain always
    // ends at a known record or a final unknown, deterministically.
    resolve_deferred_aliases(&mut map, module, profile, deferred);

    // Losing sides: profile and base losers are walked post-hoc from
    // the module graph; include losers are `Unknown` with their source
    // attribution. A patched path's merge record is stale, so its
    // losers are unknown too. This is the D3 amendment: no `unify`
    // change and no evaluation-time channel.
    if let Some(merges) = merges {
        if merges.truncated() {
            map.losers_truncated = true;
        } else {
            for (path, record) in merges.iter() {
                if map.truncated {
                    break;
                }
                if record.losers_truncated {
                    map.losers_truncated = true;
                }
                if record.losers.is_empty() {
                    continue;
                }
                if map.losers.len() >= MAX_EFFECT_PATHS {
                    map.losers_truncated = true;
                    map.truncated = true;
                    break;
                }
                let mut losers = Vec::with_capacity(record.losers.len());
                for source in &record.losers {
                    let effects = if merges.is_patched(path) {
                        EffectsView::Unknown
                    } else {
                        loser_effects(
                            module,
                            path,
                            source,
                            record.winner.priority,
                            &mut memo,
                            &mut visiting,
                            profile,
                            &mut map,
                        )
                    };
                    if map.truncated {
                        break;
                    }
                    losers.push(LoserEffects {
                        source: redact_source(profile, source),
                        effects,
                    });
                }
                if map.truncated {
                    map.losers_truncated = true;
                    break;
                }
                // Charge the retained loser list against the same byte
                // ceiling as the winner records (H2).
                if !map.charge_bytes(loser_cost(path, &losers)) {
                    map.losers_truncated = true;
                    break;
                }
                map.losers.insert(bounded(path), losers);
            }
        }
    }
    // A truncated provenance map makes every effect unknown: a dropped
    // deeper record could hide an env read or a secret.
    if merges.is_some_and(|merges| merges.truncated()) {
        map.truncated = true;
    }
    // A local body that displaced an include leaf stored the include's
    // attribution but not its graph. Report it as an include loser with
    // unknown effects; never drop the attribution and never guess (M3).
    if !map.truncated && !map.losers_truncated {
        'sources: for (path, sources) in &module.replaced_sources {
            for source in sources {
                if map.truncated {
                    break 'sources;
                }
                let source = redact_source(profile, source);
                let present = map
                    .losers
                    .get(path)
                    .is_some_and(|losers| losers.iter().any(|loser| loser.source == source));
                if present {
                    continue;
                }
                if !map.losers.contains_key(path) && map.losers.len() >= MAX_EFFECT_PATHS {
                    map.losers_truncated = true;
                    map.truncated = true;
                    break 'sources;
                }
                let mut cost = path.len().saturating_add(source.label.len());
                cost = cost.saturating_add(source.file.as_deref().map_or(0, str::len));
                if !map.charge_bytes(cost) {
                    map.losers_truncated = true;
                    break 'sources;
                }
                let loser = LoserEffects {
                    source,
                    effects: EffectsView::Unknown,
                };
                match map.losers.get_mut(path) {
                    Some(losers) => losers.push(loser),
                    None => {
                        map.losers.insert(bounded(path), vec![loser]);
                    }
                }
            }
        }
    }
    map
}

/// Retained bytes of one loser list: the path plus every source label and
/// resolvable effect detail, charged against the derivation ceiling.
fn loser_cost(path: &str, losers: &[LoserEffects]) -> usize {
    let mut cost = path.len();
    for loser in losers {
        cost = cost.saturating_add(loser.source.label.len());
        cost = cost.saturating_add(loser.source.file.as_deref().map_or(0, str::len));
        if let EffectsView::Known(record) = &loser.effects {
            cost = cost.saturating_add(EffectMap::record_bytes(record));
        }
    }
    cost
}

/// Resolve alias edges whose base record may appear after the walk. The
/// base model never copies the target's winner-aware record: a resolved
/// record only gains the include identity from its base path, a deferred
/// empty base with a covering include source gains an include-only record
/// (option a), and an empty base without one stays a covered empty claim.
/// The pending set is a BTreeSet, so the result is independent of walk
/// order.
fn resolve_deferred_aliases(
    map: &mut EffectMap,
    module: &Module,
    profile: Option<&SecretProfile>,
    mut pending: BTreeSet<(String, String)>,
) {
    let rounds = pending.len().saturating_add(1);
    for _ in 0..rounds {
        if pending.is_empty() || map.truncated {
            break;
        }
        let mut progressed = false;
        let mut still = BTreeSet::new();
        for (store, source) in pending {
            if map.unknown.contains(&store) || map.is_authoritative(&store) {
                continue;
            }
            if map.records.contains_key(&store) {
                if let Some(include) = include_source_at(module, &source) {
                    map.union_include_source(&store, profile, include);
                }
                progressed = true;
                continue;
            }
            if let Some(include) = include_source_at(module, &source) {
                // Option (a): an empty base with include provenance gains
                // an include-only record instead of staying covered-empty.
                let mut record = EffectRecord::empty();
                record.set.insert(EffectSet::CAME_FROM_INCLUDE);
                record.includes.insert(bounded(&redact_label(
                    profile,
                    include_label(&include.label),
                )));
                map.insert(&store, record);
                progressed = true;
                continue;
            }
            still.insert((store, source));
        }
        pending = still;
        if !progressed {
            break;
        }
    }
    // No record and no include source means the base has no effects: a
    // covered empty claim, never a copied winner and never a stale
    // unknown. A store the walk did not cover already reads Unknown.
}

/// Attach the effect record to an inspect-style report. A missing
/// recorder is `"unknown"`, never an empty set (design §6.1).
pub fn attach(report: &mut serde_json::Value, map: Option<&EffectMap>, path: &str) {
    report["effects"] = match map {
        Some(map) => map.json_for(path),
        None => serde_json::Value::String("unknown".to_string()),
    };
}

/// The boundary check (design D4): a value carrying `contains-secret`
/// crosses a serialisation boundary only as a redacted value. The
/// shipped surfaces report an unknown record as `"unknown"` (inspect,
/// `why`, and the receipt); the `Unknown` arm remains for a caller that
/// cannot represent it, but no shipped surface refuses on it alone.
pub fn check_secret_boundary(view: &EffectsView, redacted: bool) -> Result<(), String> {
    match view {
        EffectsView::Unknown => Err(
            "effect record is unknown; refusing to serialise a value whose effects cannot be \
             proven"
                .to_string(),
        ),
        EffectsView::Known(record) => {
            if record.set.contains(EffectSet::CONTAINS_SECRET) && !redacted {
                return Err(
                    "value carries `contains-secret`; it crosses this boundary only as a \
                     RedactedValue"
                        .to_string(),
                );
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::Value;

    fn parse(source: &str) -> Module {
        crate::parse(source, "effects").expect("parse")
    }

    fn evaluate(
        module: &Module,
    ) -> (
        crate::eval::Engine,
        Value,
        BTreeMap<String, String>,
        MergeProvenance,
    ) {
        let engine = crate::eval::Engine::new();
        let (value, _diags, layers, merges, _seeds) = engine
            .evaluate_with_layers_merges_and_seeds(module)
            .expect("evaluate");
        (engine, value, layers, merges)
    }

    #[test]
    fn an_env_read_carries_reads_env_and_its_name() {
        let mut engine = crate::eval::Engine::new();
        engine = engine.with_env(std::collections::HashMap::from([(
            "PORT".to_string(),
            "8080".to_string(),
        )]));
        let module = parse("port = env.PORT\ncopy = port\n");
        let (value, _diags, layers, merges, _seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let map = effect_map(&module, &layers, Some(&merges), None);
        let record = match map.view("copy") {
            EffectsView::Known(record) => record,
            EffectsView::Unknown => panic!("covered"),
        };
        assert!(record.set.contains(EffectSet::READS_ENV));
        assert!(record.env.contains("PORT"));
        let _ = value;
    }

    #[test]
    fn a_secret_derivation_carries_contains_secret() {
        let module = parse("token = secret(\"hunter2\")\ncopy = token\n");
        let (_engine, _value, layers, merges) = evaluate(&module);
        let map = effect_map(&module, &layers, Some(&merges), None);

        match map.view("copy") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::CONTAINS_SECRET));
            }
            EffectsView::Unknown => panic!("covered"),
        }
    }

    #[test]
    fn a_losing_env_does_not_taint_the_winner() {
        let module = parse(
            "port = env.PORT\n\
             active_profile = \"prod\"\n\
             profile \"prod\" { port = 8080 }\n",
        );
        let engine = crate::eval::Engine::new()
            .with_env(HashMap::from([("PORT".to_string(), "9".to_string())]));
        let (value, _diags, layers, merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let profile = SecretProfile::for_engine(&module, &engine, &seeds);
        let map = effect_map(&module, &layers, Some(&merges), Some(&profile));
        match map.view("port") {
            EffectsView::Known(record) => {
                assert!(
                    !record.set.contains(EffectSet::READS_ENV),
                    "the env-reading loser must not taint the plain winner"
                );
            }
            EffectsView::Unknown => panic!("covered"),
        }
        let losers = map.losers_for("port").expect("the merge has losers");
        assert!(
            losers.iter().any(|loser| {
                matches!(
                    &loser.effects,
                    EffectsView::Known(record)
                        if record.set.contains(EffectSet::READS_ENV)
                            && record.env.contains("PORT")
                )
            }),
            "the env-reading loser is retained: {losers:?}"
        );
        assert_eq!(crate::convert::value_to_json(&value)["port"], 8080);
    }

    #[test]
    fn a_plain_copy_of_a_secret_literal_carries_contains_secret() {
        let module = parse("token = secret(\"hunter2-copy\")\ncopy = \"hunter2-copy\"\n");
        let (_engine, _value, layers, merges) = evaluate(&module);
        let profile = SecretProfile::analyze(&module);
        let map = effect_map(&module, &layers, Some(&merges), Some(&profile));
        match map.view("copy") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::CONTAINS_SECRET));
            }
            EffectsView::Unknown => panic!("covered"),
        }
    }

    fn map_with_env(src: &str, var: &str, value: &str) -> EffectMap {
        let module = parse(src);
        let engine = crate::eval::Engine::hermetic()
            .with_env(HashMap::from([(var.to_string(), value.to_string())]));
        let (_value, _diags, layers, merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let profile = SecretProfile::for_engine(&module, &engine, &seeds);
        effect_map(&module, &layers, Some(&merges), Some(&profile))
    }

    #[test]
    fn profile_selected_env_secret_carries_contains_secret() {
        let map = map_with_env(
            "p = env.R12PROF\nk = secret(p)\nactive_profile = \"prod\"\nprofile \"prod\" { extra = p }\n",
            "R12PROF",
            "ENVSECRET-prof",
        );
        match map.view("extra") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::CONTAINS_SECRET));
            }
            EffectsView::Unknown => panic!("covered"),
        }
    }

    #[test]
    fn patched_secret_carries_contains_secret() {
        let map = map_with_env(
            "p = env.R12PASS\nk = secret(p)\n@patch(\"out\", p)\nout = \"original\"\n",
            "R12PASS",
            "ENVSECRET-patch",
        );
        match map.view("out") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::CONTAINS_SECRET));
                assert!(record.set.contains(EffectSet::READS_ENV));
            }
            EffectsView::Unknown => panic!("the patch value is covered"),
        }
    }

    #[test]
    fn a_profile_container_keeps_inherited_base_env_effects() {
        let map = map_with_env(
            "server = { host = env.H }\nactive_profile = \"prod\"\nprofile \"prod\" { server = { port = 1 } }\n",
            "H",
            "base.example",
        );
        match map.view("server") {
            EffectsView::Known(record) => {
                assert!(
                    record.set.contains(EffectSet::READS_ENV),
                    "the inherited host env remains in the merged table"
                );
            }
            EffectsView::Unknown => panic!("covered"),
        }
    }

    #[test]
    fn an_agreed_env_profile_union_keeps_reads_env() {
        let map = map_with_env(
            "x = env.H\nactive_profile = \"prod\"\nprofile \"prod\" { x = \"9\" }\n",
            "H",
            "9",
        );
        match map.view("x") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::READS_ENV));
            }
            EffectsView::Unknown => panic!("covered"),
        }
    }

    #[test]
    fn env_default_and_secret_locator_union_their_children() {
        let map = map_with_env(
            "a = env.MISSING ?: secret(\"fallback\")\nb = secret(env.P)\n",
            "P",
            "runtime-secret",
        );
        match map.view("a") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::CONTAINS_SECRET));
            }
            EffectsView::Unknown => panic!("covered"),
        }
        match map.view("b") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::READS_ENV));
                assert!(record.set.contains(EffectSet::CONTAINS_SECRET));
            }
            EffectsView::Unknown => panic!("covered"),
        }
    }

    #[test]
    fn alias_paths_are_covered() {
        let map = map_with_env("t = { x = env.H }\nalias = t\n", "H", "hval");
        match map.view("alias.x") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::READS_ENV));
                assert!(record.env.contains("H"));
            }
            EffectsView::Unknown => panic!("alias.x is covered"),
        }
    }

    #[test]
    fn alias_descendants_use_the_base_subtree() {
        // A profile overrides `t`: an alias to `t` still reads the BASE
        // subtree (profile application is post-evaluation and never
        // re-resolves aliases). The profile's clean/secret children do
        // not flow through the alias.
        let map = map_with_env(
            "t = { x = env.H }\nalias = t\nactive_profile = \"prod\"\nprofile \"prod\" { t = { x = \"clean\", y = secret(\"alias-secret\") } }\n",
            "H",
            "base.example",
        );
        match map.view("alias.x") {
            EffectsView::Known(record) => {
                assert!(
                    record.set.contains(EffectSet::READS_ENV),
                    "the alias reads the base env, not the profile winner"
                );
            }
            EffectsView::Unknown => panic!("alias.x is covered by the base table"),
        }
        assert!(
            matches!(map.view("alias.y"), EffectsView::Unknown),
            "a profile-only child does not exist in the base subtree"
        );
    }

    #[test]
    fn a_profile_alias_winner_is_deterministic_and_keeps_profile() {
        // The profile's `t.a` is a Ref to an env alias. The winner record
        // must keep reads-env + came-from-profile on every run, no matter
        // which path a HashMap walk visited first (H1).
        let module = parse(
            "target = env.T\n\
             t = { a = 1 }\n\
             active_profile = \"p\"\n\
             profile \"p\" { t = { a = target } }\n",
        );
        let engine = crate::eval::Engine::hermetic()
            .with_env(HashMap::from([("T".to_string(), "v".to_string())]));
        let (_value, _diags, layers, merges, seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let profile = SecretProfile::for_engine(&module, &engine, &seeds);
        let mut answers = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let map = effect_map(&module, &layers, Some(&merges), Some(&profile));
            answers.insert(serde_json::to_string(&map.json_for("t.a")).expect("json"));
        }
        assert_eq!(
            answers.len(),
            1,
            "the same document must produce one effect answer: {answers:?}"
        );
        let answer = answers.into_iter().next().expect("one answer");
        let json: serde_json::Value = serde_json::from_str(&answer).expect("json");
        let set = json["set"].as_array().expect("set");
        assert!(
            set.iter().any(|name| name == "reads-env"),
            "the winner reads the env: {answer}"
        );
        assert!(
            set.iter().any(|name| name == "came-from-profile"),
            "the profile attribution survives the alias walk: {answer}"
        );
        assert_eq!(
            json["came-from-profile"],
            serde_json::json!(["p"]),
            "the profile name is retained: {answer}"
        );
        assert!(
            !answer.contains("\"unknown\""),
            "the winner is not unknown: {answer}"
        );
    }

    #[test]
    fn the_derivation_stops_at_the_retained_byte_cap() {
        // A memo entry (fixed header + one env name) is charged against
        // the same ceiling as stored records; a tiny ceiling trips it and
        // every path becomes unknown (H2).
        let module = parse("a = env.PORT\n");
        let engine = crate::eval::Engine::hermetic()
            .with_env(HashMap::from([("PORT".to_string(), "1".to_string())]));
        let (_value, _diags, layers, merges, _seeds) = engine
            .evaluate_with_layers_merges_and_seeds(&module)
            .expect("evaluate");
        let map = effect_map_inner(&module, &layers, Some(&merges), None, 32);
        assert!(map.is_truncated(), "a 32-byte ceiling must trip");
        assert!(matches!(map.view("a"), EffectsView::Unknown));
        assert_eq!(
            map.union_json(),
            serde_json::Value::String("unknown".to_string())
        );
    }

    #[test]
    fn a_computed_merge_path_is_fail_closed_unknown() {
        // `value_paths` does not descend a runtime table merge. The path
        // is not proven covered, so it is unknown, never a positive
        // empty set that would hide the secret operand.
        let map = map_with_env(
            "t = { x = secret(\"merged-secret\") }\nu = { y = 1 }\nmerged = t + u\n",
            "UNUSED",
            "unused",
        );
        assert!(matches!(map.view("merged.x"), EffectsView::Unknown));
        assert!(matches!(map.view("not.a.path"), EffectsView::Unknown));
    }

    #[test]
    fn a_patch_prunes_the_replaced_subtree() {
        let map = map_with_env(
            "a = { x = env.H }\n@patch(\"a\", { x = \"clean\", y = secret(\"new-secret\") })\n",
            "H",
            "hval",
        );
        match map.view("a.x") {
            EffectsView::Known(record) => {
                assert!(
                    !record.set.contains(EffectSet::READS_ENV),
                    "the patched clean value must not keep the base env read"
                );
            }
            EffectsView::Unknown => panic!("a.x is covered"),
        }
        match map.view("a.y") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::CONTAINS_SECRET));
            }
            EffectsView::Unknown => panic!("a.y is covered"),
        }
    }

    #[test]
    fn a_profile_table_does_not_inherit_an_overridden_key() {
        let map = map_with_env(
            "server = { host = env.H, port = 1 }\nactive_profile = \"prod\"\nprofile \"prod\" { server = { host = \"x\" } }\n",
            "H",
            "base.example",
        );
        match map.view("server") {
            EffectsView::Known(record) => {
                assert!(
                    !record.set.contains(EffectSet::READS_ENV),
                    "the overridden host env must not taint the table"
                );
            }
            EffectsView::Unknown => panic!("covered"),
        }
    }

    #[test]
    fn a_missing_remove_does_not_poison_the_union() {
        let map = map_with_env("a = 1\n@remove(\"missing\")\n", "UNUSED", "unused");
        assert!(
            map.union_json().is_object(),
            "an unapplied remove has no path in the result: {}",
            map.union_json()
        );
    }

    #[test]
    fn effect_labels_are_redacted() {
        // A profile name equal to a secret must not appear in the
        // winner's profile label or in the loser's source label.
        let module = parse(
            "token = secret(\"hunter2-label\")\n\
             active_profile = \"hunter2-label\"\n\
             profile \"hunter2-label\" { token = \"plain\" }\n",
        );
        let (_engine, _value, layers, merges) = evaluate(&module);
        let profile = SecretProfile::analyze(&module);
        let map = effect_map(&module, &layers, Some(&merges), Some(&profile));
        let winner = map.json_for("token").to_string();
        assert!(!winner.contains("hunter2-label"), "{winner}");
        let losers = map.losers_json("token").to_string();
        assert!(!losers.contains("hunter2-label"), "{losers}");
    }

    #[test]
    fn a_profile_winner_carries_came_from_profile() {
        let module =
            parse("active_profile = \"prod\"\nport = 8080\nprofile \"prod\" { port = 9090 }\n");
        let (_engine, _value, layers, merges) = evaluate(&module);
        let map = effect_map(&module, &layers, Some(&merges), None);
        match map.view("port") {
            EffectsView::Known(record) => {
                assert!(record.set.contains(EffectSet::CAME_FROM_PROFILE));
                assert!(record.profiles.contains("prod"));
            }
            EffectsView::Unknown => panic!("covered"),
        }
    }

    #[test]
    fn a_truncated_provenance_map_makes_effects_unknown() {
        let module = parse("a = 1\n");
        let (_engine, _value, layers, _merges) = evaluate(&module);
        // The map's truncation flag is the contract; a zero-limit map
        // records nothing and reports truncation.
        let mut small = MergeProvenance::with_limit(0);
        small.record_for_test(
            "a",
            crate::unify::MergeSource::new(MergePriority::Profile, None, 1, "profile \"p\""),
        );
        assert!(small.truncated());
        let map = effect_map(&module, &layers, Some(&small), None);
        assert!(matches!(map.view("a"), EffectsView::Unknown));
    }

    #[test]
    fn an_absent_recorder_is_unknown_and_a_complete_one_is_empty() {
        let module = parse("a = 1\n");
        let (_engine, _value, layers, merges) = evaluate(&module);
        let map = effect_map(&module, &layers, Some(&merges), None);
        match map.view("a") {
            EffectsView::Known(record) => assert!(record.is_empty()),
            EffectsView::Unknown => panic!("complete map covers the path"),
        }
        let mut truncated = EffectMap::new();
        truncated.truncated = true;
        assert!(matches!(truncated.view("a"), EffectsView::Unknown));
    }

    #[test]
    fn a_losing_base_secret_is_visible() {
        // The profile wins; the base secret is a loser. Its effects are
        // retained for `why`, but the merged value is the plain winner.
        let module = parse(
            "token = secret(\"loser-secret\")\n\
             active_profile = \"prod\"\n\
             profile \"prod\" { token = \"plain\" }\n",
        );
        let (_engine, value, layers, merges) = evaluate(&module);
        // No profile is passed, so the winner's path-taint is not
        // recorded here; the loser's own effects are what this test
        // inspects. (With the runtime profile, a profile-selected plain
        // path at a material path is itself `contains-secret`, §4.3.)
        let map = effect_map(&module, &layers, Some(&merges), None);
        let losers = map.losers_for("token").expect("the merge has losers");
        assert!(
            losers.iter().any(|loser| {
                matches!(
                    loser.source.priority,
                    MergePriority::Default | MergePriority::Local
                ) && matches!(
                    &loser.effects,
                    EffectsView::Known(record)
                        if record.set.contains(EffectSet::CONTAINS_SECRET)
                )
            }),
            "the base loser's secret effect is retained: {losers:?}"
        );
        let exported = serde_json::to_string(&crate::convert::value_to_json(&value)).expect("json");
        assert!(!exported.contains("loser-secret"), "{exported}");
    }

    #[test]
    fn a_secret_value_is_refused_at_a_raw_boundary_and_passes_redacted() {
        let module = parse("token = secret(\"hunter2\")\n");
        let (_engine, _value, layers, merges) = evaluate(&module);
        let map = effect_map(&module, &layers, Some(&merges), None);
        let view = map.view("token");
        assert!(check_secret_boundary(&view, false).is_err());
        assert!(check_secret_boundary(&view, true).is_ok());
        assert!(check_secret_boundary(&EffectsView::Unknown, true).is_err());
    }

    #[test]
    fn the_e053_boundary_covers_secret_env_both_clean_and_unknown() {
        let mut secret = EffectRecord::empty();
        secret.set.insert(EffectSet::CONTAINS_SECRET);
        let mut env = EffectRecord::empty();
        env.set.insert(EffectSet::READS_ENV);
        env.env.insert("PORT".to_string());
        let mut both = EffectRecord::empty();
        both.set.insert(EffectSet::CONTAINS_SECRET);
        both.set.insert(EffectSet::READS_ENV);
        both.env.insert("PORT".to_string());
        let clean = EffectRecord::empty();

        // A secret (alone or with env) refuses raw and passes redacted.
        assert!(check_secret_boundary(&EffectsView::Known(secret.clone()), false).is_err());
        assert!(check_secret_boundary(&EffectsView::Known(secret), true).is_ok());
        assert!(check_secret_boundary(&EffectsView::Known(both.clone()), false).is_err());
        assert!(check_secret_boundary(&EffectsView::Known(both), true).is_ok());
        // Env alone and a clean value pass the boundary at any rendering.
        assert!(check_secret_boundary(&EffectsView::Known(env.clone()), false).is_ok());
        assert!(check_secret_boundary(&EffectsView::Known(env), true).is_ok());
        assert!(check_secret_boundary(&EffectsView::Known(clean.clone()), false).is_ok());
        assert!(check_secret_boundary(&EffectsView::Known(clean), true).is_ok());
        // Unknown refuses both ways: the boundary cannot represent it.
        assert!(check_secret_boundary(&EffectsView::Unknown, false).is_err());
        assert!(check_secret_boundary(&EffectsView::Unknown, true).is_err());
    }
}
