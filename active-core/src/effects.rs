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
}

impl EffectRecord {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    fn union(&mut self, other: &EffectRecord) {
        self.set = self.set.union(other.set);
        for name in &other.env {
            if self.env.len() < 64 {
                self.env.insert(bounded(name));
            }
        }
        for label in &other.includes {
            if self.includes.len() < 64 {
                self.includes.insert(bounded(label));
            }
        }
        for name in &other.profiles {
            if self.profiles.len() < 64 {
                self.profiles.insert(bounded(name));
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
#[derive(Debug, Clone, Default)]
pub struct EffectMap {
    records: BTreeMap<String, EffectRecord>,
    /// Loser effects by the merged path, for `why`. Kept beside the
    /// winner map; the `MergeRecord` shape is unchanged.
    losers: BTreeMap<String, Vec<LoserEffects>>,
    /// Paths whose winner could not be resolved post-hoc. A per-path
    /// unknown is fail-closed without discarding the rest of the map.
    unknown: BTreeSet<String>,
    losers_truncated: bool,
    truncated: bool,
}

impl EffectMap {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_truncated(&self) -> bool {
        self.truncated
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
        if self.truncated || self.unknown.contains(path) {
            return EffectsView::Unknown;
        }
        let best = self
            .records
            .iter()
            .filter(|(record_path, _)| contracts::path_matches(record_path, path))
            .max_by_key(|(record_path, _)| record_path.len());
        match best {
            Some((_, record)) => EffectsView::Known(record.clone()),
            None => EffectsView::Known(EffectRecord::empty()),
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

    fn insert(&mut self, path: &str, record: EffectRecord) {
        if record.is_empty() || self.truncated {
            return;
        }
        if !self.records.contains_key(path) && self.records.len() >= MAX_EFFECT_PATHS {
            self.truncated = true;
            return;
        }
        self.records.insert(bounded(path), record);
    }
}

fn node_effects(
    module: &Module,
    id: NodeId,
    memo: &mut HashMap<NodeId, EffectRecord>,
    visiting: &mut HashSet<NodeId>,
    profile: Option<&SecretProfile>,
) -> EffectRecord {
    if let Some(found) = memo.get(&id) {
        return found.clone();
    }
    if !visiting.insert(id) {
        return EffectRecord::empty();
    }
    let mut record = EffectRecord::empty();
    if let Some(node) = module.get(id) {
        match node {
            Node::Env { name, .. } => {
                record.set.insert(EffectSet::READS_ENV);
                record.env.insert(bounded(&redact_label(
                    profile,
                    &crate::eval::canonical_env_name(name),
                )));
            }
            Node::Secret { .. } => {
                record.set.insert(EffectSet::CONTAINS_SECRET);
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
                // The blob's own children carry no further effects, but
                // the content-addressed value can be derived from a
                // secret payload only through the profile.
            }
            _ => {
                for child in crate::secret::node_children(node) {
                    let child_record = node_effects(module, child, memo, visiting, profile);
                    record.union(&child_record);
                }
            }
        }
    }
    visiting.remove(&id);
    memo.insert(id, record.clone());
    record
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
fn loser_effects(
    module: &Module,
    path: &str,
    source: &MergeSource,
    memo: &mut HashMap<NodeId, EffectRecord>,
    visiting: &mut HashSet<NodeId>,
    profile: Option<&SecretProfile>,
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
            let mut record = node_effects(module, node, memo, visiting, profile);
            record.set.insert(EffectSet::CAME_FROM_PROFILE);
            record
                .profiles
                .insert(bounded(&redact_label(profile, name)));
            EffectsView::Known(record)
        }
        MergePriority::Default | MergePriority::Local => {
            let Some(root) = module.root else {
                return EffectsView::Unknown;
            };
            let Some(node) = resolve_at(module, root, path) else {
                return EffectsView::Unknown;
            };
            EffectsView::Known(node_effects(module, node, memo, visiting, profile))
        }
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
    let mut map = EffectMap::new();
    let paths = module.value_paths();
    let mut memo: HashMap<NodeId, EffectRecord> = HashMap::new();
    let mut visiting: HashSet<NodeId> = HashSet::new();
    for (id, path) in &paths {
        let mut record = node_effects(module, *id, &mut memo, &mut visiting, profile);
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
                                        );
                                        record.set.insert(EffectSet::CAME_FROM_PROFILE);
                                        record
                                            .profiles
                                            .insert(bounded(&redact_label(profile, name)));
                                    }
                                    None => {
                                        map.unknown.insert(path.clone());
                                        continue;
                                    }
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
                                    );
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
        // from the include named by the parser.
        if let Some(source) = module.include_sources.get(path) {
            record.set.insert(EffectSet::CAME_FROM_INCLUDE);
            record.includes.insert(bounded(&redact_label(
                profile,
                include_label(&source.label),
            )));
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
        map.insert(path, record);
    }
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
                if record.losers_truncated {
                    map.losers_truncated = true;
                }
                if record.losers.is_empty() {
                    continue;
                }
                if map.losers.len() >= MAX_EFFECT_PATHS {
                    map.losers_truncated = true;
                    break;
                }
                let mut losers = Vec::with_capacity(record.losers.len());
                for source in &record.losers {
                    let effects = if merges.is_patched(path) {
                        EffectsView::Unknown
                    } else {
                        loser_effects(module, path, source, &mut memo, &mut visiting, profile)
                    };
                    losers.push(LoserEffects {
                        source: redact_source(profile, source),
                        effects,
                    });
                }
                map.losers.insert(bounded(path), losers);
            }
        }
    }
    // A local body that replaced an include-derived value masks the
    // include pair (L-P09), so no `MergeRecord` names the include. The
    // parser still knows the source; report it as an unknown loser with
    // its attribution, exactly as an unrecoverable include loser.
    for (path, source) in &module.include_sources {
        if !module.replaced_paths.contains(path) {
            continue;
        }
        if map.losers.get(path).is_some_and(|losers| {
            losers
                .iter()
                .any(|loser| loser.source.priority == MergePriority::Include)
        }) {
            continue;
        }
        if map.losers.len() >= MAX_EFFECT_PATHS {
            map.losers_truncated = true;
            break;
        }
        map.losers
            .entry(path.clone())
            .or_default()
            .push(LoserEffects {
                source: redact_source(profile, source),
                effects: EffectsView::Unknown,
            });
    }
    // A truncated provenance map makes every effect unknown: a dropped
    // deeper record could hide an env read or a secret.
    if merges.is_some_and(|merges| merges.truncated()) {
        map.truncated = true;
    }
    map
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
/// crosses a serialisation boundary only as a redacted value. A missing
/// record is an unknown effect, which also refuses.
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
}
