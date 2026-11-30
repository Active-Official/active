//! L-P21 merge blame: name the overlay that introduced a bad merged value.
//!
//! L-P09 already records, per merged path, the winning and overridden
//! [`crate::unify::MergeSource`]s. This module turns that record into the
//! blame a contract failure carries: when validation rejects a value at a
//! path whose deepest merge record was written by an include or a profile,
//! the diagnostic names that source. The value-disagreement code (E046)
//! and the capability/budget families are never annotated; a merge that
//! merely agreed did not introduce anything.

use std::collections::BTreeMap;

use crate::diag::{Diagnostic, Severity};
use crate::unify::{MergePriority, MergeProvenance, MergeSource};

/// The deepest overlay record whose path is a segment prefix of `path`.
///
/// `db` matches `db`, `db.port`, and the root record `""` matches every
/// path; `db` does not match `dbx`. When the runtime map is truncated its
/// absent records prove nothing, so only the include map (recorded from
/// the final tree) is consulted then.
pub fn blamed_source<'a>(
    provenance: &'a MergeProvenance,
    include_sources: &'a BTreeMap<String, MergeSource>,
    path: &str,
) -> Option<&'a MergeSource> {
    let mut best: Option<(&str, MergePriority, &MergeSource)> = None;
    if !provenance.truncated() {
        for (record_path, record) in provenance.iter() {
            if !relevant(record_path, path) {
                continue;
            }
            let priority = record.winner.priority;
            if !matches!(priority, MergePriority::Include | MergePriority::Profile) {
                continue;
            }
            consider(&mut best, record_path, priority, &record.winner);
        }
    }
    for (record_path, source) in include_sources {
        if !relevant(record_path, path) {
            continue;
        }
        consider(&mut best, record_path, source.priority, source);
    }
    best.map(|(_, _, source)| source)
}

fn relevant(record_path: &str, path: &str) -> bool {
    record_path.is_empty()
        || path == record_path
        || path
            .strip_prefix(record_path)
            .is_some_and(|rest| rest.starts_with('.'))
}

fn priority_rank(priority: MergePriority) -> u8 {
    match priority {
        MergePriority::Default => 0,
        MergePriority::Include => 1,
        MergePriority::Local => 2,
        MergePriority::Profile => 3,
    }
}

fn consider<'a>(
    best: &mut Option<(&'a str, MergePriority, &'a MergeSource)>,
    path: &'a str,
    priority: MergePriority,
    source: &'a MergeSource,
) {
    let better = match best {
        None => true,
        Some((current, current_priority, _)) => {
            path.len() > current.len()
                || (path.len() == current.len()
                    && priority_rank(priority) > priority_rank(*current_priority))
        }
    };
    if better {
        *best = Some((path, priority, source));
    }
}

/// The blame suffix for one source: bounded text, authored syntax only.
fn suffix(source: &MergeSource) -> String {
    match (&source.file, source.line) {
        (Some(file), line) => format!(" (introduced by {} at {file}:{line})", source.label),
        (None, 0) => format!(" (introduced by {})", source.label),
        (None, line) => format!(" (introduced by {} at line {line})", source.label),
    }
}

/// True for the diagnostic families a merge can be blamed for: the schema,
/// annotation, check, and value-shape codes. E046 (equal-priority value
/// disagreement) and the capability/budget codes describe the operation
/// itself, not a value an overlay introduced.
fn attributable(code: &str) -> bool {
    matches!(
        code,
        "T002" | "T003" | "T004" | "T005" | "T006" | "B002" | "B004"
    )
}

/// Append the blame suffix to every attributable Error diagnostic whose
/// path has an overlay winner. Idempotent: a message already carrying a
/// suffix is left alone, so repeated enrichment cannot stack text.
pub fn annotate(
    diagnostics: &mut [Diagnostic],
    provenance: &MergeProvenance,
    include_sources: &BTreeMap<String, MergeSource>,
) {
    for diagnostic in diagnostics {
        if diagnostic.severity != Severity::Error || !attributable(&diagnostic.code) {
            continue;
        }
        if diagnostic.message.contains(" (introduced by ") {
            continue;
        }
        let Some(path) = diagnostic.path.as_deref() else {
            continue;
        };
        if let Some(source) = blamed_source(provenance, include_sources, path) {
            diagnostic.message.push_str(&suffix(source));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source(priority: MergePriority, label: &str) -> MergeSource {
        MergeSource::new(priority, Some("base.active".into()), 3, label)
    }

    fn no_includes() -> BTreeMap<String, MergeSource> {
        BTreeMap::new()
    }

    fn record(provenance: &mut MergeProvenance, path: &str, winner: MergeSource) {
        provenance.record_for_test(path, winner);
    }

    #[test]
    fn the_deepest_overlay_prefix_wins() {
        let mut provenance = MergeProvenance::new();
        record(
            &mut provenance,
            "db",
            source(MergePriority::Profile, "profile \"prod\""),
        );
        record(
            &mut provenance,
            "db.port",
            source(MergePriority::Include, "include \"lib\""),
        );
        let none = no_includes();
        let blamed = blamed_source(&provenance, &none, "db.port").expect("blamed");
        assert_eq!(blamed.label, "include \"lib\"");
        let blamed = blamed_source(&provenance, &none, "db.host").expect("blamed");
        assert_eq!(blamed.label, "profile \"prod\"");
    }

    #[test]
    fn a_segment_boundary_is_required() {
        let mut provenance = MergeProvenance::new();
        record(&mut provenance, "db", source(MergePriority::Profile, "p"));
        assert!(blamed_source(&provenance, &no_includes(), "dbx").is_none());
        assert!(blamed_source(&provenance, &no_includes(), "db").is_some());
        assert!(blamed_source(&provenance, &no_includes(), "db.port").is_some());
    }

    #[test]
    fn a_local_winner_is_not_blamed() {
        let mut provenance = MergeProvenance::new();
        record(&mut provenance, "db", source(MergePriority::Local, "base"));
        assert!(blamed_source(&provenance, &no_includes(), "db.port").is_none());
    }

    #[test]
    fn a_truncated_map_refuses_blame() {
        let mut provenance = MergeProvenance::with_limit(1);
        record(&mut provenance, "a", source(MergePriority::Profile, "p"));
        record(&mut provenance, "b", source(MergePriority::Profile, "p"));
        assert!(provenance.truncated());
        assert!(blamed_source(&provenance, &no_includes(), "a").is_none());
    }

    fn diagnostic(code: &str, path: &str) -> Diagnostic {
        Diagnostic {
            severity: Severity::Error,
            code: code.into(),
            message: "the value does not satisfy the contract".into(),
            path: Some(path.into()),
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        }
    }

    #[test]
    fn annotate_appends_once_and_only_to_contract_codes() {
        let mut provenance = MergeProvenance::new();
        record(
            &mut provenance,
            "db.port",
            source(MergePriority::Profile, "profile \"prod\""),
        );
        let mut diagnostics = vec![diagnostic("T002", "db.port"), diagnostic("E046", "db.port")];
        annotate(&mut diagnostics, &provenance, &no_includes());
        assert!(diagnostics[0].message.contains("profile \"prod\""));
        assert!(!diagnostics[1].message.contains("introduced by"));
        annotate(&mut diagnostics, &provenance, &no_includes());
        assert_eq!(diagnostics[0].message.matches("introduced by").count(), 1);
    }
}
