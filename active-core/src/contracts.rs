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

/// The source that introduced the value at `path`, if an overlay did.
///
/// Only a record at the exact path, or a record that steps into an array
/// (`arr` for `arr[0]`), can prove authorship: a table record for `db`
/// says nothing about a field the base wrote, so dotted descendants are
/// not attributed. When several relevant records exist the deepest wins,
/// and that deepest record decides alone — a shallower profile record
/// cannot blame a value the deeper record says a local source wrote.
/// Agreement records never blame (nobody introduced a different value).
/// A truncated runtime map cannot prove absence or precedence, so it
/// suppresses blame entirely. A path a later patch rewrote has no merge
/// author at all. Runtime records take precedence over the parser's
/// include map whenever one matches: a record at the array container
/// means the container was replaced, so deeper include records describe
/// values the final tree no longer contains (round-21 review).
pub fn blamed_source<'a>(
    provenance: &'a MergeProvenance,
    include_sources: &'a BTreeMap<String, MergeSource>,
    path: &str,
) -> Option<&'a MergeSource> {
    if provenance.truncated() || provenance.is_patched(path) {
        return None;
    }
    let mut best: Option<(&str, MergePriority, bool, &MergeSource)> = None;
    for (record_path, record) in provenance.iter() {
        if path_matches(record_path, path) {
            consider(
                &mut best,
                record_path,
                record.winner.priority,
                record.agreed,
                &record.winner,
            );
        }
    }
    if best.is_none() {
        for (record_path, source) in include_sources {
            if path_matches(record_path, path) {
                consider(&mut best, record_path, source.priority, false, source);
            }
        }
    }
    let (_, priority, agreed, source) = best?;
    if agreed || !matches!(priority, MergePriority::Include | MergePriority::Profile) {
        return None;
    }
    Some(source)
}

pub fn path_matches(record_path: &str, path: &str) -> bool {
    if path == record_path {
        return true;
    }
    // Only an array step may extend a record: the container owns every
    // element, and an include records `arr` for the whole array. A dotted
    // step reaches a field the container record does not prove authored.
    path.strip_prefix(record_path)
        .is_some_and(|rest| rest.starts_with('['))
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
    best: &mut Option<(&'a str, MergePriority, bool, &'a MergeSource)>,
    path: &'a str,
    priority: MergePriority,
    agreed: bool,
    source: &'a MergeSource,
) {
    let better = match best {
        None => true,
        Some((current, current_priority, _, _)) => {
            path.len() > current.len()
                || (path.len() == current.len()
                    && priority_rank(priority) > priority_rank(*current_priority))
        }
    };
    if better {
        *best = Some((path, priority, agreed, source));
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
        let Some(path) = diagnostic.path.as_deref() else {
            continue;
        };
        if let Some(source) = blamed_source(provenance, include_sources, path) {
            let text = suffix(source);
            // Idempotence is exact: an authored message that happens to
            // contain the marker text must not suppress genuine blame,
            // and re-running the pass must not stack the suffix.
            if !diagnostic.message.ends_with(&text) {
                diagnostic.message.push_str(&text);
            }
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
    fn the_exact_path_and_array_containers_are_attributable() {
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
        record(
            &mut provenance,
            "arr",
            source(MergePriority::Include, "include \"lib\""),
        );
        let none = no_includes();
        // Exact paths match.
        let blamed = blamed_source(&provenance, &none, "db.port").expect("blamed");
        assert_eq!(blamed.label, "include \"lib\"");
        // A dotted parent does not prove a field it never authored.
        assert!(blamed_source(&provenance, &none, "db.host").is_none());
        // An array container owns its elements and their fields.
        assert!(blamed_source(&provenance, &none, "arr[0]").is_some());
        assert!(blamed_source(&provenance, &none, "arr[0].x").is_some());
    }

    #[test]
    fn a_deeper_local_record_vetoes_a_shallower_profile() {
        let mut provenance = MergeProvenance::new();
        record(
            &mut provenance,
            "db",
            source(MergePriority::Profile, "profile \"prod\""),
        );
        record(
            &mut provenance,
            "db.port",
            source(MergePriority::Local, "base"),
        );
        let none = no_includes();
        assert!(blamed_source(&provenance, &none, "db.port").is_none());
    }

    #[test]
    fn an_agreement_record_is_never_blamed() {
        let mut provenance = MergeProvenance::new();
        provenance.record_agreed("port", &source(MergePriority::Profile, "profile \"prod\""));
        let none = no_includes();
        assert!(blamed_source(&provenance, &none, "port").is_none());
    }

    #[test]
    fn runtime_records_take_precedence_over_deeper_includes() {
        // A profile replaced the whole array; the parser's per-element
        // include records describe a value the final tree no longer
        // contains (round-21 review).
        let mut provenance = MergeProvenance::new();
        record(
            &mut provenance,
            "arr",
            source(MergePriority::Profile, "profile \"prod\""),
        );
        let mut includes = BTreeMap::new();
        includes.insert(
            "arr[0]".to_string(),
            source(MergePriority::Include, "include \"lib\""),
        );
        let blamed = blamed_source(&provenance, &includes, "arr[0]").expect("profile wins");
        assert_eq!(blamed.priority, MergePriority::Profile);

        // Agreement at the container suppresses the include too: nobody
        // introduced a different value.
        let mut agreed = MergeProvenance::new();
        agreed.record_agreed("arr", &source(MergePriority::Profile, "profile \"prod\""));
        assert!(blamed_source(&agreed, &includes, "arr[0]").is_none());
    }

    #[test]
    fn a_patched_path_is_never_blamed() {
        let mut provenance = MergeProvenance::new();
        record(
            &mut provenance,
            "port",
            source(MergePriority::Profile, "profile \"prod\""),
        );
        provenance.mark_patched("port");
        assert!(blamed_source(&provenance, &no_includes(), "port").is_none());

        // A patch that rewrote a table suppresses the include attribution
        // for every field below it.
        let mut provenance = MergeProvenance::new();
        provenance.mark_patched("server");
        let mut includes = BTreeMap::new();
        includes.insert(
            "server.port".to_string(),
            source(MergePriority::Include, "include \"lib\""),
        );
        assert!(blamed_source(&provenance, &includes, "server.port").is_none());
    }

    #[test]
    fn a_segment_boundary_is_required() {
        let mut provenance = MergeProvenance::new();
        record(&mut provenance, "db", source(MergePriority::Profile, "p"));
        let none = no_includes();
        assert!(blamed_source(&provenance, &none, "dbx").is_none());
        assert!(blamed_source(&provenance, &none, "db").is_some());
        assert!(
            blamed_source(&provenance, &none, "db.port").is_none(),
            "a dotted child is not proven by a container record"
        );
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

        // An include record cannot stand in for a possibly dropped
        // profile override: truncation suppresses attribution entirely.
        let mut includes = BTreeMap::new();
        includes.insert("a".to_string(), source(MergePriority::Include, "inc"));
        assert!(blamed_source(&provenance, &includes, "a").is_none());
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

    #[test]
    fn authored_marker_text_does_not_suppress_blame() {
        let mut provenance = MergeProvenance::new();
        record(
            &mut provenance,
            "db.port",
            source(MergePriority::Profile, "profile \"prod\""),
        );
        let mut authored = diagnostic("T002", "db.port");
        authored.message.push_str(" (introduced by a guess)");
        annotate(&mut [authored.clone()], &provenance, &no_includes());
        let mut diagnostics = vec![authored];
        annotate(&mut diagnostics, &provenance, &no_includes());
        assert!(
            diagnostics[0].message.contains("profile \"prod\""),
            "{}",
            diagnostics[0].message
        );
        assert_eq!(diagnostics[0].message.matches("introduced by").count(), 2);
    }
}
