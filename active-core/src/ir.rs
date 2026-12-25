//! Intermediate Representation and Dependency Graph

use indexmap::IndexMap;
use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

use crate::convert::schema_extract::ExtractError;
use crate::diag::{Diagnostic, Span};
use crate::types::{ActiveType, Constraint, Unit};
use crate::unify::PendingMerge;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

/// Maximum dotted segments in a `match` scrutinee path. Shared by the
/// parser and the schema-form encoder/decoder so neither can produce a
/// shape the other refuses.
pub(crate) const MAX_MATCH_PATH_SEGMENTS: usize = 256;
/// Byte bounds for a Match scrutinee path, shared by the parser-facing
/// shape check, the static Match check, and the schema-form codec so a
/// decoded form can never carry a path the live checks would refuse late.
pub(crate) const MAX_MATCH_PATH_SEGMENT_BYTES: usize = 1_000_000;
pub(crate) const MAX_MATCH_PATH_BYTES: usize = 2_000_000;

#[derive(Clone)]
pub struct Module {
    pub arena: Vec<Node>,
    pub bindings: HashMap<String, NodeId>,
    pub graph: DiGraph<NodeId, ()>,
    pub node_to_graph: HashMap<NodeId, NodeIndex>,
    pub root: Option<NodeId>,
    pub schemas: HashMap<String, NodeId>,
    pub diagnostics: Vec<Diagnostic>,
    pub source_name: String,
    /// SHA-256 of the main source bytes (L-P29 cache identity).
    pub source_sha256: String,
    /// The authored source text. The formatter returns it verbatim for a
    /// healed parse, whose recovery artifacts can depend on statement
    /// order (LANG-I-003).
    #[doc(hidden)]
    pub source_text: String,
    /// Source spans for nodes, recorded by the parser so evaluation-time
    /// diagnostics can point at real positions.
    pub node_spans: HashMap<NodeId, Span>,
    /// Source file per node, parallel to `node_spans` (C-025 includes).
    pub node_files: HashMap<NodeId, String>,
    /// Healing diagnostics (H0xx): repairs the parser applied or declined,
    /// with confidence scores. Separate from `diagnostics` so callers can
    /// apply mode-dependent gating.
    pub healing: Vec<Diagnostic>,
    /// Comments with their normative attachment (spec/dual-syntax.md §7-§8),
    /// recorded so the formatter can re-emit them losslessly.
    pub trivia: Vec<TriviaComment>,
    /// The layout style the source predominantly used (for Preserve mode).
    pub source_style: Style,
    /// Include statements in source order (spec §2.7). The formatter
    /// re-emits them; evaluation merges them per the defaults rule, so
    /// the composed tree does not need them.
    pub includes: Vec<IncludeStmt>,
    /// Every resolved include's content pin (L-P03): spelling and the
    /// SHA-256 of the bytes read. The lockfile records these; the audit
    /// receipt shows what was verified.
    pub include_pins: Vec<IncludePin>,
    /// How each include was accepted during this parse (L-P03/L-P06):
    /// inline pin, lockfile path/content, or unpinned. Recorded in the
    /// audit receipt; empty when the document has no includes.
    pub include_resolutions: Vec<(IncludePin, IncludeResolutionKind)>,
    /// Include-contributed document paths and their source identity
    /// (L-P21 blame). A plain include fill has no merge conflict, so it
    /// has no `MergeProvenance` record; this map lets a contract failure
    /// at such a path still name the include.
    pub include_sources: std::collections::BTreeMap<String, crate::unify::MergeSource>,
    /// Named profiles in source order (spec §2.8, C-027). Never exported
    /// directly; the selected one merges into the root value at
    /// evaluation.
    pub profiles: IndexMap<String, NodeId>,
    /// Structural patch directives in source order (spec §2.9, C-028).
    /// Applied to the evaluated value tree after profile merge.
    pub patches: Vec<NodeId>,
    /// The document schema tree (spec §2.10, C-030): the root `schema`
    /// table and every nested one, extracted from value fields at parse.
    /// None when the document declares no schema. C-031 validates
    /// against it.
    pub schema: Option<NodeId>,
    /// Parsed `# @…` annotations by annotated node (spec/annotations.md,
    /// C-033): intent documentation, constraint predicates, and
    /// immutability flags for validators, the language server, and AI
    /// tooling. Comments themselves stay in `trivia` for the formatter.
    pub annotations: HashMap<NodeId, Vec<Annotation>>,
    /// Cross-field invariants declared by a root schema `check` block
    /// (L-P19, spec/validation.md section 11), keyed by the schema node
    /// that declared them. Only the effective root schema's rules run, so
    /// an included or overwritten schema can never contribute a rule.
    pub schema_checks: HashMap<NodeId, Vec<CheckRule>>,
    /// Every arena node belonging to a check predicate. The main walk
    /// skips them: predicates are evaluated after the transform pass,
    /// against the final tree, and their expression errors are T009, not
    /// fatal evaluation errors.
    pub check_nodes: std::collections::HashSet<NodeId>,
    /// Deferred same-priority merges recorded by the parser, keyed by the
    /// scope table node that owns them (L-P09). Their values are compared
    /// after evaluation: equal values agree, a disagreement is E046, and
    /// a table union replaces the kept first candidate at its path.
    pub merge_pending: HashMap<NodeId, Vec<PendingMerge>>,
    /// Extra bodies of a repeated table, in source order, keyed by the
    /// surviving first table (L-P09 phase 3). The parser merges their
    /// fields structurally and defers same-priority leaf collisions; the
    /// formatter re-emits each body as its own statement.
    pub repeated_tables: HashMap<NodeId, Vec<NodeId>>,
    /// The fields a repeated table's first body had before later bodies
    /// merged into it, for the formatter's statement-preserving output.
    pub body_fields: HashMap<NodeId, IndexMap<String, NodeId>>,
    /// Full document paths where a local body replaced an include-derived
    /// value (L-P09 phase 3). Deferred include merges below these paths are
    /// masked: the local value wins and the include pair is not compared.
    pub replaced_paths: std::collections::HashSet<String>,
    /// The include sources a local body displaced at a replaced path. The
    /// includes' graphs are not retained, but their attribution is, so
    /// L-P45 can report each include loser as `unknown` with its source
    /// (M3).
    pub replaced_sources: std::collections::BTreeMap<String, Vec<crate::unify::MergeSource>>,
    /// Dependency declarations by scope table (spec/linter.md §2,
    /// C-042): `depends_on` keys holding string arrays are extracted
    /// from value fields at parse (never exported) and recorded here
    /// against their scope's table node.
    pub depends_on: HashMap<NodeId, DependsOn>,
    /// Evaluation mode resolved at parse (PROPOSAL §0.2, Phase M):
    /// `Config` unless a root-level `active_mode = "data"` marker is
    /// present. The marker stays a regular value key (self-describing
    /// documents); the field lets the engine budget progressively
    /// without re-reading the tree.
    pub mode: Mode,
    /// Whether the ROOT document itself declares `active_mode` (a
    /// marker merged from an include, or a nested key with the same
    /// name, does not count). Tools report marker presence from this.
    pub mode_marker: bool,
    /// Declared capabilities (PROPOSAL §3.5, CHECKLIST CAP.001): the
    /// root-level `active_capabilities = [...]` string list a document
    /// asks the host for. Hosts may refuse excess requests (the
    /// `active capability --check-doc` handshake and `--sandbox`
    /// gate); evaluation itself never branches on this list.
    pub capabilities: Vec<String>,
    /// Whether the root document declared at least one brace-style
    /// table and at least one indentation-style table (spec/dual-syntax.md).
    /// Both styles are legal; mixing them in one document is a style
    /// smell the linter reports (L015). Included files are counted in
    /// their own parse, so this reflects the root file only.
    pub mixed_syntax: bool,
    /// L-P12: the comprehension each desugared node was materialised from,
    /// keyed by the emitted node. Empty for every document without a
    /// comprehension. No value path reads it; it is the trace a diagnostic
    /// surface can use to name the clause instead of the copy. Parallel to
    /// `node_spans`/`node_files`.
    pub origins: HashMap<NodeId, Origin>,
    /// L-P12: the parse-phase arena cap (`ParseOptions::max_nodes`), copied
    /// here by the parser once `resolve()` has run. The desugar pass charges
    /// every node it emits against exactly this cap, because a comprehension
    /// is charged for the tree it becomes, not the source it was typed as
    /// (`spec/budgets.md` §1c). `0` means the parse was uncapped; the desugar
    /// pass treats that as no limit, mirroring the parse.
    pub parse_node_cap: usize,
    /// Authored spelling of each `Ident` rewritten to a `Ref` (L-P12/L-P23).
    /// Kept parallel to the parser's temporary map so runtime analysis can
    /// distinguish two paths that resolve to one shared node. Host-built
    /// nodes and synthetic refs carry no spelling and are resolved by their
    /// structural target instead.
    pub(crate) resolved_spellings: HashMap<NodeId, String>,
}

/// Formatter that runs a value's usual `Debug` output through identity
/// redaction. Used only by [`Module`]'s `Debug`; values are rendered
/// normally and then every material token is replaced, so nested
/// literals, keys, source text, comments, and paths all redact alike.
struct RedactedDebug<'a, T: ?Sized> {
    value: &'a T,
    redactor: &'a crate::secret::SecretRedactor,
}

impl<T: std::fmt::Debug + ?Sized> std::fmt::Debug for RedactedDebug<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.redactor.is_empty() {
            return std::fmt::Debug::fmt(self.value, f);
        }
        let rendered = format!("{:?}", self.value);
        f.write_str(&crate::secret::redact_identity_with(
            self.redactor,
            &rendered,
        ))
    }
}

/// Redacting `Debug` for the whole module (SOLID-013): a derived dump
/// printed `secret("…")` locator literals, binding/profile names, and the
/// authored `source_text` verbatim into logs and panic messages. The
/// static secret literals are collected from the arena first, then every
/// field is rendered through [`RedactedDebug`]. A standalone `Node`
/// cannot know its role (a plain string literal is only material inside a
/// `secret(...)` locator), so role-dependent redaction happens here; the
/// `Value::Secret` form already redacts in its own `Debug`.
impl std::fmt::Debug for Module {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redactor = self.debug_secret_literals();
        f.debug_struct("Module")
            .field(
                "arena",
                &RedactedDebug {
                    value: &self.arena,
                    redactor: &redactor,
                },
            )
            .field(
                "bindings",
                &RedactedDebug {
                    value: &self.bindings,
                    redactor: &redactor,
                },
            )
            .field("graph", &self.graph)
            .field("node_to_graph", &self.node_to_graph)
            .field("root", &self.root)
            .field(
                "schemas",
                &RedactedDebug {
                    value: &self.schemas,
                    redactor: &redactor,
                },
            )
            .field(
                "diagnostics",
                &RedactedDebug {
                    value: &self.diagnostics,
                    redactor: &redactor,
                },
            )
            .field(
                "source_name",
                &RedactedDebug {
                    value: &self.source_name,
                    redactor: &redactor,
                },
            )
            .field("source_sha256", &self.source_sha256)
            .field(
                "source_text",
                &RedactedDebug {
                    value: &self.source_text,
                    redactor: &redactor,
                },
            )
            .field("node_spans", &self.node_spans)
            .field(
                "node_files",
                &RedactedDebug {
                    value: &self.node_files,
                    redactor: &redactor,
                },
            )
            .field(
                "healing",
                &RedactedDebug {
                    value: &self.healing,
                    redactor: &redactor,
                },
            )
            .field(
                "trivia",
                &RedactedDebug {
                    value: &self.trivia,
                    redactor: &redactor,
                },
            )
            .field("source_style", &self.source_style)
            .field(
                "includes",
                &RedactedDebug {
                    value: &self.includes,
                    redactor: &redactor,
                },
            )
            .field(
                "include_pins",
                &RedactedDebug {
                    value: &self.include_pins,
                    redactor: &redactor,
                },
            )
            .field(
                "include_resolutions",
                &RedactedDebug {
                    value: &self.include_resolutions,
                    redactor: &redactor,
                },
            )
            .field(
                "include_sources",
                &RedactedDebug {
                    value: &self.include_sources,
                    redactor: &redactor,
                },
            )
            .field(
                "profiles",
                &RedactedDebug {
                    value: &self.profiles,
                    redactor: &redactor,
                },
            )
            .field("patches", &self.patches)
            .field("schema", &self.schema)
            .field(
                "annotations",
                &RedactedDebug {
                    value: &self.annotations,
                    redactor: &redactor,
                },
            )
            .field(
                "schema_checks",
                &RedactedDebug {
                    value: &self.schema_checks,
                    redactor: &redactor,
                },
            )
            .field("check_nodes", &self.check_nodes)
            .field(
                "merge_pending",
                &RedactedDebug {
                    value: &self.merge_pending,
                    redactor: &redactor,
                },
            )
            .field("repeated_tables", &self.repeated_tables)
            .field(
                "body_fields",
                &RedactedDebug {
                    value: &self.body_fields,
                    redactor: &redactor,
                },
            )
            .field(
                "replaced_paths",
                &RedactedDebug {
                    value: &self.replaced_paths,
                    redactor: &redactor,
                },
            )
            .field(
                "replaced_sources",
                &RedactedDebug {
                    value: &self.replaced_sources,
                    redactor: &redactor,
                },
            )
            .field(
                "depends_on",
                &RedactedDebug {
                    value: &self.depends_on,
                    redactor: &redactor,
                },
            )
            .field("mode", &self.mode)
            .field("mode_marker", &self.mode_marker)
            .field(
                "capabilities",
                &RedactedDebug {
                    value: &self.capabilities,
                    redactor: &redactor,
                },
            )
            .field("mixed_syntax", &self.mixed_syntax)
            .field(
                "origins",
                &RedactedDebug {
                    value: &self.origins,
                    redactor: &redactor,
                },
            )
            .field("parse_node_cap", &self.parse_node_cap)
            .finish()
    }
}

impl Module {
    /// The static `secret(...)` literal texts reachable from the arena.
    /// Follows `Ref`/`Ident` chains and walks each locator subtree, so a
    /// short literal inside an interpolation is included. Runtime env
    /// values are unknowable and stay out.
    fn debug_secret_literals(&self) -> crate::secret::SecretRedactor {
        let mut redactor = crate::secret::SecretRedactor::new();
        let mut seen = std::collections::HashSet::new();
        for node in &self.arena {
            let Node::Secret { locator } = node else {
                continue;
            };
            let mut stack = vec![*locator];
            while let Some(id) = stack.pop() {
                if !seen.insert(id) {
                    continue;
                }
                match self.get(id) {
                    Some(Node::Literal(Value::String(text))) => {
                        redactor.insert(text.clone());
                    }
                    Some(Node::Interpolate { parts }) => {
                        for part in parts {
                            if let InterpPart::Literal(text) = part {
                                redactor.insert(text.clone());
                            }
                        }
                    }
                    Some(other) => stack.extend(crate::secret::node_children(other)),
                    None => {}
                }
            }
        }
        redactor
    }
}

/// A parsed `# @…` annotation attached to a node (spec/annotations.md).
#[derive(Debug, Clone)]
pub struct Annotation {
    pub kind: AnnotationKind,
    /// Dotted path of the annotated key (scope path + key; bare key at
    /// root; binding name for `let`s) — the path-based enforcement
    /// passes (patches, constraints) work on paths.
    pub path: String,
    /// The annotation comment's span (diagnostics and LSP).
    pub span: Span,
}

/// Annotation payloads (spec/annotations.md §2–§4).
#[derive(Debug, Clone)]
pub enum AnnotationKind {
    /// Documentation only, never enforced.
    Intent(String),
    /// Boolean predicate with `value` bound to the annotated value.
    /// `source` is the raw payload (quoted in T006); `expr` is the
    /// parsed tree with `value` rewritten to the annotated node.
    Constraint { source: String, expr: NodeId },
    /// Agent-immutable flag; `false` behaves as no annotation.
    AiImmutable(bool),
}

/// One root-schema `check` invariant: a named boolean predicate over the
/// document's evaluated value (L-P19).
#[derive(Clone)]
pub struct CheckRule {
    /// Author-written rule name (diagnostics).
    pub name: String,
    /// The authored predicate text, preserved for the formatter so a
    /// dotted reference is never rewritten.
    pub source: String,
    /// The predicate expression node, parsed in the document's scope.
    pub expr: NodeId,
    /// The rule name's span (diagnostics).
    pub span: Span,
}

/// Redacted Debug: a rule name or predicate can quote material text;
/// logging a module must never print it.
impl std::fmt::Debug for CheckRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckRule")
            .field("name", &"<check>")
            .field("source", &"<source>")
            .field("expr", &self.expr)
            .field("span", &self.span)
            .finish()
    }
}

/// A parsed `depends_on` block for one table scope
/// (spec/linter.md §2).
#[derive(Debug, Clone)]
pub struct DependsOn {
    /// Declared dependency paths, dotted from the document root.
    pub paths: Vec<String>,
    /// The `depends_on` key's span (diagnostics).
    pub span: Span,
}
#[derive(Debug, Clone)]
pub struct IncludeStmt {
    /// Literal path as written.
    pub path: String,
    /// Optional `as alias` namespace.
    pub alias: Option<String>,
    /// Whether the included keys stay out of the exported tree.
    pub private: bool,
    /// Optional inline content pin: `include "x" sha256:<hex>`
    /// (L-P06). The digest is over the included file's bytes; a mismatch
    /// is a hard error (E041).
    pub expected_hash: Option<String>,
    /// Scope path where the statement appeared (empty = document root).
    pub scope_path: Vec<String>,
    /// True when the statement appeared inside a profile body. Profiles
    /// and value tables are separate namespaces with the same path text.
    pub profile: bool,
    /// Source line of the statement, for stable formatter emission.
    pub line: u32,
}

/// One resolved include's content pin (L-P03): the path as the document
/// spelled it, the root-relative identity the bytes were read from
/// (`..` for outside-root includes; absolute only across unrelated
/// roots), and the SHA-256 of those bytes. The lockfile records these so
/// eval can resolve an include by content and the audit trail can show
/// what was verified. `resolved` disambiguates one spelling used from
/// several directories and stays valid when the tree moves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncludePin {
    pub as_written: String,
    pub resolved: String,
    /// The exact path the parser stamped on the nodes (canonical on the
    /// filesystem, lexical-absolute under a host loader). Provenance
    /// reuses this to key parse-time digests without touching the disk.
    pub stamp: String,
    pub sha256: String,
}

/// Why an include was accepted during the locked/inline resolution
/// (recorded in the audit receipt).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IncludeResolutionKind {
    /// The document carried the matching inline `sha256:<hex>`.
    Inline,
    /// The lockfile pinned this include spelling to the matching digest.
    LockPath,
    /// The lockfile pinned a different spelling of the same content.
    LockContent,
    /// No lockfile pin applied (lock mode off, or the include is new).
    Unpinned,
}

/// One field's schema: a type plus its constraint arguments (spec §2.10,
/// C-030). Constraint values are expression nodes so bounds may use
/// literals, env refs, and arithmetic; C-031 evaluates them during
/// validation. `default` is parsed and stored; C-032 applies it.
/// `deprecated` is static text (C-042): `None` is live, `Some("")` is
/// a bare `deprecated = true`, `Some(msg)` carries the migration
/// message.
#[derive(Debug, Clone)]
pub struct SchemaField {
    pub typ: ActiveType,
    pub min: Option<NodeId>,
    pub max: Option<NodeId>,
    pub min_len: Option<NodeId>,
    pub max_len: Option<NodeId>,
    pub pattern: Option<NodeId>,
    pub format: Option<NodeId>,
    pub description: Option<NodeId>,
    pub enum_descriptions: Option<NodeId>,
    pub requires: Option<NodeId>,
    pub default: Option<NodeId>,
    /// Removal schedule (PROPOSAL §2.4, CHECKLIST SC.005): the
    /// `major.minor.patch` version this field is removed in. The
    /// compatibility surface treats removal at-or-before the new
    /// version as scheduled (info), earlier removal as breaking.
    /// Parsed from `removed_in = "1.2.0"`; malformed strings are E020.
    pub removed_in: Option<String>,
    /// Blob-only constraints (spec/blob.md §4): expected media type
    /// (`media_type = "..."`) and maximum payload bytes
    /// (`max_size = N`). Ignored on non-Blob types (E020 at parse).
    pub blob_media_type: Option<NodeId>,
    pub blob_max_size: Option<NodeId>,
    pub deprecated: Option<String>,
    /// Disjunction branches (L-P10), in source order: schema nodes
    /// (`SchemaField`, `SchemaTable`, or `SchemaArray`). Empty for an
    /// ordinary field; non-empty iff `typ == ActiveType::OneOf`.
    pub one_of: Vec<NodeId>,
    pub span: Option<crate::diag::Span>,
}

impl SchemaField {
    /// A field with no constraint arguments.
    pub fn bare(typ: ActiveType, span: Option<crate::diag::Span>) -> Self {
        Self {
            typ,
            min: None,
            max: None,
            min_len: None,
            max_len: None,
            pattern: None,
            format: None,
            description: None,
            enum_descriptions: None,
            requires: None,
            default: None,
            removed_in: None,
            blob_media_type: None,
            blob_max_size: None,
            deprecated: None,
            one_of: Vec::new(),
            span,
        }
    }

    /// Human-readable type for diagnostics and generated docs: the full
    /// disjunction when one is present, else the leaf name with its
    /// literal constraints (`Int(min = 1)`), so a branch list explains
    /// itself. The canonical source form stays the formatter's job.
    pub fn type_label(&self, module: &Module) -> String {
        if !self.one_of.is_empty() {
            let branches: Vec<String> = self
                .one_of
                .iter()
                .map(|id| schema_node_label(module, *id))
                .collect();
            return format!("OneOf({})", branches.join(", "));
        }
        let mut label = self.typ.name();
        let mut args: Vec<String> = Vec::new();
        for (name, slot) in [
            ("min", self.min),
            ("max", self.max),
            ("min_len", self.min_len),
            ("max_len", self.max_len),
            ("pattern", self.pattern),
            ("format", self.format),
        ] {
            if let Some(text) = slot.and_then(|id| literal_label(module, id)) {
                args.push(format!("{name} = {text}"));
            }
        }
        if !args.is_empty() {
            label.push('(');
            label.push_str(&args.join(", "));
            label.push(')');
        }
        label
    }

    /// A structural key for a leaf schema branch (L-P10 dedup): the type
    /// label plus every constraint argument. A computed argument is keyed
    /// by its *expression signature* (so two documents with the same
    /// expression compare equal), falling back to the node id when the
    /// expression is opaque.
    pub fn branch_key(&self, module: &Module) -> String {
        let mut key = self.type_key(module);
        key.push_str(&self.arguments_key(module));
        key
    }

    /// Unambiguous structural type key for dedup (SOLID-016). Identical
    /// to [`Self::type_label`] except for `Enum`, where each member is
    /// quoted and escaped: the display form joins with `, `, so
    /// `Enum("a","b")` and `Enum("a, b")` would share a label and
    /// collapse. Quoting makes the key injective over distinct member
    /// lists while genuinely identical lists still compare equal.
    fn type_key(&self, module: &Module) -> String {
        if !self.one_of.is_empty() {
            return self.type_label(module);
        }
        match &self.typ {
            ActiveType::Enum(values) => {
                let members: Vec<String> =
                    values.iter().map(|value| format!("{value:?}")).collect();
                format!("Enum({})", members.join(","))
            }
            _ => self.type_label(module),
        }
    }

    /// The constraint-argument part of [`SchemaField::branch_key`], without
    /// the type label. A disjunction's open key rebuilds its type label
    /// from its branches (L-P11), so it needs the arguments separately.
    pub(crate) fn arguments_key(&self, module: &Module) -> String {
        let mut key = String::new();
        for (name, slot) in [
            ("min", self.min),
            ("max", self.max),
            ("min_len", self.min_len),
            ("max_len", self.max_len),
            ("pattern", self.pattern),
            ("format", self.format),
            ("descriptions", self.enum_descriptions),
            ("media_type", self.blob_media_type),
            ("max_size", self.blob_max_size),
            ("requires", self.requires),
            ("default", self.default),
            ("description", self.description),
        ] {
            let Some(id) = slot else { continue };
            match literal_label(module, id) {
                Some(text) => {
                    key.push('|');
                    key.push_str(name);
                    key.push('=');
                    key.push_str(&text);
                }
                None => {
                    key.push('|');
                    key.push_str(name);
                    match expr_signature(module, id) {
                        Some(text) => {
                            key.push_str("=@");
                            key.push_str(&text);
                        }
                        None => {
                            key.push_str("=?#");
                            key.push_str(&format!("{id:?}"));
                        }
                    }
                }
            }
        }
        if let Some(removed) = &self.removed_in {
            key.push_str(&format!("|removed_in={removed}"));
        }
        if let Some(deprecated) = &self.deprecated {
            key.push_str(&format!("|deprecated={deprecated}"));
        }
        key
    }

    /// Whether any constraint argument is computed in a way the key
    /// cannot render (a material literal or an opaque expression).
    pub fn branch_opaque(&self, module: &Module) -> bool {
        [
            self.min,
            self.max,
            self.min_len,
            self.max_len,
            self.pattern,
            self.format,
            self.enum_descriptions,
            self.blob_media_type,
            self.blob_max_size,
            self.requires,
            self.default,
            self.description,
        ]
        .into_iter()
        .flatten()
        .any(|id| literal_label(module, id).is_none() && expr_signature(module, id).is_none())
    }
}

/// A stable structural signature for an expression node: literals,
/// env/ident reads, refs, and binary/unary arithmetic. Material literals
/// and opaque nodes return `None` (their content must not be rendered,
/// and two of them cannot be compared).
///
/// `Ref` chains can cycle: bindings resolve in parse order, so
/// `let a = b` before `let b = a` leaves both as `Ref`s and the graph
/// records a back-edge (SOLID-015). The walk therefore carries a
/// path-based visited set and a depth cap; a cycle or an absurdly deep
/// chain is opaque (`None`), which the branch key renders as `=?#id`
/// instead of overflowing the stack.
pub fn expr_signature(module: &Module, id: NodeId) -> Option<String> {
    let mut visited = std::collections::HashSet::new();
    signature(module, id, &mut visited, 0)
}

/// Depth bound for [`expr_signature`]. A real constraint expression is
/// far shallower; the cap exists so an adversarial chain cannot exhaust
/// the stack.
const MAX_SIGNATURE_DEPTH: usize = 256;

fn signature(
    module: &Module,
    id: NodeId,
    visited: &mut std::collections::HashSet<NodeId>,
    depth: usize,
) -> Option<String> {
    if depth > MAX_SIGNATURE_DEPTH || !visited.insert(id) {
        return None;
    }
    let out = signature_inner(module, id, visited, depth);
    // Path-based: the same node may appear on two sibling branches.
    visited.remove(&id);
    out
}

fn signature_inner(
    module: &Module,
    id: NodeId,
    visited: &mut std::collections::HashSet<NodeId>,
    depth: usize,
) -> Option<String> {
    match module.get(id) {
        Some(Node::Literal(_)) => literal_label(module, id),
        Some(Node::Env { name, default }) => match default {
            Some(default) => Some(format!(
                "env.{name} ?? {}",
                signature(module, *default, visited, depth + 1)?
            )),
            None => Some(format!("env.{name}")),
        },
        Some(Node::Ident(name)) => Some(name.clone()),
        Some(Node::Ref(to)) => signature(module, *to, visited, depth + 1),
        Some(Node::Binary { op, lhs, rhs }) => Some(format!(
            "({} {:?} {})",
            signature(module, *lhs, visited, depth + 1)?,
            op,
            signature(module, *rhs, visited, depth + 1)?
        )),
        Some(Node::Unary { op, expr }) => Some(format!(
            "{:?}({})",
            op,
            signature(module, *expr, visited, depth + 1)?
        )),
        _ => None,
    }
}

/// A literal node rendered for a type label: numbers, booleans, and
/// quotes strings; anything computed is omitted (a label is not an
/// evaluation).
fn literal_label(module: &Module, id: NodeId) -> Option<String> {
    match module.get(id) {
        Some(Node::Literal(Value::Int(n))) => Some(n.to_string()),
        Some(Node::Literal(Value::Float(f))) => Some(f.to_string()),
        Some(Node::Literal(Value::String(text))) => Some(format!("{text:?}")),
        Some(Node::Literal(Value::Bool(flag))) => Some(flag.to_string()),
        _ => None,
    }
}

/// The label of one schema node inside a disjunction: a leaf type, a
/// nested table, or an array of an element label.
pub fn schema_node_label(module: &Module, id: NodeId) -> String {
    match module.get(id) {
        Some(Node::SchemaField { field }) => field.type_label(module),
        Some(Node::SchemaTable { closed, .. }) => {
            if *closed {
                "Table(closed)".to_string()
            } else {
                "Table".to_string()
            }
        }
        Some(Node::SchemaArray { element }) => {
            format!("Array<{}>", schema_node_label(module, *element))
        }
        _ => "schema".to_string(),
    }
}

/// One per-table contract (L-P22): an additional schema projected onto the
/// table that declares it. Stored on the schema table node, never on a
/// value. An authored contract carries its span; a schema-form rebuild
/// carries `None`.
#[derive(Debug, Clone)]
pub struct Contract {
    /// The contract's schema node in the same arena.
    pub schema: NodeId,
    /// Source span for diagnostics (redacted rendering).
    pub span: Option<Span>,
}

/// The three identity projections (L-P22). `Full` is the schema/contract
/// identity, `Open` normalises every `closed` flag, and `Shape` keeps only
/// the type skeleton.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IdentityProjection {
    Full,
    Open,
    Shape,
}

/// How a node is reached in an identity encoding: as a named field (name
/// and required byte precede the tag), as an unnamed node (tag first), or
/// as a contract-list entry (tag 29 plus a length-prefixed identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IdentityForm {
    Named,
    Unnamed,
    ContractEntry,
}

/// Emission class for a sorted identity list: a completed node emits a
/// back-reference, an ancestor emits a cycle marker, a full node emits its
/// payload. The order is the ruling's tie-break order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EmitClass {
    BackRef,
    Cycle,
    Marker,
    Full,
}

// Identity tag bytes (L-P22 ENCODING BOUNDS). Tag 22 is reserved for Match
// (Item 9); no Item 8 kind may use it.
const ID_MATCH: u8 = 22;
const ID_SCHEMA_TABLE: u8 = 23;
const ID_SCHEMA_FIELD: u8 = 24;
const ID_SCHEMA_ARRAY: u8 = 25;
const ID_ENUM: u8 = 26;
const ID_SLOT: u8 = 27;
const ID_CHECK: u8 = 28;
const ID_CONTRACT: u8 = 29;
const ID_METADATA: u8 = 30;
const ID_CYCLE: u8 = 31;
const ID_OPAQUE: u8 = 32;
const ID_BACK_REF: u8 = 33;

/// The identity marker for secret and blob material: the exact
/// length-prefixed bytes `***SECRET***`.
const IDENTITY_MARKER: &[u8] = b"***SECRET***";

const IDENTITY_U32: &str = "contract identity exceeds the u32 encoding bound";
const IDENTITY_ONEOF: &str = "contract identity: OneOf branch list does not match field type";
const IDENTITY_NOT_SCHEMA: &str = "contract identity: not a schema node";

/// One step of an identity encoding. The walk is an explicit work stack so
/// a deep host-built chain cannot overflow the call stack; the stack is
/// drained in encoding order, and the ancestor path and completed-node
/// table are updated by the `PopAncestor` and `Register` markers.
enum IdentityStep {
    Node {
        id: NodeId,
        depth: usize,
        form: IdentityForm,
    },
    U8(u8),
    U32(u32),
    I64(i64),
    U64(u64),
    F64(f64),
    Text(String),
    Authored(String),
    Raw(Vec<u8>),
    Marker,
    BeginLen,
    EndLen,
    PopAncestor,
    Register {
        id: NodeId,
        first: u32,
    },
}

struct IdentityEncoder<'a> {
    module: &'a Module,
    projection: IdentityProjection,
    out: Vec<u8>,
    /// Nodes whose full encoding is still open, with their depth.
    ancestors: Vec<(NodeId, usize)>,
    /// NodeId -> byte offset of the first byte of its first full encoding.
    completed: HashMap<NodeId, u32>,
    /// Standalone sort keys memoised by (node, entry form) within this
    /// invocation; a shared subtree is never re-encoded for sorting.
    sort_keys: HashMap<(NodeId, IdentityForm), Vec<u8>>,
    /// Length-prefix placeholders awaiting their end position.
    lengths: Vec<usize>,
    /// When set, every authored text component is swept with this profile
    /// (the schema-form swept-representation pre-validation); structural
    /// names (tags, kind/operator/unit names) are never swept.
    sweep: Option<&'a crate::secret::SecretProfile>,
}

impl<'a> IdentityEncoder<'a> {
    fn new(module: &'a Module, projection: IdentityProjection) -> Self {
        Self {
            module,
            projection,
            out: Vec::new(),
            ancestors: Vec::new(),
            completed: HashMap::new(),
            sort_keys: HashMap::new(),
            lengths: Vec::new(),
            sweep: None,
        }
    }

    fn new_swept(
        module: &'a Module,
        projection: IdentityProjection,
        profile: &'a crate::secret::SecretProfile,
    ) -> Self {
        let mut encoder = Self::new(module, projection);
        encoder.sweep = Some(profile);
        encoder
    }

    fn run(&mut self, root: NodeId, form: IdentityForm) -> Result<(), ExtractError> {
        self.run_work(vec![IdentityStep::Node {
            id: root,
            depth: 0,
            form,
        }])
    }

    /// The sort key for an authored name in this encoder's projection:
    /// the swept text when a sweep profile is set (the swept
    /// representation sorts by swept name), else the exact name.
    fn sort_text(&self, text: &str) -> String {
        match self.sweep {
            Some(profile) => crate::convert::schema_extract::sweep(profile, text),
            None => text.to_string(),
        }
    }

    fn run_work(&mut self, mut work: Vec<IdentityStep>) -> Result<(), ExtractError> {
        while let Some(step) = work.pop() {
            match step {
                IdentityStep::Node { id, depth, form } => {
                    self.expand_node(id, depth, form, &mut work)?;
                }
                IdentityStep::U8(value) => self.out.push(value),
                IdentityStep::U32(value) => self.out.extend_from_slice(&value.to_le_bytes()),
                IdentityStep::I64(value) => self.out.extend_from_slice(&value.to_le_bytes()),
                IdentityStep::U64(value) => self.out.extend_from_slice(&value.to_le_bytes()),
                IdentityStep::F64(value) => {
                    self.out.extend_from_slice(&value.to_bits().to_le_bytes())
                }
                IdentityStep::Text(text) => self.write_text(&text)?,
                IdentityStep::Authored(text) => self.write_authored(&text)?,
                IdentityStep::Raw(bytes) => self.out.extend_from_slice(&bytes),
                IdentityStep::Marker => self.write_marker()?,
                IdentityStep::BeginLen => {
                    self.lengths.push(self.out.len());
                    self.out.extend_from_slice(&[0, 0, 0, 0]);
                }
                IdentityStep::EndLen => {
                    let start = self.lengths.pop().ok_or(IDENTITY_U32)?;
                    let length =
                        u32::try_from(self.out.len() - start - 4).map_err(|_| IDENTITY_U32)?;
                    self.out[start..start + 4].copy_from_slice(&length.to_le_bytes());
                }
                IdentityStep::PopAncestor => {
                    self.ancestors.pop();
                }
                IdentityStep::Register { id, first } => {
                    self.completed.insert(id, first);
                }
            }
        }
        // The key is a u32-length-prefixed encoding; a total beyond that
        // bound is the pinned refusal, never a silently truncated key.
        u32::try_from(self.out.len()).map_err(|_| IDENTITY_U32)?;
        Ok(())
    }

    fn write_text(&mut self, text: &str) -> Result<(), ExtractError> {
        let length = u32::try_from(text.len()).map_err(|_| IDENTITY_U32)?;
        self.out.extend_from_slice(&length.to_le_bytes());
        self.out.extend_from_slice(text.as_bytes());
        Ok(())
    }

    fn write_authored(&mut self, text: &str) -> Result<(), ExtractError> {
        match self.sweep {
            Some(profile) => {
                let swept = crate::convert::schema_extract::sweep(profile, text);
                self.write_text(&swept)
            }
            None => self.write_text(text),
        }
    }

    fn write_marker(&mut self) -> Result<(), ExtractError> {
        let length = u32::try_from(IDENTITY_MARKER.len()).map_err(|_| IDENTITY_U32)?;
        self.out.extend_from_slice(&length.to_le_bytes());
        self.out.extend_from_slice(IDENTITY_MARKER);
        Ok(())
    }

    /// Expand one node: emit a cycle marker, a back-reference, or its full
    /// payload. `first` is the offset of the tag byte (schema nodes) or the
    /// kind-name length prefix (every other node).
    fn expand_node(
        &mut self,
        id: NodeId,
        depth: usize,
        form: IdentityForm,
        work: &mut Vec<IdentityStep>,
    ) -> Result<(), ExtractError> {
        let _ = form;
        if let Some(index) = self.ancestors.iter().position(|(node, _)| *node == id) {
            let ancestor_depth = self.ancestors[index].1;
            return self.emit_cycle_marker(ancestor_depth, id, work);
        }
        // A marker-substituted node encodes its MARKER on every
        // occurrence: it neither reads nor registers in the completed-node
        // table (TOTAL TABLE).
        let marker_substituted = is_marker_substituted_node(self.module, id);
        if !marker_substituted {
            if let Some(position) = self.completed.get(&id).copied() {
                return self.emit_back_reference(position, id, work);
            }
        }
        let Some(node) = self.module.get(id).cloned() else {
            return Err(IDENTITY_NOT_SCHEMA);
        };
        let first = u32::try_from(self.out.len()).map_err(|_| IDENTITY_U32)?;
        self.ancestors.push((id, depth));
        let mut steps: Vec<IdentityStep> = Vec::new();
        match node {
            Node::SchemaTable {
                fields,
                closed,
                meta,
                contracts,
            } => {
                steps.push(IdentityStep::U8(ID_SCHEMA_TABLE));
                if self.projection == IdentityProjection::Shape {
                    let mut names: Vec<(String, &String, &NodeId)> = fields
                        .iter()
                        .map(|(name, child)| (self.sort_text(name), name, child))
                        .collect();
                    names.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
                    let count = u32::try_from(names.len()).map_err(|_| IDENTITY_U32)?;
                    steps.push(IdentityStep::U32(count));
                    for (_, name, child) in names {
                        steps.push(IdentityStep::Authored((*name).clone()));
                        steps.push(IdentityStep::Node {
                            id: *child,
                            depth: depth + 1,
                            form: IdentityForm::Unnamed,
                        });
                    }
                } else {
                    let closed_byte = if self.projection == IdentityProjection::Open {
                        false
                    } else {
                        closed
                    };
                    steps.push(IdentityStep::U8(u8::from(closed_byte)));
                    steps.push(IdentityStep::U8(ID_METADATA));
                    push_optional_text(&mut steps, meta.version.as_deref());
                    push_optional_text(&mut steps, meta.min_reader.as_deref());
                    push_optional_text(&mut steps, meta.min_writer.as_deref());
                    let rules = self
                        .module
                        .schema_checks
                        .get(&id)
                        .cloned()
                        .unwrap_or_default();
                    let count = u32::try_from(rules.len()).map_err(|_| IDENTITY_U32)?;
                    steps.push(IdentityStep::U32(count));
                    for rule in rules {
                        steps.push(IdentityStep::U8(ID_CHECK));
                        steps.push(IdentityStep::Authored(rule.name));
                        steps.push(IdentityStep::Authored(rule.source));
                    }
                    self.push_contract_steps(&contracts, depth, &mut steps)?;
                    let mut names: Vec<(String, &String, &NodeId)> = fields
                        .iter()
                        .map(|(name, child)| (self.sort_text(name), name, child))
                        .collect();
                    names.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
                    let count = u32::try_from(names.len()).map_err(|_| IDENTITY_U32)?;
                    steps.push(IdentityStep::U32(count));
                    for (_, name, child) in names {
                        steps.push(IdentityStep::Authored((*name).clone()));
                        steps.push(IdentityStep::U8(u8::from(identity_required(
                            self.module,
                            *child,
                        ))));
                        steps.push(IdentityStep::Node {
                            id: *child,
                            depth: depth + 1,
                            form: IdentityForm::Named,
                        });
                    }
                }
            }
            Node::SchemaField { field } => {
                let has_branches = !field.one_of.is_empty();
                if matches!(field.typ, ActiveType::OneOf) != has_branches {
                    return Err(IDENTITY_ONEOF);
                }
                steps.push(IdentityStep::U8(ID_SCHEMA_FIELD));
                if self.projection == IdentityProjection::Shape {
                    steps.push(IdentityStep::Text(shape_kind_name(&field.typ).to_string()));
                    if has_branches {
                        let order = self.sorted_schema_list(&field.one_of)?;
                        let count = u32::try_from(order.len()).map_err(|_| IDENTITY_U32)?;
                        steps.push(IdentityStep::U32(count));
                        for branch in order {
                            steps.push(IdentityStep::Node {
                                id: branch,
                                depth: depth + 1,
                                form: IdentityForm::Unnamed,
                            });
                        }
                    }
                } else {
                    self.push_active_type_steps(&field, depth, &mut steps)?;
                    // The fixed fourteen-slot list already carries
                    // deprecated and removed_in; they are not re-emitted.
                    self.push_slot_steps(&field, depth, &mut steps);
                }
            }
            Node::SchemaArray { element } => {
                steps.push(IdentityStep::U8(ID_SCHEMA_ARRAY));
                steps.push(IdentityStep::Node {
                    id: element,
                    depth: depth + 1,
                    form: IdentityForm::Unnamed,
                });
            }
            Node::Literal(value) => {
                steps.push(IdentityStep::Text("Literal".to_string()));
                steps.push(IdentityStep::BeginLen);
                push_value_steps(&value, &mut steps, self.sweep)?;
                steps.push(IdentityStep::EndLen);
            }
            Node::Env { name, default } => {
                steps.push(IdentityStep::Text("Env".to_string()));
                steps.push(IdentityStep::Authored(name));
                steps.push(IdentityStep::U8(u8::from(default.is_some())));
                if let Some(child) = default {
                    steps.push(IdentityStep::BeginLen);
                    steps.push(IdentityStep::Node {
                        id: child,
                        depth: depth + 1,
                        form: IdentityForm::Unnamed,
                    });
                    steps.push(IdentityStep::EndLen);
                }
            }
            Node::Secret { .. } => {
                steps.push(IdentityStep::Text("Secret".to_string()));
                steps.push(IdentityStep::Marker);
            }
            Node::ContentAddressed { media_type, data } => {
                steps.push(IdentityStep::Text("ContentAddressed".to_string()));
                self.push_content_slot(media_type, depth, &mut steps)?;
                self.push_content_slot(data, depth, &mut steps)?;
            }
            Node::Ref(target) => {
                steps.push(IdentityStep::Text("Ref".to_string()));
                steps.push(IdentityStep::BeginLen);
                steps.push(IdentityStep::Node {
                    id: target,
                    depth: depth + 1,
                    form: IdentityForm::Unnamed,
                });
                steps.push(IdentityStep::EndLen);
            }
            Node::Ident(name) => {
                steps.push(IdentityStep::Text("Ident".to_string()));
                steps.push(IdentityStep::Authored(name));
            }
            Node::Interpolate { parts } => {
                steps.push(IdentityStep::Text("Interpolate".to_string()));
                let count = u32::try_from(parts.len()).map_err(|_| IDENTITY_U32)?;
                steps.push(IdentityStep::U32(count));
                for part in parts {
                    match part {
                        InterpPart::Literal(text) => {
                            steps.push(IdentityStep::U8(0));
                            steps.push(IdentityStep::Authored(text));
                        }
                        InterpPart::Expr(child) => {
                            steps.push(IdentityStep::U8(1));
                            steps.push(IdentityStep::BeginLen);
                            steps.push(IdentityStep::Node {
                                id: child,
                                depth: depth + 1,
                                form: IdentityForm::Unnamed,
                            });
                            steps.push(IdentityStep::EndLen);
                        }
                    }
                }
            }
            Node::Binary { op, lhs, rhs } => {
                steps.push(IdentityStep::Text("Binary".to_string()));
                steps.push(IdentityStep::Text(format!("{op:?}")));
                push_child(&mut steps, lhs, depth);
                push_child(&mut steps, rhs, depth);
            }
            Node::Unary { op, expr } => {
                steps.push(IdentityStep::Text("Unary".to_string()));
                steps.push(IdentityStep::Text(format!("{op:?}")));
                push_child(&mut steps, expr, depth);
            }
            Node::Array { elements } => {
                steps.push(IdentityStep::Text("Array".to_string()));
                let count = u32::try_from(elements.len()).map_err(|_| IDENTITY_U32)?;
                steps.push(IdentityStep::U32(count));
                for element in elements {
                    push_child(&mut steps, element, depth);
                }
            }
            Node::Comprehension {
                element,
                binder,
                source,
            } => {
                steps.push(IdentityStep::Text("Comprehension".to_string()));
                push_child(&mut steps, element, depth);
                steps.push(IdentityStep::Authored(binder));
                push_child(&mut steps, source, depth);
            }
            Node::Table { fields } => {
                steps.push(IdentityStep::Text("Table".to_string()));
                self.push_table_value_steps(&fields, depth, &mut steps)?;
            }
            Node::Quantity { value, unit } => {
                steps.push(IdentityStep::Text("Quantity".to_string()));
                push_child(&mut steps, value, depth);
                steps.push(IdentityStep::Text(unit_variant_name(&unit).to_string()));
                if let Unit::Custom(text) = &unit {
                    steps.push(IdentityStep::Authored(text.clone()));
                }
            }
            Node::ApplyConstraint { target, constraint } => {
                steps.push(IdentityStep::Text("ApplyConstraint".to_string()));
                push_child(&mut steps, target, depth);
                push_constraint_steps(&constraint, &mut steps)?;
            }
            Node::PatchDirective { op } => {
                steps.push(IdentityStep::Text("PatchDirective".to_string()));
                match op {
                    PatchOp::Set { path, value } => {
                        steps.push(IdentityStep::Text("Set".to_string()));
                        steps.push(IdentityStep::Authored(path));
                        push_child(&mut steps, value, depth);
                    }
                    PatchOp::Remove { path } => {
                        steps.push(IdentityStep::Text("Remove".to_string()));
                        steps.push(IdentityStep::Authored(path));
                    }
                    PatchOp::Rename { from, to } => {
                        steps.push(IdentityStep::Text("Rename".to_string()));
                        steps.push(IdentityStep::Authored(from));
                        steps.push(IdentityStep::Authored(to));
                    }
                }
            }
            Node::Semantic { tag, inner } => {
                steps.push(IdentityStep::Text("Semantic".to_string()));
                steps.push(IdentityStep::Text(format!("{tag:?}")));
                push_child(&mut steps, inner, depth);
            }
            Node::Clock => {
                steps.push(IdentityStep::Text("Clock".to_string()));
            }
            Node::Match {
                path,
                scrutinee,
                arms,
            } => {
                // Tag-22 Match identity (Item 9): path-only scrutinee
                // identity plus per-arm presence/member and a class-1
                // length-prefixed E(body). The scrutinee's resolved target
                // subtree is deliberately omitted, so same-path contracts
                // pair even when the target's structure differs.
                let _ = scrutinee;
                steps.push(IdentityStep::U8(ID_MATCH));
                let count = u32::try_from(path.len()).map_err(|_| IDENTITY_U32)?;
                steps.push(IdentityStep::U32(count));
                for segment in path {
                    steps.push(IdentityStep::Authored(segment));
                }
                steps.push(IdentityStep::U8(0));
                let count = u32::try_from(arms.len()).map_err(|_| IDENTITY_U32)?;
                steps.push(IdentityStep::U32(count));
                for arm in arms {
                    match &arm.member {
                        Some(member) => {
                            steps.push(IdentityStep::U8(1));
                            steps.push(IdentityStep::Authored(member.clone()));
                        }
                        None => steps.push(IdentityStep::U8(0)),
                    }
                    // The only legal arm-body class is 1; the payload is
                    // the length-prefixed E(body) (no second child prefix).
                    steps.push(IdentityStep::U8(1));
                    steps.push(IdentityStep::BeginLen);
                    steps.push(IdentityStep::Node {
                        id: arm.body,
                        depth: depth + 1,
                        form: IdentityForm::Unnamed,
                    });
                    steps.push(IdentityStep::EndLen);
                }
            }
        }
        if !marker_substituted {
            steps.push(IdentityStep::Register { id, first });
        }
        steps.push(IdentityStep::PopAncestor);
        for step in steps.into_iter().rev() {
            work.push(step);
        }
        Ok(())
    }

    fn emit_cycle_marker(
        &self,
        ancestor_depth: usize,
        ancestor: NodeId,
        work: &mut Vec<IdentityStep>,
    ) -> Result<(), ExtractError> {
        let depth = u32::try_from(ancestor_depth).map_err(|_| IDENTITY_U32)?;
        // The work stack pops the last push first: push the depth, then
        // the tag, so the tag byte is emitted first.
        work.push(IdentityStep::U32(depth));
        if is_schema_kind(self.module, ancestor) {
            work.push(IdentityStep::U8(ID_CYCLE));
        } else {
            work.push(IdentityStep::Text("Cycle".to_string()));
        }
        Ok(())
    }

    fn emit_back_reference(
        &self,
        position: u32,
        current: NodeId,
        work: &mut Vec<IdentityStep>,
    ) -> Result<(), ExtractError> {
        work.push(IdentityStep::U32(position));
        work.push(IdentityStep::U32(4));
        if is_schema_kind(self.module, current) {
            work.push(IdentityStep::U8(ID_BACK_REF));
        } else {
            work.push(IdentityStep::Text("BackRef".to_string()));
        }
        Ok(())
    }

    fn emit_class(&self, id: NodeId) -> EmitClass {
        if self.completed.contains_key(&id) {
            EmitClass::BackRef
        } else if self.ancestors.iter().any(|(node, _)| *node == id) {
            EmitClass::Cycle
        } else if is_marker_substituted_node(self.module, id) {
            EmitClass::Marker
        } else {
            EmitClass::Full
        }
    }

    /// A standalone sort key: a fresh invocation at depth 0 with an empty
    /// ancestor path and completed-node table, in the same projection. The
    /// value is memoised so a shared subtree is never re-encoded.
    fn standalone_key(&mut self, id: NodeId, form: IdentityForm) -> Result<Vec<u8>, ExtractError> {
        let key = (id, form);
        if let Some(bytes) = self.sort_keys.get(&key) {
            return Ok(bytes.clone());
        }
        let mut fresh = IdentityEncoder::new(self.module, self.projection);
        fresh.run(id, form)?;
        let bytes = fresh.out;
        self.sort_keys.insert(key, bytes.clone());
        Ok(bytes)
    }

    /// Schema-node list in identity order (OneOf branches in open/shape,
    /// contracts everywhere): standalone key bytes, then source order.
    fn sorted_schema_list(&mut self, ids: &[NodeId]) -> Result<Vec<NodeId>, ExtractError> {
        let mut entries: Vec<(EmitClass, Vec<u8>, usize, NodeId)> = Vec::new();
        for (index, id) in ids.iter().enumerate() {
            let class = self.emit_class(*id);
            let key = self.standalone_key(*id, IdentityForm::Unnamed)?;
            entries.push((class, key, index, *id));
        }
        entries.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then_with(|| left.1.cmp(&right.1))
                .then_with(|| left.2.cmp(&right.2))
        });
        Ok(entries.into_iter().map(|(_, _, _, id)| id).collect())
    }

    fn push_contract_steps(
        &mut self,
        contracts: &[Contract],
        depth: usize,
        steps: &mut Vec<IdentityStep>,
    ) -> Result<(), ExtractError> {
        let mut entries: Vec<(EmitClass, Vec<u8>, usize)> = Vec::new();
        for (index, contract) in contracts.iter().enumerate() {
            if !matches!(
                self.module.get(contract.schema),
                Some(Node::SchemaTable { .. })
            ) {
                return Err(IDENTITY_NOT_SCHEMA);
            }
            let class = self.emit_class(contract.schema);
            let key = self.standalone_key(contract.schema, IdentityForm::ContractEntry)?;
            entries.push((class, key, index));
        }
        entries.sort_by(|left, right| {
            left.0
                .cmp(&right.0)
                .then_with(|| left.1.cmp(&right.1))
                .then_with(|| left.2.cmp(&right.2))
        });
        let count = u32::try_from(contracts.len()).map_err(|_| IDENTITY_U32)?;
        steps.push(IdentityStep::U32(count));
        for (_, _, index) in entries {
            steps.push(IdentityStep::U8(ID_CONTRACT));
            steps.push(IdentityStep::BeginLen);
            steps.push(IdentityStep::Node {
                id: contracts[index].schema,
                depth: depth + 1,
                form: IdentityForm::ContractEntry,
            });
            steps.push(IdentityStep::EndLen);
        }
        Ok(())
    }

    fn push_active_type_steps(
        &mut self,
        field: &SchemaField,
        depth: usize,
        steps: &mut Vec<IdentityStep>,
    ) -> Result<(), ExtractError> {
        match &field.typ {
            ActiveType::Null => steps.push(IdentityStep::Text("Null".to_string())),
            ActiveType::Bool => steps.push(IdentityStep::Text("Bool".to_string())),
            ActiveType::Int => steps.push(IdentityStep::Text("Int".to_string())),
            ActiveType::Float => steps.push(IdentityStep::Text("Float".to_string())),
            ActiveType::String => steps.push(IdentityStep::Text("String".to_string())),
            ActiveType::Duration => steps.push(IdentityStep::Text("Duration".to_string())),
            ActiveType::Bytes => steps.push(IdentityStep::Text("Bytes".to_string())),
            ActiveType::Secret => steps.push(IdentityStep::Text("Secret".to_string())),
            ActiveType::Blob => steps.push(IdentityStep::Text("Blob".to_string())),
            ActiveType::Instant => steps.push(IdentityStep::Text("Instant".to_string())),
            ActiveType::Any => steps.push(IdentityStep::Text("Any".to_string())),
            ActiveType::Table { closed } => {
                steps.push(IdentityStep::Text("Table".to_string()));
                let closed_byte = if self.projection == IdentityProjection::Open {
                    false
                } else {
                    *closed
                };
                steps.push(IdentityStep::U8(u8::from(closed_byte)));
            }
            ActiveType::Enum(members) => {
                steps.push(IdentityStep::Text("Enum".to_string()));
                steps.push(IdentityStep::U8(ID_ENUM));
                let count = u32::try_from(members.len()).map_err(|_| IDENTITY_U32)?;
                steps.push(IdentityStep::U32(count));
                for member in members {
                    steps.push(IdentityStep::Authored(member.clone()));
                }
            }
            ActiveType::OneOf => {
                if field.one_of.is_empty() {
                    return Err(IDENTITY_ONEOF);
                }
                steps.push(IdentityStep::Text("OneOf".to_string()));
                let order = if self.projection == IdentityProjection::Full {
                    field.one_of.clone()
                } else {
                    self.sorted_schema_list(&field.one_of)?
                };
                let count = u32::try_from(order.len()).map_err(|_| IDENTITY_U32)?;
                steps.push(IdentityStep::U32(count));
                for branch in order {
                    steps.push(IdentityStep::Node {
                        id: branch,
                        depth: depth + 1,
                        form: IdentityForm::Unnamed,
                    });
                }
            }
        }
        Ok(())
    }

    fn push_slot_steps(&self, field: &SchemaField, depth: usize, steps: &mut Vec<IdentityStep>) {
        let node_slots = [
            field.min,
            field.max,
            field.min_len,
            field.max_len,
            field.pattern,
            field.format,
            field.description,
            field.enum_descriptions,
            field.requires,
            field.default,
            field.blob_media_type,
            field.blob_max_size,
        ];
        for slot in node_slots {
            steps.push(IdentityStep::U8(ID_SLOT));
            steps.push(IdentityStep::U8(u8::from(slot.is_some())));
            if let Some(child) = slot {
                steps.push(IdentityStep::U8(ID_OPAQUE));
                steps.push(IdentityStep::U8(1));
                steps.push(IdentityStep::BeginLen);
                steps.push(IdentityStep::Node {
                    id: child,
                    depth: depth + 1,
                    form: IdentityForm::Unnamed,
                });
                steps.push(IdentityStep::EndLen);
            }
        }
        steps.push(IdentityStep::U8(ID_SLOT));
        steps.push(IdentityStep::U8(u8::from(field.deprecated.is_some())));
        if let Some(reason) = &field.deprecated {
            steps.push(IdentityStep::Authored(reason.clone()));
        }
        steps.push(IdentityStep::U8(ID_SLOT));
        steps.push(IdentityStep::U8(u8::from(field.removed_in.is_some())));
        if let Some(schedule) = &field.removed_in {
            steps.push(IdentityStep::Authored(schedule.clone()));
        }
    }

    fn push_content_slot(
        &self,
        child: NodeId,
        depth: usize,
        steps: &mut Vec<IdentityStep>,
    ) -> Result<(), ExtractError> {
        if self.subtree_contains_secret(child)? {
            steps.push(IdentityStep::U32(16));
            steps.push(IdentityStep::Marker);
        } else {
            steps.push(IdentityStep::BeginLen);
            steps.push(IdentityStep::Node {
                id: child,
                depth: depth + 1,
                form: IdentityForm::Unnamed,
            });
            steps.push(IdentityStep::EndLen);
        }
        Ok(())
    }

    fn push_table_value_steps(
        &self,
        fields: &IndexMap<String, NodeId>,
        depth: usize,
        steps: &mut Vec<IdentityStep>,
    ) -> Result<(), ExtractError> {
        let mut entries: Vec<(String, &String, &NodeId)> = fields
            .iter()
            .map(|(name, child)| (self.sort_text(name), name, child))
            .collect();
        entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
        let count = u32::try_from(entries.len()).map_err(|_| IDENTITY_U32)?;
        steps.push(IdentityStep::U32(count));
        for (_, name, child) in entries {
            steps.push(IdentityStep::Authored((*name).clone()));
            steps.push(IdentityStep::BeginLen);
            steps.push(IdentityStep::Node {
                id: *child,
                depth: depth + 1,
                form: IdentityForm::Unnamed,
            });
            steps.push(IdentityStep::EndLen);
        }
        Ok(())
    }

    /// Structural containment: a child subtree is or contains a `Secret`
    /// node, a literal `Value::Secret`, or a tainted-blob literal. The walk
    /// is iterative with a visited set, so a cyclic or shared subtree
    /// terminates and is walked once.
    fn subtree_contains_secret(&self, root: NodeId) -> Result<bool, ExtractError> {
        let mut stack = vec![root];
        let mut visited = std::collections::HashSet::new();
        while let Some(id) = stack.pop() {
            if !visited.insert(id) {
                continue;
            }
            let Some(node) = self.module.get(id) else {
                return Err(IDENTITY_NOT_SCHEMA);
            };
            match node {
                Node::Secret { .. } => return Ok(true),
                Node::Literal(value) => {
                    if value_contains_secret(value) {
                        return Ok(true);
                    }
                }
                Node::Env { default, .. } => {
                    if let Some(child) = default {
                        stack.push(*child);
                    }
                }
                Node::ContentAddressed { media_type, data } => {
                    stack.push(*media_type);
                    stack.push(*data);
                }
                Node::Ref(target) => stack.push(*target),
                Node::Interpolate { parts } => {
                    for part in parts {
                        if let InterpPart::Expr(child) = part {
                            stack.push(*child);
                        }
                    }
                }
                Node::Binary { lhs, rhs, .. } => {
                    stack.push(*lhs);
                    stack.push(*rhs);
                }
                Node::Unary { expr, .. } => stack.push(*expr),
                Node::Array { elements } => stack.extend(elements.iter().copied()),
                Node::Comprehension {
                    element, source, ..
                } => {
                    stack.push(*element);
                    stack.push(*source);
                }
                Node::Table { fields } => stack.extend(fields.values().copied()),
                Node::Quantity { value, .. } => stack.push(*value),
                Node::ApplyConstraint { target, .. } => stack.push(*target),
                Node::PatchDirective { op } => {
                    if let PatchOp::Set { value, .. } = op {
                        stack.push(*value);
                    }
                }
                Node::SchemaField { field } => {
                    for slot in [
                        field.min,
                        field.max,
                        field.min_len,
                        field.max_len,
                        field.pattern,
                        field.format,
                        field.description,
                        field.enum_descriptions,
                        field.requires,
                        field.default,
                        field.blob_media_type,
                        field.blob_max_size,
                    ]
                    .into_iter()
                    .flatten()
                    {
                        stack.push(slot);
                    }
                    stack.extend(field.one_of.iter().copied());
                }
                Node::SchemaTable { fields, .. } => {
                    stack.extend(fields.values().copied());
                    if let Some(rules) = self.module.schema_checks.get(&id) {
                        for rule in rules {
                            if !crate::convert::schema_extract::is_decoded_check_sentinel(rule) {
                                stack.push(rule.expr);
                            }
                        }
                    }
                }
                Node::SchemaArray { element } => stack.push(*element),
                Node::Match {
                    scrutinee, arms, ..
                } => {
                    stack.push(*scrutinee);
                    for arm in arms {
                        stack.push(arm.body);
                    }
                }
                Node::Semantic { inner, .. } => stack.push(*inner),
                Node::Clock => {}
                Node::Ident(_) => {}
            }
        }
        Ok(false)
    }
}

fn push_child(steps: &mut Vec<IdentityStep>, child: NodeId, depth: usize) {
    steps.push(IdentityStep::BeginLen);
    steps.push(IdentityStep::Node {
        id: child,
        depth: depth + 1,
        form: IdentityForm::Unnamed,
    });
    steps.push(IdentityStep::EndLen);
}

fn push_optional_text(steps: &mut Vec<IdentityStep>, value: Option<&str>) {
    steps.push(IdentityStep::U8(u8::from(value.is_some())));
    if let Some(text) = value {
        steps.push(IdentityStep::Authored(text.to_string()));
    }
}

fn push_constraint_steps(
    constraint: &Constraint,
    steps: &mut Vec<IdentityStep>,
) -> Result<(), ExtractError> {
    match constraint {
        Constraint::MinMax { min, max } => {
            steps.push(IdentityStep::Text("MinMax".to_string()));
            steps.push(IdentityStep::U8(u8::from(min.is_some())));
            if let Some(value) = min {
                steps.push(IdentityStep::I64(*value));
            }
            steps.push(IdentityStep::U8(u8::from(max.is_some())));
            if let Some(value) = max {
                steps.push(IdentityStep::I64(*value));
            }
        }
        Constraint::Enum(members) => {
            steps.push(IdentityStep::Text("Enum".to_string()));
            let count = u32::try_from(members.len()).map_err(|_| IDENTITY_U32)?;
            steps.push(IdentityStep::U32(count));
            for member in members {
                steps.push(IdentityStep::Authored(member.clone()));
            }
        }
        Constraint::Pattern(pattern) => {
            steps.push(IdentityStep::Text("Pattern".to_string()));
            steps.push(IdentityStep::Authored(pattern.clone()));
        }
        Constraint::Odd => steps.push(IdentityStep::Text("Odd".to_string())),
        Constraint::Custom(text) => {
            steps.push(IdentityStep::Text("Custom".to_string()));
            steps.push(IdentityStep::Authored(text.clone()));
        }
    }
    Ok(())
}

fn push_value_steps(
    value: &Value,
    steps: &mut Vec<IdentityStep>,
    sweep: Option<&crate::secret::SecretProfile>,
) -> Result<(), ExtractError> {
    match value {
        Value::Null => steps.push(IdentityStep::Text("Null".to_string())),
        Value::Bool(flag) => {
            steps.push(IdentityStep::Text("Bool".to_string()));
            steps.push(IdentityStep::U8(u8::from(*flag)));
        }
        Value::Int(number) => {
            steps.push(IdentityStep::Text("Int".to_string()));
            steps.push(IdentityStep::I64(*number));
        }
        Value::Float(number) => {
            steps.push(IdentityStep::Text("Float".to_string()));
            steps.push(IdentityStep::F64(*number));
        }
        Value::String(text) => {
            steps.push(IdentityStep::Text("String".to_string()));
            steps.push(IdentityStep::Authored(text.clone()));
        }
        Value::DurationMs(ms) => {
            steps.push(IdentityStep::Text("DurationMs".to_string()));
            steps.push(IdentityStep::U64(*ms));
        }
        Value::Quantity(number, unit) => {
            steps.push(IdentityStep::Text("Quantity".to_string()));
            steps.push(IdentityStep::F64(*number));
            steps.push(IdentityStep::Text(unit_variant_name(unit).to_string()));
            if let Unit::Custom(text) = unit {
                steps.push(IdentityStep::Authored(text.clone()));
            }
        }
        Value::Array(items) => {
            steps.push(IdentityStep::Text("Array".to_string()));
            let count = u32::try_from(items.len()).map_err(|_| IDENTITY_U32)?;
            steps.push(IdentityStep::U32(count));
            for item in items {
                steps.push(IdentityStep::BeginLen);
                push_value_steps(item, steps, sweep)?;
                steps.push(IdentityStep::EndLen);
            }
        }
        Value::Table(map) => {
            steps.push(IdentityStep::Text("Table".to_string()));
            let mut entries: Vec<(String, &String, &Value)> = map
                .iter()
                .map(|(key, item)| (authored_sort_text(key, sweep), key, item))
                .collect();
            entries.sort_by(|left, right| left.0.as_bytes().cmp(right.0.as_bytes()));
            let count = u32::try_from(entries.len()).map_err(|_| IDENTITY_U32)?;
            steps.push(IdentityStep::U32(count));
            for (_, key, item) in entries {
                steps.push(IdentityStep::Authored((*key).clone()));
                steps.push(IdentityStep::BeginLen);
                push_value_steps(item, steps, sweep)?;
                steps.push(IdentityStep::EndLen);
            }
        }
        Value::Secret(_) => {
            steps.push(IdentityStep::Text("Secret".to_string()));
            steps.push(IdentityStep::Marker);
        }
        Value::Instant(epoch) => {
            steps.push(IdentityStep::Text("Instant".to_string()));
            steps.push(IdentityStep::I64(*epoch));
        }
        Value::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => {
            steps.push(IdentityStep::Text("Blob".to_string()));
            if *tainted {
                steps.push(IdentityStep::Marker);
            } else {
                steps.push(IdentityStep::Authored(media_type.clone()));
            }
            steps.push(IdentityStep::U64(*size));
            steps.push(IdentityStep::U8(u8::from(*tainted)));
            steps.push(IdentityStep::U8(u8::from(payload.is_some())));
            if *tainted {
                steps.push(IdentityStep::Marker);
            } else {
                steps.push(IdentityStep::Raw(hash.to_vec()));
            }
            steps.push(IdentityStep::Marker);
        }
    }
    Ok(())
}

/// A node whose identity occurrence is substituted by MARKER: a `Secret`
/// node or a secret/tainted-blob literal. Such an occurrence neither
/// registers in nor reads the completed-node table (TOTAL TABLE).
fn is_marker_substituted_node(module: &Module, id: NodeId) -> bool {
    match module.get(id) {
        Some(Node::Secret { .. }) => true,
        Some(Node::Literal(Value::Secret(_))) => true,
        Some(Node::Literal(Value::Blob { tainted, .. })) => *tainted,
        _ => false,
    }
}

/// The sort key for an authored name under an optional sweep profile.
fn authored_sort_text(text: &str, sweep: Option<&crate::secret::SecretProfile>) -> String {
    match sweep {
        Some(profile) => crate::convert::schema_extract::sweep(profile, text),
        None => text.to_string(),
    }
}

fn value_contains_secret(value: &Value) -> bool {
    match value {
        Value::Secret(_) => true,
        Value::Blob { tainted, .. } => *tainted,
        Value::Array(items) => items.iter().any(value_contains_secret),
        Value::Table(map) => map.values().any(value_contains_secret),
        _ => false,
    }
}

fn is_schema_kind(module: &Module, id: NodeId) -> bool {
    matches!(
        module.get(id),
        Some(Node::SchemaTable { .. } | Node::SchemaField { .. } | Node::SchemaArray { .. })
    )
}

fn identity_required(module: &Module, id: NodeId) -> bool {
    match module.get(id) {
        Some(Node::SchemaField { field }) => {
            !matches!(field.typ, ActiveType::Null)
                && crate::convert::static_default(module, field).is_none()
        }
        _ => true,
    }
}

fn shape_kind_name(typ: &ActiveType) -> &'static str {
    match typ {
        ActiveType::Enum(_) => "Enum",
        ActiveType::Table { .. } => "Table",
        ActiveType::OneOf => "OneOf",
        ActiveType::Null => "Null",
        ActiveType::Bool => "Bool",
        ActiveType::Int => "Int",
        ActiveType::Float => "Float",
        ActiveType::String => "String",
        ActiveType::Duration => "Duration",
        ActiveType::Bytes => "Bytes",
        ActiveType::Secret => "Secret",
        ActiveType::Blob => "Blob",
        ActiveType::Instant => "Instant",
        ActiveType::Any => "Any",
    }
}

fn unit_variant_name(unit: &Unit) -> &'static str {
    match unit {
        Unit::Nanoseconds => "Nanoseconds",
        Unit::Microseconds => "Microseconds",
        Unit::Milliseconds => "Milliseconds",
        Unit::Seconds => "Seconds",
        Unit::Minutes => "Minutes",
        Unit::Hours => "Hours",
        Unit::Days => "Days",
        Unit::Weeks => "Weeks",
        Unit::Bytes => "Bytes",
        Unit::Kibibytes => "Kibibytes",
        Unit::Mebibytes => "Mebibytes",
        Unit::Gibibytes => "Gibibytes",
        Unit::Tebibytes => "Tebibytes",
        Unit::Pebibytes => "Pebibytes",
        Unit::Exbibytes => "Exbibytes",
        Unit::Kilobytes => "Kilobytes",
        Unit::Megabytes => "Megabytes",
        Unit::Gigabytes => "Gigabytes",
        Unit::Terabytes => "Terabytes",
        Unit::PerSecond => "PerSecond",
        Unit::PerMinute => "PerMinute",
        Unit::PerHour => "PerHour",
        Unit::RequestsPerSecond => "RequestsPerSecond",
        Unit::RequestsPerMinute => "RequestsPerMinute",
        Unit::RequestsPerHour => "RequestsPerHour",
        Unit::Percent => "Percent",
        Unit::Hertz => "Hertz",
        Unit::Kilohertz => "Kilohertz",
        Unit::Megahertz => "Megahertz",
        Unit::Gigahertz => "Gigahertz",
        Unit::Terahertz => "Terahertz",
        Unit::Bits => "Bits",
        Unit::Kilobits => "Kilobits",
        Unit::Megabits => "Megabits",
        Unit::Gigabits => "Gigabits",
        Unit::BitsPerSecond => "BitsPerSecond",
        Unit::KilobitsPerSecond => "KilobitsPerSecond",
        Unit::MegabitsPerSecond => "MegabitsPerSecond",
        Unit::GigabitsPerSecond => "GigabitsPerSecond",
        Unit::MegabytesPerSecond => "MegabytesPerSecond",
        Unit::Tokens => "Tokens",
        Unit::KiloTokens => "KiloTokens",
        Unit::MegaTokens => "MegaTokens",
        Unit::TokensPerSecond => "TokensPerSecond",
        Unit::Flops => "Flops",
        Unit::TeraFlops => "TeraFlops",
        Unit::PetaFlops => "PetaFlops",
        Unit::Pascal => "Pascal",
        Unit::Bar => "Bar",
        Unit::Psi => "Psi",
        Unit::Volts => "Volts",
        Unit::Amperes => "Amperes",
        Unit::Watts => "Watts",
        Unit::Joules => "Joules",
        Unit::KilowattHours => "KilowattHours",
        Unit::Newtons => "Newtons",
        Unit::Degrees => "Degrees",
        Unit::Radians => "Radians",
        Unit::Rpm => "Rpm",
        Unit::Meters => "Meters",
        Unit::Kilometers => "Kilometers",
        Unit::Kilograms => "Kilograms",
        Unit::Grams => "Grams",
        Unit::Kelvin => "Kelvin",
        Unit::Celsius => "Celsius",
        Unit::Fahrenheit => "Fahrenheit",
        Unit::Decibel => "Decibel",
        Unit::Custom(_) => "Custom",
    }
}

fn identity_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

fn identity_bytes(
    module: &Module,
    id: NodeId,
    projection: IdentityProjection,
) -> Result<Vec<u8>, ExtractError> {
    if !is_schema_kind(module, id) {
        return Err(IDENTITY_NOT_SCHEMA);
    }
    let mut encoder = IdentityEncoder::new(module, projection);
    encoder.run(id, IdentityForm::Unnamed)?;
    Ok(encoder.out)
}

/// The full identity of a schema node as lowercase hex (L-P22). This is a
/// labelled breaking change from the live display key: the signature is
/// fallible and the returned value and its sort order are the binary
/// identity encoding, never the old label. Callers must adapt or refuse;
/// no infallible wrapper is retained.
pub fn schema_node_key(module: &Module, id: NodeId) -> Result<String, ExtractError> {
    identity_bytes(module, id, IdentityProjection::Full).map(|bytes| identity_hex(&bytes))
}

/// The identity of a schema node with every `closed` flag normalised
/// (L-P11 C046 pairing). Contracts, checks, metadata and slots are kept;
/// OneOf branches are a sorted set in this projection.
pub(crate) fn schema_node_key_open(module: &Module, id: NodeId) -> Result<String, ExtractError> {
    identity_bytes(module, id, IdentityProjection::Open).map(|bytes| identity_hex(&bytes))
}

/// Every table's `closed` flag inside a schema node, keyed by its
/// position path (field names, `[]` array indices, `#shape` disjunction
/// alternatives). Paths make the comparison order-independent: branches
/// with equal shapes keep the same keys whichever order the document
/// lists them in, and a per-path count reports the direction precisely.
pub(crate) fn schema_node_closed_flags(
    module: &Module,
    id: NodeId,
) -> Result<Vec<(String, bool)>, ExtractError> {
    fn collect(
        module: &Module,
        id: NodeId,
        prefix: &str,
        out: &mut Vec<(String, bool)>,
    ) -> Result<(), ExtractError> {
        match module.get(id) {
            Some(Node::SchemaTable { fields, closed, .. }) => {
                out.push((prefix.to_string(), *closed));
                let mut names: Vec<&String> = fields.keys().collect();
                names.sort();
                for name in names {
                    let child = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}.{name}")
                    };
                    collect(module, fields[name], &child, out)?;
                }
            }
            Some(Node::SchemaArray { element }) => {
                collect(module, *element, &format!("{prefix}[]"), out)?;
            }
            Some(Node::SchemaField { field }) if !field.one_of.is_empty() => {
                // Alternatives are a set: the branch's shape is its
                // identity, so the same shape has the same path in both
                // documents.
                for branch in &field.one_of {
                    let shape = schema_node_key_shape(module, *branch)?;
                    let child = format!("{prefix}#{shape}");
                    collect(module, *branch, &child, out)?;
                }
            }
            _ => {}
        }
        Ok(())
    }
    let mut out = Vec::new();
    collect(module, id, "", &mut out)?;
    out.sort();
    Ok(out)
}

/// The type skeleton of a schema node (L-P11): leaf kinds, enum/table
/// shape and OneOf branch structure only. Members, closed flags, slots,
/// required bytes, metadata, checks and contracts are excluded.
pub(crate) fn schema_node_key_shape(module: &Module, id: NodeId) -> Result<String, ExtractError> {
    identity_bytes(module, id, IdentityProjection::Shape).map(|bytes| identity_hex(&bytes))
}

/// The injective identity of one contract: its contract-table subtree,
/// including checks and metadata, encoded by the same rules as
/// [`schema_node_key`].
pub(crate) fn contract_identity_key(
    module: &Module,
    contract: &Contract,
) -> Result<String, ExtractError> {
    if !matches!(module.get(contract.schema), Some(Node::SchemaTable { .. })) {
        return Err(IDENTITY_NOT_SCHEMA);
    }
    identity_bytes(module, contract.schema, IdentityProjection::Full)
        .map(|bytes| identity_hex(&bytes))
}

/// The swept-representation identity of one contract (schema-form
/// pre-validation): every authored text component swept with `profile`,
/// structural names unchanged.
pub(crate) fn contract_identity_key_swept(
    module: &Module,
    contract: &Contract,
    profile: &crate::secret::SecretProfile,
) -> Result<String, ExtractError> {
    if !matches!(module.get(contract.schema), Some(Node::SchemaTable { .. })) {
        return Err(IDENTITY_NOT_SCHEMA);
    }
    let mut encoder = IdentityEncoder::new_swept(module, IdentityProjection::Full, profile);
    encoder.run(contract.schema, IdentityForm::Unnamed)?;
    Ok(identity_hex(&encoder.out))
}

/// Schema evolution metadata (PROPOSAL §2.4, CHECKLIST SC.005):
/// the document's own version plus the oldest reader/writer that
/// can still process it. All three are `major.minor.patch` strings;
/// the parser rejects malformed versions with E020.
#[derive(Debug, Clone, Default)]
pub struct SchemaMeta {
    pub version: Option<String>,
    pub min_reader: Option<String>,
    pub min_writer: Option<String>,
}

/// Evaluation mode (PROPOSAL §0.2, CHECKLIST Phase M): Config is the
/// default and stays 1.0-compatible; Data is explicit opt-in via an
/// `active_mode = "data"` marker key. Both modes share the IR, type
/// system, taint, budgets, and conformance guarantees — Data only
/// adds progressive budget warnings (hard ceilings never move).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    #[default]
    Config,
    Data,
}

/// Layout style for output (spec/dual-syntax.md §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Style {
    /// `[name]` headers and `key = value`; nested tables as `name { … }`.
    Brace,
    /// `key:` headers with two-space indentation.
    Indent,
    /// Re-emit in the style the source used.
    Preserve,
}

/// Where a comment belongs (spec/dual-syntax.md §7.2). Every comment
/// receives exactly one attachment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attachment {
    /// Own-line comment(s) before a statement, identified by key.
    Leading(String),
    /// After code on the same line as a statement.
    Trailing(String),
    /// No following statement in that block.
    TrailingBlock(String),
    /// No following statement in the document.
    TrailingDocument,
}

/// A source comment retained for lossless round-tripping.
#[derive(Debug, Clone)]
pub struct TriviaComment {
    pub text: String,
    pub span: Span,
    pub attachment: Attachment,
    /// Source file (includes parse as their own documents, C-025):
    /// line numbers repeat across files, so attachment scans match
    /// (line, file) — without this, comments in an included file
    /// attach to same-numbered lines of the including document.
    pub file: Option<String>,
}

impl Module {
    pub fn new(source_name: impl Into<String>) -> Self {
        Self {
            arena: Vec::new(),
            bindings: HashMap::new(),
            graph: DiGraph::new(),
            node_to_graph: HashMap::new(),
            root: None,
            schemas: HashMap::new(),
            diagnostics: Vec::new(),
            source_name: source_name.into(),
            source_sha256: String::new(),
            source_text: String::new(),
            node_spans: HashMap::new(),
            node_files: HashMap::new(),
            healing: Vec::new(),
            trivia: Vec::new(),
            source_style: Style::Brace,
            includes: Vec::new(),
            include_pins: Vec::new(),
            include_resolutions: Vec::new(),
            include_sources: std::collections::BTreeMap::new(),
            profiles: IndexMap::new(),
            patches: Vec::new(),
            schema: None,
            annotations: HashMap::new(),
            schema_checks: HashMap::new(),
            check_nodes: std::collections::HashSet::new(),
            merge_pending: HashMap::new(),
            repeated_tables: HashMap::new(),
            body_fields: HashMap::new(),
            replaced_paths: std::collections::HashSet::new(),
            replaced_sources: std::collections::BTreeMap::new(),
            depends_on: HashMap::new(),
            mode: Mode::default(),
            mode_marker: false,
            capabilities: Vec::new(),
            mixed_syntax: false,
            origins: HashMap::new(),
            parse_node_cap: 0,
            resolved_spellings: HashMap::new(),
        }
    }

    pub fn add_node(&mut self, node: Node) -> NodeId {
        let id = NodeId(self.arena.len() as u32);
        self.arena.push(node);
        let idx = self.graph.add_node(id);
        self.node_to_graph.insert(id, idx);
        id
    }

    pub fn add_edge(&mut self, from: NodeId, to: NodeId) {
        if let (Some(&f), Some(&t)) = (self.node_to_graph.get(&from), self.node_to_graph.get(&to)) {
            // Edge direction: from dependency → dependent
            // so topological order evaluates dependencies first
            self.graph.add_edge(f, t, ());
        }
    }

    /// Drop the dependency edge `from → to`, if one exists.
    ///
    /// The parser adds edges eagerly as it resolves names. A later step can
    /// change its mind about a node — L-P12 binder shadowing turns a
    /// sibling read the parser already resolved back into a free identifier
    /// — and the edge the earlier resolution added is then no longer true,
    /// so it must not keep an ordering or a viz dependency alive.
    pub fn remove_edge(&mut self, from: NodeId, to: NodeId) {
        if let (Some(&f), Some(&t)) = (self.node_to_graph.get(&from), self.node_to_graph.get(&to)) {
            if let Some(edge) = self.graph.find_edge(f, t) {
                self.graph.remove_edge(edge);
            }
        }
    }

    pub fn get(&self, id: NodeId) -> Option<&Node> {
        self.arena.get(id.0 as usize)
    }

    pub fn get_mut(&mut self, id: NodeId) -> Option<&mut Node> {
        self.arena.get_mut(id.0 as usize)
    }

    /// Record the source span of a node for evaluation-time diagnostics.
    pub fn record_span(&mut self, id: NodeId, span: Span) {
        self.node_spans.insert(id, span);
    }

    /// Record the source file of a node (includes, C-025).
    pub fn record_file(&mut self, id: NodeId, file: String) {
        self.node_files.insert(id, file);
    }

    /// L-P12: the comprehension a desugared node was materialised from, if
    /// any. Nothing consults it yet; it exists so a diagnostic surface can
    /// name the `for`/`in` clause rather than the emitted copy. Value paths
    /// never read it.
    pub fn origin(&self, id: NodeId) -> Option<&Origin> {
        self.origins.get(&id)
    }

    /// Dotted paths for value nodes walked from the document root
    /// (`server.port`), plus binding names for `let` values. Unmapped
    /// nodes (schema internals, constraint expressions, orphans) are
    /// absent: callers skip what they cannot name rather than
    /// guessing. Shared by the linter and the language server (C-043
    /// hover/definition).
    pub fn value_paths(&self) -> HashMap<NodeId, String> {
        // Host-built modules can contain cycles, deep chains, and shared
        // table DAGs; the walk is expansion-once, depth-bounded, and
        // byte-bounded so a malformed graph cannot loop or allocate GBs.
        const MAX_VALUE_PATH_DEPTH: usize = 256;
        const MAX_VALUE_PATH_BYTES: usize = 32_000_000;
        let mut paths = HashMap::new();
        // Duplicate binding names for one target must not make the map
        // depend on HashMap iteration order: the lexicographically
        // smallest name wins deterministically. A single pass avoids
        // sorting arbitrary host-supplied binding names.
        for (name, id) in &self.bindings {
            match paths.entry(*id) {
                std::collections::hash_map::Entry::Vacant(slot) => {
                    slot.insert(name.clone());
                }
                std::collections::hash_map::Entry::Occupied(mut slot) => {
                    if name.as_str() < slot.get().as_str() {
                        slot.insert(name.clone());
                    }
                }
            }
        }
        if let Some(root) = self.root {
            let mut expanded: HashSet<NodeId> = HashSet::new();
            let mut stack = vec![(root, String::new(), 0usize)];
            let mut retained_bytes = 0usize;
            'walk: while let Some((id, path, depth)) = stack.pop() {
                if depth >= MAX_VALUE_PATH_DEPTH || !expanded.insert(id) {
                    continue;
                }
                if let Some(Node::Table { fields }) = self.get(id) {
                    for (key, child) in fields {
                        let child_path = if path.is_empty() {
                            key.clone()
                        } else {
                            format!("{path}.{key}")
                        };
                        retained_bytes = retained_bytes.saturating_add(child_path.len());
                        if retained_bytes > MAX_VALUE_PATH_BYTES {
                            break 'walk;
                        }
                        paths.entry(*child).or_insert_with(|| child_path.clone());
                        stack.push((*child, child_path, depth + 1));
                    }
                }
            }
        }
        paths
    }

    /// Resolve a dotted path from the document root to a value-table
    /// node (C-042): each segment indexes a `Node::Table`'s fields.
    /// A single segment additionally resolves `let` bindings (table
    /// fields win ties). Returns None for missing keys, non-table
    /// hops, and a missing root. Shared by graph construction
    /// (`depends_on` edges) and the linter (dangling-path detection),
    /// so both agree on what resolves.
    pub fn resolve_value_path(&self, path: &str) -> Option<NodeId> {
        if let Some(root) = self.root {
            let mut id = root;
            let mut found = true;
            for segment in path.split('.') {
                match self.get(id) {
                    Some(Node::Table { fields }) => match fields.get(segment) {
                        Some(child) => id = *child,
                        None => {
                            found = false;
                            break;
                        }
                    },
                    _ => {
                        found = false;
                        break;
                    }
                }
            }
            if found {
                return Some(id);
            }
        }
        if !path.contains('.') {
            return self.bindings.get(path).copied();
        }
        None
    }
}

#[derive(Debug, Clone)]
pub enum Node {
    Literal(Value),
    Env {
        name: String,
        default: Option<NodeId>,
    },
    Secret {
        locator: NodeId,
    },
    /// Content-addressed blob construction site (PROPOSAL §1.1,
    /// spec/blob.md): `blob(media_type, data)`. The hash, size, and
    /// taint are computed at evaluation from the data node; `payload`
    /// retains the data node for demand-driven materialisation.
    ContentAddressed {
        media_type: NodeId,
        data: NodeId,
    },
    Ref(NodeId),
    Ident(String), // unresolved name, resolved during graph build
    Interpolate {
        parts: Vec<InterpPart>,
    },
    Binary {
        op: BinOp,
        lhs: NodeId,
        rhs: NodeId,
    },
    Unary {
        op: UnOp,
        expr: NodeId,
    },
    Array {
        elements: Vec<NodeId>,
    },
    /// L-P12: an array comprehension `[ E for x in S ]` as authored
    /// (spec/grammar.md §2.6). The parser emits this node as the single
    /// element of the enclosing array; the desugar pass replaces it with
    /// the `N` materialised element nodes after parse and before the
    /// budget preflight (spec/budgets.md §1c). The node never reaches
    /// evaluation, so every valuation path treats it as unreachable; it
    /// exists so the authored form survives to the formatter, the
    /// language server, doc-gen, and viz.
    Comprehension {
        /// The element expression, with free occurrences of `binder`.
        element: NodeId,
        /// The binder identifier introduced by the `for` clause.
        binder: String,
        /// The source expression; must resolve to a statically-known
        /// array literal, else the desugar pass refuses it (E050/E051).
        source: NodeId,
    },
    Table {
        fields: IndexMap<String, NodeId>,
    },
    Quantity {
        value: NodeId,
        unit: Unit,
    },
    ApplyConstraint {
        target: NodeId,
        constraint: Constraint,
    },
    /// A structural patch directive (spec §2.9, C-028): one operation
    /// applied to the evaluated value tree after evaluation (and after
    /// profile merge), before schema validation. The value expressions
    /// are ordinary graph nodes, so patches are dependency-aware.
    PatchDirective {
        op: PatchOp,
    },
    /// One field's schema (spec §2.10, C-030). The constraint arguments
    /// are expression nodes evaluated with the document; C-031 reads
    /// their values during validation. Edges run argument → field.
    SchemaField {
        field: SchemaField,
    },
    /// A table of named schemas (spec §2.10). Fields hold SchemaField
    /// or nested SchemaTable nodes. Extracted from value fields at
    /// parse, so schema tables never export as data.
    SchemaTable {
        fields: IndexMap<String, NodeId>,
        closed: bool,
        /// Schema evolution metadata (PROPOSAL §2.4): reserved
        /// `version` / `min_reader` / `min_writer` string keys inside
        /// the schema block. Absent by default; the compatibility
        /// surface reads them.
        meta: SchemaMeta,
        /// Per-table contracts (L-P22) in source/survivor order. Always
        /// empty for an ordinary table; never re-sorted by identity.
        contracts: Vec<Contract>,
    },
    /// An array element schema (spec §2.10): `element` is a SchemaField
    /// node carrying the full element constraints.
    SchemaArray {
        element: NodeId,
    },
    /// A multi-line string carrying a semantic tag (`@prompt`, `@policy`,
    /// `@template`). The tag is tool treatment only — evaluation is
    /// transparent to the inner string value (spec §1.4.1).
    Semantic {
        tag: SemanticTag,
        inner: NodeId,
    },
    /// L-P23: an exhaustive match over an enum-typed dotted path. The
    /// scrutinee is a root-anchored path node (the parser emits an Ident
    /// until graph construction), and every arm is an ordinary evaluated
    /// dependency. `member: None` is the wildcard `_`.
    Match {
        path: Vec<String>,
        scrutinee: NodeId,
        arms: Vec<MatchArm>,
    },
    /// L-P63: a deterministic clock read (`clock.now`). The parser emits
    /// this only for the token-based `clock . now` lookahead in primary
    /// position; it evaluates to a caller-pinned `Value::Instant`, never
    /// to the host wall clock.
    Clock,
}

/// One arm of a [`Node::Match`]: `member` is `Some(text)` for a string
/// pattern and `None` for the wildcard; `span` positions the pattern for
/// E055 messages 5-8. `span` is not part of identity or schema form.
#[derive(Debug, Clone)]
pub struct MatchArm {
    pub member: Option<String>,
    pub body: NodeId,
    pub span: Option<Span>,
}

/// L-P12: where a desugared node came from, recorded for diagnostics.
///
/// Array comprehensions expand after the parse and before the budget
/// preflight (spec/budgets.md §1c). A node the expansion emitted is
/// ordinary arena content: it evaluates, it is charged, and it hashes like
/// anything else. This table records which comprehension produced it, so a
/// diagnostic surface can name the `for`/`in` clause instead of the copy.
/// No value path reads it today, and it never changes a value, a charge, or
/// a hash.
#[derive(Debug, Clone)]
pub enum Origin {
    /// Materialised from the comprehension whose `for <binder> in <source>`
    /// clause sits at `clause_span`.
    Comprehension {
        clause_span: Option<Span>,
        binder: String,
    },
}

/// Semantic-block tag for multi-line strings (spec §1.4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SemanticTag {
    Prompt,
    Policy,
    Template,
}

impl SemanticTag {
    pub fn as_str(&self) -> &'static str {
        match self {
            SemanticTag::Prompt => "prompt",
            SemanticTag::Policy => "policy",
            SemanticTag::Template => "template",
        }
    }

    pub fn parse_tag(s: &str) -> Option<Self> {
        match s {
            "prompt" => Some(SemanticTag::Prompt),
            "policy" => Some(SemanticTag::Policy),
            "template" => Some(SemanticTag::Template),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum InterpPart {
    Literal(String),
    Expr(NodeId),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UnOp {
    Neg,
    Not,
}

#[derive(Clone, Deserialize)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    String(String),
    DurationMs(u64),     // normalized to milliseconds for simplicity in alpha
    Quantity(f64, Unit), // rate/custom units retain their dimension
    Array(Vec<Value>),
    Table(IndexMap<String, Value>),
    /// Secret material: scrubbed on drop by `Zeroizing` (LANG-I-005). The
    /// bytes exist in plaintext while the value is live - the redaction
    /// contract governs every output path, and Rust cannot hash a secret
    /// into unreachability - but they do not survive the value.
    Secret(zeroize::Zeroizing<String>),
    /// Content-addressed blob identity (PROPOSAL §1.1, spec/blob.md).
    /// The payload is present only after explicit materialisation;
    /// tainted blobs never carry a payload. Hashes never appear in
    /// ordinary Active source — only here, in evaluated values.
    ///
    /// Invariant for hand-built values: the evaluator marks a blob
    /// `tainted` whenever its media type, payload, or serving path is
    /// material, so a retained payload is non-material. A host that
    /// constructs this variant directly must uphold the same rule: the
    /// profile-unaware serializer (`value_to_json`) is a type dump and
    /// cannot classify content, while the profile-aware
    /// exporters (`convert::redact_value`, `*_with`) do.
    Blob {
        hash: [u8; 32],
        size: u64,
        tainted: bool,
        media_type: String,
        payload: Option<Vec<u8>>,
    },
    /// L-P63: a deterministic instant in epoch seconds, produced only by
    /// `clock.now` under a caller-pinned clock (or constructed directly by
    /// a host, in which case schema/export surfaces judge the window).
    Instant(i64),
}

impl std::fmt::Debug for Value {
    /// Redacting formatter (spec/secrets.md §3): secrets render as
    /// `Secret(***)` at any depth, so generic `{:?}` logging,
    /// assertion output, and error messages can never leak secret
    /// material. Every other variant keeps its derived shape exactly.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Secret(_) => write!(f, "Secret(***)"),
            Value::Array(items) => {
                write!(f, "[")?;
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{item:?}")?;
                }
                write!(f, "]")
            }
            Value::Table(map) => {
                write!(f, "{{")?;
                for (i, (k, val)) in map.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{k:?}: {val:?}")?;
                }
                write!(f, "}}")
            }
            Value::Null => write!(f, "Null"),
            Value::Bool(b) => write!(f, "{b:?}"),
            Value::Int(i) => write!(f, "{i:?}"),
            Value::Float(x) => write!(f, "{x:?}"),
            Value::String(s) => write!(f, "{s:?}"),
            Value::DurationMs(ms) => write!(f, "DurationMs({ms})"),
            Value::Quantity(n, unit) => write!(f, "Quantity({n:?}, {unit:?})"),
            Value::Instant(epoch) => write!(f, "Instant({epoch})"),
            // Identity only: hashes are metadata, payloads never leak
            // through Debug (tainted or not).
            Value::Blob {
                hash,
                size,
                media_type,
                tainted,
                payload,
            } => {
                let identity =
                    crate::blob::verified_identity(hash, *tainted, media_type, payload.as_ref());
                write!(
                    f,
                    "Blob(blake3:{}, size={size}, media={:?}, tainted={tainted})",
                    crate::blob::hash_hex(&identity),
                    crate::secret::exposed_media_type(*tainted, media_type)
                )
            }
        }
    }
}

/// Reserved wire-wrapper keys. A DATA table whose key spells one of these
/// would serialize exactly like the typed wrapper (a host can build such a
/// table; source keys are identifiers and cannot contain `$`). Escaping the
/// data key keeps both serializers injective and keeps `content_hash` from
/// giving a table and a duration the same identity (LANG-F-001/F-002).
const RESERVED_WIRE_TAGS: [&str; 5] = [
    "$active.duration",
    "$active.quantity",
    "$active.blob",
    "$active.float",
    "$active.instant",
];

/// A data-table key, escaped when it spells a reserved wrapper tag or
/// already starts with the escape character. The rule is a prefix code:
/// a reserved key and a key that literally begins with `\` can never
/// encode to the same string (host-built tables can carry any key, and
/// two distinct values must not share a wire form or a `content_hash`).
/// Shared by `convert::value_to_json` and the TOML exporter, so every
/// wire path agrees.
pub(crate) fn wire_key(key: &str) -> String {
    if key.starts_with('\\') || RESERVED_WIRE_TAGS.contains(&key) {
        format!("\\{key}")
    } else {
        key.to_owned()
    }
}

/// Inverse of [`wire_key`]: strip the one escape character from an
/// escaped reserved/backslash key. The encoding is a prefix code, so
/// this is unambiguous.
pub(crate) fn wire_key_decode(key: &str) -> String {
    match key.strip_prefix('\\') {
        Some(rest) => rest.to_string(),
        None => key.to_string(),
    }
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub enum PatchOp {
    Set { path: String, value: NodeId },
    Remove { path: String },
    Rename { from: String, to: String },
}

/// The document path a `Rename { from, to }` writes: the destination key
/// under the source's parent (`a.x` -> `a.to`), or the bare key when the
/// source is a top-level field. `to` is a plain leaf (validated as one
/// where the rename is checked), so only the parent is taken from `from`.
/// A rename writes this path in addition to its source, so a demand that
/// names either must treat the directive as in scope.
pub fn rename_destination(from: &str, to: &str) -> String {
    match from.rsplit_once('.') {
        Some((parent, _)) => format!("{parent}.{to}"),
        None => to.to_string(),
    }
}

#[cfg(test)]
mod contracts_identity_tests {
    use super::*;
    use crate::types::ActiveType;

    fn parsed(source: &str) -> Module {
        crate::parse(source, "identity").expect("parse")
    }

    fn field_of(module: &Module, table: NodeId, name: &str) -> NodeId {
        match module.get(table) {
            Some(Node::SchemaTable { fields, .. }) => *fields.get(name).expect("field"),
            _ => panic!("table"),
        }
    }

    fn named_field_hex(
        module: &Module,
        table: NodeId,
        name: &str,
        projection: IdentityProjection,
    ) -> String {
        let id = field_of(module, table, name);
        let mut encoder = IdentityEncoder::new(module, projection);
        let required = identity_required(module, id);
        encoder
            .run_work(vec![
                IdentityStep::Node {
                    id,
                    depth: 0,
                    form: IdentityForm::Named,
                },
                IdentityStep::U8(u8::from(required)),
                IdentityStep::Text(name.to_string()),
            ])
            .expect("encode");
        identity_hex(&encoder.out)
    }

    fn add_field(module: &mut Module, field: crate::ir::SchemaField) -> NodeId {
        module.add_node(Node::SchemaField { field })
    }

    fn add_table(module: &mut Module, fields: Vec<(&str, NodeId)>) -> NodeId {
        let mut map = indexmap::IndexMap::new();
        for (name, id) in fields {
            map.insert(name.to_string(), id);
        }
        module.add_node(Node::SchemaTable {
            fields: map,
            closed: false,
            meta: SchemaMeta::default(),
            contracts: Vec::new(),
        })
    }

    fn int_field(module: &mut Module) -> NodeId {
        add_field(module, crate::ir::SchemaField::bare(ActiveType::Int, None))
    }

    fn literal(module: &mut Module, value: Value) -> NodeId {
        module.add_node(Node::Literal(value))
    }

    #[test]
    fn match_schema_form_v4_round_trip_identity_goldens() {
        // E(Array) golden derived from the Item 8 literal table and the
        // Item 9 E grammar: 292 bytes, independently written from the
        // grammar before running the encoder.
        let mut module = Module::new("golden");
        let blob = module.add_node(Node::Literal(Value::Blob {
            hash: [0u8; 32],
            size: 3,
            tainted: false,
            media_type: "a/b".to_string(),
            payload: Some(IDENTITY_MARKER.to_vec()),
        }));
        let media = module.add_node(Node::Literal(Value::String("a/b".to_string())));
        let secret = module.add_node(Node::Secret { locator: media });
        let content = module.add_node(Node::ContentAddressed {
            media_type: media,
            data: secret,
        });
        let mut entries = indexmap::IndexMap::new();
        entries.insert(
            "k".to_string(),
            Value::Quantity(1.5, crate::types::Unit::Custom("widgets".to_string())),
        );
        entries.insert("s".to_string(), Value::String("hi".to_string()));
        let table = module.add_node(Node::Literal(Value::Table(entries)));
        let array = module.add_node(Node::Array {
            elements: vec![blob, content, table],
        });
        let mut encoder = IdentityEncoder::new(&module, IdentityProjection::Full);
        encoder
            .run_work(vec![IdentityStep::Node {
                id: array,
                depth: 0,
                form: IdentityForm::Unnamed,
            }])
            .expect("encode");
        assert_eq!(
            identity_hex(&encoder.out),
            "0500000041727261790300000058000000070000004c69746572616c\
4900000004000000426c6f6203000000612f62030000000000000000\
01000000000000000000000000000000000000000000000000000000\
00000000000c0000002a2a2a5345435245542a2a2a4c000000100000\
00436f6e74656e7441646472657373656420000000070000004c6974\
6572616c1100000006000000537472696e6703000000612f62100000\
000c0000002a2a2a5345435245542a2a2a67000000070000004c6974\
6572616c58000000050000005461626c6502000000010000006b2900\
0000080000005175616e74697479000000000000f83f060000004375\
73746f6d070000007769646765747301000000731000000006000000\
537472696e67020000006869",
            "array golden (292 bytes)"
        );

        let mut module = Module::new("binary");
        let one = module.add_node(Node::Literal(Value::Int(1)));
        let two = module.add_node(Node::Literal(Value::Int(2)));
        let binary = module.add_node(Node::Binary {
            op: BinOp::Add,
            lhs: one,
            rhs: two,
        });
        let mut encoder = IdentityEncoder::new(&module, IdentityProjection::Full);
        encoder
            .run_work(vec![IdentityStep::Node {
                id: binary,
                depth: 0,
                form: IdentityForm::Unnamed,
            }])
            .expect("encode");
        assert_eq!(
            identity_hex(&encoder.out),
            "0600000042696e617279030000004164641e000000070000004c6974\
6572616c0f00000003000000496e7401000000000000001e00000007\
0000004c69746572616c0f00000003000000496e7402000000000000\
00",
            "binary golden (85 bytes)"
        );

        // Match with a wildcard arm whose body is an array that contains
        // itself: the arm body is depth 1 and the array ancestor is depth
        // 1, so the cycle marker carries depth 1.
        let mut module = Module::new("match-cycle");
        let array = module.add_node(Node::Array { elements: vec![] });
        if let Some(Node::Array { elements }) = module.get_mut(array) {
            elements.push(array);
        }
        let scrutinee = module.add_node(Node::Ident("s".to_string()));
        let match_id = module.add_node(Node::Match {
            path: vec!["s".to_string()],
            scrutinee,
            arms: vec![crate::ir::MatchArm {
                member: None,
                body: array,
                span: None,
            }],
        });
        let mut encoder = IdentityEncoder::new(&module, IdentityProjection::Full);
        encoder
            .run_work(vec![IdentityStep::Node {
                id: match_id,
                depth: 0,
                form: IdentityForm::Unnamed,
            }])
            .expect("encode");
        assert_eq!(
            identity_hex(&encoder.out),
            "16010000000100000073000100000000011e000000050000004172726179\
010000000d000000050000004379636c6501000000",
            "Match cycle marker depth 1"
        );

        // Two arms sharing one body: first occurrence full, later
        // occurrence a back-reference at first-position 26.
        let mut module = Module::new("match-backref");
        let one = module.add_node(Node::Literal(Value::Int(1)));
        let scrutinee = module.add_node(Node::Ident("s".to_string()));
        let match_id = module.add_node(Node::Match {
            path: vec!["s".to_string()],
            scrutinee,
            arms: vec![
                crate::ir::MatchArm {
                    member: Some("a".to_string()),
                    body: one,
                    span: None,
                },
                crate::ir::MatchArm {
                    member: Some("b".to_string()),
                    body: one,
                    span: None,
                },
            ],
        });
        let mut encoder = IdentityEncoder::new(&module, IdentityProjection::Full);
        encoder
            .run_work(vec![IdentityStep::Node {
                id: match_id,
                depth: 0,
                form: IdentityForm::Unnamed,
            }])
            .expect("encode");
        assert_eq!(
            identity_hex(&encoder.out),
            "160100000001000000730002000000010100000061011e000000070000004c69746572616c\
0f00000003000000496e7401000000000000000101000000620113000000070000004261636b\
526566040000001a000000",
            "Match shared body BackRef at first-position 26"
        );
    }

    #[test]
    fn identity_enum_named_field_golden() {
        let module = parsed("schema = { e = Enum(\"a\", \"b\") }\ne = \"a\"\n");
        let root = module.schema.expect("root");
        let hex = named_field_hex(&module, root, "e", IdentityProjection::Full);
        assert_eq!(
            hex,
            "0100000065011804000000456e756d1a02000000010000006101000000621b001b001b001b001b001b001b001b001b001b001b001b001b001b00",
            "named Enum field golden (58 bytes)"
        );
    }

    #[test]
    fn identity_oneof_golden_and_projections() {
        let module = parsed(
            "schema = { o = OneOf(Int, String, description = \"d\"), p = OneOf(String, Int, description = \"d\") }\no = 1\np = \"x\"\n",
        );
        let root = module.schema.expect("root");
        let oneof = field_of(&module, root, "o");
        let reversed = field_of(&module, root, "p");
        let hex = schema_node_key(&module, oneof).expect("key");
        assert_eq!(
            hex,
            "18050000004f6e654f66020000001803000000496e741b001b001b001b001b001b001b001b001b001b001b001b001b001b001806000000537472696e671b001b001b001b001b001b001b001b001b001b001b001b001b001b001b001b001b001b001b001b001b0120011e000000070000004c69746572616c0f00000006000000537472696e6701000000641b001b001b001b001b001b001b00",
            "OneOf golden from the grammar worksheet"
        );
        assert_ne!(
            hex,
            schema_node_key(&module, reversed).expect("key"),
            "identity keeps source order"
        );
        assert_eq!(
            schema_node_key_open(&module, oneof).expect("open"),
            schema_node_key_open(&module, reversed).expect("open"),
            "open projection sorts branches"
        );
        assert_eq!(
            schema_node_key_shape(&module, oneof).expect("shape"),
            schema_node_key_shape(&module, reversed).expect("shape"),
            "shape projection sorts branches"
        );
    }

    #[test]
    fn identity_int_vs_float_and_ref_wrapped() {
        let module = parsed(
            "let n = 1\nschema = { x = Int(min = 1), y = Int(min = 1.0), z = Int(min = n) }\nx = 1\ny = 1\nz = 1\n",
        );
        let root = module.schema.expect("root");
        let x = schema_node_key(&module, field_of(&module, root, "x")).expect("x");
        let y = schema_node_key(&module, field_of(&module, root, "y")).expect("y");
        let z = schema_node_key(&module, field_of(&module, root, "z")).expect("z");
        assert_ne!(x, y, "Int 1 and Float 1.0 are distinct identities");
        assert_ne!(x, z, "a Ref-wrapped literal and a bare literal differ");
    }

    #[test]
    fn identity_enum_member_split() {
        let module = parsed(
            "schema = { a = Enum(\"a, b\"), b = Enum(\"a\", \"b\") }\na = \"a, b\"\nb = \"a\"\n",
        );
        let root = module.schema.expect("root");
        assert_ne!(
            schema_node_key(&module, field_of(&module, root, "a")).expect("a"),
            schema_node_key(&module, field_of(&module, root, "b")).expect("b"),
            "enum member spelling is part of identity"
        );
    }

    fn shared_tables(shared: bool) -> Module {
        let mut module = parsed("schema = {}\n");
        let int = int_field(&mut module);
        let table = add_table(&mut module, vec![("val", int)]);
        let (a, b) = if shared {
            (table, table)
        } else {
            let int2 = int_field(&mut module);
            (table, add_table(&mut module, vec![("val", int2)]))
        };
        let root = add_table(&mut module, vec![("a", a), ("b", b)]);
        module.schema = Some(root);
        module
    }

    #[test]
    fn identity_dag_shared_vs_duplicated() {
        let shared = shared_tables(true);
        let duplicated = shared_tables(false);
        let shared_key = schema_node_key(&shared, shared.schema.expect("root")).expect("shared");
        let duplicated_key =
            schema_node_key(&duplicated, duplicated.schema.expect("root")).expect("dup");
        assert_ne!(
            shared_key, duplicated_key,
            "one shared node and two identical duplicates differ"
        );
        assert!(
            shared_key.contains("210400000018000000"),
            "the back-reference offset points at the shared node's first byte: {shared_key}"
        );
        // Shared once vs shared twice.
        let mut once = parsed("schema = {}\n");
        let int = int_field(&mut once);
        let table = add_table(&mut once, vec![("val", int)]);
        let root = add_table(&mut once, vec![("a", table)]);
        once.schema = Some(root);
        let once_key = schema_node_key(&once, root).expect("once");
        assert_ne!(once_key, shared_key, "shared once and shared twice differ");
    }

    #[test]
    fn identity_cycle_vs_acyclic() {
        let mut cyclic = parsed("schema = {}\n");
        let root = add_table(&mut cyclic, vec![]);
        if let Some(Node::SchemaTable { fields, .. }) = cyclic.get_mut(root) {
            fields.insert("back".to_string(), root);
        }
        cyclic.schema = Some(root);
        let cyclic_key = schema_node_key(&cyclic, root).expect("cycle");
        let mut acyclic = parsed("schema = {}\n");
        let leaf = add_table(&mut acyclic, vec![]);
        let parent = add_table(&mut acyclic, vec![("back", leaf)]);
        acyclic.schema = Some(parent);
        let acyclic_key = schema_node_key(&acyclic, parent).expect("acyclic");
        assert_ne!(cyclic_key, acyclic_key, "a cycle marker is not a subtree");
    }

    #[test]
    fn identity_blob_taint_and_markers() {
        fn blob_field(module: &mut Module, tainted: bool, media: &str) -> NodeId {
            let value = Value::Blob {
                hash: [7; 32],
                size: 3,
                tainted,
                media_type: media.to_string(),
                payload: if tainted { None } else { Some(vec![1, 2, 3]) },
            };
            let default = literal(module, value);
            let mut field = crate::ir::SchemaField::bare(ActiveType::Blob, None);
            field.default = Some(default);
            add_field(module, field)
        }
        let mut module = parsed("schema = {}\n");
        let untainted_a = blob_field(&mut module, false, "a/b");
        let untainted_b = blob_field(&mut module, false, "a/c");
        let tainted_a = blob_field(&mut module, true, "a/b");
        let tainted_b = blob_field(&mut module, true, "a/c");
        assert_ne!(
            schema_node_key(&module, untainted_a).expect("a"),
            schema_node_key(&module, untainted_b).expect("b"),
            "untainted media types distinguish identity"
        );
        assert_eq!(
            schema_node_key(&module, tainted_a).expect("a"),
            schema_node_key(&module, tainted_b).expect("b"),
            "tainted media types are MARKER-substituted"
        );
    }

    #[test]
    fn identity_oneof_branch_table_fields() {
        let module = parsed(
            "schema = { a = OneOf(Table { x = Int }, Int), b = OneOf(Table { x = String }, Int), c = OneOf(Table { x = Int(description = \"d\") }, Int) }\na = 1\nb = 1\nc = 1\n",
        );
        let root = module.schema.expect("root");
        let a = schema_node_key(&module, field_of(&module, root, "a")).expect("a");
        let b = schema_node_key(&module, field_of(&module, root, "b")).expect("b");
        let c = schema_node_key(&module, field_of(&module, root, "c")).expect("c");
        assert_ne!(a, b, "a OneOf branch table's field type is identity");
        assert_ne!(a, c, "a branch table's description is identity");
    }

    #[test]
    fn identity_marker_repeats_without_backref() {
        let module =
            parsed("let s = secret(\"x\")\nschema = { x = Int(min = s, max = s) }\nx = 1\n");
        let root = module.schema.expect("root");
        let key = schema_node_key(&module, field_of(&module, root, "x")).expect("key");
        let marker = "2a2a2a5345435245542a2a2a";
        assert_eq!(key.matches(marker).count(), 2, "{key}");
        assert!(
            !key.contains("2104000000"),
            "markers never register a back-reference: {key}"
        );
    }

    #[test]
    fn identity_linear_shared_dag() {
        fn chain(depth: usize) -> Module {
            let mut module = parsed("schema = {}\n");
            let leaf = int_field(&mut module);
            let mut next = add_table(&mut module, vec![("leaf", leaf)]);
            for _ in 0..depth {
                next = add_table(&mut module, vec![("left", next), ("right", next)]);
            }
            module.schema = Some(next);
            module
        }
        let four = chain(4);
        let eight = chain(8);
        let four_len = schema_node_key(&four, four.schema.expect("root"))
            .expect("four")
            .len();
        let eight_len = schema_node_key(&eight, eight.schema.expect("root"))
            .expect("eight")
            .len();
        assert!(
            eight_len < four_len * 3,
            "a branching DAG encodes linearly: {four_len} -> {eight_len}"
        );
        assert!(eight_len > four_len, "deeper DAGs add content");
    }
}
