//! Intermediate Representation and Dependency Graph

use indexmap::IndexMap;
use petgraph::graph::{DiGraph, NodeIndex};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::diag::{Diagnostic, Span};
use crate::types::{ActiveType, Constraint, Unit};
use crate::unify::PendingMerge;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NodeId(pub u32);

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

/// A structural key for a schema node: leaf branches include every
/// constraint (computed slots by node id), tables include their fields,
/// arrays include their element. Two nodes with equal keys accept the
/// same values, so a disjunction can deduplicate them without collapsing
/// structurally different branches.
pub fn schema_node_key(module: &Module, id: NodeId) -> String {
    match module.get(id) {
        Some(Node::SchemaField { field }) => field.branch_key(module),
        Some(Node::SchemaTable { fields, closed, .. }) => {
            let mut parts: Vec<String> = fields
                .iter()
                .map(|(name, child)| format!("{name}:{}", schema_node_key(module, *child)))
                .collect();
            parts.sort();
            format!("Table({closed}){{{}}}", parts.join(","))
        }
        Some(Node::SchemaArray { element }) => {
            format!("Array<{}>", schema_node_key(module, *element))
        }
        _ => "schema".to_string(),
    }
}

/// The structural key of a schema node with every table's `closed` flag
/// ignored (L-P11). Two disjunction branches with equal open keys differ
/// only in closedness, so the compatibility check can pair them and
/// report one close/open change (C046) instead of a removed branch.
pub(crate) fn schema_node_key_open(module: &Module, id: NodeId) -> String {
    match module.get(id) {
        Some(Node::SchemaField { field }) if field.one_of.is_empty() => field.branch_key(module),
        Some(Node::SchemaField { field }) => {
            // Rebuild the type label from the branches with their closed
            // flags normalized, and keep the field's own arguments. A pure
            // nested close/open therefore compares equal.
            let mut parts: Vec<String> = field
                .one_of
                .iter()
                .map(|branch| schema_node_key_open(module, *branch))
                .collect();
            parts.sort();
            format!("OneOf({}){}", parts.join(","), field.arguments_key(module))
        }
        Some(Node::SchemaTable { fields, .. }) => {
            let mut parts: Vec<String> = fields
                .iter()
                .map(|(name, child)| format!("{name}:{}", schema_node_key_open(module, *child)))
                .collect();
            parts.sort();
            format!("Table{{{}}}", parts.join(","))
        }
        Some(Node::SchemaArray { element }) => {
            format!("Array<{}>", schema_node_key_open(module, *element))
        }
        _ => "schema".to_string(),
    }
}

/// Every table's `closed` flag inside a schema node, keyed by its
/// position path (field names, `[]` array indices, `#shape` disjunction
/// alternatives). Paths make the comparison order-independent: branches
/// with equal shapes keep the same keys whichever order the document
/// lists them in, and a per-path count reports the direction precisely.
pub(crate) fn schema_node_closed_flags(module: &Module, id: NodeId) -> Vec<(String, bool)> {
    fn collect(module: &Module, id: NodeId, prefix: &str, out: &mut Vec<(String, bool)>) {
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
                    collect(module, fields[name], &child, out);
                }
            }
            Some(Node::SchemaArray { element }) => {
                collect(module, *element, &format!("{prefix}[]"), out);
            }
            Some(Node::SchemaField { field }) if !field.one_of.is_empty() => {
                // Alternatives are a set: the branch's shape is its
                // identity, so the same shape has the same path in both
                // documents.
                for branch in &field.one_of {
                    let shape = schema_node_key_shape(module, *branch);
                    let child = format!("{prefix}#{shape}");
                    collect(module, *branch, &child, out);
                }
            }
            _ => {}
        }
    }
    let mut out = Vec::new();
    collect(module, id, "", &mut out);
    out.sort();
    out
}

/// The type skeleton of a schema node (L-P11): like [`schema_node_key_open`]
/// but with constraint arguments and enum members ignored too. Two
/// branches with equal skeletons describe the same shape, so a compat
/// check can pair them, report a closedness change (C046), and still let
/// the branch-set comparison report a simultaneous constraint tightening
/// (C042) independently.
pub(crate) fn schema_node_key_shape(module: &Module, id: NodeId) -> String {
    match module.get(id) {
        Some(Node::SchemaField { field }) if field.one_of.is_empty() => field_shape(&field.typ),
        Some(Node::SchemaField { field }) => {
            // A nested disjunction is flattened by the parser; this is
            // defensive. Branches are a sorted set (order is not a
            // change).
            let mut parts: Vec<String> = field
                .one_of
                .iter()
                .map(|branch| schema_node_key_shape(module, *branch))
                .collect();
            parts.sort();
            format!("OneOf({})", parts.join(","))
        }
        Some(Node::SchemaTable { fields, .. }) => {
            let mut parts: Vec<String> = fields
                .iter()
                .map(|(name, child)| format!("{name}:{}", schema_node_key_shape(module, *child)))
                .collect();
            parts.sort();
            format!("Table{{{}}}", parts.join(","))
        }
        Some(Node::SchemaArray { element }) => {
            format!("Array<{}>", schema_node_key_shape(module, *element))
        }
        _ => "schema".to_string(),
    }
}

/// The kind of a leaf field, with members, bounds, and the closed marker
/// removed: the part of a shape that cannot change without making it a
/// different branch.
fn field_shape(typ: &crate::types::ActiveType) -> String {
    match typ {
        crate::types::ActiveType::Enum(_) => "Enum".to_string(),
        crate::types::ActiveType::Table { .. } => "Table".to_string(),
        other => other.name(),
    }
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
        let mut paths = HashMap::new();
        for (name, id) in &self.bindings {
            paths.insert(*id, name.clone());
        }
        if let Some(root) = self.root {
            let mut stack = vec![(root, String::new())];
            while let Some((id, path)) = stack.pop() {
                if let Some(Node::Table { fields }) = self.get(id) {
                    for (key, child) in fields {
                        let child_path = if path.is_empty() {
                            key.clone()
                        } else {
                            format!("{path}.{key}")
                        };
                        paths.entry(*child).or_insert_with(|| child_path.clone());
                        stack.push((*child, child_path));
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
const RESERVED_WIRE_TAGS: [&str; 4] = [
    "$active.duration",
    "$active.quantity",
    "$active.blob",
    "$active.float",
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
