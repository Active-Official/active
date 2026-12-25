//! L-P33 CRDT overlays: shape validation, canonical source rendering,
//! dot-keyed merge, and state-only apply. `spec/crdt-overlays.md` is the
//! normative specification.
//!
//! State only, never schema: the overlay never touches schema, a `schema`
//! root statement is an extra field, and a `schema` first path segment is
//! refused at shape validation. Convergence is not correctness; the
//! post-apply schema check runs on the final tree and still wins.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::diag::{Diagnostic, Severity, Span};
use crate::ir::{BinOp, Module, Node, NodeId, UnOp, Value};
use crate::secret::SecretProfile;
use crate::types::Unit;

pub const MAX_PATH_SEGMENTS: usize = 256;
pub const MAX_OBSERVED_PER_REMOVE: usize = 64;
pub const AUTHORED_MAX_OPS: usize = 50_000;
pub const AUTHORED_MAX_AGENTS: usize = 1_024;
pub const AUTHORED_MAX_OBSERVED: usize = 1_000_000;
pub const MERGED_MAX_OPS: usize = 100_000;
pub const MERGED_MAX_AGENTS: usize = 2_048;
pub const MERGED_MAX_OBSERVED: usize = 2_000_000;

/// Depth guard for closed-expression walks (the parser's expression depth
/// is bounded far below this; the guard protects host-built fixtures).
const MAX_EXPR_DEPTH: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayKind {
    Authored,
    Merged,
}

impl OverlayKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OverlayKind::Authored => "authored",
            OverlayKind::Merged => "merged",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "authored" => Some(OverlayKind::Authored),
            "merged" => Some(OverlayKind::Merged),
            _ => None,
        }
    }

    fn max_ops(self) -> usize {
        match self {
            OverlayKind::Authored => AUTHORED_MAX_OPS,
            OverlayKind::Merged => MERGED_MAX_OPS,
        }
    }

    fn max_agents(self) -> usize {
        match self {
            OverlayKind::Authored => AUTHORED_MAX_AGENTS,
            OverlayKind::Merged => MERGED_MAX_AGENTS,
        }
    }

    fn max_observed(self) -> usize {
        match self {
            OverlayKind::Authored => AUTHORED_MAX_OBSERVED,
            OverlayKind::Merged => MERGED_MAX_OBSERVED,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OpKind {
    MapPut,
    MapRemove,
    LwwSet,
    GsetAdd,
}

impl OpKind {
    pub fn as_str(self) -> &'static str {
        match self {
            OpKind::MapPut => "map_put",
            OpKind::MapRemove => "map_remove",
            OpKind::LwwSet => "lww_set",
            OpKind::GsetAdd => "gset_add",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            OpKind::MapPut => "map_put",
            OpKind::MapRemove => "map_remove",
            OpKind::LwwSet => "lww_set",
            OpKind::GsetAdd => "gset_add",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "map_put" => Some(OpKind::MapPut),
            "map_remove" => Some(OpKind::MapRemove),
            "lww_set" => Some(OpKind::LwwSet),
            "gset_add" => Some(OpKind::GsetAdd),
            _ => None,
        }
    }

    /// Apply-order kind rank. `map_remove` takes no slot.
    pub fn order(self) -> Option<u8> {
        match self {
            OpKind::MapPut => Some(0),
            OpKind::LwwSet => Some(1),
            OpKind::GsetAdd => Some(2),
            OpKind::MapRemove => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Dot {
    pub agent: String,
    pub counter: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathSeg {
    Ident(String),
    Index(u32),
}

/// Parse the overlay path grammar exactly:
/// `part { "." part }`, `part = identifier { "[" index "]" }`,
/// `identifier = [A-Za-z_][A-Za-z0-9_]*`, `index = 0 | [1-9][0-9]*`
/// at most `u32::MAX`; at most 256 segments counting identifiers and
/// indices.
pub fn parse_overlay_path(path: &str) -> Result<Vec<PathSeg>, String> {
    if path.is_empty() {
        return Err("empty path".to_string());
    }
    let bytes = path.as_bytes();
    let mut i = 0usize;
    let mut segments: Vec<PathSeg> = Vec::new();
    loop {
        let start = i;
        if i >= bytes.len() || !(bytes[i].is_ascii_alphabetic() || bytes[i] == b'_') {
            return Err("path segment must be an identifier".to_string());
        }
        i += 1;
        while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            i += 1;
        }
        let ident = &path[start..i];
        segments.push(PathSeg::Ident(ident.to_string()));
        if segments.len() > MAX_PATH_SEGMENTS {
            return Err("path exceeds 256 segments".to_string());
        }
        while i < bytes.len() && bytes[i] == b'[' {
            i += 1;
            let idx_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i == idx_start || i >= bytes.len() || bytes[i] != b']' {
                return Err("malformed path index".to_string());
            }
            let digits = &path[idx_start..i];
            if digits.len() > 1 && digits.starts_with('0') {
                return Err("path index must be canonical (no leading zero)".to_string());
            }
            let value: u64 = digits
                .parse()
                .map_err(|_| "malformed path index".to_string())?;
            if value > u32::MAX as u64 {
                return Err("path index exceeds u32::MAX".to_string());
            }
            segments.push(PathSeg::Index(value as u32));
            if segments.len() > MAX_PATH_SEGMENTS {
                return Err("path exceeds 256 segments".to_string());
            }
            i += 1; // consume ']'
        }
        if i == bytes.len() {
            break;
        }
        if bytes[i] != b'.' {
            return Err("unexpected character in path".to_string());
        }
        i += 1;
        if i == bytes.len() {
            return Err("trailing dot in path".to_string());
        }
    }
    Ok(segments)
}

/// Identifier-segment count used by the apply-order tuple (array indices
/// are excluded).
pub fn identifier_segment_count(segments: &[PathSeg]) -> usize {
    segments
        .iter()
        .filter(|segment| matches!(segment, PathSeg::Ident(_)))
        .count()
}

fn is_ident_text(text: &str) -> bool {
    let mut chars = text.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_lexer_keyword(text: &str) -> bool {
    matches!(
        text,
        "let" | "true" | "false" | "null" | "env" | "secret" | "blob"
    )
}

fn is_valid_ident(text: &str) -> bool {
    is_ident_text(text) && !is_lexer_keyword(text)
}

fn is_other_c0_or_del(c: char) -> bool {
    let code = c as u32;
    (code <= 0x1f && !matches!(code, 0x00 | 0x09 | 0x0a | 0x0d)) || code == 0x7f
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderError {
    /// One of `non-closed`, `non-source-value`, `contextual-value`,
    /// `secret-gset`, `scalar-shape`.
    pub condition: &'static str,
    pub detail: String,
}

impl RenderError {
    fn new(condition: &'static str, detail: impl Into<String>) -> Self {
        Self {
            condition,
            detail: detail.into(),
        }
    }

    pub fn code(&self) -> &'static str {
        "E058"
    }

    pub fn message(&self) -> String {
        format!("{}: {}", self.condition, self.detail)
    }

    pub fn to_diagnostic(&self, span: Option<Span>, file: Option<String>) -> Diagnostic {
        Diagnostic {
            severity: Severity::Error,
            code: "E058".to_string(),
            message: self.message(),
            path: None,
            span,
            repair: None,
            confidence: 1.0,
            file,
        }
    }
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "E058 {}: {}", self.condition, self.detail)
    }
}

fn canonical_float(value: f64) -> Result<String, RenderError> {
    if !value.is_finite() {
        return Err(RenderError::new("non-source-value", "non-finite float"));
    }
    if value == 0.0 {
        return Ok("0.0".to_string());
    }
    let rendered = format!("{value}");
    if rendered.contains('.') {
        Ok(rendered)
    } else {
        Ok(format!("{rendered}.0"))
    }
}

fn render_int(value: i64, operand: bool) -> String {
    if value == i64::MIN {
        if operand {
            "(-9223372036854775807 - 1)".to_string()
        } else {
            "-9223372036854775807 - 1".to_string()
        }
    } else {
        value.to_string()
    }
}

/// Double-quote a canonical overlay string with the seven live escapes.
/// Any other C0 control or DEL is refused `non-source-value`.
pub fn canonical_escape_string(text: &str) -> Result<String, RenderError> {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            '$' => out.push_str("\\$"),
            c if is_other_c0_or_del(c) => {
                return Err(RenderError::new(
                    "non-source-value",
                    format!("string carries unrepresentable control U+{:04X}", c as u32),
                ));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(out)
}

fn render_value(value: &Value, operand: bool, depth: usize) -> Result<String, RenderError> {
    if depth > MAX_EXPR_DEPTH {
        return Err(RenderError::new("non-closed", "expression depth exceeded"));
    }
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(true) => Ok("true".to_string()),
        Value::Bool(false) => Ok("false".to_string()),
        Value::Int(n) => Ok(render_int(*n, operand)),
        Value::Float(f) => canonical_float(*f),
        Value::String(s) => canonical_escape_string(s),
        Value::DurationMs(ms) => Ok(format!("{ms}ms")),
        Value::Quantity(_, _) => Err(RenderError::new(
            "non-source-value",
            "quantity value has no canonical source form",
        )),
        Value::Array(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(render_value(item, false, depth + 1)?);
            }
            Ok(format!("[{}]", parts.join(", ")))
        }
        Value::Table(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            let mut parts = Vec::with_capacity(keys.len());
            for key in keys {
                if !is_valid_ident(key) {
                    return Err(RenderError::new(
                        "non-source-value",
                        "table key has no unquoted canonical form",
                    ));
                }
                let rendered = render_value(&map[key], false, depth + 1)?;
                parts.push(format!("{key} = {rendered}"));
            }
            if parts.is_empty() {
                Ok("{}".to_string())
            } else {
                Ok(format!("{{ {} }}", parts.join(", ")))
            }
        }
        Value::Secret(_) => Err(RenderError::new(
            "non-source-value",
            "secret value has no canonical source form",
        )),
        Value::Blob { .. } => Err(RenderError::new(
            "non-source-value",
            "blob value has no canonical source form",
        )),
        Value::Instant(_) => Err(RenderError::new(
            "non-source-value",
            "instant value has no canonical source form",
        )),
    }
}

fn duration_quantity_ms(arena: &[Node], value_id: NodeId, unit: &Unit) -> Option<u64> {
    let node = arena.get(value_id.0 as usize)?;
    let value = match node {
        Node::Literal(v) => v,
        _ => return None,
    };
    if let Value::Float(f) = value {
        if !f.is_finite() {
            return None;
        }
    }
    match crate::eval::normalize_quantity(value, unit) {
        Ok(Value::DurationMs(ms)) => Some(ms),
        _ => None,
    }
}

fn binop_precedence(op: BinOp) -> u8 {
    match op {
        BinOp::Or => 1,
        BinOp::And => 2,
        BinOp::Eq | BinOp::Ne => 3,
        BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => 4,
        BinOp::Add | BinOp::Sub => 5,
        BinOp::Mul | BinOp::Div => 6,
    }
}

fn binop_text(op: BinOp) -> &'static str {
    match op {
        BinOp::Or => "||",
        BinOp::And => "&&",
        BinOp::Eq => "==",
        BinOp::Ne => "!=",
        BinOp::Lt => "<",
        BinOp::Le => "<=",
        BinOp::Gt => ">",
        BinOp::Ge => ">=",
        BinOp::Add => "+",
        BinOp::Sub => "-",
        BinOp::Mul => "*",
        BinOp::Div => "/",
    }
}

fn unop_text(op: UnOp) -> &'static str {
    match op {
        UnOp::Neg => "-",
        UnOp::Not => "!",
    }
}

/// Render one closed expression node with the canonical source grammar.
fn render_node(
    arena: &[Node],
    id: NodeId,
    operand: bool,
    depth: usize,
) -> Result<String, RenderError> {
    if depth > MAX_EXPR_DEPTH {
        return Err(RenderError::new("non-closed", "expression depth exceeded"));
    }
    let node = arena
        .get(id.0 as usize)
        .ok_or_else(|| RenderError::new("non-closed", "missing expression node"))?;
    match node {
        Node::Literal(value) => render_value(value, operand, depth + 1),
        Node::Env { .. } => Err(RenderError::new(
            "contextual-value",
            "env read has no canonical source form",
        )),
        Node::Secret { locator } => match arena.get(locator.0 as usize) {
            Some(Node::Env {
                name,
                default: None,
            }) => Ok(format!("secret.env({})", canonical_escape_string(name)?)),
            _ => Err(RenderError::new(
                "non-closed",
                "secret locator is not an admitted env locator",
            )),
        },
        Node::Clock => Err(RenderError::new(
            "non-closed",
            "clock.now has no canonical source form",
        )),
        Node::Binary { op, lhs, rhs } => {
            let prec = binop_precedence(*op);
            let lhs_node = arena.get(lhs.0 as usize);
            let rhs_node = arena.get(rhs.0 as usize);
            let mut left = render_node(arena, *lhs, true, depth + 1)?;
            if let Some(Node::Binary { op: left_op, .. }) = lhs_node {
                if binop_precedence(*left_op) < prec {
                    left = format!("({left})");
                }
            }
            let mut right = render_node(arena, *rhs, true, depth + 1)?;
            if let Some(Node::Binary { op: right_op, .. }) = rhs_node {
                if binop_precedence(*right_op) <= prec {
                    right = format!("({right})");
                }
            }
            Ok(format!("{left} {} {right}", binop_text(*op)))
        }
        Node::Unary { op, expr } => {
            let child_node = arena.get(expr.0 as usize);
            let child = render_node(arena, *expr, true, depth + 1)?;
            let symbol = unop_text(*op);
            match child_node {
                Some(Node::Binary { .. }) | Some(Node::Unary { .. }) => {
                    Ok(format!("{symbol}({child})"))
                }
                _ => Ok(format!("{symbol}{child}")),
            }
        }
        Node::Array { elements } => {
            let mut parts = Vec::with_capacity(elements.len());
            for element in elements {
                parts.push(render_node(arena, *element, false, depth + 1)?);
            }
            Ok(format!("[{}]", parts.join(", ")))
        }
        Node::Table { fields } => {
            let mut keys: Vec<&String> = fields.keys().collect();
            keys.sort_unstable();
            let mut parts = Vec::with_capacity(keys.len());
            for key in keys {
                if !is_valid_ident(key) {
                    return Err(RenderError::new(
                        "non-source-value",
                        "table key has no unquoted canonical form",
                    ));
                }
                let rendered = render_node(arena, fields[key], false, depth + 1)?;
                parts.push(format!("{key} = {rendered}"));
            }
            if parts.is_empty() {
                Ok("{}".to_string())
            } else {
                Ok(format!("{{ {} }}", parts.join(", ")))
            }
        }
        Node::Quantity { value, unit } => match duration_quantity_ms(arena, *value, unit) {
            Some(ms) => Ok(format!("{ms}ms")),
            None => Err(RenderError::new(
                "non-source-value",
                "quantity has no canonical source form",
            )),
        },
        Node::Ident(name) => {
            if is_valid_ident(name) {
                Ok(name.clone())
            } else {
                Err(RenderError::new(
                    "non-closed",
                    "identifier is not a bare canonical name",
                ))
            }
        }
        Node::ContentAddressed { .. } => Err(RenderError::new(
            "non-closed",
            "content-addressed blob is not a closed value",
        )),
        Node::Ref(_) => Err(RenderError::new("non-closed", "reference is not closed")),
        Node::Interpolate { .. } => Err(RenderError::new(
            "non-closed",
            "interpolation is not a closed value",
        )),
        Node::Comprehension { .. } => Err(RenderError::new(
            "non-closed",
            "comprehension is not a closed value",
        )),
        Node::ApplyConstraint { .. } => Err(RenderError::new(
            "non-closed",
            "constraint application is not a closed value",
        )),
        Node::PatchDirective { .. } => Err(RenderError::new(
            "non-closed",
            "patch directive is not a closed value",
        )),
        Node::SchemaField { .. } => Err(RenderError::new(
            "non-closed",
            "schema field is not a closed value",
        )),
        Node::SchemaTable { .. } => Err(RenderError::new(
            "non-closed",
            "schema table is not a closed value",
        )),
        Node::SchemaArray { .. } => Err(RenderError::new(
            "non-closed",
            "schema array is not a closed value",
        )),
        Node::Semantic { .. } => Err(RenderError::new(
            "non-closed",
            "semantic block is not a closed value",
        )),
        Node::Match { .. } => Err(RenderError::new(
            "non-closed",
            "match expression is not a closed value",
        )),
    }
}

/// `canonical_value_source`: the one renderer for payload identity, gset
/// dedup/sort, conflict values, and merge output. Direct unit fixtures
/// construct node trees; overlay payloads are shape-checked first.
pub fn canonical_value_source(arena: &[Node], id: NodeId) -> Result<String, RenderError> {
    render_node(arena, id, false, 0)
}

/// `canonical_evaluated_scalar_source`: the exhaustive renderer over the
/// 12 evaluated `Value` variants, used only for benign gset candidates.
/// No wildcard arm: Item 12 adds the `Instant` arm.
pub fn canonical_evaluated_scalar_source(value: &Value) -> Result<String, RenderError> {
    match value {
        Value::Null => Ok("null".to_string()),
        Value::Bool(true) => Ok("true".to_string()),
        Value::Bool(false) => Ok("false".to_string()),
        Value::Int(n) => Ok(render_int(*n, false)),
        Value::Float(f) => canonical_float(*f),
        Value::String(s) => canonical_escape_string(s),
        Value::DurationMs(ms) => Ok(format!("{ms}ms")),
        Value::Quantity(_, _) => Err(RenderError::new(
            "non-source-value",
            "quantity has no evaluated scalar source form",
        )),
        Value::Array(_) => Err(RenderError::new(
            "non-scalar",
            "array is not a scalar gset element",
        )),
        Value::Table(_) => Err(RenderError::new(
            "non-scalar",
            "table is not a scalar gset element",
        )),
        Value::Secret(_) => Err(RenderError::new(
            "secret-gset",
            "secret is refused as a gset element",
        )),
        Value::Blob { .. } => Err(RenderError::new(
            "non-source-value",
            "blob has no evaluated scalar source form",
        )),
        Value::Instant(_) => Err(RenderError::new(
            "non-source-value",
            "instant has no evaluated scalar source form",
        )),
    }
}

#[derive(Debug, Clone)]
pub struct OverlayOp {
    pub kind: OpKind,
    pub path: String,
    pub value: Option<NodeId>,
    pub value_source: Option<String>,
    pub contains_secret_locator: bool,
    pub agent: String,
    pub counter: i64,
    /// Canonical sorted observed dots (map_remove only).
    pub observed: Vec<Dot>,
    pub span: Option<Span>,
    pub file: Option<String>,
}

impl OverlayOp {
    pub fn dot(&self) -> Dot {
        Dot {
            agent: self.agent.clone(),
            counter: self.counter,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Overlay {
    pub kind: OverlayKind,
    /// Canonical sorted unique agents.
    pub agents: Vec<String>,
    pub ops: Vec<OverlayOp>,
}

#[derive(Debug, Clone)]
pub struct ParsedOverlay {
    pub module: Module,
    pub overlay: Overlay,
    /// Parse contribution: module diagnostics then healing diagnostics.
    pub parse_diagnostics: Vec<Diagnostic>,
}

#[derive(Debug, Clone)]
pub enum OverlaySourceError {
    Parse(Vec<Diagnostic>),
    Shape(Box<Diagnostic>),
}

fn shape_error(
    module: &Module,
    condition: &str,
    detail: impl Into<String>,
    span_id: Option<NodeId>,
) -> Box<Diagnostic> {
    let span = span_id.and_then(|id| module.node_spans.get(&id).cloned());
    let file = span_id.and_then(|id| module.node_files.get(&id).cloned());
    Box::new(Diagnostic {
        severity: Severity::Error,
        code: "E058".to_string(),
        message: format!("{condition}: {}", detail.into()),
        path: None,
        span,
        repair: None,
        confidence: 1.0,
        file,
    })
}

fn overlay_error(message: String, span: Option<Span>, file: Option<String>) -> Box<Diagnostic> {
    Box::new(Diagnostic {
        severity: Severity::Error,
        code: "E058".to_string(),
        message,
        path: None,
        span,
        repair: None,
        confidence: 1.0,
        file,
    })
}

fn node_span(module: &Module, id: NodeId) -> (Option<Span>, Option<String>) {
    (
        module.node_spans.get(&id).cloned(),
        module.node_files.get(&id).cloned(),
    )
}

fn literal_string(arena: &[Node], id: NodeId) -> Option<&str> {
    match arena.get(id.0 as usize) {
        Some(Node::Literal(Value::String(text))) => Some(text.as_str()),
        _ => None,
    }
}

fn literal_int(arena: &[Node], id: NodeId) -> Option<i64> {
    match arena.get(id.0 as usize) {
        Some(Node::Literal(Value::Int(n))) => Some(*n),
        _ => None,
    }
}

fn check_counter_range(value: i64) -> bool {
    value >= 1
}

/// Validate a closed expression at the shape layer. `scalar_required` is
/// the syntactic scalar-shape rule for `lww_set`/`gset_add` values.
fn validate_closed_expr(
    module: &Module,
    id: NodeId,
    scalar_required: bool,
    depth: usize,
) -> Result<(), Box<Diagnostic>> {
    if depth > MAX_EXPR_DEPTH {
        return Err(shape_error(
            module,
            "non-closed",
            "expression depth exceeded",
            Some(id),
        ));
    }
    let arena = &module.arena;
    let node = arena
        .get(id.0 as usize)
        .ok_or_else(|| shape_error(module, "non-closed", "missing expression node", Some(id)))?;
    match node {
        Node::Literal(value) => match value {
            Value::Array(_) | Value::Table(_) if scalar_required => Err(shape_error(
                module,
                "scalar-shape",
                "lww_set/gset_add value must be scalar-shaped",
                Some(id),
            )),
            _ => Ok(()),
        },
        Node::Array { elements } => {
            if scalar_required {
                return Err(shape_error(
                    module,
                    "scalar-shape",
                    "lww_set/gset_add value must be scalar-shaped (array literal)",
                    Some(id),
                ));
            }
            for element in elements {
                validate_closed_expr(module, *element, false, depth + 1)?;
            }
            Ok(())
        }
        Node::Table { fields } => {
            if scalar_required {
                return Err(shape_error(
                    module,
                    "scalar-shape",
                    "lww_set/gset_add value must be scalar-shaped (table literal)",
                    Some(id),
                ));
            }
            for value in fields.values() {
                validate_closed_expr(module, *value, false, depth + 1)?;
            }
            Ok(())
        }
        Node::Unary { expr, .. } => validate_closed_expr(module, *expr, scalar_required, depth + 1),
        Node::Binary { lhs, rhs, .. } => {
            validate_closed_expr(module, *lhs, scalar_required, depth + 1)?;
            validate_closed_expr(module, *rhs, scalar_required, depth + 1)
        }
        Node::Secret { locator } => match arena.get(locator.0 as usize) {
            Some(Node::Env {
                name: _,
                default: None,
            }) => Ok(()),
            _ => Err(shape_error(
                module,
                "secret-locator",
                "only secret.env(\"NAME\") or secret(env.NAME) is admitted",
                Some(id),
            )),
        },
        Node::Clock => Err(shape_error(
            module,
            "non-closed",
            "clock.now is not a closed overlay value",
            Some(id),
        )),
        Node::Ident(_) => Err(shape_error(
            module,
            "non-closed",
            "free identifier is not a closed value",
            Some(id),
        )),
        // The remaining non-closed / non-source-value / contextual-value
        // forms are payload renderer refusals: the renderer pass decides
        // them in sorted operation order (L9).
        Node::Env { .. }
        | Node::Quantity { .. }
        | Node::ContentAddressed { .. }
        | Node::Ref(_)
        | Node::Interpolate { .. }
        | Node::Comprehension { .. }
        | Node::ApplyConstraint { .. }
        | Node::PatchDirective { .. }
        | Node::SchemaField { .. }
        | Node::SchemaTable { .. }
        | Node::SchemaArray { .. }
        | Node::Semantic { .. }
        | Node::Match { .. } => Ok(()),
    }
}

fn contains_secret_locator(arena: &[Node], id: NodeId, depth: usize) -> bool {
    if depth > MAX_EXPR_DEPTH {
        return true;
    }
    let Some(node) = arena.get(id.0 as usize) else {
        return false;
    };
    if matches!(node, Node::Secret { .. }) {
        return true;
    }
    for child in crate::secret::node_children(node) {
        if contains_secret_locator(arena, child, depth + 1) {
            return true;
        }
    }
    false
}

/// L-P33 shape validation (layer 2): healing scan, closed root, agents,
/// operations, caps, and renderer refusals. Parse diagnostics are the
/// caller's layer 1 and never remapped here.
pub fn validate_overlay(module: &Module) -> Result<Overlay, Box<Diagnostic>> {
    // First scan: any W011 (duplicate key) or W014 (truncated healing
    // channel) is shape E058 at its span, before every other check.
    for healing in &module.healing {
        if healing.code == "W011" || healing.code == "W014" {
            let mut diagnostic = Diagnostic {
                severity: Severity::Error,
                code: "E058".to_string(),
                message: format!(
                    "shape: overlay parse healing '{}' cannot prove a closed duplicate-free overlay",
                    healing.code
                ),
                path: None,
                span: healing.span.clone(),
                repair: None,
                confidence: 1.0,
                file: healing.file.clone(),
            };
            diagnostic.span = diagnostic.span.or_else(|| healing.span.clone());
            return Err(Box::new(diagnostic));
        }
    }
    let arena = &module.arena;
    let Some(root_id) = module.root else {
        return Err(shape_error(
            module,
            "shape",
            "overlay root table is missing",
            None,
        ));
    };
    let fields = match arena.get(root_id.0 as usize) {
        Some(Node::Table { fields }) => fields,
        _ => {
            return Err(shape_error(
                module,
                "shape",
                "overlay root must be a table of four fields",
                Some(root_id),
            ));
        }
    };
    // Closed root: no other root statement of any kind.
    if let Some((_, node)) = module.bindings.iter().next() {
        return Err(shape_error(
            module,
            "shape",
            "extra root statement `let` is not allowed in an overlay",
            Some(*node),
        ));
    }
    if let Some((_, node)) = module.profiles.iter().next() {
        return Err(shape_error(
            module,
            "shape",
            "extra root statement `profile` is not allowed in an overlay",
            Some(*node),
        ));
    }
    if module.schema.is_some() || !module.schema_checks.is_empty() {
        return Err(shape_error(
            module,
            "shape",
            "a schema or check block is not allowed in an overlay",
            module
                .schema
                .or_else(|| module.schema_checks.keys().next().copied()),
        ));
    }
    if let Some(patch) = module.patches.first() {
        return Err(shape_error(
            module,
            "shape",
            "a patch directive is not allowed in an overlay",
            Some(*patch),
        ));
    }
    if !module.includes.is_empty() {
        return Err(shape_error(
            module,
            "shape",
            "an include statement is not allowed in an overlay",
            None,
        ));
    }

    // Root fields in canonical order: overlay_version, overlay_kind,
    // agents, operations.
    let version_id = fields.get("overlay_version").copied().ok_or_else(|| {
        shape_error(
            module,
            "shape",
            "missing root field `overlay_version`",
            Some(root_id),
        )
    })?;
    match literal_int(arena, version_id) {
        Some(1) => {}
        _ => {
            return Err(shape_error(
                module,
                "shape",
                "`overlay_version` must be the integer literal 1",
                Some(version_id),
            ));
        }
    }
    let kind_id = fields.get("overlay_kind").copied().ok_or_else(|| {
        shape_error(
            module,
            "shape",
            "missing root field `overlay_kind`",
            Some(root_id),
        )
    })?;
    let kind = literal_string(arena, kind_id)
        .and_then(OverlayKind::parse)
        .ok_or_else(|| {
            shape_error(
                module,
                "shape",
                "`overlay_kind` must be \"authored\" or \"merged\"",
                Some(kind_id),
            )
        })?;

    let agents_id = fields.get("agents").copied().ok_or_else(|| {
        shape_error(
            module,
            "shape",
            "missing root field `agents`",
            Some(root_id),
        )
    })?;
    let agent_elements = match arena.get(agents_id.0 as usize) {
        Some(Node::Array { elements }) => elements,
        _ => {
            return Err(shape_error(
                module,
                "shape",
                "`agents` must be an array literal",
                Some(agents_id),
            ));
        }
    };
    let operations_id = fields.get("operations").copied().ok_or_else(|| {
        shape_error(
            module,
            "shape",
            "missing root field `operations`",
            Some(root_id),
        )
    })?;
    let op_elements = match arena.get(operations_id.0 as usize) {
        Some(Node::Array { elements }) => elements,
        _ => {
            return Err(shape_error(
                module,
                "shape",
                "`operations` must be an array literal",
                Some(operations_id),
            ));
        }
    };
    let mut extra_root: Vec<&String> = fields
        .keys()
        .filter(|key| {
            !matches!(
                key.as_str(),
                "overlay_version" | "overlay_kind" | "agents" | "operations"
            )
        })
        .collect();
    extra_root.sort_unstable();
    if let Some(key) = extra_root.first() {
        return Err(shape_error(
            module,
            "shape",
            format!("extra root field `{key}`"),
            Some(root_id),
        ));
    }
    if agent_elements.is_empty() {
        return Err(shape_error(
            module,
            "shape",
            "`agents` must be non-empty",
            Some(agents_id),
        ));
    }
    let mut agents: Vec<String> = Vec::with_capacity(agent_elements.len());
    let mut agent_set: HashSet<String> = HashSet::new();
    for agent_id in agent_elements {
        let text = literal_string(arena, *agent_id).ok_or_else(|| {
            shape_error(
                module,
                "shape",
                "agents entries must be string literals",
                Some(*agent_id),
            )
        })?;
        if text.is_empty() {
            return Err(shape_error(
                module,
                "shape",
                "agents entries must be non-empty",
                Some(*agent_id),
            ));
        }
        if text.chars().any(is_other_c0_or_del) {
            return Err(shape_error(
                module,
                "non-source-value",
                "agents entry carries an unrepresentable control character",
                Some(*agent_id),
            ));
        }
        if !agent_set.insert(text.to_string()) {
            return Err(shape_error(
                module,
                "shape",
                format!("duplicate agent `{text}`"),
                Some(*agent_id),
            ));
        }
        agents.push(text.to_string());
    }
    if agents.len() > kind.max_agents() {
        return Err(shape_error(
            module,
            "cap",
            format!(
                "agents cap {} exceeded for overlay_kind \"{}\"",
                kind.max_agents(),
                kind.as_str()
            ),
            Some(agents_id),
        ));
    }
    agents.sort();

    let mut ops: Vec<OverlayOp> = Vec::with_capacity(op_elements.len());
    let mut dots: HashSet<(String, i64)> = HashSet::new();
    let mut total_observed: usize = 0;

    for op_id in op_elements {
        let op_fields = match arena.get(op_id.0 as usize) {
            Some(Node::Table { fields }) => fields,
            _ => {
                return Err(shape_error(
                    module,
                    "shape",
                    "each operation must be a table literal",
                    Some(*op_id),
                ));
            }
        };
        let kind_node = op_fields.get("kind").copied().ok_or_else(|| {
            shape_error(module, "shape", "operation is missing `kind`", Some(*op_id))
        })?;
        let kind_text = literal_string(arena, kind_node).ok_or_else(|| {
            shape_error(
                module,
                "shape",
                "operation `kind` must be a string literal",
                Some(kind_node),
            )
        })?;
        let op_kind = OpKind::parse(kind_text).ok_or_else(|| {
            shape_error(
                module,
                "shape",
                format!("unknown operation kind `{kind_text}`"),
                Some(kind_node),
            )
        })?;
        let path_node = op_fields.get("path").copied().ok_or_else(|| {
            shape_error(module, "shape", "operation is missing `path`", Some(*op_id))
        })?;
        let path_text = literal_string(arena, path_node).ok_or_else(|| {
            shape_error(
                module,
                "shape",
                "operation `path` must be a string literal",
                Some(path_node),
            )
        })?;
        let segments = parse_overlay_path(path_text).map_err(|reason| {
            shape_error(
                module,
                "path-grammar",
                format!("malformed operation path: {reason}"),
                Some(path_node),
            )
        })?;
        if matches!(segments.first(), Some(PathSeg::Ident(name)) if name == "schema") {
            return Err(shape_error(
                module,
                "schema-path",
                "operation paths may not touch `schema`",
                Some(path_node),
            ));
        }

        let mut value_id: Option<NodeId> = None;
        let mut observed: Vec<Dot> = Vec::new();
        let mut contains_secret = false;
        match op_kind {
            OpKind::MapPut | OpKind::LwwSet | OpKind::GsetAdd => {
                let vid = op_fields.get("value").copied().ok_or_else(|| {
                    shape_error(
                        module,
                        "shape",
                        "operation is missing `value`",
                        Some(*op_id),
                    )
                })?;
                let scalar_required = matches!(op_kind, OpKind::LwwSet | OpKind::GsetAdd);
                validate_closed_expr(module, vid, scalar_required, 0)?;
                contains_secret = contains_secret_locator(arena, vid, 0);
                value_id = Some(vid);
            }
            OpKind::MapRemove => {
                let obs_id = op_fields.get("observed").copied().ok_or_else(|| {
                    shape_error(
                        module,
                        "shape",
                        "map_remove is missing `observed`",
                        Some(*op_id),
                    )
                })?;
                let elements = match arena.get(obs_id.0 as usize) {
                    Some(Node::Array { elements }) => elements,
                    _ => {
                        return Err(shape_error(
                            module,
                            "shape",
                            "`observed` must be an array literal",
                            Some(obs_id),
                        ));
                    }
                };
                if elements.is_empty() {
                    return Err(shape_error(
                        module,
                        "shape",
                        "`observed` must be non-empty",
                        Some(obs_id),
                    ));
                }
                let mut seen_in_remove: HashSet<Dot> = HashSet::new();
                for dot_id in elements {
                    let dot_fields = match arena.get(dot_id.0 as usize) {
                        Some(Node::Table { fields }) => fields,
                        _ => {
                            return Err(shape_error(
                                module,
                                "shape",
                                "observed entries must be { agent, counter } tables",
                                Some(*dot_id),
                            ));
                        }
                    };
                    for key in dot_fields.keys() {
                        if key != "agent" && key != "counter" {
                            return Err(shape_error(
                                module,
                                "shape",
                                format!("observed dot has extra field `{key}`"),
                                Some(*dot_id),
                            ));
                        }
                    }
                    let agent_id = dot_fields.get("agent").copied().ok_or_else(|| {
                        shape_error(
                            module,
                            "shape",
                            "observed dot is missing `agent`",
                            Some(*dot_id),
                        )
                    })?;
                    let observed_agent = literal_string(arena, agent_id).ok_or_else(|| {
                        shape_error(
                            module,
                            "shape",
                            "observed `agent` must be a string literal",
                            Some(agent_id),
                        )
                    })?;
                    if observed_agent.is_empty() {
                        return Err(shape_error(
                            module,
                            "shape",
                            "observed `agent` must be non-empty",
                            Some(agent_id),
                        ));
                    }
                    if observed_agent.chars().any(is_other_c0_or_del) {
                        return Err(shape_error(
                            module,
                            "non-source-value",
                            "observed agent carries an unrepresentable control character",
                            Some(agent_id),
                        ));
                    }
                    let counter_id = dot_fields.get("counter").copied().ok_or_else(|| {
                        shape_error(
                            module,
                            "shape",
                            "observed dot is missing `counter`",
                            Some(*dot_id),
                        )
                    })?;
                    let observed_counter = literal_int(arena, counter_id).ok_or_else(|| {
                        shape_error(
                            module,
                            "shape",
                            "observed `counter` must be an integer literal",
                            Some(counter_id),
                        )
                    })?;
                    if !check_counter_range(observed_counter) {
                        return Err(shape_error(
                            module,
                            "shape",
                            "observed `counter` must be in 1..=i64::MAX",
                            Some(counter_id),
                        ));
                    }
                    let dot = Dot {
                        agent: observed_agent.to_string(),
                        counter: observed_counter,
                    };
                    if !seen_in_remove.insert(dot.clone()) {
                        return Err(shape_error(
                            module,
                            "shape",
                            "duplicate observed dot within one map_remove",
                            Some(*dot_id),
                        ));
                    }
                    observed.push(dot);
                }
                if observed.len() > MAX_OBSERVED_PER_REMOVE {
                    return Err(shape_error(
                        module,
                        "cap",
                        format!("observed cap {MAX_OBSERVED_PER_REMOVE} per remove exceeded"),
                        Some(obs_id),
                    ));
                }
                observed.sort();
                total_observed += observed.len();
            }
        }

        let agent_node = op_fields.get("agent").copied().ok_or_else(|| {
            shape_error(
                module,
                "shape",
                "operation is missing `agent`",
                Some(*op_id),
            )
        })?;
        let op_agent = literal_string(arena, agent_node).ok_or_else(|| {
            shape_error(
                module,
                "shape",
                "operation `agent` must be a string literal",
                Some(agent_node),
            )
        })?;
        if op_agent.is_empty() {
            return Err(shape_error(
                module,
                "shape",
                "operation `agent` must be non-empty",
                Some(agent_node),
            ));
        }
        if op_agent.chars().any(is_other_c0_or_del) {
            return Err(shape_error(
                module,
                "non-source-value",
                "operation agent carries an unrepresentable control character",
                Some(agent_node),
            ));
        }
        if !agent_set.contains(op_agent) {
            return Err(shape_error(
                module,
                "shape",
                format!("operation agent `{op_agent}` is not in `agents`"),
                Some(agent_node),
            ));
        }
        let counter_node = op_fields.get("counter").copied().ok_or_else(|| {
            shape_error(
                module,
                "shape",
                "operation is missing `counter`",
                Some(*op_id),
            )
        })?;
        let op_counter = literal_int(arena, counter_node).ok_or_else(|| {
            shape_error(
                module,
                "shape",
                "operation `counter` must be an integer literal",
                Some(counter_node),
            )
        })?;
        if !check_counter_range(op_counter) {
            return Err(shape_error(
                module,
                "shape",
                "operation `counter` must be in 1..=i64::MAX",
                Some(counter_node),
            ));
        }
        let allowed: &[&str] = match op_kind {
            OpKind::MapRemove => &["kind", "path", "agent", "counter", "observed"],
            _ => &["kind", "path", "value", "agent", "counter"],
        };
        let mut extra: Vec<&String> = op_fields
            .keys()
            .filter(|key| !allowed.contains(&key.as_str()))
            .collect();
        extra.sort_unstable();
        if let Some(key) = extra.first() {
            return Err(shape_error(
                module,
                "shape",
                format!("operation has extra field `{key}`"),
                Some(*op_id),
            ));
        }
        if !dots.insert((op_agent.to_string(), op_counter)) {
            return Err(shape_error(
                module,
                "shape",
                format!("duplicate dot ({op_agent}, {op_counter}) within one overlay"),
                Some(*op_id),
            ));
        }
        let (span, file) = node_span(module, *op_id);
        ops.push(OverlayOp {
            kind: op_kind,
            path: path_text.to_string(),
            value: value_id,
            value_source: None,
            contains_secret_locator: contains_secret,
            agent: op_agent.to_string(),
            counter: op_counter,
            observed,
            span,
            file,
        });
    }

    if ops.len() > kind.max_ops() {
        return Err(shape_error(
            module,
            "cap",
            format!(
                "operations cap {} exceeded for overlay_kind \"{}\"",
                kind.max_ops(),
                kind.as_str()
            ),
            Some(operations_id),
        ));
    }
    if total_observed > kind.max_observed() {
        return Err(shape_error(
            module,
            "cap",
            format!(
                "observed cap {} exceeded for overlay_kind \"{}\"",
                kind.max_observed(),
                kind.as_str()
            ),
            Some(operations_id),
        ));
    }

    // Renderer pass: operations sorted by (path, kind-as-string, agent,
    // counter), depth-first left-to-right within each value.
    let mut order: Vec<usize> = (0..ops.len()).collect();
    order.sort_by(|&left, &right| {
        let a = &ops[left];
        let b = &ops[right];
        (a.path.as_str(), a.kind.name(), a.agent.as_str(), a.counter).cmp(&(
            b.path.as_str(),
            b.kind.name(),
            b.agent.as_str(),
            b.counter,
        ))
    });
    for index in order {
        if let Some(vid) = ops[index].value {
            match canonical_value_source(arena, vid) {
                Ok(source) => ops[index].value_source = Some(source),
                Err(error) => {
                    let op = &ops[index];
                    let mut diagnostic = error.to_diagnostic(op.span.clone(), op.file.clone());
                    diagnostic.message = format!(
                        "overlay operation at path '{}' (agent '{}', counter {}): {}",
                        op.path, op.agent, op.counter, diagnostic.message
                    );
                    return Err(Box::new(diagnostic));
                }
            }
        }
    }

    Ok(Overlay { kind, agents, ops })
}

/// Parse an overlay source (ordinary Active, includes disabled) and run
/// layer 2 shape validation. Parse diagnostics keep their own codes.
pub fn parse_and_validate_overlay(
    source: &str,
    name: &str,
    options: crate::parser::ParseOptions,
) -> Result<ParsedOverlay, OverlaySourceError> {
    match crate::parser::parse_with(source, name, options) {
        Err(diagnostics) => Err(OverlaySourceError::Parse(diagnostics)),
        Ok(module) => {
            let mut parse_diagnostics = module.diagnostics.clone();
            parse_diagnostics.extend(module.healing.iter().cloned());
            match validate_overlay(&module) {
                Ok(overlay) => Ok(ParsedOverlay {
                    module,
                    overlay,
                    parse_diagnostics,
                }),
                Err(diagnostic) => Err(OverlaySourceError::Shape(diagnostic)),
            }
        }
    }
}

fn escape_metadata(text: &str) -> Result<String, RenderError> {
    canonical_escape_string(text)
}

/// Render an overlay as canonical source (§3.4).
pub fn render_overlay_source(overlay: &Overlay) -> Result<String, RenderError> {
    let mut agents: Vec<&String> = overlay.agents.iter().collect();
    agents.sort_unstable();
    let mut escaped_agents = Vec::with_capacity(agents.len());
    for agent in agents {
        escaped_agents.push(escape_metadata(agent)?);
    }
    let mut order: Vec<&OverlayOp> = overlay.ops.iter().collect();
    order.sort_by(|a, b| {
        (a.path.as_str(), a.kind.name(), a.agent.as_str(), a.counter).cmp(&(
            b.path.as_str(),
            b.kind.name(),
            b.agent.as_str(),
            b.counter,
        ))
    });
    let mut out = String::new();
    out.push_str("overlay_version = 1\n");
    out.push_str(&format!("overlay_kind = \"{}\"\n", overlay.kind.as_str()));
    out.push_str(&format!("agents = [{}]\n", escaped_agents.join(", ")));
    out.push_str("operations = [\n");
    for (index, op) in order.iter().enumerate() {
        let mut line = String::from("  { ");
        line.push_str(&format!("kind = \"{}\", ", op.kind.name()));
        line.push_str(&format!("path = {}, ", escape_metadata(&op.path)?));
        if op.kind != OpKind::MapRemove {
            let value_source = op.value_source.as_deref().ok_or_else(|| {
                RenderError::new("non-closed", "operation has no rendered value source")
            })?;
            line.push_str(&format!("value = {value_source}, "));
        }
        line.push_str(&format!("agent = {}, ", escape_metadata(&op.agent)?));
        line.push_str(&format!("counter = {}", op.counter));
        if op.kind == OpKind::MapRemove {
            let mut observed: Vec<&Dot> = op.observed.iter().collect();
            observed
                .sort_by(|a, b| (a.agent.as_str(), a.counter).cmp(&(b.agent.as_str(), b.counter)));
            let mut dots = Vec::with_capacity(observed.len());
            for dot in observed {
                dots.push(format!(
                    "{{ agent = {}, counter = {} }}",
                    escape_metadata(&dot.agent)?,
                    dot.counter
                ));
            }
            line.push_str(&format!(", observed = [{}]", dots.join(", ")));
        }
        line.push_str(" }");
        if index + 1 < order.len() {
            line.push(',');
        }
        line.push('\n');
        out.push_str(&line);
    }
    out.push_str("]\n");
    Ok(out)
}

fn same_payload(left: &OverlayOp, right: &OverlayOp) -> bool {
    if left.kind != right.kind || left.path != right.path {
        return false;
    }
    match (left.kind, &left.value_source, &right.value_source) {
        (OpKind::MapRemove, _, _) => {
            let mut a: Vec<(&str, i64)> = left
                .observed
                .iter()
                .map(|dot| (dot.agent.as_str(), dot.counter))
                .collect();
            let mut b: Vec<(&str, i64)> = right
                .observed
                .iter()
                .map(|dot| (dot.agent.as_str(), dot.counter))
                .collect();
            a.sort_unstable();
            b.sort_unstable();
            a == b
        }
        (_, Some(a), Some(b)) => a == b,
        _ => false,
    }
}

/// Merge two shape-valid overlays. `byte_identical` is true only when
/// the two input files' raw bytes are identical: that no-op returns
/// `canon(left)` with its existing `overlay_kind`.
pub fn merge_overlays(
    left: &Overlay,
    right: &Overlay,
    byte_identical: bool,
) -> Result<Overlay, Box<Diagnostic>> {
    if byte_identical {
        return Ok(left.clone());
    }
    // Union keyed by dot; conflicts are collected and reported in the
    // pinned (agent, counter, path, kind-as-string) order.
    let mut by_dot: BTreeMap<Dot, OverlayOp> = BTreeMap::new();
    let mut conflicts: Vec<(Dot, String, String)> = Vec::new();
    for op in left.ops.iter().chain(right.ops.iter()) {
        let dot = op.dot();
        match by_dot.get(&dot) {
            None => {
                by_dot.insert(dot, op.clone());
            }
            Some(existing) => {
                if !same_payload(existing, op) {
                    conflicts.push((dot, existing.path.clone(), existing.kind.name().to_string()));
                }
            }
        }
    }
    if let Some((dot, path, kind)) = conflicts.into_iter().min_by(|a, b| {
        (&a.0.agent, a.0.counter, &a.1, &a.2).cmp(&(&b.0.agent, b.0.counter, &b.1, &b.2))
    }) {
        return Err(overlay_error(
            format!(
                "dot conflict: dot ({}, {}) has different payloads (path '{}', kind '{}')",
                dot.agent, dot.counter, path, kind
            ),
            None,
            None,
        ));
    }

    // Observed-dot validity over the deduped union: first by remove
    // operation (path, agent, counter), then by observed dot.
    let mut dot_kinds: HashMap<Dot, (OpKind, String)> = HashMap::new();
    for (dot, op) in &by_dot {
        dot_kinds.insert(dot.clone(), (op.kind, op.path.clone()));
    }
    let mut removes: Vec<&OverlayOp> = by_dot
        .values()
        .filter(|op| op.kind == OpKind::MapRemove)
        .collect();
    removes.sort_by(|a, b| {
        (a.path.as_str(), a.agent.as_str(), a.counter).cmp(&(
            b.path.as_str(),
            b.agent.as_str(),
            b.counter,
        ))
    });
    for remove in removes {
        let mut observed: Vec<&Dot> = remove.observed.iter().collect();
        observed.sort_by(|a, b| (a.agent.as_str(), a.counter).cmp(&(b.agent.as_str(), b.counter)));
        for dot in observed {
            if let Some((kind, path)) = dot_kinds.get(dot) {
                let same_path = path == &remove.path;
                if !same_path || !matches!(kind, OpKind::MapPut | OpKind::LwwSet) {
                    return Err(overlay_error(
                        format!(
                            "observed dot ({}, {}) names a {} at path '{}' (remove at '{}')",
                            dot.agent,
                            dot.counter,
                            kind.name(),
                            path,
                            remove.path
                        ),
                        remove.span.clone(),
                        remove.file.clone(),
                    ));
                }
            }
        }
    }

    // Merged caps judged on the deduped union.
    let mut agents: BTreeSet<String> = BTreeSet::new();
    for agent in left.agents.iter().chain(right.agents.iter()) {
        agents.insert(agent.clone());
    }
    if agents.len() > MERGED_MAX_AGENTS {
        return Err(overlay_error(
            format!("merged-cap: agents cap {MERGED_MAX_AGENTS} exceeded"),
            None,
            None,
        ));
    }
    if by_dot.len() > MERGED_MAX_OPS {
        return Err(overlay_error(
            format!("merged-cap: operations cap {MERGED_MAX_OPS} exceeded"),
            None,
            None,
        ));
    }
    let observed_pairs: usize = by_dot
        .values()
        .filter(|op| op.kind == OpKind::MapRemove)
        .map(|op| op.observed.len())
        .sum();
    if observed_pairs > MERGED_MAX_OBSERVED {
        return Err(overlay_error(
            format!("merged-cap: observed cap {MERGED_MAX_OBSERVED} exceeded"),
            None,
            None,
        ));
    }

    let ops: Vec<OverlayOp> = by_dot.into_values().collect();
    Ok(Overlay {
        kind: OverlayKind::Merged,
        agents: agents.into_iter().collect(),
        ops,
    })
}

#[derive(Debug, Clone)]
pub struct ConflictLoser {
    pub agent: String,
    pub counter: i64,
    pub kind: OpKind,
    pub value: String,
}

#[derive(Debug, Clone)]
pub struct ConflictEntry {
    pub path: String,
    pub discarded: Vec<ConflictLoser>,
}

#[derive(Debug, Clone)]
pub struct ConflictReport {
    pub conflicts: Vec<ConflictEntry>,
}

#[derive(Debug, Clone)]
pub struct OverlayApplied {
    pub report: ConflictReport,
}

fn apply_error(condition: &str, detail: impl Into<String>, op: &OverlayOp) -> Box<Diagnostic> {
    Box::new(Diagnostic {
        severity: Severity::Error,
        code: "E058".to_string(),
        message: format!(
            "{condition}: {} (path '{}', agent '{}', counter {})",
            detail.into(),
            op.path,
            op.agent,
            op.counter
        ),
        path: None,
        span: op.span.clone(),
        repair: None,
        confidence: 1.0,
        file: op.file.clone(),
    })
}

fn evaluated_op_values(
    overlay: &Overlay,
    overlay_root: &Value,
) -> Result<Vec<Option<Value>>, Box<Diagnostic>> {
    let table = match overlay_root {
        Value::Table(map) => map,
        _ => {
            return Err(overlay_error(
                "apply: evaluated overlay root is not a table".to_string(),
                None,
                None,
            ));
        }
    };
    let operations = match table.get("operations") {
        Some(Value::Array(items)) => items,
        _ => {
            return Err(overlay_error(
                "apply: evaluated overlay has no operations array".to_string(),
                None,
                None,
            ));
        }
    };
    if operations.len() != overlay.ops.len() {
        return Err(overlay_error(
            "apply: evaluated overlay operation count changed".to_string(),
            None,
            None,
        ));
    }
    let mut out = Vec::with_capacity(operations.len());
    for (op, item) in overlay.ops.iter().zip(operations.iter()) {
        let item_table = match item {
            Value::Table(map) => map,
            _ => {
                return Err(apply_error(
                    "shape",
                    "evaluated operation is not a table",
                    op,
                ));
            }
        };
        if op.kind == OpKind::MapRemove {
            out.push(None);
        } else {
            let value = item_table
                .get("value")
                .cloned()
                .ok_or_else(|| apply_error("shape", "evaluated operation has no value", op))?;
            out.push(Some(value));
        }
    }
    Ok(out)
}

fn value_scalar_for_apply(value: &Value) -> Result<(), &'static str> {
    match value {
        Value::Null
        | Value::Bool(_)
        | Value::Int(_)
        | Value::Float(_)
        | Value::String(_)
        | Value::DurationMs(_)
        | Value::Secret(_) => Ok(()),
        Value::Quantity(_, _)
        | Value::Array(_)
        | Value::Table(_)
        | Value::Blob { .. }
        | Value::Instant(_) => Err("non-scalar"),
    }
}

fn path_exists_in_value(root: &Value, segments: &[PathSeg]) -> bool {
    let mut current = root;
    for segment in segments {
        match segment {
            PathSeg::Ident(name) => match current {
                Value::Table(map) => match map.get(name) {
                    Some(next) => current = next,
                    None => return false,
                },
                _ => return false,
            },
            PathSeg::Index(index) => match current {
                Value::Array(items) => match items.get(*index as usize) {
                    Some(next) => current = next,
                    None => return false,
                },
                _ => return false,
            },
        }
    }
    true
}

fn set_value_at(
    root: &mut Value,
    segments: &[PathSeg],
    value: Value,
    lww: bool,
    op: &OverlayOp,
) -> Result<(), Box<Diagnostic>> {
    let mut current = root;
    for (index, segment) in segments.iter().enumerate() {
        let last = index + 1 == segments.len();
        match segment {
            PathSeg::Ident(name) => {
                let table = match current {
                    Value::Table(map) => map,
                    _ => {
                        return Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("identifier segment `{name}` on a non-table"),
                            op,
                        ));
                    }
                };
                if last {
                    if lww {
                        if let Some(existing) = table.get(name) {
                            if matches!(existing, Value::Table(_) | Value::Array(_)) {
                                return Err(apply_error(
                                    "terminal/intermediate mismatch",
                                    format!("lww_set terminal `{name}` is a table or array"),
                                    op,
                                ));
                            }
                        }
                    }
                    table.insert(name.clone(), value);
                    return Ok(());
                }
                let next_is_index = matches!(segments.get(index + 1), Some(PathSeg::Index(_)));
                if table.contains_key(name) {
                    current = table.get_mut(name).expect("present key");
                } else if next_is_index {
                    // Indices are never created or appended.
                    return Err(apply_error(
                        "terminal/intermediate mismatch",
                        format!("intermediate `{name}` does not exist for an index segment"),
                        op,
                    ));
                } else {
                    current = table
                        .entry(name.clone())
                        .or_insert_with(|| Value::Table(indexmap::IndexMap::new()));
                }
            }
            PathSeg::Index(idx) => {
                let items = match current {
                    Value::Array(items) => items,
                    _ => {
                        return Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("index segment [{idx}] on a non-array"),
                            op,
                        ));
                    }
                };
                let slot = *idx as usize;
                if slot >= items.len() {
                    return Err(apply_error(
                        "terminal/intermediate mismatch",
                        format!("index [{idx}] is out of bounds (length {})", items.len()),
                        op,
                    ));
                }
                if last {
                    if lww && matches!(items[slot], Value::Table(_) | Value::Array(_)) {
                        return Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("lww_set terminal [{idx}] is a table or array"),
                            op,
                        ));
                    }
                    items[slot] = value;
                    return Ok(());
                }
                current = &mut items[slot];
            }
        }
    }
    Ok(())
}

fn array_at_path_mut<'a>(
    root: &'a mut Value,
    segments: &[PathSeg],
    op: &OverlayOp,
) -> Result<&'a mut Vec<Value>, Box<Diagnostic>> {
    let mut current = root;
    for (index, segment) in segments.iter().enumerate() {
        let last = index + 1 == segments.len();
        match segment {
            PathSeg::Ident(name) => {
                let table = match current {
                    Value::Table(map) => map,
                    _ => {
                        return Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("gset path segment `{name}` on a non-table"),
                            op,
                        ));
                    }
                };
                if last {
                    return match table.get_mut(name) {
                        Some(Value::Array(items)) => Ok(items),
                        Some(_) => Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("gset terminal `{name}` is not an array"),
                            op,
                        )),
                        None => Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("gset path `{name}` does not resolve"),
                            op,
                        )),
                    };
                }
                current = match table.get_mut(name) {
                    Some(next) => next,
                    None => {
                        return Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("gset intermediate `{name}` is missing"),
                            op,
                        ));
                    }
                };
            }
            PathSeg::Index(idx) => {
                let items = match current {
                    Value::Array(items) => items,
                    _ => {
                        return Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("gset index segment [{idx}] on a non-array"),
                            op,
                        ));
                    }
                };
                let slot = *idx as usize;
                if slot >= items.len() {
                    return Err(apply_error(
                        "terminal/intermediate mismatch",
                        format!("gset index [{idx}] is out of bounds"),
                        op,
                    ));
                }
                if last {
                    return match &mut items[slot] {
                        Value::Array(inner) => Ok(inner),
                        _ => Err(apply_error(
                            "terminal/intermediate mismatch",
                            format!("gset terminal [{idx}] is not an array"),
                            op,
                        )),
                    };
                }
                current = &mut items[slot];
            }
        }
    }
    unreachable!("path grammar guarantees at least one segment")
}

fn apply_order_key(op: &OverlayOp) -> (usize, String, u8, String, i64) {
    let segments = parse_overlay_path(&op.path).unwrap_or_default();
    (
        identifier_segment_count(&segments),
        op.path.clone(),
        op.kind.order().unwrap_or(3),
        op.agent.clone(),
        op.counter,
    )
}

fn collect_material_paths(
    arena: &[Node],
    id: NodeId,
    path: &str,
    out: &mut Vec<String>,
    depth: usize,
) {
    if depth > MAX_EXPR_DEPTH {
        out.push(path.to_string());
        return;
    }
    let Some(node) = arena.get(id.0 as usize) else {
        return;
    };
    match node {
        Node::Table { fields } => {
            for (key, value) in fields {
                let child = format!("{path}.{key}");
                collect_material_paths(arena, *value, &child, out, depth + 1);
            }
        }
        Node::Array { elements } => {
            for (index, element) in elements.iter().enumerate() {
                let child = format!("{path}[{index}]");
                collect_material_paths(arena, *element, &child, out, depth + 1);
            }
        }
        _ => {
            if contains_secret_locator(arena, id, depth) {
                out.push(path.to_string());
            }
        }
    }
}

fn is_base_path_material(
    base_profile: &SecretProfile,
    union_profile: &SecretProfile,
    path: &str,
) -> bool {
    base_profile.path_is_secret(path) || union_profile.path_is_secret(path)
}

/// Apply the overlay's operations to the evaluated base tree. The caller
/// builds the redaction union profile once both evaluations completed;
/// this function absorbs final-tree material paths into it (winner
/// subpaths and gset material trailing indices) and returns the conflict
/// report. A semantic E058 refusal leaves the profile usable for
/// redacting the refusal at emission.
pub fn apply_overlay_to_base(
    overlay_module: &Module,
    overlay: &Overlay,
    overlay_root_value: &Value,
    base_tree: &mut Value,
    base_profile: &SecretProfile,
    union_profile: &mut SecretProfile,
) -> Result<OverlayApplied, Box<Diagnostic>> {
    let arena = &overlay_module.arena;
    let evaluated = evaluated_op_values(overlay, overlay_root_value)?;

    // Whole-overlay evaluated refusals in pinned apply order (losers and
    // tombstoned operations included).
    let mut put_order: Vec<usize> = overlay
        .ops
        .iter()
        .enumerate()
        .filter(|(_, op)| op.kind.order().is_some())
        .map(|(index, _)| index)
        .collect();
    put_order.sort_by(|&left, &right| {
        apply_order_key(&overlay.ops[left]).cmp(&apply_order_key(&overlay.ops[right]))
    });
    for index in &put_order {
        let op = &overlay.ops[*index];
        let Some(value) = evaluated[*index].as_ref() else {
            continue;
        };
        match op.kind {
            OpKind::LwwSet | OpKind::GsetAdd => {
                if let Err(kind) = value_scalar_for_apply(value) {
                    return Err(apply_error(
                        kind,
                        format!("{} value evaluated to a non-scalar", op.kind.name()),
                        op,
                    ));
                }
                if op.kind == OpKind::GsetAdd && matches!(value, Value::Secret(_)) {
                    return Err(apply_error(
                        "secret-gset",
                        "gset_add evaluated to a secret value",
                        op,
                    ));
                }
            }
            OpKind::MapPut | OpKind::MapRemove => {}
        }
    }

    // Tombstone pass: observed-dot kinds and remove-path validity.
    let mut dot_kinds: HashMap<Dot, (OpKind, String)> = HashMap::new();
    for op in &overlay.ops {
        dot_kinds.insert(op.dot(), (op.kind, op.path.clone()));
    }
    let mut put_paths: HashSet<&str> = HashSet::new();
    for op in &overlay.ops {
        if matches!(op.kind, OpKind::MapPut | OpKind::LwwSet) {
            put_paths.insert(op.path.as_str());
        }
    }
    let mut removes: Vec<&OverlayOp> = overlay
        .ops
        .iter()
        .filter(|op| op.kind == OpKind::MapRemove)
        .collect();
    removes.sort_by(|a, b| {
        (a.path.as_str(), a.agent.as_str(), a.counter).cmp(&(
            b.path.as_str(),
            b.agent.as_str(),
            b.counter,
        ))
    });
    let mut tombstones: HashSet<(String, Dot)> = HashSet::new();
    for remove in removes {
        let segments = parse_overlay_path(&remove.path).unwrap_or_default();
        let exists =
            path_exists_in_value(base_tree, &segments) || put_paths.contains(remove.path.as_str());
        if !exists {
            return Err(apply_error(
                "remove-path",
                format!(
                    "map_remove path '{}' is in neither the base tree nor any overlay put",
                    remove.path
                ),
                remove,
            ));
        }
        let mut observed: Vec<&Dot> = remove.observed.iter().collect();
        observed.sort_by(|a, b| (a.agent.as_str(), a.counter).cmp(&(b.agent.as_str(), b.counter)));
        for dot in observed {
            if let Some((kind, path)) = dot_kinds.get(dot) {
                if !(matches!(kind, OpKind::MapPut | OpKind::LwwSet) && path == &remove.path) {
                    return Err(apply_error(
                        "observed-dot-kind",
                        format!(
                            "observed dot ({}, {}) names a {} at path '{}'",
                            dot.agent,
                            dot.counter,
                            kind.name(),
                            path
                        ),
                        remove,
                    ));
                }
            }
            tombstones.insert((remove.path.clone(), dot.clone()));
        }
    }

    // Live puts, winners, and losers.
    let mut live_puts_by_path: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (index, op) in overlay.ops.iter().enumerate() {
        if !matches!(op.kind, OpKind::MapPut | OpKind::LwwSet) {
            continue;
        }
        if tombstones.contains(&(op.path.clone(), op.dot())) {
            continue;
        }
        live_puts_by_path
            .entry(op.path.clone())
            .or_default()
            .push(index);
    }
    let mut winners: HashMap<String, usize> = HashMap::new();
    let mut report_entries: Vec<ConflictEntry> = Vec::new();
    for (path, indices) in &live_puts_by_path {
        let winner_index = *indices
            .iter()
            .max_by(|&&a, &&b| {
                let left = &overlay.ops[a];
                let right = &overlay.ops[b];
                (left.counter, left.agent.as_str()).cmp(&(right.counter, right.agent.as_str()))
            })
            .expect("live put list is non-empty");
        winners.insert(path.clone(), winner_index);
        let mut losers: Vec<&OverlayOp> = indices
            .iter()
            .filter(|&&index| index != winner_index)
            .map(|&index| &overlay.ops[index])
            .collect();
        if !losers.is_empty() {
            losers
                .sort_by(|a, b| (a.agent.as_str(), a.counter).cmp(&(b.agent.as_str(), b.counter)));
            report_entries.push(ConflictEntry {
                path: path.clone(),
                discarded: losers
                    .into_iter()
                    .map(|op| ConflictLoser {
                        agent: op.agent.clone(),
                        counter: op.counter,
                        kind: op.kind,
                        value: op.value_source.clone().unwrap_or_default(),
                    })
                    .collect(),
            });
        }
    }

    // (a) Winner material paths from authored expressions.
    let mut winner_material_paths: Vec<String> = Vec::new();
    for &winner_index in winners.values() {
        let op = &overlay.ops[winner_index];
        if let Some(vid) = op.value {
            collect_material_paths(arena, vid, &op.path, &mut winner_material_paths, 0);
        }
    }
    union_profile.absorb_material_paths(winner_material_paths);

    // Live operations in the sole apply-order tuple.
    let mut live_order: Vec<usize> = Vec::new();
    for &winner_index in winners.values() {
        live_order.push(winner_index);
    }
    for (index, op) in overlay.ops.iter().enumerate() {
        if op.kind == OpKind::GsetAdd {
            live_order.push(index);
        }
    }
    live_order.sort_by(|&left, &right| {
        apply_order_key(&overlay.ops[left]).cmp(&apply_order_key(&overlay.ops[right]))
    });

    // Group gset_add operations per path in pinned apply order.
    let mut gset_by_path: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for &index in &live_order {
        if overlay.ops[index].kind == OpKind::GsetAdd {
            gset_by_path
                .entry(overlay.ops[index].path.clone())
                .or_default()
                .push(index);
        }
    }
    let mut gset_processed: HashSet<String> = HashSet::new();
    let mut gset_material_paths: Vec<String> = Vec::new();

    for &index in &live_order {
        let op = &overlay.ops[index];
        match op.kind {
            OpKind::MapPut | OpKind::LwwSet => {
                let segments = parse_overlay_path(&op.path).unwrap_or_default();
                let value = evaluated[index]
                    .clone()
                    .ok_or_else(|| apply_error("shape", "winner has no evaluated value", op))?;
                set_value_at(base_tree, &segments, value, op.kind == OpKind::LwwSet, op)?;
            }
            OpKind::GsetAdd => {
                if !gset_processed.insert(op.path.clone()) {
                    continue;
                }
                let segments = parse_overlay_path(&op.path).unwrap_or_default();
                let group = gset_by_path
                    .get(&op.path)
                    .cloned()
                    .unwrap_or_else(|| vec![index]);
                let array = array_at_path_mut(base_tree, &segments, op)?;
                let base_elements = array.clone();
                // Base-side refusals at the winner apply slot, before
                // dedup or mutation.
                for element in &base_elements {
                    match element {
                        Value::Secret(_) => {
                            return Err(apply_error(
                                "secret-gset",
                                "base gset element is a secret value",
                                op,
                            ));
                        }
                        Value::Quantity(_, _)
                        | Value::Array(_)
                        | Value::Table(_)
                        | Value::Blob { .. } => {
                            return Err(apply_error(
                                "non-scalar",
                                "base gset element is not scalar",
                                op,
                            ));
                        }
                        _ => {}
                    }
                }
                let array_path_material =
                    is_base_path_material(base_profile, union_profile, &op.path);
                let mut benign: Vec<(String, Value)> = Vec::new();
                let mut benign_seen: HashSet<String> = HashSet::new();
                let mut material: Vec<Value> = Vec::new();
                for (element_index, element) in base_elements.iter().enumerate() {
                    let element_path = format!("{}[{}]", op.path, element_index);
                    let material_element = array_path_material
                        || is_base_path_material(base_profile, union_profile, &element_path);
                    if material_element {
                        material.push(element.clone());
                    } else {
                        let rendering = canonical_evaluated_scalar_source(element)
                            .map_err(|error| apply_error(error.condition, error.detail, op))?;
                        if benign_seen.insert(rendering.clone()) {
                            benign.push((rendering, element.clone()));
                        }
                    }
                }
                for &gset_index in &group {
                    let gop = &overlay.ops[gset_index];
                    let value = evaluated[gset_index].clone().ok_or_else(|| {
                        apply_error("shape", "gset_add has no evaluated value", gop)
                    })?;
                    if gop.contains_secret_locator {
                        material.push(value);
                    } else {
                        let rendering = canonical_evaluated_scalar_source(&value)
                            .map_err(|error| apply_error(error.condition, error.detail, gop))?;
                        if benign_seen.insert(rendering.clone()) {
                            benign.push((rendering, value));
                        }
                    }
                }
                benign.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
                let benign_len = benign.len();
                let mut final_array: Vec<Value> =
                    benign.into_iter().map(|(_, value)| value).collect();
                for (offset, value) in material.into_iter().enumerate() {
                    gset_material_paths.push(format!("{}[{}]", op.path, benign_len + offset));
                    final_array.push(value);
                }
                *array = final_array;
            }
            OpKind::MapRemove => {}
        }
    }
    union_profile.absorb_material_paths(gset_material_paths);

    report_entries.sort_by(|a, b| a.path.as_bytes().cmp(b.path.as_bytes()));
    Ok(OverlayApplied {
        report: ConflictReport {
            conflicts: report_entries,
        },
    })
}

/// The outcome of an overlay apply: success product or a failure, plus
/// the raw non-error evaluation diagnostics in production order.
pub struct OverlayApplyOutcome {
    pub result: Option<Value>,
    pub report: Option<ConflictReport>,
    pub profile: Option<SecretProfile>,
    pub truncated: bool,
    /// Raw non-error evaluation diagnostics (base then overlay), parse
    /// prefixes excluded. Redacted once by the caller at emission.
    pub diagnostics: Vec<Diagnostic>,
    pub error: Option<OverlayApplyError>,
    /// Fallback file name for an error without a span-bearing file.
    pub error_fallback: Option<String>,
}

pub enum OverlayApplyError {
    Diagnostic(Diagnostic),
    Eval(crate::eval::EvalError),
}

impl OverlayApplyError {
    pub fn code(&self) -> String {
        match self {
            OverlayApplyError::Diagnostic(d) => d.code.clone(),
            OverlayApplyError::Eval(e) => e.code().to_string(),
        }
    }
}

/// Public apply entry: builds two hermetic strict engines with the held
/// capabilities and runs the overlay-facing evaluation. The CLI wraps
/// this with trust/authority/IO/aliasing.
pub fn apply_overlay(
    base_module: &Module,
    overlay_module: &Module,
    overlay: &Overlay,
    capabilities: crate::authority::CapabilitySet,
) -> OverlayApplyOutcome {
    let mut base_engine = crate::eval::Engine::hermetic();
    base_engine.resilient = false;
    base_engine.budget = crate::eval::Budget::strict();
    base_engine.capabilities = capabilities;
    base_engine.profile_override = None;
    base_engine.env.clear();
    base_engine.env_fallback = None;
    base_engine.pure = false;
    let mut overlay_engine = base_engine.clone();
    overlay_engine.budget = crate::eval::Budget::strict();
    crate::eval::Engine::evaluate_overlay_apply(
        &base_engine,
        base_module,
        &overlay_engine,
        overlay_module,
        overlay,
    )
}

/// Redact one conflict-report string field whole-field: any exact material
/// literal as a substring at any length replaces the whole field.
pub fn redact_report_field(profile: &SecretProfile, field: &str) -> String {
    if profile.redact_authored_text(field).is_some() {
        "***SECRET***".to_string()
    } else {
        field.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::CapabilitySet;
    use crate::convert::{redact_value, value_to_json};
    use crate::envelope::canonical_json;
    use crate::ir::{BinOp, Module, Node, NodeId, UnOp, Value};
    use crate::parser::{parse, ParseOptions};
    use crate::secret::SecretProfile;
    use crate::types::{ActiveType, Constraint, Unit};

    const E058_EXPLAIN: &str = "The overlay is malformed or cannot be merged or applied: its shape, dots, paths, closed values or application to the base violate the overlay rules at the reported span. Fix the overlay document; a malformed overlay is refused whole, never partially merged or applied.";

    fn parse_opts() -> ParseOptions {
        ParseOptions {
            enable_includes: false,
            include_loader: None,
            include_lock: None,
            include_store: None,
            resilient: false,
            allow_parent_escapes: false,
            ..ParseOptions::default()
        }
    }

    fn parse_overlay(src: &str) -> ParsedOverlay {
        match parse_and_validate_overlay(src, "test.active", parse_opts()) {
            Ok(parsed) => parsed,
            Err(OverlaySourceError::Parse(diags)) => panic!(
                "parse error: {:?}",
                diags
                    .iter()
                    .map(|d| (d.code.clone(), d.message.clone()))
                    .collect::<Vec<_>>()
            ),
            Err(OverlaySourceError::Shape(diag)) => {
                panic!("shape error: {} {}", diag.code, diag.message)
            }
        }
    }

    fn shape_err(src: &str) -> Diagnostic {
        match parse_and_validate_overlay(src, "test.active", parse_opts()) {
            Err(OverlaySourceError::Shape(diag)) => *diag,
            Err(OverlaySourceError::Parse(diags)) => panic!(
                "expected shape error, got parse errors: {:?}",
                diags.iter().map(|d| d.code.clone()).collect::<Vec<_>>()
            ),
            Ok(_) => panic!("expected shape error, overlay was accepted"),
        }
    }

    fn parse_err_codes(src: &str) -> Vec<String> {
        match parse_and_validate_overlay(src, "test.active", parse_opts()) {
            Err(OverlaySourceError::Parse(diags)) => diags.into_iter().map(|d| d.code).collect(),
            other => panic!("expected parse errors, got {:?}", other.is_ok()),
        }
    }

    fn overlay_src(agents: &[&str], ops: &[String]) -> String {
        let agents = agents
            .iter()
            .map(|a| format!("\"{a}\""))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [{agents}]\noperations = [\n{}\n]\n",
            ops.join(",\n")
        )
    }

    fn op_map_put(path: &str, value: &str, agent: &str, counter: i64) -> String {
        format!(
            "{{ kind = \"map_put\", path = \"{path}\", value = {value}, agent = \"{agent}\", counter = {counter} }}"
        )
    }

    fn op_lww(path: &str, value: &str, agent: &str, counter: i64) -> String {
        format!(
            "{{ kind = \"lww_set\", path = \"{path}\", value = {value}, agent = \"{agent}\", counter = {counter} }}"
        )
    }

    fn op_gset(path: &str, value: &str, agent: &str, counter: i64) -> String {
        format!(
            "{{ kind = \"gset_add\", path = \"{path}\", value = {value}, agent = \"{agent}\", counter = {counter} }}"
        )
    }

    fn op_remove(path: &str, agent: &str, counter: i64, observed: &[(&str, i64)]) -> String {
        let observed = observed
            .iter()
            .map(|(a, c)| format!("{{ agent = \"{a}\", counter = {c} }}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "{{ kind = \"map_remove\", path = \"{path}\", agent = \"{agent}\", counter = {counter}, observed = [{observed}] }}"
        )
    }

    fn merge_sources(a: &str, b: &str) -> Result<String, Box<Diagnostic>> {
        let left = parse_overlay(a);
        let right = parse_overlay(b);
        let merged = merge_overlays(&left.overlay, &right.overlay, false)?;
        Ok(render_overlay_source(&merged).expect("render"))
    }

    fn apply_sources(overlay: &str, base: &str) -> OverlayApplyOutcome {
        let parsed = parse_overlay(overlay);
        let module = parse(base, "base.active").expect("base parse");
        apply_overlay(
            &module,
            &parsed.module,
            &parsed.overlay,
            CapabilitySet::all(),
        )
    }

    fn apply_with_caps(overlay: &str, base: &str, caps: CapabilitySet) -> OverlayApplyOutcome {
        let parsed = parse_overlay(overlay);
        let module = parse(base, "base.active").expect("base parse");
        apply_overlay(&module, &parsed.module, &parsed.overlay, caps)
    }

    fn outcome_json(outcome: &OverlayApplyOutcome) -> String {
        let profile = outcome.profile.as_ref().expect("profile");
        let result = outcome.result.as_ref().expect("result");
        let redacted = redact_value(profile, result);
        canonical_json(&value_to_json(redacted.as_value()))
    }

    fn outcome_error_message(outcome: &OverlayApplyOutcome) -> String {
        match outcome.error.as_ref() {
            Some(OverlayApplyError::Diagnostic(d)) => d.message.clone(),
            Some(OverlayApplyError::Eval(e)) => e.to_string(),
            None => String::new(),
        }
    }

    fn outcome_error_code(outcome: &OverlayApplyOutcome) -> String {
        outcome.error.as_ref().map(|e| e.code()).unwrap_or_default()
    }

    #[test]
    fn overlay_apply_judges_clock_window_before_demand_closure() {
        // RULING C20: an out-of-window engine clock is E056 before any
        // overlay demand closure or budget work; base is judged first.
        let parsed = parse_overlay(&overlay_src(
            &["agent-a"],
            &[op_map_put("b", "1", "agent-a", 1)],
        ));
        let module = parse("a = 1\n", "base.active").expect("base parse");
        let mut base_engine = crate::eval::Engine::hermetic();
        base_engine.capabilities = CapabilitySet::all();
        base_engine.clock = Some(253_402_300_800);
        let overlay_engine = base_engine.clone();
        let outcome = crate::eval::Engine::evaluate_overlay_apply(
            &base_engine,
            &module,
            &overlay_engine,
            &parsed.module,
            &parsed.overlay,
        );
        assert_eq!(outcome_error_code(&outcome), "E056");
        assert_eq!(
            outcome_error_message(&outcome),
            "clock instant 253402300800 is outside [-62135596800, 253402300799]"
        );
        assert!(outcome.result.is_none() && outcome.report.is_none());

        let mut base_ok = crate::eval::Engine::hermetic();
        base_ok.capabilities = CapabilitySet::all();
        base_ok.clock = Some(1000);
        let mut overlay_bad = base_ok.clone();
        overlay_bad.clock = Some(-62_135_596_801);
        let outcome = crate::eval::Engine::evaluate_overlay_apply(
            &base_ok,
            &module,
            &overlay_bad,
            &parsed.module,
            &parsed.overlay,
        );
        assert_eq!(outcome_error_code(&outcome), "E056");
        assert_eq!(
            outcome_error_message(&outcome),
            "clock instant -62135596801 is outside [-62135596800, 253402300799]"
        );
    }

    struct Tree {
        arena: Vec<Node>,
    }

    impl Tree {
        fn new() -> Self {
            Self { arena: Vec::new() }
        }
        fn add(&mut self, node: Node) -> NodeId {
            let id = NodeId(self.arena.len() as u32);
            self.arena.push(node);
            id
        }
        fn ident(&mut self, name: &str) -> NodeId {
            self.add(Node::Ident(name.to_string()))
        }
        fn int(&mut self, n: i64) -> NodeId {
            self.add(Node::Literal(Value::Int(n)))
        }
        fn lit(&mut self, value: Value) -> NodeId {
            self.add(Node::Literal(value))
        }
        fn bin(&mut self, op: BinOp, lhs: NodeId, rhs: NodeId) -> NodeId {
            self.add(Node::Binary { op, lhs, rhs })
        }
        fn un(&mut self, op: UnOp, expr: NodeId) -> NodeId {
            self.add(Node::Unary { op, expr })
        }
        fn arr(&mut self, elements: Vec<NodeId>) -> NodeId {
            self.add(Node::Array { elements })
        }
        fn table(&mut self, fields: &[(&str, NodeId)]) -> NodeId {
            let mut map = indexmap::IndexMap::new();
            for (key, value) in fields {
                map.insert((*key).to_string(), *value);
            }
            self.add(Node::Table { fields: map })
        }
        fn render(&self, id: NodeId) -> Result<String, RenderError> {
            canonical_value_source(&self.arena, id)
        }
    }

    fn round_trip_expr(rendered: &str) -> String {
        let src = format!("v = {rendered}\n");
        let module = parse(&src, "expr.active").expect("re-parse rendered expression");
        let value_id = match module.get(module.root.expect("root")) {
            Some(Node::Table { fields }) => *fields.get("v").expect("v field"),
            _ => panic!("root not table"),
        };
        canonical_value_source(&module.arena, value_id).expect("render re-parsed expression")
    }

    fn parsed_overlay_source(src: &str) -> Overlay {
        parse_overlay(src).overlay
    }

    // 1
    #[test]
    fn crdt_merge_commutative() {
        let a = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-a"]
operations = [
  { kind = "map_put", path = "cfg.a", value = 1, agent = "agent-a", counter = 1 },
  { kind = "lww_set", path = "cfg.b", value = "x", agent = "agent-a", counter = 2 }
]
"#;
        let b = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-b"]
operations = [
  { kind = "map_put", path = "cfg.a", value = 2, agent = "agent-b", counter = 2 },
  { kind = "gset_add", path = "tags", value = "blue", agent = "agent-b", counter = 3 }
]
"#;
        let ab = merge_sources(a, b).expect("merge a b");
        let ba = merge_sources(b, a).expect("merge b a");
        assert_eq!(ab, ba);
        assert!(ab.starts_with("overlay_version = 1\noverlay_kind = \"merged\"\n"));
        // Unsorted agents and operations are accepted and canonicalised;
        // both merge orders produce identical canonical bytes.
        let unsorted = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-b", "agent-a"]
operations = [
  { kind = "gset_add", path = "tags", value = "blue", agent = "agent-b", counter = 3 },
  { kind = "map_put", path = "cfg.a", value = 1, agent = "agent-a", counter = 1 }
]
"#;
        let u1 = merge_sources(unsorted, a).expect("u a");
        let u2 = merge_sources(a, unsorted).expect("a u");
        assert_eq!(u1, u2);
        assert!(u1.contains("agents = [\"agent-a\", \"agent-b\"]"));
    }

    // 2
    #[test]
    fn crdt_merge_associative() {
        let a = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-a"]
operations = [
  { kind = "map_put", path = "cfg.a", value = 1, agent = "agent-a", counter = 1 },
  { kind = "lww_set", path = "cfg.b", value = "x", agent = "agent-a", counter = 2 }
]
"#;
        let b = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-b"]
operations = [
  { kind = "map_put", path = "cfg.a", value = 2, agent = "agent-b", counter = 2 },
  { kind = "gset_add", path = "tags", value = "blue", agent = "agent-b", counter = 3 }
]
"#;
        let c = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-c"]
operations = [
  { kind = "map_remove", path = "cfg.a", agent = "agent-c", counter = 1,
    observed = [{ agent = "agent-a", counter = 1 }] }
]
"#;
        let pa = parse_overlay(a);
        let pb = parse_overlay(b);
        let pc = parse_overlay(c);
        let ab = merge_overlays(&pa.overlay, &pb.overlay, false).expect("ab");
        let abc1 = merge_overlays(&ab, &pc.overlay, false).expect("abc1");
        let bc = merge_overlays(&pb.overlay, &pc.overlay, false).expect("bc");
        let abc2 = merge_overlays(&pa.overlay, &bc, false).expect("abc2");
        let bytes1 = render_overlay_source(&abc1).unwrap();
        let bytes2 = render_overlay_source(&abc2).unwrap();
        assert_eq!(bytes1, bytes2);
        let expected = r#"overlay_version = 1
overlay_kind = "merged"
agents = ["agent-a", "agent-b", "agent-c"]
operations = [
  { kind = "map_put", path = "cfg.a", value = 1, agent = "agent-a", counter = 1 },
  { kind = "map_put", path = "cfg.a", value = 2, agent = "agent-b", counter = 2 },
  { kind = "map_remove", path = "cfg.a", agent = "agent-c", counter = 1, observed = [{ agent = "agent-a", counter = 1 }] },
  { kind = "lww_set", path = "cfg.b", value = "x", agent = "agent-a", counter = 2 },
  { kind = "gset_add", path = "tags", value = "blue", agent = "agent-b", counter = 3 }
]
"#;
        assert_eq!(bytes1, expected);
    }

    // 3
    #[test]
    fn crdt_merge_idempotent_to_canon() {
        let canonical = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-a", "agent-b"]
operations = [
  { kind = "map_put", path = "a", value = 1, agent = "agent-a", counter = 1 },
  { kind = "gset_add", path = "tags", value = "blue", agent = "agent-b", counter = 2 }
]
"#;
        let parsed = parse_overlay(canonical);
        let rendered = render_overlay_source(&parsed.overlay).unwrap();
        assert_eq!(rendered, canonical);
        let same = merge_overlays(&parsed.overlay, &parsed.overlay, true).expect("noop");
        assert_eq!(render_overlay_source(&same).unwrap(), canonical);
        // Non-canonical input canonicalises: merge(a,a) = canon(a), and a
        // equals canon(a) only when it is already canonical.
        let non_canonical = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-b", "agent-a"]
operations = [
  { kind = "gset_add", path = "tags", value = "blue", agent = "agent-b", counter = 2 },
  { kind = "map_put", path = "a", value = 1, agent = "agent-a", counter = 1 }
]
"#;
        let parsed_nc = parse_overlay(non_canonical);
        let canon_nc = render_overlay_source(&parsed_nc.overlay).unwrap();
        assert_eq!(canon_nc, canonical);
        assert_ne!(non_canonical, canon_nc);
        let same_nc = merge_overlays(&parsed_nc.overlay, &parsed_nc.overlay, true).expect("noop");
        assert_eq!(render_overlay_source(&same_nc).unwrap(), canon_nc);
        // Semantically equal but not byte-identical is a non-noop merge:
        // it emits overlay_kind = "merged".
        let non_noop = merge_overlays(&parsed_nc.overlay, &parsed.overlay, false).expect("merge");
        assert_eq!(non_noop.kind, OverlayKind::Merged);
    }

    // 8
    #[test]
    fn crdt_duplicate_dot_e058() {
        let duplicate = overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "1", "agent-a", 1),
                op_map_put("b", "2", "agent-a", 1),
            ],
        );
        let diag = shape_err(&duplicate);
        assert_eq!(diag.code, "E058");
        assert!(diag.message.contains("duplicate dot"), "{}", diag.message);

        let duplicate_observed = overlay_src(
            &["agent-a"],
            &[op_remove(
                "a",
                "agent-a",
                1,
                &[("agent-z", 1), ("agent-z", 1)],
            )],
        );
        let diag = shape_err(&duplicate_observed);
        assert_eq!(diag.code, "E058");
        assert!(
            diag.message.contains("duplicate observed dot"),
            "{}",
            diag.message
        );

        // The same observed dot by two different removes is legal.
        let two_removes = overlay_src(
            &["agent-a"],
            &[
                op_remove("a", "agent-a", 1, &[("agent-z", 1)]),
                op_remove("a", "agent-a", 2, &[("agent-z", 1)]),
            ],
        );
        let parsed = parse_overlay(&two_removes);
        assert_eq!(parsed.overlay.ops.len(), 2);
        let outcome = apply_sources(&two_removes, "a = 0\n");
        assert!(
            outcome.error.is_none(),
            "{:?}",
            outcome_error_message(&outcome)
        );

        // Explainer host sub-case: E058 row exactly once and exact arm.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let diagnostics_md = std::fs::read_to_string(root.join("docs").join("diagnostics.md"))
            .expect("diagnostics.md");
        let rows = diagnostics_md
            .lines()
            .filter(|line| line.starts_with("| E058 |"))
            .count();
        assert_eq!(rows, 1, "E058 diagnostics row must appear exactly once");
        assert_eq!(crate::convert::explain_code("E058"), E058_EXPLAIN);
        assert!(!crate::convert::explain_code("E058").contains("No canned guidance"));
    }

    // 9
    #[test]
    fn crdt_same_dot_payload_conflict_e058() {
        let left = overlay_src(&["agent-a"], &[op_map_put("a", "1", "agent-a", 1)]);
        let right = overlay_src(&["agent-a"], &[op_map_put("a", "2", "agent-a", 1)]);
        for (x, y) in [(&left, &right), (&right, &left)] {
            let diag = merge_sources(x, y).expect_err("dot conflict");
            assert_eq_code(&diag, "E058");
            assert!(diag.message.contains("dot conflict"), "{}", diag.message);
        }
        // Same dot, same canonical payload, different source spellings
        // collapses to one operation.
        let spellings_left = overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "5s", "agent-a", 1),
                op_map_put("t", "{ b = 1, a = 2 }", "agent-a", 2),
                op_map_put("s", "secret.env(\"PIN\")", "agent-a", 3),
                op_remove("r", "agent-a", 4, &[("agent-z", 2), ("agent-z", 1)]),
            ],
        );
        let spellings_right = overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "5000ms", "agent-a", 1),
                op_map_put("t", "{ a = 2, b = 1 }", "agent-a", 2),
                op_map_put("s", "secret(env.PIN)", "agent-a", 3),
                op_remove("r", "agent-a", 4, &[("agent-z", 1), ("agent-z", 2)]),
            ],
        );
        let merged = merge_sources(&spellings_left, &spellings_right).expect("collapse");
        assert_eq!(merged.matches("kind = \"map_put\"").count(), 3);
        assert_eq!(merged.matches("kind = \"map_remove\"").count(), 1);
        assert!(merged.contains("value = 5000ms"));
        assert!(merged.contains("value = { a = 2, b = 1 }"));
        assert!(merged.contains("value = secret.env(\"PIN\")"));
        // Dot conflict first-failure order: (agent, counter, path, kind).
        let left2 = overlay_src(
            &["agent-a", "agent-b"],
            &[
                op_map_put("z", "1", "agent-a", 5),
                op_map_put("a", "1", "agent-b", 2),
            ],
        );
        let right2 = overlay_src(
            &["agent-a", "agent-b"],
            &[
                op_map_put("z", "9", "agent-a", 5),
                op_map_put("a", "9", "agent-b", 2),
            ],
        );
        let diag = merge_sources(&left2, &right2).expect_err("conflict order");
        assert!(diag.message.contains("path 'z'"), "{}", diag.message);
        // Observed-dot kind conflicts refuse in both merge orders.
        let gset_left = overlay_src(&["agent-a"], &[op_gset("a", "1", "agent-a", 1)]);
        let remove_right = overlay_src(
            &["agent-a"],
            &[op_remove("a", "agent-a", 2, &[("agent-a", 1)])],
        );
        for (x, y) in [(&gset_left, &remove_right), (&remove_right, &gset_left)] {
            let diag = merge_sources(x, y).expect_err("observed gset");
            assert_eq!(diag.code, "E058");
        }
        let put_a = overlay_src(&["agent-a"], &[op_map_put("a", "1", "agent-a", 1)]);
        let remove_b = overlay_src(
            &["agent-a"],
            &[op_remove("b", "agent-a", 2, &[("agent-a", 1)])],
        );
        for (x, y) in [(&put_a, &remove_b), (&remove_b, &put_a)] {
            let diag = merge_sources(x, y).expect_err("cross-path observed");
            assert_eq!(diag.code, "E058");
        }
    }

    fn assert_eq_code(diag: &Diagnostic, code: &str) {
        assert_eq!(diag.code, code, "message: {}", diag.message);
    }

    // 12
    #[test]
    fn crdt_merge_caps_are_e058() {
        // Authored operations cap: 50,001 operations under a raised parse
        // cap (the default 4 MiB parse cap applies first and is never
        // claimed as E058 here).
        let mut ops = Vec::with_capacity(50_001);
        for counter in 1..=50_001i64 {
            ops.push(format!(
                "{{ kind = \"map_put\", path = \"a\", value = 1, agent = \"a\", counter = {counter} }}"
            ));
        }
        let big = overlay_src(&["a"], &ops);
        let raised = ParseOptions {
            enable_includes: false,
            include_loader: None,
            include_lock: None,
            include_store: None,
            resilient: false,
            allow_parent_escapes: false,
            max_input_bytes: 64 * 1024 * 1024,
            max_wall_ms: crate::parser::UNLIMITED_PARSE_WALL_MS,
            max_nodes: 4_000_000,
            ..ParseOptions::default()
        };
        let module = crate::parser::parse_with(&big, "caps.active", raised)
            .expect("parse raised-cap overlay");
        let diag = validate_overlay(&module).expect_err("operations cap");
        assert_eq_code(&diag, "E058");
        assert!(diag.message.contains("operations cap"), "{}", diag.message);

        // Authored agents cap: 1,025 agents.
        let agents: Vec<String> = (0..1025).map(|i| format!("\"agent-{i}\"")).collect();
        let agents_src = format!(
            "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [{}]\noperations = []\n",
            agents.join(", ")
        );
        let diag = shape_err(&agents_src);
        assert!(diag.message.contains("agents cap"), "{}", diag.message);

        // Observed per-remove cap: 65 dots.
        let observed: Vec<(&str, i64)> = (1..=65).map(|c| ("agent-z", c)).collect();
        let obs_src = overlay_src(&["agent-a"], &[op_remove("a", "agent-a", 1, &observed)]);
        let diag = shape_err(&obs_src);
        assert!(diag.message.contains("observed cap"), "{}", diag.message);

        // Caps are judged after the entries they count: a malformed
        // observed entry inside a 65-dot remove beats the per-remove cap.
        let mut bad_entries = vec!["{ agent = \"agent-z\", counter = 1, extra = 2 }".to_string()];
        for counter in 2..=65i64 {
            bad_entries.push(format!("{{ agent = \"agent-z\", counter = {counter} }}"));
        }
        let bad_obs_src = overlay_src(
            &["agent-a"],
            &[format!(
                "{{ kind = \"map_remove\", path = \"a\", agent = \"agent-a\", counter = 1, observed = [{}] }}",
                bad_entries.join(", ")
            )],
        );
        let diag = shape_err(&bad_obs_src);
        assert!(
            diag.message.contains("extra field `extra`"),
            "entry before cap: {}",
            diag.message
        );

        // Observed total cap: 15,626 removes x 64 observed = 1,000,064
        // (synthetic module sharing the dot nodes; the shape validator is
        // the subject).
        let module = synthetic_observed_module(15_626);
        let diag = validate_overlay(&module).expect_err("observed total cap");
        assert_eq!(diag.code, "E058");
        assert!(diag.message.contains("observed cap"), "{}", diag.message);

        // Merged caps on the deduped union: shared agents, shared dots
        // with the same payload, and shared observed pairs each count
        // once; the union stays under every merged cap.
        let agents_1024: Vec<String> = (0..1024).map(|i| format!("a{i}")).collect();
        let mut shared_ops: Vec<OverlayOp> = Vec::new();
        for i in 0..34_375usize {
            let agent = format!("a{}", 1 + (i % 1023));
            let counter = (i / 1023) as i64 + 1;
            shared_ops.push(make_op(
                OpKind::MapPut,
                "p",
                Some("1".to_string()),
                &agent,
                counter,
                Vec::new(),
            ));
        }
        let observed_dots: Vec<Dot> = (1..=64)
            .map(|c| Dot {
                agent: "o".to_string(),
                counter: c,
            })
            .collect();
        for counter in 1..=15_625i64 {
            shared_ops.push(make_op(
                OpKind::MapRemove,
                "q",
                None,
                "a0",
                counter,
                observed_dots.clone(),
            ));
        }
        assert_eq!(shared_ops.len(), 50_000);
        let shared_overlay = Overlay {
            kind: OverlayKind::Authored,
            agents: agents_1024.clone(),
            ops: shared_ops,
        };
        let merged = merge_overlays(&shared_overlay, &shared_overlay, false).expect("under caps");
        assert_eq!(merged.kind, OverlayKind::Merged);
        assert_eq!(merged.agents.len(), 1024);
        assert_eq!(merged.ops.len(), 50_000);
        let merged_observed: usize = merged
            .ops
            .iter()
            .filter(|op| op.kind == OpKind::MapRemove)
            .map(|op| op.observed.len())
            .sum();
        assert_eq!(merged_observed, 1_000_000);

        // Clean arm whose summed input sizes exceed the operations cap but
        // whose deduped union is under it: a 60,000-op merged input and a
        // 50,000-op authored input sharing 20,000 identical dots gives
        // union 90,000 (sum 110,000) and must merge cleanly. A sum-based
        // preflight would refuse it.
        let left_shared: Vec<OverlayOp> = (1..=60_000i64)
            .map(|c| {
                make_op(
                    OpKind::MapPut,
                    "p",
                    Some("1".to_string()),
                    "a",
                    c,
                    Vec::new(),
                )
            })
            .collect();
        let right_shared: Vec<OverlayOp> = (40_001..=90_000i64)
            .map(|c| {
                make_op(
                    OpKind::MapPut,
                    "p",
                    Some("1".to_string()),
                    "a",
                    c,
                    Vec::new(),
                )
            })
            .collect();
        let merged = merge_overlays(
            &Overlay {
                kind: OverlayKind::Merged,
                agents: vec!["a".to_string()],
                ops: left_shared,
            },
            &Overlay {
                kind: OverlayKind::Authored,
                agents: vec!["a".to_string()],
                ops: right_shared,
            },
            false,
        )
        .expect("summed caps over, deduped union under");
        assert_eq!(merged.ops.len(), 90_000);

        // Observed-dot validity precedes the merged caps: an invalid
        // observed dot is reported even when the union is over a cap.
        let observed_before_cap = merge_overlays(
            &Overlay {
                kind: OverlayKind::Merged,
                agents: (0..2049).map(|i| format!("m{i}")).collect(),
                ops: vec![make_op(
                    OpKind::MapRemove,
                    "a",
                    None,
                    "m0",
                    2,
                    vec![Dot {
                        agent: "m0".to_string(),
                        counter: 1,
                    }],
                )],
            },
            &Overlay {
                kind: OverlayKind::Merged,
                agents: vec!["m0".to_string()],
                ops: vec![make_op(
                    OpKind::GsetAdd,
                    "a",
                    Some("1".to_string()),
                    "m0",
                    1,
                    Vec::new(),
                )],
            },
            false,
        )
        .expect_err("observed-dot validity before caps");
        assert!(
            observed_before_cap.message.contains("observed dot"),
            "{}",
            observed_before_cap.message
        );
        assert!(!observed_before_cap.message.contains("merged-cap"));

        // Union one over the merged agents cap.
        let left_agents: Vec<String> = (0..2048).map(|i| format!("m{i}")).collect();
        let right_agents: Vec<String> = (1..=2048).map(|i| format!("m{i}")).collect();
        let diag = merge_overlays(
            &Overlay {
                kind: OverlayKind::Merged,
                agents: left_agents,
                ops: Vec::new(),
            },
            &Overlay {
                kind: OverlayKind::Merged,
                agents: right_agents,
                ops: Vec::new(),
            },
            false,
        )
        .expect_err("merged agents cap");
        assert!(diag.message.contains("merged-cap"), "{}", diag.message);

        // Union one over the merged operations cap.
        let left_ops: Vec<OverlayOp> = (1..=100_000i64)
            .map(|c| {
                make_op(
                    OpKind::MapPut,
                    "p",
                    Some("1".to_string()),
                    "a",
                    c,
                    Vec::new(),
                )
            })
            .collect();
        let right_ops: Vec<OverlayOp> = (2..=100_001i64)
            .map(|c| {
                make_op(
                    OpKind::MapPut,
                    "p",
                    Some("1".to_string()),
                    "a",
                    c,
                    Vec::new(),
                )
            })
            .collect();
        let diag = merge_overlays(
            &Overlay {
                kind: OverlayKind::Merged,
                agents: vec!["a".to_string()],
                ops: left_ops,
            },
            &Overlay {
                kind: OverlayKind::Merged,
                agents: vec!["a".to_string()],
                ops: right_ops,
            },
            false,
        )
        .expect_err("merged operations cap");
        assert!(diag.message.contains("merged-cap"), "{}", diag.message);

        // Union one over the merged observed cap (2,000,064 pairs).
        let left_removes: Vec<OverlayOp> = (1..=15_625i64)
            .map(|c| make_op(OpKind::MapRemove, "q", None, "a", c, observed_dots.clone()))
            .collect();
        let right_removes: Vec<OverlayOp> = (15_626..=31_251i64)
            .map(|c| make_op(OpKind::MapRemove, "q", None, "a", c, observed_dots.clone()))
            .collect();
        let diag = merge_overlays(
            &Overlay {
                kind: OverlayKind::Merged,
                agents: vec!["a".to_string()],
                ops: left_removes,
            },
            &Overlay {
                kind: OverlayKind::Merged,
                agents: vec!["a".to_string()],
                ops: right_removes,
            },
            false,
        )
        .expect_err("merged observed cap");
        assert!(diag.message.contains("merged-cap"), "{}", diag.message);
    }

    fn make_op(
        kind: OpKind,
        path: &str,
        value_source: Option<String>,
        agent: &str,
        counter: i64,
        observed: Vec<Dot>,
    ) -> OverlayOp {
        OverlayOp {
            kind,
            path: path.to_string(),
            value: None,
            value_source,
            contains_secret_locator: false,
            agent: agent.to_string(),
            counter,
            observed,
            span: None,
            file: None,
        }
    }

    fn synthetic_observed_module(remove_count: usize) -> Module {
        let mut arena: Vec<Node> = Vec::new();
        macro_rules! add {
            ($node:expr) => {{
                let id = NodeId(arena.len() as u32);
                arena.push($node);
                id
            }};
        }
        let lit_version = add!(Node::Literal(Value::Int(1)));
        let lit_kind = add!(Node::Literal(Value::String("authored".into())));
        let lit_map_remove = add!(Node::Literal(Value::String("map_remove".into())));
        let lit_path = add!(Node::Literal(Value::String("a".into())));
        let lit_agent_a0 = add!(Node::Literal(Value::String("a0".into())));
        let lit_obs_agent = add!(Node::Literal(Value::String("o".into())));
        let mut dot_ids = Vec::new();
        for counter in 1..=64i64 {
            let lit_counter = add!(Node::Literal(Value::Int(counter)));
            let mut fields = indexmap::IndexMap::new();
            fields.insert("agent".to_string(), lit_obs_agent);
            fields.insert("counter".to_string(), lit_counter);
            dot_ids.push(add!(Node::Table { fields }));
        }
        let observed_array = add!(Node::Array { elements: dot_ids });
        let mut op_ids = Vec::with_capacity(remove_count);
        for index in 0..remove_count {
            let lit_counter = add!(Node::Literal(Value::Int(index as i64 + 1)));
            let mut fields = indexmap::IndexMap::new();
            fields.insert("kind".to_string(), lit_map_remove);
            fields.insert("path".to_string(), lit_path);
            fields.insert("agent".to_string(), lit_agent_a0);
            fields.insert("counter".to_string(), lit_counter);
            fields.insert("observed".to_string(), observed_array);
            op_ids.push(add!(Node::Table { fields }));
        }
        let operations_array = add!(Node::Array { elements: op_ids });
        let agents_array = add!(Node::Array {
            elements: vec![lit_agent_a0]
        });
        let mut root_fields = indexmap::IndexMap::new();
        root_fields.insert("overlay_version".to_string(), lit_version);
        root_fields.insert("overlay_kind".to_string(), lit_kind);
        root_fields.insert("agents".to_string(), agents_array);
        root_fields.insert("operations".to_string(), operations_array);
        let root = add!(Node::Table {
            fields: root_fields
        });
        Module {
            arena,
            bindings: HashMap::new(),
            graph: Default::default(),
            node_to_graph: HashMap::new(),
            root: Some(root),
            schemas: HashMap::new(),
            diagnostics: Vec::new(),
            source_name: "synthetic".into(),
            source_sha256: String::new(),
            source_text: String::new(),
            node_spans: HashMap::new(),
            node_files: HashMap::new(),
            healing: Vec::new(),
            trivia: Vec::new(),
            source_style: crate::ir::Style::Indent,
            includes: Vec::new(),
            include_pins: Vec::new(),
            include_resolutions: Vec::new(),
            include_sources: Default::default(),
            profiles: Default::default(),
            patches: Vec::new(),
            schema: None,
            annotations: HashMap::new(),
            schema_checks: HashMap::new(),
            check_nodes: Default::default(),
            merge_pending: HashMap::new(),
            repeated_tables: HashMap::new(),
            body_fields: HashMap::new(),
            replaced_paths: Default::default(),
            replaced_sources: Default::default(),
            depends_on: HashMap::new(),
            mode: crate::ir::Mode::Config,
            mode_marker: false,
            capabilities: Vec::new(),
            mixed_syntax: false,
            origins: HashMap::new(),
            parse_node_cap: 0,
            resolved_spellings: HashMap::new(),
        }
    }

    // 13
    #[test]
    fn crdt_renderer_escapes_and_refusals() {
        let mut tree = Tree::new();
        let escaped = tree.lit(Value::String("a\\b\"c\nd\re\tf\0g$h".to_string()));
        assert_eq!(
            tree.render(escaped).unwrap(),
            "\"a\\\\b\\\"c\\nd\\re\\tf\\0g\\$h\""
        );
        let dollar = tree.lit(Value::String("$1$".to_string()));
        assert_eq!(tree.render(dollar).unwrap(), "\"\\$1\\$\"");
        let unicode = tree.lit(Value::String("é😀/".to_string()));
        assert_eq!(tree.render(unicode).unwrap(), "\"é😀/\"");
        for bad in ["\u{1}", "\u{1f}", "\u{7f}"] {
            let id = tree.lit(Value::String(bad.to_string()));
            let err = tree.render(id).expect_err("control refusal");
            assert_eq!(err.condition, "non-source-value");
        }
        for good in ["\0", "\t", "\n", "\r"] {
            let id = tree.lit(Value::String(good.to_string()));
            assert!(tree.render(id).is_ok());
        }
        for non_finite in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let id = tree.lit(Value::Float(non_finite));
            assert_eq!(tree.render(id).unwrap_err().condition, "non-source-value");
        }
        let neg_zero = tree.lit(Value::Float(-0.0));
        assert_eq!(tree.render(neg_zero).unwrap(), "0.0");
        let blob = tree.lit(Value::Blob {
            hash: [0u8; 32],
            size: 0,
            tainted: false,
            media_type: "text/plain".into(),
            payload: None,
        });
        assert_eq!(tree.render(blob).unwrap_err().condition, "non-source-value");
        let secret_lit = tree.lit(Value::Secret(zeroize::Zeroizing::new("h".into())));
        assert_eq!(
            tree.render(secret_lit).unwrap_err().condition,
            "non-source-value"
        );
        let one = tree.int(1);
        let quantity = tree.add(Node::Quantity {
            value: one,
            unit: Unit::Bytes,
        });
        assert_eq!(
            tree.render(quantity).unwrap_err().condition,
            "non-source-value"
        );
        let five = tree.int(5);
        let seconds = tree.add(Node::Quantity {
            value: five,
            unit: Unit::Seconds,
        });
        assert_eq!(tree.render(seconds).unwrap(), "5000ms");
        let env_default = tree.int(1);
        let env = tree.add(Node::Env {
            name: "X".into(),
            default: Some(env_default),
        });
        assert_eq!(tree.render(env).unwrap_err().condition, "contextual-value");
        let one_key = tree.int(1);
        let bad_key = tree.table(&[("a b", one_key)]);
        assert_eq!(
            tree.render(bad_key).unwrap_err().condition,
            "non-source-value"
        );
        let one_kw = tree.int(1);
        let keyword_key = tree.table(&[("let", one_kw)]);
        assert_eq!(
            tree.render(keyword_key).unwrap_err().condition,
            "non-source-value"
        );
        // Non-closed variants refused by the exhaustive renderer.
        let inner = tree.int(1);
        let comp_source = tree.arr(vec![inner]);
        let non_closed = [
            tree.add(Node::Interpolate { parts: Vec::new() }),
            tree.add(Node::Comprehension {
                element: inner,
                binder: "x".into(),
                source: comp_source,
            }),
            tree.add(Node::ContentAddressed {
                media_type: inner,
                data: inner,
            }),
            tree.add(Node::Ref(inner)),
            tree.add(Node::ApplyConstraint {
                target: inner,
                constraint: Constraint::Odd,
            }),
            tree.add(Node::PatchDirective {
                op: crate::ir::PatchOp::Remove { path: "x".into() },
            }),
            tree.add(Node::SchemaField {
                field: crate::ir::SchemaField::bare(ActiveType::Int, None),
            }),
            tree.add(Node::SchemaTable {
                fields: Default::default(),
                closed: false,
                meta: crate::ir::SchemaMeta {
                    version: None,
                    min_reader: None,
                    min_writer: None,
                },
                contracts: Vec::new(),
            }),
            tree.add(Node::SchemaArray { element: inner }),
            tree.add(Node::Semantic {
                tag: crate::ir::SemanticTag::Prompt,
                inner,
            }),
            tree.add(Node::Match {
                path: Vec::new(),
                scrutinee: inner,
                arms: Vec::new(),
            }),
        ];
        for id in non_closed {
            assert_eq!(tree.render(id).unwrap_err().condition, "non-closed");
        }
        // Non-closed variants are refused at any depth, including a Match
        // nested in an array or table.
        let match_id = tree.add(Node::Match {
            path: Vec::new(),
            scrutinee: inner,
            arms: Vec::new(),
        });
        let nested_array = tree.arr(vec![match_id]);
        assert_eq!(
            tree.render(nested_array).unwrap_err().condition,
            "non-closed"
        );
        let nested_table = tree.table(&[("m", match_id)]);
        assert_eq!(
            tree.render(nested_table).unwrap_err().condition,
            "non-closed"
        );
        // Overlay shape renderer refusal naming (sorted order, left to
        // right within the value): two raw-control strings at paths b
        // then a; path a refuses first.
        let refusal = overlay_src(
            &["agent-a", "agent-b"],
            &[
                op_map_put("b", "\"x\u{1}\"", "agent-a", 1),
                op_map_put("a", "\"y\u{2}\"", "agent-b", 2),
            ],
        );
        let diag = shape_err(&refusal);
        assert_eq!(diag.code, "E058");
        assert!(diag.message.contains("path 'a'"), "{}", diag.message);
        assert!(diag.message.contains("agent-b"), "{}", diag.message);
        assert!(diag.message.contains("counter 2"), "{}", diag.message);
        assert!(
            diag.message.contains("non-source-value"),
            "{}",
            diag.message
        );
    }

    // 23
    #[test]
    fn crdt_canonical_grammar_bytes() {
        let mut tree = Tree::new();
        let a = tree.ident("a");
        let b = tree.ident("b");
        let c = tree.ident("c");
        let a_minus_b = tree.bin(BinOp::Sub, a, b);
        let left_nested = tree.bin(BinOp::Sub, a_minus_b, c);
        let b_minus_c = tree.bin(BinOp::Sub, b, c);
        let right_nested = tree.bin(BinOp::Sub, a, b_minus_c);
        let a_plus_b = tree.bin(BinOp::Add, a, b);
        let a_plus_b_plus_c = tree.bin(BinOp::Add, a_plus_b, c);
        let b_plus_c = tree.bin(BinOp::Add, b, c);
        let a_plus_b_plus_c_r = tree.bin(BinOp::Add, a, b_plus_c);
        let a_mul_b_plus_c = tree.bin(BinOp::Mul, a, b_plus_c);
        let a_plus_b_mul_c = tree.bin(BinOp::Mul, a_plus_b, c);
        let b_mul_c = tree.bin(BinOp::Mul, b, c);
        let a_plus_b_times_c = tree.bin(BinOp::Add, a, b_mul_c);
        let a_mul_b = tree.bin(BinOp::Mul, a, b);
        let a_times_b_plus_c = tree.bin(BinOp::Add, a_mul_b, c);
        let neg_a_plus_b = tree.un(UnOp::Neg, a_plus_b);
        let a_and_b = tree.bin(BinOp::And, a, b);
        let not_a_and_b = tree.un(UnOp::Not, a_and_b);
        let neg_a = tree.un(UnOp::Neg, a);
        let neg_a_plus_b_bare = tree.bin(BinOp::Add, neg_a, b);
        let neg_b = tree.un(UnOp::Neg, b);
        let a_times_neg_b = tree.bin(BinOp::Mul, a, neg_b);
        let neg_neg_a = tree.un(UnOp::Neg, neg_a);
        let not_a = tree.un(UnOp::Not, a);
        let not_not_a = tree.un(UnOp::Not, not_a);
        let fixtures: Vec<(NodeId, &str)> = vec![
            (left_nested, "a - b - c"),
            (right_nested, "a - (b - c)"),
            (a_plus_b_plus_c_r, "a + (b + c)"),
            (a_plus_b_plus_c, "a + b + c"),
            (a_mul_b_plus_c, "a * (b + c)"),
            (a_plus_b_mul_c, "(a + b) * c"),
            (a_plus_b_times_c, "a + b * c"),
            (a_times_b_plus_c, "a * b + c"),
            (neg_a_plus_b, "-(a + b)"),
            (not_a_and_b, "!(a && b)"),
            (neg_a_plus_b_bare, "-a + b"),
            (a_times_neg_b, "a * -b"),
            (neg_neg_a, "-(-a)"),
            (not_not_a, "!(!a)"),
        ];
        for (id, expected) in fixtures {
            let rendered = tree.render(id).unwrap();
            assert_eq!(rendered, expected);
            assert_eq!(round_trip_expr(expected), expected, "re-parse {expected}");
        }
        // Int(i64::MIN) forms at root, array, table, operand positions.
        let min = tree.int(i64::MIN);
        assert_eq!(tree.render(min).unwrap(), "-9223372036854775807 - 1");
        let min_arr = tree.arr(vec![min]);
        assert_eq!(tree.render(min_arr).unwrap(), "[-9223372036854775807 - 1]");
        let min_table = tree.table(&[("v", min)]);
        assert_eq!(
            tree.render(min_table).unwrap(),
            "{ v = -9223372036854775807 - 1 }"
        );
        let zero = tree.int(0);
        let min_rhs = tree.bin(BinOp::Add, zero, min);
        assert_eq!(
            tree.render(min_rhs).unwrap(),
            "0 + (-9223372036854775807 - 1)"
        );
        let min_lhs = tree.bin(BinOp::Add, min, zero);
        assert_eq!(
            tree.render(min_lhs).unwrap(),
            "(-9223372036854775807 - 1) + 0"
        );
        let neg_min = tree.un(UnOp::Neg, min);
        assert_eq!(tree.render(neg_min).unwrap(), "-(-9223372036854775807 - 1)");
        let eq_min = tree.bin(BinOp::Eq, min, min);
        assert_eq!(
            tree.render(eq_min).unwrap(),
            "(-9223372036854775807 - 1) == (-9223372036854775807 - 1)"
        );
        // Table/array canonical spacing and key sorting.
        let two_t = tree.int(2);
        let one_t = tree.int(1);
        let t = tree.table(&[("b", two_t), ("a", one_t)]);
        assert_eq!(tree.render(t).unwrap(), "{ a = 1, b = 2 }");
        let empty_table = tree.table(&[]);
        assert_eq!(tree.render(empty_table).unwrap(), "{}");
        let empty_array = tree.arr(vec![]);
        assert_eq!(tree.render(empty_array).unwrap(), "[]");
        // Ident direct-fixture classification.
        let x1 = tree.ident("x_1");
        assert_eq!(tree.render(x1).unwrap(), "x_1");
        for bad in ["let", "a b", "1a", "", "true", "a.b", "é"] {
            let id = tree.ident(bad);
            let err = tree.render(id).expect_err("ident refusal");
            assert_eq!(err.condition, "non-closed", "ident {bad:?}");
        }
        // Path grammar: canonical indices only, u32::MAX bound, segment cap.
        for bad in [
            "",
            "a.",
            ".a",
            "a..b",
            "a[01]",
            "a[+1]",
            "a[]",
            "a[-1]",
            "a[4294967296]",
            "a[99999999999999999999]",
            "1a",
            "a-b",
            "a.*",
            "a.\"b\"",
            "a[0",
            "a[0]]",
            "a.[0]",
            "a[1]b",
            "a[ 0]",
            "a[0 ].b",
        ] {
            assert!(
                parse_overlay_path(bad).is_err(),
                "path {bad:?} must be refused"
            );
            if bad.contains('"') || bad.contains('\\') {
                continue;
            }
            let src = overlay_src(&["agent-a"], &[op_map_put(bad, "1", "agent-a", 1)]);
            let diag = shape_err(&src);
            assert_eq_code(&diag, "E058");
            assert!(
                diag.message.contains("path-grammar"),
                "{bad:?}: {}",
                diag.message
            );
        }
        for good in [
            "a",
            "_a",
            "a_1",
            "a[0]",
            "a[0][1]",
            "a[4294967295]",
            "a.b",
            "a[0].b[1]",
        ] {
            let segments =
                parse_overlay_path(good).unwrap_or_else(|error| panic!("{good:?}: {error}"));
            assert!(!segments.is_empty());
            let src = overlay_src(&["agent-a"], &[op_map_put(good, "1", "agent-a", 1)]);
            let parsed = parse_overlay(&src);
            assert_eq!(parsed.overlay.ops[0].path, good);
        }
        let mut path_256 = String::from("a");
        for _ in 1..256 {
            path_256.push_str(".a");
        }
        assert!(parse_overlay_path(&path_256).is_ok());
        let ok_src = overlay_src(&["agent-a"], &[op_map_put(&path_256, "1", "agent-a", 1)]);
        assert_eq!(parse_overlay(&ok_src).overlay.ops.len(), 1);
        let path_257 = format!("{path_256}.a");
        assert!(parse_overlay_path(&path_257).is_err());
        let bad_src = overlay_src(&["agent-a"], &[op_map_put(&path_257, "1", "agent-a", 1)]);
        assert!(shape_err(&bad_src).message.contains("256 segments"));
        // Result and report byte fixtures: control, unicode, float,
        // duration, blob, secret through the canonical JSON writer.
        let base = parse("x = 1\n", "base.active").expect("base");
        let profile = SecretProfile::analyze_with_profile(&base, None);
        let mut value = Value::Table(Default::default());
        if let Value::Table(map) = &mut value {
            map.insert(
                "ctrl".into(),
                Value::String("a\u{1}b\n\r\t\"\\/$é😀\u{7f}".into()),
            );
            map.insert("float".into(), Value::Float(1.5));
            map.insert("negzero".into(), Value::Float(-0.0));
            map.insert("duration".into(), Value::DurationMs(5000));
            map.insert(
                "blob".into(),
                Value::Blob {
                    hash: [0u8; 32],
                    size: 0,
                    tainted: false,
                    media_type: "text/plain".into(),
                    payload: None,
                },
            );
            map.insert(
                "secret".into(),
                Value::Secret(zeroize::Zeroizing::new("h".into())),
            );
        }
        let redacted = redact_value(&profile, &value);
        let json = canonical_json(&value_to_json(redacted.as_value()));
        let expected_json = concat!(
            "{\"blob\":{\"$active.blob\":{\"hash\":\"blake3:",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "\",\"media_type\":\"text/plain\",\"size\":0,\"tainted\":false}},",
            "\"ctrl\":\"a\\u0001b\\n\\r\\t\\\"\\\\/$é😀\u{7f}\",",
            "\"duration\":{\"$active.duration\":{\"ms\":5000}},",
            "\"float\":1.5,\"negzero\":0.0,\"secret\":\"***SECRET***\"}"
        );
        assert_eq!(json, expected_json);
        // 0151 canonical bytes are the grammar's proof.
        let a_src = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-a"]
operations = [
  { kind = "map_put", path = "cfg.a", value = 1, agent = "agent-a", counter = 1 },
  { kind = "lww_set", path = "cfg.b", value = "x", agent = "agent-a", counter = 2 }
]
"#;
        let b_src = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-b"]
operations = [
  { kind = "map_put", path = "cfg.a", value = 2, agent = "agent-b", counter = 2 },
  { kind = "gset_add", path = "tags", value = "blue", agent = "agent-b", counter = 3 }
]
"#;
        let c_src = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-c"]
operations = [
  { kind = "map_remove", path = "cfg.a", agent = "agent-c", counter = 1,
    observed = [{ agent = "agent-a", counter = 1 }] }
]
"#;
        let ab = parsed_overlay_source(&merge_sources(a_src, b_src).unwrap());
        let merged = merge_overlays(&ab, &parse_overlay(c_src).overlay, false).unwrap();
        let bytes = render_overlay_source(&merged).unwrap();
        assert!(bytes.ends_with("]\n"));
        assert_eq!(bytes.matches("  { kind = ").count(), 5);
    }

    // 24
    #[test]
    fn crdt_canonical_float_examples_byte_exact() {
        let mut tree = Tree::new();
        let cases: [(f64, &str); 7] = [
            (0.0, "0.0"),
            (-0.0, "0.0"),
            (1.0, "1.0"),
            (-2.5, "-2.5"),
            (0.1, "0.1"),
            (1e20, "100000000000000000000.0"),
            (1e-7, "0.0000001"),
        ];
        for (value, expected) in cases {
            let id = tree.lit(Value::Float(value));
            assert_eq!(tree.render(id).unwrap(), expected);
            assert_eq!(
                canonical_evaluated_scalar_source(&Value::Float(value)).unwrap(),
                expected
            );
        }
        for extreme in [f64::MAX, f64::MIN_POSITIVE, 5e-324] {
            let id = tree.lit(Value::Float(extreme));
            let rendered = tree.render(id).unwrap();
            let reparsed: f64 = rendered.parse().expect("rust parse rendered float");
            assert_eq!(reparsed.to_bits(), extreme.to_bits());
        }
    }

    // 25
    #[test]
    fn crdt_float_parser_extremes_correctly_rounded() {
        let cases: [(&str, &str); 13] = [
        ("f64::MAX", "179769313486231570000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000.0"),
        ("f64::MIN_POSITIVE", "0.000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000022250738585072014"),
        ("smallest_subnormal", "0.000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000005"),
        ("1e20", "100000000000000000000.0"),
        ("1e-7", "0.0000001"),
        ("max_subnormal", "0.00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000002225073858507201"),
        ("tie_1_next_even_down", "1.00000000000000011102230246251565404236316680908203125"),
        ("tie_1_next_plus_eps", "1.00000000000000011102230246251565404236316680908203125000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"),
        ("tie_1_next_minus_eps", "1.0000000000000001110223024625156540423631668090820312499999999999999999999999999999999999999999999999999999999999999999999999999999999999999999"),
        ("tie_next_next_even_up", "1.00000000000000033306690738754696212708950042724609375"),
        ("2pow53_plus_1", "9007199254740993.0"),
        ("near_2pow53_even", "9007199254740992.0"),
        ("famous_php_hang", "0.000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000022250738585072011"),
        ];
        for (label, spelling) in cases {
            let src = format!("v = {spelling}\n");
            let module = parse(&src, "float.active").unwrap_or_else(|diags| {
                panic!(
                    "{label}: parse error {:?}",
                    diags.iter().map(|d| d.code.clone()).collect::<Vec<_>>()
                )
            });
            assert!(module.diagnostics.is_empty(), "{label}: diagnostics");
            let mut got = None;
            for node in &module.arena {
                if let Node::Literal(Value::Float(f)) = node {
                    got = Some(*f);
                    break;
                }
            }
            let parsed = got.unwrap_or_else(|| panic!("{label}: no float node"));
            let rust: f64 = spelling.parse().expect("rust parse");
            assert_eq!(
                parsed.to_bits(),
                rust.to_bits(),
                "{label}: bits {:016x} != {:016x}",
                parsed.to_bits(),
                rust.to_bits()
            );
        }
    }

    // 26
    #[test]
    fn canonical_int_min_round_trips_and_gset_dedups() {
        // Renderer bytes for the minimum integer forms and re-parse.
        let mut tree = Tree::new();
        let min = tree.int(i64::MIN);
        let zero = tree.int(0);
        let forms = [
            (
                tree.bin(BinOp::Add, zero, min),
                "0 + (-9223372036854775807 - 1)",
            ),
            (
                tree.bin(BinOp::Add, min, zero),
                "(-9223372036854775807 - 1) + 0",
            ),
            (
                tree.bin(BinOp::Eq, min, min),
                "(-9223372036854775807 - 1) == (-9223372036854775807 - 1)",
            ),
            (tree.un(UnOp::Neg, min), "-(-9223372036854775807 - 1)"),
            (tree.arr(vec![min]), "[-9223372036854775807 - 1]"),
            (
                tree.table(&[("v", min)]),
                "{ v = -9223372036854775807 - 1 }",
            ),
        ];
        for (id, expected) in forms {
            assert_eq!(tree.render(id).unwrap(), expected);
        }
        // Re-parse and evaluate the non-overflowing operand forms.
        for (src, expected) in [
            ("v = -9223372036854775807 - 1\n", i64::MIN),
            ("v = 0 + (-9223372036854775807 - 1)\n", i64::MIN),
            ("v = (-9223372036854775807 - 1) + 0\n", i64::MIN),
            ("v = [-9223372036854775807 - 1]\n", i64::MIN),
        ] {
            let module = parse(src, "min.active").expect("parse min form");
            assert!(module.diagnostics.is_empty());
            let engine = crate::eval::Engine::strict();
            let (value, diagnostics) = engine.evaluate(&module).expect("eval min form");
            assert!(diagnostics.is_empty());
            let found = match value {
                Value::Int(n) => n,
                Value::Table(map) => match map.get("v") {
                    Some(Value::Int(n)) => *n,
                    Some(Value::Array(items)) => match items.first() {
                        Some(Value::Int(n)) => *n,
                        other => panic!("unexpected {other:?}"),
                    },
                    other => panic!("unexpected {other:?}"),
                },
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(found, expected);
        }
        // The Unary operand is a parse-tree pin only; its evaluation
        // overflows with the live arithmetic diagnostic.
        let unary_src = "v = -(-9223372036854775807 - 1)\n";
        let module = parse(unary_src, "min-unary.active").expect("parse unary min");
        let v_id = match module.get(module.root.unwrap()) {
            Some(Node::Table { fields }) => *fields.get("v").unwrap(),
            _ => panic!("root"),
        };
        assert_eq!(
            canonical_value_source(&module.arena, v_id).unwrap(),
            "-(-9223372036854775807 - 1)"
        );
        let engine = crate::eval::Engine::strict();
        let (value, diagnostics) = engine
            .evaluate(&module)
            .expect("live evaluation saturates the unary operand");
        assert!(diagnostics.is_empty());
        match value {
            Value::Table(map) => match map.get("v") {
                Some(Value::Int(n)) => assert_eq!(*n, i64::MAX),
                other => panic!("unexpected {other:?}"),
            },
            other => panic!("unexpected {other:?}"),
        }
        // G-set dedup of base i64::MIN against the overlay expression.
        let overlay = overlay_src(
            &["agent-a"],
            &[op_gset("a", "-9223372036854775807 - 1", "agent-a", 1)],
        );
        let outcome = apply_sources(&overlay, "a = [-9223372036854775807 - 1]\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        let result = outcome.result.as_ref().unwrap();
        match result {
            Value::Table(map) => match map.get("a") {
                Some(Value::Array(items)) => {
                    assert_eq!(items.len(), 1);
                    assert!(matches!(items[0], Value::Int(i64::MIN)));
                }
                other => panic!("unexpected {other:?}"),
            },
            other => panic!("unexpected {other:?}"),
        }
    }

    // 14
    #[test]
    fn crdt_secret_locator_only() {
        // Both admitted spellings shape-validate and canonicalise.
        let both = overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "secret.env(\"DB_PASSWORD\")", "agent-a", 1),
                op_map_put("b", "secret(env.DB_USER)", "agent-a", 2),
                op_map_put("c", "secret(env.name)", "agent-a", 3),
                op_map_put("d", "secret.env(\"name\")", "agent-a", 4),
            ],
        );
        let parsed = parse_overlay(&both);
        let sources: Vec<&str> = parsed
            .overlay
            .ops
            .iter()
            .map(|op| op.value_source.as_deref().unwrap())
            .collect();
        assert_eq!(
            sources,
            vec![
                "secret.env(\"DB_PASSWORD\")",
                "secret.env(\"DB_USER\")",
                "secret.env(\"NAME\")",
                "secret.env(\"name\")"
            ]
        );
        // Same dot with the two spellings of the same NAME collapses.
        let left = overlay_src(
            &["agent-a"],
            &[op_map_put("a", "secret.env(\"PIN\")", "agent-a", 1)],
        );
        let right = overlay_src(
            &["agent-a"],
            &[op_map_put("a", "secret(env.PIN)", "agent-a", 1)],
        );
        let merged = merge_sources(&left, &right).expect("same payload");
        assert_eq!(merged.matches("kind = \"map_put\"").count(), 1);
        assert!(merged.contains("value = secret.env(\"PIN\")"));
        // Case-folded env.NAME spelling canonicalises to uppercase; the
        // string spelling keeps its exact case and is a different payload.
        let upper = overlay_src(
            &["agent-a"],
            &[op_map_put("a", "secret(env.pin)", "agent-a", 1)],
        );
        assert!(merge_sources(&upper, &left).is_ok());
        let exact = overlay_src(
            &["agent-a"],
            &[op_map_put("a", "secret.env(\"pin\")", "agent-a", 1)],
        );
        let diag = merge_sources(&exact, &left).expect_err("different locator");
        assert_eq!(diag.code, "E058");
        // Shape refusals: literal secret, defaulted env, non-Env locator,
        // nested secret, blob, identifier; losers included.
        for (value, needle) in [
            ("secret(\"hunter2\")", "secret-locator"),
            ("secret(env.NAME ?: \"fallback\")", "secret-locator"),
            ("secret(1)", "secret-locator"),
            ("secret(\"x\" + \"y\")", "secret-locator"),
            ("secret(secret(env.X))", "secret-locator"),
            ("secret(blob(\"text/plain\", \"x\"))", "secret-locator"),
            ("secret(some_ident)", "secret-locator"),
            ("env.X", "contextual-value"),
        ] {
            let src = overlay_src(&["agent-a"], &[op_map_put("a", value, "agent-a", 1)]);
            let diag = shape_err(&src);
            assert_eq!(diag.code, "E058");
            assert!(diag.message.contains(needle), "{value}: {}", diag.message);
            // A losing operation is still refused at shape.
            let losing = overlay_src(
                &["agent-a"],
                &[
                    op_map_put("a", value, "agent-a", 1),
                    op_map_put("a", "2", "agent-a", 2),
                ],
            );
            let diag = shape_err(&losing);
            assert_eq!(diag.code, "E058");
            assert!(
                diag.message.contains(needle),
                "{value} loser: {}",
                diag.message
            );
        }
        // secret.env(<non-string-literal>) keeps the live E003 parse code.
        let non_literal = overlay_src(
            &["agent-a"],
            &[op_map_put("a", "secret.env(1 + 1)", "agent-a", 1)],
        );
        let codes = parse_err_codes(&non_literal);
        assert!(codes.iter().any(|code| code == "E003"), "{codes:?}");
        assert!(!codes.iter().any(|code| code == "E058"), "{codes:?}");
        // Secret gset is E058 on both sides.
        let overlay = overlay_src(
            &["agent-a"],
            &[op_gset("a", "secret.env(\"LP33_SEC_G\")", "agent-a", 1)],
        );
        let outcome = apply_sources(&overlay, "a = []\n");
        assert_eq!(outcome_error_code(&outcome), "E058");
        assert!(
            outcome_error_message(&outcome).contains("secret-gset"),
            "{}",
            outcome_error_message(&outcome)
        );
        let overlay = overlay_src(&["agent-a"], &[op_gset("a", "1", "agent-a", 1)]);
        let outcome = apply_sources(&overlay, "a = [secret(\"h\")]\n");
        assert_eq!(outcome_error_code(&outcome), "E058");
        assert!(
            outcome_error_message(&outcome).contains("secret-gset"),
            "{}",
            outcome_error_message(&outcome)
        );
        // Apply resolves the locator from the process env and redacts.
        std::env::set_var("LP33_SECRET_LOC", "s3cret-value");
        let overlay = overlay_src(
            &["agent-a"],
            &[op_map_put(
                "a",
                "secret.env(\"LP33_SECRET_LOC\")",
                "agent-a",
                1,
            )],
        );
        let outcome = apply_sources(&overlay, "x = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":\"***SECRET***\",\"x\":0}");
        // Missing variable yields the empty Secret, marker only, no diag.
        std::env::remove_var("LP33_SECRET_LOC");
        let outcome = apply_sources(&overlay, "x = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert!(outcome.diagnostics.is_empty());
        assert_eq!(outcome_json(&outcome), "{\"a\":\"***SECRET***\",\"x\":0}");
        // Reached locator without read-secrets is E049; no secret read.
        std::env::set_var("LP33_SECRET_LOC", "planted");
        let mut caps = CapabilitySet::all();
        caps.remove(crate::authority::Capability::ReadSecrets);
        let outcome = apply_with_caps(&overlay, "x = 0\n", caps);
        assert_eq!(outcome_error_code(&outcome), "E049");
        std::env::remove_var("LP33_SECRET_LOC");
    }

    // 21
    #[test]
    fn crdt_scalar_shape_two_layers() {
        // Layer (i): lww_set/gset_add table or array literal E058, even
        // as a loser.
        for kind in ["lww_set", "gset_add"] {
            for value in ["{ a = 1 }", "[1, 2]"] {
                let op = format!(
                    "{{ kind = \"{kind}\", path = \"a\", value = {value}, agent = \"agent-a\", counter = 1 }}"
                );
                let src = overlay_src(&["agent-a"], std::slice::from_ref(&op));
                let diag = shape_err(&src);
                assert_eq!(diag.code, "E058");
                assert!(diag.message.contains("scalar-shape"), "{}", diag.message);
                let loser = overlay_src(
                    &["agent-a"],
                    &[
                        op,
                        format!(
                            "{{ kind = \"{kind}\", path = \"a\", value = 2, agent = \"agent-a\", counter = 2 }}"
                        ),
                    ],
                );
                let diag = shape_err(&loser);
                assert!(diag.message.contains("scalar-shape"), "{}", diag.message);
            }
        }
        // map_put has no scalar restriction; secret locator is a
        // scalar-shaped operand at any depth.
        let ok = overlay_src(
            &["agent-a"],
            &[
                op_map_put(
                    "t",
                    "{ inner = secret.env(\"PIN\") == \"ab\", list = [1, 2] }",
                    "agent-a",
                    1,
                ),
                op_lww("a", "secret.env(\"PIN\") == \"ab\"", "agent-a", 2),
                op_gset("tags", "secret.env(\"PIN\") == \"ab\"", "agent-a", 3),
            ],
        );
        let parsed = parse_overlay(&ok);
        assert_eq!(parsed.overlay.ops.len(), 3);
        // Duplicate key in a closed table value is W011 healing and shape
        // E058 (never last-wins).
        let dup = overlay_src(
            &["agent-a"],
            &[op_map_put("a", "{ a = 1, a = 2 }", "agent-a", 1)],
        );
        let diag = shape_err(&dup);
        assert_eq_code(&diag, "E058");
        assert!(diag.message.contains("W011"), "{}", diag.message);
        // The same duplicate-key refusal applies at any depth: nested in a
        // table and nested in an array.
        for value in ["{ t = { a = 1, a = 2 } }", "[{ a = 1, a = 2 }]"] {
            let nested = overlay_src(&["agent-a"], &[op_map_put("a", value, "agent-a", 1)]);
            let diag = shape_err(&nested);
            assert_eq_code(&diag, "E058");
            assert!(diag.message.contains("W011"), "{value}: {}", diag.message);
        }
        // Flood sub-case: over 1024 healing diagnostics before a duplicate
        // key; the W014 truncation notice is shape E058, never last-wins.
        let mut flood_fields: Vec<String> = (0..1100).map(|i| format!("k{i} = {i}")).collect();
        flood_fields.push("k0 = 99".into());
        let flood_value = format!("{{ {} }}", flood_fields.join(" "));
        let flood = overlay_src(&["agent-a"], &[op_map_put("a", &flood_value, "agent-a", 1)]);
        let diag = shape_err(&flood);
        assert_eq!(diag.code, "E058");
        assert!(
            diag.message.contains("W011") || diag.message.contains("W014"),
            "{}",
            diag.message
        );
        // W014-only overlay with no duplicate key likewise refuses E058.
        let mut only_fields: Vec<String> = (0..1100).map(|i| format!("k{i} = {i}")).collect();
        only_fields.truncate(1100);
        let only_value = format!("{{ {} }}", only_fields.join(" "));
        let only = overlay_src(&["agent-a"], &[op_map_put("a", &only_value, "agent-a", 1)]);
        let diag = shape_err(&only);
        assert_eq!(diag.code, "E058");
        assert!(diag.message.contains("W014"), "{}", diag.message);

        // Closed root: no other root statement of any kind (let, profile,
        // schema, check block, @patch, include is E015 at parse).
        let body = "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = []\n";
        for (prefix, needle) in [
            ("let x = 1\n", "extra root statement `let`"),
            (
                "profile \"p\" { x = 1 }\n",
                "extra root statement `profile`",
            ),
            ("schema = { a = Int }\n", "schema or check block"),
            (
                "schema { port = Int check { ok = port > 0 } }\n",
                "schema or check block",
            ),
            ("check { ok = a > 0 }\n", "extra root field `check`"),
            ("@patch(\"a\", 1)\n", "patch directive"),
        ] {
            let src = format!("{prefix}{body}");
            let diag = shape_err(&src);
            assert_eq_code(&diag, "E058");
            assert!(
                diag.message.contains(needle),
                "{prefix:?}: {}",
                diag.message
            );
        }
        let include_src = format!("include \"missing.active\"\n{body}");
        match parse_and_validate_overlay(&include_src, "test.active", parse_opts()) {
            Err(OverlaySourceError::Parse(diags)) => {
                assert!(diags.iter().any(|d| d.code == "E015"), "{diags:?}");
            }
            other => panic!("include must be parse E015, got ok={}", other.is_ok()),
        }
        // Metadata is literal only and operation fields are closed.
        for (src, needle) in [
            (
                "overlay_version = 2\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = []\n",
                "overlay_version",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"other\"\nagents = [\"agent-a\"]\noperations = []\n",
                "overlay_kind",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = []\noperations = []\n",
                "agents",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"\"]\noperations = []\n",
                "agents entries must be non-empty",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [1]\noperations = []\n",
                "agents entries must be string literals",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"bogus\", path = \"a\", agent = \"agent-a\", counter = 1 }\n]\n",
                "unknown operation kind",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"map_put\", path = \"a\", value = 1, agent = \"agent-b\", counter = 1 }\n]\n",
                "not in `agents`",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"map_put\", path = \"a\", value = 1, agent = \"agent-a\", counter = 0 }\n]\n",
                "counter",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"map_put\", path = \"a\", value = 1, agent = \"agent-a\", counter = 1, extra = 2 }\n]\n",
                "extra field `extra`",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"map_remove\", path = \"a\", agent = \"agent-a\", counter = 1, observed = [] }\n]\n",
                "observed",
            ),
            (
                "overlay_version = 1\noverlay_kind = \"authored\"\nagents = [\"agent-a\"]\noperations = [\n  { kind = \"map_remove\", path = \"a\", agent = \"agent-a\", counter = 1, observed = [{ agent = \"\", counter = 1 }] }\n]\n",
                "observed `agent` must be non-empty",
            ),
        ] {
            let diag = shape_err(src);
            assert_eq_code(&diag, "E058");
            assert!(
                diag.message.contains(needle),
                "needle {needle:?}: {}",
                diag.message
            );
        }
        // map_put accepts array values (no scalar restriction).
        let array_put = overlay_src(&["agent-a"], &[op_map_put("a", "[1]", "agent-a", 1)]);
        assert_eq!(parse_overlay(&array_put).overlay.ops.len(), 1);
    }

    // 15
    #[test]
    fn crdt_apply_post_schema_validation() {
        // All four kinds at schema/schema.x/schema[0] are shape E058.
        for path in ["schema", "schema.x", "schema[0]"] {
            for op in [
                op_map_put(path, "1", "agent-a", 1),
                op_lww(path, "1", "agent-a", 1),
                op_gset(path, "1", "agent-a", 1),
                op_remove(path, "agent-a", 1, &[("agent-z", 1)]),
            ] {
                let src = overlay_src(&["agent-a"], &[op]);
                let diag = shape_err(&src);
                assert_eq!(diag.code, "E058", "path {path}");
                assert!(
                    diag.message.contains("schema-path"),
                    "{path}: {}",
                    diag.message
                );
            }
        }
        // Nested x.schema is ordinary state and applies.
        let nested = overlay_src(&["agent-a"], &[op_map_put("x.schema", "1", "agent-a", 1)]);
        let outcome = apply_sources(&nested, "z = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"x\":{\"schema\":1},\"z\":0}");
        // Base schema a=Int with an overlay string at a still refuses
        // T002 despite a permissive schema key carried elsewhere.
        let overlay = overlay_src(
            &["agent-a"],
            &[
                op_lww("a", "\"bad\"", "agent-a", 1),
                op_map_put("other", "{ schema = 1 }", "agent-a", 2),
            ],
        );
        let outcome = apply_sources(&overlay, "schema = { a = Int }\na = 0\n");
        assert_eq!(outcome_error_code(&outcome), "T002");
        assert!(outcome.result.is_none());
        // A compatible overlay value passes against the base schema.
        let ok_overlay = overlay_src(&["agent-a"], &[op_lww("a", "2", "agent-a", 1)]);
        let outcome = apply_sources(&ok_overlay, "schema = { a = Int }\na = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":2}");
        // A base with no schema gets no invented post-apply validation.
        let outcome = apply_sources(&overlay, "a = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert!(outcome_json(&outcome).contains("\"other\""));
    }

    // 4
    #[test]
    fn crdt_add_wins_observed_remove() {
        let o152 = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-a"]
operations = [
  { kind = "map_put", path = "a", value = 1, agent = "agent-a", counter = 1 },
  { kind = "map_put", path = "a", value = 2, agent = "agent-a", counter = 2 },
  { kind = "map_remove", path = "a", agent = "agent-a", counter = 3, observed = [{ agent = "agent-a", counter = 1 }] }
]
"#;
        let outcome = apply_sources(o152, "a = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":2}");
        assert!(outcome.report.as_ref().unwrap().conflicts.is_empty());

        // FOLD row 12: map_put creates missing intermediate tables.
        let creates = overlay_src(&["agent-a"], &[op_map_put("a.b", "5", "agent-a", 1)]);
        let outcome = apply_sources(&creates, "z = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":{\"b\":5},\"z\":0}");

        // FOLD row 13: parent table + child put applies inside in pinned
        // apply order.
        let overlap = overlay_src(
            &["agent-a"],
            &[
                op_map_put("a.b", "2", "agent-a", 2),
                op_map_put("a", "{ x = 1 }", "agent-a", 1),
            ],
        );
        let outcome = apply_sources(&overlap, "z = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":{\"b\":2,\"x\":1},\"z\":0}");

        // Scalar winner parent + child put is E058.
        let scalar_parent = overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "1", "agent-a", 1),
                op_map_put("a.b", "2", "agent-a", 2),
            ],
        );
        let outcome = apply_sources(&scalar_parent, "z = 0\n");
        assert_eq!(outcome_error_code(&outcome), "E058");
        assert!(
            outcome_error_message(&outcome).contains("terminal/intermediate mismatch"),
            "{}",
            outcome_error_message(&outcome)
        );

        // A loser scalar parent does not block a child winner.
        let loser_parent = overlay_src(
            &["agent-a", "agent-b"],
            &[
                op_map_put("a", "1", "agent-a", 1),
                op_map_put("a", "{ x = 1 }", "agent-b", 2),
                op_map_put("a.b", "2", "agent-b", 3),
            ],
        );
        let outcome = apply_sources(&loser_parent, "z = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":{\"b\":2,\"x\":1},\"z\":0}");
        let report = outcome.report.as_ref().unwrap();
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].path, "a");
        assert_eq!(report.conflicts[0].discarded[0].agent, "agent-a");

        // A remove never deletes a base value.
        let remove_base = overlay_src(
            &["agent-a"],
            &[op_remove("a", "agent-a", 1, &[("agent-z", 9)])],
        );
        let outcome = apply_sources(&remove_base, "a = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":0}");
    }

    // 5
    #[test]
    fn crdt_lww_winner_and_loser_report() {
        let o153 = r#"overlay_version = 1
overlay_kind = "authored"
agents = ["agent-a"]
operations = [
  { kind = "map_put", path = "a", value = 1, agent = "agent-a", counter = 1 },
  { kind = "map_put", path = "a", value = 2, agent = "agent-a", counter = 2 }
]
"#;
        let outcome = apply_sources(o153, "a = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":2}");
        let report = outcome.report.as_ref().unwrap();
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].path, "a");
        assert_eq!(report.conflicts[0].discarded.len(), 1);
        let loser = &report.conflicts[0].discarded[0];
        assert_eq!(loser.agent, "agent-a");
        assert_eq!(loser.counter, 1);
        assert_eq!(loser.kind, OpKind::MapPut);
        assert_eq!(loser.value, "1");

        // Mixed kinds at one path: greatest (counter, agent) wins across
        // map_put and lww_set.
        let mixed = overlay_src(
            &["agent-a", "agent-b"],
            &[
                op_map_put("a", "1", "agent-b", 2),
                op_lww("a", "2", "agent-a", 3),
            ],
        );
        let outcome = apply_sources(&mixed, "a = 0\n");
        assert_eq!(outcome_json(&outcome), "{\"a\":2}");
        let report = outcome.report.as_ref().unwrap();
        assert_eq!(report.conflicts[0].discarded[0].kind, OpKind::MapPut);
        assert_eq!(report.conflicts[0].discarded[0].agent, "agent-b");
        // Equal counters: lexicographically greater agent wins.
        let tie = overlay_src(
            &["agent-a", "agent-b"],
            &[
                op_lww("a", "2", "agent-a", 2),
                op_map_put("a", "3", "agent-b", 2),
            ],
        );
        let outcome = apply_sources(&tie, "a = 0\n");
        assert_eq!(outcome_json(&outcome), "{\"a\":3}");
        let report = outcome.report.as_ref().unwrap();
        assert_eq!(report.conflicts[0].discarded[0].kind, OpKind::LwwSet);
        assert_eq!(report.conflicts[0].discarded[0].agent, "agent-a");

        // Mandatory apply-order sub-case: at one path a gset_add with the
        // smaller agent and counter still applies after the map_put winner
        // that creates its array (kind 0 before kind 2).
        let creates_array = overlay_src(
            &["agent-a", "agent-b"],
            &[
                op_map_put("a", "[]", "agent-b", 5),
                op_gset("a", "\"z\"", "agent-a", 1),
            ],
        );
        let outcome = apply_sources(&creates_array, "z = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":[\"z\"],\"z\":0}");

        // Mandatory apply-order sub-case: base a=[1], gset_add a=0 beside
        // map_put a[0]=9 applies the gset first (path a before a[0], kind
        // never consulted), yielding a=[9,1].
        let order = overlay_src(
            &["agent-a", "agent-b"],
            &[
                op_gset("a", "0", "agent-b", 5),
                op_map_put("a[0]", "9", "agent-a", 1),
            ],
        );
        let outcome = apply_sources(&order, "a = [1]\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":[9,1]}");

        // Report excludes tombstoned puts, gset_add, and map_remove.
        let excluded = overlay_src(
            &["agent-a"],
            &[
                op_map_put("a", "1", "agent-a", 1),
                op_map_put("a", "2", "agent-a", 2),
                op_gset("tags", "\"b\"", "agent-a", 3),
                op_remove("a", "agent-a", 4, &[("agent-a", 1)]),
            ],
        );
        let outcome = apply_sources(&excluded, "a = 0\ntags = []\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert!(outcome.report.as_ref().unwrap().conflicts.is_empty());

        // Loser ordering by (agent, counter), mixed kinds, sorted.
        let sorted_losers = overlay_src(
            &["agent-a", "agent-b", "agent-c", "agent-z"],
            &[
                op_map_put("p", "0", "agent-z", 9),
                op_lww("p", "1", "agent-c", 1),
                op_map_put("p", "2", "agent-b", 2),
                op_map_put("p", "3", "agent-a", 3),
            ],
        );
        let outcome = apply_sources(&sorted_losers, "z = 0\n");
        let report = outcome.report.as_ref().unwrap();
        let discarded = &report.conflicts[0].discarded;
        assert_eq!(
            discarded
                .iter()
                .map(|l| (l.agent.as_str(), l.counter, l.kind))
                .collect::<Vec<_>>(),
            vec![
                ("agent-a", 3, OpKind::MapPut),
                ("agent-b", 2, OpKind::MapPut),
                ("agent-c", 1, OpKind::LwwSet),
            ]
        );

        // Authored arithmetic is never folded in payload identity or the
        // conflict report: the loser's value is exactly "1 + 2".
        let unfolded = overlay_src(
            &["agent-a"],
            &[
                op_map_put("p", "1 + 2", "agent-a", 1),
                op_map_put("p", "9", "agent-a", 2),
            ],
        );
        let outcome = apply_sources(&unfolded, "p = 0\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"p\":9}");
        let report = outcome.report.as_ref().unwrap();
        assert_eq!(report.conflicts[0].discarded[0].value, "1 + 2");
    }

    // 6
    #[test]
    fn crdt_gset_sorted_dedup() {
        // Every accepted scalar row; bytewise (not numeric or kind) order.
        let accepted = overlay_src(
            &["agent-a"],
            &[
                op_gset("a", "false", "agent-a", 1),
                op_gset("a", "2", "agent-a", 2),
                op_gset("a", "2.5", "agent-a", 3),
                op_gset("a", "\"t\"", "agent-a", 4),
                op_gset("a", "3ms", "agent-a", 5),
            ],
        );
        let outcome = apply_sources(&accepted, "a = [null, true, 1, 1.5, \"s\", 2ms]\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(
            outcome_json(&outcome),
            "{\"a\":[\"s\",\"t\",1,1.5,2,2.5,{\"$active.duration\":{\"ms\":2}},{\"$active.duration\":{\"ms\":3}},false,null,true]}"
        );

        // Refused rows on the overlay side: secret gset.
        let overlay_secret = overlay_src(
            &["agent-a"],
            &[op_gset(
                "a",
                "secret.env(\"LP33_GSET_SECRET\")",
                "agent-a",
                1,
            )],
        );
        let outcome = apply_sources(&overlay_secret, "a = []\n");
        assert_eq!(outcome_error_code(&outcome), "E058");
        assert!(outcome_error_message(&outcome).contains("secret-gset"));

        // Refused rows on the base side, at the winner apply slot.
        let overlay_one = overlay_src(&["agent-a"], &[op_gset("a", "1", "agent-a", 1)]);
        for (base, needle) in [
            ("a = [[1]]\n", "non-scalar"),
            ("a = [{ x = 1 }]\n", "non-scalar"),
            ("a = [100/req/s]\n", "non-scalar"),
            ("a = [blob(\"text/plain\", \"x\")]\n", "non-scalar"),
            ("a = [secret(\"h\")]\n", "secret-gset"),
        ] {
            let outcome = apply_sources(&overlay_one, base);
            assert_eq!(outcome_error_code(&outcome), "E058", "base {base}");
            assert!(
                outcome_error_message(&outcome).contains(needle),
                "base {base}: {}",
                outcome_error_message(&outcome)
            );
        }

        // Four-way 1 / 1.0 / "1" / 1ms distinction.
        let four = overlay_src(
            &["agent-a"],
            &[
                op_gset("a", "1.0", "agent-a", 1),
                op_gset("a", "\"1\"", "agent-a", 2),
                op_gset("a", "1ms", "agent-a", 3),
            ],
        );
        let outcome = apply_sources(&four, "a = [1]\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(
            outcome_json(&outcome),
            "{\"a\":[\"1\",1,1.0,{\"$active.duration\":{\"ms\":1}}]}"
        );

        // Dedup by evaluated value: 1+2 vs 3, 5s vs 5000ms, -0.0 vs 0.0.
        let dedup = overlay_src(
            &["agent-a"],
            &[
                op_gset("a", "1 + 2", "agent-a", 1),
                op_gset("a", "5s", "agent-a", 2),
                op_gset("a", "-0.0", "agent-a", 3),
            ],
        );
        let outcome = apply_sources(&dedup, "a = [3, 5000ms, 0.0]\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(
            outcome_json(&outcome),
            "{\"a\":[0.0,3,{\"$active.duration\":{\"ms\":5000}}]}"
        );

        // Bytewise (not numeric) sort order.
        let bytewise = overlay_src(&["agent-a"], &[op_gset("a", "2", "agent-a", 1)]);
        let outcome = apply_sources(&bytewise, "a = [10]\n");
        assert_eq!(outcome_json(&outcome), "{\"a\":[10,2]}");

        // Control-carrying evaluated string is refused by the scalar
        // renderer (benign candidates only).
        let err = canonical_evaluated_scalar_source(&Value::String("a\u{1}b".into()))
            .expect_err("control string");
        assert_eq!(err.condition, "non-source-value");

        // Material-oracle arms: bases [null], [true], [false], [2] beside
        // the predicate produce byte-identical results across PIN values.
        let predicate = overlay_src(
            &["agent-a"],
            &[op_gset(
                "a",
                "secret.env(\"LP33_GSET_PRED\") == \"ab\"",
                "agent-a",
                1,
            )],
        );
        for (base, expected) in [
            ("a = [null]\n", "{\"a\":[null,\"***SECRET***\"]}"),
            ("a = [true]\n", "{\"a\":[true,\"***SECRET***\"]}"),
            ("a = [false]\n", "{\"a\":[false,\"***SECRET***\"]}"),
            ("a = [2]\n", "{\"a\":[2,\"***SECRET***\"]}"),
        ] {
            let mut outputs = Vec::new();
            for pin in ["ab", "xy"] {
                std::env::set_var("LP33_GSET_PRED", pin);
                let outcome = apply_sources(&predicate, base);
                assert!(
                    outcome.error.is_none(),
                    "{}",
                    outcome_error_message(&outcome)
                );
                outputs.push(outcome_json(&outcome));
            }
            std::env::remove_var("LP33_GSET_PRED");
            assert_eq!(outputs[0], outputs[1], "base {base}");
            assert_eq!(outputs[0], expected, "base {base}");
        }
    }

    // 7
    #[test]
    fn crdt_tombstone_path_scoped() {
        // Cross-path observed dot is E058 at merge in both orders and at
        // apply; an absent observed dot never tombstones another path.
        let put_b = overlay_src(&["agent-a"], &[op_map_put("b", "1", "agent-a", 1)]);
        let remove_a = overlay_src(
            &["agent-a"],
            &[op_remove("a", "agent-a", 2, &[("agent-a", 1)])],
        );
        for (x, y) in [(&put_b, &remove_a), (&remove_a, &put_b)] {
            let diag = merge_sources(x, y).expect_err("cross-path observed");
            assert_eq!(diag.code, "E058");
        }
        let both = overlay_src(
            &["agent-a"],
            &[
                op_map_put("b", "1", "agent-a", 1),
                op_remove("a", "agent-a", 2, &[("agent-a", 1)]),
            ],
        );
        let outcome = apply_sources(&both, "a = 0\nb = 0\n");
        assert_eq!(outcome_error_code(&outcome), "E058");
        // Own dot observed by the remove is E058.
        let own_dot = overlay_src(
            &["agent-a"],
            &[op_remove("a", "agent-a", 1, &[("agent-a", 1)])],
        );
        let diag = merge_sources(&own_dot, &own_dot).expect_err("own dot");
        assert_eq!(diag.code, "E058");
        // Absent dot scoped to its own remove path; base untouched.
        let absent = overlay_src(
            &["agent-a"],
            &[op_remove("a", "agent-a", 1, &[("agent-z", 9)])],
        );
        let outcome = apply_sources(&absent, "a = 1\nb = 2\n");
        assert!(
            outcome.error.is_none(),
            "{}",
            outcome_error_message(&outcome)
        );
        assert_eq!(outcome_json(&outcome), "{\"a\":1,\"b\":2}");

        let remove_only = |path: &str| {
            overlay_src(
                &["agent-a"],
                &[op_remove(path, "agent-a", 1, &[("agent-z", 9)])],
            )
        };
        let tombstoned_put = |path: &str| {
            overlay_src(
                &["agent-a"],
                &[
                    op_map_put(path, "1", "agent-a", 1),
                    op_remove(path, "agent-a", 2, &[("agent-a", 1)]),
                ],
            )
        };
        let ok = |overlay: &str, base: &str, expected: &str| {
            let outcome = apply_sources(overlay, base);
            assert!(
                outcome.error.is_none(),
                "expected ok for base {base}: {}",
                outcome_error_message(&outcome)
            );
            assert_eq!(outcome_json(&outcome), expected, "base {base}");
        };
        let err = |overlay: &str, base: &str| {
            let outcome = apply_sources(overlay, base);
            assert_eq!(
                outcome_error_code(&outcome),
                "E058",
                "expected E058 for base {base}"
            );
            assert!(
                outcome_error_message(&outcome).contains("remove-path"),
                "base {base}: {}",
                outcome_error_message(&outcome)
            );
        };

        // Present terminal forms apply without an overlay put.
        ok(&remove_only("a.b"), "a = { b = 1 }\n", "{\"a\":{\"b\":1}}");
        ok(&remove_only("a[0]"), "a = [1, 2]\n", "{\"a\":[1,2]}");
        ok(&remove_only("a"), "a = null\n", "{\"a\":null}");
        ok(&remove_only("a"), "a = {}\n", "{\"a\":{}}");

        // Absent arms: E058 without a put, applies with an exact-path put.
        for (path, base, expected) in [
            ("a.c", "a = { b = 1 }\n", "{\"a\":{\"b\":1}}"),
            ("a[2]", "a = [1, 2]\n", "{\"a\":[1,2]}"),
            ("a[3]", "a = [1, 2]\n", "{\"a\":[1,2]}"),
            ("a.b", "a = [1]\n", "{\"a\":[1]}"),
            ("a[0]", "a = { b = 1 }\n", "{\"a\":{\"b\":1}}"),
            ("a.b", "a = 1\n", "{\"a\":1}"),
        ] {
            err(&remove_only(path), base);
            ok(&tombstoned_put(path), base, expected);
        }

        // A gset_add alone at the path does not validate a remove.
        let gset_and_remove = overlay_src(
            &["agent-a"],
            &[
                op_gset("a", "1", "agent-a", 1),
                op_remove("a", "agent-a", 2, &[("agent-z", 9)]),
            ],
        );
        err(&gset_and_remove, "x = 0\n");
    }

    // 28
    #[test]
    fn crdt_aci_property_random_canonical() {
        // Fixed seed, recorded for replay: 0x4C50333341434931.
        const ACI_SEED: u64 = 0x4C50_3333_4143_4931;
        struct Rng(u64);
        impl Rng {
            fn next(&mut self) -> u64 {
                let mut x = self.0;
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                self.0 = x;
                x
            }
            fn pick(&mut self, n: usize) -> usize {
                (self.next() % n as u64) as usize
            }
        }
        const AGENTS: [&str; 3] = ["agent-a", "agent-b", "agent-c"];
        const PATHS: [&str; 8] = [
            "a", "a.b", "a[0]", "a[0].x", "tags", "cfg.a", "cfg.b", "x.y.z",
        ];
        const SCALARS: [&str; 9] = [
            "1", "2", "\"x\"", "true", "null", "5s", "1 + 2", "0.5", "2ms",
        ];
        const MAP_VALUES: [&str; 11] = [
            "1",
            "2",
            "\"x\"",
            "true",
            "null",
            "5s",
            "1 + 2",
            "0.5",
            "2ms",
            "{ a = 1, b = 2 }",
            "[1, 2]",
        ];

        #[derive(Clone)]
        struct GenOp {
            line: String,
            kind: OpKind,
            path: String,
            agent: String,
            counter: i64,
        }

        fn build_line(
            kind: OpKind,
            path: &str,
            value: Option<&str>,
            agent: &str,
            counter: i64,
            observed: &[Dot],
        ) -> String {
            let mut line = format!("{{ kind = \"{}\", path = \"{path}\"", kind.name());
            if let Some(value) = value {
                line.push_str(&format!(", value = {value}"));
            }
            line.push_str(&format!(", agent = \"{agent}\", counter = {counter}"));
            if kind == OpKind::MapRemove {
                let dots = observed
                    .iter()
                    .map(|dot| {
                        format!("{{ agent = \"{}\", counter = {} }}", dot.agent, dot.counter)
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                line.push_str(&format!(", observed = [{dots}]"));
            }
            line.push('}');
            line
        }

        fn union_stats(overlays: &[&Overlay]) -> (usize, usize, usize) {
            let mut agents: HashSet<String> = HashSet::new();
            let mut dots: HashSet<(String, i64)> = HashSet::new();
            let mut observed: HashSet<(String, i64, String, i64)> = HashSet::new();
            for overlay in overlays {
                for agent in &overlay.agents {
                    agents.insert(agent.clone());
                }
                for op in &overlay.ops {
                    dots.insert((op.agent.clone(), op.counter));
                    if op.kind == OpKind::MapRemove {
                        for dot in &op.observed {
                            observed.insert((
                                op.agent.clone(),
                                op.counter,
                                dot.agent.clone(),
                                dot.counter,
                            ));
                        }
                    }
                }
            }
            (agents.len(), dots.len(), observed.len())
        }

        let mut rng = Rng(ACI_SEED);
        for _iteration in 0..150 {
            let mut counters: HashMap<String, i64> = HashMap::new();
            let mut absent_counter = 0i64;
            let mut generated: Vec<GenOp> = Vec::new();
            let mut puts_at_path: HashMap<String, Vec<(String, i64)>> = HashMap::new();
            let mut sources: Vec<String> = Vec::new();
            for _overlay_index in 0..3 {
                let mut ops: Vec<String> = Vec::new();
                let mut used_dots: HashSet<(String, i64)> = HashSet::new();
                let mut used_agents: BTreeSet<String> = BTreeSet::new();
                let count = rng.pick(5);
                for _ in 0..count {
                    let copy_from = if !generated.is_empty() && rng.pick(4) == 0 {
                        let candidate = rng.pick(generated.len());
                        let op = &generated[candidate];
                        if !used_dots.contains(&(op.agent.clone(), op.counter)) {
                            Some(op.clone())
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let op = if let Some(op) = copy_from {
                        op
                    } else {
                        let agent = AGENTS[rng.pick(AGENTS.len())].to_string();
                        let counter = counters.entry(agent.clone()).or_insert(0);
                        *counter += 1;
                        let counter = *counter;
                        let kind = match rng.pick(4) {
                            0 => OpKind::MapPut,
                            1 => OpKind::LwwSet,
                            2 => OpKind::GsetAdd,
                            _ => OpKind::MapRemove,
                        };
                        let path = PATHS[rng.pick(PATHS.len())].to_string();
                        let mut observed = Vec::new();
                        let mut value = None;
                        match kind {
                            OpKind::MapRemove => {
                                let obs_count = 1 + rng.pick(2);
                                let mut seen: HashSet<(String, i64)> = HashSet::new();
                                for _ in 0..obs_count {
                                    let present =
                                        puts_at_path.get(&path).filter(|dots| !dots.is_empty());
                                    let dot = if let Some(dots) = present {
                                        if rng.pick(2) == 0 {
                                            let (a, c) = dots[rng.pick(dots.len())].clone();
                                            (a, c)
                                        } else {
                                            absent_counter += 1;
                                            let a = if rng.pick(2) == 0 {
                                                "absent-a".to_string()
                                            } else {
                                                "absent-b".to_string()
                                            };
                                            (a, absent_counter)
                                        }
                                    } else {
                                        absent_counter += 1;
                                        let a = if rng.pick(2) == 0 {
                                            "absent-a".to_string()
                                        } else {
                                            "absent-b".to_string()
                                        };
                                        (a, absent_counter)
                                    };
                                    if seen.insert(dot.clone()) {
                                        observed.push(Dot {
                                            agent: dot.0,
                                            counter: dot.1,
                                        });
                                    }
                                }
                                observed.sort();
                            }
                            OpKind::MapPut => {
                                value = Some(MAP_VALUES[rng.pick(MAP_VALUES.len())].to_string());
                            }
                            OpKind::LwwSet | OpKind::GsetAdd => {
                                value = Some(SCALARS[rng.pick(SCALARS.len())].to_string());
                            }
                        }
                        let line =
                            build_line(kind, &path, value.as_deref(), &agent, counter, &observed);
                        GenOp {
                            line,
                            kind,
                            path: path.clone(),
                            agent: agent.clone(),
                            counter,
                        }
                    };
                    if !used_dots.insert((op.agent.clone(), op.counter)) {
                        continue;
                    }
                    if matches!(op.kind, OpKind::MapPut | OpKind::LwwSet) {
                        puts_at_path
                            .entry(op.path.clone())
                            .or_default()
                            .push((op.agent.clone(), op.counter));
                    }
                    used_agents.insert(op.agent.clone());
                    ops.push(op.line.clone());
                    generated.push(op);
                }
                let agents: Vec<&str> = if used_agents.is_empty() {
                    vec!["agent-a"]
                } else {
                    used_agents.iter().map(String::as_str).collect()
                };
                let src = overlay_src(&agents, &ops);
                sources.push(src);
            }
            // Rendered canonically and re-parsed before merging.
            let mut overlays: Vec<Overlay> = Vec::new();
            let mut canonical: Vec<String> = Vec::new();
            for src in &sources {
                let parsed = parse_overlay(src);
                let bytes = render_overlay_source(&parsed.overlay).expect("render");
                let reparsed = parse_overlay(&bytes);
                assert_eq!(
                    render_overlay_source(&reparsed.overlay).expect("render again"),
                    bytes,
                    "canonical source must re-parse to itself"
                );
                canonical.push(bytes);
                overlays.push(reparsed.overlay);
            }
            // Caps hold for every input, pairwise intermediate, and the
            // three-way union by construction.
            for overlay in &overlays {
                assert!(overlay.ops.len() <= AUTHORED_MAX_OPS);
                assert!(overlay.agents.len() <= AUTHORED_MAX_AGENTS);
                for op in &overlay.ops {
                    assert!(op.observed.len() <= MAX_OBSERVED_PER_REMOVE);
                }
            }
            for pair in [
                union_stats(&[&overlays[0], &overlays[1]]),
                union_stats(&[&overlays[0], &overlays[2]]),
                union_stats(&[&overlays[1], &overlays[2]]),
                union_stats(&[&overlays[0], &overlays[1], &overlays[2]]),
            ] {
                assert!(pair.0 <= MERGED_MAX_AGENTS);
                assert!(pair.1 <= MERGED_MAX_OPS);
                assert!(pair.2 <= MERGED_MAX_OBSERVED);
            }
            // ACI laws.
            let merge_render = |left: &Overlay, right: &Overlay| {
                render_overlay_source(&merge_overlays(left, right, false).expect("merge"))
                    .expect("render")
            };
            let ab = merge_render(&overlays[0], &overlays[1]);
            let ba = merge_render(&overlays[1], &overlays[0]);
            assert_eq!(ab, ba, "commutativity");
            let ab_ov = merge_overlays(&overlays[0], &overlays[1], false).expect("ab");
            let bc_ov = merge_overlays(&overlays[1], &overlays[2], false).expect("bc");
            let left_assoc = merge_render(&ab_ov, &overlays[2]);
            let right_assoc = merge_render(&overlays[0], &bc_ov);
            assert_eq!(left_assoc, right_assoc, "associativity");
            let idem = render_overlay_source(
                &merge_overlays(&overlays[0], &overlays[0], true).expect("idempotent"),
            )
            .expect("render");
            assert_eq!(idem, canonical[0], "idempotence to canon");
            // Every permutation of the triple merges to the same bytes.
            let perms = [
                [0usize, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ];
            let mut perm_bytes: Vec<String> = Vec::new();
            for [x, y, z] in perms {
                let first = merge_overlays(&overlays[x], &overlays[y], false).expect("pair");
                perm_bytes.push(merge_render(&first, &overlays[z]));
            }
            assert!(perm_bytes.iter().all(|bytes| bytes == &perm_bytes[0]));
        }
        // Refusal symmetry: unmergeable pairs refuse E058 in both orders.
        let same_dot_a = overlay_src(&["agent-a"], &[op_map_put("a", "1", "agent-a", 1)]);
        let same_dot_b = overlay_src(&["agent-a"], &[op_map_put("a", "2", "agent-a", 1)]);
        let gset_a = overlay_src(&["agent-a"], &[op_gset("a", "1", "agent-a", 1)]);
        let remove_a = overlay_src(
            &["agent-a"],
            &[op_remove("a", "agent-a", 2, &[("agent-a", 1)])],
        );
        let put_a = overlay_src(&["agent-a"], &[op_map_put("a", "1", "agent-a", 1)]);
        let remove_b = overlay_src(
            &["agent-a"],
            &[op_remove("b", "agent-a", 2, &[("agent-a", 1)])],
        );
        for (x, y) in [
            (&same_dot_a, &same_dot_b),
            (&gset_a, &remove_a),
            (&put_a, &remove_b),
        ] {
            for (left, right) in [(x, y), (y, x)] {
                let diag = merge_sources(left, right).expect_err("unmergeable pair");
                assert_eq!(diag.code, "E058");
            }
        }
    }
}
