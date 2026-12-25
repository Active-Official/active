//! L-P58 `active-query/v1`: a bounded predicate language over the
//! evaluated value tree, its planner, reports, materialised views and
//! in-process memo.

use crate::authority::{Capability, CapabilitySet};
use crate::diag::Diagnostic;
use crate::eval::EvalError;
use crate::ir::Value;
use crate::receipt::{BudgetProfileName, ReportReceipt};
use crate::secret::PathSegment;

pub const MAX_QUERY_BYTES: usize = 65_536;
pub const MAX_NESTING: usize = 64;
pub const MAX_SEGMENTS: usize = 256;
pub const MAX_LIMIT: usize = 10_000;
pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_QUERY_WORK: u64 = 10_000_000;
pub const MAX_VIEW_CACHE_ENTRIES: usize = 128;
pub const MAX_VIEW_CACHE_ACCOUNTED_BYTES: usize = 16_777_216;

#[derive(Clone, PartialEq, Eq)]
pub struct Query {
    text: String,
    selector: Vec<SelectorSegment>,
    predicate: Option<Expr>,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum SelectorSegment {
    Key(String),
    Index(u32),
    Wildcard,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum RelSegment {
    Key(String),
    Index(u32),
}

#[derive(Clone, PartialEq, Eq)]
enum Operand {
    Value,
    Path(Vec<RelSegment>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    Lt,
    Le,
    Eq,
    Ne,
    Ge,
    Gt,
}

#[derive(Clone, PartialEq, Eq)]
enum Literal {
    Int(i64),
    FloatBits(u64),
    DurationMs(i64),
    String(String),
    Bool(bool),
    Null,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TypeTest {
    Secret,
    Env,
    Table,
    Array,
    String,
    Number,
    Bool,
    Null,
}

#[derive(Clone, PartialEq, Eq)]
enum Expr {
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Compare {
        operand: Operand,
        op: Op,
        literal: Literal,
    },
    Has(Vec<RelSegment>),
    Type(TypeTest),
}

impl std::fmt::Debug for Query {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Query")
            .field("text_len", &self.text.len())
            .field("selector_segments", &self.selector.len())
            .finish()
    }
}

impl Query {
    pub fn parse(text: &str) -> Result<Query, QueryError> {
        match Parser::new(text) {
            Ok(parser) => parser.parse(),
            Err(lexical) => {
                // The length bound is checked first and outranks every
                // other bound and parse error.
                if matches!(
                    &lexical,
                    QueryError::Parse { message, .. } if message == "query too long"
                ) {
                    return Err(lexical);
                }
                // A grammar or bound error at an earlier byte outranks a
                // later lexical error. Re-parse the prefix before the
                // lexical error; if it refuses earlier, that refusal wins.
                let QueryError::Parse { position, .. } = &lexical else {
                    return Err(lexical);
                };
                let position = *position;
                if position == 0 || !text.is_char_boundary(position) {
                    return Err(lexical);
                }
                if let Ok(prefix_parser) = Parser::new(&text[..position]) {
                    if let Err(earlier) = prefix_parser.parse() {
                        if let QueryError::Parse {
                            position: earlier_position,
                            ..
                        } = &earlier
                        {
                            if *earlier_position < position {
                                return Err(earlier);
                            }
                        }
                    }
                }
                Err(lexical)
            }
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_exact_selector(&self) -> bool {
        !self
            .selector
            .iter()
            .any(|segment| matches!(segment, SelectorSegment::Wildcard))
    }
}

pub enum QueryError {
    Parse {
        position: usize,
        message: String,
    },
    InvalidRequest {
        field: &'static str,
        message: String,
    },
    Sidecar {
        field: String,
        message: String,
    },
    SidecarDiagnostics(Vec<Diagnostic>),
    UnknownView,
    DocumentDiagnostics(Vec<Diagnostic>),
    Evaluation(EvalError),
    Comparison {
        path: String,
        message: String,
    },
    SecretOperand {
        path: String,
        unknown: bool,
    },
    PlannerRefusal {
        estimate: u64,
        query_work_limit: u64,
        query_resolve: u64,
        query_materialise: u64,
        receipt: Box<ReportReceipt>,
    },
    Budget {
        error: EvalError,
        receipt: Box<ReportReceipt>,
    },
    Authority {
        capability: Capability,
    },
}

impl std::fmt::Debug for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        fn codes(diagnostics: &[Diagnostic]) -> Vec<&str> {
            diagnostics.iter().map(|d| d.code.as_str()).collect()
        }
        match self {
            QueryError::Parse { .. } => f.write_str("QueryError::Parse"),
            QueryError::InvalidRequest { .. } => f.write_str("QueryError::InvalidRequest"),
            QueryError::Sidecar { .. } => f.write_str("QueryError::Sidecar"),
            QueryError::SidecarDiagnostics(diagnostics) => write!(
                f,
                "QueryError::SidecarDiagnostics {{ codes: {:?} }}",
                codes(diagnostics)
            ),
            QueryError::UnknownView => f.write_str("QueryError::UnknownView"),
            QueryError::DocumentDiagnostics(diagnostics) => write!(
                f,
                "QueryError::DocumentDiagnostics {{ codes: {:?} }}",
                codes(diagnostics)
            ),
            QueryError::Evaluation(_) => f.write_str("QueryError::Evaluation"),
            QueryError::Comparison { .. } => f.write_str("QueryError::Comparison"),
            QueryError::SecretOperand { .. } => f.write_str("QueryError::SecretOperand"),
            QueryError::PlannerRefusal { .. } => f.write_str("QueryError::PlannerRefusal"),
            QueryError::Budget { .. } => f.write_str("QueryError::Budget"),
            QueryError::Authority { .. } => f.write_str("QueryError::Authority"),
        }
    }
}

impl std::fmt::Display for QueryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            QueryError::Parse { position, message } => {
                write!(f, "query parse error at byte {position}: {message}")
            }
            QueryError::InvalidRequest { field, message } => {
                write!(f, "invalid query request: {field}: {message}")
            }
            QueryError::Sidecar { message, .. } => write!(f, "views sidecar: {message}"),
            QueryError::SidecarDiagnostics(_) => f.write_str("views sidecar is invalid"),
            QueryError::UnknownView => f.write_str("unknown view"),
            QueryError::DocumentDiagnostics(_) => f.write_str("document is invalid"),
            QueryError::Evaluation(error) => write!(f, "{}: {}", error.code(), error),
            QueryError::Comparison { path, message } => {
                write!(f, "query comparison error at {path}: {message}")
            }
            QueryError::SecretOperand { path, unknown } => {
                if *unknown {
                    write!(
                        f,
                        "query secret operand at {path}: effects unknown, comparison refused"
                    )
                } else {
                    write!(f, "query secret operand at {path}: comparison refused")
                }
            }
            QueryError::PlannerRefusal {
                estimate,
                query_work_limit,
                query_resolve,
                query_materialise,
                receipt,
            } => write!(
                f,
                "X001: query planner estimate {estimate} exceeds query_work_limit {query_work_limit} (resolve {query_resolve} + materialise {query_materialise})\nreceipt: {}",
                crate::envelope::canonical_json(&receipt_json(receipt))
            ),
            QueryError::Budget { error, receipt } => write!(
                f,
                "{}: {}\nreceipt: {}",
                error.code(),
                error,
                crate::envelope::canonical_json(&receipt_json(receipt))
            ),
            QueryError::Authority { capability } => write!(
                f,
                "E049: capability '{}' is not granted",
                capability.as_str()
            ),
        }
    }
}

impl std::error::Error for QueryError {}

// ---------------------------------------------------------------------
// Lexer

#[derive(Clone, Debug, PartialEq, Eq)]
enum TokenKind {
    Ident,
    Keyword,
    Number,
    Duration,
    String,
    Operator,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Dot,
    Star,
    End,
}

#[derive(Clone, Debug)]
struct Token {
    kind: TokenKind,
    text: String,
    position: usize,
}

impl TokenKind {
    fn describe(&self) -> &'static str {
        match self {
            TokenKind::Ident => "ident",
            TokenKind::Keyword => "keyword",
            TokenKind::Number => "number",
            TokenKind::Duration => "duration",
            TokenKind::String => "string",
            TokenKind::Operator => "operator",
            TokenKind::LParen => "'('",
            TokenKind::RParen => "')'",
            TokenKind::LBracket => "'['",
            TokenKind::RBracket => "']'",
            TokenKind::Dot => "'.'",
            TokenKind::Star => "'*'",
            TokenKind::End => "end",
        }
    }
}

fn is_ident_start(ch: char) -> bool {
    ch.is_ascii_alphabetic() || ch == '_'
}

fn is_ident_continue(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

fn keyword(text: &str) -> bool {
    matches!(
        text,
        "where"
            | "and"
            | "or"
            | "not"
            | "has"
            | "is"
            | "value"
            | "true"
            | "false"
            | "null"
            | "secret"
            | "env"
            | "table"
            | "array"
            | "string"
            | "number"
            | "bool"
    )
}

struct Parser<'a> {
    text: &'a str,
    tokens: Vec<Token>,
    index: usize,
    selector_segments: usize,
    rel_segments: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Result<Self, QueryError> {
        if text.len() > MAX_QUERY_BYTES {
            return Err(QueryError::Parse {
                position: MAX_QUERY_BYTES,
                message: "query too long".into(),
            });
        }
        let tokens = lex(text)?;
        Ok(Self {
            text,
            tokens,
            index: 0,
            selector_segments: 0,
            rel_segments: 0,
        })
    }

    fn parse(mut self) -> Result<Query, QueryError> {
        let selector = self.parse_selector()?;
        let predicate = if self.at_keyword("where") {
            self.advance();
            Some(self.parse_expr(0)?)
        } else {
            None
        };
        if self.peek().kind != TokenKind::End {
            return Err(self.expected("end"));
        }
        Ok(Query {
            text: self.text.to_string(),
            selector,
            predicate,
        })
    }

    fn peek(&self) -> &Token {
        &self.tokens[self.index]
    }

    fn advance(&mut self) -> Token {
        let token = self.tokens[self.index].clone();
        if self.index + 1 < self.tokens.len() {
            self.index += 1;
        }
        token
    }

    fn at_keyword(&self, word: &str) -> bool {
        let token = self.peek();
        token.kind == TokenKind::Keyword && token.text == word
    }

    fn eat(&mut self, kind: TokenKind) -> bool {
        if self.peek().kind == kind {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expected(&self, thing: &str) -> QueryError {
        QueryError::Parse {
            position: self.peek().position,
            message: format!("expected {thing}, found {}", self.peek().kind.describe()),
        }
    }

    fn unexpected_end(&self) -> QueryError {
        QueryError::Parse {
            position: self.text.len(),
            message: "unexpected end of input".into(),
        }
    }

    fn count_selector_segment(&mut self, position: usize) -> Result<(), QueryError> {
        self.selector_segments += 1;
        if self.selector_segments > MAX_SEGMENTS {
            return Err(QueryError::Parse {
                position,
                message: "too many segments".into(),
            });
        }
        Ok(())
    }

    fn count_rel_segment(&mut self, position: usize) -> Result<(), QueryError> {
        self.rel_segments += 1;
        if self.rel_segments > MAX_SEGMENTS {
            return Err(QueryError::Parse {
                position,
                message: "too many segments".into(),
            });
        }
        Ok(())
    }

    fn parse_selector(&mut self) -> Result<Vec<SelectorSegment>, QueryError> {
        let mut segments = Vec::new();
        self.selector_segments = 0;
        let token = self.peek().clone();
        if let Some(key) = segment_key(&token) {
            self.advance();
            self.count_selector_segment(token.position)?;
            segments.push(SelectorSegment::Key(key));
        } else {
            match token.kind {
                TokenKind::Star => {
                    self.advance();
                    self.count_selector_segment(token.position)?;
                    segments.push(SelectorSegment::Wildcard);
                }
                TokenKind::End => return Err(self.unexpected_end()),
                _ => return Err(self.expected("selector")),
            }
        }
        loop {
            match self.peek().kind {
                TokenKind::Dot => {
                    self.advance();
                    let token = self.peek().clone();
                    if let Some(key) = segment_key(&token) {
                        self.advance();
                        self.count_selector_segment(token.position)?;
                        segments.push(SelectorSegment::Key(key));
                    } else {
                        match token.kind {
                            TokenKind::Star => {
                                self.advance();
                                self.count_selector_segment(token.position)?;
                                segments.push(SelectorSegment::Wildcard);
                            }
                            TokenKind::End => return Err(self.unexpected_end()),
                            _ => {
                                return Err(QueryError::Parse {
                                    position: self.peek().position,
                                    message: format!(
                                        "expected segment, found {}",
                                        self.peek().kind.describe()
                                    ),
                                })
                            }
                        }
                    }
                }
                TokenKind::LBracket => {
                    let start = self.peek().position;
                    self.advance();
                    self.count_selector_segment(start)?;
                    let index = self.parse_index()?;
                    segments.push(SelectorSegment::Index(index));
                }
                _ => break,
            }
        }
        if self.at_keyword("where") || self.peek().kind == TokenKind::End {
            Ok(segments)
        } else {
            Err(self.expected("where"))
        }
    }

    fn parse_index(&mut self) -> Result<u32, QueryError> {
        let token = self.peek().clone();
        if token.kind == TokenKind::End {
            return Err(self.unexpected_end());
        }
        if token.kind != TokenKind::Number {
            return Err(self.expected("index"));
        }
        if token.text.starts_with('-') {
            return Err(QueryError::Parse {
                position: token.position,
                message: "invalid number literal".into(),
            });
        }
        if token.text.starts_with('0') && token.text.len() > 1 {
            return Err(QueryError::Parse {
                position: token.position,
                message: "index out of range".into(),
            });
        }
        if !token.text.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(self.expected("index"));
        }
        self.advance();
        let value: u32 = token.text.parse().map_err(|_| QueryError::Parse {
            position: token.position,
            message: "index out of range".into(),
        })?;
        if !self.eat(TokenKind::RBracket) {
            return Err(self.expected("]"));
        }
        Ok(value)
    }

    fn parse_expr(&mut self, depth: usize) -> Result<Expr, QueryError> {
        let mut left = self.parse_and(depth)?;
        while self.at_keyword("or") {
            self.advance();
            let right = self.parse_and(depth)?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self, depth: usize) -> Result<Expr, QueryError> {
        let mut left = self.parse_not(depth)?;
        while self.at_keyword("and") {
            self.advance();
            let right = self.parse_not(depth)?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_not(&mut self, depth: usize) -> Result<Expr, QueryError> {
        if self.at_keyword("not") {
            let position = self.peek().position;
            if depth + 1 > MAX_NESTING {
                return Err(QueryError::Parse {
                    position,
                    message: "nesting too deep".into(),
                });
            }
            self.advance();
            return Ok(Expr::Not(Box::new(self.parse_not(depth + 1)?)));
        }
        self.parse_primary(depth)
    }

    fn parse_primary(&mut self, depth: usize) -> Result<Expr, QueryError> {
        let token = self.peek().clone();
        match token.kind {
            TokenKind::LParen => {
                if depth + 1 > MAX_NESTING {
                    return Err(QueryError::Parse {
                        position: token.position,
                        message: "nesting too deep".into(),
                    });
                }
                self.advance();
                let inner = self.parse_expr(depth + 1)?;
                if !self.eat(TokenKind::RParen) {
                    return Err(self.expected(")"));
                }
                Ok(inner)
            }
            TokenKind::Dot => {
                self.advance();
                let path = self.parse_rel_path()?;
                let op = self.parse_op()?;
                let literal = self.parse_literal()?;
                Ok(Expr::Compare {
                    operand: Operand::Path(path),
                    op,
                    literal,
                })
            }
            TokenKind::Keyword if token.text == "value" => {
                self.advance();
                let op = self.parse_op()?;
                let literal = self.parse_literal()?;
                Ok(Expr::Compare {
                    operand: Operand::Value,
                    op,
                    literal,
                })
            }
            TokenKind::Keyword if token.text == "has" => {
                self.advance();
                if self.peek().kind == TokenKind::End {
                    return Err(self.unexpected_end());
                }
                if !self.eat(TokenKind::Dot) {
                    return Err(self.expected("."));
                }
                let path = self.parse_rel_path()?;
                Ok(Expr::Has(path))
            }
            TokenKind::Keyword if token.text == "is" => {
                self.advance();
                let token = self.peek().clone();
                if token.kind == TokenKind::End {
                    return Err(self.unexpected_end());
                }
                if token.kind != TokenKind::Keyword {
                    return Err(self.expected("type name"));
                }
                let test = match token.text.as_str() {
                    "secret" => TypeTest::Secret,
                    "env" => TypeTest::Env,
                    "table" => TypeTest::Table,
                    "array" => TypeTest::Array,
                    "string" => TypeTest::String,
                    "number" => TypeTest::Number,
                    "bool" => TypeTest::Bool,
                    "null" => TypeTest::Null,
                    _ => return Err(self.expected("type name")),
                };
                self.advance();
                Ok(Expr::Type(test))
            }
            TokenKind::End => Err(self.unexpected_end()),
            _ => Err(self.expected("primary")),
        }
    }

    fn parse_rel_path(&mut self) -> Result<Vec<RelSegment>, QueryError> {
        self.rel_segments = 0;
        let mut path = Vec::new();
        let token = self.peek().clone();
        if token.kind == TokenKind::End {
            return Err(self.unexpected_end());
        }
        let Some(key) = segment_key(&token) else {
            return Err(self.expected("segment"));
        };
        self.advance();
        self.count_rel_segment(token.position)?;
        path.push(RelSegment::Key(key));
        loop {
            match self.peek().kind {
                TokenKind::Dot => {
                    self.advance();
                    let token = self.peek().clone();
                    let Some(key) = segment_key(&token) else {
                        return Err(self.expected("segment"));
                    };
                    self.advance();
                    self.count_rel_segment(token.position)?;
                    path.push(RelSegment::Key(key));
                }
                TokenKind::LBracket => {
                    let start = self.peek().position;
                    self.advance();
                    self.count_rel_segment(start)?;
                    let index = self.parse_index()?;
                    path.push(RelSegment::Index(index));
                }
                _ => break,
            }
        }
        Ok(path)
    }

    fn parse_op(&mut self) -> Result<Op, QueryError> {
        let token = self.peek().clone();
        if token.kind == TokenKind::End {
            return Err(self.unexpected_end());
        }
        if token.kind != TokenKind::Operator {
            return Err(self.expected("operator"));
        }
        self.advance();
        Ok(match token.text.as_str() {
            "<" => Op::Lt,
            "<=" => Op::Le,
            "=" => Op::Eq,
            "!=" => Op::Ne,
            ">" => Op::Gt,
            ">=" => Op::Ge,
            _ => unreachable!(),
        })
    }

    fn parse_literal(&mut self) -> Result<Literal, QueryError> {
        let token = self.peek().clone();
        match token.kind {
            TokenKind::Number => {
                if let Some(next) = self.tokens.get(self.index + 1) {
                    if next.kind == TokenKind::Ident
                        && matches!(next.text.as_str(), "ms" | "s" | "m" | "h")
                    {
                        return Err(QueryError::Parse {
                            position: token.position,
                            message: "invalid duration literal".into(),
                        });
                    }
                }
                self.advance();
                parse_number(&token.text, token.position)
            }
            TokenKind::Duration => {
                self.advance();
                parse_duration(&token.text, token.position)
            }
            TokenKind::String => {
                self.advance();
                let decoded: String =
                    serde_json::from_str(&token.text).map_err(|_| QueryError::Parse {
                        position: token.position,
                        message: "invalid string literal".into(),
                    })?;
                Ok(Literal::String(decoded))
            }
            TokenKind::Keyword if token.text == "true" => {
                self.advance();
                Ok(Literal::Bool(true))
            }
            TokenKind::Keyword if token.text == "false" => {
                self.advance();
                Ok(Literal::Bool(false))
            }
            TokenKind::Keyword if token.text == "null" => {
                self.advance();
                Ok(Literal::Null)
            }
            TokenKind::End => Err(self.unexpected_end()),
            _ => Err(self.expected("literal")),
        }
    }
}

fn segment_key(token: &Token) -> Option<String> {
    match token.kind {
        TokenKind::Ident | TokenKind::Keyword => Some(token.text.clone()),
        _ => None,
    }
}

fn parse_number(text: &str, position: usize) -> Result<Literal, QueryError> {
    let invalid = || QueryError::Parse {
        position,
        message: "invalid number literal".into(),
    };
    if text.starts_with('+') || text.ends_with('.') || text == "-" || text == "." {
        return Err(invalid());
    }
    let (mantissa, exponent) = match text.find(['e', 'E']) {
        Some(index) => (&text[..index], Some(&text[index + 1..])),
        None => (text, None),
    };
    let sign = if mantissa.starts_with('-') { -1 } else { 1 };
    let mantissa = mantissa.strip_prefix('-').unwrap_or(mantissa);
    if mantissa.starts_with('0') && mantissa.len() > 1 && !mantissa.starts_with("0.") {
        return Err(invalid());
    }
    if let Some(fraction) = mantissa.strip_prefix("0.") {
        if fraction.is_empty() || !fraction.chars().all(|ch| ch.is_ascii_digit()) {
            return Err(invalid());
        }
    } else if mantissa != "0"
        && !mantissa
            .split('.')
            .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()))
    {
        return Err(invalid());
    }
    let fraction = mantissa.split('.').nth(1).unwrap_or("");
    let digits: String = mantissa.chars().filter(|ch| ch.is_ascii_digit()).collect();
    let significant = digits.trim_start_matches('0');
    let significant_count = if significant.is_empty() {
        1
    } else {
        significant.trim_end_matches('0').len().max(1)
    };
    if significant_count > 38 {
        return Err(invalid());
    }
    let exponent_value = match exponent {
        None => 0i32,
        Some(value) => {
            let (exp_sign, digits) = if let Some(rest) = value.strip_prefix('-') {
                (-1, rest)
            } else if let Some(rest) = value.strip_prefix('+') {
                (1, rest)
            } else {
                (1, value)
            };
            if digits.is_empty()
                || digits.len() > 3
                || !digits.chars().all(|ch| ch.is_ascii_digit())
            {
                return Err(invalid());
            }
            let magnitude: i32 = digits.parse().map_err(|_| invalid())?;
            if magnitude > 400 {
                return Err(invalid());
            }
            exp_sign * magnitude
        }
    };
    let float: f64 = text.parse().map_err(|_| invalid())?;
    if !float.is_finite() {
        return Err(invalid());
    }
    if exponent_value == 0 && fraction.is_empty() {
        if let Ok(value) = text.parse::<i64>() {
            return Ok(Literal::Int(value));
        }
    }
    if sign < 0 && fraction.is_empty() && exponent_value == 0 {
        if let Ok(value) = text.parse::<i64>() {
            return Ok(Literal::Int(value));
        }
    }
    Ok(Literal::FloatBits(float.to_bits()))
}

fn parse_duration(text: &str, position: usize) -> Result<Literal, QueryError> {
    let invalid = || QueryError::Parse {
        position,
        message: "invalid duration literal".into(),
    };
    let unit = if text.ends_with("ms") {
        "ms"
    } else if text.ends_with('s') {
        "s"
    } else if text.ends_with('m') {
        "m"
    } else if text.ends_with('h') {
        "h"
    } else {
        return Err(invalid());
    };
    let number = &text[..text.len() - unit.len()];
    if number.contains(['e', 'E']) {
        return Err(invalid());
    }
    let multiplier: i128 = match unit {
        "ms" => 1,
        "s" => 1_000,
        "m" => 60_000,
        "h" => 3_600_000,
        _ => unreachable!(),
    };
    let sign: i128 = if number.starts_with('-') { -1 } else { 1 };
    let number = number.strip_prefix('-').unwrap_or(number);
    if number.starts_with('0') && number.len() > 1 && !number.starts_with("0.") {
        return Err(invalid());
    }
    if number.ends_with('.') || number.is_empty() {
        return Err(invalid());
    }
    let (whole, fraction) = match number.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (number, ""),
    };
    if fraction.is_empty() && number.contains('.')
        || fraction.chars().any(|ch| !ch.is_ascii_digit())
    {
        return Err(invalid());
    }
    let digits = format!("{whole}{fraction}");
    if digits.chars().any(|ch| !ch.is_ascii_digit()) {
        return Err(invalid());
    }
    let significant = digits.trim_start_matches('0').trim_end_matches('0');
    let significant_len = if significant.is_empty() {
        1
    } else {
        significant.len()
    };
    if significant_len > 38 {
        return Err(invalid());
    }
    let numerator: i128 = if significant.is_empty() {
        0
    } else {
        significant.parse().map_err(|_| invalid())?
    };
    let trailing = digits.len() - digits.trim_end_matches('0').len();
    let exponent = trailing as i64 - fraction.len() as i64;
    let scaled = numerator.checked_mul(multiplier).ok_or_else(invalid)?;
    let milliseconds = if exponent >= 0 {
        let factor = 10i128.checked_pow(exponent as u32).ok_or_else(invalid)?;
        sign * scaled.checked_mul(factor).ok_or_else(invalid)?
    } else {
        let denominator = 10i128.checked_pow((-exponent) as u32).ok_or_else(invalid)?;
        if scaled % denominator != 0 {
            return Err(invalid());
        }
        sign * (scaled / denominator)
    };
    let value = i64::try_from(milliseconds).map_err(|_| invalid())?;
    Ok(Literal::DurationMs(value))
}

fn lex(text: &str) -> Result<Vec<Token>, QueryError> {
    let mut tokens = Vec::new();
    let bytes = text.as_bytes();
    let mut index = 0usize;
    while index < bytes.len() {
        let ch = text[index..].chars().next().expect("char");
        if matches!(ch, ' ' | '\t' | '\r' | '\n') {
            index += ch.len_utf8();
            continue;
        }
        let start = index;
        if is_ident_start(ch) {
            index += ch.len_utf8();
            while index < bytes.len() {
                let next = text[index..].chars().next().expect("char");
                if is_ident_continue(next) {
                    index += next.len_utf8();
                } else if next == '-' {
                    let after = index + 1;
                    if after < bytes.len() {
                        let following = text[after..].chars().next().expect("char");
                        if is_ident_continue(following) {
                            index = after + following.len_utf8();
                            continue;
                        }
                    }
                    break;
                } else {
                    break;
                }
            }
            let word = &text[start..index];
            tokens.push(Token {
                kind: if keyword(word) {
                    TokenKind::Keyword
                } else {
                    TokenKind::Ident
                },
                text: word.to_string(),
                position: start,
            });
            continue;
        }
        if ch == '-' {
            let next = text[start + 1..].chars().next();
            if !next.is_some_and(|next| next.is_ascii_digit()) {
                return Err(QueryError::Parse {
                    position: start,
                    message: "invalid number literal".into(),
                });
            }
        }
        if ch.is_ascii_digit() || ch == '-' {
            let (kind, end) = lex_number(text, start);
            tokens.push(Token {
                kind,
                text: text[start..end].to_string(),
                position: start,
            });
            index = end;
            continue;
        }
        if ch == '"' {
            let mut cursor = start + 1;
            let mut closed = false;
            while cursor < bytes.len() {
                let next = text[cursor..].chars().next().expect("char");
                if next == '\\' {
                    cursor += 1;
                    if cursor < bytes.len() {
                        cursor += text[cursor..].chars().next().expect("char").len_utf8();
                    }
                    continue;
                }
                cursor += next.len_utf8();
                if next == '"' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err(QueryError::Parse {
                    position: start,
                    message: "invalid string literal".into(),
                });
            }
            let raw = &text[start..cursor];
            if serde_json::from_str::<String>(raw).is_err() {
                return Err(QueryError::Parse {
                    position: start,
                    message: "invalid string literal".into(),
                });
            }
            tokens.push(Token {
                kind: TokenKind::String,
                text: raw.to_string(),
                position: start,
            });
            index = cursor;
            continue;
        }
        let (kind, width) = match ch {
            '(' => (TokenKind::LParen, 1),
            ')' => (TokenKind::RParen, 1),
            '[' => (TokenKind::LBracket, 1),
            ']' => (TokenKind::RBracket, 1),
            '.' => (TokenKind::Dot, 1),
            '*' => (TokenKind::Star, 1),
            '<' | '>' if text[start + 1..].starts_with('=') => (TokenKind::Operator, 2),
            '<' | '>' => (TokenKind::Operator, 1),
            '=' => (TokenKind::Operator, 1),
            '!' if text[start + 1..].starts_with('=') => (TokenKind::Operator, 2),
            '!' => {
                return Err(QueryError::Parse {
                    position: start,
                    message: "invalid character".into(),
                })
            }
            _ => {
                return Err(QueryError::Parse {
                    position: start,
                    message: "invalid character".into(),
                })
            }
        };
        tokens.push(Token {
            kind,
            text: text[start..start + width].to_string(),
            position: start,
        });
        index = start + width;
    }
    tokens.push(Token {
        kind: TokenKind::End,
        text: String::new(),
        position: text.len(),
    });
    Ok(tokens)
}

fn lex_number(text: &str, start: usize) -> (TokenKind, usize) {
    let bytes = text.as_bytes();
    let mut index = start;
    if bytes[index] == b'-' {
        index += 1;
        if index >= bytes.len() || !bytes[index].is_ascii_digit() {
            return (TokenKind::Number, (start + 1).min(bytes.len()));
        }
    }
    while index < bytes.len() && bytes[index].is_ascii_digit() {
        index += 1;
    }
    if index < bytes.len() && bytes[index] == b'.' {
        index += 1;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    }
    if index < bytes.len() && (bytes[index] == b'e' || bytes[index] == b'E') {
        index += 1;
        if index < bytes.len() && (bytes[index] == b'+' || bytes[index] == b'-') {
            index += 1;
        }
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
    }
    let mut kind = TokenKind::Number;
    if index < bytes.len() && (bytes[index] == b'm' || bytes[index] == b's') {
        let unit_len = if bytes[index] == b'm' && text[index..].starts_with("ms") {
            2
        } else {
            1
        };
        let after = index + unit_len;
        let blocked =
            after < bytes.len() && (bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if !blocked {
            index = after;
            kind = TokenKind::Duration;
        }
    } else if index < bytes.len() && bytes[index] == b'h' {
        let after = index + 1;
        let blocked =
            after < bytes.len() && (bytes[after].is_ascii_alphanumeric() || bytes[after] == b'_');
        if !blocked {
            index = after;
            kind = TokenKind::Duration;
        }
    }
    if index < bytes.len() && (bytes[index] == b's' || bytes[index] == b'm' || bytes[index] == b'h')
    {
        kind = TokenKind::Duration;
    }
    if index < bytes.len()
        && (bytes[index].is_ascii_alphanumeric()
            || bytes[index] == b'_'
            || bytes[index] == b'+'
            || bytes[index] == b'-')
    {
        while index < bytes.len()
            && (bytes[index].is_ascii_alphanumeric()
                || bytes[index] == b'_'
                || bytes[index] == b'+'
                || bytes[index] == b'-')
        {
            index += 1;
        }
    }
    (kind, index)
}

// ---------------------------------------------------------------------
// Request and later stages (filled in by the following rulings).

pub struct QueryRequest {
    pub query: Option<Query>,
    pub view_name: Option<String>,
    pub views_source: Option<String>,
    pub views_name: Option<String>,
    pub document_source: String,
    pub document_name: String,
    pub document_path: Option<std::path::PathBuf>,
    pub include_loader: Option<crate::parser::IncludeLoader>,
    pub parse_limits: crate::ParseLimits,
    pub capabilities: CapabilitySet,
    pub profile: Option<String>,
    pub budget_profile: BudgetProfileName,
    pub max_nodes: Option<u64>,
    pub query_work_limit: Option<u64>,
    pub limit: usize,
    pub env: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for QueryRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryRequest")
            .field("query_present", &self.query.is_some())
            .field("view_present", &self.view_name.is_some())
            .field("views_source_present", &self.views_source.is_some())
            .field("document_path_present", &self.document_path.is_some())
            .field("limit", &self.limit)
            .field("budget_profile", &self.budget_profile)
            .field("env_entries", &self.env.len())
            .finish()
    }
}

impl QueryRequest {
    pub fn validate(&self) -> Result<(), QueryError> {
        let invalid = |field: &'static str, message: &str| QueryError::InvalidRequest {
            field,
            message: message.to_string(),
        };
        if self.query.is_some() == self.view_name.is_some() {
            return Err(invalid(
                "query",
                "exactly one of query or view_name is required",
            ));
        }
        if self.view_name.is_some() != self.views_source.is_some() {
            return Err(invalid(
                "views_source",
                "view_name and views_source must be given together",
            ));
        }
        if let Some(name) = &self.views_name {
            if self.views_source.is_none() || !is_base_name(name) {
                return Err(invalid("views_name", "invalid views name"));
            }
        } else if self.views_source.is_some() {
            return Err(invalid("views_name", "views_name is required"));
        }
        if let Some(name) = &self.view_name {
            if !is_view_ident(name) {
                return Err(invalid("view_name", "not a view ident"));
            }
        }
        if !is_base_name(&self.document_name) {
            return Err(invalid("document_name", "invalid document name"));
        }
        if self.profile.as_deref() == Some("") {
            return Err(invalid("profile", "profile must not be empty"));
        }
        if self.limit == 0 || self.limit > MAX_LIMIT {
            return Err(invalid("limit", "limit is outside 1..=10000"));
        }
        if self.max_nodes == Some(0) {
            return Err(invalid("max_nodes", "must not be zero"));
        }
        if let Some(limit) = self.query_work_limit {
            if limit == 0 || limit > MAX_QUERY_WORK {
                return Err(invalid("query_work_limit", "must be in 1..=10000000"));
            }
        }
        let mut folded = std::collections::BTreeSet::new();
        for name in self.env.keys() {
            if name.is_empty()
                || name
                    .chars()
                    .any(|ch| ch.is_control() || ch.is_whitespace() || ch == '=')
            {
                return Err(invalid("env", "invalid environment name"));
            }
            if !folded.insert(crate::eval::canonical_env_name(name)) {
                return Err(invalid("env", "duplicate environment name after folding"));
            }
        }
        Ok(())
    }
}

pub(crate) fn is_base_name(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(|ch| ch.is_control()) && !text.contains(['/', '\\'])
}

pub(crate) fn is_view_ident(text: &str) -> bool {
    let mut chars = text.chars().peekable();
    let Some(first) = chars.next() else {
        return false;
    };
    if !is_ident_start(first) {
        return false;
    }
    while let Some(ch) = chars.next() {
        if is_ident_continue(ch) {
            continue;
        }
        if ch != '-' {
            return false;
        }
        let Some(next) = chars.next() else {
            return false;
        };
        if !is_ident_continue(next) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod grammar_tests {
    use super::*;

    fn error(text: &str) -> (usize, String) {
        match Query::parse(text) {
            Err(QueryError::Parse { position, message }) => (position, message),
            other => panic!("expected parse error for {text:?}, got {other:?}"),
        }
    }

    #[test]
    fn query_grammar_examples_parse() {
        let query =
            Query::parse("services.* where .timeout < 5s and is secret").expect("example parses");
        assert!(!query.is_exact_selector());
        assert_eq!(query.text(), "services.* where .timeout < 5s and is secret");
        let exact = Query::parse("services.web").expect("exact");
        assert!(exact.is_exact_selector());
        assert!(Query::parse("*.*").is_ok());
        assert!(Query::parse("a . * where .x = 1").is_ok());
        assert!(Query::parse("x where has .a").is_ok());
        assert!(Query::parse("x where .a = true").is_ok());
        assert!(Query::parse("x where is table").is_ok());
    }

    #[test]
    fn query_grammar_lexical_edges() {
        assert_eq!(error("x where .a ! 1").0, 11);
        assert_eq!(error("x where .a ! 1").1, "invalid character");
        assert_eq!(error("@").1, "invalid character");
        assert_eq!(error("services[01]").0, 9);
        assert_eq!(error("services[01]").1, "index out of range");
        assert_eq!(error("services[-1]").0, 9);
        assert_eq!(error("services[-1]").1, "invalid number literal");
        assert_eq!(error("services[1.5]").0, 9);
        assert_eq!(error("services[1.5]").1, "expected index, found number");
        assert_eq!(error("services[1e2]").0, 9);
        assert_eq!(error("services[1e2]").1, "expected index, found number");
        assert_eq!(error("a-").0, 1);
        assert_eq!(error("a-").1, "invalid number literal");
        assert_eq!(error("a--b").0, 1);
        assert_eq!(error("a--b").1, "invalid number literal");
        assert_eq!(error("x where .a = 5sec").1, "invalid duration literal");
        assert_eq!(error("x where .a = 5s2").1, "invalid duration literal");
        assert_eq!(error("x where .a = 1e2s").1, "invalid duration literal");
        assert_eq!(error("x where .a = 5abc").1, "invalid number literal");
        assert_eq!(error("x where .a = 5 s").1, "invalid duration literal");
        assert_eq!(error("x where .a = 5 s").0, 13);
        assert_eq!(error("x where .a = 0.0001s").1, "invalid duration literal");
        assert_eq!(error("x where .a = 1.2.3").1, "expected end, found '.'");
        // Keyword spellings are legal segment names.
        assert!(Query::parse("services.where").is_ok());
        assert!(Query::parse("a where .value.timeout = 1").is_ok());
        assert!(Query::parse("a where .has = 1").is_ok());
        assert!(Query::parse("has").is_ok());
        // Selector and rel-path bounds are independent.
        let selector = vec!["a"; 256].join(".");
        assert!(Query::parse(&format!("{selector} where .x = 1")).is_ok());
        let selector = vec!["a"; 257].join(".");
        assert_eq!(error(&selector).1, "too many segments");
        let mut rel = String::from("a where .x.y = 1");
        for _ in 1..130 {
            rel.push_str(" and .x.y = 1");
        }
        assert!(Query::parse(&rel).is_ok());
        // Leading/trailing zeros are not significant for durations.
        let long = format!("x where .a = 1.{}s", "0".repeat(39));
        assert!(Query::parse(&long).is_ok());
        assert_eq!(
            error("x where value.timeout = 5").1,
            "expected operator, found '.'"
        );
        assert_eq!(
            error("x where value[0] = 5").1,
            "expected operator, found '['"
        );
        assert_eq!(error("x where").1, "unexpected end of input");
        assert_eq!(error("x where has").1, "unexpected end of input");
        assert_eq!(error("x where .").1, "unexpected end of input");
        assert_eq!(error("x where .a =").1, "unexpected end of input");
        assert_eq!(error("x where is").1, "unexpected end of input");
        assert_eq!(error("").1, "unexpected end of input");
        assert_eq!(error("x where .a").1, "unexpected end of input");
        // EOF and malformed-path rows from the expected-thing table.
        for (text, position, message) in [
            ("a.", 2, "unexpected end of input"),
            ("services[", 9, "unexpected end of input"),
            ("services[0", 10, "expected ], found end"),
            ("x where (", 9, "unexpected end of input"),
            ("x where (.a = 1", 15, "expected ), found end"),
            ("x where has .*", 13, "expected segment, found '*'"),
            ("x where has .[0]", 13, "expected segment, found '['"),
            ("x where has value", 12, "expected ., found keyword"),
        ] {
            assert_eq!(error(text), (position, message.to_string()), "{text}");
        }
        assert_eq!(
            error("x where and .a = 1").1,
            "expected primary, found keyword"
        );
        assert_eq!(error("x where .[0] = 1").1, "expected segment, found '['");
        assert_eq!(error("x where . = 1").1, "expected segment, found operator");
        assert_eq!(error("services[]").1, "expected index, found ']'");
        assert_eq!(error("services[abc]").0, 9);
        assert_eq!(error("services[abc]").1, "expected index, found ident");
        assert_eq!(error("x where .a = 1e400").1, "invalid number literal");
        assert_eq!(error("x where .a = 01").1, "invalid number literal");
        assert_eq!(error("x where .a = 1.").1, "invalid number literal");
        assert_eq!(error("x where .a = -.").1, "invalid number literal");
        assert_eq!(error("x where .a = --5").1, "invalid number literal");
        assert_eq!(error("x where .a = - 5").1, "invalid number literal");
        assert_eq!(error("x where .a = 1e").1, "invalid number literal");
        assert_eq!(error("x where .a = 1e+").1, "invalid number literal");
        assert_eq!(error("x where .a = 1e9999").1, "invalid number literal");
    }

    #[test]
    fn query_grammar_bounds_exact() {
        let mut nesting = String::from("x where ");
        nesting.push_str(&"(".repeat(64));
        nesting.push_str("is table");
        nesting.push_str(&")".repeat(64));
        assert!(Query::parse(&nesting).is_ok());
        nesting.insert(8, '(');
        let (position, message) = error(&nesting);
        assert_eq!(message, "nesting too deep");
        assert_eq!(position, 72);

        let mut segments = String::new();
        for index in 0..256 {
            if index > 0 {
                segments.push('.');
            }
            segments.push('a');
        }
        assert!(Query::parse(&segments).is_ok());
        segments.push_str(".a");
        let (position, message) = error(&segments);
        assert_eq!(message, "too many segments");
        assert_eq!(position, 2 * 256);

        // The 257th segment trips at its '[' byte, before the index
        // inside it is parsed.
        let mut bracket = String::new();
        for index in 0..256 {
            if index > 0 {
                bracket.push('.');
            }
            bracket.push('a');
        }
        bracket.push_str("[01]");
        let (position, message) = error(&bracket);
        assert_eq!(message, "too many segments");
        assert_eq!(position, 2 * 256 - 1);
        let mut rel = String::from("a where .");
        for index in 0..256 {
            if index > 0 {
                rel.push('.');
            }
            rel.push('x');
        }
        rel.push_str("[01] = 1");
        let (position, message) = error(&rel);
        assert_eq!(message, "too many segments");
        assert_eq!(position, 9 + 2 * 256 - 1);

        let long = "a".repeat(MAX_QUERY_BYTES + 1);
        let (position, message) = error(&long);
        assert_eq!(message, "query too long");
        assert_eq!(position, MAX_QUERY_BYTES);

        // The length bound wins even when the prefix would refuse earlier.
        let mut oversize = String::from("a b ");
        oversize.push_str(&"a".repeat(MAX_QUERY_BYTES + 1 - oversize.len()));
        let (position, message) = error(&oversize);
        assert_eq!(message, "query too long");
        assert_eq!(position, MAX_QUERY_BYTES);
    }

    #[test]
    fn query_grammar_exact_decimal_and_positions() {
        fn duration_ms(text: &str) -> i64 {
            let query = Query::parse(text).expect("duration query");
            match query.predicate {
                Some(Expr::Compare {
                    literal: Literal::DurationMs(ms),
                    ..
                }) => ms,
                _ => panic!("expected a duration literal"),
            }
        }
        assert_eq!(duration_ms("x where .a = 2.675s"), 2675);
        let query = Query::parse("x where .a = 1.5s").expect("1.5s");
        assert_eq!(query.text(), "x where .a = 1.5s");
        assert_eq!(duration_ms("x where .a = 0.1s"), 100);
        assert_eq!(duration_ms("x where .a = -5s"), -5000);
        let long = format!("x where .a = 1.{}s", "0".repeat(39));
        assert_eq!(duration_ms(&long), 1000);
        assert_eq!(
            error("x where .a = 0.0001s"),
            (13, "invalid duration literal".to_string())
        );
        assert!(Query::parse("x where .a = 1e-400").is_ok());
        assert!(Query::parse("x where .a = 1e-323").is_ok());
        assert!(Query::parse("x where .a = 0.1e309").is_ok());
        fn float_bits(text: &str) -> u64 {
            let query = Query::parse(text).expect("number query");
            match query.predicate {
                Some(Expr::Compare {
                    literal: Literal::FloatBits(bits),
                    ..
                }) => bits,
                _ => panic!("expected a float literal"),
            }
        }
        assert_eq!(float_bits("x where .a = 0.01e310"), 1e308f64.to_bits());
        assert_eq!(float_bits("x where .a = 10e-324"), 1e-323f64.to_bits());
        assert_eq!(
            float_bits("x where .a = 0.1e-323"),
            0.0f64.to_bits(),
            "0.1e-323 underflows to 0.0"
        );
        assert_eq!(
            error("x where .a = 1e400"),
            (13, "invalid number literal".to_string())
        );
        assert_eq!(
            error("services[-1]"),
            (9, "invalid number literal".to_string())
        );
        assert_eq!(
            error("x where .a = 5 s"),
            (13, "invalid duration literal".to_string())
        );
        // An earlier grammar refusal outranks a later lexical error.
        assert_eq!(
            error("x where .a = 1.2.3 @"),
            (16, "expected end, found '.'".to_string())
        );
        let selector = vec!["a"; 257].join(".");
        assert_eq!(error(&format!("{selector} @")).1, "too many segments");
        // Only space, tab, CR and LF are whitespace.
        assert_eq!(error("a\u{00A0}.b"), (1, "invalid character".to_string()));
        assert_eq!(
            error("a\u{000C}where"),
            (1, "invalid character".to_string())
        );
    }
}

// ---------------------------------------------------------------------
// Type matrix and predicate evaluation

#[derive(Clone, Copy, PartialEq, Eq)]
enum LiteralKind {
    Number,
    Duration,
    String,
    Boolean,
    Null,
}

impl LiteralKind {
    fn as_str(self) -> &'static str {
        match self {
            LiteralKind::Number => "number",
            LiteralKind::Duration => "duration",
            LiteralKind::String => "string",
            LiteralKind::Boolean => "boolean",
            LiteralKind::Null => "null",
        }
    }
}

fn literal_kind(literal: &Literal) -> LiteralKind {
    match literal {
        Literal::Int(_) | Literal::FloatBits(_) => LiteralKind::Number,
        Literal::DurationMs(_) => LiteralKind::Duration,
        Literal::String(_) => LiteralKind::String,
        Literal::Bool(_) => LiteralKind::Boolean,
        Literal::Null => LiteralKind::Null,
    }
}

fn resolve_operand<'a>(row: &'a Value, relative: &[RelSegment]) -> Option<&'a Value> {
    let mut current = row;
    for segment in relative {
        match (current, segment) {
            (Value::Table(table), RelSegment::Key(key)) => current = table.get(key)?,
            (Value::Array(values), RelSegment::Index(index)) => {
                current = values.get(*index as usize)?
            }
            (Value::Secret(_), _) | (Value::Blob { .. }, _) => return None,
            _ => return None,
        }
    }
    Some(current)
}

fn value_contains_secret(value: &Value) -> bool {
    match value {
        Value::Secret(_) => true,
        Value::Array(values) => values.iter().any(value_contains_secret),
        Value::Table(table) => table.values().any(value_contains_secret),
        _ => false,
    }
}

fn apply_comparison(
    value: Option<&Value>,
    op: Op,
    literal: &Literal,
) -> Result<bool, (&'static str, ())> {
    let Some(value) = value else {
        return Ok(false);
    };
    let kind = literal_kind(literal);
    let ordering = |left: i128, right: i128| match op {
        Op::Lt => left < right,
        Op::Le => left <= right,
        Op::Eq => left == right,
        Op::Ne => left != right,
        Op::Gt => left > right,
        Op::Ge => left >= right,
    };
    match (value, literal) {
        (Value::Int(left), Literal::Int(right)) => Ok(ordering(*left as i128, *right as i128)),
        (Value::Float(left), Literal::FloatBits(bits)) => {
            let right = f64::from_bits(*bits);
            Ok(compare_f64(*left, right, op))
        }
        (Value::Int(left), Literal::FloatBits(bits)) => {
            Ok(compare_int_float(*left, f64::from_bits(*bits), op))
        }
        (Value::Float(left), Literal::Int(right)) => {
            Ok(compare_int_float(*right, *left, flip_op(op)))
        }
        (Value::DurationMs(left), Literal::DurationMs(right)) => {
            Ok(ordering(*left as i128, *right as i128))
        }
        (Value::String(left), Literal::String(right)) => {
            let order = left.as_bytes().cmp(right.as_bytes());
            Ok(compare_order(order, op))
        }
        (Value::Bool(left), Literal::Bool(right)) => Ok(compare_order(left.cmp(right), op)),
        (Value::Null, Literal::Null) => match op {
            Op::Eq => Ok(true),
            Op::Ne => Ok(false),
            _ => Err(("null", ())),
        },
        (Value::DurationMs(_), Literal::Int(_) | Literal::FloatBits(_)) => Err(("number", ())),
        (Value::Int(_) | Value::Float(_), Literal::DurationMs(_)) => Err(("duration", ())),
        (Value::Array(_) | Value::Table(_) | Value::Secret(_) | Value::Blob { .. }, _) => {
            Err((kind.as_str(), ()))
        }
        (Value::Quantity(..), _) => Err((kind.as_str(), ())),
        _ => Err((kind.as_str(), ())),
    }
}

fn compare_order(order: std::cmp::Ordering, op: Op) -> bool {
    use std::cmp::Ordering;
    match op {
        Op::Lt => order == Ordering::Less,
        Op::Le => order != Ordering::Greater,
        Op::Eq => order == Ordering::Equal,
        Op::Ne => order != Ordering::Equal,
        Op::Gt => order == Ordering::Greater,
        Op::Ge => order != Ordering::Less,
    }
}

fn flip_op(op: Op) -> Op {
    match op {
        Op::Lt => Op::Gt,
        Op::Le => Op::Ge,
        Op::Eq => Op::Eq,
        Op::Ne => Op::Ne,
        Op::Gt => Op::Lt,
        Op::Ge => Op::Le,
    }
}

/// Exact ordering of an i64 against an f64 (never a lossy cast). Both
/// operands are finite here; NaN and infinities are handled by the
/// caller.
fn exact_int_float_order(int: i64, float: f64) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    const TWO_63: f64 = 9_223_372_036_854_775_808.0;
    if int >= 0 {
        if float < 0.0 {
            return Ordering::Greater;
        }
        let truncated = float.trunc();
        if truncated >= TWO_63 {
            return Ordering::Less;
        }
        let whole = truncated as u64;
        let integer = int as u64;
        match integer.cmp(&whole) {
            Ordering::Equal => {
                if float == truncated {
                    Ordering::Equal
                } else {
                    Ordering::Less
                }
            }
            other => other,
        }
    } else {
        if float >= 0.0 {
            return Ordering::Less;
        }
        let magnitude = int.unsigned_abs();
        let truncated = (-float).trunc();
        if truncated > TWO_63 {
            return Ordering::Greater;
        }
        let whole = truncated as u64;
        match magnitude.cmp(&whole) {
            Ordering::Equal => {
                if -float == truncated {
                    Ordering::Equal
                } else {
                    Ordering::Greater
                }
            }
            Ordering::Less => Ordering::Greater,
            Ordering::Greater => Ordering::Less,
        }
    }
}

fn compare_int_float(int: i64, float: f64, op: Op) -> bool {
    if float.is_nan() {
        return matches!(op, Op::Ne);
    }
    if float.is_infinite() {
        let order = if float > 0.0 {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        };
        return compare_order(order, op);
    }
    compare_order(exact_int_float_order(int, float), op)
}

fn compare_f64(left: f64, right: f64, op: Op) -> bool {
    if left.is_nan() {
        return matches!(op, Op::Ne);
    }
    if right.is_nan() {
        return matches!(op, Op::Ne);
    }
    match op {
        Op::Lt => left < right,
        Op::Le => left <= right,
        Op::Eq => left == right,
        Op::Ne => left != right,
        Op::Gt => left > right,
        Op::Ge => left >= right,
    }
}

fn type_matches(test: TypeTest, value: &Value, union_secret: bool, union_env: bool) -> bool {
    match test {
        TypeTest::Secret => value_contains_secret(value) || union_secret,
        TypeTest::Env => union_env,
        TypeTest::Table => matches!(value, Value::Table(_)),
        TypeTest::Array => matches!(value, Value::Array(_)),
        TypeTest::String => matches!(value, Value::String(_)),
        TypeTest::Number => matches!(value, Value::Int(_) | Value::Float(_)),
        TypeTest::Bool => matches!(value, Value::Bool(_)),
        TypeTest::Null => matches!(value, Value::Null),
    }
}

struct PredicateContext<'a> {
    pub row: &'a Value,
    pub row_segments: &'a [PathSegment],
    pub row_path: &'a str,
    pub union: &'a crate::effects::EffectsView,
    pub contains_secret: bool,
    pub candidate_collision: bool,
    pub effects: &'a crate::effects::EffectMap,
    pub operand_verdicts: &'a std::collections::HashMap<Vec<PathSegment>, bool>,
    pub profiles: &'a [&'a crate::secret::SecretProfile],
    pub unknown_type_test: &'a mut bool,
}

fn evaluate_predicate(
    expression: &Expr,
    context: &mut PredicateContext<'_>,
) -> Result<bool, QueryError> {
    match expression {
        Expr::Or(left, right) => {
            if evaluate_predicate(left, context)? {
                return Ok(true);
            }
            evaluate_predicate(right, context)
        }
        Expr::And(left, right) => {
            if !evaluate_predicate(left, context)? {
                return Ok(false);
            }
            evaluate_predicate(right, context)
        }
        Expr::Not(inner) => Ok(!evaluate_predicate(inner, context)?),
        Expr::Has(relative) => Ok(resolve_operand(context.row, relative).is_some()),
        Expr::Type(test) => match test {
            TypeTest::Secret => {
                if context.contains_secret {
                    if matches!(context.union, crate::effects::EffectsView::Unknown) {
                        *context.unknown_type_test = true;
                    }
                    return Ok(true);
                }
                match context.union {
                    crate::effects::EffectsView::Unknown => {
                        *context.unknown_type_test = true;
                        Ok(false)
                    }
                    crate::effects::EffectsView::Known(record) => Ok(record
                        .set
                        .contains(crate::effects::EffectSet::CONTAINS_SECRET)),
                }
            }
            TypeTest::Env => match context.union {
                crate::effects::EffectsView::Unknown => {
                    *context.unknown_type_test = true;
                    Ok(false)
                }
                crate::effects::EffectsView::Known(record) => {
                    Ok(record.set.contains(crate::effects::EffectSet::READS_ENV))
                }
            },
            other => Ok(type_matches(*other, context.row, false, false)),
        },
        Expr::Compare {
            operand,
            op,
            literal,
        } => {
            let relative: &[RelSegment] = match operand {
                Operand::Value => &[],
                Operand::Path(path) => path,
            };
            let Some(value) = resolve_operand(context.row, relative) else {
                return apply_comparison(None, *op, literal).map_err(|(kind, _)| {
                    QueryError::Comparison {
                        path: redact_path_segments(context.row_segments, context.profiles),
                        message: format!(
                            "{} compared with {}",
                            redact_path_segments(
                                &operand_segments(context.row_segments, operand),
                                context.profiles
                            ),
                            kind
                        ),
                    }
                });
            };
            let operand_path = redact_path_segments(
                &operand_segments(context.row_segments, operand),
                context.profiles,
            );
            if value_contains_secret(value) {
                return Err(QueryError::SecretOperand {
                    path: operand_path,
                    unknown: false,
                });
            }
            let segments = operand_segments(context.row_segments, operand);
            let operand_verdict = context
                .operand_verdicts
                .get(&segments)
                .copied()
                .unwrap_or(false);
            if context.candidate_collision || operand_verdict {
                return Err(QueryError::SecretOperand {
                    path: operand_path,
                    unknown: true,
                });
            }
            let spelling = operand_spelling(context.row_segments, context.row_path, operand);
            match context.effects.subtree_view(&spelling) {
                crate::effects::EffectsView::Unknown => Err(QueryError::SecretOperand {
                    path: operand_path,
                    unknown: true,
                }),
                crate::effects::EffectsView::Known(record)
                    if record
                        .set
                        .contains(crate::effects::EffectSet::CONTAINS_SECRET) =>
                {
                    Err(QueryError::SecretOperand {
                        path: operand_path,
                        unknown: false,
                    })
                }
                crate::effects::EffectsView::Known(_) => {
                    apply_comparison(Some(value), *op, literal).map_err(|(kind, _)| {
                        QueryError::Comparison {
                            path: redact_path_segments(context.row_segments, context.profiles),
                            message: format!("{operand_path} compared with {kind}"),
                        }
                    })
                }
            }
        }
    }
}

#[cfg(test)]
mod type_matrix_tests {
    use super::*;
    use crate::ir::Value;

    fn compare(value: Value, op: Op, literal: Literal) -> Result<bool, (&'static str, ())> {
        apply_comparison(Some(&value), op, &literal)
    }

    #[test]
    fn query_type_matrix_all_variants() {
        assert!(compare(Value::Int(3), Op::Lt, Literal::Int(4)).unwrap());
        assert!(compare(Value::Float(0.1), Op::Lt, Literal::Int(1)).unwrap());
        assert!(compare(Value::DurationMs(4999), Op::Lt, Literal::DurationMs(5000)).unwrap());
        assert!(compare(
            Value::String("a".into()),
            Op::Lt,
            Literal::String("b".into())
        )
        .unwrap());
        assert!(compare(Value::Bool(false), Op::Lt, Literal::Bool(true)).unwrap());
        assert!(compare(Value::Null, Op::Eq, Literal::Null).unwrap());
        assert!(compare(Value::Null, Op::Ne, Literal::Null).is_ok());
        assert!(compare(Value::Null, Op::Lt, Literal::Null).is_err());
        assert_eq!(
            compare(Value::DurationMs(1), Op::Eq, Literal::Int(1)),
            Err(("number", ()))
        );
        assert_eq!(
            compare(Value::Int(1), Op::Eq, Literal::DurationMs(1)),
            Err(("duration", ()))
        );
        assert!(compare(Value::Array(vec![]), Op::Eq, Literal::Int(1)).is_err());
        assert!(compare(Value::Table(Default::default()), Op::Eq, Literal::Null).is_err());
        assert!(compare(
            Value::Secret(zeroize::Zeroizing::new("s".into())),
            Op::Eq,
            Literal::String("s".into())
        )
        .is_err());
        assert_eq!(compare(Value::Int(1), Op::Eq, Literal::Int(2)), Ok(false));
        assert!(!apply_comparison(None, Op::Ne, &Literal::Int(1)).unwrap());
    }

    #[test]
    fn query_type_tests_are_total() {
        let table = Value::Table(Default::default());
        assert!(type_matches(TypeTest::Table, &table, false, false));
        assert!(!type_matches(TypeTest::Array, &table, false, false));
        assert!(type_matches(TypeTest::Number, &Value::Int(1), false, false));
        assert!(!type_matches(
            TypeTest::Number,
            &Value::DurationMs(1),
            false,
            false
        ));
        assert!(type_matches(TypeTest::Secret, &Value::Int(1), true, false));
        assert!(type_matches(
            TypeTest::Secret,
            &Value::Array(vec![Value::Secret(zeroize::Zeroizing::new("s".into()))]),
            false,
            false
        ));
        assert!(type_matches(TypeTest::Env, &Value::Int(1), false, true));
        assert!(!type_matches(TypeTest::Env, &Value::Int(1), true, false));
    }

    #[test]
    fn query_missing_operand_comparison_is_false() {
        for op in [Op::Lt, Op::Le, Op::Eq, Op::Ne, Op::Gt, Op::Ge] {
            assert!(!apply_comparison(None, op, &Literal::Int(1)).unwrap());
        }
    }

    #[test]
    fn query_numeric_comparison_nan() {
        let nan = Value::Float(f64::NAN);
        assert!(!compare(nan.clone(), Op::Eq, Literal::FloatBits(1.0f64.to_bits())).unwrap());
        assert!(compare(nan.clone(), Op::Ne, Literal::FloatBits(1.0f64.to_bits())).unwrap());
        assert!(!compare(nan, Op::Lt, Literal::FloatBits(1.0f64.to_bits())).unwrap());
    }
}

// ---------------------------------------------------------------------
// Report types

/// One matched row. `segments` is the identity and `path` its derived
/// spelling; an outcome row carries the unredacted spelling, a report row
/// the redacted one. Effects are the winner subtree union; loser effects
/// travel separately and are never merged into it.
#[derive(Clone)]
pub struct QueryRow {
    segments: Vec<PathSegment>,
    path: String,
    effects: serde_json::Value,
    loser_effects: serde_json::Value,
}

impl QueryRow {
    /// TRUSTED-ONLY raw segment list; never an emission surface.
    pub fn segments(&self) -> &[PathSegment] {
        &self.segments
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    pub fn effects(&self) -> &serde_json::Value {
        &self.effects
    }

    pub fn loser_effects(&self) -> &serde_json::Value {
        &self.loser_effects
    }
}

impl std::fmt::Debug for QueryRow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryRow")
            .field("segments", &self.segments.len())
            .field("effects", &json_kind(&self.effects))
            .field("loser_effects", &json_kind(&self.loser_effects))
            .finish()
    }
}

fn json_kind(value: &serde_json::Value) -> &'static str {
    match value {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "number",
        serde_json::Value::String(_) => "string",
        serde_json::Value::Array(_) => "array",
        serde_json::Value::Object(_) => "object",
    }
}

/// The full sorted matched list before `--limit` and before rendering.
#[derive(Clone)]
pub struct QueryOutcome {
    rows: Vec<QueryRow>,
    total_matched: usize,
    unknown_type_test: bool,
}

impl QueryOutcome {
    pub fn rows(&self) -> &[QueryRow] {
        &self.rows
    }

    pub fn total_matched(&self) -> usize {
        self.total_matched
    }

    pub fn unknown_type_test(&self) -> bool {
        self.unknown_type_test
    }
}

impl std::fmt::Debug for QueryOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryOutcome")
            .field("rows", &self.rows.len())
            .field("total_matched", &self.total_matched)
            .field("unknown_type_test", &self.unknown_type_test)
            .finish()
    }
}

/// A query report: the redacted emission form of an outcome plus its
/// receipt and diagnostics.
#[derive(Clone)]
pub struct QueryReport {
    view: Option<String>,
    query: String,
    results: Vec<QueryRow>,
    truncated: bool,
    receipt: ReportReceipt,
    diagnostics: Vec<Diagnostic>,
    /// Planner charging terms captured for the internal charge tests.
    #[cfg(test)]
    plan_terms: PlanTerms,
}

impl std::fmt::Debug for QueryReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryReport")
            .field("results", &self.results.len())
            .field("truncated", &self.truncated)
            .field("receipt_result", &self.receipt.result)
            .finish()
    }
}

impl QueryReport {
    pub fn view(&self) -> Option<&str> {
        self.view.as_deref()
    }

    pub fn query(&self) -> &str {
        &self.query
    }

    pub fn results(&self) -> &[QueryRow] {
        &self.results
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn receipt(&self) -> &ReportReceipt {
        &self.receipt
    }

    pub fn diagnostics(&self) -> &[Diagnostic] {
        &self.diagnostics
    }

    /// The canonical report object (keys sorted byte order every level).
    pub fn to_json(&self) -> serde_json::Value {
        let mut object = serde_json::Map::new();
        object.insert(
            "query".into(),
            serde_json::Value::String(self.query.clone()),
        );
        object.insert("receipt".into(), receipt_json(&self.receipt));
        object.insert(
            "results".into(),
            serde_json::Value::Array(self.results.iter().map(row_json).collect()),
        );
        object.insert("truncated".into(), serde_json::Value::Bool(self.truncated));
        object.insert("version".into(), serde_json::Value::from(1u64));
        object.insert(
            "view".into(),
            self.view
                .as_ref()
                .map(|view| serde_json::Value::String(view.clone()))
                .unwrap_or(serde_json::Value::Null),
        );
        serde_json::Value::Object(object)
    }

    /// Canonical JSON with exactly one trailing LF.
    pub fn render_json(&self) -> String {
        let mut rendered = crate::envelope::canonical_json(&self.to_json());
        rendered.push('\n');
        rendered
    }

    /// The exact text grammar with exactly one trailing LF.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str("version: 1\n");
        if let Some(view) = &self.view {
            out.push_str("view: ");
            out.push_str(&json_string(view));
            out.push('\n');
        }
        out.push_str("query: ");
        out.push_str(&json_string(&self.query));
        out.push('\n');
        for row in &self.results {
            out.push_str(&json_string(&row.path));
            out.push_str("\teffects=");
            out.push_str(&effects_text(&row.effects));
            out.push_str("\tlosers=");
            out.push_str(&loser_text(&row.loser_effects));
            out.push('\n');
        }
        out.push_str(&format!("truncated: {}\n", self.truncated));
        out.push_str(&format!(
            "receipt: {}\n",
            self.receipt.result.as_deref().unwrap_or("none")
        ));
        out.push_str(&format!(
            "receipt.capability: {}\n",
            self.receipt.capability
        ));
        out.push_str(&format!(
            "receipt.demand: {}\n",
            self.receipt
                .demand
                .as_ref()
                .and_then(|demand| demand.as_str())
                .unwrap_or("none")
        ));
        out.push_str(&format!(
            "receipt.effects: {}\n",
            effects_text(&self.receipt.effects)
        ));
        out.push_str(&format!(
            "receipt.loser_effects: {}\n",
            self.receipt
                .loser_effects
                .as_ref()
                .map(loser_text)
                .unwrap_or_else(|| "none".to_string())
        ));
        out
    }
}

fn row_json(row: &QueryRow) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    object.insert("effects".into(), row.effects.clone());
    object.insert("loser_effects".into(), row.loser_effects.clone());
    object.insert("path".into(), serde_json::Value::String(row.path.clone()));
    serde_json::Value::Object(object)
}

fn json_string(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_else(|_| "\"\"".to_string())
}

fn effects_text(effects: &serde_json::Value) -> String {
    match effects {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Object(object) => {
            let names: Vec<&str> = object
                .get("set")
                .and_then(|set| set.as_array())
                .map(|set| set.iter().filter_map(|name| name.as_str()).collect())
                .unwrap_or_default();
            if names.is_empty() {
                "none".to_string()
            } else {
                names.join(", ")
            }
        }
        _ => "none".to_string(),
    }
}

fn loser_text(losers: &serde_json::Value) -> String {
    match losers {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Array(entries) => entries.len().to_string(),
        _ => "none".to_string(),
    }
}

/// The canonical receipt object: keys sorted byte order, absent optionals
/// null. (The shared `ReportReceipt::to_json` keeps simulate's insertion
/// order; the query grammar sorts.)
pub(crate) fn receipt_json(receipt: &ReportReceipt) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    object.insert(
        "budget".into(),
        serde_json::json!({
            "array_len": receipt.budget.max_array_len,
            "depth": receipt.budget.max_depth,
            "keys": receipt.budget.max_keys,
            "nodes": receipt.budget.max_nodes,
            "total_size": receipt.budget.max_total_value_size,
            "value_size": receipt.budget.max_value_size,
            "wall_ms": receipt.budget.max_wall_ms,
        }),
    );
    object.insert(
        "capability".into(),
        serde_json::Value::String(receipt.capability.clone()),
    );
    object.insert(
        "demand".into(),
        receipt.demand.clone().unwrap_or(serde_json::Value::Null),
    );
    object.insert("effects".into(), receipt.effects.clone());
    object.insert("gas".into(), receipt.gas.clone());
    object.insert(
        "loser_effects".into(),
        receipt
            .loser_effects
            .clone()
            .unwrap_or(serde_json::Value::Null),
    );
    object.insert(
        "mode".into(),
        serde_json::Value::String(
            match receipt.mode {
                crate::ir::Mode::Config => "config",
                crate::ir::Mode::Data => "data",
            }
            .to_string(),
        ),
    );
    object.insert(
        "profile".into(),
        receipt
            .profile
            .as_ref()
            .map(|profile| serde_json::Value::String(profile.clone()))
            .unwrap_or(serde_json::Value::Null),
    );
    object.insert(
        "result".into(),
        receipt
            .result
            .as_ref()
            .map(|result| serde_json::Value::String(result.clone()))
            .unwrap_or(serde_json::Value::Null),
    );
    object.insert(
        "schema_version".into(),
        receipt
            .schema_version
            .as_ref()
            .map(|version| serde_json::Value::String(version.clone()))
            .unwrap_or(serde_json::Value::Null),
    );
    serde_json::Value::Object(object)
}

/// A failed query: the error plus every diagnostic collected before it.
pub struct QueryFailure {
    pub error: QueryError,
    pub diagnostics: Vec<Diagnostic>,
}

impl std::fmt::Debug for QueryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryFailure")
            .field("error", &self.error)
            .field(
                "codes",
                &self
                    .diagnostics
                    .iter()
                    .map(|diagnostic| diagnostic.code.as_str())
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

impl std::fmt::Display for QueryFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.error, f)
    }
}

impl std::error::Error for QueryFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.error)
    }
}

// ---------------------------------------------------------------------
// In-process view memo

/// A view identity: digests only for every material-bearing input.
#[derive(PartialEq, Eq, Hash)]
pub struct ViewIdentity {
    name_digest: String,
    query_digest: String,
    document_hash: String,
    profile_digest: Option<String>,
    budget_profile: BudgetProfileName,
    max_nodes: u64,
    query_work_limit: u64,
    env_digest: String,
    value_digest: String,
    row_effects_digest: String,
}

impl std::fmt::Debug for ViewIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ViewIdentity {{ document_hash: \"{}\" }}",
            self.document_hash
        )
    }
}

impl ViewIdentity {
    pub fn document_hash(&self) -> &str {
        &self.document_hash
    }

    fn accounted_bytes(&self, outcome: &QueryOutcome) -> usize {
        let mut total = self.name_digest.len()
            + self.query_digest.len()
            + self.document_hash.len()
            + self.profile_digest.as_ref().map_or(0, String::len)
            + self.budget_profile.as_str().len()
            + 4 * 64
            + 8
            + 8;
        total = total.saturating_add(8);
        total = total.saturating_add(1);
        for row in &outcome.rows {
            let keys: usize = row
                .segments
                .iter()
                .map(|segment| match segment {
                    PathSegment::Key(key) => key.len(),
                    PathSegment::Index(_) => 0,
                })
                .sum();
            total = total
                .saturating_add(row.path.len())
                .saturating_add(keys)
                .saturating_add(8 * row.segments.len())
                .saturating_add(canonical_len(&row.effects))
                .saturating_add(canonical_len(&row.loser_effects))
                .saturating_add(64);
        }
        total.saturating_add(64)
    }
}

fn canonical_len(value: &serde_json::Value) -> usize {
    serde_json::to_string(value)
        .map(|text| text.len())
        .unwrap_or(0)
}

struct CacheEntry {
    identity: ViewIdentity,
    outcome: QueryOutcome,
    accounted: usize,
    last_used: u64,
}

/// The in-process predicate memo. Not a materialised view, store or
/// cross-run cache: a hit can only save predicate evaluation on a repeat
/// call with identical identity.
#[derive(Default)]
pub struct ViewCache {
    entries: Vec<CacheEntry>,
    clock: u64,
}

impl std::fmt::Debug for ViewCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ViewCache")
            .field("entries", &self.entries.len())
            .field("accounted_bytes", &self.accounted_bytes())
            .finish()
    }
}

impl ViewCache {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn get_or_compute<E>(
        &mut self,
        identity: ViewIdentity,
        compute: impl FnOnce() -> Result<QueryOutcome, E>,
    ) -> Result<QueryOutcome, E> {
        self.clock = self.clock.wrapping_add(1);
        let now = self.clock;
        if let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.identity == identity)
        {
            self.entries[index].last_used = now;
            return Ok(self.entries[index].outcome.clone());
        }
        let outcome = compute()?;
        let accounted = identity.accounted_bytes(&outcome);
        if accounted <= MAX_VIEW_CACHE_ACCOUNTED_BYTES {
            self.entries.push(CacheEntry {
                identity,
                outcome: outcome.clone(),
                accounted,
                last_used: now,
            });
            self.evict();
        }
        Ok(outcome)
    }

    fn evict(&mut self) {
        while self.entries.len() > MAX_VIEW_CACHE_ENTRIES
            || self.accounted_bytes() > MAX_VIEW_CACHE_ACCOUNTED_BYTES
        {
            let Some(oldest) = self
                .entries
                .iter()
                .enumerate()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(index, _)| index)
            else {
                break;
            };
            self.entries.remove(oldest);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn accounted_bytes(&self) -> usize {
        self.entries
            .iter()
            .fold(0usize, |total, entry| total.saturating_add(entry.accounted))
    }
}

// ---------------------------------------------------------------------
// Execution

const TRUNCATED_MATERIAL_MESSAGE: &str = "secret analysis truncated; refusing to emit the report";
const MATERIAL_SELECTOR_MESSAGE: &str =
    "profile or schema selector is material; refusing to emit the report";

#[cfg(test)]
thread_local! {
    static FORCE_TRUNCATED_MATERIAL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn material_truncated(material: &crate::secret::SecretProfile) -> bool {
    #[cfg(test)]
    {
        material.truncated() || FORCE_TRUNCATED_MATERIAL.with(|flag| flag.get())
    }
    #[cfg(not(test))]
    {
        material.truncated()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum CandidateMode {
    IndexAdmission,
    FullWalk,
}

pub fn run_query(request: &QueryRequest) -> Result<QueryReport, QueryFailure> {
    let mut cache = ViewCache::new();
    run_query_with_mode(request, &mut cache, CandidateMode::IndexAdmission)
}

pub fn run_query_cached(
    request: &QueryRequest,
    cache: &mut ViewCache,
) -> Result<QueryReport, QueryFailure> {
    run_query_with_mode(request, cache, CandidateMode::IndexAdmission)
}

fn run_query_with_mode(
    request: &QueryRequest,
    cache: &mut ViewCache,
    mode: CandidateMode,
) -> Result<QueryReport, QueryFailure> {
    for capability in [Capability::Evaluate, Capability::Inspect] {
        if !request.capabilities.contains(capability) {
            return Err(QueryFailure {
                error: QueryError::Authority { capability },
                diagnostics: Vec::new(),
            });
        }
    }
    if let Err(error) = request.validate() {
        return Err(QueryFailure {
            error,
            diagnostics: Vec::new(),
        });
    }
    let sidecar = if request.view_name.is_some() {
        Some(prepare_sidecar(request)?)
    } else {
        None
    };
    let document = prepare_document(request, sidecar.as_ref())?;
    finish_success(request, sidecar, document, cache, mode)
}

struct SidecarContext {
    material: crate::secret::SecretProfile,
    queries: std::collections::BTreeMap<String, Query>,
    selected_text: String,
    charge: crate::eval::ChargeReport,
    source_len: usize,
    diagnostics: Vec<Diagnostic>,
}

struct DocumentContext {
    module: crate::ir::Module,
    value: Value,
    charge: crate::eval::ChargeReport,
    layers: crate::eval::LayerMap,
    merges: crate::unify::MergeProvenance,
    material: crate::secret::SecretProfile,
    diagnostics: Vec<Diagnostic>,
}

fn root_parse_options(
    request: &QueryRequest,
    includes: bool,
    loader: Option<crate::parser::IncludeLoader>,
) -> crate::parser::ParseOptions {
    let options = crate::parser::ParseOptions {
        resilient: false,
        enable_includes: includes,
        resolve_includes: includes,
        allow_parent_escapes: false,
        include_loader: loader,
        max_input_bytes: request.parse_limits.max_input_bytes,
        max_wall_ms: request.parse_limits.max_wall_ms,
        max_nodes: request.parse_limits.max_nodes,
        ..crate::parser::ParseOptions::default()
    };
    options.resolve()
}

fn document_engine(request: &QueryRequest) -> crate::eval::Engine {
    let mut engine = crate::eval::Engine::hermetic();
    engine.capabilities = request.capabilities;
    let mut budget = request.budget_profile.budget();
    if let Some(max_nodes) = request.max_nodes {
        budget.max_nodes = max_nodes;
    }
    engine.budget = budget;
    engine.env = request
        .env
        .iter()
        .map(|(name, value)| (crate::eval::canonical_env_name(name), value.clone()))
        .collect();
    engine.env_fallback = None;
    engine.profile_override = request.profile.clone();
    engine.resilient = false;
    engine.pure = false;
    engine.materialise_blobs = true;
    engine.taint_probe = true;
    engine.reader_version = None;
    engine.envelope_gate = Some(crate::envelope::EnvelopeGate::shipped());
    engine.envelope_trust = None;
    engine.blob_salt = None;
    engine
}

fn sidecar_engine(request: &QueryRequest) -> crate::eval::Engine {
    let mut engine = crate::eval::Engine::hermetic();
    engine.capabilities = request.capabilities;
    engine.budget = request.budget_profile.budget();
    engine.env.clear();
    engine.env_fallback = None;
    engine.profile_override = None;
    engine.resilient = false;
    engine.pure = false;
    engine.materialise_blobs = true;
    engine.taint_probe = true;
    engine.reader_version = None;
    engine.envelope_gate = Some(crate::envelope::EnvelopeGate::shipped());
    engine.envelope_trust = None;
    engine.blob_salt = None;
    engine
}

fn prepare_sidecar(request: &QueryRequest) -> Result<SidecarContext, QueryFailure> {
    let name = request.views_name.as_deref().unwrap_or("views");
    let source = request.views_source.as_deref().unwrap_or_default();
    let options = root_parse_options(request, false, None);
    let (module, parse_diagnostics) = crate::parser::parse_recovering(source, name, options);
    let mut collected = parse_diagnostics;
    collected.extend(module.diagnostics.iter().cloned());
    collected.extend(module.healing.iter().cloned());
    collected.retain(|diagnostic| fixed_code(&diagnostic.code));
    let parse_error = collected
        .iter()
        .any(|diagnostic| diagnostic.severity == crate::diag::Severity::Error);
    let duplicate_key = collected.iter().any(|diagnostic| {
        diagnostic.severity == crate::diag::Severity::Warning
            && diagnostic.code == "W011"
            && diagnostic.message.contains("duplicate key")
    });
    let other_warning = collected
        .iter()
        .any(|diagnostic| diagnostic.severity == crate::diag::Severity::Warning);
    if parse_error || duplicate_key || other_warning {
        let mut wrapper = Vec::new();
        let mut variant = Vec::new();
        partition_diagnostics(&collected, &mut wrapper, &mut variant);
        let wrapper = finalize_sidecar_diagnostics(&wrapper, true, false, &[]);
        let error = if parse_error {
            QueryError::SidecarDiagnostics(finalize_sidecar_diagnostics(&variant, true, false, &[]))
        } else if duplicate_key {
            QueryError::Sidecar {
                field: "root".into(),
                message: "duplicate key in views sidecar".into(),
            }
        } else {
            QueryError::SidecarDiagnostics(finalize_sidecar_diagnostics(&variant, true, false, &[]))
        };
        return Err(QueryFailure {
            error,
            diagnostics: wrapper,
        });
    }

    let engine = sidecar_engine(request);
    let seam = match engine.evaluate_seam(&module, &crate::Demand::All) {
        Ok(seam) => seam,
        Err(seam) => return Err(map_sidecar_seam_error(seam, request)),
    };
    let material =
        crate::secret::SecretProfile::for_engine(&seam.module, &seam.engine, &seam.seeds);
    let mut wrapper = Vec::new();
    let mut variant = Vec::new();
    partition_diagnostics(&seam.diagnostics, &mut wrapper, &mut variant);
    if !variant.is_empty() {
        let diagnostics = finalize_sidecar_diagnostics(&wrapper, true, false, &[]);
        let variant = finalize_sidecar_diagnostics(&variant, true, false, &[]);
        return Err(QueryFailure {
            error: QueryError::SidecarDiagnostics(variant),
            diagnostics,
        });
    }
    if material_truncated(&material) {
        let diagnostics = finalize_sidecar_diagnostics(&wrapper, true, false, &[]);
        return Err(QueryFailure {
            error: QueryError::Evaluation(EvalError::SandboxRefused {
                message: TRUNCATED_MATERIAL_MESSAGE.into(),
                span: None,
                file: None,
            }),
            diagnostics,
        });
    }
    let queries = match parse_sidecar_views(&seam.value) {
        Ok(queries) => queries,
        Err(error) => {
            let diagnostics = finalize_sidecar_diagnostics(&wrapper, true, false, &[]);
            return Err(QueryFailure { error, diagnostics });
        }
    };
    let view_name = request.view_name.as_deref().unwrap_or_default();
    let Some(selected) = queries.get(view_name) else {
        let diagnostics = finalize_sidecar_diagnostics(&wrapper, true, false, &[]);
        return Err(QueryFailure {
            error: QueryError::UnknownView,
            diagnostics,
        });
    };
    let selected_text = selected.text().to_string();
    let mut diagnostics = seam.diagnostics;
    let views_fallback = fallback_name(request, true, &[&material]);
    stamp_fallback(&mut diagnostics, &views_fallback);
    Ok(SidecarContext {
        material,
        queries,
        selected_text,
        charge: seam.charge,
        source_len: source.len(),
        diagnostics,
    })
}

/// The closed sidecar schema: exactly `views`, a table of non-empty
/// string queries named by view idents. Every view's query is parsed.
fn parse_sidecar_views(
    value: &Value,
) -> Result<std::collections::BTreeMap<String, Query>, QueryError> {
    let Value::Table(root) = value else {
        return Err(QueryError::Sidecar {
            field: "root".into(),
            message: "root must be a table".into(),
        });
    };
    for key in root.keys() {
        if key != "views" {
            return Err(QueryError::Sidecar {
                field: "root".into(),
                message: "unknown field in views sidecar".into(),
            });
        }
    }
    let Some(Value::Table(views)) = root.get("views") else {
        return Err(QueryError::Sidecar {
            field: "views".into(),
            message: "field `views` must be a table".into(),
        });
    };
    let mut ordered: Vec<(&String, &Value)> = views.iter().collect();
    ordered.sort_by(|left, right| left.0.cmp(right.0));
    let mut parsed = std::collections::BTreeMap::new();
    for (name, query) in ordered {
        if !is_view_ident(name) {
            return Err(QueryError::Sidecar {
                field: "views".into(),
                message: "invalid view name in field `views`".into(),
            });
        }
        let Value::String(text) = query else {
            return Err(QueryError::Sidecar {
                field: "views".into(),
                message: "view in field `views` must be a non-empty string".into(),
            });
        };
        if text.is_empty() {
            return Err(QueryError::Sidecar {
                field: "views".into(),
                message: "view in field `views` must be a non-empty string".into(),
            });
        }
        let query = Query::parse(text).map_err(|error| {
            let QueryError::Parse { position, message } = error else {
                unreachable!("query parse yields a parse error");
            };
            QueryError::Sidecar {
                field: "views".into(),
                message: format!(
                    "view in field `views`: query parse error at byte {position}: {message}"
                ),
            }
        })?;
        parsed.insert(name.clone(), query);
    }
    Ok(parsed)
}

fn prepare_document(
    request: &QueryRequest,
    sidecar: Option<&SidecarContext>,
) -> Result<DocumentContext, QueryFailure> {
    let carried: Vec<Diagnostic> = sidecar
        .map(|sidecar| sidecar.diagnostics.clone())
        .unwrap_or_default();
    let engine = document_engine(request);
    let options = root_parse_options(request, true, request.include_loader.clone());
    let (module, parse_diagnostics) = match request.document_path.as_deref() {
        Some(path) => crate::parser::parse_text_recovering_with_file(
            &request.document_source,
            &request.document_name,
            options,
            path,
        ),
        None => crate::parser::parse_recovering(
            &request.document_source,
            &request.document_name,
            options,
        ),
    };
    let mut collected = parse_diagnostics;
    collected.extend(module.diagnostics.iter().cloned());
    collected.extend(module.healing.iter().cloned());
    collected.retain(|diagnostic| fixed_code(&diagnostic.code));
    let has_error = collected
        .iter()
        .any(|diagnostic| diagnostic.severity == crate::diag::Severity::Error);
    let has_warning = collected
        .iter()
        .any(|diagnostic| diagnostic.severity == crate::diag::Severity::Warning);
    if has_error || has_warning {
        let mut wrapper = Vec::new();
        let mut variant = Vec::new();
        partition_diagnostics(&collected, &mut wrapper, &mut variant);
        let mut all_wrapper = carried.to_vec();
        all_wrapper.extend(wrapper);
        let structural;
        let profiles: Vec<&crate::secret::SecretProfile> = if has_error {
            Vec::new()
        } else {
            structural = crate::secret::SecretProfile::for_engine(
                &module,
                &engine,
                &crate::secret::SecretRedactor::default(),
            );
            let mut profiles = vec![&structural];
            if let Some(sidecar) = sidecar {
                profiles.push(&sidecar.material);
            }
            profiles
        };
        let pre_document = profiles.is_empty();
        let truncated = profiles.iter().any(|profile| profile.truncated());
        let document_fallback = fallback_name(request, false, &profiles);
        let wrapper = if pre_document {
            finalize_diagnostics_with(&all_wrapper, true, false, &[], &document_fallback)
        } else {
            finalize_diagnostics_with(
                &all_wrapper,
                false,
                truncated,
                &profiles,
                &document_fallback,
            )
        };
        let variant = finalize_diagnostics_with(
            &variant,
            pre_document,
            truncated,
            &profiles,
            &document_fallback,
        );
        return Err(QueryFailure {
            error: QueryError::DocumentDiagnostics(variant),
            diagnostics: wrapper,
        });
    }

    let seam = match engine.evaluate_seam(&module, &crate::Demand::All) {
        Ok(seam) => seam,
        Err(seam) => return Err(map_document_seam_error(seam, request, sidecar)),
    };
    let material =
        crate::secret::SecretProfile::for_engine(&seam.module, &seam.engine, &seam.seeds);
    Ok(DocumentContext {
        module: seam.module,
        value: seam.value,
        charge: seam.charge,
        layers: seam.layers,
        merges: seam.merges,
        material,
        diagnostics: seam.diagnostics,
    })
}

fn map_sidecar_seam_error(seam: crate::eval::SeamError, request: &QueryRequest) -> QueryFailure {
    let budget_profile = request.budget_profile;
    let crate::eval::SeamError {
        error,
        module,
        engine,
        diagnostics,
        seeds,
    } = seam;
    let gas_profile = crate::secret::SecretProfile::for_engine(&module, &engine, &seeds);
    let mut wrapper = Vec::new();
    let mut variant = Vec::new();
    partition_diagnostics(&diagnostics, &mut wrapper, &mut variant);
    match error {
        EvalError::ValidationFailed {
            diagnostics: errors,
        } => {
            let mut errors = errors;
            for diagnostic in variant_from(&diagnostics) {
                if !errors
                    .iter()
                    .any(|existing| same_diagnostic(existing, &diagnostic))
                {
                    errors.push(diagnostic);
                }
            }
            let wrapper = finalize_sidecar_diagnostics(&wrapper, true, false, &[]);
            let variant = finalize_sidecar_diagnostics(&errors, true, false, &[]);
            QueryFailure {
                error: QueryError::SidecarDiagnostics(variant),
                diagnostics: wrapper,
            }
        }
        EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file: _,
        } => {
            let mut all = diagnostics.clone();
            extend_diagnostics_unique(&mut all, warnings);
            let wrapper = finalize_sidecar_diagnostics(&all, true, false, &[]);
            let bare = EvalError::BudgetExceeded {
                kind,
                limit,
                warnings: Vec::new(),
                span,
                file: None,
            };
            let receipt =
                sidecar_failure_receipt(&module, budget_profile, &gas_profile, kind, limit);
            QueryFailure {
                error: QueryError::Budget {
                    error: bare,
                    receipt: Box::new(receipt),
                },
                diagnostics: wrapper,
            }
        }
        other => {
            let wrapper = finalize_sidecar_diagnostics(&diagnostics, true, false, &[]);
            let views_fallback = fallback_name(request, true, &[&gas_profile]);
            QueryFailure {
                error: QueryError::Evaluation(suppress_eval_message(other, &views_fallback)),
                diagnostics: wrapper,
            }
        }
    }
}

fn map_document_seam_error(
    seam: crate::eval::SeamError,
    request: &QueryRequest,
    sidecar: Option<&SidecarContext>,
) -> QueryFailure {
    let crate::eval::SeamError {
        error,
        module,
        engine,
        diagnostics,
        seeds,
    } = seam;
    let gas_profile = crate::secret::SecretProfile::for_engine(&module, &engine, &seeds);
    let mut wrapper = Vec::new();
    let mut variant = Vec::new();
    partition_diagnostics(&diagnostics, &mut wrapper, &mut variant);
    let mut all_wrapper: Vec<Diagnostic> = sidecar
        .map(|sidecar| sidecar.diagnostics.clone())
        .unwrap_or_default();
    all_wrapper.extend(wrapper);
    let mut profiles: Vec<&crate::secret::SecretProfile> = vec![&gas_profile];
    if let Some(sidecar) = sidecar {
        profiles.push(&sidecar.material);
    }
    let truncated = profiles.iter().any(|profile| profile.truncated());
    let document_fallback = fallback_name(request, false, &profiles);
    match error {
        EvalError::ValidationFailed {
            diagnostics: errors,
        } => {
            let mut errors = errors;
            for diagnostic in variant_from(&diagnostics) {
                if !errors
                    .iter()
                    .any(|existing| same_diagnostic(existing, &diagnostic))
                {
                    errors.push(diagnostic);
                }
            }
            let wrapper = finalize_diagnostics_with(
                &all_wrapper,
                false,
                truncated,
                &profiles,
                &document_fallback,
            );
            let variant =
                finalize_diagnostics_with(&errors, false, truncated, &profiles, &document_fallback);
            QueryFailure {
                error: QueryError::DocumentDiagnostics(variant),
                diagnostics: wrapper,
            }
        }
        EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file,
        } => {
            extend_diagnostics_unique(&mut all_wrapper, warnings);
            extend_diagnostics_unique(&mut all_wrapper, diagnostics.clone());
            let wrapper = finalize_diagnostics_with(
                &all_wrapper,
                false,
                truncated,
                &profiles,
                &document_fallback,
            );
            let bare = EvalError::BudgetExceeded {
                kind,
                limit,
                warnings: Vec::new(),
                span,
                file: redact_optional_file(file, truncated, &profiles),
            };
            let budget = document_budget(request);
            let receipt = document_failure_receipt(FailureReceiptInput {
                module: &module,
                budget: &budget,
                budget_profile: request.budget_profile,
                profile_override: request.profile.as_deref(),
                gas_profile: &gas_profile,
                sidecar,
                limit_field: budget_field(kind),
                limit,
            });
            QueryFailure {
                error: QueryError::Budget {
                    error: bare,
                    receipt: Box::new(receipt),
                },
                diagnostics: wrapper,
            }
        }
        other => {
            extend_diagnostics_unique(&mut all_wrapper, diagnostics.clone());
            let wrapper = finalize_diagnostics_with(
                &all_wrapper,
                false,
                truncated,
                &profiles,
                &document_fallback,
            );
            let error = redact_eval_error(other, truncated, &profiles);
            QueryFailure {
                error: QueryError::Evaluation(error),
                diagnostics: wrapper,
            }
        }
    }
}

fn document_budget(request: &QueryRequest) -> crate::eval::Budget {
    let mut budget = request.budget_profile.budget();
    if let Some(max_nodes) = request.max_nodes {
        budget.max_nodes = max_nodes;
    }
    budget
}

fn sidecar_failure_receipt(
    module: &crate::ir::Module,
    budget_profile: BudgetProfileName,
    gas_profile: &crate::secret::SecretProfile,
    kind: crate::eval::BudgetKind,
    limit: u64,
) -> ReportReceipt {
    let budget = budget_profile.budget();
    let model =
        crate::eval::cost::gas_model(module, &budget, &crate::Demand::All, gas_profile, None);
    let mut gas = crate::viz::gas_json(&model, gas_profile);
    apply_failure_gas(&mut gas, budget_field(kind), limit);
    let profiles = [gas_profile];
    let truncated = profiles.iter().any(|profile| profile.truncated());
    let profile = if truncated {
        None
    } else {
        effective_profile_selector(module, None)
            .filter(|selector| !selector_material(Some(selector), &profiles))
    };
    let schema_version = if truncated {
        None
    } else {
        crate::envelope::document_schema_version(module)
            .filter(|selector| !selector_material(Some(selector), &profiles))
    };
    ReportReceipt {
        result: None,
        schema_version,
        profile,
        capability: budget_profile.capability_label().to_string(),
        mode: module.mode,
        budget,
        gas,
        effects: serde_json::Value::String("unknown".into()),
        loser_effects: Some(serde_json::Value::String("unknown".into())),
        demand: Some(serde_json::Value::String("all".into())),
    }
}

struct FailureReceiptInput<'a> {
    module: &'a crate::ir::Module,
    budget: &'a crate::eval::Budget,
    budget_profile: BudgetProfileName,
    profile_override: Option<&'a str>,
    gas_profile: &'a crate::secret::SecretProfile,
    sidecar: Option<&'a SidecarContext>,
    limit_field: &'static str,
    limit: u64,
}

fn document_failure_receipt(input: FailureReceiptInput<'_>) -> ReportReceipt {
    let FailureReceiptInput {
        module,
        budget,
        budget_profile,
        profile_override,
        gas_profile,
        sidecar,
        limit_field,
        limit,
    } = input;
    let mut model =
        crate::eval::cost::gas_model(module, budget, &crate::Demand::All, gas_profile, None);
    if let Some(sidecar) = sidecar {
        model.parse_units = model.parse_units.saturating_add(sidecar.source_len as u64);
        model.materialise_units = model.materialise_units.saturating_add(sidecar.charge.total);
        if limit_field != "query_work" {
            model.materialise_units = model
                .materialise_units
                .saturating_add(sidecar.material.path_index().accounted_bytes() as u64);
        }
        model.dynamic_units = model.materialise_units.saturating_sub(model.static_units);
        model.total = model
            .parse_units
            .saturating_add(model.resolve_units)
            .saturating_add(model.materialise_units);
    }
    let mut gas = crate::viz::gas_json(&model, gas_profile);
    apply_failure_gas(&mut gas, limit_field, limit);
    let profiles: Vec<&crate::secret::SecretProfile> = match sidecar {
        Some(sidecar) => vec![gas_profile, &sidecar.material],
        None => vec![gas_profile],
    };
    let truncated = profiles.iter().any(|profile| profile.truncated());
    let profile = if truncated {
        None
    } else {
        effective_profile_selector(module, profile_override)
            .filter(|selector| !selector_material(Some(selector), &profiles))
    };
    let schema_version = if truncated {
        None
    } else {
        crate::envelope::document_schema_version(module)
            .filter(|selector| !selector_material(Some(selector), &profiles))
    };
    ReportReceipt {
        result: None,
        schema_version,
        profile,
        capability: budget_profile.capability_label().to_string(),
        mode: module.mode,
        budget: *budget,
        gas,
        effects: serde_json::Value::String("unknown".into()),
        loser_effects: Some(serde_json::Value::String("unknown".into())),
        demand: Some(serde_json::Value::String("all".into())),
    }
}

fn apply_failure_gas(gas: &mut serde_json::Value, field: &'static str, limit: u64) {
    if let Some(object) = gas.as_object_mut() {
        object.insert("bill".into(), serde_json::Value::String("unknown".into()));
        object.insert("materialise_static".into(), serde_json::Value::Bool(true));
        object.insert("overrun".into(), serde_json::Value::Bool(true));
        object.insert(
            "limit_field".into(),
            serde_json::Value::String(field.into()),
        );
        object.insert("limit".into(), serde_json::Value::from(limit));
    }
}

fn budget_field(kind: crate::eval::BudgetKind) -> &'static str {
    match kind {
        crate::eval::BudgetKind::Nodes => "nodes",
        crate::eval::BudgetKind::WallClock => "wall_ms",
        crate::eval::BudgetKind::Depth => "depth",
        crate::eval::BudgetKind::ArrayLength => "array_len",
        crate::eval::BudgetKind::Keys => "keys",
        crate::eval::BudgetKind::ValueSize => "value_size",
        crate::eval::BudgetKind::TotalSize => "total_size",
    }
}

fn effective_profile_selector(
    module: &crate::ir::Module,
    override_profile: Option<&str>,
) -> Option<String> {
    override_profile
        .map(str::to_string)
        .filter(|name| module.profiles.contains_key(name))
        .or_else(|| {
            crate::secret::active_profile_name(module)
                .filter(|name| module.profiles.contains_key(name))
        })
}

// ---------------------------------------------------------------------
// Diagnostic and value redaction

fn fixed_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    bytes.len() == 4 && bytes[0].is_ascii_uppercase() && bytes[1..].iter().all(u8::is_ascii_digit)
}

fn has_control(text: &str) -> bool {
    text.chars()
        .any(|ch| (ch as u32) <= 0x1F || ch as u32 == 0x7F)
}

fn control_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        if code <= 0x1F || code == 0x7F {
            out.push_str(&format!("\\u{code:04x}"));
        } else {
            out.push(ch);
        }
    }
    out
}

fn suppressed_diagnostic(diagnostic: &Diagnostic, message: &str) -> Diagnostic {
    let mut copy = diagnostic.clone();
    copy.message = format!("diagnostic suppressed: {message}");
    copy.path = None;
    copy.file = None;
    copy.repair = None;
    copy
}

fn redact_text_chain(text: &str, profiles: &[&crate::secret::SecretProfile]) -> String {
    let mut out = text.to_string();
    for profile in profiles {
        if let Some(redacted) = profile.redact_authored_text(&out) {
            out = redacted;
        }
    }
    out
}

fn redact_field(text: &str, profiles: &[&crate::secret::SecretProfile]) -> String {
    if profiles.iter().any(|profile| {
        profile.redact_authored_text(text).is_some() || profile.blob_identity_is_material(text)
    }) {
        crate::secret::MARKER.to_string()
    } else {
        text.to_string()
    }
}

fn selector_material(selector: Option<&str>, profiles: &[&crate::secret::SecretProfile]) -> bool {
    let Some(selector) = selector else {
        return false;
    };
    profiles.iter().any(|profile| {
        profile.blob_identity_is_material(selector)
            || profile.redact_authored_text(selector).is_some()
    })
}

fn profile_spelling(message: &str) -> Option<&str> {
    message
        .strip_prefix("unknown profile '")
        .and_then(|rest| rest.strip_suffix('\''))
}

fn redact_diagnostic_ordinary(
    diagnostic: &Diagnostic,
    profiles: &[&crate::secret::SecretProfile],
) -> Diagnostic {
    let mut copy = diagnostic.clone();
    let profile = if diagnostic.code == "W002" {
        profile_spelling(&diagnostic.message).map(str::to_string)
    } else {
        None
    };
    for profile_ref in profiles {
        if let Some(message) = profile_ref.redact_authored_text(&copy.message) {
            copy.message = message;
        }
        if let Some(path) = copy.path.as_ref() {
            if let Some(redacted) = profile_ref.redact_authored_text(path) {
                copy.path = Some(redacted);
            }
        }
        if let Some(file) = copy.file.as_ref() {
            if let Some(redacted) = profile_ref.redact_authored_text(file) {
                copy.file = Some(redacted);
            }
        }
        if let Some(repair) = copy.repair.as_mut() {
            profile_ref.redact_repair(repair);
        }
    }
    if let Some(name) = profile {
        // The evaluator may already have substring-redacted the spelling
        // at mint time; a marker inside it still proves the whole field
        // material, so replace the whole spelling.
        if name.contains(crate::secret::MARKER)
            || profiles.iter().any(|profile_ref| {
                profile_ref.redact_authored_text(&name).is_some()
                    || profile_ref.blob_identity_is_material(&name)
            })
        {
            copy.message = format!("unknown profile {}", crate::secret::MARKER);
        }
    }
    copy
}

fn redact_repair_strings(
    repair: &mut crate::diag::Repair,
    profiles: &[&crate::secret::SecretProfile],
) -> bool {
    repair.original = redact_text_chain(&repair.original, profiles);
    repair.suggested = redact_text_chain(&repair.suggested, profiles);
    for path in &mut repair.side_effects {
        *path = redact_text_chain(path, profiles);
    }
    for step in &mut repair.steps {
        step.target = redact_text_chain(&step.target, profiles);
        step.action = redact_text_chain(&step.action, profiles);
        step.effect = redact_text_chain(&step.effect, profiles);
    }
    if let Some(crate::diag::RepairGoal::PreserveKey(paths)) = &mut repair.goal {
        for path in paths {
            *path = redact_text_chain(path, profiles);
        }
    }
    if let crate::diag::RepairKind::Other(text) = &mut repair.kind {
        *text = redact_text_chain(text, profiles);
    }
    let mut clean = !(has_control(&repair.original)
        || has_control(&repair.suggested)
        || repair.side_effects.iter().any(|path| has_control(path)));
    for step in &repair.steps {
        clean &=
            !(has_control(&step.target) || has_control(&step.action) || has_control(&step.effect));
    }
    if let Some(crate::diag::RepairGoal::PreserveKey(paths)) = &repair.goal {
        clean &= !paths.iter().any(|path| has_control(path));
    }
    if let crate::diag::RepairKind::Other(text) = &repair.kind {
        clean &= !has_control(text);
    }
    clean
}

fn stamp_fallback(diagnostics: &mut [Diagnostic], word: &str) {
    for diagnostic in diagnostics {
        if diagnostic.file.is_none()
            && diagnostic.span.is_some()
            && !diagnostic.message.starts_with("diagnostic suppressed:")
        {
            diagnostic.file = Some(word.to_string());
        }
    }
}

/// The base-name fallback for a file-less spanned diagnostic: the
/// request's base name when it is a clean, non-material base name under
/// the applicable profiles; the fixed stage word otherwise.
fn fallback_name(
    request: &QueryRequest,
    sidecar: bool,
    profiles: &[&crate::secret::SecretProfile],
) -> String {
    let fixed = if sidecar { "views" } else { "document" };
    let name = if sidecar {
        request.views_name.as_deref()
    } else {
        Some(request.document_name.as_str())
    };
    let Some(name) = name else {
        return fixed.to_string();
    };
    if !is_base_name(name) || has_control(name) || profiles.is_empty() {
        return fixed.to_string();
    }
    if profiles.iter().any(|profile| {
        profile.truncated()
            || profile.blob_identity_is_material(name)
            || profile.redact_authored_text(name).is_some()
    }) {
        return fixed.to_string();
    }
    name.to_string()
}

fn finalize_sidecar_diagnostics(
    diagnostics: &[Diagnostic],
    pre_document: bool,
    truncated: bool,
    profiles: &[&crate::secret::SecretProfile],
) -> Vec<Diagnostic> {
    finalize_diagnostics_with(diagnostics, pre_document, truncated, profiles, "views")
}

fn finalize_diagnostics_with(
    diagnostics: &[Diagnostic],
    pre_document: bool,
    truncated: bool,
    profiles: &[&crate::secret::SecretProfile],
    fallback: &str,
) -> Vec<Diagnostic> {
    let mut out = Vec::with_capacity(diagnostics.len());
    for diagnostic in diagnostics {
        if !fixed_code(&diagnostic.code) {
            continue;
        }
        if diagnostic
            .message
            .starts_with("diagnostic suppressed: document profile unavailable")
            || diagnostic
                .message
                .starts_with("diagnostic suppressed: secret analysis truncated")
            || diagnostic
                .message
                .starts_with("diagnostic suppressed: control character")
        {
            out.push(diagnostic.clone());
            continue;
        }
        if pre_document {
            out.push(suppressed_diagnostic(
                diagnostic,
                "document profile unavailable",
            ));
            continue;
        }
        if truncated {
            out.push(suppressed_diagnostic(
                diagnostic,
                "secret analysis truncated",
            ));
            continue;
        }
        let mut copy = redact_diagnostic_ordinary(diagnostic, profiles);
        if has_control(&copy.message) {
            copy.message = "diagnostic suppressed: control character in diagnostic".into();
        }
        if copy.path.as_deref().is_some_and(has_control) {
            copy.path = None;
        }
        if copy.file.as_deref().is_some_and(has_control) {
            copy.file = None;
        }
        if let Some(repair) = copy.repair.as_mut() {
            if !redact_repair_strings(repair, profiles) {
                copy.repair = None;
            }
        }
        out.push(copy);
    }
    stamp_fallback(&mut out, fallback);
    out
}

fn extend_diagnostics_unique(
    target: &mut Vec<Diagnostic>,
    extra: impl IntoIterator<Item = Diagnostic>,
) {
    for diagnostic in extra {
        if !target
            .iter()
            .any(|existing| same_diagnostic(existing, &diagnostic))
        {
            target.push(diagnostic);
        }
    }
}

fn same_diagnostic(left: &Diagnostic, right: &Diagnostic) -> bool {
    let same_span = match (&left.span, &right.span) {
        (None, None) => true,
        (Some(left), Some(right)) => {
            left.line == right.line
                && left.column == right.column
                && left.end_line == right.end_line
                && left.end_column == right.end_column
        }
        _ => false,
    };
    left.severity == right.severity
        && left.code == right.code
        && left.message == right.message
        && left.path == right.path
        && same_span
        && left.file == right.file
        && left.confidence == right.confidence
}

fn partition_diagnostics(
    diagnostics: &[Diagnostic],
    wrapper: &mut Vec<Diagnostic>,
    variant: &mut Vec<Diagnostic>,
) {
    for diagnostic in diagnostics {
        let target: &mut Vec<Diagnostic> = if matches!(
            diagnostic.severity,
            crate::diag::Severity::Error | crate::diag::Severity::Warning
        ) {
            &mut *variant
        } else {
            &mut *wrapper
        };
        if !target
            .iter()
            .any(|existing| same_diagnostic(existing, diagnostic))
        {
            target.push(diagnostic.clone());
        }
    }
}

fn variant_from(diagnostics: &[Diagnostic]) -> Vec<Diagnostic> {
    diagnostics
        .iter()
        .filter(|diagnostic| {
            matches!(
                diagnostic.severity,
                crate::diag::Severity::Error | crate::diag::Severity::Warning
            )
        })
        .cloned()
        .collect()
}

fn suppress_eval_message(error: EvalError, fallback: &str) -> EvalError {
    let fallback = Some(fallback.to_string());
    match error {
        EvalError::TypeError { span, .. } => EvalError::TypeError {
            message: "evaluation failed".into(),
            span,
            file: fallback.clone(),
        },
        EvalError::PatchError { span, .. } => EvalError::PatchError {
            message: "evaluation failed".into(),
            span,
            file: fallback.clone(),
        },
        EvalError::ProfileError { span, .. } => EvalError::ProfileError {
            message: "evaluation failed".into(),
            span,
            file: fallback.clone(),
        },
        EvalError::SandboxRefused { span, .. } => EvalError::SandboxRefused {
            message: "evaluation failed".into(),
            span,
            file: fallback.clone(),
        },
        EvalError::PureRefused { span, .. } => EvalError::PureRefused {
            message: "evaluation failed".into(),
            span,
            file: fallback.clone(),
        },
        EvalError::BlobError { code, span, .. } => EvalError::BlobError {
            code,
            message: "evaluation failed".into(),
            span,
            file: fallback.clone(),
        },
        EvalError::ExpansionRefused { code, span, .. } => EvalError::ExpansionRefused {
            code,
            message: "evaluation failed".into(),
            span,
            file: fallback.clone(),
        },
        EvalError::SecretLeak { .. } => EvalError::SecretLeak { file: fallback },
        EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            ..
        } => EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file: fallback,
        },
        other => other,
    }
}

fn redact_optional_file(
    file: Option<String>,
    truncated: bool,
    profiles: &[&crate::secret::SecretProfile],
) -> Option<String> {
    file.and_then(|file| {
        if truncated || has_control(&file) {
            None
        } else {
            Some(redact_text_chain(&file, profiles))
        }
    })
}

fn redact_eval_message(
    message: String,
    truncated: bool,
    profiles: &[&crate::secret::SecretProfile],
) -> String {
    if truncated {
        return "evaluation failed".into();
    }
    control_escape(&redact_text_chain(&message, profiles))
}

fn redact_eval_error(
    error: EvalError,
    truncated: bool,
    profiles: &[&crate::secret::SecretProfile],
) -> EvalError {
    match error {
        EvalError::TypeError {
            message,
            span,
            file,
        } => EvalError::TypeError {
            message: redact_eval_message(message, truncated, profiles),
            span,
            file: redact_optional_file(file, truncated, profiles),
        },
        EvalError::PatchError {
            message,
            span,
            file,
        } => EvalError::PatchError {
            message: redact_eval_message(message, truncated, profiles),
            span,
            file: redact_optional_file(file, truncated, profiles),
        },
        EvalError::ProfileError {
            message,
            span,
            file,
        } => EvalError::ProfileError {
            message: redact_eval_message(message, truncated, profiles),
            span,
            file: redact_optional_file(file, truncated, profiles),
        },
        EvalError::SandboxRefused {
            message,
            span,
            file,
        } => EvalError::SandboxRefused {
            message: redact_eval_message(message, truncated, profiles),
            span,
            file: redact_optional_file(file, truncated, profiles),
        },
        EvalError::PureRefused {
            message,
            span,
            file,
        } => EvalError::PureRefused {
            message: redact_eval_message(message, truncated, profiles),
            span,
            file: redact_optional_file(file, truncated, profiles),
        },
        EvalError::BlobError {
            code,
            message,
            span,
            file,
        } => EvalError::BlobError {
            code,
            message: redact_eval_message(message, truncated, profiles),
            span,
            file: redact_optional_file(file, truncated, profiles),
        },
        EvalError::ExpansionRefused {
            code,
            message,
            span,
            file,
        } => EvalError::ExpansionRefused {
            code,
            message: redact_eval_message(message, truncated, profiles),
            span,
            file: redact_optional_file(file, truncated, profiles),
        },
        EvalError::SecretLeak { file } => EvalError::SecretLeak {
            file: redact_optional_file(file, truncated, profiles),
        },
        EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file,
        } => EvalError::BudgetExceeded {
            kind,
            limit,
            warnings,
            span,
            file: redact_optional_file(file, truncated, profiles),
        },
        other => other,
    }
}

// ---------------------------------------------------------------------
// Candidate generation and the planner

#[derive(Clone, Copy, PartialEq, Eq)]
enum SelectorClass {
    Exact,
    LiteralPrefix,
    NoLiteralPrefix,
}

fn selector_class(query: &Query) -> SelectorClass {
    if query.is_exact_selector() {
        return SelectorClass::Exact;
    }
    match query.selector.first() {
        Some(SelectorSegment::Wildcard) => SelectorClass::NoLiteralPrefix,
        _ => SelectorClass::LiteralPrefix,
    }
}

fn selector_path_segments(query: &Query, limit: Option<usize>) -> Vec<PathSegment> {
    let mut segments = Vec::new();
    for segment in &query.selector {
        if limit.is_some_and(|limit| segments.len() >= limit) {
            break;
        }
        match segment {
            SelectorSegment::Key(key) => segments.push(PathSegment::Key(key.clone())),
            SelectorSegment::Index(index) => {
                segments.push(PathSegment::Index(*index as usize));
            }
            SelectorSegment::Wildcard => break,
        }
    }
    segments
}

fn literal_prefix_len(query: &Query) -> usize {
    query
        .selector
        .iter()
        .take_while(|segment| !matches!(segment, SelectorSegment::Wildcard))
        .count()
}

fn spelling_of_segments(segments: &[PathSegment]) -> String {
    let mut spelling = String::new();
    for segment in segments {
        match segment {
            PathSegment::Key(key) => {
                if !spelling.is_empty() {
                    spelling.push('.');
                }
                spelling.push_str(key);
            }
            PathSegment::Index(index) => {
                spelling.push('[');
                spelling.push_str(&index.to_string());
                spelling.push(']');
            }
        }
    }
    spelling
}

fn spelling_in_range(spelling: &str, probe: &str) -> bool {
    spelling == probe
        || spelling.starts_with(&format!("{probe}."))
        || spelling.starts_with(&format!("{probe}["))
}

fn shape_matches(selector: &[SelectorSegment], segments: &[PathSegment]) -> bool {
    selector.len() == segments.len()
        && selector
            .iter()
            .zip(segments)
            .all(|(selector, segment)| match (selector, segment) {
                (SelectorSegment::Key(key), PathSegment::Key(found)) => key == found,
                (SelectorSegment::Index(index), PathSegment::Index(found)) => {
                    *index as usize == *found
                }
                (SelectorSegment::Wildcard, _) => true,
                _ => false,
            })
}

#[derive(Clone)]
struct Candidate {
    segments: Vec<PathSegment>,
    path: String,
    collision_unknown: bool,
    secret_present: bool,
    effects_json_bytes: u64,
    operand_present: Vec<bool>,
    effects_json: Option<serde_json::Value>,
    losers_json: Option<serde_json::Value>,
    effects_view: Option<crate::effects::EffectsView>,
}

struct Admission {
    candidates: Vec<Candidate>,
    fallback_flags: Vec<bool>,
    shape_flags: Vec<bool>,
    admitted_rows: u64,
    longest_admitted: u64,
}

fn make_candidate(row: &crate::secret::VisiblePath) -> Candidate {
    Candidate {
        segments: row.segments().to_vec(),
        path: row.path().to_string(),
        collision_unknown: false,
        secret_present: false,
        effects_json_bytes: 0,
        operand_present: Vec::new(),
        effects_json: None,
        losers_json: None,
        effects_view: None,
    }
}

/// Admit candidates for the selector from the scoped visible set. The
/// production mode uses index admission plus the unindexed scoped range
/// (exact: the segment collision group); `FullWalk` is the test-only
/// ordinal that scans the whole visible set. The modes agree on rows and
/// differ in admission path and charge.
fn generate_candidates(
    mode: CandidateMode,
    class: SelectorClass,
    query: &Query,
    scoped: &[crate::secret::VisiblePath],
    index: &crate::secret::SortedPathIndex,
    probe: &str,
    entries: &[String],
) -> Admission {
    let count = scoped.len();
    if mode == CandidateMode::FullWalk {
        let mut candidates = Vec::new();
        let mut admitted = 0u64;
        for row in scoped {
            if shape_matches(&query.selector, row.segments()) {
                admitted += 1;
                candidates.push(make_candidate(row));
            }
        }
        let longest_admitted = candidates
            .iter()
            .map(|candidate| candidate.path.len() as u64)
            .max()
            .unwrap_or(0);
        return Admission {
            candidates,
            fallback_flags: vec![true; count],
            shape_flags: vec![true; count],
            admitted_rows: admitted,
            longest_admitted,
        };
    }
    match class {
        SelectorClass::Exact => {
            let selector = selector_path_segments(query, None);
            let mut candidates = Vec::new();
            for row in scoped {
                if row.segments() == selector.as_slice() {
                    candidates.push(make_candidate(row));
                }
            }
            let longest_admitted = candidates
                .iter()
                .map(|candidate| candidate.path.len() as u64)
                .max()
                .unwrap_or(0);
            Admission {
                admitted_rows: candidates.len() as u64,
                longest_admitted,
                candidates,
                fallback_flags: vec![true; count],
                shape_flags: vec![true; count],
            }
        }
        SelectorClass::NoLiteralPrefix => {
            let mut candidates = Vec::new();
            let mut admitted = 0u64;
            for row in scoped {
                if shape_matches(&query.selector, row.segments()) {
                    admitted += 1;
                    candidates.push(make_candidate(row));
                }
            }
            let longest_admitted = candidates
                .iter()
                .map(|candidate| candidate.path.len() as u64)
                .max()
                .unwrap_or(0);
            Admission {
                candidates,
                fallback_flags: vec![true; count],
                shape_flags: vec![true; count],
                admitted_rows: admitted,
                longest_admitted,
            }
        }
        SelectorClass::LiteralPrefix => {
            let mut by_spelling: std::collections::HashMap<&str, Vec<usize>> =
                std::collections::HashMap::new();
            for (position, row) in scoped.iter().enumerate() {
                by_spelling.entry(row.path()).or_default().push(position);
            }
            let mut resolved = std::collections::BTreeSet::new();
            for entry in entries {
                if let Some(rows) = by_spelling.get(entry.as_str()) {
                    resolved.extend(rows.iter().copied());
                }
            }
            let mut range_flags = vec![false; count];
            for (position, row) in scoped.iter().enumerate() {
                range_flags[position] = spelling_in_range(row.path(), probe);
            }
            let mut shape_flags = vec![false; count];
            let mut seen: std::collections::HashSet<&[PathSegment]> =
                std::collections::HashSet::new();
            for position in 0..count {
                if (resolved.contains(&position) || range_flags[position])
                    && seen.insert(scoped[position].segments())
                {
                    shape_flags[position] = true;
                }
            }
            let mut admitted_by_index = vec![false; count];
            for &position in &resolved {
                if shape_matches(&query.selector, scoped[position].segments()) {
                    admitted_by_index[position] = true;
                }
            }
            let mut admitted_by_range = vec![false; count];
            for position in 0..count {
                if !range_flags[position] {
                    continue;
                }
                if index.lookup(scoped[position].path()).is_some() {
                    continue;
                }
                if shape_matches(&query.selector, scoped[position].segments()) {
                    admitted_by_range[position] = true;
                }
            }
            let mut admitted_rows = 0u64;
            let mut longest_admitted = 0u64;
            let mut candidates = Vec::new();
            let mut deduped: std::collections::HashSet<&[PathSegment]> =
                std::collections::HashSet::new();
            for position in 0..count {
                if admitted_by_index[position] || admitted_by_range[position] {
                    admitted_rows += 1;
                    longest_admitted = longest_admitted.max(scoped[position].path().len() as u64);
                    if deduped.insert(scoped[position].segments()) {
                        candidates.push(make_candidate(&scoped[position]));
                    }
                }
            }
            Admission {
                candidates,
                fallback_flags: range_flags,
                shape_flags,
                admitted_rows,
                longest_admitted,
            }
        }
    }
}

#[derive(Debug)]
struct PlannerAbort {
    estimate: u64,
    resolve: u64,
    materialise: u64,
}

struct WorkCounter {
    total: u64,
    limit: u64,
    resolve_done: bool,
    resolve_units: u64,
}

impl WorkCounter {
    fn new(limit: u64) -> Self {
        Self {
            total: 0,
            limit,
            resolve_done: false,
            resolve_units: 0,
        }
    }

    fn charge(&mut self, increment: u64) -> Result<(), PlannerAbort> {
        self.total = self.total.saturating_add(increment);
        if self.total > self.limit {
            return Err(self.abort_at(self.total));
        }
        Ok(())
    }

    fn abort_at(&self, estimate: u64) -> PlannerAbort {
        let resolve = if self.resolve_done {
            self.resolve_units
        } else {
            estimate
        };
        PlannerAbort {
            estimate,
            resolve,
            materialise: estimate.saturating_sub(resolve),
        }
    }

    fn complete_resolve(&mut self) {
        self.resolve_units = self.total;
        self.resolve_done = true;
    }
}

fn ceil_log2(value: u64) -> u64 {
    if value <= 1 {
        0
    } else {
        64 - (value - 1).leading_zeros() as u64
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PlanTerms {
    r_visible: u64,
    r_index: u64,
    r_fallback: u64,
    r_shape: u64,
    r_dedup: u64,
    r_sort: u64,
    r_scan: u64,
    r_probe: u64,
    m_subtree: u64,
    m_predicate: u64,
    m_operand: u64,
    m_row: u64,
    m_digest: u64,
    m_sidecar: u64,
    m_detail_sort: u64,
    m_loser_sort: u64,
}

/// The M-digest charge split by primary input, captured for the charge
/// test so each canonical length is asserted separately.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct DigestTerms {
    env: u64,
    value: u64,
    value_wrapper: u64,
    secret_walk: u64,
    secret_sort: u64,
    distribution: u64,
    row_effects: u64,
    view_name: u64,
    view_query: u64,
    view_profile: u64,
    document_hash: u64,
    budget_profile: u64,
}

struct Plan {
    candidates: Vec<Candidate>,
    secret_paths: Vec<Vec<PathSegment>>,
    operand_verdicts: std::collections::HashMap<Vec<PathSegment>, bool>,
    resolve: u64,
    materialise: u64,
    terms: PlanTerms,
    digest: DigestTerms,
}

fn preset_query_work(profile: BudgetProfileName) -> u64 {
    match profile {
        BudgetProfileName::Strict => 100_000,
        BudgetProfileName::Interactive => 1_000_000,
        BudgetProfileName::Trusted => 10_000_000,
    }
}

/// The bound content hash is always `sha256:` plus 64 hex characters;
/// the planner charges this length so redaction and hashing itself can
/// wait until planning succeeds.
const DOCUMENT_HASH_LEN: u64 = 7 + 64;

#[cfg(test)]
thread_local! {
    static DOCUMENT_HASH_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Redact the evaluated value and bind its content hash. Called only after
/// the planner admits the query, so a planner refusal never pays for it.
fn bound_document_hash(
    material: &crate::secret::SecretProfile,
    value: &Value,
    schema_version: Option<&str>,
    effective_profile: Option<&str>,
    budget: &crate::eval::Budget,
    mode: crate::ir::Mode,
    capability: Option<&str>,
) -> String {
    #[cfg(test)]
    DOCUMENT_HASH_CALLS.with(|calls| calls.set(calls.get() + 1));
    let redacted = crate::convert::redact_value(material, value);
    crate::envelope::bound_content_hash(
        redacted.as_value(),
        schema_version,
        effective_profile,
        budget,
        mode,
        capability,
        crate::envelope::payload_tainted(redacted.as_value()),
    )
}

struct PlanInputs<'a> {
    query: &'a Query,
    mode: CandidateMode,
    materialise: bool,
    value: &'a Value,
    material: &'a crate::secret::SecretProfile,
    effects: &'a crate::effects::EffectMap,
    sidecar: Option<&'a SidecarContext>,
    env: &'a std::collections::BTreeMap<String, String>,
    document_hash_len: u64,
    view_name: Option<&'a str>,
    query_text: &'a str,
    effective_profile: Option<&'a str>,
    budget_profile: BudgetProfileName,
    query_work_limit: u64,
}

fn plan_query(inputs: &PlanInputs<'_>) -> Result<Plan, PlannerAbort> {
    let PlanInputs {
        query,
        mode,
        materialise,
        value,
        material,
        effects,
        sidecar,
        env,
        document_hash_len,
        view_name,
        query_text,
        effective_profile,
        budget_profile,
        query_work_limit,
    } = *inputs;
    let mut terms = PlanTerms::default();
    let class = selector_class(query);
    let index = material.path_index();
    let limit = query_work_limit;
    let cap = limit as usize;
    let selector_len = query.selector.len() as u64;
    let mut counter = WorkCounter::new(limit);

    let prefix_len = literal_prefix_len(query);
    let prefix_segments = selector_path_segments(query, Some(prefix_len));
    let probe = spelling_of_segments(&prefix_segments);
    let exact_segments = selector_path_segments(query, None);
    let exact_spelling = spelling_of_segments(&exact_segments);
    let scope = match (mode, class) {
        (CandidateMode::FullWalk, _) | (_, SelectorClass::NoLiteralPrefix) => {
            crate::secret::VisibleScope::All
        }
        (_, SelectorClass::Exact) => crate::secret::VisibleScope::Exact {
            segments: exact_segments.clone(),
            probe_spelling: exact_spelling.clone(),
        },
        (_, SelectorClass::LiteralPrefix) => crate::secret::VisibleScope::LiteralPrefix {
            segments: prefix_segments.clone(),
            probe_spelling: probe.clone(),
        },
    };
    let (scoped, visible_visits) = material
        .query_visible_paths_scoped_capped(value, &scope, cap)
        .map_err(|bound| PlannerAbort {
            estimate: bound as u64,
            resolve: bound as u64,
            materialise: 0,
        })?;
    counter.charge(visible_visits as u64)?;
    terms.r_visible = visible_visits as u64;

    let entries: Vec<String> = match class {
        SelectorClass::LiteralPrefix if mode == CandidateMode::IndexAdmission => index
            .lookup_prefix(&probe)
            .map(|(path, _)| path.to_string())
            .collect(),
        _ => Vec::new(),
    };
    if mode == CandidateMode::IndexAdmission && class == SelectorClass::Exact {
        let _ = index.lookup(&exact_spelling);
    }

    let r_index = match (mode, class) {
        (CandidateMode::FullWalk, _) => 0,
        (_, SelectorClass::NoLiteralPrefix) => 0,
        (_, SelectorClass::Exact) => 1,
        (_, SelectorClass::LiteralPrefix) => entries.len() as u64,
    };
    counter.charge(r_index)?;
    terms.r_index = r_index;
    let fallback_count = if mode == CandidateMode::FullWalk {
        scoped.len() as u64
    } else {
        (match class {
            SelectorClass::Exact => scoped
                .iter()
                .filter(|row| row.path() == exact_spelling)
                .count(),
            SelectorClass::LiteralPrefix => scoped
                .iter()
                .filter(|row| spelling_in_range(row.path(), &probe))
                .count(),
            SelectorClass::NoLiteralPrefix => scoped.len(),
        }) as u64
    };
    counter.charge(fallback_count)?;
    terms.r_fallback = fallback_count;

    let admission = generate_candidates(mode, class, query, &scoped, index, &probe, &entries);
    let mut candidates = admission.candidates;
    let row_count = scoped.len();
    let longest_scoped = scoped.iter().map(|row| row.path().len()).max().unwrap_or(0) as u64;
    let scan_factor = selector_len.saturating_mul(longest_scoped.saturating_add(1));
    let mut shape_count = 0u64;
    let mut scan_units = 0u64;
    for position in 0..row_count {
        let shape = u64::from(admission.shape_flags[position]);
        let fallback = u64::from(admission.fallback_flags[position]);
        let scan = if class == SelectorClass::NoLiteralPrefix || mode == CandidateMode::FullWalk {
            1u64.saturating_add(scan_factor)
        } else {
            shape.saturating_add(fallback).saturating_mul(scan_factor)
        };
        let increment = shape.saturating_add(scan);
        counter.charge(increment)?;
        shape_count = shape_count.saturating_add(shape);
        scan_units = scan_units.saturating_add(scan);
    }
    terms.r_shape = shape_count;
    terms.r_scan = scan_units;

    let index_len = index.len() as u64;
    let log_index = ceil_log2(index_len.saturating_add(1));
    let probe_len = probe.len() as u64;
    match (mode, class) {
        (CandidateMode::FullWalk, _) | (_, SelectorClass::NoLiteralPrefix) => {}
        (_, SelectorClass::Exact) => {
            let p1 = log_index.saturating_mul(probe_len.saturating_add(1));
            let p2 = probe_len.saturating_add(1);
            counter.charge(p1)?;
            counter.charge(p2)?;
            terms.r_probe = p1.saturating_add(p2);
        }
        (_, SelectorClass::LiteralPrefix) => {
            let p1 = 5u64
                .saturating_mul(log_index)
                .saturating_mul(probe_len.saturating_add(1));
            counter.charge(p1)?;
            let p2 = entries
                .iter()
                .map(|entry| entry.len() as u64 + 1)
                .fold(0u64, u64::saturating_add);
            counter.charge(p2)?;
            let p3 = scoped
                .iter()
                .filter(|row| spelling_in_range(row.path(), &probe))
                .map(|row| log_index.saturating_mul(row.path().len() as u64 + 1))
                .fold(0u64, u64::saturating_add);
            counter.charge(p3)?;
            terms.r_probe = p1.saturating_add(p2).saturating_add(p3);
        }
    }
    let candidate_rows = candidates.len() as u64;
    let admitted_rows = admission.admitted_rows;
    let longest_admitted = admission.longest_admitted;
    let longest_candidate = candidates
        .iter()
        .map(|candidate| candidate.path.len() as u64)
        .max()
        .unwrap_or(0);
    let scoped_map_term =
        if class == SelectorClass::NoLiteralPrefix || mode == CandidateMode::FullWalk {
            0
        } else {
            (row_count as u64).saturating_mul(longest_scoped.saturating_add(1))
        };
    let dedup = candidate_rows
        .saturating_add(admitted_rows.saturating_mul(longest_admitted.saturating_add(1)))
        .saturating_add(scoped_map_term);
    counter.charge(dedup)?;
    terms.r_dedup = dedup;
    let sort = candidate_rows
        .saturating_mul(ceil_log2(candidate_rows.saturating_add(1)))
        .saturating_mul(longest_candidate.saturating_add(1));
    counter.charge(sort)?;
    terms.r_sort = sort;
    counter.complete_resolve();
    let resolve = counter.total;

    let primaries = comparison_primaries(query);
    let (ast_nodes, literal_bytes) = ast_stats(query);
    let mut detail_all = 0u64;
    let mut longest_detail = 0u64;
    let mut loser_all = 0u64;
    let mut longest_loser = 0u64;
    let m_subtree_start = counter.total;
    let mut row_effects_bytes = Vec::with_capacity(candidates.len());
    for candidate in &mut candidates {
        let row_value = resolve_row(value, &candidate.segments);
        let path_bytes = candidate.path.len() as u64;
        counter.charge(2u64.saturating_mul(path_bytes.saturating_add(1)))?;
        if let Some(row_value) = row_value {
            candidate.secret_present = charge_value_walk(row_value, &mut counter)?;
        }
        counter.charge(1)?;
        let count = {
            let mut charge =
                |increment: u64| counter.charge(increment).map_err(|abort| abort.estimate);
            effects.count_subtree_planner(&candidate.path, true, &mut charge)
        };
        let count = match count {
            Ok(count) => count,
            Err(estimate) => return Err(counter.abort_at(estimate)),
        };
        candidate.effects_json_bytes = count.effects_json_bytes;
        row_effects_bytes.push(count.effects_json_bytes);
        detail_all = detail_all.saturating_add(count.detail_entries);
        longest_detail = longest_detail.max(count.longest_detail_label);
        loser_all = loser_all.saturating_add(count.loser_entries);
        longest_loser = longest_loser.max(count.longest_loser_entry_bytes);
        candidate.operand_present = Vec::with_capacity(primaries.len());
        for primary in &primaries {
            let operand_value = match primary {
                Operand::Value => row_value,
                Operand::Path(relative) => row_value.and_then(|row| resolve_operand(row, relative)),
            };
            candidate.operand_present.push(operand_value.is_some());
            let spelling = operand_spelling(&candidate.segments, &candidate.path, primary);
            let spelling_bytes = spelling.len() as u64;
            counter.charge(2u64.saturating_mul(spelling_bytes.saturating_add(1)))?;
            if let Some(operand_value) = operand_value {
                let _ = charge_value_walk(operand_value, &mut counter)?;
            }
            counter.charge(1)?;
            let count = {
                let mut charge =
                    |increment: u64| counter.charge(increment).map_err(|abort| abort.estimate);
                effects.count_subtree_planner(&spelling, false, &mut charge)
            };
            if let Err(estimate) = count {
                return Err(counter.abort_at(estimate));
            }
        }
    }
    terms.m_subtree = counter.total.saturating_sub(m_subtree_start);
    let m_predicate = candidate_rows
        .saturating_mul(1u64.saturating_add(ast_nodes))
        .saturating_add(candidate_rows.saturating_mul(literal_bytes));
    counter.charge(m_predicate)?;
    terms.m_predicate = m_predicate;

    let mut walk_summand = 0u64;
    for primary in &primaries_meta(query) {
        match primary {
            Primary::Compare(Operand::Value) => walk_summand = walk_summand.saturating_add(1),
            Primary::Compare(Operand::Path(relative)) => {
                walk_summand = walk_summand.saturating_add(operand_walk_units(relative));
            }
            Primary::Has(relative) => {
                walk_summand = walk_summand.saturating_add(operand_walk_units(relative));
            }
            Primary::Type => {}
        }
    }
    walk_summand = walk_summand.saturating_mul(candidate_rows);
    let operand_term_start = counter.total;
    let mut candidate_probe_visits = 0u64;
    counter.charge(walk_summand)?;

    if class == SelectorClass::LiteralPrefix {
        let total_before = operand_term_start;
        let mut prior = 0u64;
        let walk_exceeds = walk_summand > limit.saturating_sub(total_before);
        if !walk_exceeds {
            for candidate in &mut candidates {
                let cap_here = limit
                    .saturating_sub(total_before)
                    .saturating_sub(walk_summand)
                    .saturating_sub(prior);
                let probe_result = material.query_visible_paths_scoped_capped(
                    value,
                    &crate::secret::VisibleScope::Exact {
                        segments: candidate.segments.clone(),
                        probe_spelling: candidate.path.clone(),
                    },
                    cap_here as usize,
                );
                match probe_result {
                    Ok((rows, visits)) => {
                        counter.charge(visits as u64)?;
                        prior = prior.saturating_add(visits as u64);
                        candidate_probe_visits =
                            candidate_probe_visits.saturating_add(visits as u64);
                        candidate.collision_unknown = rows
                            .iter()
                            .any(|row| row.segments() != candidate.segments.as_slice());
                    }
                    Err(bound) => {
                        let estimate = total_before
                            .saturating_add(walk_summand)
                            .saturating_add(prior)
                            .saturating_add(bound as u64);
                        return Err(counter.abort_at(estimate));
                    }
                }
            }
        }
    } else {
        let collision_counts: std::collections::HashMap<&str, usize> =
            if class == SelectorClass::NoLiteralPrefix {
                let mut counts = std::collections::HashMap::new();
                for row in &scoped {
                    *counts.entry(row.path()).or_insert(0) += 1;
                }
                counts
            } else {
                std::collections::HashMap::new()
            };
        for candidate in &mut candidates {
            candidate.collision_unknown = if class == SelectorClass::NoLiteralPrefix {
                collision_counts
                    .get(candidate.path.as_str())
                    .copied()
                    .unwrap_or(0)
                    > 1
                    || (candidate.segments.len() == 1
                        && matches!(&candidate.segments[0], PathSegment::Key(key) if key.is_empty()))
            } else {
                collision_verdict(&scoped, candidate, false)
            };
        }
    }

    let mut operand_verdicts: std::collections::HashMap<Vec<PathSegment>, bool> =
        std::collections::HashMap::new();
    {
        let total_before = operand_term_start;
        let mut prior = candidate_probe_visits;
        let walk_exceeds = walk_summand > limit.saturating_sub(total_before);
        if !walk_exceeds {
            for candidate in &candidates {
                for (index, primary) in primaries.iter().enumerate() {
                    if !candidate.operand_present[index] {
                        continue;
                    }
                    if matches!(primary, Operand::Value) {
                        operand_verdicts
                            .entry(candidate.segments.clone())
                            .or_insert(candidate.collision_unknown);
                        continue;
                    }
                    let segments = operand_segments(&candidate.segments, primary);
                    if operand_verdicts.contains_key(&segments) {
                        continue;
                    }
                    let spelling = operand_spelling(&candidate.segments, &candidate.path, primary);
                    let cap_here = limit
                        .saturating_sub(total_before)
                        .saturating_sub(walk_summand)
                        .saturating_sub(prior);
                    let probe_result = material.query_visible_paths_scoped_capped(
                        value,
                        &crate::secret::VisibleScope::Exact {
                            segments: segments.clone(),
                            probe_spelling: spelling,
                        },
                        cap_here as usize,
                    );
                    match probe_result {
                        Ok((rows, visits)) => {
                            counter.charge(visits as u64)?;
                            prior = prior.saturating_add(visits as u64);
                            let verdict =
                                rows.iter().any(|row| row.segments() != segments.as_slice());
                            operand_verdicts.insert(segments, verdict);
                        }
                        Err(bound) => {
                            let estimate = total_before
                                .saturating_add(walk_summand)
                                .saturating_add(prior)
                                .saturating_add(bound as u64);
                            return Err(counter.abort_at(estimate));
                        }
                    }
                }
            }
        }
    }
    terms.m_operand = counter.total.saturating_sub(operand_term_start);
    if let Some(sidecar) = sidecar {
        let sidecar_units = sidecar.material.path_index().accounted_bytes() as u64;
        counter.charge(sidecar_units)?;
        terms.m_sidecar = sidecar_units;
    }

    let detail_sort = detail_all
        .saturating_mul(ceil_log2(detail_all.saturating_add(1)))
        .saturating_mul(longest_detail.saturating_add(1));
    counter.charge(detail_sort)?;
    terms.m_detail_sort = detail_sort;
    let loser_sort = loser_all
        .saturating_mul(ceil_log2(loser_all.saturating_add(1)))
        .saturating_mul(longest_loser.saturating_add(1));
    counter.charge(loser_sort)?;
    terms.m_loser_sort = loser_sort;
    let m_digest_start = counter.total;
    let mut secret_paths = Vec::new();
    let mut digest = DigestTerms::default();
    if materialise {
        let env_len = env_json_len(env);
        counter.charge(env_len)?;
        digest.env = env_len;
        let value_len = value_encoding_len(value, &mut counter)?;
        let value_wrapper = 2u64
            .saturating_add(json_string_len("view-value"))
            .saturating_add(1);
        counter.charge(value_wrapper)?;
        digest.value = value_len;
        digest.value_wrapper = value_wrapper;
        let _ = (value_len, value_wrapper);
        let mut secrets = Vec::new();
        let secret_walk_start = counter.total;
        charge_distribution_walk(value, &mut counter, &mut Vec::new(), &mut secrets)?;
        digest.secret_walk = counter.total.saturating_sub(secret_walk_start);
        let secret_count = secrets.len() as u64;
        let longest_secret = secrets
            .iter()
            .map(|segments| segment_encoding_len(segments))
            .max()
            .unwrap_or(0);
        let secret_sort = secret_count
            .saturating_mul(ceil_log2(secret_count.saturating_add(1)))
            .saturating_mul(longest_secret.saturating_add(1));
        counter.charge(secret_sort)?;
        digest.secret_sort = secret_sort;
        let distribution_len = {
            let mut charge =
                |increment: u64| counter.charge(increment).map_err(|abort| abort.estimate);
            match effects.distribution_json_len(&secrets, &mut charge) {
                Ok(length) => length,
                Err(estimate) => return Err(counter.abort_at(estimate)),
            }
        };
        digest.distribution = distribution_len;
        let _ = distribution_len;
        let (row_prefix, row_entries, row_closing) =
            row_effects_input_parts(&candidates, &row_effects_bytes, effects.is_truncated());
        counter.charge(row_prefix)?;
        let mut row_effects_len = row_prefix;
        for entry in row_entries {
            counter.charge(entry)?;
            row_effects_len = row_effects_len.saturating_add(entry);
        }
        counter.charge(row_closing)?;
        digest.row_effects = row_effects_len.saturating_add(row_closing);
        if let Some(view_name) = view_name {
            let len = domain_input_len("view-name", view_name);
            counter.charge(len)?;
            digest.view_name = len;
        }
        let query_len = domain_input_len("view-query", query_text);
        counter.charge(query_len)?;
        digest.view_query = query_len;
        if let Some(profile) = effective_profile {
            let len = domain_input_len("view-profile", profile);
            counter.charge(len)?;
            digest.view_profile = len;
        }
        counter.charge(document_hash_len)?;
        digest.document_hash = document_hash_len;
        let budget_len = budget_profile.as_str().len() as u64;
        counter.charge(budget_len)?;
        digest.budget_profile = budget_len;
        secret_paths = secrets;
    }
    terms.m_digest = counter.total.saturating_sub(m_digest_start);
    debug_assert_eq!(
        terms.m_digest,
        digest
            .env
            .saturating_add(digest.value)
            .saturating_add(digest.value_wrapper)
            .saturating_add(digest.secret_walk)
            .saturating_add(digest.secret_sort)
            .saturating_add(digest.distribution)
            .saturating_add(digest.row_effects)
            .saturating_add(digest.view_name)
            .saturating_add(digest.view_query)
            .saturating_add(digest.view_profile)
            .saturating_add(digest.document_hash)
            .saturating_add(digest.budget_profile),
        "the M-digest is the sum of its captured components: {digest:?}"
    );
    let row_units: Vec<u64> = candidates
        .iter()
        .map(|candidate| {
            candidate
                .segments
                .iter()
                .map(|segment| match segment {
                    PathSegment::Key(key) => key.len() as u64 + 1,
                    PathSegment::Index(_) => 1,
                })
                .fold(0u64, u64::saturating_add)
        })
        .collect();
    terms.m_row = row_units
        .iter()
        .fold(0u64, |total, units| total.saturating_add(*units));
    for (position, units) in row_units.iter().enumerate() {
        if position + 1 == row_units.len() {
            counter.total = counter.total.saturating_add(*units);
        } else {
            counter.charge(*units)?;
        }
    }
    if counter.total > limit {
        return Err(counter.abort_at(counter.total));
    }
    let materialise_units = counter.total.saturating_sub(resolve);
    debug_assert_eq!(
        terms
            .r_visible
            .saturating_add(terms.r_index)
            .saturating_add(terms.r_fallback)
            .saturating_add(terms.r_shape)
            .saturating_add(terms.r_dedup)
            .saturating_add(terms.r_sort)
            .saturating_add(terms.r_scan)
            .saturating_add(terms.r_probe)
            .saturating_add(terms.m_subtree)
            .saturating_add(terms.m_predicate)
            .saturating_add(terms.m_operand)
            .saturating_add(terms.m_row)
            .saturating_add(terms.m_digest)
            .saturating_add(terms.m_sidecar)
            .saturating_add(terms.m_detail_sort)
            .saturating_add(terms.m_loser_sort),
        resolve.saturating_add(materialise_units),
        "the counted terms must sum to the estimate: {:?}",
        terms
    );
    sort_candidates(&mut candidates);
    secret_paths.sort_by(|left, right| {
        encoding_json(left)
            .to_string()
            .cmp(&encoding_json(right).to_string())
    });
    let plan = Plan {
        candidates,
        secret_paths,
        operand_verdicts,
        resolve,
        materialise: materialise_units,
        terms,
        digest,
    };
    debug_assert_eq!(plan.digest, digest);
    Ok(plan)
}

#[derive(Clone)]
enum Primary {
    Compare(Operand),
    Has(Vec<RelSegment>),
    Type,
}

fn primaries_meta(query: &Query) -> Vec<Primary> {
    let mut out = Vec::new();
    if let Some(expression) = &query.predicate {
        collect_primaries(expression, &mut out);
    }
    out
}

fn comparison_primaries(query: &Query) -> Vec<Operand> {
    primaries_meta(query)
        .into_iter()
        .filter_map(|primary| match primary {
            Primary::Compare(operand) => Some(operand),
            _ => None,
        })
        .collect()
}

fn collect_primaries(expression: &Expr, out: &mut Vec<Primary>) {
    match expression {
        Expr::Or(left, right) | Expr::And(left, right) => {
            collect_primaries(left, out);
            collect_primaries(right, out);
        }
        Expr::Not(inner) => collect_primaries(inner, out),
        Expr::Compare { operand, .. } => out.push(Primary::Compare(operand.clone())),
        Expr::Has(relative) => out.push(Primary::Has(relative.clone())),
        Expr::Type(_) => out.push(Primary::Type),
    }
}

fn ast_stats(query: &Query) -> (u64, u64) {
    fn walk(expression: &Expr, nodes: &mut u64, bytes: &mut u64) {
        *nodes = nodes.saturating_add(1);
        match expression {
            Expr::Or(left, right) | Expr::And(left, right) => {
                walk(left, nodes, bytes);
                walk(right, nodes, bytes);
            }
            Expr::Not(inner) => walk(inner, nodes, bytes),
            Expr::Compare { literal, .. } => {
                if let Literal::String(text) = literal {
                    *bytes = bytes.saturating_add(text.len() as u64);
                }
            }
            Expr::Has(_) | Expr::Type(_) => {}
        }
    }
    let mut nodes = 0u64;
    let mut bytes = 0u64;
    if let Some(expression) = &query.predicate {
        walk(expression, &mut nodes, &mut bytes);
    }
    (nodes, bytes)
}

fn operand_walk_units(relative: &[RelSegment]) -> u64 {
    (relative.len() as u64).saturating_add(
        relative
            .iter()
            .map(|segment| match segment {
                RelSegment::Key(key) => key.len() as u64,
                RelSegment::Index(_) => 0,
            })
            .fold(0u64, u64::saturating_add),
    )
}

fn operand_segments(row: &[PathSegment], operand: &Operand) -> Vec<PathSegment> {
    let mut segments = row.to_vec();
    if let Operand::Path(relative) = operand {
        for segment in relative {
            segments.push(match segment {
                RelSegment::Key(key) => PathSegment::Key(key.clone()),
                RelSegment::Index(index) => PathSegment::Index(*index as usize),
            });
        }
    }
    segments
}

fn operand_spelling(row: &[PathSegment], row_path: &str, operand: &Operand) -> String {
    match operand {
        Operand::Value => row_path.to_string(),
        Operand::Path(_) => spelling_of_segments(&operand_segments(row, operand)),
    }
}

fn resolve_row<'a>(value: &'a Value, segments: &[PathSegment]) -> Option<&'a Value> {
    let mut current = value;
    for segment in segments {
        match (current, segment) {
            (Value::Table(table), PathSegment::Key(key)) => current = table.get(key)?,
            (Value::Array(values), PathSegment::Index(index)) => {
                current = values.get(*index)?;
            }
            (Value::Secret(_), _) | (Value::Blob { .. }, _) => return None,
            _ => return None,
        }
    }
    Some(current)
}

fn collision_verdict(
    scoped: &[crate::secret::VisiblePath],
    candidate: &Candidate,
    force_empty_key: bool,
) -> bool {
    if force_empty_key
        && candidate.segments.len() == 1
        && matches!(&candidate.segments[0], PathSegment::Key(key) if key.is_empty())
    {
        return true;
    }
    scoped
        .iter()
        .any(|row| row.path() == candidate.path && row.segments() != candidate.segments.as_slice())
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

fn sort_candidates(candidates: &mut [Candidate]) {
    candidates.sort_by(|left, right| {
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

/// Walks a value subtree preorder, charging one unit per node and
/// reporting whether a `Secret` variant appears. Aborts at the first node
/// past the planner limit, visiting no further node.
fn charge_value_walk(value: &Value, counter: &mut WorkCounter) -> Result<bool, PlannerAbort> {
    counter.charge(1)?;
    match value {
        Value::Secret(_) => Ok(true),
        Value::Array(values) => {
            let mut found = false;
            for item in values {
                if charge_value_walk(item, counter)? {
                    found = true;
                }
            }
            Ok(found)
        }
        Value::Table(table) => {
            let mut found = false;
            for item in table.values() {
                if charge_value_walk(item, counter)? {
                    found = true;
                }
            }
            Ok(found)
        }
        _ => Ok(false),
    }
}

fn charge_distribution_walk(
    value: &Value,
    counter: &mut WorkCounter,
    segments: &mut Vec<PathSegment>,
    secrets: &mut Vec<Vec<PathSegment>>,
) -> Result<(), PlannerAbort> {
    counter.charge(1)?;
    match value {
        Value::Secret(_) => {
            secrets.push(segments.clone());
        }
        Value::Array(values) => {
            for (index, item) in values.iter().enumerate() {
                segments.push(PathSegment::Index(index));
                charge_distribution_walk(item, counter, segments, secrets)?;
                segments.pop();
            }
        }
        Value::Table(table) => {
            for (key, item) in table {
                segments.push(PathSegment::Key(key.clone()));
                charge_distribution_walk(item, counter, segments, secrets)?;
                segments.pop();
            }
        }
        _ => {}
    }
    Ok(())
}

fn row_effects_input_parts(
    candidates: &[Candidate],
    effects_bytes: &[u64],
    effect_map_truncated: bool,
) -> (u64, Vec<u64>, u64) {
    let mut entries = Vec::with_capacity(candidates.len());
    for (position, candidate) in candidates.iter().enumerate() {
        let entry = 6u64
            .saturating_add(segment_encoding_len(&candidate.segments))
            .saturating_add(effects_bytes[position])
            .saturating_add(if candidate.secret_present { 4 } else { 5 })
            .saturating_add(if candidate.collision_unknown { 4 } else { 5 })
            .saturating_add(if position > 0 { 1 } else { 0 });
        entries.push(entry);
    }
    let prefix = 1u64
        .saturating_add(json_key_len("distribution"))
        .saturating_add(1)
        .saturating_add(66)
        .saturating_add(1)
        .saturating_add(json_key_len("effect_map_truncated"))
        .saturating_add(1)
        .saturating_add(if effect_map_truncated { 4 } else { 5 })
        .saturating_add(1)
        .saturating_add(json_key_len("rows"))
        .saturating_add(1)
        .saturating_add(1);
    (prefix, entries, 2)
}

fn json_key_len(key: &str) -> u64 {
    serde_json::to_string(key)
        .map(|text| text.len() as u64)
        .unwrap_or(0)
}

fn json_array_len(items: impl Iterator<Item = u64>, count: u64) -> u64 {
    let item_bytes = items.fold(0u64, u64::saturating_add);
    2u64.saturating_add(item_bytes)
        .saturating_add(count.saturating_sub(1))
}

fn segment_encoding_len(segments: &[PathSegment]) -> u64 {
    json_array_len(
        segments.iter().map(|segment| match segment {
            PathSegment::Key(key) => 1u64
                .saturating_add(json_key_len("key"))
                .saturating_add(1)
                .saturating_add(json_string_len(key))
                .saturating_add(1),
            PathSegment::Index(index) => 1u64
                .saturating_add(json_key_len("index"))
                .saturating_add(1)
                .saturating_add(index.to_string().len() as u64)
                .saturating_add(1),
        }),
        segments.len() as u64,
    )
}

fn json_string_len(text: &str) -> u64 {
    serde_json::to_string(text)
        .map(|value| value.len() as u64)
        .unwrap_or(0)
}

fn domain_input_len(domain: &str, text: &str) -> u64 {
    2u64.saturating_add(json_string_len(domain))
        .saturating_add(1)
        .saturating_add(json_string_len(text))
}

fn env_json_len(env: &std::collections::BTreeMap<String, String>) -> u64 {
    let mut total = 2u64;
    for (index, (name, value)) in env.iter().enumerate() {
        if index > 0 {
            total = total.saturating_add(1);
        }
        total = total
            .saturating_add(json_string_len(name))
            .saturating_add(1)
            .saturating_add(json_string_len(value));
    }
    total
}

fn encoding_json(segments: &[PathSegment]) -> serde_json::Value {
    serde_json::Value::Array(
        segments
            .iter()
            .map(|segment| match segment {
                PathSegment::Key(key) => serde_json::Value::Array(vec![
                    serde_json::Value::String("key".into()),
                    serde_json::Value::String(key.clone()),
                ]),
                PathSegment::Index(index) => serde_json::Value::Array(vec![
                    serde_json::Value::String("index".into()),
                    serde_json::Value::from(*index as u64),
                ]),
            })
            .collect(),
    )
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

fn unit_encoding(unit: &crate::types::Unit) -> serde_json::Value {
    match unit {
        crate::types::Unit::Custom(text) => serde_json::Value::Array(vec![
            serde_json::Value::String("custom".into()),
            serde_json::Value::String(text.clone()),
        ]),
        other => serde_json::Value::Array(vec![
            serde_json::Value::String("unit".into()),
            serde_json::Value::String(format!("{other:?}")),
        ]),
    }
}

fn encode_value(value: &Value) -> serde_json::Value {
    use serde_json::Value as Json;
    match value {
        Value::Null => Json::Array(vec![Json::String("null".into())]),
        Value::Bool(value) => Json::Array(vec![Json::String("bool".into()), Json::Bool(*value)]),
        Value::Int(value) => Json::Array(vec![
            Json::String("int".into()),
            Json::String(value.to_string()),
        ]),
        Value::Float(value) => Json::Array(vec![
            Json::String("float".into()),
            Json::String(format!("{:016x}", value.to_bits())),
        ]),
        Value::String(value) => Json::Array(vec![
            Json::String("string".into()),
            Json::String(value.clone()),
        ]),
        Value::DurationMs(value) => Json::Array(vec![
            Json::String("duration-ms".into()),
            Json::String(value.to_string()),
        ]),
        Value::Instant(value) => Json::Array(vec![
            Json::String("instant".into()),
            Json::String(value.to_string()),
        ]),
        Value::Quantity(number, unit) => Json::Array(vec![
            Json::String("quantity".into()),
            Json::String(format!("{:016x}", number.to_bits())),
            unit_encoding(unit),
        ]),
        Value::Array(values) => Json::Array(vec![
            Json::String("array".into()),
            Json::Array(values.iter().map(encode_value).collect()),
        ]),
        Value::Table(table) => {
            let mut entries: Vec<(&String, &Value)> = table.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            Json::Array(vec![
                Json::String("table".into()),
                Json::Array(
                    entries
                        .into_iter()
                        .map(|(key, value)| {
                            Json::Array(vec![Json::String(key.clone()), encode_value(value)])
                        })
                        .collect(),
                ),
            ])
        }
        Value::Secret(secret) => Json::Array(vec![
            Json::String("secret".into()),
            Json::String(secret.to_string()),
        ]),
        Value::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => Json::Array(vec![
            Json::String("blob".into()),
            Json::String(hex_bytes(hash)),
            Json::String(size.to_string()),
            Json::Bool(*tainted),
            Json::String(media_type.clone()),
            match payload {
                Some(payload) => Json::Array(vec![
                    Json::String("payload".into()),
                    Json::String(hex_bytes(payload)),
                ]),
                None => Json::Null,
            },
        ]),
    }
}

fn value_encoding_len(value: &Value, counter: &mut WorkCounter) -> Result<u64, PlannerAbort> {
    let mut tokens = TokenBudget { total: 0 };
    enc_len(value, counter, &mut tokens)?;
    Ok(tokens.total)
}

struct TokenBudget {
    total: u64,
}

impl TokenBudget {
    fn token(&mut self, bytes: u64) {
        self.total = self.total.saturating_add(bytes);
    }
}

fn enc_len(
    value: &Value,
    counter: &mut WorkCounter,
    tokens: &mut TokenBudget,
) -> Result<(), PlannerAbort> {
    match value {
        Value::Null => {
            tokens.token(1 + json_string_len("null") + 1);
            counter.charge(1 + json_string_len("null") + 1)
        }
        Value::Bool(value) => {
            let len = 1u64
                .saturating_add(json_string_len("bool"))
                .saturating_add(1)
                .saturating_add(if *value { 4 } else { 5 })
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
        Value::Int(value) => {
            let len = 1u64
                .saturating_add(json_string_len("int"))
                .saturating_add(1)
                .saturating_add(json_string_len(&value.to_string()))
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
        Value::Float(value) => {
            let len = 1u64
                .saturating_add(json_string_len("float"))
                .saturating_add(1)
                .saturating_add(json_string_len(&format!("{:016x}", value.to_bits())))
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
        Value::String(value) => {
            let len = 1u64
                .saturating_add(json_string_len("string"))
                .saturating_add(1)
                .saturating_add(json_string_len(value))
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
        Value::Instant(value) => {
            let len = 1u64
                .saturating_add(json_string_len("instant"))
                .saturating_add(1)
                .saturating_add(json_string_len(&value.to_string()))
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
        Value::DurationMs(value) => {
            let len = 1u64
                .saturating_add(json_string_len("duration-ms"))
                .saturating_add(1)
                .saturating_add(json_string_len(&value.to_string()))
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
        Value::Quantity(number, unit) => {
            let head = 1u64
                .saturating_add(json_string_len("quantity"))
                .saturating_add(1)
                .saturating_add(json_string_len(&format!("{:016x}", number.to_bits())))
                .saturating_add(1);
            tokens.token(head);
            counter.charge(head)?;
            enc_unit(unit, counter, tokens)?;
            tokens.token(1);
            counter.charge(1)
        }
        Value::Array(values) => {
            let head = 1u64
                .saturating_add(json_string_len("array"))
                .saturating_add(1)
                .saturating_add(1);
            tokens.token(head);
            counter.charge(head)?;
            for (index, item) in values.iter().enumerate() {
                if index > 0 {
                    tokens.token(1);
                    counter.charge(1)?;
                }
                enc_len(item, counter, tokens)?;
            }
            tokens.token(2);
            counter.charge(2)
        }
        Value::Table(table) => {
            let head = 1u64
                .saturating_add(json_string_len("table"))
                .saturating_add(1)
                .saturating_add(1);
            tokens.token(head);
            counter.charge(head)?;
            let mut entries: Vec<(&String, &Value)> = table.iter().collect();
            entries.sort_by(|left, right| left.0.cmp(right.0));
            for (index, (key, item)) in entries.into_iter().enumerate() {
                if index > 0 {
                    tokens.token(1);
                    counter.charge(1)?;
                }
                let pair = 1u64.saturating_add(json_string_len(key)).saturating_add(1);
                tokens.token(pair);
                counter.charge(pair)?;
                enc_len(item, counter, tokens)?;
                tokens.token(1);
                counter.charge(1)?;
            }
            tokens.token(2);
            counter.charge(2)
        }
        Value::Secret(secret) => {
            let len = 1u64
                .saturating_add(json_string_len("secret"))
                .saturating_add(1)
                .saturating_add(json_string_len(secret))
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
        Value::Blob {
            hash,
            size,
            tainted,
            media_type,
            payload,
        } => {
            let head = 1u64
                .saturating_add(json_string_len("blob"))
                .saturating_add(1)
                .saturating_add(json_string_len(&hex_bytes(hash)))
                .saturating_add(1)
                .saturating_add(json_string_len(&size.to_string()))
                .saturating_add(1)
                .saturating_add(if *tainted { 4 } else { 5 })
                .saturating_add(1)
                .saturating_add(json_string_len(media_type))
                .saturating_add(1);
            tokens.token(head);
            counter.charge(head)?;
            match payload {
                Some(payload) => {
                    let len = 1u64
                        .saturating_add(json_string_len("payload"))
                        .saturating_add(1)
                        .saturating_add(json_string_len(&hex_bytes(payload)))
                        .saturating_add(1);
                    tokens.token(len);
                    counter.charge(len)?;
                }
                None => {
                    tokens.token(4);
                    counter.charge(4)?;
                }
            }
            tokens.token(1);
            counter.charge(1)
        }
    }
}

fn enc_unit(
    unit: &crate::types::Unit,
    counter: &mut WorkCounter,
    tokens: &mut TokenBudget,
) -> Result<(), PlannerAbort> {
    match unit {
        crate::types::Unit::Custom(text) => {
            let len = 1u64
                .saturating_add(json_string_len("custom"))
                .saturating_add(1)
                .saturating_add(json_string_len(text))
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
        other => {
            let len = 1u64
                .saturating_add(json_string_len("unit"))
                .saturating_add(1)
                .saturating_add(json_string_len(&format!("{other:?}")))
                .saturating_add(1);
            tokens.token(len);
            counter.charge(len)
        }
    }
}

// ---------------------------------------------------------------------
// Success pipeline: planner, memo, predicate, report

fn finish_success(
    request: &QueryRequest,
    sidecar: Option<SidecarContext>,
    document: DocumentContext,
    cache: &mut ViewCache,
    mode: CandidateMode,
) -> Result<QueryReport, QueryFailure> {
    let DocumentContext {
        module,
        value,
        charge,
        layers,
        merges,
        material,
        diagnostics: document_diagnostics,
    } = document;
    let view_name = request.view_name.as_deref();
    let query = match (&request.query, view_name, sidecar.as_ref()) {
        (Some(query), _, _) => query.clone(),
        (None, Some(name), Some(sidecar)) => sidecar
            .queries
            .get(name)
            .expect("validated view resolves")
            .clone(),
        _ => unreachable!("validate guarantees a query or a view"),
    };
    let query_text = sidecar
        .as_ref()
        .map(|sidecar| sidecar.selected_text.clone())
        .unwrap_or_else(|| query.text().to_string());
    let effective_profile = effective_profile_selector(&module, request.profile.as_deref());
    let schema_version = crate::envelope::document_schema_version(&module);
    let profiles: Vec<&crate::secret::SecretProfile> = match sidecar.as_ref() {
        Some(sidecar) => vec![&material, &sidecar.material],
        None => vec![&material],
    };
    let document_fallback = fallback_name(request, false, &profiles);
    let mut raw_wrapper = Vec::new();
    let mut document_variant = Vec::new();
    if let Some(sidecar) = sidecar.as_ref() {
        partition_diagnostics(
            &sidecar.diagnostics,
            &mut raw_wrapper,
            &mut document_variant,
        );
    }
    partition_diagnostics(
        &document_diagnostics,
        &mut raw_wrapper,
        &mut document_variant,
    );
    if !document_variant.is_empty() {
        let diagnostics = finalize_diagnostics_with(
            &raw_wrapper,
            false,
            material_truncated(&material),
            &profiles,
            &document_fallback,
        );
        let variant = finalize_diagnostics_with(
            &document_variant,
            false,
            material_truncated(&material),
            &profiles,
            &document_fallback,
        );
        return Err(QueryFailure {
            error: QueryError::DocumentDiagnostics(variant),
            diagnostics,
        });
    }

    if material_truncated(&material) {
        let diagnostics =
            finalize_diagnostics_with(&raw_wrapper, false, true, &profiles, &document_fallback);
        return Err(QueryFailure {
            error: QueryError::Evaluation(EvalError::SandboxRefused {
                message: TRUNCATED_MATERIAL_MESSAGE.into(),
                span: None,
                file: None,
            }),
            diagnostics,
        });
    }
    if selector_material(effective_profile.as_deref(), &profiles)
        || selector_material(schema_version.as_deref(), &profiles)
    {
        let diagnostics =
            finalize_diagnostics_with(&raw_wrapper, false, false, &profiles, &document_fallback);
        return Err(QueryFailure {
            error: QueryError::Evaluation(EvalError::ProfileError {
                message: MATERIAL_SELECTOR_MESSAGE.into(),
                span: None,
                file: None,
            }),
            diagnostics,
        });
    }

    let effects = crate::effects::effect_map(&module, &layers, Some(&merges), Some(&material));
    let budget = document_budget(request);
    let query_work_limit = request
        .query_work_limit
        .unwrap_or_else(|| preset_query_work(request.budget_profile));
    let env: std::collections::BTreeMap<String, String> = request
        .env
        .iter()
        .map(|(name, value)| (crate::eval::canonical_env_name(name), value.clone()))
        .collect();
    let inputs = PlanInputs {
        query: &query,
        mode,
        materialise: view_name.is_some(),
        value: &value,
        material: &material,
        effects: &effects,
        sidecar: sidecar.as_ref(),
        env: &env,
        document_hash_len: DOCUMENT_HASH_LEN,
        view_name,
        query_text: &query_text,
        effective_profile: effective_profile.as_deref(),
        budget_profile: request.budget_profile,
        query_work_limit,
    };
    let mut plan = match plan_query(&inputs) {
        Ok(plan) => plan,
        Err(abort) => {
            let diagnostics = finalize_diagnostics_with(
                &raw_wrapper,
                false,
                false,
                &profiles,
                &document_fallback,
            );
            let receipt = document_failure_receipt(FailureReceiptInput {
                module: &module,
                budget: &budget,
                budget_profile: request.budget_profile,
                profile_override: request.profile.as_deref(),
                gas_profile: &material,
                sidecar: sidecar.as_ref(),
                limit_field: "query_work",
                limit: query_work_limit,
            });
            return Err(QueryFailure {
                error: QueryError::PlannerRefusal {
                    estimate: abort.estimate,
                    query_work_limit,
                    query_resolve: abort.resolve,
                    query_materialise: abort.materialise,
                    receipt: Box::new(receipt),
                },
                diagnostics,
            });
        }
    };
    let estimate = plan.resolve.saturating_add(plan.materialise);
    debug_assert_eq!(
        plan.terms
            .r_visible
            .saturating_add(plan.terms.r_index)
            .saturating_add(plan.terms.r_fallback)
            .saturating_add(plan.terms.r_shape)
            .saturating_add(plan.terms.r_dedup)
            .saturating_add(plan.terms.r_sort)
            .saturating_add(plan.terms.r_scan)
            .saturating_add(plan.terms.r_probe)
            .saturating_add(plan.terms.m_subtree)
            .saturating_add(plan.terms.m_predicate)
            .saturating_add(plan.terms.m_operand)
            .saturating_add(plan.terms.m_row)
            .saturating_add(plan.terms.m_digest)
            .saturating_add(plan.terms.m_sidecar)
            .saturating_add(plan.terms.m_detail_sort)
            .saturating_add(plan.terms.m_loser_sort),
        estimate,
        "the counted terms must sum to the estimate"
    );
    if estimate > query_work_limit {
        let diagnostics =
            finalize_diagnostics_with(&raw_wrapper, false, false, &profiles, &document_fallback);
        let receipt = document_failure_receipt(FailureReceiptInput {
            module: &module,
            budget: &budget,
            budget_profile: request.budget_profile,
            profile_override: request.profile.as_deref(),
            gas_profile: &material,
            sidecar: sidecar.as_ref(),
            limit_field: "query_work",
            limit: query_work_limit,
        });
        return Err(QueryFailure {
            error: QueryError::PlannerRefusal {
                estimate,
                query_work_limit,
                query_resolve: plan.resolve,
                query_materialise: plan.materialise,
                receipt: Box::new(receipt),
            },
            diagnostics,
        });
    }

    // Redaction and the bound document hash are O(value) work needed only
    // for a report that planning admitted; the planner charged the hash
    // length, never this work, and a refusal never reaches it.
    let document_hash = bound_document_hash(
        &material,
        &value,
        schema_version.as_deref(),
        effective_profile.as_deref(),
        &budget,
        module.mode,
        Some(request.budget_profile.capability_label()),
    );

    // Materialise each candidate's union and loser list once; identity,
    // emission and the receipt union all reuse these values, so the
    // effect map is not walked a second time after the planner pass.
    for candidate in &mut plan.candidates {
        if candidate.effects_view.is_none() {
            candidate.effects_view = Some(effects.subtree_view(&candidate.path));
        }
        if candidate.effects_json.is_none() {
            candidate.effects_json = Some(match candidate.effects_view.as_ref() {
                Some(crate::effects::EffectsView::Known(record)) => {
                    crate::effects::record_json(record)
                }
                _ => serde_json::Value::String("unknown".into()),
            });
        }
        if candidate.losers_json.is_none() {
            candidate.losers_json = Some(effects.subtree_losers_json(&candidate.path));
        }
    }

    let failure_diagnostics =
        finalize_diagnostics_with(&raw_wrapper, false, false, &profiles, &document_fallback);
    let compute = || -> Result<QueryOutcome, QueryFailure> {
        evaluate_candidates(
            &query,
            &plan.candidates,
            &value,
            &effects,
            &plan.operand_verdicts,
            &profiles,
        )
        .map_err(|error| QueryFailure {
            error,
            diagnostics: failure_diagnostics.clone(),
        })
    };
    let outcome = if view_name.is_some() {
        let identity = build_identity(IdentityInputs {
            request,
            value: &value,
            effects: &effects,
            plan: &plan,
            env: &env,
            document_hash: &document_hash,
            view_name,
            query_text: &query_text,
            effective_profile: effective_profile.as_deref(),
            query_work_limit,
            budget: &budget,
        });
        cache.get_or_compute(identity, compute)?
    } else {
        compute()?
    };

    let truncated = outcome.total_matched > request.limit;
    let results: Vec<QueryRow> = outcome
        .rows
        .iter()
        .take(request.limit)
        .map(|row| QueryRow {
            segments: row.segments.clone(),
            path: redact_path_segments(&row.segments, &profiles),
            effects: second_pass_effects(&row.effects, sidecar.as_ref().map(|s| &s.material)),
            loser_effects: second_pass_losers(
                &row.loser_effects,
                sidecar.as_ref().map(|s| &s.material),
            ),
        })
        .collect();

    let receipt_effects = second_pass_effects(
        &receipt_effects(&outcome, effects.is_truncated()),
        sidecar.as_ref().map(|s| &s.material),
    );
    let receipt_losers = receipt_loser_effects(
        &outcome,
        sidecar.as_ref().map(|s| &s.material),
        effects.is_truncated() || effects.losers_truncated(),
    );
    let mut gas = crate::eval::cost::gas_model(
        &module,
        &budget,
        &crate::Demand::All,
        &material,
        Some(charge),
    );
    gas.resolve_units = gas.resolve_units.saturating_add(plan.resolve);
    gas.materialise_units = gas.materialise_units.saturating_add(plan.materialise);
    if let Some(sidecar) = sidecar.as_ref() {
        gas.parse_units = gas.parse_units.saturating_add(sidecar.source_len as u64);
        gas.materialise_units = gas.materialise_units.saturating_add(sidecar.charge.total);
    }
    gas.dynamic_units = gas.materialise_units.saturating_sub(gas.static_units);
    gas.total = gas
        .parse_units
        .saturating_add(gas.resolve_units)
        .saturating_add(gas.materialise_units);
    let mut gas_json = crate::viz::gas_json(&gas, &material);
    redact_gas_paths(&mut gas_json, &profiles);

    let receipt = ReportReceipt {
        result: Some(document_hash),
        schema_version,
        profile: effective_profile,
        capability: request.budget_profile.capability_label().to_string(),
        mode: module.mode,
        budget,
        gas: gas_json,
        effects: receipt_effects,
        loser_effects: Some(receipt_losers),
        demand: Some(serde_json::Value::String("all".into())),
    };
    let view = view_name.map(|name| redact_field(name, &profiles));
    let diagnostics =
        finalize_diagnostics_with(&raw_wrapper, false, false, &profiles, &document_fallback);
    Ok(QueryReport {
        view,
        query: redact_query_text(&query_text, &profiles),
        results,
        truncated,
        receipt,
        diagnostics,
        #[cfg(test)]
        plan_terms: plan.terms,
    })
}

struct IdentityInputs<'a> {
    request: &'a QueryRequest,
    value: &'a Value,
    effects: &'a crate::effects::EffectMap,
    plan: &'a Plan,
    env: &'a std::collections::BTreeMap<String, String>,
    document_hash: &'a str,
    view_name: Option<&'a str>,
    query_text: &'a str,
    effective_profile: Option<&'a str>,
    query_work_limit: u64,
    budget: &'a crate::eval::Budget,
}

fn build_identity(input: IdentityInputs<'_>) -> ViewIdentity {
    let IdentityInputs {
        request,
        value,
        effects,
        plan,
        env,
        document_hash,
        view_name,
        query_text,
        effective_profile,
        query_work_limit,
        budget,
    } = input;
    let digest = |value: &serde_json::Value| {
        crate::provenance::sha256_hex(crate::envelope::canonical_json(value).as_bytes())
    };
    let name_digest = digest(&serde_json::json!([
        "view-name",
        view_name.unwrap_or_default()
    ]));
    let query_digest = digest(&serde_json::json!(["view-query", query_text]));
    let profile_digest =
        effective_profile.map(|profile| digest(&serde_json::json!(["view-profile", profile])));
    let distribution = effects.distribution_json(&plan.secret_paths);
    let distribution_digest = digest(&distribution);
    let env_object = serde_json::Value::Object(
        env.iter()
            .map(|(name, value)| (name.clone(), serde_json::Value::String(value.clone())))
            .collect(),
    );
    let env_digest = digest(&env_object);
    let value_digest = digest(&serde_json::json!(["view-value", encode_value(value)]));
    let rows: Vec<serde_json::Value> = plan
        .candidates
        .iter()
        .map(|candidate| {
            serde_json::json!([
                encoding_json(&candidate.segments),
                candidate
                    .effects_json
                    .clone()
                    .unwrap_or(serde_json::Value::String("unknown".into())),
                candidate
                    .losers_json
                    .clone()
                    .unwrap_or(serde_json::Value::String("unknown".into())),
                candidate.secret_present,
                candidate.collision_unknown
            ])
        })
        .collect();
    let row_effects = serde_json::json!({
        "distribution": distribution_digest,
        "effect_map_truncated": effects.is_truncated(),
        "rows": rows,
    });
    let row_effects_digest = digest(&row_effects);
    ViewIdentity {
        name_digest,
        query_digest,
        document_hash: document_hash.to_string(),
        profile_digest,
        budget_profile: request.budget_profile,
        max_nodes: budget.max_nodes,
        query_work_limit,
        env_digest,
        value_digest,
        row_effects_digest,
    }
}

fn evaluate_candidates(
    query: &Query,
    candidates: &[Candidate],
    value: &Value,
    effects: &crate::effects::EffectMap,
    operand_verdicts: &std::collections::HashMap<Vec<PathSegment>, bool>,
    profiles: &[&crate::secret::SecretProfile],
) -> Result<QueryOutcome, QueryError> {
    let mut rows = Vec::new();
    let mut unknown_type_test = false;
    for candidate in candidates {
        let row_value = resolve_row(value, &candidate.segments).unwrap_or(&Value::Null);
        let union = if candidate.collision_unknown {
            crate::effects::EffectsView::Unknown
        } else {
            candidate
                .effects_view
                .clone()
                .unwrap_or(crate::effects::EffectsView::Unknown)
        };
        let mut context = PredicateContext {
            row: row_value,
            row_segments: &candidate.segments,
            row_path: &candidate.path,
            union: &union,
            contains_secret: candidate.secret_present,
            candidate_collision: candidate.collision_unknown,
            effects,
            operand_verdicts,
            profiles,
            unknown_type_test: &mut unknown_type_test,
        };
        let matched = match &query.predicate {
            Some(expression) => evaluate_predicate(expression, &mut context)?,
            None => true,
        };
        if matched {
            let mut row_effects = if candidate.collision_unknown {
                serde_json::Value::String("unknown".into())
            } else {
                candidate
                    .effects_json
                    .clone()
                    .unwrap_or(serde_json::Value::String("unknown".into()))
            };
            if candidate.secret_present {
                insert_contains_secret(&mut row_effects);
            }
            let row_losers = if candidate.collision_unknown {
                serde_json::Value::String("unknown".into())
            } else {
                candidate
                    .losers_json
                    .clone()
                    .unwrap_or(serde_json::Value::String("unknown".into()))
            };
            rows.push(QueryRow {
                segments: candidate.segments.clone(),
                path: candidate.path.clone(),
                effects: row_effects,
                loser_effects: row_losers,
            });
        }
    }
    let total_matched = rows.len();
    Ok(QueryOutcome {
        rows,
        total_matched,
        unknown_type_test,
    })
}

fn insert_contains_secret(value: &mut serde_json::Value) {
    let serde_json::Value::Object(object) = value else {
        return;
    };
    let Some(set) = object.get_mut("set") else {
        return;
    };
    let serde_json::Value::Array(items) = set else {
        return;
    };
    if items
        .iter()
        .any(|item| item.as_str() == Some("contains-secret"))
    {
        return;
    }
    items.push(serde_json::Value::String("contains-secret".into()));
    let order = [
        "reads-env",
        "contains-secret",
        "came-from-include",
        "came-from-profile",
    ];
    items.sort_by_key(|item| {
        item.as_str()
            .and_then(|name| order.iter().position(|known| *known == name))
            .unwrap_or(order.len())
    });
}

fn receipt_effects(outcome: &QueryOutcome, truncated: bool) -> serde_json::Value {
    if truncated {
        return serde_json::Value::String("unknown".into());
    }
    let row_unknown = outcome
        .rows
        .iter()
        .any(|row| matches!(&row.effects, serde_json::Value::String(text) if text == "unknown"));
    if outcome.unknown_type_test || row_unknown {
        return serde_json::Value::String("unknown".into());
    }
    let mut set = std::collections::BTreeSet::new();
    let mut env = std::collections::BTreeSet::new();
    let mut includes = std::collections::BTreeSet::new();
    let mut profiles = std::collections::BTreeSet::new();
    for row in &outcome.rows {
        let serde_json::Value::Object(object) = &row.effects else {
            continue;
        };
        if let Some(serde_json::Value::Array(names)) = object.get("set") {
            for name in names.iter().filter_map(|name| name.as_str()) {
                set.insert(name.to_string());
            }
        }
        for (key, target) in [
            ("reads-env", &mut env),
            ("came-from-include", &mut includes),
            ("came-from-profile", &mut profiles),
        ] {
            if let Some(serde_json::Value::Array(values)) = object.get(key) {
                for value in values.iter().filter_map(|value| value.as_str()) {
                    target.insert(value.to_string());
                }
            }
        }
    }
    if env.len() > 64 || includes.len() > 64 || profiles.len() > 64 {
        return serde_json::Value::String("unknown".into());
    }
    let order = [
        "reads-env",
        "contains-secret",
        "came-from-include",
        "came-from-profile",
    ];
    let mut names: Vec<String> = set.into_iter().collect();
    names.sort_by_key(|name| {
        order
            .iter()
            .position(|known| known == name)
            .unwrap_or(order.len())
    });
    let mut object = serde_json::Map::new();
    object.insert(
        "set".into(),
        serde_json::Value::Array(names.into_iter().map(serde_json::Value::String).collect()),
    );
    object.insert(
        "reads-env".into(),
        serde_json::Value::Array(env.into_iter().map(serde_json::Value::String).collect()),
    );
    object.insert(
        "contains-secret".into(),
        serde_json::Value::Array(Vec::new()),
    );
    object.insert(
        "came-from-include".into(),
        serde_json::Value::Array(
            includes
                .into_iter()
                .map(serde_json::Value::String)
                .collect(),
        ),
    );
    object.insert(
        "came-from-profile".into(),
        serde_json::Value::Array(
            profiles
                .into_iter()
                .map(serde_json::Value::String)
                .collect(),
        ),
    );
    serde_json::Value::Object(object)
}

fn receipt_loser_effects(
    outcome: &QueryOutcome,
    sidecar: Option<&crate::secret::SecretProfile>,
    truncated: bool,
) -> serde_json::Value {
    if truncated {
        return serde_json::Value::String("unknown".into());
    }
    let mut entries: Vec<(String, String, serde_json::Value)> = Vec::new();
    for row in &outcome.rows {
        match &row.loser_effects {
            serde_json::Value::String(text) if text == "unknown" => {
                return serde_json::Value::String("unknown".into());
            }
            serde_json::Value::Array(items) => {
                for item in items {
                    let redacted = second_pass_loser_entry(item, sidecar);
                    let source = redacted
                        .get("source")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    let effects = redacted
                        .get("effects")
                        .cloned()
                        .unwrap_or(serde_json::Value::Null);
                    let source_bytes = crate::envelope::canonical_json(&source);
                    let effects_bytes = crate::envelope::canonical_json(&effects);
                    entries.push((source_bytes, effects_bytes, redacted));
                }
            }
            _ => {}
        }
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0).then(left.1.cmp(&right.1)));
    entries.dedup_by(|later, first| later.0 == first.0 && later.1 == first.1);
    serde_json::Value::Array(entries.into_iter().map(|(_, _, entry)| entry).collect())
}

fn second_pass_effects(
    effects: &serde_json::Value,
    sidecar: Option<&crate::secret::SecretProfile>,
) -> serde_json::Value {
    let Some(profile) = sidecar else {
        return effects.clone();
    };
    let serde_json::Value::Object(object) = effects else {
        return effects.clone();
    };
    let mut out = object.clone();
    for key in ["reads-env", "came-from-include", "came-from-profile"] {
        let Some(serde_json::Value::Array(items)) = out.get_mut(key) else {
            continue;
        };
        for item in items.iter_mut() {
            if let Some(text) = item.as_str() {
                if let Some(redacted) = profile.redact_authored_text(text) {
                    *item = serde_json::Value::String(redacted);
                }
            }
        }
    }
    serde_json::Value::Object(out)
}

fn second_pass_loser_entry(
    item: &serde_json::Value,
    sidecar: Option<&crate::secret::SecretProfile>,
) -> serde_json::Value {
    let Some(profile) = sidecar else {
        return item.clone();
    };
    let serde_json::Value::Object(entry) = item else {
        return item.clone();
    };
    let mut entry = entry.clone();
    if let Some(value) = entry.get_mut("effects") {
        *value = second_pass_effects(value, sidecar);
    }
    if let Some(serde_json::Value::Object(source)) = entry.get_mut("source") {
        for key in ["label", "file"] {
            if let Some(serde_json::Value::String(text)) = source.get_mut(key) {
                if let Some(redacted) = profile.redact_authored_text(text) {
                    *text = redacted;
                }
            }
        }
    }
    serde_json::Value::Object(entry)
}

fn second_pass_losers(
    effects: &serde_json::Value,
    sidecar: Option<&crate::secret::SecretProfile>,
) -> serde_json::Value {
    let serde_json::Value::Array(items) = effects else {
        return effects.clone();
    };
    serde_json::Value::Array(
        items
            .iter()
            .map(|item| second_pass_loser_entry(item, sidecar))
            .collect(),
    )
}

fn redact_path_segments(
    segments: &[PathSegment],
    profiles: &[&crate::secret::SecretProfile],
) -> String {
    if segments
        .iter()
        .any(|segment| matches!(segment, PathSegment::Key(key) if has_control(key)))
    {
        return crate::secret::MARKER.to_string();
    }
    let mut parts = Vec::with_capacity(segments.len());
    for segment in segments {
        match segment {
            PathSegment::Key(key) => {
                let mut text = key.clone();
                if let Some(material) = profiles.first() {
                    if let Some(redacted) = material.redact_text(&text) {
                        text = redacted;
                    }
                }
                for sidecar in profiles.iter().skip(1) {
                    if let Some(redacted) = sidecar.redact_authored_text(&text) {
                        text = redacted;
                    }
                }
                parts.push(PathSegment::Key(text));
            }
            PathSegment::Index(index) => parts.push(PathSegment::Index(*index)),
        }
    }
    let joined = spelling_of_segments(&parts);
    redact_text_chain(&joined, profiles)
}

fn redact_query_text(text: &str, profiles: &[&crate::secret::SecretProfile]) -> String {
    let tokens = match lex(text) {
        Ok(tokens) => tokens,
        Err(_) => return redact_text_chain(text, profiles),
    };
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for token in &tokens {
        if token.kind == TokenKind::End {
            break;
        }
        if token.position > last {
            out.push_str(&text[last..token.position]);
        }
        let raw = token.text.as_str();
        let replacement = match token.kind {
            TokenKind::Ident | TokenKind::Number | TokenKind::Duration => {
                if profiles
                    .iter()
                    .any(|profile| profile.redact_authored_text(raw).is_some())
                {
                    crate::secret::MARKER.to_string()
                } else {
                    raw.to_string()
                }
            }
            TokenKind::String => {
                let decoded = serde_json::from_str::<String>(raw).ok();
                let material = profiles.iter().any(|profile| {
                    profile.redact_authored_text(raw).is_some()
                        || decoded
                            .as_deref()
                            .is_some_and(|decoded| profile.redact_authored_text(decoded).is_some())
                });
                if material {
                    json_string(crate::secret::MARKER)
                } else {
                    raw.to_string()
                }
            }
            _ => raw.to_string(),
        };
        out.push_str(&replacement);
        last = token.position.saturating_add(raw.len());
    }
    if last < text.len() {
        out.push_str(&text[last..]);
    }
    redact_text_chain(&out, profiles)
}

fn redact_gas_paths(gas: &mut serde_json::Value, profiles: &[&crate::secret::SecretProfile]) {
    let Some(nodes) = gas
        .get_mut("bill")
        .and_then(|bill| bill.get_mut("nodes"))
        .and_then(|nodes| nodes.as_array_mut())
    else {
        return;
    };
    for node in nodes {
        let Some(path) = node.get_mut("path") else {
            continue;
        };
        let Some(text) = path.as_str() else {
            continue;
        };
        let mut redacted = text.to_string();
        for profile in profiles {
            if let Some(next) = profile.redact_authored_text(&redacted) {
                redacted = next;
            }
        }
        let segments = redacted
            .split('.')
            .map(|segment| redact_text_chain(segment, profiles))
            .collect::<Vec<_>>()
            .join(".");
        if segments != text {
            *path = serde_json::Value::String(segments);
        }
    }
}

#[cfg(test)]
mod differential_tests {
    use super::*;
    use std::path::{Path, PathBuf};

    fn bundle_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("conformance")
            .join("query")
    }

    fn request_for(bundle: &Path, document_source: String) -> QueryRequest {
        let raw = std::fs::read_to_string(bundle.join("request.json")).expect("request");
        let value: serde_json::Value = serde_json::from_str(&raw).expect("request json");
        let views_source = value["views"]
            .as_str()
            .map(|name| std::fs::read_to_string(bundle.join(name)).expect("views source"));
        let budget_profile = match value["budget_profile"].as_str() {
            Some("interactive") => BudgetProfileName::Interactive,
            Some("trusted") => BudgetProfileName::Trusted,
            _ => BudgetProfileName::Strict,
        };
        QueryRequest {
            query: value["query"]
                .as_str()
                .map(|text| Query::parse(text).expect("query")),
            view_name: value["materialise"].as_str().map(str::to_string),
            views_name: value["views"].as_str().map(|name| {
                Path::new(name)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            }),
            views_source,
            document_source,
            document_name: "document.active".to_string(),
            document_path: Some(bundle.join("document.active")),
            include_loader: None,
            parse_limits: crate::ParseLimits::default(),
            capabilities: CapabilitySet::all(),
            profile: None,
            budget_profile,
            max_nodes: value["max_nodes"].as_u64(),
            query_work_limit: value["query_work_limit"].as_u64(),
            limit: value["limit"].as_u64().unwrap_or(100) as usize,
            env: if bundle.ends_with("0127-determinism") {
                [("PORT".to_string(), "8080".to_string())]
                    .into_iter()
                    .collect()
            } else {
                std::collections::BTreeMap::new()
            },
        }
    }

    fn execute(
        request: &QueryRequest,
        mode: CandidateMode,
        cache: &mut ViewCache,
    ) -> Result<QueryReport, QueryFailure> {
        run_query_with_mode(request, cache, mode)
    }

    fn compare_rows(left: &QueryReport, right: &QueryReport) {
        assert_eq!(left.results().len(), right.results().len());
        for (left, right) in left.results().iter().zip(right.results()) {
            assert_eq!(left.path(), right.path());
            assert_eq!(left.effects(), right.effects());
            assert_eq!(left.loser_effects(), right.loser_effects());
        }
        assert_eq!(left.truncated(), right.truncated());
    }

    #[test]
    fn query_index_matches_full_walk() {
        let ids = [
            "0121-services-secret",
            "0122-index-differential",
            "0123-stale-view",
            "0124-secret-path",
            "0125-unbounded-refusal",
            "0126-sorted-order",
            "0127-determinism",
        ];
        for id in ids {
            let bundle = bundle_root().join(id);
            let document =
                std::fs::read_to_string(bundle.join("document.active")).expect("document");
            if id == "0123-stale-view" {
                stale_differential(&bundle, &document);
                continue;
            }
            let request = request_for(&bundle, document);
            let mut prod_cache = ViewCache::new();
            let mut full_cache = ViewCache::new();
            let prod = execute(&request, CandidateMode::IndexAdmission, &mut prod_cache);
            let full = execute(&request, CandidateMode::FullWalk, &mut full_cache);
            match (prod, full) {
                (Ok(prod), Ok(full)) => {
                    compare_rows(&prod, &full);
                    let indexed = prod.plan_terms;
                    let walked = full.plan_terms;
                    // Materialise terms are mode-independent; only the
                    // admission terms differ (the walk never indexes).
                    assert_eq!(indexed.m_subtree, walked.m_subtree, "{id}: M-subtree");
                    assert_eq!(indexed.m_predicate, walked.m_predicate, "{id}: M-predicate");
                    assert_eq!(indexed.m_operand, walked.m_operand, "{id}: M-operand");
                    assert_eq!(indexed.m_row, walked.m_row, "{id}: M-row");
                    assert_eq!(indexed.m_digest, walked.m_digest, "{id}: M-digest");
                    assert_eq!(indexed.m_sidecar, walked.m_sidecar, "{id}: M-sidecar");
                    assert_eq!(
                        indexed.m_detail_sort, walked.m_detail_sort,
                        "{id}: M-detail-sort"
                    );
                    assert_eq!(
                        indexed.m_loser_sort, walked.m_loser_sort,
                        "{id}: M-loser-sort"
                    );
                    assert_eq!(walked.r_index, 0, "{id}: full walk indexes nothing");
                    assert_eq!(walked.r_probe, 0, "{id}: full walk probes nothing");
                    assert!(
                        indexed.r_index + indexed.r_probe > 0,
                        "{id}: indexed admission probes the literal prefix"
                    );
                    assert!(
                        walked.r_fallback > 0,
                        "{id}: full walk falls back over the visible set"
                    );
                    let r_sum = |terms: &PlanTerms| {
                        terms.r_visible
                            + terms.r_index
                            + terms.r_fallback
                            + terms.r_shape
                            + terms.r_dedup
                            + terms.r_sort
                            + terms.r_scan
                            + terms.r_probe
                    };
                    let prod_resolve = prod.receipt().gas["resolve"].as_u64().unwrap();
                    let full_resolve = full.receipt().gas["resolve"].as_u64().unwrap();
                    assert_eq!(
                        full_resolve as i128 - prod_resolve as i128,
                        r_sum(&walked) as i128 - r_sum(&indexed) as i128,
                        "{id}: the resolve gas delta is exactly the R-term delta"
                    );
                    assert_eq!(
                        prod.receipt().gas["materialise"],
                        full.receipt().gas["materialise"],
                        "{id}: materialise gas is mode-independent"
                    );
                    assert_eq!(
                        prod.receipt()
                            .demand
                            .as_ref()
                            .and_then(|value| value.as_str()),
                        Some("all")
                    );
                    assert_eq!(
                        full.receipt()
                            .demand
                            .as_ref()
                            .and_then(|value| value.as_str()),
                        Some("all")
                    );
                    if id == "0124-secret-path" {
                        assert_eq!(prod.results().len(), 1);
                        assert_eq!(full.results().len(), 1);
                    }
                }
                (Err(prod), Err(full)) => {
                    let QueryError::PlannerRefusal {
                        estimate: prod_estimate,
                        query_work_limit: prod_limit,
                        query_resolve: prod_resolve,
                        query_materialise: prod_materialise,
                        ..
                    } = prod.error
                    else {
                        panic!("{id}: production mode did not refuse X001");
                    };
                    let QueryError::PlannerRefusal {
                        estimate: full_estimate,
                        query_work_limit: full_limit,
                        query_resolve: full_resolve,
                        query_materialise: full_materialise,
                        ..
                    } = full.error
                    else {
                        panic!("{id}: full-walk mode did not refuse X001");
                    };
                    assert_eq!(prod_limit, full_limit);
                    assert_eq!(prod_estimate, prod_resolve + prod_materialise);
                    assert_eq!(full_estimate, full_resolve + full_materialise);
                    // 0125's selector is no-literal-prefix, where both
                    // modes charge the same whole-visible terms.
                    assert_eq!(prod_estimate, full_estimate);
                }
                _ => panic!("{id}: modes disagree on success/refusal"),
            }
        }
    }

    fn stale_differential(bundle: &Path, second: &str) {
        let before = "timeout = 4s";
        let after = "timeout = 8s";
        assert_eq!(second.matches(before).count(), 1);
        assert_eq!(second.matches(after).count(), 1);
        let first = second.replacen(before, after, 1);
        for mode in [CandidateMode::IndexAdmission, CandidateMode::FullWalk] {
            let mut cache = ViewCache::new();
            let first_request = request_for(bundle, first.clone());
            let first_report = execute(&first_request, mode, &mut cache).expect("first");
            assert_eq!(first_report.results().len(), 1);
            assert_eq!(first_report.results()[0].path(), "services.web");
            let second_request = request_for(bundle, second.to_string());
            let second_report = execute(&second_request, mode, &mut cache).expect("second");
            let paths: Vec<&str> = second_report
                .results()
                .iter()
                .map(|row| row.path())
                .collect();
            assert_eq!(paths, vec!["services.api", "services.web"]);
            let len = cache.len();
            let accounted = cache.accounted_bytes();
            let repeat = execute(&second_request, mode, &mut cache).expect("repeat");
            assert_eq!(repeat.render_json(), second_report.render_json());
            assert_eq!(cache.len(), len);
            assert_eq!(cache.accounted_bytes(), accounted);
        }
    }
}

#[cfg(test)]
mod named_tests {
    use super::*;

    fn doc_req(query: &str, document: &str) -> QueryRequest {
        QueryRequest {
            query: Some(Query::parse(query).expect("query parses")),
            view_name: None,
            views_source: None,
            views_name: None,
            document_source: document.to_string(),
            document_name: "document.active".to_string(),
            document_path: None,
            include_loader: None,
            parse_limits: crate::ParseLimits::default(),
            capabilities: CapabilitySet::all(),
            profile: None,
            budget_profile: BudgetProfileName::Strict,
            max_nodes: None,
            query_work_limit: None,
            limit: DEFAULT_LIMIT,
            env: std::collections::BTreeMap::new(),
        }
    }

    fn view_req(view: &str, views: &str, document: &str) -> QueryRequest {
        QueryRequest {
            query: None,
            view_name: Some(view.to_string()),
            views_source: Some(views.to_string()),
            views_name: Some("views.active".to_string()),
            document_source: document.to_string(),
            document_name: "document.active".to_string(),
            document_path: None,
            include_loader: None,
            parse_limits: crate::ParseLimits::default(),
            capabilities: CapabilitySet::all(),
            profile: None,
            budget_profile: BudgetProfileName::Strict,
            max_nodes: None,
            query_work_limit: None,
            limit: DEFAULT_LIMIT,
            env: std::collections::BTreeMap::new(),
        }
    }

    fn rows(report: &QueryReport) -> Vec<&str> {
        report.results().iter().map(|row| row.path()).collect()
    }

    fn plan_terms(request: &QueryRequest) -> (u64, u64) {
        let (resolve, materialise, _) = plan_details(request);
        (resolve, materialise)
    }

    fn plan_details(request: &QueryRequest) -> (u64, u64, PlanTerms) {
        let engine = document_engine(request);
        let options = root_parse_options(request, true, request.include_loader.clone());
        let (module, _) = match request.document_path.as_deref() {
            Some(path) => crate::parser::parse_text_recovering_with_file(
                &request.document_source,
                &request.document_name,
                options,
                path,
            ),
            None => crate::parser::parse_recovering(
                &request.document_source,
                &request.document_name,
                options,
            ),
        };
        let seam = engine
            .evaluate_seam(&module, &crate::Demand::All)
            .expect("fixture evaluates");
        let material =
            crate::secret::SecretProfile::for_engine(&seam.module, &seam.engine, &seam.seeds);
        let effects = crate::effects::effect_map(
            &seam.module,
            &seam.layers,
            Some(&seam.merges),
            Some(&material),
        );
        let redacted = crate::convert::redact_value(&material, &seam.value);
        let budget = document_budget(request);
        let document_hash = crate::envelope::bound_content_hash(
            redacted.as_value(),
            crate::envelope::document_schema_version(&seam.module).as_deref(),
            None,
            &budget,
            seam.module.mode,
            Some(request.budget_profile.capability_label()),
            crate::envelope::payload_tainted(redacted.as_value()),
        );
        let env: std::collections::BTreeMap<String, String> = request
            .env
            .iter()
            .map(|(name, value)| (crate::eval::canonical_env_name(name), value.clone()))
            .collect();
        let query = request.query.as_ref().expect("positional query");
        let inputs = PlanInputs {
            query,
            mode: CandidateMode::IndexAdmission,
            materialise: false,
            value: &seam.value,
            material: &material,
            effects: &effects,
            sidecar: None,
            env: &env,
            document_hash_len: document_hash.len() as u64,
            view_name: None,
            query_text: query.text(),
            effective_profile: None,
            budget_profile: request.budget_profile,
            query_work_limit: MAX_QUERY_WORK,
        };
        let plan = plan_query(&inputs).expect("planning completes");
        (plan.resolve, plan.materialise, plan.terms)
    }

    #[test]
    fn query_has_distinguishes_absent_from_null() {
        let document = "a = {\n  x = null\n}\n";
        let null_row = run_query(&doc_req("a where has .x", document)).expect("null present");
        assert_eq!(null_row.results().len(), 1);
        let absent = run_query(&doc_req("a where has .y", document)).expect("absent");
        assert!(absent.results().is_empty());
        let null_true = run_query(&doc_req("a where .x = null", document)).expect("null compare");
        assert_eq!(null_true.results().len(), 1);
        let absent_false = run_query(&doc_req("a where .y = 1", document)).expect("absent false");
        assert!(absent_false.results().is_empty());
    }

    #[test]
    fn query_absent_operand_before_secret_unknown() {
        let secret = "a = {\n  s = secret(\"hunter2\")\n}\n";
        let absent = run_query(&doc_req("a where .missing = 1", secret)).expect("absent first");
        assert!(absent.results().is_empty());
        let present = run_query(&doc_req("a where .s = \"hunter2\"", secret)).expect_err("secret");
        assert!(matches!(present.error, QueryError::SecretOperand { .. }));
        let unknown = "base = { t = 1 }\nextra = { u = 2 }\na = base + extra\n";
        let absent_unknown =
            run_query(&doc_req("a where .missing = 1", unknown)).expect("absent under unknown");
        assert!(absent_unknown.results().is_empty());
    }

    #[test]
    fn query_secret_operand_is_error_not_oracle() {
        let document = "a = {\n  s = secret(\"hunter2\")\n}\n";
        for query in ["a where .s = \"hunter2\"", "a where value = \"hunter2\""] {
            let failure = run_query(&doc_req(query, document)).expect_err("secret operand");
            let QueryError::SecretOperand { path, unknown } = failure.error else {
                panic!("expected a secret-operand refusal");
            };
            assert!(!unknown);
            assert!(!path.contains("hunter2"));
        }
    }

    #[test]
    fn query_clean_operand_on_secret_row_evaluates() {
        let document = "a = {\n  s = secret(\"hunter2\"),\n  t = 3\n}\n";
        let report = run_query(&doc_req("a where .t = 3", document)).expect("clean operand");
        assert_eq!(rows(&report), vec!["a"]);
        assert!(!report.render_json().contains("hunter2"));
    }

    #[test]
    fn query_secret_variant_row_is_secret_with_clean_union() {
        let query = Query::parse("a where is secret").expect("query");
        let predicate = query.predicate.as_ref().expect("predicate");
        let row = Value::Secret(zeroize::Zeroizing::new("hunter2".into()));
        let union = crate::effects::EffectsView::Known(crate::effects::EffectRecord::empty());
        let effects = crate::effects::EffectMap::new();
        let operand_verdicts = std::collections::HashMap::new();
        let profile = crate::secret::SecretProfile::default();
        let profiles = [&profile];
        let mut unknown = false;
        let mut context = PredicateContext {
            row: &row,
            row_segments: &[],
            row_path: "a",
            union: &union,
            contains_secret: true,
            candidate_collision: false,
            effects: &effects,
            operand_verdicts: &operand_verdicts,
            profiles: &profiles,
            unknown_type_test: &mut unknown,
        };
        assert!(
            evaluate_predicate(predicate, &mut context).expect("predicate"),
            "a Secret variant is secret even with a clean Known union"
        );
        assert!(!unknown);
    }

    #[test]
    fn query_receipt_truncated_zero_result_is_unknown() {
        let outcome = QueryOutcome {
            rows: Vec::new(),
            total_matched: 0,
            unknown_type_test: false,
        };
        assert_eq!(
            receipt_effects(&outcome, true),
            serde_json::Value::String("unknown".into())
        );
        assert_eq!(
            receipt_loser_effects(&outcome, None, true),
            serde_json::Value::String("unknown".into())
        );
        assert_eq!(
            receipt_effects(&outcome, false),
            serde_json::json!({
                "set": [],
                "reads-env": [],
                "contains-secret": [],
                "came-from-include": [],
                "came-from-profile": [],
            })
        );
        assert_eq!(
            receipt_loser_effects(&outcome, None, false),
            serde_json::json!([])
        );
    }

    #[test]
    fn query_effects_unknown_labelled_not_error() {
        let document =
            "base = { s = { t = 1 } }\nextra = { u = { t = 2 } }\nservices = base + extra\n";
        let report = run_query(&doc_req("services.* where is secret", document)).expect("labelled");
        assert!(report.results().is_empty());
        assert_eq!(
            report.receipt().effects,
            serde_json::Value::String("unknown".into())
        );
        let rendered = report.render_text();
        assert!(rendered.contains("receipt.effects: unknown"));
    }

    #[test]
    fn query_numeric_comparison_exact_beyond_f64() {
        // 2^53 + 1 is not representable as f64; a lossy cast would equate it
        // with 2^53.
        let large = 9_007_199_254_740_993i64;
        assert!(!apply_comparison(
            Some(&Value::Int(large)),
            Op::Eq,
            &Literal::FloatBits(9_007_199_254_740_992.0f64.to_bits())
        )
        .expect("comparison"));
        assert!(apply_comparison(
            Some(&Value::Int(large)),
            Op::Gt,
            &Literal::FloatBits(9_007_199_254_740_992.0f64.to_bits())
        )
        .expect("comparison"));

        let min = i64::MIN;
        let min_float = -9_223_372_036_854_775_808.0f64;
        assert!(apply_comparison(
            Some(&Value::Int(min)),
            Op::Eq,
            &Literal::FloatBits(min_float.to_bits())
        )
        .expect("min equal"));
        assert!(!apply_comparison(
            Some(&Value::Int(min)),
            Op::Ne,
            &Literal::FloatBits(min_float.to_bits())
        )
        .expect("min not-equal"));
        assert!(apply_comparison(
            Some(&Value::Int(min)),
            Op::Le,
            &Literal::FloatBits(min_float.to_bits())
        )
        .expect("min less-equal"));
        assert!(!apply_comparison(
            Some(&Value::Int(min)),
            Op::Lt,
            &Literal::FloatBits(min_float.to_bits())
        )
        .expect("min less"));
        assert!(
            apply_comparison(Some(&Value::Float(min_float)), Op::Eq, &Literal::Int(min))
                .expect("float min equal")
        );
    }

    #[test]
    fn query_excludes_non_visible_index_entries() {
        let document = "let hidden = { x = 1 }\nnotes = hidden\na = { b = 1 }\n";
        let hidden = run_query(&doc_req("hidden", document)).expect("hidden");
        assert!(hidden.results().is_empty());
        let hidden_child = run_query(&doc_req("hidden.x", document)).expect("hidden child");
        assert!(hidden_child.results().is_empty());
        let visible = run_query(&doc_req("a.b", document)).expect("visible");
        assert_eq!(rows(&visible), vec!["a.b"]);
    }

    #[test]
    fn query_candidate_generation_shapes() {
        let document = "services = {\n  web = {\n    timeout = 3s\n  },\n  list = [ 1, 2 ]\n}\n";
        let wildcard = run_query(&doc_req("services.*", document)).expect("wildcard");
        assert_eq!(rows(&wildcard), vec!["services.list", "services.web"]);
        let indexed = run_query(&doc_req("services.list[1]", document)).expect("index");
        assert_eq!(rows(&indexed), vec!["services.list[1]"]);
        let two = run_query(&doc_req("services.*.*", document)).expect("two levels");
        assert_eq!(
            rows(&two),
            vec![
                "services.list[0]",
                "services.list[1]",
                "services.web.timeout"
            ]
        );
        let absent = run_query(&doc_req("services.nope.*", document)).expect("absent prefix");
        assert!(absent.results().is_empty());
    }

    #[test]
    fn query_redaction_order_sort_limit_redact() {
        let document = "a = {\n  s = secret(\"a.b\"),\n  t = 1\n}\nx = { a = { b = 2 } }\n";
        let report = run_query(&doc_req("x.a.b", document)).expect("joined spelling");
        assert_eq!(rows(&report), vec!["x.***SECRET***"]);
        assert!(!report.render_json().contains("a.b"));
        assert!(!report.render_text().contains("a.b"));
        let text_query = run_query(&doc_req("a.b", document)).expect("text query token");
        assert!(!text_query.render_json().contains("a.b"));
        assert!(text_query.render_json().contains("***SECRET***"));
        let mut limit_request = doc_req("a.b", document);
        limit_request.limit = 1;
        let many = "s = {\n  a = {\n    t = 1\n  },\n  b = {\n    t = 2\n  },\n  c = {\n    t = 3\n  }\n}\n";
        let mut limited = doc_req("s.*", many);
        limited.limit = 2;
        let report = run_query(&limited).expect("limit 2");
        assert_eq!(report.results().len(), 2);
        assert!(report.truncated());
        limited.limit = 3;
        let report = run_query(&limited).expect("limit 3");
        assert_eq!(report.results().len(), 3);
        assert!(!report.truncated());

        let short = "s = secret(\"abc\")\nn = secret(\"808\")\na = {\n  x = 1\n}\n";
        for query in [
            "abcx",
            "a where .missing = 8080",
            "a where .missing = \"abcx\"",
        ] {
            let report = match run_query(&doc_req(query, short)) {
                Ok(report) => report,
                Err(failure) => panic!("{query}: {:?}", failure.error),
            };
            let rendered = report.render_json();
            assert!(!rendered.contains("abcx"), "{query}");
            assert!(!rendered.contains("8080"), "{query}");
            assert!(rendered.contains("***SECRET***"), "{query}");
        }

        // A sidecar `let secret` copied into the view name is material on
        // both the miss and the memo hit.
        let views = "let name = secret(\"qzxname\")\nviews = { qzxname = \"a\" }\n";
        let mut cache = ViewCache::new();
        for _ in 0..2 {
            let report = run_query_cached(&view_req("qzxname", views, "a = 1\n"), &mut cache)
                .expect("view-name secret");
            let rendered = report.render_json();
            assert!(
                !rendered.contains("qzxname"),
                "view name leaked: {rendered}"
            );
            assert!(rendered.contains("***SECRET***"));
            assert!(!report.render_text().contains("qzxname"));
        }

        // ... and into a view query literal.
        let views =
            "let lit = secret(\"qzxlit\")\nviews = { v = \"a where .x = \\\"qzxlit\\\"\" }\n";
        let document = "a = { x = \"qzxlit\" }\n";
        let report = run_query(&view_req("v", views, document)).expect("query literal");
        let rendered = report.render_json();
        assert!(
            !rendered.contains("qzxlit"),
            "view query literal leaked: {rendered}"
        );
        assert!(rendered.contains("***SECRET***"));

        // A sidecar secret matching a loser source label is redacted from
        // the loser source object.
        let views = "let f = secret(\"qzxbase\")\nviews = { v = \"qzxbase\" }\n";
        let document = "qzxbase = { t = 1, u = 2 }\nactive_profile = \"p\"\nprofile \"p\" {\n  [qzxbase]\n  t = 3\n}\n";
        let report = run_query(&view_req("v", views, document)).expect("loser source");
        let rendered = report.render_json();
        assert!(
            !rendered.contains("qzxbase"),
            "loser source label leaked: {rendered}"
        );
        assert!(rendered.contains("***SECRET***"), "no marker: {rendered}");

        // A secret that spans a separator inside a gas-bill node path is
        // redacted there too.
        let document = "s = secret(\"b.c\")\na = { b = { c = 1 } }\n";
        let report = run_query(&doc_req("a", document)).expect("gas path");
        let rendered = report.render_json();
        assert!(
            !rendered.contains("\"a.b.c\""),
            "separator-spanning gas path leaked: {rendered}"
        );
        assert!(rendered.contains("a.***SECRET***"));

        // A material profile selector is omitted from a failure receipt.
        let document =
            "active_profile = \"prod\"\nprofile \"prod\" { a = 1 }\ns = secret(\"prod\")\nbig = [1, 2]\n";
        let mut request = doc_req("big", document);
        request.profile = Some("prod".into());
        request.max_nodes = Some(1);
        let failure = run_query(&request).expect_err("selector budget");
        let QueryError::Budget { receipt, .. } = failure.error else {
            panic!("expected a budget refusal");
        };
        assert!(
            receipt.profile.is_none(),
            "material receipt selector must be omitted"
        );
        let mut request = doc_req(
            "a",
            "active_profile = \"prod\"\nprofile \"prod\" { a = 1 }\ns = secret(\"prod\")\n",
        );
        request.profile = Some("prod".into());
        let failure = run_query(&request).expect_err("material selector");
        assert_eq!(
            failure.error.to_string(),
            "E027: profile or schema selector is material; refusing to emit the report"
        );
        assert!(!failure.error.to_string().contains("prod"));

        // A material selector longer than the 120-char echo cap is still
        // absent from Display, Debug and every diagnostic field.
        let long_name = "p".repeat(130);
        let long_document = format!(
            "active_profile = \"{long_name}\"\nprofile \"{long_name}\" {{ a = 1 }}\ns = secret(\"{long_name}\")\n"
        );
        let mut request = doc_req("a", &long_document);
        request.profile = Some(long_name.clone());
        let failure = run_query(&request).expect_err("long selector");
        assert_eq!(
            failure.error.to_string(),
            "E027: profile or schema selector is material; refusing to emit the report"
        );
        let combined = format!("{} {:?} {:?}", failure.error, failure, failure.diagnostics);
        assert!(
            !combined.contains(&long_name),
            "long selector echoed: {combined}"
        );

        // A secret spanning a bracket separator is redacted in row and
        // gas paths.
        let bracket = "a = [ { b = { c = 1 } } ]\ns = secret(\"0].b\")\n";
        let report = run_query(&doc_req("a[0].b.c", bracket)).expect("bracket path");
        let rendered = report.render_json();
        assert!(
            !rendered.contains("0].b"),
            "bracket-spanning secret leaked: {rendered}"
        );
        assert!(rendered.contains("***SECRET***"));

        // Pre-document suppression outranks the control-character form:
        // a control-bearing sidecar diagnostic takes the pre-document
        // form exactly, neither lower-form message appearing.
        let control = Diagnostic {
            severity: crate::diag::Severity::Info,
            code: "H001".into(),
            message: "control \u{0007} diagnostic".into(),
            path: Some("p\u{0007}".into()),
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        };
        let pre_document =
            finalize_sidecar_diagnostics(std::slice::from_ref(&control), true, false, &[]);
        assert_eq!(
            pre_document[0].message,
            "diagnostic suppressed: document profile unavailable"
        );
        assert!(!pre_document[0]
            .message
            .contains("secret analysis truncated"));
        assert!(!pre_document[0].message.contains("control character"));
        let control_form = finalize_sidecar_diagnostics(&[control], false, false, &[]);
        assert_eq!(
            control_form[0].message,
            "diagnostic suppressed: control character in diagnostic"
        );
        assert!(control_form[0].path.is_none());
        assert!(control_form[0].file.is_none());
        assert!(control_form[0].repair.is_none());
    }

    #[test]
    fn query_plain_copy_operand_is_refused() {
        // A plain literal equal to a secret value is material (effects
        // design §4.3), so a predicate reading it is a present material
        // operand and refuses before comparison. This is why the ruling's
        // value-digest A/B fixture (`a = "AAA..."`) cannot match; the
        // implemented A/B keeps the clean predicate instead.
        let value = "AAA-secret-value-0000000001";
        let document = format!("s = secret(\"{value}\")\na = \"{value}\"\n");
        let query = format!("a where value = \"{value}\"");
        let failure = run_query(&doc_req(&query, &document)).expect_err("plain copy operand");
        assert!(matches!(failure.error, QueryError::SecretOperand { .. }));
    }

    #[test]
    fn query_receipt_sidecar_label_second_pass() {
        // A sidecar `let secret` equal to a document env label must be
        // redacted in row effects, loser effects and the receipt union,
        // on both the miss and the memo hit.
        let views = "let p = secret(\"PORT\")\nviews = { v = \"*\" }\n";
        let mut request = view_req("v", views, "x = env.PORT\n");
        request.env.insert("PORT".to_string(), "8080".to_string());
        let mut cache = ViewCache::new();
        for attempt in 0..3 {
            let report = run_query_cached(&request, &mut cache).expect("sidecar label");
            let rendered = report.render_json();
            assert!(
                !rendered.contains("\"PORT\""),
                "attempt {attempt}: label leaked: {rendered}"
            );
            assert!(rendered.contains("***SECRET***"));
            assert!(!report.render_text().contains("PORT"));
            let effects = report.receipt().effects.to_string();
            assert!(effects.contains("***SECRET***"), "{effects}");
            assert!(!effects.contains("PORT"), "{effects}");
            if attempt > 0 {
                assert_eq!(cache.len(), 1, "attempt {attempt} must be a memo hit");
            }
        }
    }

    #[test]
    fn query_receipt_union_two_40_entry_rows() {
        let mut source = String::new();
        for row in ["a", "b"] {
            source.push_str(&format!("{row} = {{\n"));
            for index in 0..40 {
                source.push_str(&format!("  e{index} = env.E{row}{index},\n"));
            }
            source.push_str("}\n");
        }
        let mut request = doc_req("*", &source);
        for row in ["a", "b"] {
            for index in 0..40 {
                request
                    .env
                    .insert(format!("E{row}{index}"), "1".to_string());
            }
        }
        let report = run_query(&request).expect("two rows");
        assert_eq!(report.results().len(), 2);
        assert_eq!(
            report.receipt().effects,
            serde_json::Value::String("unknown".into()),
            "80 merged env labels exceed the 64 live cap"
        );
        assert!(report.render_text().contains("receipt.effects: unknown"));
        let mut one = doc_req("a", &source);
        one.env = request.env.clone();
        let report = run_query(&one).expect("one row");
        let effects = report.receipt().effects.as_object().expect("known object");
        assert_eq!(effects["reads-env"].as_array().map(Vec::len), Some(40));
    }

    #[test]
    fn query_view_memo_include_loser_redaction() {
        let included = "shared = { t = 1 }\n".to_string();
        let loader: crate::parser::IncludeLoader =
            std::sync::Arc::new(move |_path| Ok(included.clone()));
        let views = "let f = secret(\"lib/limits.active\")\nviews = { v = \"shared\" }\n";
        let document = "include \"lib/limits.active\"\nshared = { t = 2 }\n";
        let mut request = view_req("v", views, document);
        request.include_loader = Some(loader);
        let mut cache = ViewCache::new();
        for attempt in 0..2 {
            let report = run_query_cached(&request, &mut cache).expect("include loser");
            let rendered = report.render_json();
            assert!(
                !rendered.contains("lib/limits.active"),
                "attempt {attempt}: include loser file leaked: {rendered}"
            );
            assert!(rendered.contains("***SECRET***"));
        }
        assert_eq!(cache.len(), 1, "the repeat is a memo hit");
    }

    #[test]
    fn query_authority_requires_evaluate_and_inspect() {
        let mut request = doc_req("a", "a = 1\n");
        request.capabilities = CapabilitySet::none();
        let failure = run_query(&request).expect_err("no authority");
        assert!(matches!(
            failure.error,
            QueryError::Authority {
                capability: Capability::Evaluate
            }
        ));
        let mut inspect_only = doc_req("a", "a = 1\n");
        inspect_only.capabilities = CapabilitySet::none();
        inspect_only.capabilities.insert(Capability::Inspect);
        let failure = run_query(&inspect_only).expect_err("evaluate first");
        assert!(matches!(
            failure.error,
            QueryError::Authority {
                capability: Capability::Evaluate
            }
        ));
        let mut evaluate_only = doc_req("a", "a = 1\n");
        evaluate_only.capabilities = CapabilitySet::none();
        evaluate_only.capabilities.insert(Capability::Evaluate);
        let failure = run_query(&evaluate_only).expect_err("inspect second");
        assert!(matches!(
            failure.error,
            QueryError::Authority {
                capability: Capability::Inspect
            }
        ));
    }

    #[test]
    fn query_core_request_validation_order() {
        let mut request = doc_req("a", "a = 1\n");
        request.view_name = Some("v".into());
        let error = request.validate().expect_err("both query and view");
        assert!(matches!(
            error,
            QueryError::InvalidRequest { field: "query", .. }
        ));

        let mut request = doc_req("a", "a = 1\n");
        request.views_source = Some("views = {}\n".into());
        let error = request.validate().expect_err("source without view");
        assert!(matches!(
            error,
            QueryError::InvalidRequest {
                field: "views_source",
                ..
            }
        ));

        let mut request = doc_req("a", "a = 1\n");
        request.document_name = "bad/name".into();
        let error = request.validate().expect_err("document name");
        assert!(matches!(
            error,
            QueryError::InvalidRequest {
                field: "document_name",
                ..
            }
        ));

        let mut request = doc_req("a", "a = 1\n");
        request.limit = 0;
        let error = request.validate().expect_err("limit");
        assert!(matches!(
            error,
            QueryError::InvalidRequest { field: "limit", .. }
        ));

        let mut request = doc_req("a", "a = 1\n");
        request.query_work_limit = Some(10_000_001);
        let error = request.validate().expect_err("planner cap");
        assert!(matches!(
            error,
            QueryError::InvalidRequest {
                field: "query_work_limit",
                ..
            }
        ));

        let mut request = view_req("v", "views = { v = \"a\" }\n", "a = 1\n");
        request.views_name = None;
        let error = request.validate().expect_err("views name");
        assert!(matches!(
            error,
            QueryError::InvalidRequest {
                field: "views_name",
                ..
            }
        ));

        let request = view_req("a--b", "views = { v = \"a\" }\n", "a = 1\n");
        let error = request.validate().expect_err("view name");
        assert!(matches!(
            error,
            QueryError::InvalidRequest {
                field: "view_name",
                ..
            }
        ));

        let mut request = doc_req("a", "a = 1\n");
        request.profile = Some(String::new());
        let error = request.validate().expect_err("profile");
        assert!(matches!(
            error,
            QueryError::InvalidRequest {
                field: "profile",
                ..
            }
        ));

        let mut request = doc_req("a", "a = 1\n");
        request.max_nodes = Some(0);
        let error = request.validate().expect_err("max nodes");
        assert!(matches!(
            error,
            QueryError::InvalidRequest {
                field: "max_nodes",
                ..
            }
        ));

        let mut request = doc_req("a", "a = 1\n");
        request.env.insert("A B".to_string(), "1".to_string());
        let error = request.validate().expect_err("env name");
        assert!(matches!(
            error,
            QueryError::InvalidRequest { field: "env", .. }
        ));

        let mut request = doc_req("a", "a = 1\n");
        request.env.insert("A".to_string(), "1".to_string());
        request.env.insert("a".to_string(), "2".to_string());
        let error = request.validate().expect_err("env fold");
        assert!(matches!(
            error,
            QueryError::InvalidRequest { field: "env", .. }
        ));

        // Authority beats validation.
        let mut request = doc_req("a", "a = 1\n");
        request.capabilities = CapabilitySet::none();
        request.document_name = "bad/name".into();
        let failure = run_query(&request).expect_err("authority first");
        assert!(matches!(failure.error, QueryError::Authority { .. }));

        // Validation beats parsing a malformed sidecar.
        let mut request = view_req("v", "views = {", "a = 1\n");
        request.document_name = "bad/name".into();
        let failure = run_query(&request).expect_err("validation first");
        assert!(matches!(failure.error, QueryError::InvalidRequest { .. }));
    }

    #[test]
    fn query_read_secrets_denied_both_engines() {
        let mut capabilities = CapabilitySet::none();
        capabilities.insert(Capability::Evaluate);
        capabilities.insert(Capability::Inspect);

        let mut document_secret = doc_req("a", "a = secret(\"hunter2\")\n");
        document_secret.capabilities = capabilities;
        let failure = run_query(&document_secret).expect_err("document read-secrets");
        assert!(matches!(
            failure.error,
            QueryError::Evaluation(ref error) if error.code() == "E049"
        ));

        let mut sidecar_secret = view_req("v", "v = env.X\nviews = { v = \"v\" }\n", "a = 1\n");
        sidecar_secret.capabilities = capabilities;
        let failure = run_query(&sidecar_secret).expect_err("sidecar read-secrets");
        assert!(matches!(
            failure.error,
            QueryError::Evaluation(ref error) if error.code() == "E049"
        ));

        let mut clean = view_req("v", "views = { v = \"a\" }\n", "a = secret(\"hunter2\")\n");
        clean.capabilities = capabilities;
        let failure = run_query(&clean).expect_err("clean sidecar, secret document");
        assert!(matches!(
            failure.error,
            QueryError::Evaluation(ref error) if error.code() == "E049"
        ));
    }

    #[test]
    fn query_prior_diagnostics_on_refusal() {
        // A sidecar healing Info precedes a document parse refusal; the
        // wrapper keeps it once, in the pre-document suppressed form.
        let request = view_req("v", "views = {\n  v = \"a\",\n}\n", "a = [1, 2\n");
        let failure = run_query(&request).expect_err("document parse refusal");
        assert!(matches!(failure.error, QueryError::DocumentDiagnostics(_)));
        assert!(
            !failure.diagnostics.is_empty(),
            "the sidecar Info rides the wrapper"
        );
        for diagnostic in &failure.diagnostics {
            assert_eq!(
                diagnostic.message,
                "diagnostic suppressed: document profile unavailable"
            );
        }
    }

    #[test]
    fn query_report_json_text_grammar_exact() {
        let report = run_query(&doc_req("a", "a = { t = 1 }\n")).expect("report");
        let json = report.to_json();
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            vec![
                "query",
                "receipt",
                "results",
                "truncated",
                "version",
                "view"
            ]
        );
        assert_eq!(json["version"], 1);
        assert_eq!(json["view"], serde_json::Value::Null);
        let result_keys: Vec<&str> = json["results"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(result_keys, vec!["effects", "loser_effects", "path"]);
        let text = report.render_text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "version: 1");
        assert_eq!(lines[1], "query: \"a\"");
        assert_eq!(lines[2], "\"a\"\teffects=none\tlosers=0");
        assert_eq!(lines[3], "truncated: false");
        assert!(lines[4].starts_with("receipt: sha256:"));
        assert_eq!(lines[5], "receipt.capability: strict");
        assert_eq!(lines[6], "receipt.demand: all");
        assert_eq!(lines[7], "receipt.effects: none");
        assert_eq!(lines[8], "receipt.loser_effects: 0");
        assert!(text.ends_with('\n'));

        let zero = run_query(&doc_req("nope", "a = 1\n")).expect("zero");
        assert!(!zero.render_text().contains("\"nope\"\t"));
        assert_eq!(
            zero.to_json()["receipt"]["effects"],
            serde_json::json!({
                "set": [], "reads-env": [], "contains-secret": [],
                "came-from-include": [], "came-from-profile": []
            })
        );

        let unknown = run_query(&doc_req(
            "services.* where is secret",
            "base = { s = { t = 1 } }\nextra = { u = { t = 2 } }\nservices = base + extra\n",
        ))
        .expect("unknown labelled");
        assert!(unknown.render_text().contains("receipt.effects: unknown"));

        let view =
            run_query(&view_req("v", "views = { v = \"a\" }\n", "a = 1\n")).expect("view report");
        let text = view.render_text();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "version: 1");
        assert_eq!(lines[1], "view: \"v\"");
        assert_eq!(lines[2], "query: \"a\"");
        assert_eq!(lines[3], "\"a\"\teffects=none\tlosers=0");
        assert_eq!(lines[4], "truncated: false");
        assert!(lines[5].starts_with("receipt: sha256:"));
        assert!(view.render_json().contains("\"view\":\"v\""));
    }

    #[test]
    fn query_diagnostic_fallback_uses_base_name() {
        let mut request = doc_req("a", "a = 1\na = 2\n");
        request.document_name = "custom.active".to_string();
        let failure = run_query(&request).expect_err("duplicate warning");
        let QueryError::DocumentDiagnostics(variant) = &failure.error else {
            panic!("expected document diagnostics");
        };
        let files: Vec<Option<&str>> = variant
            .iter()
            .chain(failure.diagnostics.iter())
            .map(|diagnostic| diagnostic.file.as_deref())
            .collect();
        assert!(
            files.contains(&Some("custom.active")),
            "the clean base name is the fallback: {files:?}"
        );

        let mut material = doc_req("a", "s = secret(\"custom.active\")\na = 1\na = 2\n");
        material.document_name = "custom.active".to_string();
        let failure = run_query(&material).expect_err("material name warning");
        let QueryError::DocumentDiagnostics(variant) = &failure.error else {
            panic!("expected document diagnostics");
        };
        for diagnostic in variant.iter().chain(failure.diagnostics.iter()) {
            assert_ne!(
                diagnostic.file.as_deref(),
                Some("custom.active"),
                "a material base name falls back to the fixed word"
            );
        }

        // A parse Error has no profile at all, so the base name is
        // unprovable and the fixed word applies.
        let mut parse_error = doc_req("a", "x = [\n");
        parse_error.document_name = "custom.active".to_string();
        let failure = run_query(&parse_error).expect_err("parse error");
        assert!(matches!(failure.error, QueryError::DocumentDiagnostics(_)));
        for diagnostic in failure.diagnostics.iter() {
            assert_ne!(
                diagnostic.file.as_deref(),
                Some("custom.active"),
                "a profile-less parse error never echoes the base name"
            );
        }
        assert_eq!(
            fallback_name(&parse_error, false, &[]),
            "document",
            "no profile means the fixed word"
        );
    }

    #[test]
    fn query_sidecar_rules_and_duplicate_views() {
        let cases = [
            ("views = 1\n", "field `views` must be a table"),
            ("views = {}\nextra = 1\n", "unknown field in views sidecar"),
            ("views = { v = 1 }\n", "must be a non-empty string"),
            ("views = { v = \"\" }\n", "must be a non-empty string"),
            ("views = { v = \"a where\" }\n", "query parse error"),
        ];
        for (source, message) in cases {
            let request = view_req("v", source, "a = 1\n");
            let failure = run_query(&request).expect_err("sidecar refusal");
            let matched = match &failure.error {
                QueryError::Sidecar { message: got, .. } => got.contains(message),
                _ => false,
            };
            assert!(matched, "{source}: {message} not in {:?}", failure.error);
            assert!(!format!("{:?}", failure.error).contains("views.active"));
        }
        let unknown = view_req("absent", "views = { v = \"a\" }\n", "a = 1\n");
        let failure = run_query(&unknown).expect_err("unknown view");
        assert!(matches!(failure.error, QueryError::UnknownView));
        assert_eq!(failure.error.to_string(), "unknown view");

        let malformed = view_req("v", "views = {\n", "a = 1\n");
        let failure = run_query(&malformed).expect_err("sidecar parse error");
        let QueryError::SidecarDiagnostics(variant) = &failure.error else {
            panic!("expected sidecar diagnostics");
        };
        assert!(!variant.is_empty());
        for diagnostic in variant.iter().chain(failure.diagnostics.iter()) {
            assert_eq!(
                diagnostic.message,
                "diagnostic suppressed: document profile unavailable"
            );
            assert!(diagnostic.path.is_none());
            assert!(diagnostic.file.is_none());
            assert!(diagnostic.repair.is_none());
        }
    }

    #[test]
    fn query_sidecar_duplicate_structural_healing() {
        let duplicate = view_req("v", "views = { v = \"a\", v = \"a\" }\n", "a = 1\n");
        let failure = run_query(&duplicate).expect_err("duplicate");
        assert!(matches!(
            failure.error,
            QueryError::Sidecar { ref message, .. } if message == "duplicate key in views sidecar"
        ));
        let merged = view_req("v", "[views]\nv = \"a\"\n[views]\nw = \"a\"\n", "a = 1\n");
        assert!(run_query(&merged).is_ok());
        let duplicate_let = view_req(
            "v",
            "let x = 1\nlet x = 2\nviews = { v = \"a\" }\n",
            "a = 1\n",
        );
        assert!(run_query(&duplicate_let).is_err());
        let healing = view_req("v", "views = { v = \"a\" w = \"a\" }\n", "a = 1\n");
        let failure = run_query(&healing).expect_err("healing warned");
        assert!(matches!(failure.error, QueryError::SidecarDiagnostics(_)));
    }

    #[test]
    fn query_planner_estimate_and_limit_null() {
        let document = "a = {\n  b = 1,\n  c = 2\n}\n";
        for query in ["a.b", "a.*", "*"] {
            let request = doc_req(query, document);
            let (resolve, materialise) = plan_terms(&request);
            assert!(resolve + materialise > 0, "{query}");
            let mut at = doc_req(query, document);
            at.query_work_limit = Some(resolve + materialise);
            assert!(run_query(&at).is_ok(), "{query} at estimate");
            let mut below = doc_req(query, document);
            below.query_work_limit = Some(resolve + materialise - 1);
            let failure = run_query(&below).expect_err("refused");
            let QueryError::PlannerRefusal {
                estimate,
                query_work_limit,
                query_resolve,
                query_materialise,
                ..
            } = failure.error
            else {
                panic!("{query}: expected X001");
            };
            assert_eq!(estimate, resolve + materialise);
            assert_eq!(query_work_limit, estimate - 1);
            assert_eq!(query_resolve, resolve);
            assert_eq!(query_materialise, materialise);
        }
        let request = doc_req("*", document);
        let (resolve, materialise) = plan_terms(&request);
        let mut varied = doc_req("*", document);
        varied.max_nodes = Some(10_000_000);
        varied.query_work_limit = Some(resolve + materialise - 1);
        assert!(matches!(
            run_query(&varied).expect_err("still refused").error,
            QueryError::PlannerRefusal { .. }
        ));
    }

    #[test]
    fn query_planner_boundary_all_selector_classes() {
        let document = "a = {\n  b = 1,\n  c = 2\n}\n";
        for query in ["a.b", "a.*", "*"] {
            let request = doc_req(query, document);
            let (resolve, materialise) = plan_terms(&request);
            let mut below = doc_req(query, document);
            below.query_work_limit = Some(resolve + materialise - 1);
            below.limit = 1;
            let failure = run_query(&below).expect_err("limit does not save");
            let QueryError::PlannerRefusal { estimate, .. } = failure.error else {
                panic!("{query}: expected X001");
            };
            assert_eq!(estimate, resolve + materialise);
            let mut at = doc_req(query, document);
            at.query_work_limit = Some(resolve + materialise);
            at.limit = 1;
            assert!(run_query(&at).is_ok());
        }
    }

    #[test]
    fn query_demand_receipt_cone_and_all() {
        let document = "let nums = [1, 2]\nitems = [ x for x in nums ]\nservices = {\n  web = {\n    timeout = 3s\n  }\n}\n";
        for query in ["services.web", "items[0]", "nope", "nums", "items"] {
            let report = run_query(&doc_req(query, document)).expect("query");
            assert_eq!(
                report.receipt().demand.as_ref().unwrap().as_str(),
                Some("all")
            );
            assert!(!report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "W020"));
        }
        let mut budget = doc_req("services.web", document);
        budget.max_nodes = Some(1);
        let failure = run_query(&budget).expect_err("budget");
        let QueryError::Budget { receipt, .. } = failure.error else {
            panic!("expected a budget refusal");
        };
        assert_eq!(receipt.demand.as_ref().unwrap().as_str(), Some("all"));

        for selector in ["services.web", "*"] {
            let (resolve, materialise) = plan_terms(&doc_req(selector, document));
            let mut refused = doc_req(selector, document);
            refused.query_work_limit = Some(resolve + materialise - 1);
            let failure = run_query(&refused).expect_err("planner refusal");
            let QueryError::PlannerRefusal { receipt, .. } = failure.error else {
                panic!("expected X001 for {selector}");
            };
            assert_eq!(receipt.demand.as_ref().unwrap().as_str(), Some("all"));
        }
    }

    #[test]
    fn query_cone_derivation_and_fallback() {
        let document = "let nums = [1, 2]\nitems = [ x for x in nums ]\nservices = {\n  web = {\n    timeout = 3s\n  }\n}\n";
        for query in ["services.web", "items[0]", "nope", "nums", "items"] {
            let report = run_query(&doc_req(query, document)).expect("query");
            assert_eq!(
                report.receipt().demand.as_ref().unwrap().as_str(),
                Some("all")
            );
            assert!(!report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == "W020"));
        }
    }

    #[test]
    fn query_parse_limits() {
        let document = "a = 1\n";
        let mut limit = doc_req("a", document);
        limit.parse_limits = crate::ParseLimits {
            max_input_bytes: 1,
            max_wall_ms: 100,
            max_nodes: 1_000_000,
        };
        let failure = run_query(&limit).expect_err("oversized");
        assert!(
            matches!(failure.error, QueryError::DocumentDiagnostics(ref diagnostics)
            if diagnostics.iter().any(|diagnostic| diagnostic.code == "E029"))
        );

        let mut nodes = doc_req("a", document);
        nodes.parse_limits = crate::ParseLimits {
            max_input_bytes: 4 * 1024 * 1024,
            max_wall_ms: 100,
            max_nodes: 1,
        };
        let failure = run_query(&nodes).expect_err("node cap");
        assert!(
            matches!(failure.error, QueryError::DocumentDiagnostics(ref diagnostics)
            if diagnostics.iter().any(|diagnostic| diagnostic.code == "E029"))
        );

        let mut sidecar = view_req("v", "views = { v = \"a\" }\n", document);
        sidecar.parse_limits = crate::ParseLimits {
            max_input_bytes: 1,
            max_wall_ms: 100,
            max_nodes: 1_000_000,
        };
        let failure = run_query(&sidecar).expect_err("sidecar oversized");
        assert!(
            matches!(failure.error, QueryError::SidecarDiagnostics(ref diagnostics)
            if diagnostics.iter().any(|diagnostic| diagnostic.code == "E029"))
        );

        let mut zero = doc_req("a", document);
        zero.parse_limits = crate::ParseLimits {
            max_input_bytes: 0,
            max_wall_ms: 0,
            max_nodes: 0,
        };
        assert!(run_query(&zero).is_ok());

        let mut sentinel = doc_req("a", document);
        sentinel.parse_limits = crate::ParseLimits {
            max_input_bytes: crate::parser::UNLIMITED_PARSE_BYTES,
            max_wall_ms: crate::parser::UNLIMITED_PARSE_WALL_MS,
            max_nodes: crate::parser::UNLIMITED_PARSE_NODES,
        };
        assert!(run_query(&sentinel).is_ok());

        // The node cap is per root: a sidecar and document each under it
        // parse even when their sum is over it.
        let mut cumulative = view_req("v", "views = { v = \"a\" }\n", "a = 1\n");
        cumulative.parse_limits = crate::ParseLimits {
            max_input_bytes: 4 * 1024 * 1024,
            max_wall_ms: 100,
            max_nodes: 6,
        };
        assert!(
            run_query(&cumulative).is_ok(),
            "the node cap is per root, never aggregate"
        );
    }

    #[test]
    fn query_gas_seam_separate_classes() {
        let document = "services = {\n  web = {\n    timeout = 3s\n  }\n}\n";
        let positional = run_query(&doc_req("services.web", document)).expect("positional");
        let views = "views = { v = \"services.web\" }\n";
        let materialise = run_query(&view_req("v", views, document)).expect("materialise");
        assert_eq!(
            materialise.receipt().gas["parse"].as_u64().unwrap()
                - positional.receipt().gas["parse"].as_u64().unwrap(),
            views.len() as u64
        );
        assert!(
            materialise.receipt().gas["materialise"].as_u64().unwrap()
                > positional.receipt().gas["materialise"].as_u64().unwrap()
        );
        assert_eq!(
            materialise.receipt().gas["resolve"],
            positional.receipt().gas["resolve"]
        );
        let sidecar = prepare_sidecar(&view_req("v", views, document)).expect("sidecar");
        let sidecar_terms = sidecar
            .charge
            .total
            .saturating_add(sidecar.material.path_index().accounted_bytes() as u64);
        let delta = materialise.receipt().gas["materialise"]
            .as_u64()
            .unwrap()
            .saturating_sub(positional.receipt().gas["materialise"].as_u64().unwrap());
        assert!(
            delta > sidecar_terms,
            "M-digest must add materialise units beyond the sidecar terms"
        );
        let m_digest = delta - sidecar_terms;
        assert!(m_digest > 0, "materialise must charge the M-digest");
        assert_eq!(m_digest, materialise.plan_terms.m_digest);
        assert_eq!(
            materialise.plan_terms.m_sidecar,
            sidecar.material.path_index().accounted_bytes() as u64,
            "M-sidecar must equal the applied sidecar index bytes"
        );
        assert_eq!(positional.plan_terms.m_digest, 0, "positional M-digest");
        assert_eq!(positional.plan_terms.m_sidecar, 0, "positional M-sidecar");
        let request = doc_req("*", document);
        let (resolve, materialise_units) = plan_terms(&request);
        let mut below = doc_req("*", document);
        below.query_work_limit = Some(resolve + materialise_units - 1);
        let failure = run_query(&below).expect_err("planner");
        let QueryError::PlannerRefusal { receipt, .. } = failure.error else {
            panic!("expected X001");
        };
        assert_eq!(receipt.gas["bill"], "unknown");
        assert_eq!(receipt.gas["overrun"], true);
        assert_eq!(receipt.gas["limit_field"], "query_work");
    }

    #[test]
    fn query_budget_keeps_seam_warning() {
        let warning = || Diagnostic {
            severity: crate::diag::Severity::Warning,
            code: "W020".into(),
            message: "seam warning".into(),
            path: None,
            span: None,
            repair: None,
            confidence: 1.0,
            file: None,
        };
        let seam = |diagnostic: Diagnostic| {
            let module = crate::parser::parse("a = 1\n", "document.active").expect("parse");
            crate::eval::SeamError {
                error: EvalError::BudgetExceeded {
                    kind: crate::eval::BudgetKind::Nodes,
                    limit: 1,
                    warnings: Vec::new(),
                    span: None,
                    file: None,
                },
                module,
                engine: crate::eval::Engine::hermetic(),
                diagnostics: vec![diagnostic],
                seeds: crate::secret::SecretRedactor::default(),
            }
        };
        let failure = map_document_seam_error(seam(warning()), &doc_req("a", "a = 1\n"), None);
        assert!(
            failure.diagnostics.iter().any(|d| d.code == "W020"),
            "the document wrapper keeps a seam warning: {:?}",
            failure.diagnostics
        );
        let failure = map_sidecar_seam_error(
            seam(warning()),
            &view_req("v", "views = { v = \"a\" }\n", "a = 1\n"),
        );
        assert!(
            failure.diagnostics.iter().any(|d| d.code == "W020"),
            "the sidecar wrapper keeps a seam warning: {:?}",
            failure.diagnostics
        );
    }

    #[test]
    fn query_truncated_material_beats_material_selector() {
        let mut request = doc_req(
            "a",
            "active_profile = \"prod\"\nprofile \"prod\" { a = 1 }\ns = secret(\"prod\")\n",
        );
        request.profile = Some("prod".into());
        FORCE_TRUNCATED_MATERIAL.with(|flag| flag.set(true));
        let failure = run_query(&request).expect_err("truncated");
        FORCE_TRUNCATED_MATERIAL.with(|flag| flag.set(false));
        assert_eq!(
            failure.error.to_string(),
            "E048: secret analysis truncated; refusing to emit the report"
        );
        assert!(!failure.error.to_string().contains("E027"));
        assert!(!failure.error.to_string().contains("prod"));

        let sidecar = view_req(
            "v",
            "let s = secret(\"prod\")\nviews = { v = \"a\" }\n",
            "a = 1\n",
        );
        FORCE_TRUNCATED_MATERIAL.with(|flag| flag.set(true));
        let failure = run_query(&sidecar).expect_err("sidecar truncated");
        FORCE_TRUNCATED_MATERIAL.with(|flag| flag.set(false));
        assert_eq!(
            failure.error.to_string(),
            "E048: secret analysis truncated; refusing to emit the report"
        );
        assert!(!failure.error.to_string().contains("E027"));
    }

    #[test]
    fn query_digest_terms_are_exact() {
        let document = "s = secret(\"s3cr3t-long-value\")\nport = env.PORT\nservices = { web = { timeout = 3s, name = \"alpha\" } }\nactive_profile = \"p\"\nprofile \"p\" {\n  [services.web]\n  timeout = 4s\n}\n";
        let views = "views = { v = \"services.web\" }\n";
        let mut request = view_req("v", views, document);
        request.profile = Some("p".to_string());
        request.env.insert("PORT".to_string(), "8080".to_string());
        let report = run_query(&request).expect("digest fixture");
        assert_eq!(report.results().len(), 1);

        let engine = document_engine(&request);
        let options = root_parse_options(&request, true, None);
        let (module, _) = crate::parser::parse_recovering(document, "document.active", options);
        let seam = engine
            .evaluate_seam(&module, &crate::Demand::All)
            .expect("eval");
        let material =
            crate::secret::SecretProfile::for_engine(&seam.module, &seam.engine, &seam.seeds);
        let effects = crate::effects::effect_map(
            &seam.module,
            &seam.layers,
            Some(&seam.merges),
            Some(&material),
        );
        let sidecar = prepare_sidecar(&request).expect("sidecar");
        let env: std::collections::BTreeMap<String, String> = request
            .env
            .iter()
            .map(|(name, value)| (crate::eval::canonical_env_name(name), value.clone()))
            .collect();
        let inputs = PlanInputs {
            query: sidecar.queries.get("v").expect("view query"),
            mode: CandidateMode::IndexAdmission,
            materialise: true,
            value: &seam.value,
            material: &material,
            effects: &effects,
            sidecar: Some(&sidecar),
            env: &env,
            document_hash_len: DOCUMENT_HASH_LEN,
            view_name: Some("v"),
            query_text: sidecar.selected_text.as_str(),
            effective_profile: Some("p"),
            budget_profile: BudgetProfileName::Strict,
            query_work_limit: MAX_QUERY_WORK,
        };
        let plan = plan_query(&inputs).expect("plan");
        let digest = plan.digest;
        let terms = plan.terms;

        let env_object = serde_json::json!({"PORT": "8080"});
        assert_eq!(
            digest.env,
            crate::envelope::canonical_json(&env_object).len() as u64,
            "env primary input"
        );
        let value_input = serde_json::json!(["view-value", encode_value(&seam.value)]);
        assert_eq!(
            digest.value + digest.value_wrapper,
            crate::envelope::canonical_json(&value_input).len() as u64,
            "value primary input incl. wrapper"
        );

        let mut counter = WorkCounter::new(MAX_QUERY_WORK);
        let mut secrets = Vec::new();
        charge_distribution_walk(&seam.value, &mut counter, &mut Vec::new(), &mut secrets)
            .expect("walk");
        assert_eq!(
            digest.secret_walk, counter.total,
            "secret walk primary input"
        );
        let count = secrets.len() as u64;
        assert!(count > 0);
        let longest = secrets
            .iter()
            .map(|segments| segment_encoding_len(segments))
            .max()
            .unwrap_or(0);
        let sort = count
            .saturating_mul(ceil_log2(count.saturating_add(1)))
            .saturating_mul(longest.saturating_add(1));
        assert_eq!(digest.secret_sort, sort, "secret sort term");

        let distribution = effects.distribution_json(&secrets);
        let mut charged = 0u64;
        let distribution_len = effects
            .distribution_json_len(&secrets, &mut |increment| {
                charged = charged.saturating_add(increment);
                Ok::<(), u64>(())
            })
            .expect("distribution length");
        assert_eq!(
            distribution_len,
            crate::envelope::canonical_json(&distribution).len() as u64,
            "distribution primary input"
        );
        assert_eq!(digest.distribution, distribution_len);
        assert_eq!(charged, distribution_len);

        let distribution_digest = crate::provenance::sha256_hex(
            crate::envelope::canonical_json(&distribution).as_bytes(),
        );
        let rows: Vec<serde_json::Value> = report
            .results()
            .iter()
            .map(|row| {
                serde_json::json!([
                    encoding_json(row.segments()),
                    row.effects().clone(),
                    row.loser_effects().clone(),
                    false,
                    false
                ])
            })
            .collect();
        let row_effects = serde_json::json!({
            "distribution": distribution_digest,
            "effect_map_truncated": effects.is_truncated(),
            "rows": rows,
        });
        assert_eq!(
            digest.row_effects,
            crate::envelope::canonical_json(&row_effects).len() as u64,
            "row-effects digest input"
        );
        assert_eq!(digest.view_name, domain_input_len("view-name", "v"));
        assert_eq!(
            digest.view_query,
            domain_input_len("view-query", "services.web")
        );
        assert_eq!(digest.view_profile, domain_input_len("view-profile", "p"));
        assert_eq!(digest.document_hash, DOCUMENT_HASH_LEN);
        assert_eq!(digest.budget_profile, "strict".len() as u64);
        assert_eq!(
            terms.m_digest,
            digest.env
                + digest.value
                + digest.value_wrapper
                + digest.secret_walk
                + digest.secret_sort
                + digest.distribution
                + digest.row_effects
                + digest.view_name
                + digest.view_query
                + digest.view_profile
                + digest.document_hash
                + digest.budget_profile,
            "M-digest is the sum of its components"
        );

        let budget = document_budget(&request);
        let module = seam.module;
        let charge = seam.charge;
        let base = crate::eval::cost::gas_model(
            &module,
            &budget,
            &crate::Demand::All,
            &material,
            Some(charge),
        );
        let sum_r = terms.r_visible
            + terms.r_index
            + terms.r_fallback
            + terms.r_shape
            + terms.r_dedup
            + terms.r_sort
            + terms.r_scan
            + terms.r_probe;
        let sum_m = terms.m_subtree
            + terms.m_predicate
            + terms.m_operand
            + terms.m_row
            + terms.m_digest
            + terms.m_sidecar
            + terms.m_detail_sort
            + terms.m_loser_sort;
        assert_eq!(
            report.receipt().gas["resolve"].as_u64().unwrap(),
            base.resolve_units + sum_r,
            "resolve gas is the base plus query_resolve"
        );
        assert_eq!(
            report.receipt().gas["materialise"].as_u64().unwrap(),
            base.materialise_units + sum_m + sidecar.charge.total,
            "materialise gas is the base plus query_materialise plus sidecar"
        );
    }

    #[test]
    fn query_planner_refusal_skips_document_hash() {
        let document = "s = secret(\"hunter2\")\na = 1\n";
        let mut refused = doc_req("a", document);
        refused.query_work_limit = Some(1);
        DOCUMENT_HASH_CALLS.with(|calls| calls.set(0));
        assert!(matches!(
            run_query(&refused).expect_err("refusal").error,
            QueryError::PlannerRefusal { .. }
        ));
        assert_eq!(
            DOCUMENT_HASH_CALLS.with(|calls| calls.get()),
            0,
            "a planner refusal must not redact or hash the value"
        );
        let report = run_query(&doc_req("a", document)).expect("success");
        assert_eq!(
            report.receipt().result.as_deref().map(str::len),
            Some(DOCUMENT_HASH_LEN as usize)
        );
        assert_eq!(DOCUMENT_HASH_CALLS.with(|calls| calls.get()), 1);
    }

    #[test]
    fn query_charge_counts_every_walk() {
        let document = "services = {\n  web = {\n    timeout = 3s\n  },\n  api = {\n    timeout = 4s\n  }\n}\n";
        let (exact_resolve, exact_materialise, exact) =
            plan_details(&doc_req("services.web", document));
        assert_eq!(
            exact_resolve,
            exact.r_visible
                + exact.r_index
                + exact.r_fallback
                + exact.r_shape
                + exact.r_dedup
                + exact.r_sort
                + exact.r_scan
                + exact.r_probe
        );
        assert_eq!(
            exact_materialise,
            exact.m_subtree
                + exact.m_predicate
                + exact.m_operand
                + exact.m_row
                + exact.m_digest
                + exact.m_sidecar
                + exact.m_detail_sort
                + exact.m_loser_sort
        );
        assert_eq!(exact.r_index, 1);
        assert!(exact.r_probe > 0 && exact.m_row > 0);
        assert_eq!(exact.m_digest, 0, "positional M-digest");
        assert_eq!(exact.m_sidecar, 0, "positional M-sidecar");

        let (_, _, literal) = plan_details(&doc_req("services.*", document));
        assert!(literal.r_index > 0 && literal.r_probe > 0 && literal.r_fallback > 0);
        assert!(literal.m_subtree > 0 && literal.m_predicate > 0);

        let (_, _, no_literal) = plan_details(&doc_req("*", document));
        assert_eq!(no_literal.r_index, 0, "no-literal R-index");
        assert_eq!(no_literal.r_probe, 0, "no-literal R-probe");
        assert!(no_literal.r_visible > 0 && no_literal.r_scan > 0);
        assert!(no_literal.m_row > 0);

        let mut nested = indexmap::IndexMap::new();
        nested.insert("k".to_string(), Value::String("v".to_string()));
        let value = Value::Table({
            let mut table = indexmap::IndexMap::new();
            table.insert(
                "array".to_string(),
                Value::Array(vec![Value::Int(1), Value::Float(1.5), Value::Null]),
            );
            table.insert("table".to_string(), Value::Table(nested));
            table.insert("duration".to_string(), Value::DurationMs(1500));
            table.insert(
                "secret".to_string(),
                Value::Secret(zeroize::Zeroizing::new("s".to_string())),
            );
            table
        });
        let (_, _, value_terms) = plan_details(&doc_req(
            "services.web where value = 1",
            "services = {\n  web = {\n    timeout = 3s\n  }\n}\n",
        ));
        assert_eq!(value_terms.m_operand, 1, "bare value has no second probe");

        let detail_document = "x = env.PORT\nbase = { t = 1 }\nactive_profile = \"p\"\nprofile \"p\" {\n  [base]\n  t = 3\n}\n";
        let mut detail_req = doc_req("*", detail_document);
        detail_req.env.insert("PORT".to_string(), "1".to_string());
        let (_, _, detail_terms) = plan_details(&detail_req);
        assert!(detail_terms.m_detail_sort > 0, "detail sort is charged");
        assert!(detail_terms.m_loser_sort > 0, "loser sort is charged");

        let (_, _, short) = plan_details(&doc_req("services.web where .timeout = \"a\"", document));
        let (_, _, long) = plan_details(&doc_req(
            "services.web where .timeout = \"aaaaaaaa\"",
            document,
        ));
        assert!(
            long.m_predicate > short.m_predicate,
            "decoded literal bytes charge the predicate"
        );

        let big = format!(
            "items = [{}]\n",
            (0..1000)
                .map(|index| index.to_string())
                .collect::<Vec<_>>()
                .join(", ")
        );
        let (resolve, materialise) = plan_terms(&doc_req("items.*", &big));
        let mut below = doc_req("items.*", &big);
        below.query_work_limit = Some(resolve + materialise - 1);
        assert!(
            matches!(
                run_query(&below).expect_err("large visible set").error,
                QueryError::PlannerRefusal { .. }
            ),
            "a large visible set refuses at limit - 1"
        );

        let mut counter = WorkCounter::new(MAX_QUERY_WORK);
        let counted = value_encoding_len(&value, &mut counter).expect("encoding counts");
        assert_eq!(
            counted,
            crate::envelope::canonical_json(&encode_value(&value)).len() as u64
        );
        assert_eq!(
            counted + 2 + json_string_len("view-value") + 1,
            crate::envelope::canonical_json(&serde_json::json!([
                "view-value",
                encode_value(&value)
            ]))
            .len() as u64
        );

        let map = crate::effects::EffectMap::new();
        let secret_paths = vec![vec![PathSegment::Key("secret".to_string())]];
        let distribution = map.distribution_json(&secret_paths);
        let mut charged = 0u64;
        let len = map
            .distribution_json_len(&secret_paths, &mut |increment| {
                charged = charged.saturating_add(increment);
                Ok::<(), u64>(())
            })
            .expect("distribution counts");
        assert_eq!(
            len,
            crate::envelope::canonical_json(&distribution).len() as u64,
            "the counted distribution length equals the emitted bytes"
        );
        assert_eq!(charged, len, "every distribution byte is charged");

        // A materialise view with a profile-override Known loser: the
        // distribution loser uses the six-field shape and the estimate
        // remains exact at the boundary.
        let loser_document =
            "base = { t = 1 }\nactive_profile = \"p\"\nprofile \"p\" {\n  [base]\n  t = 3\n}\n";
        let views = "views = { v = \"base\" }\n";
        let report = run_query(&view_req("v", views, loser_document)).expect("loser view");
        let terms = report.plan_terms;
        let estimate = terms.r_visible
            + terms.r_index
            + terms.r_fallback
            + terms.r_shape
            + terms.r_dedup
            + terms.r_sort
            + terms.r_scan
            + terms.r_probe
            + terms.m_subtree
            + terms.m_predicate
            + terms.m_operand
            + terms.m_row
            + terms.m_digest
            + terms.m_sidecar
            + terms.m_detail_sort
            + terms.m_loser_sort;
        let mut at = view_req("v", views, loser_document);
        at.query_work_limit = Some(estimate);
        assert!(run_query(&at).is_ok(), "estimate == ceiling runs");
        let mut below = view_req("v", views, loser_document);
        below.query_work_limit = Some(estimate - 1);
        assert!(matches!(
            run_query(&below).expect_err("below").error,
            QueryError::PlannerRefusal { .. }
        ));
    }

    fn test_identity(seed: &str, document_hash: &str) -> ViewIdentity {
        ViewIdentity {
            name_digest: format!("{seed:0>64}"),
            query_digest: "q".repeat(64),
            document_hash: document_hash.to_string(),
            profile_digest: None,
            budget_profile: BudgetProfileName::Strict,
            max_nodes: 100_000,
            query_work_limit: 100_000,
            env_digest: "e".repeat(64),
            value_digest: "v".repeat(64),
            row_effects_digest: "r".repeat(64),
        }
    }

    fn variant(mutate: impl FnOnce(&mut ViewIdentity)) -> ViewIdentity {
        let mut identity = test_identity("base", "sha256:h");
        mutate(&mut identity);
        identity
    }

    fn empty_outcome() -> QueryOutcome {
        QueryOutcome {
            rows: Vec::new(),
            total_matched: 0,
            unknown_type_test: false,
        }
    }

    #[test]
    fn query_error_display_cli_table() {
        let parse = QueryError::Parse {
            position: 3,
            message: "invalid number literal".into(),
        };
        assert_eq!(
            parse.to_string(),
            "query parse error at byte 3: invalid number literal"
        );
        let invalid = QueryError::InvalidRequest {
            field: "limit",
            message: "limit is outside 1..=10000".into(),
        };
        assert_eq!(
            invalid.to_string(),
            "invalid query request: limit: limit is outside 1..=10000"
        );
        assert_eq!(
            QueryError::Sidecar {
                field: "root".into(),
                message: "root must be a table".into()
            }
            .to_string(),
            "views sidecar: root must be a table"
        );
        assert_eq!(
            QueryError::SidecarDiagnostics(Vec::new()).to_string(),
            "views sidecar is invalid"
        );
        assert_eq!(QueryError::UnknownView.to_string(), "unknown view");
        assert_eq!(
            QueryError::DocumentDiagnostics(Vec::new()).to_string(),
            "document is invalid"
        );
        assert_eq!(
            QueryError::Comparison {
                path: "a".into(),
                message: "a.b compared with number".into()
            }
            .to_string(),
            "query comparison error at a: a.b compared with number"
        );
        assert_eq!(
            QueryError::SecretOperand {
                path: "a.b".into(),
                unknown: false
            }
            .to_string(),
            "query secret operand at a.b: comparison refused"
        );
        assert_eq!(
            QueryError::SecretOperand {
                path: "a.b".into(),
                unknown: true
            }
            .to_string(),
            "query secret operand at a.b: effects unknown, comparison refused"
        );
        assert_eq!(
            QueryError::Authority {
                capability: Capability::Evaluate
            }
            .to_string(),
            "E049: capability 'evaluate' is not granted"
        );
        let receipt = ReportReceipt {
            result: None,
            schema_version: None,
            profile: None,
            capability: "strict".into(),
            mode: crate::ir::Mode::Config,
            budget: crate::eval::Budget::strict(),
            gas: serde_json::json!({"bill": "unknown"}),
            effects: serde_json::Value::String("unknown".into()),
            loser_effects: Some(serde_json::Value::String("unknown".into())),
            demand: Some(serde_json::Value::String("all".into())),
        };
        let planner = QueryError::PlannerRefusal {
            estimate: 11,
            query_work_limit: 10,
            query_resolve: 5,
            query_materialise: 6,
            receipt: Box::new(receipt.clone()),
        };
        let rendered = planner.to_string();
        assert!(rendered.starts_with(
            "X001: query planner estimate 11 exceeds query_work_limit 10 (resolve 5 + materialise 6)\nreceipt: {"
        ));
        let budget = QueryError::Budget {
            error: EvalError::TypeError {
                message: "evaluation failed".into(),
                span: None,
                file: None,
            },
            receipt: Box::new(receipt),
        };
        let rendered = budget.to_string();
        assert!(rendered.contains("\nreceipt: {"));
        assert!(!format!("{planner:?}").contains("11"));
    }

    #[test]
    fn query_spelling_collision_effects_unknown() {
        // A flat key "a.b" and a nested a.b share one spelling with
        // different segment lists. The verdict is per segment list, and
        // the empty-string key is forced unknown against the root entry.
        let mut flat = indexmap::IndexMap::new();
        flat.insert("a.b".to_string(), Value::Int(1));
        let mut nested = indexmap::IndexMap::new();
        nested.insert("b".to_string(), Value::Int(2));
        flat.insert("a".to_string(), Value::Table(nested));
        let value = Value::Table(flat);
        let profile = crate::secret::SecretProfile::default();
        let scoped = profile.query_visible_paths(&value);
        let candidates: Vec<Candidate> = scoped.iter().map(make_candidate).collect();
        let collisions: Vec<&Candidate> = candidates
            .iter()
            .filter(|candidate| collision_verdict(&scoped, candidate, false))
            .collect();
        assert_eq!(collisions.len(), 2, "both a.b segment lists collide");
        assert!(collisions.iter().all(|candidate| candidate.path == "a.b"));
        let mut empty = indexmap::IndexMap::new();
        empty.insert(String::new(), Value::Int(1));
        let empty_value = Value::Table(empty);
        let empty_scoped = profile.query_visible_paths(&empty_value);
        let empty_candidates: Vec<Candidate> = empty_scoped.iter().map(make_candidate).collect();
        assert_eq!(empty_candidates.len(), 1);
        assert!(collision_verdict(&empty_scoped, &empty_candidates[0], true));

        // The same spelling collision through the full evaluator on a
        // hand-built candidate (the parser rejects a dotted string key
        // with E001/E002, and the empty-key row is likewise
        // unrepresentable): a comparison refuses as an unknown-effects
        // operand and `is secret` never guesses.
        let mut table = indexmap::IndexMap::new();
        table.insert("a.b".to_string(), Value::Int(1));
        let value = Value::Table(table);
        let candidates = vec![Candidate {
            segments: vec![crate::secret::PathSegment::Key("a.b".to_string())],
            path: "a.b".to_string(),
            collision_unknown: true,
            secret_present: false,
            effects_json_bytes: 0,
            operand_present: Vec::new(),
            effects_json: None,
            losers_json: None,
            effects_view: None,
        }];
        let effects = crate::effects::EffectMap::new();
        let verdicts = std::collections::HashMap::new();
        let compare = Query::parse("a.b where value = 2").expect("query");
        let refusal = evaluate_candidates(&compare, &candidates, &value, &effects, &verdicts, &[])
            .expect_err("collision refusal");
        assert!(matches!(
            refusal,
            QueryError::SecretOperand { unknown: true, .. }
        ));
        let is_secret = Query::parse("a.b where is secret").expect("query");
        let outcome =
            evaluate_candidates(&is_secret, &candidates, &value, &effects, &verdicts, &[])
                .expect("is secret");
        assert!(outcome.rows().is_empty());
        assert!(outcome.unknown_type_test());
    }

    #[test]
    fn query_sidecar_failure_receipt_and_overrides() {
        // request.max_nodes reaches the document evaluation only; the
        // sidecar still completes, and the document budget refusal
        // carries the sidecar receipt fields.
        let mut request = view_req("v", "views = { v = \"a\" }\n", "a = 1\nb = 2\nc = 3\n");
        request.max_nodes = Some(1);
        let failure = run_query(&request).expect_err("document budget");
        let QueryError::Budget { receipt, error } = failure.error else {
            panic!("expected a budget refusal");
        };
        assert_eq!(error.code(), "X001");
        assert_eq!(receipt.demand.as_ref().unwrap().as_str(), Some("all"));
        assert_eq!(receipt.effects, "unknown");
        assert_eq!(receipt.loser_effects.as_ref().unwrap(), "unknown");
        assert_eq!(receipt.gas["bill"], "unknown");
        assert_eq!(receipt.gas["limit_field"], "nodes");

        let mut views = String::from("views = {\n");
        for index in 0..60_000 {
            views.push_str(&format!("  v{index} = \"a\",\n"));
        }
        views.push_str("  target = \"a\"\n}\n");
        let budgeted = view_req("target", &views, "a = 1\n");
        let failure = run_query(&budgeted).expect_err("sidecar budget");
        let QueryError::Budget { receipt, error } = failure.error else {
            panic!("expected a sidecar budget refusal");
        };
        assert!(matches!(error.code(), "X001" | "X002"));
        assert_eq!(receipt.budget.max_nodes, 100_000);
        assert!(matches!(
            receipt.gas["limit_field"].as_str(),
            Some("nodes") | Some("wall_ms")
        ));
        assert_eq!(receipt.demand.as_ref().unwrap().as_str(), Some("all"));
        assert_eq!(receipt.effects, "unknown");
        assert_eq!(receipt.loser_effects.as_ref().unwrap(), "unknown");
        let mut overridden = view_req("target", &views, "a = 1\n");
        overridden.max_nodes = Some(10_000_000);
        assert!(matches!(
            run_query(&overridden)
                .expect_err("override does not save")
                .error,
            QueryError::Budget { .. }
        ));
        let mut work = view_req("target", &views, "a = 1\n");
        work.query_work_limit = Some(MAX_QUERY_WORK);
        assert!(matches!(
            run_query(&work)
                .expect_err("query work does not save the sidecar")
                .error,
            QueryError::Budget { .. } | QueryError::PlannerRefusal { .. }
        ));
        assert!(receipt.result.is_none());
        assert!(receipt.schema_version.is_none());
        assert!(receipt.profile.is_none());
        assert_eq!(receipt.capability, "strict");
        assert_eq!(receipt.mode, crate::ir::Mode::Config);
        assert_eq!(receipt.budget.max_nodes, 100_000);
        assert_eq!(receipt.budget.max_wall_ms, 100);
        assert_eq!(receipt.gas["unit"], "dp-unit");
        assert_eq!(receipt.gas["bill"], "unknown");
        assert_eq!(receipt.gas["overrun"], true);
        assert!(receipt.gas["limit_field"].is_string());

        // A planted document-secret spelling in a sidecar parse error,
        // duplicate key or evaluation message is absent from Display,
        // Debug and every diagnostic field.
        let planted = "hunter2";
        let secret_document = "s = secret(\"hunter2\")\na = 1\n";
        for (name, views) in [
            ("parse", "views = { v = \"a\" hunter2 }\n"),
            (
                "duplicate",
                "views = { hunter2 = \"a\", hunter2 = \"a\" }\n",
            ),
            (
                "evaluation",
                "let x = 1 + \"hunter2\"\nviews = { v = \"a\" }\n",
            ),
        ] {
            let failure = run_query(&view_req("v", views, secret_document)).expect_err(name);
            let debug = format!("{failure:?}");
            assert!(!debug.contains(planted), "{name}: Debug leaks: {debug}");
            assert!(
                !failure.error.to_string().contains(planted),
                "{name}: Display leaks"
            );
            for diagnostic in failure.diagnostics.iter() {
                assert!(!diagnostic.message.contains(planted), "{name}: message");
                assert!(
                    !diagnostic
                        .path
                        .as_deref()
                        .unwrap_or_default()
                        .contains(planted),
                    "{name}: path"
                );
                assert!(
                    !diagnostic
                        .file
                        .as_deref()
                        .unwrap_or_default()
                        .contains(planted),
                    "{name}: file"
                );
                assert!(
                    !format!("{:?}", diagnostic.repair).contains(planted),
                    "{name}: repair"
                );
            }
        }
    }

    #[test]
    fn query_unknown_profile_refuses_diagnostics() {
        let mut document = doc_req("a", "a = 1\n");
        document.profile = Some("missing".into());
        let failure = run_query(&document).expect_err("unknown profile");
        assert!(matches!(failure.error, QueryError::DocumentDiagnostics(_)));
        assert_eq!(failure.error.to_string(), "document is invalid");

        let sidecar = view_req(
            "v",
            "active_profile = \"missing\"\nviews = { v = \"a\" }\n",
            "a = 1\n",
        );
        let failure = run_query(&sidecar).expect_err("sidecar profile");
        assert!(matches!(failure.error, QueryError::SidecarDiagnostics(_)));
        assert!(!format!("{:?}", failure.error).contains("missing"));

        let mut material = doc_req("a", "s = secret(\"abc\")\na = 1\n");
        material.profile = Some("abcx".into());
        let failure = run_query(&material).expect_err("material profile spelling");
        let QueryError::DocumentDiagnostics(diagnostics) = &failure.error else {
            panic!("expected document diagnostics");
        };
        assert!(diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "W002"
                && diagnostic.message == "unknown profile ***SECRET***"));
        assert!(diagnostics
            .iter()
            .all(|diagnostic| !diagnostic.message.contains("abcx")));
    }

    #[test]
    fn query_redaction_helper_edges() {
        assert_eq!(
            redact_optional_file(Some("file.active".into()), true, &[]),
            None
        );
        let mut repair = crate::diag::Repair {
            original: "ok".into(),
            suggested: "ok".into(),
            kind: crate::diag::RepairKind::Other("bad\nkind".into()),
            safe: false,
            side_effects: Vec::new(),
            goal: Some(crate::diag::RepairGoal::PreserveKey(vec!["a\nb".into()])),
            steps: vec![crate::diag::RepairStep {
                action: "x\ny".into(),
                target: "t".into(),
                effect: "e\nf".into(),
            }],
        };
        assert!(!redact_repair_strings(&mut repair, &[]));
    }

    #[test]
    fn query_view_cache_identity_and_ceiling() {
        let mut cache = ViewCache::new();
        cache
            .get_or_compute(test_identity("a", "sha256:aa"), || {
                Ok::<_, ()>(empty_outcome())
            })
            .expect("insert");
        assert_eq!(cache.len(), 1);
        let accounted = cache.accounted_bytes();
        cache
            .get_or_compute(
                test_identity("a", "sha256:aa"),
                || -> Result<QueryOutcome, ()> { panic!("a hit must not compute") },
            )
            .expect("hit");
        assert_eq!(cache.accounted_bytes(), accounted);

        let mut cache = ViewCache::new();
        assert!(cache
            .get_or_compute(test_identity("e", "sha256:ee"), || Err::<QueryOutcome, _>(
                ()
            ))
            .is_err());
        assert!(cache.is_empty());

        let mut cache = ViewCache::new();
        for index in 0..129 {
            let seed = format!("{index:064}");
            cache
                .get_or_compute(test_identity(&seed, "sha256:x"), || {
                    Ok::<_, ()>(empty_outcome())
                })
                .expect("insert");
        }
        assert_eq!(cache.len(), MAX_VIEW_CACHE_ENTRIES);

        let mut cache = ViewCache::new();
        let huge = "x".repeat(MAX_VIEW_CACHE_ACCOUNTED_BYTES + 1);
        cache
            .get_or_compute(test_identity("h", &huge), || Ok::<_, ()>(empty_outcome()))
            .expect("computed");
        assert!(cache.is_empty());

        let mut cache = ViewCache::new();
        let large = "y".repeat(MAX_VIEW_CACHE_ACCOUNTED_BYTES / 2 + 1);
        cache
            .get_or_compute(test_identity("1", &large), || Ok::<_, ()>(empty_outcome()))
            .expect("insert");
        cache
            .get_or_compute(test_identity("2", &large), || Ok::<_, ()>(empty_outcome()))
            .expect("insert");
        assert_eq!(cache.len(), 1);
        assert!(cache.accounted_bytes() <= MAX_VIEW_CACHE_ACCOUNTED_BYTES);

        let value1 = "AAA-secret-value-0000000001";
        let value2 = "BBB-secret-value-0000000002";
        // The predicate reads a clean value so the *only* identity field
        // that can distinguish the pair is value_digest: the secret node
        // is redacted out of the document hash and out of the effects.
        // (A predicate that reads the secret-equal value itself is a
        // present material operand and is refused by spec/query.md §2.3,
        // so the mirrored pair stays clean here.)
        let doc1 = format!("s = secret(\"{value1}\")\na = 1\n");
        let doc2 = format!("s = secret(\"{value2}\")\na = 1\n");
        let views = "views = { v = \"a where value = 1\" }\n";
        let mut cache = ViewCache::new();
        let first_report =
            run_query_cached(&view_req("v", views, &doc1), &mut cache).expect("doc1");
        assert_eq!(first_report.results().len(), 1);
        let second_report =
            run_query_cached(&view_req("v", views, &doc2), &mut cache).expect("doc2");
        assert_eq!(
            second_report.results().len(),
            1,
            "doc2 recomputes its own outcome"
        );
        assert_eq!(cache.len(), 2, "doc2 recomputes under its own identity");
        assert_eq!(
            first_report.receipt().result,
            second_report.receipt().result,
            "the redacted document hashes are identical across the pair"
        );
        assert_eq!(
            first_report.receipt().effects,
            second_report.receipt().effects
        );
        assert_eq!(
            first_report.receipt().loser_effects,
            second_report.receipt().loser_effects
        );
        for report in [&first_report, &second_report] {
            for raw in [value1, value2] {
                assert!(
                    !report.render_json().contains(raw),
                    "raw secret in the report JSON"
                );
                assert!(
                    !report.render_text().contains(raw),
                    "raw secret in the report text"
                );
            }
        }
        assert!(!format!("{cache:?}").contains(value1));
        assert!(!format!("{cache:?}").contains(value2));
        let len = cache.len();
        let repeat = run_query_cached(&view_req("v", views, &doc2), &mut cache).expect("doc2 hit");
        assert_eq!(repeat.results().len(), 1);
        assert_eq!(cache.len(), len);

        let mut cache = ViewCache::new();
        cache
            .get_or_compute(test_identity("base", "sha256:h"), || {
                Ok::<_, ()>(empty_outcome())
            })
            .expect("base");
        let variants = vec![
            test_identity("other", "sha256:h"),
            variant(|identity| identity.query_digest = "q2".repeat(32)),
            variant(|identity| identity.document_hash = "sha256:different".into()),
            variant(|identity| identity.profile_digest = Some("p".repeat(64))),
            variant(|identity| identity.budget_profile = BudgetProfileName::Interactive),
            variant(|identity| identity.max_nodes = 1),
            variant(|identity| identity.query_work_limit = 1),
            variant(|identity| identity.env_digest = "e2".repeat(32)),
            variant(|identity| identity.value_digest = "v2".repeat(32)),
            variant(|identity| identity.row_effects_digest = "r2".repeat(32)),
        ];
        for identity in variants {
            cache
                .get_or_compute(identity, || Ok::<_, ()>(empty_outcome()))
                .expect("variant");
        }
        assert_eq!(cache.len(), 11);

        let mut cache = ViewCache::new();
        run_query_cached(&doc_req("a", "a = 1\n"), &mut cache).expect("positional");
        assert!(cache.is_empty());
    }
}

#[cfg(test)]
mod run_tests {
    use super::*;

    const DOCUMENT: &str = r#"
services = {
  web = {
    timeout = 3s,
  },
  api = {
    timeout = 8s,
  },
  db = {
    timeout = 4s,
    password = secret("hunter2"),
  },
}
"#;

    fn request(query: &str) -> QueryRequest {
        QueryRequest {
            query: Some(Query::parse(query).expect("query parses")),
            view_name: None,
            views_source: None,
            views_name: None,
            document_source: DOCUMENT.to_string(),
            document_name: "doc.active".to_string(),
            document_path: None,
            include_loader: None,
            parse_limits: crate::ParseLimits::default(),
            capabilities: CapabilitySet::all(),
            profile: None,
            budget_profile: BudgetProfileName::Strict,
            max_nodes: None,
            query_work_limit: None,
            limit: DEFAULT_LIMIT,
            env: std::collections::BTreeMap::new(),
        }
    }

    #[test]
    fn query_run_smoke_wildcard() {
        let report = run_query(&request("services.* where .timeout < 5s")).expect("query runs");
        let paths: Vec<&str> = report.results().iter().map(|row| row.path()).collect();
        assert_eq!(paths, vec!["services.db", "services.web"]);
        assert!(!report.truncated());
        assert_eq!(
            report.receipt().demand.as_ref().unwrap().as_str(),
            Some("all")
        );
    }

    #[test]
    fn query_run_smoke_exact() {
        let report = run_query(&request("services.db.password")).expect("query runs");
        assert_eq!(report.results().len(), 1);
        assert_eq!(report.results()[0].path(), "services.db.password");
        let effects = report.results()[0].effects();
        assert!(effects["set"]
            .as_array()
            .unwrap()
            .iter()
            .any(|name| name == "contains-secret"));
        let rendered = report.render_json();
        assert!(!rendered.contains("hunter2"));
    }
}
