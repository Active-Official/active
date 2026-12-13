//! Shared report receipt types for L-P61 simulation (Item 2) and L-P58
//! query (Item 4). One definition, two consumers; neither item redefines
//! a receipt type.

use serde_json::{json, Value};

use crate::eval::Budget;
use crate::ir::Mode;

/// The three budget profiles, with the report label distinct from the
/// CLI flag spelling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetProfileName {
    Strict,
    Interactive,
    Trusted,
}

impl BudgetProfileName {
    pub fn as_str(self) -> &'static str {
        match self {
            BudgetProfileName::Strict => "strict",
            BudgetProfileName::Interactive => "interactive",
            BudgetProfileName::Trusted => "trusted",
        }
    }

    /// The capability label used by the envelope and the receipt: the
    /// interactive profile reports as `agent`, never as its flag spelling.
    pub fn capability_label(self) -> &'static str {
        match self {
            BudgetProfileName::Strict => "strict",
            BudgetProfileName::Interactive => "agent",
            BudgetProfileName::Trusted => "trusted",
        }
    }

    pub fn budget(self) -> Budget {
        match self {
            BudgetProfileName::Strict => Budget::strict(),
            BudgetProfileName::Interactive => Budget::interactive(),
            BudgetProfileName::Trusted => Budget::trusted(),
        }
    }
}

/// A report receipt. `capability` is unvalidated at construction (a
/// caller can set arbitrary text), so Debug prints only the placeholder;
/// gas and effects carry arbitrary label/path strings, so Debug prints
/// only their kinds.
#[derive(Clone, PartialEq)]
pub struct ReportReceipt {
    pub result: Option<String>,
    pub schema_version: Option<String>,
    pub profile: Option<String>,
    pub capability: String,
    pub mode: Mode,
    pub budget: Budget,
    pub gas: Value,
    pub effects: Value,
    pub loser_effects: Option<Value>,
    pub demand: Option<Value>,
}

impl std::fmt::Debug for ReportReceipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReportReceipt")
            .field("result_present", &self.result.is_some())
            .field("schema_version_present", &self.schema_version.is_some())
            .field("profile_present", &self.profile.is_some())
            .field("capability", &"<capability>")
            .field("mode", &self.mode)
            .field("gas_kind", &kind_of(&self.gas))
            .field("effects_kind", &kind_of(&self.effects))
            .field("loser_effects_present", &self.loser_effects.is_some())
            .field("demand_present", &self.demand.is_some())
            .finish()
    }
}

fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

impl ReportReceipt {
    /// The receipt object in the report grammar: result/schema_version/
    /// profile are null when absent; `loser_effects` and `demand` are
    /// omitted unless present (simulate never sets them).
    pub fn to_json(&self) -> Value {
        let mut object = serde_json::Map::new();
        object.insert(
            "result".into(),
            self.result
                .as_ref()
                .map(|value| json!(value))
                .unwrap_or(Value::Null),
        );
        object.insert(
            "schema_version".into(),
            self.schema_version
                .as_ref()
                .map(|value| json!(value))
                .unwrap_or(Value::Null),
        );
        object.insert(
            "profile".into(),
            self.profile
                .as_ref()
                .map(|value| json!(value))
                .unwrap_or(Value::Null),
        );
        object.insert("capability".into(), json!(self.capability));
        object.insert(
            "mode".into(),
            json!(match self.mode {
                Mode::Config => "config",
                Mode::Data => "data",
            }),
        );
        object.insert(
            "budget".into(),
            json!({
                "nodes": self.budget.max_nodes,
                "depth": self.budget.max_depth,
                "array_len": self.budget.max_array_len,
                "keys": self.budget.max_keys,
                "wall_ms": self.budget.max_wall_ms,
                "value_size": self.budget.max_value_size,
                "total_size": self.budget.max_total_value_size,
            }),
        );
        object.insert("gas".into(), self.gas.clone());
        object.insert("effects".into(), self.effects.clone());
        if let Some(loser_effects) = &self.loser_effects {
            object.insert("loser_effects".into(), loser_effects.clone());
        }
        if let Some(demand) = &self.demand {
            object.insert("demand".into(), demand.clone());
        }
        Value::Object(object)
    }
}
