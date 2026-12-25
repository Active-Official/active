// Shared evaluator wrapper for the Active JS binding.
//
// No Node builtins: both entry points (active.js for Node, browser.js for
// browsers/bundlers) wrap the same zero-import shim API. Envelope checks,
// optional budget/clock options forwarding, wall-support reporting, and
// the closed-module guard live here so the two entries cannot drift.

// L-P63: the seven engine budget fields. The overload table below judges
// own enumerable string keys only; inherited, non-enumerable, and symbol
// keys are ignored and never honoured.
const BUDGET_FIELDS = new Set([
	"max_nodes",
	"max_depth",
	"max_array_len",
	"max_keys",
	"max_wall_ms",
	"max_value_size",
	"max_total_value_size",
]);
const CLOCK_MIN = -62135596800;
const CLOCK_MAX = 253402300799;

// L-P63 overload resolution for the second argument of check, validate,
// evaluate, and evaluateResilient (C19 rows 1-7). Returns one of:
//   { mode: "legacy" }                       - plain legacy export
//   { mode: "budget", budget }               - legacy budget export
//   { mode: "options", options }             - active_eval_json_options
// Every TypeError fires before allocation/evaluation.
function resolveSecondArgument(arg) {
	// (1) undefined or null = no options.
	if (arg === undefined || arg === null) return { mode: "legacy" };
	// (7) a non-object or an array (empty included) is TypeError.
	if (typeof arg !== "object" || Array.isArray(arg)) {
		throw new TypeError(
			"active-wasm: the options argument must be a non-array object",
		);
	}
	const keys = Object.keys(arg);
	const hasClockKey = keys.includes("clockEpochS");
	const hasBudgetKey = keys.includes("budget");
	const budgetKeys = keys.filter((key) => BUDGET_FIELDS.has(key));
	const unknownKeys = keys.filter(
		(key) =>
			!BUDGET_FIELDS.has(key) && key !== "clockEpochS" && key !== "budget",
	);
	// (2) no own clockEpochS and no own budget key: legacy budget object
	// (including {} and budget-field objects and unknown keys alone).
	if (!hasClockKey && !hasBudgetKey) {
		return { mode: "budget", budget: arg };
	}
	// (6) mixed or unknown shapes are TypeError, never guessed.
	if (budgetKeys.length > 0 || unknownKeys.length > 0) {
		throw new TypeError(
			"active-wasm: clockEpochS/budget cannot be mixed with budget or unknown fields",
		);
	}
	// (3) keys are a subset of {clockEpochS, budget}, at least one present.
	// Values come only from own enumerable properties: an inherited or
	// non-enumerable clockEpochS/budget is ignored and never honoured.
	const clock = hasClockKey ? arg.clockEpochS : undefined;
	const budget = hasBudgetKey ? arg.budget : undefined;
	if (clock === undefined) {
		// clockEpochS undefined/absent = no clock: legacy path. budget
		// undefined/absent/null = no budget.
		if (budget === undefined || budget === null) return { mode: "legacy" };
		// (5) a budget present in an options object must be a non-array object.
		if (typeof budget !== "object" || Array.isArray(budget)) {
			throw new TypeError(
				"active-wasm: budget must be a non-array object or null",
			);
		}
		return { mode: "budget", budget };
	}
	// (4) clockEpochS present non-undefined must be a safe integer in window.
	if (
		typeof clock !== "number" ||
		!Number.isSafeInteger(clock) ||
		clock < CLOCK_MIN ||
		clock > CLOCK_MAX
	) {
		throw new TypeError(
			"active-wasm: clockEpochS must be a safe integer in [-62135596800, 253402300799]",
		);
	}
	// (5) budget in an options object must be null/undefined or a non-array object.
	if (budget !== undefined && budget !== null) {
		if (typeof budget !== "object" || Array.isArray(budget)) {
			throw new TypeError(
				"active-wasm: budget must be a non-array object or null",
			);
		}
	}
	const options = { clockEpochS: clock };
	if (budget !== undefined && budget !== null) options.budget = budget;
	return { mode: "options", options };
}

class Module {
	constructor(api) {
		this._api = api;
		this._closed = false;
		this._wallSupported = undefined;
	}
	close() {
		this._closed = true;
	}
	wallSupported() {
		// LANG-C-012: whether this embedding enforces a wall-clock
		// deadline. False on wasm32 (no monotonic clock), where the
		// count/size ceilings still bind. Probed once from the engine's
		// own envelope; never a host guess.
		this._guard();
		if (this._wallSupported === undefined) {
			const env = this._api.evaluate("");
			this._wallSupported = env.wall_supported === true;
		}
		return this._wallSupported;
	}
	_guard() {
		if (this._closed) throw new Error("module is closed");
	}

	// One envelope for the resolved second argument (L-P63 overload table).
	_envelope(source, resolved) {
		if (resolved.mode === "legacy") {
			return this._api.evaluate(source);
		}
		if (resolved.mode === "budget") {
			return this._api.evaluateWithBudget(source, resolved.budget);
		}
		if (typeof this._api.evaluateWithOptions !== "function") {
			throw new Error(
				"active-wasm: this module does not expose active_eval_json_options; rebuild active_wasm.wasm",
			);
		}
		return this._api.evaluateWithOptions(source, resolved.options);
	}

	check(source, options) {
		this._guard();
		const resolved = resolveSecondArgument(options);
		const env = this._envelope(source, resolved);
		this._wallSupported = env.wall_supported === true;
		return this._diagnostics(env);
	}

	_diagnostics(env) {
		if (!env || typeof env !== "object") {
			throw new Error("envelope is not an object: rebuild active_wasm.wasm");
		}
		if (!Array.isArray(env.items)) {
			throw new Error("envelope without items: rebuild active_wasm.wasm");
		}
		const text = env.diagnostics || "";
		return env.items.map((item) => {
			if (!item || typeof item.code !== "string" || item.code === "") {
				// A codeless item is envelope corruption, not a diagnostic:
				// fail closed instead of emitting undefined codes. Mirrors
				// the Python binding's missing-code guard.
				throw new Error("envelope item without code: rebuild active_wasm.wasm");
			}
			const span = item.span || null;
			const full =
				span &&
				span.line !== undefined &&
				span.column !== undefined &&
				span.end_line !== undefined &&
				span.end_column !== undefined;
			return {
				code: item.code,
				// Per-item message from the core (redacted by construction),
				// falling back to the envelope text only when absent.
				message:
					typeof item.message === "string" && item.message !== ""
						? item.message
						: text,
				line: full ? span.line : null,
				column: full ? span.column : null,
				end_line: full ? span.end_line : null,
				end_column: full ? span.end_column : null,
				severity: item.severity !== undefined ? item.severity : null,
			};
		});
	}

	validate(source, options) {
		// Validation step of the agent loop: same hermetic verdict as
		// check(), kept as a separate entry point so portable agent code
		// can call validate() on every Tier-1 binding. An optional budget
		// or options object is forwarded to the engine, not ignored: the
		// count/size ceilings stay hard, and a zero field (or a missing
		// one) is the shipped default. On wasm32 the wall field is
		// accepted but not enforced (see wallSupported()).
		return this.check(source, options);
	}

	_value_from(env) {
		if (!env || typeof env !== "object") {
			throw new Error("refused: envelope is not an object");
		}
		this._wallSupported = env.wall_supported === true;
		if (!env.ok)
			throw new Error(
				"refused: " + String(env.diagnostics || "").slice(0, 200),
			);
		// The shim serializes the JSON payload to a string; accept an
		// already-decoded object too (other shims), and fail closed on
		// anything else instead of returning plausible-looking data.
		let value = env.json;
		if (typeof value === "string") {
			try {
				value = JSON.parse(value);
			} catch (e) {
				throw new Error("refused: envelope JSON is not valid JSON");
			}
		}
		if (value === null || typeof value !== "object" || Array.isArray(value)) {
			throw new Error("refused: envelope without a JSON object value");
		}
		return JSON.parse(JSON.stringify(value));
	}

	evaluate(source, options) {
		this._guard();
		const resolved = resolveSecondArgument(options);
		const env = this._envelope(source, resolved);
		return this._value_from(env);
	}

	evaluateResilient(source, options) {
		// Repair-path entry point: `ok` stays the verdict (an error-severity
		// diagnostic is still a refusal and this never reports success), but
		// repair loops need the engine's best-effort tree to re-emit and
		// re-check. Returns { ok, value, diagnostics }; value is null when
		// the engine produced no object tree (a parse failure).
		this._guard();
		const resolved = resolveSecondArgument(options);
		const env = this._envelope(source, resolved);
		this._wallSupported = env.wall_supported === true;
		const diagnostics = this._diagnostics(env);
		let value = env.json;
		if (typeof value === "string") {
			try {
				value = JSON.parse(value);
			} catch (e) {
				value = null;
			}
		}
		// The engine's root is always a table or absent. An absent tree
		// arrives as null/undefined or an empty serialized string; any
		// other non-object shape is not a document, so it means "no tree"
		// rather than a value to re-emit.
		if (
			value === undefined ||
			value === null ||
			typeof value !== "object" ||
			Array.isArray(value)
		) {
			value = null;
		}
		return {
			ok: env.ok === true,
			value: value === null ? null : JSON.parse(JSON.stringify(value)),
			diagnostics,
		};
	}
}

module.exports = { Module };
