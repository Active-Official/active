// Shared evaluator wrapper for the Active JS binding.
//
// No Node builtins: both entry points (active.js for Node, browser.js for
// browsers/bundlers) wrap the same zero-import shim API. Envelope checks,
// optional budget forwarding, wall-support reporting, and the closed-module
// guard live here so the two entries cannot drift.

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

	check(source, budget) {
		this._guard();
		const env =
			budget === undefined
				? this._api.evaluate(source)
				: this._api.evaluateWithBudget(source, budget);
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

	validate(source, budget) {
		// Validation step of the agent loop: same hermetic verdict as
		// check(), kept as a separate entry point so portable agent code
		// can call validate() on every Tier-1 binding. An optional budget
		// is forwarded to the engine, not ignored: the count/size ceilings
		// stay hard, and a zero field (or a missing one) is the shipped
		// default. On wasm32 the wall field is accepted but not enforced
		// (see wallSupported()).
		return this.check(source, budget);
	}

	evaluate(source) {
		this._guard();
		const env = this._api.evaluate(source);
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

	evaluateResilient(source) {
		// Repair-path entry point: `ok` stays the verdict (an error-severity
		// diagnostic is still a refusal and this never reports success), but
		// repair loops need the engine's best-effort tree to re-emit and
		// re-check. Returns { ok, value, diagnostics }; value is null when
		// the engine produced no object tree (a parse failure).
		this._guard();
		const env = this._api.evaluate(source);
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
