/**
 * TypeScript types for the Active JS/TS binding (Phase A, PROPOSAL §1.3).
 *
 * Mirrors bindings/js/active.js exactly (runtime exports `{ load, Module }`).
 * test_active.js exercises the runtime surface and active-types.test.ts
 * binds every type; keep this file in sync when the runtime changes
 * (same names, same shapes, same nullability).
 */

/** One structured diagnostic from a check() call. */
export interface Diagnostic {
	code: string;
	/** Full diagnostics text (prose, for humans). */
	message: string;
	/** 1-based line, or null when the core left the span out. */
	line: number | null;
	column: number | null;
	end_line: number | null;
	end_column: number | null;
	/** Core severity, or null when absent. */
	severity: "error" | "warning" | "info" | "hint" | null;
}

/**
 * A host budget. A missing field (or an explicit `0`) is the shipped
 * default; a number is that ceiling; `"unlimited"` is the disabled
 * sentinel. On wasm32 the wall field is accepted but not enforced.
 */
export interface ActiveBudget {
	max_nodes?: number | "unlimited";
	max_depth?: number | "unlimited";
	max_array_len?: number | "unlimited";
	max_keys?: number | "unlimited";
	max_wall_ms?: number | "unlimited";
	max_value_size?: number | "unlimited";
	max_total_value_size?: number | "unlimited";
}

/** Opaque Active evaluator. One instance per task; do not share threads. */
export declare class Module {
	/**
	 * Parse and evaluate; return structured diagnostics (empty if clean).
	 * One entry per envelope item, in core order (no dedup). An optional
	 * budget is forwarded to the engine; a malformed budget returns a
	 * BAD_ARGUMENT diagnostic instead of evaluating.
	 */
	check(source: string, budget?: ActiveBudget): Diagnostic[];
	/**
	 * Validation step of the agent loop: same hermetic verdict as check().
	 * Kept as a separate entry point so portable agent code can call
	 * validate() on every Tier-1 binding. The optional budget is
	 * forwarded, not ignored.
	 */
	validate(source: string, budget?: ActiveBudget): Diagnostic[];
	/** Evaluate and return the redacted JSON value. Throws on refusal. */
	evaluate(source: string): unknown;
	/**
	 * Repair-path evaluation: the engine's best-effort tree plus diagnostics.
	 * `ok` stays the verdict (an error-severity diagnostic is still a
	 * refusal); `value` is null when the engine produced no object tree.
	 */
	evaluateResilient(source: string): {
		ok: boolean;
		value: unknown | null;
		diagnostics: Diagnostic[];
	};
	/** Release the module. Using it afterwards throws. */
	close(): void;
	/**
	 * LANG-C-012: whether this embedding enforces a wall-clock deadline.
	 * False on wasm32 (no monotonic clock): the count and size ceilings
	 * still bind. The value comes from the engine's own envelope.
	 */
	wallSupported(): boolean;
}

/** Alias for consumers that import the instance type by name. */
export type ActiveModule = Module;

/**
 * Load the shipped WASM module (default path) or the module at the given
 * filesystem path, and return a ready instance. Load once and reuse the
 * module across calls.
 */
export declare function load(wasmPath?: string): Promise<ActiveModule>;
