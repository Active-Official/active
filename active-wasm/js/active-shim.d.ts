export interface ActiveDiagnosticSpan {
	readonly line: number;
	readonly column: number;
	readonly end_line: number;
	readonly end_column: number;
}

export interface ActiveDiagnostic {
	readonly code: string;
	readonly message: string;
	readonly severity: "error" | "warning" | "info" | "hint";
	/** Structured span, or null when the core left it out. */
	readonly span: ActiveDiagnosticSpan | null;
}

/**
 * L-P14: the shim returns the host's frozen copy. Both the record and the
 * nested diagnostic items are `Object.freeze`d at runtime, so a mutation
 * fails instead of silently corrupting a run; the readonly types express
 * the same contract to TypeScript.
 */
export interface ActiveEvaluateResult {
	readonly ok: boolean;
	/**
	 * LANG-C-012: whether this build enforces a wall-clock deadline.
	 * False on wasm32 (no monotonic clock): the wall budget is not
	 * enforced and runs are bounded by the count/size budgets only.
	 * A module that omits the field reads as false.
	 */
	readonly wall_supported: boolean;
	readonly json: string;
	readonly diagnostics: string;
	/**
	 * Structured diagnostics, passed through verbatim when the module
	 * carries them and ABSENT otherwise: the bindings fail closed on a
	 * missing array, so the shim never invents an empty one.
	 */
	readonly items?: readonly ActiveDiagnostic[];
}

/**
 * A host budget. Each field is the matching `Budget` member: a missing
 * field (or an explicit `0`) is the shipped default, a number is that
 * ceiling, and `"unlimited"` is the disabled sentinel.
 */
export interface ActiveBudget {
	readonly max_nodes?: number | "unlimited";
	readonly max_depth?: number | "unlimited";
	readonly max_array_len?: number | "unlimited";
	readonly max_keys?: number | "unlimited";
	readonly max_wall_ms?: number | "unlimited";
	readonly max_value_size?: number | "unlimited";
	readonly max_total_value_size?: number | "unlimited";
}

/**
 * L-P63: the options object for `evaluateWithOptions`. Own enumerable
 * string keys must be a subset of `{clockEpochS, budget}`; any other own
 * enumerable key throws TypeError before allocation (inherited,
 * non-enumerable, and symbol keys are ignored). `clockEpochS` is the
 * caller-declared instant in epoch seconds (a safe integer in
 * [-62135596800, 253402300799]); `undefined` means absent (no clock),
 * `null` throws TypeError. Without a clock, a `clock.now` read is E056.
 */
export interface ActiveEvalOptions {
	readonly clockEpochS?: number;
	readonly budget?: ActiveBudget;
}

export interface ActiveAPI {
	evaluate(source: string): ActiveEvaluateResult;
	/**
	 * L-P63: evaluate with the options object carrying the deterministic
	 * clock. Throws when the loaded module predates the export (fail
	 * loud, never drop the declared instant), TypeError before allocation
	 * for an unknown own enumerable key or when clockEpochS is present
	 * and not a safe integer in window.
	 */
	evaluateWithOptions(
		source: string,
		options?: ActiveEvalOptions,
	): ActiveEvaluateResult;
	/**
	 * Evaluate under a host budget (Tier-1 validate-with-budget surface).
	 * A malformed or unknown field returns a `BAD_ARGUMENT` envelope; a
	 * module built before the export throws instead of silently using the
	 * defaults. L-P63: an own `clockEpochS` key (even `undefined`) throws
	 * TypeError before allocation; a string budget is passed through raw
	 * to the core BAD_ARGUMENT path. On wasm32 `wall_supported` is false
	 * and the wall field is accepted but not enforced.
	 */
	evaluateWithBudget(
		source: string,
		budget: ActiveBudget | string,
	): ActiveEvaluateResult;
	/**
	 * L-P05: evaluate under pure mode. Env reads, unpinned includes, and
	 * profile overrides are refused with E047 before any work. Throws when
	 * the loaded module predates the mode (fail loud, never evaluate
	 * impurely by accident).
	 */
	evaluatePure(source: string): ActiveEvaluateResult;
	/**
	 * L-P28: evaluate a §7.2a closure manifest (UTF-8 JSON text). The
	 * module reads no filesystem or ambient environment; an
	 * out-of-closure env/include/profile read is E048 in the envelope.
	 */
	evaluateSandboxed(manifest: string): ActiveEvaluateResult;
	/**
	 * L-P35: evaluate with a narrowed held-authority set (comma-separated
	 * names). A document needing a missing authority returns E049.
	 */
	evaluateWithCapabilities(
		source: string,
		capabilities: string,
		pure?: boolean,
	): ActiveEvaluateResult;
	/**
	 * L-P47: BLAKE3 hex digest of the exact UTF-8 source bytes. Throws when
	 * the loaded module predates the export (fail loud, never guess a
	 * hash).
	 */
	hash(source: string): string;
	abiVersion: 1;
}

export function load(
	source: string | ArrayBuffer | Response,
): Promise<ActiveAPI>;

declare global {
	interface Window {
		ActiveAPI?: ActiveAPI;
		ActiveShim?: { load: typeof load };
	}
}
