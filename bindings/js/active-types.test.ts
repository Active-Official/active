// Type-shape test for active.d.ts: exercises every exported member.
// Checked with `tsc --noEmit` (see bindings/js run notes).
import { type Diagnostic, load, type Module } from "./active";

async function main(source: string): Promise<unknown> {
	const m: Module = await load();
	return drive(m, source);
}

async function drive(mod: Module, source: string): Promise<unknown> {
	const diags: Diagnostic[] = mod.check(source);
	const recheck: Diagnostic[] = mod.validate(source);
	const budgeted: Diagnostic[] = mod.validate(source, {
		max_nodes: 1000,
		max_total_value_size: "unlimited",
	});
	// @ts-expect-error a budget field is a number or "unlimited", not a boolean.
	mod.validate(source, { max_nodes: true });
	void [recheck, budgeted];
	for (const d of [...diags, ...recheck]) {
		const code: string = d.code;
		const message: string = d.message;
		const line: number | null = d.line;
		const column: number | null = d.column;
		const endLine: number | null = d.end_line;
		const endColumn: number | null = d.end_column;
		const severity: "error" | "warning" | "info" | "hint" | null = d.severity;
		void [code, message, line, column, endLine, endColumn, severity];
	}
	const value: unknown = mod.evaluate(source);
	const resilient: {
		ok: boolean;
		value: unknown | null;
		diagnostics: Diagnostic[];
	} = mod.evaluateResilient(source);
	const verdict: boolean = resilient.ok;
	const bestEffort: unknown | null = resilient.value;
	for (const d of resilient.diagnostics) {
		const code: string = d.code;
		const severity: "error" | "warning" | "info" | "hint" | null = d.severity;
		void [code, severity];
	}
	void [resilient, verdict, bestEffort];
	// @ts-expect-error evaluateResilient returns its report object, not a string.
	const wrongShape: string = mod.evaluateResilient(source);
	void wrongShape;
	mod.close();
	return value;
}

void main;
void drive;
