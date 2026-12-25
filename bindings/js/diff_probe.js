// Differential probe for the shared harness (CHECKLIST 3.001).
// Loads the shipped wrapper over the shipped WASM module, runs one
// source file through check + evaluate, and prints a single JSON line:
// {codes:[...], items:[{code,line,column,end_line,end_column,severity}],
//  refused:bool, value:object|null}. Run from the repo root:
// node bindings/js/diff_probe.js [wasmPath|-] <srcFile> [epochSeconds]
//
// L-P63: an optional fourth argument carries the manifest `at` epoch as
// a decimal string; it is validated as an in-window safe integer (an
// invalid value is a probe failure, never a clockless run). The options
// object is `{}` (clockEpochS omitted) when argv[4] is absent and
// `{clockEpochS: at}` when present, and the same object is passed to
// both check and evaluate.
const fs = require("fs");
const { load } = require("./active.js");

const CLOCK_MIN = -62135596800;
const CLOCK_MAX = 253402300799;

function mapDiags(list) {
	return list.map((d) => ({
		code: d.code,
		line: d.line === undefined ? null : d.line,
		column: d.column === undefined ? null : d.column,
		end_line: d.end_line === undefined ? null : d.end_line,
		end_column: d.end_column === undefined ? null : d.end_column,
		severity: d.severity === undefined ? null : d.severity,
	}));
}

(async () => {
	const wasmArg = process.argv[2];
	const srcFile = process.argv[3];
	const atArg = process.argv[4];
	const mod = await load(wasmArg === "-" || !wasmArg ? undefined : wasmArg);
	const src = fs.readFileSync(srcFile, "utf8");
	const options = {};
	if (atArg !== undefined) {
		if (!/^-?(0|[1-9][0-9]*)$/.test(atArg)) {
			console.error("diffprobe-FAIL: at must be a decimal integer epoch");
			process.exit(1);
		}
		const at = Number(atArg);
		if (!Number.isSafeInteger(at) || at < CLOCK_MIN || at > CLOCK_MAX) {
			console.error("diffprobe-FAIL: at must be an in-window safe integer");
			process.exit(1);
		}
		options.clockEpochS = at;
	}
	const items = mapDiags(mod.check(src, options));
	let value = null;
	let refused = false;
	try {
		value = mod.evaluate(src, options);
	} catch (e) {
		refused = true;
	}
	console.log(
		JSON.stringify({
			codes: items.map((d) => d.code),
			items,
			refused,
			value,
		}),
	);
})().catch((e) => {
	console.error("diffprobe-FAIL: " + e.message);
	process.exit(1);
});
