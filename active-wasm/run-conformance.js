/* WASM conformance runner (C-003 non-Rust embedding): executes
 * conformance/manifest.toml against the active-wasm shim. Codes compare
 * strictly; spans stay advisory (G-017); manifest [[pins]] record as pins,
 * never failures. Usage: node active-wasm/run-conformance.js [wasm-path]
 */
const fs = require("fs");
const path = require("path");
const assert = require("assert");

const ROOT = __dirname + "/..";
const SHIM = require("./js/active-shim.js");

function parseManifest(text) {
	const cases = [];
	const pins = {};
	let cur = null;
	let section = null;
	for (const line of text.split("\n")) {
		const t = line.trim();
		if (t === "[[cases]]") {
			cur = {};
			section = "case";
			cases.push(cur);
			continue;
		}
		if (t === "[[pins]]") {
			cur = {};
			section = "pin";
			continue;
		}
		const m = t.match(/^(\w+)\s*=\s*"(.*)"$/);
		if (m && cur) cur[m[1]] = m[2];
		if (section === "pin" && cur && cur.id && cur.reason)
			pins[cur.id] = cur.reason;
	}
	return { cases, pins };
}

function codesOf(text) {
	// The committed `errors/*.json` vectors are code SETS (the manifest
	// says so for 0032: "the committed expectation is the sorted set
	// {W011, W014}"); the differential gate compares the ordered
	// per-item list across embeddings. Deduplicate here to match the
	// vector's declared shape.
	const out = [];
	const re = /\b([A-Z][0-9]{3})\b/g;
	let m;
	while ((m = re.exec(text)) !== null) {
		if (!out.includes(m[1])) out.push(m[1]);
	}
	return out;
}

function deepEqual(a, b) {
	if (a === b) return true;
	if (typeof a !== typeof b || a === null || b === null) return false;
	if (Array.isArray(a) || Array.isArray(b)) {
		if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length)
			return false;
		return a.every((item, i) => deepEqual(item, b[i]));
	}
	if (typeof a === "object") {
		const ka = Object.keys(a).sort();
		const kb = Object.keys(b).sort();
		if (ka.length !== kb.length || ka.some((k, i) => k !== kb[i])) return false;
		return ka.every((k) => deepEqual(a[k], b[k]));
	}
	return false;
}

/// Classify one case (Architect Bud's rule, SOLID-083).
///
/// Codes compare as sorted-unique SETS (the committed `errors/*.json`
/// vectors are sets; duplicates remain legitimate and do not fail).
/// `diagnosed` means a successful evaluation that carries diagnostics:
/// `ok` must be true, the value must match, and the code set must match.
/// `refused` means a refusal: `ok` must be false and the code set must
/// match; the value is deep-equal to `expected/<id>.json` when that file
/// exists, and null when it does not.
function classifyCase(kind, result, want, wantCodes, hasExpectedValue) {
	// A refusal's envelope carries an empty JSON string; normalize it to
	// null so the absent-value rule ("null when expected/<id>.json does
	// not exist") compares the absence, not its encoding.
	const parsed = JSON.parse(result.json || "null");
	const got = parsed === "" ? null : parsed;
	const codes = [...new Set(codesOf(result.diagnostics))].sort();
	const expected = [...new Set(wantCodes)].sort();
	const codesMatch = JSON.stringify(codes) === JSON.stringify(expected);
	if (kind === "clean") {
		return result.ok === true && codes.length === 0 && deepEqual(got, want);
	}
	if (kind === "diagnosed") {
		return result.ok === true && codesMatch && deepEqual(got, want);
	}
	const valueMatch = hasExpectedValue ? deepEqual(got, want) : got === null;
	return result.ok === false && codesMatch && valueMatch;
}

/// Sensitivity check: weakening either verdict rule must fail here,
/// every run, before a single manifest case is trusted.
function selfCheck() {
	const diag = (ok, codes, json = "null") => ({
		ok,
		json,
		diagnostics: codes.map((code) => `[${code}] message`).join("\n"),
		items: codes.map((code) => ({ code, severity: "warning" })),
	});
	assert.strictEqual(
		classifyCase("diagnosed", diag(true, ["W015"]), null, ["W015"], true),
		true,
		"a successful warning-only diagnosed case passes",
	);
	assert.strictEqual(
		classifyCase("diagnosed", diag(false, ["W015"]), null, ["W015"], true),
		false,
		"a diagnosed case that reports ok:false fails",
	);
	assert.strictEqual(
		classifyCase("refused", diag(true, ["E015"]), null, ["E015"], false),
		false,
		"a successful envelope must not pass a refused case",
	);
	assert.strictEqual(
		classifyCase(
			"refused",
			diag(false, ["E015"], '{"kept":1}'),
			{ kept: 1 },
			["E015"],
			true,
		),
		true,
		"a refusal with the expected value passes",
	);
	assert.strictEqual(
		classifyCase("refused", diag(false, ["E015"]), null, ["E015"], false),
		true,
		"a refusal with no expected value requires null",
	);
	assert.strictEqual(
		classifyCase("refused", diag(false, ["E015"], '""'), null, ["E015"], false),
		true,
		"the empty-string refusal encoding reads as null when no value is expected",
	);
	assert.strictEqual(
		classifyCase(
			"diagnosed",
			diag(true, ["W011", "W011"]),
			null,
			["W011"],
			true,
		),
		true,
		"duplicate codes pass under set semantics",
	);
	assert.strictEqual(
		classifyCase("clean", diag(true, ["W011"]), null, [], true),
		false,
		"a clean case with a diagnostic does not pass",
	);
}

async function main() {
	selfCheck();
	const wasmPath =
		process.argv[2] ||
		ROOT + "/target/wasm32-unknown-unknown/release/active_wasm.wasm";
	const manifest = parseManifest(
		fs.readFileSync(ROOT + "/conformance/manifest.toml", "utf8"),
	);
	const bytes = fs.readFileSync(wasmPath);
	const api = await SHIM.load(
		bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
	);
	// L-P14: the shim returns the host's frozen copy. Every Conformance CI
	// job runs this runner, so the boundary discipline is gated. The probe
	// walks the whole record (nested spans included) and the API object.
	const freezeProbe = api.evaluate("v = 1\n");
	const deepFrozen = (value) => {
		if (!value || typeof value !== "object") return true;
		if (!Object.isFrozen(value)) return false;
		return Object.getOwnPropertyNames(value).every((key) => {
			const descriptor = Object.getOwnPropertyDescriptor(value, key);
			return (
				!descriptor || !("value" in descriptor) || deepFrozen(descriptor.value)
			);
		});
	};
	if (!deepFrozen(freezeProbe) || !Object.isFrozen(api)) {
		console.error(
			"FREEZE-FAIL: the shim must return a deep-frozen record/items and a frozen API object",
		);
		process.exit(1);
	}
	let pass = 0;
	let pins = 0;
	for (const c of manifest.cases) {
		if (manifest.pins[c.id]) {
			console.log(c.id, "PINNED:", manifest.pins[c.id]);
			pins++;
			continue;
		}
		const src = fs.readFileSync(path.join(ROOT, "conformance", c.file), "utf8");
		const r = api.evaluate(src);
		const expectedPath = path.join(
			ROOT,
			"conformance/expected",
			c.id + ".json",
		);
		const hasExpectedValue = fs.existsSync(expectedPath);
		let want = null;
		let wantCodes = [];
		if (c.kind === "clean" || c.kind === "diagnosed" || hasExpectedValue) {
			want = JSON.parse(fs.readFileSync(expectedPath, "utf8"));
		}
		if (c.kind === "diagnosed" || c.kind === "refused") {
			wantCodes = JSON.parse(
				fs.readFileSync(
					path.join(ROOT, "conformance/errors", c.id + ".json"),
					"utf8",
				),
			).codes;
		}
		const ok = classifyCase(c.kind, r, want, wantCodes, hasExpectedValue);
		const codes = codesOf(r.diagnostics).slice().sort();
		console.log(c.id, ok ? "PASS" : "FAIL", "codes=" + JSON.stringify(codes));
		if (ok) pass++;
		else process.exitCode = 1;
	}
	console.log(
		pass + "/" + manifest.cases.length + " pass, " + pins + " pinned",
	);
}

main().catch((e) => {
	console.error("WASM-CONF-FAIL:", e.message);
	process.exit(1);
});
