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

// L-P63: the full TOML integer grammar (decimal with underscores and an
// optional sign, 0x/0o/0b prefixes without a sign). Returns null when the
// token is not a TOML integer.
function parseTomlInteger(raw) {
	let text = raw.trim();
	if (text === "") return null;
	let negative = false;
	let signed = false;
	if (text[0] === "+" || text[0] === "-") {
		signed = true;
		negative = text[0] === "-";
		text = text.slice(1);
	}
	let base = 10;
	let digits = text;
	let prefixed = false;
	if (/^0[xX]/.test(text)) {
		base = 16;
		digits = text.slice(2);
		prefixed = true;
	} else if (/^0[oO]/.test(text)) {
		base = 8;
		digits = text.slice(2);
		prefixed = true;
	} else if (/^0[bB]/.test(text)) {
		base = 2;
		digits = text.slice(2);
		prefixed = true;
	}
	// TOML: 0x/0o/0b forms take no sign at all.
	if (prefixed && signed) return null;
	if (digits.length === 0) return null;
	if (digits.startsWith("_") || digits.endsWith("_") || digits.includes("__")) {
		return null;
	}
	const clean = digits.replace(/_/g, "");
	if (clean.length === 0) return null;
	const pattern =
		base === 16
			? /^[0-9A-Fa-f]+$/
			: base === 8
				? /^[0-7]+$/
				: base === 2
					? /^[01]+$/
					: /^[0-9]+$/;
	if (!pattern.test(clean)) return null;
	if (base === 10 && clean.length > 1 && clean[0] === "0") return null;
	let value;
	try {
		if (base === 16) value = BigInt("0x" + clean);
		else if (base === 8) value = BigInt("0o" + clean);
		else if (base === 2) value = BigInt("0b" + clean);
		else value = BigInt(clean);
	} catch (e) {
		return null;
	}
	if (negative) value = -value;
	const min = -62135596800n;
	const max = 253402300799n;
	if (value < min || value > max) return { outOfWindow: true };
	return { value: Number(value) };
}

const CLOCK_MIN = -62135596800;
const CLOCK_MAX = 253402300799;

function parseRfc3339(text) {
	// Strict uppercase UTC seconds: YYYY-MM-DDTHH:MM:SSZ, leap-aware.
	if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(text)) return null;
	const year = Number(text.slice(0, 4));
	if (year < 1 || year > 9999) return null;
	const month = Number(text.slice(5, 7));
	const day = Number(text.slice(8, 10));
	const hour = Number(text.slice(11, 13));
	const minute = Number(text.slice(14, 16));
	const second = Number(text.slice(17, 19));
	if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) {
		return null;
	}
	const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
	const maxDay = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][
		month - 1
	];
	if (day < 1 || day > maxDay) return null;
	// setUTCFullYear does not remap years 0-99 the way Date.UTC does, so
	// 0001-01-01T00:00:00Z (the window minimum) is admitted, not rejected.
	const date = new Date(0);
	date.setUTCFullYear(year, month - 1, day);
	date.setUTCHours(hour, minute, second, 0);
	if (
		date.getUTCFullYear() !== year ||
		date.getUTCMonth() !== month - 1 ||
		date.getUTCDate() !== day
	) {
		return null;
	}
	return date.getTime() / 1000;
}

function parseManifest(text) {
	const cases = [];
	const pins = {};
	const pinEntries = [];
	let cur = null;
	let section = null;
	for (const line of text.split("\n")) {
		const t = line.trim();
		// Every `[[...]]` header closes the previous entry. Unknown
		// sections (`[[bundles]]`, future tables) never inherit a case's
		// id/file/kind and are not collected here.
		if (t.startsWith("[[") && t.endsWith("]]")) {
			cur = null;
			section = null;
			if (t === "[[cases]]") {
				cur = {};
				section = "case";
				cases.push(cur);
			} else if (t === "[[pins]]") {
				cur = {};
				section = "pin";
				pinEntries.push(cur);
			}
			continue;
		}
		if (!cur || !t || t.startsWith("#")) continue;
		const eq = t.indexOf("=");
		if (eq < 0) continue;
		const key = t.slice(0, eq).trim();
		const rawValue = t.slice(eq + 1).trim();
		if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
		let value;
		if (rawValue.startsWith('"') && rawValue.endsWith('"')) {
			try {
				value = JSON.parse(rawValue);
			} catch (e) {
				value = rawValue.slice(1, -1);
			}
		} else {
			const parsed = parseTomlInteger(rawValue);
			if (parsed && parsed.outOfWindow) {
				if (key === "at" && section === "case") {
					throw new Error(
						`manifest at epoch for case '${cur.id || "?"}' is outside the admitted window`,
					);
				}
				throw new Error(
					`manifest integer for '${key}' is outside the admitted window`,
				);
			}
			if (parsed) {
				value = parsed.value;
			} else {
				if (key === "at" && section === "case") {
					throw new Error(
						`manifest at for case '${cur.id || "?"}' must be an RFC-3339 string or a TOML integer`,
					);
				}
				value = rawValue;
			}
		}
		if (section === "case" && key === "at") {
			if (Object.hasOwn(cur, "at")) {
				throw new Error("manifest duplicate at key in one case");
			}
			if (typeof value === "string") {
				const epoch = parseRfc3339(value);
				if (epoch === null) {
					throw new Error(
						`manifest at string for case '${cur.id || "?"}' must be RFC-3339 YYYY-MM-DDTHH:MM:SSZ`,
					);
				}
				if (epoch < CLOCK_MIN || epoch > CLOCK_MAX) {
					throw new Error(
						`manifest at for case '${cur.id || "?"}' is outside the admitted window`,
					);
				}
				cur.at = epoch;
			} else if (typeof value === "number") {
				if (value < CLOCK_MIN || value > CLOCK_MAX) {
					throw new Error(
						`manifest at for case '${cur.id || "?"}' is outside the admitted window`,
					);
				}
				cur.at = value;
			} else {
				throw new Error(
					`manifest at for case '${cur.id || "?"}' must be an RFC-3339 string or a TOML integer`,
				);
			}
			continue;
		}
		if (section === "pin") {
			cur[key] = value;
		} else {
			cur[key] = value;
		}
		if (section === "pin" && cur.id && cur.reason) {
			pins[cur.id] = cur;
		}
	}
	// Every [[pins]] entry is validated, including one missing an id or
	// reason (it must not smuggle a bogus runner past the load gate).
	for (const pin of pinEntries) {
		if (pin.runner !== undefined && pin.runner !== "oracle") {
			throw new Error(
				`manifest [[pins]] runner must be "oracle" when present, got ${JSON.stringify(pin.runner)}`,
			);
		}
	}
	// Scoped pins (runner = "oracle") are honoured only by the Python
	// oracle; this runner honours unscoped pins only.
	const unscoped = {};
	for (const [id, pin] of Object.entries(pins)) {
		if (pin.runner === undefined) unscoped[id] = pin.reason;
	}
	return { cases, pins: unscoped };
}

// A green wasm run must execute at least one case and account for every
// case as pass or pin. An all-pinned or filtered-empty manifest is not a
// pass.
function tallyVerdict(pass, pins, cases) {
	return pass > 0 && pass + pins === cases;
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
	const shadowed = parseManifest(
		'[[cases]]\nid = "a"\nfile = "a.active"\nkind = "clean"\n' +
			'[[bundles]]\nid = "b"\nfile = "b"\nkind = "clean"\nharness = "lineage"\n',
	);
	assert.deepStrictEqual(
		shadowed.cases,
		[{ id: "a", file: "a.active", kind: "clean" }],
		"a [[bundles]] entry must not overwrite the preceding case",
	);
	assert.strictEqual(shadowed.cases.length, 1, "only [[cases]] entries count");
	assert.deepStrictEqual(shadowed.pins, {}, "bundle fields never become pins");
	const unknownSection = parseManifest(
		'[[cases]]\nid = "a"\nfile = "a.active"\nkind = "clean"\n' +
			'[[something_else]]\nid = "b"\nfile = "b.active"\nkind = "clean"\n',
	);
	assert.deepStrictEqual(
		unknownSection.cases,
		[{ id: "a", file: "a.active", kind: "clean" }],
		"an unknown [[...]] section must not overwrite the preceding case",
	);
	assert.strictEqual(
		unknownSection.cases.length,
		1,
		"only [[cases]] entries count after an unknown section",
	);
	assert.deepStrictEqual(
		unknownSection.pins,
		{},
		"unknown section fields never become pins",
	);
	const pinned = parseManifest(
		'[[bundles]]\nid = "b"\n[[cases]]\nid = "a"\nfile = "a.active"\n' +
			'[[pins]]\nid = "a"\nreason = "pinned"\n',
	);
	assert.strictEqual(
		pinned.pins["a"],
		"pinned",
		"a pin after a bundle still binds its case",
	);
	// L-P63 at/pin grammar: year 0001 is the window minimum, a signed
	// prefixed integer is not a TOML integer, and a bogus runner is
	// rejected even when the pin carries no reason.
	const yearOne = parseManifest(
		'[[cases]]\nid = "a"\nfile = "a.active"\nkind = "clean"\nat = "0001-01-01T00:00:00Z"\n',
	);
	assert.strictEqual(
		yearOne.cases[0].at,
		-62135596800,
		"year 0001 is the window minimum",
	);
	assert.throws(
		() =>
			parseManifest(
				'[[cases]]\nid = "a"\nfile = "a.active"\nkind = "clean"\nat = +0x10\n',
			),
		/must be an RFC-3339 string or a TOML integer/,
		"a signed prefixed integer is not a TOML integer",
	);
	assert.throws(
		() => parseManifest('[[pins]]\nid = "a"\nrunner = "bogus"\n'),
		/runner must be "oracle"/,
		"a bogus runner fails even without a reason",
	);
	assert.strictEqual(
		tallyVerdict(0, 3, 3),
		false,
		"an all-pinned manifest is not a pass",
	);
	assert.strictEqual(tallyVerdict(3, 0, 3), true, "three executed cases pass");
	assert.strictEqual(tallyVerdict(1, 1, 3), false, "unaccounted cases fail");
}

async function main() {
	selfCheck();
	if (process.argv.includes("--self-check")) {
		console.log("self-check ok");
		return;
	}
	const wasmPath =
		process.argv[2] ||
		ROOT + "/target/wasm32-unknown-unknown/release/active_wasm.wasm";
	let manifest;
	try {
		manifest = parseManifest(
			fs.readFileSync(ROOT + "/conformance/manifest.toml", "utf8"),
		);
	} catch (e) {
		console.error("WASM-CONF-FAIL: manifest: " + e.message);
		process.exit(1);
	}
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
		// L-P63: a manifest `at` (epoch integer or RFC-3339 string)
		// declares the evaluation instant for this case.
		let r;
		if (c.at !== undefined) {
			r = api.evaluateWithOptions(src, { clockEpochS: c.at });
		} else {
			r = api.evaluate(src);
		}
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
	// A zero-case or all-pinned manifest must not look green: at least
	// one case executes, and every case is accounted for as pass or pin.
	if (!tallyVerdict(pass, pins, manifest.cases.length)) {
		console.error("WASM-CONF-FAIL: no executed cases or cases unaccounted for");
		process.exitCode = 1;
	}
	console.log(
		pass + "/" + manifest.cases.length + " pass, " + pins + " pinned",
	);
}

main().catch((e) => {
	console.error("WASM-CONF-FAIL:", e.message);
	process.exit(1);
});
