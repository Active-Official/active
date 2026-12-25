// Conformance-facing tests for the JS binding (CHECKLIST 1.008).
// Run from the repo root: node bindings/js/test_active.js
// Exit code 0 with "js-ok" on success (the harness tally).

const assert = require("assert");
const { load } = require("./active.js");

// Self-contained packaging gate (SOLID-078): the published tarball must
// carry the wasm it instantiates and both entry points, and the browser
// entry must load without Node builtins.
async function checkPackaging() {
	const fs = require("fs");
	const path = require("path");
	const { execFileSync } = require("child_process");
	const npm = "npm";
	const pkgDir = __dirname;
	const wasm = path.join(
		pkgDir,
		"..",
		"..",
		"target",
		"wasm32-unknown-unknown",
		"release",
		"active_wasm.wasm",
	);
	assert.ok(
		fs.existsSync(wasm),
		"build target/wasm32-unknown-unknown/release/active_wasm.wasm before the packaging gate",
	);
	execFileSync(npm, ["run", "prepack", "--silent"], {
		cwd: pkgDir,
		stdio: "ignore",
		shell: true,
	});
	try {
		const out = execFileSync(
			npm,
			["pack", "--dry-run", "--json", "--ignore-scripts"],
			{ cwd: pkgDir, encoding: "utf8", shell: true },
		);
		const files = JSON.parse(out)[0].files.map((entry) => entry.path);
		for (const required of [
			"active.js",
			"active-core.js",
			"browser.js",
			"active.d.ts",
			"active-shim.js",
			"active_wasm.wasm",
		]) {
			assert.ok(
				files.includes(required),
				`packed tarball is missing ${required}: ${files.join(", ")}`,
			);
		}

		// The browser entry: no Node builtins, bytes from fetch.
		const bytes = fs.readFileSync(path.join(pkgDir, "active_wasm.wasm"));
		const NodeModule = require("module");
		const originalLoad = NodeModule._load;
		NodeModule._load = function (request, parent, isMain) {
			if (request === "fs" || request === "path" || request === "node:fs") {
				throw new Error(`browser entry required Node builtin: ${request}`);
			}
			return originalLoad.call(this, request, parent, isMain);
		};
		const savedFetch = global.fetch;
		global.fetch = async () => new Response(bytes, { status: 200 });
		try {
			const { load: browserLoad } = require(path.join(pkgDir, "browser.js"));
			const browserModule = await browserLoad(
				"https://example.test/active_wasm.wasm",
			);
			assert.deepStrictEqual(browserModule.evaluate("a = 1\n"), {
				a: 1,
			});
			assert.strictEqual(browserModule.wallSupported(), false);
			assert.deepStrictEqual(
				browserModule.validate("a = 1\n", { max_nodes: 1 }).map((d) => d.code),
				["X001"],
			);
			browserModule.close();
		} finally {
			global.fetch = savedFetch;
			NodeModule._load = originalLoad;
		}
	} finally {
		execFileSync(npm, ["run", "postpack", "--silent"], {
			cwd: pkgDir,
			stdio: "ignore",
			shell: true,
		});
	}
}

(async () => {
	const m = await load();
	assert.deepStrictEqual(m.evaluate("port = 8080\n"), { port: 8080 });
	assert.deepStrictEqual(m.check('country = "NO"\n'), []);
	const diags = m.check("timeout = 5s + 512MiB\n");
	assert.ok(
		diags.some((d) => d.code === "T001"),
		"T001 expected",
	);
	assert.strictEqual(diags.length, 1);
	assert.deepStrictEqual(
		[diags[0].line, diags[0].column, diags[0].end_line, diags[0].end_column],
		[1, 14, 1, 15],
	);
	assert.strictEqual(diags[0].severity, "error");

	// validate() is the loop's validation entry point: same verdict as
	// check() on every input, clean or not.
	for (const src of [
		"port = 8080\n",
		"timeout = 5s + 512MiB\n",
		'token = secret("hunter2")\n[out]\npass = token\n',
	]) {
		const shape = (d) => [
			d.code,
			d.line,
			d.column,
			d.end_line,
			d.end_column,
			d.severity,
			d.message,
		];
		const a = m.check(src).map(shape);
		const b = m.validate(src).map(shape);
		assert.deepStrictEqual(
			b,
			a,
			`validate/check diverge on ${JSON.stringify(src)}`,
		);
	}
	assert.throws(() => m.evaluate("timeout = 5s + 512MiB\n"), /refused/);
	// Tier-1 validate-with-budget: the budget is forwarded to the engine,
	// not ignored. A tight node ceiling refuses with X001; the sentinel
	// disables it; an unknown field is a BAD_ARGUMENT diagnostic.
	const tight = m.validate("port = 8080\n", { max_nodes: 1 });
	assert.ok(
		tight.some((d) => d.code === "X001"),
		`a tight node budget must refuse with X001: ${JSON.stringify(tight)}`,
	);
	assert.deepStrictEqual(
		m.validate("port = 8080\n", { max_nodes: "unlimited" }),
		[],
		"the unlimited sentinel disables the node ceiling",
	);
	const badBudget = m.validate("port = 8080\n", { nope: 1 });
	assert.ok(
		badBudget.some((d) => d.code === "BAD_ARGUMENT"),
		`an unknown budget field must be refused: ${JSON.stringify(badBudget)}`,
	);
	// Repair entry point: the verdict stays a refusal (ok:false) while the
	// engine's best-effort tree and diagnostics remain available, and a
	// parse failure carries no tree at all.
	const t003 =
		"schema = {\n" +
		'  contact = String(format = "email"),\n' +
		"}\n" +
		'contact = "not-an-email"\n';
	const repaired = m.evaluateResilient(t003);
	assert.strictEqual(repaired.ok, false);
	assert.ok(repaired.diagnostics.some((d) => d.code === "T003"));
	assert.ok(repaired.value !== null && typeof repaired.value === "object");
	const clean = m.evaluateResilient("port = 8080\n");
	assert.strictEqual(clean.ok, true);
	assert.deepStrictEqual(clean.value, { port: 8080 });
	assert.deepStrictEqual(clean.diagnostics, []);
	const broken = m.evaluateResilient("[unclosed\n");
	assert.strictEqual(broken.ok, false);
	assert.strictEqual(broken.value, null);
	assert.ok(broken.diagnostics.length > 0);
	const v = m.evaluate('token = secret("hunter2")\n[out]\npass = token\n');
	// Parent-scope resolution (spec §2.4) resolves `pass` to the root
	// secret, so it redacts instead of reading null.
	assert.deepStrictEqual(v, {
		token: "***SECRET***",
		out: { pass: "***SECRET***" },
	});
	assert.ok(!JSON.stringify(v).includes("hunter2"));
	const src = "let x = 1 + 2\n[out]\nv = x * 3\n";
	assert.deepStrictEqual(m.evaluate(src), m.evaluate(src));
	assert.strictEqual(
		m.wallSupported(),
		false,
		"wasm32 reports wall_supported=false; the binding must not claim a deadline",
	);
	m.close();

	// WASM resolution: $ACTIVE_WASM_PATH wins; bogus paths fail
	// closed with acquisition guidance. The release-path phase needs a
	// built release module; without it the phase is SKIPPED with a
	// visible note (the harness tally stays honest: the note is the
	// record that the phase did not run).
	const savedWasmPath = process.env.ACTIVE_WASM_PATH;
	const releaseWasm = require("path").join(
		__dirname,
		"..",
		"..",
		"target",
		"wasm32-unknown-unknown",
		"release",
		"active_wasm.wasm",
	);
	if (require("fs").existsSync(releaseWasm)) {
		process.env.ACTIVE_WASM_PATH = releaseWasm;
		try {
			const m2 = await load();
			assert.deepStrictEqual(m2.evaluate("port = 8080\n"), { port: 8080 });
			m2.close();
		} finally {
			if (savedWasmPath === undefined) delete process.env.ACTIVE_WASM_PATH;
			else process.env.ACTIVE_WASM_PATH = savedWasmPath;
		}
	} else {
		console.log("js-note: release wasm not built, skipping release-path phase");
	}

	// L-P35: the capability-gated evaluate path through the shipped shim
	// against the release module. Empty held authority must refuse with
	// E049; a granting set must evaluate. The loop also watches process
	// RSS: every transient allocation a call takes is released in its
	// finally, so a long run must not grow without bound (a shim that
	// drops those frees grows by hundreds of MiB over the same loop).
	if (require("fs").existsSync(releaseWasm)) {
		const shim = require("../../active-wasm/js/active-shim.js");
		const api = await shim.load(require("fs").readFileSync(releaseWasm));
		const denied = api.evaluateWithCapabilities("p = env.SECRET\n", "");
		assert.strictEqual(denied.ok, false, "empty authority must refuse");
		assert.ok(
			denied.diagnostics.includes("E049"),
			"empty authority must report E049",
		);
		const allowed = api.evaluateWithCapabilities(
			"p = env.SECRET\n",
			"evaluate,read-secrets",
		);
		assert.strictEqual(allowed.ok, true, "granting authority must evaluate");
		assert.deepStrictEqual(JSON.parse(allowed.json), { p: null });
		// LANG-C-012: wasm32 has no monotonic clock, so the wall budget is
		// not enforced. The engine reports it and the shim surfaces it on
		// every path (plain and capability-scoped).
		assert.strictEqual(
			api.evaluate("p = 1\n").wall_supported,
			false,
			"wasm32 must report wall_supported=false",
		);
		assert.strictEqual(
			allowed.wall_supported,
			false,
			"the capability path surfaces wall_supported too",
		);
		// A ~30 KB source makes a single leaked buffer per call plain.
		const big = 'v = "' + "a".repeat(30000) + '"\n';
		const caps = "evaluate,read-secrets";
		for (let i = 0; i < 200; i++) api.evaluateWithCapabilities(big, caps);
		const before = process.memoryUsage().external;
		for (let i = 0; i < 2000; i++) api.evaluateWithCapabilities(big, caps);
		const grew = process.memoryUsage().external - before;
		assert.ok(
			grew < 48 * 1024 * 1024,
			`transient allocations must be freed (external grew ${(grew / 1048576).toFixed(1)} MiB)`,
		);
	} else {
		console.log("js-note: release wasm not built, skipping capability phase");
	}

	await assert.rejects(
		load("/nonexistent/active_wasm.wasm"),
		/ACTIVE_WASM_PATH/,
	);

	// SOLID-029: the shim must load where only `self` exists (a Worker),
	// where only `window` exists (a page), and in CommonJS. A page that
	// has both targets must export through `window`.
	const fs = require("fs");
	const vm = require("vm");
	const nodePath = require("path");
	const shimSource = fs.readFileSync(
		nodePath.join(__dirname, "..", "..", "active-wasm", "js", "active-shim.js"),
		"utf8",
	);
	const workerSandbox = { self: {} };
	vm.createContext(workerSandbox);
	vm.runInContext(shimSource, workerSandbox);
	assert.strictEqual(
		typeof workerSandbox.self.ActiveShim.load,
		"function",
		"Worker self export",
	);
	const pageSandbox = { window: {} };
	vm.createContext(pageSandbox);
	vm.runInContext(shimSource, pageSandbox);
	assert.strictEqual(
		typeof pageSandbox.window.ActiveShim.load,
		"function",
		"page window export",
	);
	const bothSandbox = { window: {}, self: {} };
	vm.createContext(bothSandbox);
	vm.runInContext(shimSource, bothSandbox);
	assert.strictEqual(
		typeof bothSandbox.window.ActiveShim.load,
		"function",
		"page target wins",
	);
	assert.strictEqual(
		bothSandbox.self.ActiveShim,
		undefined,
		"worker target unused on a page",
	);
	assert.strictEqual(typeof load, "function", "CommonJS export");

	// L-P63: Module overload table rows 1-7 and the shim options rules.
	{
		const l63fs = require("fs");
		const l63path = require("path");
		const wasmPath = l63path.join(
			__dirname,
			"..",
			"..",
			"target",
			"wasm32-unknown-unknown",
			"release",
			"active_wasm.wasm",
		);
		if (l63fs.existsSync(wasmPath)) {
			const mod = await load(wasmPath);
			const src = "a = clock.now\n";
			// row 1: undefined/null = no options, legacy export, no clock.
			assert.throws(() => mod.evaluate(src), /E056/);
			assert.throws(() => mod.evaluate(src, null), /E056/);
			// row 2: legacy budget object (no own clockEpochS/budget key).
			assert.throws(() => mod.evaluate(src, { max_nodes: 100000 }), /E056/);
			assert.throws(() => mod.evaluate(src, {}), /E056/);
			// row 3: options object with clockEpochS supplies the instant.
			const v = mod.evaluate(src, { clockEpochS: 1796688000 });
			assert.strictEqual(v.a["$active.instant"].epoch_s, 1796688000);
			assert.throws(
				() =>
					mod.evaluate(src, {
						clockEpochS: undefined,
						budget: { max_nodes: 100000 },
					}),
				/E056/,
			);
			assert.throws(() => mod.evaluate(src, { budget: null }), /E056/);
			// row 4: invalid clockEpochS values are TypeError.
			for (const bad of [null, true, "100", 1.5, NaN, 253402300800, 1e20]) {
				assert.throws(
					() => mod.evaluate("a = 1\n", { clockEpochS: bad }),
					TypeError,
				);
			}
			// row 5: a bad budget value in an options object is TypeError.
			for (const bad of [5, "x", true, [], () => {}]) {
				assert.throws(
					() => mod.evaluate("a = 1\n", { clockEpochS: 1, budget: bad }),
					TypeError,
				);
			}
			// row 6: mixed/unknown shapes are TypeError; {unknown: 1}
			// alone is row 2 and takes the core BAD_ARGUMENT refusal.
			assert.throws(
				() => mod.evaluate("a = 1\n", { clockEpochS: 1, max_nodes: 5 }),
				TypeError,
			);
			assert.throws(
				() => mod.evaluate("a = 1\n", { clockEpochS: 1, unknown: 1 }),
				TypeError,
			);
			assert.throws(
				() => mod.evaluate("a = 1\n", { budget: {}, unknown: 1 }),
				TypeError,
			);
			assert.throws(() => mod.evaluate("a = 1\n", { unknown: 1 }), /refused/);
			// row 6 recognition rule: own enumerable string keys only;
			// inherited, non-enumerable, and symbol keys are ignored.
			const inheritedOk = Object.create({ unknown: 1 });
			inheritedOk.clockEpochS = 1000;
			assert.strictEqual(
				mod.evaluate(src, inheritedOk).a["$active.instant"].epoch_s,
				1000,
			);
			const nonEnumUnknown = { clockEpochS: 1000 };
			Object.defineProperty(nonEnumUnknown, "unknown", {
				value: 1,
				enumerable: false,
			});
			assert.strictEqual(
				mod.evaluate(src, nonEnumUnknown).a["$active.instant"].epoch_s,
				1000,
			);
			assert.strictEqual(
				mod.evaluate(src, { clockEpochS: 1000, [Symbol("unknown")]: 1 }).a[
					"$active.instant"
				].epoch_s,
				1000,
			);
			assert.throws(
				() => mod.evaluate(src, Object.create({ clockEpochS: 1000 })),
				/E056/,
			);
			// Inherited/non-enumerable clockEpochS is never honoured when an
			// own enumerable budget key selects the options form.
			assert.throws(() => {
				const inheritedClock = Object.create({ clockEpochS: 1000 });
				inheritedClock.budget = { max_nodes: 100000 };
				return mod.evaluate(src, inheritedClock);
			}, /E056/);
			const nonEnumClockWithBudget = { budget: { max_nodes: 100000 } };
			Object.defineProperty(nonEnumClockWithBudget, "clockEpochS", {
				value: 1000,
				enumerable: false,
			});
			assert.throws(() => mod.evaluate(src, nonEnumClockWithBudget), /E056/);
			// An inherited budget is ignored when own clockEpochS selects the
			// options form.
			const inheritedBudget = Object.create({
				budget: { max_nodes: 1 },
			});
			inheritedBudget.clockEpochS = 1000;
			assert.strictEqual(
				mod.evaluate("a = clock.now\nb = 1\n", inheritedBudget).a[
					"$active.instant"
				].epoch_s,
				1000,
			);
			// A non-enumerable own clockEpochS is ignored by row (2), so
			// the object is forwarded unchanged as a legacy budget; the
			// legacy budget path then refuses the own clockEpochS key.
			const nonEnumClock = {};
			Object.defineProperty(nonEnumClock, "clockEpochS", {
				value: 1000,
				enumerable: false,
			});
			assert.throws(
				() => mod.evaluate(src, nonEnumClock),
				(e) => e instanceof TypeError && /takes no clockEpochS/.test(e.message),
			);
			assert.throws(
				() => mod.evaluate(src, { [Symbol("clockEpochS")]: 1000 }),
				/E056/,
			);
			// row 7: non-objects and arrays are TypeError.
			for (const bad of [5, "x", true, 1n, Symbol("s"), () => {}, []]) {
				assert.throws(() => mod.evaluate("a = 1\n", bad), TypeError);
			}
			// check/validate/evaluateResilient accept the same options object.
			assert.deepStrictEqual(mod.check(src, { clockEpochS: 0 }), []);
			assert.deepStrictEqual(mod.validate(src, { clockEpochS: 0 }), []);
			const resilient = mod.evaluateResilient(src, { clockEpochS: 0 });
			assert.strictEqual(resilient.ok, true);
			assert.strictEqual(resilient.value.a["$active.instant"].epoch_s, 0);
			console.log("clock_gate_precedence_matrix#js-overload-rows ok");
			// Shim rules: own enumerable string keys are a subset of
			// {clockEpochS, budget}; any other own enumerable key is
			// TypeError before allocation, with no clockless fallback
			// (inherited, non-enumerable, and symbol keys are ignored, the
			// same recognition rule as the Module overload table).
			// clockEpochS undefined is absent/accepted; null is TypeError.
			// evaluateWithBudget rejects any own clockEpochS key, including
			// clockEpochS: undefined, before allocation; a string budget is
			// passed through raw to the core BAD_ARGUMENT path.
			const shim = require(
				l63path.join(
					__dirname,
					"..",
					"..",
					"active-wasm",
					"js",
					"active-shim.js",
				),
			);
			const bytes = l63fs.readFileSync(wasmPath);
			// Count every wasm export call so "before allocation" and "no
			// clockless fallback" are observed rather than assumed.
			const exportCalls = {};
			const realInstantiate = WebAssembly.instantiate;
			let api;
			try {
				WebAssembly.instantiate = async (buffer, imports) => {
					const res = await realInstantiate(buffer, imports);
					const target = res.instance.exports;
					const wrapped = {};
					for (const key of Object.keys(target)) {
						const value = target[key];
						wrapped[key] =
							typeof value === "function"
								? (...args) => {
										exportCalls[key] = (exportCalls[key] || 0) + 1;
										return value(...args);
									}
								: value;
					}
					return { instance: { exports: wrapped }, module: res.module };
				};
				api = await shim.load(
					bytes.buffer.slice(
						bytes.byteOffset,
						bytes.byteOffset + bytes.byteLength,
					),
				);
			} finally {
				WebAssembly.instantiate = realInstantiate;
			}
			const resetCalls = () => {
				for (const key of Object.keys(exportCalls)) delete exportCalls[key];
			};
			for (const badOpts of [
				{ bogus: 1 },
				{ clockEpochS: 1000, bogus: 1 },
				{ budget: { max_nodes: 10 }, bogus: 1 },
				{ bogus: undefined },
				{ clockEpochS: undefined, bogus: 1 },
			]) {
				resetCalls();
				assert.throws(
					() => api.evaluateWithOptions("a = 1\n", badOpts),
					(e) =>
						e instanceof TypeError &&
						/unknown options key/.test(e.message) &&
						e.message.includes("bogus"),
				);
				assert.deepStrictEqual(
					exportCalls,
					{},
					"unknown options key must throw before allocation and never evaluate",
				);
			}
			// Inherited, non-enumerable, and symbol keys are ignored.
			const inherited = Object.create({ bogus: 1 });
			inherited.clockEpochS = 1000;
			assert.strictEqual(
				api.evaluateWithOptions("a = clock.now\n", inherited).ok,
				true,
			);
			const nonEnum = { clockEpochS: 1000 };
			Object.defineProperty(nonEnum, "bogus", {
				value: 1,
				enumerable: false,
			});
			assert.strictEqual(
				api.evaluateWithOptions("a = clock.now\n", nonEnum).ok,
				true,
			);
			assert.strictEqual(
				api.evaluateWithOptions("a = clock.now\n", {
					clockEpochS: 1000,
					[Symbol("bogus")]: 1,
				}).ok,
				true,
			);
			// Inherited and non-enumerable clockEpochS/budget are ignored and
			// never honoured: only own enumerable string keys carry values.
			const inheritedClockOpts = api.evaluateWithOptions(
				"a = clock.now\n",
				Object.create({ clockEpochS: 1000 }),
			);
			assert.strictEqual(inheritedClockOpts.ok, false);
			assert.ok(inheritedClockOpts.diagnostics.includes("E056"));
			const nonEnumClockOpts = {};
			Object.defineProperty(nonEnumClockOpts, "clockEpochS", {
				value: 1000,
				enumerable: false,
			});
			const nonEnumClockEnv = api.evaluateWithOptions(
				"a = clock.now\n",
				nonEnumClockOpts,
			);
			assert.strictEqual(nonEnumClockEnv.ok, false);
			assert.ok(nonEnumClockEnv.diagnostics.includes("E056"));
			const inheritedBudgetOpts = Object.create({
				budget: { max_nodes: 1 },
			});
			assert.strictEqual(
				api.evaluateWithOptions("a = 1\nb = 2\n", inheritedBudgetOpts).ok,
				true,
			);
			const nonEnumBudgetOpts = {};
			Object.defineProperty(nonEnumBudgetOpts, "budget", {
				value: { max_nodes: 1 },
				enumerable: false,
			});
			assert.strictEqual(
				api.evaluateWithOptions("a = 1\nb = 2\n", nonEnumBudgetOpts).ok,
				true,
			);
			// clockEpochS undefined is absent and accepted (no clock).
			const undefEnv = api.evaluateWithOptions("a = clock.now\n", {
				clockEpochS: undefined,
			});
			assert.strictEqual(undefEnv.ok, false);
			assert.ok(undefEnv.diagnostics.includes("E056"));
			assert.strictEqual(
				api.evaluateWithOptions("a = 1\n", { clockEpochS: undefined }).ok,
				true,
			);
			// clockEpochS null and out-of-contract values are TypeError
			// before allocation.
			for (const badClock of [
				null,
				true,
				"100",
				1.5,
				NaN,
				253402300800,
				-62135596801,
			]) {
				resetCalls();
				assert.throws(
					() => api.evaluateWithOptions("a = 1\n", { clockEpochS: badClock }),
					TypeError,
				);
				assert.deepStrictEqual(
					exportCalls,
					{},
					"bad clockEpochS must throw before allocation",
				);
			}
			console.log("clock_gate_precedence_matrix#js-shim-unknown-key ok");
			// evaluateWithBudget rejects an own clockEpochS key, including
			// clockEpochS: undefined, before allocation.
			const arrayBudget = [];
			arrayBudget.clockEpochS = 1;
			const fnBudget = () => {};
			fnBudget.clockEpochS = 1;
			for (const badBudget of [
				{ clockEpochS: undefined },
				{ clockEpochS: 1000 },
				{ clockEpochS: undefined, max_nodes: 10 },
				arrayBudget,
				fnBudget,
			]) {
				resetCalls();
				assert.throws(
					() => api.evaluateWithBudget("a = 1\n", badBudget),
					(e) =>
						e instanceof TypeError && /takes no clockEpochS/.test(e.message),
				);
				assert.deepStrictEqual(
					exportCalls,
					{},
					"clockEpochS key must throw before allocation",
				);
			}
			// An inherited clockEpochS key is not own and is ignored.
			assert.strictEqual(
				api.evaluateWithBudget("a = 1\n", Object.create({ clockEpochS: 1 })).ok,
				true,
			);
			// A string budget is not JS-parsed: it goes to the core
			// BAD_ARGUMENT path exactly as live, on the legacy budget export.
			resetCalls();
			const strClock = api.evaluateWithBudget("a = 1\n", '{"clockEpochS": 1}');
			assert.strictEqual(strClock.ok, false);
			assert.deepStrictEqual(strClock.items[0], {
				code: "BAD_ARGUMENT",
				message: "unknown budget field `clockEpochS`",
				severity: "error",
				span: null,
			});
			assert.strictEqual(
				strClock.diagnostics,
				"[BAD_ARGUMENT] unknown budget field `clockEpochS`",
			);
			assert.deepStrictEqual(Object.keys(exportCalls).sort(), [
				"active_alloc",
				"active_eval_json_budget",
				"active_free",
			]);
			const strJsLiteral = api.evaluateWithBudget(
				"a = 1\n",
				"{max_nodes: 100}",
			);
			assert.strictEqual(strJsLiteral.ok, false);
			assert.strictEqual(strJsLiteral.items[0].code, "BAD_ARGUMENT");
			assert.ok(
				strJsLiteral.diagnostics.startsWith(
					"[BAD_ARGUMENT] budget is not valid JSON",
				),
			);
			assert.strictEqual(
				api.evaluateWithBudget("a = 1\n", '{"max_nodes": 100}').ok,
				true,
			);
			console.log("clock_gate_precedence_matrix#js-shim-budget-clock-key ok");
		} else {
			console.log("js-note: release wasm not built, skipping clock phase");
		}
	}
	await checkPackaging();
	console.log("js-ok");
})().catch((e) => {
	console.error("js-FAIL:", e.message);
	process.exit(1);
});
