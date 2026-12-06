// Active JS/TS binding, WASM-first (CHECKLIST 1.007-1.008, PROPOSAL 2.1, 2.3).
//
// Thin agent-loop wrapper over the hand-written shim
// (active-wasm/js/active-shim.js): opaque module handle, ABI major gate,
// Allocator Model A (the module's active_free frees everything).
// Zero dependencies, runs on Node 20+, Deno, Bun, and browsers.
//
// Decision (DERIVED, owner authority): WASM-first via the shim. A native
// N-API addon stays an option if profiling ever justifies it; the package
// name is `active-lang` on the public registry (unscoped `active` belongs
// to someone else; `@active-lang/active` reserved as scoped fallback);
// publish-ready, awaiting an owner token to claim).

const fs = require("fs");
const path = require("path");
// The shim ships inside the npm package (copied by `npm run prepack`)
// and lives in active-wasm/js during repo development.
const shim = (() => {
	try {
		return require("./active-shim.js");
	} catch (e) {
		// Packaged layout first; fall back to the repo tree only when
		// the bundled shim is absent — never mask a real load error.
		if (e && e.code === "MODULE_NOT_FOUND") {
			return require("../../active-wasm/js/active-shim.js");
		}
		throw e;
	}
})();

function packageVersion() {
	try {
		return require("./package.json").version;
	} catch {
		return "1.4.0";
	}
}

function defaultWasmPath() {
	// Order: $ACTIVE_WASM_PATH, bundled active_wasm.wasm (placed by
	// packaging/fetch-wasm.py at pack time), in-repo build (development).
	if (process.env.ACTIVE_WASM_PATH) return process.env.ACTIVE_WASM_PATH;
	const bundled = path.join(__dirname, "active_wasm.wasm");
	if (fs.existsSync(bundled)) return bundled;
	return path.join(
		__dirname,
		"..",
		"..",
		"target",
		"wasm32-unknown-unknown",
		"release",
		"active_wasm.wasm",
	);
}

async function load(wasmPath) {
	const file = wasmPath || defaultWasmPath();
	if (!fs.existsSync(file))
		throw new Error(
			"wasm module not found: " +
				file +
				" (pass a path, set ACTIVE_WASM_PATH, or place active_wasm.wasm next to the package — see packaging/fetch-wasm.py or the release asset at https://github.com/Active-Official/active/releases/tag/v" +
				packageVersion() +
				")",
		);
	const bytes = fs.readFileSync(file);
	const api = await shim.load(
		bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength),
	);
	return new Module(api);
}

const { Module } = require("./active-core.js");

module.exports = { load, Module };
