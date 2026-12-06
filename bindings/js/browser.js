// Browser/Worker entry for the Active JS binding.
//
// `package.json` maps the "browser" condition here, so bundlers that honor
// it (webpack, rollup, esbuild, Vite) use this file instead of active.js.
// It uses no Node builtins: the wasm is fetched (or passed as a Response,
// URL, ArrayBuffer, or view) and handed to the zero-import shim.
//
// The Node entry (active.js) stays the `main`; both wrap the same Module
// class from active-core.js, so their behavior cannot drift.

const shim = require("./active-shim.js");
const { Module } = require("./active-core.js");

function defaultWasmUrl() {
	if (typeof document !== "undefined" && document.baseURI) {
		return new URL("active_wasm.wasm", document.baseURI).toString();
	}
	if (typeof self !== "undefined" && self.location && self.location.href) {
		return new URL("active_wasm.wasm", self.location.href).toString();
	}
	throw new Error("active: pass a wasm URL (no document or worker location)");
}

async function load(source) {
	const api = await shim.load(source === undefined ? defaultWasmUrl() : source);
	return new Module(api);
}

module.exports = { load, Module };
