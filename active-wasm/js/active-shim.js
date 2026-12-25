/* active-wasm JS shim (W-002): implements the ActiveAPI over the raw
 * module exports (alloc/write/eval/read/free). Zero dependencies, no
 * bundler, no generated glue: the .wasm has no imports, so plain
 * WebAssembly.instantiate suffices in browsers, Workers, Node, Deno, and
 * Bun. Exports through CommonJS, `window` (page), or `self` (Worker), in
 * that order (SOLID-029). TypeScript declarations live beside this file
 * (active-shim.d.ts).
 *
 * Wall-clock note (G-003): in-module wall budgets degrade to disabled on
 * wasm32 (Budget.wall_supported() is false). Hosts needing hard timeouts
 * run evaluation in a Worker and terminate on timeout; never await an
 * unbounded eval on the UI thread.
 */
(() => {
	async function load(source) {
		// `source` is a Response, URL string, ArrayBuffer, or a view of
		// one with the .wasm bytes.
		let bytes;
		const isArrayBuffer =
			source instanceof ArrayBuffer ||
			Object.prototype.toString.call(source) === "[object ArrayBuffer]";
		if (isArrayBuffer) {
			bytes = source;
		} else if (
			typeof ArrayBuffer !== "undefined" &&
			ArrayBuffer.isView(source)
		) {
			bytes = source.buffer.slice(
				source.byteOffset,
				source.byteOffset + source.byteLength,
			);
		} else if (typeof source === "string") {
			bytes = await fetch(source).then((r) => {
				// A 404 page is HTML, not a module; without this check the
				// fallback source never fires and the failure reads as a
				// WebAssembly parse error.
				if (!r.ok)
					throw new Error("active-wasm: HTTP " + r.status + " for " + source);
				return r.arrayBuffer();
			});
		} else if (source && "ok" in source && !source.ok) {
			// A falsy `ok` (false or a hostile 0) is an HTTP failure, named
			// before the byte-source check.
			throw new Error("active-wasm: HTTP " + source.status);
		} else if (source && typeof source.arrayBuffer === "function") {
			bytes = await source.arrayBuffer();
		} else {
			throw new Error(
				"active-wasm: source has no bytes (expected a URL, ArrayBuffer, Response, or view)",
			);
		}
		const { instance } = await WebAssembly.instantiate(bytes, {});
		const ex = instance.exports;
		if (
			typeof ex.active_abi_version !== "function" ||
			ex.active_abi_version() !== 1
		) {
			throw new Error("active-wasm ABI mismatch: expected 1");
		}
		const mem = () => new Uint8Array(ex.memory.buffer);
		const read = (ptr, len) =>
			new TextDecoder().decode(mem().slice(ptr, ptr + len));

		// L-P14: the result record is the host's copy; freeze it (and the
		// nested diagnostic items) so an accidental mutation fails instead
		// of silently corrupting a run. The language's hash is computed
		// before this copy exists; a host that copies and mutates still
		// holds a different value, per the determinism contract.
		function deepFreeze(value) {
			if (value && typeof value === "object" && !Object.isFrozen(value)) {
				Object.freeze(value);
				// Own data properties only: never trigger a getter and never
				// walk an inherited prototype. JSON.parse results are plain
				// data, so this covers every nested span and item.
				for (const key of Object.getOwnPropertyNames(value)) {
					const descriptor = Object.getOwnPropertyDescriptor(value, key);
					if (descriptor && "value" in descriptor) deepFreeze(descriptor.value);
				}
			}
			return value;
		}

		// Bound before allocating the UTF-8 copy: a huge host string must
		// not OOM the tab before the wasm transport cap can reject it.
		// The allocator still enforces the exact 64 MiB byte cap.
		function encodeInput(input) {
			if (typeof input !== "string") {
				throw new Error("active-wasm: input must be a string");
			}
			if (input.length > 16 * 1024 * 1024) {
				throw new Error("active-wasm: input exceeds the transport cap");
			}
			return new TextEncoder().encode(input);
		}

		function evaluateWith(input, exportName, budgetJson, optionsJson) {
			const src = encodeInput(input);
			const budgetBytes =
				budgetJson === undefined ? null : encodeInput(String(budgetJson));
			const optionsBytes =
				optionsJson === undefined ? null : encodeInput(String(optionsJson));
			const sp = ex.active_alloc(src.length);
			// A request over the 64 MiB transport cap returns null; without
			// this check `mem().set` would clobber the zero page and the
			// length slot would read garbage. Fail loudly instead.
			if (!sp) {
				throw new Error("active-wasm: input allocation failed (64 MiB cap)");
			}
			let slot = 0;
			let bp = 0;
			let op = 0;
			let out = 0;
			let n = 0;
			try {
				// A growth between calls can detach the old view; `set`
				// throws then, and the finally below still frees both
				// transient allocations.
				mem().set(src, sp);
				if (budgetBytes) {
					bp = ex.active_alloc(budgetBytes.length);
					if (!bp) {
						throw new Error("active-wasm: budget allocation failed");
					}
					mem().set(budgetBytes, bp);
				}
				if (optionsBytes) {
					op = ex.active_alloc(optionsBytes.length);
					if (!op) {
						throw new Error("active-wasm: options allocation failed");
					}
					mem().set(optionsBytes, op);
				}
				slot = ex.active_alloc(4);
				if (!slot) {
					throw new Error("active-wasm: envelope length allocation failed");
				}
				const run = ex[exportName];
				if (typeof run !== "function") {
					throw new Error(`active-wasm: module does not export ${exportName}`);
				}
				out = optionsBytes
					? run(sp, src.length, op, optionsBytes.length, slot)
					: budgetBytes
						? run(sp, src.length, bp, budgetBytes.length, slot)
						: run(sp, src.length, slot);
				if (!out) {
					throw new Error("active-wasm: evaluation returned no envelope");
				}
				n = new DataView(ex.memory.buffer, slot, 4).getUint32(0, true);
				// The length is host-readable memory, so a buggy or hostile
				// module could hand back a huge value; never slice past the
				// transport cap or allocate a string that large.
				if (!Number.isInteger(n) || n > 67108864) {
					throw new Error("active-wasm: envelope length out of bounds");
				}
				const env = JSON.parse(read(out, n));
				return deepFreeze({
					ok: env.ok === true,
					// LANG-C-012: the engine reports whether this build can
					// enforce a wall-clock deadline (false on wasm32, which
					// has no monotonic clock). A module that omits the field
					// reads as false: never claim a deadline it did not
					// report.
					wall_supported: env.wall_supported === true,
					json: JSON.stringify(env.json),
					diagnostics: String(env.diagnostics || ""),
					// Passed through verbatim when present, ABSENT otherwise:
					// the bindings fail closed on a missing items array, so the
					// shim must never substitute a default here (a stale module
					// would otherwise read as a false clean).
					...(env.items !== undefined ? { items: env.items } : {}),
				});
			} finally {
				if (out) ex.active_free(out, n);
				if (slot) ex.active_free(slot, 4);
				if (op) ex.active_free(op, optionsBytes.length);
				if (bp) ex.active_free(bp, budgetBytes.length);
				ex.active_free(sp, src.length);
			}
		}

		function evaluate(input) {
			return evaluateWith(input, "active_eval_json");
		}

		/**
		 * L-P63: evaluate with the options object `{clockEpochS, budget}`.
		 * Own enumerable string keys must be a subset of
		 * `{clockEpochS, budget}`; any other own enumerable key throws
		 * TypeError before allocation (inherited, non-enumerable, and
		 * symbol keys are ignored, matching Module overload row (6)).
		 * `clockEpochS` is the caller-declared instant in epoch seconds (a
		 * safe integer in [-62135596800, 253402300799]); `undefined` means
		 * absent (no clock, accepted exactly as omitting the key); `null`
		 * throws TypeError before allocation. A module built before the
		 * export throws instead of silently dropping the clock.
		 */
		function evaluateWithOptions(input, options) {
			if (typeof ex.active_eval_json_options !== "function") {
				throw new Error(
					"active-wasm: deterministic clock requires a module built with L-P63 (active_eval_json_options)",
				);
			}
			const opts = options === undefined || options === null ? {} : options;
			if (typeof opts !== "object" || Array.isArray(opts)) {
				throw new TypeError("active-wasm: options must be an object");
			}
			// BUD RULING: own enumerable string keys must be a subset of
			// {clockEpochS, budget}; any other own enumerable key is
			// TypeError before allocation (inherited, non-enumerable, and
			// symbol keys are ignored, matching Module overload row (6)).
			for (const key of Object.keys(opts)) {
				if (key !== "clockEpochS" && key !== "budget") {
					throw new TypeError(
						`active-wasm: unknown options key \`${key}\` (only clockEpochS and budget are admitted)`,
					);
				}
			}
			const core = {};
			// Recognition and values judge own enumerable string keys only:
			// inherited and non-enumerable properties are ignored and never
			// honoured, matching the Module overload table.
			const ownEnumerable = (key) =>
				Object.prototype.propertyIsEnumerable.call(opts, key);
			const clock = ownEnumerable("clockEpochS") ? opts.clockEpochS : undefined;
			if (clock !== undefined) {
				if (
					typeof clock !== "number" ||
					!Number.isSafeInteger(clock) ||
					clock < -62135596800 ||
					clock > 253402300799
				) {
					throw new TypeError(
						"active-wasm: clockEpochS must be a safe integer in [-62135596800, 253402300799]",
					);
				}
				core.clock_epoch_s = clock;
			}
			const budget = ownEnumerable("budget") ? opts.budget : undefined;
			if (budget !== undefined) {
				core.budget = budget;
			}
			const payload = JSON.stringify(core);
			return evaluateWith(
				input,
				"active_eval_json_options",
				undefined,
				payload,
			);
		}

		/**
		 * Evaluate with a host budget object (or a JSON string). The
		 * module refuses an unknown field, a negative value, or a
		 * non-integer with a BAD_ARGUMENT envelope; a module built before
		 * the export throws instead of silently using the defaults.
		 * L-P63: an own `clockEpochS` key (even `clockEpochS: undefined`)
		 * throws TypeError before allocation. A string budget is passed
		 * through raw, never JS-parsed, and reaches the core BAD_ARGUMENT
		 * path unchanged.
		 */
		function evaluateWithBudget(input, budget) {
			// L-P63: the budget surface takes no clock; a clockEpochS key
			// is refused here instead of being forwarded or dropped.
			if (
				budget !== null &&
				budget !== undefined &&
				Object.hasOwn(budget, "clockEpochS")
			) {
				throw new TypeError(
					"active-wasm: evaluateWithBudget takes no clockEpochS; use evaluateWithOptions",
				);
			}
			const payload =
				typeof budget === "string" ? budget : JSON.stringify(budget);
			return evaluateWith(input, "active_eval_json_budget", payload);
		}

		// L-P05: refuse env reads, unpinned includes, and profile overrides
		// (E047). A module without the export is stale; fail loudly rather
		// than silently evaluating impurely.
		function evaluatePure(input) {
			if (typeof ex.active_eval_json_pure !== "function") {
				throw new Error(
					"active-wasm: pure mode requires a module built with L-P05 (active_eval_json_pure)",
				);
			}
			return evaluateWith(input, "active_eval_json_pure");
		}

		/**
		 * L-P35: evaluate with a narrowed held-authority set. `caps` is a
		 * comma-separated list of evaluate, read-secrets, inspect, apply,
		 * sign; empty means none. `pure` (L-P05) composes with the set.
		 */
		function evaluateWithCapabilities(input, caps, pure = false) {
			const name = pure
				? "active_eval_json_caps_pure"
				: "active_eval_json_caps";
			const run = ex[name];
			if (typeof run !== "function") {
				throw new Error(`active-wasm: module does not export ${name}`);
			}
			const src = encodeInput(input);
			const capBytes = new TextEncoder().encode(String(caps || ""));
			// Allocate inside the try: a failure on the second allocation
			// must still free the first (review L6).
			let sp = 0;
			let cp = 0;
			let slot = 0;
			let out = 0;
			let n = 0;
			try {
				sp = ex.active_alloc(src.length);
				cp = ex.active_alloc(capBytes.length);
				if (!sp || !cp) {
					throw new Error("active-wasm: input allocation failed (64 MiB cap)");
				}
				mem().set(src, sp);
				if (capBytes.length) mem().set(capBytes, cp);
				slot = ex.active_alloc(4);
				if (!slot)
					throw new Error("active-wasm: envelope length allocation failed");
				out = run(sp, src.length, cp, capBytes.length, slot);
				if (!out)
					throw new Error("active-wasm: evaluation returned no envelope");
				n = new DataView(ex.memory.buffer, slot, 4).getUint32(0, true);
				if (!Number.isInteger(n) || n > 67108864) {
					throw new Error("active-wasm: envelope length out of bounds");
				}
				const env = JSON.parse(read(out, n));
				return deepFreeze({
					ok: env.ok === true,
					// LANG-C-012: the engine reports whether this build can
					// enforce a wall-clock deadline (false on wasm32, which
					// has no monotonic clock). A module that omits the field
					// reads as false: never claim a deadline it did not
					// report.
					wall_supported: env.wall_supported === true,
					json: JSON.stringify(env.json),
					diagnostics: String(env.diagnostics || ""),
					...(env.items !== undefined ? { items: env.items } : {}),
				});
			} finally {
				if (out) ex.active_free(out, n);
				if (slot) ex.active_free(slot, 4);
				if (sp) ex.active_free(sp, src.length);
				if (cp) ex.active_free(cp, capBytes.length);
			}
		}

		/**
		 * L-P28: evaluate a §7.2a closure manifest (UTF-8 JSON text).
		 * The module reads no filesystem or ambient environment; an
		 * out-of-closure input is E048 in the envelope.
		 */
		function evaluateSandboxed(input) {
			return evaluateWith(input, "active_eval_sandboxed_json");
		}

		// L-P47: BLAKE3 hex digest of the source bytes, so the playground
		// can verify a hash-addressed snippet before evaluating it. A
		// module without the export is stale; fail loudly.
		function hash(input) {
			if (typeof ex.active_blake3 !== "function") {
				throw new Error(
					"active-wasm: hashing requires a module built with L-P47 (active_blake3)",
				);
			}
			const src = encodeInput(input);
			const sp = ex.active_alloc(src.length);
			if (!sp) {
				throw new Error("active-wasm: input allocation failed (64 MiB cap)");
			}
			let out = 0;
			try {
				// A detached view after a growth makes `set` throw; the
				// finally still frees the input allocation.
				mem().set(src, sp);
				out = ex.active_blake3(sp, src.length);
				if (!out) {
					throw new Error("active-wasm: hash returned no digest");
				}
				let hex;
				try {
					hex = read(out, 64);
				} finally {
					ex.active_free(out, 64);
					out = 0;
				}
				if (!/^[0-9a-f]{64}$/.test(hex)) {
					throw new Error(
						"active-wasm: hash was not a 64-character hex digest",
					);
				}
				return hex;
			} finally {
				ex.active_free(sp, src.length);
				if (out) ex.active_free(out, 64);
			}
		}

		const api = Object.freeze({
			evaluate,
			evaluateWithOptions,
			evaluateWithBudget,
			evaluatePure,
			evaluateSandboxed,
			evaluateWithCapabilities,
			hash,
			abiVersion: 1,
		});
		if (typeof window !== "undefined") window.ActiveAPI = api;
		else if (typeof self !== "undefined") self.ActiveAPI = api;
		return api;
	}

	if (typeof module !== "undefined" && module.exports)
		module.exports = { load };
	else if (typeof window !== "undefined")
		// A classic page: `self` is the same global here, but `window` is
		// the documented target and some hosts freeze `self` first.
		window.ActiveShim = { load };
	else if (typeof self !== "undefined")
		// A classic or module Worker (SOLID-029): neither `window` nor
		// `module` exists; `self` is the worker global.
		self.ActiveShim = { load };
	else globalThis.ActiveShim = { load };
})();
