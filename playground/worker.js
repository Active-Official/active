/* Playground evaluation Worker (SOLID-028/029).
 *
 * The page never evaluates or hashes on the UI thread: this Worker loads
 * the shim (which exports onto `self` here) and the wasm engine, then
 * answers `{id, kind, text}` messages with `{id, ok, result|error}`. The
 * page owns the timeout and terminates this Worker on a runaway run.
 */

importScripts("../active-wasm/js/active-shim.js");

var apiPromise = null;

function engine() {
	if (!apiPromise) {
		apiPromise = self.ActiveShim.load("active_wasm.wasm").catch((e) => {
			// A failed load must be retryable on the next message; never
			// cache a rejected promise forever.
			apiPromise = null;
			throw e;
		});
	}
	return apiPromise;
}

self.onmessage = (event) => {
	var msg = event.data || {};
	var id = msg.id;
	engine()
		.then((api) =>
			msg.kind === "hash" ? api.hash(msg.text) : api.evaluate(msg.text),
		)
		.then((result) => {
			self.postMessage({ id: id, ok: true, result: result });
		})
		.catch((error) => {
			self.postMessage({
				id: id,
				ok: false,
				error: String((error && error.message) || error),
			});
		});
};
