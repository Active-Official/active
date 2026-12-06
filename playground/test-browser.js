// Playground sharing-consent browser test (SOLID-080).
//
// Drives the real page in headless Chrome (or Edge) against a local static
// server:
//   * Evaluate writes neither the URL hash nor localStorage.
//   * Evaluating a secret writes neither, and the secret never reaches the
//     URL.
//   * Share stays disabled until the consent notice is accepted; accepting
//     it and clicking Share writes the hash-addressed link and the cache.
//   * ?nopersist=1 disables Share and cache writes.
//   * Opening a shared URL loads the source and announces where it came
//     from.
//
// Run from anywhere: node playground/test-browser.js
// Needs `playwright-core` and a Chrome/Edge install. Without either it
// prints SKIP (the CI bindings job installs playwright-core and has Chrome).

const assert = require("assert");
const http = require("http");
const fs = require("fs");
const path = require("path");

let chromium;
try {
	({ chromium } = require("playwright-core"));
} catch {
	console.log("SKIP: playwright-core is not installed (npm i playwright-core)");
	process.exit(0);
}

const ROOT = path.resolve(__dirname, "..");

function serve() {
	const types = {
		".html": "text/html; charset=utf-8",
		".js": "text/javascript; charset=utf-8",
		".wasm": "application/wasm",
		".json": "application/json",
		".txt": "text/plain; charset=utf-8",
	};
	const server = http.createServer((request, response) => {
		const url = new URL(request.url, "http://localhost");
		let looked = decodeURIComponent(url.pathname);
		if (looked.endsWith("/")) looked += "index.html";
		const file = path.resolve(ROOT, `.${looked}`);
		if (file !== ROOT && !file.startsWith(`${ROOT}${path.sep}`)) {
			response.writeHead(403);
			response.end();
			return;
		}
		fs.readFile(file, (error, data) => {
			if (error) {
				response.writeHead(404);
				response.end();
				return;
			}
			response.writeHead(200, {
				"content-type": types[path.extname(file)] || "application/octet-stream",
			});
			response.end(data);
		});
	});
	return new Promise((resolve) => {
		server.listen(0, "127.0.0.1", () => resolve(server));
	});
}

async function launch() {
	const candidates = [
		{ channel: "chrome" },
		{ channel: "msedge" },
		{
			executablePath: "C:/Program Files/Google/Chrome/Application/chrome.exe",
		},
		{
			executablePath:
				"C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
		},
		{ executablePath: "/usr/bin/google-chrome" },
		{ executablePath: "/usr/bin/chromium-browser" },
	];
	for (const options of candidates) {
		try {
			return await chromium.launch({ headless: true, ...options });
		} catch {
			/* try the next browser */
		}
	}
	return null;
}

(async () => {
	const browser = await launch();
	if (!browser) {
		console.log("SKIP: no Chrome/Edge available for playwright-core");
		process.exit(0);
	}
	const server = await serve();
	const base = `http://127.0.0.1:${server.address().port}/playground/`;
	try {
		const page = await browser.newPage();
		await page.goto(base, { waitUntil: "load" });
		await page.evaluate(() => localStorage.clear());
		await page.reload({ waitUntil: "load" });
		await page.waitForFunction(() => window.ActiveAPI !== undefined, {
			timeout: 60000,
		});

		assert.strictEqual(
			await page.$eval("#share-hash", (el) => el.disabled),
			true,
			"Share must be disabled before consent",
		);

		// Evaluate: no hash, no localStorage.
		await page.fill("#source", "port = 8080\n");
		await page.click("#eval");
		await page.waitForFunction(
			() => document.getElementById("value").textContent.includes("8080"),
			{ timeout: 30000 },
		);
		assert.strictEqual(
			await page.evaluate(() => location.hash),
			"",
			"evaluate must not write the URL hash",
		);
		assert.deepStrictEqual(
			await page.evaluate(() => Object.keys(localStorage)),
			[],
			"evaluate must not write localStorage",
		);

		// A secret document: no URL write and no persistent copy.
		await page.fill("#source", 'token = secret("hunter2")\n');
		await page.click("#eval");
		await page.waitForFunction(
			() => document.getElementById("value").textContent.includes("SECRET"),
			{ timeout: 30000 },
		);
		assert.strictEqual(
			await page.evaluate(() => location.hash),
			"",
			"evaluating a secret must not write the URL hash",
		);
		assert.deepStrictEqual(
			await page.evaluate(() => Object.keys(localStorage)),
			[],
			"evaluating a secret must not write localStorage",
		);
		assert.ok(
			!(await page.evaluate(() => location.href)).includes("hunter2"),
			"the URL must not carry the secret",
		);

		// Consent enables Share; the click writes both explicitly.
		await page.check("#share-consent");
		assert.strictEqual(
			await page.$eval("#share-hash", (el) => el.disabled),
			false,
			"consent must enable Share",
		);
		await page.fill("#source", "port = 8080\n");
		await page.click("#share-hash");
		await page.waitForFunction(() => location.hash.startsWith("#blake3:"), {
			timeout: 60000,
		});
		assert.ok(
			(await page.evaluate(() => Object.keys(localStorage))).length > 0,
			"Share must write the snippet cache",
		);
		const sharedUrl = page.url();

		// No-persistence mode.
		const page2 = await browser.newPage();
		await page2.goto(`${base}?nopersist=1`, { waitUntil: "load" });
		await page2.waitForFunction(() => window.ActiveAPI !== undefined, {
			timeout: 60000,
		});
		assert.strictEqual(
			await page2.$eval("#nopersist", (el) => el.checked),
			true,
			"?nopersist=1 must enable no-persistence",
		);
		assert.strictEqual(
			await page2.$eval("#share-hash", (el) => el.disabled),
			true,
			"Share must be disabled in no-persistence mode",
		);
		const before = await page2.evaluate(() => Object.keys(localStorage).length);
		await page2.fill("#source", "port = 8080\n");
		await page2.click("#eval");
		await page2.waitForFunction(
			() => document.getElementById("value").textContent.includes("8080"),
			{ timeout: 30000 },
		);
		assert.strictEqual(
			await page2.evaluate(() => location.hash),
			"",
			"no-persistence evaluate must not write the hash",
		);
		assert.strictEqual(
			await page2.evaluate(() => Object.keys(localStorage).length),
			before,
			"no-persistence evaluate must not add cache entries",
		);

		// A shared URL loads and announces itself.
		const page3 = await browser.newPage();
		await page3.goto(sharedUrl, { waitUntil: "load" });
		await page3.waitForFunction(() => window.ActiveAPI !== undefined, {
			timeout: 60000,
		});
		await page3.waitForFunction(
			() => document.getElementById("source").value.includes("8080"),
			{ timeout: 60000 },
		);
		const notice = await page3.$eval("#sharelink", (el) => el.textContent);
		assert.ok(
			notice.includes("Loaded from a shared URL"),
			`a shared URL must be announced: ${notice}`,
		);

		console.log("playground-browser-ok");
	} finally {
		await browser.close();
		server.close();
	}
})().catch((error) => {
	console.error("playground-browser-FAILED", error);
	process.exit(1);
});
