// Editor smoke test (TOOLING EDITOR.006): activates the real extension
// against a stubbed VS Code API and asserts the contribution surface.
// No VS Code install and no node_modules needed; the language-client
// module is stubbed as well.
const assert = require("assert");
const path = require("path");
const Module = require("module");
const { execFileSync } = require("child_process");

const registered = [];
const commands = {};
const config = {};
let statusCreated = 0;
let webviews = 0;

const realChildProcess = require("child_process");

// Controllable CLI for the staleness tests. While disabled it delegates to
// the real execFile, so activation still drives the shipped CLI path.
const fakeExec = {
	enabled: false,
	deferred: false,
	held: [],
	version: 1,
	execFile(cmd, args, opts, cb) {
		if (!fakeExec.enabled) {
			return realChildProcess.execFile(cmd, args, opts, cb);
		}
		const from = args[args.indexOf("--from") + 1] || "";
		const kind = args[0] === "viz" ? args[1] : "mode";
		const nodes = (from.includes("doc-b") ? 20 : 10) + fakeExec.version;
		const payload =
			kind === "mode"
				? { mode: "config", capabilities: [] }
				: kind === "budget"
					? { usage: { nodes }, limits: { nodes: 100 } }
					: { sources: [] };
		const deliver = () => cb(null, JSON.stringify(payload), "");
		if (fakeExec.deferred) fakeExec.held.push(deliver);
		else setImmediate(deliver);
	},
};

const statusItem = {
	text: "",
	tooltip: "",
	command: "",
	show() {},
	hide() {},
};

const vscodeStub = {
	StatusBarAlignment: { Right: 2 },
	ViewColumn: { Beside: 2 },
	window: {
		createStatusBarItem() {
			statusCreated += 1;
			return statusItem;
		},
		createOutputChannel() {
			return { clear() {}, appendLine() {}, show() {} };
		},
		createWebviewPanel() {
			webviews += 1;
			return { webview: { html: "" } };
		},
		onDidChangeActiveTextEditor() {
			return { dispose() {} };
		},
		activeTextEditor: undefined,
		async showInputBox() {
			return undefined;
		},
		showInformationMessage() {},
		showErrorMessage() {},
		showWarningMessage() {},
	},
	workspace: {
		getConfiguration() {
			return {
				get: (key, fallback) => (key in config ? config[key] : fallback),
			};
		},
		getWorkspaceFolder() {
			return undefined;
		},
		onDidSaveTextDocument() {
			return { dispose() {} };
		},
		onDidChangeConfiguration() {
			return { dispose() {} };
		},
	},
	commands: {
		registerCommand(name, callback) {
			registered.push(name);
			commands[name] = callback;
			return { dispose() {} };
		},
	},
};

class LanguageClientStub {
	constructor() {}
	start() {}
	stop() {
		return Promise.resolve();
	}
}

const originalLoad = Module._load;
Module._load = function (request, parent, isMain) {
	if (request === "vscode") return vscodeStub;
	if (request === "child_process") {
		return { ...realChildProcess, execFile: fakeExec.execFile };
	}
	if (request === "vscode-languageclient/node") {
		return { LanguageClient: LanguageClientStub, TransportKind: { stdio: 1 } };
	}
	return originalLoad.call(this, request, parent, isMain);
};

const extension = require(path.join(__dirname, "..", "client", "extension.js"));
Module._load = originalLoad;

(async () => {
	// Put the built CLI on PATH so the status refresh drives the real
	// success path; a fake active editor makes the document resolvable.
	const fs = require("fs");
	const os = require("os");
	const fixture = path.join(os.tmpdir(), `active-editor-${process.pid}.active`);
	fs.writeFileSync(fixture, 'token = secret("hunter2-editor")\nport = 8080\n');
	const binDir = path.join(__dirname, "..", "..", "..", "target", "debug");
	if (fs.existsSync(binDir)) {
		process.env.PATH = `${binDir}${path.delimiter}${process.env.PATH ?? ""}`;
	}
	vscodeStub.window.activeTextEditor = {
		document: {
			languageId: "active",
			version: 1,
			uri: {
				scheme: "file",
				fsPath: fixture,
				toString() {
					return `file://${fixture}`;
				},
			},
		},
	};

	const context = { subscriptions: [], extensionPath: __dirname };
	extension.activate(context);
	assert.strictEqual(statusCreated, 1, "status bar created");
	for (const command of [
		"active.check",
		"active.inspect",
		"active.graph",
		"active.repair",
		"active.capability",
		"active.refreshStatus",
	]) {
		assert.ok(registered.includes(command), `missing command ${command}`);
	}
	// Let the async refresh settle; poll so a cold runner does not flake.
	for (let i = 0; i < 50; i += 1) {
		if (
			statusItem.text.includes("Active config") ||
			statusItem.text.includes("Active data")
		) {
			break;
		}
		await new Promise((resolve) => setTimeout(resolve, 100));
	}
	assert.ok(
		statusItem.text.includes("Active config") ||
			statusItem.text.includes("Active data"),
		`status refresh must drive the real CLI path, got: ${statusItem.text}`,
	);

	// Staleness: the document can change while the three CLI calls run.
	// A refresh that completes after a newer one (or after a switch) must
	// not paint the bar.
	fakeExec.enabled = true;
	fakeExec.deferred = true;
	fakeExec.version = 1;
	const makeDoc = (name) => ({
		languageId: "active",
		version: 1,
		uri: {
			scheme: "file",
			fsPath: path.join(os.tmpdir(), name),
			toString() {
				return `file:///${name}`;
			},
		},
	});
	const docA = makeDoc("active-doc-a.active");
	const docB = makeDoc("active-doc-b.active");

	vscodeStub.window.activeTextEditor = { document: docA };
	const switchOld = commands["active.refreshStatus"]();
	vscodeStub.window.activeTextEditor = { document: docB };
	const switchNew = commands["active.refreshStatus"]();
	assert.strictEqual(fakeExec.held.length, 6, "three CLI calls per refresh");
	for (const deliver of fakeExec.held.splice(3, 3)) deliver();
	await new Promise((resolve) => setImmediate(resolve));
	for (const deliver of fakeExec.held.splice(0, 3)) deliver();
	await Promise.all([switchOld, switchNew]);
	assert.ok(
		statusItem.tooltip.includes("21/100"),
		`the switched-to document must own the bar: ${statusItem.tooltip}`,
	);
	assert.ok(
		!statusItem.tooltip.includes("11/100"),
		`the stale document's result must be discarded: ${statusItem.tooltip}`,
	);

	// Same document, edited during the refresh: the newer version wins.
	vscodeStub.window.activeTextEditor = { document: docA };
	docA.version = 2;
	fakeExec.version = 2;
	const editOld = commands["active.refreshStatus"]();
	docA.version = 3;
	fakeExec.version = 3;
	const editNew = commands["active.refreshStatus"]();
	for (const deliver of fakeExec.held.splice(3, 3)) deliver();
	await new Promise((resolve) => setImmediate(resolve));
	for (const deliver of fakeExec.held.splice(0, 3)) deliver();
	await Promise.all([editOld, editNew]);
	assert.ok(
		statusItem.tooltip.includes("13/100"),
		`the edited document's newer version must own the bar: ${statusItem.tooltip}`,
	);
	assert.ok(
		!statusItem.tooltip.includes("12/100"),
		`the pre-edit result must be discarded: ${statusItem.tooltip}`,
	);
	fakeExec.enabled = false;
	fakeExec.deferred = false;
	vscodeStub.window.activeTextEditor = { document: docB };

	// SOLID-087: a missing CLI names the setting and the install command
	// instead of failing with a bare ENOENT.
	config["cli.path"] = path.join(os.tmpdir(), "active-definitely-missing");
	await commands["active.refreshStatus"]();
	assert.ok(
		statusItem.tooltip.includes("active.cli.path") &&
			statusItem.tooltip.includes("active-cli"),
		`a missing CLI must name the setting and install: ${statusItem.tooltip}`,
	);
	delete config["cli.path"];

	// Redaction at the editor boundary: the same CLI the extension calls
	// must not print a raw secret for an inspect/graph request.
	const exe = path.join(
		binDir,
		process.platform === "win32" ? "active.exe" : "active",
	);
	if (fs.existsSync(exe)) {
		const out = execFileSync(
			exe,
			["inspect", "--from", fixture, "--path", "token"],
			{
				encoding: "utf8",
			},
		);
		assert.ok(out.includes("***SECRET***"), "inspect redacts");
		assert.ok(
			!out.includes("hunter2"),
			"raw secret leaked to the editor surface",
		);
	} else {
		console.log("SMOKE: CLI absent, skipped redaction probe");
	}
	fs.unlinkSync(fixture);

	await extension.deactivate();
	console.log(
		`EDITOR-SMOKE: OK (${registered.length} commands, ${webviews} webviews)`,
	);
})().catch((error) => {
	console.error("EDITOR-SMOKE: FAILED", error);
	process.exit(1);
});
