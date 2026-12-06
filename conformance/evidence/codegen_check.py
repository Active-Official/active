"""Verification step 3: codegen artifacts + ecosystem validators.

Self-contained and repo-relative: writes the fixture schema and all
artifacts under a fresh system-temp directory (never scratch, never
hardcoded machine paths), generates every target twice (byte-stability
= determinism proof), and runs each artifact through its ecosystem
validator. Exit nonzero on any failure; prints CODEGEN: lines plus
CODEGEN: ALL PASS on success.

Prerequisites (CI installs them): cargo, node, npm, go, python with the
jsonschema package. npm installs typescript+zod into the temp dir.
"""

import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

if sys.flags.optimize:
    # The checks below are plain asserts: running under `python -O`
    # would silently strip the entire gate.
    raise SystemExit("refusing to run under python -O: asserts enforce the gate")

ROOT = Path(__file__).resolve().parents[2]
WORK = Path(tempfile.mkdtemp(prefix="active-codegen-"))

import atexit as _atexit

_atexit.register(lambda: shutil.rmtree(WORK, ignore_errors=True))

FIXTURE = """\
schema = {
  closed = true,
  base_url = String(format = "uri"),
  version = String(format = "semver"),
  color = Enum("red", "green"),
  port = Int(min = 1, max = 65535),
  host = String(min_len = 1, default = "localhost"),
  server = Table { host = String },
}
"""

results = []


def run(argv, cwd=ROOT, timeout=300):
    return subprocess.run(
        argv, cwd=cwd, capture_output=True, text=True, timeout=timeout
    )


def gen_from(source_path, target, out_path, extra_args=()):
    first = run(
        [
            "cargo",
            "run",
            "-q",
            "-p",
            "active-cli",
            "--",
            "generate",
            "--from",
            str(source_path),
            "--to",
            target,
            *extra_args,
        ]
    )
    assert first.returncode == 0, f"generate {target} failed:\n{first.stderr[-2000:]}"
    second = run(
        [
            "cargo",
            "run",
            "-q",
            "-p",
            "active-cli",
            "--",
            "generate",
            "--from",
            str(source_path),
            "--to",
            target,
            *extra_args,
        ]
    )
    assert second.returncode == 0, f"generate {target} rerun failed"
    assert first.stdout == second.stdout, f"generate {target} not byte-stable"
    # LF endings: gofmt rejects CRLF, and text-mode writes on
    # Windows would otherwise convert every newline.
    with open(out_path, "w", encoding="utf-8", newline="") as f:
        f.write(first.stdout)
    return first.stdout


def gen(target, out_path, extra_args=()):
    return gen_from(WORK / "val-schema.active", target, out_path, extra_args)


(WORK / "val-schema.active").write_text(FIXTURE, encoding="utf-8", newline="\n")

# 1. JSON Schema: artifact must itself be a valid Draft 2020-12 schema,
# and must accept the known-good doc while rejecting bad ones.
# Format gap (documented, not silent): the stock checker does not
# enforce `format` (uri/semver/uuid/email need optional extras), so
# format axes are declared here and proven at the zod runtime below
# plus the Active T003 vectors (0015-unknown-format). The core
# validator enforces enums, ranges, required, and types.
import jsonschema

schema_text = gen("jsonschema", WORK / "gen-val.json")
assert "codegen v" in schema_text, "version stamp missing"
schema = json.loads(schema_text)
jsonschema.Draft202012Validator.check_schema(schema)
props = schema["properties"]
assert props["base_url"].get("format") == "uri", props["base_url"]
assert props["version"].get("format") == "semver", props["version"]
assert props["port"].get("minimum") == 1 and props["port"].get("maximum") == 65535
assert props["color"].get("enum") == ["red", "green"], props["color"]
assert schema.get("required") and "host" not in schema["required"], schema.get(
    "required"
)
v = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
good = {
    "base_url": "https://api.example.com/v1",
    "version": "1.2.3",
    "color": "red",
    "port": 8080,
    "server": {"host": "db.internal"},
}
v.validate(good)
for bad in (
    dict(good, color="blue"),
    dict(good, port=0),
    {k: v_ for k, v_ in good.items() if k != "port"},
    dict(good, base_url=123),
):
    try:
        v.validate(bad)
    except jsonschema.ValidationError:
        pass
    else:
        raise SystemExit(f"FAIL: bad doc accepted: {bad}")
results.append("jsonschema: schema valid, good accepted, 4 bad rejected")
results.append(
    f"jsonschema: props={sorted(props.keys())} format={props['base_url'].get('format')} "
    "accepted_good=True rejected_bad=4 deterministic=True versioned=True"
)

# 2. TypeScript: interfaces + zod schemas must pass tsc --strict, and
# the zod schema must accept good / reject bad at runtime.
ts = gen("typescript", WORK / "gen-val.ts")
assert 'import { z } from "zod"' in ts, "zod import missing"
assert "export const ConfigSchema = z.object({" in ts, "root zod schema missing"
assert "ConfigServerSchema" in ts, "nested zod schema missing"
import sys as _sys

NPM = "npm.cmd" if _sys.platform == "win32" else "npm"
npm = run([NPM, "init", "-y"], cwd=WORK)
assert npm.returncode == 0, npm.stderr[-1000:]
npm = run(
    [NPM, "install", "--no-audit", "--no-fund", "typescript@5.9.2", "zod@3.25.76"],
    cwd=WORK,
)
assert npm.returncode == 0, f"npm install failed:\n{npm.stderr[-2000:]}"
tsc_js = WORK / "node_modules" / "typescript" / "lib" / "tsc.js"
assert tsc_js.is_file(), "typescript compiler missing after npm install"
p = run(
    [
        "node",
        str(tsc_js),
        "--noEmit",
        "--strict",
        "--target",
        "es2020",
        "--module",
        "commonjs",
        str(WORK / "gen-val.ts"),
    ]
)
assert p.returncode == 0, f"tsc failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
results.append("typescript: tsc --strict clean (exit 0, no output)")
p = run(
    [
        "node",
        str(tsc_js),
        "--target",
        "es2020",
        "--module",
        "commonjs",
        "--outDir",
        str(WORK / "tsout"),
        str(WORK / "gen-val.ts"),
    ]
)
assert p.returncode == 0, f"tsc emit failed:\n{p.stderr[-2000:]}"
(WORK / "zod-check.js").write_text(
    "const { ConfigSchema } = require('./tsout/gen-val.js');\n"
    "const good = { base_url: 'https://api.example.com/v1', version: '1.2.3',"
    " color: 'red', port: 8080, server: { host: 'db.internal' } };\n"
    "ConfigSchema.parse({ ...good, host: 'web-01' });\n"
    "for (const bad of [{ ...good, base_url: 'nope' }, { ...good, version: 'nope' },"
    " { ...good, color: 'blue' }, { ...good, port: 0 },"
    " { ...good, extra: 'closed tables reject unknown keys' }]) {\n"
    "  let threw = false;\n"
    "  try { ConfigSchema.parse(bad); } catch { threw = true; }\n"
    "  if (!threw) { console.error('FAIL: zod accepted ' + JSON.stringify(bad));"
    " process.exit(1); }\n"
    "}\n"
    "console.log('zod-ok');\n",
    encoding="utf-8",
)
p = run(["node", str(WORK / "zod-check.js")], cwd=WORK)
assert p.returncode == 0 and "zod-ok" in p.stdout, (
    f"zod runtime check failed:\n{p.stdout}\n{p.stderr}"
)
results.append("typescript: zod runtime accepts good, rejects 5 bad")
results.append(f"typescript: head: {ts.splitlines()[0][:100]} deterministic=True")

# SOLID-089: Duration exports as {"$active.duration":{"ms":N}}, never a
# bare number. The TypeScript contract (shared by Pulumi and CDK) must
# model and validate that wrapper.
dur_schema = WORK / "dur-schema.active"
dur_schema.write_text(
    "schema = { timeout = Duration(min = 1ms, max = 5m) }\ntimeout = 30s\n",
    encoding="utf-8",
    newline="\n",
)
dur_ts = gen_from(dur_schema, "typescript", WORK / "dur-val.ts")
assert 'timeout: { "$active.duration": { ms: number } };' in dur_ts, dur_ts
assert (
    'z.object({ "$active.duration": z.object({ ms: z.number().int().min(1).max(300000) }) })'
    in dur_ts
), dur_ts
p = run(
    [
        "node",
        str(tsc_js),
        "--target",
        "es2020",
        "--module",
        "commonjs",
        "--outDir",
        str(WORK / "durout"),
        str(WORK / "dur-val.ts"),
    ]
)
assert p.returncode == 0, f"duration tsc emit failed:\n{p.stderr[-2000:]}"
(WORK / "dur-check.js").write_text(
    "const { ConfigSchema } = require('./durout/dur-val.js');\n"
    "ConfigSchema.parse({ timeout: { '$active.duration': { ms: 30000 } } });\n"
    "for (const bad of [{ timeout: 30000 },"
    " { timeout: { '$active.duration': { ms: 1.5 } } },"
    " { timeout: { '$active.duration': { ms: 600000 } } }]) {\n"
    "  let threw = false;\n"
    "  try { ConfigSchema.parse(bad); } catch { threw = true; }\n"
    "  if (!threw) { console.error('FAIL: duration zod accepted ' + JSON.stringify(bad));"
    " process.exit(1); }\n"
    "}\n"
    "console.log('duration-zod-ok');\n",
    encoding="utf-8",
)
p = run(["node", str(WORK / "dur-check.js")], cwd=WORK)
assert p.returncode == 0 and "duration-zod-ok" in p.stdout, (
    f"duration zod check failed:\n{p.stdout}\n{p.stderr}"
)
results.append(
    "typescript: Duration wrapper accepted; plain number, fractional ms, "
    "and out-of-range ms rejected"
)

# SOLID-094: zod enforces the requires biconditional (present iff the
# trigger is enabled), not merely optionality.
req_schema = WORK / "req-schema.active"
req_schema.write_text(
    'schema = { mode = Bool, cert = String(requires = "mode") }\n'
    'mode = true\ncert = "c"\n',
    encoding="utf-8",
    newline="\n",
)
req_ts = gen_from(req_schema, "typescript", WORK / "req-val.ts")
assert ".superRefine((value, ctx) => {" in req_ts, req_ts
p = run(
    [
        "node",
        str(tsc_js),
        "--target",
        "es2020",
        "--module",
        "commonjs",
        "--outDir",
        str(WORK / "reqout"),
        str(WORK / "req-val.ts"),
    ]
)
assert p.returncode == 0, f"requires tsc emit failed:\n{p.stderr[-2000:]}"
(WORK / "req-check.js").write_text(
    "const { ConfigSchema } = require('./reqout/req-val.js');\n"
    "ConfigSchema.parse({ mode: true, cert: 'c' });\n"
    "ConfigSchema.parse({ mode: false });\n"
    "for (const bad of [{ mode: false, cert: 'c' }, { mode: true }]) {\n"
    "  let threw = false;\n"
    "  try { ConfigSchema.parse(bad); } catch { threw = true; }\n"
    "  if (!threw) { console.error('FAIL: requires zod accepted ' + JSON.stringify(bad));"
    " process.exit(1); }\n"
    "}\n"
    "console.log('requires-zod-ok');\n",
    encoding="utf-8",
)
p = run(["node", str(WORK / "req-check.js")], cwd=WORK)
assert p.returncode == 0 and "requires-zod-ok" in p.stdout, (
    f"requires zod check failed:\n{p.stdout}\n{p.stderr}"
)
results.append(
    "typescript: requires biconditional enforced (present-when-disabled and "
    "missing-when-enabled rejected)"
)

# 3. Go: must pass gofmt + go vet inside a scratch module, and carry
# validation tags for the constrained fields.
go_src = gen("go", WORK / "gen-val.go.txt")
assert "codegen v" in go_src, "version stamp missing"
for probe in [
    'validate:"required,url"',
    'validate:"required,min=1,max=65535"',
    "oneof=red green",
    'json:"server" validate:"required"',
]:
    assert probe in go_src, f"go tag missing: {probe}"
gdir = WORK / "gomod"
gdir.mkdir()
(gdir / "go.mod").write_text(
    "module gencheck\n\ngo 1.21\n", encoding="utf-8", newline="\n"
)
shutil.copy(WORK / "gen-val.go.txt", gdir / "gen.go")
with open(gdir / "gen.go", encoding="utf-8", newline="") as f:
    _body = f.read().replace("\r\n", "\n")
with open(gdir / "gen.go", "w", encoding="utf-8", newline="") as f:
    f.write("package gencheck\n\n" + _body)
p = run(["gofmt", "-l", "."], cwd=gdir)
assert p.stdout.strip() == "", f"gofmt unformatted:\n{p.stdout}"
results.append("go: gofmt -l empty (no diff)")
p = run(["go", "vet", "./..."], cwd=gdir)
assert p.returncode == 0, f"go vet failed:\n{p.stderr[-2000:]}"
results.append(
    f"go: go vet exit 0 (stderr: {(p.stderr or '').strip()[:200] or 'empty'})"
)
# Real validator run (not just tag presence): the generated structs must
# accept the good doc and reject bad ones through go-playground/validator
# (pinned for supply-chain determinism). Known gaps, documented: semver
# and unknown formats have no validator rule (comment-only), and
# encoding/json ignores unknown keys, so closed-table extra-key
# rejection lives in Active/JSON Schema/zod, not here.
p = run(["go", "get", "github.com/go-playground/validator/v10@v10.22.1"], cwd=gdir)
assert p.returncode == 0, f"go get validator failed:\n{p.stderr[-2000:]}"
(gdir / "validate_test.go").write_text(
    'package gencheck\n\nimport (\n\t"encoding/json"\n\t"testing"\n\n'
    '\t"github.com/go-playground/validator/v10"\n)\n\n'
    'var goodJSON = `{"base_url":"https://api.example.com/v1","version":"1.2.3",'
    '"color":"red","port":8080,"host":"web-01","server":{"host":"db.internal"}}`\n\n'
    "func TestValidate(t *testing.T) {\n"
    "\tv := validator.New(validator.WithRequiredStructEnabled())\n"
    "\tvar good Config\n"
    "\tif err := json.Unmarshal([]byte(goodJSON), &good); err != nil { t.Fatal(err) }\n"
    '\tif err := v.Struct(good); err != nil { t.Fatalf("good rejected: %v", err) }\n'
    "\tbads := []string{\n"
    '\t\t`{"base_url":"not a uri","version":"1.2.3","color":"red","port":8080,'
    '"server":{"host":"h"}}`,\n'
    '\t\t`{"base_url":"https://x","version":"1.2.3","color":"blue","port":8080,'
    '"server":{"host":"h"}}`,\n'
    '\t\t`{"base_url":"https://x","version":"1.2.3","color":"red","port":0,'
    '"server":{"host":"h"}}`,\n'
    '\t\t`{"base_url":"https://x","version":"1.2.3","color":"red",'
    '"server":{"host":"h"}}`,\n'
    "\t}\n"
    "\tfor _, b := range bads {\n"
    "\t\tvar c Config\n"
    "\t\tif err := json.Unmarshal([]byte(b), &c); err != nil { t.Fatal(err) }\n"
    '\t\tif err := v.Struct(c); err == nil { t.Fatalf("bad accepted: %s", b) }\n'
    "\t}\n}\n",
    encoding="utf-8",
)
p = run(["go", "test", "./..."], cwd=gdir)
assert p.returncode == 0, (
    f"go validator test failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
)
results.append("go: validator accepts good, rejects 4 bad (url/oneof/min/required)")
results.append(f"go: head: {go_src.splitlines()[0][:100]} tags=True deterministic=True")

# 4. Python: must compile and import; generated names must exist with
# the new-schema metadata preserved as comments.
py_src = gen("python", WORK / "genval.py")
assert "codegen v" in py_src.splitlines()[0], "version stamp missing"
assert "# format: uri" in py_src and "# format: semver" in py_src, (
    "format comments missing"
)
compile(py_src, "genval.py", "exec")
sys.path.insert(0, str(WORK))
import genval

assert hasattr(genval, "Config"), dir(genval)
assert "base_url" in genval.Config.__annotations__, genval.Config.__annotations__
assert "version" in genval.Config.__annotations__
# Structural equivalence: the color Literal must carry exactly the
# schema's enum members (TypedDicts have no runtime validation, so the
# annotation itself is the contract).
from typing import get_args as _get_args

assert set(_get_args(genval.Config.__annotations__["color"])) == {"red", "green"}
results.append(
    f"python: compiles, imports, Config present "
    f"(fields: {sorted(genval.Config.__annotations__)[:6]}) deterministic=True"
)

# 5. Blob wire-wrapper parity (spec/blob.md §5): every target's Blob
# type must decode the ACTUAL evaluation output. The evaluated document
# is the oracle, so a generated type that models the inner object only
# fails here even though it looks right in isolation.
BLOB_DOC = (
    'schema = { logo = Blob(media_type = "image/png") }\n'
    'logo = blob("image/png", "pngdata")\n'
)
blob_path = WORK / "blob-doc.active"
blob_path.write_text(BLOB_DOC, encoding="utf-8", newline="\n")
p = run(["cargo", "run", "-q", "-p", "active-cli", "--", "eval", str(blob_path)])
assert p.returncode == 0, f"eval blob doc failed:\n{p.stderr[-2000:]}"
blob_doc = json.loads(p.stdout)
blob_inner = blob_doc["logo"]["$active.blob"]
assert blob_inner["size"] == 7, blob_doc
assert blob_inner["media_type"] == "image/png", blob_doc
blob_json = json.dumps(blob_doc)

blob_schema = json.loads(gen_from(blob_path, "jsonschema", WORK / "gen-blob.json"))
jsonschema.Draft202012Validator(blob_schema).validate(blob_doc)
# The schema must model the wrapper, not merely accept everything:
# the inner identity without `$active.blob` and a wrapper missing a
# required key are both rejected.
blob_validator = jsonschema.Draft202012Validator(blob_schema)
inner_only = {
    "logo": {
        "hash": blob_inner["hash"],
        "size": blob_inner["size"],
        "media_type": blob_inner["media_type"],
        "tainted": blob_inner["tainted"],
    }
}
for bad in (
    inner_only,
    {"logo": {"$active.blob": {"hash": blob_inner["hash"], "size": 7}}},
    {"logo": {"$active.blob": dict(blob_inner, extra="no")}},
):
    try:
        blob_validator.validate(bad)
    except jsonschema.ValidationError:
        pass
    else:
        raise SystemExit(f"FAIL: blob schema accepted a non-wrapper shape: {bad}")

blob_openapi = json.loads(
    gen_from(blob_path, "openapi", WORK / "gen-blob-openapi.json")
)
openapi_logo = blob_openapi["components"]["schemas"]["Config"]["properties"]["logo"]
assert "$active.blob" in openapi_logo.get("properties", {}), openapi_logo

ts_blob = gen_from(blob_path, "typescript", WORK / "gen-blob.ts")
assert "export interface Config" in ts_blob, ts_blob
(WORK / "blob-type-check.ts").write_text(
    'import type { Config } from "./gen-blob";\n'
    f"const doc: Config = {blob_json};\n"
    'console.log(doc.logo["$active.blob"].size);\n',
    encoding="utf-8",
    newline="\n",
)
p = run(
    [
        "node",
        str(tsc_js),
        "--noEmit",
        "--strict",
        "--target",
        "es2020",
        "--module",
        "commonjs",
        "--moduleResolution",
        "node",
        str(WORK / "blob-type-check.ts"),
    ]
)
assert p.returncode == 0, (
    f"blob tsc parity failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
)

gblob = WORK / "gblob"
gblob.mkdir()
(gblob / "go.mod").write_text(
    "module genblob\n\ngo 1.21\n", encoding="utf-8", newline="\n"
)
go_blob = gen_from(blob_path, "go", WORK / "gen-blob.go.txt")
(gblob / "gen.go").write_text(
    "package genblob\n\n" + go_blob.replace("\r\n", "\n"),
    encoding="utf-8",
    newline="\n",
)
(gblob / "decode_test.go").write_text(
    "package genblob\n\n"
    'import (\n\t"encoding/json"\n\t"testing"\n)\n\n'
    f"const blobJSON = `{blob_json}`\n\n"
    "func TestDecodeEvaluatedBlob(t *testing.T) {\n"
    "\tvar c Config\n"
    "\tif err := json.Unmarshal([]byte(blobJSON), &c); err != nil { t.Fatal(err) }\n"
    '\tif c.Logo.ActiveBlobValue.Size != 7 { t.Fatalf("size: %+v", c.Logo) }\n'
    '\tif c.Logo.ActiveBlobValue.MediaType != "image/png" { t.Fatalf("media: %+v", c.Logo) }\n'
    '\tif len(c.Logo.ActiveBlobValue.Hash) == 0 { t.Fatalf("hash: %+v", c.Logo) }\n'
    "}\n",
    encoding="utf-8",
    newline="\n",
)
p = run(["go", "test", "./..."], cwd=gblob)
assert p.returncode == 0, (
    f"go blob decode failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
)

rblob = WORK / "rblob"
# Cargo's integration-test discovery needs `tests/` at the crate root;
# a `src/tests/` module is never compiled, which made an earlier gate
# run 0 tests.
(rblob / "tests").mkdir(parents=True)
(rblob / "src").mkdir(parents=True, exist_ok=True)
(rblob / "Cargo.toml").write_text(
    '[package]\nname = "genblob"\nversion = "0.0.0"\nedition = "2021"\n\n'
    '[dependencies]\nserde = { version = "1", features = ["derive"] }\n'
    'serde_json = "1"\n',
    encoding="utf-8",
    newline="\n",
)
rs_blob = gen_from(blob_path, "rust", WORK / "gen-blob.rs")
(rblob / "src" / "lib.rs").write_text(
    rs_blob.replace("\r\n", "\n"), encoding="utf-8", newline="\n"
)
(rblob / "tests" / "decode.rs").write_text(
    "#[test]\n"
    "fn decodes_evaluated_blob_document() {\n"
    f'    const BLOB: &str = r#"{blob_json}"#;\n'
    '    let doc: genblob::Config = serde_json::from_str(BLOB).expect("decode");\n'
    "    assert_eq!(doc.logo.active_blob.size, 7);\n"
    '    assert_eq!(doc.logo.active_blob.media_type, "image/png");\n'
    '    assert!(doc.logo.active_blob.hash.starts_with("blake3:"));\n'
    "}\n",
    encoding="utf-8",
    newline="\n",
)
p = run(["cargo", "test", "--quiet", "--test", "decode"], cwd=rblob, timeout=600)
assert p.returncode == 0, (
    f"rust blob decode failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
)
assert "1 passed" in p.stdout, f"rust decode test did not run:\n{p.stdout[-2000:]}"

py_blob = gen_from(blob_path, "python", WORK / "gen_blob_types.py")
import importlib.util as _importlib_util

_spec = _importlib_util.spec_from_file_location(
    "gen_blob_types", WORK / "gen_blob_types.py"
)
assert _spec is not None and _spec.loader is not None, (
    "import spec for generated module"
)
_mod = _importlib_util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
assert set(_mod.ActiveBlob.__annotations__) == set(blob_doc["logo"]), (
    _mod.ActiveBlob.__annotations__
)
assert _mod.ActiveBlob.__annotations__["$active.blob"] is _mod.ActiveBlobValue
assert set(blob_inner) <= set(_mod.ActiveBlobValue.__annotations__)
assert set(_mod.ActiveBlobValue.__annotations__) - set(blob_inner) == {"payload_b64"}
results.append(
    "blob: evaluated document decodes in jsonschema/ts/go/rust/python (wire wrapper)"
)


# ---------------------------------------------------------------
# L-P18: Pulumi / Terraform / CDK targets
# ---------------------------------------------------------------
import os as _os

IAC_SCHEMA = """\
schema = {
  host = String(default = "localhost", description = "bind \\${host} and %{ if }"),
  port = Int(min = 1, max = 65535, default = 8080),
  ratio = Float(min = 0.0, max = 1.0, default = 0.5),
  tls = Bool(default = false),
  timeout = Duration(min = 1ms, max = 5m, default = 30s),
  limit = Bytes(min = 1KiB, max = 2MiB, default = 1MiB),
  color = Enum("red", "green", default = "red"),
  email = String(format = "email", default = "a@b.c"),
  code = String(pattern = "^[a-z]+$", min_len = 2, max_len = 8, default = "ab"),
  tags = Array<String>,
  token = Secret,
  note = Null,
  anything = Any(default = null),
  empty = Table,
  closed_empty = Table { closed = true },
  meta = Any(default = { flag = true }),
}
"""
(WORK / "iac-schema.active").write_text(IAC_SCHEMA, encoding="utf-8", newline="\n")

tf_text = gen_from(WORK / "iac-schema.active", "terraform", WORK / "variables.tf")
for probe in [
    'variable "port" {',
    "type     = number",
    "floor(var.port) == var.port",
    "var.port >= 1",
    "var.port <= 65535",
    'contains(["red", "green"], var.color)',
    'can(regex("^[A-Za-z0-9._%+-]+@',
    "default  = 30000",
    "sensitive = true",
    "length(var.closed_empty) == 0",
    "a canonical millisecond magnitude must be a whole number",
    # HCL template sequences in authored prose are doubled, not executed.
    'description = "bind $${host} and %%{ if }"',
]:
    assert probe in tf_text, f"terraform artifact missing {probe!r}"

# A structured table is refused: Terraform object conversion discards
# attributes outside the type, so the binding would silently drop keys.
(WORK / "iac-table.active").write_text(
    'schema = { server = Table { host = String } }\nserver = { host = "h" }\n',
    encoding="utf-8",
    newline="\n",
)
refused = run(
    [
        "cargo",
        "run",
        "-q",
        "-p",
        "active-cli",
        "--",
        "generate",
        "--from",
        str(WORK / "iac-table.active"),
        "--to",
        "terraform",
    ]
)
assert refused.returncode != 0, "structured table must be refused"
assert "structured table" in (refused.stderr + refused.stdout), refused.stderr[-1000:]


def expect_terraform_refusal(name, source, needle):
    path = WORK / name
    path.write_text(source, encoding="utf-8", newline="\n")
    result = run(
        [
            "cargo",
            "run",
            "-q",
            "-p",
            "active-cli",
            "--",
            "generate",
            "--from",
            str(path),
            "--to",
            "terraform",
        ]
    )
    assert result.returncode != 0, f"{name}: expected a refusal"
    assert needle in (result.stderr + result.stdout), (
        f"{name}: {needle!r} not in {result.stderr[-1000:]}"
    )


# Round-1 fixes are pinned at the supply-chain layer too: a regression in
# a material/computed refusal must fail this gate, not only the unit tests.
expect_terraform_refusal(
    "iac-material.active",
    'schema = { s = Secret, c = Enum("red", "hunter2") }\n'
    's = secret("hunter2")\nc = "red"\n',
    "material enum member",
)
expect_terraform_refusal(
    "iac-material-pattern.active",
    'schema = { s = Secret, p = String(pattern = "hunter2") }\n'
    's = secret("hunter2")\np = "x"\n',
    "material pattern",
)
expect_terraform_refusal(
    "iac-dynamic-bound.active",
    "schema = { port = Int(max = env.MAX_PORT) }\nport = 1\n",
    "computed maximum bound",
)
# The full refusal surface is pinned here, not only in the unit tests: a
# regression in any target-specific refusal must fail this gate.
for name, source, needle in [
    (
        "iac-material-format.active",
        'schema = { s = Secret, f = String(format = "email") }\n'
        's = secret("email")\nf = "a@b.c"\n',
        "material format",
    ),
    (
        "iac-material-default.active",
        'schema = { s = Secret, d = String(default = "hunter2") }\n'
        's = secret("hunter2")\nd = "x"\n',
        "material default",
    ),
    (
        "iac-computed-default.active",
        "schema = { p = Int(default = env.P) }\np = 1\n",
        "computed default",
    ),
    (
        "iac-computed-pattern.active",
        'schema = { p = String(pattern = env.P) }\np = "x"\n',
        "computed pattern",
    ),
    (
        "iac-computed-format.active",
        'schema = { p = String(format = env.F) }\np = "x"\n',
        "computed format",
    ),
    (
        "iac-computed-minlen.active",
        'schema = { p = String(min_len = env.M) }\np = "x"\n',
        "computed minimum length",
    ),
    (
        "iac-computed-maxlen.active",
        'schema = { p = String(max_len = env.M) }\np = "x"\n',
        "computed maximum length",
    ),
    (
        "iac-blob.active",
        'schema = { b = Blob }\nb = blob("text/plain", "x")\n',
        "Blob",
    ),
    (
        "iac-oneof.active",
        "schema = { v = OneOf(Int, String) }\nv = 1\n",
        "OneOf",
    ),
    (
        "iac-requires.active",
        'schema = { t = Bool, c = String(requires = "t") }\nt = true\nc = "x"\n',
        "requires",
    ),
    (
        "iac-array-nested.active",
        "schema = { xs = Array<Array<Int>> }\nxs = []\n",
        "nested array",
    ),
    (
        "iac-array-blob.active",
        "schema = { xs = Array<Blob> }\nxs = []\n",
        "array of Blobs",
    ),
    (
        "iac-array-oneof.active",
        "schema = { xs = Array<OneOf(Int, String)> }\nxs = []\n",
        "array of unions",
    ),
    (
        "iac-unknown-format.active",
        'schema = { p = String(format = "date") }\np = "2026-01-01"\n',
        "unknown format",
    ),
]:
    expect_terraform_refusal(name, source, needle)

# Deprecated prose is redacted, not refused.
(WORK / "iac-deprecated.active").write_text(
    'schema = { s = Secret, old = String(deprecated = "hunter2") }\n'
    's = secret("hunter2")\nold = "x"\n',
    encoding="utf-8",
    newline="\n",
)
deprecated_tf = gen_from(
    WORK / "iac-deprecated.active", "terraform", WORK / "variables-deprecated.tf"
)
assert "hunter2" not in deprecated_tf, deprecated_tf[-500:]
assert "***SECRET***" in deprecated_tf, deprecated_tf[-500:]

# An array of empty closed tables validates every element's emptiness.
(WORK / "iac-array-closed.active").write_text(
    "schema = { xs = Array<Table { closed = true }> }\nxs = []\n",
    encoding="utf-8",
    newline="\n",
)
array_tf = gen_from(
    WORK / "iac-array-closed.active", "terraform", WORK / "variables-array.tf"
)
assert "alltrue([for v in var.xs : length(v) == 0])" in array_tf, array_tf

pulumi_ts = gen_from(WORK / "iac-schema.active", "pulumi", WORK / "gen-pulumi.ts")
cdk_ts = gen_from(WORK / "iac-schema.active", "cdk", WORK / "gen-cdk.ts")
assert "readPulumiConfig" in pulumi_ts and 'getObject("active")' in pulumi_ts
assert "readCdkContext" in cdk_ts and 'tryGetContext("active")' in cdk_ts
# Active's exact format regex, not zod's narrower .email()/.url().
assert ".email()" not in pulumi_ts and ".url()" not in pulumi_ts
assert "new RegExp" in pulumi_ts

iac_out = WORK / "iacout"
p = run(
    [
        "node",
        str(tsc_js),
        "--noEmit",
        "--strict",
        "--target",
        "es2020",
        "--module",
        "commonjs",
        str(WORK / "gen-pulumi.ts"),
        str(WORK / "gen-cdk.ts"),
    ],
    cwd=WORK,
)
assert p.returncode == 0, f"iac tsc failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
p = run(
    [
        "node",
        str(tsc_js),
        "--target",
        "es2020",
        "--module",
        "commonjs",
        "--outDir",
        str(iac_out),
        str(WORK / "gen-pulumi.ts"),
        str(WORK / "gen-cdk.ts"),
    ],
    cwd=WORK,
)
assert p.returncode == 0, (
    f"iac tsc emit failed ({p.returncode}):\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
)
(WORK / "iac-check.js").write_text(
    "const { readPulumiConfig } = require('./iacout/gen-pulumi.js');\n"
    "const { readCdkContext } = require('./iacout/gen-cdk.js');\n"
    "const good = { tags: [], token: 'x', empty: {}, closed_empty: {}, email: 'a@b.c' };\n"
    "readPulumiConfig({ getObject: () => good });\n"
    "readCdkContext({ tryGetContext: () => good });\n"
    "for (const bad of [{ ...good, port: 0 }, { ...good, color: 'blue' },\n"
    "  { ...good, email: 'nope' }, { ...good, code: 'AB' },\n"
    "  { ...good, closed_empty: { x: 1 } }, { ...good, timeout: 1.5 },\n"
    "  { ...good, note: 1 }]) {\n"
    "  let threw = false;\n"
    "  try { readPulumiConfig({ getObject: () => bad }); } catch { threw = true; }\n"
    "  if (!threw) { console.error('pulumi accepted', bad); process.exit(1); }\n"
    "  threw = false;\n"
    "  try { readCdkContext({ tryGetContext: () => bad }); } catch { threw = true; }\n"
    "  if (!threw) { console.error('cdk accepted', bad); process.exit(1); }\n"
    "}\n"
    "console.log('iac bindings ok');\n",
    encoding="utf-8",
    newline="\n",
)
p = run(["node", str(WORK / "iac-check.js")], cwd=WORK)
assert p.returncode == 0, (
    f"iac binding runtime failed:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
)
assert "iac bindings ok" in p.stdout, p.stdout

tf = _os.environ.get("TERRAFORM") or shutil.which("terraform")
if tf:
    ver = run([tf, "version", "-json"], cwd=ROOT)
    assert ver.returncode == 0, f"terraform version failed:\n{ver.stderr[-1000:]}"
    version = json.loads(ver.stdout)["terraform_version"]
    assert version == "1.9.8", (
        f"terraform {version}: the IaC gate is pinned to 1.9.8 (the object-"
        "conversion semantics the structured-table refusal is based on)"
    )
    tfd = WORK / "tfmod"
    tfd.mkdir()
    (tfd / "variables.tf").write_text(
        tf_text.replace("\r\n", "\n"), encoding="utf-8", newline="\n"
    )
    p = run([tf, "fmt", "-check", "-diff"], cwd=tfd)
    assert p.returncode == 0, f"terraform fmt:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
    p = run([tf, "init", "-backend=false", "-input=false"], cwd=tfd, timeout=300)
    assert p.returncode == 0, f"terraform init:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
    p = run([tf, "validate", "-no-color"], cwd=tfd)
    assert p.returncode == 0, (
        f"terraform validate:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
    )
    # The array-of-empty-closed-tables artifact is valid HCL too.
    arrd = WORK / "tfarray"
    arrd.mkdir()
    (arrd / "variables.tf").write_text(
        array_tf.replace("\r\n", "\n"), encoding="utf-8", newline="\n"
    )
    p = run([tf, "fmt", "-check", "-diff"], cwd=arrd)
    assert p.returncode == 0, f"terraform array fmt:\n{p.stdout[-2000:]}"
    p = run([tf, "init", "-backend=false", "-input=false"], cwd=arrd, timeout=300)
    assert p.returncode == 0, f"terraform array init:\n{p.stderr[-2000:]}"
    p = run([tf, "validate", "-no-color"], cwd=arrd)
    assert p.returncode == 0, f"terraform array validate:\n{p.stderr[-2000:]}"
    common = [
        "-var",
        "port=8080",
        "-var",
        "color=red",
        "-var",
        "email=a@b.c",
        "-var",
        "code=ab",
        "-var",
        "timeout=1",
        "-var",
        "limit=1024",
        "-var",
        "token=x",
        "-var",
        "tags=[]",
        "-var",
        "empty={}",
        "-var",
        "closed_empty={}",
    ]
    p = run([tf, "plan", "-no-color", "-input=false", *common], cwd=tfd)
    assert p.returncode == 0, (
        f"terraform good plan:\n{p.stdout[-2000:]}\n{p.stderr[-2000:]}"
    )
    for extra, needle in [
        ("port=0", "below the schema minimum"),
        ("port=70000", "above the schema maximum"),
        ("color=blue", "not a member of the schema enum"),
        ("email=nope", "does not match the schema format"),
        ("code=AB", "does not match the schema pattern"),
        ("timeout=1.5", "must be a whole number"),
        ("closed_empty={x=1}", "closed table has no keys"),
    ]:
        bad = list(common) + ["-var", extra]
        p = run([tf, "plan", "-no-color", "-input=false", *bad], cwd=tfd)
        assert p.returncode != 0, f"terraform accepted {extra}"
        assert needle in (p.stdout + p.stderr), (
            f"{extra}: {p.stdout[-1000:]}{p.stderr[-1000:]}"
        )
    results.append("terraform: fmt/validate and plan-time validations pass")
else:
    # Fail closed by default: the IaC gate's whole point is exercising the
    # generated HCL with the real Terraform. The explicit opt-out exists
    # for documented structural-only runs and prints a visible SKIP.
    assert _os.environ.get("ACTIVE_ALLOW_NO_TERRAFORM") == "1", (
        "terraform not found: the IaC codegen gate requires it (L-P18). "
        "Set ACTIVE_ALLOW_NO_TERRAFORM=1 only for a documented "
        "structural-only run."
    )
    results.append(
        "terraform: SKIPPED by ACTIVE_ALLOW_NO_TERRAFORM (fmt/validate/plan not run)"
    )

results.append(
    "iac: pulumi/cdk bindings compile and validate; terraform variables generated"
)
print("\n".join("CODEGEN: " + r for r in results))
print("CODEGEN: ALL PASS")
