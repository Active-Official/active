# Spec → test matrix (test-supremacy goal)

Every `spec/*.md` chapter (all 47 files) is mapped below to the test targets
that pin it. `★` marks coverage added by this goal. `readiness-1.0.md` is a
meta record, so its row names the full gate instead of a test target. A new
chapter lands with its row in the same change. Oracles (`conformance.rs`
declaration pin, `governance.rs` advisory pin) are never edited to match
changes.

// markdownlint-disable MD013

| Spec chapter | Test targets |
|---|---|
| `specification.md` §1 values/grammar surface | `corpus.rs`, `dual_syntax.rs`, `unit_roundtrip.rs`, `ported.rs` (fmt fixed-point + determinism over ported docs) |
| `specification.md` §1.3 integer range (E023) | ★ `regressions.rs` (E023 error, saturation recovery, unary-minus boundary, clean MAX) |
| `specification.md` §3.3 saturating arithmetic | ★ `regressions.rs` (int saturation, MIN/-1, neg, byte/quantity saturation, huge durations) |
| `specification.md` interpolation (S004) | `interpolation.rs`, `secrets.rs`, `fuzz.rs::interpolation_never_panics`, `fuzz/corpus/interpolation/` seeds |
| `grammar.md` EBNF + §4.3 codes | `dual_syntax.rs`, `diagnostics_spans.rs`, `healing.rs`, `corpus.rs` (negative), ported rejection stages |
| `grammar.md` E023 row | ★ `regressions.rs` + `docs/diagnostics.md` catalog row |
| `dual-syntax.md` | `dual_syntax.rs`, `format_roundtrip.rs`, `ported.rs` (brace+indent round-trip) |
| `formatter.md` | `format_roundtrip.rs`, `redaction_paths.rs` (locator fidelity), `active-fmt/tests/cli.rs` |
| `linter.md` (L001–L004+) | `lint.rs` incl. ★ chained/nested-use guard for the flat scan |
| `index.md` (L-P42) | `active-core/src/secret.rs` index/visible unit tests, `index_conformance.rs` (three bundles, selected-profile case, manifest differential, charge), bench `value_path_index` |
| `query.md` (L-P58) | `active-core/src/query.rs` grammar/type-matrix/planner/memo unit tests, `query_conformance.rs` (seven bundles, differential, premise), `active-cli/tests/query_cli.rs` (0124, fresh CLI, invalid bundles) |
| `lineage.md` (L-P65) | `active-core/src/lineage.rs` unit tests, `lineage_conformance.rs`, `active-cli/tests/lineage_cli.rs`, `convert/explain.rs` (X008) |
| `simulation.md` (L-P61) | `active-core/src/simulate.rs` unit tests, `simulation_conformance.rs` (seven bundles + subcases + honesty proptest), `active-cli/tests/simulation_cli.rs`, `convert/explain.rs` (E060 guidance) |
| `row-types.md` (row semantics for closed tables) | `validation.rs` (T005 closed-table enforcement) |
| `validation.md` / schema (T-codes) | `validation.rs`, `schema.rs`, `secrets.rs` (T002/T003 bound silence) |
| `annotations.md` (@-codes, immutability) | `annotations.rs` (incl. immutable-patch rejection) |
| `converters.md` (W-codes, redaction) | `convert.rs` incl. ★ exponent emission + ★ excerpt withholding, `redaction_paths.rs`, `ported.rs` (all three importers) |
| `converters.md` generators | `generate.rs`, `docgen.rs` |
| `docgen.md` | `docgen.rs`, `redaction_paths.rs::docgen_all_formats_redact` |
| `graph.md` | `graph.rs` (name-only labels), `redaction.rs` (snapshot/impact/why), CLI graph goldens |
| `budgets.md` (X-codes) | `budgets.rs`, `incremental.rs` (count/depth/size) |
| `lsp.md` | `active-lsp/tests/lsp.rs`, `redaction.rs` (C-036 sweep) |
| `packaging.md` | `packaging.rs` (names track the rename), `governance.rs` |
| `performance.md` | `benches/eval.rs` (7 benches incl. ★ fmt/lint/convert hot paths), `incremental.rs` (10k contract, memo shape) |
| `reproducibility.md` / lockfiles | `lock.rs` (manifest shape, hash stability, transitive taint) |
| `secrets.md` / C-036 | `secrets.rs` (taint, equality, Debug/Serialize, diagnostics audit), `redaction_paths.rs`, `redaction.rs`, `proptest_invariants.rs::secrets_never_leak_into_exports` |
| `threat-model.md` | `docs/threat-model-coverage.md` (item → test/residual), `sign.rs`, CLI keygen/sign/verify round-trip + `0600` test |
| `conformance.md` | `conformance.rs`, `corpus.rs` (spec pairs), `ported.rs` |
| `crdt-overlays.md` (L-P33) | `overlay.rs` (shape, merge/apply, canonical renderer, conflict report), `sign.rs`, `crdt_cli.rs` (trust, identity, precedence, authorities, apply), `overlay_cmd.rs` (atomicity, replace-link writes), `crdt_conformance.rs` (bundles 0151-0155), `test_run.py` |
| `applied-state.md` (L-P17) | `state.rs` unit tests (format, canonical bytes, version boundary), `convert/json_value.rs`, `state_cmd.rs` unit tests (lock mapping, pure alias verdicts, E048 gate), `cli.rs` (18 named state tests), statecase bundles 0156-0160, `run.py` / `test_run.py` |
| `schema-library.md` | `schema_library.rs`, `tests/schemas_lib/` good/bad/bare/vendored |
| `readiness-1.0.md` | meta (C-090 record); exercised via the full gate, not unit-tested |
| diagnostics catalog (`docs/diagnostics.md`) | `diagnostics_spans.rs`, per-code tests above |
| `agent-interchange-profile.md` | `agent_interchange.rs` (shipped examples, handshake, redaction), `interop_vectors.rs` |
| `audit-trail.md` | `active-cli/tests/cli.rs` (`--audit-trail` success/failure/replay), `closed_tables.rs` (receipt `closed_tables`), `debug.rs` (replay) |
| `blob.md` | `blob.rs`, `blob_identity.rs` |
| `debug.md` | `debug.rs`, `trace_buffer.rs` |
| `effects.md` | `active-core/src/effects.rs` unit tests, `envelope_gate.rs`, `agent_interchange.rs` |
| `mode.md` | `mode.rs`, `agent_interchange.rs` |
| `observability.md` | `debug.rs` (trace), `trace_buffer.rs`, `viz.rs` |
| `partial-eval.md` | `partial.rs`, `demand_fallback.rs`, `requires_resolution.rs`, conformance 0075-0077 |
| `playground.md` | `playground_examples.rs`, `playground/test-snippets.js` (release wasm) |
| `propose-verify.md` | `active-cli/tests/cli.rs` (propose/generator authority and rounds), `lp62_vectors.rs` |
| `registry.md` | `active-core/src/registry.rs` unit tests, `sign.rs` |
| `repair.md` | `repair.rs`, `active-cli/tests/cli.rs` (repair plan/receipt) |
| `repair-ui.md` | `repair.rs` (browser model), `active-cli/tests/cli.rs` (`--format`) |
| `rpc-interop.md` | `interop_vectors.rs`, `interop_wire.rs` |
| `sandbox.md` | `sandbox.rs`, `purity.rs` |
| `schema-evolution.md` | `compat.rs`, `removed_in.rs`, `reader_floor.rs` |
| `schema-extensions.md` | `requires_resolution.rs`, `disjunction.rs`, `closed_tables.rs` |
| `serve.md` | `active-cli/tests/cli.rs` (serve frames, caps, torn input) |
| `tool-result-envelope.md` | `envelope_gate.rs`, `agent_interchange.rs`, `authority.rs` |
| `viz.md` | `viz.rs`, `redaction_paths.rs` |

## Ported-corpus coverage (this goal)

- `tests/ported/toml/` — 266 toml-test cases through `toml_text_to_active`.
- `tests/ported/json/` — 293 JSONTestSuite cases through `json_text_to_active`.
- `tests/ported/yaml/` — 406 yaml-test-suite doc bodies through `yaml_text_to_active`.
- Fuzz/proptest: `fuzz.rs`, `proptest_invariants.rs` (incl. ★ sanitization-collision invariant), `fuzz/corpus/` seeds, `regressions.rs` minimized findings.
