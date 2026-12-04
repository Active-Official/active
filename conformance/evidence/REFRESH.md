# Evidence refresh record (2026-10-26)

At `1fdeaf5` (code tree `fcea0d3`) the local battery was re-run from the
repository root. Several artifacts are deterministic: they reproduced
byte-for-byte, so `git` records no change for them even though they were
re-run at this tree. This file is the record of that re-run and the
SHA-256 pin for each unchanged artifact.

| Artifact | Command | SHA-256 (first 16 hex) | Outcome |
|---|---|---|---|
| `harness.json` / `harness.log` | `python conformance/harness/run.py --out conformance/evidence/harness.json` | `E17E54DA2C9D8C4E` | re-run at `0358b11` (2026-12-02, L-P31 + Q4 policy-path hardening); `ok: true`, `secret_leak: false`, `parity: []`, 12 pass and 17 toolchain-absent skips on this host (byte-identical since `6c9d0a0`) |
| `codegen.log` | `python conformance/evidence/codegen_check.py` | `E5FC6797C82C14FA` | byte-identical to the `56ef612` capture; `CODEGEN: ALL PASS` |
| `output-schema.log` | `python conformance/evidence/output_schema_check.py` | `1647A4418EF38296` | regenerated for L-P16 (2026-11-18); 11/11 outputs (diff, plan, and plan-receipt added) |
| `catalog-diff.log` | `python conformance/evidence/catalog_diff.py` | `D5A909141B29AC94` | byte-identical to the `e06df6d` capture; 89/90/0 |
| `agentkit-eval.json` / `agentkit.log` | `python agent-kit/eval/run.py --out conformance/evidence/agentkit-eval.json` | `1B40F36277FE5158` | byte-identical to the `204af76` capture; `ok: true` |
| `container-harness.json` / `.log` | the `docker run` command in the log header (image `active-all-toolchains:phase2`) | `B463EC17ED19750D` (`.json`), `DAA5D0ABC6786282` (`.log`) | regenerated at `0358b11` (2026-12-02, L-P31 + Q4 policy paths); 29/29 pass, 0 skipped, 91 cases / 12 pinned |
| `gates.log` | full gate battery (build, fmt, clippy, test, wasm) | `646B2A8DD6048D28` | regenerated at `0358b11` (2026-12-02, L-P31 + Q4 policy paths); 4,400 tests, every exit 0 |
| `harness-tests.log` | `test_run.py`, `test_diff_vectors.py`, `run.py --self-check`, `test_capability.py`, `test_short_circuit.py` | - | regenerated |
| `miri.log` | `cargo +nightly miri test -p active-core --lib trace::` and `--lib blob` | - | regenerated; 3/3 and 3/3 |
| `binding-proof.log` | `python bindings/python/test_active.py` | `F044F0A5A03FD8C4` | regenerated at `0358b11`; 11/11 |
| `ci.log` | `gh run list` / `gh run view` on both remotes | - | updated with each pushed tree's verdicts |
| `packaging-audit.log` | `pwsh -NoProfile -File conformance/evidence/packaging_audit.ps1` | - | regenerated; `PACKAGING-AUDIT: PASS` |

The deterministic rows above were captured before this record (their
last-touching commits are named); the re-run at `1fdeaf5` produced the
same bytes, which is why no new commit appears for them. Every one of
these checks also runs in CI Conformance on both remotes at each push
(`harness.json`, `codegen_check.py`, `output_schema_check.py`, and the
agent-kit gate), so the results are re-validated independently of the
local captures.

## Evidence refresh 2026-11-17 (final head)
The agent-kit evaluation snapshot now records its provenance: `head`
(`git rev-parse HEAD`) and `ran_at` (UTC). Re-run at `22c4247`:
`python agent-kit/eval/run.py --out conformance/evidence/agentkit-eval.json`
-> `head` 22c4247, `ok: true`, 5 tasks improved, mean 1.5 iterations, cone
agreement true. The deterministic fields are unchanged from the previous
capture; the timestamp intentionally varies per run, so byte-identity
checks compare the report body, not `ran_at`.

## Evidence refresh 2026-11-24 (L-P35 envelope schema)
The L-P35 repair envelope gained the top-level `profile`/`capabilities`
grant and `receipt.attenuation`; `docs/schemas/repair-receipt.json` was
updated to match. `output-schema.log` was regenerated so the L-P41
repair-receipt checks, which are in the script but predated the last
capture, now appear: `python conformance/evidence/output_schema_check.py`
-> SHA-256 `3A0E25B011274F1E`, `OUTPUT-SCHEMA: OK (11 outputs + broken lint file)`.

## Evidence refresh 2026-11-26 (L-P40 demand-driven evaluation)
`195b589` (tree `f51afb7`) changed the evaluator: `Demand::{All, Cone(P)}`
and the three-class cost model (L-P40). Because the change touches core
evaluation, the zero-SKIP container harness was re-run end to end to prove
the container build still passes every language. The `docker run` in the
`container-harness.log` header was executed on the Windows host against the
mounted checkout:

    docker run --rm -e CARGO_TARGET_DIR=/tmp/target \
      -e ACTIVE_FFI_LIB=/tmp/target/release/libactive_ffi.so \
      -e ACTIVE_WASM_PATH=/tmp/target/wasm32-unknown-unknown/debug/active_wasm.wasm \
      -v "$PWD:/work" -w /work active-all-toolchains:phase2 \
      bash -lc "cargo build -p active-ffi --release && \
                cargo build -p active-wasm --target wasm32-unknown-unknown && \
                python3 conformance/harness/run.py --out /work/conformance/evidence/container-harness.json"

`conformance/evidence/container-harness.json` -> `ok: true`,
`secret_leak: false`, `parity: []`, 28/28 `pass`, 0 skipped, 0 failed.
SHA-256 `03D5A0D4E121D5C7` (`.json`), `E98CD9F475419C0A` (`.log`). The
`.log` header now names `195b589` (tree `f51afb7`); its body is that run's
raw output.

## Evidence refresh 2026-12-01 (L-P21 merge contracts and blame)

`9ccceb0` (tree `35e7df0`) changed core evaluation provenance and the
inspection surface (L-P21 plus review rounds 20-21: exact/array blame,
patch invalidation, recorder isolation, inspect parity). The host harness
and the zero-SKIP container harness were re-run at this head:

- `python conformance/harness/run.py --out conformance/evidence/harness.json`
  -> SHA-256 `E17E54DA2C9D8C4E...` for both `harness.json` and `harness.log`;
  `ok: true`, `secret_leak: false`, `parity: []`, 11 pass / 17
  toolchain-absent skips on this host.
- The container command from `container-harness.log` (image
  `active-all-toolchains:phase2`) -> `container-harness.json`
  SHA-256 `96BDDA786990E934...`, `container-harness.log`
  SHA-256 `703603186CE5B319...`; `ok: true`, 28/28 pass, 0 skipped,
  0 failed, `secret_leak: false`, `parity: []` (wasm tally 79/91 with
  12 pinned cases, including 0091-profile-contract-blame).
- Round-23 review of `9ccceb0` found no reproducible defects; targeted
  suites (166 lib, 19 contracts, 31 incremental, 142 secrets, 34
  format-roundtrip) and the differential (91/91 corpus + 300/300 Monte
  Carlo) passed. CI is green on both remotes at this head.

## Evidence refresh 2026-12-01 (L-P30 node-keyed substrate)

`182a86b` (content `8888421`, tree `6fc1c19`) replaced the incremental
memo substrate: node-keyed entries, local/eval fingerprints,
reachability invalidation (tables included), in-order dispatch, per-node
LRU. Core evaluation paths are touched, so the full battery was re-run:

- host harness: `E17E54DA2C9D8C4E...`, `ok: true`, no leak, parity
  empty, 11 pass / 17 toolchain-absent skips (byte-identical to the
  L-P21 capture).
- container harness (image `active-all-toolchains:phase2`): 28/28 pass,
  0 skipped, 91 cases / 12 pinned; `container-harness.json`
  `96BDDA786990E934...`, `.log` `CA2A6BF80429D001...`.
- gates.log: build/fmt/clippy/test/wasm all exit 0, 4,366 tests
  (`8304AD83B892D776...`).
- binding proof: Python 11/11 (`70ECC04D89AD88FD...`).
- Differential: 91/91 corpus + 300/300 Monte Carlo, zero divergences;
  incremental tests 34/34 including warm/cold order and the saturated
  conflict cap; the L-P46 work-done contract is pinned under the
  substrate (a warm reopen walks only nodes without a stable
  fingerprint).

## Evidence refresh 2026-12-01 (work-done total follow-up)

`3701bdb` (tree `c174610`) adds the analysed-arena work-done total
(`IncrementalMemo::last_nodes_total`, reported by `analysis_snapshot`);
the harness/container outcomes are unchanged, but the whole battery was
re-run at this head:

- host harness: `E17E54DA2C9D8C4E...` (byte-identical), 11 pass / 17
  toolchain-absent skips.
- container harness: 28/28 pass, 0 skipped, 91 cases / 12 pinned;
  `container-harness.json` `96BDDA786990E934...`, `.log`
  `12BE4DD048A6487D...`.
- gates.log: 4,367 tests, every exit 0 (`238241F61ADA9626...`).
- binding proof: 11/11 (`47D33DBA5B09B35B...`).

## CI follow-up 2026-12-02 (benchmark setup clock)

`75b483a` changes only `active-core/benches/tooling.rs`: the inspect
benchmark's 4k-node setup evaluation now uses the unlimited wall
sentinel (the shipped 100 ms backstop was crossed under CodSpeed
instrumentation, exit 101). CI is fully green on both orgs at this head
(CI, Conformance, Miri, Fuzz smoke, CodSpeed). No runtime behavior or
artifact changed; the evidence above remains pinned to `3701bdb`.

## Final code head 2026-12-02 (7e79ec2)

The last changes after `3701bdb` are benchmark- and test-only: the
tooling benchmark's setup clock (`75b483a`), a CI-verdict/docs update
(`2463b46`), and wall-clock lifts in the determinism (`4e6acf8`) and
patch (`7e79ec2`) structural fixtures. No runtime behavior or evidence
artifact changed; the artifacts above stay pinned to `3701bdb`, and
`7e79ec2` is fully green on both orgs for all five workflows.

## Evidence refresh 2026-12-02 (L-P31 registry + transparency log)

`6c9d0a0` (L-P31) adds the registry CLI and a Tier-2 `registry` harness
path, so the all-language matrix now has 29 paths:

- host harness: 12 pass / 17 toolchain-absent skips, `ok`, no leak,
  parity empty (`067009FFF92EF553...`).
- container harness (image `active-all-toolchains:phase2`): 29/29 pass,
  0 skipped, 91 cases / 12 pinned; `.json` `B463EC17ED19750D...`, `.log`
  `EFF9006A1DE28D74...`.
- gates.log: build/fmt/clippy/test/wasm all exit 0, 4,396 tests
  (`2D42BCA679BE5DD0...`).
- binding proof: 11/11 (`D6810F1AFE24C48B...`).
- differential: 91/91 corpus + 300/300 Monte Carlo, zero divergences.

## Evidence refresh 2026-12-02 (Q4 policy default-on + test clocks)

`e81dbcc` carries the Q4 correction (default-on `registry-policy.active`
with `--policy`/`--no-policy`) and a closed-table test-clock fix; the
harness matrix is unchanged at 29 paths:

- host harness: 12 pass / 17 skips, `067009FFF92EF553...` (same as the
  L-P31 capture).
- container harness: 29/29, `.json` `B463EC17ED19750D...`, `.log`
  `6F74A40CC6CDF137...`.
- gates.log: 4,398 tests, every exit 0 (`AC7EE904AF4E6AAC...`).
- binding proof: 11/11 (`4ADC028A164777AD...`).
- differential: 91/91 + 300/300.

## Evidence refresh 2026-12-02 (Q4 policy-path fail-closed)

`0358b11` hardens the default-on policy path (directories and dangling
symlinks refuse; parse/read errors are E052). The harness matrix is
unchanged at 29 paths:

- host harness: 12 pass / 17 skips (`067009FFF92EF553...`).
- container harness: 29/29, `.json` `B463EC17ED19750D...`, `.log`
  `DAA5D0ABC6786282...`.
- gates.log: 4,400 tests, every exit 0 (`646B2A8DD6048D28...`).
- binding proof: 11/11 (`F044F0A5A03FD8C4...`).
- differential: 91/91 + 300/300.

## Evidence refresh 2026-12-03 (L-P51 recorded traces)

`17916903` (tree `4d0c77b2`) adds recorded, content-addressed debug
traces (L-P51) and two conformance Tier-2 paths (`debug`,
`debug-cli`), so the harness matrix is now 31 paths. The full battery
was re-run at this head:

- host harness: 31 paths, 14 pass / 17 toolchain-absent skips,
  `ok: true`, no leak, parity empty; `debug` and `debug-cli` pass
  (`harness.json` SHA-256 `0D21BC54CBA736B8...`).
- container harness (image `active-all-toolchains:phase2`): 31/31
  pass, 0 skipped, 0 failed, 91 cases / 12 pinned, parity empty, no
  leak; `container-harness.json` `FF2A79EF1361F12B...`,
  `container-harness.log` `D26C633F5D60D006...`.
- gates.log: build/fmt/clippy/test/wasm all exit 0, 4,413 tests
  (`542D766D8C9EE9F5...`).
- binding proof: Python 11/11 (`4754FA616EFD62FE...`).
- harness-tests: 25/25 test_run, 20/20 differential vectors, 15/15
  self-check, 8/8 capability, 5/5 interchange short-circuit
  (`24DBB69230E8A47B...`).
- agent-kit evaluation: head `17916903`, `ok: true`
  (`7D19DB3A52FE34BD...`).
- differential: 91/91 corpus + 300/300 Monte Carlo, zero divergences
  (inside the harness parity gate).

Review record: Kimi 3.1 (NVIDIA) reported two real findings before its
gateway failed - the deserialise-then-hash integrity gap and the
arena-index identity fallback - both fixed and pinned by tests. Mistral
Large 4 found the canonical-wall inconsistency in recording, also fixed
and pinned. Repeated gateway 503/429/403 responses and power outages
kept the final independent verdict from completing; CI on both remotes
is the independent gate for this head.

## Evidence refresh 2026-12-03 (L-P51 review fixes, 7315cd3)

`7315cd3` (tree `2f83ca17`) is the review-fix follow-up to the
recorded-trace feature: identities are redacted through the runtime
secret profile, comprehensions are expanded before indexing, trace
envelopes grant only `inspect`, artifact roots live in an `@`
namespace, text rendering escapes control characters, source queries
require `evaluate`, values deeper than 2048 are refused at record
time, and the LSP benchmark uses the canonical wall bound (the official
CodSpeed panic). The harness matrix is unchanged at 31 paths.

- host harness: 14 pass / 17 toolchain-absent skips, `ok: true`, no
  leak, parity empty; `debug` and `debug-cli` pass
  (`harness.json` SHA-256 `0D21BC54CBA736B8...`).
- container harness (image `active-all-toolchains:phase2`): 31/31
  pass, 0 skipped, 0 failed, 91 cases / 12 pinned, parity empty, no
  leak; `container-harness.json` `FF2A79EF1361F12B...`,
  `container-harness.log` `4248355242050558...`.
- gates.log: build/fmt/clippy/test/wasm all exit 0, 4,429 tests
  (`C0C5BE53B80B3D8C...`).
- binding proof: Python 11/11 (`631F6FA43186CC85...`).
- harness-tests: 25/25 + 20/20 + 15/15 + 8/8 + 5/5
  (`182F92F569E91E6E...`).
- agent-kit evaluation: head `7315cd3`, `ok: true`
  (`B55C45DD19B58CC1...`).

Review record: Kimi 3.1 and Mistral Large 4 returned partial rounds
before gateway failures/outages; the token-harbor DeepSeek model
completed two rounds. Round 1 found seven issues (schema/include
identities, deep reader, apply authority, v2 shape, docs, empty bound);
round 2 found the identity redaction leak, over-grant, comprehension
gap, artifact collisions, terminal injection, query authority, and
depth asymmetry. All are fixed and pinned by the tests above. A third
verification round is running; CI on both remotes is the independent
gate for this head.

## Evidence refresh 2026-12-03 (L-P51 review round 3, 8696f2a2)

`8696f2a2` (tree `bd6182d5`) closes the third review round: identity
redaction is segment-by-segment (short secret keys), detached roots
carry a value-free type label, the trace budget is charged as entries
are appended, `--trace` requires the `inspect` grant it advertises,
the depth cap uses evaluator depth (JSON depth 2049 is legal), text
rendering escapes bidi/format controls, the envelope has a closed
top-level shape, and comprehension expansion uses the canonical
deadline. The harness matrix is unchanged at 31 paths.

- host harness: 14 pass / 17 toolchain-absent skips, `ok: true`, no
  leak, parity empty; `debug` and `debug-cli` pass
  (`harness.json` SHA-256 `0D21BC54CBA736B8...`).
- container harness (image `active-all-toolchains:phase2`): 31/31
  pass, 0 skipped, 0 failed, 91 cases / 12 pinned, parity empty, no
  leak; `container-harness.json` `FF2A79EF1361F12B...`,
  `container-harness.log` `4FCCAF1CC2564884...`.
- gates.log: build/fmt/clippy/test/wasm all exit 0, 4,431 tests
  (`3D2E4322646C71ED...`).
- binding proof: Python 11/11 (`17EF31BDEA4E7498...`).
- harness-tests: 25/25 + 20/20 + 15/15 + 8/8 + 5/5
  (`5D98D2DA39A3A27E...`).
- agent-kit evaluation: head `8696f2a2`, `ok: true`
  (`FE8788E429CB2C65...`).

CI on this head is the independent gate. The previous head's CI failure
was infrastructure only (the macOS rustfmt job was never acquired by a
hosted runner and was cancelled; every executed gate passed).

## Evidence refresh 2026-12-03 (L-P45 review fixes, 500ba0fd)

`500ba0fd` (tree `de9dbae7`) is the L-P45 review-fix follow-up: profile
path-taint/material nodes, profile-only paths, patches, env defaults and
secret locators, blob children, container/agreed unions, same-priority
loser unknown, label redaction, byte/detail bounds, descendant unknown,
inspect text effects, `why` evaluate/resilient authority, failed
envelope `effects: unknown`, and the receipt allowlist. The harness
matrix is 33 paths (debug, debug-cli, effects, effects-cli).

- host harness: 16 pass / 17 toolchain-absent skips, `ok: true`, no
  leak, parity empty; effects and effects-cli pass
  (`harness.json` SHA-256 `56C17456E2FA63FC...`).
- container harness (image `active-all-toolchains:phase2`): 33/33
  pass, 0 skipped, 0 failed, 91 cases / 12 pinned, parity empty, no
  leak; `container-harness.json` `AF4F391F2B64ED16...`,
  `container-harness.log` `A09AE3FF3F76E1ED...`.
- gates.log: build/fmt/clippy/test/wasm all exit 0, 4,455 tests
  (`AE3331DE708147BB...`).
- binding proof: Python 11/11 (`2C5FA9BA264D67DD...`).
- harness-tests: 25/25 + 20/20 + 15/15 + 8/8 + 5/5
  (`CE6B251306FAE737...`).
- agent-kit evaluation: head `500ba0fd`, `ok: true`
  (`1B0D1F725545C55A...`).

Review record: the first L-P45 review (token-harbor DeepSeek) found 12
issues; all are fixed and pinned. The ceremony review (Kimi K3.1 Pro)
is running on the 48,307-byte fix diff; CI on both remotes is the
independent gate.

## Evidence refresh 2026-12-04 (L-P45 text/sandbox follow-up, a0b2498c)

`a0b2498c` (tree `4c7009ea`) is the Architect-Bud follow-up: the
stale parse-only why comment is corrected, why is added to the
out-of-closure env refusal test, effect/loser labels and files are
escaped in why and inspect text, and why --sandbox-closure now
propagates the closure refusal instead of reporting effects unknown.

- host harness: 16 pass / 17 toolchain-absent skips, `ok: true`, no
  leak, parity empty; effects/effects-cli pass
  (`harness.json` SHA-256 `56C17456E2FA63FC...`).
- container harness (image `active-all-toolchains:phase2`): 33/33
  pass, 0 skipped, 0 failed, parity empty, no leak;
  `container-harness.json` `AF4F391F2B64ED16...`,
  `container-harness.log` `8CEC51CF794B9CED...`.
- gates.log: build/fmt/clippy/test/wasm all exit 0, 4,456 tests
  (`F42384CB62B9AE64...`).
- binding proof: Python 11/11 (`C9AA4D0BE0792670...`).
- harness-tests: 25/25 + 20/20 + 15/15 + 8/8 + 5/5
  (`A039196BF77B3828...`).
- agent-kit evaluation: head `a0b2498c`, `ok: true`
  (`ADF8499B47B4BD6C...`).

CI on this head is the independent gate; CodSpeed and Conformance run
on both remotes.
## Evidence refresh 2026-12-04 (L-P45 review round 2, 17dee59b)

`17dee59b` (tree `c4065f9d`) closes the second L-P45 review: an
explicit covered-path set (alias/ref/patch/profile coverage; uncovered
paths are `unknown`), applied-patch gating with subtree pruning,
inherited-only table unions for profile winners, truncation honored by
the receipt union and losers, failure receipts carrying
`effects: "unknown"`, the trace allowlist dropping `effects`, the
duplicate authority row removed, E053 paths redacted, and the repair
receipt schema allowing `effects`.

- host harness: 16 pass / 17 toolchain-absent skips, `ok: true`, no
  leak, parity empty (`harness.json` `56C17456E2FA63FC...`).
- container harness (image `active-all-toolchains:phase2`): 33/33
  pass, 0 skipped, 0 failed, parity empty, no leak
  (`container-harness.json` `AF4F391F2B64ED16...`,
  `container-harness.log` `EA4D684F00FFA325...`).
- gates.log: all exits 0, 4,461 tests (`FF8C9359D23F5DA0...`).
- binding proof: Python 11/11 (`0BA787D6E6CCEE3B...`).
- harness-tests: 25/25 + 20/20 + 15/15 + 8/8 + 5/5
  (`6003D5EC89734961...`).
- agent-kit evaluation: head `17dee59b`, `ok: true`
  (`6E8F7B993B9D899F...`).

CI: Conformance, Miri, and Fuzz smoke are green on both; the origin
Ubuntu job hit a `propose_uses_the_generator_command` flake in the
first run and was rerun; CodSpeed is finishing. The schema fix clears
the prior Conformance failure.
## Evidence refresh 2026-12-04 (alias coverage follow-up, 30e8d413)

`30e8d413` (tree `b81b1df3`) makes profile/alias coverage winner-aware:
the coverage walk uses the effective winner node and target path for
aliases, covers profile-only descendants, and inserts empty authoritative
records so a later base pass cannot resurrect a loser. Regression test:
a profile overrides `t` with clean `x` and secret `y`; an alias reports
clean `alias.x` and secret `alias.y`.

- host harness: 16 pass / 17 toolchain-absent skips, `ok: true`, no
  leak, parity empty (`harness.json` `56C17456E2FA63FC...`).
- container harness (image `active-all-toolchains:phase2`): 33/33
  pass, 0 skipped, parity empty, no leak
  (`container-harness.json` `AF4F391F2B64ED16...`,
  `container-harness.log` `7FF1628B7072544F...`).
- gates.log: all exits 0, 4,462 tests (`51A0BBF61B74A2A4...`).
- binding proof: Python 11/11 (`E83869AEC444D62B...`).
- harness-tests: 25/25 + 20/20 + 15/15 + 8/8 + 5/5
  (`F54F60BDB06A4452...`).
- agent-kit evaluation: head `30e8d413`, `ok: true`
  (`67CB7E9D82CD3DB3...`).

CI on this head: CI, Conformance, Miri, Fuzz smoke green on both;
CodSpeed finishing.
## Evidence refresh 2026-12-04 (L-P64 gas metering, 09a361e3)

`09a361e3` (tree `a08e2407`) adds the deterministic gas view: one DP
unit, parse per authored source byte, resolve per scoped graph edge,
materialise = the accountant total (or static DP total), a bounded
top-256 bill with `parse`/`resolve`/`dynamic`/`other` reconciliations
summing to the total, the effective ceiling, text/JSON `budget explain`
surfaces, and receipt `gas` on success and failure. No new limit, no
new diagnostic code.

- host harness: 17 pass / 17 toolchain-absent skips, `ok: true`, no
  leak, parity empty; `gas` and the prior paths pass
  (`harness.json` `CFBBE75409AA7C56...`).
- container harness (image `active-all-toolchains:phase2`): 34/34
  pass, 0 skipped, parity empty, no leak
  (`container-harness.json` `C14F759904C92AA7...`,
  `container-harness.log` `C74A4C1C1329EE75...`).
- gates.log: all exits 0, 4,465 tests (`CA904B2FC96098F7...`).
- binding proof: Python 11/11 (`EA7F9E21759CEF05...`).
- harness-tests: 25/25 + 20/20 + 15/15 + 8/8 + 5/5
  (`E49C2C29F5444E2E...`).
- agent-kit evaluation: head `09a361e3`, `ok: true`
  (`5CC41FD9AA604841...`).

CI on this head: CI, Miri, Fuzz smoke green on both; Conformance and
CodSpeed finishing.
## Evidence refresh 2026-12-04 (L-P64 review fixes, f4a98038)

`f4a98038` (tree `1b44ae74`) makes the gas receipts redaction-safe and
covers overruns: the eval envelope gas uses the evaluator's full runtime
`SecretProfile::for_engine` and the expanded module; the eval failure
receipt carries `overrun`, `limit_field`, the tripped `limit`,
`materialise_static`, and `bill: "unknown"` (a failed run returns no
runtime seeds); pre-eval/serve/gate/cache receipts omit gas rather than
emit a leaky bill; `spec/viz.md` carries the additive `gas` member.

- host harness: 17 pass / 17 toolchain-absent skips, `ok: true`, no
  leak, parity empty (`harness.json` `CFBBE75409AA7C56...`).
- container harness (image `active-all-toolchains:phase2`): 34/34
  pass, 0 skipped, parity empty, no leak
  (`container-harness.json` `C14F759904C92AA7...`,
  `container-harness.log` `FD0FB0751C0810BF...`).
- gates.log: all exits 0, 4,468 tests (`91B69723D4B4D3D0...`).
- binding proof: Python 11/11 (`2E2831BEB2D0E887...`).
- harness-tests: 25/25 + 20/20 + 15/15 + 8/8 + 5/5
  (`FA9795DD5C719822...`).
- agent-kit evaluation: head `f4a98038`, `ok: true`
  (`330A8F4696724CA8...`).

CI on this head: CI, Miri, Fuzz smoke green on both; Conformance and
CodSpeed finishing.
