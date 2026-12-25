#ifdef __cplusplus
extern "C" {
#endif

#ifndef ACTIVE_H
#define ACTIVE_H

#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

/**
 * ABI version line (docs/FFI.md section 8). Bindings fail closed on major
 * mismatch (H-002).
 */
#define ACTIVE_ABI_VERSION 1

/**
 * Error codes (docs/FFI.md section 3; codes are API, never reused).
 */
#define ACTIVE_ERR_OK 0

#define ACTIVE_ERR_PARSE 1

#define ACTIVE_ERR_UNRESOLVED_REF 2

#define ACTIVE_ERR_CYCLE 3

#define ACTIVE_ERR_UNIT_MISMATCH 4

#define ACTIVE_ERR_SECRET_REFUSAL 5

#define ACTIVE_ERR_BUDGET_EXCEEDED 6

#define ACTIVE_ERR_INCLUDE_FAIL 7

#define ACTIVE_ERR_SCHEMA_FAIL 8

#define ACTIVE_ERR_NULL_HANDLE 9

#define ACTIVE_ERR_PANIC_CAUGHT 10

/**
 * Reserved for a negotiated-ABI handshake. The v1 surface has no
 * host-declared ABI parameter (the options pointer is reserved and rejected
 * when non-null), so no path sets this code in v1; it stays documented and
 * allocated (LANG-G-007: never renumber a stable code).
 */
#define ACTIVE_ERR_ABI_MISMATCH 11

#define ACTIVE_ERR_BAD_BUDGET 12

#define ACTIVE_ERR_UTF8 13

#define ACTIVE_ERR_BAD_ARGUMENT 14

/**
 * L-P05: a pure evaluation refused an ambient input (E047).
 */
#define ACTIVE_ERR_PURE_REFUSED 15

/**
 * L-P28: an evaluation input was outside its sandbox closure (E048).
 */
#define ACTIVE_ERR_SANDBOX_REFUSED 16

/**
 * L-P35: content authority was not granted (E049).
 */
#define ACTIVE_ERR_CAPABILITY_DENIED 17

/**
 * L-P63: a `clock.now` read had no caller-declared instant, or the
 * declared instant was outside the admitted window (E056).
 */
#define ACTIVE_ERR_CLOCK_REFUSED 18

/**
 * Owned diagnostic set from check/eval (F-013). Empty means clean.
 */
typedef struct ActiveDiagnosticSet ActiveDiagnosticSet;

/**
 * Opaque parsed module (F-012/F-016). Stores the SOURCE plus registered
 * host callbacks, not a parsed tree: every check/eval re-parses fresh so
 * callbacks observe the current registrations and no stale state survives
 * across calls. Deterministic for fixed inputs and callbacks.
 */
typedef struct ActiveModule ActiveModule;

/**
 * Owned evaluated value handle (F-014/F-015).
 *
 * Holds the sealed `active_core::convert::RedactedValue` (L-P36): the
 * handle is always produced by `active_eval`, which redacts before it
 * stores, and every query renders through the sealed view, so a host
 * cannot hand a raw tree to a serializer.
 */
typedef struct ActiveValue ActiveValue;

/**
 * Host callback type for include and env lookup (F-016).
 *
 * `Option<extern fn>` is a nullable function pointer in the C ABI, and it
 * is the alias itself rather than a wrapper so cbindgen emits a callable
 * `typedef` - a bare `extern fn` alias made the generator write an opaque
 * struct, which left both setters uncallable from C (LANG-G-001). `NULL`
 * now expresses "unregister".
 */
typedef char *(*ActiveLookupFn)(const char*, void*);

/**
 * Host free for callback-returned buffers (SOLID-086). The host sets it
 * on the callback registration so the buffer is released in the CRT that
 * allocated it; `None` keeps the legacy `libc::free` (same-CRT hosts).
 */
typedef void (*ActiveBufferFreeFn)(void*);

/**
 * C layout of the parse options struct (docs/FFI.md section 2, LANG-G-008).
 * Field zero is the size word; `trusted` is 0 (tighten-only, default) or 1
 * (trusted mode). Any other value fails closed with `BAD_ARGUMENT`.
 * L-P63 widens the struct from 8 to 24 bytes (align 8): `clock_present`
 * (0 or 1) at offset 8, four padding bytes 12..16, and `clock_epoch_s`
 * (i64) at offset 16 carry the caller-declared evaluation instant. The
 * size word accepts 8 (legacy layout, bytes past 8 never read) or 24
 * (both clock fields read); any other value is `BAD_ARGUMENT`.
 */
typedef struct ActiveOptions {
  uint32_t struct_size;
  uint32_t trusted;
  uint32_t clock_present;
  int64_t clock_epoch_s;
} ActiveOptions;

/**
 * C layout of the budget struct (docs/FFI.md section 4). Field zero is
 * the size word (G-016). Every other zero keeps the current limit, and a
 * non-zero value may only TIGHTEN it (LANG-G-008): a host cannot lift a
 * count or size ceiling through this boundary, and `u64::MAX` is rejected
 * rather than accepted as "unlimited". Trusted mode may raise the
 * wall-clock field only.
 */
typedef struct ActiveBudget {
  uint32_t struct_size;
  uint64_t max_nodes;
  uint64_t max_depth;
  uint64_t max_array_len;
  uint64_t max_keys;
  uint64_t max_wall_ms;
  uint64_t max_value_size;
  uint64_t max_total_value_size;
} ActiveBudget;

/**
 * Set the process-wide parse bounds used by every later parse on this
 * library (LANG-C-003). `0` keeps the library default for that field
 * (4 MiB input, a 100 ms parse budget base that scales with input).
 * Values above the documented ceiling are clamped to it (input 1 GiB,
 * parse wall 1 hour), so a bad length cannot disable the ceiling by
 * accident. Returns `ACTIVE_ERR_OK`.
 *
 * There is deliberately no way to disable the bounds through the C ABI:
 * the boundary always keeps hard parse ceilings, and a host that needs
 * larger documents raises them to explicit values.
 *
 * # Safety
 *
 * No preconditions; always safe to call. The settings are process-wide
 * and take effect for parses that start after the call.
 */
int32_t active_parse_limits_set(uintptr_t max_input_bytes, uint64_t max_wall_ms);

/**
 * ABI version constant for bindings to check at load time.
 * # Safety
 *
 * No preconditions; always safe to call.
 */
uint32_t active_abi_version(void);

/**
 * Code from the last failed call on this thread (OK when clean).
 * # Safety
 *
 * No preconditions; always safe to call.
 */
int32_t active_last_error(void);

/**
 * Register the host include loader on a live handle (F-016). Null `cb`
 * unregisters (legacy hermetic behavior returns). Null module is a
 * no-op miss recorded as NULL_HANDLE for the next `active_last_error`.
 *
 * **Windows CRT warning (SOLID-086):** the core frees each returned
 * buffer with this library's `free`. A host that may link a different C
 * runtime must use active_set_include_loader_with_free so the buffer
 * is released in the allocating CRT; freeing across CRTs corrupts the
 * heap.
 * # Safety
 *
 * The module must be a live handle from `active_module_parse` on the
 * calling thread. The callback and userdata must outlive every later
 * check/eval on this handle, and the callback must not re-enter
 * evaluation on the same module. Buffers the callback returns must
 * be malloc-allocated in the same C runtime as this library (the core
 * copies then frees with `free`).
 */
void active_set_include_loader(struct ActiveModule *module, ActiveLookupFn cb, void *userdata);

/**
 * Register the include loader with the host's deallocator (SOLID-086).
 * `free_fn` is called exactly once on each non-null buffer the callback
 * returns, so the free happens in the CRT that allocated it. Null
 * `free_fn` keeps the legacy `free` (same-CRT hosts); null `cb`
 * unregisters.
 * # Safety
 *
 * Same obligations as active_set_include_loader; additionally,
 * `free_fn` when non-null must deallocate every buffer `cb` returns and
 * be callable on the calling thread.
 */
void active_set_include_loader_with_free(struct ActiveModule *module,
                                         ActiveLookupFn cb,
                                         ActiveBufferFreeFn free_fn,
                                         void *userdata);

/**
 * Register the host env lookup on a live handle (F-016). Semantics mirror
 * the snapshot map: consulted on miss before defaults, charged equally.
 * Null `cb` unregisters. See the Windows CRT warning on
 * active_set_include_loader: a host on a different CRT must use
 * active_set_env_lookup_with_free.
 * # Safety
 *
 * Same obligations as `active_set_include_loader`: live handle,
 * calling thread, outliving callback and userdata, no re-entrancy,
 * malloc-allocated return buffers in the library's C runtime.
 */
void active_set_env_lookup(struct ActiveModule *module, ActiveLookupFn cb, void *userdata);

/**
 * Register the env lookup with the host's deallocator (SOLID-086). The
 * same contract as active_set_include_loader_with_free: `free_fn` is
 * called once per non-null returned buffer; null keeps the legacy `free`.
 * # Safety
 *
 * Same obligations as active_set_env_lookup; additionally, `free_fn`
 * when non-null must deallocate every buffer `cb` returns and be
 * callable on the calling thread.
 */
void active_set_env_lookup_with_free(struct ActiveModule *module,
                                     ActiveLookupFn cb,
                                     ActiveBufferFreeFn free_fn,
                                     void *userdata);

/**
 * L-P35: set the authorities this handle holds. `csv` is a
 * comma-separated list of evaluate, read-secrets, inspect, apply, sign;
 * empty means none. Unknown or duplicate names fail closed with
 * BAD_ARGUMENT and leave the previous set unchanged.
 *
 * # Safety
 *
 * `module` must be a live handle on the calling thread; `csv` must be a
 * NUL-terminated UTF-8 string or null (null = none).
 */
int32_t active_set_capabilities(struct ActiveModule *module, const char *csv);

/**
 * L-P35: set the authorities the sandboxed entry points hold.
 *
 * The sandboxed ABI (`active_eval_sandboxed`, `active_check_sandboxed`)
 * has no handle, so the set is process-wide like the parse limits: call
 * once at startup. `csv` is a comma-separated list of evaluate,
 * read-secrets, inspect, apply, sign; empty means none; null means none.
 * Unknown or duplicate names fail closed with BAD_ARGUMENT and leave the
 * previous set unchanged.
 *
 * # Safety
 *
 * `csv` must be a NUL-terminated UTF-8 string or null.
 */
int32_t active_set_sandbox_capabilities(const char *csv);

/**
 * Request pure evaluation on a live handle (L-P05): eval and check then
 * refuse env reads, unpinned includes, and profile overrides with E047,
 * before any evaluation work. `0` turns it off (the default).
 * # Safety
 *
 * Live handle, calling thread (docs/FFI.md sections 1, 6).
 */
void active_set_pure(struct ActiveModule *module, uint8_t pure);

/**
 * Parse UTF-8 source bytes into an owned module handle (null on error;
 * detail via `active_last_error`). Null-safe on the source pointer.
 * # Safety
 *
 * When `source` is non-null, `len` bytes starting at `source` must be
 * readable for this call. `options` is null (tighten-only, the default)
 * or points to a valid `ActiveOptions` whose size word is truthful;
 * a non-null pointer with the wrong size or an unknown `trusted` value
 * fails closed with `BAD_ARGUMENT` instead of being ignored.
 */
struct ActiveModule *active_module_parse(const uint8_t *source,
                                         uintptr_t len,
                                         const struct ActiveOptions *options);

/**
 * Free a module handle. Null-safe; double-free is a host bug, not UB
 * here (second free of the same pointer is still UB by Rust aliasing
 * rules; H-001 tests the null and misuse paths that are defined).
 * # Safety
 *
 * The handle must come from `active_module_parse` and must not have
 * been freed before; null is accepted. Use confines to one thread.
 */
void active_module_free(struct ActiveModule *handle);

/**
 * Check a module without producing values (F-013/F-019 shape): returns an
 * owned set, empty when clean. Mirrors `active check` strictness
 * (warnings fail downstream; the set carries them).
 * # Safety
 *
 * The module must be a live handle on the calling thread. The budget
 * pointer must be null or point to a valid `ActiveBudget` whose
 * struct_size field was set by the caller.
 */
struct ActiveDiagnosticSet *active_check(const struct ActiveModule *module,
                                         const struct ActiveBudget *budget);

/**
 * Evaluate a module to an owned value handle, or null on error with the
 * diagnostic available through a follow-up `active_check` (F-014).
 * # Safety
 *
 * Same obligations as `active_check`: live handle, calling thread,
 * null-or-valid budget with a truthful size word.
 */
struct ActiveValue *active_eval(const struct ActiveModule *module,
                                const struct ActiveBudget *budget);

/**
 * Number of diagnostics in the set.
 * # Safety
 *
 * The set must be a live set from `active_check`/`active_validate`;
 * null yields 0 without dereference.
 */
uintptr_t active_diagnostics_len(const struct ActiveDiagnosticSet *set);

/**
 * Code string at index, borrowed from the set (null on OOB).
 * # Safety
 *
 * Live set; the returned pointer borrows the set and dies with it.
 * Out-of-bounds index yields null without dereference.
 */
const char *active_diagnostic_code(const struct ActiveDiagnosticSet *set, uintptr_t index);

/**
 * Severity at index: 1 error, 2 warning, 3 info, 4 hint; 0 on OOB.
 * # Safety
 *
 * Live set; out-of-bounds index yields 0 without dereference.
 */
uint32_t active_diagnostic_severity(const struct ActiveDiagnosticSet *set, uintptr_t index);

/**
 * Span at index into out[4] (line, col, end_line, end_col); false when the
 * diagnostic carries no span or the index is OOB.
 * # Safety
 *
 * Live set plus 4 writable `u32` slots at `out` when non-null;
 * null `out` fails closed. Out-of-bounds or spanless index yields
 * false without dereference.
 */
bool active_diagnostic_span(const struct ActiveDiagnosticSet *set, uintptr_t index, uint32_t *out);

/**
 * Message string at index, borrowed from the set (null on OOB).
 * # Safety
 *
 * Live set; the returned pointer borrows the set and dies with it.
 * Out-of-bounds index yields null without dereference.
 */
const char *active_diagnostic_message(const struct ActiveDiagnosticSet *set, uintptr_t index);

/**
 * Free a diagnostic set. Null-safe.
 * # Safety
 *
 * The set must come from `active_check`/`active_validate` and must
 * not have been freed before; null is accepted.
 */
void active_diagnostics_free(struct ActiveDiagnosticSet *set);

/**
 * Free a value handle. Null-safe.
 * # Safety
 *
 * The value must come from `active_eval` and must not have been
 * freed before; null is accepted.
 */
void active_value_free(struct ActiveValue *value);

/**
 * JSON export with secrets redacted by construction (F-015). Returns an
 * owned string the host frees with `active_string_free`.
 * # Safety
 *
 * The value must be a live handle. The returned string is Model A
 * owned: free exactly once with `active_string_free`.
 */
char *active_value_to_json(const struct ActiveValue *value);

/**
 * Taint query for hosts (F-015): true exactly for secret values, at any
 * depth only when the value itself is secret material.
 * # Safety
 *
 * The value must be a live handle; null yields false without
 * dereference.
 */
bool active_value_is_secret(const struct ActiveValue *value);

/**
 * Taint query for hosts (F-015 extension, spec/blob.md §7): true for
 * secret values and for structurally tainted blobs — anything whose
 * payload bytes must never cross the boundary. Identity metadata
 * (hash, size, media type) is safe to read; payloads are not.
 *
 * # Safety
 *
 * The value must be a live handle; null yields false without
 * dereference.
 */
bool active_value_is_tainted(const struct ActiveValue *value);

/**
 * Demanded-cone projection (PROPOSAL §2.2, the FFI equivalent of
 * `active eval --path`): JSON for the sub-value at a dotted/index
 * path (`server.host`, `ports[0]`), or null when the path is unknown
 * or malformed (detail via `active_last_error`). The value is
 * evaluated whole upstream — budgets guard the full graph — and only
 * the cone crosses the boundary. Returns an owned string the host
 * frees with `active_string_free`.
 *
 * # Safety
 *
 * The value must be a live handle; the path bytes must be readable
 * for `path_len` when non-null. Null value or null path yields null.
 * A non-UTF8 path fails closed with UTF8 (never partial reads).
 */
char *active_value_project(const struct ActiveValue *value, const char *path, uintptr_t path_len);

/**
 * Coarse type code (F-015): 0 null, 1 bool, 2 int, 3 float, 4 string,
 * 5 duration, 6 quantity, 7 array, 8 table, 9 secret, 10 blob
 * (identity; additive tag, existing codes unchanged), 11 instant
 * (L-P63; additive tag); u32::MAX on null.
 * # Safety
 *
 * The value must be a live handle; null yields `u32::MAX` without
 * dereference.
 */
uint32_t active_value_type(const struct ActiveValue *value);

/**
 * Validate a module against its in-file schema, returning schema
 * diagnostics (F-020): the generator feedback signal without parse/type
 * noise. Runs the single shipped validator through evaluation and keeps
 * T002-T009; a fatal evaluation failure that prevents validation surfaces
 * with its true code instead of a lying empty set (empty means
 * schema-clean AND evaluable: run `active_check` for the full verdict).
 * Cross-document schemas ride includes (F-016 loader).
 * # Safety
 *
 * Same obligations as `active_check`: live handle, calling thread,
 * null-or-valid budget with a truthful size word.
 */
struct ActiveDiagnosticSet *active_validate(const struct ActiveModule *module,
                                            const struct ActiveBudget *budget);

/**
 * Format a module to canonical text (F-021): style 0 brace, 1 indent,
 * 2 preserve; other values fail closed with BAD_ARGUMENT. Powers the
 * playground brace/indent toggle; hosts never reimplement layout.
 * Includes stay unresolved (format preserves statements, like active-fmt).
 *
 * The result is SOURCE TEXT: a `secret("...")` literal is returned
 * verbatim, exactly as in the input file. Do not log the formatted
 * output (LANG-I-011); JSON export redacts, formatting preserves.
 * # Safety
 *
 * The module must be a live handle. The returned string is Model A
 * owned: free exactly once with `active_string_free`.
 */
char *active_format(const struct ActiveModule *module, uint32_t style);

/**
 * Free a string returned by `active_value_to_json`. Null-safe (Model A).
 * # Safety
 *
 * The pointer must come from `active_value_to_json`/`active_format`
 * and must not have been freed before; null is accepted.
 */
void active_string_free(char *s);

/**
 * L-P28: evaluate a §7.2a closure envelope. The envelope is host data
 * (it may hold env secrets) and is never logged. A malformed envelope,
 * duplicate env name after folding, or digest mismatch is a host-side
 * refusal (ACTIVE_ERR_PARSE), before any document is parsed.
 *
 * # Safety
 *
 * `closure_json` must be a NUL-terminated UTF-8 string. The returned
 * value follows the normal `active_value_*` ownership rules.
 */
struct ActiveValue *active_eval_sandboxed(const char *closure_json,
                                          const struct ActiveBudget *budget);

/**
 * L-P28: length-bounded sandbox evaluation. Rejects embedded NUL and
 * non-UTF-8; trailing non-whitespace is rejected by the JSON parser, so
 * an approver hashing the exact `(ptr, len)` buffer and the engine see
 * the same bytes.
 *
 * # Safety
 *
 * `closure_json` must point to `len` live bytes.
 */
struct ActiveValue *active_eval_sandboxed_len(const uint8_t *closure_json,
                                              uintptr_t len,
                                              const struct ActiveBudget *budget);

/**
 * L-P28: length-bounded sandbox check.
 *
 * # Safety
 *
 * `closure_json` must point to `len` live bytes.
 */
struct ActiveDiagnosticSet *active_check_sandboxed_len(const uint8_t *closure_json,
                                                       uintptr_t len,
                                                       const struct ActiveBudget *budget);

/**
 * L-P28: check a §7.2a closure envelope without producing values.
 *
 * # Safety
 *
 * `closure_json` must be a NUL-terminated UTF-8 string.
 */
struct ActiveDiagnosticSet *active_check_sandboxed(const char *closure_json,
                                                   const struct ActiveBudget *budget);

#endif  /* ACTIVE_H */

#ifdef __cplusplus
}
#endif
