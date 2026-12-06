/* C stubs for the OCaml smoke binding. OCaml externals cannot traffic
   raw C pointers as values (the GC would chase them), so every handle
   crosses as a nativeint and these stubs convert at the boundary.
   Ownership stays Model A: owned JSON is copied to an OCaml string and
   freed before return; borrowed codes copy on return and are never
   freed. */
#include <caml/alloc.h>
#include <caml/custom.h>
#include <caml/fail.h>
#include <caml/memory.h>
#include <caml/mlvalues.h>
#include <stdio.h>
#include <string.h>

#include "active.h"

#define MOD(v) ((ActiveModule *)(intnat)Nativeint_val(v))
#define SET(v) ((ActiveDiagnosticSet *)(intnat)Nativeint_val(v))
#define VAL(v) ((ActiveValue *)(intnat)Nativeint_val(v))
#define PTR(p) caml_copy_nativeint((intnat)(p))

/* SOLID-085: an owned Active JSON string registered with the OCaml GC.
   If an allocation raises between the export and its explicit free, the
   finalizer releases the string instead of leaking it. */
struct active_json_owner {
  char *json;
};

static void finalize_active_json(value v) {
  struct active_json_owner *owner =
      (struct active_json_owner *)Data_custom_val(v);
  if (owner->json) {
    active_string_free(owner->json);
    owner->json = NULL;
  }
}

static struct custom_operations active_json_ops = {
    "active.json_owner",        finalize_active_json,
    custom_compare_default,     custom_hash_default,
    custom_serialize_default,   custom_deserialize_default,
    custom_compare_ext_default, custom_fixed_length_default,
};

CAMLprim value ml_abi(value unit) {
  (void)unit;
  return caml_copy_int32(active_abi_version());
}

CAMLprim value ml_parse(value src, value len) {
  CAMLparam2(src, len);
  ActiveModule *m = active_module_parse((const uint8_t *)String_val(src),
                                        (uintptr_t)Long_val(len), NULL);
  CAMLreturn(PTR(m));
}

CAMLprim value ml_mod_free(value m) {
  CAMLparam1(m);
  active_module_free(MOD(m));
  CAMLreturn(Val_unit);
}

CAMLprim value ml_check(value m) {
  CAMLparam1(m);
  CAMLreturn(PTR(active_check(MOD(m), NULL)));
}

CAMLprim value ml_eval(value m) {
  CAMLparam1(m);
  CAMLreturn(PTR(active_eval(MOD(m), NULL)));
}

CAMLprim value ml_len(value s) {
  CAMLparam1(s);
  CAMLreturn(Val_long((intnat)active_diagnostics_len(SET(s))));
}

CAMLprim value ml_code(value s, value i) {
  CAMLparam2(s, i);
  const char *code = active_diagnostic_code(SET(s), (uintptr_t)Long_val(i));
  CAMLreturn(caml_copy_string(code ? code : ""));
}

CAMLprim value ml_set_free(value s) {
  CAMLparam1(s);
  active_diagnostics_free(SET(s));
  CAMLreturn(Val_unit);
}

CAMLprim value ml_val_free(value v) {
  CAMLparam1(v);
  active_value_free(VAL(v));
  CAMLreturn(Val_unit);
}

CAMLprim value ml_eval_json(value v) {
  CAMLparam1(v);
  CAMLlocal1(owner_box);
  if (!VAL(v))
    caml_invalid_argument("active_value_to_json: null value");
  /* SOLID-085: an OCaml exception (OOM in caml_copy_string) must not
     leak the Active-owned string. The custom block owns it and frees it
     in its finalizer; on the success path ownership transfers back for
     the immediate free, so nothing is freed twice. */
  owner_box = caml_alloc_custom(&active_json_ops,
                                sizeof(struct active_json_owner), 0, 1);
  struct active_json_owner *owner =
      (struct active_json_owner *)Data_custom_val(owner_box);
  owner->json = NULL;
  char *s = active_value_to_json(VAL(v));
  if (!s) {
    /* SOLID-084: a null export is a failure, not an empty string. */
    char message[96];
    snprintf(message, sizeof(message),
             "active_value_to_json failed (active_last_error=%d)",
             active_last_error());
    caml_failwith(message);
  }
  owner->json = s;
  value r = caml_copy_string(s);
  owner->json = NULL;
  active_string_free(s);
  CAMLreturn(r);
}

/* Test hook for the null-export error path (SOLID-084). */
CAMLprim value ml_json_failure_for_test(value unit) {
  (void)unit;
  char message[96];
  snprintf(message, sizeof(message),
           "active_value_to_json failed (active_last_error=%d)",
           active_last_error());
  caml_failwith(message);
  return Val_unit; /* caml_failwith does not return */
}
