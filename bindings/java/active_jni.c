/* JNI shim for the Active Java binding (CHECKLIST 2.001).
 * Thin translation over the frozen C ABI: no logic duplicated, every
 * owned handle freed exactly once on every path, including error paths.
 * Compiled against the in-tree active.h (which carries extern "C"
 * guards) and linked statically against libactive_ffi.a so the
 * resulting libactive_jni.so has no Active runtime dependency.
 * Generated headers come from `javac -h` (no hand-written signatures).
 */
#include <jni.h>

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "active.h"

#define CLS "active/Active$ActiveException"

/* Build a Java string from ordinary UTF-8 (SOLID-079).
 *
 * NewStringUTF expects *modified* UTF-8 (CESU-8): U+0000 as C0 80 and a
 * supplementary character as a surrogate pair of 3-byte sequences. The
 * core hands us ordinary UTF-8, so an emoji would be misdecoded (or the
 * string truncated at a NUL). Decode to UTF-16 and use NewString, which
 * has neither restriction. Invalid UTF-8 fails closed with NULL instead
 * of producing a corrupted string.
 */
static jstring new_java_string(JNIEnv *env, const char *text) {
  if (text == NULL) {
    text = "";
  }
  size_t bytes = strlen(text);
  /* UTF-16 is never longer than the UTF-8 byte count (a 4-byte sequence
     becomes two units), so this bound is exact enough. */
  jchar *units = (jchar *)malloc((bytes + 1) * sizeof(jchar));
  if (units == NULL) {
    return NULL;
  }
  const unsigned char *p = (const unsigned char *)text;
  jsize len = 0;
  size_t i = 0;
  while (i < bytes) {
    uint32_t cp;
    size_t extra;
    unsigned char b = p[i];
    if (b < 0x80) {
      cp = b;
      extra = 0;
    } else if ((b & 0xE0) == 0xC0) {
      cp = b & 0x1F;
      extra = 1;
    } else if ((b & 0xF0) == 0xE0) {
      cp = b & 0x0F;
      extra = 2;
    } else if ((b & 0xF8) == 0xF0) {
      cp = b & 0x07;
      extra = 3;
    } else {
      free(units);
      return NULL;
    }
    if (i + extra >= bytes) {
      free(units);
      return NULL;
    }
    for (size_t k = 1; k <= extra; k++) {
      if ((p[i + k] & 0xC0) != 0x80) {
        free(units);
        return NULL;
      }
      cp = (cp << 6) | (p[i + k] & 0x3F);
    }
    i += extra + 1;
    if (cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) {
      free(units);
      return NULL;
    }
    if (cp <= 0xFFFF) {
      units[len++] = (jchar)cp;
    } else {
      cp -= 0x10000;
      units[len++] = (jchar)(0xD800 + (cp >> 10));
      units[len++] = (jchar)(0xDC00 + (cp & 0x3FF));
    }
  }
  jstring out = (*env)->NewString(env, units, len);
  free(units);
  return out;
}

static void throw_active(JNIEnv *env, const char *msg) {
  jclass cls = (*env)->FindClass(env, CLS);
  if (cls == NULL) {
    /* No exception class available: clear the pending NoClassDefFoundError
       so the caller sees a clean null return, not a chained failure. */
    (*env)->ExceptionClear(env);
    return;
  }
  (*env)->ThrowNew(env, cls, msg);
}

JNIEXPORT void JNICALL Java_active_Active_checkAbi(JNIEnv *env,
                                                   jclass ignored) {
  (void)ignored;
  if (active_abi_version() != ACTIVE_ABI_VERSION) {
    throw_active(env, "ABI major mismatch: expected 1");
  }
}

JNIEXPORT jlong JNICALL Java_active_Active_nativeParse(JNIEnv *env,
                                                       jclass ignored,
                                                       jbyteArray src) {
  (void)ignored;
  jsize len = (*env)->GetArrayLength(env, src);
  jbyte *bytes = (*env)->GetByteArrayElements(env, src, NULL);
  if (bytes == NULL) {
    return 0;
  }
  struct ActiveModule *mod =
      active_module_parse((const uint8_t *)bytes, (uintptr_t)len, NULL);
  (*env)->ReleaseByteArrayElements(env, src, bytes, JNI_ABORT);
  return (jlong)(uintptr_t)mod;
}

JNIEXPORT void JNICALL Java_active_Active_nativeFreeModule(JNIEnv *env,
                                                           jclass ignored,
                                                           jlong h) {
  (void)env;
  (void)ignored;
  if (h != 0) {
    active_module_free((struct ActiveModule *)(uintptr_t)h);
  }
}

JNIEXPORT jobjectArray JNICALL Java_active_Active_nativeCheck(JNIEnv *env,
                                                              jclass ignored,
                                                              jlong h) {
  (void)ignored;
  jclass str_cls = (*env)->FindClass(env, "java/lang/String");
  if (str_cls == NULL)
    return NULL;
  if (h == 0) {
    // A zero handle is a binding bug (closed or never parsed); an empty
    // array would read as "clean" and hide it.
    throw_active(env, "native check failed: module handle is null");
    return NULL;
  }
  struct ActiveDiagnosticSet *set =
      active_check((const struct ActiveModule *)(uintptr_t)h, NULL);
  if (set == NULL) {
    // SOLID-030: a failed native check is not a clean document. Throw
    // with the thread's error code; never return an empty array.
    int32_t code = active_last_error();
    char message[128];
    if (code == ACTIVE_ERR_OK) {
      snprintf(message, sizeof(message),
               "native check failed: no error text (the engine returned no "
               "diagnostic set)");
    } else {
      snprintf(message, sizeof(message),
               "native check failed with error %d (no diagnostic set)",
               (int)code);
    }
    throw_active(env, message);
    return NULL;
  }
  uintptr_t n = active_diagnostics_len(set);
  jobjectArray out = (*env)->NewObjectArray(env, (jsize)n, str_cls, NULL);
  if (out == NULL) {
    active_diagnostics_free(set);
    return NULL;
  }
  for (uintptr_t i = 0; i < n; i++) {
    const char *code = active_diagnostic_code(set, i);
    jstring s = new_java_string(env, code != NULL ? code : "?");
    if (s == NULL) {
      active_diagnostics_free(set);
      return NULL;
    }
    (*env)->SetObjectArrayElement(env, out, (jsize)i, s);
    (*env)->DeleteLocalRef(env, s);
    if ((*env)->ExceptionCheck(env)) {
      active_diagnostics_free(set);
      return NULL;
    }
  }
  active_diagnostics_free(set);
  return out;
}

/* Test hook (SOLID-030): exercise the failed-native-check path without a
   live handle. The smoke asserts it throws; it must never return an empty
   array. */
JNIEXPORT jobjectArray JNICALL
Java_active_Active_nativeCheckInvalidHandleForTest(JNIEnv *env,
                                                   jclass ignored) {
  return Java_active_Active_nativeCheck(env, ignored, 0);
}

JNIEXPORT jstring JNICALL Java_active_Active_nativeEval(JNIEnv *env,
                                                        jclass ignored,
                                                        jlong h) {
  (void)ignored;
  if (h == 0) {
    return NULL;
  }
  struct ActiveValue *v =
      active_eval((const struct ActiveModule *)(uintptr_t)h, NULL);
  if (v == NULL) {
    return NULL;
  }
  char *json = active_value_to_json(v);
  active_value_free(v);
  if (json == NULL) {
    return NULL;
  }
  jstring out = new_java_string(env, json);
  active_string_free(json);
  return out;
}
