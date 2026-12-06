/* JNI shim for the Active Kotlin binding (CHECKLIST Phase 2 stretch).
 * Thin translation over the frozen C ABI mirroring bindings/java:
 * opaque handles as jlongs, no exceptions (null/empty signal refusal),
 * every owned pointer freed exactly once. Linked statically against
 * libactive_ffi.a so libactive_kni.so has no Active runtime dependency.
 */
#include <jni.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "active.h"

/* Build a Java string from ordinary UTF-8 (SOLID-079): NewStringUTF
 * expects modified UTF-8, but the core returns ordinary UTF-8. Decode to
 * UTF-16 and use NewString; invalid UTF-8 fails closed with NULL. */
static jstring new_java_string(JNIEnv *env, const char *text) {
  if (text == NULL) {
    text = "";
  }
  size_t bytes = strlen(text);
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

JNIEXPORT jboolean JNICALL Java_active_KActiveKt_checkAbi(JNIEnv *env,
                                                          jclass ignored) {
  (void)env;
  (void)ignored;
  return active_abi_version() == ACTIVE_ABI_VERSION ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jlong JNICALL Java_active_KActiveKt_nativeParse(JNIEnv *env,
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

JNIEXPORT void JNICALL Java_active_KActiveKt_nativeFreeModule(JNIEnv *env,
                                                              jclass ignored,
                                                              jlong h) {
  (void)env;
  (void)ignored;
  active_module_free((struct ActiveModule *)(uintptr_t)h);
}

JNIEXPORT jobjectArray JNICALL Java_active_KActiveKt_nativeCheck(JNIEnv *env,
                                                                 jclass ignored,
                                                                 jlong h) {
  (void)ignored;
  struct ActiveDiagnosticSet *set =
      active_check((const struct ActiveModule *)(uintptr_t)h, NULL);
  if (!set) {
    return NULL;
  }
  uintptr_t n = active_diagnostics_len(set);
  jclass str = (*env)->FindClass(env, "java/lang/String");
  if (str == NULL) {
    active_diagnostics_free(set);
    return NULL;
  }
  jobjectArray out = (*env)->NewObjectArray(env, (jsize)n, str, NULL);
  if (out == NULL) {
    active_diagnostics_free(set);
    return NULL;
  }
  for (uintptr_t i = 0; i < n; i++) {
    const char *code = active_diagnostic_code(set, i);
    jstring item = new_java_string(env, code ? code : "");
    if (item == NULL) {
      active_diagnostics_free(set);
      return NULL;
    }
    (*env)->SetObjectArrayElement(env, out, (jsize)i, item);
    (*env)->DeleteLocalRef(env, item);
  }
  active_diagnostics_free(set);
  return out;
}

JNIEXPORT jstring JNICALL Java_active_KActiveKt_nativeEval(JNIEnv *env,
                                                           jclass ignored,
                                                           jlong h) {
  (void)ignored;
  struct ActiveValue *v =
      active_eval((const struct ActiveModule *)(uintptr_t)h, NULL);
  if (!v) {
    return NULL;
  }
  char *json = active_value_to_json(v);
  if (json == NULL) {
    /* SOLID-084: a null export is a failure (panic or null handle), not
       an empty value. Throw with the ABI's error code. */
    char message[96];
    snprintf(message, sizeof(message),
             "active_value_to_json failed (active_last_error=%d)",
             active_last_error());
    jclass cls = (*env)->FindClass(env, "java/lang/IllegalStateException");
    if (cls != NULL) {
      (*env)->ThrowNew(env, cls, message);
    }
    active_value_free(v);
    return NULL;
  }
  jstring out = new_java_string(env, json);
  active_string_free(json);
  active_value_free(v);
  return out;
}

/* Test hook for the null-export error path (SOLID-084). */
JNIEXPORT void JNICALL
Java_active_KActiveKt_nativeJsonFailureForTest(JNIEnv *env, jclass ignored) {
  (void)ignored;
  char message[96];
  snprintf(message, sizeof(message),
           "active_value_to_json failed (active_last_error=%d)",
           active_last_error());
  jclass cls = (*env)->FindClass(env, "java/lang/IllegalStateException");
  if (cls != NULL) {
    (*env)->ThrowNew(env, cls, message);
  }
}
