# Java Binding SPEC (CHECKLIST Phase 2, PROPOSAL section 2.1)

Status: smoke-proven in a Linux container (JDK 21, JNI shim, Linux staticlib); run-smoke.py reproduces the proof, skipping without a JDK.

Mechanism: JNI.

JNIEnv native methods over the frozen C ABI; handles as long-lived long fields holding native pointers, freed in close() on the creating thread; ABI gate in static initializer; errors map to typed ActiveException. Every public method enforces creating-thread confinement and throws IllegalStateException from another thread; there is no Cleaner fallback because the native free is not thread-safe (SOLID-026). A failed native check (null diagnostic set or null handle) throws ActiveException with the thread's error code; it never returns an empty array that would read as "clean" (SOLID-030).

Ownership mapping: every active_* owned return is freed exactly once with its matching free function; diagnostic codes are borrowed and never freed; modules stay thread-confined per docs/FFI.md. Agent-loop surface (check, eval, diagnostics with codes) mirrors bindings/python/active.py one to one. Full manifest wiring follows the Go smoke pattern once implemented.
