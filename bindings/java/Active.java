// Java binding (CHECKLIST 2.001, PROPOSAL section 2.1).
// JNI over the frozen C ABI: opaque handles as longs, ABI major gate at
// class load, Allocator Model A (every owned pointer freed exactly once).
// The C handle is confined to one thread (active.h), so this binding
// enforces creating-thread confinement on every method and frees only on
// that thread. There is no Cleaner fallback: the native free is not
// thread-safe, so callers must close() explicitly on the creating thread
// (documented in README/SPEC).
package active;

import java.nio.charset.StandardCharsets;

public final class Active implements AutoCloseable {
    static {
        System.loadLibrary("active_jni");
        checkAbi();
    }

    private static native void checkAbi();
    private static native long nativeParse(byte[] src);
    private static native void nativeFreeModule(long h);
    private static native String[] nativeCheck(long h);
    /**
     * Test hook (SOLID-030): invoke the native check with an invalid
     * handle. It must throw, never return an empty (clean-looking) array.
     * Not part of the host API.
     */
    public static native String[] nativeCheckInvalidHandleForTest();
    private static native String nativeEval(long h);

    private final long handle;
    /** The thread that created the handle; every call must come from it. */
    private final Thread owner;
    private boolean closed;

    public Active(String source) {
        byte[] bytes = source.getBytes(StandardCharsets.UTF_8);
        long h = nativeParse(bytes);
        if (h == 0) throw new ActiveException("parse returned null");
        this.handle = h;
        this.owner = Thread.currentThread();
    }

    /** Diagnostic codes; empty means clean. Serialized with close(). */
    public synchronized String[] check() {
        ensureOwner();
        ensureOpen();
        return nativeCheck(handle);
    }

    /** Redacted JSON value; throws ActiveException on refusal. Serialized with close(). */
    public synchronized String eval() {
        ensureOwner();
        ensureOpen();
        String out = nativeEval(handle);
        if (out == null) {
            String[] codes = nativeCheck(handle);
            throw new ActiveException(
                    "refused: " + (codes.length > 0 ? codes[0] : "unknown"));
        }
        return out;
    }

    /** Confinement first: a call from another thread is never valid. */
    private void ensureOwner() {
        if (Thread.currentThread() != owner) {
            throw new IllegalStateException(
                    "Active module is confined to its creating thread");
        }
    }

    private void ensureOpen() {
        if (closed) throw new IllegalStateException("module is closed");
    }

    @Override
    public synchronized void close() {
        ensureOwner();
        if (!closed) {
            closed = true;
            nativeFreeModule(handle);
        }
    }

    public static final class ActiveException extends RuntimeException {
        public ActiveException(String message) {
            super(message);
        }
    }
}
