// Java smoke test (CHECKLIST 2.001): ABI gate, clean check, eval value,
// T001 refusal, secret redaction. Run from bindings/java with the
// libactive_jni.so built (see README). Prints TEST-OK, exit 0 on success.
import active.Active;

public class SmokeTest {
    static void check(boolean cond, String what) {
        if (!cond) {
            System.err.println("SMOKE-FAIL: " + what);
            System.exit(1);
        }
    }

    public static void main(String[] args) {
        try (Active m = new Active("port = 8080\n")) {
            check(m.check().length == 0, "expected clean");
            System.out.println("check clean ok");
            String json = m.eval();
            check(json.contains("8080"), "value missing 8080: " + json);
            System.out.println("eval port=8080 ok");
        }
        try (Active m = new Active("timeout = 5s + 512MiB\n")) {
            String[] codes = m.check();
            check(codes.length > 0 && codes[0].equals("T001"),
                    "expected T001, got " + String.join(",", codes));
            boolean refused = false;
            try {
                m.eval();
            } catch (Active.ActiveException e) {
                refused = true;
            }
            check(refused, "units mixed evaluated clean");
            System.out.println("units refused ok");
        }
        try (Active m = new Active("token = secret(\"hunter2\")\n")) {
            String json = m.eval();
            check(json.contains("***SECRET***") && !json.contains("hunter2"),
                    "redaction broken: " + json);
            System.out.println("secret redacted ok");
        }
        // SOLID-079: the core returns ordinary UTF-8. NewStringUTF expects
        // modified UTF-8, so a supplementary character (the emoji) would be
        // misdecoded; NewString from UTF-16 must round-trip it exactly.
        try (Active m = new Active("msg = \"\u00e9 \uD83D\uDE00\"\n")) {
            String json = m.eval();
            check(json.contains("\u00e9"), "BMP character corrupted: " + json);
            check(json.contains("\uD83D\uDE00"),
                    "supplementary character corrupted: " + json);
            System.out.println("utf-8 round-trip ok");
        }
        threadConfinement();
        nativeFailureIsNotClean();
        System.out.println("SMOKE-OK");
    }

    // SOLID-030: a null diagnostic set must throw, never look clean.
    static void nativeFailureIsNotClean() {
        boolean threw = false;
        try {
            Active.nativeCheckInvalidHandleForTest();
        } catch (Active.ActiveException e) {
            threw = e.getMessage() != null && e.getMessage().contains("module handle");
        }
        check(threw, "a failed native check must throw, not return an empty array");
        System.out.println("native failure refused ok");
    }

    // SOLID-026: the C handle is confined to its creating thread. Another
    // thread must get an exception for use AND for close (the native free
    // is not thread-safe); the owner closes, and a second close is a no-op.
    static void threadConfinement() {
        final Active confined = new Active("port = 8080\n");
        final boolean[] threw = new boolean[2];
        Thread other = new Thread(() -> {
            try {
                confined.eval();
            } catch (IllegalStateException e) {
                threw[0] = true;
            }
            try {
                confined.close();
            } catch (IllegalStateException e) {
                threw[1] = true;
            }
        });
        other.start();
        try {
            other.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            check(false, "interrupted while joining the probe thread");
        }
        check(threw[0], "cross-thread eval must throw");
        check(threw[1], "cross-thread close must throw");
        confined.close();
        confined.close();
        boolean closedUse = false;
        try {
            confined.eval();
        } catch (IllegalStateException e) {
            closedUse = true;
        }
        check(closedUse, "use after close must fail cleanly");
        System.out.println("thread confinement ok");
    }
}
