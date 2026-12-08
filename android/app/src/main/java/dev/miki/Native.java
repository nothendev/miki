package dev.miki;

/** JNI names are part of the native ABI. Keep this class and its methods unrenamed. */
final class Native {
    static { System.loadLibrary("miki"); }
    static native void initialize(android.content.Context applicationContext);
    static native String identity(String privateKeyPath);
    static native String prepare(String configuration, String privateKeyPath);
    static native String configJson(String configuration);
    static native String updateConfig(String configuration, String patch);
    static native long createSession();
    static native void stop(long session);
    static native void releaseSession(long session);
    static native void networkChanged(long session, boolean online);
    static native String stats(long session);
    // Borrows fd for the duration of this blocking call. The Java worker closes it.
    static native void run(long session, String configuration, String privateKeyPath,
                           int fd, MikiVpnService service);
    private Native() {}
}
