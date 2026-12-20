package dev.yamabiko.rust

/** The native half of the tunnel (crates/yamabiko-android). */
object RustTunnel {
    init {
        System.loadLibrary("yamabiko_android")
    }

    /** Hand the TUN fd and the server settings to the Rust loop; returns a handle. */
    external fun nativeStart(fd: Int, server: String, password: String, sni: String): Long

    /** Stop the loop and join its thread. */
    external fun nativeStop(handle: Long)

    /** The core's counters as one JSON object (see stats_json in Rust). */
    external fun nativeStats(): String

    /** The core's ring of recent log lines, one per line. */
    external fun nativeLogs(): String?
}
