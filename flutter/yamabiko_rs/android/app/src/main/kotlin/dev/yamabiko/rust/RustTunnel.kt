package dev.yamabiko.rust

/** The native half of the tunnel (crates/yamabiko-android). */
object RustTunnel {
    init {
        System.loadLibrary("yamabiko_android")
    }

    /** Hand the TUN fd and the server settings to the Rust loop; returns a handle. */
    external fun nativeStart(
        fd: Int,
        server: String,
        password: String,
        sni: String,
        split: String,
        tunAddr: String,
        domestic: String,
        paths: Int,
        rules: String,
        fallback: String,
        lanes: String,
        mtu: Int,
        fec: Boolean,
        look: String,
        transport: String
    ): Long

    external fun nativeProbe(server: String, password: String, sni: String): Int

    /** Queue a switch on the live loop; false when there is no live handle. */
    external fun nativeHotSwitch(
        handle: Long,
        server: String,
        password: String,
        sni: String,
        split: String,
        domestic: String,
        paths: Int,
        rules: String,
        fallback: String,
        lanes: String,
        fec: Boolean,
        look: String,
        transport: String
    ): Boolean

    external fun nativeTryName(rules: String, host: String): String?

    external fun nativeProbeName(host: String): String?

    /** Stop the loop and join its thread. */
    external fun nativeStop(handle: Long)

    /** The core's counters as one JSON object (see stats_json in Rust). */
    external fun nativeStats(): String

    /** Live TCP flows as a JSON array (host, target, route, tx, rx, age). */
    external fun nativeFlows(): String

    /** The last 64 route decisions as a JSON array, newest first. */
    external fun nativeDecisions(): String

    /** Tells the native poll loop whether the app is on screen. */
    external fun nativeSetForeground(on: Boolean)

    /** This session's bytes per host, heaviest first. */
    external fun nativeHosts(): String

    /** This session's bytes per app, heaviest first. */
    external fun nativeApps(): String

    /** Pending flows that need an app owner: `local|remote` lines. */
    external fun nativeOwners(): String

    /** Answer owner lookups: `local|remote|label` lines (empty label = tried). */
    external fun nativeSetOwners(text: String)

    /** The core's ring of recent log lines, one per line. */
    external fun nativeLogs(): String?

    /** One HTTP/1.1 GET over the tunnel's stream layer (speed test); blocks. */
    external fun nativeFetch(addr: String, request: String, maxBytes: Int, timeoutMs: Long, tlsHost: String): String?

    /** The embedded China CIDR set: {"date":"...","count":N}. */
    external fun nativeChnrouteInfo(): String?

    /** Every country code the registries table has (route.domestic), as JSON. */
    external fun nativeCountries(): String?

    /** {"cc":"cn","count":N} for one home country. */
    external fun nativeDomesticInfo(cc: String): String?
}
