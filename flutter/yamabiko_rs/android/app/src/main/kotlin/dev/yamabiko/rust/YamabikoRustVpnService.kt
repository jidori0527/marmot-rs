package dev.yamabiko.rust

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log

/** VpnService shell: build the TUN, hand its fd to Rust, keep a notification. */
class YamabikoRustVpnService : VpnService() {
    private var tun: ParcelFileDescriptor? = null
    private var handle: Long = 0

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        if (handle != 0L) return START_STICKY
        val server = intent?.getStringExtra("server") ?: ""
        val password = intent?.getStringExtra("password") ?: ""
        val sni = intent?.getStringExtra("sni") ?: "www.cloudflare.com"
        val perAppMode = intent?.getStringExtra("perAppMode") ?: "off"
        val perApp = intent?.getStringArrayListExtra("perApp") ?: arrayListOf()
        val split = intent?.getStringExtra("split") ?: "rule"
        val tunAddr = intent?.getStringExtra("tunAddr") ?: ""
        if (server.isEmpty() || password.isEmpty()) {
            Log.e(TAG, "missing server/password")
            stopSelf()
            return START_NOT_STICKY
        }
        startForeground(1, buildNotification())
        val builder = Builder()
            .setSession("Yamabiko Rust")
            .setMtu(1380)
        // 内网地址 (advanced network options): "a.b.c.d" or "a.b.c.d/len"; blank
        // keeps the default 10.9.0.2/24. The core's stack uses the same host.
        val tunCidr = tunAddr.trim()
        if (tunCidr.contains("/")) {
            val parts = tunCidr.split("/", limit = 2)
            val prefix = parts[1].trim().toIntOrNull()?.coerceIn(0, 32)
            if (parts[0].trim().isNotEmpty() && prefix != null) {
                builder.addAddress(parts[0].trim(), prefix)
            } else {
                builder.addAddress("10.9.0.2", 24)
            }
        } else if (tunCidr.isNotEmpty()) {
            builder.addAddress(tunCidr, 24)
        } else {
            builder.addAddress("10.9.0.2", 24)
        }
        builder
            .addRoute("0.0.0.0", 0)
            .addDnsServer("1.1.1.1")
            .setBlocking(true)
        if (Build.VERSION.SDK_INT >= 29) builder.setMetered(false)
        // Per-app routing (分应用代理): the system VPN filters by package name.
        //   allow → only the ticked apps enter the tunnel (our own app is not
        //           in their list, so its UDP stays outside automatically);
        //   block → the ticked apps and our own app stay outside;
        //   off   → everything but our own app enters.
        val allowed = perApp.filter { it.isNotEmpty() && it != packageName }
        if (perAppMode == "allow" && allowed.isNotEmpty()) {
            for (p in allowed) {
                try {
                    builder.addAllowedApplication(p)
                } catch (_: Exception) {
                }
            }
        } else {
            try {
                // The tunnel's own UDP must not be routed back into it.
                builder.addDisallowedApplication(packageName)
            } catch (_: Exception) {
            }
            if (perAppMode == "block") {
                for (p in perApp) {
                    if (p.isEmpty() || p == packageName) continue
                    try {
                        builder.addDisallowedApplication(p)
                    } catch (_: Exception) {
                    }
                }
            }
        }
        val pfd = try {
            builder.establish()
        } catch (e: Exception) {
            Log.e(TAG, "establish: $e")
            null
        }
        if (pfd == null) {
            Log.e(TAG, "establish returned null")
            stopTunnel()
            stopSelf()
            return START_NOT_STICKY
        }
        tun = pfd
        handle = RustTunnel.nativeStart(pfd.fd, server, password, sni, split, tunCidr)
        isUp = handle != 0L
        Log.i(TAG, "tunnel started handle=$handle fd=${pfd.fd}")
        return START_STICKY
    }

    private fun stopTunnel() {
        isUp = false
        if (handle != 0L) {
            RustTunnel.nativeStop(handle)
            handle = 0
        }
        try {
            tun?.close()
        } catch (_: Exception) {
        }
        tun = null
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {
        }
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    override fun onRevoke() {
        stopTunnel()
        stopSelf()
    }

    private fun buildNotification(): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(
            NotificationChannel("tunnel", "Tunnel", NotificationManager.IMPORTANCE_LOW)
        )
        return Notification.Builder(this, "tunnel")
            .setContentTitle("Yamabiko Rust")
            .setContentText("tunnel up")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val ACTION_STOP = "dev.yamabiko.rust.STOP"
        const val TAG = "YamabikoRust"

        /** Whether the service is holding a tunnel (read by the UI through the channel). */
        @Volatile
        var isUp = false
    }
}
