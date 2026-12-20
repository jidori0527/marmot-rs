package dev.yamabiko.rust

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/** Flutter shell + the `yamabiko_rs` channel: starts and reads the Rust tunnel. */
class MainActivity : FlutterActivity() {
    private var pendingResult: MethodChannel.Result? = null
    private var pendingServer = ""
    private var pendingPassword = ""
    private var pendingSni = "www.cloudflare.com"

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "yamabiko_rs")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "startVpn" -> {
                        val server = call.argument<String>("server") ?: ""
                        val password = call.argument<String>("password") ?: ""
                        val sni = call.argument<String>("sni") ?: "www.cloudflare.com"
                        if (server.isEmpty() || password.isEmpty()) {
                            result.error("config", "server and password are required", null)
                            return@setMethodCallHandler
                        }
                        val prepare = VpnService.prepare(this)
                        if (prepare != null) {
                            pendingResult = result
                            pendingServer = server
                            pendingPassword = password
                            pendingSni = sni
                            startActivityForResult(prepare, REQ_VPN)
                        } else {
                            result.success(startTunnel(server, password, sni))
                        }
                    }
                    "stopVpn" -> {
                        startService(
                            Intent(this, YamabikoRustVpnService::class.java)
                                .setAction(YamabikoRustVpnService.ACTION_STOP)
                        )
                        result.success(true)
                    }
                    "vpnActive" -> result.success(YamabikoRustVpnService.isUp)
                    "stats" -> result.success(RustTunnel.nativeStats())
                    "openUrl" -> {
                        val url = call.argument<String>("url") ?: ""
                        if (url.isEmpty()) {
                            result.success(false)
                            return@setMethodCallHandler
                        }
                        try {
                            startActivity(
                                Intent(Intent.ACTION_VIEW, android.net.Uri.parse(url))
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                            )
                            result.success(true)
                        } catch (e: Exception) {
                            result.success(false)
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }

    private fun startTunnel(server: String, password: String, sni: String): Boolean {
        return try {
            startForegroundService(
                Intent(this, YamabikoRustVpnService::class.java).apply {
                    putExtra("server", server)
                    putExtra("password", password)
                    putExtra("sni", sni)
                }
            )
            true
        } catch (e: Exception) {
            false
        }
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN) {
            val r = pendingResult
            pendingResult = null
            if (resultCode == Activity.RESULT_OK) {
                r?.success(startTunnel(pendingServer, pendingPassword, pendingSni))
            } else {
                r?.success(false)
            }
        }
    }

    companion object {
        private const val REQ_VPN = 7
    }
}
