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
    private var pendingPerAppMode = "off"
    private var pendingPerApp: ArrayList<String> = arrayListOf()
    private var pendingSplit = "rule"
    private var pendingTunAddr = ""
    private var pendingDomestic = "cn"

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "yamabiko_rs")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "startVpn" -> {
                        val server = call.argument<String>("server") ?: ""
                        val password = call.argument<String>("password") ?: ""
                        val sni = call.argument<String>("sni") ?: "www.cloudflare.com"
                        val perAppMode = call.argument<String>("perAppMode") ?: "off"
                        val perApp = ArrayList(call.argument<List<String>>("perApp") ?: emptyList())
                        val split = call.argument<String>("split") ?: "rule"
                        val tunAddr = call.argument<String>("tunAddr") ?: ""
                        val domestic = call.argument<String>("domestic") ?: "cn"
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
                            pendingPerAppMode = perAppMode
                            pendingPerApp = perApp
                            pendingSplit = split
                            pendingTunAddr = tunAddr
                            pendingDomestic = domestic
                            startActivityForResult(prepare, REQ_VPN)
                        } else {
                            result.success(
                                startTunnel(server, password, sni, perAppMode, perApp, split, tunAddr, domestic)
                            )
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
                    "logs" -> result.success(RustTunnel.nativeLogs() ?: "")
                    "chnrouteInfo" -> result.success(RustTunnel.nativeChnrouteInfo() ?: "")
                    "countries" -> result.success(RustTunnel.nativeCountries() ?: "[]")
                    "domesticInfo" -> result.success(
                        RustTunnel.nativeDomesticInfo(call.argument<String>("cc") ?: "cn") ?: ""
                    )
                    "fetch" -> {
                        val addr = call.argument<String>("addr") ?: ""
                        val request = call.argument<String>("request") ?: ""
                        val maxBytes = call.argument<Number>("maxBytes")?.toInt() ?: (10 shl 20)
                        val timeoutMs = call.argument<Number>("timeoutMs")?.toLong() ?: 30000L
                        Thread {
                            val out = try {
                                RustTunnel.nativeFetch(addr, request, maxBytes, timeoutMs)
                            } catch (e: Throwable) {
                                null
                            }
                            runOnUiThread {
                                if (out != null) {
                                    result.success(out)
                                } else {
                                    result.error("fetch", "native fetch failed", null)
                                }
                            }
                        }.start()
                    }
                    "listApps" -> {
                        try {
                            val pm = packageManager
                            val apps = pm.getInstalledApplications(0)
                                .filter { pm.getLaunchIntentForPackage(it.packageName) != null }
                                .map {
                                    mapOf(
                                        "package" to it.packageName,
                                        "label" to pm.getApplicationLabel(it).toString()
                                    )
                                }
                                .sortedBy { (it["label"] ?: "").lowercase() }
                            result.success(apps)
                        } catch (e: Exception) {
                            result.success(emptyList<Map<String, String>>())
                        }
                    }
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

    private fun startTunnel(
        server: String,
        password: String,
        sni: String,
        perAppMode: String = "off",
        perApp: List<String> = emptyList(),
        split: String = "rule",
        tunAddr: String = "",
        domestic: String = "cn"
    ): Boolean {
        return try {
            startForegroundService(
                Intent(this, YamabikoRustVpnService::class.java).apply {
                    putExtra("server", server)
                    putExtra("password", password)
                    putExtra("sni", sni)
                    putExtra("perAppMode", perAppMode)
                    putStringArrayListExtra("perApp", ArrayList(perApp))
                    putExtra("split", split)
                    putExtra("tunAddr", tunAddr)
                    putExtra("domestic", domestic)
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
                r?.success(
                    startTunnel(
                        pendingServer, pendingPassword, pendingSni, pendingPerAppMode, pendingPerApp,
                        pendingSplit, pendingTunAddr, pendingDomestic
                    )
                )
            } else {
                r?.success(false)
            }
        }
    }

    companion object {
        private const val REQ_VPN = 7
    }
}
