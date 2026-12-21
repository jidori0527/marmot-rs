package dev.yamabiko.rust

import android.app.Activity
import android.app.DownloadManager
import android.content.Intent
import android.net.Uri
import android.net.VpnService
import android.os.Environment
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/** Flutter shell + the `yamabiko_rs` channel: starts and reads the Rust tunnel. */
open class MainActivity : FlutterActivity() {
    private var pendingResult: MethodChannel.Result? = null
    private var pendingServer = ""
    private var pendingPassword = ""
    private var pendingSni = "www.cloudflare.com"
    private var pendingPerAppMode = "off"
    private var pendingPerApp: ArrayList<String> = arrayListOf()
    private var pendingSplit = "rule"
    private var pendingTunAddr = ""
    private var pendingDomestic = "cn"
    private var pendingPaths = 1
    private var pendingRules = ""

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "yamabiko_rs")
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "finishTile" -> {
                        result.success(null)
                        if (this is TileActionActivity) {
                            if (call.arguments == true) {
                                startActivity(Intent(this, MainActivity::class.java)
                                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP))
                            }
                            finishAndRemoveTask()
                        }
                    }
                    "startVpn" -> {
                        val server = call.argument<String>("server") ?: ""
                        val password = call.argument<String>("password") ?: ""
                        val sni = call.argument<String>("sni") ?: "www.cloudflare.com"
                        val perAppMode = call.argument<String>("perAppMode") ?: "off"
                        val perApp = ArrayList(call.argument<List<String>>("perApp") ?: emptyList())
                        val split = call.argument<String>("split") ?: "rule"
                        val tunAddr = call.argument<String>("tunAddr") ?: ""
                        val domestic = call.argument<String>("domestic") ?: "cn"
                        val paths = call.argument<Number>("paths")?.toInt() ?: 1
                        val rules = call.argument<String>("rules") ?: ""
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
                            pendingPaths = paths
                            pendingRules = rules
                            startActivityForResult(prepare, REQ_VPN)
                        } else {
                            result.success(
                                startTunnel(server, password, sni, perAppMode, perApp, split, tunAddr, domestic, paths, rules)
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
                    "probe" -> {
                        val ps = call.argument<String>("server") ?: ""
                        val pp = call.argument<String>("password") ?: ""
                        val pn = call.argument<String>("sni") ?: "www.cloudflare.com"
                        Thread {
                            val ms = RustTunnel.nativeProbe(ps, pp, pn)
                            runOnUiThread { result.success(ms) }
                        }.start()
                    }
                    "filesDir" -> result.success(filesDir.absolutePath)
                    "tryName" -> {
                        val tr = call.argument<String>("rules") ?: ""
                        val th = call.argument<String>("host") ?: ""
                        Thread {
                            val out = RustTunnel.nativeTryName(tr, th)
                            runOnUiThread { result.success(out) }
                        }.start()
                    }
                    "stats" -> result.success(RustTunnel.nativeStats())
                    "downloadApk" -> {
                        val url = call.argument<String>("url") ?: ""
                        if (url.isEmpty()) {
                            result.success(false)
                        } else {
                            try {
                                val req = DownloadManager.Request(Uri.parse(url))
                                    .setTitle("Yamabiko Rust update")
                                    .setMimeType("application/vnd.android.package-archive")
                                    .setNotificationVisibility(
                                        DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED
                                    )
                                    .setDestinationInExternalFilesDir(
                                        this,
                                        Environment.DIRECTORY_DOWNLOADS,
                                        "yamabiko-rs-update.apk"
                                    )
                                (getSystemService(DOWNLOAD_SERVICE) as DownloadManager).enqueue(req)
                                result.success(true)
                            } catch (e: Exception) {
                                result.error("download", e.message, null)
                            }
                        }
                    }
                    "setForeground" -> {
                        RustTunnel.nativeSetForeground(call.arguments as? Boolean ?: true)
                        result.success(null)
                    }
                    "flows" -> result.success(RustTunnel.nativeFlows())
                    "decisions" -> result.success(RustTunnel.nativeDecisions())
                    "hosts" -> result.success(RustTunnel.nativeHosts())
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
        domestic: String = "cn",
        paths: Int = 1,
        rules: String = ""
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
                    putExtra("paths", paths.coerceIn(1, 8))
                    putExtra("rules", rules)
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
                        pendingSplit, pendingTunAddr, pendingDomestic, pendingPaths, pendingRules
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
