package dev.yamabiko.rust

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

/** One button, one status line. The server settings come in as intent extras. */
class MainActivity : Activity() {
    private lateinit var status: TextView
    private lateinit var button: Button
    private var server = ""
    private var password = ""
    private var sni = "www.cloudflare.com"
    private var running = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        server = intent?.getStringExtra("server") ?: ""
        password = intent?.getStringExtra("password") ?: ""
        sni = intent?.getStringExtra("sni") ?: sni
        val lay = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 120, 48, 48)
        }
        status = TextView(this).apply {
            text = if (server.isEmpty()) "no server extra" else "server: $server"
        }
        button = Button(this).apply { text = "Connect" }
        lay.addView(status)
        lay.addView(button)
        setContentView(lay)
        button.setOnClickListener {
            if (running) disconnect() else connect()
        }
        if (intent?.getBooleanExtra("auto", false) == true) connect()
    }

    private fun connect() {
        if (server.isEmpty() || password.isEmpty()) {
            status.text = "start with --es server HOST:PORT --es password PW"
            return
        }
        val prompt = VpnService.prepare(this)
        if (prompt != null) {
            startActivityForResult(prompt, 1)
            return
        }
        startService(
            Intent(this, YamabikoRustVpnService::class.java).apply {
                putExtra("server", server)
                putExtra("password", password)
                putExtra("sni", sni)
            }
        )
        running = true
        button.text = "Disconnect"
        status.text = "connecting to $server"
    }

    private fun disconnect() {
        startService(
            Intent(this, YamabikoRustVpnService::class.java).setAction(YamabikoRustVpnService.ACTION_STOP)
        )
        running = false
        button.text = "Connect"
        status.text = "stopped"
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 1 && resultCode == RESULT_OK) connect()
    }
}
