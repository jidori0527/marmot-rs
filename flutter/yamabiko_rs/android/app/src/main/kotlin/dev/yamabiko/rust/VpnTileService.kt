package dev.yamabiko.rust

import android.app.PendingIntent
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import java.lang.ref.WeakReference

class VpnTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        visible = WeakReference(this)
        render()
    }

    override fun onStopListening() {
        if (visible?.get() === this) visible = null
        super.onStopListening()
    }

    private fun render() {
        val tile = qsTile ?: return
        val up = YamabikoRustVpnService.isUp
        tile.state = if (up) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.icon = Icon.createWithResource(
            this,
            if (up) R.drawable.ic_vpn_tile_on else R.drawable.ic_vpn_tile
        )
        tile.updateTile()
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun { toggle() } else toggle()
    }

    @Suppress("DEPRECATION")
    private fun toggle() {
        if (YamabikoRustVpnService.isUp) {
            // A foreground service keeps running when stopService() is called
            // from a tile listener, so ask the service to tear the tunnel down
            // through its own stop action instead.
            startService(
                Intent(this, YamabikoRustVpnService::class.java)
                    .setAction(YamabikoRustVpnService.ACTION_STOP)
            )
            // The start branch folds the shade via startActivityAndCollapse;
            // the stop branch has no launch, so collapse explicitly with an
            // activity that immediately returns (same trick the start branch's
            // translucent TileActionActivity uses).
            val stopIntent = Intent(this, TileStopActivity::class.java)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                .putExtra("background_mode", "transparent")
            if (Build.VERSION.SDK_INT >= 34) {
                startActivityAndCollapse(PendingIntent.getActivity(this, 0, stopIntent,
                    PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
            } else {
                startActivityAndCollapse(stopIntent)
            }
            return
        }
        val intent = Intent(this, TileActionActivity::class.java)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .putExtra("background_mode", "transparent")
        if (Build.VERSION.SDK_INT >= 34) {
            startActivityAndCollapse(PendingIntent.getActivity(this, 0, intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT))
        } else {
            startActivityAndCollapse(intent)
        }
    }

    companion object {
        private var visible: WeakReference<VpnTileService>? = null

        fun refresh(context: Context) {
            val app = context.applicationContext
            // Ask the system to rebind the tile even when it is not currently
            // visible (the shade is collapsed after a tap). Without this, MIUI
            // may keep the old icon until the next manual rebind.
            TileService.requestListeningState(
                app,
                ComponentName(app, VpnTileService::class.java)
            )
            android.os.Handler(android.os.Looper.getMainLooper()).post { visible?.get()?.render() }
        }
    }
}

// Private entry point: the exported launcher must never accept a start command.
class TileActionActivity : MainActivity() {
    override fun getDartEntrypointFunctionName() = "startFromTile"
}

/** Translucent no-op launched only to collapse the shade when stopping VPN. */
class TileStopActivity : android.app.Activity() {
    override fun onCreate(savedInstanceState: android.os.Bundle?) {
        super.onCreate(savedInstanceState)
        finish()
    }
}
