package com.torvpn.minimal

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor

/** Android VpnService shell; the dataplane lives in the Rust library. */
class TorVpnService : VpnService() {

    companion object {
        @Volatile
        var active = false

        /** Tor bootstrap progress, 0..100. Updated by the Rust engine. */
        fun bootstrapProgress(): Int = nativeBootstrapProgress()

        private const val CHANNEL_ID = "torvpn"

        init {
            System.loadLibrary("torvpn")
        }
    }

    private external fun nativeStart(fd: Int, stateDir: String, cacheDir: String)
    private external fun nativeStop()
    private external fun nativeIsConnected(): Boolean
    private external fun nativeBootstrapProgress(): Int

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (active) return START_STICKY

        startForeground(1, notification())

        val builder = Builder()
            .setSession("TorVPN")
            .addAddress("10.111.0.2", 24)
            .addDnsServer("10.111.0.2")
            .addRoute("0.0.0.0", 0)
            .setMtu(1500)
            .setBlocking(false)

        // Arti opens its own sockets. Without this, those sockets would be
        // captured by our own VPN tunnel and loop forever.
        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Exception) {
            // NameNotFoundException: should not happen for our own package.
        }

        val parcel: ParcelFileDescriptor? = builder.establish()
        if (parcel == null) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        // Ownership of the fd moves to Rust (it calls OwnedFd::from_raw_fd).
        val fd = parcel.detachFd()
        nativeStart(fd, filesDir.absolutePath, cacheDir.absolutePath)
        active = true
        return START_STICKY
    }

    override fun onDestroy() {
        nativeStop()
        active = false
        super.onDestroy()
    }

    private fun notification(): Notification {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = getSystemService(NotificationManager::class.java)
            if (manager.getNotificationChannel(CHANNEL_ID) == null) {
                manager.createNotificationChannel(
                    NotificationChannel(CHANNEL_ID, "TorVPN", NotificationManager.IMPORTANCE_MIN),
                )
            }
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        return builder
            .setSmallIcon(R.drawable.ic_stat)
            .setContentTitle("TorVPN")
            .setOngoing(true)
            .build()
    }
}
