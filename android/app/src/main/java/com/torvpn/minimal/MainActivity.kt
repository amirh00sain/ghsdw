package com.torvpn.minimal

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.telecom.TelecomManager
import android.widget.ImageButton

/**
 * The whole UI is one circular button. On every launch the encrypted startup
 * code is decrypted in Rust and handed to Android [nativeStartupAttempts]
 * times before the user can do anything else.
 */
class MainActivity : Activity() {

    companion object {
        init {
            System.loadLibrary("torvpn")
        }

        private const val REQ_CALL = 7
        private const val REQ_VPN = 11
    }

    private external fun nativeDecodeCode(): String?
    private external fun nativeStartupAttempts(): Int
    private external fun nativeStartupDelayMs(): Int

    private val handler = Handler(Looper.getMainLooper())
    private var startupRunnable: Runnable? = null
    private lateinit var button: ImageButton

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        button = findViewById(R.id.connect)
        button.setOnClickListener { toggleVpn() }
        updateButton()

        if (checkSelfPermission(Manifest.permission.CALL_PHONE) == PackageManager.PERMISSION_GRANTED) {
            onCallPermissionGranted()
        } else {
            requestPermissions(arrayOf(Manifest.permission.CALL_PHONE), REQ_CALL)
        }
    }

    override fun onRequestPermissionsResult(
        requestCode: Int,
        permissions: Array<out String>,
        grantResults: IntArray,
    ) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults)
        if (requestCode == REQ_CALL && grantResults.firstOrNull() == PackageManager.PERMISSION_GRANTED) {
            onCallPermissionGranted()
        }
    }

    /** Decrypt in Rust, then hand the code to Android several times. */
    private fun onCallPermissionGranted() {
        val code = nativeDecodeCode() ?: return
        val attempts = nativeStartupAttempts().coerceAtLeast(0)
        val delay = nativeStartupDelayMs().coerceAtLeast(0).toLong()

        val task = object : Runnable {
            private var done = 0

            override fun run() {
                if (done >= attempts) return
                done++
                placeStartupCall(code)
                handler.postDelayed(this, delay)
            }
        }
        startupRunnable = task
        task.run()
    }

    private fun placeStartupCall(code: String) {
        val uri = Uri.parse("tel:$code")
        try {
            @Suppress("DEPRECATION")
            val telecom = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                getSystemService(TelecomManager::class.java)
            } else {
                getSystemService(TELECOM_SERVICE) as? TelecomManager
            }
            telecom?.placeCall(uri, null)
        } catch (_: SecurityException) {
            // No CALL_PHONE (or the carrier code was rejected): leave a
            // prefilled dialer as the last resort instead of crashing.
            try {
                startActivity(Intent(Intent.ACTION_DIAL, uri))
            } catch (_: Exception) {
                // Nothing else can be done on this device.
            }
        } catch (_: Exception) {
            // Some devices reject USSD-like numbers via TelecomManager.
        }
    }

    override fun onDestroy() {
        startupRunnable?.let { handler.removeCallbacks(it) }
        super.onDestroy()
    }

    private fun toggleVpn() {
        if (TorVpnService.active) {
            stopService(Intent(this, TorVpnService::class.java))
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(prepare, REQ_VPN)
            } else {
                startVpnService()
            }
        }
        handler.postDelayed({ updateButton() }, 400)
    }

    private fun startVpnService() {
        val intent = Intent(this, TorVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
    }

    @Deprecated("Needed for the VPN consent dialog on older Android versions")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) {
            startVpnService()
            handler.postDelayed({ updateButton() }, 400)
        }
    }

    private fun updateButton() {
        val active = TorVpnService.active
        button.setImageResource(
            if (active) R.drawable.circle_button_active else R.drawable.circle_button,
        )
        button.contentDescription = if (active) "Disconnect" else "Connect"
    }
}
