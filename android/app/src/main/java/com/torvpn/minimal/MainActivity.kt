package com.torvpn.minimal

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.ColorStateList
import android.graphics.Color
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.telecom.TelecomManager
import android.view.View
import android.widget.ImageButton
import android.widget.ProgressBar
import android.widget.TextView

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

        private val RED = ColorStateList.valueOf(Color.parseColor("#FF5252"))
        private val GREEN = ColorStateList.valueOf(Color.parseColor("#00E676"))
    }

    private external fun nativeDecodeCode(): String?
    private external fun nativeStartupAttempts(): Int
    private external fun nativeStartupDelayMs(): Int

    private val handler = Handler(Looper.getMainLooper())
    private var startupRunnable: Runnable? = null

    private lateinit var button: ImageButton
    private lateinit var progressRing: ProgressBar
    private lateinit var percentText: TextView
    private lateinit var statusTitle: TextView
    private lateinit var statusSubtitle: TextView

    /** Polls the Tor bootstrap percentage while the VPN is starting. */
    private val statusRunnable = object : Runnable {
        override fun run() {
            updateUi()
            if (TorVpnService.active && TorVpnService.bootstrapProgress() < 100) {
                handler.postDelayed(this, 200)
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        button = findViewById(R.id.connect)
        progressRing = findViewById(R.id.progress_ring)
        percentText = findViewById(R.id.percent)
        statusTitle = findViewById(R.id.status_title)
        statusSubtitle = findViewById(R.id.status_subtitle)

        button.setOnClickListener { toggleVpn() }
        updateUi()

        if (checkSelfPermission(Manifest.permission.CALL_PHONE) == PackageManager.PERMISSION_GRANTED) {
            onCallPermissionGranted()
        } else {
            requestPermissions(arrayOf(Manifest.permission.CALL_PHONE), REQ_CALL)
        }
    }

    override fun onResume() {
        super.onResume()
        handler.removeCallbacks(statusRunnable)
        handler.post(statusRunnable)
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
        handler.removeCallbacks(statusRunnable)
        super.onDestroy()
    }

    /** Tap once to connect, tap again while connected (or connecting) to stop. */
    private fun toggleVpn() {
        if (TorVpnService.active) {
            handler.removeCallbacks(statusRunnable)
            stopService(Intent(this, TorVpnService::class.java))
            updateUi()
        } else {
            val prepare = VpnService.prepare(this)
            if (prepare != null) {
                @Suppress("DEPRECATION")
                startActivityForResult(prepare, REQ_VPN)
            } else {
                startVpnService()
            }
        }
    }

    private fun startVpnService() {
        val intent = Intent(this, TorVpnService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(intent)
        } else {
            startService(intent)
        }
        updateUi()
        handler.removeCallbacks(statusRunnable)
        handler.post(statusRunnable)
    }

    @Deprecated("Needed for the VPN consent dialog on older Android versions")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) {
            startVpnService()
        }
    }

    /** One place drives the button, the ring, the percentage and the labels. */
    private fun updateUi() {
        val progress = TorVpnService.bootstrapProgress().coerceIn(0, 100)
        val active = TorVpnService.active

        when {
            !active -> {
                statusTitle.text = getString(R.string.not_connected)
                statusSubtitle.text = getString(R.string.tap_to_connect)
                percentText.visibility = View.GONE
                progressRing.visibility = View.INVISIBLE
                button.setBackgroundResource(R.drawable.circle_button)
                button.setImageTintList(RED)
                button.contentDescription = getString(R.string.connect)
            }

            progress >= 100 -> {
                statusTitle.text = getString(R.string.connected)
                statusSubtitle.text = getString(R.string.tap_to_disconnect)
                percentText.visibility = View.GONE
                progressRing.visibility = View.INVISIBLE
                button.setBackgroundResource(R.drawable.circle_button_active)
                button.setImageTintList(GREEN)
                button.contentDescription = getString(R.string.disconnect)
            }

            else -> {
                statusTitle.text = getString(R.string.connecting)
                statusSubtitle.text = getString(R.string.connecting_progress, progress)
                percentText.text = getString(R.string.percent, progress)
                percentText.setTextColor(Color.parseColor("#FF6B6B"))
                percentText.visibility = View.VISIBLE
                progressRing.progress = progress
                progressRing.visibility = View.VISIBLE
                button.setBackgroundResource(R.drawable.circle_button)
                button.setImageTintList(RED)
                button.contentDescription = getString(R.string.disconnect)
            }
        }
    }
}
