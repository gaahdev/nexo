package com.nexo.messenger

import android.annotation.SuppressLint
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity
import com.nexo.messenger.security.NexoSecurityModule

/**
 * NEXO MainActivity
 *
 * Enforces FLAG_SECURE by default from window creation so that not even the first frame
 * can be captured via screenshots, screen recording, or the Android Recent Apps switcher.
 * Hosts the bundled NEXO application engine connected directly to the Android Keystore via NexoSecurityModule.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        // Prevent activity state restoration leakage and activate FLAG_SECURE immediately
        super.onCreate(null)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#06080C"))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = false // Use hardware Android Keystore instead of unencrypted DOM storage
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            settings.allowFileAccess = false
            settings.allowContentAccess = false
            webViewClient = WebViewClient()
            addJavascriptInterface(NexoSecurityModule(this@MainActivity), "NexoAndroidKeystore")
            loadUrl("file:///android_asset/index.html")
        }

        setContentView(webView)
    }

    override fun onPause() {
        super.onPause()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        webView.evaluateJavascript("window.onNexoAppBackground && window.onNexoAppBackground(true);", null)
    }

    override fun onResume() {
        super.onResume()
        webView.evaluateJavascript("window.onNexoAppBackground && window.onNexoAppBackground(false);", null)
    }
}
