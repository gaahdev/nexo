package com.nexo.messenger

import android.Manifest
import android.annotation.SuppressLint
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.webkit.PermissionRequest
import android.webkit.ValueCallback
import android.webkit.WebChromeClient
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import com.nexo.messenger.security.NexoSecurityModule

/**
 * NEXO MainActivity
 *
 * 1. Permanently enforces FLAG_SECURE to block screenshots, screen recording, and recents thumbnails.
 * 2. Requests CAMERA, RECORD_AUDIO, and Notification/Media permissions immediately upon app startup.
 * 3. Implements WebChromeClient.onPermissionRequest and onShowFileChooser so microphone voice recording,
 *    camera/gallery view-once photos, and .APK file pickers work seamlessly inside the app.
 */
class MainActivity : AppCompatActivity() {

    private lateinit var webView: WebView
    private var fileUploadCallback: ValueCallback<Array<Uri>>? = null

    private val fileChooserLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        val callback = fileUploadCallback
        fileUploadCallback = null
        if (callback == null) return@registerForActivityResult

        if (result.resultCode == Activity.RESULT_OK) {
            val dataUri = result.data?.data
            val clipData = result.data?.clipData
            when {
                dataUri != null -> callback.onReceiveValue(arrayOf(dataUri))
                clipData != null && clipData.itemCount > 0 -> {
                    val uris = Array(clipData.itemCount) { i -> clipData.getItemAt(i).uri }
                    callback.onReceiveValue(uris)
                }
                else -> callback.onReceiveValue(null)
            }
        } else {
            callback.onReceiveValue(null)
        }
    }

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(null)

        // Permanently enforce FLAG_SECURE
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }

        // Request Camera and Microphone (Audio) permissions immediately on startup
        requestCameraAndAudioPermissionsOnStart()

        webView = WebView(this).apply {
            setBackgroundColor(Color.parseColor("#0B141A"))
            settings.javaScriptEnabled = true
            settings.domStorageEnabled = true
            settings.mediaPlaybackRequiresUserGesture = false
            settings.cacheMode = WebSettings.LOAD_NO_CACHE
            settings.allowFileAccess = true
            settings.allowContentAccess = true
            webViewClient = WebViewClient()
            webChromeClient = object : WebChromeClient() {
                override fun onPermissionRequest(request: PermissionRequest?) {
                    request?.let {
                        runOnUiThread {
                            it.grant(it.resources)
                        }
                    }
                }

                override fun onShowFileChooser(
                    webView: WebView?,
                    filePathCallback: ValueCallback<Array<Uri>>?,
                    fileChooserParams: FileChooserParams?
                ): Boolean {
                    fileUploadCallback?.onReceiveValue(null)
                    fileUploadCallback = filePathCallback

                    val intent = try {
                        fileChooserParams?.createIntent() ?: Intent(Intent.ACTION_GET_CONTENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                        }
                    } catch (_: Exception) {
                        Intent(Intent.ACTION_GET_CONTENT).apply {
                            addCategory(Intent.CATEGORY_OPENABLE)
                            type = "*/*"
                        }
                    }

                    return try {
                        fileChooserLauncher.launch(Intent.createChooser(intent, "Selecionar arquivo"))
                        true
                    } catch (_: Exception) {
                        fileUploadCallback = null
                        false
                    }
                }
            }
            addJavascriptInterface(NexoSecurityModule(this@MainActivity), "NexoAndroidKeystore")
            loadUrl("file:///android_asset/index.html")
        }

        setContentView(webView)
    }

    private fun requestCameraAndAudioPermissionsOnStart() {
        val requiredPermissions = mutableListOf(
            Manifest.permission.CAMERA,
            Manifest.permission.RECORD_AUDIO
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            requiredPermissions.add(Manifest.permission.POST_NOTIFICATIONS)
        }

        val missing = requiredPermissions.filter {
            ContextCompat.checkSelfPermission(this, it) != PackageManager.PERMISSION_GRANTED
        }

        if (missing.isNotEmpty()) {
            ActivityCompat.requestPermissions(this, missing.toTypedArray(), 1001)
        }
    }

    override fun onPause() {
        super.onPause()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        webView.evaluateJavascript("window.onNexoAppBackground && window.onNexoAppBackground(true);", null)
    }

    override fun onResume() {
        super.onResume()
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        webView.evaluateJavascript("window.onNexoAppBackground && window.onNexoAppBackground(false);", null)
    }
}
