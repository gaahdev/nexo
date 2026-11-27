package com.nexo.messenger.security

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import android.webkit.JavascriptInterface
import androidx.core.content.FileProvider
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * NEXO Native Android Security, Voice Recorder & Package Installer Module
 */
class NexoSecurityModule(private val activity: Activity) {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val MASTER_KEY_ALIAS = "NEXO_HARDWARE_MASTER_KEY_V1"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val PREFS_NAME = "nexo_keystore_vault_v1"
    }

    private var voiceRecorder: MediaRecorder? = null
    private var currentVoiceFile: File? = null
    private var voicePlayer: MediaPlayer? = null
    private var currentPlayFile: File? = null

    private fun getOrCreateHardwareKey(): SecretKey {
        val keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        val existing = keyStore.getEntry(MASTER_KEY_ALIAS, null) as? KeyStore.SecretKeyEntry
        if (existing != null) {
            return existing.secretKey
        }

        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            KEYSTORE_PROVIDER
        )
        val specBuilder = KeyGenParameterSpec.Builder(
            MASTER_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)

        keyGenerator.init(specBuilder.build())
        return keyGenerator.generateKey()
    }

    @JavascriptInterface
    fun setScreenProtectionEnabled(enabled: Boolean): Boolean {
        activity.runOnUiThread {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                activity.setRecentsScreenshotEnabled(false)
            }
        }
        return true
    }

    @JavascriptInterface
    fun keystoreSetItem(key: String, plaintext: String): Boolean {
        return try {
            val secretKey = getOrCreateHardwareKey()
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, secretKey)
            val iv = cipher.iv
            val ciphertext = cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8))

            val payload = Base64.encodeToString(iv, Base64.NO_WRAP) + ":" +
                    Base64.encodeToString(ciphertext, Base64.NO_WRAP)

            val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().putString(key, payload).apply()
            true
        } catch (e: Exception) {
            false
        }
    }

    @JavascriptInterface
    fun keystoreGetItem(key: String): String? {
        return try {
            val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            val stored = prefs.getString(key, null) ?: return null
            val parts = stored.split(":")
            if (parts.size != 2) return null

            val iv = Base64.decode(parts[0], Base64.NO_WRAP)
            val ciphertext = Base64.decode(parts[1], Base64.NO_WRAP)

            val secretKey = getOrCreateHardwareKey()
            val cipher = Cipher.getInstance(AES_GCM_TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            val plaintextBytes = cipher.doFinal(ciphertext)

            String(plaintextBytes, Charsets.UTF_8)
        } catch (e: Exception) {
            null
        }
    }

    @JavascriptInterface
    fun keystoreRemoveItem(key: String): Boolean {
        return try {
            val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
            prefs.edit().remove(key).apply()
            true
        } catch (e: Exception) {
            false
        }
    }

    @JavascriptInterface
    fun wipeEphemeralCache(): Int {
        var wipedFiles = 0
        try {
            val cacheDir: File = activity.cacheDir
            val random = SecureRandom()
            cacheDir.walkBottomUp().forEach { file ->
                if (file.isFile && file.name.startsWith("nexo_ephemeral_")) {
                    val len = file.length().toInt()
                    if (len in 1..(10 * 1024 * 1024)) {
                        val noise = ByteArray(len)
                        random.nextBytes(noise)
                        file.writeBytes(noise)
                    }
                    if (file.delete()) {
                        wipedFiles++
                    }
                }
            }
        } catch (_: Exception) {
        }
        return wipedFiles
    }

    /**
     * Native Android WhatsApp-style Microphone Voice Note Recorder (AAC/M4A)
     */
    @JavascriptInterface
    fun startNativeVoiceRecording(): Boolean {
        return try {
            cancelNativeVoiceRecording()
            val outFile = File(activity.cacheDir, "nexo_ephemeral_voice_${System.currentTimeMillis()}.m4a")
            currentVoiceFile = outFile

            val recorder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                MediaRecorder(activity)
            } else {
                @Suppress("DEPRECATION")
                MediaRecorder()
            }

            recorder.setAudioSource(MediaRecorder.AudioSource.MIC)
            recorder.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            recorder.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            recorder.setAudioSamplingRate(44100)
            recorder.setAudioEncodingBitRate(64000)
            recorder.setOutputFile(outFile.absolutePath)
            recorder.prepare()
            recorder.start()
            voiceRecorder = recorder
            true
        } catch (e: Exception) {
            cancelNativeVoiceRecording()
            false
        }
    }

    @JavascriptInterface
    fun stopNativeVoiceRecordingDataUrl(): String? {
        return try {
            val recorder = voiceRecorder ?: return null
            voiceRecorder = null
            try {
                recorder.stop()
            } finally {
                recorder.release()
            }

            val file = currentVoiceFile ?: return null
            currentVoiceFile = null
            if (!file.exists() || file.length() == 0L) return null

            val bytes = file.readBytes()
            // Securely wipe temporary audio file immediately after reading into memory
            val random = SecureRandom()
            val noise = ByteArray(bytes.size)
            random.nextBytes(noise)
            file.writeBytes(noise)
            file.delete()

            "data:audio/mp4;base64," + Base64.encodeToString(bytes, Base64.NO_WRAP)
        } catch (e: Exception) {
            cancelNativeVoiceRecording()
            null
        }
    }

    @JavascriptInterface
    fun cancelNativeVoiceRecording(): Boolean {
        try {
            voiceRecorder?.let {
                try {
                    it.stop()
                } catch (_: Exception) {
                }
                try {
                    it.release()
                } catch (_: Exception) {
                }
            }
        } catch (_: Exception) {
        }
        voiceRecorder = null
        try {
            currentVoiceFile?.let {
                if (it.exists()) it.delete()
            }
        } catch (_: Exception) {
        }
        currentVoiceFile = null
        return true
    }

    @JavascriptInterface
    fun playNativeAudioDataUrl(dataUrlOrBase64: String): Boolean {
        return try {
            stopNativeAudioPlayback()
            val cleanBase64 = if (dataUrlOrBase64.contains(",")) {
                dataUrlOrBase64.substringAfter(",")
            } else {
                dataUrlOrBase64
            }
            val audioBytes = Base64.decode(cleanBase64, Base64.DEFAULT)
            if (audioBytes.isEmpty()) return false

            val ext = when {
                dataUrlOrBase64.contains("audio/webm") -> ".webm"
                dataUrlOrBase64.contains("audio/wav") -> ".wav"
                dataUrlOrBase64.contains("audio/ogg") -> ".ogg"
                else -> ".m4a"
            }

            val playFile = File(activity.cacheDir, "nexo_ephemeral_play_${System.currentTimeMillis()}$ext")
            playFile.writeBytes(audioBytes)
            currentPlayFile = playFile

            val player = MediaPlayer().apply {
                setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                        .build()
                )
                setDataSource(playFile.absolutePath)
                setOnCompletionListener {
                    stopNativeAudioPlayback()
                }
                prepare()
                start()
            }
            voicePlayer = player
            true
        } catch (e: Exception) {
            stopNativeAudioPlayback()
            false
        }
    }

    @JavascriptInterface
    fun stopNativeAudioPlayback(): Boolean {
        try {
            voicePlayer?.let {
                try {
                    if (it.isPlaying) it.stop()
                } catch (_: Exception) {
                }
                try {
                    it.release()
                } catch (_: Exception) {
                }
            }
        } catch (_: Exception) {
        }
        voicePlayer = null
        try {
            currentPlayFile?.let { file ->
                if (file.exists()) {
                    val len = file.length().toInt()
                    if (len in 1..(5 * 1024 * 1024)) {
                        val noise = ByteArray(len)
                        SecureRandom().nextBytes(noise)
                        file.writeBytes(noise)
                    }
                    file.delete()
                }
            }
        } catch (_: Exception) {
        }
        currentPlayFile = null
        return true
    }

    @JavascriptInterface
    fun installApkBase64(fileName: String, dataUrlOrBase64: String): Boolean {
        return try {
            val cleanBase64 = if (dataUrlOrBase64.contains(",")) {
                dataUrlOrBase64.substringAfter(",")
            } else {
                dataUrlOrBase64
            }
            val apkBytes = Base64.decode(cleanBase64, Base64.DEFAULT)
            val safeName = fileName.replace(Regex("[^a-zA-Z0-9._-]"), "_").let {
                if (it.endsWith(".apk", ignoreCase = true)) it else "$it.apk"
            }

            val apkFile = File(activity.cacheDir, safeName)
            apkFile.writeBytes(apkBytes)

            val apkUri: Uri = FileProvider.getUriForFile(
                activity,
                "${activity.packageName}.fileprovider",
                apkFile
            )

            activity.runOnUiThread {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                    !activity.packageManager.canRequestPackageInstalls()
                ) {
                    val settingsIntent = Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:${activity.packageName}")
                    )
                    activity.startActivity(settingsIntent)
                }

                val installIntent = Intent(Intent.ACTION_VIEW).apply {
                    setDataAndType(apkUri, "application/vnd.android.package-archive")
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                activity.startActivity(installIntent)
            }
            true
        } catch (e: Exception) {
            false
        }
    }
}
