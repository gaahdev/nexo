package com.nexo.messenger.security

import android.app.Activity
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import android.webkit.JavascriptInterface
import java.io.File
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * NEXO Native Android Security Module (Hardware Keystore AES-256-GCM + FLAG_SECURE Bridge)
 *
 * Implements (Sections 13, 14, 22):
 * 1. WindowManager.LayoutParams.FLAG_SECURE on the host Activity window to block screenshots,
 *    screen recording, Google Assistant screen capture, and non-secure display casting.
 * 2. Android 13+ (API 33+) setRecentsScreenshotEnabled(false) to prevent task switcher thumbnail leaks.
 * 3. Hardware-backed Android Keystore (AES-256-GCM) encryption/decryption for local private keys,
 *    session ratchets, and PIN hashes so secrets never touch disk in plaintext.
 * 4. Secure cryptographic zeroization of temporary media cache files.
 */
class NexoSecurityModule(private val activity: Activity) {

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val MASTER_KEY_ALIAS = "NEXO_HARDWARE_MASTER_KEY_V1"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val PREFS_NAME = "nexo_keystore_vault_v1"
    }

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
            if (enabled) {
                activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                activity.setRecentsScreenshotEnabled(!enabled)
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
}
