package app.sentinelx.agent

import android.annotation.SuppressLint
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64

/** The device key, created inside Android Keystore and not exportable from it. */
class KeystoreSigner private constructor(private val entry: KeyStore.PrivateKeyEntry) : DeviceSigner {

    override val publicKeyPem: String
        get() {
            val base64 = Base64.getMimeEncoder(64, "\n".toByteArray())
                .encodeToString(entry.certificate.publicKey.encoded)
            return "-----BEGIN PUBLIC KEY-----\n$base64\n-----END PUBLIC KEY-----\n"
        }

    override fun sign(message: ByteArray): ByteArray = Signature.getInstance("SHA256withECDSA").run {
        initSign(entry.privateKey)
        update(message)
        sign()
    }

    /** Where Android says the key lives, using the names the backend stores. */
    val storage: String get() = storageOf(entry.privateKey)

    companion object {
        private const val PROVIDER = "AndroidKeyStore"
        private const val ALIAS = "sentinel-device"

        private fun store() = KeyStore.getInstance(PROVIDER).apply { load(null) }

        fun load(): KeystoreSigner? =
            (store().getEntry(ALIAS, null) as? KeyStore.PrivateKeyEntry)?.let(::KeystoreSigner)

        fun delete() = store().deleteEntry(ALIAS)

        /** Replaces any earlier key: every enrollment gets a new identity. */
        fun create(): KeystoreSigner {
            delete()
            try {
                generate(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                generate(strongBox = false)
            }
            return checkNotNull(load()) { "Android did not store the new key." }
        }

        private fun generate(strongBox: Boolean) {
            val spec = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setIsStrongBoxBacked(strongBox)
                .build()
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
                .apply { initialize(spec) }.generateKeyPair()
        }

        private fun storageOf(key: PrivateKey): String {
            val info = KeyFactory.getInstance(key.algorithm, PROVIDER).getKeySpec(key, KeyInfo::class.java)
            if (Build.VERSION.SDK_INT >= 31) {
                return when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> "android_strongbox"
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "android_tee"
                    KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE -> "android_hardware"
                    else -> "android_software"
                }
            }
            @Suppress("DEPRECATION") // The only source of this fact before Android 12.
            return if (info.isInsideSecureHardware) "android_hardware" else "android_software"
        }
    }
}

data class Enrollment(val server: String, val pin: String, val deviceId: String, val name: String)

data class LastReport(val at: Long, val error: String?)

/** Local state. Nothing here is secret: the key itself stays in Android Keystore. */
class LocalState(context: Context) {
    private val prefs = context.getSharedPreferences("sentinel", Context.MODE_PRIVATE)

    /** Written with commit(): losing it after the server accepted the key would orphan the phone. */
    @get:SuppressLint("ApplySharedPref") @set:SuppressLint("ApplySharedPref")
    var enrollment: Enrollment?
        get() {
            return Enrollment(
                prefs.getString("server", null) ?: return null,
                prefs.getString("pin", null) ?: return null,
                prefs.getString("device", null) ?: return null,
                prefs.getString("name", null) ?: return null,
            )
        }
        set(value) {
            prefs.edit().clear().apply {
                if (value != null) {
                    putString("server", value.server).putString("pin", value.pin)
                    putString("device", value.deviceId).putString("name", value.name)
                }
            }.commit()
        }

    var lastReport: LastReport?
        get() = prefs.getLong("reported_at", 0).takeIf { it > 0 }?.let { LastReport(it, prefs.getString("report_error", null)) }
        set(value) {
            prefs.edit().putLong("reported_at", value?.at ?: 0).putString("report_error", value?.error).apply()
        }

    /** When the laptop was last looked for. */
    var searchedAt: Long
        get() = prefs.getLong("searched_at", 0)
        set(value) = prefs.edit().putLong("searched_at", value).apply()

    var revoked: Boolean
        get() = prefs.getBoolean("revoked", false)
        set(value) = prefs.edit().putBoolean("revoked", value).apply()
}
