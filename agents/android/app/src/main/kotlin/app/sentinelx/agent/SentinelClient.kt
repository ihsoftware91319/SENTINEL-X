package app.sentinelx.agent

import android.annotation.SuppressLint
import java.io.IOException
import java.net.URI
import java.net.URL
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.security.cert.X509Certificate
import java.util.Base64
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import org.json.JSONException
import org.json.JSONObject

/** Holds the device key. The private half never leaves the implementation. */
interface DeviceSigner {
    val publicKeyPem: String

    /** ECDSA P-256 with SHA-256, DER encoded. */
    fun sign(message: ByteArray): ByteArray
}

class ServerException(val status: Int, val code: String, message: String) : IOException(message)

fun ByteArray.hex(): String = joinToString("") { "%02x".format(it) }

fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

/** The exact bytes to sign. Must match canonical_request() in the backend. */
fun canonicalRequest(
    deviceId: String, method: String, path: String, timestamp: String, nonce: String, body: ByteArray,
): ByteArray =
    listOf("SENTINELX-V1", deviceId, method, path, timestamp, nonce, sha256(body).hex())
        .joinToString("\n").toByteArray()

/** Accepts "192.168.1.10:8765" or a full https address. Never plain HTTP. */
fun normalizeServer(input: String): String {
    val text = input.trim()
    require(!text.startsWith("http://", ignoreCase = true)) { "The address must use https, not http." }
    val address = if (text.startsWith("https://", ignoreCase = true)) text.substring(8) else text
    val uri = runCatching { URI("https://${address.removeSuffix("/")}") }.getOrNull()
    require(
        uri?.host != null && !uri.rawAuthority.endsWith(":") && uri.path.isNullOrEmpty() && uri.userInfo == null &&
            uri.query == null && uri.fragment == null,
    ) { "Enter an address like 192.168.1.10:8765" }
    return "https://${uri.rawAuthority}"
}

/**
 * Trusts exactly one certificate, identified by its SHA-256 fingerprint. The owner compares that
 * fingerprint with the dashboard once, so no public authority is involved. Lint warns about custom
 * trust managers because most accept everything; this one accepts less than the default.
 */
@SuppressLint("CustomX509TrustManager")
private class PinnedTrust(private val pin: String?) : X509TrustManager {
    var seen: String? = null

    override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {
        val fingerprint = sha256(chain[0].encoded).hex()
        seen = fingerprint
        if (pin == null || !MessageDigest.isEqual(fingerprint.toByteArray(), pin.toByteArray())) {
            throw CertificateException("The server certificate is not the one you confirmed.")
        }
        chain[0].checkValidity()
    }

    override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) =
        throw CertificateException("not a server")

    override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
}

private fun open(url: String, trust: PinnedTrust): HttpsURLConnection {
    val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf(trust), SecureRandom()) }
    return (URL(url).openConnection(java.net.Proxy.NO_PROXY) as HttpsURLConnection).apply {
        sslSocketFactory = context.socketFactory
        // The exact certificate is already pinned, which is stricter than matching a name.
        setHostnameVerifier { _, _ -> true }
        connectTimeout = 10_000
        readTimeout = 15_000
        instanceFollowRedirects = false
    }
}

/** Reads the server's fingerprint and aborts the handshake, so nothing is sent before consent. */
fun fetchFingerprint(server: String): String {
    val trust = PinnedTrust(null)
    try {
        open("$server/api/v1/health", trust).connect()
    } catch (e: IOException) {
        return trust.seen ?: throw e
    }
    throw IOException("The server did not present a certificate.")
}

/** Whether the computer with this certificate answers there. The handshake also proves that it holds the key. Nothing else is sent. */
fun isComputer(server: String, pin: String): Boolean = try {
    val connection = open("$server/api/v1/health", PinnedTrust(pin))
    try {
        connection.connect()
        true
    } finally {
        connection.disconnect()
    }
} catch (_: IOException) {
    false
}

class SentinelClient(
    private val server: String,
    private val pin: String,
    private val signer: DeviceSigner,
    private val deviceId: String = "enroll",
    private val now: () -> Long = { System.currentTimeMillis() / 1000 },
) {
    fun send(method: String, endpoint: String, payload: JSONObject): JSONObject {
        val path = "/api/v1/agent/$endpoint"
        val body = payload.toString().toByteArray()
        val timestamp = now().toString()
        val nonce = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(ByteArray(18).also(SecureRandom()::nextBytes))
        val signature = signer.sign(canonicalRequest(deviceId, method, path, timestamp, nonce, body))

        val connection = open(server + path, PinnedTrust(pin))
        try {
            connection.requestMethod = method
            connection.doOutput = true
            connection.setRequestProperty("Content-Type", "application/json")
            connection.setRequestProperty("X-Sentinel-Device", deviceId)
            connection.setRequestProperty("X-Sentinel-Timestamp", timestamp)
            connection.setRequestProperty("X-Sentinel-Nonce", nonce)
            connection.setRequestProperty("X-Sentinel-Signature", Base64.getEncoder().encodeToString(signature))
            // Left buffered on purpose: in streaming mode a 401 loses its explanation.
            connection.outputStream.use { it.write(body) }

            val status = connection.responseCode
            val stream = if (status in 200..299) connection.inputStream else connection.errorStream
            val text = stream?.use { it.readBytes().decodeToString() }.orEmpty()
            val json = try {
                if (text.isBlank()) JSONObject() else JSONObject(text)
            } catch (_: JSONException) {
                throw ServerException(status, "unknown", "The server sent an unreadable answer.")
            }
            if (status !in 200..299) {
                val error = json.optJSONObject("error")
                throw ServerException(
                    status, error?.optString("code") ?: "unknown", error?.optString("message") ?: "HTTP $status",
                )
            }
            return json
        } finally {
            connection.disconnect()
        }
    }
}
