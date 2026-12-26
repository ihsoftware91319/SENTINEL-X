package app.sentinelx.agent

import java.io.IOException
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

class SoftwareSigner : DeviceSigner {
    private val pair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    override val publicKeyPem =
        "-----BEGIN PUBLIC KEY-----\n${Base64.getMimeEncoder().encodeToString(pair.public.encoded)}\n-----END PUBLIC KEY-----\n"

    override fun sign(message: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run { initSign(pair.private); update(message); sign() }
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class ClientTest {
    @Test
    fun canonicalRequestMatchesTheBackend() {
        // The same vector is asserted in backend/tests/test_platform.py.
        assertEquals(
            "f01e7b16b05c9251e017d39d2a51050b5d6e6987a9e7d973ff385999c07092e1",
            sha256(canonicalRequest("dev-1", "POST", "/api/v1/agent/heartbeat", "1700000000", "abcdefghijklmnop", "{}".toByteArray())).hex(),
        )
    }

    @Test
    fun serverAddresses() {
        assertEquals("https://192.168.1.10:8765", normalizeServer(" 192.168.1.10:8765/ "))
        assertEquals("https://laptop.lan", normalizeServer("https://laptop.lan"))
        listOf("http://192.168.1.10", "", "https://", "192.168.1.10/path", "https:", "192.168.1.10:", "user@host", "a b").forEach {
            assertThrows(it, IllegalArgumentException::class.java) { normalizeServer(it) }
        }
    }

    @Test
    fun searchesByItselfOnlyWhereTheLaptopWas() {
        val home = neighbours("192.168.1.20", 24).first
        val hour = 3_600_000L
        assertTrue(maySearch("192.168.1.10", home, eager = false, searchedAt = 0, now = 9 * hour))
        assertFalse(maySearch("192.168.1.10", home, eager = false, searchedAt = 9 * hour - 1, now = 9 * hour))
        assertTrue("the owner waits", maySearch("192.168.1.10", home, eager = true, searchedAt = 9 * hour - 1, now = 9 * hour))
        assertTrue("the clock was set back", maySearch("192.168.1.10", home, eager = false, searchedAt = 99 * hour, now = 9 * hour))
        assertFalse("another network", maySearch("192.168.0.10", home, eager = true, searchedAt = 0, now = 9 * hour))
        assertFalse("no Wi-Fi", maySearch("192.168.1.10", emptyList(), eager = true, searchedAt = 0, now = 9 * hour))
        assertFalse(maySearch(null, home, eager = true, searchedAt = 0, now = 9 * hour))
        assertEquals(null, findComputer(emptyList(), 1, "x"))
    }

    /** Runs only when scripts/test-android.sh has started a real backend. */
    @Test
    fun contractWithRealBackend() {
        val url = System.getenv("SENTINEL_TEST_URL").orEmpty()
        assumeTrue("no backend was started", url.isNotEmpty())
        val pin = System.getenv("SENTINEL_TEST_PIN").orEmpty()
        assertEquals(pin, fetchFingerprint(url))

        // The laptop has moved. Somebody else has the same door open and never says a word.
        val port = java.net.URI.create(url).port
        java.net.ServerSocket(port, 5, java.net.InetAddress.getByName("127.0.0.2")).use {
            val near = listOf("127.0.0.2", "127.0.0.3", "127.0.0.1")
            assertEquals("https://127.0.0.1:$port", findComputer(near, port, pin))
            assertEquals("another certificate", null, findComputer(listOf("127.0.0.1", "127.0.0.3"), port, "0".repeat(64)))
        }

        val signer = SoftwareSigner()
        val request = JSONObject().put("code", System.getenv("SENTINEL_TEST_CODE")).put("name", "Kotlin client")
            .put("platform", "android").put("agent_version", "0.7.0").put("public_key", signer.publicKeyPem).put("key_storage", "test")
        assertThrows(IOException::class.java) { SentinelClient(url, "0".repeat(64), signer).send("POST", "enroll", request) }

        val id = SentinelClient(url, pin, signer).send("POST", "enroll", request).getString("device_id")
        val client = SentinelClient(url, pin, signer, id)
        val context = androidx.test.core.app.ApplicationProvider.getApplicationContext<android.content.Context>()
        val probes = Probes(context, "android_software")
        val found = JSONArray().apply { probes.detect().forEach { put(it.toJson()) } }
        client.send("PUT", "capabilities", JSONObject().put("agent_version", "0.1.0").put("capabilities", found))
        assertEquals(900, client.send("POST", "heartbeat", probes.reading()).getInt("heartbeat_interval_seconds"))

        // Found away from home: both wait, arrive once, and a lost answer changes nothing.
        val history = memoryHistory()
        val phone = PHONE.copy(screenLock = false, apps = listOf(APP.copy(powers = setOf(Power.ACCESSIBILITY))))
        val seenAt = System.currentTimeMillis()
        history.record(phone, seenAt) { Rules.judge(phone, it, TODAY) }
        val away = SentinelClient("https://127.0.0.1:1", pin, signer, id)
        assertThrows(IOException::class.java) { catchUp(away, history, id) }
        assertEquals(2, history.waitingCount())
        client.send("POST", "events", JSONObject().put("events", JSONArray(history.waiting(9).map { it.report() })))
        catchUp(client, history, id)
        assertEquals(0, history.waitingCount())
        assertTrue(history.events().all { it.open })
        history.record(phone, seenAt + 1000) { Rules.judge(phone, it, TODAY) }
        catchUp(client, history, id)

        val stranger = SentinelClient(url, pin, SoftwareSigner(), id)
        val refused = assertThrows(ServerException::class.java) { stranger.send("POST", "heartbeat", JSONObject()) }
        assertEquals("bad_signature", refused.code)
        val late = SentinelClient(url, pin, signer, id, now = { 1_700_000_000 })
        assertEquals("clock_skew", assertThrows(ServerException::class.java) { late.send("POST", "heartbeat", JSONObject()) }.code)
    }
}
