package app.sentinelx.agent

import java.util.UUID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** What is concluded from what devices announce, and what is not. */
class AroundTest {
    private fun net(ssid: String?, bssid: String = "02:11:22:33:44:55", security: String = "[WPA2-PSK-CCMP][ESS]", signal: Int = -60, mhz: Int = 2437) = Beacon(ssid, bssid, security, signal, mhz)
    private fun one(b: Beacon) = networks(listOf(b), null).single()

    @Test
    fun cameraNamesAreWholeWords() {
        listOf("IPC-4F2A", "Tapo_Cam_1234", "MV12345678", "ipcam", "My-Webcam", "EZVIZ_98", "GoPro 11", "NVR", "dash cam", "Cam1").forEach { assertTrue(it, cameraName(it)) }
        listOf("Camille's iPhone", "Campus WiFi", "Cambridge", "Webcampaign", "MVP", "Home", "Scamper", "TP-Link_4F2A", null).forEach { assertFalse("$it", cameraName(it)) }
    }

    @Test
    fun aGuessedCameraIsOnlyPossible() {
        val byName = one(net("IPC-4F2A", security = "[ESS]"))
        assertEquals(Kind.CAMERA, byName.kind)
        assertFalse(byName.says)
        assertEquals("Possible camera", byName.label)
        val byMaker = one(net("Lobby", "44:19:B6:00:00:01"))
        assertEquals(Kind.CAMERA, byMaker.kind)
        assertTrue(byMaker.why.any { "Hikvision" in it })
        assertEquals(Kind.NETWORK, one(net("Lobby")).kind)
    }

    @Test
    fun readsTheProtection() {
        assertEquals(Lock.GOOD, lock("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]"))
        assertEquals(Lock.GOOD, lock("[WPA-PSK-TKIP][WPA2-PSK-CCMP][ESS]"))
        assertEquals(Lock.GOOD, lock("[RSN-SAE-CCMP][ESS]"))
        assertEquals(Lock.WEAK, lock("[WPA-PSK-TKIP][ESS]"))
        assertEquals(Lock.WEAK, lock("[WEP][ESS]"))
        assertEquals(Lock.PRIVATE, lock("[RSN-OWE-CCMP][ESS]".replace("RSN-", "")))
        assertEquals(Lock.OPEN, lock("[ESS]"))
        assertEquals(Lock.OPEN, lock(""))
    }

    @Test
    fun joinsTransmittersButNotAnOpenCopy() {
        val found = networks(
            listOf(net("Home", "02:00:00:00:00:01", signal = -70), net("Home", "02:00:00:00:00:02", signal = -50, mhz = 5180), net("Home", "02:00:00:00:00:03", "[ESS]"), net(null, "02:00:00:00:00:04"), net("", "02:00:00:00:00:05")),
            "02:00:00:00:00:01",
        )
        assertEquals(4, found.size)
        val real = found.single { it.own }
        assertEquals(-50, real.signal)
        assertNull(real.warning)
        assertTrue("2.4 GHz and 5 GHz" in real.why)
        val copy = found.single { it.name == "Home" && !it.own }
        assertTrue(copy.warning!!.contains("same name"))
        assertEquals(2, found.count { it.name == "Hidden network" && !it.named })
    }

    private fun apple(vararg bytes: Int) = mapOf(0x004C to ByteArray(bytes.size) { bytes[it].toByte() })

    @Test
    fun tellsTagsFromPhones() {
        val airtag = bluetooth(Advert("A", -50, makers = apple(0x12, 0x19, 0x10, 1, 2)))
        assertEquals(Kind.TRACKER, airtag.kind)
        assertEquals("AirTag", airtag.name)
        assertEquals("Possible tracking tag", airtag.label)
        assertTrue(airtag.findable)
        assertTrue(airtag.warning != null)
        // An iPhone without a connection sends the same message with another kind.
        assertEquals(Kind.OTHER, bluetooth(Advert("B", -50, makers = apple(0x12, 0x19, 0x00, 1, 2))).kind)
        assertEquals(Kind.OTHER, bluetooth(Advert("C", -50, makers = apple(0x12))).kind)
        val common = bluetooth(Advert("D", -50, data = mapOf(0xFCB2 to byteArrayOf(1, 0))))
        assertTrue(common.says && common.warning != null)
        assertNull("the owner is near", bluetooth(Advert("E", -50, data = mapOf(0xFCB2 to byteArrayOf(1, 1)))).warning)
        assertNull("the owner's own", bluetooth(Advert("F", -50, services = setOf(0xFD5A)), paired = true).warning)
        assertEquals("Tile tag", bluetooth(Advert("G", -50, services = setOf(0xFEED))).name)
        assertEquals(Kind.OTHER, bluetooth(Advert("H", -50, data = mapOf(0xFCB2 to byteArrayOf()))).kind)
    }

    @Test
    fun usesTheClassThatADeviceGivesItself() {
        assertEquals(Kind.SCREEN, bluetooth(Advert("A", -50, "Living room", major = 0x0400, type = 0x043C)).kind)
        assertEquals(Kind.SOUND, bluetooth(Advert("A", -50, "Buds", major = 0x0400, type = 0x0404)).kind)
        val camera = bluetooth(Advert("A", -50, "X", major = 0x0600, type = 0x0620))
        assertTrue(camera.kind == Kind.CAMERA && camera.says)
        assertEquals(Kind.PHONE, bluetooth(Advert("A", -50, major = 0x0200, type = 0x020C)).kind)
        assertFalse("a stranger's phone is not searched for", bluetooth(Advert("A", -50, major = 0x0200)).findable)
        assertEquals("Samsung device", bluetooth(Advert("A", -50, makers = mapOf(0x0075 to byteArrayOf()))).name)
    }

    @Test
    fun remembersWhatWasHeardBefore() {
        val both = Advert("A", -80).after(Advert("A", -50, "Watch", services = setOf(0x180D)))
        assertEquals("Watch", both.name)
        assertEquals(-60, both.signal)
        assertEquals(Kind.WEARABLE, bluetooth(both).kind)
    }

    @Test
    fun readsShortNumbersOnlyFromStandardServices() {
        assertEquals(0xFD5A, short(UUID.fromString("0000fd5a-0000-1000-8000-00805f9b34fb")))
        assertNull(short(UUID.fromString("0000fd5a-0000-1000-8000-00805f9b34fc")))
        assertNull(short(UUID.fromString("0000fd5a-1234-1000-8000-00805f9b34fb")))
    }

    @Test
    fun cleansNamesFromStrangers() {
        assertEquals("a b", clean(" a\n\n\u202Eb\u0000 "))
        assertNull(clean("\u200B\n"))
        assertEquals(48, clean("x".repeat(500))!!.length)
    }

    @Test
    fun judgesDevicesOnTheOwnNetwork() {
        assertEquals("Camera", home(Host("192.168.1.9", onvif = true)).label)
        assertEquals("Possible camera", home(Host("192.168.1.9", setOf(554), streams = true)).label)
        // An open door alone is not yet a camera.
        assertEquals(Kind.OTHER, home(Host("192.168.1.9", setOf(554))).kind)
        assertEquals("Possible camera", home(Host("192.168.1.9", setOf(37777))).label)
        assertEquals(Kind.ROUTER, home(Host("192.168.1.1", setOf(80, 8554), streams = true, gateway = true)).kind)
        assertEquals("Your laptop", home(Host("192.168.1.5", laptop = true)).name)
        assertEquals("Device 9", home(Host("192.168.1.9")).name)
        assertTrue("Telnet" in home(Host("192.168.1.9", setOf(23))).warning!!)
        assertEquals(Kind.SCREEN, home(Host("192.168.1.9", services = setOf("_googlecast"), names = setOf("Den"))).kind)
        assertEquals(Kind.OTHER, home(Host("192.168.1.9", names = setOf("Tvs and more"))).kind)
    }

    @Test
    fun strongSignalsStandNear() {
        fun at(dbm: Int) = Waters.reach(Thing("x", Via.WIFI, Kind.NETWORK, "x", true, dbm))
        assertTrue(at(-40) < at(-60) && at(-60) < at(-90) && at(-90) < 1f)
        assertEquals(1f, Waters.reach(home(Host("192.168.1.9"))), 0f)
        assertEquals(at(-200), at(-98), 0f)
    }
}
