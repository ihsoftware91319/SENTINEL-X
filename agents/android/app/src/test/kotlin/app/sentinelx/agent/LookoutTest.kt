package app.sentinelx.agent

import android.Manifest
import android.app.Application
import android.app.NotificationManager
import android.location.LocationManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.SystemClock
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

private const val MINUTE = 60_000L
private const val DAY = Memory.DAY_MS
private const val START = 1_800_000_000_000L

/** What the lookout concludes, with made-up places, tags and neighbours. */
class LookoutRulesTest {
    private val router = Neighbour("192.168.1.1", "a4:11:22:33:44:01")
    private val tv = Neighbour("192.168.1.20", "a4:11:22:33:44:02")
    private val phone = Neighbour("192.168.1.21", "da:11:22:33:44:03")
    private val door = "02:00:00:00:00:01"

    private fun Memory.seen(at: Long, vararg all: Neighbour, through: String = door, by: Neighbour = router) = met("Maple", through, by, listOf(by) + all, emptyMap(), at)

    @Test
    fun readsTheNeighboursOfAndroid() {
        val text = """
            192.168.1.1 lladdr A4:11:22:33:44:01 REACHABLE
            192.168.1.20 dev wlan0 lladdr a4:11:22:33:44:02 STALE
            192.168.1.22 dev wlan0  FAILED
            192.168.1.23 dev wlan0  INCOMPLETE
            192.168.1.24 dev wlan0 lladdr a4:11:22:33:44:09 FAILED
            192.168.1.25 dev wlan0 lladdr 00:00:00:00:00:00 STALE
            224.0.0.1 dev wlan0 lladdr 01:00:5e:00:00:01 NOARP
            Cannot open netlink socket: Permission denied
        """
        assertEquals(listOf(router, tv), neighbourTable(text))
        assertTrue(madeUp(phone.mac))
        assertFalse(madeUp(tv.mac))
    }

    @Test
    fun learnsForADayThenTellsOfANewDeviceOnce() {
        val (first, nothing) = Memory().seen(START, tv)
        assertTrue(nothing.isEmpty())
        val visitor = Neighbour("192.168.1.30", "a4:11:22:33:44:30")
        val (learned, still) = first.seen(START + DAY - MINUTE, tv, visitor)
        assertTrue("the first day is for learning", still.isEmpty())
        val (after, found) = learned.seen(START + DAY + MINUTE, tv, visitor, phone)
        val finding = found.single()
        assertEquals("wifi.new_device", finding.rule)
        assertEquals("New on your Wi-Fi: a device that gives no name", finding.title)
        assertTrue("made up" in finding.reason)
        assertTrue("Hardware address" to phone.mac in finding.facts)
        assertTrue(after.seen(START + DAY + 11 * MINUTE, phone).second.isEmpty())
        // Another address from the router does not make it a new device.
        val moved = after.seen(START + DAY + 20 * MINUTE, phone.copy(ip = "192.168.1.99"))
        assertTrue(moved.second.isEmpty())
        assertEquals("192.168.1.99", moved.first.home("Maple")!!.devices.single { it.mac == phone.mac }.ip)
        assertEquals(4, moved.first.home("Maple")!!.devices.size)
    }

    @Test
    fun namesTheNewDeviceIfItDoes() {
        val memory = Memory().seen(START).first
        val camera = home(Host("192.168.1.40", setOf(554), setOf("Back yard"), streams = true))
        val found = memory.met("Maple", door, router, listOf(router, Neighbour("192.168.1.40", "a4:11:22:33:44:40")), mapOf("192.168.1.40" to camera), START + 2 * DAY).second.single()
        assertEquals("New on your Wi-Fi: Back yard", found.title)
        assertTrue("Kind" to "Possible camera" in found.facts)
    }

    @Test
    fun noticesAnotherRouterBehindTheSameTransmitter() {
        val memory = Memory().seen(START, tv).first
        val other = router.copy(mac = "a4:11:22:33:44:66")
        val (after, found) = memory.seen(START + 2 * DAY, tv, by = other)
        assertEquals(listOf("wifi.router_changed"), found.map { it.rule })
        assertTrue("told once", after.seen(START + 2 * DAY + MINUTE, tv, by = other).second.isEmpty())
        // A repeater is another transmitter, and may show the router under its own address.
        assertTrue(memory.seen(START + MINUTE, tv, through = "02:00:00:00:00:02", by = other).second.isEmpty())
        assertTrue(memory.sameHome("Maple", router.mac))
        assertFalse(memory.sameHome("Maple", other.mac))
        assertNull(memory.forget("Maple").home("Maple"))
    }

    private fun place(name: String) = (1..6).map { "$name:$it" }
    private val tag = bluetooth(Advert("AA:BB", -60, makers = mapOf(0x004C to byteArrayOf(0x12, 0x19, 0x10))))

    /** Goes to each place in turn, ten minutes apart, and hears the tags there. */
    private fun travel(vararg places: Pair<Collection<String>, List<Thing>>, every: Long = 15 * MINUTE): Pair<Memory, List<Finding>> {
        var memory = Memory()
        val found = mutableListOf<Finding>()
        places.forEachIndexed { i, (marks, tags) ->
            val at = START + i * every
            memory = memory.arrive(marks, at)
            memory.heard(tags, at).let { memory = it.first; found += it.second }
        }
        return memory to found
    }

    @Test
    fun aTagInThreeDifferentPlacesFollows() {
        val with = listOf(tag)
        val found = travel(place("home") to with, place("bus") to with, place("office") to with).second.single()
        assertEquals("tag.follows", found.rule)
        assertEquals(Level.SUSPICIOUS, found.level)
        assertTrue("3 different places within 30 minutes" in found.reason)
        assertTrue(TAG_ADDRESS to "AA:BB" in found.facts)
    }

    @Test
    fun aTagThatStaysOrIsMetAgainDoesNot() {
        val with = listOf(tag)
        assertTrue("at rest", travel(*Array(20) { place("home") to with }).second.isEmpty())
        assertTrue("two places", travel(place("home") to with, place("office") to with, place("home") to with, place("office") to with).second.isEmpty())
        assertTrue("too quick, as in the same bus", travel(place("a") to with, place("b") to with, place("c") to with, every = 10 * MINUTE).second.isEmpty())
        // The same place, although some transmitters come and go.
        assertTrue(travel(place("a") to with, place("a").take(3) + place("b").take(3) to with, place("a").drop(3) + place("c").take(2) to with).second.isEmpty())
        val near = bluetooth(Advert("CC", -60, data = mapOf(0xFCB2 to byteArrayOf(1, 1))))
        val own = bluetooth(Advert("DD", -60, services = setOf(0xFD5A)), paired = true)
        assertTrue("its owner is near, or it is ours", travel(place("a") to listOf(near, own), place("b") to listOf(near, own), place("c") to listOf(near, own)).second.isEmpty())
        val changing = (1..4).map { place("p$it") to listOf(tag.copy(id = "bt:$it")) }
        assertTrue("another address each time", travel(*changing.toTypedArray()).second.isEmpty())
    }

    @Test
    fun placesNeedEnoughNetworksAndAreForgotten() {
        val few = Memory().arrive(listOf("a", "b"), START)
        assertNull(few.here)
        assertFalse(few.shouldListen(START))
        assertTrue(few.heard(listOf(tag), START).first.trails.isEmpty())
        val old = travel(place("a") to listOf(tag), place("b") to listOf(tag)).first
        val later = old.arrive(place("c"), START + 2 * DAY).heard(listOf(tag), START + 2 * DAY).first
        assertEquals(1, later.spots.size)
        assertEquals(1, later.trails.single().spots.size)
        assertFalse("no address can be read back", old.spots.any { s -> s.marks.any { ":" in it } })
        assertFalse("another phone writes the same place differently", old.spots[0].marks == Memory().arrive(place("a"), START).spots[0].marks)
    }

    @Test
    fun listensOnceAnHourAtOnePlace() {
        val memory = Memory().arrive(place("a"), START)
        assertTrue(memory.shouldListen(START))
        val listened = memory.heard(emptyList(), START).first
        assertFalse(listened.arrive(place("a"), START + 10 * MINUTE).shouldListen(START + 10 * MINUTE))
        assertTrue(listened.arrive(place("a"), START + 60 * MINUTE).shouldListen(START + 60 * MINUTE))
        assertTrue(listened.arrive(place("b"), START + 10 * MINUTE).shouldListen(START + 10 * MINUTE))
    }

    @Test
    fun judgesTheWifiThatThePhoneJoins() {
        fun rules(memory: Memory, lock: Lock, twin: Boolean = false) = memory.joins("Cafe", lock, twin).second.map { it.rule }
        assertEquals(emptyList<String>(), rules(Memory(), Lock.GOOD))
        assertEquals(emptyList<String>(), rules(Memory(), Lock.PRIVATE))
        assertEquals(listOf("wifi.open"), rules(Memory(), Lock.OPEN))
        assertEquals(listOf("wifi.weak"), rules(Memory(), Lock.WEAK))
        assertEquals(listOf("wifi.imitation"), rules(Memory(), Lock.OPEN, twin = true))
        val used = Memory().joins("Cafe", Lock.GOOD, false).first
        assertEquals("it had a password before", listOf("wifi.imitation"), rules(used, Lock.OPEN))
        assertFalse(used.secured.any { "Cafe" in it })
        val there = Memory().joins("Cafe", Lock.OPEN, false).first
        assertEquals("said once", emptyList<String>(), rules(there, Lock.OPEN))
        assertEquals("the real one appears later", listOf("wifi.imitation"), rules(there, Lock.OPEN, twin = true))
    }

    @Test
    fun everyRuleIsExplained() = listOf("wifi.new_device", "wifi.router_changed", "wifi.imitation", "wifi.open", "wifi.weak", "tag.follows")
        .forEach { assertTrue(it, it in Rules.NAMES && it in Rules.ONCE) }
}

/** The same with Android's own storage, radio and notifications, as far as they can be simulated. */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [28, 29, 34])
class LookoutOnAndroidTest {
    private val app = ApplicationProvider.getApplicationContext<Application>()
    private val radio = app.getSystemService(WifiManager::class.java)
    private val state = LookoutState(app)

    @Suppress("DEPRECATION")
    private fun join(name: String, security: String, bssid: String = "02:00:00:00:00:01") {
        shadowOf(app).grantPermissions(*Scanner.PERMISSIONS.toTypedArray(), Manifest.permission.POST_NOTIFICATIONS)
        shadowOf(app.getSystemService(LocationManager::class.java)).setLocationEnabled(true)
        radio.isWifiEnabled = true
        fun beacon(ssid: String, id: String, how: String) = ScanResult().apply {
            SSID = ssid; BSSID = id; capabilities = how; level = -55; frequency = 2437; timestamp = SystemClock.elapsedRealtime() * 1000
        }
        shadowOf(radio).setScanResults(listOf(beacon(name, bssid, security), beacon("Birch", "02:00:00:00:00:08", "[WPA2-PSK-CCMP]"), beacon("Oak", "02:00:00:00:00:09", "[WPA2-PSK-CCMP]")))
        shadowOf(radio.connectionInfo).setSSID(name)
        shadowOf(radio.connectionInfo).setBSSID(bssid)
    }

    @Test
    fun keepsWhatItNoted() {
        var memory = Memory().met("Maple", "d", Neighbour("192.168.1.1", "a4:11:22:33:44:01"), listOf(Neighbour("192.168.1.1", "a4:11:22:33:44:01")), emptyMap(), START).first
        assertEquals(memory, Memory.of(memory.toJson()))
        memory = memory.arrive(listOf("a", "b", "c"), START).heard(listOf(bluetooth(Advert("A", -50, services = setOf(0xFEED)))), START).first.joins("Maple", Lock.GOOD, false).first
        assertEquals(1, memory.trails.size)
        state.change { memory to emptyList() }
        assertEquals(memory, LookoutState(app).memory)
        state.clear()
        assertTrue(state.memory.homes.isEmpty() && !state.on)
    }

    /** Written down by app 0.16.0. An update must not make the phone learn again who belongs to its home. */
    @Test
    fun stillReadsWhatAnOlderAppNoted() {
        val old = """{"salt":"00ff","secured":["abc"],"listenedAt":5,"listenedIn":3,"here":3,"joined":{"name":"Maple","lock":"GOOD"},
            "spots":[{"at":3,"marks":["m1","m2","m3"]}],"trails":[{"address":"AA","name":"AirTag","from":3,"to":5,"spots":[3]}],
            "homes":[{"name":"Maple","since":$START,"doors":{"02:00:00:00:00:01":"a4:11:22:33:44:01"},"devices":[
            {"mac":"a4:11:22:33:44:01","ip":"192.168.1.1","name":"","kind":"OTHER","from":$START,"to":$START}]}]}"""
        app.getSharedPreferences("lookout", 0).edit().putBoolean("on", true).putString("memory", old).commit()
        assertTrue(state.on)
        val home = state.memory.home("Maple")!!
        assertEquals(START + DAY, home.learnedAt)
        assertEquals("a4:11:22:33:44:01", home.devices.single().mac)
        assertEquals(state.memory, Memory.of(state.memory.toJson()))
    }

    @Test
    fun warnsOfAnOpenWifiAndSaysWhatItCannotSee() = runBlocking(Dispatchers.IO) {
        join("Corner Cafe", "[ESS]")
        state.on = true
        val found = Lookout(app).look()
        assertEquals(listOf("wifi.open"), found.map { it.rule })
        assertEquals(Joined("Corner Cafe", Lock.OPEN), state.memory.joined)
        assertTrue(state.last!!.missing.any { "Bluetooth is off" in it })
        // Merely unusual, and still announced, once.
        tell(app, found)
        tell(app, Lookout(app).look())
        val shown = shadowOf(app.getSystemService(NotificationManager::class.java)).allNotifications
        assertEquals(1, shown.size)
        assertEquals("You joined a Wi-Fi without a password: Corner Cafe", shadowOf(shown.single()).contentText)
        assertEquals(1, History.of(app).events().size)
    }

    @Test
    fun countsNobodyOnAnUnknownWifi() = runBlocking {
        join("Maple", "[WPA2-PSK-CCMP][ESS]")
        state.on = true
        assertTrue(Lookout(app).look().isEmpty())
        assertTrue(state.memory.homes.isEmpty())
        assertFalse(state.last!!.missing.any { "Maple" in it })
    }

    @Test
    fun withoutLocationItSaysSo() = runBlocking {
        join("Corner Cafe", "[ESS]")
        shadowOf(app.getSystemService(LocationManager::class.java)).setLocationEnabled(false)
        state.on = true
        assertTrue(Lookout(app).look().isEmpty())
        assertEquals(listOf("Location is switched off, so Android hides everything nearby."), state.last!!.missing)
    }

    @Test
    fun turnedOffItNotesNothing() = runBlocking {
        join("Corner Cafe", "[ESS]")
        assertTrue(Lookout(app).look().isEmpty())
        assertNull(state.last)
        assertTrue(state.memory.spots.isEmpty())
        LookoutService.look(app)
        LookoutService.ensure(app, visible = true)
        assertNull("nothing starts", shadowOf(app).nextStartedService)
    }

    @Test
    fun theServiceShowsItselfAndLooksAgainLater() {
        join("Corner Cafe", "[ESS]")
        LookoutService.turnOn(app)
        val service = Robolectric.buildService(LookoutService::class.java, shadowOf(app).nextStartedService).create().startCommand(0, 1)
        assertTrue(LookoutService.now.value.running)
        val note = shadowOf(service.get()).lastForegroundNotification
        assertEquals("The lookout is on", shadowOf(note).contentTitle)
        val deadline = System.nanoTime() + 20_000_000_000
        while (state.last == null || LookoutService.now.value.looking) {
            check(System.nanoTime() < deadline) { "it never looked" }
            Thread.sleep(50)
        }
        val alarms = shadowOf(app.getSystemService(android.app.AlarmManager::class.java))
        assertEquals(1, alarms.scheduledAlarms.size)
        LookoutService.turnOff(app)
        service.destroy()
        assertEquals(0, alarms.scheduledAlarms.size)
        assertFalse(LookoutService.now.value.running)
        assertNull("what it noted is gone", state.last)
    }
}
